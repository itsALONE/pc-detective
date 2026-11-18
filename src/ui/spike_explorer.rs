//! Full-width virtualized Frame-Time Spikes & Hardware Correlation Explorer
//! plus Synchronized Spike Investigation Inspector and separated User Feedback controls.

use crate::collectors::{TelemetryFrame, TrackedGameIdentity};
use crate::diagnostics::game_perf::{
    extract_nearby_frame_samples, CorrelatedFrameSpike, CorrelatedStutterEpisode, FrameSample,
    FrameStatsSummary, GameFocusState, GameplaySegmentWindow, SpikeCorrelationStatus,
    StutterClassification,
};
use crate::diagnostics::stutter_evidence::{
    diagnose_telemetry_coverage, evaluate_spike_forensics, reevaluate_spike_severity,
    spike_feedback_key, EvidenceTone, HonestSpikeSeverity, SpikeEvidenceCategory,
    StutterFeedbackVote, TelemetryCoverageReason, UserStutterFeedbackEntry,
};
use crate::settings::Language;
use crate::ui::i18n::tr_logical;
use crate::ui::locale_catalog::TextKey;
use crate::ui::rtl;
use crate::ui::screens_game::{
    compute_episode_table_height, paint_cell_action_button, paint_cell_pill, paint_cell_text,
    stutter_cause_tone, SpikeExplorerUiStateMut, SpikeFilterMode, SpikeSortField,
};
use crate::ui::theme::{card_frame, subcard_frame, ButtonVariant, Palette, SeverityTone};
use crate::windows::disk_latency::DiskLatencySample;
use crate::windows::WindowsSystemEvent;
use egui::{Color32, ScrollArea, Ui};
use egui_plot::{Line, Plot, PlotPoints, VLine};
use std::collections::BTreeMap;

const SPIKE_TABLE_MIN_WIDTH: f32 = 860.0;
const SPIKE_HEADER_HEIGHT: f32 = 34.0;
const SPIKE_ROW_HEIGHT: f32 = 36.0;

#[derive(Debug, Clone)]
pub struct SpikeExplorerRow {
    pub orig_idx: usize,
    pub overlapping_ep_idx: Option<usize>,
    pub honest_severity: HonestSpikeSeverity,
    pub evidence_category: SpikeEvidenceCategory,
    pub in_manual_segment: bool,
    pub matched_telemetry: bool,
}

fn honest_severity_tone(sev: HonestSpikeSeverity) -> SeverityTone {
    match sev {
        HonestSpikeSeverity::Critical => SeverityTone::Critical,
        HonestSpikeSeverity::Elevated => SeverityTone::Warn,
        HonestSpikeSeverity::Minor => SeverityTone::Info,
        HonestSpikeSeverity::Informational => SeverityTone::Neutral,
    }
}

fn category_tone(cat: SpikeEvidenceCategory) -> SeverityTone {
    match cat {
        SpikeEvidenceCategory::ManuallyMarkedGameplayStutter => SeverityTone::Ok,
        SpikeEvidenceCategory::SustainedFramePacingDegradation => SeverityTone::Warn,
        SpikeEvidenceCategory::VerifiedFrameTimeSpike => SeverityTone::Info,
        SpikeEvidenceCategory::PossibleLoadingOrSceneTransition => SeverityTone::Neutral,
        SpikeEvidenceCategory::UnclassifiedInsufficientContext => SeverityTone::Neutral,
    }
}

pub fn format_spike_timestamp(spike: &CorrelatedFrameSpike, anchor_ms: Option<i64>) -> String {
    if let Some(ms) = spike
        .estimated_unix_ms
        .or_else(|| anchor_ms.map(|a| a + (spike.spike.time_s * 1000.0).round() as i64))
    {
        if let Some(utc) = chrono::DateTime::from_timestamp_millis(ms) {
            let local_str = chrono::DateTime::<chrono::Local>::from(utc)
                .format("%H:%M:%S")
                .to_string();
            return format!("t+{:.2}s · {local_str}", spike.spike.time_s);
        }
    }
    format!("t+{:.2}s", spike.spike.time_s)
}

/// Builds lightweight, virtual-scroll-ready metadata rows (`O(N)` with zero heavy allocations)
/// so filtering & sorting 1,000+ frame spikes remains smooth at 60Hz.
pub fn filter_and_sort_spike_rows(
    correlated_spikes: &[CorrelatedFrameSpike],
    correlated_episodes: &[CorrelatedStutterEpisode],
    gameplay_segment: Option<&GameplaySegmentWindow>,
    filter: SpikeFilterMode,
    sort: SpikeSortField,
) -> Vec<SpikeExplorerRow> {
    let seg_bounds =
        gameplay_segment.map(|g| (g.start_time_s, g.end_time_s.unwrap_or(f64::INFINITY)));

    let mut rows: Vec<SpikeExplorerRow> = Vec::with_capacity(correlated_spikes.len());
    for (idx, sp) in correlated_spikes.iter().enumerate() {
        let ep_idx = correlated_episodes.iter().position(|e| {
            sp.spike.time_s >= e.episode.start_time_s - 0.1
                && sp.spike.time_s <= e.episode.end_time_s + 0.1
        });
        let ep_ref = ep_idx.map(|i| &correlated_episodes[i]);
        let in_manual_segment =
            seg_bounds.is_some_and(|(lo, hi)| sp.spike.time_s >= lo && sp.spike.time_s <= hi);

        // Count nearby spikes cleanly in local slice neighborhood
        let mut nearby_10s = 0usize;
        for j in (0..idx).rev() {
            if (sp.spike.time_s - correlated_spikes[j].spike.time_s).abs() <= 10.0 {
                nearby_10s += 1;
            } else {
                break;
            }
        }
        for other in correlated_spikes.iter().skip(idx + 1) {
            if (other.spike.time_s - sp.spike.time_s).abs() <= 10.0 {
                nearby_10s += 1;
            } else {
                break;
            }
        }

        let matched_telemetry =
            sp.status == SpikeCorrelationStatus::MatchedTelemetry && sp.metrics.is_some();
        let has_hw_corroboration = matched_telemetry
            && sp.metrics.as_ref().is_some_and(|m| {
                m.max_nearest_distance_ms.is_none_or(|d| d <= 3_500)
                    && (m.cpu_peak_thread_pct.is_some_and(|c| c >= 92.0)
                        || m.cpu_avg_pct >= 88.0
                        || m.ram_pct >= 92.0
                        || m.commit_pct.is_some_and(|c| c >= 92.0)
                        || m.disk_avg_response_ms.is_some_and(|l| l >= 20.0)
                        || m.disk_queue_length.is_some_and(|q| q >= 4.0))
            });

        let evidence_category =
            if in_manual_segment {
                SpikeEvidenceCategory::ManuallyMarkedGameplayStutter
            } else if ep_ref.is_some_and(|e| {
                e.episode.classification == StutterClassification::SustainedFpsDegradation
                    || (e.episode.slow_frame_count >= 5 && e.episode.duration_ms >= 250.0)
            }) {
                SpikeEvidenceCategory::SustainedFramePacingDegradation
            } else if ep_ref.is_some_and(|e| {
                e.episode.classification == StutterClassification::FocusTransitionHitch
            }) || sp.metrics.as_ref().is_some_and(|d| {
                d.disk_read_mbps >= 150.0 && d.gpu_util_pct.is_none_or(|g| g < 85.0)
            }) {
                SpikeEvidenceCategory::PossibleLoadingOrSceneTransition
            } else if matches!(
                ep_ref.map(|e| e.episode.focus_state),
                Some(GameFocusState::Background | GameFocusState::Unknown) | None
            ) && !sp.spike.verified_dropped.unwrap_or(false)
                && sp.spike.frame_time_ms < sp.spike.baseline_ms.max(8.0) * 2.5
            {
                SpikeEvidenceCategory::UnclassifiedInsufficientContext
            } else {
                SpikeEvidenceCategory::VerifiedFrameTimeSpike
            };

        let ep_dur = ep_ref
            .map(|e| e.episode.duration_ms)
            .unwrap_or(sp.spike.frame_time_ms);
        let slow_cnt = ep_ref.map(|e| e.episode.slow_frame_count).unwrap_or(1);
        let is_bg_or_unverified = matches!(
            evidence_category,
            SpikeEvidenceCategory::PossibleLoadingOrSceneTransition
                | SpikeEvidenceCategory::UnclassifiedInsufficientContext
        );

        let honest_severity = reevaluate_spike_severity(
            sp.spike.frame_time_ms,
            sp.spike.baseline_ms,
            ep_dur,
            slow_cnt,
            nearby_10s,
            has_hw_corroboration,
            is_bg_or_unverified,
        );

        let keep = match filter {
            SpikeFilterMode::All => true,
            SpikeFilterMode::SevereOnly => honest_severity == HonestSpikeSeverity::Critical,
            SpikeFilterMode::MatchedTelemetry => matched_telemetry,
            SpikeFilterMode::MissingTelemetry => !matched_telemetry,
        };
        if keep {
            rows.push(SpikeExplorerRow {
                orig_idx: idx,
                overlapping_ep_idx: ep_idx,
                honest_severity,
                evidence_category,
                in_manual_segment,
                matched_telemetry,
            });
        }
    }

    rows.sort_by(|a, b| {
        let sa = &correlated_spikes[a.orig_idx];
        let sb = &correlated_spikes[b.orig_idx];
        match sort {
            SpikeSortField::TimestampAsc => sa
                .spike
                .time_s
                .total_cmp(&sb.spike.time_s)
                .then_with(|| a.orig_idx.cmp(&b.orig_idx)),
            SpikeSortField::TimestampDesc => sb
                .spike
                .time_s
                .total_cmp(&sa.spike.time_s)
                .then_with(|| b.orig_idx.cmp(&a.orig_idx)),
            SpikeSortField::WorstFrameTime => sb
                .spike
                .frame_time_ms
                .total_cmp(&sa.spike.frame_time_ms)
                .then_with(|| a.orig_idx.cmp(&b.orig_idx)),
            SpikeSortField::Severity => b
                .honest_severity
                .cmp(&a.honest_severity)
                .then_with(|| sb.spike.frame_time_ms.total_cmp(&sa.spike.frame_time_ms))
                .then_with(|| a.orig_idx.cmp(&b.orig_idx)),
            SpikeSortField::EvidenceAvailability => b
                .matched_telemetry
                .cmp(&a.matched_telemetry)
                .then_with(|| sb.spike.frame_time_ms.total_cmp(&sa.spike.frame_time_ms))
                .then_with(|| a.orig_idx.cmp(&b.orig_idx)),
        }
    });

    rows
}

fn resolve_pending_or_saved_vote(
    event_key: &str,
    session_id_opt: Option<&str>,
    saved_feedback: Option<&BTreeMap<String, UserStutterFeedbackEntry>>,
    pending_feedback: &[(String, String, Option<StutterFeedbackVote>, i64)],
) -> Option<StutterFeedbackVote> {
    if let Some((_, _, vote_opt, _)) = pending_feedback
        .iter()
        .rev()
        .find(|(sid, key, _, _)| key == event_key && session_id_opt.is_none_or(|s| s == sid))
    {
        return *vote_opt;
    }
    saved_feedback
        .and_then(|map| map.get(event_key))
        .map(|entry| entry.vote)
}

/// Renders the optional perceptual User-Reported Experience strip strictly separate from
/// measured PresentMon and hardware telemetry.
#[allow(clippy::too_many_arguments)]
pub(crate) fn render_user_feedback_strip(
    ui: &mut Ui,
    event_key: &str,
    title_en: &str,
    title_ar: &str,
    session_id_opt: Option<&str>,
    saved_feedback: Option<&BTreeMap<String, UserStutterFeedbackEntry>>,
    pending_feedback: &mut Vec<(String, String, Option<StutterFeedbackVote>, i64)>,
    lang: Language,
) {
    let current_vote =
        resolve_pending_or_saved_vote(event_key, session_id_opt, saved_feedback, pending_feedback);
    let now_ms = chrono::Utc::now().timestamp_millis();

    subcard_frame(false).show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::strong(
                    ui,
                    lang,
                    tr_logical(lang, title_en, title_ar),
                    Palette::ACCENT_CYAN,
                );
                if let Some(vote) = current_vote {
                    rtl::pill(ui, lang, SeverityTone::Info, vote.short_badge(lang));
                }
                rtl::small(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "(Stored separately — never alters measured PresentMon data)",
                        "(يُحفظ بشكل منفصل — لا يغيّر قياسات PresentMon أبداً)",
                    ),
                    Palette::TEXT_MUTED,
                );
            });
            ui.add_space(4.0);
            rtl::row_wrapped(ui, lang, |ui| {
                let can_save = session_id_opt.is_some();
                for vote in [
                    StutterFeedbackVote::Noticed,
                    StutterFeedbackVote::NotNoticed,
                    StutterFeedbackVote::Unsure,
                ] {
                    let active = current_vote == Some(vote);
                    let tip = if can_save {
                        None
                    } else {
                        Some(tr_logical(
                            lang,
                            "Save or start a tracked session to persist feedback",
                            "احفظ الجلسة أو ابدأ جلسة متتبعة لحفظ التقييم",
                        ))
                    };
                    if rtl::button_styled(
                        ui,
                        lang,
                        if active {
                            ButtonVariant::Primary
                        } else {
                            ButtonVariant::Secondary
                        },
                        vote.label(lang),
                        active,
                        can_save,
                        None,
                        tip,
                    )
                    .clicked()
                    {
                        if let Some(sid) = session_id_opt {
                            pending_feedback.push((
                                sid.to_owned(),
                                event_key.to_owned(),
                                Some(vote),
                                now_ms,
                            ));
                        }
                    }
                }
                if current_vote.is_some() {
                    if let Some(sid) = session_id_opt {
                        if rtl::button(ui, lang, tr_logical(lang, "Clear", "مسح")).clicked() {
                            pending_feedback.push((
                                sid.to_owned(),
                                event_key.to_owned(),
                                None,
                                now_ms,
                            ));
                        }
                    }
                }
            });
        });
    });
}

/// Full-width virtualized Frame-Time Spikes & Hardware Correlation Explorer
/// shared identically across Live Gameplay Monitoring and Saved Archive inspection.
#[allow(clippy::too_many_arguments)]
pub(crate) fn render_frame_time_spike_explorer(
    ui: &mut Ui,
    summary: &FrameStatsSummary,
    correlated_spikes: &[CorrelatedFrameSpike],
    correlated_episodes: &[CorrelatedStutterEpisode],
    telemetry_frames: &[TelemetryFrame],
    disk_samples: &[DiskLatencySample],
    frame_samples: &[FrameSample],
    events: &[WindowsSystemEvent],
    identity: &TrackedGameIdentity,
    gameplay_segment: Option<&GameplaySegmentWindow>,
    resolved_anchor_ms: Option<i64>,
    capture_active: bool,
    is_archived: bool,
    session_id_opt: Option<&str>,
    saved_feedback: Option<&BTreeMap<String, UserStutterFeedbackEntry>>,
    ui_state: &mut SpikeExplorerUiStateMut<'_>,
    lang: Language,
) {
    let cov = diagnose_telemetry_coverage(
        correlated_spikes,
        correlated_episodes,
        telemetry_frames,
        resolved_anchor_ms,
        capture_active,
        is_archived,
    );
    let rows = filter_and_sort_spike_rows(
        correlated_spikes,
        correlated_episodes,
        gameplay_segment,
        *ui_state.filter,
        *ui_state.sort,
    );

    if correlated_spikes.is_empty()
        || ui_state
            .selected_idx
            .is_some_and(|idx| idx >= correlated_spikes.len())
    {
        *ui_state.selected_idx = None;
    }
    let display_selected_idx = (*ui_state.selected_idx)
        .filter(|&i| i < correlated_spikes.len())
        .or_else(|| rows.first().map(|r| r.orig_idx));

    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            // 1. Full-Width Title, Coverage, Expand/Collapse Controls
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    TextKey::GameSpikesCorrelationTitle.logical(lang),
                    Palette::ACCENT_CYAN,
                );
                let count_badge = if rows.len() < correlated_spikes.len() {
                    if lang == Language::Arabic {
                        format!("عرض {} من {} قفزة", rows.len(), correlated_spikes.len())
                    } else {
                        format!(
                            "Showing {} of {} spikes",
                            rows.len(),
                            correlated_spikes.len()
                        )
                    }
                } else if lang == Language::Arabic {
                    format!("{} قفزة مرصودة", correlated_spikes.len())
                } else {
                    format!("{} recorded spikes", correlated_spikes.len())
                };
                rtl::pill(ui, lang, SeverityTone::Info, &count_badge);

                let cov_tone = match cov.reason {
                    TelemetryCoverageReason::MatchedSynced => SeverityTone::Ok,
                    TelemetryCoverageReason::ArchiveReadOnlyHistorical => SeverityTone::Info,
                    TelemetryCoverageReason::CaptureNotStartedOrStoppedEarly
                    | TelemetryCoverageReason::CollectorBufferEmpty
                    | TelemetryCoverageReason::TelemetryWindowMissed => SeverityTone::Warn,
                    TelemetryCoverageReason::TimestampAnchorUnaligned => SeverityTone::Critical,
                };
                let cov_badge = if cov.total_events > 0 {
                    if lang == Language::Arabic {
                        format!(
                            "تغطية القياس: {:.0}% ({}/{})",
                            cov.coverage_pct, cov.matched_events, cov.total_events
                        )
                    } else {
                        format!(
                            "Telemetry coverage: {:.0}% ({}/{})",
                            cov.coverage_pct, cov.matched_events, cov.total_events
                        )
                    }
                } else if !telemetry_frames.is_empty() {
                    tr_logical(lang, "Telemetry aligned", "القياسات متزامنة").to_owned()
                } else {
                    tr_logical(lang, "No telemetry frames", "لا توجد عينات قياس").to_owned()
                };
                rtl::pill(ui, lang, cov_tone, &cov_badge);

                let exp_lbl = if *ui_state.expanded {
                    tr_logical(lang, "Collapse Table", "تقليص الجدول")
                } else {
                    tr_logical(lang, "Expand Table", "توسيع الجدول")
                };
                if rtl::button(ui, lang, exp_lbl).clicked() {
                    *ui_state.expanded = !*ui_state.expanded;
                }
                if display_selected_idx.is_some() {
                    let insp_lbl = if *ui_state.inspector_collapsed {
                        tr_logical(lang, "Expand Inspector", "توسيع الفاحص")
                    } else {
                        tr_logical(lang, "Collapse Inspector", "طي الفاحص")
                    };
                    if rtl::button(ui, lang, insp_lbl).clicked() {
                        *ui_state.inspector_collapsed = !*ui_state.inspector_collapsed;
                    }
                }
            });

            ui.add_space(4.0);
            rtl::small(
                ui,
                lang,
                cov.summary.text(lang),
                if cov.matched_events == 0 && cov.total_events > 0 {
                    Palette::ACCENT_AMBER
                } else {
                    Palette::TEXT_SECONDARY
                },
            );

            // Episode vs Spike reconciliation explanation (Phase 2)
            let ep_n = summary.stutter_episodes.len();
            let sp_n = summary.spikes.len();
            let recon_note = if lang == Language::Arabic {
                format!(
                    "النوبات ({ep_n}) تجمّع الإطارات البطيئة المتتابعة (≥25 ms أو ≥3 إطارات متتالية)؛ بينما القفزات الفردية ({sp_n}) تسرد كل إطار تجاوز الحد ({:.1} ms).",
                    summary.effective_spike_threshold_ms
                )
            } else {
                format!(
                    "Episode vs. Spike Count: {ep_n} clustered episode(s) group consecutive slow frames (adaptive peak ≥ 25 ms or ≥3 slow frames); {sp_n} individual spike(s) list every frame ≥ {:.1} ms spike threshold.",
                    summary.effective_spike_threshold_ms
                )
            };
            rtl::small(ui, lang, &recon_note, Palette::TEXT_MUTED);

            ui.add_space(6.0);

            // 2. Filter & Sort Controls Row
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::small(
                    ui,
                    lang,
                    tr_logical(lang, "Filter:", "تصفية:"),
                    Palette::TEXT_MUTED,
                );
                for mode in SpikeFilterMode::ALL {
                    let sel = *ui_state.filter == mode;
                    if rtl::selectable_id(
                        ui,
                        ("spike_filter", is_archived, mode as u8),
                        lang,
                        sel,
                        mode.label(lang),
                    )
                    .clicked()
                    {
                        *ui_state.filter = mode;
                        if let Some(first_row) = filter_and_sort_spike_rows(
                            correlated_spikes,
                            correlated_episodes,
                            gameplay_segment,
                            *ui_state.filter,
                            *ui_state.sort,
                        )
                        .first()
                        {
                            *ui_state.selected_idx = Some(first_row.orig_idx);
                        }
                    }
                }
                ui.separator();
                rtl::small(
                    ui,
                    lang,
                    tr_logical(lang, "Sort:", "ترتيب:"),
                    Palette::TEXT_MUTED,
                );
                for sf in SpikeSortField::ALL {
                    let sel = *ui_state.sort == sf;
                    if rtl::selectable_id(
                        ui,
                        ("spike_sort", is_archived, sf as u8),
                        lang,
                        sel,
                        sf.label(lang),
                    )
                    .clicked()
                    {
                        *ui_state.sort = sf;
                    }
                }
            });

            ui.add_space(6.0);

            // 3. Full-Width Virtualized Scroll Table (handles 0, 1, 14, 100+, 1,000+ smoothly)
            if rows.is_empty() {
                rtl::empty_state(
                    ui,
                    lang,
                    SeverityTone::Info,
                    if correlated_spikes.is_empty() {
                        tr_logical(
                            lang,
                            "No frame-time spikes exceeded the spike threshold in this scope",
                            "لا توجد قفزات تجاوزت حد الكشف في هذا النطاق",
                        )
                    } else {
                        tr_logical(
                            lang,
                            "No spikes match the selected filter",
                            "لا توجد قفزات تطابق التصفية المختارة",
                        )
                    },
                    if cov.matched_events == 0 && cov.total_events > 0 {
                        cov.summary.text(lang)
                    } else {
                        tr_logical(
                            lang,
                            "Switch filter to 'All Spikes' or adjust spike threshold settings.",
                            "بدّل التصفية إلى 'كل القفزات' لعرض كامل السجل.",
                        )
                    },
                );
            } else {
                let table_h = compute_episode_table_height(
                    ui.ctx().screen_rect().height(),
                    rows.len(),
                    *ui_state.expanded,
                );
                render_spike_virtual_table(
                    ui,
                    correlated_spikes,
                    &rows,
                    display_selected_idx,
                    resolved_anchor_ms,
                    session_id_opt,
                    saved_feedback,
                    ui_state,
                    table_h,
                    is_archived,
                    lang,
                );
            }

            // 4. Expandable Synchronized Spike Investigation Inspector
            if !*ui_state.inspector_collapsed {
                if let Some(sel_idx) = display_selected_idx {
                    if let Some(sel_spike) = correlated_spikes.get(sel_idx) {
                        ui.add_space(8.0);
                        render_selected_spike_inspector(
                            ui,
                            sel_idx,
                            sel_spike,
                            &rows,
                            correlated_spikes,
                            correlated_episodes,
                            telemetry_frames,
                            disk_samples,
                            frame_samples,
                            events,
                            identity,
                            gameplay_segment,
                            resolved_anchor_ms,
                            is_archived,
                            session_id_opt,
                            saved_feedback,
                            ui_state,
                            lang,
                        );
                    }
                }
            }
        });
    });
}

#[allow(clippy::too_many_arguments)]
fn render_spike_virtual_table(
    ui: &mut Ui,
    correlated_spikes: &[CorrelatedFrameSpike],
    rows: &[SpikeExplorerRow],
    display_selected_idx: Option<usize>,
    anchor_ms: Option<i64>,
    session_id_opt: Option<&str>,
    saved_feedback: Option<&BTreeMap<String, UserStutterFeedbackEntry>>,
    ui_state: &mut SpikeExplorerUiStateMut<'_>,
    table_h: f32,
    is_archived: bool,
    lang: Language,
) {
    let is_rtl = lang == Language::Arabic;
    let avail_w = ui.available_width();
    let needs_hscroll = avail_w < SPIKE_TABLE_MIN_WIDTH;
    let table_w = avail_w.max(SPIKE_TABLE_MIN_WIDTH);

    let paint_cols = |total_w: f32, y_min: f32, h: f32, x0: f32| -> [egui::Rect; 7] {
        // Fractional column layout summing to 1.0:
        // # (0.055), Time (0.165), Frame/FPS (0.155), Severity (0.11), Category (0.205), Telemetry (0.20), Action (0.11)
        let widths = [
            total_w * 0.055,
            total_w * 0.165,
            total_w * 0.155,
            total_w * 0.110,
            total_w * 0.205,
            total_w * 0.200,
            total_w * 0.110,
        ];
        let mut out = [egui::Rect::NOTHING; 7];
        if is_rtl {
            let mut x = x0 + total_w;
            for i in 0..7 {
                let w = widths[i];
                out[i] = egui::Rect::from_min_size(egui::pos2(x - w, y_min), egui::vec2(w, h));
                x -= w;
            }
        } else {
            let mut x = x0;
            for i in 0..7 {
                let w = widths[i];
                out[i] = egui::Rect::from_min_size(egui::pos2(x, y_min), egui::vec2(w, h));
                x += w;
            }
        }
        out
    };

    let render_table_inner = |ui: &mut Ui, ui_state: &mut SpikeExplorerUiStateMut<'_>| {
        rtl::ltr_grid_scope(ui, |ui| {
            ui.set_min_width(table_w);
            ui.spacing_mut().item_spacing.y = 0.0;

            // Fixed Column Header
            let (hdr_rect, _) = ui.allocate_exact_size(
                egui::vec2(table_w, SPIKE_HEADER_HEIGHT),
                egui::Sense::hover(),
            );
            let hdr_cols = paint_cols(table_w, hdr_rect.min.y, hdr_rect.height(), hdr_rect.min.x);
            let hdr_painter = ui.painter_at(hdr_rect);
            hdr_painter.rect_filled(hdr_rect, 4.0, Palette::BG_ELEVATED);
            let hdr_font = egui::FontId::proportional(11.5);
            let headers = [
                "#",
                tr_logical(lang, "Timestamp", "التوقيت"),
                tr_logical(lang, "Peak ms / FPS", "الذروة / FPS"),
                tr_logical(lang, "Severity", "الشدة"),
                tr_logical(lang, "Evidence Context", "السياق التصنيفي"),
                tr_logical(lang, "Hardware State", "حالة القياس"),
                tr_logical(lang, "Inspect", "فحص"),
            ];
            for (i, title) in headers.iter().enumerate() {
                paint_cell_text(
                    ui,
                    &hdr_painter,
                    lang,
                    hdr_cols[i],
                    title,
                    &hdr_font,
                    Palette::ACCENT_CYAN,
                );
            }

            let table_frame = egui::Frame::none()
                .fill(Palette::BG_CARD)
                .stroke(egui::Stroke::new(1.0, Palette::BORDER_SUBTLE))
                .rounding(egui::Rounding {
                    nw: 0.0,
                    ne: 0.0,
                    sw: 6.0,
                    se: 6.0,
                });
            table_frame.show(ui, |ui| {
                ScrollArea::vertical()
                    .id_salt(("v614_spike_vscroll", is_archived))
                    .min_scrolled_height(table_h)
                    .max_height(table_h)
                    .auto_shrink([false, false])
                    .show_rows(ui, SPIKE_ROW_HEIGHT, rows.len(), |ui, row_range| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        let body_font = egui::FontId::proportional(11.5);
                        for vis_i in row_range {
                            let row = &rows[vis_i];
                            let sp = &correlated_spikes[row.orig_idx];
                            let is_sel = display_selected_idx == Some(row.orig_idx);
                            let (row_rect, resp) = ui.allocate_exact_size(
                                egui::vec2(table_w, SPIKE_ROW_HEIGHT),
                                egui::Sense::click(),
                            );
                            let hovered = resp.hovered();
                            if resp.clicked() {
                                *ui_state.selected_idx = Some(row.orig_idx);
                                *ui_state.inspector_collapsed = false;
                            }

                            if ui.is_rect_visible(row_rect) {
                                let painter = ui.painter_at(row_rect);
                                let bg = if is_sel {
                                    Color32::from_rgba_unmultiplied(6, 182, 212, 34)
                                } else if hovered {
                                    Color32::from_rgba_unmultiplied(255, 255, 255, 10)
                                } else if vis_i % 2 == 1 {
                                    Color32::from_rgba_unmultiplied(255, 255, 255, 3)
                                } else {
                                    Color32::TRANSPARENT
                                };
                                if bg != Color32::TRANSPARENT {
                                    painter.rect_filled(row_rect, 3.0, bg);
                                }
                                if is_sel {
                                    painter.rect_stroke(
                                        row_rect.shrink(0.5),
                                        3.0,
                                        egui::Stroke::new(1.5, Palette::ACCENT_CYAN),
                                    );
                                }

                                let cols = paint_cols(
                                    table_w,
                                    row_rect.min.y,
                                    row_rect.height(),
                                    row_rect.min.x,
                                );
                                let sp_key =
                                    spike_feedback_key(sp.spike.time_s, sp.spike.frame_time_ms);
                                let vote_mark = resolve_pending_or_saved_vote(
                                    &sp_key,
                                    session_id_opt,
                                    saved_feedback,
                                    ui_state.pending_feedback,
                                )
                                .map(|_| " *")
                                .unwrap_or("");

                                paint_cell_text(
                                    ui,
                                    &painter,
                                    lang,
                                    cols[0],
                                    &format!("#{}{vote_mark}", row.orig_idx + 1),
                                    &body_font,
                                    if is_sel {
                                        Palette::ACCENT_CYAN
                                    } else {
                                        Palette::TEXT_SECONDARY
                                    },
                                );

                                let ts_lbl = format_spike_timestamp(sp, anchor_ms);
                                paint_cell_text(
                                    ui,
                                    &painter,
                                    lang,
                                    cols[1],
                                    &ts_lbl,
                                    &body_font,
                                    Palette::TEXT_PRIMARY,
                                );

                                let fps_here = 1000.0 / sp.spike.frame_time_ms.max(0.1);
                                let peak_lbl =
                                    format!("{:.1} ms ({fps_here:.0} FPS)", sp.spike.frame_time_ms);
                                let peak_col = match row.honest_severity {
                                    HonestSpikeSeverity::Critical => Palette::ACCENT_ROSE,
                                    HonestSpikeSeverity::Elevated => Palette::ACCENT_AMBER,
                                    HonestSpikeSeverity::Minor => Palette::ACCENT_CYAN,
                                    HonestSpikeSeverity::Informational => Palette::TEXT_SECONDARY,
                                };
                                paint_cell_text(
                                    ui, &painter, lang, cols[2], &peak_lbl, &body_font, peak_col,
                                );

                                paint_cell_pill(
                                    ui,
                                    &painter,
                                    lang,
                                    cols[3],
                                    honest_severity_tone(row.honest_severity),
                                    row.honest_severity.label(lang),
                                );

                                paint_cell_pill(
                                    ui,
                                    &painter,
                                    lang,
                                    cols[4],
                                    category_tone(row.evidence_category),
                                    row.evidence_category.short_label(lang),
                                );

                                if row.matched_telemetry {
                                    paint_cell_pill(
                                        ui,
                                        &painter,
                                        lang,
                                        cols[5],
                                        stutter_cause_tone(sp.cause_candidate),
                                        sp.cause_candidate.label(lang),
                                    );
                                } else {
                                    let no_match_lbl = if sp.status
                                        == SpikeCorrelationStatus::TimestampUnaligned
                                    {
                                        tr_logical(lang, "Unaligned clock", "توقيت غير محاذي")
                                    } else {
                                        tr_logical(lang, "No matching telemetry", "دون قياس مطابق")
                                    };
                                    paint_cell_pill(
                                        ui,
                                        &painter,
                                        lang,
                                        cols[5],
                                        SeverityTone::Neutral,
                                        no_match_lbl,
                                    );
                                }

                                let btn_lbl = if is_sel {
                                    tr_logical(lang, "Viewing", "معروض")
                                } else {
                                    tr_logical(lang, "Inspect", "معاينة")
                                };
                                paint_cell_action_button(
                                    ui, &painter, lang, cols[6], is_sel, hovered, btn_lbl,
                                );
                            }
                        }
                    });
            });
        });
    };

    if needs_hscroll {
        ScrollArea::horizontal()
            .id_salt(("v614_spike_hscroll", is_archived))
            .auto_shrink([false, true])
            .show(ui, |ui| {
                render_table_inner(ui, ui_state);
            });
    } else {
        render_table_inner(ui, ui_state);
    }
}

#[allow(clippy::too_many_arguments)]
fn render_selected_spike_inspector(
    ui: &mut Ui,
    sel_idx: usize,
    sel_spike: &CorrelatedFrameSpike,
    visible_rows: &[SpikeExplorerRow],
    all_spikes: &[CorrelatedFrameSpike],
    episodes: &[CorrelatedStutterEpisode],
    telemetry_frames: &[TelemetryFrame],
    disk_samples: &[DiskLatencySample],
    frame_samples: &[FrameSample],
    events: &[WindowsSystemEvent],
    identity: &TrackedGameIdentity,
    gameplay_segment: Option<&GameplaySegmentWindow>,
    anchor_ms: Option<i64>,
    is_archived: bool,
    session_id_opt: Option<&str>,
    saved_feedback: Option<&BTreeMap<String, UserStutterFeedbackEntry>>,
    ui_state: &mut SpikeExplorerUiStateMut<'_>,
    lang: Language,
) {
    let in_manual = gameplay_segment.is_some_and(|g| {
        sel_spike.spike.time_s >= g.start_time_s
            && sel_spike.spike.time_s <= g.end_time_s.unwrap_or(f64::INFINITY)
    });
    let detail = evaluate_spike_forensics(
        sel_idx,
        sel_spike,
        all_spikes,
        episodes,
        telemetry_frames,
        disk_samples,
        events,
        identity,
        gameplay_segment.is_some(),
        in_manual,
        is_archived,
    );

    subcard_frame(true).show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            // Inspector Header + Prev/Next Navigation
            let ts_str = format_spike_timestamp(sel_spike, anchor_ms);
            let spike_fps = 1000.0 / sel_spike.spike.frame_time_ms.max(0.1);
            let base_fps = 1000.0 / sel_spike.spike.baseline_ms.max(0.1);
            let hdr_txt = if lang == Language::Arabic {
                format!(
                    "القفزة #{} — {ts_str} · {:.1} ms ({spike_fps:.0} FPS) مقابل خط أساس {:.1} ms ({base_fps:.0} FPS)",
                    sel_idx + 1,
                    sel_spike.spike.frame_time_ms,
                    sel_spike.spike.baseline_ms
                )
            } else {
                format!(
                    "Spike #{} ({ts_str}) · Peak {:.1} ms ({spike_fps:.0} FPS) vs baseline {:.1} ms ({base_fps:.0} FPS)",
                    sel_idx + 1,
                    sel_spike.spike.frame_time_ms,
                    sel_spike.spike.baseline_ms
                )
            };

            rtl::row_wrapped(ui, lang, |ui| {
                rtl::strong(ui, lang, &hdr_txt, Palette::ACCENT_CYAN);
                rtl::pill(
                    ui,
                    lang,
                    honest_severity_tone(detail.honest_severity),
                    detail.honest_severity.label(lang),
                );
                rtl::pill(
                    ui,
                    lang,
                    category_tone(detail.evidence_category),
                    detail.evidence_category.label(lang),
                );
                if detail.nearby_spike_count_10s > 0 {
                    let near_lbl = if lang == Language::Arabic {
                        format!("{} قفزات قريبة (±10ث)", detail.nearby_spike_count_10s)
                    } else {
                        format!("{} nearby spikes (±10s)", detail.nearby_spike_count_10s)
                    };
                    rtl::pill(ui, lang, SeverityTone::Warn, &near_lbl);
                }
            });

            rtl::row_wrapped(ui, lang, |ui| {
                if let Some(pos) = visible_rows.iter().position(|r| r.orig_idx == sel_idx) {
                    if rtl::button_enabled(
                        ui,
                        lang,
                        pos > 0,
                        tr_logical(lang, "◀ Prev Spike", "السابق ▶"),
                    )
                    .clicked()
                    {
                        *ui_state.selected_idx = Some(visible_rows[pos - 1].orig_idx);
                    }
                    if rtl::button_enabled(
                        ui,
                        lang,
                        pos + 1 < visible_rows.len(),
                        tr_logical(lang, "Next Spike ▶", "◀ التالي"),
                    )
                    .clicked()
                    {
                        *ui_state.selected_idx = Some(visible_rows[pos + 1].orig_idx);
                    }
                }
            });

            ui.add_space(4.0);
            rtl::small(
                ui,
                lang,
                detail.context_explanation.text(lang),
                Palette::TEXT_SECONDARY,
            );

            // Local ±5.0s Frame-Time Curve around selected spike
            ui.add_space(6.0);
            let local_curve = extract_nearby_frame_samples(frame_samples, sel_spike.spike.time_s, 5.0, 220);
            if local_curve.len() >= 2 {
                subcard_frame(false).show(ui, |ui| {
                    rtl::card_scope(ui, lang, |ui| {
                        rtl::strong(
                            ui,
                            lang,
                            tr_logical(
                                lang,
                                "Local Frame-Time Window (±5.0s around spike)",
                                "منحنى زمن الإطار المحلي (±5.0 ثوانٍ حول القفزة)",
                            ),
                            Palette::ACCENT_CYAN,
                        );
                        let ft_pts: PlotPoints =
                            local_curve.iter().map(|&(t, ft, _)| [t, ft]).collect();
                        let base_pts: PlotPoints = local_curve
                            .iter()
                            .map(|&(t, _, _)| [t, sel_spike.spike.baseline_ms])
                            .collect();
                        let min_t = (sel_spike.spike.time_s - 5.0).max(0.0);
                        let max_t = sel_spike.spike.time_s + 5.0;
                        Plot::new(("v614_spike_local_plot", is_archived, sel_idx))
                            .height(145.0)
                            .allow_scroll(false)
                            .allow_zoom(false)
                            .allow_drag(false)
                            .include_x(min_t)
                            .include_x(max_t)
                            .include_y(0.0)
                            .include_y((sel_spike.spike.frame_time_ms * 1.15).max(35.0))
                            .show(ui, |plot_ui| {
                                plot_ui.line(
                                    Line::new(ft_pts)
                                        .name("Frame Time (ms)")
                                        .color(Palette::ACCENT_CYAN)
                                        .width(1.6),
                                );
                                plot_ui.line(
                                    Line::new(base_pts)
                                        .name("Baseline (ms)")
                                        .color(Palette::TEXT_MUTED)
                                        .style(egui_plot::LineStyle::dashed_dense()),
                                );
                                plot_ui.vline(
                                    VLine::new(sel_spike.spike.time_s)
                                        .color(Palette::ACCENT_AMBER)
                                        .width(1.5),
                                );
                            });
                    });
                });
            } else {
                rtl::small(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Per-frame ±5s curve samples fell outside the bounded plot buffer; spike summary and synchronized hardware slices remain available below.",
                        "عينات المنحنى الفردية خارج الذاكرة المحدودة للرسم؛ تظل بيانات القفزة وشرائح العتاد المتزامنة متاحة أدناه.",
                    ),
                    Palette::TEXT_MUTED,
                );
            }

            // Hardware Pressure Flags & Matched OS Faults
            if !detail.pressure_flags.is_empty() || !detail.matched_os_events.is_empty() {
                ui.add_space(6.0);
                rtl::row_wrapped(ui, lang, |ui| {
                    for flag in &detail.pressure_flags {
                        rtl::pill(ui, lang, SeverityTone::Warn, flag.text(lang));
                    }
                    for ev in &detail.matched_os_events {
                        rtl::pill(ui, lang, SeverityTone::Critical, ev.text(lang));
                    }
                });
            }

            // Synchronized Before / During / After Hardware Comparison Grid
            ui.add_space(6.0);
            if detail.hardware_comparisons.is_empty() {
                rtl::empty_state(
                    ui,
                    lang,
                    SeverityTone::Neutral,
                    tr_logical(
                        lang,
                        "No matching telemetry recorded",
                        "لم تُسجّل قياسات عتاد متطابقة",
                    ),
                    tr_logical(
                        lang,
                        "No aligned hardware telemetry frames overlapped this spike window (-1.5s..+1.5s).",
                        "لا توجد عينات عتاد متوائمة داخل نافذة هذه القفزة (-1.5..+1.5 ثانية).",
                    ),
                );
            } else {
                subcard_frame(false).show(ui, |ui| {
                    rtl::card_scope(ui, lang, |ui| {
                        rtl::strong(
                            ui,
                            lang,
                            tr_logical(
                                lang,
                                "Synchronized Hardware State (Before -5..-0.5s · During ±1.5s · After +0.5..+5s)",
                                "حالة العتاد المتزامنة (قبل · أثناء · بعد)",
                            ),
                            Palette::ACCENT_CYAN,
                        );
                        ui.add_space(4.0);
                        rtl::ltr_grid_scope(ui, |ui| {
                            egui::Grid::new(("v614_spike_bda_grid", is_archived, sel_idx))
                                .num_columns(5)
                                .spacing([12.0, 5.0])
                                .striped(true)
                                .show(ui, |ui| {
                                    rtl::strong(
                                        ui,
                                        lang,
                                        tr_logical(lang, "Metric", "المؤشر"),
                                        Palette::ACCENT_CYAN,
                                    );
                                    rtl::strong(
                                        ui,
                                        lang,
                                        tr_logical(lang, "Before", "قبل"),
                                        Palette::TEXT_SECONDARY,
                                    );
                                    rtl::strong(
                                        ui,
                                        lang,
                                        tr_logical(lang, "During", "أثناء"),
                                        Palette::ACCENT_AMBER,
                                    );
                                    rtl::strong(
                                        ui,
                                        lang,
                                        tr_logical(lang, "After", "بعد"),
                                        Palette::TEXT_SECONDARY,
                                    );
                                    rtl::strong(
                                        ui,
                                        lang,
                                        tr_logical(lang, "Delta / Note", "التغير / ملاحظة"),
                                        Palette::TEXT_MUTED,
                                    );
                                    ui.end_row();

                                    for item in &detail.hardware_comparisons {
                                        let m_lbl = if lang == Language::Arabic {
                                            &item.metric_ar
                                        } else {
                                            &item.metric_en
                                        };
                                        let note_lbl = if lang == Language::Arabic {
                                            &item.change_note_ar
                                        } else {
                                            &item.change_note_en
                                        };
                                        let dur_col = match item.tone {
                                            EvidenceTone::Warn | EvidenceTone::Critical => {
                                                Palette::ACCENT_AMBER
                                            }
                                            _ => Palette::ACCENT_CYAN,
                                        };
                                        rtl::small(ui, lang, m_lbl, Palette::TEXT_PRIMARY);
                                        rtl::small(ui, lang, &item.before_val, Palette::TEXT_PRIMARY);
                                        rtl::strong(ui, lang, &item.during_val, dur_col);
                                        rtl::small(ui, lang, &item.after_val, Palette::TEXT_PRIMARY);
                                        rtl::small(ui, lang, note_lbl, Palette::TEXT_MUTED);
                                        ui.end_row();
                                    }
                                });
                        });
                    });
                });
            }

            // Missing / Stale Sensors Disclosure
            if !detail.missing_or_stale_notes.is_empty() {
                ui.add_space(4.0);
                for note in &detail.missing_or_stale_notes {
                    rtl::small(
                        ui,
                        lang,
                        &format!("• {}", note.text(lang)),
                        Palette::TEXT_MUTED,
                    );
                }
            }

            // Separated User-Reported Experience Feedback Box
            ui.add_space(6.0);
            render_user_feedback_strip(
                ui,
                &detail.event_key,
                "User-Reported Experience — Did you feel this spike?",
                "تقييم المستخدم — هل شعرت بهذه القفزة؟",
                session_id_opt,
                saved_feedback,
                ui_state.pending_feedback,
                lang,
            );
        });
    });
}
