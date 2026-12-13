use crate::collectors::TelemetryFrame;
use crate::diagnostics::game_perf::GameCrashDiagnosis;
use crate::diagnostics::DiagnosticFinding;
use crate::windows::{HardwareInventory, WindowsSystemEvent};
use serde::Serialize;
use std::path::Path;

#[derive(Serialize)]
pub struct ExportReportBundle {
    pub generated_at_utc: String,
    pub hostname: String,
    pub inventory: HardwareInventory,
    pub findings: Vec<DiagnosticFinding>,
    pub recent_events: Vec<WindowsSystemEvent>,
    pub latest_telemetry: Option<TelemetryFrame>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub game_diagnosis: Option<GameCrashDiagnosis>,
}

pub fn export_json_report(
    path: &Path,
    inventory: &HardwareInventory,
    findings: &[DiagnosticFinding],
    events: &[WindowsSystemEvent],
    latest: Option<&TelemetryFrame>,
    redact_pii: bool,
) -> std::io::Result<()> {
    export_json_report_with_game(path, inventory, findings, events, latest, None, redact_pii)
}

fn redact_user_paths(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let needle = "\\users\\";
    let mut out = String::with_capacity(input.len());
    let mut idx = 0;
    while let Some(rel) = lower[idx..].find(needle) {
        let match_start = idx + rel;
        let user_start = match_start + needle.len();
        out.push_str(&input[idx..user_start]);
        let user_end = input[user_start..]
            .find(['\\', '/', '"', '\'', ' ', '<', '>'])
            .map(|o| user_start + o)
            .unwrap_or(input.len());
        if user_end > user_start {
            out.push_str("[REDACTED]");
        }
        idx = user_end;
    }
    out.push_str(&input[idx..]);
    out
}

pub fn export_json_report_with_game(
    path: &Path,
    inventory: &HardwareInventory,
    findings: &[DiagnosticFinding],
    events: &[WindowsSystemEvent],
    latest: Option<&TelemetryFrame>,
    game_diagnosis: Option<&GameCrashDiagnosis>,
    redact_pii: bool,
) -> std::io::Result<()> {
    let mut inv = inventory.clone();
    let mut event_list = events.to_vec();
    let mut latest_frame = latest.cloned();
    let mut game_diag = game_diagnosis.cloned();
    if redact_pii {
        inv.hostname = "[REDACTED-HOST]".into();
        // Windows EventData and summary/exe paths can include usernames, serial numbers or machine IDs.
        for event in &mut event_list {
            event.event_data.clear();
            event.summary = redact_user_paths(&event.summary);
        }
        if let Some(frame) = &mut latest_frame {
            frame.top_processes.clear();
        }
        if let Some(diag) = &mut game_diag {
            diag.cause_en = redact_user_paths(&diag.cause_en);
            diag.cause_ar = redact_user_paths(&diag.cause_ar);
            for item in &mut diag.observed_en {
                *item = redact_user_paths(item);
            }
            for item in &mut diag.observed_ar {
                *item = redact_user_paths(item);
            }
            for entry in &mut diag.timeline {
                entry.title_en = redact_user_paths(&entry.title_en);
                entry.title_ar = redact_user_paths(&entry.title_ar);
                entry.detail_en = redact_user_paths(&entry.detail_en);
                entry.detail_ar = redact_user_paths(&entry.detail_ar);
            }
            for ev in &mut diag.evidence_events {
                ev.event_data.clear();
                ev.summary = redact_user_paths(&ev.summary);
            }
        }
    }
    let bundle = ExportReportBundle {
        generated_at_utc: chrono::Utc::now().to_rfc3339(),
        hostname: inv.hostname.clone(),
        inventory: inv,
        findings: findings.to_vec(),
        recent_events: event_list,
        latest_telemetry: latest_frame,
        game_diagnosis: game_diag,
    };
    let json = serde_json::to_string_pretty(&bundle).map_err(std::io::Error::other)?;
    std::fs::write(path, json)
}

pub fn export_csv_telemetry(path: &Path, history: &[TelemetryFrame]) -> std::io::Result<()> {
    let mut out = String::from(
        "timestamp_ms,cpu_total_pct,cpu_freq_mhz,gpu_util_pct,gpu_temp_c,ram_used_mb,commit_total_mb,app_self_cpu_pct,app_self_ram_mb,cpu_temp_c\n",
    );
    for f in history {
        out.push_str(&format!(
            "{},{:.2},{},{},{},{},{},{:.2},{:.2},{}\n",
            f.timestamp_unix_ms,
            f.cpu_total_pct,
            f.cpu_frequency_mhz,
            f.gpu
                .utilization_pct
                .value
                .map(|v| v.to_string())
                .unwrap_or_default(),
            f.gpu
                .temperature_c
                .value
                .map(|v| v.to_string())
                .unwrap_or_default(),
            f.memory.in_use_physical_mb,
            f.memory
                .commit_total_mb
                .value
                .map(|v| v.to_string())
                .unwrap_or_default(),
            f.self_overhead.app_cpu_pct,
            f.self_overhead.app_working_set_mb,
            f.cpu_temp_c
                .value
                .map(|v| format!("{v:.1}"))
                .unwrap_or_default(),
        ));
    }
    std::fs::write(path, out)
}

/// Static HTML evidence report; text is escaped, uses clean logical UTF-8 (never visually reordered),
/// and the default excludes the hostname and EventData/process PII.
pub fn export_html_report(
    path: &Path,
    inventory: &HardwareInventory,
    findings: &[DiagnosticFinding],
    events: &[WindowsSystemEvent],
    redact_pii: bool,
) -> std::io::Result<()> {
    export_html_report_localized(
        path,
        inventory,
        findings,
        events,
        redact_pii,
        crate::settings::Language::English,
        None,
    )
}

/// Localized HTML evidence report with proper `<html lang='ar' dir='rtl'>` or English LTR support.
/// Uses strictly logical UTF-8 text (browser/editor handles BiDi rendering without double reversal).
pub fn export_html_report_localized(
    path: &Path,
    inventory: &HardwareInventory,
    findings: &[DiagnosticFinding],
    events: &[WindowsSystemEvent],
    redact_pii: bool,
    lang: crate::settings::Language,
    game_diagnosis: Option<&crate::diagnostics::game_perf::GameCrashDiagnosis>,
) -> std::io::Result<()> {
    fn escaped(s: &str) -> String {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&#39;")
    }
    let is_ar = lang == crate::settings::Language::Arabic;
    let html_attr = if is_ar {
        "lang='ar' dir='rtl'"
    } else {
        "lang='en' dir='ltr'"
    };
    let text_align = if is_ar { "right" } else { "left" };
    let subtitle = if is_ar {
        "تقرير أدلة تشخيصية للقراءة فقط. الارتباط الزمني لا يُعد تأكيداً للسبب الجذري بدون دليل قاطع."
    } else {
        "Read-only diagnostic evidence report. Correlations are not confirmed root causes."
    };

    let mut html = format!(
        "<!doctype html><html {html_attr}><head><meta charset='utf-8'><title>PC Detective Report</title>\
        <style>body{{background:#0a101d;color:#e2e8f0;font-family:Segoe UI,Tahoma,Arial,sans-serif;max-width:1100px;margin:40px auto;line-height:1.7}}\
        section{{background:#152037;padding:18px;border-radius:10px;margin:12px 0}}table{{border-collapse:collapse;width:100%}}\
        td,th{{border-bottom:1px solid #39465b;text-align:{text_align};padding:8px}}.ltr{{direction:ltr;unicode-bidi:isolate;display:inline-block}}</style></head>\
        <body><h1><span class='ltr'>PC Detective</span></h1><p>{}</p>",
        escaped(subtitle)
    );

    let hostname = if redact_pii {
        "[REDACTED]"
    } else {
        &inventory.hostname
    };
    let (hdr_inv, lbl_host, lbl_cpu, lbl_mb, lbl_os) = if is_ar {
        (
            "مواصفات العتاد والنظام",
            "اسم الجهاز",
            "المعالج",
            "اللوحة الأم",
            "نظام التشغيل",
        )
    } else {
        ("Hardware inventory", "Hostname", "CPU", "Motherboard", "OS")
    };
    html.push_str(&format!(
        "<section><h2>{hdr_inv}</h2><p>{lbl_host}: <span class='ltr'>{}</span><br>{lbl_cpu}: <span class='ltr'>{}</span><br>{lbl_mb}: <span class='ltr'>{} {}</span><br>{lbl_os}: <span class='ltr'>{}</span></p></section>",
        escaped(hostname),
        escaped(&inventory.cpu_brand),
        escaped(&inventory.motherboard_vendor),
        escaped(&inventory.motherboard_product),
        escaped(&inventory.os_version)
    ));

    if let Some(diag) = game_diagnosis {
        let (hdr_game, hdr_tl, hdr_missing, hdr_next) = if is_ar {
            (
                "تحليل أداء الألعاب والانهيارات",
                "الخط الزمني لحوادث الجلسة",
                "الأدلة المفقودة وحدود القياس",
                "الخطوات الآمنة الموصى بها",
            )
        } else {
            (
                "Game Performance & Crash Diagnosis",
                "Game Session Timeline",
                "Missing Evidence & Limitations",
                "Safe Recommended Next Steps",
            )
        };
        let cat = diag.category.label(lang);
        let cause_raw = if is_ar {
            &diag.cause_ar
        } else {
            &diag.cause_en
        };
        let cause = if redact_pii {
            redact_user_paths(cause_raw)
        } else {
            cause_raw.clone()
        };
        let facts = if is_ar {
            &diag.observed_ar
        } else {
            &diag.observed_en
        };
        let missing = if is_ar {
            &diag.missing_evidence_ar
        } else {
            &diag.missing_evidence_en
        };
        let steps = if is_ar {
            &diag.next_steps_ar
        } else {
            &diag.next_steps_en
        };
        html.push_str(&format!(
            "<section><h2>{hdr_game}</h2><h3>{}</h3><p>{}</p>",
            escaped(cat),
            escaped(&cause)
        ));
        for fact in facts {
            let clean = if redact_pii {
                redact_user_paths(fact)
            } else {
                fact.clone()
            };
            html.push_str(&format!("<p>• {}</p>", escaped(&clean)));
        }
        if !diag.timeline.is_empty() {
            html.push_str(&format!("<h4>{hdr_tl}</h4>"));
            for item in &diag.timeline {
                let title = if is_ar {
                    &item.title_ar
                } else {
                    &item.title_en
                };
                let detail = if is_ar {
                    &item.detail_ar
                } else {
                    &item.detail_en
                };
                let (clean_t, clean_d) = if redact_pii {
                    (redact_user_paths(title), redact_user_paths(detail))
                } else {
                    (title.clone(), detail.clone())
                };
                html.push_str(&format!(
                    "<p><span class='ltr'>{}</span> — <strong>{}</strong>: {}</p>",
                    item.timestamp_unix_ms,
                    escaped(&clean_t),
                    escaped(&clean_d)
                ));
            }
        }
        if !missing.is_empty() {
            html.push_str(&format!("<h4>{hdr_missing}</h4>"));
            for item in missing {
                html.push_str(&format!("<p>• {}</p>", escaped(item)));
            }
        }
        if !steps.is_empty() {
            html.push_str(&format!("<h4>{hdr_next}</h4>"));
            for item in steps {
                html.push_str(&format!("<p>• {}</p>", escaped(item)));
            }
        }
        html.push_str("</section>");
    }

    let hdr_findings = if is_ar {
        "نتائج التشخيص"
    } else {
        "Diagnostic findings"
    };
    let lbl_ev = if is_ar { "الدليل:" } else { "Evidence:" };
    html.push_str(&format!("<section><h2>{hdr_findings}</h2>"));
    for finding in findings {
        let title = if is_ar {
            &finding.title_ar
        } else {
            &finding.title_en
        };
        let expl_raw = if is_ar {
            &finding.root_cause_explanation_ar
        } else {
            &finding.root_cause_explanation_en
        };
        let expl = if redact_pii {
            redact_user_paths(expl_raw)
        } else {
            expl_raw.clone()
        };
        let facts = if is_ar {
            &finding.facts_observed_ar
        } else {
            &finding.facts_observed_en
        };
        html.push_str(&format!(
            "<h3>{}</h3><p>{}</p>",
            escaped(title),
            escaped(&expl)
        ));
        for fact in facts {
            let clean_fact = if redact_pii {
                redact_user_paths(fact)
            } else {
                fact.clone()
            };
            html.push_str(&format!("<p>{lbl_ev} {}</p>", escaped(&clean_fact)));
        }
    }

    let (hdr_events, th_ts, th_ch, th_prov, th_id, th_sum) = if is_ar {
        (
            "أحداث نظام ويندوز",
            "الوقت (UTC ms)",
            "القناة",
            "المزود",
            "المعرف",
            "الملخص",
        )
    } else {
        (
            "Windows events",
            "UTC timestamp (ms)",
            "Channel",
            "Provider",
            "ID",
            "Summary",
        )
    };
    html.push_str(&format!(
        "</section><section><h2>{hdr_events}</h2><table><tr><th>{th_ts}</th><th>{th_ch}</th><th>{th_prov}</th><th>{th_id}</th><th>{th_sum}</th></tr>"
    ));
    for event in events {
        let sum = if redact_pii {
            redact_user_paths(&event.summary)
        } else {
            event.summary.clone()
        };
        html.push_str(&format!(
            "<tr><td><span class='ltr'>{}</span></td><td><span class='ltr'>{}</span></td><td><span class='ltr'>{}</span></td><td><span class='ltr'>{}</span></td><td>{}</td></tr>",
            event.timestamp_unix_ms,
            escaped(&event.channel),
            escaped(&event.provider_name),
            event.event_id,
            escaped(&sum)
        ));
    }
    html.push_str("</table></section></body></html>");
    std::fs::write(path, html)
}

#[derive(Serialize)]
pub struct GamePerformanceReportBundle<'a> {
    pub generated_at_utc: String,
    pub language: &'static str,
    pub live_capture_state: crate::diagnostics::game_perf::LiveCaptureState,
    pub capture_source: &'a str,
    pub session: Option<&'a crate::diagnostics::game_perf::GameSession>,
    /// Full Session summary (every captured frame, including background + transitions).
    pub frame_summary: Option<&'a crate::diagnostics::game_perf::FrameStatsSummary>,
    /// Manual Gameplay Segment summary (only when the user marked a segment).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gameplay_summary: Option<&'a crate::diagnostics::game_perf::FrameStatsSummary>,
    /// V6.5: automatic Focused Gameplay summary (foreground frames only), independent of the
    /// manual segment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub focused_gameplay_summary: Option<&'a crate::diagnostics::game_perf::FrameStatsSummary>,
    pub correlated_spikes: &'a [crate::diagnostics::game_perf::CorrelatedFrameSpike],
    #[serde(skip_serializing_if = "slice_is_empty")]
    pub correlated_episodes: &'a [crate::diagnostics::game_perf::CorrelatedStutterEpisode],
    pub game_diagnosis: Option<&'a GameCrashDiagnosis>,
}

fn slice_is_empty<T>(s: &&[T]) -> bool {
    s.is_empty()
}

/// Exports a dedicated Game Performance & Stutter Forensics report (both JSON and localized HTML)
/// without fabrications when frames or sensors are unavailable.
#[allow(clippy::too_many_arguments)]
pub fn export_game_performance_report(
    json_path: &Path,
    html_path: &Path,
    lang: crate::settings::Language,
    live_state: crate::diagnostics::game_perf::LiveCaptureState,
    capture_source: &str,
    session: Option<&crate::diagnostics::game_perf::GameSession>,
    frame_summary: Option<&crate::diagnostics::game_perf::FrameStatsSummary>,
    correlated_spikes: &[crate::diagnostics::game_perf::CorrelatedFrameSpike],
    game_diagnosis: Option<&GameCrashDiagnosis>,
    redact_pii: bool,
) -> std::io::Result<()> {
    export_game_performance_report_with_segments(
        json_path,
        html_path,
        lang,
        live_state,
        capture_source,
        session,
        frame_summary,
        None,
        correlated_spikes,
        &[],
        game_diagnosis,
        redact_pii,
    )
}

/// Extended V6.4 exporter preserving both full-session summary, optional gameplay-segment summary,
/// and clustered correlated stutter episodes.
#[allow(clippy::too_many_arguments)]
pub fn export_game_performance_report_with_segments(
    json_path: &Path,
    html_path: &Path,
    lang: crate::settings::Language,
    live_state: crate::diagnostics::game_perf::LiveCaptureState,
    capture_source: &str,
    session: Option<&crate::diagnostics::game_perf::GameSession>,
    frame_summary: Option<&crate::diagnostics::game_perf::FrameStatsSummary>,
    gameplay_summary: Option<&crate::diagnostics::game_perf::FrameStatsSummary>,
    correlated_spikes: &[crate::diagnostics::game_perf::CorrelatedFrameSpike],
    correlated_episodes: &[crate::diagnostics::game_perf::CorrelatedStutterEpisode],
    game_diagnosis: Option<&GameCrashDiagnosis>,
    redact_pii: bool,
) -> std::io::Result<()> {
    export_game_performance_report_scoped(
        json_path,
        html_path,
        lang,
        live_state,
        capture_source,
        session,
        frame_summary,
        None,
        gameplay_summary,
        correlated_spikes,
        correlated_episodes,
        game_diagnosis,
        redact_pii,
    )
}

/// V6.5 exporter: writes Full Session, Focused Gameplay, and Manual Gameplay Segment summaries as
/// three independent, exactly-labeled sections (no cross-scope substitution).
#[allow(clippy::too_many_arguments)]
pub fn export_game_performance_report_scoped(
    json_path: &Path,
    html_path: &Path,
    lang: crate::settings::Language,
    live_state: crate::diagnostics::game_perf::LiveCaptureState,
    capture_source: &str,
    session: Option<&crate::diagnostics::game_perf::GameSession>,
    frame_summary: Option<&crate::diagnostics::game_perf::FrameStatsSummary>,
    focused_gameplay_summary: Option<&crate::diagnostics::game_perf::FrameStatsSummary>,
    gameplay_summary: Option<&crate::diagnostics::game_perf::FrameStatsSummary>,
    correlated_spikes: &[crate::diagnostics::game_perf::CorrelatedFrameSpike],
    correlated_episodes: &[crate::diagnostics::game_perf::CorrelatedStutterEpisode],
    game_diagnosis: Option<&GameCrashDiagnosis>,
    redact_pii: bool,
) -> std::io::Result<()> {
    fn esc(s: &str) -> String {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    }

    let mut clean_session = session.cloned();
    if redact_pii {
        if let Some(ref mut s) = clean_session {
            s.identity.exe_path = redact_user_paths(&s.identity.exe_path);
        }
    }
    let clean_source = if redact_pii {
        redact_user_paths(capture_source)
    } else {
        capture_source.to_owned()
    };

    let bundle = GamePerformanceReportBundle {
        generated_at_utc: chrono::Utc::now().to_rfc3339(),
        language: if lang == crate::settings::Language::Arabic {
            "ar"
        } else {
            "en"
        },
        live_capture_state: live_state,
        capture_source: &clean_source,
        session: clean_session.as_ref(),
        frame_summary,
        gameplay_summary,
        focused_gameplay_summary,
        correlated_spikes,
        correlated_episodes,
        game_diagnosis,
    };
    let json = serde_json::to_string_pretty(&bundle).map_err(std::io::Error::other)?;
    std::fs::write(json_path, json)?;

    let is_ar = lang == crate::settings::Language::Arabic;
    let html_attr = if is_ar {
        "lang='ar' dir='rtl'"
    } else {
        "lang='en' dir='ltr'"
    };
    let align = if is_ar { "right" } else { "left" };
    let title = if is_ar {
        "تقرير أداء الألعاب وتحليل الإطارات والتقطيع — PC Detective"
    } else {
        "PC Detective — Game Performance & Stutter Forensics Report"
    };
    let mut html = format!(
        "<!doctype html><html {html_attr}><head><meta charset='utf-8'><title>{}</title>\
        <style>body{{background:#0a101d;color:#e2e8f0;font-family:Segoe UI,Tahoma,Arial,sans-serif;max-width:1100px;margin:36px auto;line-height:1.7}}\
        section{{background:#152037;padding:18px;border-radius:10px;margin:12px 0}}table{{border-collapse:collapse;width:100%}}\
        td,th{{border-bottom:1px solid #39465b;text-align:{align};padding:8px}}.ltr{{direction:ltr;unicode-bidi:isolate;display:inline-block}}</style></head>\
        <body><h1>{title}</h1><p>{}: <span class='ltr'>{}</span> | {}: {}</p>",
        esc(title),
        if is_ar { "حالة الالتقاط" } else { "Capture Status" },
        esc(live_state.badge(lang)),
        if is_ar { "المصدر" } else { "Source" },
        esc(&clean_source)
    );

    if let Some(sess) = &clean_session {
        html.push_str(&format!(
            "<section><h2>{}</h2><p><span class='ltr'>{}</span> (PID <span class='ltr'>{}</span>) — <span class='ltr'>{}</span></p></section>",
            if is_ar { "هوية عملية اللعبة" } else { "Tracked Game Identity" },
            esc(&sess.identity.name),
            sess.identity.pid,
            esc(&sess.identity.exe_path)
        ));
    }
    let write_summary_section =
        |out: &mut String,
         heading_en: &str,
         heading_ar: &str,
         sum: &crate::diagnostics::game_perf::FrameStatsSummary,
         scope: crate::diagnostics::game_perf::AnalysisScope| {
            let p99_thr_note = sum
                .p99_threshold_fps()
                .map(|v| format!(" (P99 Threshold: {v:.1} FPS)"))
                .unwrap_or_default();
            let excl_part = if sum.total_excluded_frames() > 0 || sum.total_excluded_time_s() > 0.0
            {
                if is_ar {
                    format!(
                        " | المستبعد: {:.1} ث ({} إطار)",
                        sum.total_excluded_time_s(),
                        sum.total_excluded_frames()
                    )
                } else {
                    format!(
                        " | Excluded Bg/Alt+Tab: {:.1}s ({} fr)",
                        sum.total_excluded_time_s(),
                        sum.total_excluded_frames()
                    )
                }
            } else {
                String::new()
            };
            out.push_str(&format!(
            "<section><h2>{}</h2><p>{}: <strong>{:.1} FPS</strong> | {}: <strong>{}</strong> | 1% Low: <strong>{}</strong>{} | 0.1% Low: <strong>{}</strong> | {}: <strong>{:.2} ms</strong> | {}: {:.2} ms | P95: {:.2} ms | P99: {:.2} ms | Worst: {:.2} ms | {}: {} ({:.1}s){} | {}: {} | {}: {} | {}: {}</p><p><small>{}</small></p></section>",
            if is_ar { heading_ar } else { heading_en },
            if is_ar { "متوسط FPS" } else { "Avg FPS" },
            sum.avg_fps,
            if is_ar { "FPS الحالي" } else { "Current FPS" },
            sum.current_fps.map(|v| format!("{v:.1} FPS")).unwrap_or_else(|| "N/A".into()),
            sum.canonical_1_pct_low_fps()
                .map(|v| format!("{v:.1} FPS"))
                .unwrap_or_else(|| "N/A (<30)".into()),
            p99_thr_note,
            sum.canonical_0_1_pct_low_fps()
                .map(|v| format!("{v:.1} FPS"))
                .unwrap_or_else(|| "N/A (<200)".into()),
            if is_ar { "متوسط زمن الإطار" } else { "Avg Frame Time" },
            sum.avg_frame_time_ms,
            if is_ar { "الوسيط" } else { "Median" },
            sum.median_frame_time_ms,
            sum.p95_frame_time_ms,
            sum.p99_frame_time_ms,
            sum.worst_frame_time_ms,
            if is_ar { "الإطارات المحللة" } else { "Frames" },
            sum.frame_count,
            sum.duration_s,
            excl_part,
            if is_ar { "نوبات التقطيع" } else { "Stutter episodes" },
            esc(&sum.format_stutter_count_label(scope, lang)),
            if is_ar { "قفزات منفردة" } else { "Spikes" },
            sum.stutter_spike_count,
            if is_ar { "الوتيرة" } else { "Regime" },
            esc(sum.pacing_regime.label(lang)),
            esc(crate::diagnostics::game_perf::FrameStatsSummary::low_fps_methodology_note(lang)),
        ));
        };
    if let Some(sum) = frame_summary {
        write_summary_section(
            &mut html,
            "Full Session (All Frames) — FPS & Frame-Time Summary",
            "الجلسة الكاملة (كل الإطارات) — ملخص الإطارات وزمن الإطار",
            sum,
            crate::diagnostics::game_perf::AnalysisScope::FullSession,
        );
    }
    if let Some(fsum) = focused_gameplay_summary {
        write_summary_section(
            &mut html,
            "Focused Gameplay (Automatic, Foreground Window Only)",
            "اللعب أثناء التركيز (تلقائي، نافذة اللعبة في المقدمة فقط)",
            fsum,
            crate::diagnostics::game_perf::AnalysisScope::FocusedGameplay,
        );
    }
    if let Some(gsum) = gameplay_summary {
        write_summary_section(
            &mut html,
            "Manual Gameplay Segment",
            "مقطع اللعب المحدد يدوياً",
            gsum,
            crate::diagnostics::game_perf::AnalysisScope::GameplayOnly,
        );
    }
    if !correlated_episodes.is_empty() {
        html.push_str(&format!(
            "<section><h2>{}</h2><table><tr><th>#</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr>",
            if is_ar { "نوبات التقطيع المرتبطة بالعتاد" } else { "Correlated Stutter Episodes" },
            if is_ar { "الزمن" } else { "Time" },
            if is_ar { "النوع" } else { "Kind" },
            if is_ar { "الذروة" } else { "Peak ms" },
            if is_ar { "إطارات بطيئة" } else { "Slow Frames" },
            if is_ar { "المرشح المحافظ" } else { "Correlation Candidate" },
        ));
        for ep in correlated_episodes.iter().take(100) {
            let cand_disp = if let Some(ref ev) = ep.evidence {
                format!(
                    "{} ({})",
                    ev.primary_category.label(lang),
                    ev.primary_strength.short_label(lang)
                )
            } else {
                ep.cause_candidate.label(lang).to_owned()
            };
            html.push_str(&format!(
                "<tr><td>{}</td><td><span class='ltr'>{:.2}s</span></td><td>{}</td><td><span class='ltr'>{:.1} ms</span></td><td>{}</td><td>{}</td></tr>",
                ep.episode.episode_id,
                ep.episode.start_time_s,
                esc(ep.episode.kind.label(lang)),
                ep.episode.peak_frame_time_ms,
                ep.episode.slow_frame_count,
                esc(&cand_disp),
            ));
        }
        html.push_str("</table></section>");
    }
    if !correlated_spikes.is_empty() {
        html.push_str(&format!(
            "<section><h2>{}</h2><table><tr><th>#</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr>",
            if is_ar { "الارتباط العتادي لقفزات التقطيع" } else { "Correlated Frame-Time Spikes" },
            if is_ar { "الزمن" } else { "Time" },
            if is_ar { "زمن الإطار" } else { "Frame Time" },
            if is_ar { "حالة الربط" } else { "Telemetry Link" },
            if is_ar { "المرشح المحافظ" } else { "Correlation Candidate" },
        ));
        for (i, sp) in correlated_spikes.iter().take(100).enumerate() {
            html.push_str(&format!(
                "<tr><td>{}</td><td><span class='ltr'>{:.2}s</span></td><td><span class='ltr'>{:.1} ms</span></td><td>{:?}</td><td>{}</td></tr>",
                i + 1,
                sp.spike.time_s,
                sp.spike.frame_time_ms,
                sp.status,
                esc(sp.cause_candidate.label(lang)),
            ));
        }
        html.push_str("</table></section>");
    }
    html.push_str("</body></html>");
    std::fs::write(html_path, html)
}
