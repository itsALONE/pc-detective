use crate::collectors::{CollectorCommand, ProcessTelemetry, TelemetryFrame, TrackedGameIdentity};
use crate::diagnostics::game_perf::{
    attach_disk_latency_to_correlated, build_game_session_summary,
    build_incident_inspector_with_mode, build_plain_game_diagnosis, classify_process_candidate,
    correlate_episodes_with_telemetry_and_events, correlate_spikes_with_telemetry,
    detect_best_smart_auto_candidate, diagnose_game_session_with_meta,
    discover_presentmon_candidates, filter_focused_gameplay_samples,
    filter_gameplay_segment_samples_with_duration, filter_session_frames,
    is_supported_game_process, push_bounded_live_frame, rank_all_non_system_candidates,
    rank_game_process_candidates, reclassify_exit_with_code, select_auto_game_candidate,
    select_best_presentmon_provider, select_best_presentmon_provider_from,
    session_cpu_temp_availability, summarize_frames_with_thresholds, uac_cancelled_notice,
    validate_presentmon_provider, AnalysisScope, AnomalyWindowKind, CorrelatedFrameSpike,
    CorrelatedStutterEpisode, FocusTimeline, FrameCaptureStatus, FrameCaptureUnavailableReason,
    FramePacingRegime, FrameSample, FrameSpikeThresholds, FrameStatsSummary, GameCrashCategory,
    GameCrashDiagnosis, GameDiagnosticInput, GameFocusState, GameSession, GameSessionSummary,
    GameTelemetryAggregates, GameTimeWindow, GameTimelineEntry, GameplaySegmentWindow,
    IncidentSnapshotWindow, LiveCaptureEvent, LiveCaptureState, LivePresentMonCaptureHandle,
    PlainDiagnosticVerdict, PlainLanguageGameDiagnosis, PresentMonFrameCapture,
    PresentMonProviderInfo, ProcessCandidateKind, RollingEventWindowTracker, SmartAutoMonitorState,
    SmartAutoPhase, SmartAutoRunKey, SpikeCorrelationStatus, StreamingFrameAggregator,
    StutterCauseCandidate, StutterClassification, StutterEpisode, StutterSeverity,
    SupportedGameMatchReason, TelemetrySliceMetrics, TelemetryWindowStatus, TimelineEntryKind,
    DEFAULT_POST_EVENT_WINDOW_MS, DEFAULT_PRE_EVENT_WINDOW_MS, OFFICIAL_PRESENTMON_GITHUB_URL,
};
use crate::diagnostics::stutter_evidence::{
    build_session_stutter_diagnosis_summary, episode_feedback_key, DiagnosticCandidate,
    DiagnosticCandidateCategory, EpisodeDiagnosticEvidence, EvidenceTone,
    SessionStutterDiagnosisSummary, StutterFeedbackVote, UserStutterFeedbackEntry,
};
use crate::settings::{AppSettings, Language, UiViewMode};
use crate::storage::game_sessions::{
    build_summary_for_record_with_mode, compute_session_telemetry_aggregate,
    downsample_frame_samples, downsample_telemetry_frames, make_session_id, ComparisonScopeMode,
    GameSessionStore, SavedDataOrigin, SavedGameSessionRecord, SavedSessionDetailLevel,
    SavedSessionStatus, SessionTriggerKind, GAME_SESSION_SCHEMA_VERSION, MAX_SAVED_PLOT_SAMPLES,
    MAX_SAVED_TELEMETRY_FRAMES,
};
use crate::ui::charts::{
    compute_non_negative_y_upper, compute_synchronized_game_x_bounds,
    compute_synchronized_time_bounds, detect_time_gaps, extract_segments, format_local_timestamp,
};
use crate::ui::i18n::{tr, tr_logical};
use crate::ui::locale_catalog::{evidence_status_badge, sensor_status_text, TextKey};
use crate::ui::rtl;
use crate::ui::theme::{
    card_frame, responsive_cols, status_strip_frame, subcard_frame, subnav_bar_frame,
    ButtonVariant, Palette, SeverityTone,
};
use crate::ui::ScreenTab;
use crate::windows::disk_latency::DiskLatencySample;
use crate::windows::{
    query_foreground_process_id, EtwMonitoringPermissionState, SensorAvailability,
    WindowsEventQueryMetadata, WindowsSystemEvent,
};

pub const INSTANT_FPS_BUTTON_EN: &str = "Start Live FPS Now (No Restart)";
pub const INSTANT_FPS_BUTTON_AR: &str = "بدء قياس الفريمات الآن (بدون إعادة تشغيل)";
pub const INSTANT_FPS_EXPLANATION_EN: &str = "Starts real PresentMon FPS recording immediately for this session using a one-time Windows UAC prompt (no restart, no game interruption, no game injection, no permanent service). After your next normal Windows restart or sign-in, FPS recording switches automatically to silent zero-UAC mode.";
pub const INSTANT_FPS_EXPLANATION_AR: &str = "يبدأ تسجيل فريمات PresentMon الحقيقي فوراً لهذه الجلسة عبر موافقة UAC لمرة واحدة (بدون إعادة تشغيل، بدون مقاطعة اللعبة، بدون حقن، وبدون خدمة دائمة). وبعد إعادة تشغيل ويندوز أو تسجيل الدخول القادم بشكل طبيعي، ينتقل التسجيل تلقائياً للوضع الصامت بدون UAC.";
use crossbeam_channel::Sender;
use egui::{Color32, RichText, ScrollArea, Ui};
use egui_plot::{Line, Plot, PlotPoints, VLine};
use std::collections::VecDeque;
use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::time::UNIX_EPOCH;

pub const DEFAULT_VISIBLE_EPISODE_CAP: usize = 60;
const FOCUSED_STAGING_HOLD_S: f64 = 0.65;

/// Compacts a `TelemetryFrame` for session storage/correlation while retaining 100% of fields used
/// by `summarize_telemetry_slice` (`external_ram_leader_*`, `external_cpu_leader_*`,
/// `competing_process_count_mem`, game process telemetry, GPU/CPU/RAM/commit metrics).
pub fn compact_session_telemetry_frame(
    frame: &TelemetryFrame,
    tracked: Option<&TrackedGameIdentity>,
) -> TelemetryFrame {
    let mut compacted = Vec::with_capacity(10);
    let mut seen: HashSet<(u32, u64)> = HashSet::with_capacity(12);

    let mut push_unique = |p: &ProcessTelemetry| {
        if seen.insert((p.pid, p.start_time_secs)) {
            compacted.push(p.clone());
        }
    };

    let is_tracked = |p: &ProcessTelemetry| -> bool {
        tracked.is_some_and(|id| p.pid == id.pid || p.name.eq_ignore_ascii_case(&id.name))
    };

    // 1. Tracked game process(es)
    for p in &frame.top_processes {
        if is_tracked(p) {
            push_unique(p);
        }
    }

    // 2. All heavy non-game memory holders (>= 1024 MB, capped at 12) for exact competing count
    let mut heavy_mem: Vec<&ProcessTelemetry> = frame
        .top_processes
        .iter()
        .filter(|p| !is_tracked(p) && p.working_set_mb >= 1024)
        .collect();
    heavy_mem.sort_by(|a, b| b.working_set_mb.cmp(&a.working_set_mb));
    for p in heavy_mem.into_iter().take(12) {
        push_unique(p);
    }

    // 3. Top non-game RAM consumers (preserving external_ram_leader_* even if self_pid excluded)
    let mut by_ram: Vec<&ProcessTelemetry> = frame
        .top_processes
        .iter()
        .filter(|p| !is_tracked(p))
        .collect();
    by_ram.sort_by(|a, b| b.working_set_mb.cmp(&a.working_set_mb));
    for p in by_ram.into_iter().take(4) {
        push_unique(p);
    }

    // 4. Top non-game CPU consumers (preserving external_cpu_leader_* even if self_pid excluded)
    let mut by_cpu: Vec<&ProcessTelemetry> = frame
        .top_processes
        .iter()
        .filter(|p| !is_tracked(p))
        .collect();
    by_cpu.sort_by(|a, b| b.cpu_pct.total_cmp(&a.cpu_pct));
    for p in by_cpu.into_iter().take(3) {
        push_unique(p);
    }

    // 5. Top non-game Disk I/O consumers (preserving external_disk_leader_* / background downloaders)
    let mut by_disk: Vec<&ProcessTelemetry> = frame
        .top_processes
        .iter()
        .filter(|p| !is_tracked(p) && p.disk_read_kbps.saturating_add(p.disk_write_kbps) > 0)
        .collect();
    by_disk.sort_by(|a, b| {
        let io_b = b.disk_read_kbps.saturating_add(b.disk_write_kbps);
        let io_a = a.disk_read_kbps.saturating_add(a.disk_write_kbps);
        io_b.cmp(&io_a)
    });
    for p in by_disk.into_iter().take(4) {
        push_unique(p);
    }

    let mut out = frame.clone();
    out.top_processes = compacted;
    out.storage_health.clear();
    out
}

fn downsample_live_deque_for_plot(
    deque: &VecDeque<FrameSample>,
    max_points: usize,
) -> Vec<FrameSample> {
    let n = deque.len();
    if max_points == 0 || n == 0 {
        return Vec::new();
    }
    if n <= max_points {
        return deque.iter().cloned().collect();
    }
    if max_points == 1 {
        return deque.front().cloned().into_iter().collect();
    }
    if max_points == 2 {
        return vec![deque[0].clone(), deque[n - 1].clone()];
    }

    let mut chosen = Vec::with_capacity(max_points + 2);
    chosen.push(0);
    chosen.push(n - 1);

    let bucket_slots = (max_points - 2) / 2;
    let bucket_count = bucket_slots.max(1);
    for b in 0..bucket_count {
        let start = (b * n) / bucket_count;
        let end = (((b + 1) * n) / bucket_count).max(start + 1).min(n);
        if start < end {
            chosen.push(start);
            let mut peak_idx = start;
            let mut peak_ft = deque[start].frame_time_ms;
            for (offset, s) in deque.range(start..end).enumerate() {
                let ft = s.frame_time_ms;
                if ft.is_finite() && ft > peak_ft {
                    peak_ft = ft;
                    peak_idx = start + offset;
                }
            }
            chosen.push(peak_idx);
        }
    }

    chosen.sort_unstable();
    chosen.dedup();
    if chosen.len() > max_points {
        let keep_last = *chosen.last().unwrap_or(&0);
        chosen.truncate(max_points - 1);
        if chosen.last().copied() != Some(keep_last) {
            chosen.push(keep_last);
        }
    }
    chosen.into_iter().map(|idx| deque[idx].clone()).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SpikeSortField {
    #[default]
    TimestampAsc,
    TimestampDesc,
    WorstFrameTime,
    Severity,
    EvidenceAvailability,
}

impl SpikeSortField {
    pub const ALL: [Self; 5] = [
        Self::TimestampAsc,
        Self::TimestampDesc,
        Self::WorstFrameTime,
        Self::Severity,
        Self::EvidenceAvailability,
    ];

    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::TimestampAsc, Language::English) => "Time ↑",
            (Self::TimestampAsc, Language::Arabic) => "الزمن ↑",
            (Self::TimestampDesc, Language::English) => "Time ↓",
            (Self::TimestampDesc, Language::Arabic) => "الزمن ↓",
            (Self::WorstFrameTime, Language::English) => "Worst ms",
            (Self::WorstFrameTime, Language::Arabic) => "أسوأ زمن",
            (Self::Severity, Language::English) => "Severity",
            (Self::Severity, Language::Arabic) => "الشدة",
            (Self::EvidenceAvailability, Language::English) => "Evidence",
            (Self::EvidenceAvailability, Language::Arabic) => "الأدلة",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SpikeFilterMode {
    #[default]
    All,
    SevereOnly,
    MatchedTelemetry,
    MissingTelemetry,
}

impl SpikeFilterMode {
    pub const ALL: [Self; 4] = [
        Self::All,
        Self::SevereOnly,
        Self::MatchedTelemetry,
        Self::MissingTelemetry,
    ];

    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::All, Language::English) => "All Spikes",
            (Self::All, Language::Arabic) => "كل القفزات",
            (Self::SevereOnly, Language::English) => "Severe Only",
            (Self::SevereOnly, Language::Arabic) => "الشديدة فقط",
            (Self::MatchedTelemetry, Language::English) => "Matched Telemetry",
            (Self::MatchedTelemetry, Language::Arabic) => "مع قياس متطابق",
            (Self::MissingTelemetry, Language::English) => "Missing Telemetry",
            (Self::MissingTelemetry, Language::Arabic) => "دون قياس مطابق",
        }
    }
}

pub(crate) struct SpikeExplorerUiStateMut<'a> {
    pub(crate) selected_idx: &'a mut Option<usize>,
    pub(crate) sort: &'a mut SpikeSortField,
    pub(crate) filter: &'a mut SpikeFilterMode,
    pub(crate) expanded: &'a mut bool,
    pub(crate) inspector_collapsed: &'a mut bool,
    pub(crate) pending_feedback: &'a mut Vec<(String, String, Option<StutterFeedbackVote>, i64)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EpisodeSortField {
    #[default]
    OldestFirst,
    NewestFirst,
    WorstFrameTime,
    LargestFpsDrop,
    Severity,
}

impl EpisodeSortField {
    pub const ALL: [EpisodeSortField; 5] = [
        EpisodeSortField::OldestFirst,
        EpisodeSortField::NewestFirst,
        EpisodeSortField::WorstFrameTime,
        EpisodeSortField::LargestFpsDrop,
        EpisodeSortField::Severity,
    ];

    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::OldestFirst, Language::English) => "Oldest",
            (Self::OldestFirst, Language::Arabic) => "الأقدم",
            (Self::NewestFirst, Language::English) => "Newest",
            (Self::NewestFirst, Language::Arabic) => "الأحدث",
            (Self::WorstFrameTime, Language::English) => "Worst ms",
            (Self::WorstFrameTime, Language::Arabic) => "أسوأ زمن",
            (Self::LargestFpsDrop, Language::English) => "Largest Drop",
            (Self::LargestFpsDrop, Language::Arabic) => "أكبر هبوط",
            (Self::Severity, Language::English) => "Severity",
            (Self::Severity, Language::Arabic) => "الشدة",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EpisodeFilterMode {
    #[default]
    All,
    Severe,
    High,
    ConfirmedFocused,
    TransitionOrBackground,
}

impl EpisodeFilterMode {
    pub const ALL: [EpisodeFilterMode; 5] = [
        EpisodeFilterMode::All,
        EpisodeFilterMode::Severe,
        EpisodeFilterMode::High,
        EpisodeFilterMode::ConfirmedFocused,
        EpisodeFilterMode::TransitionOrBackground,
    ];

    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::All, Language::English) => "All",
            (Self::All, Language::Arabic) => "الكل",
            (Self::Severe, Language::English) => "Severe",
            (Self::Severe, Language::Arabic) => "شديد",
            (Self::High, Language::English) => "High",
            (Self::High, Language::Arabic) => "مرتفع",
            (Self::ConfirmedFocused, Language::English) => "Focused Gameplay",
            (Self::ConfirmedFocused, Language::Arabic) => "لعب مؤكد",
            (Self::TransitionOrBackground, Language::English) => "Alt+Tab / Bg",
            (Self::TransitionOrBackground, Language::Arabic) => "تبديل / خلفية",
        }
    }

    pub fn matches(self, ep: &StutterEpisode) -> bool {
        match self {
            Self::All => true,
            Self::Severe => ep.severity == StutterSeverity::Severe,
            Self::High => ep.severity == StutterSeverity::High,
            Self::ConfirmedFocused => ep.classification.is_confirmed_gameplay_stutter(),
            Self::TransitionOrBackground => matches!(
                ep.classification,
                StutterClassification::FocusTransitionHitch
                    | StutterClassification::BackgroundFpsCap
                    | StutterClassification::LoadingOrSceneTransition
            ),
        }
    }
}

pub fn compact_classification_label(cls: StutterClassification, lang: Language) -> &'static str {
    match (cls, lang) {
        (StutterClassification::ConfirmedFocusedGameplayStutter, Language::English) => {
            "Frame-time spike"
        }
        (StutterClassification::ConfirmedFocusedGameplayStutter, Language::Arabic) => {
            "قفزة زمن إطار"
        }
        (StutterClassification::SustainedFpsDegradation, Language::English) => "Sustained FPS drop",
        (StutterClassification::SustainedFpsDegradation, Language::Arabic) => "هبوط FPS مستمر",
        (StutterClassification::FocusTransitionHitch, Language::English) => "Focus transition",
        (StutterClassification::FocusTransitionHitch, Language::Arabic) => "تبديل نافذة",
        (StutterClassification::BackgroundFpsCap, Language::English) => "Background FPS cap",
        (StutterClassification::BackgroundFpsCap, Language::Arabic) => "سقف الخلفية",
        (StutterClassification::StableLowFpsPacing, Language::English) => "Steady low pacing",
        (StutterClassification::StableLowFpsPacing, Language::Arabic) => "وتيرة منخفضة مستقرة",
        (StutterClassification::LoadingOrSceneTransition, Language::English) => {
            "Loading / scene transition"
        }
        (StutterClassification::LoadingOrSceneTransition, Language::Arabic) => {
            "شاشة تحميل / انتقال مشهد"
        }
        (StutterClassification::InsufficientEvidence, Language::English) => "Insufficient evidence",
        (StutterClassification::InsufficientEvidence, Language::Arabic) => "أدلة غير كافية",
    }
}

pub fn compact_cause_label(cand: StutterCauseCandidate, lang: Language) -> &'static str {
    match (cand, lang) {
        (StutterCauseCandidate::GpuSaturationCandidate, Language::English) => "GPU saturation",
        (StutterCauseCandidate::GpuSaturationCandidate, Language::Arabic) => "تشبع الرسوميات",
        (StutterCauseCandidate::CpuProcessingPressureCandidate, Language::English) => {
            "CPU pressure"
        }
        (StutterCauseCandidate::CpuProcessingPressureCandidate, Language::Arabic) => "ضغط المعالج",
        (StutterCauseCandidate::PhysicalRamPressure, Language::English) => "RAM pressure",
        (StutterCauseCandidate::PhysicalRamPressure, Language::Arabic) => "ضغط الرام",
        (StutterCauseCandidate::VramPressure, Language::English) => "VRAM pressure",
        (StutterCauseCandidate::VramPressure, Language::Arabic) => "ضغط VRAM",
        (StutterCauseCandidate::StorageIoActivity, Language::English) => "Storage I/O",
        (StutterCauseCandidate::StorageIoActivity, Language::Arabic) => "نشاط التخزين",
        (StutterCauseCandidate::MixedPressure, Language::English) => "Mixed pressure",
        (StutterCauseCandidate::MixedPressure, Language::Arabic) => "ضغط مشترك",
        (StutterCauseCandidate::InsufficientEvidence, Language::English) => "None identified",
        (StutterCauseCandidate::InsufficientEvidence, Language::Arabic) => "غير محدد",
    }
}

pub fn telemetry_window_status_label(
    status: TelemetryWindowStatus,
    slice: Option<&TelemetrySliceMetrics>,
    lang: Language,
) -> String {
    match status {
        TelemetryWindowStatus::SamplesAvailable => {
            let n = slice.map(|s| s.sample_count).unwrap_or(0);
            if lang == Language::Arabic {
                format!("{n} عينات")
            } else {
                format!("{n} samples")
            }
        }
        TelemetryWindowStatus::NoSamplesYet => TextKey::GameNoSamplesYet.logical(lang).to_owned(),
        TelemetryWindowStatus::RecordingGap => TextKey::GameRecordingGap.logical(lang).to_owned(),
    }
}

pub fn format_episode_timestamp(ep: &StutterEpisode, anchor_ms: Option<i64>) -> String {
    let start_s = if ep.start_time_s.is_finite() {
        ep.start_time_s
    } else {
        0.0
    };
    let end_s = if ep.end_time_s.is_finite() {
        ep.end_time_s
    } else {
        start_s
    };
    if let Some(anchor) = anchor_ms {
        let ep_ms = crate::diagnostics::game_perf::anchor_plus_seconds_ms(anchor, start_s);
        if let Some(utc) = chrono::DateTime::from_timestamp_millis(ep_ms) {
            let local_str = chrono::DateTime::<chrono::Local>::from(utc)
                .format("%H:%M:%S")
                .to_string();
            return format!("t+{:.2}s · {local_str}", start_s);
        }
    }
    format!("{:.2}..{:.2}s", start_s, end_s)
}

/// Filters and sorts stutter episode indices without mutating underlying forensic episode records.
/// Returns `(visible_indices, total_matching_before_cap)`.
pub fn filter_and_sort_episode_indices(
    episodes: &[StutterEpisode],
    filter: EpisodeFilterMode,
    sort: EpisodeSortField,
    show_all: bool,
) -> (Vec<usize>, usize) {
    let mut indices: Vec<usize> = episodes
        .iter()
        .enumerate()
        .filter(|(_, ep)| filter.matches(ep))
        .map(|(i, _)| i)
        .collect();

    indices.sort_by(|&a, &b| {
        let ea = &episodes[a];
        let eb = &episodes[b];
        match sort {
            EpisodeSortField::OldestFirst => ea
                .start_time_s
                .total_cmp(&eb.start_time_s)
                .then_with(|| ea.episode_id.cmp(&eb.episode_id)),
            EpisodeSortField::NewestFirst => eb
                .start_time_s
                .total_cmp(&ea.start_time_s)
                .then_with(|| eb.episode_id.cmp(&ea.episode_id)),
            EpisodeSortField::WorstFrameTime => eb
                .peak_frame_time_ms
                .total_cmp(&ea.peak_frame_time_ms)
                .then_with(|| eb.drop_ratio_pct.total_cmp(&ea.drop_ratio_pct))
                .then_with(|| ea.episode_id.cmp(&eb.episode_id)),
            EpisodeSortField::LargestFpsDrop => eb
                .drop_ratio_pct
                .total_cmp(&ea.drop_ratio_pct)
                .then_with(|| eb.peak_frame_time_ms.total_cmp(&ea.peak_frame_time_ms))
                .then_with(|| ea.episode_id.cmp(&eb.episode_id)),
            EpisodeSortField::Severity => eb
                .severity
                .cmp(&ea.severity)
                .then_with(|| {
                    eb.classification
                        .is_confirmed_gameplay_stutter()
                        .cmp(&ea.classification.is_confirmed_gameplay_stutter())
                })
                .then_with(|| eb.peak_frame_time_ms.total_cmp(&ea.peak_frame_time_ms))
                .then_with(|| ea.episode_id.cmp(&eb.episode_id)),
        }
    });

    let total_matching = indices.len();
    if !show_all && indices.len() > DEFAULT_VISIBLE_EPISODE_CAP {
        indices.truncate(DEFAULT_VISIBLE_EPISODE_CAP);
    }
    (indices, total_matching)
}

/// Resolves the active selected original index into `episodes`, keeping `selected_id` and
/// `selected_idx` synchronized across sort, filter, and expand/collapse toggles.
pub fn resolve_selected_episode_index(
    episodes: &[StutterEpisode],
    selected_id: &mut Option<usize>,
    selected_idx: &mut Option<usize>,
) -> Option<usize> {
    if episodes.is_empty() {
        *selected_id = None;
        *selected_idx = None;
        return None;
    }
    if let Some(id) = *selected_id {
        if let Some(pos) = episodes.iter().position(|e| e.episode_id == id) {
            *selected_idx = Some(pos);
            return Some(pos);
        }
    }
    if let Some(idx) = (*selected_idx).filter(|&i| i < episodes.len()) {
        *selected_id = Some(episodes[idx].episode_id);
        return Some(idx);
    }
    *selected_id = Some(episodes[0].episode_id);
    *selected_idx = Some(0);
    Some(0)
}

/// Computes responsive stutter episode table body height adapted to desktop viewport size.
/// Fits 1-11 rows directly to their rendered height without excessive trailing whitespace,
/// and enforces a bounded internal-scroll height for larger datasets (`> 11` rows).
pub fn compute_episode_table_height(viewport_h: f32, visible_rows: usize, expanded: bool) -> f32 {
    if visible_rows == 0 {
        return 130.0;
    }
    let vh = if viewport_h.is_finite() && viewport_h > 300.0 {
        viewport_h
    } else {
        900.0
    };
    let exact_content_h = (visible_rows as f32) * EPISODE_ROW_HEIGHT + 2.0;
    if expanded {
        let exp_max = (vh - 190.0).clamp(420.0, 760.0);
        exact_content_h.min(exp_max)
    } else if visible_rows <= 11 {
        exact_content_h
    } else {
        let std_max = (vh * 0.46).clamp(324.0, 420.0);
        exact_content_h.min(std_max)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsvTimestampAlignment {
    AutoFileMtime,
    AnchorToSessionStart,
    Unaligned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum GameSubPage {
    #[default]
    GameSelection,
    LiveFpsMonitor,
    GameplayAndStutters,
    HardwareCorrelation,
    CrashAndFreezeAnalysis,
    SessionSummaryAndReports,
    SessionHistory,
    CompareSessions,
}

impl GameSubPage {
    pub const ALL: [GameSubPage; 8] = [
        GameSubPage::GameSelection,
        GameSubPage::LiveFpsMonitor,
        GameSubPage::GameplayAndStutters,
        GameSubPage::HardwareCorrelation,
        GameSubPage::CrashAndFreezeAnalysis,
        GameSubPage::SessionSummaryAndReports,
        GameSubPage::SessionHistory,
        GameSubPage::CompareSessions,
    ];

    /// Focused 4-tab layout shown in Simple View (`FPS`, `Stutters`, `Game History`, `Compare`).
    pub const SIMPLE_PRIMARY: [GameSubPage; 4] = [
        GameSubPage::LiveFpsMonitor,
        GameSubPage::GameplayAndStutters,
        GameSubPage::SessionHistory,
        GameSubPage::CompareSessions,
    ];

    pub const fn is_simple_primary(self) -> bool {
        matches!(
            self,
            GameSubPage::LiveFpsMonitor
                | GameSubPage::GameplayAndStutters
                | GameSubPage::SessionHistory
                | GameSubPage::CompareSessions
        )
    }

    pub fn from_arg(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "1" | "game" | "games" | "selection" => Some(Self::GameSelection),
            "2" | "fps" | "live" | "monitor" => Some(Self::LiveFpsMonitor),
            "3" | "stutter" | "stutters" | "gameplay" => Some(Self::GameplayAndStutters),
            "4" | "hw" | "hardware" | "correlation" => Some(Self::HardwareCorrelation),
            "5" | "crash" | "crashes" | "freeze" => Some(Self::CrashAndFreezeAnalysis),
            "6" | "report" | "reports" | "summary" => Some(Self::SessionSummaryAndReports),
            "7" | "history" | "saved" | "sessions" => Some(Self::SessionHistory),
            "8" | "compare" | "diff" => Some(Self::CompareSessions),
            _ => None,
        }
    }

    pub const fn label_logical(self, lang: Language, simple_view: bool) -> &'static str {
        self.label_logical_for_mode(lang, simple_view, false)
    }

    pub const fn label_logical_for_mode(
        self,
        lang: Language,
        simple_view: bool,
        is_saved_archive: bool,
    ) -> &'static str {
        if matches!(self, Self::LiveFpsMonitor) && is_saved_archive {
            return match (lang, simple_view) {
                (Language::English, true) => "Recorded FPS",
                (Language::Arabic, true) => "المسجلة",
                (Language::English, false) => "2. Recorded FPS History",
                (Language::Arabic, false) => "٢. سجل الإطارات المسجلة",
            };
        }
        match (self, lang, simple_view) {
            (Self::GameSelection, Language::English, true) => "Game",
            (Self::GameSelection, Language::Arabic, true) => "اللعبة",
            (Self::GameSelection, Language::English, false) => "1. Game Selection",
            (Self::GameSelection, Language::Arabic, false) => "١. اختيار اللعبة",

            (Self::LiveFpsMonitor, Language::English, true) => "FPS",
            (Self::LiveFpsMonitor, Language::Arabic, true) => "الفريمات",
            (Self::LiveFpsMonitor, Language::English, false) => "2. Live FPS Monitor",
            (Self::LiveFpsMonitor, Language::Arabic, false) => "٢. مراقبة الفريمات",

            (Self::GameplayAndStutters, Language::English, true) => "Stutters",
            (Self::GameplayAndStutters, Language::Arabic, true) => "التقطيع",
            (Self::GameplayAndStutters, Language::English, false) => "3. Gameplay & Stutters",
            (Self::GameplayAndStutters, Language::Arabic, false) => "٣. اللعب والتقطيع",

            (Self::HardwareCorrelation, Language::English, true) => "Hardware",
            (Self::HardwareCorrelation, Language::Arabic, true) => "العتاد",
            (Self::HardwareCorrelation, Language::English, false) => "4. Hardware Correlation",
            (Self::HardwareCorrelation, Language::Arabic, false) => "٤. ارتباط العتاد",

            (Self::CrashAndFreezeAnalysis, Language::English, true) => "Crashes",
            (Self::CrashAndFreezeAnalysis, Language::Arabic, true) => "الأعطال",
            (Self::CrashAndFreezeAnalysis, Language::English, false) => {
                "5. Crash & Freeze Analysis"
            }
            (Self::CrashAndFreezeAnalysis, Language::Arabic, false) => "٥. تحليل الأعطال والتجمد",

            (Self::SessionSummaryAndReports, Language::English, true) => "Reports",
            (Self::SessionSummaryAndReports, Language::Arabic, true) => "التقارير",
            (Self::SessionSummaryAndReports, Language::English, false) => {
                "6. Session Summary & Reports"
            }
            (Self::SessionSummaryAndReports, Language::Arabic, false) => "٦. ملخص الجلسة والتقارير",

            (Self::SessionHistory, Language::English, true) => "Game History",
            (Self::SessionHistory, Language::Arabic, true) => "سجل الألعاب",
            (Self::SessionHistory, Language::English, false) => "7. Saved Game Sessions",
            (Self::SessionHistory, Language::Arabic, false) => "٧. جلسات الألعاب المحفوظة",

            (Self::CompareSessions, Language::English, true) => "Compare",
            (Self::CompareSessions, Language::Arabic, true) => "المقارنة",
            (Self::CompareSessions, Language::English, false) => "8. Compare Sessions",
            (Self::CompareSessions, Language::Arabic, false) => "٨. مقارنة الجلسات",
        }
    }

    pub const fn tooltip_logical(self, lang: Language) -> &'static str {
        self.tooltip_logical_for_mode(lang, false)
    }

    pub const fn tooltip_logical_for_mode(
        self,
        lang: Language,
        is_saved_archive: bool,
    ) -> &'static str {
        if matches!(self, Self::LiveFpsMonitor) && is_saved_archive {
            return match lang {
                Language::English => {
                    "Inspect recorded FPS & frame-time history for the opened saved session (Alt+2)"
                }
                Language::Arabic => {
                    "استعراض سجل الفريمات وأزمنة الإطار للجلسة المحفوظة المفتوحة (Alt+2)"
                }
            };
        }
        match (self, lang) {
            (Self::GameSelection, Language::English) => {
                "Select a running game to track and review essential hardware health (Alt+1)"
            }
            (Self::GameSelection, Language::Arabic) => {
                "اختر لعبة قيد التشغيل لتتبعها ومراجعة مؤشرات العتاد الأساسية (Alt+1)"
            }
            (Self::LiveFpsMonitor, Language::English) => {
                "Control PresentMon live FPS capture and view FPS & frame-time graphs (Alt+2)"
            }
            (Self::LiveFpsMonitor, Language::Arabic) => {
                "التحكم بالتقاط الفريمات الحي وعرض رسوم FPS وزمن الإطار (Alt+2)"
            }
            (Self::GameplayAndStutters, Language::English) => {
                "Compare focused gameplay vs Alt+Tab transitions and inspect stutter episodes (Alt+3)"
            }
            (Self::GameplayAndStutters, Language::Arabic) => {
                "مقارنة اللعب الفعلي مع فترات تبديل النوافذ وفحص نوبات التقطيع (Alt+3)"
            }
            (Self::HardwareCorrelation, Language::English) => {
                "Inspect synchronized CPU, GPU, RAM/VRAM, and disk charts alongside stutters (Alt+4)"
            }
            (Self::HardwareCorrelation, Language::Arabic) => {
                "فحص مخططات المعالج وكارت الشاشة والذاكرة والقرص المتزامنة مع التقطيع (Alt+4)"
            }
            (Self::CrashAndFreezeAnalysis, Language::English) => {
                "Review crash classification, Windows WER evidence, and incident snapshots (Alt+5)"
            }
            (Self::CrashAndFreezeAnalysis, Language::Arabic) => {
                "مراجعة تصنيف الأعطال وأدلة Windows ولقطات ما قبل الحادث وأثناءه وبعده (Alt+5)"
            }
            (Self::SessionSummaryAndReports, Language::English) => {
                "View overall session summary and export clean JSON/HTML diagnostic reports (Alt+6)"
            }
            (Self::SessionSummaryAndReports, Language::Arabic) => {
                "عرض ملخص الجلسة الشامل وتصدير تقارير JSON و HTML المنظمة (Alt+6)"
            }
            (Self::SessionHistory, Language::English) => {
                "Browse locally saved game performance sessions, pin important runs, or open read-only history (Alt+7)"
            }
            (Self::SessionHistory, Language::Arabic) => {
                "استعراض جلسات أداء الألعاب المحفوظة محلياً وتثبيتها أو فتحها للقراءة فقط (Alt+7)"
            }
            (Self::CompareSessions, Language::English) => {
                "Compare two saved game sessions side-by-side with strict scope and sensor checks (Alt+8)"
            }
            (Self::CompareSessions, Language::Arabic) => {
                "مقارنة جلستي لعب محفوظتين جنباً إلى جنب مع التحقق من النطاق والحساسات (Alt+8)"
            }
        }
    }

    pub const fn next(self) -> Self {
        match self {
            Self::GameSelection => Self::LiveFpsMonitor,
            Self::LiveFpsMonitor => Self::GameplayAndStutters,
            Self::GameplayAndStutters => Self::HardwareCorrelation,
            Self::HardwareCorrelation => Self::CrashAndFreezeAnalysis,
            Self::CrashAndFreezeAnalysis => Self::SessionSummaryAndReports,
            Self::SessionSummaryAndReports => Self::SessionHistory,
            Self::SessionHistory => Self::CompareSessions,
            Self::CompareSessions => Self::CompareSessions,
        }
    }

    pub const fn prev(self) -> Self {
        match self {
            Self::GameSelection => Self::GameSelection,
            Self::LiveFpsMonitor => Self::GameSelection,
            Self::GameplayAndStutters => Self::LiveFpsMonitor,
            Self::HardwareCorrelation => Self::GameplayAndStutters,
            Self::CrashAndFreezeAnalysis => Self::HardwareCorrelation,
            Self::SessionSummaryAndReports => Self::CrashAndFreezeAnalysis,
            Self::SessionHistory => Self::SessionSummaryAndReports,
            Self::CompareSessions => Self::SessionHistory,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StutterCacheKey {
    pub pid: u32,
    pub start_time_secs: u64,
    pub scope: AnalysisScope,
    pub episode_count: usize,
    pub frame_count: usize,
    pub telemetry_count: usize,
    pub last_telemetry_ms: Option<i64>,
    pub anchor_ms: Option<i64>,
    pub events_count: usize,
}

#[derive(Debug, Clone)]
pub struct CachedStutterCorrelation {
    pub key: StutterCacheKey,
    pub episodes: Vec<CorrelatedStutterEpisode>,
    pub summary: SessionStutterDiagnosisSummary,
}

#[derive(Debug, Clone)]
pub struct CachedSavedStutterView {
    pub session_id: String,
    pub scope: AnalysisScope,
    pub episodes: Vec<CorrelatedStutterEpisode>,
    pub summary: SessionStutterDiagnosisSummary,
}

pub struct GameDetectiveState {
    pub active_subpage: GameSubPage,
    pub last_capture_action_ms: i64,
    pub selected_candidate: Option<TrackedGameIdentity>,
    pub active_session: Option<GameSession>,
    pub time_window: GameTimeWindow,
    pub process_filter: String,
    pub show_all_processes: bool,
    pub csv_path_input: String,
    pub frame_capture: FrameCaptureStatus,
    pub selected_spike_idx: Option<usize>,
    pub manual_snapshot_ts_ms: Option<i64>,
    pub last_diagnosis: Option<GameCrashDiagnosis>,
    pub auto_select_empty: bool,
    pub csv_alignment: CsvTimestampAlignment,
    pub csv_mtime_unix_ms: Option<i64>,
    pub last_applied_thresholds: Option<FrameSpikeThresholds>,
    // V6.3 Live PresentMon Console Streaming state
    pub live_capture_state: LiveCaptureState,
    pub live_capture_detail: String,
    pub etw_permission_state: EtwMonitoringPermissionState,
    pub live_capture_is_elevated: bool,
    pub live_capture_notice: Option<(String, String)>,
    pub request_setup_monitoring: bool,
    pub worker_verified_for_instant: bool,
    pub setup_monitoring_busy: bool,
    pub validated_provider: Option<PresentMonProviderInfo>,
    pub last_validated_path: String,
    pub provider_probe_done: bool,
    pub live_capture_handle: Option<LivePresentMonCaptureHandle>,
    pub live_frames: VecDeque<FrameSample>,
    pub live_has_dropped_column: bool,
    pub live_distinct_swap_chains: usize,
    pub live_secondary_swapchain_filtered: usize,
    pub live_capture_started_unix_ms: Option<i64>,
    pub last_live_summary_recompute_ms: i64,
    pub live_dirty_frames: bool,
    pub live_header_seen: bool,
    pub export_report_requested: bool,
    pub open_optimizer_benchmark_requested: bool,
    pub export_status_banner: Option<(String, bool)>,
    // V6.4 Smart Gameplay Analysis & Streaming Full-Session Aggregator state
    pub analysis_scope: AnalysisScope,
    pub gameplay_segment: Option<GameplaySegmentWindow>,
    pub full_aggregator: StreamingFrameAggregator,
    pub gameplay_aggregator: StreamingFrameAggregator,
    pub focused_aggregator: StreamingFrameAggregator,
    pub gameplay_summary_cache: Option<FrameStatsSummary>,
    pub focused_summary_cache: Option<FrameStatsSummary>,
    pub focus_timeline: FocusTimeline,
    pub selected_episode_idx: Option<usize>,
    pub selected_episode_id: Option<usize>,
    pub stutter_table_expanded: bool,
    pub stutter_show_all: bool,
    pub stutter_inspector_collapsed: bool,
    pub episode_sort: EpisodeSortField,
    pub episode_filter: EpisodeFilterMode,
    pub demo_foreground_focused: Option<bool>,
    // V6.10 Persistent Game Session History, Read-Only Archive Viewer & Compare State
    pub active_persist_session_id: Option<String>,
    pub active_persist_seq: u32,
    pub last_session_checkpoint_ms: i64,
    pub needs_finalize_current: bool,
    pub session_telemetry_buffer: Vec<TelemetryFrame>,
    pub pending_finalize_queue: VecDeque<SavedGameSessionRecord>,
    pub viewed_saved_session: Option<Arc<SavedGameSessionRecord>>,
    pub saved_viewer_scope: AnalysisScope,
    pub saved_viewer_time_window: GameTimeWindow,
    pub saved_viewer_episode_idx: Option<usize>,
    pub saved_viewer_episode_id: Option<usize>,
    pub saved_viewer_spike_idx: Option<usize>,
    pub saved_viewer_show_all: bool,
    pub saved_viewer_expanded: bool,
    pub saved_viewer_inspector_collapsed: bool,
    pub saved_viewer_filter: EpisodeFilterMode,
    pub saved_viewer_sort: EpisodeSortField,
    pub history_search_query: String,
    pub history_filter_pinned_only: bool,
    pub history_selected_id: Option<String>,
    pub history_confirm_delete_id: Option<String>,
    pub history_action_banner: Option<(String, bool)>,
    pub compare_session_a_id: Option<String>,
    pub compare_session_b_id: Option<String>,
    pub compare_loaded_a: Option<Arc<SavedGameSessionRecord>>,
    pub compare_loaded_b: Option<Arc<SavedGameSessionRecord>>,
    pub compare_scope_a: ComparisonScopeMode,
    pub compare_scope_b: ComparisonScopeMode,
    pub compare_result_cache: Option<super::screens_game_history::CachedSessionComparison>,
    pub session_async_loader: super::screens_game_history::SavedSessionAsyncLoader,
    pub export_saved_session_request: Option<SavedGameSessionRecord>,
    // V6.11 Smart Automatic Game Monitoring & Rolling Pre/Post-Event Telemetry
    pub rolling_windows: RollingEventWindowTracker,
    pub smart_auto: SmartAutoMonitorState,
    // V6.14 Memoized Stutter Evidence Cache (prevents per-frame 60Hz recomputation)
    pub live_stutter_cache: Option<CachedStutterCorrelation>,
    pub saved_stutter_cache: Option<CachedSavedStutterView>,
    // V6.14 Redesign: Full-session PDH disk latency buffer, Spike Explorer state, calibration & feedback queue
    pub session_disk_latency_buffer: Vec<DiskLatencySample>,
    pub pending_feedback_writes: Vec<(String, String, Option<StutterFeedbackVote>, i64)>,
    pub live_spike_sort: SpikeSortField,
    pub live_spike_filter: SpikeFilterMode,
    pub live_spike_table_expanded: bool,
    pub live_spike_inspector_collapsed: bool,
    pub saved_spike_sort: SpikeSortField,
    pub saved_spike_filter: SpikeFilterMode,
    pub saved_spike_table_expanded: bool,
    pub saved_spike_inspector_collapsed: bool,
    pub calibration_done_for_run: bool,
    pub focused_staging_frames: VecDeque<FrameSample>,
    pub focused_staging_has_dropped: bool,
    pub live_dropped_batches: u64,
    pub live_dropped_frames: u64,
    pub last_recorded_episode_id: usize,
}

impl Default for GameDetectiveState {
    fn default() -> Self {
        Self {
            active_subpage: GameSubPage::LiveFpsMonitor,
            last_capture_action_ms: 0,
            selected_candidate: None,
            active_session: None,
            time_window: GameTimeWindow::EntireSession,
            process_filter: String::new(),
            show_all_processes: false,
            csv_path_input: PresentMonFrameCapture::default_import_path()
                .to_string_lossy()
                .into_owned(),
            frame_capture: FrameCaptureStatus::Unavailable(
                FrameCaptureUnavailableReason::CaptureNotEnabled,
            ),
            selected_spike_idx: None,
            manual_snapshot_ts_ms: None,
            last_diagnosis: None,
            auto_select_empty: false,
            csv_alignment: CsvTimestampAlignment::AutoFileMtime,
            csv_mtime_unix_ms: None,
            last_applied_thresholds: None,
            live_capture_state: LiveCaptureState::Disabled,
            live_capture_detail: String::new(),
            etw_permission_state: EtwMonitoringPermissionState::NotConfigured,
            live_capture_is_elevated: false,
            live_capture_notice: None,
            request_setup_monitoring: false,
            worker_verified_for_instant: true,
            setup_monitoring_busy: false,
            validated_provider: None,
            last_validated_path: String::new(),
            provider_probe_done: false,
            live_capture_handle: None,
            live_frames: VecDeque::new(),
            live_has_dropped_column: false,
            live_distinct_swap_chains: 0,
            live_secondary_swapchain_filtered: 0,
            live_capture_started_unix_ms: None,
            last_live_summary_recompute_ms: 0,
            live_dirty_frames: false,
            live_header_seen: false,
            export_report_requested: false,
            open_optimizer_benchmark_requested: false,
            export_status_banner: None,
            analysis_scope: AnalysisScope::FocusedGameplay,
            gameplay_segment: None,
            full_aggregator: StreamingFrameAggregator::new(),
            gameplay_aggregator: StreamingFrameAggregator::new(),
            focused_aggregator: StreamingFrameAggregator::new(),
            gameplay_summary_cache: None,
            focused_summary_cache: None,
            focus_timeline: FocusTimeline::default(),
            selected_episode_idx: None,
            selected_episode_id: None,
            stutter_table_expanded: false,
            stutter_show_all: false,
            stutter_inspector_collapsed: false,
            episode_sort: EpisodeSortField::OldestFirst,
            episode_filter: EpisodeFilterMode::All,
            demo_foreground_focused: None,
            active_persist_session_id: None,
            active_persist_seq: 0,
            last_session_checkpoint_ms: 0,
            needs_finalize_current: false,
            session_telemetry_buffer: Vec::new(),
            pending_finalize_queue: VecDeque::new(),
            viewed_saved_session: None,
            saved_viewer_scope: AnalysisScope::FocusedGameplay,
            saved_viewer_time_window: GameTimeWindow::EntireSession,
            saved_viewer_episode_idx: None,
            saved_viewer_episode_id: None,
            saved_viewer_spike_idx: None,
            saved_viewer_show_all: false,
            saved_viewer_expanded: false,
            saved_viewer_inspector_collapsed: false,
            saved_viewer_filter: EpisodeFilterMode::All,
            saved_viewer_sort: EpisodeSortField::OldestFirst,
            history_search_query: String::new(),
            history_filter_pinned_only: false,
            history_selected_id: None,
            history_confirm_delete_id: None,
            history_action_banner: None,
            compare_session_a_id: None,
            compare_session_b_id: None,
            compare_loaded_a: None,
            compare_loaded_b: None,
            compare_scope_a: ComparisonScopeMode::AutoMatchBest,
            compare_scope_b: ComparisonScopeMode::AutoMatchBest,
            compare_result_cache: None,
            session_async_loader: super::screens_game_history::SavedSessionAsyncLoader::default(),
            export_saved_session_request: None,
            rolling_windows: RollingEventWindowTracker::default(),
            smart_auto: SmartAutoMonitorState::default(),
            live_stutter_cache: None,
            saved_stutter_cache: None,
            session_disk_latency_buffer: Vec::new(),
            pending_feedback_writes: Vec::new(),
            live_spike_sort: SpikeSortField::TimestampAsc,
            live_spike_filter: SpikeFilterMode::All,
            live_spike_table_expanded: false,
            live_spike_inspector_collapsed: false,
            saved_spike_sort: SpikeSortField::TimestampAsc,
            saved_spike_filter: SpikeFilterMode::All,
            saved_spike_table_expanded: false,
            saved_spike_inspector_collapsed: false,
            calibration_done_for_run: false,
            focused_staging_frames: VecDeque::with_capacity(256),
            focused_staging_has_dropped: false,
            live_dropped_batches: 0,
            live_dropped_frames: 0,
            last_recorded_episode_id: 0,
        }
    }
}

fn smart_auto_reason_from_capture_state(
    state: &GameDetectiveState,
    game_name: &str,
    pid: u32,
) -> Option<(String, String)> {
    match state.live_capture_state {
        LiveCaptureState::AccessDenied => {
            if state.etw_permission_state.is_instant_fallback_available() {
                Some((
                    format!(
                        "Monitoring permission is configured (pending next sign-in) for {game_name} (PID {pid}) — click \"{INSTANT_FPS_BUTTON_EN}\" to capture FPS right now without restarting."
                    ),
                    format!(
                        "صلاحية المراقبة مفعّلة (بانتظار تسجيل الدخول القادم) للعبة {game_name} (PID {pid}) — اضغط «{INSTANT_FPS_BUTTON_AR}» لقياس الفريمات فوراً بدون إعادة تشغيل."
                    ),
                ))
            } else {
                Some((
                    format!(
                        "Live FPS permission required for {game_name} (PID {pid}): click \"{INSTANT_FPS_BUTTON_EN}\" for immediate recording, or run One-Time Permission Setup."
                    ),
                    format!(
                        "يلزم إعداد صلاحية قياس الإطارات للعبة {game_name} (PID {pid}): اضغط «{INSTANT_FPS_BUTTON_AR}» للقياس فوراً، أو أكمل إعداد الصلاحية لمرة واحدة."
                    ),
                ))
            }
        }
        LiveCaptureState::ProviderMissing => Some((
            format!(
                "PresentMon executable missing for {game_name} — configure PresentMon path in Settings or Live FPS Monitor"
            ),
            format!(
                "ملف PresentMon التنفيذي مفقود للعبة {game_name} — حدد المسار من الإعدادات أو مراقبة الفريمات"
            ),
        )),
        LiveCaptureState::Unsupported => Some((
            format!(
                "Configured PresentMon binary is unsupported: {}",
                state.live_capture_detail
            ),
            format!(
                "نسخة PresentMon المحددة غير مدعومة: {}",
                state.live_capture_detail
            ),
        )),
        LiveCaptureState::Error => Some((
            format!(
                "PresentMon capture failed for {game_name}: {}",
                state.live_capture_detail
            ),
            format!(
                "فشل بدء التقاط PresentMon للعبة {game_name}: {}",
                state.live_capture_detail
            ),
        )),
        LiveCaptureState::Starting => Some((
            format!("Starting PresentMon capture for {game_name} (PID {pid})..."),
            format!("جاري تشغيل التقاط PresentMon للعبة {game_name} (PID {pid})..."),
        )),
        LiveCaptureState::Stopped => Some((
            format!(
                "Capture stopped for {game_name} — {}",
                state.live_capture_detail
            ),
            format!(
                "توقف الالتقاط للعبة {game_name} — {}",
                state.live_capture_detail
            ),
        )),
        LiveCaptureState::Disabled
        | LiveCaptureState::Ready
        | LiveCaptureState::Capturing
        | LiveCaptureState::Stopping => None,
    }
}

impl GameDetectiveState {
    pub fn record_disk_latency_sample(&mut self, sample: DiskLatencySample) {
        let Some(ref sess) = self.active_session else {
            return;
        };
        if sample.timestamp_unix_ms < sess.session_start_unix_ms - DEFAULT_PRE_EVENT_WINDOW_MS {
            return;
        }
        if let Some(end_ms) = sess.ended_at_unix_ms {
            if sample.timestamp_unix_ms > end_ms + DEFAULT_POST_EVENT_WINDOW_MS {
                return;
            }
        }
        if self
            .session_disk_latency_buffer
            .last()
            .is_some_and(|last| last.timestamp_unix_ms == sample.timestamp_unix_ms)
        {
            return;
        }
        self.session_disk_latency_buffer.push(sample);
        if self.session_disk_latency_buffer.len() > 2_400 {
            let drain = self.session_disk_latency_buffer.len() - 1_800;
            self.session_disk_latency_buffer.drain(..drain);
        }
    }

    /// Merges `rolling_windows` + `session_telemetry_buffer` + `history` filtered to the
    /// tracked session window so >12m captures, capture-stop transitions, and post-exit idle
    /// never lose aligned hardware telemetry.
    pub fn build_effective_telemetry_view(
        &self,
        history: &[TelemetryFrame],
    ) -> Vec<TelemetryFrame> {
        let with_session = self
            .rolling_windows
            .merged_telemetry(&self.session_telemetry_buffer);
        let mut combined = self.rolling_windows.merged_telemetry(history);
        let mut seen_ts: HashSet<i64> = combined.iter().map(|f| f.timestamp_unix_ms).collect();
        for f in with_session {
            if seen_ts.insert(f.timestamp_unix_ms) {
                combined.push(f);
            }
        }
        if let Some(ref sess) = self.active_session {
            let min_ts = sess.session_start_unix_ms - DEFAULT_PRE_EVENT_WINDOW_MS.max(30_000);
            let max_ts = sess
                .ended_at_unix_ms
                .map(|e| e + DEFAULT_POST_EVENT_WINDOW_MS.max(30_000));
            combined.retain(|f| {
                f.timestamp_unix_ms >= min_ts && max_ts.is_none_or(|mx| f.timestamp_unix_ms <= mx)
            });
        }
        combined.sort_by_key(|f| f.timestamp_unix_ms);
        combined
    }

    pub fn flush_pending_feedback(&mut self, store: &mut GameSessionStore) {
        if self.pending_feedback_writes.is_empty() {
            return;
        }
        for (session_id, event_key, vote_opt, now_ms) in self.pending_feedback_writes.drain(..) {
            if let Some(vote) = vote_opt {
                let _ = store.set_user_feedback(&session_id, &event_key, vote, now_ms);
            } else {
                let _ = store.clear_user_feedback_entry(&session_id, &event_key);
            }
        }
    }

    /// Polls read-only Win32 foreground focus for the active tracked session (respecting PID reuse
    /// and demo overrides) and records timestamped transitions in `focus_timeline`.
    pub fn poll_focus_state(&mut self, settings: Option<&AppSettings>, now_ms: i64) {
        if let Some(s) = settings {
            self.focus_timeline
                .set_cooldown_s(s.sanitized_focus_transition_cooldown_s());
        }
        let Some(ref session) = self.active_session else {
            return;
        };
        if !session.is_active || session.ended_at_unix_ms.is_some() {
            self.focus_timeline.current_state = GameFocusState::Unknown;
            return;
        }
        let fg_pid = match self.demo_foreground_focused {
            Some(true) => Some(session.identity.pid),
            Some(false) => Some(0),
            None => query_foreground_process_id(),
        };
        let anchor = self.live_capture_started_unix_ms;
        self.focus_timeline
            .observe_foreground_pid(&session.identity, true, fg_pid, now_ms, anchor);
    }

    /// Observes a telemetry frame; returns `true` on the poll transition where a tracked active
    /// game exits without explicit user stop (so callers can trigger post-exit event correlation).
    pub fn on_new_frame(&mut self, frame: &TelemetryFrame) -> bool {
        self.record_telemetry_frame(frame);
        let mut stop_and_return: Option<bool> = None;
        let mut tracked_alive = false;
        if let Some(session) = self.active_session.as_mut() {
            let was_active = session.is_active;
            session.observe_processes(&frame.top_processes, frame.timestamp_unix_ms);
            tracked_alive = session.is_active
                && frame.top_processes.iter().any(|p| {
                    p.pid == session.identity.pid
                        && p.start_time_secs == session.identity.start_time_secs
                });
            if was_active && !session.is_active {
                stop_and_return = Some(session.observed_process_exit);
            }
        }
        if let Some(exited) = stop_and_return {
            self.stop_live_capture_with_reason(
                LiveCaptureState::Stopped,
                "Stopped automatically on tracked game process exit / PID reuse guard",
            );
            if let Some(ref sess) = self.active_session {
                self.smart_auto
                    .touch_run_seen(&sess.identity, frame.timestamp_unix_ms);
            }
            self.needs_finalize_current = true;
            return exited;
        }
        if let Some(ref session) = self.active_session {
            if session.is_active && session.ended_at_unix_ms.is_none() {
                self.smart_auto
                    .touch_run_seen(&session.identity, frame.timestamp_unix_ms);
                let fg_pid = match self.demo_foreground_focused {
                    Some(true) => Some(session.identity.pid),
                    Some(false) => Some(0),
                    None => query_foreground_process_id(),
                };
                self.focus_timeline.observe_foreground_pid(
                    &session.identity,
                    tracked_alive,
                    fg_pid,
                    frame.timestamp_unix_ms,
                    self.live_capture_started_unix_ms,
                );
            }
        }
        false
    }

    /// Buffers a hardware telemetry snapshot belonging to the currently tracked game session
    /// (and keeps the bounded rolling pre-event window current even while waiting for a launch)
    /// so persisted sessions preserve Before/During/After telemetry even after restart.
    pub fn record_telemetry_frame(&mut self, frame: &TelemetryFrame) {
        self.rolling_windows.observe_telemetry_frame(frame);
        let Some(ref sess) = self.active_session else {
            return;
        };
        if frame.timestamp_unix_ms < sess.session_start_unix_ms - DEFAULT_PRE_EVENT_WINDOW_MS {
            return;
        }
        if let Some(end_ms) = sess.ended_at_unix_ms {
            let pending_post_win = self
                .rolling_windows
                .has_pending_post_event_window(frame.timestamp_unix_ms);
            if frame.timestamp_unix_ms > end_ms + DEFAULT_POST_EVENT_WINDOW_MS && !pending_post_win
            {
                return;
            }
            self.needs_finalize_current = true;
        } else if self
            .rolling_windows
            .has_pending_post_event_window(frame.timestamp_unix_ms)
        {
            self.needs_finalize_current = true;
        }
        if self
            .session_telemetry_buffer
            .last()
            .is_some_and(|last| last.timestamp_unix_ms == frame.timestamp_unix_ms)
        {
            return;
        }
        self.session_telemetry_buffer
            .push(compact_session_telemetry_frame(frame, Some(&sess.identity)));
        // Bound long sessions conservatively while retaining dense recent history; final export
        // applies episode/incident-preserving downsampling via `downsample_telemetry_frames`.
        if self.session_telemetry_buffer.len() > 2_400 {
            let mut priority: Vec<i64> = self
                .last_diagnosis
                .as_ref()
                .and_then(|d| d.incident_timestamp_ms)
                .into_iter()
                .collect();
            priority.extend(self.rolling_windows.priority_timestamps_ms());
            if let Some(anchor_ms) = self.live_capture_started_unix_ms {
                if let FrameCaptureStatus::Available { summary, .. } = &self.frame_capture {
                    let eff = self
                        .focused_summary_cache
                        .as_ref()
                        .filter(|s| s.frame_count > 0)
                        .unwrap_or(summary);
                    for ep in &eff.stutter_episodes {
                        let mid_s = (ep.start_time_s + ep.end_time_s) * 0.5;
                        priority.push(crate::diagnostics::game_perf::anchor_plus_seconds_ms(
                            anchor_ms, mid_s,
                        ));
                    }
                }
            }
            self.session_telemetry_buffer =
                downsample_telemetry_frames(&self.session_telemetry_buffer, &priority, 1_200);
        }
    }

    pub fn ensure_persist_session_id(&mut self, session: &GameSession) -> String {
        self.ensure_persist_session_id_unique(session, None)
    }

    /// Generates a persistent session ID while guaranteeing no collision against previously stored
    /// sessions (for example across app restarts while the same game PID kept running).
    pub fn ensure_persist_session_id_unique(
        &mut self,
        session: &GameSession,
        store: Option<&GameSessionStore>,
    ) -> String {
        if let Some(ref existing) = self.active_persist_session_id {
            return existing.clone();
        }
        loop {
            self.active_persist_seq = self.active_persist_seq.saturating_add(1);
            let id = make_session_id(
                &session.identity,
                session.session_start_unix_ms,
                self.active_persist_seq,
            );
            let exists_in_store =
                store.is_some_and(|st| st.list_summaries().iter().any(|s| s.session_id == id));
            if !exists_in_store {
                self.active_persist_session_id = Some(id.clone());
                return id;
            }
        }
    }

    pub fn open_saved_session_record(&mut self, record: impl Into<Arc<SavedGameSessionRecord>>) {
        let record: Arc<SavedGameSessionRecord> = record.into();
        let preferred_scope = match record.summary.primary_scope {
            AnalysisScope::FocusedGameplay
                if record
                    .focused_summary
                    .as_ref()
                    .is_some_and(|s| s.frame_count > 0) =>
            {
                AnalysisScope::FocusedGameplay
            }
            AnalysisScope::GameplayOnly
                if record
                    .gameplay_summary
                    .as_ref()
                    .is_some_and(|s| s.frame_count > 0) =>
            {
                AnalysisScope::GameplayOnly
            }
            _ if record
                .focused_summary
                .as_ref()
                .is_some_and(|s| s.frame_count > 0) =>
            {
                AnalysisScope::FocusedGameplay
            }
            _ => AnalysisScope::FullSession,
        };
        self.history_selected_id = Some(record.summary.session_id.clone());
        self.session_async_loader.insert_cached(Arc::clone(&record));
        self.viewed_saved_session = Some(record);
        self.saved_viewer_scope = preferred_scope;
        self.saved_viewer_time_window = GameTimeWindow::EntireSession;
        self.saved_viewer_episode_idx = None;
        self.saved_viewer_episode_id = None;
        self.saved_viewer_spike_idx = None;
        self.saved_viewer_show_all = false;
        self.saved_viewer_expanded = false;
        if self.active_subpage == GameSubPage::SessionHistory
            || self.active_subpage == GameSubPage::CompareSessions
            || self.active_subpage == GameSubPage::GameSelection
        {
            self.active_subpage = GameSubPage::LiveFpsMonitor;
        }
    }

    pub fn close_saved_session(&mut self) {
        self.viewed_saved_session = None;
    }

    pub fn queue_outgoing_session(
        &mut self,
        now_ms: i64,
        history_fallback: &[TelemetryFrame],
        events: &[WindowsSystemEvent],
        event_meta: Option<&WindowsEventQueryMetadata>,
    ) {
        let is_auto = self.smart_auto.active_run_is_auto;
        if let Some(mut record) = self.build_persist_record_with_mode(
            SavedSessionStatus::Completed,
            now_ms,
            history_fallback,
            events,
            event_meta,
            false,
            None,
            is_auto,
            false,
        ) {
            if record.session.ended_at_unix_ms.is_none() {
                record.session.ended_at_unix_ms = Some(now_ms);
            }
            record.session.is_active = false;
            self.pending_finalize_queue.push_back(record);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_persist_record(
        &mut self,
        status: SavedSessionStatus,
        now_ms: i64,
        history_fallback: &[TelemetryFrame],
        events: &[WindowsSystemEvent],
        event_meta: Option<&WindowsEventQueryMetadata>,
        pinned: bool,
        pinned_at_unix_ms: Option<i64>,
    ) -> Option<SavedGameSessionRecord> {
        let is_auto = self.smart_auto.active_run_is_auto;
        self.build_persist_record_with_mode(
            status,
            now_ms,
            history_fallback,
            events,
            event_meta,
            pinned,
            pinned_at_unix_ms,
            is_auto,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_persist_record_with_mode(
        &mut self,
        status: SavedSessionStatus,
        now_ms: i64,
        history_fallback: &[TelemetryFrame],
        events: &[WindowsSystemEvent],
        event_meta: Option<&WindowsEventQueryMetadata>,
        pinned: bool,
        pinned_at_unix_ms: Option<i64>,
        is_smart_auto: bool,
        save_lightweight_normal: bool,
    ) -> Option<SavedGameSessionRecord> {
        let mut session = self.active_session.clone()?;
        if status == SavedSessionStatus::Completed {
            if session.ended_at_unix_ms.is_none() {
                session.ended_at_unix_ms = Some(now_ms);
            }
            session.is_active = false;
        }
        let session_id = self.ensure_persist_session_id(&session);
        let window_end_ms = session.ended_at_unix_ms.unwrap_or(now_ms).max(now_ms);

        // Combine buffered session telemetry + rolling pre/post-event pinned telemetry + ring history
        let mut combined_frames = self
            .rolling_windows
            .merged_telemetry(&self.session_telemetry_buffer);
        for f in history_fallback {
            let in_session_range = f.timestamp_unix_ms
                >= session.session_start_unix_ms - DEFAULT_PRE_EVENT_WINDOW_MS
                && f.timestamp_unix_ms <= window_end_ms + DEFAULT_POST_EVENT_WINDOW_MS;
            let in_pinned_event_window = self.rolling_windows.windows.iter().any(|w| {
                f.timestamp_unix_ms >= w.pre_start_ms && f.timestamp_unix_ms <= w.post_end_ms
            });
            if (in_session_range || in_pinned_event_window)
                && !combined_frames
                    .iter()
                    .any(|e| e.timestamp_unix_ms == f.timestamp_unix_ms)
            {
                combined_frames.push(f.clone());
            }
        }
        combined_frames.sort_by_key(|f| f.timestamp_unix_ms);

        let (
            data_origin,
            capture_source_label,
            full_summary,
            focused_summary,
            gameplay_summary,
            raw_samples,
            has_dropped_column,
            anchor_ms,
        ) = match &self.frame_capture {
            FrameCaptureStatus::Available {
                source_name,
                samples,
                summary,
                has_dropped_column,
            } => {
                let origin = if source_name.starts_with("Live PresentMon") {
                    SavedDataOrigin::LivePresentMon
                } else {
                    SavedDataOrigin::CsvImport
                };
                let anchor = self.resolved_csv_anchor_ms(Some(&session), summary.duration_s);
                (
                    origin,
                    source_name.clone(),
                    Some((**summary).clone()),
                    self.focused_summary_cache.clone(),
                    self.gameplay_summary_cache.clone(),
                    samples.as_slice(),
                    *has_dropped_column,
                    anchor,
                )
            }
            FrameCaptureStatus::Unavailable(_) => (
                SavedDataOrigin::HardwareTelemetryOnly,
                "Hardware Telemetry Only".to_owned(),
                None,
                None,
                None,
                &[][..],
                false,
                Some(session.session_start_unix_ms),
            ),
        };

        let mut diagnosis = if !events.is_empty() || self.last_diagnosis.is_none() {
            diagnose_game_session_with_meta(&session, &combined_frames, events, event_meta)
        } else if let Some(ref existing) = self.last_diagnosis {
            existing.clone()
        } else {
            diagnose_game_session_with_meta(&session, &combined_frames, events, event_meta)
        };

        let has_confirmed_crash_or_hang = diagnosis.has_confirmed_incident
            || matches!(
                diagnosis.category,
                GameCrashCategory::FullOsFreezeOrUnexpectedReboot
                    | GameCrashCategory::GpuDriverResetTdr
                    | GameCrashCategory::GameApplicationCrash
                    | GameCrashCategory::GameApplicationHang
            );
        if has_confirmed_crash_or_hang {
            let inc_ts = diagnosis.incident_timestamp_ms.unwrap_or(window_end_ms);
            self.rolling_windows.record_anomaly_event(
                inc_ts,
                inc_ts,
                AnomalyWindowKind::ConfirmedCrashOrHang,
                None,
                diagnosis.cause_en.clone(),
            );
            // Re-merge any freshly pinned rolling pre/post-crash telemetry frames
            let refreshed = self.rolling_windows.merged_telemetry(&combined_frames);
            combined_frames = refreshed;
            self.smart_auto.anomaly_detected_current = true;
        }

        let primary_sum = focused_summary
            .as_ref()
            .filter(|s| s.frame_count > 0)
            .or(full_summary.as_ref());

        let (mut correlated_episodes, mut correlated_spikes) = if let Some(primary) = primary_sum {
            (
                correlate_episodes_with_telemetry_and_events(
                    &primary.stutter_episodes,
                    &combined_frames,
                    events,
                    anchor_ms,
                    &session.identity,
                    false,
                ),
                correlate_spikes_with_telemetry(
                    &primary.spikes,
                    &combined_frames,
                    anchor_ms,
                    &session.identity,
                ),
            )
        } else {
            (Vec::new(), Vec::new())
        };
        attach_disk_latency_to_correlated(
            &mut correlated_episodes,
            &mut correlated_spikes,
            &self.session_disk_latency_buffer,
        );
        if let Some(primary) = primary_sum {
            let full_hw_agg = GameTelemetryAggregates::from_telemetry_frames(&combined_frames);
            diagnosis.stutter_diagnosis_report = Some(
                build_session_stutter_diagnosis_summary(
                    primary,
                    &correlated_episodes,
                    &full_hw_agg,
                    false,
                )
                .with_session_frames_culprits(
                    &correlated_episodes,
                    &combined_frames,
                    &session.identity,
                ),
            );
        }

        let has_frametime_anomaly = self.rolling_windows.has_anomaly()
            || self.smart_auto.anomaly_detected_current
            || !correlated_episodes.is_empty()
            || !correlated_spikes.is_empty()
            || focused_summary
                .as_ref()
                .is_some_and(|s| s.stutter_episode_count > 0 || s.stutter_spike_count > 0)
            || full_summary
                .as_ref()
                .is_some_and(|s| s.stutter_episode_count > 0 || s.stutter_spike_count > 0);
        if has_frametime_anomaly {
            self.smart_auto.anomaly_detected_current = true;
        }
        let has_anomaly_or_crash = has_confirmed_crash_or_hang || has_frametime_anomaly;

        let mut priority_ts = self.rolling_windows.priority_timestamps_ms();
        for ep in &correlated_episodes {
            if let Some(ts) = ep.estimated_unix_ms {
                priority_ts.push(ts);
            }
        }
        for sp in &correlated_spikes {
            if let Some(ts) = sp.estimated_unix_ms {
                priority_ts.push(ts);
            }
        }
        if let Some(inc) = diagnosis.incident_timestamp_ms {
            priority_ts.push(inc);
        }
        if let Some(snap) = self.manual_snapshot_ts_ms {
            priority_ts.push(snap);
        }

        let mut plot_samples = downsample_frame_samples(raw_samples, MAX_SAVED_PLOT_SAMPLES);
        if raw_samples.len() > MAX_SAVED_PLOT_SAMPLES
            && !self.rolling_windows.pinned_samples.is_empty()
        {
            plot_samples.extend(self.rolling_windows.pinned_samples.iter().cloned());
            plot_samples.sort_by(|a, b| a.time_s.total_cmp(&b.time_s));
            plot_samples.dedup_by(|a, b| (a.time_s - b.time_s).abs() < 1e-6);
        }
        let mut telemetry_frames: Vec<TelemetryFrame> =
            downsample_telemetry_frames(&combined_frames, &priority_ts, MAX_SAVED_TELEMETRY_FRAMES)
                .into_iter()
                .map(|f| compact_session_telemetry_frame(&f, Some(&session.identity)))
                .collect();
        diagnosis.timeline.sort_by_key(|t| t.timestamp_unix_ms);

        let mut methodology_notes = Vec::new();
        let mut capture_limitations = Vec::new();
        if self.live_dropped_frames > 0 || self.live_dropped_batches > 0 {
            capture_limitations.push(format!(
                "PresentMon event queue saturated: {} batch(es) / {} frame(s) dropped to preserve UI responsiveness.",
                self.live_dropped_batches, self.live_dropped_frames
            ));
        }
        if let Some(ref full) = full_summary {
            if !has_dropped_column {
                capture_limitations.push(
                    "PresentMon Dropped column absent; dropped frames not directly measured."
                        .to_owned(),
                );
            } else if full.verified_display_drop_count.unwrap_or(0) > 0 {
                capture_limitations.push(format!(
                    "{} dropped frames reported by PresentMon.",
                    full.verified_display_drop_count.unwrap_or(0)
                ));
            }
        } else {
            capture_limitations
                .push("Hardware telemetry recorded without PresentMon FPS frames.".to_owned());
        }
        if let Some(ref foc) = focused_summary {
            if foc.background_frames_excluded > 0 || foc.transition_frames_excluded > 0 {
                methodology_notes.push(format!(
                    "Focus exclusion removed {} background frames ({:.1}s) and {} transition frames ({:.1}s) from Focused Gameplay.",
                    foc.background_frames_excluded,
                    foc.excluded_background_time_s,
                    foc.transition_frames_excluded,
                    foc.excluded_transition_time_s
                ));
            }
            if foc.unknown_focus_frames_excluded > 0 {
                methodology_notes.push(format!(
                    "Excluded {} Unknown-focus frames ({:.1}s) conservatively from Focused Gameplay.",
                    foc.unknown_focus_frames_excluded, foc.excluded_unknown_time_s
                ));
            }
        }
        if !telemetry_frames.is_empty()
            && telemetry_frames
                .iter()
                .all(|f| f.cpu_temp_c.value.is_none())
        {
            capture_limitations
                .push("CPU temperature sensor unavailable during this session.".to_owned());
        }

        let computed_agg = compute_session_telemetry_aggregate(&telemetry_frames);
        let detail_level = if is_smart_auto && save_lightweight_normal && !has_anomaly_or_crash {
            SavedSessionDetailLevel::LightweightSummary
        } else {
            SavedSessionDetailLevel::FullDiagnostic
        };
        let trigger_kind = if !is_smart_auto {
            SessionTriggerKind::ManualUser
        } else if has_confirmed_crash_or_hang {
            SessionTriggerKind::SmartAutoCrashOrHang
        } else if has_frametime_anomaly {
            SessionTriggerKind::SmartAutoAnomaly
        } else {
            SessionTriggerKind::SmartAutoNormal
        };

        let mut preserved_event_windows = if detail_level == SavedSessionDetailLevel::FullDiagnostic
        {
            self.rolling_windows.windows.clone()
        } else {
            Vec::new()
        };

        let computed_culprits =
            crate::diagnostics::game_perf::aggregate_session_background_culprits(
                &correlated_episodes,
                &combined_frames,
                Some(&session.identity),
            );

        if detail_level == SavedSessionDetailLevel::LightweightSummary {
            plot_samples.clear();
            correlated_episodes.clear();
            correlated_spikes.clear();
            telemetry_frames.clear();
            preserved_event_windows.clear();
            methodology_notes.push(
                "Smart Auto Capture stored a lightweight normal session summary (no anomalies or crashes occurred)."
                    .to_owned(),
            );
        }

        let mut summary = build_summary_for_record_with_mode(
            session_id,
            &session,
            status,
            pinned,
            pinned_at_unix_ms,
            now_ms,
            capture_source_label,
            data_origin,
            full_summary.as_ref(),
            focused_summary.as_ref(),
            gameplay_summary.as_ref(),
            has_dropped_column,
            &telemetry_frames,
            Some(computed_agg),
            &diagnosis,
            capture_limitations,
            detail_level,
            trigger_kind,
        );
        summary.top_background_culprits = computed_culprits;

        Some(SavedGameSessionRecord {
            schema_version: GAME_SESSION_SCHEMA_VERSION,
            summary,
            session,
            focus_timeline: self.focus_timeline.clone(),
            gameplay_segment: self.gameplay_segment.clone(),
            capture_anchor_unix_ms: anchor_ms,
            full_summary,
            focused_summary,
            gameplay_summary,
            plot_samples,
            correlated_episodes,
            correlated_spikes,
            telemetry_frames,
            diagnosis,
            provider_info: self.validated_provider.clone(),
            methodology_notes,
            preserved_event_windows,
        })
    }

    pub fn is_tracked_game_focused(&self) -> Option<bool> {
        if let Some(ov) = self.demo_foreground_focused {
            return Some(ov);
        }
        let pid = self
            .active_session
            .as_ref()
            .filter(|s| s.is_active)
            .map(|s| s.identity.pid)?;
        query_foreground_process_id().map(|fg| fg == pid)
    }

    pub fn clear_capture_and_focus_state(&mut self, clear_frame_capture_status: bool) {
        self.stop_live_capture();
        self.live_frames.clear();
        self.full_aggregator.reset();
        self.gameplay_aggregator.reset();
        self.focused_aggregator.reset();
        self.focused_staging_frames.clear();
        self.focused_staging_has_dropped = false;
        self.live_dropped_batches = 0;
        self.live_dropped_frames = 0;
        self.last_recorded_episode_id = 0;
        let cooldown_s = self.focus_timeline.cooldown_s;
        self.focus_timeline.reset_for_identity(None, cooldown_s);
        self.gameplay_segment = None;
        self.gameplay_summary_cache = None;
        self.focused_summary_cache = None;
        self.live_has_dropped_column = false;
        self.live_distinct_swap_chains = 0;
        self.live_secondary_swapchain_filtered = 0;
        self.live_capture_started_unix_ms = None;
        self.last_live_summary_recompute_ms = 0;
        self.live_dirty_frames = false;
        self.live_header_seen = false;
        self.selected_spike_idx = None;
        self.selected_episode_idx = None;
        self.selected_episode_id = None;
        self.stutter_show_all = false;
        self.active_persist_session_id = None;
        self.last_session_checkpoint_ms = 0;
        self.needs_finalize_current = false;
        self.session_telemetry_buffer.clear();
        self.rolling_windows.rolling_samples.clear();
        self.rolling_windows.windows.clear();
        self.rolling_windows.pinned_telemetry.clear();
        self.rolling_windows.pinned_samples.clear();
        self.session_disk_latency_buffer.clear();
        self.calibration_done_for_run = false;
        if clear_frame_capture_status {
            self.frame_capture =
                FrameCaptureStatus::Unavailable(FrameCaptureUnavailableReason::CaptureNotEnabled);
        }
    }

    pub fn sync_provider_state(&mut self, settings: &AppSettings) {
        if self.live_capture_handle.is_some() || self.live_capture_state.is_active_pipeline() {
            return;
        }
        let provider_live_allowed = settings.allows_scoped_live_capture_for_game(
            self.smart_auto.active_run_is_auto || settings.allows_smart_auto_capture(),
        );

        if self.last_validated_path != settings.presentmon_exe_path {
            self.validated_provider = None;
            self.provider_probe_done = false;
        }

        // Probe bundled/configured provider once (static read-only check, cached until path changes)
        // so "PresentMon 2.6.0 — Ready" displays immediately without manual path setup.
        if !self.provider_probe_done {
            self.provider_probe_done = true;
            self.last_validated_path = settings.presentmon_exe_path.clone();
            match select_best_presentmon_provider(&settings.presentmon_exe_path) {
                Ok(info) => {
                    self.validated_provider = Some(info);
                }
                Err((err_state, detail)) => {
                    self.validated_provider = None;
                    if provider_live_allowed
                        && !matches!(
                            self.live_capture_state,
                            LiveCaptureState::Stopped | LiveCaptureState::AccessDenied
                        )
                    {
                        self.live_capture_state = err_state;
                        self.live_capture_detail = detail;
                    }
                }
            }
        }

        if !provider_live_allowed {
            if !matches!(
                self.live_capture_state,
                LiveCaptureState::Stopped | LiveCaptureState::AccessDenied
            ) {
                self.live_capture_state = LiveCaptureState::Disabled;
                if settings.effective_safe_mode() {
                    self.live_capture_detail = tr_logical(
                        settings.language,
                        "Disabled by Safe Mode",
                        "معطّل بواسطة الوضع الآمن",
                    )
                    .to_owned();
                } else if let Some(info) = &self.validated_provider {
                    self.live_capture_detail = info.localized_summary(settings.language);
                } else {
                    self.live_capture_detail.clear();
                }
            } else if settings.effective_safe_mode() {
                self.live_capture_state = LiveCaptureState::Disabled;
                self.live_capture_detail = tr_logical(
                    settings.language,
                    "Disabled by Safe Mode",
                    "معطّل بواسطة الوضع الآمن",
                )
                .to_owned();
            }
            return;
        }

        if let Some(info) = &self.validated_provider {
            if info.is_valid
                && !matches!(
                    self.live_capture_state,
                    LiveCaptureState::Stopped
                        | LiveCaptureState::AccessDenied
                        | LiveCaptureState::Error
                )
            {
                self.live_capture_state = LiveCaptureState::Ready;
                self.live_capture_detail = info.localized_summary(settings.language);
            }
        } else if !matches!(
            self.live_capture_state,
            LiveCaptureState::Stopped
                | LiveCaptureState::AccessDenied
                | LiveCaptureState::Unsupported
                | LiveCaptureState::Error
        ) {
            let trimmed = settings.presentmon_exe_path.trim();
            self.live_capture_state = LiveCaptureState::ProviderMissing;
            self.live_capture_detail = if trimmed.is_empty() {
                tr_logical(
                    settings.language,
                    "Configure PresentMon executable path",
                    "حدّد مسار ملف PresentMon التنفيذي",
                )
                .to_owned()
            } else if settings.language == Language::Arabic {
                format!("غير موجود: {trimmed}")
            } else {
                format!("Not found: {trimmed}")
            };
        }
    }

    pub fn auto_detect_provider(&mut self, settings: &mut AppSettings) {
        let provider_live_allowed = settings.allows_scoped_live_capture_for_game(
            self.smart_auto.active_run_is_auto || settings.allows_smart_auto_capture(),
        );
        let candidates = discover_presentmon_candidates();
        self.provider_probe_done = true;
        match select_best_presentmon_provider_from("", &candidates) {
            Ok(info) => {
                settings.presentmon_exe_path.clear(); // Keep automatic providers subject to the release digest on restart.
                self.last_validated_path = settings.presentmon_exe_path.clone();
                self.live_capture_detail = info.localized_summary(settings.language);
                self.validated_provider = Some(info);
                self.live_capture_state = if provider_live_allowed {
                    LiveCaptureState::Ready
                } else {
                    LiveCaptureState::Disabled
                };
            }
            Err(_) => {
                self.validated_provider = None;
                self.live_capture_state = LiveCaptureState::ProviderMissing;
                self.live_capture_detail = if settings.language == Language::Arabic {
                    String::new()
                } else {
                    format!(
                        "No trusted PresentMon binary found. Official repo: {OFFICIAL_PRESENTMON_GITHUB_URL}"
                    )
                };
            }
        }
    }

    pub fn validate_configured_provider(&mut self, settings: &AppSettings) {
        let provider_live_allowed = settings.allows_scoped_live_capture_for_game(
            self.smart_auto.active_run_is_auto || settings.allows_smart_auto_capture(),
        );
        let path_str = settings.presentmon_exe_path.trim().to_owned();
        self.last_validated_path = settings.presentmon_exe_path.clone();
        self.provider_probe_done = true;
        let res = if path_str.is_empty() {
            select_best_presentmon_provider("")
        } else {
            validate_presentmon_provider(Path::new(&path_str))
        };
        match res {
            Ok(info) => {
                self.live_capture_detail = info.localized_summary(settings.language);
                self.validated_provider = Some(info);
                self.live_capture_state = if provider_live_allowed {
                    LiveCaptureState::Ready
                } else {
                    LiveCaptureState::Disabled
                };
            }
            Err((err_state, detail)) => {
                self.validated_provider = None;
                self.live_capture_state = err_state;
                self.live_capture_detail = detail;
            }
        }
    }

    /// Returns `true` when the Games & FPS UI should offer the explicit one-click
    /// `Start Live FPS Now (No Restart)` fallback (blocked strictly when Safe Mode is active
    /// and automatically hidden while actively capturing).
    pub fn should_offer_instant_fps_fallback(&self, settings: &AppSettings) -> bool {
        !settings.effective_safe_mode()
            && self.viewed_saved_session.is_none()
            && self.live_capture_handle.is_none()
            && self.live_capture_state != LiveCaptureState::Capturing
            && (self.etw_permission_state.is_instant_fallback_available()
                || self.live_capture_state == LiveCaptureState::AccessDenied)
    }

    fn prepare_live_capture_session(
        &mut self,
        target: &TrackedGameIdentity,
        settings: &AppSettings,
        now_ms: i64,
    ) {
        self.stop_live_capture();
        self.live_capture_notice = None;
        self.live_frames.clear();
        self.full_aggregator.reset();
        self.gameplay_aggregator.reset();
        self.focused_aggregator.reset();
        self.focused_staging_frames.clear();
        self.focused_staging_has_dropped = false;
        self.live_dropped_batches = 0;
        self.live_dropped_frames = 0;
        self.last_recorded_episode_id = 0;
        self.gameplay_segment = None;
        self.gameplay_summary_cache = None;
        self.focused_summary_cache = None;
        self.live_has_dropped_column = false;
        self.live_distinct_swap_chains = 0;
        self.live_secondary_swapchain_filtered = 0;
        self.live_capture_started_unix_ms = Some(now_ms);
        self.focus_timeline.reset_for_identity(
            Some(target.clone()),
            settings.sanitized_focus_transition_cooldown_s(),
        );
        self.focus_timeline.set_capture_anchor_unix_ms(now_ms);
        self.poll_focus_state(Some(settings), now_ms);
        self.last_live_summary_recompute_ms = 0;
        self.live_dirty_frames = false;
        self.live_header_seen = false;
        self.selected_spike_idx = None;
        self.selected_episode_idx = None;
        self.selected_episode_id = None;
        self.stutter_show_all = false;
        self.calibration_done_for_run = false;
        self.live_capture_state = LiveCaptureState::Starting;
        self.live_capture_detail = format!("PID {} ({})", target.pid, target.name);
    }

    pub fn start_live_capture(&mut self, settings: &AppSettings, now_ms: i64) {
        if !settings.allows_scoped_live_capture_for_game(self.smart_auto.active_run_is_auto) {
            self.live_capture_is_elevated = false;
            self.live_capture_state = LiveCaptureState::Disabled;
            self.live_capture_detail = if settings.effective_safe_mode() {
                tr_logical(
                    settings.language,
                    "Blocked by Safe Mode",
                    "محظور بواسطة الوضع الآمن",
                )
                .to_owned()
            } else {
                tr_logical(
                    settings.language,
                    "Enable live PresentMon capture opt-in first",
                    "فعّل خيار الالتقاط الحي عبر PresentMon أولاً",
                )
                .to_owned()
            };
            return;
        }
        let Some(target) = self
            .active_session
            .as_ref()
            .filter(|s| s.is_active)
            .map(|s| s.identity.clone())
        else {
            self.live_capture_is_elevated = false;
            self.live_capture_state = LiveCaptureState::Error;
            self.live_capture_detail = tr_logical(
                settings.language,
                "Select an active running game process before starting live capture",
                "اختر عملية لعبة قيد التشغيل قبل بدء الالتقاط الحي",
            )
            .to_owned();
            return;
        };

        self.validate_configured_provider(settings);
        let Some(provider) = self.validated_provider.clone() else {
            return;
        };

        self.prepare_live_capture_session(&target, settings, now_ms);
        self.live_capture_is_elevated = false;

        match LivePresentMonCaptureHandle::spawn(&provider, target, now_ms) {
            Ok(handle) => {
                self.live_capture_handle = Some(handle);
            }
            Err((err_state, detail)) => {
                self.live_capture_state = err_state;
                self.live_capture_detail = detail;
            }
        }
    }

    /// Starts real PresentMon live FPS capture immediately for the current Windows session via the
    /// verified elevated companion worker (`pcdx-optimizer-worker.exe fps-capture`). Invoked ONLY
    /// on explicit user click (`Start Live FPS Now (No Restart)`), never silently in the background.
    /// Strictly blocked when `Safe Mode: On` is active.
    pub fn start_live_capture_elevated_instant(&mut self, settings: &AppSettings, now_ms: i64) {
        if settings.effective_safe_mode() {
            self.live_capture_is_elevated = false;
            self.live_capture_state = LiveCaptureState::Disabled;
            self.live_capture_detail = tr_logical(
                settings.language,
                "Blocked by Safe Mode",
                "محظور بواسطة الوضع الآمن",
            )
            .to_owned();
            return;
        }
        let Some(target) = self
            .active_session
            .as_ref()
            .filter(|s| s.is_active)
            .map(|s| s.identity.clone())
        else {
            self.live_capture_is_elevated = false;
            self.live_capture_state = LiveCaptureState::Error;
            self.live_capture_detail = tr_logical(
                settings.language,
                "Select an active running game process before starting live capture",
                "اختر عملية لعبة قيد التشغيل قبل بدء الالتقاط الحي",
            )
            .to_owned();
            return;
        };

        self.validate_configured_provider(settings);
        let Some(provider) = self.validated_provider.clone() else {
            return;
        };

        self.prepare_live_capture_session(&target, settings, now_ms);
        self.live_capture_is_elevated = true;

        match LivePresentMonCaptureHandle::spawn_elevated_via_worker(&provider, target, now_ms) {
            Ok(handle) => {
                self.live_capture_handle = Some(handle);
            }
            Err((err_state, detail)) => {
                self.live_capture_is_elevated = false;
                self.live_capture_state = err_state;
                self.live_capture_detail = detail;
            }
        }
    }

    pub fn stop_live_capture(&mut self) {
        self.stop_live_capture_with_reason(LiveCaptureState::Stopped, "Stopped cleanly by user");
    }

    /// Manual user Stop Capture action: stops PresentMon cleanly and records manual suppression
    /// so Smart Auto Capture never re-attaches automatically during this same process run.
    pub fn stop_live_capture_manual(&mut self) {
        if let Some(ref session) = self.active_session {
            self.smart_auto.mark_manual_stop(&session.identity);
            self.smart_auto.status_reason = Some((
                format!(
                    "Smart Auto paused after manual Stop Capture for {} — click Start FPS Capture to resume",
                    session.identity.name
                ),
                format!(
                    "تم إيقاف المراقبة التلقائية مؤقتاً بعد الإيقاف اليدوي للعبة {} — اضغط بدء قياس الفريمات للاستئناف",
                    session.identity.name
                ),
            ));
        }
        self.stop_live_capture();
    }

    /// Flushes staged samples older than `FOCUSED_STAGING_HOLD_S` (or all samples when `force_all`)
    /// into `focused_aggregator`, applying retroactive pre-transition focus reclassification BEFORE
    /// pushing to the streaming Focused Gameplay aggregator so evicted rings remain uncontaminated.
    pub fn flush_mature_focused_staging(
        &mut self,
        thresholds: FrameSpikeThresholds,
        force_all: bool,
    ) {
        let Some(latest_t) = self.focused_staging_frames.back().map(|s| s.time_s) else {
            return;
        };
        let has_tracking = self.focus_timeline.has_verified_focus_tracking();
        while let Some(front) = self.focused_staging_frames.front() {
            if !force_all && (latest_t - front.time_s) < FOCUSED_STAGING_HOLD_S {
                break;
            }
            let Some(mut s) = self.focused_staging_frames.pop_front() else {
                break;
            };
            if has_tracking {
                s.focus_state = self
                    .focus_timeline
                    .classify_sample_time_with_duration(s.time_s, s.frame_time_ms);
            }
            let dt_s = if s.frame_time_ms.is_finite() && s.frame_time_ms > 0.0 {
                s.frame_time_ms / 1000.0
            } else {
                0.0
            };
            match s.focus_state {
                GameFocusState::TransitionCooldown => {
                    self.focused_aggregator.record_transition_excluded(1, dt_s);
                }
                GameFocusState::Background => {
                    self.focused_aggregator.record_background_excluded(1, dt_s);
                }
                GameFocusState::Unknown => {
                    if has_tracking {
                        self.focused_aggregator.record_unknown_excluded(1, dt_s);
                    } else if crate::diagnostics::game_perf::is_uncapped_menu_burst_frame(
                        s.frame_time_ms,
                    ) {
                        self.focused_aggregator.record_uncapped_menu_excluded(1);
                    } else if crate::diagnostics::game_perf::is_loading_screen_freeze_frame(
                        s.frame_time_ms,
                    ) {
                        self.focused_aggregator.record_loading_excluded(1, dt_s);
                    } else {
                        self.focused_aggregator.push(
                            &s,
                            self.focused_staging_has_dropped,
                            thresholds,
                        );
                    }
                }
                GameFocusState::Foreground => {
                    if crate::diagnostics::game_perf::is_uncapped_menu_burst_frame(s.frame_time_ms)
                    {
                        self.focused_aggregator.record_uncapped_menu_excluded(1);
                    } else if crate::diagnostics::game_perf::is_loading_screen_freeze_frame(
                        s.frame_time_ms,
                    ) {
                        self.focused_aggregator.record_loading_excluded(1, dt_s);
                    } else {
                        self.focused_aggregator.push(
                            &s,
                            self.focused_staging_has_dropped,
                            thresholds,
                        );
                    }
                }
            }
        }
    }

    pub fn push_live_batch_to_aggregators(
        &mut self,
        samples: &mut [FrameSample],
        has_dropped_column: bool,
        thresholds: FrameSpikeThresholds,
    ) {
        self.focus_timeline.annotate_samples(samples);
        self.focused_staging_has_dropped |= has_dropped_column;
        for s in samples.iter() {
            self.full_aggregator.push(s, has_dropped_column, thresholds);

            let dt_s = if s.frame_time_ms.is_finite() && s.frame_time_ms > 0.0 {
                s.frame_time_ms / 1000.0
            } else {
                0.0
            };

            if let Some(ref seg) = self.gameplay_segment {
                if seg.active && s.time_s >= seg.start_time_s {
                    if s.time_s < seg.effective_start_s() {
                        self.gameplay_aggregator.record_transition_excluded(1, dt_s);
                    } else if seg.end_time_s.is_none_or(|e| s.time_s <= e) {
                        self.gameplay_aggregator
                            .push(s, has_dropped_column, thresholds);
                    }
                }
            }

            // V6.5/V6.15.5: Focused Gameplay stages samples for FOCUSED_STAGING_HOLD_S (0.65s)
            // before pushing into `focused_aggregator`, guaranteeing pre-transition frames before
            // Alt+Tab or UAC/Unknown focus loss are caught even after ring eviction.
            self.focused_staging_frames.push_back(s.clone());
        }
        self.flush_mature_focused_staging(thresholds, false);
    }

    fn stop_live_capture_with_reason(&mut self, final_state: LiveCaptureState, reason: &str) {
        if let Some(mut handle) = self.live_capture_handle.take() {
            self.live_capture_state = LiveCaptureState::Stopping;
            let drained = handle.stop_and_drain();
            let (db, df) = handle.dropped_event_counts();
            self.live_dropped_batches = db;
            self.live_dropped_frames = df;
            let focus_samples = handle.drain_focus_samples();
            let focus_target = handle.target_identity.clone();
            if !self.calibration_done_for_run {
                if let Some(LiveCaptureEvent::FramesBatch {
                    samples,
                    batch_received_unix_ms,
                    ..
                }) = drained
                    .iter()
                    .find(|ev| matches!(ev, LiveCaptureEvent::FramesBatch { samples, .. } if !samples.is_empty()))
                {
                    if let Some(last_sample) = samples.last() {
                        self.calibration_done_for_run = true;
                        let last_t_ms = crate::diagnostics::game_perf::seconds_to_ms_saturated(
                            last_sample.time_s.max(0.0),
                        );
                        let estimated_anchor = batch_received_unix_ms.saturating_sub(last_t_ms);
                        if self
                            .live_capture_started_unix_ms
                            .is_none_or(|s| estimated_anchor.abs_diff(s) > 200)
                        {
                            self.live_capture_started_unix_ms = Some(estimated_anchor);
                            self.focus_timeline
                                .set_capture_anchor_unix_ms(estimated_anchor);
                        }
                    }
                }
            }
            if self.demo_foreground_focused.is_none() {
                for (ts_ms, fg_pid) in focus_samples {
                    self.focus_timeline.observe_foreground_pid(
                        &focus_target,
                        true,
                        fg_pid,
                        ts_ms,
                        self.live_capture_started_unix_ms,
                    );
                }
            }
            let thresholds = self.last_applied_thresholds.unwrap_or_default();
            for ev in drained {
                if let LiveCaptureEvent::FramesBatch {
                    mut samples,
                    has_dropped_column,
                    distinct_swap_chains,
                    secondary_swapchain_filtered,
                    ..
                } = ev
                {
                    self.push_live_batch_to_aggregators(
                        &mut samples,
                        has_dropped_column,
                        thresholds,
                    );
                    for s in samples {
                        push_bounded_live_frame(&mut self.live_frames, s);
                    }
                    self.live_has_dropped_column |= has_dropped_column;
                    self.live_distinct_swap_chains = distinct_swap_chains;
                    self.live_secondary_swapchain_filtered = secondary_swapchain_filtered;
                    self.live_dirty_frames = true;
                }
            }
            self.flush_mature_focused_staging(thresholds, true);
            self.live_capture_is_elevated = false;
            self.live_capture_state = final_state;
            self.live_capture_detail = reason.to_owned();
            if self.live_dirty_frames && !self.live_frames.is_empty() {
                let now_ms = chrono::Utc::now().timestamp_millis();
                self.recompute_live_summaries_now(thresholds, now_ms);
            }
            self.needs_finalize_current = true;
        } else if self.live_capture_state.is_active_pipeline() {
            let thresholds = self.last_applied_thresholds.unwrap_or_default();
            self.flush_mature_focused_staging(thresholds, true);
            self.live_capture_is_elevated = false;
            self.live_capture_state = final_state;
            self.live_capture_detail = reason.to_owned();
            self.needs_finalize_current = true;
        }
    }

    /// Recomputes synchronized Full Session, Focused Gameplay, and Manual Segment summaries from
    /// the current `live_frames` / streaming aggregators and updates `self.frame_capture`.
    pub fn recompute_live_summaries_now(&mut self, thresholds: FrameSpikeThresholds, now_ms: i64) {
        if self.live_frames.is_empty() {
            return;
        }
        self.flush_mature_focused_staging(thresholds, self.live_capture_handle.is_none());
        let ring_evicted = self.full_aggregator.frame_count() > self.live_frames.len();
        let (plot_samples, mut summary) = if ring_evicted {
            let mut downsampled = downsample_live_deque_for_plot(&self.live_frames, 2_400);
            self.focus_timeline.annotate_samples(&mut downsampled);
            let sum = self.full_aggregator.summary(thresholds);
            self.recompute_gameplay_summary(thresholds, None);
            (downsampled, sum)
        } else {
            let mut slice: Vec<FrameSample> = self.live_frames.iter().cloned().collect();
            self.focus_timeline.annotate_samples(&mut slice);
            let sum =
                summarize_frames_with_thresholds(&slice, self.live_has_dropped_column, thresholds);
            self.recompute_gameplay_summary(thresholds, Some(&slice));
            (slice, sum)
        };
        summary.distinct_swap_chains = self
            .live_distinct_swap_chains
            .max(summary.distinct_swap_chains);
        summary.secondary_swapchain_frames_filtered = self.live_secondary_swapchain_filtered;
        let eff_episodes: Vec<StutterEpisode> = self
            .focused_summary_cache
            .as_ref()
            .filter(|f| f.frame_count > 0)
            .unwrap_or(&summary)
            .stutter_episodes
            .clone();
        if !eff_episodes.is_empty() {
            let a_ms = self.live_capture_started_unix_ms.unwrap_or(now_ms);
            let mut new_episode_recorded = false;
            for ep in &eff_episodes {
                if ep.episode_id <= self.last_recorded_episode_id {
                    continue;
                }
                self.last_recorded_episode_id = ep.episode_id;
                new_episode_recorded = true;
                let ev_start =
                    crate::diagnostics::game_perf::anchor_plus_seconds_ms(a_ms, ep.start_time_s);
                let ev_end =
                    crate::diagnostics::game_perf::anchor_plus_seconds_ms(a_ms, ep.end_time_s);
                self.rolling_windows.record_anomaly_event(
                    ev_start,
                    ev_end,
                    AnomalyWindowKind::StutterEpisode,
                    Some(ep.peak_frame_time_ms),
                    format!(
                        "{} slow frame(s), peak {:.1} ms",
                        ep.slow_frame_count, ep.peak_frame_time_ms
                    ),
                );
            }
            if new_episode_recorded {
                self.smart_auto.anomaly_detected_current = true;
                self.needs_finalize_current = true;
            }
        }
        let src_name = self
            .validated_provider
            .as_ref()
            .map(|p| {
                format!(
                    "Live PresentMon v{} ({})",
                    p.version.as_deref().unwrap_or("console"),
                    self.active_session
                        .as_ref()
                        .map(|s| s.identity.name.as_str())
                        .unwrap_or("live")
                )
            })
            .unwrap_or_else(|| "Live PresentMon Console".to_owned());
        self.frame_capture = FrameCaptureStatus::Available {
            source_name: src_name,
            samples: plot_samples,
            summary: Box::new(summary),
            has_dropped_column: self.live_has_dropped_column,
        };
        self.last_applied_thresholds = Some(thresholds);
        self.last_live_summary_recompute_ms = now_ms;
        self.live_dirty_frames = false;
    }

    pub fn drain_live_capture(&mut self, settings: &AppSettings, now_ms: i64) {
        if !settings.allows_scoped_live_capture_for_game(self.smart_auto.active_run_is_auto) {
            if self.live_capture_handle.is_some() {
                self.stop_live_capture_with_reason(
                    LiveCaptureState::Disabled,
                    if settings.effective_safe_mode() {
                        "Stopped: Safe Mode enabled"
                    } else {
                        "Stopped: Live capture opt-in disabled"
                    },
                );
            }
            self.sync_provider_state(settings);
            return;
        }

        self.focus_timeline
            .set_cooldown_s(settings.sanitized_focus_transition_cooldown_s());
        if self.live_capture_handle.is_some() {
            let wall_ms = chrono::Utc::now().timestamp_millis();
            self.poll_focus_state(Some(settings), wall_ms);
        } else {
            self.poll_focus_state(Some(settings), now_ms);
        }

        let thresholds = FrameSpikeThresholds::from(settings);
        let mut exited_event: Option<(LiveCaptureState, String, String)> = None;
        let mut uac_cancelled = false;
        let mut child_exit_code: Option<i32> = None;
        let mut started_or_received_frames = false;
        let mut started_identity: Option<TrackedGameIdentity> = None;
        let mut queued_batches: Vec<(Vec<FrameSample>, bool, usize, usize, i64)> = Vec::new();
        let mut focus_samples: Vec<(i64, Option<u32>)> = Vec::new();
        let mut focus_target: Option<TrackedGameIdentity> = None;
        if let Some(handle) = self.live_capture_handle.as_mut() {
            while let Ok(ev) = handle.rx.try_recv() {
                match ev {
                    LiveCaptureEvent::CapturingStarted => {
                        self.live_header_seen = true;
                        self.live_capture_state = LiveCaptureState::Capturing;
                        self.live_capture_detail = format!(
                            "PID {} — session {}",
                            handle.target_identity.pid, handle.session_name
                        );
                        started_or_received_frames = true;
                        started_identity = Some(handle.target_identity.clone());
                    }
                    LiveCaptureEvent::FramesBatch {
                        samples,
                        has_dropped_column,
                        distinct_swap_chains,
                        secondary_swapchain_filtered,
                        batch_received_unix_ms,
                    } => {
                        if !self.live_header_seen {
                            self.live_header_seen = true;
                        }
                        self.live_capture_state = LiveCaptureState::Capturing;
                        started_or_received_frames = true;
                        started_identity = Some(handle.target_identity.clone());
                        queued_batches.push((
                            samples,
                            has_dropped_column,
                            distinct_swap_chains,
                            secondary_swapchain_filtered,
                            batch_received_unix_ms,
                        ));
                    }
                    LiveCaptureEvent::UacCancelled => {
                        uac_cancelled = true;
                    }
                    LiveCaptureEvent::ProcessExited {
                        final_state,
                        detail,
                        stderr_tail,
                    } => {
                        exited_event = Some((final_state, detail, stderr_tail));
                    }
                }
            }
            let (db, df) = handle.dropped_event_counts();
            self.live_dropped_batches = db;
            self.live_dropped_frames = df;
            focus_samples = handle.drain_focus_samples();
            focus_target = Some(handle.target_identity.clone());
            child_exit_code = handle.try_poll_exit_status();
            // Avoid a tiny pipe-EOF vs kernel-exit race so `reclassify_exit_with_code` always
            // observes PresentMon's real exit code instead of treating pipe close as unexpected.
            if exited_event.is_some() && child_exit_code.is_none() {
                for _ in 0..10 {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                    child_exit_code = handle.try_poll_exit_status();
                    if child_exit_code.is_some() {
                        break;
                    }
                }
            }
        }
        if started_or_received_frames {
            if let Some(ref id) = started_identity {
                self.smart_auto.reset_retry(id);
            }
            self.smart_auto.status_reason = None;
            self.live_capture_notice = None;
        }

        if !self.calibration_done_for_run {
            if let Some((samples, _, _, _, batch_received_unix_ms)) =
                queued_batches.iter().find(|b| !b.0.is_empty())
            {
                if let Some(last_sample) = samples.last() {
                    self.calibration_done_for_run = true;
                    let last_t_ms = crate::diagnostics::game_perf::seconds_to_ms_saturated(
                        last_sample.time_s.max(0.0),
                    );
                    let estimated_anchor = batch_received_unix_ms.saturating_sub(last_t_ms);
                    if self
                        .live_capture_started_unix_ms
                        .is_none_or(|s| estimated_anchor.abs_diff(s) > 1_500)
                    {
                        self.live_capture_started_unix_ms = Some(estimated_anchor);
                        self.focus_timeline
                            .set_capture_anchor_unix_ms(estimated_anchor);
                    }
                }
            }
        }
        if self.demo_foreground_focused.is_none() {
            if let Some(ref target) = focus_target {
                for (ts_ms, fg_pid) in focus_samples {
                    self.focus_timeline.observe_foreground_pid(
                        target,
                        true,
                        fg_pid,
                        ts_ms,
                        self.live_capture_started_unix_ms,
                    );
                }
            }
        }

        let baseline_median_ms = self
            .focused_summary_cache
            .as_ref()
            .filter(|s| s.frame_count > 0 && s.median_frame_time_ms > 0.0)
            .map(|s| s.median_frame_time_ms);
        let anchor_ms = self.live_capture_started_unix_ms;
        for (
            mut samples,
            has_dropped_column,
            distinct_swap_chains,
            secondary_swapchain_filtered,
            _batch_received_unix_ms,
        ) in queued_batches
        {
            self.push_live_batch_to_aggregators(&mut samples, has_dropped_column, thresholds);
            if self
                .rolling_windows
                .observe_frame_batch(&samples, anchor_ms, now_ms, baseline_median_ms, thresholds)
                .is_some()
            {
                self.smart_auto.anomaly_detected_current = true;
                self.needs_finalize_current = true;
            }
            for s in samples {
                push_bounded_live_frame(&mut self.live_frames, s);
            }
            self.live_has_dropped_column |= has_dropped_column;
            self.live_distinct_swap_chains = distinct_swap_chains;
            self.live_secondary_swapchain_filtered = secondary_swapchain_filtered;
            self.live_dirty_frames = true;
        }

        if uac_cancelled {
            self.live_capture_handle = None;
            self.live_capture_is_elevated = false;
            self.live_capture_state = LiveCaptureState::Stopped;
            self.live_capture_detail.clear();
            self.live_capture_notice = Some((
                uac_cancelled_notice(Language::English).to_owned(),
                uac_cancelled_notice(Language::Arabic).to_owned(),
            ));
        } else if let Some((prev_state, prev_detail, stderr_tail)) = exited_event {
            let (resolved_state, resolved_detail) = if let Some(code) = child_exit_code {
                reclassify_exit_with_code(
                    prev_state,
                    &stderr_tail,
                    code,
                    self.live_header_seen,
                    self.full_aggregator
                        .frame_count()
                        .max(self.live_frames.len()),
                )
            } else {
                (prev_state, prev_detail)
            };
            self.live_capture_handle = None;
            self.live_capture_is_elevated = false;
            self.live_capture_state = resolved_state;
            self.live_capture_detail = resolved_detail;
            self.flush_mature_focused_staging(thresholds, true);
            self.live_dirty_frames = true;
            if !self.live_frames.is_empty() {
                self.needs_finalize_current = true;
            }
        } else if let Some(code) = child_exit_code {
            let (resolved_state, resolved_detail) = reclassify_exit_with_code(
                self.live_capture_state,
                &self.live_capture_detail,
                code,
                self.live_header_seen,
                self.full_aggregator
                    .frame_count()
                    .max(self.live_frames.len()),
            );
            self.live_capture_handle = None;
            self.live_capture_is_elevated = false;
            self.live_capture_state = resolved_state;
            self.live_capture_detail = resolved_detail;
            self.flush_mature_focused_staging(thresholds, true);
            self.live_dirty_frames = true;
            if !self.live_frames.is_empty() {
                self.needs_finalize_current = true;
            }
        }

        if self.live_dirty_frames
            && !self.live_frames.is_empty()
            && (self.live_capture_handle.is_none()
                || (now_ms - self.last_live_summary_recompute_ms) >= 500)
        {
            self.recompute_live_summaries_now(thresholds, now_ms);
        }
    }

    /// Evaluates opt-in V6.11 Smart Automatic Game Monitoring against current process telemetry:
    /// automatically detects supported game launches, starts scoped PresentMon capture (`--process_id`)
    /// without hooks/injection or desktop-wide capture, recovers interrupted runs cleanly, and never
    /// creates duplicate sessions for the same game run or overrides manual Stop Capture.
    pub fn tick_smart_auto_monitor(
        &mut self,
        settings: &AppSettings,
        processes: &[ProcessTelemetry],
        cmd_tx: &Sender<CollectorCommand>,
        session_store: Option<&GameSessionStore>,
        now_ms: i64,
    ) {
        if !settings.allows_smart_auto_capture() {
            self.smart_auto.smart_auto_was_enabled = false;
            self.smart_auto.detected_game = None;
            self.smart_auto.status_reason = None;
            if self.smart_auto.active_run_is_auto {
                self.smart_auto.active_run_is_auto = false;
                if !settings.presentmon_live_capture_enabled && self.live_capture_handle.is_some() {
                    self.stop_live_capture_with_reason(
                        LiveCaptureState::Disabled,
                        if settings.effective_safe_mode() {
                            "Stopped: Safe Mode enabled"
                        } else {
                            "Stopped: Smart Auto Capture disabled"
                        },
                    );
                }
            }
            return;
        }
        self.smart_auto.smart_auto_was_enabled = true;

        let fg_pid = match (self.demo_foreground_focused, self.active_session.as_ref()) {
            (Some(true), Some(s)) if s.is_active => Some(s.identity.pid),
            (Some(false), _) => Some(0),
            _ => query_foreground_process_id(),
        };
        let (detected, is_ambiguous) = detect_best_smart_auto_candidate(
            processes,
            std::process::id(),
            fg_pid,
            &self.smart_auto,
        );
        self.smart_auto.detected_game = detected.clone();

        let mut promoted_from_wrapper = false;
        if let Some(active_id) = self
            .active_session
            .as_ref()
            .filter(|s| s.is_active)
            .map(|s| s.identity.clone())
        {
            self.smart_auto.touch_run_seen(&active_id, now_ms);
            let elapsed_since_start_ms = self
                .active_session
                .as_ref()
                .map(|s| now_ms.saturating_sub(s.session_start_unix_ms))
                .unwrap_or(0);
            let has_real_frames =
                self.full_aggregator.frame_count() > 0 || !self.live_frames.is_empty();

            if self.smart_auto.active_run_is_auto && !has_real_frames {
                if let Some(ref cand) = detected {
                    let is_different = cand.identity.pid != active_id.pid
                        || !cand.identity.name.eq_ignore_ascii_case(&active_id.name);
                    if is_different && self.smart_auto.can_auto_attach_run(&cand.identity) {
                        let active_proc = processes.iter().find(|p| {
                            p.pid == active_id.pid && p.name.eq_ignore_ascii_case(&active_id.name)
                        });
                        let cand_proc = processes.iter().find(|p| {
                            p.pid == cand.identity.pid
                                && p.name.eq_ignore_ascii_case(&cand.identity.name)
                        });
                        let active_not_game = active_proc.is_some_and(|ap| {
                            is_supported_game_process(ap, std::process::id()).is_none()
                        });
                        let cand_higher_priority = fg_pid == Some(cand.identity.pid)
                            || cand.reason != SupportedGameMatchReason::GameLibraryInstallPath
                            || cand_proc.is_some_and(|cp| {
                                cp.working_set_mb
                                    > active_proc
                                        .map(|a| a.working_set_mb)
                                        .unwrap_or(0)
                                        .saturating_add(256)
                            });
                        if active_not_game
                            || (elapsed_since_start_ms >= 2_000
                                && (cand_higher_priority || elapsed_since_start_ms >= 4_000))
                        {
                            if self.live_capture_handle.is_some() {
                                self.stop_live_capture_with_reason(
                                    LiveCaptureState::Stopped,
                                    "Promoted monitoring from non-rendering wrapper to game process",
                                );
                            }
                            self.smart_auto.mark_non_rendering_wrapper(&active_id);
                            let persisted_on_disk = session_store.is_some_and(|s| {
                                self.active_persist_session_id.as_deref().is_some_and(|id| {
                                    s.list_summaries().iter().any(|e| e.session_id == id)
                                })
                            });
                            if !persisted_on_disk {
                                self.active_session = None;
                                self.active_persist_session_id = None;
                                self.needs_finalize_current = false;
                            }
                            promoted_from_wrapper = true;
                        }
                    }
                }
            }

            if !promoted_from_wrapper {
                let is_recognized_game = self.smart_auto.active_run_is_auto
                    || processes.iter().any(|p| {
                        p.pid == active_id.pid
                            && (active_id.start_time_secs == 0
                                || p.start_time_secs == 0
                                || p.start_time_secs == active_id.start_time_secs)
                            && p.name.eq_ignore_ascii_case(&active_id.name)
                            && is_supported_game_process(p, std::process::id()).is_some()
                    });
                if self.live_capture_handle.is_some() {
                    if self.live_header_seen
                        || self.live_capture_state == LiveCaptureState::Capturing
                    {
                        self.smart_auto.status_reason = None;
                    } else if self.smart_auto.active_run_is_auto
                        && !has_real_frames
                        && elapsed_since_start_ms >= 8_000
                    {
                        self.smart_auto.status_reason = Some(if is_ambiguous {
                            (
                                format!(
                                    "Multiple game candidates active while {} (PID {}) shows 0 frames — select the rendering game process manually if needed",
                                    active_id.name, active_id.pid
                                ),
                                format!(
                                    "توجد عدة عمليات محتملة بينما لم تسجل {} (PID {}) أي إطارات بعد — اختر عملية اللعبة يدوياً عند الحاجة",
                                    active_id.name, active_id.pid
                                ),
                            )
                        } else {
                            (
                                format!(
                                    "Waiting for DX/Vulkan frames from {} (PID {}) — if this is a launcher/wrapper, monitoring will auto-promote or can be selected manually",
                                    active_id.name, active_id.pid
                                ),
                                format!(
                                    "بانتظار إطارات الرسم من {} (PID {}) — إذا كانت مُشغّلاً سيتم الترقية تلقائياً أو يمكنك الاختيار يدوياً",
                                    active_id.name, active_id.pid
                                ),
                            )
                        });
                    } else {
                        self.smart_auto.status_reason = smart_auto_reason_from_capture_state(
                            self,
                            &active_id.name,
                            active_id.pid,
                        );
                    }
                    return;
                }
                // Never wipe already-captured frames of an active session by restarting capture.
                if is_recognized_game && !has_real_frames {
                    if !self.smart_auto.can_auto_attach_run(&active_id) {
                        if self.smart_auto.is_manually_stopped(&active_id) {
                            self.smart_auto.status_reason = Some((
                            format!(
                                "Smart Auto paused after manual Stop Capture for {} — click Start FPS Capture to resume",
                                active_id.name
                            ),
                            format!(
                                "تم إيقاف المراقبة التلقائية مؤقتاً بعد الإيقاف اليدوي للعبة {} — اضغط بدء قياس الفريمات للاستئناف",
                                active_id.name
                            ),
                        ));
                        } else {
                            self.smart_auto.status_reason = None;
                        }
                        return;
                    }

                    // Ensure active recognized runs triggered outside Smart Auto have a stable tracking record
                    if self
                        .smart_auto
                        .existing_session_id_for_run(&active_id)
                        .is_none()
                    {
                        if let Some(sess) = self.active_session.clone() {
                            let sid = self.ensure_persist_session_id_unique(&sess, session_store);
                            self.smart_auto
                                .register_active_run(&active_id, sid, now_ms, true);
                        }
                    }

                    self.sync_provider_state(settings);
                    match self.live_capture_state {
                        LiveCaptureState::AccessDenied | LiveCaptureState::Unsupported => {
                            self.smart_auto.status_reason = smart_auto_reason_from_capture_state(
                                self,
                                &active_id.name,
                                active_id.pid,
                            );
                        }
                        LiveCaptureState::ProviderMissing
                        | LiveCaptureState::Stopped
                        | LiveCaptureState::Error => {
                            if self
                                .smart_auto
                                .can_retry_transient_failure(&active_id, now_ms)
                            {
                                self.smart_auto.record_retry_attempt(&active_id, now_ms);
                                self.smart_auto.active_run_is_auto = true;
                                self.live_capture_state = LiveCaptureState::Ready;
                                self.sync_provider_state(settings);
                                self.start_live_capture(settings, now_ms);
                                self.smart_auto.status_reason = if self
                                    .live_capture_handle
                                    .is_some()
                                    && self.live_header_seen
                                {
                                    None
                                } else {
                                    smart_auto_reason_from_capture_state(
                                        self,
                                        &active_id.name,
                                        active_id.pid,
                                    )
                                };
                            } else {
                                self.smart_auto.status_reason =
                                    smart_auto_reason_from_capture_state(
                                        self,
                                        &active_id.name,
                                        active_id.pid,
                                    );
                            }
                        }
                        LiveCaptureState::Disabled
                        | LiveCaptureState::Ready
                        | LiveCaptureState::Starting
                        | LiveCaptureState::Capturing
                        | LiveCaptureState::Stopping => {
                            self.smart_auto.active_run_is_auto = true;
                            self.sync_provider_state(settings);
                            self.start_live_capture(settings, now_ms);
                            self.smart_auto.status_reason =
                                if self.live_capture_handle.is_some() && self.live_header_seen {
                                    None
                                } else {
                                    smart_auto_reason_from_capture_state(
                                        self,
                                        &active_id.name,
                                        active_id.pid,
                                    )
                                };
                        }
                    }
                }
                return;
            }
        }

        let Some(cand) = detected else {
            self.smart_auto.status_reason = None;
            return;
        };
        if !self.smart_auto.can_auto_attach_run(&cand.identity) {
            self.smart_auto.status_reason = Some(
                if self.smart_auto.is_manually_stopped(&cand.identity) {
                    (
                        format!(
                            "Smart Auto paused for {} (PID {}) after manual Stop — click Start FPS Capture or Auto-Select to resume",
                            cand.identity.name, cand.identity.pid
                        ),
                        format!(
                            "توقفت المراقبة التلقائية للعبة {} (PID {}) بعد الإيقاف اليدوي — اضغط بدء قياس الفريمات أو اختيار تلقائي للاستئناف",
                            cand.identity.name, cand.identity.pid
                        ),
                    )
                } else {
                    (
                        format!(
                            "Previous monitoring segment saved for {} — click Start FPS Capture to record another segment",
                            cand.identity.name
                        ),
                        format!(
                            "تم حفظ جلسة مراقبة سابقة للعبة {} — اضغط بدء قياس الفريمات لتسجيل مقطع جديد",
                            cand.identity.name
                        ),
                    )
                },
            );
            return;
        }

        let existing_sum = session_store.and_then(|s| {
            s.find_existing_run_session(
                cand.identity.pid,
                cand.identity.start_time_secs,
                &cand.identity.name,
            )
            .cloned()
        });
        if let Some(rec_sum) = existing_sum {
            if matches!(
                rec_sum.status,
                SavedSessionStatus::Interrupted | SavedSessionStatus::Recording
            ) {
                // Recover interrupted session cleanly while game is still running: reuse exact session_id
                start_tracking(
                    self,
                    cand.identity.clone(),
                    cmd_tx,
                    rec_sum.started_at_unix_ms,
                );
                if let Some(ref mut sess) = self.active_session {
                    sess.session_start_unix_ms = rec_sum.started_at_unix_ms;
                }
                self.active_persist_session_id = Some(rec_sum.session_id.clone());
                if let Some(loaded) =
                    session_store.and_then(|s| s.load_session(&rec_sum.session_id).ok())
                {
                    if !loaded.preserved_event_windows.is_empty() {
                        self.rolling_windows.windows = loaded.preserved_event_windows;
                        self.smart_auto.anomaly_detected_current = true;
                    }
                    if self.session_telemetry_buffer.is_empty()
                        && !loaded.telemetry_frames.is_empty()
                    {
                        self.session_telemetry_buffer = loaded.telemetry_frames;
                    }
                }
                if matches!(
                    rec_sum.trigger_kind,
                    SessionTriggerKind::SmartAutoAnomaly | SessionTriggerKind::SmartAutoCrashOrHang
                ) {
                    self.smart_auto.anomaly_detected_current = true;
                }
                for f in &self.rolling_windows.rolling_telemetry {
                    if !self
                        .session_telemetry_buffer
                        .iter()
                        .any(|e| e.timestamp_unix_ms == f.timestamp_unix_ms)
                    {
                        self.session_telemetry_buffer.push(f.clone());
                    }
                }
                self.session_telemetry_buffer
                    .sort_by_key(|f| f.timestamp_unix_ms);
                self.smart_auto.register_active_run(
                    &cand.identity,
                    rec_sum.session_id.clone(),
                    now_ms,
                    true,
                );
                self.live_capture_state = LiveCaptureState::Ready;
                self.sync_provider_state(settings);
                self.start_live_capture(settings, now_ms);
                self.smart_auto.status_reason = smart_auto_reason_from_capture_state(
                    self,
                    &cand.identity.name,
                    cand.identity.pid,
                );
                return;
            }
            // Note: If `rec_sum.status == Completed` (e.g. a prior ManualUser session or an app
            // restart while the game kept running), do NOT abandon the live process in a stranded
            // `GAME DETECTED` + `Game Not Selected` state. Fall through and attach a fresh
            // collision-free monitoring segment for this active game run.
        }

        // Fresh recognized game launch (or post-restart continuation segment)
        start_tracking(self, cand.identity.clone(), cmd_tx, now_ms);
        for f in &self.rolling_windows.rolling_telemetry {
            if f.timestamp_unix_ms >= now_ms - DEFAULT_PRE_EVENT_WINDOW_MS
                && !self
                    .session_telemetry_buffer
                    .iter()
                    .any(|e| e.timestamp_unix_ms == f.timestamp_unix_ms)
            {
                self.session_telemetry_buffer.push(f.clone());
            }
        }
        self.session_telemetry_buffer
            .sort_by_key(|f| f.timestamp_unix_ms);
        let sid = if let Some(sess) = self.active_session.clone() {
            self.ensure_persist_session_id_unique(&sess, session_store)
        } else {
            return;
        };
        self.smart_auto
            .register_active_run(&cand.identity, sid, now_ms, true);
        self.live_capture_state = LiveCaptureState::Ready;
        self.sync_provider_state(settings);
        self.start_live_capture(settings, now_ms);
        self.smart_auto.status_reason =
            smart_auto_reason_from_capture_state(self, &cand.identity.name, cand.identity.pid);
    }

    /// Returns concise status indicator badges for V6.11 Smart Automatic Game Monitoring:
    /// `AUTO MONITORING`, `GAME DETECTED`, `ATTACHING`, `STARTING CAPTURE`, `CAPTURING`,
    /// `AUTO PAUSED`, `CAPTURE BLOCKED`, `ANOMALY DETECTED`, `SESSION SAVED`.
    pub fn smart_auto_indicators(
        &self,
        settings: &AppSettings,
        lang: Language,
        now_ms: i64,
    ) -> Vec<(SeverityTone, &'static str)> {
        let mut out = Vec::new();
        if settings.allows_smart_auto_capture() {
            out.push((
                SeverityTone::Info,
                SmartAutoPhase::AutoMonitoring.label_logical(lang),
            ));
        }
        let active_live = self.active_session.as_ref().is_some_and(|s| s.is_active);
        let detected_or_active_auto = self.smart_auto.detected_game.is_some()
            || (self.smart_auto.active_run_is_auto && active_live);

        if detected_or_active_auto {
            out.push((
                SeverityTone::Info,
                SmartAutoPhase::GameDetected.label_logical(lang),
            ));
        }

        if self.live_capture_handle.is_some() {
            if self.live_header_seen || self.live_capture_state == LiveCaptureState::Capturing {
                out.push((
                    SeverityTone::Ok,
                    SmartAutoPhase::Capturing.label_logical(lang),
                ));
            } else {
                out.push((
                    SeverityTone::Info,
                    SmartAutoPhase::StartingCapture.label_logical(lang),
                ));
            }
        } else if self.live_capture_state == LiveCaptureState::Capturing {
            out.push((
                SeverityTone::Ok,
                SmartAutoPhase::Capturing.label_logical(lang),
            ));
        } else if settings.allows_smart_auto_capture() && detected_or_active_auto {
            let ref_id = self
                .active_session
                .as_ref()
                .filter(|s| s.is_active)
                .map(|s| &s.identity)
                .or_else(|| self.smart_auto.detected_game.as_ref().map(|d| &d.identity));
            let suppressed_by_manual =
                ref_id.is_some_and(|id| self.smart_auto.is_manually_stopped(id));
            if suppressed_by_manual {
                out.push((
                    SeverityTone::Warn,
                    SmartAutoPhase::CapturePaused.label_logical(lang),
                ));
            } else if self.live_capture_state == LiveCaptureState::AccessDenied
                && self.etw_permission_state.is_instant_fallback_available()
            {
                out.push((
                    SeverityTone::Warn,
                    tr_logical(lang, "INSTANT MODE AVAILABLE", "الوضع الفوري متاح"),
                ));
            } else if matches!(
                self.live_capture_state,
                LiveCaptureState::AccessDenied
                    | LiveCaptureState::ProviderMissing
                    | LiveCaptureState::Unsupported
                    | LiveCaptureState::Error
            ) {
                out.push((
                    SeverityTone::Critical,
                    SmartAutoPhase::CaptureFailed.label_logical(lang),
                ));
            } else if !active_live
                && ref_id.is_some_and(|id| self.smart_auto.can_auto_attach_run(id))
            {
                out.push((
                    SeverityTone::Info,
                    SmartAutoPhase::Attaching.label_logical(lang),
                ));
            } else if self.live_capture_state == LiveCaptureState::Starting {
                out.push((
                    SeverityTone::Info,
                    SmartAutoPhase::StartingCapture.label_logical(lang),
                ));
            }
        }

        if self.smart_auto.anomaly_detected_current || self.rolling_windows.has_anomaly() {
            out.push((
                SeverityTone::Warn,
                SmartAutoPhase::AnomalyDetected.label_logical(lang),
            ));
        }
        if let Some(ref notice) = self.smart_auto.last_saved_notice {
            let show_saved = (now_ms - notice.saved_at_unix_ms).abs() <= 120_000
                || self.active_session.as_ref().is_some_and(|s| !s.is_active);
            if show_saved {
                out.push((
                    SeverityTone::Ok,
                    SmartAutoPhase::SessionSaved.label_logical(lang),
                ));
            }
        }
        out
    }

    pub fn recompute_gameplay_summary(
        &mut self,
        thresholds: FrameSpikeThresholds,
        samples_override: Option<&[FrameSample]>,
    ) {
        let mut capture_has_drop = false;
        let owned_annotated: Option<Vec<FrameSample>> = samples_override.map(|ov| {
            let mut v = ov.to_vec();
            self.focus_timeline.annotate_samples(&mut v);
            v
        });
        let samples_ref: Option<&[FrameSample]> = if let Some(v) = owned_annotated.as_deref() {
            capture_has_drop = matches!(
                &self.frame_capture,
                FrameCaptureStatus::Available {
                    has_dropped_column: true,
                    ..
                }
            );
            Some(v)
        } else if let FrameCaptureStatus::Available {
            samples,
            has_dropped_column,
            ..
        } = &mut self.frame_capture
        {
            self.focus_timeline.annotate_samples(samples);
            capture_has_drop = *has_dropped_column;
            Some(samples.as_slice())
        } else {
            None
        };

        let has_drop = self.live_has_dropped_column || capture_has_drop;

        // V6.5: one consistent rule for every scope — use the streaming aggregators only once the
        // bounded live ring buffer has evicted frames (same rule as the Full Session summary);
        // otherwise compute from the complete, focus-re-annotated slice so retroactive
        // pre-transition reclassification is honored identically across scopes.
        let ring_evicted = self.full_aggregator.frame_count() > self.live_frames.len()
            && !self.live_frames.is_empty();

        // 1. Focused Gameplay Summary (excludes background + transition cooldown, preserves full session)
        if ring_evicted || (samples_ref.is_none() && self.focused_aggregator.frame_count() > 0) {
            let mut fsum = self.focused_aggregator.summary(thresholds);
            fsum.distinct_swap_chains = self
                .live_distinct_swap_chains
                .max(fsum.distinct_swap_chains);
            fsum.secondary_swapchain_frames_filtered = self.live_secondary_swapchain_filtered;
            self.focused_summary_cache = Some(fsum);
        } else if let Some(samples) = samples_ref {
            let filtered =
                filter_focused_gameplay_samples(samples, Some(&self.focus_timeline), None);
            let mut fsum =
                summarize_frames_with_thresholds(&filtered.kept_samples, has_drop, thresholds);
            fsum.transition_frames_excluded = filtered.transition_frames_excluded;
            fsum.excluded_transition_time_s = filtered.excluded_transition_time_s;
            fsum.background_frames_excluded = filtered.background_frames_excluded;
            fsum.excluded_background_time_s = filtered.excluded_background_time_s;
            fsum.unknown_focus_frames_excluded =
                if self.focus_timeline.has_verified_focus_tracking() {
                    filtered.unknown_focus_frames
                } else {
                    0
                };
            fsum.excluded_unknown_time_s = filtered.excluded_unknown_time_s;
            fsum.loading_frames_excluded = filtered.loading_frames_excluded;
            fsum.excluded_loading_time_s = filtered.excluded_loading_time_s;
            fsum.uncapped_menu_frames_excluded += filtered.uncapped_menu_frames_excluded;
            fsum.distinct_swap_chains = self
                .live_distinct_swap_chains
                .max(fsum.distinct_swap_chains);
            fsum.secondary_swapchain_frames_filtered = self.live_secondary_swapchain_filtered;
            self.focused_summary_cache = Some(fsum);
        } else {
            self.focused_summary_cache = None;
        }

        // 2. Manual Gameplay Segment Summary (only when user started/kept a manual gameplay segment)
        let Some(ref seg) = self.gameplay_segment else {
            self.gameplay_summary_cache = None;
            return;
        };
        if ring_evicted {
            let mut sum = self.gameplay_aggregator.summary(thresholds);
            sum.distinct_swap_chains = self.live_distinct_swap_chains.max(sum.distinct_swap_chains);
            sum.secondary_swapchain_frames_filtered = self.live_secondary_swapchain_filtered;
            self.gameplay_summary_cache = Some(sum);
            return;
        }
        if let Some(samples) = samples_ref {
            let (filtered, transition_excl, transition_time_s) =
                filter_gameplay_segment_samples_with_duration(samples, seg);
            let mut sum = summarize_frames_with_thresholds(&filtered, has_drop, thresholds);
            sum.transition_frames_excluded = transition_excl;
            sum.excluded_transition_time_s = transition_time_s;
            sum.distinct_swap_chains = self.live_distinct_swap_chains.max(sum.distinct_swap_chains);
            sum.secondary_swapchain_frames_filtered = self.live_secondary_swapchain_filtered;
            self.gameplay_summary_cache = Some(sum);
        } else {
            let mut sum = self.gameplay_aggregator.summary(thresholds);
            sum.pacing_regime = FramePacingRegime::InsufficientData;
            self.gameplay_summary_cache = Some(sum);
        }
    }

    pub fn latest_frame_time_s(&self) -> f64 {
        if let Some(last) = self.live_frames.back() {
            return last.time_s;
        }
        if let FrameCaptureStatus::Available { samples, .. } = &self.frame_capture {
            if let Some(last) = samples.last() {
                return last.time_s;
            }
        }
        0.0
    }

    pub fn start_gameplay_segment(&mut self, settings: &AppSettings) {
        let start_t = self.latest_frame_time_s();
        self.gameplay_aggregator.reset();
        self.gameplay_segment = Some(GameplaySegmentWindow {
            start_time_s: start_t,
            end_time_s: None,
            transition_cooldown_s: settings.sanitized_focus_transition_cooldown_s(),
            active: true,
        });
        self.selected_episode_idx = None;
        self.selected_episode_id = None;
        self.recompute_gameplay_summary(FrameSpikeThresholds::from(settings), None);
    }

    pub fn end_gameplay_segment(&mut self, settings: &AppSettings) {
        let end_t = self.latest_frame_time_s();
        if let Some(ref mut seg) = self.gameplay_segment {
            seg.end_time_s = Some(end_t.max(seg.start_time_s));
            seg.active = false;
        }
        self.recompute_gameplay_summary(FrameSpikeThresholds::from(settings), None);
    }

    pub fn reset_gameplay_segment(&mut self) {
        self.gameplay_segment = None;
        self.gameplay_aggregator.reset();
        self.gameplay_summary_cache = None;
        self.selected_episode_idx = None;
        self.selected_episode_id = None;
        let thr = self.last_applied_thresholds.unwrap_or_default();
        self.recompute_gameplay_summary(thr, None);
    }

    pub fn reload_csv(&mut self, settings: &AppSettings) {
        self.stop_live_capture();
        self.live_capture_started_unix_ms = None;
        self.live_frames.clear();
        self.full_aggregator.reset();
        self.gameplay_aggregator.reset();
        self.focused_aggregator.reset();
        self.focused_staging_frames.clear();
        self.focused_staging_has_dropped = false;
        self.live_dropped_batches = 0;
        self.live_dropped_frames = 0;
        self.last_recorded_episode_id = 0;
        let cooldown_s = self.focus_timeline.cooldown_s;
        self.focus_timeline.reset_for_identity(None, cooldown_s);
        self.gameplay_segment = None;
        self.gameplay_summary_cache = None;
        self.focused_summary_cache = None;
        let trimmed = self.csv_path_input.trim();
        let provider = PresentMonFrameCapture::from_path(trimmed);
        let filter_id = self
            .active_session
            .as_ref()
            .map(|s| &s.identity)
            .or(self.selected_candidate.as_ref());
        let thresholds = FrameSpikeThresholds::from(settings);
        self.csv_mtime_unix_ms = std::fs::metadata(trimmed)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as i64);
        self.frame_capture = provider.acquire_frames_with_thresholds(
            settings.presentmon_import_enabled,
            settings.effective_safe_mode(),
            filter_id,
            thresholds,
        );
        self.last_applied_thresholds = Some(thresholds);
        self.selected_spike_idx = None;
        self.selected_episode_idx = None;
        self.selected_episode_id = None;
        self.stutter_show_all = false;
        self.recompute_gameplay_summary(thresholds, None);
    }

    /// Disjoint-borrow helper selecting the active display summary across Full Session, Manual
    /// Gameplay Segment, and Focus-Aware Gameplay scopes.
    pub fn select_display_summary<'a>(
        scope: AnalysisScope,
        full_summary: &'a FrameStatsSummary,
        gp: Option<&'a FrameStatsSummary>,
        focused: Option<&'a FrameStatsSummary>,
    ) -> (&'a FrameStatsSummary, Option<&'a FrameStatsSummary>, bool) {
        match (scope, gp, focused) {
            (AnalysisScope::FocusedGameplay, gp_opt, Some(f)) if f.frame_count > 0 => {
                (f, gp_opt, false)
            }
            (AnalysisScope::FocusedGameplay, gp_opt, Some(_)) => (full_summary, gp_opt, true),
            (AnalysisScope::FocusedGameplay, gp_opt, None) => (full_summary, gp_opt, false),
            (AnalysisScope::GameplayOnly, Some(g), _) if g.frame_count > 0 => (g, Some(g), false),
            (AnalysisScope::GameplayOnly, Some(g), _) => (full_summary, Some(g), true),
            // V6.5: never substitute Focused Gameplay values under the Manual Segment label. With
            // no marked segment, fall back to Full Session and flag the fallback explicitly so
            // the UI labels it with `effective_display_scope`.
            (AnalysisScope::GameplayOnly, None, _) => (full_summary, None, true),
            (AnalysisScope::CompareBoth, g_opt, f_opt) => (
                f_opt.filter(|f| f.frame_count > 0).unwrap_or(full_summary),
                g_opt,
                false,
            ),
            (AnalysisScope::FullSession, g_opt, _) => (full_summary, g_opt, false),
        }
    }

    /// Returns the scope whose numbers are ACTUALLY displayed for a requested scope, so labels
    /// always match their calculation scope (no silent cross-scope substitution).
    pub fn effective_display_scope(
        scope: AnalysisScope,
        gp: Option<&FrameStatsSummary>,
        focused: Option<&FrameStatsSummary>,
    ) -> AnalysisScope {
        let has_gp = gp.is_some_and(|g| g.frame_count > 0);
        let has_focused = focused.is_some_and(|f| f.frame_count > 0);
        match scope {
            AnalysisScope::FocusedGameplay | AnalysisScope::CompareBoth if has_focused => {
                AnalysisScope::FocusedGameplay
            }
            AnalysisScope::GameplayOnly if has_gp => AnalysisScope::GameplayOnly,
            _ => AnalysisScope::FullSession,
        }
    }

    /// Returns the active display summary for the selected `AnalysisScope`, plus an optional
    /// gameplay-segment summary when comparing or isolating gameplay.
    pub fn active_display_summary<'a>(
        &'a self,
        full_summary: &'a FrameStatsSummary,
    ) -> (&'a FrameStatsSummary, Option<&'a FrameStatsSummary>, bool) {
        Self::select_display_summary(
            self.analysis_scope,
            full_summary,
            self.gameplay_summary_cache.as_ref(),
            self.focused_summary_cache.as_ref(),
        )
    }

    /// Returns a validated CSV/live capture start Unix timestamp in ms only when alignment is genuine:
    /// - When a live PresentMon capture is anchored (`live_capture_started_unix_ms`), returns that exact anchor.
    /// - `Unaligned` always returns `None` (never guesses).
    /// - `AnchorToSessionStart` aligns CSV t=0s with `session.session_start_unix_ms`.
    /// - `AutoFileMtime` uses `mtime - duration_ms` ONLY when the file modification timestamp lies
    ///   inside `[session_start - 5s, session_end + 60s]` and estimated start is near session start.
    pub fn resolved_csv_anchor_ms(
        &self,
        session: Option<&GameSession>,
        duration_s: f64,
    ) -> Option<i64> {
        if let Some(live_start) = self.live_capture_started_unix_ms {
            return Some(live_start);
        }
        let sess = session?;
        match self.csv_alignment {
            CsvTimestampAlignment::Unaligned => None,
            CsvTimestampAlignment::AnchorToSessionStart => Some(sess.session_start_unix_ms),
            CsvTimestampAlignment::AutoFileMtime => {
                let mtime_ms = self.csv_mtime_unix_ms?;
                let end_bound = sess.ended_at_unix_ms.unwrap_or(sess.last_seen_unix_ms) + 60_000;
                if mtime_ms < sess.session_start_unix_ms - 5_000 || mtime_ms > end_bound {
                    return None;
                }
                let est_start = mtime_ms.saturating_sub(
                    crate::diagnostics::game_perf::seconds_to_ms_saturated(duration_s.max(0.0)),
                );
                if est_start < sess.session_start_unix_ms.saturating_sub(30_000) {
                    None
                } else {
                    Some(est_start)
                }
            }
        }
    }
}

fn identity_from_proc(p: &ProcessTelemetry) -> TrackedGameIdentity {
    TrackedGameIdentity {
        pid: p.pid,
        name: p.name.clone(),
        start_time_secs: p.start_time_secs,
        exe_path: p.exe_path.clone(),
    }
}

fn start_tracking(
    state: &mut GameDetectiveState,
    identity: TrackedGameIdentity,
    cmd_tx: &Sender<CollectorCommand>,
    now_ms: i64,
) {
    if state
        .active_session
        .as_ref()
        .is_some_and(|s| s.is_active && s.identity == identity)
    {
        return;
    }
    let switched_process = state.active_session.as_ref().map(|s| &s.identity) != Some(&identity);
    let already_finalized = state.active_session.as_ref().is_some_and(|s| {
        s.ended_at_unix_ms.is_some()
            && !state.needs_finalize_current
            && state
                .smart_auto
                .handled_runs
                .get(&SmartAutoRunKey::from_identity(&s.identity))
                .is_some_and(|r| r.finalized)
    });
    if switched_process && state.active_session.is_some() && !already_finalized {
        state.queue_outgoing_session(now_ms, &[], &[], None);
    }
    let cd = state.focus_timeline.cooldown_s;
    state.clear_capture_and_focus_state(switched_process);
    state
        .focus_timeline
        .reset_for_identity(Some(identity.clone()), cd);
    state.smart_auto.clear_manual_stop(&identity);
    state.smart_auto.active_run_is_auto = false;
    state.smart_auto.anomaly_detected_current = false;
    let _ = cmd_tx.try_send(CollectorCommand::TrackGameProcess(Some(identity.clone())));
    state.selected_candidate = Some(identity.clone());
    state.active_session = Some(GameSession::start(identity, now_ms));
    state.manual_snapshot_ts_ms = None;
    state.auto_select_empty = false;
    state.needs_finalize_current = true;
}

pub(crate) fn crash_tone(cat: GameCrashCategory) -> SeverityTone {
    match cat {
        GameCrashCategory::FullOsFreezeOrUnexpectedReboot => SeverityTone::Critical,
        GameCrashCategory::GpuDriverResetTdr => SeverityTone::Critical,
        GameCrashCategory::GameApplicationCrash => SeverityTone::Warn,
        GameCrashCategory::GameApplicationHang => SeverityTone::Warn,
        GameCrashCategory::LiveMonitoringNoIncident => SeverityTone::Ok,
        GameCrashCategory::ProcessExitedNoFaultLogged => SeverityTone::Info,
        GameCrashCategory::StoppedByUserNoIncident | GameCrashCategory::InsufficientEvidence => {
            SeverityTone::Neutral
        }
    }
}

pub(crate) fn format_duration_hms(duration_ms: i64) -> String {
    let total_secs = (duration_ms / 1000).max(0);
    let hours = total_secs / 3600;
    let mins = (total_secs % 3600) / 60;
    let secs = total_secs % 60;
    format!("{hours:02}:{mins:02}:{secs:02}")
}

/// Backward-compatible entry point taking `&AppSettings` (used cleanly by layout tests).
pub fn render_game_detective_screen(
    ui: &mut Ui,
    state: &mut GameDetectiveState,
    settings: &AppSettings,
    history: &[TelemetryFrame],
    events: &[WindowsSystemEvent],
    cmd_tx: &Sender<CollectorCommand>,
    navigate_tab: &mut Option<ScreenTab>,
) {
    let mut local_settings = settings.clone();
    render_game_detective_screen_full(
        ui,
        state,
        &mut local_settings,
        history,
        events,
        None,
        cmd_tx,
        navigate_tab,
    );
}

/// Backward-compatible interactive entry point without explicit `WindowsEventQueryMetadata`.
pub fn render_game_detective_screen_with_settings(
    ui: &mut Ui,
    state: &mut GameDetectiveState,
    settings: &mut AppSettings,
    history: &[TelemetryFrame],
    events: &[WindowsSystemEvent],
    cmd_tx: &Sender<CollectorCommand>,
    navigate_tab: &mut Option<ScreenTab>,
) {
    render_game_detective_screen_full(
        ui,
        state,
        settings,
        history,
        events,
        None,
        cmd_tx,
        navigate_tab,
    );
}

fn handle_subpage_keyboard_shortcuts(ui: &Ui, state: &mut GameDetectiveState) {
    let pressed = ui.ctx().input(|i| {
        if !i.modifiers.alt {
            return None;
        }
        if i.key_pressed(egui::Key::Num1) {
            Some(GameSubPage::GameSelection)
        } else if i.key_pressed(egui::Key::Num2) {
            Some(GameSubPage::LiveFpsMonitor)
        } else if i.key_pressed(egui::Key::Num3) {
            Some(GameSubPage::GameplayAndStutters)
        } else if i.key_pressed(egui::Key::Num4) {
            Some(GameSubPage::HardwareCorrelation)
        } else if i.key_pressed(egui::Key::Num5) {
            Some(GameSubPage::CrashAndFreezeAnalysis)
        } else if i.key_pressed(egui::Key::Num6) {
            Some(GameSubPage::SessionSummaryAndReports)
        } else if i.key_pressed(egui::Key::Num7) {
            Some(GameSubPage::SessionHistory)
        } else if i.key_pressed(egui::Key::Num8) {
            Some(GameSubPage::CompareSessions)
        } else if i.key_pressed(egui::Key::ArrowRight) {
            Some(state.active_subpage.next())
        } else if i.key_pressed(egui::Key::ArrowLeft) {
            Some(state.active_subpage.prev())
        } else {
            None
        }
    });
    if let Some(target) = pressed {
        state.active_subpage = target;
    }
}

fn capture_action_allowed(state: &mut GameDetectiveState, now_wall_ms: i64) -> bool {
    if (now_wall_ms - state.last_capture_action_ms).abs() < 400 {
        return false;
    }
    state.last_capture_action_ms = now_wall_ms;
    true
}

fn simplified_capture_status(
    state: &GameDetectiveState,
    settings: &AppSettings,
    lang: Language,
) -> (SeverityTone, &'static str) {
    if state.active_session.is_none() {
        if state.viewed_saved_session.is_some() {
            return (
                SeverityTone::Info,
                tr_logical(lang, "Archive Viewing", "وضع الأرشيف"),
            );
        }
        return (
            SeverityTone::Neutral,
            tr_logical(lang, "Game Not Selected", "لم يتم اختيار لعبة"),
        );
    }
    if settings.effective_safe_mode() {
        return (
            SeverityTone::Warn,
            tr_logical(lang, "Safe Mode (Read-Only)", "الوضع الآمن (قراءة فقط)"),
        );
    }
    if state.live_capture_handle.is_some()
        || state.live_capture_state == LiveCaptureState::Capturing
    {
        return (
            SeverityTone::Ok,
            tr_logical(lang, "Monitoring FPS", "جاري مراقبة الفريمات"),
        );
    }
    if state.etw_permission_state.is_instant_fallback_available()
        && matches!(
            state.live_capture_state,
            LiveCaptureState::AccessDenied
                | LiveCaptureState::Ready
                | LiveCaptureState::Disabled
                | LiveCaptureState::Stopped
        )
    {
        return (
            SeverityTone::Warn,
            tr_logical(lang, "Instant Mode Available", "الوضع الفوري متاح"),
        );
    }
    match state.live_capture_state {
        LiveCaptureState::AccessDenied => (
            SeverityTone::Critical,
            tr_logical(lang, "Permission Required", "يتطلب صلاحية المسؤول"),
        ),
        LiveCaptureState::ProviderMissing
        | LiveCaptureState::Unsupported
        | LiveCaptureState::Error => (
            SeverityTone::Critical,
            tr_logical(lang, "Provider Unavailable", "أداة القياس غير متوفرة"),
        ),
        LiveCaptureState::Stopped => (
            SeverityTone::Warn,
            tr_logical(lang, "Capture Stopped", "توقفت المراقبة"),
        ),
        LiveCaptureState::Disabled
        | LiveCaptureState::Ready
        | LiveCaptureState::Starting
        | LiveCaptureState::Stopping
        | LiveCaptureState::Capturing => (
            SeverityTone::Info,
            tr_logical(lang, "Ready to Monitor", "جاهز للمراقبة"),
        ),
    }
}

fn sync_thresholds_and_focus_cooldown(
    state: &mut GameDetectiveState,
    settings: &AppSettings,
) -> FrameSpikeThresholds {
    let current_thresholds = FrameSpikeThresholds::from(settings);
    let current_cooldown = settings.sanitized_focus_transition_cooldown_s();
    let cooldown_changed = (state.focus_timeline.cooldown_s - current_cooldown).abs() > 1e-4;
    if cooldown_changed {
        state.focus_timeline.set_cooldown_s(current_cooldown);
        if let Some(ref mut seg) = state.gameplay_segment {
            seg.transition_cooldown_s = current_cooldown;
        }
    }
    if state.last_applied_thresholds != Some(current_thresholds) || cooldown_changed {
        let ring_evicted = match &state.frame_capture {
            FrameCaptureStatus::Available { samples, .. } => {
                state.full_aggregator.frame_count() > samples.len()
            }
            FrameCaptureStatus::Unavailable(_) => false,
        };
        if let FrameCaptureStatus::Available {
            samples,
            summary,
            has_dropped_column,
            ..
        } = &mut state.frame_capture
        {
            state.focus_timeline.annotate_samples(samples);
            let prev_distinct = summary.distinct_swap_chains;
            let prev_filtered = summary.secondary_swapchain_frames_filtered;
            **summary = if ring_evicted {
                state.full_aggregator.summary(current_thresholds)
            } else {
                summarize_frames_with_thresholds(samples, *has_dropped_column, current_thresholds)
            };
            summary.distinct_swap_chains = prev_distinct.max(summary.distinct_swap_chains);
            summary.secondary_swapchain_frames_filtered = prev_filtered;
            state.last_applied_thresholds = Some(current_thresholds);
            if state
                .selected_spike_idx
                .is_some_and(|i| i >= summary.spikes.len())
            {
                state.selected_spike_idx = None;
            }
            state.recompute_gameplay_summary(current_thresholds, None);
        }
    }
    current_thresholds
}

/// Full interactive renderer with V6.6 internal subnavigation and background capture continuity.
#[allow(clippy::too_many_arguments)]
pub fn render_game_detective_screen_full(
    ui: &mut Ui,
    state: &mut GameDetectiveState,
    settings: &mut AppSettings,
    history: &[TelemetryFrame],
    events: &[WindowsSystemEvent],
    event_meta: Option<&WindowsEventQueryMetadata>,
    cmd_tx: &Sender<CollectorCommand>,
    navigate_tab: &mut Option<ScreenTab>,
) {
    render_game_detective_screen_with_store(
        ui,
        state,
        settings,
        history,
        events,
        event_meta,
        cmd_tx,
        navigate_tab,
        None,
    );
}

/// Interactive Game Performance Detective renderer with V6.10 persistent session store support.
#[allow(clippy::too_many_arguments)]
pub fn render_game_detective_screen_with_store(
    ui: &mut Ui,
    state: &mut GameDetectiveState,
    settings: &mut AppSettings,
    history: &[TelemetryFrame],
    events: &[WindowsSystemEvent],
    event_meta: Option<&WindowsEventQueryMetadata>,
    cmd_tx: &Sender<CollectorCommand>,
    navigate_tab: &mut Option<ScreenTab>,
    mut session_store: Option<&mut GameSessionStore>,
) {
    let lang = settings.language;
    let view_mode = settings.view_mode;
    let tick_ms = history
        .last()
        .map(|f| f.timestamp_unix_ms)
        .unwrap_or_else(|| chrono::Utc::now().timestamp_millis());

    // Keep PresentMon live capture, focus tracking, and threshold summaries live across all subpages.
    state.drain_live_capture(settings, tick_ms);
    state.sync_provider_state(settings);
    let current_thresholds = sync_thresholds_and_focus_cooldown(state, settings);
    if state.live_capture_handle.is_some() {
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(120));
    }

    handle_subpage_keyboard_shortcuts(ui, state);

    if let Some(store) = session_store.as_deref_mut() {
        state.flush_pending_feedback(store);
    }
    let current_session_id = state
        .viewed_saved_session
        .as_ref()
        .map(|r| r.summary.session_id.clone())
        .or_else(|| state.active_persist_session_id.clone());
    let feedback_snapshot: Option<BTreeMap<String, UserStutterFeedbackEntry>> =
        match (session_store.as_deref(), current_session_id.as_deref()) {
            (Some(store), Some(sid)) => store.session_feedback(sid).cloned(),
            _ => None,
        };
    let saved_disk_snapshot: Vec<DiskLatencySample> = match (
        session_store.as_deref(),
        state
            .viewed_saved_session
            .as_ref()
            .map(|r| r.summary.session_id.as_str()),
    ) {
        (Some(store), Some(sid)) => store.session_disk_latency(sid).to_vec(),
        _ => Vec::new(),
    };
    let effective_telemetry = state.build_effective_telemetry_view(history);

    let anchor_ms = match &state.frame_capture {
        FrameCaptureStatus::Available { summary, .. } => {
            state.resolved_csv_anchor_ms(state.active_session.as_ref(), summary.duration_s)
        }
        FrameCaptureStatus::Unavailable(_) => None,
    };
    let mut correlated_spikes: Vec<CorrelatedFrameSpike> =
        match (&state.frame_capture, state.active_session.as_ref()) {
            (FrameCaptureStatus::Available { summary, .. }, Some(session)) => {
                let (active_sum, _, _) = GameDetectiveState::select_display_summary(
                    state.analysis_scope,
                    summary,
                    state.gameplay_summary_cache.as_ref(),
                    state.focused_summary_cache.as_ref(),
                );
                correlate_spikes_with_telemetry(
                    &active_sum.spikes,
                    &effective_telemetry,
                    anchor_ms,
                    &session.identity,
                )
            }
            _ => Vec::new(),
        };
    let (mut correlated_episodes, stutter_diag_summary): (
        Vec<CorrelatedStutterEpisode>,
        Option<SessionStutterDiagnosisSummary>,
    ) = match (&state.frame_capture, state.active_session.as_ref()) {
        (FrameCaptureStatus::Available { summary, .. }, Some(session)) => {
            let (active_sum, _, _) = GameDetectiveState::select_display_summary(
                state.analysis_scope,
                summary,
                state.gameplay_summary_cache.as_ref(),
                state.focused_summary_cache.as_ref(),
            );
            let cache_key = StutterCacheKey {
                pid: session.identity.pid,
                start_time_secs: session.identity.start_time_secs,
                scope: state.analysis_scope,
                episode_count: active_sum.stutter_episodes.len(),
                frame_count: active_sum.frame_count,
                telemetry_count: effective_telemetry.len()
                    + state.session_disk_latency_buffer.len(),
                last_telemetry_ms: effective_telemetry.last().map(|f| f.timestamp_unix_ms),
                anchor_ms,
                events_count: events.len(),
            };
            let cache_hit = state
                .live_stutter_cache
                .as_ref()
                .filter(|c| c.key == cache_key)
                .map(|c| (c.episodes.clone(), c.summary.clone()));
            if let Some((eps, diag_sum)) = cache_hit {
                (eps, Some(diag_sum))
            } else {
                let mut eps = correlate_episodes_with_telemetry_and_events(
                    &active_sum.stutter_episodes,
                    &effective_telemetry,
                    events,
                    anchor_ms,
                    &session.identity,
                    false,
                );
                attach_disk_latency_to_correlated(
                    &mut eps,
                    &mut correlated_spikes,
                    &state.session_disk_latency_buffer,
                );
                let hw_agg = GameTelemetryAggregates::from_telemetry_frames(&effective_telemetry);
                let diag_sum =
                    build_session_stutter_diagnosis_summary(active_sum, &eps, &hw_agg, false)
                        .with_session_frames_culprits(
                            &eps,
                            &effective_telemetry,
                            &session.identity,
                        );
                state.live_stutter_cache = Some(CachedStutterCorrelation {
                    key: cache_key,
                    episodes: eps.clone(),
                    summary: diag_sum.clone(),
                });
                (eps, Some(diag_sum))
            }
        }
        _ => {
            state.live_stutter_cache = None;
            (Vec::new(), None)
        }
    };
    attach_disk_latency_to_correlated(
        &mut correlated_episodes,
        &mut correlated_spikes,
        &state.session_disk_latency_buffer,
    );

    // Always compute/refresh session diagnosis when an active session exists so crash evidence
    // stays synchronized even while browsing other subpages.
    let diagnosis_opt: Option<(GameSession, GameCrashDiagnosis)> =
        state.active_session.clone().map(|session| {
            let mut diagnosis =
                diagnose_game_session_with_meta(&session, history, events, event_meta);
            for item in &correlated_spikes {
                if let Some(ts_ms) = item.estimated_unix_ms {
                    let cand_en = item.cause_candidate.label(Language::English);
                    let cand_ar = item.cause_candidate.label(Language::Arabic);
                    diagnosis.timeline.push(GameTimelineEntry {
                        timestamp_unix_ms: ts_ms,
                        kind: TimelineEntryKind::FrameSpike,
                        title_en: format!(
                            "Frame Spike {:.1} ms (t+{:.2}s)",
                            item.spike.frame_time_ms, item.spike.time_s
                        ),
                        title_ar: format!(
                            "قفزة تقطيع {:.1} ms (عند {:.2}ث)",
                            item.spike.frame_time_ms, item.spike.time_s
                        ),
                        detail_en: match item.metrics.as_ref() {
                            Some(m) => format!(
                                "Baseline {:.1} ms | {} | CPU {:.1}% | RAM {:.1}%{}",
                                item.spike.baseline_ms,
                                cand_en,
                                m.cpu_avg_pct,
                                m.ram_pct,
                                m.gpu_util_pct
                                    .map(|g| format!(" | GPU {:.0}%", g))
                                    .unwrap_or_default()
                            ),
                            None => format!(
                                "Baseline {:.1} ms | {} (no telemetry sample)",
                                item.spike.baseline_ms, cand_en
                            ),
                        },
                        detail_ar: match item.metrics.as_ref() {
                            Some(m) => format!(
                                "الوسيط {:.1} ms | {} | المعالج {:.1}% | الرام {:.1}%{}",
                                item.spike.baseline_ms,
                                cand_ar,
                                m.cpu_avg_pct,
                                m.ram_pct,
                                m.gpu_util_pct
                                    .map(|g| format!(" | الرسوميات {:.0}%", g))
                                    .unwrap_or_default()
                            ),
                            None => format!(
                                "الوسيط {:.1} ms | {} (لا توجد عينة عتاد متزامنة)",
                                item.spike.baseline_ms, cand_ar
                            ),
                        },
                    });
                }
            }
            diagnosis.timeline.sort_by_key(|t| t.timestamp_unix_ms);
            state.last_diagnosis = Some(diagnosis.clone());
            (session, diagnosis)
        });

    // Top Status Strip & Quick Action Bar
    render_tab15_status_strip(ui, state, settings, history, cmd_tx, tick_ms);
    ui.add_space(6.0);

    // Interactive 8-Page Internal Subnavigation Bar
    render_tab15_subnav_bar(ui, state, settings, diagnosis_opt.as_ref().map(|(_, d)| d));
    ui.add_space(6.0);

    // V6.10 Explicit Mode Banner (Live Session vs Read-Only Archive + Quota Warnings)
    crate::ui::screens_game_history::render_session_mode_banner(
        ui,
        state,
        session_store.as_deref_mut(),
        settings,
        tick_ms,
    );
    ui.add_space(4.0);

    // Selected Subpage Body (strictly isolated: only the selected subpage is rendered)
    let active_page = state.active_subpage;
    let viewed_saved = state.viewed_saved_session.clone();
    ui.push_id(
        ("tab15_subpage_view", active_page, viewed_saved.is_some()),
        |ui| {
            if let Some(ref saved_record) = viewed_saved {
                if matches!(
                    active_page,
                    GameSubPage::LiveFpsMonitor
                        | GameSubPage::GameplayAndStutters
                        | GameSubPage::HardwareCorrelation
                        | GameSubPage::CrashAndFreezeAnalysis
                        | GameSubPage::SessionSummaryAndReports
                ) {
                    crate::ui::screens_game_history::render_saved_session_subpage_view(
                        ui,
                        active_page,
                        state,
                        saved_record,
                        events,
                        &saved_disk_snapshot,
                        feedback_snapshot.as_ref(),
                        settings,
                    );
                    return;
                }
            }
            match active_page {
                GameSubPage::GameSelection => {
                    render_subpage_game_selection(
                        ui,
                        state,
                        lang,
                        view_mode,
                        &effective_telemetry,
                        cmd_tx,
                    );
                }
                GameSubPage::LiveFpsMonitor => {
                    render_subpage_live_fps_monitor(
                        ui,
                        state,
                        settings,
                        &effective_telemetry,
                        stutter_diag_summary.as_ref(),
                        anchor_ms,
                        tick_ms,
                        current_thresholds,
                        cmd_tx,
                        navigate_tab,
                    );
                }
                GameSubPage::GameplayAndStutters => {
                    render_subpage_gameplay_and_stutters(
                        ui,
                        state,
                        settings,
                        &correlated_spikes,
                        &correlated_episodes,
                        &effective_telemetry,
                        events,
                        current_session_id.as_deref(),
                        feedback_snapshot.as_ref(),
                        stutter_diag_summary.as_ref(),
                        anchor_ms,
                        current_thresholds,
                    );
                }
                GameSubPage::HardwareCorrelation => {
                    render_subpage_hardware_correlation(
                        ui,
                        state,
                        diagnosis_opt.as_ref(),
                        &correlated_spikes,
                        anchor_ms,
                        lang,
                        view_mode,
                        &effective_telemetry,
                    );
                }
                GameSubPage::CrashAndFreezeAnalysis => {
                    render_subpage_crash_and_freeze(
                        ui,
                        state,
                        diagnosis_opt.as_ref(),
                        &correlated_spikes,
                        &effective_telemetry,
                        cmd_tx,
                        lang,
                        view_mode,
                    );
                }
                GameSubPage::SessionSummaryAndReports => {
                    render_subpage_session_summary_and_reports(
                        ui,
                        state,
                        diagnosis_opt.as_ref(),
                        &effective_telemetry,
                        tick_ms,
                        lang,
                        view_mode,
                    );
                }
                GameSubPage::SessionHistory => {
                    crate::ui::screens_game_history::render_subpage_session_history(
                        ui,
                        state,
                        session_store,
                        settings,
                        tick_ms,
                    );
                }
                GameSubPage::CompareSessions => {
                    crate::ui::screens_game_history::render_subpage_compare_sessions(
                        ui,
                        state,
                        session_store,
                        settings,
                    );
                }
            }
        },
    );
}

fn resolve_attachable_game_identity(
    state: &GameDetectiveState,
    history: &[TelemetryFrame],
) -> Option<TrackedGameIdentity> {
    if state
        .active_session
        .as_ref()
        .is_some_and(|s| s.is_active && s.identity.pid > 0)
    {
        return None;
    }
    state
        .smart_auto
        .detected_game
        .as_ref()
        .map(|d| d.identity.clone())
        .or_else(|| {
            let procs = history
                .last()
                .map(|f| f.top_processes.as_slice())
                .unwrap_or(&[]);
            select_auto_game_candidate(procs, std::process::id()).map(|p| identity_from_proc(&p))
        })
}

fn trigger_instant_elevated_capture(
    state: &mut GameDetectiveState,
    settings: &mut AppSettings,
    attachable_identity: Option<TrackedGameIdentity>,
    cmd_tx: &Sender<CollectorCommand>,
    tick_ms: i64,
) {
    if settings.effective_safe_mode() {
        state.live_capture_is_elevated = false;
        state.live_capture_state = LiveCaptureState::Disabled;
        state.live_capture_detail = tr_logical(
            settings.language,
            "Blocked by Safe Mode",
            "محظور بواسطة الوضع الآمن",
        )
        .to_owned();
        return;
    }
    let has_active_game = state
        .active_session
        .as_ref()
        .is_some_and(|s| s.is_active && s.identity.pid > 0);
    if !has_active_game {
        if let Some(id) = attachable_identity {
            start_tracking(state, id, cmd_tx, tick_ms);
        }
    }
    if let Some(ref s) = state.active_session {
        state.smart_auto.clear_manual_stop(&s.identity);
        state.smart_auto.status_reason = None;
    }
    state.live_capture_notice = None;
    settings.presentmon_live_capture_enabled = true;
    state.auto_detect_provider(settings);
    state.start_live_capture_elevated_instant(settings, tick_ms);
}

fn simple_view_single_status_badge(
    state: &GameDetectiveState,
    settings: &AppSettings,
    lang: Language,
) -> (SeverityTone, &'static str) {
    if state.viewed_saved_session.is_some() {
        return (SeverityTone::Info, tr_logical(lang, "Archive", "أرشيف"));
    }
    if settings.effective_safe_mode() {
        return (
            SeverityTone::Warn,
            tr_logical(lang, "Safe Mode", "الوضع الآمن"),
        );
    }
    if state.live_capture_handle.is_some()
        || state.live_capture_state == LiveCaptureState::Capturing
    {
        return (
            SeverityTone::Ok,
            tr_logical(lang, "Recording FPS", "جارٍ تسجيل FPS"),
        );
    }
    if state.should_offer_instant_fps_fallback(settings) {
        return (
            SeverityTone::Warn,
            tr_logical(lang, "Instant Mode Available", "الوضع الفوري متاح"),
        );
    }
    (SeverityTone::Info, tr_logical(lang, "Ready", "جاهز"))
}

fn render_tab15_status_strip(
    ui: &mut Ui,
    state: &mut GameDetectiveState,
    settings: &mut AppSettings,
    history: &[TelemetryFrame],
    cmd_tx: &Sender<CollectorCommand>,
    tick_ms: i64,
) {
    let lang = settings.language;
    let view_mode = settings.view_mode;
    let now_wall_ms = chrono::Utc::now().timestamp_millis();
    let is_fps_subpage = state.active_subpage == GameSubPage::LiveFpsMonitor;

    status_strip_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            if !view_mode.is_advanced() {
                // Clean, uncluttered single-row Simple View header:
                // [Game Icon + Game Name] + 1 clear status badge + concise Avg / 1% Low summary
                let (simple_tone, simple_badge) =
                    simple_view_single_status_badge(state, settings, lang);
                rtl::row_wrapped(ui, lang, |ui| {
                    if let Some(ref saved) = state.viewed_saved_session {
                        let friendly = crate::ui::app_names::resolve_friendly_app_name(
                            saved.summary.exe_path.as_deref(),
                            &saved.summary.game_name,
                        );
                        crate::ui::icons::draw_process_icon(
                            ui,
                            saved.summary.exe_path.as_deref(),
                            &saved.summary.game_name,
                            true,
                            22.0,
                        );
                        crate::ui::app_names::render_friendly_name_stacked(
                            ui,
                            lang,
                            &friendly,
                            Palette::TEXT_PRIMARY,
                        );
                    } else if let Some(ref session) = state.active_session {
                        let friendly = crate::ui::app_names::resolve_friendly_app_name(
                            Some(session.identity.exe_path.as_str()),
                            &session.identity.name,
                        );
                        crate::ui::icons::draw_process_icon(
                            ui,
                            Some(session.identity.exe_path.as_str()),
                            &session.identity.name,
                            true,
                            22.0,
                        );
                        crate::ui::app_names::render_friendly_name_stacked(
                            ui,
                            lang,
                            &friendly,
                            Palette::TEXT_PRIMARY,
                        );
                    } else if let Some(ref det) = state.smart_auto.detected_game {
                        let friendly = crate::ui::app_names::resolve_friendly_app_name(
                            Some(det.identity.exe_path.as_str()),
                            &det.identity.name,
                        );
                        crate::ui::icons::draw_process_icon(
                            ui,
                            Some(det.identity.exe_path.as_str()),
                            &det.identity.name,
                            true,
                            22.0,
                        );
                        crate::ui::app_names::render_friendly_name_stacked(
                            ui,
                            lang,
                            &friendly,
                            Palette::TEXT_PRIMARY,
                        );
                    } else {
                        rtl::strong(
                            ui,
                            lang,
                            TextKey::GameHeading.logical(lang),
                            Palette::ACCENT_CYAN,
                        );
                    }
                    rtl::pill(ui, lang, simple_tone, simple_badge);
                    if let FrameCaptureStatus::Available { summary, .. } = &state.frame_capture {
                        let foc_ref = state
                            .focused_summary_cache
                            .as_ref()
                            .filter(|f| f.frame_count > 0)
                            .unwrap_or(summary);
                        if foc_ref.frame_count > 0 {
                            let fps_pill = if lang == Language::Arabic {
                                let avg_iso = crate::ui::i18n::isolate_ltr(&format!(
                                    "{:.0} FPS",
                                    foc_ref.avg_fps
                                ));
                                let low1_iso = crate::ui::i18n::isolate_ltr(&format!(
                                    "{:.0} FPS",
                                    foc_ref.canonical_1_pct_low_fps().unwrap_or(foc_ref.avg_fps)
                                ));
                                format!(
                                    "المعدل: {avg_iso} | أدنى {}: {low1_iso}",
                                    crate::ui::i18n::isolate_ltr("1%")
                                )
                            } else {
                                format!(
                                    "Avg {:.0} FPS | 1% Low {:.0} FPS",
                                    foc_ref.avg_fps,
                                    foc_ref.canonical_1_pct_low_fps().unwrap_or(foc_ref.avg_fps)
                                )
                            };
                            rtl::small(ui, lang, &fps_pill, Palette::ACCENT_EMERALD);
                        }
                    }
                });

                // Never duplicate the Sign-Out Pending / Instant Mode callout when the FPS sub-tab
                // is already visible (it renders the single unified callout inside FPS), and hide
                // it automatically while actively capturing.
                if !is_fps_subpage && state.should_offer_instant_fps_fallback(settings) {
                    let has_active_game = state
                        .active_session
                        .as_ref()
                        .is_some_and(|s| s.is_active && s.identity.pid > 0);
                    let attachable = resolve_attachable_game_identity(state, history);
                    let can_launch_now = has_active_game || attachable.is_some();
                    ui.add_space(6.0);
                    subcard_frame(false)
                        .stroke(egui::Stroke::new(1.0, Palette::ACCENT_PURPLE))
                        .show(ui, |ui| {
                            rtl::card_scope(ui, lang, |ui| {
                                rtl::row_wrapped(ui, lang, |ui| {
                                    rtl::small(
                                        ui,
                                        lang,
                                        tr_logical(
                                            lang,
                                            INSTANT_FPS_EXPLANATION_EN,
                                            INSTANT_FPS_EXPLANATION_AR,
                                        ),
                                        Palette::TEXT_SECONDARY,
                                    );
                                    if rtl::button_styled_with_min_width(
                                        ui,
                                        lang,
                                        ButtonVariant::Primary,
                                        tr_logical(
                                            lang,
                                            INSTANT_FPS_BUTTON_EN,
                                            INSTANT_FPS_BUTTON_AR,
                                        ),
                                        false,
                                        can_launch_now,
                                        None,
                                        Some(tr_logical(
                                            lang,
                                            "Launch or select a running game first to start live FPS capture",
                                            "شغّل لعبة أو اختر لعبة قيد التشغيل أولاً لبدء قياس الفريمات",
                                        )),
                                        Some(210.0),
                                    )
                                    .clicked()
                                        && capture_action_allowed(state, now_wall_ms)
                                    {
                                        trigger_instant_elevated_capture(
                                            state, settings, attachable, cmd_tx, tick_ms,
                                        );
                                    }
                                });
                            });
                        });
                }
                return;
            }

            // Advanced View: full forensic header and detailed indicator pills
            let (badge_tone, badge_text) = simplified_capture_status(state, settings, lang);
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::strong(
                    ui,
                    lang,
                    TextKey::GameHeading.logical(lang),
                    Palette::ACCENT_CYAN,
                );
                rtl::pill(ui, lang, badge_tone, badge_text);
                if state.live_capture_handle.is_some() && state.live_capture_is_elevated {
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Info,
                        tr_logical(lang, "Instant Mode (UAC)", "الوضع الفوري (UAC)"),
                    );
                }
                for (ind_tone, ind_text) in state.smart_auto_indicators(settings, lang, tick_ms) {
                    rtl::pill(ui, lang, ind_tone, ind_text);
                }
                if state.viewed_saved_session.is_none() && state.active_session.is_some() {
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Ok,
                        tr_logical(lang, "LIVE SESSION", "جلسة حية"),
                    );
                }

                if let Some(ref session) = state.active_session {
                    let friendly = crate::ui::app_names::resolve_friendly_app_name(
                        Some(session.identity.exe_path.as_str()),
                        &session.identity.name,
                    );
                    crate::ui::icons::draw_process_icon(
                        ui,
                        Some(session.identity.exe_path.as_str()),
                        &session.identity.name,
                        true,
                        18.0,
                    );
                    let game_lbl = if friendly.should_show_exe_subtitle() {
                        format!(
                            "{} ({} • PID {})",
                            friendly.display_name,
                            friendly.exe_filename.as_deref().unwrap_or(&session.identity.name),
                            session.identity.pid
                        )
                    } else {
                        format!("{} (PID {})", friendly.display_name, session.identity.pid)
                    };
                    rtl::pill(ui, lang, SeverityTone::Info, &game_lbl);
                }

                if let FrameCaptureStatus::Available { summary, .. } = &state.frame_capture {
                    let foc_ref = state
                        .focused_summary_cache
                        .as_ref()
                        .filter(|f| f.frame_count > 0)
                        .unwrap_or(summary);
                    let fps_pill = if lang == Language::Arabic {
                        format!(
                            "المعدل {:.0} FPS | 1% {:.0}",
                            foc_ref.avg_fps,
                            foc_ref.canonical_1_pct_low_fps().unwrap_or(foc_ref.avg_fps)
                        )
                    } else {
                        format!(
                            "Avg {:.0} FPS | 1% {:.0}",
                            foc_ref.avg_fps,
                            foc_ref.canonical_1_pct_low_fps().unwrap_or(foc_ref.avg_fps)
                        )
                    };
                    rtl::pill(ui, lang, SeverityTone::Ok, &fps_pill);
                }

                if state.viewed_saved_session.is_some() {
                    return;
                }
                // Quick Primary Action aligned cleanly on the strip
                let has_active_game = state
                    .active_session
                    .as_ref()
                    .is_some_and(|s| s.is_active && s.identity.pid > 0);
                let is_capturing = state.live_capture_handle.is_some();

                if !has_active_game && state.viewed_saved_session.is_none() {
                    let latest_procs = history
                        .last()
                        .map(|f| f.top_processes.as_slice())
                        .unwrap_or(&[]);
                    let has_procs = !latest_procs.is_empty();
                    if let Some(det) = state.smart_auto.detected_game.clone() {
                        let can_start = !settings.effective_safe_mode();
                        if rtl::button_styled(
                            ui,
                            lang,
                            ButtonVariant::Primary,
                            TextKey::GameBtnStartLiveCapture.logical(lang),
                            false,
                            can_start,
                            Some(tr_logical(
                                lang,
                                "Attach detected game and start live PresentMon FPS capture",
                                "ربط اللعبة المكتشفة وبدء التقاط الفريمات الحي عبر PresentMon",
                            )),
                            Some(tr_logical(
                                lang,
                                "Disabled while Safe Mode is active",
                                "معطّل أثناء تفعيل الوضع الآمن",
                            )),
                        )
                        .clicked()
                            && capture_action_allowed(state, now_wall_ms)
                        {
                            start_tracking(state, det.identity.clone(), cmd_tx, tick_ms);
                            state.smart_auto.clear_manual_stop(&det.identity);
                            state.smart_auto.status_reason = None;
                            settings.presentmon_live_capture_enabled = true;
                            state.auto_detect_provider(settings);
                            state.start_live_capture(settings, tick_ms);
                        }
                    } else if rtl::button_styled(
                        ui,
                        lang,
                        ButtonVariant::Primary,
                        TextKey::GameAutoSelectCandidate.logical(lang),
                        false,
                        has_procs,
                        Some(tr_logical(
                            lang,
                            "Automatically detect and track the highest-priority running game",
                            "اكتشاف اللعبة النشطة وتتبعها تلقائياً",
                        )),
                        Some(tr_logical(
                            lang,
                            "Waiting for process telemetry sample",
                            "بانتظار وصول قائمة العمليات",
                        )),
                    )
                    .clicked()
                    {
                        if let Some(top) =
                            select_auto_game_candidate(latest_procs, std::process::id())
                        {
                            start_tracking(state, identity_from_proc(&top), cmd_tx, tick_ms);
                        } else {
                            state.auto_select_empty = true;
                        }
                    }
                } else if is_capturing {
                    if rtl::button_styled(
                        ui,
                        lang,
                        ButtonVariant::Destructive,
                        TextKey::GameBtnStopLiveCapture.logical(lang),
                        false,
                        true,
                        Some(tr_logical(
                            lang,
                            "Stop PresentMon FPS streaming cleanly",
                            "إيقاف التقاط الفريمات الحي بأمان",
                        )),
                        None,
                    )
                    .clicked()
                        && capture_action_allowed(state, now_wall_ms)
                    {
                        state.stop_live_capture_manual();
                    }
                } else {
                    let can_start = !settings.effective_safe_mode();
                    let label = if !settings.presentmon_live_capture_enabled {
                        tr_logical(lang, "Start FPS Capture", "بدء قياس الفريمات")
                    } else {
                        TextKey::GameBtnStartLiveCapture.logical(lang)
                    };
                    if rtl::button_styled(
                        ui,
                        lang,
                        ButtonVariant::Primary,
                        label,
                        false,
                        can_start,
                        Some(tr_logical(
                            lang,
                            "Start read-only PresentMon FPS monitoring for the active game",
                            "بدء مراقبة الفريمات الحية عبر PresentMon للعبة المختارة",
                        )),
                        Some(tr_logical(
                            lang,
                            "Disabled while Safe Mode is active",
                            "معطّل أثناء تفعيل الوضع الآمن",
                        )),
                    )
                    .clicked()
                        && capture_action_allowed(state, now_wall_ms)
                    {
                        if let Some(ref s) = state.active_session {
                            state.smart_auto.clear_manual_stop(&s.identity);
                            state.smart_auto.status_reason = None;
                        }
                        settings.presentmon_live_capture_enabled = true;
                        state.auto_detect_provider(settings);
                        state.start_live_capture(settings, tick_ms);
                    }
                }
            });
            if !is_fps_subpage && state.should_offer_instant_fps_fallback(settings) {
                let has_active_game = state
                    .active_session
                    .as_ref()
                    .is_some_and(|s| s.is_active && s.identity.pid > 0);
                let attachable = resolve_attachable_game_identity(state, history);
                let can_launch_now = has_active_game || attachable.is_some();
                let perm_tone = if state.etw_permission_state.is_instant_fallback_available() {
                    SeverityTone::Warn
                } else {
                    SeverityTone::Info
                };
                ui.add_space(6.0);
                subcard_frame(false)
                    .stroke(egui::Stroke::new(1.0, Palette::ACCENT_PURPLE))
                    .show(ui, |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            rtl::row_wrapped(ui, lang, |ui| {
                                rtl::pill(
                                    ui,
                                    lang,
                                    perm_tone,
                                    state.etw_permission_state.label_logical(lang),
                                );
                                if rtl::button_styled_with_min_width(
                                    ui,
                                    lang,
                                    ButtonVariant::Primary,
                                    tr_logical(lang, INSTANT_FPS_BUTTON_EN, INSTANT_FPS_BUTTON_AR),
                                    false,
                                    can_launch_now,
                                    Some(tr_logical(
                                        lang,
                                        INSTANT_FPS_EXPLANATION_EN,
                                        INSTANT_FPS_EXPLANATION_AR,
                                    )),
                                    Some(tr_logical(
                                        lang,
                                        "Launch or select a running game first to start live FPS capture",
                                        "شغّل لعبة أو اختر لعبة قيد التشغيل أولاً لبدء قياس الفريمات",
                                    )),
                                    Some(210.0),
                                )
                                .clicked()
                                    && capture_action_allowed(state, now_wall_ms)
                                {
                                    trigger_instant_elevated_capture(
                                        state, settings, attachable, cmd_tx, tick_ms,
                                    );
                                }
                                if state.etw_permission_state.needs_setup()
                                    && rtl::button_styled_with_min_width(
                                        ui,
                                        lang,
                                        ButtonVariant::Secondary,
                                        if state.setup_monitoring_busy {
                                            tr_logical(
                                                lang,
                                                "Completing Setup (check UAC)…",
                                                "جارٍ إكمال الإعداد (تحقق من UAC)…",
                                            )
                                        } else {
                                            tr_logical(
                                                lang,
                                                "One-Time Permission Setup",
                                                "إعداد الصلاحية لمرة واحدة",
                                            )
                                        },
                                        false,
                                        !state.setup_monitoring_busy
                                            && state.worker_verified_for_instant,
                                        Some(tr_logical(
                                            lang,
                                            "Adds your account to Performance Log Users so future Windows sessions record FPS automatically with zero UAC.",
                                            "يضيف حسابك إلى مجموعة Performance Log Users لتعمل مراقبة الإطارات تلقائياً بدون UAC في الجلسات القادمة.",
                                        )),
                                        Some(tr_logical(
                                            lang,
                                            "Requires PC Detective installed in Program Files",
                                            "يتطلب تثبيت PC Detective داخل Program Files",
                                        )),
                                        Some(180.0),
                                    )
                                    .clicked()
                                {
                                    state.request_setup_monitoring = true;
                                }
                            });
                            ui.add_space(4.0);
                            rtl::small(
                                ui,
                                lang,
                                tr_logical(
                                    lang,
                                    INSTANT_FPS_EXPLANATION_EN,
                                    INSTANT_FPS_EXPLANATION_AR,
                                ),
                                Palette::TEXT_SECONDARY,
                            );
                        });
                    });
            }
            if !is_fps_subpage {
                if let Some((ref notice_en, ref notice_ar)) = state.live_capture_notice {
                    ui.add_space(4.0);
                    rtl::small(
                        ui,
                        lang,
                        tr_logical(lang, notice_en, notice_ar),
                        Palette::ACCENT_CYAN,
                    );
                }
            }
            if state.live_capture_handle.is_none() {
                if let Some((ref reason_en, ref reason_ar)) = state.smart_auto.status_reason {
                    let msg = match lang {
                        Language::English => reason_en.as_str(),
                        Language::Arabic => reason_ar.as_str(),
                    };
                    let col = if matches!(
                        state.live_capture_state,
                        LiveCaptureState::AccessDenied
                            | LiveCaptureState::ProviderMissing
                            | LiveCaptureState::Unsupported
                            | LiveCaptureState::Error
                    ) && !state.etw_permission_state.is_instant_fallback_available()
                    {
                        Palette::ACCENT_ROSE
                    } else {
                        Palette::ACCENT_AMBER
                    };
                    ui.add_space(3.0);
                    rtl::small(ui, lang, msg, col);
                }
            }
        });
    });
}

fn render_tab15_subnav_bar(
    ui: &mut Ui,
    state: &mut GameDetectiveState,
    settings: &AppSettings,
    diagnosis: Option<&GameCrashDiagnosis>,
) {
    let lang = settings.language;
    let simple_view = !settings.view_mode.is_advanced();
    let compact_tabs = ui.available_width() < 780.0;

    subnav_bar_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                let is_saved_archive = state.viewed_saved_session.is_some();
                let visible_pages: &[GameSubPage] = if simple_view {
                    &GameSubPage::SIMPLE_PRIMARY
                } else {
                    &GameSubPage::ALL
                };
                for &page in visible_pages {
                    let selected = state.active_subpage == page;
                    let lbl = page.label_logical_for_mode(
                        lang,
                        simple_view || compact_tabs,
                        is_saved_archive,
                    );
                    if rtl::button_styled_with_min_width(
                        ui,
                        lang,
                        ButtonVariant::Tab,
                        lbl,
                        selected,
                        true,
                        Some(page.tooltip_logical_for_mode(lang, is_saved_archive)),
                        None,
                        Some(if compact_tabs { 72.0 } else { 96.0 }),
                    )
                    .clicked()
                    {
                        state.active_subpage = page;
                    }
                }
                if !simple_view {
                    if let Some(d) = diagnosis {
                        if d.has_confirmed_incident {
                            rtl::pill(
                                ui,
                                lang,
                                SeverityTone::Critical,
                                tr_logical(lang, "Crash Logged", "تم رصد عطل"),
                            );
                        }
                    }
                }
            });
        });
    });
}

fn render_subpage_game_selection(
    ui: &mut Ui,
    state: &mut GameDetectiveState,
    lang: Language,
    view_mode: UiViewMode,
    history: &[TelemetryFrame],
    cmd_tx: &Sender<CollectorCommand>,
) {
    render_process_selection_card(ui, state, lang, view_mode, history, cmd_tx);
    ui.add_space(6.0);
    if state.active_session.is_some() {
        subcard_frame(false).show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::small(
                        ui,
                        lang,
                        tr_logical(
                            lang,
                            "Game session is active. Switch to Live FPS Monitor to view FPS and frame-time graphs.",
                            "جلسة اللعبة نشطة. انتقل إلى مراقبة الفريمات لعرض المعدل الحي ورسوم زمن الإطار.",
                        ),
                        Palette::TEXT_SECONDARY,
                    );
                    if rtl::btn_primary(
                        ui,
                        lang,
                        tr_logical(lang, "Open Live FPS Monitor", "فتح مراقبة الفريمات"),
                        Some(GameSubPage::LiveFpsMonitor.tooltip_logical(lang)),
                    )
                    .clicked()
                    {
                        state.active_subpage = GameSubPage::LiveFpsMonitor;
                    }
                });
            });
        });
    } else if let Some((ref r_en, ref r_ar)) = state.smart_auto.status_reason {
        let title = if let Some(ref det) = state.smart_auto.detected_game {
            if lang == Language::Arabic {
                format!(
                    "تم اكتشاف: {} (PID {})",
                    det.identity.name, det.identity.pid
                )
            } else {
                format!("Detected: {} (PID {})", det.identity.name, det.identity.pid)
            }
        } else {
            TextKey::GameNoProcessSelectedTitle.logical(lang).to_owned()
        };
        let detail = match lang {
            Language::English => r_en.as_str(),
            Language::Arabic => r_ar.as_str(),
        };
        rtl::empty_state(ui, lang, SeverityTone::Warn, &title, detail);
    } else {
        rtl::empty_state(
            ui,
            lang,
            SeverityTone::Info,
            TextKey::GameNoProcessSelectedTitle.logical(lang),
            TextKey::GameNoProcessSelectedDetail.logical(lang),
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn render_subpage_live_fps_monitor(
    ui: &mut Ui,
    state: &mut GameDetectiveState,
    settings: &mut AppSettings,
    history: &[TelemetryFrame],
    stutter_diag_summary: Option<&SessionStutterDiagnosisSummary>,
    anchor_ms: Option<i64>,
    tick_ms: i64,
    current_thresholds: FrameSpikeThresholds,
    cmd_tx: &Sender<CollectorCommand>,
    navigate_tab: &mut Option<ScreenTab>,
) {
    let lang = settings.language;
    let view_mode = settings.view_mode;
    let now_wall_ms = chrono::Utc::now().timestamp_millis();

    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            if view_mode.is_advanced() {
                let (tone, badge) = simplified_capture_status(state, settings, lang);
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::subheading(
                        ui,
                        lang,
                        GameSubPage::LiveFpsMonitor.label_logical(lang, false),
                        Palette::ACCENT_CYAN,
                    );
                    rtl::pill(ui, lang, tone, badge);
                    if state.live_capture_handle.is_some() && state.live_capture_is_elevated {
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::Info,
                            tr_logical(lang, "Instant Mode (UAC)", "الوضع الفوري (UAC)"),
                        );
                    }
                    if let Some(info) = &state.validated_provider {
                        rtl::pill(ui, lang, SeverityTone::Ok, &info.ready_label(lang));
                    }
                });
                ui.add_space(4.0);
            }

            if settings.effective_safe_mode() {
                rtl::empty_state(
                    ui,
                    lang,
                    SeverityTone::Warn,
                    &FrameCaptureUnavailableReason::BlockedBySafeMode.localized_message(lang),
                    TextKey::GameFpsUnavailableDetail.logical(lang),
                );
                ui.add_space(6.0);
                if rtl::btn_secondary(
                    ui,
                    lang,
                    TextKey::Tab14Settings.logical(lang),
                    None,
                )
                .clicked()
                {
                    *navigate_tab = Some(ScreenTab::SettingsAndPerformance);
                }
                return;
            }

            let has_active_game = state
                .active_session
                .as_ref()
                .is_some_and(|s| s.is_active && s.identity.pid > 0);
            let attachable_identity = if !has_active_game {
                state
                    .smart_auto
                    .detected_game
                    .as_ref()
                    .map(|d| d.identity.clone())
                    .or_else(|| {
                        let procs = history
                            .last()
                            .map(|f| f.top_processes.as_slice())
                            .unwrap_or(&[]);
                        select_auto_game_candidate(procs, std::process::id())
                            .map(|p| identity_from_proc(&p))
                    })
            } else {
                None
            };
            let is_capturing = state.live_capture_handle.is_some();
            let offer_instant = state.should_offer_instant_fps_fallback(settings);

            // Primary Capture Controls Strip (minimal in Simple View to eliminate duplicate controls)
            let show_controls_strip = view_mode.is_advanced() || !offer_instant;
            if show_controls_strip {
                rtl::row_wrapped(ui, lang, |ui| {
                    let start_enabled =
                        (has_active_game || attachable_identity.is_some()) && !is_capturing;
                    if view_mode.is_advanced() || !is_capturing {
                        let start_lbl = if !settings.presentmon_live_capture_enabled {
                            tr_logical(
                                lang,
                                "Enable & Start Live FPS Monitoring",
                                "تفعيل وبدء مراقبة الإطارات الحية",
                            )
                        } else {
                            TextKey::GameBtnStartLiveCapture.logical(lang)
                        };
                        if rtl::button_styled(
                            ui,
                            lang,
                            ButtonVariant::Primary,
                            start_lbl,
                            false,
                            start_enabled,
                            Some(tr_logical(
                                lang,
                                "Launch PresentMon read-only live FPS capture for the selected or detected game",
                                "تشغيل مراقبة PresentMon الحية للقراءة فقط للعبة المختارة أو المكتشفة",
                            )),
                            Some(if !has_active_game && attachable_identity.is_none() {
                                tr_logical(
                                    lang,
                                    "Launch a game to start automatic FPS recording",
                                    "شغّل أي لعبة لبدء تسجيل الفريمات تلقائياً",
                                )
                            } else {
                                tr_logical(
                                    lang,
                                    "Monitoring is already running",
                                    "المراقبة قيد التشغيل بالفعل",
                                )
                            }),
                        )
                        .clicked()
                            && capture_action_allowed(state, now_wall_ms)
                        {
                            if !has_active_game {
                                if let Some(id) = attachable_identity.clone() {
                                    start_tracking(state, id, cmd_tx, tick_ms);
                                }
                            }
                            if let Some(ref s) = state.active_session {
                                state.smart_auto.clear_manual_stop(&s.identity);
                                state.smart_auto.status_reason = None;
                            }
                            settings.presentmon_live_capture_enabled = true;
                            state.auto_detect_provider(settings);
                            state.start_live_capture(settings, tick_ms);
                        }
                    }

                    if (view_mode.is_advanced() || is_capturing)
                        && rtl::button_styled(
                            ui,
                            lang,
                            ButtonVariant::Destructive,
                            TextKey::GameBtnStopLiveCapture.logical(lang),
                            false,
                            is_capturing,
                            Some(tr_logical(
                                lang,
                                "Stop PresentMon FPS capture",
                                "إيقاف التقاط الفريمات",
                            )),
                            Some(tr_logical(
                                lang,
                                "No active capture running",
                                "لا توجد مراقبة نشطة حالياً",
                            )),
                        )
                        .clicked()
                        && capture_action_allowed(state, now_wall_ms)
                    {
                        state.stop_live_capture_manual();
                    }

                    if view_mode.is_advanced()
                        && !has_active_game
                        && rtl::btn_secondary(
                            ui,
                            lang,
                            tr_logical(lang, "Go to Game Selection", "الانتقال لاختيار اللعبة"),
                            None,
                        )
                        .clicked()
                    {
                        state.active_subpage = GameSubPage::GameSelection;
                    }
                });
            }

            if offer_instant {
                ui.add_space(8.0);
                let can_launch_now = has_active_game || attachable_identity.is_some();
                let (card_title, perm_tone) =
                    if state.etw_permission_state.is_instant_fallback_available() {
                        (
                            tr_logical(
                                lang,
                                "Instant Live FPS Ready — No Restart Needed",
                                "القياس الفوري للفريمات جاهز — بدون إعادة تشغيل",
                            ),
                            SeverityTone::Warn,
                        )
                    } else {
                        (
                            tr_logical(
                                lang,
                                "Start Live FPS Now or Complete One-Time Setup",
                                "ابدأ قياس الفريمات الآن أو أكمل الإعداد لمرة واحدة",
                            ),
                            SeverityTone::Info,
                        )
                    };
                subcard_frame(false)
                    .stroke(egui::Stroke::new(1.1, Palette::ACCENT_PURPLE))
                    .show(ui, |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            rtl::row_wrapped(ui, lang, |ui| {
                                rtl::strong(ui, lang, card_title, Palette::ACCENT_PURPLE_SOFT);
                                rtl::pill(
                                    ui,
                                    lang,
                                    perm_tone,
                                    state.etw_permission_state.label_logical(lang),
                                );
                            });
                            ui.add_space(4.0);
                            rtl::small(
                                ui,
                                lang,
                                tr_logical(
                                    lang,
                                    INSTANT_FPS_EXPLANATION_EN,
                                    INSTANT_FPS_EXPLANATION_AR,
                                ),
                                Palette::TEXT_SECONDARY,
                            );
                            ui.add_space(8.0);
                            rtl::row_wrapped(ui, lang, |ui| {
                                if rtl::button_styled_with_min_width(
                                    ui,
                                    lang,
                                    ButtonVariant::Primary,
                                    tr_logical(lang, INSTANT_FPS_BUTTON_EN, INSTANT_FPS_BUTTON_AR),
                                    false,
                                    can_launch_now,
                                    Some(tr_logical(
                                        lang,
                                        INSTANT_FPS_EXPLANATION_EN,
                                        INSTANT_FPS_EXPLANATION_AR,
                                    )),
                                    Some(tr_logical(
                                        lang,
                                        "Select or launch a game first to start live FPS capture",
                                        "اختر لعبة أو شغّل لعبة أولاً لبدء قياس الفريمات",
                                    )),
                                    Some(220.0),
                                )
                                .clicked()
                                    && capture_action_allowed(state, now_wall_ms)
                                {
                                    trigger_instant_elevated_capture(
                                        state,
                                        settings,
                                        attachable_identity.clone(),
                                        cmd_tx,
                                        tick_ms,
                                    );
                                }
                                if state.etw_permission_state.needs_setup()
                                    && rtl::button_styled_with_min_width(
                                        ui,
                                        lang,
                                        ButtonVariant::Secondary,
                                        if state.setup_monitoring_busy {
                                            tr_logical(
                                                lang,
                                                "Completing Setup (check UAC)…",
                                                "جارٍ إكمال الإعداد (تحقق من UAC)…",
                                            )
                                        } else {
                                            tr_logical(
                                                lang,
                                                "One-Time Permission Setup",
                                                "إعداد الصلاحية لمرة واحدة",
                                            )
                                        },
                                        false,
                                        !state.setup_monitoring_busy
                                            && state.worker_verified_for_instant,
                                        None,
                                        None,
                                        Some(180.0),
                                    )
                                    .clicked()
                                {
                                    state.request_setup_monitoring = true;
                                }
                                if rtl::button_styled_with_min_width(
                                    ui,
                                    lang,
                                    ButtonVariant::Secondary,
                                    tr_logical(
                                        lang,
                                        "Open Permissions Setup",
                                        "فتح إعداد الصلاحيات",
                                    ),
                                    false,
                                    true,
                                    None,
                                    None,
                                    Some(168.0),
                                )
                                .clicked()
                                {
                                    *navigate_tab = Some(ScreenTab::SettingsAndPerformance);
                                }
                            });
                        });
                    });
            } else if matches!(
                state.live_capture_state,
                LiveCaptureState::ProviderMissing
                    | LiveCaptureState::Unsupported
                    | LiveCaptureState::Error
            ) {
                ui.add_space(4.0);
                rtl::small(
                    ui,
                    lang,
                    &state
                        .live_capture_state
                        .localized_description(&state.live_capture_detail, lang),
                    Palette::ACCENT_ROSE,
                );
            } else if !is_capturing && state.smart_auto.status_reason.is_some() {
                if let Some((ref r_en, ref r_ar)) = state.smart_auto.status_reason {
                    let msg = match lang {
                        Language::English => r_en.as_str(),
                        Language::Arabic => r_ar.as_str(),
                    };
                    ui.add_space(4.0);
                    rtl::small(ui, lang, msg, Palette::ACCENT_AMBER);
                }
            } else if view_mode.is_advanced() && !state.live_capture_detail.is_empty() {
                ui.add_space(3.0);
                rtl::small(
                    ui,
                    lang,
                    &state
                        .live_capture_state
                        .localized_description(&state.live_capture_detail, lang),
                    Palette::TEXT_MUTED,
                );
            }
            if let Some((ref notice_en, ref notice_ar)) = state.live_capture_notice {
                ui.add_space(6.0);
                subcard_frame(false)
                    .stroke(egui::Stroke::new(1.0, Palette::ACCENT_CYAN))
                    .show(ui, |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            rtl::small(
                                ui,
                                lang,
                                tr_logical(lang, notice_en, notice_ar),
                                Palette::TEXT_PRIMARY,
                            );
                        });
                    });
            }

            ui.add_space(8.0);

            // Live KPIs + FPS & Frame-Time Graphs
            let plot_salt = compute_plot_scope_salt(
                state.active_session.as_ref(),
                state.live_capture_started_unix_ms,
                state.time_window,
                state.analysis_scope,
                state.gameplay_segment.as_ref().is_some_and(|g| g.active),
            );
            let tracked_focus_state = state.is_tracked_game_focused();
            let session_dur_hms = state
                .active_session
                .as_ref()
                .map(|s| format_duration_hms(s.duration_ms(tick_ms)));
            let live_capture_active = state.live_capture_handle.is_some();
            let mut pending_open_stutters = false;

            match &state.frame_capture {
                FrameCaptureStatus::Unavailable(reason) => {
                    let capture_ready_for_games = !settings.effective_safe_mode()
                        && (settings.allows_smart_auto_capture()
                            || settings.allows_presentmon_live_capture());
                    let (empty_tone, empty_title, empty_detail) = if matches!(
                        reason,
                        FrameCaptureUnavailableReason::CaptureNotEnabled
                    ) && capture_ready_for_games
                    {
                        if has_active_game || attachable_identity.is_some() {
                            (
                                SeverityTone::Info,
                                tr_logical(
                                    lang,
                                    "Ready to capture FPS — click Start FPS Capture or wait for automatic attach",
                                    "جاهز لالتقاط الفريمات — اضغط «بدء التقاط FPS» أو انتظر الارتباط التلقائي",
                                )
                                .to_owned(),
                                tr_logical(
                                    lang,
                                    "PresentMon 2.6.0 is ready. Live FPS, 1% Low, and stutter episodes will appear as soon as frames arrive.",
                                    "PresentMon 2.6.0 جاهز. ستظهر الفريمات الحية وأدنى 1% ونوبات التقطيع فور وصول الإطارات.",
                                ),
                            )
                        } else {
                            (
                                SeverityTone::Ok,
                                tr_logical(
                                    lang,
                                    "Ready — Waiting for a Game to Launch",
                                    "جاهز — بانتظار تشغيل لعبة",
                                )
                                .to_owned(),
                                tr_logical(
                                    lang,
                                    "Automatic FPS recording is active. Launch any game and PC Detective will record FPS, 1% Low, and stutters automatically.",
                                    "التسجيل التلقائي للفريمات مفعّل وجاهز. شغّل أي لعبة وسيبدأ PC Detective تسجيل الإطارات وأدنى 1% والتقطيع تلقائياً.",
                                ),
                            )
                        }
                    } else {
                        (
                            SeverityTone::Neutral,
                            reason.localized_message(lang),
                            TextKey::GameFpsUnavailableDetail.logical(lang),
                        )
                    };
                    rtl::empty_state(ui, lang, empty_tone, &empty_title, empty_detail);
                }
                FrameCaptureStatus::Available {
                    source_name,
                    samples,
                    summary,
                    has_dropped_column,
                } => {
                    let (active_sum, _, _) = GameDetectiveState::select_display_summary(
                        state.analysis_scope,
                        summary,
                        state.gameplay_summary_cache.as_ref(),
                        state.focused_summary_cache.as_ref(),
                    );
                    let eff_scope = GameDetectiveState::effective_display_scope(
                        state.analysis_scope,
                        state.gameplay_summary_cache.as_ref(),
                        state.focused_summary_cache.as_ref(),
                    );
                    if eff_scope != state.analysis_scope {
                        let fb_msg = if lang == Language::Arabic {
                            format!(
                                "النطاق المطلوب ({}) غير متوفر بعد؛ يتم عرض ({}) بوضوح دون خلط البيانات.",
                                state.analysis_scope.label(lang),
                                eff_scope.label(lang)
                            )
                        } else {
                            format!(
                                "Requested scope ({}) unavailable yet; showing ({}) explicitly without mixing scopes.",
                                state.analysis_scope.label(lang),
                                eff_scope.label(lang)
                            )
                        };
                        rtl::small(ui, lang, &fb_msg, Palette::ACCENT_AMBER);
                        ui.add_space(4.0);
                    }
                    let focused_ref = state.focused_summary_cache.as_ref().unwrap_or(summary);

                    if render_hero_fps_kpis(
                        ui,
                        lang,
                        view_mode,
                        active_sum,
                        focused_ref,
                        eff_scope,
                        tracked_focus_state,
                        *has_dropped_column,
                        session_dur_hms.as_deref(),
                        live_capture_active,
                        false,
                    ) {
                        pending_open_stutters = true;
                    }
                    if active_sum.confirmed_focused_stutter_count > 0 {
                        ui.add_space(6.0);
                        if render_inline_top_stutter_causes_strip(
                            ui,
                            lang,
                            stutter_diag_summary,
                            active_sum.confirmed_focused_stutter_count,
                        ) {
                            pending_open_stutters = true;
                        }
                    }
                    let game_title = state
                        .active_session
                        .as_ref()
                        .map(|s| s.identity.name.as_str())
                        .or_else(|| state.selected_candidate.as_ref().map(|c| c.name.as_str()))
                        .unwrap_or("Active Game");
                    let hw_agg = GameTelemetryAggregates::from_telemetry_frames(history);
                    let plain_diag = build_plain_game_diagnosis(&GameDiagnosticInput {
                        game_name: game_title,
                        is_archived: false,
                        frame_sum: Some(active_sum),
                        focused_sum: state.focused_summary_cache.as_ref(),
                        scope_used: eff_scope,
                        hw: &hw_agg,
                        crash_diagnosis: state.last_diagnosis.as_ref(),
                    });
                    if view_mode.is_advanced() {
                        ui.add_space(6.0);
                        render_plain_diagnostic_card(ui, lang, view_mode, &plain_diag, None);
                    } else {
                        ui.add_space(4.0);
                        rtl::collapsing_section(
                            ui,
                            lang,
                            ("r651_simple_diag_interp", state.active_subpage),
                            tr_logical(
                                lang,
                                "Diagnostic Interpretation",
                                "التفسير التشخيصي الذكي",
                            ),
                            false,
                            |ui| {
                                render_plain_diagnostic_card(
                                    ui,
                                    lang,
                                    view_mode,
                                    &plain_diag,
                                    None,
                                );
                            },
                        );
                    }
                    ui.add_space(6.0);
                    let link_id = egui::Id::new(("game_fps_subpage_axes", plot_salt));
                    let noop_markers = |_plot_ui: &mut egui_plot::PlotUi| {};
                    let _ = source_name;
                    render_live_frame_plots(
                        ui,
                        &LiveFramePlotCfg {
                            samples,
                            spike_thresh_ms: active_sum.effective_spike_threshold_ms,
                            anchor_ms,
                            time_window: state.time_window,
                            analysis_scope: eff_scope,
                            sync_bounds: None,
                            link_id,
                            plot_salt,
                            lang,
                            is_archived: false,
                        },
                        &noop_markers,
                    );

                    if view_mode.is_advanced() {
                        ui.add_space(4.0);
                        let h = &active_sum.histogram;
                        let metrics_ltr = crate::ui::i18n::isolate_ltr(&format!(
                            "<8ms={} | 8-16.7ms={} | 16.7-33.3ms={} | 33.3-50ms={} | >50ms={} ({})",
                            h.under_8_ms,
                            h.ms_8_to_16_7,
                            h.ms_16_7_to_33_3,
                            h.ms_33_3_to_50,
                            h.over_50_ms,
                            source_name
                        ));
                        rtl::small(
                            ui,
                            lang,
                            &format!("{}: {}", TextKey::GameDistTitle.logical(lang), metrics_ltr),
                            Palette::TEXT_MUTED,
                        );
                    }
                }
            }
            if pending_open_stutters {
                state.active_subpage = GameSubPage::GameplayAndStutters;
            }

            // Advanced PresentMon Config & Mathematical Thresholds — hidden inside expandable panel in Simple View
            ui.add_space(8.0);
            if view_mode.is_advanced() {
                render_advanced_presentmon_and_thresholds(ui, state, settings, current_thresholds);
            } else {
                rtl::collapsing_section(
                    ui,
                    lang,
                    ("v66_adv_pm_cfg", state.active_subpage),
                    tr_logical(
                        lang,
                        "Advanced PresentMon Source, CSV Fallback & Spike Thresholds",
                        "إعدادات PresentMon المتقدمة واستيراد CSV وعتبات التقطيع",
                    ),
                    false,
                    |ui| {
                        render_advanced_presentmon_and_thresholds(
                            ui,
                            state,
                            settings,
                            current_thresholds,
                        );
                    },
                );
            }
        });
    });
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn render_hero_fps_kpis(
    ui: &mut Ui,
    lang: Language,
    view_mode: UiViewMode,
    active_sum: &FrameStatsSummary,
    focused_ref: &FrameStatsSummary,
    eff_scope: AnalysisScope,
    tracked_focus_state: Option<bool>,
    has_dropped_column: bool,
    session_dur_hms: Option<&str>,
    live_capture_active: bool,
    is_archived_recording: bool,
) -> bool {
    let (live_fps_val, live_fps_badge_tone, live_fps_badge_text, live_fps_sub) =
        if is_archived_recording {
            (
                active_sum
                    .current_fps
                    .map(|v| format!("{v:.1} FPS"))
                    .unwrap_or_else(|| {
                        tr_logical(lang, "N/A (<5 frames)", "غير متاح (<5 إطارات)").into()
                    }),
                SeverityTone::Neutral,
                tr_logical(lang, "Recorded Archive", "أرشيف مسجل"),
                tr_logical(
                    lang,
                    "Recorded tail rate · Read-only",
                    "نهاية الجلسة المسجلة · للقراءة فقط",
                ),
            )
        } else {
            match tracked_focus_state {
                Some(true) => (
                    active_sum
                        .current_fps
                        .map(|v| format!("{v:.1} FPS"))
                        .unwrap_or_else(|| {
                            tr_logical(lang, "N/A (<5 frames)", "غير متاح (<5 إطارات)").into()
                        }),
                    SeverityTone::Ok,
                    tr_logical(lang, "Focused", "في المقدمة"),
                    tr_logical(lang, "Live foreground gameplay", "قياس حي أثناء التركيز"),
                ),
                Some(false) => (
                    focused_ref
                        .current_fps
                        .map(|v| format!("{v:.1} FPS"))
                        .unwrap_or_else(|| tr_logical(lang, "Background", "في الخلفية").into()),
                    SeverityTone::Warn,
                    tr_logical(lang, "Background", "في الخلفية"),
                    tr_logical(
                        lang,
                        "Showing last focused FPS — background paused",
                        "آخر قراءة أثناء التركيز — الخلفية مستثناة",
                    ),
                ),
                None => (
                    active_sum
                        .current_fps
                        .map(|v| format!("{v:.1} FPS"))
                        .unwrap_or_else(|| {
                            tr_logical(lang, "N/A (<5 frames)", "غير متاح (<5 إطارات)").into()
                        }),
                    SeverityTone::Info,
                    tr_logical(lang, "Captured", "مقاس"),
                    tr_logical(lang, "Focus state unverified", "التركيز غير مؤكد"),
                ),
            }
        };

    let avg_sub = if lang == Language::Arabic {
        format!(
            "{} إطار خلال {:.1} ث | الأدنى: {:.0} / الأعلى: {:.0}",
            active_sum.frame_count, active_sum.duration_s, active_sum.min_fps, active_sum.max_fps
        )
    } else {
        format!(
            "{} frames ({:.1}s) | Min {:.0} / Max {:.0}",
            active_sum.frame_count, active_sum.duration_s, active_sum.min_fps, active_sum.max_fps
        )
    };

    let one_pct_val = active_sum
        .canonical_1_pct_low_fps()
        .map(|v| format!("{v:.1} FPS"))
        .unwrap_or_else(|| tr_logical(lang, "N/A (<30 frames)", "غير متاح (<30 إطار)").into());
    let tail_01 = active_sum
        .canonical_0_1_pct_low_fps()
        .map(|v| format!("{v:.1}"))
        .unwrap_or_else(|| "<200".into());
    let one_pct_sub = if view_mode.is_advanced() {
        if lang == Language::Arabic {
            format!(
                "أدنى {}: {} | {}: {} | الأسوأ: {}",
                crate::ui::i18n::isolate_ltr("0.1%"),
                crate::ui::i18n::isolate_ltr(&tail_01),
                crate::ui::i18n::isolate_ltr("P99"),
                crate::ui::i18n::isolate_ltr(&format!("{:.1} ms", active_sum.p99_frame_time_ms)),
                crate::ui::i18n::isolate_ltr(&format!("{:.1} ms", active_sum.worst_frame_time_ms)),
            )
        } else {
            format!(
                "0.1% Low: {tail_01} | P99 {:.1} ms | Worst {:.1} ms",
                active_sum.p99_frame_time_ms, active_sum.worst_frame_time_ms
            )
        }
    } else if lang == Language::Arabic {
        format!(
            "أدنى {}: {} | الأسوأ: {}",
            crate::ui::i18n::isolate_ltr("0.1%"),
            crate::ui::i18n::isolate_ltr(&tail_01),
            crate::ui::i18n::isolate_ltr(&format!("{:.1} ms", active_sum.worst_frame_time_ms)),
        )
    } else {
        format!(
            "0.1% Low: {tail_01} | Worst {:.1} ms",
            active_sum.worst_frame_time_ms
        )
    };

    let ep_label = active_sum.format_stutter_count_label(eff_scope, lang);
    let stutter_sub = if view_mode.is_advanced() {
        let drops_lbl = match (active_sum.verified_display_drop_count, has_dropped_column) {
            (Some(d), true) => format!("{d}"),
            _ => "N/A".to_owned(),
        };
        if lang == Language::Arabic {
            format!(
                "{}: {} | {}: {} | السقوط: {}",
                crate::ui::i18n::isolate_ltr(">33.3ms"),
                crate::ui::i18n::isolate_ltr(&format!("{}", active_sum.slow_frames_over_33_3ms)),
                crate::ui::i18n::isolate_ltr(">50ms"),
                crate::ui::i18n::isolate_ltr(&format!("{}", active_sum.slow_frames_over_50ms)),
                crate::ui::i18n::isolate_ltr(&drops_lbl),
            )
        } else {
            format!(
                ">33.3ms={} | >50ms={} | Drops={drops_lbl}",
                active_sum.slow_frames_over_33_3ms, active_sum.slow_frames_over_50ms
            )
        }
    } else {
        tr_logical(
            lang,
            "Alt+Tab & background limits excluded",
            "يستثني تبديل النوافذ والخلفية",
        )
        .to_owned()
    };

    let dur_val = session_dur_hms
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("{:.1}s", active_sum.duration_s));
    let focused_dur_s = if focused_ref.frame_count == 0 {
        0.0
    } else {
        focused_ref.duration_s
    };
    let excl_s = focused_ref.total_excluded_time_s();
    let dur_sub = match (eff_scope, lang) {
        (AnalysisScope::FocusedGameplay, Language::Arabic) => {
            format!("لعب نشط {:.1} ث | مستبعد {:.1} ث", focused_dur_s, excl_s)
        }
        (AnalysisScope::FocusedGameplay, Language::English) => {
            format!("Focused {:.1}s | Excluded {:.1}s", focused_dur_s, excl_s)
        }
        (AnalysisScope::GameplayOnly, Language::Arabic) => format!(
            "المقطع {:.1} ث | نشط {:.1} ث | مستبعد {:.1} ث",
            active_sum.duration_s,
            focused_dur_s,
            active_sum.total_excluded_time_s()
        ),
        (AnalysisScope::GameplayOnly, Language::English) => format!(
            "Segment {:.1}s | Focused {:.1}s | Excl {:.1}s",
            active_sum.duration_s,
            focused_dur_s,
            active_sum.total_excluded_time_s()
        ),
        (_, Language::Arabic) => format!(
            "النطاق {:.1} ث | نشط {:.1} ث | مستبعد {:.1} ث",
            active_sum.duration_s, focused_dur_s, excl_s
        ),
        (_, Language::English) => format!(
            "Full {:.1}s | Focused {:.1}s | Excl {:.1}s",
            active_sum.duration_s, focused_dur_s, excl_s
        ),
    };

    let avail_w = ui.available_width().max(240.0);
    let per_row = if avail_w >= 960.0 {
        5
    } else if avail_w >= 620.0 {
        3
    } else if avail_w >= 400.0 {
        2
    } else {
        1
    };
    type HeroCardSpec<'a> = (
        &'a str,
        &'a str,
        Option<(SeverityTone, &'a str)>,
        &'a str,
        Color32,
    );
    let avg_str = if active_sum.frame_count > 0 && active_sum.avg_fps.is_finite() {
        format!("{:.1} FPS", active_sum.avg_fps)
    } else {
        tr_logical(lang, "N/A (0 frames)", "غير متاح (0 إطارات)").into()
    };
    let first_tile_title = if is_archived_recording {
        tr_logical(lang, "Last Recorded FPS", "آخر معدل إطارات مسجل")
    } else {
        TextKey::GameMetricCurrentFps.logical(lang)
    };
    let cards: [HeroCardSpec<'_>; 5] = [
        (
            first_tile_title,
            &live_fps_val,
            Some((live_fps_badge_tone, live_fps_badge_text)),
            live_fps_sub,
            if is_archived_recording {
                Palette::ACCENT_CYAN
            } else if tracked_focus_state == Some(false) {
                Palette::ACCENT_AMBER
            } else {
                Palette::ACCENT_EMERALD
            },
        ),
        (
            TextKey::GameMetricAvgFps.logical(lang),
            &avg_str,
            Some((SeverityTone::Info, eff_scope.label(lang))),
            &avg_sub,
            Palette::ACCENT_CYAN,
        ),
        (
            TextKey::GameMetricOnePctLow.logical(lang),
            &one_pct_val,
            Some((
                pacing_regime_tone(active_sum.pacing_regime),
                active_sum.pacing_regime.label(lang),
            )),
            &one_pct_sub,
            Palette::ACCENT_AMBER,
        ),
        (
            TextKey::GameStutterEpisodesLabel.logical(lang),
            &ep_label,
            Some((
                stutter_classification_tone(active_sum.overall_stutter_classification),
                match active_sum.overall_stutter_classification {
                    StutterClassification::ConfirmedFocusedGameplayStutter => {
                        tr_logical(lang, "Confirmed Stutter", "تقطيع مؤكد")
                    }
                    StutterClassification::FocusTransitionHitch => {
                        tr_logical(lang, "Alt+Tab Transition", "انتقال نافذة")
                    }
                    StutterClassification::BackgroundFpsCap => {
                        tr_logical(lang, "Background Cap", "تقييد خلفية")
                    }
                    StutterClassification::StableLowFpsPacing => {
                        tr_logical(lang, "Steady Lower FPS", "معدل منخفض ثابت")
                    }
                    StutterClassification::LoadingOrSceneTransition => {
                        tr_logical(lang, "Loading / Scene", "تحميل / انتقال")
                    }
                    StutterClassification::SustainedFpsDegradation => {
                        tr_logical(lang, "Sustained Drop", "هبوط مستمر")
                    }
                    StutterClassification::InsufficientEvidence => {
                        tr_logical(lang, "Checking...", "قيد الفحص")
                    }
                },
            )),
            &stutter_sub,
            if active_sum.confirmed_focused_stutter_count >= 3 {
                Palette::ACCENT_ROSE
            } else if active_sum.confirmed_focused_stutter_count > 0 {
                Palette::ACCENT_AMBER
            } else {
                Palette::ACCENT_EMERALD
            },
        ),
        (
            TextKey::GameMetricDuration.logical(lang),
            &dur_val,
            Some((
                if live_capture_active {
                    SeverityTone::Ok
                } else {
                    SeverityTone::Neutral
                },
                if live_capture_active {
                    tr_logical(lang, "Live", "مباشر")
                } else {
                    tr_logical(lang, "Session", "الجلسة")
                },
            )),
            &dur_sub,
            Palette::TEXT_PRIMARY,
        ),
    ];
    let mut stutters_clicked = false;
    let stutter_cue = if active_sum.confirmed_focused_stutter_count > 0 {
        tr_logical(lang, "Click to inspect causes →", "اضغط لعرض الأسباب ←")
    } else {
        tr_logical(lang, "Open Stutters view →", "فتح عرض التقطيع ←")
    };
    let stutter_tip = tr_logical(
        lang,
        "Click to jump straight to the Stutters breakdown and culprit analysis",
        "اضغط للانتقال مباشرةً إلى تحليل التقطيع وأبرز الأسباب",
    );
    for (row_idx, chunk) in cards.chunks(per_row).enumerate() {
        if row_idx > 0 {
            ui.add_space(6.0);
        }
        ui.columns(chunk.len(), |c| {
            for (idx, (title, val, badge, sub, val_col)) in chunk.iter().enumerate() {
                let global_idx = row_idx * per_row + idx;
                if global_idx == 3 {
                    if rtl::hero_metric_tile_clickable(
                        &mut c[idx],
                        lang,
                        ("hero_stutter_kpi", is_archived_recording),
                        title,
                        val,
                        *badge,
                        sub,
                        stutter_cue,
                        Some(stutter_tip),
                        *val_col,
                    ) {
                        stutters_clicked = true;
                    }
                } else {
                    rtl::hero_metric_tile(
                        &mut c[idx],
                        lang,
                        title,
                        val,
                        *badge,
                        sub,
                        None,
                        *val_col,
                    );
                }
            }
        });
    }
    stutters_clicked
}

/// Inline "Top Stutter Causes" summary strip placed directly underneath the Hero FPS KPI cards
/// whenever confirmed stutters > 0, giving ordinary users 1-glance clarity without hunting tabs.
/// Returns `true` when the user clicks `"Inspect All Episodes"`.
pub(crate) fn render_inline_top_stutter_causes_strip(
    ui: &mut Ui,
    lang: Language,
    summary: Option<&SessionStutterDiagnosisSummary>,
    confirmed_count: usize,
) -> bool {
    let mut inspect_clicked = false;
    let frame = crate::ui::theme::subcard_frame(false).stroke(egui::Stroke::new(
        1.2,
        Palette::ACCENT_AMBER.linear_multiply(0.65),
    ));
    frame.show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                let heading = tr_logical(
                    lang,
                    "Top Stutter Causes",
                    "أبرز أسباب التقطيع المرصودة",
                );
                rtl::strong(ui, lang, heading, Palette::ACCENT_AMBER);
                if let Some(sum) = summary {
                    let top_culprit_name = sum
                        .background_culprits
                        .first()
                        .map(|c| c.process_name.as_str());
                    if !sum.top_cause_breakdown.is_empty() {
                        for item in sum.top_cause_breakdown.iter().take(3) {
                            let base_lbl = item.category.short_label(lang);
                            let attach_proc = top_culprit_name.filter(|_| {
                                matches!(
                                    item.category,
                                    DiagnosticCandidateCategory::BackgroundWorkloadInterference
                                        | DiagnosticCandidateCategory::CpuOrMainThreadLimitation
                                        | DiagnosticCandidateCategory::PhysicalRamAndCommitPressure
                                        | DiagnosticCandidateCategory::StorageIoCorrelation
                                )
                            });
                            let chip_text = if let Some(proc_name) = attach_proc {
                                format!(
                                    "{base_lbl} ({}) — {:.0}%",
                                    crate::ui::i18n::isolate_ltr(proc_name),
                                    item.pct_of_confirmed.round()
                                )
                            } else {
                                format!("{base_lbl} — {:.0}%", item.pct_of_confirmed.round())
                            };
                            let tone = match item.category {
                                DiagnosticCandidateCategory::UnknownUndetermined => {
                                    SeverityTone::Info
                                }
                                DiagnosticCandidateCategory::FocusMenuLoadingOrFrameCap => {
                                    SeverityTone::Neutral
                                }
                                _ => SeverityTone::Warn,
                            };
                            rtl::pill(ui, lang, tone, &chip_text);
                        }
                    } else if let Some(c) = sum.background_culprits.first() {
                        let txt = if lang == Language::Arabic {
                            format!(
                                "نشاط خلفي: {} ({})",
                                crate::ui::i18n::isolate_ltr(&c.process_name),
                                c.kind.badge_label(lang)
                            )
                        } else {
                            format!(
                                "Background activity: {} ({})",
                                c.process_name,
                                c.kind.badge_label(lang)
                            )
                        };
                        rtl::pill(ui, lang, SeverityTone::Warn, &txt);
                    } else {
                        let fallback = if lang == Language::Arabic {
                            format!(
                                "{confirmed_count} نوبة تقطيع مؤكدة — افتح التفاصيل لمراجعة العتاد والتطبيقات الخلفية"
                            )
                        } else {
                            format!(
                                "{confirmed_count} confirmed stutter(s) — inspect episodes for hardware & background details"
                            )
                        };
                        rtl::small(ui, lang, &fallback, Palette::TEXT_SECONDARY);
                    }
                } else {
                    let fallback = if lang == Language::Arabic {
                        format!("{confirmed_count} نوبة تقطيع مؤكدة — اضغط لعرض التحليل الكامل")
                    } else {
                        format!(
                            "{confirmed_count} confirmed stutter(s) — click to inspect full breakdown"
                        )
                    };
                    rtl::small(ui, lang, &fallback, Palette::TEXT_SECONDARY);
                }

                let btn_lbl = tr_logical(
                    lang,
                    "Inspect All Episodes →",
                    "عرض جميع النوبات ←",
                );
                if rtl::button_styled(
                    ui,
                    lang,
                    ButtonVariant::Primary,
                    btn_lbl,
                    false,
                    true,
                    None,
                    None,
                )
                .clicked()
                {
                    inspect_clicked = true;
                }
            });
        });
    });
    inspect_clicked
}

fn render_advanced_presentmon_and_thresholds(
    ui: &mut Ui,
    state: &mut GameDetectiveState,
    settings: &mut AppSettings,
    _current_thresholds: FrameSpikeThresholds,
) {
    let lang = settings.language;
    subcard_frame(false).show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::checkbox(
                ui,
                lang,
                &mut settings.presentmon_live_capture_enabled,
                TextKey::GameLiveCaptureOptInToggle.logical(lang),
            );
            ui.add_enabled_ui(!settings.effective_safe_mode(), |ui| {
                if rtl::checkbox(
                    ui,
                    lang,
                    &mut settings.smart_auto_capture_enabled,
                    tr_logical(
                        lang,
                        "Smart Auto Capture (auto-detect supported games & save anomalies with rolling 15s/10s windows)",
                        "الالتقاط الذكي التلقائي (اكتشاف الألعاب المدعومة تلقائياً وحفظ الخلل مع نافذة 15 ثانية قبل / 10 ثوانٍ بعد)",
                    ),
                )
                .changed()
                {
                    settings.sync_smart_auto_live_capture();
                }
            });
            rtl::small(
                ui,
                lang,
                TextKey::GameOfficialPresentMonSource.logical(lang),
                Palette::TEXT_MUTED,
            );
            ui.add_space(4.0);
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::label(ui, lang, TextKey::GameProviderExeLabel.logical(lang));
                let path_resp = ui.add(
                    egui::TextEdit::singleline(&mut settings.presentmon_exe_path)
                        .desired_width(320.0)
                        .hint_text(r"tools\PresentMon\PresentMon-2.6.0-x64.exe"),
                );
                if path_resp.changed() {
                    state.validated_provider = None;
                    state.provider_probe_done = false;
                }
                if rtl::button(ui, lang, TextKey::GameBtnAutoDetectProvider.logical(lang)).clicked()
                {
                    state.auto_detect_provider(settings);
                }
                if rtl::button(ui, lang, TextKey::GameBtnValidateProvider.logical(lang)).clicked() {
                    state.validate_configured_provider(settings);
                }
            });

            ui.add_space(6.0);
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::strong(
                    ui,
                    lang,
                    TextKey::GameOfflineCsvFallbackSubheading.logical(lang),
                    Palette::TEXT_SECONDARY,
                );
                rtl::checkbox(
                    ui,
                    lang,
                    &mut settings.presentmon_import_enabled,
                    TextKey::SettingsPresentMonConsent.logical(lang),
                );
            });
            if settings.presentmon_import_enabled {
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::label(ui, lang, TextKey::GameCsvPathLabel.logical(lang));
                    ui.add(
                        egui::TextEdit::singleline(&mut state.csv_path_input).desired_width(320.0),
                    );
                    if rtl::button(ui, lang, TextKey::GameBtnLoadCsv.logical(lang)).clicked() {
                        state.reload_csv(settings);
                    }
                    if rtl::button(ui, lang, TextKey::GameBtnLoadDefaultCsv.logical(lang)).clicked()
                    {
                        state.csv_path_input = PresentMonFrameCapture::default_import_path()
                            .to_string_lossy()
                            .into_owned();
                        state.reload_csv(settings);
                    }
                });
            }

            ui.add_space(6.0);
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::small(
                    ui,
                    lang,
                    TextKey::GameSpikeThresholdsHeading.logical(lang),
                    Palette::ACCENT_CYAN,
                );
                rtl::small(
                    ui,
                    lang,
                    TextKey::GameSpikeThresholdMinMs.logical(lang),
                    Palette::TEXT_SECONDARY,
                );
                ui.add(
                    egui::DragValue::new(&mut settings.frame_spike_threshold_ms)
                        .speed(0.5)
                        .range(8.0..=500.0)
                        .suffix(" ms"),
                );
                rtl::small(
                    ui,
                    lang,
                    TextKey::GameSpikeThresholdMult.logical(lang),
                    Palette::TEXT_SECONDARY,
                );
                ui.add(
                    egui::DragValue::new(&mut settings.frame_spike_multiplier)
                        .speed(0.05)
                        .range(1.2..=10.0)
                        .suffix("x"),
                );
                rtl::small(
                    ui,
                    lang,
                    TextKey::GameSpikeThresholdDeltaMs.logical(lang),
                    Palette::TEXT_SECONDARY,
                );
                ui.add(
                    egui::DragValue::new(&mut settings.frame_stutter_delta_ms)
                        .speed(0.5)
                        .range(2.0..=250.0)
                        .suffix(" ms"),
                );
                rtl::small(
                    ui,
                    lang,
                    tr_logical(lang, "Focus Cooldown:", "تهدئة التركيز:"),
                    Palette::TEXT_SECONDARY,
                );
                ui.add(
                    egui::DragValue::new(&mut settings.focus_transition_cooldown_s)
                        .speed(0.1)
                        .range(0.2..=10.0)
                        .suffix(" s"),
                );
                if rtl::button(ui, lang, TextKey::GameSpikeResetBtn.logical(lang)).clicked() {
                    let def = AppSettings::default();
                    settings.frame_spike_threshold_ms = def.frame_spike_threshold_ms;
                    settings.frame_spike_multiplier = def.frame_spike_multiplier;
                    settings.frame_stutter_delta_ms = def.frame_stutter_delta_ms;
                    settings.focus_transition_cooldown_s = def.focus_transition_cooldown_s;
                }
            });

            rtl::row_wrapped(ui, lang, |ui| {
                rtl::small(
                    ui,
                    lang,
                    tr_logical(lang, "Spike Timestamp Alignment:", "مواءمة توقيت القفزات:"),
                    Palette::TEXT_SECONDARY,
                );
                for (mode, lbl) in [
                    (
                        CsvTimestampAlignment::AutoFileMtime,
                        tr_logical(
                            lang,
                            "Auto (mtime in session)",
                            "تلقائي (تاريخ الملف ضمن الجلسة)",
                        ),
                    ),
                    (
                        CsvTimestampAlignment::AnchorToSessionStart,
                        tr_logical(lang, "Anchor to Session Start", "ربط ببداية الجلسة"),
                    ),
                    (
                        CsvTimestampAlignment::Unaligned,
                        tr_logical(
                            lang,
                            "Unaligned (CSV Time Only)",
                            "بدون مواءمة (زمن CSV فقط)",
                        ),
                    ),
                ] {
                    if rtl::selectable(ui, lang, state.csv_alignment == mode, lbl).clicked() {
                        state.csv_alignment = mode;
                    }
                }
            });
        });
    });
}

#[allow(clippy::too_many_arguments)]
fn render_subpage_gameplay_and_stutters(
    ui: &mut Ui,
    state: &mut GameDetectiveState,
    settings: &mut AppSettings,
    correlated_spikes: &[CorrelatedFrameSpike],
    correlated_episodes: &[CorrelatedStutterEpisode],
    effective_telemetry: &[TelemetryFrame],
    events: &[WindowsSystemEvent],
    current_session_id: Option<&str>,
    saved_feedback: Option<&BTreeMap<String, UserStutterFeedbackEntry>>,
    stutter_diag_summary: Option<&SessionStutterDiagnosisSummary>,
    anchor_ms: Option<i64>,
    current_thresholds: FrameSpikeThresholds,
) {
    let lang = settings.language;
    let view_mode = settings.view_mode;

    let mut pending_seg_action = SegmentAction::None;
    let mut pending_scope: Option<AnalysisScope> = None;

    match &state.frame_capture {
        FrameCaptureStatus::Unavailable(reason) => {
            rtl::empty_state(
                ui,
                lang,
                SeverityTone::Neutral,
                &reason.localized_message(lang),
                tr_logical(
                    lang,
                    "Start FPS capture in Live FPS Monitor (Alt+2) to analyze gameplay stutters and focus intervals.",
                    "ابدأ مراقبة الفريمات من تبويب الفريمات (Alt+2) لتحليل التقطيع وفترات التركيز.",
                ),
            );
            ui.add_space(6.0);
            if rtl::btn_primary(
                ui,
                lang,
                tr_logical(lang, "Open Live FPS Monitor", "فتح مراقبة الفريمات"),
                None,
            )
            .clicked()
            {
                state.active_subpage = GameSubPage::LiveFpsMonitor;
            }
        }
        FrameCaptureStatus::Available { summary, .. } => {
            let simple_view = !view_mode.is_advanced();
            let (active_sum, gameplay_sum_opt, seg_waiting) =
                GameDetectiveState::select_display_summary(
                    state.analysis_scope,
                    summary,
                    state.gameplay_summary_cache.as_ref(),
                    state.focused_summary_cache.as_ref(),
                );
            let eff_scope = GameDetectiveState::effective_display_scope(
                state.analysis_scope,
                state.gameplay_summary_cache.as_ref(),
                state.focused_summary_cache.as_ref(),
            );
            let tracked_focus_state = state.is_tracked_game_focused();

            card_frame().show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::subheading(
                            ui,
                            lang,
                            GameSubPage::GameplayAndStutters.label_logical(lang, simple_view),
                            Palette::ACCENT_CYAN,
                        );
                        rtl::pill(
                            ui,
                            lang,
                            stutter_classification_tone(active_sum.overall_stutter_classification),
                            if simple_view {
                                simple_stutter_status_label(
                                    active_sum.overall_stutter_classification,
                                    lang,
                                )
                            } else {
                                active_sum.overall_stutter_classification.label(lang)
                            },
                        );
                    });
                    ui.add_space(6.0);

                    // Scope & Manual Gameplay Segment Toolbar (Advanced View only)
                    if !simple_view {
                        subcard_frame(false).show(ui, |ui| {
                            rtl::card_scope(ui, lang, |ui| {
                                rtl::row_wrapped(ui, lang, |ui| {
                                    rtl::strong(
                                        ui,
                                        lang,
                                        TextKey::GameScopeHeading.logical(lang),
                                        Palette::ACCENT_CYAN,
                                    );
                                    for scope in AnalysisScope::ALL {
                                        if rtl::button_styled_with_min_width(
                                            ui,
                                            lang,
                                            ButtonVariant::Secondary,
                                            scope.label(lang),
                                            state.analysis_scope == scope,
                                            true,
                                            None,
                                            None,
                                            Some(72.0),
                                        )
                                        .clicked()
                                        {
                                            pending_scope = Some(scope);
                                        }
                                    }
                                    ui.separator();
                                    let seg_is_active =
                                        state.gameplay_segment.as_ref().is_some_and(|s| s.active);
                                    let has_seg = state.gameplay_segment.is_some();
                                    if rtl::button_styled(
                                        ui,
                                        lang,
                                        ButtonVariant::Primary,
                                        TextKey::GameStartSegmentBtn.logical(lang),
                                        false,
                                        !seg_is_active,
                                        None,
                                        Some(tr_logical(
                                            lang,
                                            "Segment is already recording",
                                            "المقطع اليدوي قيد التسجيل بالفعل",
                                        )),
                                    )
                                    .clicked()
                                    {
                                        pending_seg_action = SegmentAction::Start;
                                    }
                                    if rtl::button_enabled(
                                        ui,
                                        lang,
                                        seg_is_active,
                                        TextKey::GameEndSegmentBtn.logical(lang),
                                    )
                                    .clicked()
                                    {
                                        pending_seg_action = SegmentAction::End;
                                    }
                                    if rtl::button_enabled(
                                        ui,
                                        lang,
                                        has_seg,
                                        TextKey::GameResetSegmentBtn.logical(lang),
                                    )
                                    .clicked()
                                    {
                                        pending_seg_action = SegmentAction::Reset;
                                    }
                                });
                                if let Some(ref seg) = state.gameplay_segment {
                                    let excl = gameplay_sum_opt
                                        .map(|g| g.transition_frames_excluded)
                                        .unwrap_or(0);
                                    let excl_s = gameplay_sum_opt
                                        .map(|g| g.excluded_transition_time_s)
                                        .unwrap_or(0.0);
                                    let end_str = seg
                                        .end_time_s
                                        .map(|e| format!("{e:.1}s"))
                                        .unwrap_or_else(|| {
                                            tr_logical(lang, "active", "نشط").to_owned()
                                        });
                                    let note = if lang == Language::Arabic {
                                        let wait_ar =
                                            if seg_waiting { " [بانتظار الإطارات]" } else { "" };
                                        format!(
                                            "المقطع \u{2066}t={:.1}s -> {end_str}\u{2069} (استبعاد {excl} إطار / \u{2066}{excl_s:.2}s\u{2069}){wait_ar}",
                                            seg.start_time_s,
                                        )
                                    } else {
                                        format!(
                                            "Segment t={:.1}s -> {end_str} (excl {excl} fr / {excl_s:.2}s){}",
                                            seg.start_time_s,
                                            if seg_waiting { " [waiting]" } else { "" }
                                        )
                                    };
                                    rtl::small(ui, lang, &note, Palette::ACCENT_CYAN);
                                }
                            });
                        });
                        ui.add_space(6.0);
                    }

                    if let Some(diag_sum) = stutter_diag_summary {
                        if ui.available_width() >= 940.0 {
                            ui.columns(2, |c| {
                                let (expl_col, diag_col) =
                                    if lang == Language::Arabic { (1, 0) } else { (0, 1) };
                                render_smart_stutter_explanation_card(
                                    &mut c[expl_col],
                                    active_sum,
                                    eff_scope,
                                    tracked_focus_state,
                                    correlated_episodes,
                                    view_mode,
                                    lang,
                                );
                                render_stutter_diagnosis_summary_card(
                                    &mut c[diag_col],
                                    diag_sum,
                                    lang,
                                    simple_view,
                                );
                            });
                        } else {
                            render_smart_stutter_explanation_card(
                                ui,
                                active_sum,
                                eff_scope,
                                tracked_focus_state,
                                correlated_episodes,
                                view_mode,
                                lang,
                            );
                            ui.add_space(6.0);
                            render_stutter_diagnosis_summary_card(ui, diag_sum, lang, simple_view);
                        }
                    } else {
                        render_smart_stutter_explanation_card(
                            ui,
                            active_sum,
                            eff_scope,
                            tracked_focus_state,
                            correlated_episodes,
                            view_mode,
                            lang,
                        );
                    }

                    if !simple_view {
                        render_focus_breakdown_strip(
                            ui,
                            summary,
                            gameplay_sum_opt,
                            state.focused_summary_cache.as_ref(),
                            lang,
                        );
                        if state.analysis_scope == AnalysisScope::CompareBoth
                            || state.gameplay_summary_cache.is_some()
                        {
                            render_scope_comparison_table(
                                ui,
                                summary,
                                state.focused_summary_cache.as_ref(),
                                state.gameplay_summary_cache.as_ref(),
                                lang,
                            );
                        }
                    }
                });
            });

            ui.add_space(6.0);
            let mut ep_ui = EpisodeExplorerUiStateMut {
                selected_idx: &mut state.selected_episode_idx,
                selected_id: &mut state.selected_episode_id,
                sort: &mut state.episode_sort,
                filter: &mut state.episode_filter,
                expanded: &mut state.stutter_table_expanded,
                show_all: &mut state.stutter_show_all,
                inspector_collapsed: &mut state.stutter_inspector_collapsed,
            };
            render_stutter_episodes_table_and_inspector(
                ui,
                active_sum,
                correlated_episodes,
                anchor_ms,
                &mut ep_ui,
                lang,
                simple_view,
            );

            if !simple_view {
                if let Some(ep) = state
                    .selected_episode_idx
                    .and_then(|idx| active_sum.stutter_episodes.get(idx))
                    .or_else(|| {
                        state.selected_episode_id.and_then(|id| {
                            active_sum
                                .stutter_episodes
                                .iter()
                                .find(|e| e.episode_id == id)
                        })
                    })
                {
                    ui.add_space(6.0);
                    let ep_key = episode_feedback_key(ep.episode_id, ep.start_time_s);
                    crate::ui::spike_explorer::render_user_feedback_strip(
                        ui,
                        &ep_key,
                        &format!("User-Reported Experience — Episode #{}", ep.episode_id),
                        &format!("تقييم المستخدم — النوبة #{}", ep.episode_id),
                        current_session_id,
                        saved_feedback,
                        &mut state.pending_feedback_writes,
                        lang,
                    );
                }

                ui.add_space(8.0);
                let live_identity = state
                    .active_session
                    .as_ref()
                    .map(|s| s.identity.clone())
                    .or_else(|| state.selected_candidate.clone())
                    .unwrap_or_else(|| TrackedGameIdentity {
                        pid: 0,
                        name: "Game".to_owned(),
                        start_time_secs: 0,
                        exe_path: String::new(),
                    });
                let frame_samples_ref: &[FrameSample] = match &state.frame_capture {
                    FrameCaptureStatus::Available { samples, .. } => samples.as_slice(),
                    FrameCaptureStatus::Unavailable(_) => &[],
                };
                let capture_active_now = state.live_capture_handle.is_some();
                let mut sp_ui = SpikeExplorerUiStateMut {
                    selected_idx: &mut state.selected_spike_idx,
                    sort: &mut state.live_spike_sort,
                    filter: &mut state.live_spike_filter,
                    expanded: &mut state.live_spike_table_expanded,
                    inspector_collapsed: &mut state.live_spike_inspector_collapsed,
                    pending_feedback: &mut state.pending_feedback_writes,
                };
                crate::ui::spike_explorer::render_frame_time_spike_explorer(
                    ui,
                    active_sum,
                    correlated_spikes,
                    correlated_episodes,
                    effective_telemetry,
                    &state.session_disk_latency_buffer,
                    frame_samples_ref,
                    events,
                    &live_identity,
                    state.gameplay_segment.as_ref(),
                    anchor_ms,
                    capture_active_now,
                    false,
                    current_session_id,
                    saved_feedback,
                    &mut sp_ui,
                    lang,
                );
            }

            if !correlated_spikes.is_empty() || !correlated_episodes.is_empty() {
                ui.add_space(6.0);
                if rtl::btn_secondary(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Inspect Hardware at This Episode / Spike →",
                        "فحص حالة العتاد عند هذه اللقطة ←",
                    ),
                    Some(GameSubPage::HardwareCorrelation.tooltip_logical(lang)),
                )
                .clicked()
                {
                    state.active_subpage = GameSubPage::HardwareCorrelation;
                }
            }
        }
    }

    if let Some(sc) = pending_scope {
        state.analysis_scope = sc;
        state.recompute_gameplay_summary(current_thresholds, None);
    }
    match pending_seg_action {
        SegmentAction::None => {}
        SegmentAction::Start => state.start_gameplay_segment(settings),
        SegmentAction::End => state.end_gameplay_segment(settings),
        SegmentAction::Reset => state.reset_gameplay_segment(),
    }
}

#[allow(clippy::too_many_arguments)]
fn render_subpage_hardware_correlation(
    ui: &mut Ui,
    state: &mut GameDetectiveState,
    diagnosis_opt: Option<&(GameSession, GameCrashDiagnosis)>,
    correlated_spikes: &[CorrelatedFrameSpike],
    anchor_ms: Option<i64>,
    lang: Language,
    view_mode: UiViewMode,
    history: &[TelemetryFrame],
) {
    let Some((session, diagnosis)) = diagnosis_opt else {
        rtl::empty_state(
            ui,
            lang,
            SeverityTone::Info,
            TextKey::GameNoProcessSelectedTitle.logical(lang),
            TextKey::GameNoProcessSelectedDetail.logical(lang),
        );
        return;
    };

    let selected_spike_ts = state
        .selected_spike_idx
        .and_then(|idx| correlated_spikes.get(idx))
        .and_then(|c| c.estimated_unix_ms);

    render_hardware_only_session_charts(
        ui,
        state,
        session,
        diagnosis,
        anchor_ms,
        lang,
        view_mode,
        history,
        selected_spike_ts,
    );
}

#[allow(clippy::too_many_arguments)]
fn render_subpage_crash_and_freeze(
    ui: &mut Ui,
    state: &mut GameDetectiveState,
    diagnosis_opt: Option<&(GameSession, GameCrashDiagnosis)>,
    correlated_spikes: &[CorrelatedFrameSpike],
    history: &[TelemetryFrame],
    cmd_tx: &Sender<CollectorCommand>,
    lang: Language,
    view_mode: UiViewMode,
) {
    let Some((session, diagnosis)) = diagnosis_opt else {
        rtl::empty_state(
            ui,
            lang,
            SeverityTone::Info,
            TextKey::GameNoProcessSelectedTitle.logical(lang),
            TextKey::GameNoProcessSelectedDetail.logical(lang),
        );
        return;
    };

    let selected_spike_ts = state
        .selected_spike_idx
        .and_then(|idx| correlated_spikes.get(idx))
        .and_then(|c| c.estimated_unix_ms);

    render_crash_classification_card(ui, session, diagnosis, cmd_tx, lang);
    ui.add_space(8.0);

    render_inspector_block(
        ui,
        state,
        session,
        diagnosis,
        selected_spike_ts,
        history,
        lang,
    );

    if !diagnosis.timeline.is_empty() {
        ui.add_space(8.0);
        if view_mode.is_advanced() {
            render_incident_timeline_card(ui, &diagnosis.timeline, lang);
        } else {
            egui::CollapsingHeader::new(rtl::rich(
                lang,
                tr_logical(
                    lang,
                    "Detailed Incident & Event Timeline (Advanced)",
                    "الخط الزمني التفصيلي للأحداث والأعطال (عرض متقدم)",
                ),
            ))
            .id_salt(("v66_tab15_timeline", view_mode.is_advanced()))
            .default_open(false)
            .show(ui, |ui| {
                render_incident_timeline_card(ui, &diagnosis.timeline, lang);
            });
        }
    }
}

fn render_subpage_session_summary_and_reports(
    ui: &mut Ui,
    state: &mut GameDetectiveState,
    diagnosis_opt: Option<&(GameSession, GameCrashDiagnosis)>,
    history: &[TelemetryFrame],
    tick_ms: i64,
    lang: Language,
    view_mode: UiViewMode,
) {
    let Some((session, diagnosis)) = diagnosis_opt else {
        rtl::empty_state(
            ui,
            lang,
            SeverityTone::Info,
            TextKey::GameNoProcessSelectedTitle.logical(lang),
            TextKey::GameNoProcessSelectedDetail.logical(lang),
        );
        return;
    };

    let session_summary =
        build_game_session_summary(session, history, diagnosis, &state.frame_capture, tick_ms);
    let full_sum_opt = match &state.frame_capture {
        FrameCaptureStatus::Available { summary, .. } => Some(summary.as_ref()),
        FrameCaptureStatus::Unavailable(_) => None,
    };
    render_session_summary_card(
        ui,
        &session_summary,
        full_sum_opt,
        state.focused_summary_cache.as_ref(),
        diagnosis,
        view_mode,
        lang,
    );

    ui.add_space(8.0);
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    tr_logical(lang, "Export Diagnostic Report", "تصدير التقرير التشخيصي"),
                    Palette::ACCENT_CYAN,
                );
                if rtl::btn_primary(
                    ui,
                    lang,
                    TextKey::GameBtnExportGameReport.logical(lang),
                    Some(tr_logical(
                        lang,
                        "Generate read-only JSON and HTML session report",
                        "إنشاء تقرير JSON و HTML منظم للجلسة",
                    )),
                )
                .clicked()
                {
                    state.export_report_requested = true;
                }
            });
            if let Some((ref banner, is_ok)) = state.export_status_banner {
                ui.add_space(4.0);
                rtl::small(
                    ui,
                    lang,
                    banner,
                    if is_ok {
                        Palette::ACCENT_EMERALD
                    } else {
                        Palette::ACCENT_ROSE
                    },
                );
            }
        });
    });
}

fn render_inspector_block(
    ui: &mut Ui,
    state: &mut GameDetectiveState,
    session: &GameSession,
    diagnosis: &GameCrashDiagnosis,
    selected_spike_ts: Option<i64>,
    history: &[TelemetryFrame],
    lang: Language,
) {
    if let Some(spike_ts) = selected_spike_ts {
        let spike_inspector =
            build_incident_inspector_with_mode(history, &session.identity, spike_ts, false, false);
        render_before_during_after_card(
            ui,
            &spike_inspector,
            lang,
            history,
            diagnosis.has_confirmed_incident,
            true,
            &mut state.selected_spike_idx,
            &mut state.manual_snapshot_ts_ms,
        );
    } else if diagnosis.has_confirmed_incident && state.manual_snapshot_ts_ms.is_none() {
        if let Some(ref inspector) = diagnosis.inspector {
            render_before_during_after_card(
                ui,
                inspector,
                lang,
                history,
                true,
                false,
                &mut state.selected_spike_idx,
                &mut state.manual_snapshot_ts_ms,
            );
        }
    } else {
        let snap_ts = state.manual_snapshot_ts_ms.unwrap_or_else(|| {
            history
                .last()
                .map(|f| f.timestamp_unix_ms)
                .unwrap_or(session.session_start_unix_ms)
        });
        let manual_inspector =
            build_incident_inspector_with_mode(history, &session.identity, snap_ts, false, true);
        render_before_during_after_card(
            ui,
            &manual_inspector,
            lang,
            history,
            diagnosis.has_confirmed_incident,
            false,
            &mut state.selected_spike_idx,
            &mut state.manual_snapshot_ts_ms,
        );
    }
}

fn render_process_selection_card(
    ui: &mut Ui,
    state: &mut GameDetectiveState,
    lang: Language,
    view_mode: UiViewMode,
    history: &[TelemetryFrame],
    cmd_tx: &Sender<CollectorCommand>,
) {
    let latest_frame = history.last();
    let now_ms = latest_frame
        .map(|f| f.timestamp_unix_ms)
        .unwrap_or_else(|| chrono::Utc::now().timestamp_millis());
    let procs: &[ProcessTelemetry] = latest_frame
        .map(|f| f.top_processes.as_slice())
        .unwrap_or(&[]);

    let self_pid = std::process::id();
    let annotated: Vec<(ProcessTelemetry, ProcessCandidateKind)> = if state.show_all_processes {
        rank_all_non_system_candidates(procs, self_pid)
    } else {
        rank_game_process_candidates(procs, self_pid)
            .into_iter()
            .map(|p| {
                let kind = classify_process_candidate(&p, self_pid);
                (p, kind)
            })
            .collect()
    };

    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::subheading(
                ui,
                lang,
                TextKey::GameSessionSelectorTitle.logical(lang),
                Palette::ACCENT_CYAN,
            );
            ui.add_space(4.0);

            rtl::row_wrapped(ui, lang, |ui| {
                if rtl::button(ui, lang, TextKey::GameAutoSelectCandidate.logical(lang)).clicked() {
                    if let Some(top) = select_auto_game_candidate(procs, self_pid) {
                        start_tracking(state, identity_from_proc(&top), cmd_tx, now_ms);
                    } else {
                        state.auto_select_empty = true;
                    }
                }
                let mut stop_capture_now = false;
                let mut clear_session_now = false;
                let mut mark_stopped_now = false;
                let mut stopped_identity: Option<TrackedGameIdentity> = None;
                if let Some(ref mut session) = state.active_session {
                    if session.is_active
                        && rtl::button(ui, lang, tr_logical(lang, "Stop Tracking", "إيقاف التتبع"))
                            .clicked()
                    {
                        session.mark_stopped_by_user(now_ms);
                        stopped_identity = Some(session.identity.clone());
                        stop_capture_now = true;
                        mark_stopped_now = true;
                        let _ = cmd_tx.try_send(CollectorCommand::TrackGameProcess(None));
                    }
                    if rtl::button(ui, lang, TextKey::GameClearSessionButton.logical(lang))
                        .clicked()
                    {
                        stopped_identity = Some(session.identity.clone());
                        clear_session_now = true;
                        stop_capture_now = true;
                        let _ = cmd_tx.try_send(CollectorCommand::TrackGameProcess(None));
                    }
                }
                if let Some(ref id) = stopped_identity {
                    state.smart_auto.mark_manual_stop(id);
                    state.smart_auto.status_reason = Some((
                        format!(
                            "Smart Auto paused for {} (PID {}) after manual Stop — click Start FPS Capture or Auto-Select to resume",
                            id.name, id.pid
                        ),
                        format!(
                            "توقفت المراقبة التلقائية للعبة {} (PID {}) بعد الإيقاف اليدوي — اضغط بدء قياس الفريمات أو اختيار تلقائي للاستئناف",
                            id.name, id.pid
                        ),
                    ));
                }
                if mark_stopped_now {
                    state.needs_finalize_current = true;
                }
                if clear_session_now {
                    state.queue_outgoing_session(now_ms, history, &[], None);
                    state.active_session = None;
                    state.selected_candidate = None;
                    state.last_diagnosis = None;
                    state.manual_snapshot_ts_ms = None;
                    let cd = state.focus_timeline.cooldown_s;
                    state.clear_capture_and_focus_state(true);
                    state.focus_timeline.reset_for_identity(None, cd);
                }
                if stop_capture_now {
                    state.stop_live_capture();
                }
            });

            if state.auto_select_empty {
                ui.add_space(4.0);
                rtl::small(
                    ui,
                    lang,
                    TextKey::GameNoValidCandidateNote.logical(lang),
                    Palette::ACCENT_AMBER,
                );
            }

            let focused_opt = state.is_tracked_game_focused();
            if let Some(ref session) = state.active_session {
                ui.add_space(6.0);
                render_live_session_banner_and_metrics(
                    ui,
                    session,
                    latest_frame,
                    focused_opt,
                    now_ms,
                    lang,
                    view_mode,
                );
            }

            let show_picker = |ui: &mut Ui, state: &mut GameDetectiveState| {
                ui.add_space(4.0);
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::label(ui, lang, TextKey::LabelSearch.logical(lang));
                    ui.add(
                        egui::TextEdit::singleline(&mut state.process_filter)
                            .desired_width(180.0)
                            .hint_text("e.g. Cyberpunk2077.exe"),
                    );
                    rtl::checkbox(
                        ui,
                        lang,
                        &mut state.show_all_processes,
                        if lang == Language::Arabic {
                            "عرض البرامج المستثناة والأدوات"
                        } else {
                            "Show browsers / launchers / utilities"
                        },
                    );
                });
                ui.add_space(4.0);
                let q = state.process_filter.trim().to_ascii_lowercase();
                let filtered: Vec<&(ProcessTelemetry, ProcessCandidateKind)> = annotated
                    .iter()
                    .filter(|(p, _)| {
                        q.is_empty()
                            || p.name.to_ascii_lowercase().contains(&q)
                            || p.pid.to_string().contains(&q)
                            || p.exe_path.to_ascii_lowercase().contains(&q)
                    })
                    .take(40)
                    .collect();

                if filtered.is_empty() {
                    rtl::small(
                        ui,
                        lang,
                        if annotated.is_empty() && !state.show_all_processes {
                            TextKey::GameNoValidCandidateNote.logical(lang)
                        } else {
                            TextKey::EmptyProcessSearch.logical(lang)
                        },
                        Palette::TEXT_MUTED,
                    );
                } else {
                    let adv = view_mode.is_advanced();
                    rtl::ltr_grid_scope(ui, |ui| {
                        ScrollArea::vertical()
                            .id_salt("game_candidate_list_scroll")
                            .max_height(150.0)
                            .show(ui, |ui| {
                                egui::Grid::new(("game_candidate_table", adv))
                                    .striped(true)
                                    .num_columns(if adv { 6 } else { 4 })
                                    .spacing([12.0, 4.0])
                                    .show(ui, |ui| {
                                        rtl::strong(
                                            ui,
                                            lang,
                                            TextKey::RamColName.logical(lang),
                                            Palette::TEXT_SECONDARY,
                                        );
                                        if adv {
                                            rtl::strong(ui, lang, "PID", Palette::TEXT_SECONDARY);
                                        }
                                        rtl::strong(
                                            ui,
                                            lang,
                                            TextKey::ProcColCpu.logical(lang),
                                            Palette::TEXT_SECONDARY,
                                        );
                                        rtl::strong(
                                            ui,
                                            lang,
                                            TextKey::RamColWorkingSet.logical(lang),
                                            Palette::TEXT_SECONDARY,
                                        );
                                        if adv {
                                            rtl::strong(
                                                ui,
                                                lang,
                                                if lang == Language::Arabic {
                                                    "معرّف البدء"
                                                } else {
                                                    "Start ID"
                                                },
                                                Palette::TEXT_SECONDARY,
                                            );
                                        }
                                        rtl::strong(ui, lang, "", Palette::TEXT_SECONDARY);
                                        ui.end_row();

                                        for (p, kind) in filtered {
                                            let is_tracked =
                                                state.active_session.as_ref().is_some_and(|s| {
                                                    s.identity.pid == p.pid
                                                        && s.identity.start_time_secs
                                                            == p.start_time_secs
                                                });
                                            let tag = if *kind
                                                == ProcessCandidateKind::ExcludedUtilityOrLauncher
                                            {
                                                " [Utility/Browser]"
                                            } else {
                                                ""
                                            };
                                            ui.label(
                                                RichText::new(format!("{}{tag}", p.name))
                                                    .strong()
                                                    .color(if is_tracked {
                                                    Palette::ACCENT_CYAN
                                                } else if *kind
                                                    == ProcessCandidateKind::ExcludedUtilityOrLauncher
                                                {
                                                    Palette::TEXT_MUTED
                                                } else {
                                                    Palette::TEXT_PRIMARY
                                                }),
                                            );
                                            if adv {
                                                ui.label(format!("{}", p.pid));
                                            }
                                            ui.label(format!("{:.1}%", p.cpu_pct));
                                            ui.label(format!("{} MB", p.working_set_mb));
                                            if adv {
                                                ui.label(
                                                    RichText::new(format!("{}", p.start_time_secs))
                                                        .small()
                                                        .color(Palette::TEXT_MUTED),
                                                );
                                            }
                                            if rtl::selectable(
                                                ui,
                                                lang,
                                                is_tracked,
                                                TextKey::GameTrackButton.logical(lang),
                                            )
                                            .clicked()
                                            {
                                                start_tracking(
                                                    state,
                                                    identity_from_proc(p),
                                                    cmd_tx,
                                                    now_ms,
                                                );
                                            }
                                            ui.end_row();
                                        }
                                    });
                            });
                    });
                }
            };

            ui.add_space(6.0);
            if state.active_session.is_some() && !view_mode.is_advanced() {
                egui::CollapsingHeader::new(rtl::rich(
                    lang,
                    tr_logical(
                        lang,
                        "Switch / Pick Another Game Process",
                        "تغيير أو اختيار عملية لعبة أخرى",
                    ),
                ))
                .id_salt(("v65_switch_game_list", view_mode.is_advanced()))
                .default_open(false)
                .show(ui, |ui| show_picker(ui, state));
            } else {
                show_picker(ui, state);
            }
        });
    });
}

fn render_live_session_banner_and_metrics(
    ui: &mut Ui,
    session: &GameSession,
    latest_frame: Option<&TelemetryFrame>,
    game_focused: Option<bool>,
    now_ms: i64,
    lang: Language,
    view_mode: UiViewMode,
) {
    let na = if lang == Language::Arabic {
        "غير متاح"
    } else {
        "N/A"
    };
    subcard_frame(true).show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                let (tone, state_text) = if session.is_active {
                    (
                        SeverityTone::Ok,
                        tr_logical(lang, "ACTIVE SESSION (TRACKING)", "نشطة — قيد التتبع الحي"),
                    )
                } else if session.stopped_by_user {
                    (
                        SeverityTone::Neutral,
                        tr_logical(lang, "STOPPED BY USER", "أوقفها المستخدم"),
                    )
                } else if session.observed_process_exit {
                    (
                        SeverityTone::Info,
                        tr_logical(lang, "PROCESS EXITED", "خرجت العملية"),
                    )
                } else {
                    (
                        SeverityTone::Neutral,
                        tr_logical(lang, "ENDED", "انتهت الجلسة"),
                    )
                };
                rtl::pill(ui, lang, tone, state_text);
                if let Some(focused) = game_focused {
                    rtl::pill(
                        ui,
                        lang,
                        if focused {
                            SeverityTone::Ok
                        } else {
                            SeverityTone::Warn
                        },
                        &format!(
                            "{}: {}",
                            TextKey::GameForegroundFocusLabel.logical(lang),
                            if focused {
                                TextKey::GameInFocus.logical(lang)
                            } else {
                                TextKey::GameOutOfFocus.logical(lang)
                            }
                        ),
                    );
                }
                let title_text = if view_mode.is_advanced() {
                    format!(
                        "{}  |  PID {}  |  start_time={}",
                        session.identity.name,
                        session.identity.pid,
                        session.identity.start_time_secs
                    )
                } else {
                    session.identity.name.clone()
                };
                ui.label(
                    RichText::new(title_text)
                        .strong()
                        .color(Palette::TEXT_PRIMARY),
                );
                let dur_str = format_duration_hms(session.duration_ms(now_ms));
                let start_lbl =
                    format_local_timestamp(session.session_start_unix_ms as f64 / 1000.0);
                let end_part = session
                    .ended_at_unix_ms
                    .map(|e| format!(" -> {}", format_local_timestamp(e as f64 / 1000.0)))
                    .unwrap_or_default();
                rtl::pill(
                    ui,
                    lang,
                    SeverityTone::Info,
                    &format!(
                        "{}: {dur_str} ({start_lbl}{end_part})",
                        TextKey::GameMetricDuration.logical(lang)
                    ),
                );
                if view_mode.is_advanced() && !session.identity.exe_path.is_empty() {
                    ui.label(
                        RichText::new(session.identity.exe_path.as_str())
                            .small()
                            .color(Palette::TEXT_MUTED),
                    );
                }
            });

            if let Some(frame) = latest_frame {
                ui.add_space(6.0);
                let live_proc = frame.top_processes.iter().find(|p| {
                    p.pid == session.identity.pid
                        && (session.identity.start_time_secs == 0
                            || p.start_time_secs == session.identity.start_time_secs)
                        && p.name.eq_ignore_ascii_case(&session.identity.name)
                });
                let proc_stopped = tr_logical(lang, "Process not running", "العملية متوقفة");
                let game_cpu = live_proc
                    .map(|p| format!("{:.1}%", p.cpu_pct))
                    .unwrap_or_else(|| proc_stopped.to_owned());
                let game_ws = live_proc
                    .map(|p| format!("{} MB", p.working_set_mb))
                    .unwrap_or_else(|| proc_stopped.to_owned());
                let game_priv = match live_proc {
                    Some(p) => match p.private_bytes_mb.value {
                        Some(v) => format!("{v} MB"),
                        None => sensor_status_text(p.private_bytes_mb.status, lang).to_owned(),
                    },
                    None => proc_stopped.to_owned(),
                };
                let gpu_load = frame
                    .gpu
                    .utilization_pct
                    .value
                    .map(|v| format!("{v}%"))
                    .unwrap_or_else(|| {
                        sensor_status_text(frame.gpu.utilization_pct.status, lang).to_owned()
                    });
                let gpu_temp = frame
                    .gpu
                    .temperature_c
                    .value
                    .map(|t| format!("{t}°C"))
                    .unwrap_or_else(|| {
                        sensor_status_text(frame.gpu.temperature_c.status, lang).to_owned()
                    });
                let vram_str = match (frame.gpu.vram_used_mb.value, frame.gpu.vram_total_mb.value) {
                    (Some(u), Some(t)) => format!("{u} / {t} MB"),
                    (Some(u), None) => format!("{u} MB"),
                    _ => frame
                        .gpu
                        .dxgi_process_vram_mb
                        .value
                        .map(|p| {
                            format!(
                                "{} MB ({})",
                                p,
                                tr_logical(lang, "Self DXGI", "حصة التطبيق DXGI")
                            )
                        })
                        .unwrap_or_else(|| {
                            sensor_status_text(frame.gpu.vram_used_mb.status, lang).to_owned()
                        }),
                };
                let ram_pct = (frame.memory.in_use_physical_mb as f64
                    / frame.memory.total_physical_mb.max(1) as f64)
                    * 100.0;
                let sys_ram = format!(
                    "{:.1} / {:.1} GB ({:.1}%)",
                    frame.memory.in_use_physical_mb as f64 / 1024.0,
                    frame.memory.total_physical_mb as f64 / 1024.0,
                    ram_pct
                );
                let cpu_temp = frame
                    .cpu_temp_c
                    .value
                    .map(|t| format!("{t:.1}°C"))
                    .unwrap_or_else(|| {
                        sensor_status_text(frame.cpu_temp_c.status, lang).to_owned()
                    });

                let cols = responsive_cols(ui, 165.0, 4);
                ui.columns(cols, |c| {
                    subcard_frame(false).show(&mut c[0], |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            rtl::small(
                                ui,
                                lang,
                                tr_logical(
                                    lang,
                                    "Game Process Load & Memory",
                                    "استهلاك عملية اللعبة والذاكرة",
                                ),
                                Palette::TEXT_MUTED,
                            );
                            rtl::label_colored(
                                ui,
                                lang,
                                &format!(
                                    "{}: {game_cpu}",
                                    tr_logical(lang, "Game CPU", "معالج اللعبة")
                                ),
                                Palette::ACCENT_CYAN,
                            );
                            rtl::small(
                                ui,
                                lang,
                                &format!(
                                    "WS: {game_ws} | {}: {game_priv}",
                                    tr_logical(lang, "Private", "الخاصة")
                                ),
                                Palette::TEXT_SECONDARY,
                            );
                        });
                    });
                    if cols >= 2 {
                        subcard_frame(false).show(&mut c[1], |ui| {
                            rtl::card_scope(ui, lang, |ui| {
                                rtl::small(
                                    ui,
                                    lang,
                                    tr_logical(
                                        lang,
                                        "GPU Load & Temperature",
                                        "استهلاك وحرارة البطاقة الرسومية",
                                    ),
                                    Palette::TEXT_MUTED,
                                );
                                rtl::label_colored(
                                    ui,
                                    lang,
                                    &format!("GPU: {gpu_load} | {gpu_temp}"),
                                    Palette::ACCENT_VIOLET,
                                );
                                rtl::small(
                                    ui,
                                    lang,
                                    &format!("VRAM: {vram_str}"),
                                    Palette::TEXT_SECONDARY,
                                );
                            });
                        });
                    }
                    if cols >= 3 {
                        subcard_frame(false).show(&mut c[2], |ui| {
                            rtl::card_scope(ui, lang, |ui| {
                                rtl::small(
                                    ui,
                                    lang,
                                    tr_logical(lang, "System RAM & CPU", "ذاكرة النظام والمعالج"),
                                    Palette::TEXT_MUTED,
                                );
                                rtl::label_colored(
                                    ui,
                                    lang,
                                    &format!("RAM: {sys_ram}"),
                                    Palette::ACCENT_AMBER,
                                );
                                rtl::small(
                                    ui,
                                    lang,
                                    &format!(
                                        "{}: {:.1}% ({} MHz)",
                                        tr_logical(lang, "Sys CPU", "المعالج الكلي"),
                                        frame.cpu_total_pct,
                                        frame.cpu_frequency_mhz
                                    ),
                                    Palette::TEXT_SECONDARY,
                                );
                            });
                        });
                    }
                    if cols >= 4 {
                        subcard_frame(false).show(&mut c[3], |ui| {
                            rtl::card_scope(ui, lang, |ui| {
                                rtl::small(
                                    ui,
                                    lang,
                                    tr_logical(
                                        lang,
                                        "Available Hardware Sensors",
                                        "المستشعرات العتادية المتاحة",
                                    ),
                                    Palette::TEXT_MUTED,
                                );
                                rtl::small(
                                    ui,
                                    lang,
                                    &format!(
                                        "{}: {cpu_temp}",
                                        tr_logical(lang, "CPU Temp", "حرارة المعالج")
                                    ),
                                    Palette::TEXT_SECONDARY,
                                );
                                let gpu_pwr = frame
                                    .gpu
                                    .power_draw_w
                                    .value
                                    .map(|w| format!("{w:.0} W"))
                                    .unwrap_or_else(|| {
                                        sensor_status_text(frame.gpu.power_draw_w.status, lang)
                                            .to_owned()
                                    });
                                let gpu_clk = frame
                                    .gpu
                                    .core_clock_mhz
                                    .value
                                    .map(|m| format!("{m} MHz"))
                                    .unwrap_or_else(|| na.to_owned());
                                rtl::small(
                                    ui,
                                    lang,
                                    &format!("Power: {gpu_pwr} | Clock: {gpu_clk}"),
                                    Palette::TEXT_SECONDARY,
                                );
                            });
                        });
                    }
                });
            }
        });
    });
}

pub(crate) fn evidence_tone_to_severity(tone: EvidenceTone) -> SeverityTone {
    match tone {
        EvidenceTone::Ok => SeverityTone::Ok,
        EvidenceTone::Info => SeverityTone::Info,
        EvidenceTone::Warn => SeverityTone::Warn,
        EvidenceTone::Critical => SeverityTone::Critical,
        EvidenceTone::Neutral => SeverityTone::Neutral,
    }
}

pub fn stutter_cause_tone(c: StutterCauseCandidate) -> SeverityTone {
    match c {
        StutterCauseCandidate::MixedPressure => SeverityTone::Warn,
        // Normal GPU rendering pressure must never show a critical red hardware alarm.
        StutterCauseCandidate::GpuSaturationCandidate => SeverityTone::Info,
        StutterCauseCandidate::CpuProcessingPressureCandidate
        | StutterCauseCandidate::PhysicalRamPressure
        | StutterCauseCandidate::VramPressure => SeverityTone::Warn,
        StutterCauseCandidate::StorageIoActivity => SeverityTone::Info,
        StutterCauseCandidate::InsufficientEvidence => SeverityTone::Neutral,
    }
}

/// Unified V6.14 Stutter Diagnosis Summary card rendered above the episode explorer
/// Short, plain-language status badge for Simple View (replaces verbose forensic classification text).
pub(crate) fn simple_stutter_status_label(
    class: StutterClassification,
    lang: Language,
) -> &'static str {
    match class {
        StutterClassification::ConfirmedFocusedGameplayStutter => {
            tr_logical(lang, "Stutters Detected", "تم رصد تقطيع")
        }
        StutterClassification::FocusTransitionHitch => {
            tr_logical(lang, "Alt+Tab Only", "انتقال نوافذ فقط")
        }
        StutterClassification::BackgroundFpsCap => {
            tr_logical(lang, "Background Frame Cap", "تحديد فريمات بالخلفية")
        }
        StutterClassification::StableLowFpsPacing => {
            tr_logical(lang, "Steady FPS", "فريمات مستقرة")
        }
        StutterClassification::LoadingOrSceneTransition => {
            tr_logical(lang, "Loading Screen Pause", "توقف شاشة تحميل")
        }
        StutterClassification::SustainedFpsDegradation => {
            tr_logical(lang, "FPS Drop Detected", "انخفاض فريمات")
        }
        StutterClassification::InsufficientEvidence => {
            tr_logical(lang, "Smooth Gameplay", "لعب سلس")
        }
    }
}

/// for both live captures and saved session archives.
pub(crate) fn render_stutter_diagnosis_summary_card(
    ui: &mut Ui,
    summary: &SessionStutterDiagnosisSummary,
    lang: Language,
    simple_view: bool,
) {
    let dom_sev = evidence_tone_to_severity(
        summary
            .dominant_correlation_category
            .tone(summary.dominant_evidence_strength),
    );
    let accent = if summary.confirmed_anomaly_count == 0 {
        Palette::ACCENT_EMERALD
    } else if dom_sev == SeverityTone::Critical {
        Palette::ACCENT_ROSE
    } else if dom_sev == SeverityTone::Warn {
        Palette::ACCENT_AMBER
    } else {
        Palette::ACCENT_CYAN
    };

    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            // Header row: Clean status at a glance in Simple View; full forensic evidence pills in Advanced View
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    if simple_view {
                        tr_logical(lang, "Stutter Summary", "ملخص التقطيع")
                    } else {
                        tr_logical(
                            lang,
                            "Stutter Diagnosis Summary",
                            "ملخص تشخيص التقطيع والأسباب المحتملة",
                        )
                    },
                    accent,
                );
                if simple_view {
                    let (st_tone, st_lbl) = if summary.confirmed_anomaly_count == 0 {
                        (
                            SeverityTone::Ok,
                            tr_logical(lang, "Smooth Gameplay", "لعب سلس"),
                        )
                    } else {
                        match summary.dominant_evidence_strength {
                            crate::diagnostics::stutter_evidence::EvidenceStrength::Strong => (
                                SeverityTone::Warn,
                                tr_logical(lang, "Clear Cause Found", "سبب واضح"),
                            ),
                            crate::diagnostics::stutter_evidence::EvidenceStrength::Moderate => (
                                SeverityTone::Info,
                                tr_logical(lang, "Possible Cause", "سبب محتمل"),
                            ),
                            _ => (
                                SeverityTone::Neutral,
                                tr_logical(lang, "Needs More Data", "بيانات محدودة"),
                            ),
                        }
                    };
                    rtl::pill(ui, lang, st_tone, st_lbl);
                } else {
                    let (badge_tone, badge_label) = summary.header_badge(lang);
                    rtl::pill(ui, lang, evidence_tone_to_severity(badge_tone), badge_label);
                    let cov_pill = if lang == Language::Arabic {
                        format!("تغطية القياس: {:.0}%", summary.telemetry_coverage_pct)
                    } else {
                        format!("Telemetry coverage: {:.0}%", summary.telemetry_coverage_pct)
                    };
                    rtl::pill(
                        ui,
                        lang,
                        if summary.telemetry_coverage_pct >= 80.0 {
                            SeverityTone::Ok
                        } else if summary.telemetry_coverage_pct > 0.0 {
                            SeverityTone::Info
                        } else {
                            SeverityTone::Neutral
                        },
                        &cov_pill,
                    );
                    if summary.is_historical_limited {
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::Neutral,
                            tr_logical(
                                lang,
                                "Historical Archive (Limited Telemetry)",
                                "أرشيف تاريخي (قياسات محدودة)",
                            ),
                        );
                    }
                }
            });

            ui.add_space(6.0);

            if simple_view {
                let low1_inline = summary
                    .canonical_low_1_pct_fps
                    .map(|v| format!("\u{2066}{v:.1}\u{2069}"))
                    .unwrap_or_else(|| tr_logical(lang, "N/A", "غير متاح").into());
                let headline = if summary.confirmed_anomaly_count == 0 {
                    if lang == Language::Arabic {
                        format!("لم يتم رصد تقطيع أثناء اللعب · أدنى 1% فريم: {low1_inline}")
                    } else {
                        format!("No gameplay stutters detected · 1% Low FPS: {low1_inline}")
                    }
                } else {
                    let cap = if summary.episodes_capped { "+" } else { "" };
                    if lang == Language::Arabic {
                        format!(
                            "تم رصد {}{cap} تقطيع · أسوأ تجمّد: \u{2066}{:.0} ms\u{2069} · أدنى 1% فريم: {low1_inline}",
                            summary.confirmed_anomaly_count, summary.worst_measured_frame_ms
                        )
                    } else {
                        format!(
                            "{}{cap} Stutters Found · Worst Freeze: {:.0} ms · 1% Low FPS: {low1_inline}",
                            summary.confirmed_anomaly_count, summary.worst_measured_frame_ms
                        )
                    }
                };
                rtl::strong(ui, lang, &headline, Color32::WHITE);
            } else {
                // Luminous White Primary Conclusion + Most Significant Correlation (Advanced View)
                rtl::label_colored(
                    ui,
                    lang,
                    summary.overall_verdict_title.text(lang),
                    Color32::WHITE,
                );
                rtl::small(
                    ui,
                    lang,
                    summary.evidence_status_phrase.text(lang),
                    Palette::TEXT_SECONDARY,
                );
            }

            if !simple_view
                && summary.has_equally_plausible_tie
                && !summary.tied_categories.is_empty()
            {
                ui.add_space(4.0);
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::small(
                        ui,
                        lang,
                        tr_logical(
                            lang,
                            "Equally plausible contributors:",
                            "مساهمون متساوو الاحتمال:",
                        ),
                        Palette::ACCENT_AMBER,
                    );
                    for &cat in &summary.tied_categories {
                        rtl::pill(
                            ui,
                            lang,
                            evidence_tone_to_severity(cat.tone(summary.dominant_evidence_strength)),
                            cat.short_label(lang),
                        );
                    }
                });
            }

            if let Some(ref gpu_note) = summary.healthy_gpu_bound_note {
                ui.add_space(4.0);
                rtl::pill(ui, lang, SeverityTone::Ok, gpu_note.text(lang));
            }

            if !summary.background_culprits.is_empty() {
                ui.add_space(6.0);
                subcard_frame(true)
                    .stroke(egui::Stroke::new(1.0, Palette::ACCENT_AMBER))
                    .show(ui, |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            rtl::row_wrapped(ui, lang, |ui| {
                                rtl::strong(
                                    ui,
                                    lang,
                                    if simple_view {
                                        tr_logical(
                                            lang,
                                            "Likely Causes During Your Game",
                                            "الأسباب المحتملة أثناء اللعب",
                                        )
                                    } else {
                                        tr_logical(
                                            lang,
                                            "Background Activity Detected During Gameplay",
                                            "نشاط خلفي مؤثر تم رصده أثناء اللعب",
                                        )
                                    },
                                    Palette::ACCENT_AMBER,
                                );
                                if !simple_view {
                                    rtl::pill(
                                        ui,
                                        lang,
                                        SeverityTone::Warn,
                                        tr_logical(lang, "Read-Only Attribution", "تحديد بالاسم فقط"),
                                    );
                                }
                            });
                            ui.add_space(4.0);
                            for culprit in summary.background_culprits.iter().take(4) {
                                rtl::row_wrapped(ui, lang, |ui| {
                                    let badge_tone = match culprit.kind {
                                        crate::diagnostics::game_perf::BackgroundCulpritKind::BackgroundDownloadOrPatch
                                        | crate::diagnostics::game_perf::BackgroundCulpritKind::HighDiskIo => SeverityTone::Warn,
                                        crate::diagnostics::game_perf::BackgroundCulpritKind::ConcurrentGpuOrRecorder
                                        | crate::diagnostics::game_perf::BackgroundCulpritKind::HighCpuUsage => SeverityTone::Info,
                                        crate::diagnostics::game_perf::BackgroundCulpritKind::HighRamUsage => SeverityTone::Neutral,
                                    };
                                    rtl::pill(ui, lang, badge_tone, culprit.kind.badge_label(lang));
                                    rtl::label_colored(
                                        ui,
                                        lang,
                                        culprit.summary(lang),
                                        Palette::TEXT_PRIMARY,
                                    );
                                    if culprit.correlated_episode_count > 0 {
                                        let ep_tag = if lang == Language::Arabic {
                                            format!(
                                                "أثناء {} تقطيع",
                                                culprit.correlated_episode_count
                                            )
                                        } else {
                                            format!(
                                                "during {} stutter(s)",
                                                culprit.correlated_episode_count
                                            )
                                        };
                                        rtl::small(ui, lang, &ep_tag, Palette::ACCENT_AMBER);
                                    }
                                });
                            }
                        });
                    });
            }

            ui.add_space(4.0);

            // Compact 4-KPI Strip
            let low1_txt = summary
                .canonical_low_1_pct_fps
                .map(|v| format!("\u{2066}{v:.1} FPS\u{2069}"))
                .unwrap_or_else(|| {
                    tr_logical(lang, "N/A (<30 frames)", "غير متاح (<30 إطار)").into()
                });
            let kpis: [(&str, String, Color32); 4] = [
                (
                    if simple_view {
                        tr_logical(lang, "Stutters Found", "التقطيعات المرصودة")
                    } else {
                        tr_logical(lang, "Confirmed Anomalies", "التقطيعات المؤكدة")
                    },
                    if !simple_view && summary.isolated_spike_count > 0 {
                        let ep_cap = if summary.episodes_capped { "+" } else { "" };
                        let sp_cap = if summary.spikes_capped { "+" } else { "" };
                        if lang == Language::Arabic {
                            format!(
                                "{}{ep_cap} (\u{2066}+{}{sp_cap}\u{2069} قفزة)",
                                summary.confirmed_anomaly_count, summary.isolated_spike_count
                            )
                        } else {
                            format!(
                                "{}{ep_cap} (+{}{sp_cap} spikes)",
                                summary.confirmed_anomaly_count, summary.isolated_spike_count
                            )
                        }
                    } else if summary.episodes_capped {
                        format!("{}+", summary.confirmed_anomaly_count)
                    } else {
                        format!("{}", summary.confirmed_anomaly_count)
                    },
                    if summary.confirmed_anomaly_count > 0 {
                        Palette::ACCENT_AMBER
                    } else {
                        Palette::ACCENT_EMERALD
                    },
                ),
                (
                    if simple_view {
                        tr_logical(lang, "Worst Freeze", "أسوأ تجمّد")
                    } else {
                        tr_logical(lang, "Worst Measured Frame", "أسوأ زمن إطار مقاس")
                    },
                    format!("\u{2066}{:.1} ms\u{2069}", summary.worst_measured_frame_ms),
                    if summary.worst_measured_frame_ms >= 50.0 {
                        Palette::ACCENT_ROSE
                    } else {
                        Color32::WHITE
                    },
                ),
                (
                    if simple_view {
                        tr_logical(lang, "1% Low FPS", "أدنى 1% فريم")
                    } else {
                        tr_logical(lang, "Canonical 1% Low FPS", "أدنى 1% FPS القياسي")
                    },
                    low1_txt,
                    Palette::ACCENT_CYAN,
                ),
                (
                    if simple_view {
                        tr_logical(lang, "Alt+Tab Ignored", "انتقالات Alt+Tab مستبعدة")
                    } else {
                        tr_logical(lang, "Alt+Tab / Bg Cap Excluded", "المستبعد (انتقال/خلفية)")
                    },
                    format!("{}", summary.non_gameplay_count),
                    Palette::TEXT_PRIMARY,
                ),
            ];
            let cols = responsive_cols(ui, 180.0, 4);
            if cols >= 4 {
                ui.columns(4, |c| {
                    for (idx, (lbl, val, col)) in kpis.iter().enumerate() {
                        render_stutter_summary_kpi(&mut c[idx], lang, lbl, val, *col);
                    }
                });
            } else {
                ui.columns(2, |c| {
                    render_stutter_summary_kpi(&mut c[0], lang, kpis[0].0, &kpis[0].1, kpis[0].2);
                    render_stutter_summary_kpi(&mut c[1], lang, kpis[1].0, &kpis[1].1, kpis[1].2);
                });
                ui.add_space(2.0);
                ui.columns(2, |c| {
                    render_stutter_summary_kpi(&mut c[0], lang, kpis[2].0, &kpis[2].1, kpis[2].2);
                    render_stutter_summary_kpi(&mut c[1], lang, kpis[3].0, &kpis[3].1, kpis[3].2);
                });
            }

            ui.add_space(4.0);
            if !simple_view {
                let missing_compact = if summary.key_missing_telemetry.is_empty() {
                    None
                } else {
                    Some(
                        summary
                            .key_missing_telemetry
                            .iter()
                            .take(2)
                            .map(|m| m.text(lang))
                            .collect::<Vec<_>>()
                            .join(" · "),
                    )
                };
                if let Some(ref miss_txt) = missing_compact {
                    rtl::small(
                        ui,
                        lang,
                        &format!(
                            "{}: {miss_txt}",
                            tr_logical(lang, "Sensor Limits", "قيود القياس")
                        ),
                        Palette::TEXT_MUTED,
                    );
                }
            }
            rtl::small(
                ui,
                lang,
                &format!(
                    "{}: {}",
                    if simple_view {
                        tr_logical(lang, "Tip", "نصيحة")
                    } else {
                        tr_logical(lang, "Next Step", "الخطوة المقترحة")
                    },
                    summary.recommended_next_investigation.text(lang)
                ),
                Palette::ACCENT_EMERALD,
            );
        });
    });
}

fn render_stutter_summary_kpi(ui: &mut Ui, lang: Language, label: &str, value: &str, col: Color32) {
    rtl::small(ui, lang, label, Palette::TEXT_MUTED);
    rtl::label_colored(ui, lang, value, col);
}

pub(crate) fn pacing_regime_tone(regime: FramePacingRegime) -> SeverityTone {
    match regime {
        FramePacingRegime::SmoothHighRefresh | FramePacingRegime::StableLowFpsCapOrLobby => {
            SeverityTone::Ok
        }
        FramePacingRegime::VariableFramerate => SeverityTone::Info,
        FramePacingRegime::StutterImpacted => SeverityTone::Warn,
        FramePacingRegime::InsufficientData => SeverityTone::Neutral,
    }
}

fn stutter_severity_tone(sev: StutterSeverity) -> SeverityTone {
    match sev {
        StutterSeverity::Severe => SeverityTone::Critical,
        StutterSeverity::High => SeverityTone::Warn,
        StutterSeverity::Moderate => SeverityTone::Info,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SegmentAction {
    None,
    Start,
    End,
    Reset,
}

#[allow(dead_code)]
fn render_correlated_frame_spikes_section(
    ui: &mut Ui,
    active_sum: &FrameStatsSummary,
    correlated_spikes: &[CorrelatedFrameSpike],
    resolved_anchor_ms: Option<i64>,
    selected_spike_idx: &mut Option<usize>,
    lang: Language,
) {
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::strong(
                    ui,
                    lang,
                    TextKey::GameSpikesCorrelationTitle.logical(lang),
                    Palette::ACCENT_AMBER,
                );
                if resolved_anchor_ms.is_none() {
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Warn,
                        tr_logical(
                            lang,
                            "Relative CSV timestamps unaligned to session clock",
                            "طوابع CSV النسبية غير متوائمة مع ساعة الجلسة",
                        ),
                    );
                }
            });
            rtl::ltr_grid_scope(ui, |ui| {
                ScrollArea::vertical()
                    .id_salt("game_spikes_corr_scroll")
                    .max_height(135.0)
                    .show(ui, |ui| {
                        egui::Grid::new("game_spikes_corr_grid")
                            .striped(true)
                            .num_columns(8)
                            .spacing([12.0, 4.0])
                            .show(ui, |ui| {
                                rtl::strong(ui, lang, "#", Palette::TEXT_SECONDARY);
                                rtl::strong(
                                    ui,
                                    lang,
                                    tr_logical(lang, "Time (s)", "الزمن (ث)"),
                                    Palette::TEXT_SECONDARY,
                                );
                                rtl::strong(
                                    ui,
                                    lang,
                                    tr_logical(lang, "Frametime", "زمن الإطار"),
                                    Palette::TEXT_SECONDARY,
                                );
                                rtl::strong(
                                    ui,
                                    lang,
                                    tr_logical(lang, "Telemetry Status", "حالة الربط"),
                                    Palette::TEXT_SECONDARY,
                                );
                                rtl::strong(
                                    ui,
                                    lang,
                                    TextKey::GameStutterCauseCol.logical(lang),
                                    Palette::TEXT_SECONDARY,
                                );
                                rtl::strong(ui, lang, "CPU / GPU", Palette::TEXT_SECONDARY);
                                rtl::strong(ui, lang, "RAM / VRAM", Palette::TEXT_SECONDARY);
                                rtl::strong(ui, lang, "", Palette::TEXT_SECONDARY);
                                ui.end_row();

                                for (idx, sp) in active_sum.spikes.iter().take(50).enumerate() {
                                    let corr = correlated_spikes.get(idx);
                                    let is_sel = *selected_spike_idx == Some(idx);
                                    ui.label(format!("{}", idx + 1));
                                    ui.label(format!("{:.2}s", sp.time_s));
                                    ui.label(
                                        RichText::new(format!("{:.1} ms", sp.frame_time_ms))
                                            .color(Palette::ACCENT_ROSE),
                                    );
                                    let status_lbl = match corr.map(|c| c.status) {
                                        Some(SpikeCorrelationStatus::MatchedTelemetry) => {
                                            tr_logical(lang, "Matched", "متطابق")
                                        }
                                        Some(SpikeCorrelationStatus::NoTelemetryInWindow) => {
                                            tr_logical(lang, "No sample", "لا توجد عينة")
                                        }
                                        Some(SpikeCorrelationStatus::TimestampUnaligned) | None => {
                                            tr_logical(lang, "Unaligned", "غير متوائم")
                                        }
                                    };
                                    rtl::small(ui, lang, status_lbl, Palette::TEXT_MUTED);
                                    let cand = corr.map(|c| c.cause_candidate).unwrap_or_default();
                                    rtl::pill(ui, lang, stutter_cause_tone(cand), cand.label(lang));
                                    let cpu_gpu = corr
                                        .and_then(|c| c.metrics.as_ref())
                                        .map(|m| {
                                            format!(
                                                "{:.0}% / {}",
                                                m.cpu_avg_pct,
                                                m.gpu_util_pct
                                                    .map(|g| format!("{g:.0}%"))
                                                    .unwrap_or_else(|| "-".into())
                                            )
                                        })
                                        .unwrap_or_else(|| "-".into());
                                    let ram_vram = corr
                                        .and_then(|c| c.metrics.as_ref())
                                        .map(|m| {
                                            let vram = match (m.vram_used_mb, m.vram_total_mb) {
                                                (Some(u), Some(t)) if t > 0 => {
                                                    format!("{:.0}%", (u as f64 / t as f64) * 100.0)
                                                }
                                                _ => "-".into(),
                                            };
                                            format!("{:.0}% / {vram}", m.ram_pct)
                                        })
                                        .unwrap_or_else(|| "-".into());
                                    ui.label(cpu_gpu);
                                    ui.label(ram_vram);
                                    if rtl::selectable(
                                        ui,
                                        lang,
                                        is_sel,
                                        tr_logical(lang, "Inspect", "معاينة"),
                                    )
                                    .clicked()
                                    {
                                        *selected_spike_idx = Some(idx);
                                    }
                                    ui.end_row();
                                }
                            });
                    });
            });
            if let Some(sel) = (*selected_spike_idx).and_then(|i| correlated_spikes.get(i)) {
                ui.add_space(4.0);
                rtl::small(
                    ui,
                    lang,
                    sel.cause_candidate.disclaimer_note(lang),
                    Palette::TEXT_MUTED,
                );
            }
        });
    });
}

fn render_smart_stutter_explanation_card(
    ui: &mut Ui,
    active_sum: &FrameStatsSummary,
    eff_scope: AnalysisScope,
    tracked_focus: Option<bool>,
    correlated_episodes: &[CorrelatedStutterEpisode],
    view_mode: UiViewMode,
    lang: Language,
) {
    let narrative = active_sum.plain_stutter_narrative(
        eff_scope == AnalysisScope::FocusedGameplay,
        correlated_episodes,
        lang,
    );
    let tone = if active_sum.confirmed_focused_stutter_count > 0 {
        SeverityTone::Warn
    } else if active_sum.frame_count >= 10 {
        SeverityTone::Ok
    } else {
        SeverityTone::Info
    };

    subcard_frame(false).show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::strong(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Smart Stutter & Pacing Explanation",
                        "تفسير ذكي للتقطيع وسلاسة اللعب",
                    ),
                    Palette::ACCENT_CYAN,
                );
                rtl::pill(
                    ui,
                    lang,
                    tone,
                    &active_sum.format_stutter_count_label(eff_scope, lang),
                );
                if let Some(foc) = tracked_focus {
                    rtl::pill(
                        ui,
                        lang,
                        if foc {
                            SeverityTone::Ok
                        } else {
                            SeverityTone::Warn
                        },
                        if foc {
                            tr_logical(lang, "Window Focused", "النافذة في المقدمة")
                        } else {
                            tr_logical(lang, "Window Background", "النافذة في الخلفية")
                        },
                    );
                }
            });
            ui.add_space(4.0);
            if view_mode.is_advanced() {
                rtl::label(ui, lang, &narrative);
            }

            if !view_mode.is_advanced() {
                ui.add_space(6.0);
                let performing_txt = if active_sum.frame_count < 10 {
                    tr_logical(
                        lang,
                        "Collecting initial frames — at least 10 frames are needed.",
                        "جارٍ جمع الإطارات الأولية — يلزم 10 إطارات على الأقل.",
                    )
                    .to_owned()
                } else if active_sum.confirmed_focused_stutter_count == 0 {
                    if lang == Language::Arabic {
                        format!(
                            "سلاسة مستقرة ({:.1} FPS متوسط، 1% منخفض: {})",
                            active_sum.avg_fps,
                            active_sum
                                .canonical_1_pct_low_fps()
                                .map(|v| format!("{v:.1} FPS"))
                                .unwrap_or_else(|| "غير متاح".into())
                        )
                    } else {
                        format!(
                            "Smooth pacing ({:.1} avg FPS, 1% Low: {})",
                            active_sum.avg_fps,
                            active_sum
                                .canonical_1_pct_low_fps()
                                .map(|v| format!("{v:.1} FPS"))
                                .unwrap_or_else(|| "N/A".into())
                        )
                    }
                } else if lang == Language::Arabic {
                    format!(
                        "{} نوبة تقطيع مؤكدة أثناء اللعب (أسوأ إطار {:.1} ms)",
                        active_sum.confirmed_focused_stutter_count, active_sum.worst_frame_time_ms
                    )
                } else {
                    format!(
                        "{} confirmed gameplay stutter(s) (worst frame {:.1} ms)",
                        active_sum.confirmed_focused_stutter_count, active_sum.worst_frame_time_ms
                    )
                };
                let peak_ep = active_sum
                    .stutter_episodes
                    .iter()
                    .filter(|e| e.classification.is_confirmed_gameplay_stutter())
                    .max_by(|a, b| a.peak_frame_time_ms.total_cmp(&b.peak_frame_time_ms));
                let detected_txt = if lang == Language::Arabic {
                    let peak_part = peak_ep
                        .map(|ep| {
                            format!(
                                " | أشد نوبة عند \u{2066}t+{:.1}s\u{2069} (ذروة {:.1} ms)",
                                ep.start_time_s, ep.peak_frame_time_ms
                            )
                        })
                        .unwrap_or_default();
                    format!(
                        "نوبات مؤكدة: {} | تبديل نافذة (Alt+Tab): {} | سقف خلفية: {} | تحولات وتيرة مستقرة: {}{peak_part}",
                        active_sum.confirmed_focused_stutter_count,
                        active_sum.focus_transition_hitch_count,
                        active_sum.background_cap_episode_count,
                        active_sum.stable_low_fps_shift_count()
                    )
                } else {
                    let peak_part = peak_ep
                        .map(|ep| {
                            format!(
                                " | Peak at t+{:.1}s ({:.1} ms)",
                                ep.start_time_s, ep.peak_frame_time_ms
                            )
                        })
                        .unwrap_or_default();
                    format!(
                        "Confirmed gameplay: {} | Alt+Tab transition: {} | Background cap: {} | Steady shifts: {}{peak_part}",
                        active_sum.confirmed_focused_stutter_count,
                        active_sum.focus_transition_hitch_count,
                        active_sum.background_cap_episode_count,
                        active_sum.stable_low_fps_shift_count()
                    )
                };
                let next_step_txt = if active_sum.confirmed_focused_stutter_count == 0
                    && active_sum.non_gameplay_episode_count() > 0
                {
                    tr_logical(
                        lang,
                        "No hardware fault indicated — review Focused Gameplay vs Full Session to see excluded Alt+Tab/background intervals.",
                        "لا يوجد مؤشر على عطل عتادي — راجع مقارنة اللعب النشط مع الجلسة الكاملة لرؤية فترات Alt+Tab المستبعدة.",
                    )
                } else if active_sum.confirmed_focused_stutter_count > 0 {
                    tr_logical(
                        lang,
                        "Inspect Detailed Stutter Episodes below or record a dedicated Manual Gameplay Segment (avoid Alt+Tab) to check hardware pressure.",
                        "افحص تفاصيل نوبات التقطيع أدناه أو سجّل مقطع لعب يدوي بدون Alt+Tab لفحص ضغط العتاد.",
                    )
                } else {
                    tr_logical(
                        lang,
                        "Pacing looks steady in this scope. Keep monitoring or record a manual gameplay segment anytime.",
                        "تبدو الوتيرة مستقرة في هذا النطاق. يمكنك مواصلة المراقبة أو تسجيل مقطع لعب يدوي في أي وقت.",
                    )
                };
                rtl::compact_status_action_card(
                    ui,
                    lang,
                    tone,
                    &performing_txt,
                    &detected_txt,
                    Some(next_step_txt),
                );
            }

            ui.add_space(4.0);
            egui::CollapsingHeader::new(rtl::rich(
                lang,
                tr_logical(
                    lang,
                    "How Stutter Episodes Are Classified (6 Categories)",
                    "كيف يتم تصنيف نوبات التقطيع (6 فئات)",
                ),
            ))
            .id_salt(("v65_stutter_categories", view_mode.is_advanced()))
            .default_open(false)
            .show(ui, |ui| {
                for cls in StutterClassification::ALL {
                    let count = active_sum
                        .stutter_episodes
                        .iter()
                        .filter(|e| e.classification == cls)
                        .count();
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::pill(
                            ui,
                            lang,
                            stutter_classification_tone(cls),
                            &format!("{count} — {}", cls.label(lang)),
                        );
                        rtl::small(ui, lang, cls.explanation(lang), Palette::TEXT_MUTED);
                    });
                }
            });
        });
    });
}

fn compute_plot_scope_salt(
    session: Option<&GameSession>,
    capture_started_unix_ms: Option<i64>,
    time_window: GameTimeWindow,
    analysis_scope: AnalysisScope,
    manual_seg_active: bool,
) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    if let Some(s) = session {
        s.identity.pid.hash(&mut h);
        s.identity.start_time_secs.hash(&mut h);
    }
    capture_started_unix_ms.unwrap_or(0).hash(&mut h);
    (time_window as u8).hash(&mut h);
    (analysis_scope as u8).hash(&mut h);
    manual_seg_active.hash(&mut h);
    h.finish()
}

pub(crate) fn stutter_classification_tone(cls: StutterClassification) -> SeverityTone {
    match cls {
        StutterClassification::ConfirmedFocusedGameplayStutter => SeverityTone::Critical,
        StutterClassification::SustainedFpsDegradation => SeverityTone::Warn,
        StutterClassification::FocusTransitionHitch
        | StutterClassification::BackgroundFpsCap
        | StutterClassification::StableLowFpsPacing
        | StutterClassification::LoadingOrSceneTransition => SeverityTone::Neutral,
        StutterClassification::InsufficientEvidence => SeverityTone::Info,
    }
}

fn render_focus_breakdown_strip(
    ui: &mut Ui,
    full: &FrameStatsSummary,
    manual_gp: Option<&FrameStatsSummary>,
    focused: Option<&FrameStatsSummary>,
    lang: Language,
) {
    let focused_ref = focused.unwrap_or(full);
    let fmt_opt = |v: Option<f64>| -> String {
        v.map(|x| format!("{x:.1}"))
            .unwrap_or_else(|| "N/A".to_owned())
    };
    ui.add_space(6.0);
    subcard_frame(false).show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::strong(
                ui,
                lang,
                tr_logical(
                    lang,
                    "Focus-Aware Scope Breakdown (Full vs Manual Segment vs Focused Gameplay)",
                    "تفصيل النطاقات حسب تركيز النافذة (الجلسة الكاملة مقابل المقطع اليدوي واللعب النشط)",
                ),
                Palette::ACCENT_CYAN,
            );
            let cols = responsive_cols(ui, 155.0, 5);
            ui.columns(cols, |c| {
                // 1. Full Session FPS
                subcard_frame(false).show(&mut c[0], |ui| {
                    rtl::card_scope(ui, lang, |ui| {
                        rtl::small(
                            ui,
                            lang,
                            tr_logical(lang, "Full Session FPS", "FPS الجلسة الكاملة"),
                            Palette::TEXT_MUTED,
                        );
                        rtl::strong(
                            ui,
                            lang,
                            &format!("{:.1} FPS", full.avg_fps),
                            Palette::TEXT_PRIMARY,
                        );
                        rtl::small(
                            ui,
                            lang,
                            &format!(
                                "1% {} | {} fr ({:.1}s) | {}",
                                fmt_opt(full.canonical_1_pct_low_fps()),
                                full.frame_count,
                                full.duration_s,
                                full.format_stutter_count_label(AnalysisScope::FullSession, lang)
                            ),
                            Palette::TEXT_MUTED,
                        );
                    });
                });
                if cols >= 2 {
                    // 2. Manual Gameplay Segment FPS
                    subcard_frame(false).show(&mut c[1], |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            rtl::small(
                                ui,
                                lang,
                                tr_logical(
                                    lang,
                                    "Manual Gameplay FPS",
                                    "FPS المقطع اليدوي",
                                ),
                                Palette::TEXT_MUTED,
                            );
                            if let Some(mg) = manual_gp {
                                if mg.frame_count > 0 && mg.avg_fps.is_finite() {
                                    rtl::strong(
                                        ui,
                                        lang,
                                        &format!("{:.1} FPS", mg.avg_fps),
                                        Palette::ACCENT_CYAN,
                                    );
                                    rtl::small(
                                        ui,
                                        lang,
                                        &format!(
                                            "1% {} | {} fr ({:.1}s)",
                                            fmt_opt(mg.canonical_1_pct_low_fps()),
                                            mg.frame_count,
                                            mg.duration_s
                                        ),
                                        Palette::TEXT_MUTED,
                                    );
                                } else {
                                    rtl::strong(
                                        ui,
                                        lang,
                                        tr_logical(
                                            lang,
                                            "N/A — Zero valid frames",
                                            "غير متاح — صفر إطارات صالحة",
                                        ),
                                        Palette::TEXT_MUTED,
                                    );
                                }
                            } else {
                                rtl::strong(
                                    ui,
                                    lang,
                                    tr_logical(
                                        lang,
                                        "N/A — Manual gameplay segment not recorded",
                                        "غير متاح — لم يُسجّل مقطع لعب يدوي",
                                    ),
                                    Palette::TEXT_MUTED,
                                );
                                rtl::small(
                                    ui,
                                    lang,
                                    tr_logical(
                                        lang,
                                        "Click 'Start Gameplay Segment'",
                                        "اضغط 'بدء مقطع اللعب'",
                                    ),
                                    Palette::TEXT_MUTED,
                                );
                            }
                        });
                    });
                }
                if cols >= 3 {
                    // 3. Focused Gameplay FPS
                    subcard_frame(false).show(&mut c[2], |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            rtl::small(
                                ui,
                                lang,
                                tr_logical(
                                    lang,
                                    "Focused Gameplay FPS",
                                    "FPS اللعب في المقدمة",
                                ),
                                Palette::TEXT_MUTED,
                            );
                            if focused.is_none_or(|f| f.frame_count == 0) {
                                rtl::strong(
                                    ui,
                                    lang,
                                    tr_logical(lang, "No focused frames yet", "لا توجد إطارات تركيز بعد"),
                                    Palette::TEXT_MUTED,
                                );
                                return;
                            }
                            rtl::strong(
                                ui,
                                lang,
                                &format!("{:.1} FPS", focused_ref.avg_fps),
                                Palette::ACCENT_EMERALD,
                            );
                            rtl::small(
                                ui,
                                lang,
                                &format!(
                                    "1% {} | {} fr ({:.1}s) | {}",
                                    fmt_opt(focused_ref.canonical_1_pct_low_fps()),
                                    focused_ref.frame_count,
                                    focused_ref.duration_s,
                                    focused_ref.format_stutter_count_label(
                                        AnalysisScope::FocusedGameplay,
                                        lang
                                    )
                                ),
                                Palette::TEXT_MUTED,
                            );
                        });
                    });
                }
                if cols >= 4 {
                    // 4. Excluded Transition Frames
                    subcard_frame(false).show(&mut c[3], |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            rtl::small(
                                ui,
                                lang,
                                tr_logical(
                                    lang,
                                    "Excluded Transition Frames",
                                    "إطارات الانتقال المستبعدة",
                                ),
                                Palette::TEXT_MUTED,
                            );
                            rtl::strong(
                                ui,
                                lang,
                                &format!(
                                    "{} fr ({:.2}s)",
                                    focused_ref.transition_frames_excluded,
                                    focused_ref.excluded_transition_time_s
                                ),
                                Palette::ACCENT_AMBER,
                            );
                            rtl::small(
                                ui,
                                lang,
                                tr_logical(
                                    lang,
                                    "Alt+Tab / window focus cooldown",
                                    "تبديل النافذة (Alt+Tab) وفترة التهدئة",
                                ),
                                Palette::TEXT_MUTED,
                            );
                        });
                    });
                }
                if cols >= 5 {
                    // 5. Excluded Background Frames
                    subcard_frame(false).show(&mut c[4], |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            rtl::small(
                                ui,
                                lang,
                                tr_logical(
                                    lang,
                                    "Excluded Background Frames",
                                    "إطارات الخلفية المستبعدة",
                                ),
                                Palette::TEXT_MUTED,
                            );
                            rtl::strong(
                                ui,
                                lang,
                                &format!(
                                    "{} fr ({:.2}s)",
                                    focused_ref.background_frames_excluded,
                                    focused_ref.excluded_background_time_s
                                ),
                                Palette::ACCENT_AMBER,
                            );
                            rtl::small(
                                ui,
                                lang,
                                tr_logical(
                                    lang,
                                    "Game window unfocused / background cap",
                                    "اللعبة في الخلفية / خارج المقدمة",
                                ),
                                Palette::TEXT_MUTED,
                            );
                        });
                    });
                }
            });
            ui.add_space(4.0);
            rtl::small(
                ui,
                lang,
                tr_logical(
                    lang,
                    "Note: Win32 foreground tracking proves the game window has desktop focus; it does not prove active match vs in-game menu/lobby. All excluded frames remain preserved in Full Session analysis.",
                    "ملاحظة: يثبت تتبع نافذة المقدمة (Win32) وجود تركيز سطح المكتب على نافذة اللعبة فقط، ولا يثبت وحده اللعب داخل جولة فعلية مقابل القائمة. تظل جميع الإطارات المستبعدة محفوظة في الجلسة الكاملة.",
                ),
                Palette::TEXT_MUTED,
            );
        });
    });
}

/// V6.5 Multi-Scope Comparison Table: every column header names the exact scope its values were
/// calculated from (Full Session, Focused Gameplay, Manual Gameplay Segment). Values are never
/// substituted across scopes.
fn render_scope_comparison_table(
    ui: &mut Ui,
    full: &FrameStatsSummary,
    focused: Option<&FrameStatsSummary>,
    manual: Option<&FrameStatsSummary>,
    lang: Language,
) {
    let mut cols: Vec<(&str, &FrameStatsSummary, Color32, AnalysisScope)> = vec![(
        tr_logical(
            lang,
            "Full Session (All Frames)",
            "الجلسة الكاملة (كل الإطارات)",
        ),
        full,
        Palette::TEXT_PRIMARY,
        AnalysisScope::FullSession,
    )];
    if let Some(f) = focused.filter(|f| f.frame_count > 0) {
        cols.push((
            tr_logical(
                lang,
                "Focused Gameplay (Auto)",
                "اللعب أثناء التركيز (تلقائي)",
            ),
            f,
            Palette::ACCENT_EMERALD,
            AnalysisScope::FocusedGameplay,
        ));
    }
    if let Some(m) = manual.filter(|s| s.frame_count > 0) {
        cols.push((
            AnalysisScope::GameplayOnly.label(lang),
            m,
            Palette::ACCENT_CYAN,
            AnalysisScope::GameplayOnly,
        ));
    }
    let fmt_opt = |v: Option<f64>| -> String {
        v.map(|x| format!("{x:.1}"))
            .unwrap_or_else(|| "N/A".to_owned())
    };

    ui.add_space(6.0);
    subcard_frame(false).show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::strong(
                ui,
                lang,
                tr_logical(
                    lang,
                    "Scope Comparison — each column is calculated independently",
                    "مقارنة النطاقات — كل عمود محسوب بشكل مستقل",
                ),
                Palette::ACCENT_CYAN,
            );
            rtl::ltr_grid_scope(ui, |ui| {
                egui::Grid::new("v65_scope_cmp_grid")
                    .striped(true)
                    .num_columns(cols.len() + 1)
                    .spacing([18.0, 4.0])
                    .show(ui, |ui| {
                        rtl::strong(
                            ui,
                            lang,
                            tr_logical(lang, "Metric", "المقياس"),
                            Palette::TEXT_SECONDARY,
                        );
                        for (hdr, _, col, _) in &cols {
                            rtl::strong(ui, lang, hdr, *col);
                        }
                        ui.end_row();

                        let mut row = |label: &str, f: &dyn Fn(&FrameStatsSummary, AnalysisScope) -> String| {
                            rtl::label(ui, lang, label);
                            for (_, s, col, sc) in &cols {
                                rtl::label_colored(ui, lang, &f(s, *sc), *col);
                            }
                            ui.end_row();
                        };
                        row(
                            tr_logical(lang, "Frames (Duration)", "الإطارات (المدة)"),
                            &|s, _| format!("{} ({:.1}s)", s.frame_count, s.duration_s),
                        );
                        row(
                            tr_logical(lang, "Average FPS", "متوسط الإطارات FPS"),
                            &|s, _| {
                                if s.frame_count > 0 && s.avg_fps.is_finite() {
                                    format!("{:.1}", s.avg_fps)
                                } else {
                                    "N/A".to_owned()
                                }
                            },
                        );
                        row("1% Low FPS", &|s, _| fmt_opt(s.canonical_1_pct_low_fps()));
                        row("0.1% Low FPS", &|s, _| {
                            fmt_opt(s.canonical_0_1_pct_low_fps())
                        });
                        row(
                            tr_logical(lang, "Worst frame (ms)", "أسوأ إطار (ms)"),
                            &|s, _| format!("{:.2}", s.worst_frame_time_ms),
                        );
                        row(
                            tr_logical(lang, "Stutter episodes", "نوبات التقطيع"),
                            &|s, sc| s.format_stutter_count_label(sc, lang),
                        );
                        row(
                            tr_logical(lang, "Excluded (bg / transition)", "المستبعد (خلفية / انتقال)"),
                            &|s, _| {
                                format!(
                                    "{:.1}s / {:.1}s",
                                    s.excluded_background_time_s, s.excluded_transition_time_s
                                )
                            },
                        );
                    });
            });
            if focused.is_none_or(|f| f.frame_count == 0) || manual.is_none() {
                rtl::small(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Columns appear only for scopes that contain measured frames. Mark a Manual Gameplay Segment to add that column.",
                        "تظهر الأعمدة فقط للنطاقات التي تحتوي على إطارات مقاسة فعلياً. حدّد مقطع لعب يدوي لإضافة عموده.",
                    ),
                    Palette::TEXT_MUTED,
                );
            }
        });
    });
}

const EPISODE_TABLE_MIN_WIDTH: f32 = 860.0;
const EPISODE_HEADER_HEIGHT: f32 = 34.0;
const EPISODE_ROW_HEIGHT: f32 = 36.0;

pub(crate) struct EpisodeExplorerUiStateMut<'a> {
    pub(crate) selected_idx: &'a mut Option<usize>,
    pub(crate) selected_id: &'a mut Option<usize>,
    pub(crate) sort: &'a mut EpisodeSortField,
    pub(crate) filter: &'a mut EpisodeFilterMode,
    pub(crate) expanded: &'a mut bool,
    pub(crate) show_all: &'a mut bool,
    pub(crate) inspector_collapsed: &'a mut bool,
}

pub(crate) fn render_stutter_episodes_table_and_inspector(
    ui: &mut Ui,
    summary: &FrameStatsSummary,
    correlated_episodes: &[CorrelatedStutterEpisode],
    resolved_anchor_ms: Option<i64>,
    ui_state: &mut EpisodeExplorerUiStateMut<'_>,
    lang: Language,
    simple_view: bool,
) {
    let mut just_expanded = false;
    let total_episodes = summary.stutter_episodes.len();
    let (visible_indices, total_matching) = filter_and_sort_episode_indices(
        &summary.stutter_episodes,
        *ui_state.filter,
        *ui_state.sort,
        *ui_state.show_all,
    );

    let panel_resp = card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            // 1. Explorer Title Row + Primary View Toggles
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    if simple_view {
                        tr_logical(lang, "Stutter Moments", "لحظات التقطيع")
                    } else {
                        TextKey::GameEpisodeInspectorHeading.logical(lang)
                    },
                    Palette::ACCENT_CYAN,
                );
                let count_badge = if visible_indices.len() < total_matching {
                    if lang == Language::Arabic {
                        format!(
                            "عرض {} من {} نوبة (الإجمالي {total_episodes})",
                            visible_indices.len(),
                            total_matching
                        )
                    } else {
                        format!(
                            "Showing {} of {total_matching} matching ({total_episodes} total)",
                            visible_indices.len()
                        )
                    }
                } else if total_matching < total_episodes {
                    if lang == Language::Arabic {
                        format!("عرض {total_matching} من {total_episodes} نوبة")
                    } else {
                        format!("Showing {total_matching} of {total_episodes} episodes")
                    }
                } else if lang == Language::Arabic {
                    format!("عرض {total_episodes} من {total_episodes} نوبة")
                } else {
                    format!("Showing {total_episodes} of {total_episodes} episodes")
                };
                rtl::pill(ui, lang, SeverityTone::Info, &count_badge);
                if !simple_view {
                    rtl::pill(
                        ui,
                        lang,
                        stutter_classification_tone(summary.overall_stutter_classification),
                        &format!(
                            "{}: {} | Alt+Tab: {} | {}: {}",
                            tr_logical(lang, "Confirmed", "مؤكدة"),
                            summary.confirmed_focused_stutter_count,
                            summary.focus_transition_hitch_count,
                            tr_logical(lang, "BgCap", "خلفية"),
                            summary.background_cap_episode_count,
                        ),
                    );
                    if resolved_anchor_ms.is_none() && total_episodes > 0 {
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::Warn,
                            tr_logical(
                                lang,
                                "CSV unaligned to telemetry clock",
                                "ملف CSV غير متوائم مع ساعة القياس",
                            ),
                        );
                    }
                }
            });

            ui.add_space(4.0);

            // 2. Filter, Sort & Expand / Show-All Controls Toolbar
            subcard_frame(false).show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::small(
                            ui,
                            lang,
                            tr_logical(lang, "Filter:", "تصفية:"),
                            Palette::TEXT_MUTED,
                        );
                        for mode in EpisodeFilterMode::ALL {
                            let active = *ui_state.filter == mode;
                            if rtl::button_styled_with_min_width(
                                ui,
                                lang,
                                ButtonVariant::Secondary,
                                mode.label(lang),
                                active,
                                true,
                                None,
                                None,
                                Some(52.0),
                            )
                            .clicked()
                            {
                                *ui_state.filter = mode;
                            }
                        }

                        if *ui_state.filter != EpisodeFilterMode::All
                            && rtl::button_styled_with_min_width(
                                ui,
                                lang,
                                ButtonVariant::Secondary,
                                tr_logical(lang, "Reset", "إعادة ضبط"),
                                false,
                                true,
                                None,
                                None,
                                Some(50.0),
                            )
                            .clicked()
                        {
                            *ui_state.filter = EpisodeFilterMode::All;
                        }
                    });

                    ui.add_space(2.0);
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::small(
                            ui,
                            lang,
                            tr_logical(lang, "Sort:", "ترتيب:"),
                            Palette::TEXT_MUTED,
                        );
                        for field in EpisodeSortField::ALL {
                            let active = *ui_state.sort == field;
                            if rtl::button_styled_with_min_width(
                                ui,
                                lang,
                                ButtonVariant::Secondary,
                                field.label(lang),
                                active,
                                true,
                                None,
                                None,
                                Some(52.0),
                            )
                            .clicked()
                            {
                                *ui_state.sort = field;
                            }
                        }

                        let expand_lbl = if *ui_state.expanded {
                            tr_logical(lang, "Collapse Table", "تصغير الجدول")
                        } else {
                            tr_logical(lang, "Expand Table", "تكبير الجدول")
                        };
                        let expand_enabled = visible_indices.len() > 11 || *ui_state.expanded;
                        let expand_tip = if expand_enabled {
                            tr_logical(
                                lang,
                                "Maximize or restore stutter episode table height inside the window",
                                "تكبير أو استعادة ارتفاع جدول نوبات التقطيع داخل النافذة",
                            )
                        } else {
                            tr_logical(
                                lang,
                                "All visible episodes already fit without vertical scrolling",
                                "جميع النوبات المعروضة ظاهرة بالكامل دون تمرير",
                            )
                        };
                        if rtl::button_styled_with_min_width(
                            ui,
                            lang,
                            ButtonVariant::Secondary,
                            expand_lbl,
                            *ui_state.expanded,
                            expand_enabled,
                            Some(expand_tip),
                            None,
                            Some(92.0),
                        )
                        .clicked()
                        {
                            *ui_state.expanded = !*ui_state.expanded;
                            if *ui_state.expanded {
                                just_expanded = true;
                            }
                        }

                        // Only surface "Show All Episodes" when rows are actually hidden by the default cap.
                        let hidden_count = total_matching.saturating_sub(visible_indices.len());
                        if hidden_count > 0 {
                            let show_all_lbl = if lang == Language::Arabic {
                                format!("عرض كل النوبات ({total_matching})")
                            } else {
                                format!("Show All Episodes ({total_matching})")
                            };
                            let show_all_tip = if lang == Language::Arabic {
                                format!(
                                    "معروض {} من أصل {total_matching} نوبة مطابقة ({hidden_count} مخفية). انقر لعرض الكل بالتمرير السريع.",
                                    visible_indices.len()
                                )
                            } else {
                                format!(
                                    "Showing {} of {total_matching} matching episodes ({hidden_count} hidden). Click to reveal all with virtualized scrolling.",
                                    visible_indices.len()
                                )
                            };
                            if rtl::button_styled_with_min_width(
                                ui,
                                lang,
                                ButtonVariant::Secondary,
                                &show_all_lbl,
                                false,
                                true,
                                Some(&show_all_tip),
                                None,
                                Some(120.0),
                            )
                            .clicked()
                            {
                                *ui_state.show_all = true;
                            }
                        }
                    });
                });
            });

            ui.add_space(6.0);

            // Resolve selection cleanly against the underlying slice so selection persists across sort/filter.
            // If no episode has been selected yet, default to the top visible row in the current sort order.
            if ui_state.selected_id.is_none() && ui_state.selected_idx.is_none() {
                *ui_state.selected_idx = visible_indices.first().copied();
            }
            let resolved_sel_idx = resolve_selected_episode_index(
                &summary.stutter_episodes,
                ui_state.selected_id,
                ui_state.selected_idx,
            );

            // 3. Dedicated Full-Width Incident Table OR Empty State
            if total_episodes == 0 {
                rtl::empty_state(
                    ui,
                    lang,
                    SeverityTone::Ok,
                    tr_logical(
                        lang,
                        "No stutter episodes recorded in this scope",
                        "لم تُسجّل أي نوبات تقطيع في هذا النطاق",
                    ),
                    tr_logical(
                        lang,
                        "Frame pacing remained free of clustered stutter episodes here. Switch scope to inspect background/Alt+Tab transitions if any occurred.",
                        "بقي زمن الإطار خالياً من نوبات التقطيع المجمعة هنا. يمكنك تبديل النطاق لفحص تبديلات الخلفية إن وجدت.",
                    ),
                );
            } else if visible_indices.is_empty() {
                rtl::empty_state(
                    ui,
                    lang,
                    SeverityTone::Info,
                    tr_logical(
                        lang,
                        "No episodes match the active filter",
                        "لا توجد نوبات تطابق خيار التصفية المحدد",
                    ),
                    tr_logical(
                        lang,
                        "Reset filters to inspect all captured stutter and transition episodes.",
                        "أعد ضبط التصفية لعرض جميع النوبات المسجلة.",
                    ),
                );
                ui.add_space(4.0);
                if rtl::btn_secondary(
                    ui,
                    lang,
                    tr_logical(lang, "Reset Filters", "إعادة ضبط التصفية"),
                    None,
                )
                .clicked()
                {
                    *ui_state.filter = EpisodeFilterMode::All;
                }
            } else {
                render_episode_virtual_table(
                    ui,
                    summary,
                    correlated_episodes,
                    &visible_indices,
                    resolved_anchor_ms,
                    ui_state,
                    lang,
                    simple_view,
                );
            }

            // 4. Before / During / After Hardware Detail Inspector
            if let Some(orig_idx) = resolved_sel_idx {
                if let Some(ep) = summary.stutter_episodes.get(orig_idx) {
                    ui.add_space(8.0);
                    let fallback_corr;
                    let corr = match correlated_episodes
                        .get(orig_idx)
                        .filter(|c| c.episode.episode_id == ep.episode_id)
                        .or_else(|| {
                            correlated_episodes
                                .iter()
                                .find(|c| c.episode.episode_id == ep.episode_id)
                        }) {
                        Some(c) => c,
                        None => {
                            let fallback_status = if resolved_anchor_ms.is_some() {
                                SpikeCorrelationStatus::NoTelemetryInWindow
                            } else {
                                SpikeCorrelationStatus::TimestampUnaligned
                            };
                            let fallback_est = resolved_anchor_ms.map(|a| {
                                crate::diagnostics::game_perf::anchor_plus_seconds_ms(
                                    a,
                                    ep.start_time_s,
                                )
                            });
                            let fallback_ev = crate::diagnostics::stutter_evidence::evaluate_episode_evidence(
                                ep,
                                fallback_status,
                                TelemetryWindowStatus::NoSamplesYet,
                                TelemetryWindowStatus::NoSamplesYet,
                                TelemetryWindowStatus::NoSamplesYet,
                                None,
                                None,
                                None,
                                fallback_est,
                                &[],
                                false,
                            );
                            let fallback_cand = fallback_ev.primary_category.to_legacy_cause_candidate();
                            fallback_corr = CorrelatedStutterEpisode {
                                episode: ep.clone(),
                                estimated_unix_ms: fallback_est,
                                status: fallback_status,
                                before_status: TelemetryWindowStatus::NoSamplesYet,
                                during_status: TelemetryWindowStatus::NoSamplesYet,
                                after_status: TelemetryWindowStatus::NoSamplesYet,
                                before: None,
                                during: None,
                                after: None,
                                cause_candidate: fallback_cand,
                                evidence: Some(fallback_ev),
                            };
                            &fallback_corr
                        }
                    };
                    render_episode_detail_inspector(
                        ui,
                        summary,
                        corr,
                        &visible_indices,
                        orig_idx,
                        resolved_anchor_ms,
                        ui_state,
                        lang,
                        simple_view,
                    );
                }
            }
        });
    });

    if just_expanded {
        panel_resp.response.scroll_to_me(Some(egui::Align::TOP));
    }
}

fn episode_col_rects(row_rect: egui::Rect, lang: Language) -> [egui::Rect; 8] {
    const WEIGHTS: [f32; 8] = [0.055, 0.155, 0.090, 0.165, 0.095, 0.175, 0.175, 0.090];
    let w = row_rect.width().max(EPISODE_TABLE_MIN_WIDTH);
    let mut out = [egui::Rect::NOTHING; 8];
    if lang == Language::Arabic {
        let mut right = row_rect.right();
        for (i, weight) in WEIGHTS.iter().enumerate() {
            let cw = if i == 7 {
                (right - row_rect.left()).max(40.0)
            } else {
                (w * weight).round()
            };
            let left = (right - cw).max(row_rect.left());
            out[i] = egui::Rect::from_min_max(
                egui::pos2(left, row_rect.top()),
                egui::pos2(right, row_rect.bottom()),
            );
            right = left;
        }
    } else {
        let mut left = row_rect.left();
        for (i, weight) in WEIGHTS.iter().enumerate() {
            let cw = if i == 7 {
                (row_rect.right() - left).max(40.0)
            } else {
                (w * weight).round()
            };
            let right = (left + cw).min(row_rect.right());
            out[i] = egui::Rect::from_min_max(
                egui::pos2(left, row_rect.top()),
                egui::pos2(right, row_rect.bottom()),
            );
            left = right;
        }
    }
    out
}

fn fit_text_with_ellipsis(
    ui: &Ui,
    lang: Language,
    logical: &str,
    font_id: &egui::FontId,
    color: Color32,
    max_w: f32,
) -> std::sync::Arc<egui::Galley> {
    let visual = rtl::visual_str(lang, logical);
    let galley = ui.fonts(|f| f.layout_no_wrap(visual, font_id.clone(), color));
    if galley.size().x <= max_w || max_w <= 20.0 {
        return galley;
    }
    let chars: Vec<char> = logical.chars().collect();
    let mut lo = 0usize;
    let mut hi = chars.len();
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        let mut candidate: String = chars[..mid].iter().collect();
        candidate.push('…');
        let g = ui
            .fonts(|f| f.layout_no_wrap(rtl::visual_str(lang, &candidate), font_id.clone(), color));
        if g.size().x <= max_w {
            lo = mid;
        } else {
            hi = mid.saturating_sub(1);
        }
    }
    let mut trimmed: String = chars[..lo].iter().collect();
    trimmed.push('…');
    ui.fonts(|f| f.layout_no_wrap(rtl::visual_str(lang, &trimmed), font_id.clone(), color))
}

pub(crate) fn paint_cell_text(
    ui: &Ui,
    painter: &egui::Painter,
    lang: Language,
    cell_rect: egui::Rect,
    logical: &str,
    font_id: &egui::FontId,
    color: Color32,
) {
    let inner = cell_rect.shrink2(egui::vec2(6.0, 2.0));
    if inner.width() <= 6.0 || inner.height() <= 6.0 {
        return;
    }
    let galley = fit_text_with_ellipsis(ui, lang, logical, font_id, color, inner.width());
    // Keep every header and body cell consistently aligned per layout direction so
    // Arabic RTL columns stack directly under their right-aligned headers.
    let x = if lang == Language::Arabic {
        (inner.right() - galley.size().x).max(inner.left())
    } else {
        inner.left()
    };
    let y = inner.center().y - galley.size().y * 0.5;
    painter
        .with_clip_rect(inner)
        .galley(egui::pos2(x, y), galley, color);
}

pub(crate) fn paint_cell_pill(
    ui: &Ui,
    painter: &egui::Painter,
    lang: Language,
    cell_rect: egui::Rect,
    tone: SeverityTone,
    logical: &str,
) {
    let outer = cell_rect.shrink2(egui::vec2(4.0, 5.0));
    if outer.width() <= 16.0 || outer.height() <= 10.0 {
        return;
    }
    let mut font_id = egui::TextStyle::Small.resolve(ui.style());
    font_id.size = font_id.size.max(11.0);
    let pad_x = 8.0;
    let color = tone.color();
    let galley = fit_text_with_ellipsis(
        ui,
        lang,
        logical,
        &font_id,
        color,
        (outer.width() - pad_x * 2.0).max(16.0),
    );
    let pill_w = (galley.size().x + pad_x * 2.0).min(outer.width());
    let pill_h = (galley.size().y + 5.0).min(outer.height());
    let x0 = if lang == Language::Arabic {
        outer.right() - pill_w
    } else {
        outer.left()
    };
    let pill_rect = egui::Rect::from_min_size(
        egui::pos2(x0, outer.center().y - pill_h * 0.5),
        egui::vec2(pill_w, pill_h),
    );
    painter.rect(
        pill_rect,
        egui::Rounding::same(10.0),
        tone.pill_fill(),
        egui::Stroke::new(1.0, color),
    );
    let tx = pill_rect.center().x - galley.size().x * 0.5;
    let ty = pill_rect.center().y - galley.size().y * 0.5;
    painter
        .with_clip_rect(pill_rect)
        .galley(egui::pos2(tx, ty), galley, color);
}

pub(crate) fn paint_cell_action_button(
    ui: &Ui,
    painter: &egui::Painter,
    lang: Language,
    cell_rect: egui::Rect,
    is_selected: bool,
    is_hovered: bool,
    logical: &str,
) {
    let outer = cell_rect.shrink2(egui::vec2(5.0, 4.0));
    if outer.width() <= 16.0 || outer.height() <= 12.0 {
        return;
    }
    let mut font_id = egui::TextStyle::Small.resolve(ui.style());
    font_id.size = font_id.size.max(11.5);
    let text_col = if is_selected {
        Color32::WHITE
    } else {
        Palette::TEXT_PRIMARY
    };
    let fill = if is_selected {
        Palette::BG_SELECTED
    } else if is_hovered {
        Palette::BG_HOVER
    } else {
        Palette::BG_ELEVATED
    };
    let stroke = if is_selected || is_hovered {
        egui::Stroke::new(1.2, Palette::ACCENT_TEAL)
    } else {
        egui::Stroke::new(1.0, Color32::from_rgb(55, 76, 112))
    };
    let galley = fit_text_with_ellipsis(
        ui,
        lang,
        logical,
        &font_id,
        text_col,
        (outer.width() - 12.0).max(16.0),
    );
    let btn_w = (galley.size().x + 16.0).min(outer.width());
    let btn_h = 26.0_f32.min(outer.height());
    let btn_rect = egui::Rect::from_center_size(outer.center(), egui::vec2(btn_w, btn_h));
    painter.rect(btn_rect, egui::Rounding::same(6.0), fill, stroke);
    let tx = btn_rect.center().x - galley.size().x * 0.5;
    let ty = btn_rect.center().y - galley.size().y * 0.5;
    painter
        .with_clip_rect(btn_rect)
        .galley(egui::pos2(tx, ty), galley, text_col);
}

fn paint_episode_table_header(ui: &mut Ui, table_w: f32, lang: Language) {
    let (hdr_rect, _) = ui.allocate_exact_size(
        egui::vec2(table_w, EPISODE_HEADER_HEIGHT),
        egui::Sense::hover(),
    );
    if !ui.is_rect_visible(hdr_rect) {
        return;
    }
    let painter = ui.painter();
    painter.rect(
        hdr_rect,
        egui::Rounding {
            nw: 6.0,
            ne: 6.0,
            sw: 0.0,
            se: 0.0,
        },
        Palette::BG_ELEVATED,
        egui::Stroke::new(1.0, Palette::BORDER_SUBTLE),
    );

    let cols = episode_col_rects(hdr_rect, lang);
    let mut font_id = egui::TextStyle::Small.resolve(ui.style());
    font_id.size = font_id.size.max(12.0);
    let headers: [&str; 8] = [
        "#",
        tr_logical(lang, "Timestamp", "التوقيت"),
        tr_logical(lang, "Severity", "الشدة"),
        tr_logical(lang, "FPS Drop", "هبوط FPS"),
        tr_logical(lang, "Peak ms", "الذروة ms"),
        tr_logical(lang, "Classification", "التصنيف"),
        tr_logical(lang, "Correlation Candidate", "مرشح الارتباط"),
        tr_logical(lang, "Inspect", "معاينة"),
    ];

    for (i, label) in headers.iter().enumerate() {
        paint_cell_text(
            ui,
            painter,
            lang,
            cols[i],
            label,
            &font_id,
            Palette::TEXT_SECONDARY,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn render_episode_virtual_table(
    ui: &mut Ui,
    summary: &FrameStatsSummary,
    correlated_episodes: &[CorrelatedStutterEpisode],
    visible_indices: &[usize],
    resolved_anchor_ms: Option<i64>,
    ui_state: &mut EpisodeExplorerUiStateMut<'_>,
    lang: Language,
    simple_view: bool,
) {
    let avail_w = ui.available_width().max(320.0);
    let needs_hscroll = avail_w < EPISODE_TABLE_MIN_WIDTH;
    let table_w = if needs_hscroll {
        EPISODE_TABLE_MIN_WIDTH
    } else {
        avail_w
    };
    let viewport_h = ui.ctx().screen_rect().height();
    let table_h =
        compute_episode_table_height(viewport_h, visible_indices.len(), *ui_state.expanded);

    let render_table_inner = |ui: &mut Ui, ui_state: &mut EpisodeExplorerUiStateMut<'_>| {
        rtl::ltr_grid_scope(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            paint_episode_table_header(ui, table_w, lang);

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
                    .id_salt("game_stutter_episodes_vscroll")
                    .min_scrolled_height(table_h)
                    .max_height(table_h)
                    .auto_shrink([false, false])
                    .show_rows(ui, EPISODE_ROW_HEIGHT, visible_indices.len(), |ui, row_range| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        let body_font = egui::TextStyle::Body.resolve(ui.style());
                        let mut small_font = egui::TextStyle::Small.resolve(ui.style());
                        small_font.size = small_font.size.max(11.5);

                        for row_pos in row_range {
                            let orig_idx = visible_indices[row_pos];
                            let ep = &summary.stutter_episodes[orig_idx];
                            let corr_opt = correlated_episodes
                                .get(orig_idx)
                                .filter(|c| c.episode.episode_id == ep.episode_id)
                                .or_else(|| {
                                    correlated_episodes
                                        .iter()
                                        .find(|c| c.episode.episode_id == ep.episode_id)
                                });
                            let cand = corr_opt.map(|c| c.cause_candidate).unwrap_or_default();
                            let (cand_pill_lbl, cand_pill_tone): (String, SeverityTone) =
                                if let Some(ev) = corr_opt.and_then(|c| c.evidence.as_ref()) {
                                    let lbl = if ev.has_equally_plausible_tie {
                                        let second = ev
                                            .ranked_candidates
                                            .get(1)
                                            .map(|c| c.category.short_label(lang))
                                            .unwrap_or("");
                                        if lang == Language::Arabic {
                                            format!(
                                                "تقارب: {} / {second}",
                                                ev.primary_category.short_label(lang)
                                            )
                                        } else {
                                            format!(
                                                "Tie: {} / {second}",
                                                ev.primary_category.short_label(lang)
                                            )
                                        }
                                    } else if ev.primary_category
                                        == DiagnosticCandidateCategory::UnknownUndetermined
                                        || ev.primary_category
                                            == DiagnosticCandidateCategory::FocusMenuLoadingOrFrameCap
                                    {
                                        ev.primary_category.short_label(lang).to_owned()
                                    } else {
                                        format!(
                                            "{} ({})",
                                            ev.primary_category.short_label(lang),
                                            ev.primary_strength.short_label(lang)
                                        )
                                    };
                                    (
                                        lbl,
                                        evidence_tone_to_severity(
                                            ev.primary_category.tone(ev.primary_strength),
                                        ),
                                    )
                                } else {
                                    (
                                        compact_cause_label(cand, lang).to_owned(),
                                        stutter_cause_tone(cand),
                                    )
                                };
                            let is_sel = *ui_state.selected_id == Some(ep.episode_id)
                                || (ui_state.selected_id.is_none()
                                    && *ui_state.selected_idx == Some(orig_idx));

                            let (row_rect, mut row_resp) = ui.allocate_exact_size(
                                egui::vec2(table_w, EPISODE_ROW_HEIGHT),
                                egui::Sense::click(),
                            );
                            let hovered = row_resp.hovered();

                            row_resp.widget_info(|| {
                                egui::WidgetInfo::selected(
                                    egui::WidgetType::SelectableLabel,
                                    true,
                                    is_sel,
                                    format!(
                                        "#{} {}",
                                        ep.episode_id,
                                        if simple_view {
                                            simple_stutter_status_label(ep.classification, lang)
                                        } else {
                                            ep.classification.label(lang)
                                        }
                                    ),
                                )
                            });

                            if row_resp.clicked() {
                                *ui_state.selected_id = Some(ep.episode_id);
                                *ui_state.selected_idx = Some(orig_idx);
                            }

                            if ui.is_rect_visible(row_rect) {
                                let painter = ui.painter();
                                let row_bg = if is_sel {
                                    Palette::BG_ACTIVE
                                } else if hovered {
                                    Palette::BG_HOVER
                                } else if row_pos % 2 == 1 {
                                    Palette::BG_CARD_ALT
                                } else {
                                    Palette::BG_CARD
                                };
                                painter.rect_filled(row_rect, egui::Rounding::ZERO, row_bg);
                                painter.line_segment(
                                    [
                                        egui::pos2(row_rect.left(), row_rect.bottom() - 0.5),
                                        egui::pos2(row_rect.right(), row_rect.bottom() - 0.5),
                                    ],
                                    egui::Stroke::new(0.5, Palette::BORDER_SUBTLE),
                                );
                                if is_sel {
                                    let accent_bar = if lang == Language::Arabic {
                                        egui::Rect::from_min_max(
                                            egui::pos2(row_rect.right() - 3.0, row_rect.top()),
                                            row_rect.max,
                                        )
                                    } else {
                                        egui::Rect::from_min_max(
                                            row_rect.min,
                                            egui::pos2(row_rect.left() + 3.0, row_rect.bottom()),
                                        )
                                    };
                                    painter.rect_filled(
                                        accent_bar,
                                        egui::Rounding::ZERO,
                                        Palette::ACCENT_TEAL,
                                    );
                                    painter.rect_stroke(
                                        row_rect.shrink(0.5),
                                        egui::Rounding::ZERO,
                                        egui::Stroke::new(1.0, Palette::ACCENT_TEAL),
                                    );
                                }

                                let cols = episode_col_rects(row_rect, lang);

                                // #
                                paint_cell_text(
                                    ui,
                                    painter,
                                    lang,
                                    cols[0],
                                    &format!("#{}", ep.episode_id),
                                    &body_font,
                                    if is_sel {
                                        Color32::WHITE
                                    } else {
                                        Palette::TEXT_SECONDARY
                                    },
                                );

                                // Timestamp
                                let ts_str = format_episode_timestamp(ep, resolved_anchor_ms);
                                paint_cell_text(
                                    ui,
                                    painter,
                                    lang,
                                    cols[1],
                                    &ts_str,
                                    &small_font,
                                    Palette::TEXT_PRIMARY,
                                );

                                // Severity
                                let sev_tone = if ep.classification.is_confirmed_gameplay_stutter() {
                                    stutter_severity_tone(ep.severity)
                                } else {
                                    SeverityTone::Neutral
                                };
                                paint_cell_pill(
                                    ui,
                                    painter,
                                    lang,
                                    cols[2],
                                    sev_tone,
                                    ep.severity.label(lang),
                                );

                                // FPS Drop
                                let drop_str = format!(
                                    "{:.0} -> {:.0} FPS (-{:.0}%)",
                                    ep.local_baseline_fps,
                                    ep.min_fps_during_episode,
                                    ep.drop_ratio_pct
                                );
                                paint_cell_text(
                                    ui,
                                    painter,
                                    lang,
                                    cols[3],
                                    &drop_str,
                                    &small_font,
                                    Palette::TEXT_PRIMARY,
                                );

                                // Peak ms
                                let peak_col = if ep.classification.is_confirmed_gameplay_stutter() {
                                    Palette::ACCENT_ROSE
                                } else {
                                    Palette::ACCENT_AMBER
                                };
                                paint_cell_text(
                                    ui,
                                    painter,
                                    lang,
                                    cols[4],
                                    &format!("{:.1} ms", ep.peak_frame_time_ms),
                                    &body_font,
                                    peak_col,
                                );

                                // Classification (concise badge; full label + explanation on hover/inspector)
                                paint_cell_pill(
                                    ui,
                                    painter,
                                    lang,
                                    cols[5],
                                    stutter_classification_tone(ep.classification),
                                    compact_classification_label(ep.classification, lang),
                                );

                                // Correlation Candidate (concise badge; full label + evidence in inspector)
                                paint_cell_pill(
                                    ui,
                                    painter,
                                    lang,
                                    cols[6],
                                    cand_pill_tone,
                                    &cand_pill_lbl,
                                );

                                // Inspect action
                                let btn_lbl = if is_sel {
                                    tr_logical(lang, "Viewing", "معروض")
                                } else {
                                    tr_logical(lang, "Inspect", "معاينة")
                                };
                                paint_cell_action_button(
                                    ui,
                                    painter,
                                    lang,
                                    cols[7],
                                    is_sel,
                                    hovered,
                                    btn_lbl,
                                );
                            }

                            if hovered {
                                row_resp = row_resp
                                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                                    .on_hover_ui(|ui| {
                                        ui.set_max_width(440.0);
                                        rtl::card_scope(ui, lang, |ui| {
                                            let hover_hdr = if lang == Language::Arabic {
                                                format!(
                                                    "النوبة #{} · {:.2}s..{:.2}s ({:.0} ms) · الذروة {:.1} ms",
                                                    ep.episode_id,
                                                    ep.start_time_s,
                                                    ep.end_time_s,
                                                    ep.duration_ms,
                                                    ep.peak_frame_time_ms
                                                )
                                            } else {
                                                format!(
                                                    "Episode #{} · {:.2}s..{:.2}s ({:.0} ms) · Peak {:.1} ms",
                                                    ep.episode_id,
                                                    ep.start_time_s,
                                                    ep.end_time_s,
                                                    ep.duration_ms,
                                                    ep.peak_frame_time_ms
                                                )
                                            };
                                            rtl::strong(ui, lang, &hover_hdr, Palette::ACCENT_CYAN);
                                            rtl::row_wrapped(ui, lang, |ui| {
                                                rtl::pill(
                                                    ui,
                                                    lang,
                                                    stutter_classification_tone(ep.classification),
                                                    if simple_view {
                                                        simple_stutter_status_label(
                                                            ep.classification,
                                                            lang,
                                                        )
                                                    } else {
                                                        ep.classification.label(lang)
                                                    },
                                                );
                                                rtl::pill(
                                                    ui,
                                                    lang,
                                                    cand_pill_tone,
                                                    &cand_pill_lbl,
                                                );
                                            });
                                            rtl::small(
                                                ui,
                                                lang,
                                                &format!(
                                                    "{} · {}: {} · {}: {}",
                                                    ep.focus_state.label(lang),
                                                    tr_logical(lang, "Slow frames", "إطارات بطيئة"),
                                                    ep.slow_frame_count,
                                                    tr_logical(lang, "Dropped", "مفقودة"),
                                                    ep.verified_dropped_frames
                                                ),
                                                Palette::TEXT_SECONDARY,
                                            );
                                            rtl::small(
                                                ui,
                                                lang,
                                                ep.classification.explanation(lang),
                                                Palette::TEXT_MUTED,
                                            );
                                            rtl::small(
                                                ui,
                                                lang,
                                                cand.disclaimer_note(lang),
                                                Palette::TEXT_MUTED,
                                            );
                                        });
                                    });
                            }
                            let _ = row_resp;
                        }
                    });
            });
        });
    };

    if needs_hscroll {
        ScrollArea::horizontal()
            .id_salt("game_stutter_episodes_hscroll")
            .auto_shrink([false, true])
            .show(ui, |ui| {
                render_table_inner(ui, ui_state);
            });
    } else {
        render_table_inner(ui, ui_state);
    }
}

#[allow(clippy::too_many_arguments)]
fn render_episode_detail_inspector(
    ui: &mut Ui,
    summary: &FrameStatsSummary,
    corr: &CorrelatedStutterEpisode,
    visible_indices: &[usize],
    orig_idx: usize,
    resolved_anchor_ms: Option<i64>,
    ui_state: &mut EpisodeExplorerUiStateMut<'_>,
    lang: Language,
    simple_view: bool,
) {
    let ep = &corr.episode;
    subcard_frame(true).show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            // Inspector Title + Badges Row
            rtl::row_wrapped(ui, lang, |ui| {
                let ts_hdr = format_episode_timestamp(ep, resolved_anchor_ms);
                let title_text = if lang == Language::Arabic {
                    format!(
                        "النوبة #{} — {ts_hdr} · المدة {:.0} ms · الذروة {:.1} ms · {:.0} -> {:.0} FPS · هبوط {:.0}%",
                        ep.episode_id,
                        ep.duration_ms,
                        ep.peak_frame_time_ms,
                        ep.local_baseline_fps,
                        ep.min_fps_during_episode,
                        ep.drop_ratio_pct,
                    )
                } else {
                    format!(
                        "Episode #{} ({ts_hdr}, {:.0} ms, peak {:.1} ms, {:.0} -> {:.0} FPS -{:.0}%)",
                        ep.episode_id,
                        ep.duration_ms,
                        ep.peak_frame_time_ms,
                        ep.local_baseline_fps,
                        ep.min_fps_during_episode,
                        ep.drop_ratio_pct,
                    )
                };
                rtl::strong(ui, lang, &title_text, Palette::ACCENT_CYAN);
                rtl::pill(
                    ui,
                    lang,
                    stutter_classification_tone(ep.classification),
                    if simple_view {
                        simple_stutter_status_label(ep.classification, lang)
                    } else {
                        ep.classification.label(lang)
                    },
                );
                rtl::pill(ui, lang, SeverityTone::Neutral, ep.focus_state.label(lang));
                if let Some(ref ev) = corr.evidence {
                    rtl::pill(
                        ui,
                        lang,
                        evidence_tone_to_severity(ev.primary_category.tone(ev.primary_strength)),
                        ev.primary_category.label(lang),
                    );
                    if !simple_view {
                        rtl::pill(
                            ui,
                            lang,
                            evidence_tone_to_severity(ev.primary_strength.tone()),
                            ev.primary_strength.label(lang),
                        );
                    }
                } else {
                    rtl::pill(
                        ui,
                        lang,
                        stutter_cause_tone(corr.cause_candidate),
                        corr.cause_candidate.label(lang),
                    );
                }
                if !visible_indices.is_empty() && !visible_indices.contains(&orig_idx) {
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Info,
                        tr_logical(lang, "Hidden by active filter", "مخفي بالتصفية الحالية"),
                    );
                }
            });

            // Dedicated Prev/Next + Details Toggle Row so navigation buttons never split across lines
            rtl::row_wrapped(ui, lang, |ui| {
                if let Some(pos) = visible_indices.iter().position(|&i| i == orig_idx) {
                    let prev_enabled = pos > 0;
                    if rtl::button_styled_with_min_width(
                        ui,
                        lang,
                        ButtonVariant::Secondary,
                        tr_logical(lang, "◀ Prev", "▶ السابق"),
                        false,
                        prev_enabled,
                        None,
                        None,
                        Some(64.0),
                    )
                    .clicked()
                    {
                        if let Some(&prev_idx) = visible_indices.get(pos - 1) {
                            *ui_state.selected_idx = Some(prev_idx);
                            *ui_state.selected_id = summary
                                .stutter_episodes
                                .get(prev_idx)
                                .map(|e| e.episode_id);
                        }
                    }
                    let next_enabled = pos + 1 < visible_indices.len();
                    if rtl::button_styled_with_min_width(
                        ui,
                        lang,
                        ButtonVariant::Secondary,
                        tr_logical(lang, "Next ▶", "التالي ◀"),
                        false,
                        next_enabled,
                        None,
                        None,
                        Some(64.0),
                    )
                    .clicked()
                    {
                        if let Some(&next_idx) = visible_indices.get(pos + 1) {
                            *ui_state.selected_idx = Some(next_idx);
                            *ui_state.selected_id = summary
                                .stutter_episodes
                                .get(next_idx)
                                .map(|e| e.episode_id);
                        }
                    }
                    rtl::small(
                        ui,
                        lang,
                        &format!("{} / {}", pos + 1, visible_indices.len()),
                        Palette::TEXT_MUTED,
                    );
                }

                let toggle_lbl = if *ui_state.inspector_collapsed {
                    tr_logical(lang, "Show Before / During / After ▼", "إظهار قبل / أثناء / بعد ▼")
                } else {
                    tr_logical(lang, "Hide Before / During / After ▲", "إخفاء قبل / أثناء / بعد ▲")
                };
                if rtl::button_styled_with_min_width(
                    ui,
                    lang,
                    ButtonVariant::Secondary,
                    toggle_lbl,
                    false,
                    true,
                    None,
                    None,
                    Some(96.0),
                )
                .clicked()
                {
                    *ui_state.inspector_collapsed = !*ui_state.inspector_collapsed;
                }
            });

            if *ui_state.inspector_collapsed {
                return;
            }

            rtl::small(
                ui,
                lang,
                corr.cause_candidate.disclaimer_note(lang),
                Palette::TEXT_MUTED,
            );
            if let Some(ref dur_slice) = corr.during {
                let ep_culprits =
                    crate::diagnostics::game_perf::detect_background_culprits_for_slice(dur_slice);
                for culprit in ep_culprits.iter().take(3) {
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::pill(ui, lang, SeverityTone::Warn, culprit.kind.badge_label(lang));
                        rtl::small(ui, lang, culprit.summary(lang), Palette::ACCENT_AMBER);
                    });
                }
            }
            if let Some(ext_line) = corr.during.as_ref().and_then(|m| {
                m.external_ram_leader_name.as_ref().map(|n| {
                    format!(
                        "{}: {n} (PID {}) — {} MB (read-only observation)",
                        TextKey::GameExternalRamLeaderLabel.logical(lang),
                        m.external_ram_leader_pid.unwrap_or(0),
                        m.external_ram_leader_ws_mb.unwrap_or(0)
                    )
                })
            }) {
                rtl::small(ui, lang, &ext_line, Palette::ACCENT_AMBER);
            }

            ui.add_space(4.0);
            let cols = responsive_cols(ui, 325.0, 3);
            let before_title = tr_logical(
                lang,
                "Before (-5s..-0.5s)",
                "قبل النوبة (\u{2066}-5s..-0.5s\u{2069})",
            );
            let during_title = tr_logical(lang, "During Episode", "أثناء النوبة");
            let after_title = tr_logical(
                lang,
                "After (+0.5s..+5s)",
                "بعد النوبة (\u{2066}+0.5s..+5s\u{2069})",
            );

            if cols == 3 {
                ui.columns(3, |c| {
                    render_episode_slice_col(
                        &mut c[0],
                        ep.episode_id,
                        before_title,
                        corr.before.as_ref(),
                        corr.before_status,
                        false,
                        lang,
                    );
                    render_episode_slice_col(
                        &mut c[1],
                        ep.episode_id,
                        during_title,
                        corr.during.as_ref(),
                        corr.during_status,
                        true,
                        lang,
                    );
                    render_episode_slice_col(
                        &mut c[2],
                        ep.episode_id,
                        after_title,
                        corr.after.as_ref(),
                        corr.after_status,
                        false,
                        lang,
                    );
                });
            } else if cols == 2 {
                ui.columns(2, |c| {
                    render_episode_slice_col(
                        &mut c[0],
                        ep.episode_id,
                        before_title,
                        corr.before.as_ref(),
                        corr.before_status,
                        false,
                        lang,
                    );
                    render_episode_slice_col(
                        &mut c[1],
                        ep.episode_id,
                        during_title,
                        corr.during.as_ref(),
                        corr.during_status,
                        true,
                        lang,
                    );
                });
                ui.add_space(6.0);
                render_episode_slice_col(
                    ui,
                    ep.episode_id,
                    after_title,
                    corr.after.as_ref(),
                    corr.after_status,
                    false,
                    lang,
                );
            } else {
                render_episode_slice_col(
                    ui,
                    ep.episode_id,
                    before_title,
                    corr.before.as_ref(),
                    corr.before_status,
                    false,
                    lang,
                );
                ui.add_space(4.0);
                render_episode_slice_col(
                    ui,
                    ep.episode_id,
                    during_title,
                    corr.during.as_ref(),
                    corr.during_status,
                    true,
                    lang,
                );
                ui.add_space(4.0);
                render_episode_slice_col(
                    ui,
                    ep.episode_id,
                    after_title,
                    corr.after.as_ref(),
                    corr.after_status,
                    false,
                    lang,
                );
            }

            if let Some(ref ev) = corr.evidence {
                ui.add_space(6.0);
                render_episode_evidence_sections(ui, ep.episode_id, ev, corr.during.as_ref(), lang);
            } else {
                ui.add_space(4.0);
                rtl::small(ui, lang, ep.classification.explanation(lang), Palette::TEXT_SECONDARY);
            }
        });
    });
}

fn render_episode_evidence_sections(
    ui: &mut Ui,
    episode_id: usize,
    ev: &EpisodeDiagnosticEvidence,
    during: Option<&TelemetrySliceMetrics>,
    lang: Language,
) {
    ui.add_space(4.0);
    // Primary Status Verdict Line
    rtl::label_colored(ui, lang, ev.status_summary.text(lang), Color32::WHITE);
    rtl::small(
        ui,
        lang,
        ev.sample_coverage_summary.text(lang),
        Palette::TEXT_MUTED,
    );

    ui.add_space(6.0);

    // 1. What Happened
    subcard_frame(false).show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::strong(
                ui,
                lang,
                tr_logical(lang, "1. What Happened", "١. ماذا حدث؟"),
                Palette::ACCENT_CYAN,
            );
            ui.add_space(2.0);
            rtl::label_colored(ui, lang, ev.what_happened.text(lang), Color32::WHITE);
        });
    });

    ui.add_space(4.0);

    // 2. Hardware Evidence (Before -> During -> After Comparison Table + Synchronized OS Events)
    subcard_frame(false).show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::strong(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "2. Hardware Evidence (Before / During / After)",
                        "٢. أدلة العتاد (قبل / أثناء / بعد)",
                    ),
                    Palette::ACCENT_CYAN,
                );
                rtl::small(ui, lang, ev.freshness.describe(lang), Palette::TEXT_MUTED);
            });
            if ev.hardware_comparisons.is_empty() {
                rtl::small(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "No aligned Before/During/After hardware deltas available for this window.",
                        "لا تتوفر فروقات قياس عتاد محاذية لهذه النافذة.",
                    ),
                    Palette::TEXT_MUTED,
                );
            } else {
                ui.add_space(4.0);
                rtl::ltr_grid_scope(ui, |ui| {
                    egui::Grid::new(("v614_ep_hw_cmp_grid", episode_id))
                        .striped(true)
                        .num_columns(5)
                        .spacing([14.0, 3.0])
                        .show(ui, |ui| {
                            rtl::strong(
                                ui,
                                lang,
                                tr_logical(lang, "Metric", "المقياس"),
                                Palette::TEXT_SECONDARY,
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
                                Palette::ACCENT_CYAN,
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
                                tr_logical(lang, "Delta", "التغير"),
                                Palette::TEXT_SECONDARY,
                            );
                            ui.end_row();
                            for row in &ev.hardware_comparisons {
                                let metric_lbl = if lang == Language::Arabic {
                                    &row.metric_ar
                                } else {
                                    &row.metric_en
                                };
                                let delta_lbl = if lang == Language::Arabic {
                                    &row.change_note_ar
                                } else {
                                    &row.change_note_en
                                };
                                rtl::small(ui, lang, metric_lbl, Palette::TEXT_MUTED);
                                rtl::small(ui, lang, &row.before_val, Palette::TEXT_PRIMARY);
                                rtl::small(
                                    ui,
                                    lang,
                                    &row.during_val,
                                    match row.tone {
                                        EvidenceTone::Warn => Palette::ACCENT_AMBER,
                                        EvidenceTone::Critical => Palette::ACCENT_ROSE,
                                        EvidenceTone::Info => Palette::ACCENT_CYAN,
                                        _ => Color32::WHITE,
                                    },
                                );
                                rtl::small(ui, lang, &row.after_val, Palette::TEXT_PRIMARY);
                                rtl::small(ui, lang, delta_lbl, Palette::TEXT_SECONDARY);
                                ui.end_row();
                            }
                        });
                });
            }
            if let Some(d) = during {
                if let Some(ref cpu_leader) = d.external_cpu_leader_name {
                    let ext_cpu_line = if lang == Language::Arabic {
                        format!(
                            "أعلى حمل معالج خارجي: {cpu_leader} (PID {}) بنسبة {:.1}%",
                            d.external_cpu_leader_pid.unwrap_or(0),
                            d.max_external_cpu_pct.unwrap_or(0.0)
                        )
                    } else {
                        format!(
                            "Highest external CPU process: {cpu_leader} (PID {}) at {:.1}% CPU",
                            d.external_cpu_leader_pid.unwrap_or(0),
                            d.max_external_cpu_pct.unwrap_or(0.0)
                        )
                    };
                    rtl::small(ui, lang, &ext_cpu_line, Palette::TEXT_SECONDARY);
                }
            }
            for os_ev in &ev.matched_os_events {
                rtl::small(
                    ui,
                    lang,
                    &format!("Windows Event: {}", os_ev.text(lang)),
                    Palette::ACCENT_ROSE,
                );
            }
        });
    });

    ui.add_space(4.0);

    // 3. Possible Contributors (Ranked without inventing causality; equal ties shown transparently)
    subcard_frame(false).show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::strong(
                    ui,
                    lang,
                    tr_logical(lang, "3. Possible Contributors", "٣. المساهمون المحتملون"),
                    Palette::ACCENT_CYAN,
                );
                if ev.has_equally_plausible_tie {
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Warn,
                        tr_logical(
                            lang,
                            "Multiple candidates tied — no single winner assumed",
                            "تساوي عدة مرشحين — لم يُفترض سبب وحيد",
                        ),
                    );
                }
            });
            ui.add_space(4.0);
            for (idx, cand) in ev.ranked_candidates.iter().enumerate() {
                ui.push_id(("v614_cand_card", episode_id, idx), |ui| {
                    render_single_diagnostic_candidate(ui, cand, lang);
                });
                ui.add_space(4.0);
            }
        });
    });

    ui.add_space(4.0);

    // 4. Missing Evidence & 5. Safe Next Step
    let cols = responsive_cols(ui, 300.0, 2);
    if cols >= 2 {
        ui.columns(2, |c| {
            render_missing_evidence_box(&mut c[0], ev, lang);
            render_safe_next_step_box(&mut c[1], ev, lang);
        });
    } else {
        render_missing_evidence_box(ui, ev, lang);
        ui.add_space(4.0);
        render_safe_next_step_box(ui, ev, lang);
    }
}

fn render_single_diagnostic_candidate(ui: &mut Ui, cand: &DiagnosticCandidate, lang: Language) {
    subcard_frame(false).show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::strong(ui, lang, cand.title.text(lang), Color32::WHITE);
                rtl::pill(
                    ui,
                    lang,
                    evidence_tone_to_severity(cand.category.tone(cand.strength)),
                    cand.strength.label(lang),
                );
                rtl::pill(
                    ui,
                    lang,
                    evidence_tone_to_severity(cand.strength.tone()),
                    cand.status_phrase.text(lang),
                );
            });
            ui.add_space(2.0);
            rtl::small(ui, lang, cand.explanation.text(lang), Palette::TEXT_PRIMARY);
            for ob in &cand.supporting_observations {
                rtl::small(
                    ui,
                    lang,
                    &format!("+ {}", ob.text(lang)),
                    Palette::ACCENT_CYAN,
                );
            }
            for bda in &cand.before_during_after_notes {
                rtl::small(
                    ui,
                    lang,
                    &format!("Δ {}", bda.text(lang)),
                    Palette::TEXT_SECONDARY,
                );
            }
            for con in &cand.contradictory_or_absent {
                rtl::small(
                    ui,
                    lang,
                    &format!("! {}", con.text(lang)),
                    Palette::TEXT_MUTED,
                );
            }
        });
    });
}

fn render_missing_evidence_box(ui: &mut Ui, ev: &EpisodeDiagnosticEvidence, lang: Language) {
    subcard_frame(false).show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::strong(
                ui,
                lang,
                tr_logical(lang, "4. Missing Evidence", "٤. الأدلة المفقودة"),
                Palette::ACCENT_AMBER,
            );
            ui.add_space(2.0);
            if ev.missing_evidence.is_empty() {
                rtl::small(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Core CPU, GPU, memory, and disk sensors were sampled cleanly inside this window.",
                        "توفرت قراءات المعالج والبطاقة والذاكرة والقرص الأساسية داخل هذه النافذة.",
                    ),
                    Palette::TEXT_MUTED,
                );
            } else {
                for m in &ev.missing_evidence {
                    rtl::small(ui, lang, &format!("• {}", m.text(lang)), Palette::TEXT_MUTED);
                }
            }
        });
    });
}

fn render_safe_next_step_box(ui: &mut Ui, ev: &EpisodeDiagnosticEvidence, lang: Language) {
    subcard_frame(false).show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::strong(
                ui,
                lang,
                tr_logical(lang, "5. Safe Next Step", "٥. الخطوة التالية الآمنة"),
                Palette::ACCENT_EMERALD,
            );
            ui.add_space(2.0);
            rtl::label_colored(
                ui,
                lang,
                ev.safe_next_step.text(lang),
                Palette::ACCENT_EMERALD,
            );
        });
    });
}

#[allow(clippy::too_many_arguments)]
fn render_episode_slice_col(
    ui: &mut Ui,
    episode_id: usize,
    heading: &str,
    slice: Option<&TelemetrySliceMetrics>,
    win_status: TelemetryWindowStatus,
    highlight_during: bool,
    lang: Language,
) {
    subcard_frame(highlight_during).show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::strong(
                    ui,
                    lang,
                    heading,
                    if highlight_during {
                        Palette::ACCENT_CYAN
                    } else {
                        Palette::TEXT_PRIMARY
                    },
                );
                let badge_tone = match win_status {
                    TelemetryWindowStatus::SamplesAvailable if slice.is_some() => SeverityTone::Ok,
                    TelemetryWindowStatus::RecordingGap => SeverityTone::Warn,
                    _ => SeverityTone::Neutral,
                };
                rtl::pill(
                    ui,
                    lang,
                    badge_tone,
                    &telemetry_window_status_label(win_status, slice, lang),
                );
            });

            let Some(m) = slice else {
                let empty_msg = match win_status {
                    TelemetryWindowStatus::RecordingGap => tr_logical(
                        lang,
                        "Hardware telemetry has a recording gap inside this time window.",
                        "توجد فجوة في تسجيل قياسات العتاد خلال هذه الفترة الزمنية.",
                    ),
                    TelemetryWindowStatus::NoSamplesYet
                    | TelemetryWindowStatus::SamplesAvailable => tr_logical(
                        lang,
                        "No hardware telemetry samples fall inside this time window yet.",
                        "لا توجد عينات قياس عتاد ضمن هذه الفترة الزمنية بعد.",
                    ),
                };
                ui.add_space(4.0);
                rtl::small(ui, lang, empty_msg, Palette::TEXT_MUTED);
                return;
            };

            ui.add_space(4.0);
            let proc_not_seen = tr_logical(lang, "Process not active", "العملية غير نشطة");
            let cpu_str = if let Some(pt) = m.cpu_peak_thread_pct {
                format!("{:.1}% avg / {:.0}% thread", m.cpu_avg_pct, pt)
            } else {
                format!("{:.1}% / {:.1}%", m.cpu_avg_pct, m.cpu_max_pct)
            };
            let game_cpu = m
                .game_cpu_pct
                .map(|c| format!("{c:.1}%"))
                .unwrap_or_else(|| {
                    if m.sensor_statuses.game_process_seen {
                        sensor_status_text(SensorAvailability::TemporarilyUnavailable, lang)
                            .to_owned()
                    } else {
                        proc_not_seen.to_owned()
                    }
                });
            let cpu_temp = m
                .cpu_temp_c
                .map(|t| format!("{t:.0}°C"))
                .unwrap_or_else(|| sensor_status_text(m.sensor_statuses.cpu_temp, lang).to_owned());
            let gpu_clk = m
                .gpu_clock_mhz
                .map(|c| format!("{c} MHz"))
                .unwrap_or_else(|| "N/A".to_owned());
            let gpu_str = m
                .gpu_util_pct
                .map(|g| format!("{g:.0}% · {gpu_clk}"))
                .unwrap_or_else(|| sensor_status_text(m.sensor_statuses.gpu_util, lang).to_owned());
            let temp_pwr = format!(
                "{} / {}",
                m.gpu_temp_c
                    .map(|t| format!("{t:.0}°C"))
                    .unwrap_or_else(|| {
                        sensor_status_text(m.sensor_statuses.gpu_temp, lang).to_owned()
                    }),
                m.gpu_power_w
                    .map(|w| format!("{w:.0}W"))
                    .unwrap_or_else(|| {
                        sensor_status_text(m.sensor_statuses.gpu_power, lang).to_owned()
                    })
            );
            let vram = match (m.vram_used_mb, m.vram_total_mb) {
                (Some(u), Some(t)) => format!("{u} / {t} MB"),
                (Some(u), None) => format!("{u} MB"),
                _ => m
                    .dxgi_process_vram_mb
                    .map(|dx| format!("DXGI {dx} MB"))
                    .unwrap_or_else(|| sensor_status_text(m.sensor_statuses.vram, lang).to_owned()),
            };
            let commit_str = m
                .commit_pct
                .map(|c| format!("{c:.0}%"))
                .unwrap_or_else(|| sensor_status_text(m.sensor_statuses.commit, lang).to_owned());
            let avail_note = m
                .ram_available_mb
                .map(|a| format!(" ({a} MB free)"))
                .unwrap_or_default();
            let ram_commit = format!("{:.0}% / {commit_str}{avail_note}", m.ram_pct);
            let game_mem = m.game_ws_mb.map(|w| format!("{w} MB")).unwrap_or_else(|| {
                if m.sensor_statuses.game_process_seen {
                    sensor_status_text(SensorAvailability::TemporarilyUnavailable, lang).to_owned()
                } else {
                    proc_not_seen.to_owned()
                }
            });
            let disk_rw = format!(
                "R {:.1} / W {:.1} MB/s",
                m.disk_read_mbps, m.disk_write_mbps
            );

            let rows: [(&str, String); 9] = [
                (
                    tr_logical(lang, "CPU Avg / Max", "المعالج متوسط/أقصى"),
                    cpu_str,
                ),
                (tr_logical(lang, "Game CPU", "معالج اللعبة"), game_cpu),
                (tr_logical(lang, "CPU Temp", "حرارة المعالج"), cpu_temp),
                (
                    tr_logical(lang, "GPU Util / Clock", "الرسوميات / التردد"),
                    gpu_str,
                ),
                (
                    tr_logical(lang, "GPU Temp / Pwr", "حرارة / طاقة GPU"),
                    temp_pwr,
                ),
                (tr_logical(lang, "VRAM Used", "ذاكرة الفيديو VRAM"), vram),
                (
                    tr_logical(lang, "RAM / Commit", "الرام / الالتزام"),
                    ram_commit,
                ),
                (tr_logical(lang, "Game Memory WS", "ذاكرة اللعبة"), game_mem),
                (tr_logical(lang, "Disk R / W", "القرص قراءة/كتابة"), disk_rw),
            ];

            rtl::ltr_grid_scope(ui, |ui| {
                egui::Grid::new(("episode_slice_metrics_grid", episode_id, heading))
                    .striped(true)
                    .num_columns(2)
                    .spacing([12.0, 3.0])
                    .show(ui, |ui| {
                        for (label, val) in rows {
                            rtl::small(ui, lang, label, Palette::TEXT_MUTED);
                            rtl::small(ui, lang, &val, Palette::TEXT_PRIMARY);
                            ui.end_row();
                        }
                    });
            });
        });
    });
}

pub(crate) fn render_plain_diagnostic_card(
    ui: &mut Ui,
    lang: Language,
    view_mode: UiViewMode,
    diag: &PlainLanguageGameDiagnosis,
    custom_title: Option<(&str, &str)>,
) {
    let tone = match diag.verdict {
        PlainDiagnosticVerdict::Healthy => SeverityTone::Ok,
        PlainDiagnosticVerdict::Info => SeverityTone::Info,
        PlainDiagnosticVerdict::Caution => SeverityTone::Warn,
        PlainDiagnosticVerdict::Critical => SeverityTone::Critical,
        PlainDiagnosticVerdict::Insufficient => SeverityTone::Neutral,
    };
    let status_color = match diag.verdict {
        PlainDiagnosticVerdict::Healthy => Palette::ACCENT_EMERALD,
        PlainDiagnosticVerdict::Info => Palette::ACCENT_CYAN,
        PlainDiagnosticVerdict::Caution => Palette::ACCENT_AMBER,
        PlainDiagnosticVerdict::Critical => Palette::ACCENT_ROSE,
        PlainDiagnosticVerdict::Insufficient => Palette::TEXT_SECONDARY,
    };
    let (title_en, title_ar) =
        custom_title.unwrap_or(("Diagnostic Interpretation", "التفسير التشخيصي الذكي"));

    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    tr_logical(lang, title_en, title_ar),
                    Palette::ACCENT_CYAN,
                );
                rtl::pill(ui, lang, tone, diag.verdict_badge(lang));
            });
            ui.add_space(4.0);
            rtl::strong(ui, lang, diag.what_happening(lang), Palette::TEXT_LUMINOUS);
            ui.add_space(2.0);
            rtl::label_colored(ui, lang, diag.is_normal_text(lang), status_color);

            if !diag.evidence.is_empty() {
                ui.add_space(4.0);
                let max_items = if view_mode.is_advanced() {
                    diag.evidence.len()
                } else {
                    3.min(diag.evidence.len())
                };
                for item in diag.evidence.iter().take(max_items) {
                    let bullet_color = if item.is_red {
                        Palette::ACCENT_ROSE
                    } else if item.is_amber {
                        Palette::ACCENT_AMBER
                    } else if matches!(
                        item.kind,
                        crate::diagnostics::EvidenceStatus::InsufficientEvidence
                    ) {
                        Palette::TEXT_MUTED
                    } else {
                        Palette::TEXT_SECONDARY
                    };
                    let txt = if lang == Language::Arabic {
                        format!("• {}", item.label_ar)
                    } else {
                        format!("• {}", item.label_en)
                    };
                    rtl::small(ui, lang, &txt, bullet_color);
                }
                if !view_mode.is_advanced() && diag.evidence.len() > max_items {
                    let more = diag.evidence.len() - max_items;
                    let more_txt = if lang == Language::Arabic {
                        format!("\u{2066}+{more}\u{2069} تفاصيل إضافية متاحة في العرض المتقدم")
                    } else {
                        format!("+ {more} more evidence details available in Advanced View")
                    };
                    rtl::small(ui, lang, &more_txt, Palette::TEXT_MUTED);
                }
            }

            ui.add_space(4.0);
            let next_lbl = if lang == Language::Arabic {
                format!("الخطوة التالية: {}", diag.next_step(lang))
            } else {
                format!("Next step: {}", diag.next_step(lang))
            };
            rtl::small(ui, lang, &next_lbl, Palette::ACCENT_TEAL);
        });
    });
}

pub(crate) struct LiveFramePlotCfg<'a> {
    pub(crate) samples: &'a [FrameSample],
    pub(crate) spike_thresh_ms: f64,
    pub(crate) anchor_ms: Option<i64>,
    pub(crate) time_window: GameTimeWindow,
    pub(crate) analysis_scope: AnalysisScope,
    pub(crate) sync_bounds: Option<(f64, f64)>,
    pub(crate) link_id: egui::Id,
    pub(crate) plot_salt: u64,
    pub(crate) lang: Language,
    pub(crate) is_archived: bool,
}

fn push_spike_if_needed(
    spike_points: &mut Vec<[f64; 2]>,
    x: f64,
    sample: &FrameSample,
    spike_thresh_ms: f64,
) {
    let is_spike = (spike_thresh_ms > 0.0 && sample.frame_time_ms >= spike_thresh_ms)
        || sample.dropped == Some(true);
    if is_spike && spike_points.len() < 400 {
        spike_points.push([x, sample.frame_time_ms]);
    }
}

pub(crate) fn render_live_frame_plots(
    ui: &mut Ui,
    cfg: &LiveFramePlotCfg<'_>,
    draw_markers: &dyn Fn(&mut egui_plot::PlotUi),
) {
    let samples = cfg.samples;
    let spike_thresh_ms = cfg.spike_thresh_ms;
    let anchor_ms = cfg.anchor_ms;
    let time_window = cfg.time_window;
    let sync_bounds = cfg.sync_bounds;
    let link_id = cfg.link_id;
    let lang = cfg.lang;
    if samples.is_empty() {
        return;
    }

    let focused_buf: Vec<FrameSample>;
    let scope_samples: &[FrameSample] = if cfg.analysis_scope == AnalysisScope::FocusedGameplay {
        let kept: Vec<FrameSample> = samples
            .iter()
            .filter(|s| {
                matches!(
                    s.focus_state,
                    GameFocusState::Foreground | GameFocusState::Unknown
                )
            })
            .cloned()
            .collect();
        if kept.is_empty() {
            rtl::small(
                ui,
                lang,
                tr_logical(
                    lang,
                    "No focused foreground frames remain in this plot after excluding background and Alt+Tab transition intervals.",
                    "لا توجد إطارات لعب في المقدمة داخل هذا المخطط بعد استبعاد فترات الخلفية وتبديل النوافذ (Alt+Tab).",
                ),
                Palette::TEXT_MUTED,
            );
            return;
        } else {
            focused_buf = kept;
            &focused_buf
        }
    } else {
        samples
    };

    let anchor_s = anchor_ms.map(|ms| ms as f64 / 1000.0);
    let to_x = |time_s: f64| -> f64 { anchor_s.map_or(time_s, |a| a + time_s) };

    let first_sample_x = to_x(scope_samples.first().map(|s| s.time_s).unwrap_or(0.0));
    let last_sample_x = to_x(scope_samples.last().map(|s| s.time_s).unwrap_or(0.0));
    let frame_only_bounds = || -> (f64, f64) {
        let win_min = match time_window.duration_ms() {
            Some(dur_ms) => (last_sample_x - (dur_ms as f64 / 1000.0)).max(first_sample_x),
            None => first_sample_x,
        };
        (win_min, last_sample_x.max(win_min + 0.5))
    };

    let (mut min_x, mut max_x) = if let Some((b_min, b_max)) = sync_bounds {
        (b_min, b_max.max(b_min + 0.5))
    } else {
        frame_only_bounds()
    };

    let collect_in_bounds = |lo: f64, hi: f64| -> Vec<(f64, &FrameSample)> {
        scope_samples
            .iter()
            .filter_map(|s| {
                let x = to_x(s.time_s);
                if x.is_finite()
                    && x >= lo - 0.5
                    && x <= hi + 0.5
                    && s.frame_time_ms.is_finite()
                    && s.frame_time_ms > 0.0
                    && s.fps.is_finite()
                    && s.fps > 0.0
                {
                    Some((x, s))
                } else {
                    None
                }
            })
            .collect()
    };

    let mut filtered = collect_in_bounds(min_x, max_x);
    let mut using_capture_fallback_range = false;
    if filtered.is_empty() {
        let (fb_min, fb_max) = frame_only_bounds();
        filtered = collect_in_bounds(fb_min, fb_max);
        if !filtered.is_empty() {
            min_x = fb_min;
            max_x = fb_max;
            using_capture_fallback_range = sync_bounds.is_some();
        }
    }

    if filtered.is_empty() {
        rtl::small(
            ui,
            lang,
            tr_logical(
                lang,
                "No valid positive PresentMon frame samples recorded yet.",
                "لا توجد عينات إطارات PresentMon موجبة مسجلة بعد.",
            ),
            Palette::TEXT_MUTED,
        );
        return;
    }

    const MAX_PLOT_POINTS: usize = 2400;
    const FRAME_GAP_SECS: f64 = 2.0;

    let mut fps_segs: Vec<Vec<[f64; 2]>> = Vec::new();
    let mut ft_segs: Vec<Vec<[f64; 2]>> = Vec::new();
    let mut cur_fps_seg: Vec<[f64; 2]> = Vec::new();
    let mut cur_ft_seg: Vec<[f64; 2]> = Vec::new();
    let mut spike_points: Vec<[f64; 2]> = Vec::new();
    let mut max_fps_val = 0.0_f64;
    let mut max_ft_val = spike_thresh_ms.max(0.0);

    if filtered.len() <= MAX_PLOT_POINTS {
        let mut prev_x: Option<f64> = None;
        for &(x, s) in &filtered {
            if let Some(px) = prev_x {
                if (x - px) > FRAME_GAP_SECS {
                    if !cur_fps_seg.is_empty() {
                        fps_segs.push(std::mem::take(&mut cur_fps_seg));
                    }
                    if !cur_ft_seg.is_empty() {
                        ft_segs.push(std::mem::take(&mut cur_ft_seg));
                    }
                }
            }
            max_fps_val = max_fps_val.max(s.fps);
            max_ft_val = max_ft_val.max(s.frame_time_ms);
            cur_fps_seg.push([x, s.fps]);
            cur_ft_seg.push([x, s.frame_time_ms]);
            push_spike_if_needed(&mut spike_points, x, s, spike_thresh_ms);
            prev_x = Some(x);
        }
    } else {
        let bucket = (filtered.len() / MAX_PLOT_POINTS).max(2);
        let mut prev_x: Option<f64> = None;
        for chunk in filtered.chunks(bucket) {
            if let Some(min_fps_pt) = chunk.iter().min_by(|a, b| a.1.fps.total_cmp(&b.1.fps)) {
                if let Some(px) = prev_x {
                    if (min_fps_pt.0 - px) > FRAME_GAP_SECS {
                        if !cur_fps_seg.is_empty() {
                            fps_segs.push(std::mem::take(&mut cur_fps_seg));
                        }
                        if !cur_ft_seg.is_empty() {
                            ft_segs.push(std::mem::take(&mut cur_ft_seg));
                        }
                    }
                }
                max_fps_val = max_fps_val.max(min_fps_pt.1.fps);
                cur_fps_seg.push([min_fps_pt.0, min_fps_pt.1.fps]);
                prev_x = Some(min_fps_pt.0);
            }
            if let Some(max_ft_pt) = chunk
                .iter()
                .max_by(|a, b| a.1.frame_time_ms.total_cmp(&b.1.frame_time_ms))
            {
                max_ft_val = max_ft_val.max(max_ft_pt.1.frame_time_ms);
                cur_ft_seg.push([max_ft_pt.0, max_ft_pt.1.frame_time_ms]);
            }
        }
        for &(x, s) in &filtered {
            push_spike_if_needed(&mut spike_points, x, s, spike_thresh_ms);
        }
    }
    if !cur_fps_seg.is_empty() {
        fps_segs.push(cur_fps_seg);
    }
    if !cur_ft_seg.is_empty() {
        ft_segs.push(cur_ft_seg);
    }

    let fps_y_upper = compute_non_negative_y_upper(max_fps_val, 60.0);
    let ft_y_upper = compute_non_negative_y_upper(max_ft_val, 20.0);
    let active_link_id = if using_capture_fallback_range {
        egui::Id::new(("game_detective_capture_fallback_x", cfg.plot_salt))
    } else {
        link_id
    };

    let x_fmt_unix = |mark: egui_plot::GridMark, _range: &std::ops::RangeInclusive<f64>| {
        format_local_timestamp(mark.value)
    };
    let x_fmt_rel = |mark: egui_plot::GridMark, _range: &std::ops::RangeInclusive<f64>| {
        format!("{:.1}s", mark.value)
    };
    let y_nonneg_fmt = |mark: egui_plot::GridMark, _range: &std::ops::RangeInclusive<f64>| {
        if mark.value < -1e-6 {
            String::new()
        } else {
            format!("{:.0}", mark.value)
        }
    };

    if anchor_ms.is_none() {
        rtl::small(
            ui,
            lang,
            tr_logical(
                lang,
                "Offline CSV uses relative frame timestamps (not anchored to system wall-clock).",
                "ملف CSV يستخدم طوابع زمنية نسبية غير مربوطة بساعة النظام.",
            ),
            Palette::TEXT_MUTED,
        );
    } else if using_capture_fallback_range {
        rtl::small(
            ui,
            lang,
            tr_logical(
                lang,
                "Showing captured PresentMon stream range (capture ended outside trailing hardware window).",
                "يتم عرض نطاق بث PresentMon الملتقط (توقف الالتقاط خارج نافذة العتاد الأخيرة).",
            ),
            Palette::TEXT_MUTED,
        );
    }

    let fps_legend_label = if cfg.is_archived {
        tr_logical(lang, "Recorded FPS History", "سجل الإطارات المسجلة FPS")
    } else {
        tr_logical(lang, "Live FPS", "معدل الإطارات FPS")
    };
    let hidden_fps = rtl::interactive_chart_legend_mem(
        ui,
        lang,
        ("game_live_fps_legend", cfg.plot_salt),
        &[("fps", fps_legend_label, Palette::ACCENT_CYAN)],
    );
    ui.add_space(2.0);

    let fps_plot = Plot::new(egui::Id::new(("game_sync_live_fps_plot", cfg.plot_salt)))
        .height(110.0)
        .link_axis(active_link_id, true, false)
        .set_margin_fraction(egui::vec2(0.02, 0.0))
        .allow_scroll(false)
        .allow_drag(false)
        .allow_zoom(false)
        .allow_boxed_zoom(false)
        .include_x(min_x)
        .include_x(max_x)
        .include_y(0.0)
        .include_y(fps_y_upper)
        .y_axis_formatter(y_nonneg_fmt);
    let fps_plot = if anchor_ms.is_some() {
        fps_plot.x_axis_formatter(x_fmt_unix)
    } else {
        fps_plot.x_axis_formatter(x_fmt_rel)
    };
    fps_plot.show(ui, |plot_ui| {
        plot_ui.set_plot_bounds(egui_plot::PlotBounds::from_min_max(
            [min_x, 0.0],
            [max_x, fps_y_upper],
        ));
        if !hidden_fps.contains("fps") {
            for (i, seg) in fps_segs.into_iter().enumerate() {
                let mut line = Line::new(PlotPoints::new(seg))
                    .color(Palette::ACCENT_CYAN)
                    .width(1.6);
                if i == 0 {
                    let series_name = if cfg.is_archived {
                        tr(lang, "Recorded FPS History", "سجل الإطارات المسجلة FPS")
                    } else {
                        tr(lang, "Live FPS", "معدل الإطارات FPS")
                    };
                    line = line.name(series_name);
                }
                plot_ui.line(line);
            }
        }
        if anchor_ms.is_some() && !using_capture_fallback_range {
            draw_markers(plot_ui);
        }
    });

    ui.add_space(4.0);
    let hidden_ft = rtl::interactive_chart_legend_mem(
        ui,
        lang,
        ("game_live_ft_legend", cfg.plot_salt),
        &[
            (
                "ft",
                tr_logical(lang, "Frame Time (ms)", "زمن الإطار (ms)"),
                Palette::ACCENT_AMBER,
            ),
            (
                "thresh",
                tr_logical(lang, "Spike Threshold (ms)", "عتبة القفزة (ms)"),
                Palette::ACCENT_ROSE.linear_multiply(0.75),
            ),
            (
                "spikes",
                tr_logical(lang, "Stutter Spikes", "قفزات التقطيع"),
                Palette::ACCENT_ROSE,
            ),
        ],
    );
    ui.add_space(2.0);
    let ft_plot = Plot::new(egui::Id::new((
        "game_sync_live_frametime_plot",
        cfg.plot_salt,
    )))
    .height(110.0)
    .link_axis(active_link_id, true, false)
    .set_margin_fraction(egui::vec2(0.02, 0.0))
    .allow_scroll(false)
    .allow_drag(false)
    .allow_zoom(false)
    .allow_boxed_zoom(false)
    .include_x(min_x)
    .include_x(max_x)
    .include_y(0.0)
    .include_y(ft_y_upper)
    .y_axis_formatter(y_nonneg_fmt);
    let ft_plot = if anchor_ms.is_some() {
        ft_plot.x_axis_formatter(x_fmt_unix)
    } else {
        ft_plot.x_axis_formatter(x_fmt_rel)
    };
    ft_plot.show(ui, |plot_ui| {
        plot_ui.set_plot_bounds(egui_plot::PlotBounds::from_min_max(
            [min_x, 0.0],
            [max_x, ft_y_upper],
        ));
        if !hidden_ft.contains("ft") {
            for (i, seg) in ft_segs.into_iter().enumerate() {
                let mut line = Line::new(PlotPoints::new(seg))
                    .color(Palette::ACCENT_AMBER)
                    .width(1.6);
                if i == 0 {
                    line = line.name(tr(lang, "Frame Time (ms)", "زمن الإطار (ms)"));
                }
                plot_ui.line(line);
            }
        }
        if !hidden_ft.contains("thresh") && spike_thresh_ms > 0.0 {
            plot_ui.hline(
                egui_plot::HLine::new(spike_thresh_ms)
                    .color(Palette::ACCENT_ROSE.linear_multiply(0.55))
                    .width(1.0)
                    .name(tr(lang, "Spike Threshold (ms)", "عتبة القفزة (ms)")),
            );
        }
        if !hidden_ft.contains("spikes") && !spike_points.is_empty() {
            plot_ui.points(
                egui_plot::Points::new(PlotPoints::new(spike_points))
                    .color(Palette::ACCENT_ROSE)
                    .radius(3.2)
                    .name(tr(lang, "Stutter Spikes", "قفزات التقطيع")),
            );
        }
        if anchor_ms.is_some() && !using_capture_fallback_range {
            draw_markers(plot_ui);
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn render_hardware_only_session_charts(
    ui: &mut Ui,
    state: &mut GameDetectiveState,
    session: &GameSession,
    diagnosis: &GameCrashDiagnosis,
    anchor_ms: Option<i64>,
    lang: Language,
    view_mode: UiViewMode,
    history: &[TelemetryFrame],
    selected_spike_ts: Option<i64>,
) {
    let live_frame_view: Option<(&[FrameSample], f64)> = match &state.frame_capture {
        FrameCaptureStatus::Available {
            samples, summary, ..
        } if !samples.is_empty() => {
            Some((samples.as_slice(), summary.effective_spike_threshold_ms))
        }
        _ => None,
    };
    render_hardware_only_session_charts_with_frames(
        ui,
        &mut state.time_window,
        session,
        diagnosis,
        anchor_ms,
        lang,
        view_mode,
        history,
        selected_spike_ts,
        live_frame_view,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn render_hardware_only_session_charts_with_frames(
    ui: &mut Ui,
    time_window: &mut GameTimeWindow,
    session: &GameSession,
    diagnosis: &GameCrashDiagnosis,
    anchor_ms: Option<i64>,
    lang: Language,
    _view_mode: UiViewMode,
    history: &[TelemetryFrame],
    selected_spike_ts: Option<i64>,
    live_frame_view: Option<(&[FrameSample], f64)>,
) {
    let slice = filter_session_frames(history, session, *time_window);
    let owned_slice: Vec<TelemetryFrame> = slice.into_iter().cloned().collect();
    let cpu_temp_status = session_cpu_temp_availability(&owned_slice.iter().collect::<Vec<_>>());

    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    TextKey::GameTimelineTitle.logical(lang),
                    Palette::ACCENT_CYAN,
                );
                for (w, key) in [
                    (GameTimeWindow::ThirtySec, TextKey::Range30Sec),
                    (GameTimeWindow::OneMin, TextKey::Range1Min),
                    (GameTimeWindow::FiveMin, TextKey::Range5Min),
                    (GameTimeWindow::FifteenMin, TextKey::Range15Min),
                    (GameTimeWindow::EntireSession, TextKey::RangeSession),
                ] {
                    if rtl::selectable(ui, lang, *time_window == w, key.logical(lang)).clicked() {
                        *time_window = w;
                    }
                }
            });
            ui.add_space(4.0);
            rtl::row_wrapped(ui, lang, |ui| {
                let temp_tone = if cpu_temp_status == SensorAvailability::Available {
                    SeverityTone::Info
                } else {
                    SeverityTone::Neutral
                };
                rtl::pill(
                    ui,
                    lang,
                    temp_tone,
                    &format!(
                        "{}: {}",
                        tr_logical(lang, "CPU Temp", "حرارة المعالج"),
                        sensor_status_text(cpu_temp_status, lang)
                    ),
                );
                if let Some(last) = owned_slice.last() {
                    if let Some(pct) = last.gpu.utilization_pct.value {
                        let vram_part =
                            match (last.gpu.vram_used_mb.value, last.gpu.vram_total_mb.value) {
                                (Some(u), Some(t)) if t > 0 => format!(" | VRAM {u}/{t} MB"),
                                _ => String::new(),
                            };
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::Info,
                            &format!(
                                "{} {}%{}{}",
                                tr_logical(lang, "GPU", "الرسوميات"),
                                pct,
                                last.gpu
                                    .temperature_c
                                    .value
                                    .map(|t| format!(" | {t}°C"))
                                    .unwrap_or_default(),
                                vram_part,
                            ),
                        );
                    }
                    if let Some(proc_sample) = last.top_processes.iter().find(|p| {
                        p.pid == session.identity.pid
                            && p.start_time_secs == session.identity.start_time_secs
                    }) {
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::Neutral,
                            &format!(
                                "{}: {} MB",
                                tr_logical(lang, "Game WS", "ذاكرة اللعبة"),
                                proc_sample.working_set_mb
                            ),
                        );
                    }
                }
            });

            let plot_salt = compute_plot_scope_salt(
                Some(session),
                anchor_ms,
                *time_window,
                AnalysisScope::FullSession,
                false,
            );
            let link_id = egui::Id::new(("game_detective_sync_axes", plot_salt));
            if owned_slice.is_empty() {
                ui.add_space(4.0);
                rtl::empty_state(
                    ui,
                    lang,
                    SeverityTone::Neutral,
                    tr_logical(
                        lang,
                        "No Hardware Telemetry Recorded Yet",
                        "لا توجد قياسات عتاد مسجلة بعد",
                    ),
                    TextKey::EmptyTelemetryDetail.logical(lang),
                );
                return;
            }

            let max_gap_secs = 10.0_f64;
            let telemetry_bounds = Some(compute_synchronized_time_bounds(&owned_slice, None));
            let frame_bounds = live_frame_view.and_then(|(samples, _)| {
                let a_s = anchor_ms? as f64 / 1000.0;
                let first_s = samples.first()?.time_s;
                let last_s = samples.last()?.time_s;
                Some((a_s + first_s, a_s + last_s))
            });
            let (min_x, max_x) = compute_synchronized_game_x_bounds(
                telemetry_bounds,
                frame_bounds,
                time_window.duration_ms().map(|ms| (ms / 1000) as u64),
            );
            let min_ts_ms = (min_x * 1000.0) as i64;
            let max_ts_ms = (max_x * 1000.0) as i64;
            let x_axis_fmt = |mark: egui_plot::GridMark, _range: &std::ops::RangeInclusive<f64>| {
                format_local_timestamp(mark.value)
            };
            let y_nonneg_fmt =
                |mark: egui_plot::GridMark, _range: &std::ops::RangeInclusive<f64>| {
                    if mark.value < -1e-6 {
                        String::new()
                    } else {
                        format!("{:.0}", mark.value)
                    }
                };
            let _gaps = detect_time_gaps(&owned_slice, max_gap_secs);

            let confirmed_events: Vec<&WindowsSystemEvent> = if diagnosis.has_confirmed_incident {
                diagnosis
                    .evidence_events
                    .iter()
                    .filter(|e| {
                        e.timestamp_unix_ms >= min_ts_ms - 5_000
                            && e.timestamp_unix_ms <= max_ts_ms + 15_000
                    })
                    .collect()
            } else {
                Vec::new()
            };

            let draw_markers = |plot_ui: &mut egui_plot::PlotUi| {
                for ev in &confirmed_events {
                    plot_ui.vline(
                        VLine::new(ev.timestamp_unix_ms as f64 / 1000.0)
                            .color(Palette::ACCENT_ROSE)
                            .width(1.5),
                    );
                }
                if let Some(sp_ms) = selected_spike_ts {
                    plot_ui.vline(
                        VLine::new(sp_ms as f64 / 1000.0)
                            .color(Palette::ACCENT_CYAN)
                            .width(1.8),
                    );
                }
                if let Some(end_ms) = session.ended_at_unix_ms {
                    let end_color = if diagnosis.has_confirmed_incident {
                        Palette::ACCENT_AMBER
                    } else {
                        Palette::TEXT_MUTED
                    };
                    plot_ui.vline(VLine::new(end_ms as f64 / 1000.0).color(end_color).width(
                        if diagnosis.has_confirmed_incident {
                            1.8
                        } else {
                            1.1
                        },
                    ));
                }
            };

            ui.add_space(4.0);
            let render_hw_plots = |ui: &mut Ui| {
                // Plot: CPU & Game CPU %
                let cpu_segs =
                    extract_segments(&owned_slice, max_gap_secs, |f| Some(f.cpu_total_pct as f64));
                let game_cpu_segs = extract_segments(&owned_slice, max_gap_secs, |f| {
                    f.top_processes
                        .iter()
                        .find(|p| {
                            p.pid == session.identity.pid
                                && p.start_time_secs == session.identity.start_time_secs
                        })
                        .map(|p| p.cpu_pct as f64)
                });
                let hidden_cpu = rtl::interactive_chart_legend_mem(
                    ui,
                    lang,
                    ("game_sync_cpu_legend", plot_salt),
                    &[
                        (
                            "sys_cpu",
                            tr_logical(lang, "System CPU %", "معالج النظام %"),
                            Palette::ACCENT_CYAN,
                        ),
                        (
                            "game_cpu",
                            session.identity.name.as_str(),
                            Palette::ACCENT_EMERALD,
                        ),
                    ],
                );
                ui.add_space(2.0);
                Plot::new(egui::Id::new(("game_sync_cpu_plot", plot_salt)))
                    .height(105.0)
                    .link_axis(link_id, true, false)
                    .set_margin_fraction(egui::vec2(0.02, 0.0))
                    .allow_scroll(false)
                    .allow_drag(false)
                    .allow_zoom(false)
                    .allow_boxed_zoom(false)
                    .x_axis_formatter(x_axis_fmt)
                    .y_axis_formatter(y_nonneg_fmt)
                    .include_x(min_x)
                    .include_x(max_x)
                    .include_y(0.0)
                    .include_y(100.0)
                    .show(ui, |plot_ui| {
                        plot_ui.set_plot_bounds(egui_plot::PlotBounds::from_min_max(
                            [min_x, 0.0],
                            [max_x, 100.0],
                        ));
                        if !hidden_cpu.contains("sys_cpu") {
                            for (i, seg) in cpu_segs.into_iter().enumerate() {
                                let mut line = Line::new(PlotPoints::new(seg))
                                    .color(Palette::ACCENT_CYAN)
                                    .width(2.0);
                                if i == 0 {
                                    line = line.name(tr(lang, "System CPU %", "معالج النظام %"));
                                }
                                plot_ui.line(line);
                            }
                        }
                        if !hidden_cpu.contains("game_cpu") {
                            for (i, seg) in game_cpu_segs.into_iter().enumerate() {
                                let mut line = Line::new(PlotPoints::new(seg))
                                    .color(Palette::ACCENT_EMERALD)
                                    .width(1.8);
                                if i == 0 {
                                    line = line.name(&session.identity.name);
                                }
                                plot_ui.line(line);
                            }
                        }
                        draw_markers(plot_ui);
                    });

                ui.add_space(4.0);
                // Plot: GPU %, GPU Temp (°C) & VRAM Used %
                let gpu_segs = extract_segments(&owned_slice, max_gap_secs, |f| {
                    f.gpu.utilization_pct.value.map(|v| v as f64)
                });
                let gpu_temp_segs = extract_segments(&owned_slice, max_gap_secs, |f| {
                    f.gpu.temperature_c.value.map(|v| v as f64)
                });
                let vram_segs = extract_segments(&owned_slice, max_gap_secs, |f| {
                    let used = f.gpu.vram_used_mb.value? as f64;
                    let tot = f.gpu.vram_total_mb.value?.max(1) as f64;
                    Some((used / tot) * 100.0)
                });
                let gpu_max_y = compute_non_negative_y_upper(
                    gpu_temp_segs
                        .iter()
                        .flat_map(|s| s.iter().map(|p| p[1]))
                        .fold(100.0_f64, f64::max),
                    100.0,
                );
                let hidden_gpu = rtl::interactive_chart_legend_mem(
                    ui,
                    lang,
                    ("game_sync_gpu_legend", plot_salt),
                    &[
                        (
                            "gpu_util",
                            tr_logical(lang, "GPU %", "الرسوميات %"),
                            Palette::ACCENT_VIOLET,
                        ),
                        (
                            "gpu_temp",
                            tr_logical(lang, "GPU Temp (°C)", "حرارة الرسوميات (°C)"),
                            Palette::ACCENT_ROSE,
                        ),
                        (
                            "vram",
                            tr_logical(lang, "VRAM %", "ذاكرة الفيديو %"),
                            Palette::ACCENT_CYAN,
                        ),
                    ],
                );
                ui.add_space(2.0);
                Plot::new(egui::Id::new(("game_sync_gpu_plot", plot_salt)))
                    .height(105.0)
                    .link_axis(link_id, true, false)
                    .set_margin_fraction(egui::vec2(0.02, 0.0))
                    .allow_scroll(false)
                    .allow_drag(false)
                    .allow_zoom(false)
                    .allow_boxed_zoom(false)
                    .x_axis_formatter(x_axis_fmt)
                    .y_axis_formatter(y_nonneg_fmt)
                    .include_x(min_x)
                    .include_x(max_x)
                    .include_y(0.0)
                    .include_y(gpu_max_y)
                    .show(ui, |plot_ui| {
                        plot_ui.set_plot_bounds(egui_plot::PlotBounds::from_min_max(
                            [min_x, 0.0],
                            [max_x, gpu_max_y],
                        ));
                        if !hidden_gpu.contains("gpu_util") {
                            for (i, seg) in gpu_segs.into_iter().enumerate() {
                                let mut l = Line::new(PlotPoints::new(seg))
                                    .color(Palette::ACCENT_VIOLET)
                                    .width(1.8);
                                if i == 0 {
                                    l = l.name(tr(lang, "GPU %", "الرسوميات %"));
                                }
                                plot_ui.line(l);
                            }
                        }
                        if !hidden_gpu.contains("gpu_temp") {
                            for (i, seg) in gpu_temp_segs.into_iter().enumerate() {
                                let mut l = Line::new(PlotPoints::new(seg))
                                    .color(Palette::ACCENT_ROSE)
                                    .width(1.4);
                                if i == 0 {
                                    l = l.name(tr(lang, "GPU Temp (°C)", "حرارة الرسوميات (°C)"));
                                }
                                plot_ui.line(l);
                            }
                        }
                        if !hidden_gpu.contains("vram") {
                            for (i, seg) in vram_segs.into_iter().enumerate() {
                                let mut l = Line::new(PlotPoints::new(seg))
                                    .color(Palette::ACCENT_CYAN)
                                    .width(1.5);
                                if i == 0 {
                                    l = l.name(tr(lang, "VRAM %", "ذاكرة الفيديو %"));
                                }
                                plot_ui.line(l);
                            }
                        }
                        draw_markers(plot_ui);
                    });

                ui.add_space(4.0);
                // Plot: RAM %, Commit % & Game Memory %
                let ram_segs = extract_segments(&owned_slice, max_gap_secs, |f| {
                    let tot = f.memory.total_physical_mb.max(1) as f64;
                    Some((f.memory.in_use_physical_mb as f64 / tot) * 100.0)
                });
                let commit_segs = extract_segments(&owned_slice, max_gap_secs, |f| {
                    let cur = f.memory.commit_total_mb.value? as f64;
                    let lim = f.memory.commit_limit_mb.value?.max(1) as f64;
                    Some((cur / lim) * 100.0)
                });
                let game_mem_segs = extract_segments(&owned_slice, max_gap_secs, |f| {
                    let tot = f.memory.total_physical_mb.max(1) as f64;
                    f.top_processes
                        .iter()
                        .find(|p| {
                            p.pid == session.identity.pid
                                && p.start_time_secs == session.identity.start_time_secs
                        })
                        .map(|p| (p.working_set_mb as f64 / tot) * 100.0)
                });
                let hidden_mem = rtl::interactive_chart_legend_mem(
                    ui,
                    lang,
                    ("game_sync_mem_legend", plot_salt),
                    &[
                        (
                            "ram",
                            tr_logical(lang, "RAM %", "الذاكرة %"),
                            Palette::ACCENT_AMBER,
                        ),
                        (
                            "commit",
                            tr_logical(lang, "Commit %", "الالتزام %"),
                            Palette::ACCENT_ROSE,
                        ),
                        (
                            "game_mem",
                            tr_logical(lang, "Game Mem %", "ذاكرة اللعبة %"),
                            Palette::ACCENT_EMERALD,
                        ),
                    ],
                );
                ui.add_space(2.0);
                Plot::new(egui::Id::new(("game_sync_mem_plot", plot_salt)))
                    .height(105.0)
                    .link_axis(link_id, true, false)
                    .set_margin_fraction(egui::vec2(0.02, 0.0))
                    .allow_scroll(false)
                    .allow_drag(false)
                    .allow_zoom(false)
                    .allow_boxed_zoom(false)
                    .x_axis_formatter(x_axis_fmt)
                    .y_axis_formatter(y_nonneg_fmt)
                    .include_x(min_x)
                    .include_x(max_x)
                    .include_y(0.0)
                    .include_y(100.0)
                    .show(ui, |plot_ui| {
                        plot_ui.set_plot_bounds(egui_plot::PlotBounds::from_min_max(
                            [min_x, 0.0],
                            [max_x, 100.0],
                        ));
                        if !hidden_mem.contains("ram") {
                            for (i, seg) in ram_segs.into_iter().enumerate() {
                                let mut l = Line::new(PlotPoints::new(seg))
                                    .color(Palette::ACCENT_AMBER)
                                    .width(1.8);
                                if i == 0 {
                                    l = l.name(tr(lang, "RAM %", "الذاكرة %"));
                                }
                                plot_ui.line(l);
                            }
                        }
                        if !hidden_mem.contains("commit") {
                            for (i, seg) in commit_segs.into_iter().enumerate() {
                                let mut l = Line::new(PlotPoints::new(seg))
                                    .color(Palette::ACCENT_ROSE)
                                    .width(1.4);
                                if i == 0 {
                                    l = l.name(tr(lang, "Commit %", "الالتزام %"));
                                }
                                plot_ui.line(l);
                            }
                        }
                        if !hidden_mem.contains("game_mem") {
                            for (i, seg) in game_mem_segs.into_iter().enumerate() {
                                let mut l = Line::new(PlotPoints::new(seg))
                                    .color(Palette::ACCENT_EMERALD)
                                    .width(1.6);
                                if i == 0 {
                                    l = l.name(tr(lang, "Game Mem %", "ذاكرة اللعبة %"));
                                }
                                plot_ui.line(l);
                            }
                        }
                        draw_markers(plot_ui);
                    });

                ui.add_space(4.0);
                // Plot: Storage I/O (MB/s)
                let disk_segs = extract_segments(&owned_slice, max_gap_secs, |f| {
                    Some(f.disk_total_read_mbps + f.disk_total_write_mbps)
                });
                let disk_max_y = compute_non_negative_y_upper(
                    disk_segs
                        .iter()
                        .flat_map(|s| s.iter().map(|p| p[1]))
                        .fold(0.0_f64, f64::max),
                    10.0,
                );
                let hidden_disk = rtl::interactive_chart_legend_mem(
                    ui,
                    lang,
                    ("game_sync_disk_legend", plot_salt),
                    &[(
                        "disk_io",
                        tr_logical(lang, "Process Disk I/O MB/s", "نشاط القرص للعمليات MB/s"),
                        Palette::ACCENT_EMERALD,
                    )],
                );
                ui.add_space(2.0);
                Plot::new(egui::Id::new(("game_sync_disk_plot", plot_salt)))
                    .height(95.0)
                    .link_axis(link_id, true, false)
                    .set_margin_fraction(egui::vec2(0.02, 0.0))
                    .allow_scroll(false)
                    .allow_drag(false)
                    .allow_zoom(false)
                    .allow_boxed_zoom(false)
                    .x_axis_formatter(x_axis_fmt)
                    .y_axis_formatter(y_nonneg_fmt)
                    .include_x(min_x)
                    .include_x(max_x)
                    .include_y(0.0)
                    .include_y(disk_max_y)
                    .show(ui, |plot_ui| {
                        plot_ui.set_plot_bounds(egui_plot::PlotBounds::from_min_max(
                            [min_x, 0.0],
                            [max_x, disk_max_y],
                        ));
                        if !hidden_disk.contains("disk_io") {
                            for (i, seg) in disk_segs.into_iter().enumerate() {
                                let mut l = Line::new(PlotPoints::new(seg))
                                    .color(Palette::ACCENT_EMERALD)
                                    .width(1.6);
                                if i == 0 {
                                    l = l.name(tr(
                                        lang,
                                        "Process Disk I/O MB/s",
                                        "نشاط القرص للعمليات MB/s",
                                    ));
                                }
                                plot_ui.line(l);
                            }
                        }
                        draw_markers(plot_ui);
                    });
            };

            render_hw_plots(ui);
        });
    });
}

pub(crate) fn render_session_summary_card(
    ui: &mut Ui,
    summary: &GameSessionSummary,
    full_summary: Option<&FrameStatsSummary>,
    focused_summary: Option<&FrameStatsSummary>,
    diagnosis: &GameCrashDiagnosis,
    view_mode: UiViewMode,
    lang: Language,
) {
    let has_confirmed_incident = diagnosis.has_confirmed_incident;
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    TextKey::GameSessionSummaryTitle.logical(lang),
                    Palette::ACCENT_CYAN,
                );
                rtl::pill(
                    ui,
                    lang,
                    SeverityTone::Info,
                    &format!(
                        "{}: {}",
                        TextKey::GameMetricDuration.logical(lang),
                        format_duration_hms(summary.duration_ms)
                    ),
                );
                rtl::pill(
                    ui,
                    lang,
                    if summary.verified_incidents_count > 0 || has_confirmed_incident {
                        SeverityTone::Critical
                    } else {
                        SeverityTone::Ok
                    },
                    &if lang == Language::Arabic {
                        format!("حوادث مؤكدة: {}", summary.verified_incidents_count)
                    } else {
                        format!("Verified incidents: {}", summary.verified_incidents_count)
                    },
                );
                rtl::pill(
                    ui,
                    lang,
                    if summary.suspected_issues_count > 0 {
                        SeverityTone::Warn
                    } else {
                        SeverityTone::Neutral
                    },
                    &if lang == Language::Arabic {
                        format!("مؤشرات مشتبه بها: {}", summary.suspected_issues_count)
                    } else {
                        format!("Suspected issues: {}", summary.suspected_issues_count)
                    },
                );
                rtl::pill(
                    ui,
                    lang,
                    crash_tone(diagnosis.category),
                    diagnosis.category.label(lang),
                );
            });
            ui.add_space(4.0);
            rtl::label(
                ui,
                lang,
                if lang == Language::Arabic {
                    &diagnosis.cause_ar
                } else {
                    &diagnosis.cause_en
                },
            );
            ui.add_space(6.0);

            let gpu_temp_text = match (
                summary.gpu_temp_latest_c,
                summary.gpu_temp_avg_c,
                summary.gpu_temp_max_c,
            ) {
                (Some(cur), Some(avg), Some(max)) => {
                    format!("{cur:.1}°C (avg {avg:.1}°C / max {max:.1}°C)")
                }
                (Some(cur), _, _) => format!("{cur:.1}°C"),
                _ => format!(
                    "{}: {}",
                    TextKey::GameUnavailableSensor.logical(lang),
                    sensor_status_text(summary.gpu_temp_status, lang)
                ),
            };
            let ram_text = match (
                summary.ram_latest_used_mb,
                summary.ram_total_mb,
                summary.ram_peak_pct,
            ) {
                (Some(u), Some(t), Some(pk)) => {
                    format!("{u} / {t} MB (peak {pk:.1}%)")
                }
                (Some(u), Some(t), None) => format!("{u} / {t} MB"),
                _ => {
                    tr_logical(lang, "No telemetry samples yet", "لا توجد عينات قياس بعد").to_owned()
                }
            };
            let vram_text = match (
                summary.vram_latest_used_mb,
                summary.vram_total_mb,
                summary.vram_peak_pct,
            ) {
                (Some(u), Some(t), Some(pk)) => format!("{u} / {t} MB (peak {pk:.1}%)"),
                (Some(u), Some(t), None) => format!("{u} / {t} MB"),
                (Some(u), None, _) => format!("{u} MB"),
                _ => format!(
                    "{}: {}",
                    TextKey::GameUnavailableSensor.logical(lang),
                    sensor_status_text(summary.vram_status, lang)
                ),
            };

            let focused_fps_text = if let Some(foc) = focused_summary.filter(|f| f.frame_count > 0)
            {
                let low_1 = foc
                    .canonical_1_pct_low_fps()
                    .map(|v| format!("{v:.1}"))
                    .unwrap_or_else(|| "N/A".into());
                let low_01 = foc
                    .canonical_0_1_pct_low_fps()
                    .map(|v| format!("{v:.1}"))
                    .unwrap_or_else(|| "<200".into());
                format!(
                    "{:.1} FPS (1%: {low_1} | 0.1%: {low_01} | {} fr)",
                    foc.avg_fps, foc.frame_count
                )
            } else if let Some(full) = full_summary.filter(|f| f.frame_count > 0) {
                let low_1 = full
                    .canonical_1_pct_low_fps()
                    .map(|v| format!("{v:.1}"))
                    .unwrap_or_else(|| "N/A".into());
                if lang == Language::Arabic {
                    format!(
                        "لا توجد إطارات تركيز (الجلسة الكاملة {:.1} FPS | 1%: {low_1} | {} إطار)",
                        full.avg_fps, full.frame_count
                    )
                } else {
                    format!(
                        "No focused frames (Full session: {:.1} FPS | 1%: {low_1} | {} frames)",
                        full.avg_fps, full.frame_count
                    )
                }
            } else {
                tr_logical(
                    lang,
                    "Unavailable — no PresentMon frames yet",
                    "غير متاح — لا توجد إطارات PresentMon بعد",
                )
                .to_owned()
            };

            let active_fps_ref = focused_summary
                .filter(|f| f.frame_count > 0)
                .or_else(|| full_summary.filter(|f| f.frame_count > 0));
            let stutter_worst_text = if let Some(fref) = active_fps_ref {
                let scope_for_lbl = if focused_summary.is_some_and(|f| f.frame_count > 0) {
                    AnalysisScope::FocusedGameplay
                } else {
                    AnalysisScope::FullSession
                };
                format!(
                    "{} | Worst {:.1} ms",
                    fref.format_stutter_count_label(scope_for_lbl, lang),
                    fref.worst_frame_time_ms
                )
            } else {
                match (
                    summary.detected_frametime_spikes,
                    summary.max_frametime_spike_ms,
                ) {
                    (Some(cnt), Some(mx)) => format!("{cnt} (max {mx:.1} ms)"),
                    (Some(cnt), None) => format!("{cnt}"),
                    _ => tr_logical(
                        lang,
                        "Unavailable — no PresentMon source loaded",
                        "غير متاح — لم يُحمّل مصدر PresentMon",
                    )
                    .to_owned(),
                }
            };

            let excluded_bg_tr_text = if let Some(fref) = focused_summary.or(full_summary) {
                let total_excl_fr = fref.total_excluded_frames();
                let total_excl_s = fref.total_excluded_time_s();
                if lang == Language::Arabic {
                    format!(
                        "{:.1} ث ({} إطار: خلفية {} + انتقال {})",
                        total_excl_s,
                        total_excl_fr,
                        fref.background_frames_excluded,
                        fref.transition_frames_excluded
                    )
                } else {
                    format!(
                        "{:.1}s ({} frames: bg {} + transition {})",
                        total_excl_s,
                        total_excl_fr,
                        fref.background_frames_excluded,
                        fref.transition_frames_excluded
                    )
                }
            } else {
                tr_logical(lang, "None recorded", "لم يُسجّل استبعاد").to_owned()
            };

            let tiles: [(&str, &str, Color32); 6] = [
                (
                    tr_logical(lang, "Focused Gameplay FPS", "معدل إطارات اللعب في المقدمة"),
                    &focused_fps_text,
                    Palette::ACCENT_EMERALD,
                ),
                (
                    tr_logical(
                        lang,
                        "Stutter Episodes & Worst Frame",
                        "نوبات التقطيع وأسوأ إطار",
                    ),
                    &stutter_worst_text,
                    Palette::ACCENT_CYAN,
                ),
                (
                    tr_logical(
                        lang,
                        "Excluded Bg & Alt+Tab Time",
                        "وقت الخلفية وتبديل النافذة المستبعد",
                    ),
                    &excluded_bg_tr_text,
                    Palette::ACCENT_AMBER,
                ),
                (
                    tr_logical(lang, "GPU Temperature", "حرارة البطاقة الرسومية"),
                    &gpu_temp_text,
                    Palette::ACCENT_AMBER,
                ),
                (
                    tr_logical(lang, "System RAM", "ذاكرة النظام RAM"),
                    &ram_text,
                    Palette::TEXT_PRIMARY,
                ),
                (
                    tr_logical(lang, "GPU VRAM", "ذاكرة الفيديو VRAM"),
                    &vram_text,
                    Palette::ACCENT_VIOLET,
                ),
            ];
            let cols = responsive_cols(ui, 210.0, 3);
            ui.columns(cols, |c| {
                for (idx, (lbl, val, col)) in tiles.iter().enumerate() {
                    let target = &mut c[idx % cols];
                    subcard_frame(false).show(target, |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            rtl::small(ui, lang, lbl, Palette::TEXT_MUTED);
                            rtl::label_colored(ui, lang, val, *col);
                        });
                    });
                    target.add_space(4.0);
                }
            });

            let verified_notes = if lang == Language::Arabic {
                &summary.verified_incident_notes_ar
            } else {
                &summary.verified_incident_notes_en
            };
            if !verified_notes.is_empty() {
                ui.add_space(4.0);
                for note in verified_notes {
                    rtl::label_colored(ui, lang, &format!("• {note}"), Palette::ACCENT_ROSE);
                }
            }
            let suspected_notes = if lang == Language::Arabic {
                &summary.suspected_issue_notes_ar
            } else {
                &summary.suspected_issue_notes_en
            };
            if !suspected_notes.is_empty() {
                ui.add_space(4.0);
                for note in suspected_notes {
                    rtl::label_colored(ui, lang, &format!("• {note}"), Palette::ACCENT_AMBER);
                }
            }
            let missing_notes = if lang == Language::Arabic {
                &summary.missing_evidence_ar
            } else {
                &summary.missing_evidence_en
            };
            if !missing_notes.is_empty() {
                ui.add_space(4.0);
                let show_missing = |ui: &mut Ui| {
                    rtl::small(
                        ui,
                        lang,
                        TextKey::FreezeSectionMissing.logical(lang),
                        Palette::ACCENT_AMBER,
                    );
                    for m in missing_notes {
                        rtl::small(ui, lang, &format!("• {m}"), Palette::ACCENT_AMBER);
                    }
                };
                if view_mode.is_advanced() || missing_notes.len() <= 2 {
                    show_missing(ui);
                } else {
                    egui::CollapsingHeader::new(rtl::rich(
                        lang,
                        &format!(
                            "{} ({})",
                            TextKey::FreezeSectionMissing.logical(lang),
                            missing_notes.len()
                        ),
                    ))
                    .id_salt(("v65_summary_missing", view_mode.is_advanced()))
                    .default_open(false)
                    .show(ui, show_missing);
                }
            }

            let steps_src = if lang == Language::Arabic {
                &diagnosis.next_steps_ar
            } else {
                &diagnosis.next_steps_en
            };
            if !steps_src.is_empty() {
                ui.add_space(6.0);
                let step_refs: Vec<&str> = steps_src.iter().map(|s| s.as_str()).collect();
                rtl::safe_next_steps_card(ui, lang, &step_refs);
            }
        });
    });
}

fn render_crash_classification_card(
    ui: &mut Ui,
    session: &GameSession,
    diag: &GameCrashDiagnosis,
    cmd_tx: &Sender<CollectorCommand>,
    lang: Language,
) {
    render_crash_classification_card_inner(ui, session, diag, Some(cmd_tx), lang);
}

pub(crate) fn render_crash_classification_card_inner(
    ui: &mut Ui,
    session: &GameSession,
    diag: &GameCrashDiagnosis,
    cmd_tx: Option<&Sender<CollectorCommand>>,
    lang: Language,
) {
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    TextKey::GameCrashVerdictTitle.logical(lang),
                    Palette::ACCENT_CYAN,
                );
                rtl::pill(
                    ui,
                    lang,
                    crash_tone(diag.category),
                    diag.category.label(lang),
                );
                rtl::pill(
                    ui,
                    lang,
                    SeverityTone::from_evidence(diag.evidence_status),
                    evidence_status_badge(diag.evidence_status, lang),
                );
            });
            ui.add_space(6.0);

            // Explicitly separate Live Telemetry state from Confirmed Incident timestamp
            rtl::row_wrapped(ui, lang, |ui| {
                let live_label = if session.is_active {
                    tr_logical(lang, "Live Telemetry: Active", "القياس الحي: نشط")
                } else if session.stopped_by_user {
                    tr_logical(lang, "Session Stopped by User", "أوقفت الجلسة بواسطة المستخدم")
                } else if session.observed_process_exit {
                    tr_logical(lang, "Process Exited", "خرجت العملية")
                } else {
                    tr_logical(lang, "Session Inactive", "الجلسة غير نشطة")
                };
                rtl::pill(
                    ui,
                    lang,
                    if session.is_active {
                        SeverityTone::Info
                    } else {
                        SeverityTone::Neutral
                    },
                    live_label,
                );

                if let (true, Some(inc_ms)) = (diag.has_confirmed_incident, diag.incident_timestamp_ms)
                {
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Critical,
                        &format!(
                            "{}: {}",
                            tr_logical(lang, "Confirmed Incident Time", "وقت الحادث المؤكد"),
                            format_local_timestamp(inc_ms as f64 / 1000.0)
                        ),
                    );
                    if let Some(sub_ms) = diag.wer_submission_timestamp_ms {
                        if (sub_ms - inc_ms).abs() > 60_000 {
                            rtl::pill(
                                ui,
                                lang,
                                SeverityTone::Info,
                                &format!(
                                    "{}: {}",
                                    tr_logical(lang, "WER Log Submitted", "توقيت إرسال WER"),
                                    format_local_timestamp(sub_ms as f64 / 1000.0)
                                ),
                            );
                        }
                    }
                } else {
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Neutral,
                        TextKey::GameNoIncidentDetected.logical(lang),
                    );
                }
                if diag.excluded_historical_wer_count > 0 {
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Info,
                        &format!(
                            "{}: {}",
                            tr_logical(
                                lang,
                                "Excluded Historical WER",
                                "سجلات WER تاريخية مستبعدة"
                            ),
                            diag.excluded_historical_wer_count
                        ),
                    );
                }
            });
            ui.add_space(6.0);

            let cause = if lang == Language::Arabic {
                &diag.cause_ar
            } else {
                &diag.cause_en
            };
            rtl::strong(ui, lang, cause, Palette::TEXT_PRIMARY);
            ui.add_space(6.0);

            // Event-Log Search Scope transparency card
            let scope = &diag.event_search_scope;
            subcard_frame(false).show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::small(
                            ui,
                            lang,
                            TextKey::GameEventSearchScope.logical(lang),
                            Palette::ACCENT_CYAN,
                        );
                        if scope.subset_limited {
                            rtl::pill(
                                ui,
                                lang,
                                SeverityTone::Warn,
                                tr_logical(lang, "Subset Limited", "مقيد بحد جزئي"),
                            );
                        }
                        if let Some(tx) = cmd_tx {
                            if rtl::button(
                                ui,
                                lang,
                                tr_logical(
                                    lang,
                                    "Refresh Event Log (200)",
                                    "تحديث سجل الأحداث (200)",
                                ),
                            )
                            .clicked()
                            {
                                let _ = tx.try_send(CollectorCommand::RefreshEventsAndInventory);
                            }
                        }
                    });
                    let win_str = format!(
                        "{} -> {} | {} {} | {} {} | {} {}",
                        format_local_timestamp(scope.window_start_unix_ms as f64 / 1000.0),
                        format_local_timestamp(scope.window_end_unix_ms as f64 / 1000.0),
                        scope.events_in_window,
                        tr_logical(lang, "in window", "ضمن النطاق"),
                        scope.total_loaded_events,
                        tr_logical(lang, "loaded", "محمّل"),
                        scope.matched_events_count,
                        tr_logical(lang, "matched", "مطابق"),
                    );
                    rtl::small(ui, lang, &win_str, Palette::TEXT_SECONDARY);
                    let channels = if lang == Language::Arabic {
                        &scope.channels_ar
                    } else {
                        &scope.channels_en
                    };
                    rtl::small(ui, lang, channels, Palette::TEXT_MUTED);
                    let limit_note = if lang == Language::Arabic {
                        &scope.limit_note_ar
                    } else {
                        &scope.limit_note_en
                    };
                    if !limit_note.is_empty() {
                        rtl::small(
                            ui,
                            lang,
                            limit_note,
                            if scope.subset_limited {
                                Palette::ACCENT_AMBER
                            } else {
                                Palette::TEXT_MUTED
                            },
                        );
                    }
                });
            });
            ui.add_space(6.0);

            rtl::small(
                ui,
                lang,
                TextKey::FreezeSectionFacts.logical(lang),
                Palette::ACCENT_CYAN,
            );
            let facts = if lang == Language::Arabic {
                &diag.observed_ar
            } else {
                &diag.observed_en
            };
            for fact in facts {
                rtl::label(ui, lang, &format!("• {fact}"));
            }

            if !diag.suspected_events.is_empty() {
                ui.add_space(6.0);
                rtl::small(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Suspected / Uncorroborated System Events (not counted as confirmed proof):",
                        "أحداث نظام مشتبه بها / غير مرتبطة مباشرة بمعرّف العملية (ليست إثباتاً مؤكداً):",
                    ),
                    Palette::ACCENT_AMBER,
                );
                for ev in diag.suspected_events.iter().take(4) {
                    rtl::small(
                        ui,
                        lang,
                        &format!(
                            "• {} | {} (ID {}): {}",
                            format_local_timestamp(ev.timestamp_unix_ms as f64 / 1000.0),
                            ev.provider_name,
                            ev.event_id,
                            ev.summary
                        ),
                        Palette::TEXT_SECONDARY,
                    );
                }
            }

            let missing = if lang == Language::Arabic {
                &diag.missing_evidence_ar
            } else {
                &diag.missing_evidence_en
            };
            if !missing.is_empty() {
                ui.add_space(6.0);
                rtl::small(
                    ui,
                    lang,
                    TextKey::FreezeSectionMissing.logical(lang),
                    Palette::ACCENT_AMBER,
                );
                for m in missing {
                    rtl::label_colored(ui, lang, &format!("• {m}"), Palette::ACCENT_AMBER);
                }
            }

            let next = if lang == Language::Arabic {
                &diag.next_steps_ar
            } else {
                &diag.next_steps_en
            };
            if !next.is_empty() {
                ui.add_space(6.0);
                rtl::small(
                    ui,
                    lang,
                    TextKey::FreezeSectionActions.logical(lang),
                    Palette::ACCENT_EMERALD,
                );
                for s in next {
                    rtl::label_colored(ui, lang, &format!("• {s}"), Palette::TEXT_SECONDARY);
                }
            }
        });
    });
}

pub(crate) fn render_incident_timeline_card(
    ui: &mut Ui,
    timeline: &[GameTimelineEntry],
    lang: Language,
) {
    if timeline.is_empty() {
        return;
    }
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::subheading(
                ui,
                lang,
                TextKey::GameChronTimelineTitle.logical(lang),
                Palette::ACCENT_CYAN,
            );
            ui.add_space(4.0);
            rtl::ltr_grid_scope(ui, |ui| {
                ScrollArea::vertical()
                    .id_salt("game_chron_timeline_scroll")
                    .max_height(160.0)
                    .show(ui, |ui| {
                        egui::Grid::new("game_chron_timeline_grid")
                            .striped(true)
                            .num_columns(4)
                            .spacing([12.0, 4.0])
                            .show(ui, |ui| {
                                for entry in timeline {
                                    ui.label(
                                        RichText::new(format_local_timestamp(
                                            entry.timestamp_unix_ms as f64 / 1000.0,
                                        ))
                                        .small()
                                        .color(Palette::TEXT_MUTED),
                                    );
                                    let (tone, kind_lbl) = match entry.kind {
                                        TimelineEntryKind::SessionStart => {
                                            (SeverityTone::Ok, tr_logical(lang, "START", "بدء"))
                                        }
                                        TimelineEntryKind::FrameSpike => {
                                            (SeverityTone::Warn, tr_logical(lang, "SPIKE", "قفزة"))
                                        }
                                        TimelineEntryKind::CorrelatedEvent => (
                                            SeverityTone::Critical,
                                            tr_logical(lang, "EVENT", "حدث"),
                                        ),
                                        TimelineEntryKind::SessionEnd => (
                                            SeverityTone::Neutral,
                                            tr_logical(lang, "END", "نهاية"),
                                        ),
                                    };
                                    rtl::pill(ui, lang, tone, kind_lbl);
                                    let title = if lang == Language::Arabic {
                                        &entry.title_ar
                                    } else {
                                        &entry.title_en
                                    };
                                    let detail = if lang == Language::Arabic {
                                        &entry.detail_ar
                                    } else {
                                        &entry.detail_en
                                    };
                                    rtl::strong(ui, lang, title, Palette::TEXT_PRIMARY);
                                    rtl::small(ui, lang, detail, Palette::TEXT_SECONDARY);
                                    ui.end_row();
                                }
                            });
                    });
            });
        });
    });
}

fn slice_window_status_label(
    status: TelemetryWindowStatus,
    slice: Option<&TelemetrySliceMetrics>,
    lang: Language,
) -> String {
    match status {
        TelemetryWindowStatus::SamplesAvailable => {
            let n = slice.map(|s| s.sample_count).unwrap_or(0);
            if lang == Language::Arabic {
                format!("عينات متاحة (n={n})")
            } else {
                format!("Samples (n={n})")
            }
        }
        TelemetryWindowStatus::NoSamplesYet => TextKey::GameNoSamplesYet.logical(lang).to_owned(),
        TelemetryWindowStatus::RecordingGap => TextKey::GameRecordingGap.logical(lang).to_owned(),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn render_before_during_after_card(
    ui: &mut Ui,
    inspector: &IncidentSnapshotWindow,
    lang: Language,
    history: &[TelemetryFrame],
    has_confirmed_incident: bool,
    is_spike_mode: bool,
    selected_spike_idx: &mut Option<usize>,
    manual_snapshot_ts_ms: &mut Option<i64>,
) {
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            let title = if is_spike_mode {
                TextKey::GameInspectorTitle.logical(lang)
            } else if inspector.is_confirmed_incident {
                TextKey::GameConfirmedIncidentTitle.logical(lang)
            } else {
                TextKey::GameManualSnapshotTitle.logical(lang)
            };

            rtl::row_wrapped(ui, lang, |ui| {
                rtl::subheading(ui, lang, title, Palette::ACCENT_CYAN);
                if is_spike_mode {
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Warn,
                        tr_logical(lang, "Selected Frame Spike", "قفزة التقطيع المحددة"),
                    );
                    if rtl::button(
                        ui,
                        lang,
                        tr_logical(
                            lang,
                            if has_confirmed_incident {
                                "Back to Crash Incident"
                            } else {
                                "Back to Snapshot"
                            },
                            if has_confirmed_incident {
                                "العودة لحادث الجلسة"
                            } else {
                                "العودة للّقطة"
                            },
                        ),
                    )
                    .clicked()
                    {
                        *selected_spike_idx = None;
                    }
                } else if inspector.is_confirmed_incident {
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Critical,
                        tr_logical(lang, "CONFIRMED INCIDENT", "حادث مؤكد"),
                    );
                } else {
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Info,
                        tr_logical(
                            lang,
                            "Manual Snapshot (Telemetry Inspection Only)",
                            "لقطة يدوية (معاينة قياسات فقط)",
                        ),
                    );
                    if has_confirmed_incident
                        && manual_snapshot_ts_ms.is_some()
                        && rtl::button(
                            ui,
                            lang,
                            tr_logical(lang, "Back to Crash Incident", "العودة لحادث الجلسة"),
                        )
                        .clicked()
                    {
                        *manual_snapshot_ts_ms = None;
                    }
                }

                ui.label(
                    RichText::new(format!(
                        "@ {}",
                        format_local_timestamp(inspector.incident_timestamp_ms as f64 / 1000.0)
                    ))
                    .small()
                    .color(if inspector.is_confirmed_incident {
                        Palette::ACCENT_ROSE
                    } else {
                        Palette::ACCENT_AMBER
                    }),
                );
            });

            if !is_spike_mode && !history.is_empty() {
                ui.add_space(4.0);
                let cur_idx = history
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, f)| {
                        (f.timestamp_unix_ms - inspector.incident_timestamp_ms).abs()
                    })
                    .map(|(i, _)| i)
                    .unwrap_or(history.len().saturating_sub(1));
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::small(
                        ui,
                        lang,
                        tr_logical(lang, "Inspect Timestamp:", "معاينة لحظة:"),
                        Palette::TEXT_MUTED,
                    );
                    if cur_idx > 0
                        && rtl::button(ui, lang, tr_logical(lang, "< Older Sample", "< أقدم"))
                            .clicked()
                    {
                        *manual_snapshot_ts_ms = Some(history[cur_idx - 1].timestamp_unix_ms);
                    }
                    if cur_idx + 1 < history.len()
                        && rtl::button(ui, lang, tr_logical(lang, "Newer Sample >", "أحدث >"))
                            .clicked()
                    {
                        *manual_snapshot_ts_ms = Some(history[cur_idx + 1].timestamp_unix_ms);
                    }
                    if let Some(last) = history.last() {
                        if (!has_confirmed_incident || manual_snapshot_ts_ms.is_some())
                            && rtl::button(ui, lang, tr_logical(lang, "Latest Sample", "أحدث عينة"))
                                .clicked()
                        {
                            *manual_snapshot_ts_ms = Some(last.timestamp_unix_ms);
                        }
                    }
                });
            }
            ui.add_space(6.0);

            let unavailable_fmt = |avail: SensorAvailability| -> String {
                format!(
                    "{}: {}",
                    TextKey::GameUnavailableSensor.logical(lang),
                    sensor_status_text(avail, lang)
                )
            };
            let proc_not_running = || -> String {
                tr_logical(lang, "Process not running", "العملية غير نشطة").to_owned()
            };
            let fmt_opt_f32 = |o: Option<f32>, unit: &str, avail: SensorAvailability| -> String {
                o.map(|v| format!("{v:.1}{unit}"))
                    .unwrap_or_else(|| unavailable_fmt(avail))
            };
            let fmt_opt_f64 = |o: Option<f64>, unit: &str, avail: SensorAvailability| -> String {
                o.map(|v| format!("{v:.1}{unit}"))
                    .unwrap_or_else(|| unavailable_fmt(avail))
            };

            let metric_val = |status: TelemetryWindowStatus,
                              slice: &Option<TelemetrySliceMetrics>,
                              row: usize|
             -> String {
                match status {
                    TelemetryWindowStatus::NoSamplesYet => {
                        return TextKey::GameNoSamplesYet.logical(lang).to_owned();
                    }
                    TelemetryWindowStatus::RecordingGap => {
                        return TextKey::GameRecordingGap.logical(lang).to_owned();
                    }
                    TelemetryWindowStatus::SamplesAvailable => {}
                }
                let Some(s) = slice else {
                    return TextKey::GameNoSamplesYet.logical(lang).to_owned();
                };
                match row {
                    0 => format!("{:.1}% (max {:.1}%)", s.cpu_avg_pct, s.cpu_max_pct),
                    1 => match s.game_cpu_pct {
                        Some(v) => format!("{v:.1}%"),
                        None if !s.sensor_statuses.game_process_seen => proc_not_running(),
                        None => unavailable_fmt(SensorAvailability::TemporarilyUnavailable),
                    },
                    2 => fmt_opt_f32(s.cpu_temp_c, "°C", s.sensor_statuses.cpu_temp),
                    3 => fmt_opt_f32(s.gpu_util_pct, "%", s.sensor_statuses.gpu_util),
                    4 => fmt_opt_f32(s.gpu_temp_c, "°C", s.sensor_statuses.gpu_temp),
                    5 => fmt_opt_f32(s.gpu_power_w, " W", s.sensor_statuses.gpu_power),
                    6 => match (s.vram_used_mb, s.vram_total_mb) {
                        (Some(u), Some(t)) => format!("{u} / {t} MB"),
                        (Some(u), None) => format!("{u} MB"),
                        _ => unavailable_fmt(s.sensor_statuses.vram),
                    },
                    7 => format!("{:.1}%", s.ram_pct),
                    8 => fmt_opt_f64(s.commit_pct, "%", s.sensor_statuses.commit),
                    9 => format!(
                        "R {:.1} / W {:.1} MB/s",
                        s.disk_read_mbps, s.disk_write_mbps
                    ),
                    10 => match s.game_ws_mb {
                        Some(v) => format!("{v} MB"),
                        None if !s.sensor_statuses.game_process_seen => proc_not_running(),
                        None => unavailable_fmt(SensorAvailability::TemporarilyUnavailable),
                    },
                    _ => match s.game_private_mb {
                        Some(v) => format!("{v} MB"),
                        None if !s.sensor_statuses.game_process_seen => proc_not_running(),
                        None => unavailable_fmt(s.sensor_statuses.game_private),
                    },
                }
            };

            let rows: [&str; 12] = if lang == Language::Arabic {
                [
                    "حمل معالج النظام %",
                    "حمل معالج اللعبة %",
                    "حرارة حزمة المعالج",
                    "استهلاك البطاقة الرسومية %",
                    "حرارة البطاقة الرسومية",
                    "طاقة البطاقة الرسومية",
                    "استهلاك ذاكرة الفيديو VRAM",
                    "الذاكرة الفيزيائية %",
                    "نسبة الالتزام Commit %",
                    "نشاط القرص R/W",
                    "ذاكرة عمل اللعبة (WS)",
                    "الذاكرة الخاصة للعبة (Private)",
                ]
            } else {
                [
                    "System CPU %",
                    "Game CPU %",
                    "CPU Package Temp",
                    "GPU Utilization %",
                    "GPU Temperature",
                    "GPU Power",
                    "VRAM Used",
                    "Physical RAM %",
                    "Commit Charge %",
                    "Disk I/O",
                    "Game Working Set",
                    "Game Private Memory",
                ]
            };

            rtl::ltr_grid_scope(ui, |ui| {
                egui::Grid::new("game_bda_inspector_grid")
                    .striped(true)
                    .num_columns(4)
                    .spacing([18.0, 6.0])
                    .show(ui, |ui| {
                        rtl::strong(
                            ui,
                            lang,
                            if lang == Language::Arabic {
                                "المؤشر"
                            } else {
                                "Metric"
                            },
                            Palette::TEXT_SECONDARY,
                        );
                        rtl::strong(
                            ui,
                            lang,
                            &format!(
                                "{} [{}]",
                                if lang == Language::Arabic {
                                    "قبل (-15s..-2s)"
                                } else {
                                    "Before (-15s..-2s)"
                                },
                                slice_window_status_label(
                                    inspector.before_status,
                                    inspector.before.as_ref(),
                                    lang
                                )
                            ),
                            Palette::TEXT_SECONDARY,
                        );
                        rtl::strong(
                            ui,
                            lang,
                            &format!(
                                "{} [{}]",
                                if lang == Language::Arabic {
                                    "أثناء (±2.5s)"
                                } else {
                                    "During (±2.5s)"
                                },
                                slice_window_status_label(
                                    inspector.during_status,
                                    inspector.during.as_ref(),
                                    lang
                                )
                            ),
                            if inspector.is_confirmed_incident {
                                Palette::ACCENT_AMBER
                            } else {
                                Palette::ACCENT_CYAN
                            },
                        );
                        rtl::strong(
                            ui,
                            lang,
                            &format!(
                                "{} [{}]",
                                if lang == Language::Arabic {
                                    "بعد (+2s..+15s)"
                                } else {
                                    "After (+2s..+15s)"
                                },
                                slice_window_status_label(
                                    inspector.after_status,
                                    inspector.after.as_ref(),
                                    lang
                                )
                            ),
                            Palette::TEXT_SECONDARY,
                        );
                        ui.end_row();

                        for (idx, name) in rows.iter().enumerate() {
                            let v_before =
                                metric_val(inspector.before_status, &inspector.before, idx);
                            let v_during =
                                metric_val(inspector.during_status, &inspector.during, idx);
                            let v_after = metric_val(inspector.after_status, &inspector.after, idx);
                            rtl::strong(ui, lang, name, Palette::TEXT_PRIMARY);
                            rtl::small(ui, lang, &v_before, Palette::TEXT_PRIMARY);
                            rtl::strong(ui, lang, &v_during, Palette::ACCENT_CYAN);
                            rtl::small(ui, lang, &v_after, Palette::TEXT_PRIMARY);
                            ui.end_row();
                        }
                    });
            });
        });
    });
}
