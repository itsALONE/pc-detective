use crate::collectors::{TelemetryFrame, TrackedGameIdentity};
use crate::diagnostics::game_perf::{
    attach_disk_latency_to_correlated, classify_spike_cause_candidate,
    correlate_episodes_with_telemetry_and_events, correlate_spikes_with_telemetry, AnalysisScope,
    CorrelatedFrameSpike, CorrelatedStutterEpisode, FocusTimeline, FrameSample, FrameStatsSummary,
    GameCrashCategory, GameCrashDiagnosis, GameFocusState, GameSession, GameTelemetryAggregates,
    GameplaySegmentWindow, PresentMonProviderInfo, PreservedAnomalyWindow, StutterCauseCandidate,
};
use crate::diagnostics::stutter_evidence::{
    build_session_stutter_diagnosis_summary, upgrade_legacy_correlated_episodes_read_only,
    SessionStutterDiagnosisSummary, StutterFeedbackVote, UserStutterFeedbackEntry,
};
use crate::settings::{app_data_directory, AppSettings, Language};
use crate::windows::disk_latency::DiskLatencySample;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static SESSION_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub const GAME_SESSION_SCHEMA_VERSION: u32 = 1;
/// Revision of derived metric definitions stored in `SavedSessionSummary` so pre-V6.12
/// `.pcdxs` archives automatically reconcile `1% Low FPS` / `0.1% Low FPS` & excluded durations.
pub const CURRENT_SUMMARY_METRIC_REVISION: u32 = 2;
pub const GAME_SESSION_MAGIC: [u8; 8] = *b"PCDXGS01";
pub const MAX_SAVED_SESSION_PAYLOAD_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_SAVED_PLOT_SAMPLES: usize = 600;
pub const MAX_SAVED_TELEMETRY_FRAMES: usize = 1200;
pub const USER_FEEDBACK_FILE_NAME: &str = "user_feedback.json";
pub const DISK_LATENCY_CACHE_FILE_NAME: &str = "disk_latency_cache.json";
pub const DEFAULT_GAME_SESSION_RETENTION_HOURS: u32 = 72;
pub const DEFAULT_GAME_SESSION_MAX_STORAGE_MIB: u32 = 500;
pub const DEFAULT_GAME_SESSION_MAX_COUNT: usize = 20;
pub const DEFAULT_GAME_SESSION_AUTO_CLEANUP: bool = true;
pub const SESSION_SUBDIR_NAME: &str = "game_sessions";
pub const SESSION_FILE_EXTENSION: &str = "pcdxs";
pub const INDEX_FILE_NAME: &str = "index.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPolicy {
    pub retention_hours: u32,
    pub max_storage_bytes: u64,
    pub max_sessions: usize,
    pub auto_cleanup: bool,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            retention_hours: DEFAULT_GAME_SESSION_RETENTION_HOURS,
            max_storage_bytes: (DEFAULT_GAME_SESSION_MAX_STORAGE_MIB as u64) * 1024 * 1024,
            max_sessions: DEFAULT_GAME_SESSION_MAX_COUNT,
            auto_cleanup: DEFAULT_GAME_SESSION_AUTO_CLEANUP,
        }
    }
}

impl RetentionPolicy {
    pub fn from_settings(settings: &AppSettings) -> Self {
        Self {
            retention_hours: settings.effective_game_session_retention_hours(),
            max_storage_bytes: settings.effective_game_session_max_storage_bytes(),
            max_sessions: settings.effective_game_session_max_count(),
            auto_cleanup: settings.game_session_auto_cleanup,
        }
        .sanitized()
    }

    pub fn sanitized(self) -> Self {
        Self {
            retention_hours: self.retention_hours.clamp(1, 720),
            max_storage_bytes: self.max_storage_bytes.clamp(64 * 1024, 4096 * 1024 * 1024),
            max_sessions: self.max_sessions.clamp(1, 500),
            auto_cleanup: self.auto_cleanup,
        }
    }

    pub fn retention_ms(&self) -> i64 {
        (self.retention_hours.clamp(1, 720) as i64) * 3_600_000
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SavedSessionStatus {
    Recording,
    Completed,
    Interrupted,
}

impl SavedSessionStatus {
    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::Recording, Language::English) => "Recording",
            (Self::Recording, Language::Arabic) => "قيد التسجيل",
            (Self::Completed, Language::English) => "Completed",
            (Self::Completed, Language::Arabic) => "مكتملة",
            (Self::Interrupted, Language::English) => "Interrupted / Partial",
            (Self::Interrupted, Language::Arabic) => "منقطعة / جزئية",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SavedDataOrigin {
    #[default]
    LivePresentMon,
    CsvImport,
    HardwareTelemetryOnly,
}

impl SavedDataOrigin {
    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::LivePresentMon, Language::English) => "Live PresentMon",
            (Self::LivePresentMon, Language::Arabic) => "قياس PresentMon حي",
            (Self::CsvImport, Language::English) => "Imported CSV",
            (Self::CsvImport, Language::Arabic) => "ملف CSV مستورد",
            (Self::HardwareTelemetryOnly, Language::English) => "Hardware Telemetry Only",
            (Self::HardwareTelemetryOnly, Language::Arabic) => "قياسات العتاد فقط",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SavedSessionDetailLevel {
    #[default]
    FullDiagnostic,
    LightweightSummary,
}

impl SavedSessionDetailLevel {
    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::FullDiagnostic, Language::English) => "Full Diagnostic",
            (Self::FullDiagnostic, Language::Arabic) => "تشخيص كامل",
            (Self::LightweightSummary, Language::English) => "Lightweight Summary",
            (Self::LightweightSummary, Language::Arabic) => "ملخص خفيف",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SessionTriggerKind {
    #[default]
    ManualUser,
    SmartAutoNormal,
    SmartAutoAnomaly,
    SmartAutoCrashOrHang,
}

impl SessionTriggerKind {
    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::ManualUser, Language::English) => "Manual",
            (Self::ManualUser, Language::Arabic) => "يدوي",
            (Self::SmartAutoNormal, Language::English) => "Smart Auto (Clean)",
            (Self::SmartAutoNormal, Language::Arabic) => "تلقائي ذكي (سليم)",
            (Self::SmartAutoAnomaly, Language::English) => "Smart Auto (Anomaly)",
            (Self::SmartAutoAnomaly, Language::Arabic) => "تلقائي ذكي (خلل بالأداء)",
            (Self::SmartAutoCrashOrHang, Language::English) => "Smart Auto (Crash / Hang)",
            (Self::SmartAutoCrashOrHang, Language::Arabic) => "تلقائي ذكي (انهيار / تجمد)",
        }
    }

    pub fn is_smart_auto(self) -> bool {
        !matches!(self, Self::ManualUser)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SessionTelemetryAggregate {
    pub sample_count: usize,
    pub cpu_util_avg_pct: Option<f64>,
    pub cpu_util_max_pct: Option<f32>,
    pub cpu_temp_avg_c: Option<f64>,
    pub cpu_temp_max_c: Option<f64>,
    pub gpu_util_avg_pct: Option<f64>,
    pub gpu_util_max_pct: Option<u32>,
    pub gpu_temp_avg_c: Option<f64>,
    pub gpu_temp_max_c: Option<u32>,
    pub ram_used_avg_mb: Option<f64>,
    pub ram_used_peak_mb: Option<u64>,
    pub ram_total_mb: Option<u64>,
    pub vram_used_avg_mb: Option<f64>,
    pub vram_used_peak_mb: Option<u64>,
    pub vram_total_mb: Option<u64>,
    pub has_cpu_temp: bool,
    pub has_gpu_util: bool,
    pub has_gpu_temp: bool,
    pub has_vram: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedOptimizerContext {
    pub recorded_at_ms: i64,
    pub scan_utc: Option<String>,
    pub power_plan: Option<String>,
    pub cpu_model: Option<String>,
    pub gpu_model: Option<String>,
    pub tracked_transaction_ids: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SavedSessionSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub optimizer_context: Option<RecordedOptimizerContext>,
    pub session_id: String,
    pub schema_version: u32,
    pub game_name: String,
    pub exe_path: Option<String>,
    pub pid: u32,
    pub process_start_time_secs: u64,
    pub started_at_unix_ms: i64,
    pub last_updated_unix_ms: i64,
    pub ended_at_unix_ms: Option<i64>,
    pub duration_ms: i64,
    pub focused_duration_ms: i64,
    pub background_duration_ms: i64,
    pub status: SavedSessionStatus,
    pub pinned: bool,
    pub pinned_at_unix_ms: Option<i64>,
    pub file_name: String,
    pub file_size_bytes: u64,
    pub capture_source_label: String,
    pub data_origin: SavedDataOrigin,
    pub primary_scope: AnalysisScope,
    pub avg_fps: Option<f64>,
    pub low_1_pct_fps: Option<f64>,
    pub low_0_1_pct_fps: Option<f64>,
    pub p95_frame_time_ms: Option<f64>,
    pub p99_frame_time_ms: Option<f64>,
    pub worst_frame_time_ms: Option<f64>,
    pub stutter_count: usize,
    pub total_episode_count: usize,
    pub stutters_per_min: Option<f64>,
    pub focused_frame_count: usize,
    pub full_frame_count: usize,
    pub excluded_background_count: usize,
    pub excluded_transition_count: usize,
    pub has_gameplay_segment: bool,
    pub has_dropped_column: bool,
    pub has_confirmed_crash_or_hang: bool,
    pub crash_category: Option<GameCrashCategory>,
    pub telemetry_agg: SessionTelemetryAggregate,
    #[serde(default)]
    pub capture_limitations: Vec<String>,
    #[serde(default)]
    pub detail_level: SavedSessionDetailLevel,
    #[serde(default)]
    pub trigger_kind: SessionTriggerKind,
    /// P99 threshold inverse FPS (`1000 / p99_frame_time_ms`) preserved for reference while
    /// `low_1_pct_fps` / `low_0_1_pct_fps` store unified slowest-tail mean FPS across all views.
    #[serde(default)]
    pub p99_threshold_fps: Option<f64>,
    #[serde(default)]
    pub excluded_background_time_s: f64,
    #[serde(default)]
    pub excluded_transition_time_s: f64,
    #[serde(default)]
    pub summary_metric_revision: u32,
    /// R6.5.5 Top read-only background culprits (downloaders, patchers, high CPU/RAM/recorder)
    /// detected during gameplay or correlated with stutter episodes.
    #[serde(default)]
    pub top_background_culprits: Vec<crate::diagnostics::game_perf::BackgroundCulpritFinding>,
}

impl SavedSessionSummary {
    pub fn primary_sort_timestamp_ms(&self) -> i64 {
        self.ended_at_unix_ms
            .unwrap_or(self.last_updated_unix_ms)
            .max(self.started_at_unix_ms)
    }

    /// Unified canonical 1% Low FPS matching Open Session, Reports, and Compare Sessions.
    pub fn canonical_1_pct_low_fps(&self) -> Option<f64> {
        self.low_1_pct_fps.filter(|v| v.is_finite() && *v > 0.0)
    }

    /// Unified canonical 0.1% Low FPS matching Open Session, Reports, and Compare Sessions.
    pub fn canonical_0_1_pct_low_fps(&self) -> Option<f64> {
        self.low_0_1_pct_fps.filter(|v| v.is_finite() && *v > 0.0)
    }

    /// Total background + Alt+Tab transition cooldown time (seconds) excluded from Focused Gameplay.
    pub fn total_excluded_time_s(&self) -> f64 {
        let sum = self.excluded_background_time_s + self.excluded_transition_time_s;
        if sum.is_finite() && sum > 0.0 {
            sum
        } else if self.background_duration_ms > 0 {
            (self.background_duration_ms as f64) / 1000.0
        } else {
            0.0
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedGameSessionRecord {
    pub schema_version: u32,
    pub summary: SavedSessionSummary,
    pub session: GameSession,
    pub focus_timeline: FocusTimeline,
    pub gameplay_segment: Option<GameplaySegmentWindow>,
    pub capture_anchor_unix_ms: Option<i64>,
    pub full_summary: Option<FrameStatsSummary>,
    pub focused_summary: Option<FrameStatsSummary>,
    pub gameplay_summary: Option<FrameStatsSummary>,
    pub plot_samples: Vec<FrameSample>,
    pub correlated_episodes: Vec<CorrelatedStutterEpisode>,
    pub correlated_spikes: Vec<CorrelatedFrameSpike>,
    pub telemetry_frames: Vec<TelemetryFrame>,
    pub diagnosis: GameCrashDiagnosis,
    pub provider_info: Option<PresentMonProviderInfo>,
    #[serde(default)]
    pub methodology_notes: Vec<String>,
    #[serde(default)]
    pub preserved_event_windows: Vec<PreservedAnomalyWindow>,
}

impl SavedGameSessionRecord {
    pub fn summary_for_scope(&self, scope: AnalysisScope) -> Option<&FrameStatsSummary> {
        match scope {
            AnalysisScope::FocusedGameplay => self.focused_summary.as_ref(),
            AnalysisScope::GameplayOnly => self.gameplay_summary.as_ref(),
            AnalysisScope::FullSession | AnalysisScope::CompareBoth => self.full_summary.as_ref(),
        }
    }

    pub fn effective_display_summary(&self, scope: AnalysisScope) -> Option<&FrameStatsSummary> {
        match scope {
            AnalysisScope::FocusedGameplay => {
                self.focused_summary.as_ref().or(self.full_summary.as_ref())
            }
            AnalysisScope::GameplayOnly => self
                .gameplay_summary
                .as_ref()
                .or(self.focused_summary.as_ref())
                .or(self.full_summary.as_ref()),
            AnalysisScope::FullSession | AnalysisScope::CompareBoth => self.full_summary.as_ref(),
        }
    }

    pub fn resolved_scope_exact(&self, scope: AnalysisScope) -> Option<AnalysisScope> {
        match scope {
            AnalysisScope::FocusedGameplay => self
                .focused_summary
                .as_ref()
                .filter(|s| s.frame_count > 0)
                .map(|_| AnalysisScope::FocusedGameplay),
            AnalysisScope::GameplayOnly => self
                .gameplay_summary
                .as_ref()
                .filter(|s| s.frame_count > 0)
                .map(|_| AnalysisScope::GameplayOnly),
            AnalysisScope::FullSession => self
                .full_summary
                .as_ref()
                .filter(|s| s.frame_count > 0)
                .map(|_| AnalysisScope::FullSession),
            AnalysisScope::CompareBoth => self
                .focused_summary
                .as_ref()
                .filter(|s| s.frame_count > 0)
                .map(|_| AnalysisScope::FocusedGameplay)
                .or_else(|| {
                    self.full_summary
                        .as_ref()
                        .filter(|s| s.frame_count > 0)
                        .map(|_| AnalysisScope::FullSession)
                }),
        }
    }

    /// Reconciles `self.summary` derived metrics from `focused_summary` / `full_summary` /
    /// `gameplay_summary` using the unified canonical V6.12 formulas so pre-V6.12 `.pcdxs` archives
    /// match Open Session, Reports, and Compare Sessions cleanly without modifying on-disk payloads.
    pub fn reconcile_summary_from_scopes(&mut self) {
        let focused_valid = self.focused_summary.as_ref().filter(|s| s.frame_count > 0);
        let full_valid = self.full_summary.as_ref().filter(|s| s.frame_count > 0);
        let primary_scope = if focused_valid.is_some() {
            AnalysisScope::FocusedGameplay
        } else {
            AnalysisScope::FullSession
        };
        let primary_ref = match primary_scope {
            AnalysisScope::FocusedGameplay => focused_valid.or(full_valid),
            _ => full_valid,
        };
        if let Some(primary) = primary_ref {
            let dur_min = primary.duration_s / 60.0;
            let stutter_count = primary.confirmed_focused_stutter_count;
            let stutters_per_min = if dur_min >= 0.05 {
                Some(stutter_count as f64 / dur_min)
            } else {
                None
            };
            self.summary.primary_scope = primary_scope;
            self.summary.avg_fps = Some(primary.avg_fps);
            self.summary.low_1_pct_fps = primary.canonical_1_pct_low_fps();
            self.summary.low_0_1_pct_fps = primary.canonical_0_1_pct_low_fps();
            self.summary.p99_threshold_fps = primary.p99_threshold_fps();
            self.summary.p95_frame_time_ms = Some(primary.p95_frame_time_ms);
            self.summary.p99_frame_time_ms = Some(primary.p99_frame_time_ms);
            self.summary.worst_frame_time_ms = Some(primary.worst_frame_time_ms);
            self.summary.stutter_count = stutter_count;
            self.summary.total_episode_count = primary.stutter_episode_count;
            self.summary.stutters_per_min = stutters_per_min;
        }
        let excl_ref = self.focused_summary.as_ref().or(primary_ref);
        self.summary.focused_duration_ms = self
            .focused_summary
            .as_ref()
            .map(|s| (s.duration_s * 1000.0).round() as i64)
            .unwrap_or(0);
        self.summary.background_duration_ms = excl_ref
            .map(|s| (s.total_excluded_time_s() * 1000.0).round() as i64)
            .unwrap_or(0);
        self.summary.focused_frame_count = self
            .focused_summary
            .as_ref()
            .map(|s| s.frame_count)
            .unwrap_or(0);
        self.summary.full_frame_count = self
            .full_summary
            .as_ref()
            .map(|s| s.frame_count)
            .unwrap_or(0);
        self.summary.excluded_background_count =
            excl_ref.map(|s| s.background_frames_excluded).unwrap_or(0);
        self.summary.excluded_transition_count =
            excl_ref.map(|s| s.transition_frames_excluded).unwrap_or(0);
        self.summary.excluded_background_time_s = excl_ref
            .map(|s| s.excluded_background_time_s)
            .unwrap_or(0.0);
        self.summary.excluded_transition_time_s = excl_ref
            .map(|s| s.excluded_transition_time_s)
            .unwrap_or(0.0);
        self.summary.has_gameplay_segment = self
            .gameplay_summary
            .as_ref()
            .is_some_and(|s| s.frame_count > 0);
        self.summary.summary_metric_revision = CURRENT_SUMMARY_METRIC_REVISION;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CleanupTrigger {
    Startup,
    PostFinalize,
    Periodic,
    PreWriteBudget,
    ManualExpired,
    ManualDeleteAllUnpinned,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupOutcome {
    pub trigger: CleanupTrigger,
    pub timestamp_unix_ms: i64,
    pub removed_expired_count: usize,
    pub removed_capacity_count: usize,
    pub removed_unpinned_all_count: usize,
    pub freed_bytes: u64,
    pub total_bytes_after: u64,
    pub total_sessions_after: usize,
    pub pinned_count_after: usize,
    pub blocked_by_pinned_or_policy: bool,
    pub warning_en: Option<String>,
    pub warning_ar: Option<String>,
}

impl CleanupOutcome {
    pub fn total_removed_count(&self) -> usize {
        self.removed_expired_count + self.removed_capacity_count + self.removed_unpinned_all_count
    }

    pub fn localized_summary(&self, lang: Language) -> String {
        let total = self.total_removed_count();
        let freed_mb = (self.freed_bytes as f64) / (1024.0 * 1024.0);
        if total == 0 {
            if let Some(warn) = match lang {
                Language::English => self.warning_en.as_deref(),
                Language::Arabic => self.warning_ar.as_deref(),
            } {
                return warn.to_owned();
            }
            return match lang {
                Language::English => "No sessions removed during cleanup.".to_owned(),
                Language::Arabic => "لم تتم إزالة أي جلسات أثناء التنظيف.".to_owned(),
            };
        }
        match lang {
            Language::English => format!(
                "Removed {total} session(s) ({freed_mb:.2} MiB freed): {} expired, {} capacity/count, {} manual.",
                self.removed_expired_count,
                self.removed_capacity_count,
                self.removed_unpinned_all_count
            ),
            Language::Arabic => format!(
                "تمت إزالة {total} جلسة ({freed_mb:.2} ميجابايت محررة): {} منتهية الصلاحية، {} لتجاوز الحد، {} يدوية.",
                self.removed_expired_count,
                self.removed_capacity_count,
                self.removed_unpinned_all_count
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CorruptedSessionNotice {
    pub file_name: String,
    pub session_id_hint: Option<String>,
    pub reason: String,
    pub schema_mismatch: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionSaveOutcome {
    pub persisted: bool,
    pub storage_full_halted: bool,
    pub file_size_bytes: u64,
    pub cleanup: CleanupOutcome,
    pub warning_en: Option<String>,
    pub warning_ar: Option<String>,
}

#[derive(Debug, Clone)]
pub enum AsyncCheckpointWriteOutcome {
    Written {
        summary: Box<SavedSessionSummary>,
        disk_latency: Vec<DiskLatencySample>,
    },
    NeedsSyncBudgetCheck {
        record: Box<SavedGameSessionRecord>,
        disk_latency: Vec<DiskLatencySample>,
    },
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionStorageStats {
    pub storage_dir: PathBuf,
    pub total_bytes: u64,
    pub max_storage_bytes: u64,
    pub total_sessions: usize,
    pub max_sessions: usize,
    pub pinned_sessions: usize,
    pub unpinned_sessions: usize,
    pub corrupted_file_count: usize,
    pub recording_halted_due_to_storage: bool,
    pub last_cleanup: Option<CleanupOutcome>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionLoadFailure {
    NotFound(String),
    UnsafePath(String),
    InvalidMagic(String),
    SchemaMismatch { expected: u32, found: u32 },
    ChecksumMismatch,
    CorruptedPayload(String),
    IoError(String),
}

impl SessionLoadFailure {
    pub fn is_schema_mismatch(&self) -> bool {
        matches!(self, Self::SchemaMismatch { .. })
    }

    pub fn localized_message(&self, lang: Language) -> String {
        match (self, lang) {
            (Self::NotFound(name), Language::English) => {
                format!("Saved session file not found: {name}")
            }
            (Self::NotFound(name), Language::Arabic) => {
                format!("تعذر العثور على ملف الجلسة المحفوظة: {name}")
            }
            (Self::UnsafePath(msg), Language::English) => {
                format!("Rejected unsafe session path: {msg}")
            }
            (Self::UnsafePath(msg), Language::Arabic) => {
                format!("تم رفض مسار جلسة غير آمن: {msg}")
            }
            (Self::InvalidMagic(msg), Language::English) => {
                format!("Invalid session file header: {msg}")
            }
            (Self::InvalidMagic(msg), Language::Arabic) => {
                format!("ترويسة ملف الجلسة غير صالحة: {msg}")
            }
            (Self::SchemaMismatch { expected, found }, Language::English) => {
                format!("Incompatible session schema version v{found} (expected v{expected}).")
            }
            (Self::SchemaMismatch { expected, found }, Language::Arabic) => {
                format!("إصدار مخطط الجلسة غير متوافق v{found} (المتوقع v{expected}).")
            }
            (Self::ChecksumMismatch, Language::English) => {
                "Session data checksum verification failed (file truncated or modified).".to_owned()
            }
            (Self::ChecksumMismatch, Language::Arabic) => {
                "فشل التحقق من سلامة بيانات الجلسة (الملف تالف أو ناقص).".to_owned()
            }
            (Self::CorruptedPayload(msg), Language::English) => {
                format!("Corrupted session payload: {msg}")
            }
            (Self::CorruptedPayload(msg), Language::Arabic) => {
                format!("محتوى ملف الجلسة تالف: {msg}")
            }
            (Self::IoError(msg), Language::English) => {
                format!("Disk I/O error reading session: {msg}")
            }
            (Self::IoError(msg), Language::Arabic) => {
                format!("خطأ قراءة قرص أثناء فتح الجلسة: {msg}")
            }
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SavedSessionIndexManifest {
    schema_version: u32,
    last_cleanup_unix_ms: Option<i64>,
    last_cleanup: Option<CleanupOutcome>,
    entries: Vec<SavedSessionSummary>,
}

pub fn default_game_sessions_dir() -> PathBuf {
    app_data_directory().join(SESSION_SUBDIR_NAME)
}

pub fn make_session_id(
    identity: &TrackedGameIdentity,
    started_at_unix_ms: i64,
    seq: u32,
) -> String {
    let mut sanitized_name: String = identity
        .name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .take(28)
        .collect();
    if sanitized_name.is_empty() {
        sanitized_name = "game".to_owned();
    }
    let ts = started_at_unix_ms.max(0);
    format!("sess_{ts}_{}_{}_{seq}", identity.pid, sanitized_name)
}

pub fn is_valid_session_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 96
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn ensure_safe_managed_dir(dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Managed game_sessions directory cannot be a symlink",
                ));
            }
            if !meta.file_type().is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "Managed game_sessions path exists and is not a directory",
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => fs::create_dir_all(dir),
        Err(e) => Err(e),
    }
}

fn validate_managed_child_path(
    root: &Path,
    file_name: &str,
) -> Result<PathBuf, SessionLoadFailure> {
    if file_name.is_empty()
        || file_name.contains("..")
        || file_name.contains('/')
        || file_name.contains('\\')
        || file_name.contains(':')
        || file_name.contains('\0')
    {
        return Err(SessionLoadFailure::UnsafePath(file_name.to_owned()));
    }
    let is_session = file_name.ends_with(".pcdxs");
    let is_index = file_name == INDEX_FILE_NAME
        || file_name == USER_FEEDBACK_FILE_NAME
        || file_name == DISK_LATENCY_CACHE_FILE_NAME;
    let is_tmp = file_name.ends_with(".tmp");
    if !(is_session || is_index || is_tmp) {
        return Err(SessionLoadFailure::UnsafePath(file_name.to_owned()));
    }
    if is_session {
        let stem = &file_name[..file_name.len() - ".pcdxs".len()];
        if !is_valid_session_id(stem) {
            return Err(SessionLoadFailure::UnsafePath(file_name.to_owned()));
        }
    }
    let root_canon =
        fs::canonicalize(root).map_err(|e| SessionLoadFailure::IoError(e.to_string()))?;
    let candidate = root.join(file_name);
    if candidate
        .parent()
        .and_then(|p| fs::canonicalize(p).ok())
        .as_ref()
        != Some(&root_canon)
    {
        return Err(SessionLoadFailure::UnsafePath(file_name.to_owned()));
    }
    match fs::symlink_metadata(&candidate) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(SessionLoadFailure::UnsafePath(format!(
                    "{file_name} is a symlink or non-file"
                )));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(SessionLoadFailure::IoError(e.to_string())),
    }
    Ok(candidate)
}

fn write_atomic_bytes(root: &Path, file_name: &str, bytes: &[u8]) -> io::Result<()> {
    let target = root.join(file_name);
    let seq = SESSION_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!("{file_name}.tmp.{}.{seq}", std::process::id());
    let tmp_path = root.join(tmp_name);
    if let Ok(meta) = fs::symlink_metadata(&tmp_path) {
        if meta.file_type().is_symlink() || meta.file_type().is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Refusing to overwrite symlink or directory temporary file",
            ));
        }
    }
    let write_res = (|| -> io::Result<()> {
        let mut f = fs::File::create(&tmp_path)?;
        f.write_all(bytes)?;
        f.flush()?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = pcdx_recovery::keystore::atomic_replace_file(&tmp_path, &target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(io::Error::other(err));
    }
    Ok(())
}

fn encode_session_container(record: &SavedGameSessionRecord) -> io::Result<Vec<u8>> {
    let payload = serde_json::to_vec(record).map_err(io::Error::other)?;
    let payload_len = payload.len() as u64;
    if payload_len > MAX_SAVED_SESSION_PAYLOAD_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Encoded game session payload exceeds maximum permitted size",
        ));
    }
    let checksum = fnv1a_64(&payload);
    let mut out = Vec::with_capacity(28 + payload.len());
    out.extend_from_slice(&GAME_SESSION_MAGIC);
    out.extend_from_slice(&record.schema_version.to_le_bytes());
    out.extend_from_slice(&checksum.to_le_bytes());
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

fn decode_session_container(bytes: &[u8]) -> Result<SavedGameSessionRecord, SessionLoadFailure> {
    if bytes.len() < 28 {
        return Err(SessionLoadFailure::InvalidMagic(
            "File shorter than 28-byte container header".to_owned(),
        ));
    }
    if bytes[..8] != GAME_SESSION_MAGIC {
        return Err(SessionLoadFailure::InvalidMagic(
            "Missing PCDXGS01 magic header".to_owned(),
        ));
    }
    let schema_ver = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if schema_ver == 0 || schema_ver > GAME_SESSION_SCHEMA_VERSION {
        return Err(SessionLoadFailure::SchemaMismatch {
            expected: GAME_SESSION_SCHEMA_VERSION,
            found: schema_ver,
        });
    }
    let stored_checksum = u64::from_le_bytes([
        bytes[12], bytes[13], bytes[14], bytes[15], bytes[16], bytes[17], bytes[18], bytes[19],
    ]);
    let payload_len = u64::from_le_bytes([
        bytes[20], bytes[21], bytes[22], bytes[23], bytes[24], bytes[25], bytes[26], bytes[27],
    ]);
    if payload_len > MAX_SAVED_SESSION_PAYLOAD_BYTES
        || bytes.len() != 28usize.saturating_add(payload_len as usize)
    {
        return Err(SessionLoadFailure::CorruptedPayload(
            "Payload length mismatch or truncated container".to_owned(),
        ));
    }
    let payload = &bytes[28..];
    if fnv1a_64(payload) != stored_checksum {
        return Err(SessionLoadFailure::ChecksumMismatch);
    }
    serde_json::from_slice::<SavedGameSessionRecord>(payload)
        .map_err(|e| SessionLoadFailure::CorruptedPayload(e.to_string()))
}

/// Peak-preserving downsampling for frame samples so persisted chart curves retain exact
/// start/end timestamps and every worst frame-time stutter peak within a fixed sample cap.
pub fn downsample_frame_samples(samples: &[FrameSample], max_points: usize) -> Vec<FrameSample> {
    if max_points == 0 {
        return Vec::new();
    }
    if samples.len() <= max_points {
        return samples.to_vec();
    }
    if max_points <= 2 {
        return vec![samples[0].clone(), samples[samples.len() - 1].clone()]
            .into_iter()
            .take(max_points)
            .collect();
    }

    let mut chosen_indices = HashSet::with_capacity(max_points);
    chosen_indices.insert(0);
    chosen_indices.insert(samples.len() - 1);

    let bucket_slots = (max_points - 2) / 2;
    let bucket_count = bucket_slots.max(1);
    let n = samples.len();
    for b in 0..bucket_count {
        let start = (b * n) / bucket_count;
        let end = (((b + 1) * n) / bucket_count).max(start + 1).min(n);
        if start < end {
            chosen_indices.insert(start);
            let mut peak_idx = start;
            let mut peak_ft = f64::NEG_INFINITY;
            for (offset, s) in samples[start..end].iter().enumerate() {
                if s.frame_time_ms.is_finite() && s.frame_time_ms > peak_ft {
                    peak_ft = s.frame_time_ms;
                    peak_idx = start + offset;
                }
            }
            chosen_indices.insert(peak_idx);
        }
    }

    let mut ordered: Vec<usize> = chosen_indices.into_iter().collect();
    ordered.sort_unstable();
    if ordered.len() > max_points {
        let keep_last = *ordered.last().unwrap_or(&0);
        ordered.truncate(max_points - 1);
        if ordered.last().copied() != Some(keep_last) {
            ordered.push(keep_last);
        }
    }
    ordered
        .into_iter()
        .map(|idx| samples[idx].clone())
        .collect()
}

/// Downsamples hardware telemetry frames while preserving samples near `priority_timestamps_ms`
/// (stutter episode peaks & confirmed incidents) and uniform full-session curve coverage.
pub fn downsample_telemetry_frames(
    frames: &[TelemetryFrame],
    priority_timestamps_ms: &[i64],
    max_frames: usize,
) -> Vec<TelemetryFrame> {
    if max_frames == 0 || frames.is_empty() {
        return Vec::new();
    }
    if frames.len() <= max_frames {
        return frames.to_vec();
    }
    let mut picked = HashSet::with_capacity(max_frames);
    picked.insert(0);
    picked.insert(frames.len() - 1);

    // Fair round-robin priority allocation so later stutter episodes never starve:
    // Pass 0 ensures at least one During frame (±2.5s), Pass 1 Before (-5.5..-0.5s),
    // Pass 2 After (+0.5..+5.5s), then remaining budget up to `priority_budget` in ±10s.
    let priority_budget = max_frames / 2;
    if !priority_timestamps_ms.is_empty() && priority_budget > 0 {
        for &(win_lo, win_hi) in &[(-2_500_i64, 2_500_i64), (-5_500, -500), (500, 5_500)] {
            if picked.len() >= priority_budget {
                break;
            }
            for &ts in priority_timestamps_ms {
                if picked.len() >= priority_budget {
                    break;
                }
                if let Some((best_idx, _)) = frames
                    .iter()
                    .enumerate()
                    .filter(|(idx, f)| {
                        !picked.contains(idx)
                            && f.timestamp_unix_ms >= ts.saturating_add(win_lo)
                            && f.timestamp_unix_ms <= ts.saturating_add(win_hi)
                    })
                    .min_by_key(|(_, f)| f.timestamp_unix_ms.abs_diff(ts))
                {
                    picked.insert(best_idx);
                }
            }
        }
        for (idx, f) in frames.iter().enumerate() {
            if picked.len() >= priority_budget {
                break;
            }
            if !picked.contains(&idx)
                && priority_timestamps_ms
                    .iter()
                    .any(|&ts| f.timestamp_unix_ms.abs_diff(ts) <= 10_000)
            {
                picked.insert(idx);
            }
        }
    }

    let remaining = max_frames.saturating_sub(picked.len()).max(1);
    let step = (frames.len() as f64 / remaining as f64).max(1.0);
    let mut pos = 0.0_f64;
    while picked.len() < max_frames && (pos as usize) < frames.len() {
        picked.insert(pos as usize);
        pos += step;
    }

    let mut indices: Vec<usize> = picked.into_iter().collect();
    indices.sort_unstable();
    indices.truncate(max_frames);
    indices.into_iter().map(|i| frames[i].clone()).collect()
}

pub fn compute_session_telemetry_aggregate(frames: &[TelemetryFrame]) -> SessionTelemetryAggregate {
    let mut agg = SessionTelemetryAggregate {
        sample_count: frames.len(),
        ..Default::default()
    };
    if frames.is_empty() {
        return agg;
    }

    let mut cpu_util_sum = 0.0_f64;
    let mut cpu_util_cnt = 0usize;
    let mut cpu_temp_sum = 0.0_f64;
    let mut cpu_temp_cnt = 0usize;
    let mut gpu_util_sum = 0.0_f64;
    let mut gpu_util_cnt = 0usize;
    let mut gpu_temp_sum = 0.0_f64;
    let mut gpu_temp_cnt = 0usize;
    let mut ram_sum = 0.0_f64;
    let mut vram_sum = 0.0_f64;
    let mut vram_cnt = 0usize;

    for f in frames {
        if f.cpu_total_pct.is_finite() {
            cpu_util_sum += f.cpu_total_pct as f64;
            cpu_util_cnt += 1;
            agg.cpu_util_max_pct = Some(
                agg.cpu_util_max_pct
                    .map_or(f.cpu_total_pct, |m| m.max(f.cpu_total_pct)),
            );
        }
        if let Some(t) = f.cpu_temp_c.value {
            if t.is_finite() {
                let t_f = t as f64;
                cpu_temp_sum += t_f;
                cpu_temp_cnt += 1;
                agg.cpu_temp_max_c = Some(agg.cpu_temp_max_c.map_or(t_f, |m| m.max(t_f)));
            }
        }
        if let Some(u) = f.gpu.utilization_pct.value {
            gpu_util_sum += u as f64;
            gpu_util_cnt += 1;
            agg.gpu_util_max_pct = Some(agg.gpu_util_max_pct.map_or(u, |m| m.max(u)));
        }
        if let Some(t) = f.gpu.temperature_c.value {
            gpu_temp_sum += t as f64;
            gpu_temp_cnt += 1;
            agg.gpu_temp_max_c = Some(agg.gpu_temp_max_c.map_or(t, |m| m.max(t)));
        }
        ram_sum += f.memory.in_use_physical_mb as f64;
        agg.ram_used_peak_mb = Some(
            agg.ram_used_peak_mb
                .map_or(f.memory.in_use_physical_mb, |m| {
                    m.max(f.memory.in_use_physical_mb)
                }),
        );
        if f.memory.total_physical_mb > 0 {
            agg.ram_total_mb = Some(f.memory.total_physical_mb);
        }
        if let Some(vu) = f.gpu.vram_used_mb.value {
            vram_sum += vu as f64;
            vram_cnt += 1;
            agg.vram_used_peak_mb = Some(agg.vram_used_peak_mb.map_or(vu, |m| m.max(vu)));
        }
        if let Some(vt) = f.gpu.vram_total_mb.value.filter(|&v| v > 0) {
            agg.vram_total_mb = Some(vt);
        }
    }

    if cpu_util_cnt > 0 {
        agg.cpu_util_avg_pct = Some(cpu_util_sum / cpu_util_cnt as f64);
    }
    if cpu_temp_cnt > 0 {
        agg.has_cpu_temp = true;
        agg.cpu_temp_avg_c = Some(cpu_temp_sum / cpu_temp_cnt as f64);
    }
    if gpu_util_cnt > 0 {
        agg.has_gpu_util = true;
        agg.gpu_util_avg_pct = Some(gpu_util_sum / gpu_util_cnt as f64);
    }
    if gpu_temp_cnt > 0 {
        agg.has_gpu_temp = true;
        agg.gpu_temp_avg_c = Some(gpu_temp_sum / gpu_temp_cnt as f64);
    }
    agg.ram_used_avg_mb = Some(ram_sum / frames.len() as f64);
    if vram_cnt > 0 {
        agg.has_vram = true;
        agg.vram_used_avg_mb = Some(vram_sum / vram_cnt as f64);
    }
    agg
}

#[allow(clippy::too_many_arguments)]
pub fn build_summary_for_record(
    session_id: String,
    session: &GameSession,
    status: SavedSessionStatus,
    pinned: bool,
    pinned_at_unix_ms: Option<i64>,
    last_updated_unix_ms: i64,
    capture_source_label: String,
    data_origin: SavedDataOrigin,
    full_summary: Option<&FrameStatsSummary>,
    focused_summary: Option<&FrameStatsSummary>,
    gameplay_summary: Option<&FrameStatsSummary>,
    has_dropped_column: bool,
    telemetry_frames: &[TelemetryFrame],
    diagnosis: &GameCrashDiagnosis,
    capture_limitations: Vec<String>,
) -> SavedSessionSummary {
    build_summary_for_record_with_mode(
        session_id,
        session,
        status,
        pinned,
        pinned_at_unix_ms,
        last_updated_unix_ms,
        capture_source_label,
        data_origin,
        full_summary,
        focused_summary,
        gameplay_summary,
        has_dropped_column,
        telemetry_frames,
        None,
        diagnosis,
        capture_limitations,
        SavedSessionDetailLevel::FullDiagnostic,
        SessionTriggerKind::ManualUser,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_summary_for_record_with_mode(
    session_id: String,
    session: &GameSession,
    status: SavedSessionStatus,
    pinned: bool,
    pinned_at_unix_ms: Option<i64>,
    last_updated_unix_ms: i64,
    capture_source_label: String,
    data_origin: SavedDataOrigin,
    full_summary: Option<&FrameStatsSummary>,
    focused_summary: Option<&FrameStatsSummary>,
    gameplay_summary: Option<&FrameStatsSummary>,
    has_dropped_column: bool,
    telemetry_frames: &[TelemetryFrame],
    telemetry_agg_override: Option<SessionTelemetryAggregate>,
    diagnosis: &GameCrashDiagnosis,
    capture_limitations: Vec<String>,
    detail_level: SavedSessionDetailLevel,
    trigger_kind: SessionTriggerKind,
) -> SavedSessionSummary {
    let primary_scope = if focused_summary.is_some_and(|s| s.frame_count > 0) {
        AnalysisScope::FocusedGameplay
    } else {
        AnalysisScope::FullSession
    };
    let primary_ref = match primary_scope {
        AnalysisScope::FocusedGameplay => focused_summary.or(full_summary),
        _ => full_summary,
    };

    let duration_ms = session.duration_ms(last_updated_unix_ms);
    let dur_min = primary_ref
        .map(|s| s.duration_s / 60.0)
        .unwrap_or_else(|| (duration_ms.max(0) as f64) / 60_000.0);
    let stutter_count = primary_ref
        .map(|s| s.confirmed_focused_stutter_count)
        .unwrap_or(0);
    let stutters_per_min = if dur_min >= 0.05 {
        Some(stutter_count as f64 / dur_min)
    } else {
        None
    };

    let excl_ref = focused_summary.or(primary_ref);
    SavedSessionSummary {
        optimizer_context: None,
        session_id: session_id.clone(),
        schema_version: GAME_SESSION_SCHEMA_VERSION,
        game_name: session.identity.name.clone(),
        exe_path: (!session.identity.exe_path.trim().is_empty())
            .then(|| session.identity.exe_path.clone()),
        pid: session.identity.pid,
        process_start_time_secs: session.identity.start_time_secs,
        started_at_unix_ms: session.session_start_unix_ms,
        last_updated_unix_ms,
        ended_at_unix_ms: session.ended_at_unix_ms,
        duration_ms,
        focused_duration_ms: focused_summary
            .map(|s| (s.duration_s * 1000.0).round() as i64)
            .unwrap_or(0),
        background_duration_ms: excl_ref
            .map(|s| (s.total_excluded_time_s() * 1000.0).round() as i64)
            .unwrap_or(0),
        status,
        pinned,
        pinned_at_unix_ms,
        file_name: format!("{session_id}.{SESSION_FILE_EXTENSION}"),
        file_size_bytes: 0,
        capture_source_label,
        data_origin,
        primary_scope,
        avg_fps: primary_ref.filter(|s| s.frame_count > 0).map(|s| s.avg_fps),
        low_1_pct_fps: primary_ref.and_then(FrameStatsSummary::canonical_1_pct_low_fps),
        low_0_1_pct_fps: primary_ref.and_then(FrameStatsSummary::canonical_0_1_pct_low_fps),
        p95_frame_time_ms: primary_ref
            .filter(|s| s.frame_count > 0)
            .map(|s| s.p95_frame_time_ms),
        p99_frame_time_ms: primary_ref
            .filter(|s| s.frame_count > 0)
            .map(|s| s.p99_frame_time_ms),
        worst_frame_time_ms: primary_ref
            .filter(|s| s.frame_count > 0)
            .map(|s| s.worst_frame_time_ms),
        stutter_count,
        total_episode_count: primary_ref.map(|s| s.stutter_episode_count).unwrap_or(0),
        stutters_per_min,
        focused_frame_count: focused_summary.map(|s| s.frame_count).unwrap_or(0),
        full_frame_count: full_summary.map(|s| s.frame_count).unwrap_or(0),
        excluded_background_count: excl_ref.map(|s| s.background_frames_excluded).unwrap_or(0),
        excluded_transition_count: excl_ref.map(|s| s.transition_frames_excluded).unwrap_or(0),
        has_gameplay_segment: gameplay_summary.is_some_and(|s| s.frame_count > 0),
        has_dropped_column,
        has_confirmed_crash_or_hang: diagnosis.has_confirmed_incident,
        crash_category: diagnosis
            .has_confirmed_incident
            .then_some(diagnosis.category),
        telemetry_agg: telemetry_agg_override
            .unwrap_or_else(|| compute_session_telemetry_aggregate(telemetry_frames)),
        capture_limitations,
        detail_level,
        trigger_kind,
        p99_threshold_fps: primary_ref.and_then(FrameStatsSummary::p99_threshold_fps),
        excluded_background_time_s: excl_ref
            .map(|s| s.excluded_background_time_s)
            .unwrap_or(0.0),
        excluded_transition_time_s: excl_ref
            .map(|s| s.excluded_transition_time_s)
            .unwrap_or(0.0),
        summary_metric_revision: CURRENT_SUMMARY_METRIC_REVISION,
        top_background_culprits:
            crate::diagnostics::game_perf::aggregate_session_background_culprits(
                &[],
                telemetry_frames,
                Some(&session.identity),
            ),
    }
}

#[derive(Debug)]
pub struct GameSessionStore {
    root_dir: PathBuf,
    benchmark_baselines: HashSet<String>,
    entries: Vec<SavedSessionSummary>,
    corrupted_notices: Vec<CorruptedSessionNotice>,
    last_cleanup: Option<CleanupOutcome>,
    recording_halted_due_to_storage: bool,
    storage_halt_warning_en: Option<String>,
    storage_halt_warning_ar: Option<String>,
    user_feedback: BTreeMap<String, BTreeMap<String, UserStutterFeedbackEntry>>,
    disk_latency_cache: BTreeMap<String, Vec<DiskLatencySample>>,
}

impl GameSessionStore {
    /// Opens the dedicated game session directory, recovers any interrupted `Recording` sessions,
    /// cleans stale temp files, indexes `.pcdxs` files with per-file corruption isolation, and
    /// optionally runs startup retention enforcement if `policy.auto_cleanup` is enabled.
    pub fn open(
        root_dir: impl AsRef<Path>,
        policy: RetentionPolicy,
        now_ms: i64,
    ) -> io::Result<Self> {
        Self::open_with_baselines(root_dir, policy, now_ms, &[])
    }

    pub fn open_with_baselines(
        root_dir: impl AsRef<Path>,
        policy: RetentionPolicy,
        now_ms: i64,
        saved_baselines: &[String],
    ) -> io::Result<Self> {
        let root_dir = root_dir.as_ref().to_path_buf();
        ensure_safe_managed_dir(&root_dir)?;
        let policy = policy.sanitized();

        // Remove stale `.tmp` / `.tmp.<pid>.<seq>` files only inside our managed folder (never following symlinks).
        if let Ok(read_dir) = fs::read_dir(&root_dir) {
            for ent in read_dir.flatten() {
                let name = ent.file_name().to_string_lossy().to_string();
                if name.ends_with(".tmp") || name.contains(".tmp.") {
                    if let Ok(safe) = validate_managed_child_path(&root_dir, &name) {
                        let _ = fs::remove_file(safe);
                    }
                }
            }
        }

        let mut store = Self {
            root_dir,
            benchmark_baselines: saved_baselines.iter().cloned().collect(),
            entries: Vec::new(),
            corrupted_notices: Vec::new(),
            last_cleanup: None,
            recording_halted_due_to_storage: false,
            storage_halt_warning_en: None,
            storage_halt_warning_ar: None,
            user_feedback: BTreeMap::new(),
            disk_latency_cache: BTreeMap::new(),
        };

        store.load_and_reconcile_manifest(now_ms)?;
        store.load_sidecars();
        let _ = store.enforce_retention(policy, now_ms, CleanupTrigger::Startup, None);
        Ok(store)
    }

    /// Non-panicking degraded store used only when both `%LOCALAPPDATA%` and `%TEMP%` are
    /// read-only or inaccessible so the GUI still launches cleanly with a clear storage notice.
    pub fn open_degraded_in_memory(
        root_dir: impl AsRef<Path>,
        saved_baselines: &[String],
        reason: &str,
    ) -> Self {
        Self {
            root_dir: root_dir.as_ref().to_path_buf(),
            benchmark_baselines: saved_baselines.iter().cloned().collect(),
            entries: Vec::new(),
            corrupted_notices: Vec::new(),
            last_cleanup: None,
            recording_halted_due_to_storage: true,
            storage_halt_warning_en: Some(format!(
                "Game session storage directory is read-only or unavailable ({reason}). Monitoring remains active in memory without saving session files."
            )),
            storage_halt_warning_ar: Some(format!(
                "مجلد حفظ جلسات الألعاب للقراءة فقط أو غير متاح ({reason}). تستمر المراقبة في الذاكرة دون حفظ ملفات الجلسات."
            )),
            user_feedback: BTreeMap::new(),
            disk_latency_cache: BTreeMap::new(),
        }
    }

    pub fn set_benchmark_baselines(&mut self, saved_baselines: &[String]) {
        self.benchmark_baselines = saved_baselines.iter().cloned().collect();
    }

    fn load_sidecars(&mut self) {
        if let Ok(path) = validate_managed_child_path(&self.root_dir, USER_FEEDBACK_FILE_NAME) {
            if let Ok(bytes) = fs::read(path) {
                if let Ok(parsed) = serde_json::from_slice::<
                    BTreeMap<String, BTreeMap<String, UserStutterFeedbackEntry>>,
                >(&bytes)
                {
                    self.user_feedback = parsed;
                }
            }
        }
        if let Ok(path) = validate_managed_child_path(&self.root_dir, DISK_LATENCY_CACHE_FILE_NAME)
        {
            if let Ok(bytes) = fs::read(path) {
                if let Ok(parsed) =
                    serde_json::from_slice::<BTreeMap<String, Vec<DiskLatencySample>>>(&bytes)
                {
                    self.disk_latency_cache = parsed;
                }
            }
        }
    }

    fn save_feedback_sidecar_atomic(&self) -> io::Result<()> {
        let _ = validate_managed_child_path(&self.root_dir, USER_FEEDBACK_FILE_NAME)
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e:?}")))?;
        let bytes = serde_json::to_vec_pretty(&self.user_feedback)
            .map_err(|e| io::Error::other(e.to_string()))?;
        write_atomic_bytes(&self.root_dir, USER_FEEDBACK_FILE_NAME, &bytes)
    }

    fn save_disk_latency_sidecar_atomic(&self) -> io::Result<()> {
        let _ = validate_managed_child_path(&self.root_dir, DISK_LATENCY_CACHE_FILE_NAME)
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("{e:?}")))?;
        let bytes = serde_json::to_vec(&self.disk_latency_cache)
            .map_err(|e| io::Error::other(e.to_string()))?;
        write_atomic_bytes(&self.root_dir, DISK_LATENCY_CACHE_FILE_NAME, &bytes)
    }

    /// Persists optional user-reported perceptual feedback in the validated sidecar store
    /// without ever modifying or overwriting immutable `.pcdxs` archives on disk.
    pub fn set_user_feedback(
        &mut self,
        session_id: &str,
        event_key: &str,
        vote: StutterFeedbackVote,
        updated_unix_ms: i64,
    ) -> io::Result<()> {
        if !is_valid_session_id(session_id) || event_key.trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid session ID or feedback event key",
            ));
        }
        let map = self.user_feedback.entry(session_id.to_owned()).or_default();
        map.insert(
            event_key.to_owned(),
            UserStutterFeedbackEntry {
                event_key: event_key.to_owned(),
                vote,
                updated_unix_ms,
            },
        );
        self.save_feedback_sidecar_atomic()
    }

    pub fn clear_user_feedback_entry(
        &mut self,
        session_id: &str,
        event_key: &str,
    ) -> io::Result<()> {
        if let Some(map) = self.user_feedback.get_mut(session_id) {
            if map.remove(event_key).is_some() {
                if map.is_empty() {
                    self.user_feedback.remove(session_id);
                }
                return self.save_feedback_sidecar_atomic();
            }
        }
        Ok(())
    }

    pub fn session_feedback(
        &self,
        session_id: &str,
    ) -> Option<&BTreeMap<String, UserStutterFeedbackEntry>> {
        self.user_feedback.get(session_id)
    }

    pub fn save_session_disk_latency(&mut self, session_id: &str, samples: &[DiskLatencySample]) {
        if !is_valid_session_id(session_id) || samples.is_empty() {
            return;
        }
        let trimmed: Vec<DiskLatencySample> = if samples.len() > MAX_SAVED_TELEMETRY_FRAMES {
            let step = (samples.len() as f64 / MAX_SAVED_TELEMETRY_FRAMES as f64).max(1.0);
            (0..MAX_SAVED_TELEMETRY_FRAMES)
                .map(|i| {
                    let idx = ((i as f64 * step).floor() as usize).min(samples.len() - 1);
                    samples[idx].clone()
                })
                .collect()
        } else {
            samples.to_vec()
        };
        let valid_ids: HashSet<String> =
            self.entries.iter().map(|e| e.session_id.clone()).collect();
        self.disk_latency_cache
            .retain(|k, _| k == session_id || valid_ids.contains(k));
        self.disk_latency_cache
            .insert(session_id.to_owned(), trimmed);
        let _ = self.save_disk_latency_sidecar_atomic();
    }

    pub fn session_disk_latency(&self, session_id: &str) -> &[DiskLatencySample] {
        self.disk_latency_cache
            .get(session_id)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn list_summaries(&self) -> &[SavedSessionSummary] {
        &self.entries
    }

    /// Finds an existing saved session matching the exact OS process identity (`pid`, non-zero
    /// `start_time_secs`, and executable name) so restarting or polling never creates duplicates
    /// for the same running game instance.
    pub fn find_existing_run_session(
        &self,
        pid: u32,
        process_start_time_secs: u64,
        game_name: &str,
    ) -> Option<&SavedSessionSummary> {
        if pid == 0 || process_start_time_secs == 0 || game_name.trim().is_empty() {
            return None;
        }
        self.entries.iter().find(|e| {
            e.pid == pid
                && e.process_start_time_secs == process_start_time_secs
                && e.game_name.eq_ignore_ascii_case(game_name)
        })
    }

    pub fn corrupted_notices(&self) -> &[CorruptedSessionNotice] {
        &self.corrupted_notices
    }

    pub fn storage_stats(&self, policy: RetentionPolicy) -> SessionStorageStats {
        let policy = policy.sanitized();
        let total_bytes: u64 = self.entries.iter().map(|e| e.file_size_bytes).sum();
        let pinned_sessions = self.entries.iter().filter(|e| e.pinned).count();
        SessionStorageStats {
            storage_dir: self.root_dir.clone(),
            total_bytes,
            max_storage_bytes: policy.max_storage_bytes,
            total_sessions: self.entries.len(),
            max_sessions: policy.max_sessions,
            pinned_sessions,
            unpinned_sessions: self.entries.len().saturating_sub(pinned_sessions),
            corrupted_file_count: self.corrupted_notices.len(),
            recording_halted_due_to_storage: self.recording_halted_due_to_storage,
            last_cleanup: self.last_cleanup.clone(),
        }
    }

    pub fn storage_halt_warning(&self, lang: Language) -> Option<&str> {
        if !self.recording_halted_due_to_storage {
            return None;
        }
        match lang {
            Language::English => self.storage_halt_warning_en.as_deref(),
            Language::Arabic => self.storage_halt_warning_ar.as_deref(),
        }
    }

    fn load_and_reconcile_manifest(&mut self, now_ms: i64) -> io::Result<()> {
        self.corrupted_notices.clear();
        const MAX_INDEX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
        let index_path = self.root_dir.join(INDEX_FILE_NAME);
        let mut manifest = if index_path.exists() {
            match validate_managed_child_path(&self.root_dir, INDEX_FILE_NAME)
                .ok()
                .filter(|p| {
                    fs::symlink_metadata(p)
                        .map(|m| m.len() <= MAX_INDEX_MANIFEST_BYTES)
                        .unwrap_or(false)
                })
                .and_then(|p| fs::read_to_string(p).ok())
                .and_then(|txt| serde_json::from_str::<SavedSessionIndexManifest>(&txt).ok())
            {
                Some(m) => m,
                None => SavedSessionIndexManifest {
                    schema_version: GAME_SESSION_SCHEMA_VERSION,
                    ..Default::default()
                },
            }
        } else {
            SavedSessionIndexManifest {
                schema_version: GAME_SESSION_SCHEMA_VERSION,
                ..Default::default()
            }
        };

        self.last_cleanup = manifest.last_cleanup.clone();

        // Scan `.pcdxs` files directly on disk so manifest never trusts stale entries or loses valid files.
        let mut seen_files: HashSet<String> = HashSet::new();
        let mut by_file: BTreeMap<String, SavedSessionSummary> = BTreeMap::new();
        for mut e in manifest.entries.drain(..) {
            if !is_valid_session_id(&e.session_id) {
                continue;
            }
            e.file_name = format!("{}.{}", e.session_id, SESSION_FILE_EXTENSION);
            by_file.insert(e.file_name.clone(), e);
        }

        let mut reconciled: Vec<SavedSessionSummary> = Vec::new();
        let read_dir = fs::read_dir(&self.root_dir)?;
        for item in read_dir.flatten() {
            let file_name = item.file_name().to_string_lossy().to_string();
            if !file_name.ends_with(".pcdxs") {
                continue;
            }
            seen_files.insert(file_name.clone());
            let Ok(safe_path) = validate_managed_child_path(&self.root_dir, &file_name) else {
                continue;
            };
            let file_len = fs::symlink_metadata(&safe_path)
                .map(|m| m.len())
                .unwrap_or(0);

            // Check whether existing entry was left `Recording`, wasn't indexed yet, or came from
            // a pre-V6.12 summary metric revision whose `1% Low FPS` used P99 threshold instead of
            // the unified slowest-1% tail mean.
            let needs_payload_inspect = by_file.get(&file_name).is_none_or(|e| {
                e.status == SavedSessionStatus::Recording
                    || e.summary_metric_revision < CURRENT_SUMMARY_METRIC_REVISION
            });

            if !needs_payload_inspect {
                if let Some(mut entry) = by_file.remove(&file_name) {
                    entry.file_size_bytes = file_len;
                    // Still do cheap 28-byte header magic+version check without deserializing full JSON
                    if let Err(reason) = Self::quick_validate_header(&safe_path) {
                        self.corrupted_notices.push(CorruptedSessionNotice {
                            file_name: file_name.clone(),
                            session_id_hint: Some(entry.session_id.clone()),
                            reason: reason.localized_message(Language::English),
                            schema_mismatch: reason.is_schema_mismatch(),
                        });
                        continue;
                    }
                    reconciled.push(entry);
                    continue;
                }
            }

            // Reject oversized files BEFORE allocating memory via `fs::read`.
            if file_len > MAX_SAVED_SESSION_PAYLOAD_BYTES.saturating_add(28) {
                self.corrupted_notices.push(CorruptedSessionNotice {
                    file_name: file_name.clone(),
                    session_id_hint: file_name.strip_suffix(".pcdxs").map(ToOwned::to_owned),
                    reason: SessionLoadFailure::CorruptedPayload(
                        "Session container exceeds maximum permitted 64 MiB payload size"
                            .to_owned(),
                    )
                    .localized_message(Language::English),
                    schema_mismatch: false,
                });
                continue;
            }

            // Full load for interrupted `Recording` sessions, unindexed files, or metric upgrades
            match fs::read(&safe_path) {
                Ok(bytes) => match decode_session_container(&bytes) {
                    Ok(mut rec) => {
                        rec.reconcile_summary_from_scopes();
                        if rec.summary.status == SavedSessionStatus::Recording {
                            rec.summary.status = SavedSessionStatus::Interrupted;
                            let recovered_end = rec
                                .summary
                                .last_updated_unix_ms
                                .max(rec.summary.started_at_unix_ms)
                                .min(now_ms);
                            rec.summary.ended_at_unix_ms.get_or_insert(recovered_end);
                            rec.session.ended_at_unix_ms.get_or_insert(recovered_end);
                            rec.session.is_active = false;
                            let note = "Recovered interrupted session after unexpected app shutdown; metrics reflect partial captured data before exit.".to_owned();
                            if !rec.summary.capture_limitations.contains(&note) {
                                rec.summary.capture_limitations.push(note.clone());
                            }
                            if !rec.methodology_notes.contains(&note) {
                                rec.methodology_notes.push(note);
                            }
                            if let Ok(encoded) = encode_session_container(&rec) {
                                let _ = write_atomic_bytes(&self.root_dir, &file_name, &encoded);
                                rec.summary.file_size_bytes = encoded.len() as u64;
                            } else {
                                rec.summary.file_size_bytes = file_len;
                            }
                        } else {
                            rec.summary.file_size_bytes = file_len;
                        }
                        reconciled.push(rec.summary);
                    }
                    Err(fail) => {
                        self.corrupted_notices.push(CorruptedSessionNotice {
                            file_name: file_name.clone(),
                            session_id_hint: file_name
                                .strip_suffix(".pcdxs")
                                .map(ToOwned::to_owned),
                            reason: fail.localized_message(Language::English),
                            schema_mismatch: fail.is_schema_mismatch(),
                        });
                    }
                },
                Err(e) => {
                    self.corrupted_notices.push(CorruptedSessionNotice {
                        file_name,
                        session_id_hint: None,
                        reason: e.to_string(),
                        schema_mismatch: false,
                    });
                }
            }
        }

        // Ignore manifest entries whose `.pcdxs` file disappeared on disk
        let _ = seen_files;
        reconciled.sort_by(|a, b| {
            b.primary_sort_timestamp_ms()
                .cmp(&a.primary_sort_timestamp_ms())
                .then_with(|| a.session_id.cmp(&b.session_id))
        });
        self.entries = reconciled;
        self.save_manifest_atomic(None)?;
        Ok(())
    }

    fn quick_validate_header(path: &Path) -> Result<(), SessionLoadFailure> {
        use std::io::Read;
        let mut f = fs::File::open(path).map_err(|e| SessionLoadFailure::IoError(e.to_string()))?;
        let mut hdr = [0u8; 28];
        f.read_exact(&mut hdr)
            .map_err(|e| SessionLoadFailure::InvalidMagic(e.to_string()))?;
        if hdr[..8] != GAME_SESSION_MAGIC {
            return Err(SessionLoadFailure::InvalidMagic(
                "Bad magic bytes".to_owned(),
            ));
        }
        let ver = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
        if ver == 0 || ver > GAME_SESSION_SCHEMA_VERSION {
            return Err(SessionLoadFailure::SchemaMismatch {
                expected: GAME_SESSION_SCHEMA_VERSION,
                found: ver,
            });
        }
        let payload_len = u64::from_le_bytes([
            hdr[20], hdr[21], hdr[22], hdr[23], hdr[24], hdr[25], hdr[26], hdr[27],
        ]);
        let actual_len = fs::metadata(path)
            .map(|m| m.len())
            .map_err(|e| SessionLoadFailure::IoError(e.to_string()))?;
        if payload_len > MAX_SAVED_SESSION_PAYLOAD_BYTES
            || actual_len != 28u64.saturating_add(payload_len)
        {
            return Err(SessionLoadFailure::CorruptedPayload(
                "Truncated or oversized payload".to_owned(),
            ));
        }
        Ok(())
    }

    fn save_manifest_atomic(&mut self, cleanup: Option<&CleanupOutcome>) -> io::Result<()> {
        if let Some(c) = cleanup {
            self.last_cleanup = Some(c.clone());
        }
        self.entries.sort_by(|a, b| {
            b.primary_sort_timestamp_ms()
                .cmp(&a.primary_sort_timestamp_ms())
                .then_with(|| a.session_id.cmp(&b.session_id))
        });
        let manifest = SavedSessionIndexManifest {
            schema_version: GAME_SESSION_SCHEMA_VERSION,
            last_cleanup_unix_ms: self.last_cleanup.as_ref().map(|c| c.timestamp_unix_ms),
            last_cleanup: self.last_cleanup.clone(),
            entries: self.entries.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&manifest).map_err(io::Error::other)?;
        write_atomic_bytes(&self.root_dir, INDEX_FILE_NAME, &bytes)
    }

    /// Saves or checkpoints `record`, enforcing retention age, storage cap, and max session count
    /// beforehand cleanly. Never deletes active or pinned sessions; halts gracefully if full.
    pub fn upsert_session(
        &mut self,
        mut record: SavedGameSessionRecord,
        policy: RetentionPolicy,
        now_ms: i64,
        active_session_id: Option<&str>,
    ) -> SessionSaveOutcome {
        let policy = policy.sanitized();
        if !is_valid_session_id(&record.summary.session_id) {
            return SessionSaveOutcome {
                persisted: false,
                storage_full_halted: false,
                file_size_bytes: 0,
                cleanup: self.noop_cleanup(CleanupTrigger::PreWriteBudget, now_ms),
                warning_en: Some("Invalid game session identifier".to_owned()),
                warning_ar: Some("معرف جلسة اللعب غير صالح".to_owned()),
            };
        }
        record.schema_version = GAME_SESSION_SCHEMA_VERSION;
        record.summary.schema_version = GAME_SESSION_SCHEMA_VERSION;
        record.summary.file_name =
            format!("{}.{}", record.summary.session_id, SESSION_FILE_EXTENSION);

        // Preserve user's pinned flag if an entry already existed
        if let Some(existing) = self
            .entries
            .iter()
            .find(|e| e.session_id == record.summary.session_id)
        {
            if existing.pinned {
                record.summary.pinned = true;
                record.summary.pinned_at_unix_ms = existing.pinned_at_unix_ms;
            }
        }

        // Encode once to determine exact byte size (`load_session_from_dir` sets exact disk length on read).
        let encoded = match encode_session_container(&record) {
            Ok(b) => b,
            Err(e) => {
                return SessionSaveOutcome {
                    persisted: false,
                    storage_full_halted: false,
                    file_size_bytes: 0,
                    cleanup: self.noop_cleanup(CleanupTrigger::PreWriteBudget, now_ms),
                    warning_en: Some(format!("Failed to encode session: {e}")),
                    warning_ar: Some(format!("تعذر ترميز بيانات الجلسة: {e}")),
                };
            }
        };
        let final_len = encoded.len() as u64;
        record.summary.file_size_bytes = final_len;

        // Pre-write retention & budget calculation excluding the slot we are overwriting
        let is_existing = self
            .entries
            .iter()
            .any(|e| e.session_id == record.summary.session_id);
        let protect_id = active_session_id.or(Some(record.summary.session_id.as_str()));

        let cleanup = self.enforce_retention_with_incoming(
            policy,
            now_ms,
            CleanupTrigger::PreWriteBudget,
            protect_id,
            &record.summary.session_id,
            final_len,
            !is_existing,
        );

        let other_bytes: u64 = self
            .entries
            .iter()
            .filter(|e| e.session_id != record.summary.session_id)
            .map(|e| e.file_size_bytes)
            .sum();
        let projected_bytes = other_bytes.saturating_add(final_len);
        let projected_count = self
            .entries
            .iter()
            .filter(|e| e.session_id != record.summary.session_id)
            .count()
            .saturating_add(1);

        if projected_bytes > policy.max_storage_bytes || projected_count > policy.max_sessions {
            self.recording_halted_due_to_storage = true;
            let pinned_count = self.entries.iter().filter(|e| e.pinned).count();
            let (warn_en, warn_ar) = if pinned_count > 0 {
                (
                    format!(
                        "Persistent session recording paused: saved history reached limit ({}/{} sessions, {:.1}/{:.0} MiB; {pinned_count} pinned session(s) protected). Live FPS monitoring continues in memory only.",
                        self.entries.len(),
                        policy.max_sessions,
                        (self.total_bytes() as f64) / (1024.0 * 1024.0),
                        (policy.max_storage_bytes as f64) / (1024.0 * 1024.0),
                    ),
                    format!(
                        "تم إيقاف الحفظ الدائم للجلسات مؤقتاً: السجل بلغ الحد الأقصى ({}/{} جلسة، {:.1}/{:.0} ميجابايت؛ توجد {pinned_count} جلسات مثبتة محمية). يستمر قياس FPS الحي في الذاكرة فقط.",
                        self.entries.len(),
                        policy.max_sessions,
                        (self.total_bytes() as f64) / (1024.0 * 1024.0),
                        (policy.max_storage_bytes as f64) / (1024.0 * 1024.0),
                    ),
                )
            } else {
                (
                    "Persistent session recording paused: storage limit reached and auto-cleanup is disabled or unable to free space. Live FPS monitoring continues in memory.".to_owned(),
                    "تم إيقاف الحفظ الدائم للجلسات مؤقتاً: تم بلوغ حد التخزين وتعذر تحرير مساحة إضافية. يستمر قياس FPS الحي في الذاكرة فقط.".to_owned(),
                )
            };
            self.storage_halt_warning_en = Some(warn_en.clone());
            self.storage_halt_warning_ar = Some(warn_ar.clone());
            return SessionSaveOutcome {
                persisted: false,
                storage_full_halted: true,
                file_size_bytes: 0,
                cleanup,
                warning_en: Some(warn_en),
                warning_ar: Some(warn_ar),
            };
        }

        // Write `.pcdxs` atomically, update manifest, then run post-write cleanup if finalized
        if let Err(e) = validate_managed_child_path(&self.root_dir, &record.summary.file_name)
            .map_err(|f| io::Error::new(io::ErrorKind::PermissionDenied, format!("{f:?}")))
            .and_then(|_| write_atomic_bytes(&self.root_dir, &record.summary.file_name, &encoded))
        {
            return SessionSaveOutcome {
                persisted: false,
                storage_full_halted: false,
                file_size_bytes: 0,
                cleanup,
                warning_en: Some(format!("Failed writing session file: {e}")),
                warning_ar: Some(format!("فشل حفظ ملف الجلسة على القرص: {e}")),
            };
        }

        if let Some(pos) = self
            .entries
            .iter()
            .position(|e| e.session_id == record.summary.session_id)
        {
            self.entries[pos] = record.summary.clone();
        } else {
            self.entries.push(record.summary.clone());
        }

        self.recording_halted_due_to_storage = false;
        self.storage_halt_warning_en = None;
        self.storage_halt_warning_ar = None;
        let _ = self.save_manifest_atomic(Some(&cleanup));

        SessionSaveOutcome {
            persisted: true,
            storage_full_halted: false,
            file_size_bytes: final_len,
            cleanup,
            warning_en: None,
            warning_ar: None,
        }
    }

    pub fn projected_other_usage(&self, session_id: &str) -> (u64, usize) {
        let other_bytes: u64 = self
            .entries
            .iter()
            .filter(|e| e.session_id != session_id)
            .map(|e| e.file_size_bytes)
            .sum();
        let other_count = self
            .entries
            .iter()
            .filter(|e| e.session_id != session_id)
            .count();
        (other_bytes, other_count)
    }

    /// Encodes and atomically writes a `.pcdxs` checkpoint off the GUI thread when within the
    /// configured storage budget; falls back to synchronous retention cleanup if budget is exceeded.
    pub fn encode_and_write_checkpoint_off_thread(
        root_dir: &Path,
        mut record: SavedGameSessionRecord,
        disk_latency: Vec<DiskLatencySample>,
        other_bytes: u64,
        other_count: usize,
        policy: RetentionPolicy,
    ) -> AsyncCheckpointWriteOutcome {
        let policy = policy.sanitized();
        if !is_valid_session_id(&record.summary.session_id) {
            return AsyncCheckpointWriteOutcome::Failed(
                "Invalid game session identifier".to_owned(),
            );
        }
        record.schema_version = GAME_SESSION_SCHEMA_VERSION;
        record.summary.schema_version = GAME_SESSION_SCHEMA_VERSION;
        record.summary.file_name =
            format!("{}.{}", record.summary.session_id, SESSION_FILE_EXTENSION);

        if let Err(e) = validate_managed_child_path(root_dir, &record.summary.file_name) {
            return AsyncCheckpointWriteOutcome::Failed(format!("Unsafe checkpoint path: {e:?}"));
        }

        let encoded = match encode_session_container(&record) {
            Ok(b) => b,
            Err(e) => {
                return AsyncCheckpointWriteOutcome::Failed(format!(
                    "Failed to encode session checkpoint: {e}"
                ));
            }
        };
        let final_len = encoded.len() as u64;
        if other_bytes.saturating_add(final_len) > policy.max_storage_bytes
            || other_count.saturating_add(1) > policy.max_sessions
        {
            record.summary.file_size_bytes = final_len;
            return AsyncCheckpointWriteOutcome::NeedsSyncBudgetCheck {
                record: Box::new(record),
                disk_latency,
            };
        }

        record.summary.file_size_bytes = final_len;
        if let Err(e) = write_atomic_bytes(root_dir, &record.summary.file_name, &encoded) {
            return AsyncCheckpointWriteOutcome::Failed(format!(
                "Failed writing async session checkpoint: {e}"
            ));
        }

        AsyncCheckpointWriteOutcome::Written {
            summary: Box::new(record.summary),
            disk_latency,
        }
    }

    /// Commits a prewritten `.pcdxs` checkpoint summary into the manifest on the owning GUI thread.
    pub fn commit_prewritten_checkpoint(
        &mut self,
        mut summary: SavedSessionSummary,
        disk_latency: &[DiskLatencySample],
    ) -> bool {
        if !is_valid_session_id(&summary.session_id) {
            return false;
        }
        if let Some(existing) = self
            .entries
            .iter()
            .find(|e| e.session_id == summary.session_id)
        {
            if existing.pinned {
                summary.pinned = true;
                summary.pinned_at_unix_ms = existing.pinned_at_unix_ms;
            }
        }
        let sid = summary.session_id.clone();
        if let Some(pos) = self.entries.iter().position(|e| e.session_id == sid) {
            self.entries[pos] = summary;
        } else {
            self.entries.push(summary);
        }
        self.recording_halted_due_to_storage = false;
        self.storage_halt_warning_en = None;
        self.storage_halt_warning_ar = None;
        let ok = self.save_manifest_atomic(None).is_ok();
        if !disk_latency.is_empty() {
            self.save_session_disk_latency(&sid, disk_latency);
        }
        ok
    }

    pub fn load_session(
        &self,
        session_id: &str,
    ) -> Result<SavedGameSessionRecord, SessionLoadFailure> {
        let pinned_override = self
            .entries
            .iter()
            .find(|e| e.session_id == session_id)
            .map(|e| (e.pinned, e.pinned_at_unix_ms));
        Self::load_session_from_dir(&self.root_dir, session_id, pinned_override)
    }

    /// Loads and validates a saved session container directly from `root_dir` on any worker thread
    /// without mutating or locking the UI-owned `GameSessionStore`.
    pub fn load_session_from_dir(
        root_dir: &Path,
        session_id: &str,
        pinned_override: Option<(bool, Option<i64>)>,
    ) -> Result<SavedGameSessionRecord, SessionLoadFailure> {
        if !is_valid_session_id(session_id) {
            return Err(SessionLoadFailure::UnsafePath(session_id.to_owned()));
        }
        let file_name = format!("{session_id}.{SESSION_FILE_EXTENSION}");
        let safe_path = validate_managed_child_path(root_dir, &file_name)?;
        match fs::symlink_metadata(&safe_path) {
            Ok(meta) => {
                if meta.len() > MAX_SAVED_SESSION_PAYLOAD_BYTES.saturating_add(28) {
                    return Err(SessionLoadFailure::CorruptedPayload(
                        "Session container exceeds maximum permitted 64 MiB payload size"
                            .to_owned(),
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(SessionLoadFailure::NotFound(file_name));
            }
            Err(e) => return Err(SessionLoadFailure::IoError(e.to_string())),
        }
        match fs::read(&safe_path) {
            Ok(bytes) => {
                let mut rec = decode_session_container(&bytes)?;
                rec.reconcile_summary_from_scopes();
                rec.summary.file_size_bytes = bytes.len() as u64;
                if let Some((pinned, pinned_at)) = pinned_override {
                    rec.summary.pinned = pinned;
                    rec.summary.pinned_at_unix_ms = pinned_at;
                }
                Ok(rec)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                Err(SessionLoadFailure::NotFound(file_name))
            }
            Err(e) => Err(SessionLoadFailure::IoError(e.to_string())),
        }
    }

    pub fn set_pinned(
        &mut self,
        session_id: &str,
        pinned: bool,
        now_ms: i64,
    ) -> Result<bool, SessionLoadFailure> {
        let Some(pos) = self.entries.iter().position(|e| e.session_id == session_id) else {
            return Err(SessionLoadFailure::NotFound(session_id.to_owned()));
        };
        self.entries[pos].pinned = pinned;
        self.entries[pos].pinned_at_unix_ms = if pinned { Some(now_ms) } else { None };

        // Also update inside `.pcdxs` file so index & payload stay self-contained on rebuild!
        let canonical_file_name = format!("{session_id}.{SESSION_FILE_EXTENSION}");
        if let Ok(mut rec) = self.load_session(session_id) {
            rec.summary.file_name = canonical_file_name.clone();
            rec.summary.pinned = pinned;
            rec.summary.pinned_at_unix_ms = self.entries[pos].pinned_at_unix_ms;
            if let Ok(encoded) = encode_session_container(&rec) {
                rec.summary.file_size_bytes = encoded.len() as u64;
                self.entries[pos].file_size_bytes = encoded.len() as u64;
                let _ = write_atomic_bytes(&self.root_dir, &canonical_file_name, &encoded);
            }
        }
        let _ = self.save_manifest_atomic(None);
        Ok(pinned)
    }

    /// Manually deletes one saved session by ID (caller enforces UI confirmation, especially if pinned).
    pub fn delete_session(
        &mut self,
        session_id: &str,
        active_session_id: Option<&str>,
    ) -> Result<u64, SessionLoadFailure> {
        if active_session_id == Some(session_id) {
            return Err(SessionLoadFailure::UnsafePath(
                "Cannot delete an actively recording session".to_owned(),
            ));
        }
        if !is_valid_session_id(session_id) {
            return Err(SessionLoadFailure::UnsafePath(session_id.to_owned()));
        }
        let file_name = format!("{session_id}.{SESSION_FILE_EXTENSION}");
        let safe_path = validate_managed_child_path(&self.root_dir, &file_name)?;
        let freed = fs::symlink_metadata(&safe_path)
            .map(|m| m.len())
            .unwrap_or(0);
        if safe_path.exists() {
            fs::remove_file(&safe_path).map_err(|e| SessionLoadFailure::IoError(e.to_string()))?;
        }
        self.entries.retain(|e| e.session_id != session_id);
        let fb_removed = self.user_feedback.remove(session_id).is_some();
        let dl_removed = self.disk_latency_cache.remove(session_id).is_some();
        self.corrupted_notices.retain(|c| {
            c.file_name != file_name && c.session_id_hint.as_deref() != Some(session_id)
        });
        self.recording_halted_due_to_storage = false;
        self.storage_halt_warning_en = None;
        self.storage_halt_warning_ar = None;
        if fb_removed {
            let _ = self.save_feedback_sidecar_atomic();
        }
        if dl_removed {
            let _ = self.save_disk_latency_sidecar_atomic();
        }
        let _ = self.save_manifest_atomic(None);
        Ok(freed)
    }

    /// Removes a damaged/unreadable `.pcdxs` file inside the managed session directory.
    pub fn delete_corrupted_file(&mut self, file_name: &str) -> Result<u64, SessionLoadFailure> {
        let safe_path = validate_managed_child_path(&self.root_dir, file_name)?;
        let freed = fs::symlink_metadata(&safe_path)
            .map(|m| m.len())
            .unwrap_or(0);
        if safe_path.exists() {
            fs::remove_file(&safe_path).map_err(|e| SessionLoadFailure::IoError(e.to_string()))?;
        }
        self.corrupted_notices.retain(|c| c.file_name != file_name);
        self.entries.retain(|e| e.file_name != file_name);
        let _ = self.save_manifest_atomic(None);
        Ok(freed)
    }

    /// Runs retention cleanup (`Startup`, `PostFinalize`, `Periodic`, or `ManualExpired`).
    pub fn enforce_retention(
        &mut self,
        policy: RetentionPolicy,
        now_ms: i64,
        trigger: CleanupTrigger,
        active_session_id: Option<&str>,
    ) -> CleanupOutcome {
        self.enforce_retention_with_incoming(
            policy,
            now_ms,
            trigger,
            active_session_id,
            "",
            0,
            false,
        )
    }

    /// Explicit user action (`"Delete All Unpinned Sessions"`). Preserves pinned and active sessions.
    pub fn delete_all_unpinned(
        &mut self,
        now_ms: i64,
        active_session_id: Option<&str>,
    ) -> CleanupOutcome {
        let mut removed = 0usize;
        let mut freed = 0u64;
        let mut kept = Vec::with_capacity(self.entries.len());

        for entry in self.entries.drain(..) {
            let is_protected = entry.pinned
                || self.benchmark_baselines.contains(&entry.session_id)
                || active_session_id == Some(entry.session_id.as_str())
                || entry.status == SavedSessionStatus::Recording;
            if is_protected {
                kept.push(entry);
            } else if let Ok(safe_path) =
                validate_managed_child_path(&self.root_dir, &entry.file_name)
            {
                let sz = fs::symlink_metadata(&safe_path)
                    .map(|m| m.len())
                    .unwrap_or(entry.file_size_bytes);
                let _ = fs::remove_file(&safe_path);
                removed += 1;
                freed = freed.saturating_add(sz);
            } else {
                kept.push(entry);
            }
        }
        self.entries = kept;
        self.recording_halted_due_to_storage = false;
        self.storage_halt_warning_en = None;
        self.storage_halt_warning_ar = None;

        let outcome = CleanupOutcome {
            trigger: CleanupTrigger::ManualDeleteAllUnpinned,
            timestamp_unix_ms: now_ms,
            removed_expired_count: 0,
            removed_capacity_count: 0,
            removed_unpinned_all_count: removed,
            freed_bytes: freed,
            total_bytes_after: self.total_bytes(),
            total_sessions_after: self.entries.len(),
            pinned_count_after: self.entries.iter().filter(|e| e.pinned).count(),
            blocked_by_pinned_or_policy: false,
            warning_en: None,
            warning_ar: None,
        };
        let _ = self.save_manifest_atomic(Some(&outcome));
        outcome
    }

    #[allow(clippy::too_many_arguments)]
    fn enforce_retention_with_incoming(
        &mut self,
        policy: RetentionPolicy,
        now_ms: i64,
        trigger: CleanupTrigger,
        active_session_id: Option<&str>,
        incoming_session_id: &str,
        incoming_bytes: u64,
        incoming_is_new: bool,
    ) -> CleanupOutcome {
        let policy = policy.sanitized();
        let is_manual_expired = trigger == CleanupTrigger::ManualExpired;
        if !policy.auto_cleanup && !is_manual_expired {
            let outcome = self.noop_cleanup(trigger, now_ms);
            return outcome;
        }

        let retention_ms = policy.retention_ms();
        let mut removed_expired = 0usize;
        let mut removed_capacity = 0usize;
        let mut freed = 0u64;

        let is_eligible = |e: &SavedSessionSummary| -> bool {
            !e.pinned
                && !self.benchmark_baselines.contains(&e.session_id)
                && e.status != SavedSessionStatus::Recording
                && active_session_id != Some(e.session_id.as_str())
                && e.session_id != incoming_session_id
        };

        // Pass 1: Remove expired eligible completed/interrupted unpinned sessions (oldest first).
        let mut kept = Vec::with_capacity(self.entries.len());
        let mut expired_indices = Vec::new();
        for (i, e) in self.entries.iter().enumerate() {
            let age_ms = now_ms.saturating_sub(e.primary_sort_timestamp_ms());
            if is_eligible(e) && age_ms > retention_ms {
                expired_indices.push(i);
            }
        }
        let expired_set: HashSet<usize> = expired_indices.into_iter().collect();
        for (i, e) in self.entries.drain(..).enumerate() {
            if expired_set.contains(&i) {
                if let Ok(safe_path) = validate_managed_child_path(&self.root_dir, &e.file_name) {
                    let sz = fs::symlink_metadata(&safe_path)
                        .map(|m| m.len())
                        .unwrap_or(e.file_size_bytes);
                    let _ = fs::remove_file(&safe_path);
                    removed_expired += 1;
                    freed = freed.saturating_add(sz);
                } else {
                    kept.push(e);
                }
            } else {
                kept.push(e);
            }
        }
        self.entries = kept;

        // Pass 2: Enforce storage cap and max count if auto_cleanup is enabled.
        if policy.auto_cleanup {
            loop {
                let existing_other_bytes: u64 = self
                    .entries
                    .iter()
                    .filter(|e| e.session_id != incoming_session_id)
                    .map(|e| e.file_size_bytes)
                    .sum();
                let projected_bytes = existing_other_bytes.saturating_add(incoming_bytes);
                let projected_count = if incoming_is_new {
                    self.entries.len().saturating_add(1)
                } else {
                    self.entries.len()
                };

                if projected_bytes <= policy.max_storage_bytes
                    && projected_count <= policy.max_sessions
                {
                    break;
                }

                // Pick oldest completed/interrupted unpinned non-active session.
                let oldest_pos = self
                    .entries
                    .iter()
                    .enumerate()
                    .filter(|(_, e)| is_eligible(e))
                    .min_by(|(_, a), (_, b)| {
                        a.primary_sort_timestamp_ms()
                            .cmp(&b.primary_sort_timestamp_ms())
                            .then_with(|| a.session_id.cmp(&b.session_id))
                    })
                    .map(|(idx, _)| idx);

                let Some(pos) = oldest_pos else {
                    break;
                };
                let target = self.entries.remove(pos);
                if let Ok(safe_path) =
                    validate_managed_child_path(&self.root_dir, &target.file_name)
                {
                    let sz = fs::symlink_metadata(&safe_path)
                        .map(|m| m.len())
                        .unwrap_or(target.file_size_bytes);
                    let _ = fs::remove_file(&safe_path);
                    removed_capacity += 1;
                    freed = freed.saturating_add(sz);
                } else {
                    // Put back if path validation rejected it unexpectedly, avoid infinite loop
                    self.entries.insert(pos, target);
                    break;
                }
            }
        }

        let total_bytes_after = self.total_bytes();
        let total_sessions_after = self.entries.len();
        let pinned_count_after = self.entries.iter().filter(|e| e.pinned).count();
        let still_over_after = total_bytes_after.saturating_add(incoming_bytes)
            > policy.max_storage_bytes
            || (total_sessions_after + usize::from(incoming_is_new)) > policy.max_sessions;

        let (warning_en, warning_ar) = if still_over_after {
            (
                Some(format!(
                    "Storage/session limit remains full because {pinned_count_after} pinned or active session(s) cannot be auto-deleted."
                )),
                Some(format!(
                    "لا يزال حد التخزين/الجلسات ممتلئاً لأن {pinned_count_after} جلسة مثبتة أو نشطة محمية من الحذف التلقائي."
                )),
            )
        } else {
            (None, None)
        };

        if !still_over_after && self.recording_halted_due_to_storage {
            self.recording_halted_due_to_storage = false;
            self.storage_halt_warning_en = None;
            self.storage_halt_warning_ar = None;
        }

        let outcome = CleanupOutcome {
            trigger,
            timestamp_unix_ms: now_ms,
            removed_expired_count: removed_expired,
            removed_capacity_count: removed_capacity,
            removed_unpinned_all_count: 0,
            freed_bytes: freed,
            total_bytes_after,
            total_sessions_after,
            pinned_count_after,
            blocked_by_pinned_or_policy: still_over_after,
            warning_en,
            warning_ar,
        };
        if removed_expired > 0
            || removed_capacity > 0
            || trigger == CleanupTrigger::ManualExpired
            || trigger == CleanupTrigger::PostFinalize
        {
            let _ = self.save_manifest_atomic(Some(&outcome));
        }
        outcome
    }

    fn total_bytes(&self) -> u64 {
        self.entries.iter().map(|e| e.file_size_bytes).sum()
    }

    fn noop_cleanup(&self, trigger: CleanupTrigger, now_ms: i64) -> CleanupOutcome {
        CleanupOutcome {
            trigger,
            timestamp_unix_ms: now_ms,
            removed_expired_count: 0,
            removed_capacity_count: 0,
            removed_unpinned_all_count: 0,
            freed_bytes: 0,
            total_bytes_after: self.total_bytes(),
            total_sessions_after: self.entries.len(),
            pinned_count_after: self.entries.iter().filter(|e| e.pinned).count(),
            blocked_by_pinned_or_policy: false,
            warning_en: None,
            warning_ar: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Saved Session Comparison Engine (Strict Comparability & Methodology Warnings)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricPolarity {
    HigherIsBetter,
    LowerIsBetter,
    Neutral,
}

/// Semantic visual significance for session-comparison deltas so benign variance
/// (e.g. GPU temp 46°C -> 47°C or expected saturation) is NEVER painted red.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ComparisonDeltaTone {
    #[default]
    Neutral,
    Improved,
    Info,
    AmberWarning,
    CriticalRegression,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComparisonWarningLevel {
    Info,
    Warn,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComparisonWarning {
    pub level: ComparisonWarningLevel,
    pub message_en: String,
    pub message_ar: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ComparisonMetricRow {
    pub key: &'static str,
    pub label_en: &'static str,
    pub label_ar: &'static str,
    pub unit: &'static str,
    pub value_a_display: String,
    pub value_b_display: String,
    pub value_a_num: Option<f64>,
    pub value_b_num: Option<f64>,
    pub abs_delta: Option<f64>,
    pub pct_delta: Option<f64>,
    pub polarity: MetricPolarity,
    pub delta_tone: ComparisonDeltaTone,
    pub comparable: bool,
    pub incompatibility_en: Option<String>,
    pub incompatibility_ar: Option<String>,
    pub show_in_simple_view: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SessionComparisonResult {
    pub session_a_id: String,
    pub session_b_id: String,
    pub resolved_scope_a: Option<AnalysisScope>,
    pub resolved_scope_b: Option<AnalysisScope>,
    pub scopes_compatible: bool,
    pub fps_metrics_comparable: bool,
    pub duration_a_s: f64,
    pub duration_b_s: f64,
    pub durations_differ_markedly: bool,
    pub overall_tone: ComparisonDeltaTone,
    pub avg_fps_summary_en: String,
    pub avg_fps_summary_ar: String,
    pub low_1_summary_en: String,
    pub low_1_summary_ar: String,
    pub stutter_summary_en: String,
    pub stutter_summary_ar: String,
    pub duration_limit_summary_en: String,
    pub duration_limit_summary_ar: String,
    pub regression_verdict_en: String,
    pub regression_verdict_ar: String,
    pub metrics: Vec<ComparisonMetricRow>,
    pub warnings: Vec<ComparisonWarning>,
    pub conclusion_en: String,
    pub conclusion_ar: String,
    pub causation_disclaimer_en: String,
    pub causation_disclaimer_ar: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ComparisonScopeMode {
    #[default]
    AutoMatchBest,
    Exact(AnalysisScope),
}

/// Compares two saved game sessions side-by-side (`Session A` baseline vs `Session B` candidate).
/// Strictly suppresses `%` deltas whenever scopes, sensor availability, or sample sufficiency
/// cannot support an honest comparison.
pub fn compare_saved_sessions(
    a: &SavedGameSessionRecord,
    b: &SavedGameSessionRecord,
    scope_a_pref: ComparisonScopeMode,
    scope_b_pref: ComparisonScopeMode,
) -> SessionComparisonResult {
    let resolve_scope =
        |rec: &SavedGameSessionRecord, pref: ComparisonScopeMode| -> Option<AnalysisScope> {
            match pref {
                ComparisonScopeMode::Exact(s) => rec.resolved_scope_exact(s),
                ComparisonScopeMode::AutoMatchBest => {
                    if rec
                        .focused_summary
                        .as_ref()
                        .is_some_and(|s| s.frame_count > 0)
                    {
                        Some(AnalysisScope::FocusedGameplay)
                    } else if rec
                        .gameplay_summary
                        .as_ref()
                        .is_some_and(|s| s.frame_count > 0)
                    {
                        Some(AnalysisScope::GameplayOnly)
                    } else if rec.full_summary.as_ref().is_some_and(|s| s.frame_count > 0) {
                        Some(AnalysisScope::FullSession)
                    } else {
                        None
                    }
                }
            }
        };

    let (resolved_a, resolved_b) = match (scope_a_pref, scope_b_pref) {
        (ComparisonScopeMode::AutoMatchBest, ComparisonScopeMode::AutoMatchBest) => {
            if a.focused_summary
                .as_ref()
                .is_some_and(|s| s.frame_count > 0)
                && b.focused_summary
                    .as_ref()
                    .is_some_and(|s| s.frame_count > 0)
            {
                (
                    Some(AnalysisScope::FocusedGameplay),
                    Some(AnalysisScope::FocusedGameplay),
                )
            } else if a
                .gameplay_summary
                .as_ref()
                .is_some_and(|s| s.frame_count > 0)
                && b.gameplay_summary
                    .as_ref()
                    .is_some_and(|s| s.frame_count > 0)
            {
                (
                    Some(AnalysisScope::GameplayOnly),
                    Some(AnalysisScope::GameplayOnly),
                )
            } else if a.full_summary.as_ref().is_some_and(|s| s.frame_count > 0)
                && b.full_summary.as_ref().is_some_and(|s| s.frame_count > 0)
            {
                (
                    Some(AnalysisScope::FullSession),
                    Some(AnalysisScope::FullSession),
                )
            } else {
                (
                    resolve_scope(a, scope_a_pref),
                    resolve_scope(b, scope_b_pref),
                )
            }
        }
        _ => (
            resolve_scope(a, scope_a_pref),
            resolve_scope(b, scope_b_pref),
        ),
    };

    let sum_a = resolved_a.and_then(|sc| a.summary_for_scope(sc));
    let sum_b = resolved_b.and_then(|sc| b.summary_for_scope(sc));

    let mut warnings = Vec::new();
    let scopes_compatible =
        resolved_a.is_some() && resolved_a == resolved_b && sum_a.is_some() && sum_b.is_some();

    if !scopes_compatible {
        let sa_txt_en = resolved_a
            .map(|s| s.label(Language::English))
            .unwrap_or("Unavailable");
        let sb_txt_en = resolved_b
            .map(|s| s.label(Language::English))
            .unwrap_or("Unavailable");
        let sa_txt_ar = resolved_a
            .map(|s| s.label(Language::Arabic))
            .unwrap_or("غير متاح");
        let sb_txt_ar = resolved_b
            .map(|s| s.label(Language::Arabic))
            .unwrap_or("غير متاح");
        warnings.push(ComparisonWarning {
            level: ComparisonWarningLevel::Warn,
            message_en: format!(
                "Scope mismatch or unavailable frame scope (Session A: {sa_txt_en}, Session B: {sb_txt_en}). Percentage FPS deltas are hidden to avoid misleading cross-scope comparison."
            ),
            message_ar: format!(
                "اختلاف في نطاق التحليل أو عدم توفر الإطارات (الجلسة أ: {sa_txt_ar}، الجلسة ب: {sb_txt_ar}). تم إخفاء نسب التغير المئوية لعدم تكافؤ النطاق."
            ),
        });
    }

    let same_game = a
        .summary
        .game_name
        .eq_ignore_ascii_case(&b.summary.game_name);

    if !same_game {
        warnings.push(ComparisonWarning {
            level: ComparisonWarningLevel::Warn,
            message_en: format!(
                "Different games compared ({} vs {}). Performance differences reflect both game workload and hardware/system conditions.",
                a.summary.game_name, b.summary.game_name
            ),
            message_ar: format!(
                "مقارنة بين لعبتين مختلفتين ({} مقابل {}). الفروقات تعكس حمل اللعبة نفسها بجانب حالة العتاد والنظام.",
                a.summary.game_name, b.summary.game_name
            ),
        });
    }

    if a.summary.data_origin != b.summary.data_origin {
        warnings.push(ComparisonWarning {
            level: ComparisonWarningLevel::Warn,
            message_en: format!(
                "Different capture sources ({} vs {}). Live PresentMon and CSV imports or hardware-only sessions may have different alignment.",
                a.summary.data_origin.label(Language::English),
                b.summary.data_origin.label(Language::English),
            ),
            message_ar: format!(
                "مصدر قياس مختلف ({} مقابل {}). القياس الحي واستيراد CSV وجلسات العتاد تختلف في المواءمة الزمنية.",
                a.summary.data_origin.label(Language::Arabic),
                b.summary.data_origin.label(Language::Arabic),
            ),
        });
    }

    if a.summary.status == SavedSessionStatus::Interrupted
        || b.summary.status == SavedSessionStatus::Interrupted
    {
        warnings.push(ComparisonWarning {
            level: ComparisonWarningLevel::Warn,
            message_en: "At least one selected session was interrupted or recovered after unexpected termination and contains partial data.".to_owned(),
            message_ar: "واحدة على الأقل من الجلستين منقطعة أو مستردة بعد إغلاق مفاجئ وتحتوي على بيانات جزئية.".to_owned(),
        });
    }

    // Check duration & background exclusion disparity
    let dur_a_s = sum_a
        .map(|s| s.duration_s)
        .unwrap_or_else(|| (a.summary.duration_ms.max(0) as f64) / 1000.0);
    let dur_b_s = sum_b
        .map(|s| s.duration_s)
        .unwrap_or_else(|| (b.summary.duration_ms.max(0) as f64) / 1000.0);
    let min_dur = dur_a_s.min(dur_b_s);
    let max_dur = dur_a_s.max(dur_b_s);
    let durations_differ_markedly =
        min_dur > 0.0 && (max_dur / min_dur >= 1.75 || (max_dur - min_dur) >= 120.0);
    if durations_differ_markedly {
        let dur_ratio = (max_dur / min_dur).max(1.0);
        warnings.push(ComparisonWarning {
            level: ComparisonWarningLevel::Info,
            message_en: format!(
                "Session durations differ markedly ({dur_a_s:.1}s vs {dur_b_s:.1}s, {dur_ratio:.1}x difference). Stutter frequency (events/min) is normalized by duration, but longer sessions encounter more scenes and limit direct regression conclusions."
            ),
            message_ar: format!(
                "مدة الجلستين متباينة بشكل ملحوظ ({dur_a_s:.1} ث مقابل {dur_b_s:.1} ث، فرق {dur_ratio:.1}x). معدل التقطيع/دقيقة محسوب نسبياً للمدة لكن الجلسة الأطول تمر بمشاهد أكثر وتحد من الحسم المباشر."
            ),
        });
    }

    if let (Some(sa), Some(sb)) = (sum_a, sum_b) {
        let total_a =
            (sa.frame_count + sa.background_frames_excluded + sa.transition_frames_excluded).max(1)
                as f64;
        let total_b =
            (sb.frame_count + sb.background_frames_excluded + sb.transition_frames_excluded).max(1)
                as f64;
        let bg_ratio_a =
            (sa.background_frames_excluded + sa.transition_frames_excluded) as f64 / total_a;
        let bg_ratio_b =
            (sb.background_frames_excluded + sb.transition_frames_excluded) as f64 / total_b;
        if (bg_ratio_a - bg_ratio_b).abs() > 0.20 {
            warnings.push(ComparisonWarning {
                level: ComparisonWarningLevel::Info,
                message_en: format!(
                    "Excluded Alt+Tab / background frame share differs ({:.0}% vs {:.0}%).",
                    bg_ratio_a * 100.0,
                    bg_ratio_b * 100.0
                ),
                message_ar: format!(
                    "نسبة إطارات الخلفية/Alt+Tab المستبعدة تختلف ({:.0}% مقابل {:.0}%).",
                    bg_ratio_a * 100.0,
                    bg_ratio_b * 100.0
                ),
            });
        }
    }

    let low_sample_confidence = match (sum_a, sum_b) {
        (Some(sa), Some(sb)) => sa.frame_count < 30 || sb.frame_count < 30,
        _ => true,
    };
    if let (Some(sa), Some(sb)) = (sum_a, sum_b) {
        if sa.frame_count < 30 || sb.frame_count < 30 {
            warnings.push(ComparisonWarning {
                level: ComparisonWarningLevel::Warn,
                message_en: format!(
                    "Low frame sample count (Session A: {}, Session B: {}); percentile FPS metrics require >=30 frames (0.1% Low requires >=200).",
                    sa.frame_count, sb.frame_count
                ),
                message_ar: format!(
                    "عدد عينات الإطارات قليل (أ: {}، ب: {})؛ مقاييس المئين تتطلب >=30 إطاراً (و0.1% يتطلب >=200).",
                    sa.frame_count, sb.frame_count
                ),
            });
        }
    }

    // Sensor availability parity warning
    let ta = &a.summary.telemetry_agg;
    let tb = &b.summary.telemetry_agg;
    let mut missing_sensor_pairs = Vec::new();
    if ta.has_cpu_temp != tb.has_cpu_temp {
        missing_sensor_pairs.push("CPU Temp");
    }
    if ta.has_gpu_util != tb.has_gpu_util {
        missing_sensor_pairs.push("GPU Utilization");
    }
    if ta.has_gpu_temp != tb.has_gpu_temp {
        missing_sensor_pairs.push("GPU Temp");
    }
    if ta.has_vram != tb.has_vram {
        missing_sensor_pairs.push("GPU VRAM");
    }
    if !missing_sensor_pairs.is_empty() {
        let joined = missing_sensor_pairs.join(", ");
        warnings.push(ComparisonWarning {
            level: ComparisonWarningLevel::Info,
            message_en: format!(
                "Hardware telemetry availability differs for: {joined}. Percentage change is suppressed for unavailable sensors."
            ),
            message_ar: format!(
                "توفر حساسات العتاد يختلف في: {joined}. تم حجب نسب التغير للحساسات غير المتوفرة في إحدى الجلستين."
            ),
        });
    }

    let fps_metrics_comparable = scopes_compatible && !low_sample_confidence;

    let ta_ram_pct = ta
        .ram_used_peak_mb
        .zip(ta.ram_total_mb.filter(|&t| t > 0))
        .map(|(u, t)| (u as f64 / t as f64) * 100.0);
    let tb_ram_pct = tb
        .ram_used_peak_mb
        .zip(tb.ram_total_mb.filter(|&t| t > 0))
        .map(|(u, t)| (u as f64 / t as f64) * 100.0);
    let ta_vram_pct = ta
        .vram_used_peak_mb
        .zip(ta.vram_total_mb.filter(|&t| t > 0))
        .map(|(u, t)| (u as f64 / t as f64) * 100.0);
    let tb_vram_pct = tb
        .vram_used_peak_mb
        .zip(tb.vram_total_mb.filter(|&t| t > 0))
        .map(|(u, t)| (u as f64 / t as f64) * 100.0);

    let classify_delta_tone = |key: &str,
                               val_a: Option<f64>,
                               val_b: Option<f64>,
                               abs_delta: Option<f64>,
                               pct_delta: Option<f64>,
                               polarity: MetricPolarity,
                               comparable: bool|
     -> ComparisonDeltaTone {
        if !comparable {
            return ComparisonDeltaTone::Neutral;
        }
        let (Some(a_v), Some(b_v), Some(d)) = (val_a, val_b, abs_delta) else {
            return ComparisonDeltaTone::Neutral;
        };
        let pct = pct_delta.unwrap_or(0.0);
        match key {
            "gpu_temp" | "cpu_temp" => {
                let warn_thresh = if key == "gpu_temp" { 80.0 } else { 82.0 };
                let crit_thresh = if key == "gpu_temp" { 90.0 } else { 88.0 };
                let max_t = a_v.max(b_v);
                // Small thermal variance within safe temperatures (e.g. 46°C -> 47°C) is normal noise, NEVER red.
                if d.abs() < 5.0 && max_t < warn_thresh {
                    return ComparisonDeltaTone::Neutral;
                }
                if max_t >= crit_thresh && d >= 3.0 {
                    ComparisonDeltaTone::CriticalRegression
                } else if max_t >= warn_thresh && d >= 3.0 {
                    ComparisonDeltaTone::AmberWarning
                } else if a_v >= warn_thresh && d <= -5.0 {
                    ComparisonDeltaTone::Improved
                } else {
                    ComparisonDeltaTone::Neutral
                }
            }
            "ram_peak" | "vram_peak" => {
                let high_pressure = if key == "ram_peak" {
                    [ta_ram_pct, tb_ram_pct]
                        .into_iter()
                        .flatten()
                        .any(|p| p >= 88.0)
                } else {
                    [ta_vram_pct, tb_vram_pct]
                        .into_iter()
                        .flatten()
                        .any(|p| p >= 90.0)
                };
                if !high_pressure || d.abs() < 384.0 || pct.abs() < 8.0 {
                    ComparisonDeltaTone::Neutral
                } else if d > 384.0 {
                    ComparisonDeltaTone::AmberWarning
                } else {
                    ComparisonDeltaTone::Improved
                }
            }
            "avg_fps" => {
                if pct >= 3.0 || d >= 4.0 {
                    ComparisonDeltaTone::Improved
                } else if (pct <= -15.0 || d <= -20.0) && !durations_differ_markedly {
                    ComparisonDeltaTone::CriticalRegression
                } else if pct <= -3.0 || d <= -4.0 {
                    ComparisonDeltaTone::AmberWarning
                } else {
                    ComparisonDeltaTone::Neutral
                }
            }
            "low_1_pct" | "low_0_1_pct" => {
                if pct >= 4.0 || d >= 3.0 {
                    ComparisonDeltaTone::Improved
                } else if (pct <= -25.0 || d <= -15.0) && !durations_differ_markedly {
                    ComparisonDeltaTone::CriticalRegression
                } else if pct <= -4.0 || d <= -3.0 {
                    ComparisonDeltaTone::AmberWarning
                } else {
                    ComparisonDeltaTone::Neutral
                }
            }
            "stutter_count" | "stutters_per_min" | "stutter_freq" => {
                let is_rate = matches!(key, "stutters_per_min" | "stutter_freq");
                let eps = if is_rate { 0.25 } else { 0.5 };
                if d.abs() < eps {
                    ComparisonDeltaTone::Neutral
                } else if d < 0.0 {
                    ComparisonDeltaTone::Improved
                } else if is_rate && d >= 2.0 && !durations_differ_markedly {
                    ComparisonDeltaTone::CriticalRegression
                } else {
                    ComparisonDeltaTone::AmberWarning
                }
            }
            "p95_ft" | "p99_ft" | "worst_ft" => {
                if d.abs() < 1.5 {
                    ComparisonDeltaTone::Neutral
                } else if d <= -2.0 && pct <= -15.0 {
                    ComparisonDeltaTone::Improved
                } else if !durations_differ_markedly
                    && ((key == "worst_ft" && d >= 50.0 && pct >= 100.0) || pct >= 50.0)
                {
                    ComparisonDeltaTone::CriticalRegression
                } else if d > 1.5 && pct >= 10.0 {
                    ComparisonDeltaTone::AmberWarning
                } else {
                    ComparisonDeltaTone::Neutral
                }
            }
            _ => match polarity {
                MetricPolarity::Neutral => ComparisonDeltaTone::Neutral,
                MetricPolarity::HigherIsBetter => {
                    if d > 0.5 {
                        ComparisonDeltaTone::Improved
                    } else if d < -0.5 {
                        ComparisonDeltaTone::AmberWarning
                    } else {
                        ComparisonDeltaTone::Neutral
                    }
                }
                MetricPolarity::LowerIsBetter => {
                    if d < -0.5 {
                        ComparisonDeltaTone::Improved
                    } else if d > 0.5 {
                        ComparisonDeltaTone::AmberWarning
                    } else {
                        ComparisonDeltaTone::Neutral
                    }
                }
            },
        }
    };

    let make_row = |key: &'static str,
                    label_en: &'static str,
                    label_ar: &'static str,
                    unit: &'static str,
                    val_a: Option<f64>,
                    val_b: Option<f64>,
                    fmt_fn: &dyn Fn(f64) -> String,
                    polarity: MetricPolarity,
                    scope_ok: bool,
                    reason_en: Option<&str>,
                    reason_ar: Option<&str>,
                    show_in_simple_view: bool|
     -> ComparisonMetricRow {
        let disp_a = val_a.map(fmt_fn).unwrap_or_else(|| "N/A".to_owned());
        let disp_b = val_b.map(fmt_fn).unwrap_or_else(|| "N/A".to_owned());
        let (comparable, abs_delta, pct_delta, incomp_en, incomp_ar) =
            match (val_a, val_b, scope_ok) {
                (Some(a_v), Some(b_v), true) if a_v.is_finite() && b_v.is_finite() => {
                    let d = b_v - a_v;
                    let pct = if a_v.abs() > 1e-6 {
                        Some((d / a_v) * 100.0)
                    } else if d.abs() <= 1e-6 {
                        Some(0.0)
                    } else {
                        None
                    };
                    (true, Some(d), pct, None, None)
                }
                (Some(_), Some(_), false) => (
                    false,
                    None,
                    None,
                    reason_en.map(ToOwned::to_owned),
                    reason_ar.map(ToOwned::to_owned),
                ),
                _ => (
                    false,
                    None,
                    None,
                    Some("Sensor or metric unavailable in one or both sessions".to_owned()),
                    Some("الحساس أو المقياس غير متاح في إحدى الجلستين أو كلتيهما".to_owned()),
                ),
            };
        let delta_tone = classify_delta_tone(
            key, val_a, val_b, abs_delta, pct_delta, polarity, comparable,
        );
        ComparisonMetricRow {
            key,
            label_en,
            label_ar,
            unit,
            value_a_display: disp_a,
            value_b_display: disp_b,
            value_a_num: val_a,
            value_b_num: val_b,
            abs_delta,
            pct_delta,
            polarity,
            delta_tone,
            comparable,
            incompatibility_en: incomp_en,
            incompatibility_ar: incomp_ar,
            show_in_simple_view,
        }
    };

    let fmt_fps = |v: f64| format!("{v:.1} FPS");
    let fmt_ms = |v: f64| format!("{v:.2} ms");
    let fmt_sec = |v: f64| format!("{v:.1} s");
    let fmt_rate = |v: f64| format!("{v:.2}/min");
    let fmt_count = |v: f64| format!("{v:.0}");
    let fmt_pct = |v: f64| format!("{v:.0}%");
    let fmt_c = |v: f64| format!("{v:.1}°C");
    let fmt_mb = |v: f64| format!("{v:.0} MB");

    let rate_of = |s_opt: Option<&FrameStatsSummary>| -> Option<f64> {
        let s = s_opt?;
        if s.duration_s >= 3.0 {
            Some((s.confirmed_focused_stutter_count as f64) / (s.duration_s / 60.0))
        } else {
            None
        }
    };

    let scope_incomp_en =
        (!scopes_compatible).then_some("Analysis scopes or sample availability differ");
    let scope_incomp_ar = (!scopes_compatible).then_some("نطاق التحليل أو توفر العينات مختلف");

    let fps_scope_ok = scopes_compatible
        && sum_a.is_some_and(|s| s.frame_count >= 5)
        && sum_b.is_some_and(|s| s.frame_count >= 5);

    let metrics = vec![
        make_row(
            "avg_fps",
            "Average FPS",
            "متوسط FPS",
            "FPS",
            sum_a.filter(|s| s.frame_count > 0).map(|s| s.avg_fps),
            sum_b.filter(|s| s.frame_count > 0).map(|s| s.avg_fps),
            &fmt_fps,
            MetricPolarity::HigherIsBetter,
            fps_scope_ok,
            scope_incomp_en,
            scope_incomp_ar,
            true,
        ),
        make_row(
            "low_1_pct",
            "1% Low FPS",
            "أدنى 1% FPS",
            "FPS",
            sum_a.and_then(FrameStatsSummary::canonical_1_pct_low_fps),
            sum_b.and_then(FrameStatsSummary::canonical_1_pct_low_fps),
            &fmt_fps,
            MetricPolarity::HigherIsBetter,
            scopes_compatible,
            scope_incomp_en,
            scope_incomp_ar,
            true,
        ),
        make_row(
            "low_0_1_pct",
            "0.1% Low FPS",
            "أدنى 0.1% FPS",
            "FPS",
            sum_a.and_then(FrameStatsSummary::canonical_0_1_pct_low_fps),
            sum_b.and_then(FrameStatsSummary::canonical_0_1_pct_low_fps),
            &fmt_fps,
            MetricPolarity::HigherIsBetter,
            scopes_compatible,
            scope_incomp_en,
            scope_incomp_ar,
            false,
        ),
        make_row(
            "p95_ft",
            "95th Percentile Frame Time",
            "زمن الإطار عند المئين 95",
            "ms",
            sum_a
                .filter(|s| s.frame_count >= 30)
                .map(|s| s.p95_frame_time_ms),
            sum_b
                .filter(|s| s.frame_count >= 30)
                .map(|s| s.p95_frame_time_ms),
            &fmt_ms,
            MetricPolarity::LowerIsBetter,
            scopes_compatible,
            scope_incomp_en,
            scope_incomp_ar,
            false,
        ),
        make_row(
            "p99_ft",
            "99th Percentile Frame Time",
            "زمن الإطار عند المئين 99",
            "ms",
            sum_a
                .filter(|s| s.frame_count >= 30)
                .map(|s| s.p99_frame_time_ms),
            sum_b
                .filter(|s| s.frame_count >= 30)
                .map(|s| s.p99_frame_time_ms),
            &fmt_ms,
            MetricPolarity::LowerIsBetter,
            scopes_compatible,
            scope_incomp_en,
            scope_incomp_ar,
            false,
        ),
        make_row(
            "stutter_freq",
            "Stutter Frequency",
            "تردد التقطيع",
            "/min",
            rate_of(sum_a),
            rate_of(sum_b),
            &fmt_rate,
            MetricPolarity::LowerIsBetter,
            fps_scope_ok,
            scope_incomp_en,
            scope_incomp_ar,
            true,
        ),
        make_row(
            "stutter_count",
            "Confirmed Stutters",
            "نوبات التقطيع المؤكدة",
            "",
            sum_a.map(|s| s.confirmed_focused_stutter_count as f64),
            sum_b.map(|s| s.confirmed_focused_stutter_count as f64),
            &fmt_count,
            MetricPolarity::LowerIsBetter,
            fps_scope_ok,
            scope_incomp_en,
            scope_incomp_ar,
            true,
        ),
        make_row(
            "worst_ft",
            "Worst Frame Time",
            "أسوأ زمن إطار",
            "ms",
            sum_a
                .filter(|s| s.frame_count > 0)
                .map(|s| s.worst_frame_time_ms),
            sum_b
                .filter(|s| s.frame_count > 0)
                .map(|s| s.worst_frame_time_ms),
            &fmt_ms,
            MetricPolarity::LowerIsBetter,
            fps_scope_ok,
            scope_incomp_en,
            scope_incomp_ar,
            true,
        ),
        make_row(
            "active_dur_s",
            "Analyzed Scope Duration",
            "مدة النطاق المحلّل",
            "s",
            sum_a.filter(|s| s.frame_count > 0).map(|s| s.duration_s),
            sum_b.filter(|s| s.frame_count > 0).map(|s| s.duration_s),
            &fmt_sec,
            MetricPolarity::Neutral,
            scopes_compatible,
            scope_incomp_en,
            scope_incomp_ar,
            false,
        ),
        make_row(
            "excluded_time_s",
            "Excluded Bg / Alt+Tab Time",
            "الوقت المستبعد (خلفية / Alt+Tab)",
            "s",
            sum_a.map(FrameStatsSummary::total_excluded_time_s),
            sum_b.map(FrameStatsSummary::total_excluded_time_s),
            &fmt_sec,
            MetricPolarity::Neutral,
            scopes_compatible,
            scope_incomp_en,
            scope_incomp_ar,
            false,
        ),
        make_row(
            "gpu_util",
            "Avg GPU Utilization",
            "متوسط استخدام الرسوميات",
            "%",
            ta.gpu_util_avg_pct,
            tb.gpu_util_avg_pct,
            &fmt_pct,
            MetricPolarity::Neutral,
            ta.sample_count > 0 && tb.sample_count > 0,
            Some("Hardware telemetry missing in one session"),
            Some("قياسات العتاد مفقودة في إحدى الجلستين"),
            true,
        ),
        make_row(
            "gpu_temp",
            "Peak GPU Temperature",
            "أعلى حرارة للرسوميات",
            "°C",
            ta.gpu_temp_max_c.map(|v| v as f64),
            tb.gpu_temp_max_c.map(|v| v as f64),
            &fmt_c,
            MetricPolarity::LowerIsBetter,
            ta.sample_count > 0 && tb.sample_count > 0,
            Some("GPU temperature unavailable in one session"),
            Some("حرارة الرسوميات غير متوفرة في إحدى الجلستين"),
            true,
        ),
        make_row(
            "cpu_util",
            "Avg CPU Utilization",
            "متوسط استخدام المعالج",
            "%",
            ta.cpu_util_avg_pct,
            tb.cpu_util_avg_pct,
            &fmt_pct,
            MetricPolarity::Neutral,
            ta.sample_count > 0 && tb.sample_count > 0,
            Some("CPU telemetry missing in one session"),
            Some("قياسات المعالج مفقودة في إحدى الجلستين"),
            false,
        ),
        make_row(
            "cpu_temp",
            "Peak CPU Temperature",
            "أعلى حرارة للمعالج",
            "°C",
            ta.cpu_temp_max_c,
            tb.cpu_temp_max_c,
            &fmt_c,
            MetricPolarity::LowerIsBetter,
            ta.has_cpu_temp && tb.has_cpu_temp,
            Some("CPU temperature unavailable in one or both sessions"),
            Some("حرارة المعالج غير متوفرة في إحدى الجلستين أو كلتيهما"),
            false,
        ),
        make_row(
            "ram_peak",
            "Peak Physical RAM Used",
            "ذروة استهلاك الذاكرة RAM",
            "MB",
            ta.ram_used_peak_mb.map(|v| v as f64),
            tb.ram_used_peak_mb.map(|v| v as f64),
            &fmt_mb,
            MetricPolarity::LowerIsBetter,
            ta.sample_count > 0 && tb.sample_count > 0,
            Some("RAM telemetry missing in one session"),
            Some("قياسات RAM مفقودة في إحدى الجلستين"),
            true,
        ),
        make_row(
            "vram_peak",
            "Peak GPU VRAM Used",
            "ذروة استهلاك VRAM",
            "MB",
            ta.vram_used_peak_mb.map(|v| v as f64),
            tb.vram_used_peak_mb.map(|v| v as f64),
            &fmt_mb,
            MetricPolarity::LowerIsBetter,
            ta.has_vram && tb.has_vram,
            Some("VRAM sensor unavailable in one or both sessions"),
            Some("حساس VRAM غير متوفر في إحدى الجلستين أو كلتيهما"),
            true,
        ),
    ];

    let (
        overall_tone,
        avg_fps_summary_en,
        avg_fps_summary_ar,
        low_1_summary_en,
        low_1_summary_ar,
        stutter_summary_en,
        stutter_summary_ar,
        duration_limit_summary_en,
        duration_limit_summary_ar,
        regression_verdict_en,
        regression_verdict_ar,
        conclusion_en,
        conclusion_ar,
    ) = match (scopes_compatible, sum_a, sum_b) {
        (false, _, _) => {
            let (d_en, d_ar) = if durations_differ_markedly {
                (
                    format!("Durations differ significantly ({dur_a_s:.1}s vs {dur_b_s:.1}s), further limiting comparison."),
                    format!("تختلف مدة الجلستين بشكل ملحوظ ({dur_a_s:.1}ث مقابل {dur_b_s:.1}ث) مما يحد من المقارنة."),
                )
            } else {
                (
                    format!("Session durations ({dur_a_s:.1}s vs {dur_b_s:.1}s) cannot be matched until analysis scopes align."),
                    format!("مدة الجلستين ({dur_a_s:.1}ث مقابل {dur_b_s:.1}ث) لا يمكن مقارنتها بدقة مع اختلاف النطاق."),
                )
            };
            (
                ComparisonDeltaTone::AmberWarning,
                "Scope or capture availability differs — direct average FPS winner withheld.".to_owned(),
                "نطاق التحليل أو توفر العينات مختلف — تعذر تحديد متفوق متوسط الإطارات مباشرة.".to_owned(),
                "1% Low FPS comparison withheld until both sessions share compatible analysis scopes.".to_owned(),
                "تؤجل مقارنة 1% Low حتى يتطابق نطاق التحليل في الجلستين.".to_owned(),
                "Confirmed stutter comparison is not aligned due to scope mismatch.".to_owned(),
                "مقارنة نوبات التقطيع غير متطابقة لاختلاف النطاق.".to_owned(),
                d_en,
                d_ar,
                "Does not establish a regression: capture scopes or frame evidence are not directly aligned.".to_owned(),
                "لا يثبت وجود تراجع: نطاق الالتقاط أو توفر العينات غير متطابقين.".to_owned(),
                "Side-by-side values shown for inspection, but scope or capture differences prevent percentage comparison.".to_owned(),
                "تظهر القيم جنباً إلى جنب للفحص، لكن اختلاف نطاق التحليل أو توفر العينات يمنع حساب نسب تغير دقيقة.".to_owned(),
            )
        }
        (true, Some(sa), Some(sb)) => {
            let avg_diff = sb.avg_fps - sa.avg_fps;
            let (avg_en, avg_ar) = if avg_diff >= 1.5 {
                (
                    format!(
                        "Higher Avg FPS: Session B ({:.1} vs {:.1} FPS, {avg_diff:+.1}).",
                        sb.avg_fps, sa.avg_fps
                    ),
                    format!(
                        "متوسط الإطارات الأعلى: الجلسة ب ({:.1} مقابل {}، بفارق {}).",
                        sb.avg_fps,
                        crate::ui::i18n::isolate_ltr(&format!("{:.1} FPS", sa.avg_fps)),
                        crate::ui::i18n::isolate_ltr(&format!("{avg_diff:+.1}")),
                    ),
                )
            } else if avg_diff <= -1.5 {
                (
                    format!(
                        "Higher Avg FPS: Session A ({:.1} vs {:.1} FPS; B is {avg_diff:+.1}).",
                        sa.avg_fps, sb.avg_fps
                    ),
                    format!(
                        "متوسط الإطارات الأعلى: الجلسة أ ({:.1} مقابل {}؛ ب بفارق {}).",
                        sa.avg_fps,
                        crate::ui::i18n::isolate_ltr(&format!("{:.1} FPS", sb.avg_fps)),
                        crate::ui::i18n::isolate_ltr(&format!("{avg_diff:+.1}")),
                    ),
                )
            } else {
                (
                    format!(
                        "Average FPS is essentially tied ({:.1} vs {:.1} FPS).",
                        sa.avg_fps, sb.avg_fps
                    ),
                    format!(
                        "متوسط الإطارات متقارب جداً ({:.1} مقابل {}).",
                        sa.avg_fps,
                        crate::ui::i18n::isolate_ltr(&format!("{:.1} FPS", sb.avg_fps)),
                    ),
                )
            };

            let low1_a = sa.canonical_1_pct_low_fps();
            let low1_b = sb.canonical_1_pct_low_fps();
            let (low_en, low_ar, low_diff_val) = match (low1_a, low1_b) {
                (Some(la), Some(lb)) => {
                    let ld = lb - la;
                    if ld >= 2.0 {
                        (
                            format!(
                                "Better 1% Low FPS: Session B ({lb:.1} vs {la:.1} FPS, {ld:+.1})."
                            ),
                            format!(
                                "أداء {} الأفضل: الجلسة ب ({lb:.1} مقابل {}، بفارق {}).",
                                crate::ui::i18n::isolate_ltr("1% Low FPS"),
                                crate::ui::i18n::isolate_ltr(&format!("{la:.1} FPS")),
                                crate::ui::i18n::isolate_ltr(&format!("{ld:+.1}")),
                            ),
                            Some(ld),
                        )
                    } else if ld <= -2.0 {
                        (
                            format!("Better 1% Low FPS: Session A ({la:.1} vs {lb:.1} FPS; Session B dropped {ld:+.1})."),
                            format!(
                                "أداء {} الأفضل: الجلسة أ ({la:.1} مقابل {}؛ انخفضت ب بمقدار {}).",
                                crate::ui::i18n::isolate_ltr("1% Low FPS"),
                                crate::ui::i18n::isolate_ltr(&format!("{lb:.1} FPS")),
                                crate::ui::i18n::isolate_ltr(&format!("{ld:+.1}")),
                            ),
                            Some(ld),
                        )
                    } else {
                        (
                            format!("1% Low FPS is comparable ({la:.1} vs {lb:.1} FPS)."),
                            format!(
                                "أداء {} متقارب ({la:.1} مقابل {}).",
                                crate::ui::i18n::isolate_ltr("1% Low FPS"),
                                crate::ui::i18n::isolate_ltr(&format!("{lb:.1} FPS")),
                            ),
                            Some(ld),
                        )
                    }
                }
                _ => (
                    "1% Low FPS requires >=30 frames in both sessions.".to_owned(),
                    "يتطلب مقياس 1% Low توفر >=30 إطاراً في الجلستين.".to_owned(),
                    None,
                ),
            };

            let stut_a = sa.confirmed_focused_stutter_count;
            let stut_b = sb.confirmed_focused_stutter_count;
            let rate_a = rate_of(Some(sa));
            let rate_b = rate_of(Some(sb));
            let fmt_pair_rate = |r1: Option<f64>, r2: Option<f64>, ar: bool| -> String {
                match (r1, r2) {
                    (Some(x), Some(y)) => {
                        if ar {
                            format!(
                                "؛ {} مقابل {} في الدقيقة",
                                crate::ui::i18n::isolate_ltr(&format!("{x:.2}")),
                                crate::ui::i18n::isolate_ltr(&format!("{y:.2}")),
                            )
                        } else {
                            format!(", {x:.2} vs {y:.2}/min")
                        }
                    }
                    _ => String::new(),
                }
            };
            let rate_b_vs_a_en = fmt_pair_rate(rate_b, rate_a, false);
            let rate_b_vs_a_ar = fmt_pair_rate(rate_b, rate_a, true);
            let rate_a_vs_b_en = fmt_pair_rate(rate_a, rate_b, false);
            let rate_a_vs_b_ar = fmt_pair_rate(rate_a, rate_b, true);
            let (stut_en, stut_ar) = if stut_b > stut_a {
                (
                    format!(
                        "More confirmed stutters: Session B ({stut_b} vs {stut_a}{rate_b_vs_a_en})."
                    ),
                    format!(
                        "نوبات التقطيع الأكثر: الجلسة ب ({stut_b} مقابل {stut_a}{rate_b_vs_a_ar})."
                    ),
                )
            } else if stut_a > stut_b {
                (
                    format!(
                        "More confirmed stutters: Session A ({stut_a} vs {stut_b}{rate_a_vs_b_en})."
                    ),
                    format!(
                        "نوبات التقطيع الأكثر: الجلسة أ ({stut_a} مقابل {stut_b}{rate_a_vs_b_ar})."
                    ),
                )
            } else {
                (
                    format!("Confirmed stutters are equal ({stut_a} each{rate_b_vs_a_en})."),
                    format!(
                        "عدد نوبات التقطيع المؤكدة متساوٍ ({stut_a} لكل منهما{rate_b_vs_a_ar})."
                    ),
                )
            };

            let (dur_en, dur_ar) = if durations_differ_markedly {
                let ratio = (max_dur / min_dur.max(0.1)).max(1.0);
                (
                    format!("Duration limitation: {dur_a_s:.1}s vs {dur_b_s:.1}s ({ratio:.1}x difference) limits direct comparability — longer runs cross more combat/loading scenes."),
                    format!("قيد المدة الزمنية: {dur_a_s:.1}ث مقابل {dur_b_s:.1}ث (فرق {ratio:.1}x) يحد من دقة المقارنة — الجلسة الأطول تمر بمشاهد ولقطات أكثر."),
                )
            } else {
                (
                    format!("Comparable session durations ({dur_a_s:.1}s vs {dur_b_s:.1}s)."),
                    format!("مدة الجلستين متقاربة ومناسبة للمقارنة ({dur_a_s:.1}ث مقابل {dur_b_s:.1}ث)."),
                )
            };

            // Determine evidence-backed overall conclusion & clear narrative
            let b_worse_low1 = low_diff_val.is_some_and(|d| d <= -3.0);
            let b_better_low1 = low_diff_val.is_some_and(|d| d >= 3.0);
            let b_more_stutters = stut_b > stut_a;
            let b_fewer_stutters = stut_b < stut_a;
            let b_higher_avg = avg_diff >= 2.0;

            let low1_b_str = low1_b
                .map(|v| format!("{v:.1}"))
                .unwrap_or_else(|| "N/A".into());
            let low1_a_str = low1_a
                .map(|v| format!("{v:.1}"))
                .unwrap_or_else(|| "N/A".into());

            let describe_low_stutter_en = || -> String {
                if b_worse_low1 && b_more_stutters {
                    format!(
                        "but lower 1% Low FPS ({low1_b_str} vs {low1_a_str} FPS) and more stutter events ({stut_b} vs {stut_a}{rate_b_vs_a_en})"
                    )
                } else if b_worse_low1 {
                    format!(
                        "but lower 1% Low FPS ({low1_b_str} vs {low1_a_str} FPS) with {} stutter events ({stut_b} vs {stut_a}{rate_b_vs_a_en})",
                        if b_fewer_stutters { "fewer" } else { "matching" }
                    )
                } else if b_more_stutters && b_better_low1 {
                    format!(
                        "and higher 1% Low FPS ({low1_b_str} vs {low1_a_str} FPS), though with more stutter events ({stut_b} vs {stut_a}{rate_b_vs_a_en})"
                    )
                } else if b_more_stutters {
                    format!(
                        "with comparable 1% Low FPS ({low1_b_str} vs {low1_a_str} FPS) and more stutter events ({stut_b} vs {stut_a}{rate_b_vs_a_en})"
                    )
                } else if b_better_low1 {
                    format!(
                        "and higher 1% Low FPS ({low1_b_str} vs {low1_a_str} FPS) with {stut_b} vs {stut_a} confirmed stutters{rate_b_vs_a_en}"
                    )
                } else {
                    format!(
                        "with {low1_b_str} vs {low1_a_str} 1% Low FPS and {stut_b} vs {stut_a} confirmed stutters{rate_b_vs_a_en}"
                    )
                }
            };

            let describe_low_stutter_ar = || -> String {
                if b_worse_low1 && b_more_stutters {
                    format!(
                        "لكن أداء أضعف في المئين المنخفض 1% Low ({low1_b_str} مقابل {low1_a_str} FPS) ونوبات تقطيع أكثر ({stut_b} مقابل {stut_a}{rate_b_vs_a_ar})"
                    )
                } else if b_worse_low1 {
                    format!(
                        "لكن أداء أضعف في 1% Low ({low1_b_str} مقابل {low1_a_str} FPS) مع نوبات تقطيع {} ({stut_b} مقابل {stut_a}{rate_b_vs_a_ar})",
                        if b_fewer_stutters { "أقل" } else { "متساوية" }
                    )
                } else if b_more_stutters && b_better_low1 {
                    format!(
                        "وأداء أفضل في 1% Low ({low1_b_str} مقابل {low1_a_str} FPS)، مع تسجيل نوبات تقطيع أكثر ({stut_b} مقابل {stut_a}{rate_b_vs_a_ar})"
                    )
                } else if b_more_stutters {
                    format!(
                        "مع أداء متقارب في 1% Low ({low1_b_str} مقابل {low1_a_str} FPS) ونوبات تقطيع أكثر ({stut_b} مقابل {stut_a}{rate_b_vs_a_ar})"
                    )
                } else if b_better_low1 {
                    format!(
                        "وأداء أفضل في 1% Low ({low1_b_str} مقابل {low1_a_str} FPS) مع {stut_b} مقابل {stut_a} نوبات تقطيع مؤكدة{rate_b_vs_a_ar}"
                    )
                } else {
                    format!(
                        "مع أداء {low1_b_str} مقابل {low1_a_str} في 1% Low و{stut_b} مقابل {stut_a} نوبات تقطيع{rate_b_vs_a_ar}"
                    )
                }
            };

            let (tone, reg_en, reg_ar, conc_en, conc_ar) = if !same_game {
                let dur_clause_en = if durations_differ_markedly {
                    format!(" Durations also differ markedly ({dur_a_s:.1}s vs {dur_b_s:.1}s).")
                } else {
                    format!(" Session durations: {dur_a_s:.1}s vs {dur_b_s:.1}s.")
                };
                let dur_clause_ar = if durations_differ_markedly {
                    format!(" كما تختلف مدة الجلستين بوضوح ({dur_a_s:.1}ث مقابل {dur_b_s:.1}ث).")
                } else {
                    format!(" مدة الجلستين: {dur_a_s:.1}ث مقابل {dur_b_s:.1}ث.")
                };
                let obs_en = if b_higher_avg {
                    format!(
                        "Cross-game observation ({} vs {}): Session B averaged higher FPS ({:.1} vs {:.1}) {}.{}",
                        a.summary.game_name,
                        b.summary.game_name,
                        sb.avg_fps,
                        sa.avg_fps,
                        describe_low_stutter_en(),
                        dur_clause_en
                    )
                } else {
                    format!(
                        "Cross-game observation ({} vs {}): Session B averaged {:.1} vs {:.1} FPS ({avg_diff:+.1}) {}.{}",
                        a.summary.game_name,
                        b.summary.game_name,
                        sb.avg_fps,
                        sa.avg_fps,
                        describe_low_stutter_en(),
                        dur_clause_en
                    )
                };
                let obs_ar = if b_higher_avg {
                    format!(
                        "ملاحظة عابرة للألعاب ({} مقابل {}): حققت الجلسة ب متوسط إطارات أعلى ({:.1} مقابل {}) {}.{}",
                        a.summary.game_name,
                        b.summary.game_name,
                        sb.avg_fps,
                        crate::ui::i18n::isolate_ltr(&format!("{:.1} FPS", sa.avg_fps)),
                        describe_low_stutter_ar(),
                        dur_clause_ar
                    )
                } else {
                    format!(
                        "ملاحظة عابرة للألعاب ({} مقابل {}): حققت الجلسة ب متوسط {:.1} مقابل {} ({}) {}.{}",
                        a.summary.game_name,
                        b.summary.game_name,
                        sb.avg_fps,
                        crate::ui::i18n::isolate_ltr(&format!("{:.1} FPS", sa.avg_fps)),
                        crate::ui::i18n::isolate_ltr(&format!("{avg_diff:+.1}")),
                        describe_low_stutter_ar(),
                        dur_clause_ar
                    )
                };
                (
                    ComparisonDeltaTone::Info,
                    format!(
                        "Cross-game observational comparison ({} vs {}): different game workloads cannot establish hardware regression or improvement.",
                        a.summary.game_name, b.summary.game_name
                    ),
                    format!(
                        "مقارنة رصدية بين لعبتين مختلفتين ({} مقابل {}): اختلاف طبيعة اللعبتين لا يُثبت تراجعاً أو تحسناً في العتاد.",
                        a.summary.game_name, b.summary.game_name
                    ),
                    format!(
                        "{obs_en} Because different games ran under different rendering and CPU/GPU workloads, this comparison does not establish a hardware regression or improvement."
                    ),
                    format!(
                        "{obs_ar} ونظراً لاختلاف اللعبتين وحمل المعالجة والرسوميات لكل منهما، لا تُثبت هذه المقارنة وجود تراجع أو تحسن في العتاد."
                    ),
                )
            } else if durations_differ_markedly {
                let mixed_better_avg_with_caveats =
                    b_higher_avg && (b_worse_low1 || b_more_stutters);
                if mixed_better_avg_with_caveats {
                    (
                        ComparisonDeltaTone::AmberWarning,
                        "Does NOT establish a hardware regression: durations differ significantly, limiting fair comparison.".to_owned(),
                        "لا يثبت وجود تراجع في العتاد: التفاوت الكبير في المدة الزمنية يحد من عدالة المقارنة.".to_owned(),
                        format!(
                            "Session B achieved higher average FPS ({:.1} vs {:.1}) {}. The sessions differ significantly in duration ({dur_b_s:.1}s vs {dur_a_s:.1}s), so this does not establish a hardware regression.",
                            sb.avg_fps,
                            sa.avg_fps,
                            describe_low_stutter_en(),
                        ),
                        format!(
                            "حققت الجلسة ب متوسط إطارات أعلى ({:.1} مقابل {}) {}. تختلف الجلستان بشكل ملحوظ في المدة ({dur_b_s:.1}ث مقابل {dur_a_s:.1}ث)، لذا لا يثبت ذلك وجود تراجع في العتاد.",
                            sb.avg_fps,
                            crate::ui::i18n::isolate_ltr(&format!("{:.1} FPS", sa.avg_fps)),
                            describe_low_stutter_ar(),
                        ),
                    )
                } else {
                    (
                        ComparisonDeltaTone::Info,
                        "Duration mismatch limits conclusion: review normalized stutters/min before diagnosing a regression.".to_owned(),
                        "تفاوت المدة يحد من الاستنتاج: راجع معدل التقطيع/دقيقة قبل الحكم بوجود تراجع.".to_owned(),
                        format!(
                            "Sessions differ markedly in duration ({dur_a_s:.1}s vs {dur_b_s:.1}s); Session B averaged {:+.1} FPS vs Session A with {stut_b} vs {stut_a} confirmed stutters{rate_b_vs_a_en}, which does not prove a hardware regression.",
                            avg_diff,
                        ),
                        format!(
                            "تختلف مدة الجلستين بوضوح ({dur_a_s:.1}ث مقابل {dur_b_s:.1}ث)؛ حققت الجلسة ب فارق {} مع {stut_b} مقابل {stut_a} تقطيعاً مؤكداً{rate_b_vs_a_ar}، وهذا لا يثبت تراجعاً في العتاد.",
                            crate::ui::i18n::isolate_ltr(&format!("{avg_diff:+.1} FPS")),
                        ),
                    )
                }
            } else if !low_sample_confidence
                && ((avg_diff <= -5.0 && (b_worse_low1 || b_more_stutters))
                    || (b_worse_low1 && stut_b >= stut_a + 3))
            {
                (
                    ComparisonDeltaTone::CriticalRegression,
                    "Evidence supports a confirmed pacing regression in Session B across comparable durations.".to_owned(),
                    "تُظهر الأدلة تراجعاً ملموساً في سلاسة الجلسة ب مع تقارب مدة الجلستين.".to_owned(),
                    format!(
                        "Over comparable durations ({dur_a_s:.1}s vs {dur_b_s:.1}s), Session B showed degraded frame pacing ({avg_diff:+.1} avg FPS, {stut_b} vs {stut_a} confirmed stutters{rate_b_vs_a_en}).",
                    ),
                    format!(
                        "خلال مدتين متقاربتين ({dur_a_s:.1}ث مقابل {dur_b_s:.1}ث)، أظهرت الجلسة ب تراجعاً في السلاسة (فارق {}، وتقطيع {stut_b} مقابل {stut_a}{rate_b_vs_a_ar}).",
                        crate::ui::i18n::isolate_ltr(&format!("{avg_diff:+.1} FPS")),
                    ),
                )
            } else if !low_sample_confidence
                && ((b_higher_avg && !b_worse_low1 && !b_more_stutters)
                    || (b_better_low1 && b_fewer_stutters))
            {
                (
                    ComparisonDeltaTone::Improved,
                    "No regression: Session B maintained smoother or higher frame delivery over comparable durations.".to_owned(),
                    "لا يوجد تراجع: حققت الجلسة ب سلاسة أفضل أو استقراراً أعلى خلال مدة متقاربة.".to_owned(),
                    format!(
                        "Matched durations ({dur_a_s:.1}s vs {dur_b_s:.1}s): Session B improved or held pacing ({avg_diff:+.1} avg FPS, {stut_b} vs {stut_a} confirmed stutters{rate_b_vs_a_en}).",
                    ),
                    format!(
                        "بمدد متقاربة ({dur_a_s:.1}ث مقابل {dur_b_s:.1}ث): تحسن أو استقر أداء الجلسة ب (فارق {}، وتقطيع {stut_b} مقابل {stut_a}{rate_b_vs_a_ar}).",
                        crate::ui::i18n::isolate_ltr(&format!("{avg_diff:+.1} FPS")),
                    ),
                )
            } else {
                (
                    ComparisonDeltaTone::Neutral,
                    "No hardware regression established: overall metrics are balanced or mixed without strong regression evidence.".to_owned(),
                    "لم يثبت وجود تراجع بالعتاد: النتائج متقاربة أو متداخلة دون دليل قوي على خلل.".to_owned(),
                    format!(
                        "Matched scope ({}): Session B averaged {avg_diff:+.1} FPS vs Session A; confirmed stutters changed by {} ({stut_a} -> {stut_b}{rate_a_vs_b_en}).",
                        resolved_a.map(|s| s.label(Language::English)).unwrap_or("Matched"),
                        (stut_b as isize) - (stut_a as isize),
                    ),
                    format!(
                        "بنطاق متطابق ({}): الجلسة ب سجلت تغيراً بمتوسط {} مقارنة بأ؛ وتغيرت نوبات التقطيع ({}{rate_a_vs_b_ar}).",
                        resolved_a.map(|s| s.label(Language::Arabic)).unwrap_or("متطابق"),
                        crate::ui::i18n::isolate_ltr(&format!("{avg_diff:+.1} FPS")),
                        crate::ui::i18n::isolate_ltr(&format!("{stut_a} -> {stut_b}")),
                    ),
                )
            };

            (
                tone, avg_en, avg_ar, low_en, low_ar, stut_en, stut_ar, dur_en, dur_ar, reg_en,
                reg_ar, conc_en, conc_ar,
            )
        }
        _ => (
            ComparisonDeltaTone::Neutral,
            "FPS capture unavailable in at least one session.".to_owned(),
            "قياسات الإطارات غير متوفرة في إحدى الجلستين على الأقل.".to_owned(),
            "1% Low FPS unavailable without frame capture.".to_owned(),
            "مقياس 1% Low غير متاح دون تسجيل إطارات.".to_owned(),
            "Confirmed stutter counts unavailable.".to_owned(),
            "نوبات التقطيع المؤكدة غير متاحة.".to_owned(),
            format!("Session telemetry duration: {dur_a_s:.1}s vs {dur_b_s:.1}s."),
            format!("مدة قياسات الجلستين: {dur_a_s:.1}ث مقابل {dur_b_s:.1}ث."),
            "Cannot evaluate FPS regression: hardware-only comparison only.".to_owned(),
            "لا يمكن تقييم تراجع الفريمات: المقارنة تعتمد على قياسات العتاد المتاحة فقط.".to_owned(),
            "Hardware metrics compared; FPS metrics are unavailable in at least one session."
                .to_owned(),
            "تمت مقارنة قياسات العتاد المتاحة؛ مقاييس FPS غير متوفرة في إحدى الجلستين على الأقل."
                .to_owned(),
        ),
    };

    SessionComparisonResult {
        session_a_id: a.summary.session_id.clone(),
        session_b_id: b.summary.session_id.clone(),
        resolved_scope_a: resolved_a,
        resolved_scope_b: resolved_b,
        scopes_compatible,
        fps_metrics_comparable,
        duration_a_s: dur_a_s,
        duration_b_s: dur_b_s,
        durations_differ_markedly,
        overall_tone,
        avg_fps_summary_en,
        avg_fps_summary_ar,
        low_1_summary_en,
        low_1_summary_ar,
        stutter_summary_en,
        stutter_summary_ar,
        duration_limit_summary_en,
        duration_limit_summary_ar,
        regression_verdict_en,
        regression_verdict_ar,
        metrics,
        warnings,
        conclusion_en,
        conclusion_ar,
        causation_disclaimer_en: "Note: Hardware metrics (GPU, CPU, RAM, VRAM) and percentage changes are observational comparisons across runs and are not proof of hardware causation.".to_owned(),
        causation_disclaimer_ar: "ملاحظة: مقاييس العتاد ونسب التغير هي مقارنة رصدية بين الجلستين ولا تُعد دليلاً سببياً قاطعاً على سبب العطل أو البطء.".to_owned(),
    }
}

/// Computes read-only V6.14 evidence-based episode correlation and summary diagnostics for a saved
/// session without mutating the on-disk archive or fabricating unavailable historical sensors.
/// Read-only spike correlation view for saved archives, re-correlating spikes if the saved
/// spike list was empty or truncated while `active_sum.spikes` has entries and `telemetry_frames`
/// are available, attaching any saved PDH disk latency observations without mutating `.pcdxs`.
pub fn compute_v614_spikes_view_read_only(
    record: &SavedGameSessionRecord,
    active_sum: &FrameStatsSummary,
    disk_samples: &[DiskLatencySample],
) -> Vec<CorrelatedFrameSpike> {
    if active_sum.spikes.is_empty() {
        return Vec::new();
    }
    let scope_matches_saved = !record.correlated_spikes.is_empty()
        && record.correlated_spikes.len() == active_sum.spikes.len();
    let mut spikes = if scope_matches_saved {
        record.correlated_spikes.clone()
    } else {
        correlate_spikes_with_telemetry(
            &active_sum.spikes,
            &record.telemetry_frames,
            record.capture_anchor_unix_ms,
            &record.session.identity,
        )
    };
    if !disk_samples.is_empty() {
        let mut dummy_eps = Vec::new();
        attach_disk_latency_to_correlated(&mut dummy_eps, &mut spikes, disk_samples);
    }
    for sp in spikes.iter_mut() {
        if let Some(non_gp_ep) = active_sum.stutter_episodes.iter().find(|ep| {
            !ep.classification.is_confirmed_gameplay_stutter()
                && sp.spike.time_s >= ep.start_time_s - 0.1
                && sp.spike.time_s <= ep.end_time_s + 0.1
        }) {
            sp.spike.focus_state = non_gp_ep.focus_state;
            sp.cause_candidate = StutterCauseCandidate::InsufficientEvidence;
        } else if matches!(
            sp.spike.focus_state,
            GameFocusState::Background | GameFocusState::TransitionCooldown
        ) {
            sp.cause_candidate = StutterCauseCandidate::InsufficientEvidence;
        } else {
            sp.cause_candidate = classify_spike_cause_candidate(sp.status, sp.metrics.as_ref());
        }
    }
    spikes
}

pub fn compute_v614_stutter_view_read_only(
    record: &SavedGameSessionRecord,
    scope: AnalysisScope,
    active_sum: &FrameStatsSummary,
) -> (
    Vec<CorrelatedStutterEpisode>,
    SessionStutterDiagnosisSummary,
) {
    let hw = GameTelemetryAggregates::from_telemetry_frames(&record.telemetry_frames);
    let legacy_telemetry = !record.telemetry_frames.is_empty()
        && record
            .telemetry_frames
            .iter()
            .all(|f| f.cpu_per_core_pct.is_empty());

    let episodes = if scope == record.summary.primary_scope
        && !record.correlated_episodes.is_empty()
    {
        let already_v614 = record
            .correlated_episodes
            .iter()
            .all(|ep| ep.evidence.is_some());
        if already_v614 {
            record.correlated_episodes.clone()
        } else if !record.telemetry_frames.is_empty() && record.capture_anchor_unix_ms.is_some() {
            correlate_episodes_with_telemetry_and_events(
                &active_sum.stutter_episodes,
                &record.telemetry_frames,
                &record.diagnosis.evidence_events,
                record.capture_anchor_unix_ms,
                &record.session.identity,
                true,
            )
        } else {
            upgrade_legacy_correlated_episodes_read_only(
                &record.correlated_episodes,
                &record.diagnosis.evidence_events,
            )
        }
    } else if !record.telemetry_frames.is_empty() && record.capture_anchor_unix_ms.is_some() {
        correlate_episodes_with_telemetry_and_events(
            &active_sum.stutter_episodes,
            &record.telemetry_frames,
            &record.diagnosis.evidence_events,
            record.capture_anchor_unix_ms,
            &record.session.identity,
            legacy_telemetry,
        )
    } else {
        correlate_episodes_with_telemetry_and_events(
            &active_sum.stutter_episodes,
            &[],
            &record.diagnosis.evidence_events,
            record.capture_anchor_unix_ms,
            &record.session.identity,
            true,
        )
    };

    let is_historical_limited = legacy_telemetry
        || episodes.iter().any(|ep| {
            ep.evidence
                .as_ref()
                .is_some_and(|e| e.is_historical_limited)
        })
        || record.telemetry_frames.is_empty();

    let summary =
        build_session_stutter_diagnosis_summary(active_sum, &episodes, &hw, is_historical_limited)
            .with_session_frames_culprits(
                &episodes,
                &record.telemetry_frames,
                &record.session.identity,
            );

    (episodes, summary)
}
