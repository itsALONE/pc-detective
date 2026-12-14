use crate::collectors::{
    spawn_collector_worker, CollectorChannels, CollectorCommand, GpuTelemetry,
    ProcessLeakAssessment, ProcessTelemetry, SelfResourceMetrics, TelemetryFrame,
    TrackedGameIdentity,
};
use crate::diagnostics::deep_scan::DeepScanReport;
use crate::diagnostics::game_perf::{
    build_startup_self_check_report, correlate_episodes_with_telemetry_and_events,
    correlate_spikes_with_telemetry, diagnose_game_session_with_meta,
    discover_presentmon_candidates, summarize_frames_with_thresholds, AnalysisScope, FocusTimeline,
    FrameCaptureStatus, FrameSample, FrameSpikeThresholds, GameFocusState, GameSession,
    GameplaySegmentWindow, LiveCaptureState, SelfCheckState, StartupSelfCheckInput,
    StartupSelfCheckReport, DEFAULT_GAMEPLAY_TRANSITION_COOLDOWN_S,
};
use crate::diagnostics::{analyze_system_state, DiagnosticFinding};
use crate::reports::{
    export_csv_telemetry, export_game_performance_report_scoped, export_html_report_localized,
    export_json_report_with_game,
};
use crate::settings::{AppSettings, Language, PerformanceMode, UiViewMode};
use crate::storage::blackbox::RecoveredSample;
use crate::storage::game_sessions::{
    default_game_sessions_dir, AsyncCheckpointWriteOutcome, CleanupTrigger, GameSessionStore,
    RetentionPolicy, SavedGameSessionRecord, SavedSessionDetailLevel, SavedSessionStatus,
    SessionTriggerKind,
};
use crate::storage::{TelemetryDbHealth, TelemetryStore};
use crate::ui::charts::{
    compute_non_negative_y_upper, compute_synchronized_time_bounds, detect_time_gaps,
    extract_segments, filter_frames_by_window, format_local_datetime, format_local_short_datetime,
    format_local_timestamp,
};
use crate::ui::i18n::tr_logical;
use crate::ui::locale_catalog::{
    event_kind_label, event_summary_localized, evidence_status_badge, leak_assessment_text,
    sensor_status_text, TextKey,
};
use crate::ui::rtl;
use crate::ui::screens_essential_apps::{
    render_essential_apps_screen, render_essential_apps_sidebar,
};
use crate::ui::screens_game::{
    render_game_detective_screen_with_store, EpisodeFilterMode, EpisodeSortField,
    GameDetectiveState, GameSubPage,
};
use crate::ui::screens_optimizer::{
    render_optimizer_apply_bar, render_optimizer_screen_with_context,
    render_optimizer_sidebar_for_view, render_recovery_screen_with_mode, OptimizerCategoryGroup,
    OptimizerHostContext, OptimizerSubView, OptimizerUiState, SimpleCategoryFilter,
};
use crate::ui::theme::{
    card_frame, responsive_cols, section_spacer, sidebar_width_mode, subcard_frame, ButtonVariant,
    Palette, SeverityTone,
};
use crate::ui::{AppArea, ScreenTab, SidebarGroup};
use crate::windows::classify::{group_bursts, EventKind};
use crate::windows::disk_latency::DiskLatencySample;
use crate::windows::hwinfo_shm::{
    launch_installed_hwinfo_with_consent, HwinfoProviderState, HwinfoStatusSnapshot,
};
use crate::windows::native_cpu_sensor::{NativeCpuSensorState, NativeCpuSensorStatusSnapshot};
use crate::windows::network::{
    run_opt_in_ping_test, sanitize_ping_target_ipv4, NetworkTelemetrySample, PingTestResult,
    MAX_NETWORK_HISTORY_SAMPLES, MAX_PING_HISTORY_ENTRIES,
};
use crate::windows::{
    HardwareInventory, SensorAvailability, SourcedMetric, SystemMemoryDetails,
    WindowsEventQueryMetadata, WindowsSystemEvent,
};
use crossbeam_channel::{Receiver, Sender};
use egui::{Align, Color32, Layout, RichText, ScrollArea, Stroke, Ui};
use egui_plot::{Line, Plot, PlotPoints, Polygon, VLine};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

const MAX_IN_MEMORY_FRAMES: usize = 900; // Bounded ring buffer (30 mins at 2s interval)

struct AsyncCheckpointJob {
    root_dir: PathBuf,
    record: SavedGameSessionRecord,
    disk_latency: Vec<DiskLatencySample>,
    other_bytes: u64,
    other_count: usize,
    policy: RetentionPolicy,
}

#[derive(Default)]
struct CheckpointSlot {
    pending: Option<AsyncCheckpointJob>,
    in_flight: bool,
    shutdown: bool,
}

struct AsyncCheckpointWriter {
    state: Arc<(Mutex<CheckpointSlot>, Condvar)>,
    done_rx: Receiver<AsyncCheckpointWriteOutcome>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl AsyncCheckpointWriter {
    fn new() -> Self {
        let state = Arc::new((Mutex::new(CheckpointSlot::default()), Condvar::new()));
        let state_bg = Arc::clone(&state);
        let (done_tx, done_rx) = crossbeam_channel::bounded::<AsyncCheckpointWriteOutcome>(16);
        let worker = std::thread::Builder::new()
            .name("pcdx_sess_ckpt".to_owned())
            .spawn(move || {
                let (lock, cvar) = &*state_bg;
                loop {
                    let job = {
                        let mut slot = match lock.lock() {
                            Ok(g) => g,
                            Err(poisoned) => poisoned.into_inner(),
                        };
                        while slot.pending.is_none() && !slot.shutdown {
                            slot = match cvar.wait(slot) {
                                Ok(g) => g,
                                Err(poisoned) => poisoned.into_inner(),
                            };
                        }
                        if slot.shutdown && slot.pending.is_none() {
                            return;
                        }
                        let taken = slot.pending.take();
                        if taken.is_some() {
                            slot.in_flight = true;
                        }
                        taken
                    };

                    if let Some(job) = job {
                        let outcome = GameSessionStore::encode_and_write_checkpoint_off_thread(
                            &job.root_dir,
                            job.record,
                            job.disk_latency,
                            job.other_bytes,
                            job.other_count,
                            job.policy,
                        );
                        let _ = done_tx.try_send(outcome);
                        let mut slot = match lock.lock() {
                            Ok(g) => g,
                            Err(poisoned) => poisoned.into_inner(),
                        };
                        slot.in_flight = false;
                        cvar.notify_all();
                        if slot.shutdown && slot.pending.is_none() {
                            return;
                        }
                    }
                }
            })
            .ok();
        Self {
            state,
            done_rx,
            worker,
        }
    }

    fn submit(&self, job: AsyncCheckpointJob) {
        let (lock, cvar) = &*self.state;
        let mut slot = match lock.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        slot.pending = Some(job);
        cvar.notify_all();
    }

    fn poll_completed(&self) -> Vec<AsyncCheckpointWriteOutcome> {
        let mut out = Vec::new();
        while let Ok(item) = self.done_rx.try_recv() {
            out.push(item);
        }
        out
    }

    fn cancel_pending_and_wait_in_flight(&self) -> Vec<AsyncCheckpointWriteOutcome> {
        let (lock, cvar) = &*self.state;
        {
            let mut slot = match lock.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            slot.pending = None;
            while slot.in_flight {
                slot = match cvar.wait(slot) {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
            }
        }
        self.poll_completed()
    }
}

impl Drop for AsyncCheckpointWriter {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.state;
        if let Ok(mut slot) = lock.lock() {
            slot.pending = None;
            slot.shutdown = true;
            cvar.notify_all();
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RamSortCol {
    Pid,
    Name,
    WorkingSet,
    PrivateCommit,
    GrowthRate,
    R2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcSortCol {
    Pid,
    Name,
    Cpu,
    WorkingSet,
    PrivateBytes,
    DiskRead,
    DiskWrite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventSeverityFilter {
    All,
    CriticalError,
    Warning,
    Information,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveChartTimeRange {
    OneMinute,
    FiveMinutes,
    FifteenMinutes,
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistTimeRange {
    FifteenMinutes,
    OneHour,
    SixHours,
    TwentyFourHours,
    All,
}

/// Captures rendered widget bounds inside `top_header_bar` for automated LTR/RTL layout tests.
#[derive(Debug, Clone, Copy)]
pub struct TopBarGeometrySnapshot {
    pub panel_rect: egui::Rect,
    pub nav_detective_rect: egui::Rect,
    pub nav_optimizer_rect: egui::Rect,
    pub nav_essential_apps_rect: egui::Rect,
    pub nav_settings_rect: egui::Rect,
    pub lang_switch_rect: egui::Rect,
    pub update_pill_rect: Option<egui::Rect>,
}

impl Default for TopBarGeometrySnapshot {
    fn default() -> Self {
        Self {
            panel_rect: egui::Rect::NOTHING,
            nav_detective_rect: egui::Rect::NOTHING,
            nav_optimizer_rect: egui::Rect::NOTHING,
            nav_essential_apps_rect: egui::Rect::NOTHING,
            nav_settings_rect: egui::Rect::NOTHING,
            lang_switch_rect: egui::Rect::NOTHING,
            update_pill_rect: None,
        }
    }
}

/// Paints a crisp vector-drawn Gear icon button for Settings (avoids missing Unicode font glyphs
/// across Windows DPI scales and matches the obsidian-violet workstation palette).
fn paint_settings_gear_button(
    ui: &mut Ui,
    lang: Language,
    selected: bool,
    tooltip_logical: &str,
) -> egui::Response {
    let size = egui::vec2(32.0, 26.0);
    let (rect, response) = ui.allocate_exact_size(size, egui::Sense::click());
    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        let (fill, stroke, icon_col) = if selected {
            (
                Palette::BG_SELECTED,
                Stroke::new(1.3, Palette::ACCENT_PURPLE_SOFT),
                Color32::WHITE,
            )
        } else if response.hovered() {
            (
                Palette::BG_HOVER,
                Stroke::new(1.2, Palette::BORDER_STRONG),
                Palette::TEXT_LUMINOUS,
            )
        } else {
            (
                Palette::BG_ELEVATED,
                Stroke::new(1.0, Color32::from_rgb(56, 54, 80)),
                Palette::TEXT_SECONDARY,
            )
        };
        painter.rect(rect, egui::Rounding::same(7.0), fill, stroke);

        let center = rect.center();
        let outer_r = 6.2_f32;
        let tooth_r = 8.4_f32;
        let inner_r = 2.8_f32;
        // 8 crisp gear teeth
        for i in 0..8 {
            let angle = (i as f32) * std::f32::consts::FRAC_PI_4;
            let (sin_a, cos_a) = angle.sin_cos();
            let p1 = center + egui::vec2(cos_a * (outer_r - 0.8), sin_a * (outer_r - 0.8));
            let p2 = center + egui::vec2(cos_a * tooth_r, sin_a * tooth_r);
            painter.line_segment([p1, p2], Stroke::new(2.1, icon_col));
        }
        // Outer gear body ring & hollow inner hub
        painter.circle_stroke(center, outer_r - 1.1, Stroke::new(2.0, icon_col));
        painter.circle_filled(center, inner_r, fill);
        painter.circle_stroke(center, inner_r, Stroke::new(1.1, icon_col));
    }
    response.on_hover_text(rtl::tooltip_job(ui, lang, tooltip_logical))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsFocusTarget {
    CpuTempSensor,
}

/// Returns `true` when the one-time First-Time Welcome & Quick Setup Guide modal should be shown.
///
/// Behavior:
/// - Automatically shown ONCE on first launch (`!welcome_guide_completed`, unless suppressed by
///   headless tests or demo/screenshot preview flags).
/// - Always shown immediately whenever the user explicitly re-opens it from `Settings`
///   (`reopened_manually == true`).
pub fn should_show_first_run_welcome_guide(
    welcome_guide_completed: bool,
    reopened_manually: bool,
    suppressed_by_mode: bool,
) -> bool {
    reopened_manually || (!welcome_guide_completed && !suppressed_by_mode)
}

/// Snapshot of the user's current Setup Readiness Checklist rendered inside `Settings`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetupReadinessSummary {
    pub fps_permission_active: bool,
    pub fps_restart_required: bool,
    pub recovery_ready: bool,
    pub auto_monitoring_enabled: bool,
    pub paused_by_safe_mode: bool,
}

/// Localizes standard Windows Event Log channel names for Arabic RTL display while preserving
/// exact channel names in English or for unknown custom channels.
pub fn localized_event_channel(channel: &str, lang: Language) -> &str {
    if lang != Language::Arabic {
        return channel;
    }
    if channel.eq_ignore_ascii_case("System") {
        "النظام"
    } else if channel.eq_ignore_ascii_case("Application") {
        "التطبيقات"
    } else if channel.eq_ignore_ascii_case("Security") {
        "الأمان"
    } else {
        channel
    }
}

/// Evaluates the 3 core readiness statuses displayed in the Settings Setup Readiness Checklist:
/// 1. FPS permission status (`Active` / `Restart Required` / `Needs Setup`)
/// 2. Protected Recovery status (`Ready` / `Needs Setup`)
/// 3. Automatic background monitoring status (`Enabled` / `Paused`)
pub fn evaluate_setup_readiness(
    etw_state: crate::windows::EtwMonitoringPermissionState,
    recovery_ready: bool,
    settings: &AppSettings,
) -> SetupReadinessSummary {
    let safe_mode = settings.effective_safe_mode();
    SetupReadinessSummary {
        fps_permission_active: etw_state == crate::windows::EtwMonitoringPermissionState::Ready,
        fps_restart_required: etw_state
            == crate::windows::EtwMonitoringPermissionState::PendingSignOut,
        recovery_ready,
        auto_monitoring_enabled: settings.allows_smart_auto_capture(),
        paused_by_safe_mode: safe_mode,
    }
}

/// Returns `true` when the one-time First-Run Smart Restart modal should be shown.
///
/// Behavior:
/// - Shown ONLY while `Performance Log Users` membership is pending a Windows restart/sign-in
///   (`EtwMonitoringPermissionState::PendingSignOut`).
/// - Suppressed for the rest of the current session once the user clicks "Later (Run Temporarily Now)".
/// - Automatically returns `false` forever after Windows has been restarted/signed in (`Ready`).
pub fn should_show_first_run_restart_modal(
    etw_state: crate::windows::EtwMonitoringPermissionState,
    dismissed_for_session: bool,
    suppressed_by_mode: bool,
) -> bool {
    etw_state == crate::windows::EtwMonitoringPermissionState::PendingSignOut
        && !dismissed_for_session
        && !suppressed_by_mode
}

/// Returns `true` ONLY on `Games & FPS` (`AppArea::Detective` + `ScreenTab::GamePerformanceDetective`),
/// preventing the `First-Time Permission Setup` banner from repeating across unrelated screens
/// (`Running Apps`, `System Resources`, `Tweaks`, `Settings`, etc.).
pub fn should_show_first_launch_banner_on_screen(area: AppArea, tab: ScreenTab) -> bool {
    area == AppArea::Detective && tab == ScreenTab::GamePerformanceDetective
}

#[cfg(windows)]
fn trigger_windows_restart_safe(lang: Language) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let status = std::process::Command::new("shutdown.exe")
        .args(["/r", "/t", "5"])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|e| {
            if lang == Language::Arabic {
                format!("تعذّر بدء إعادة تشغيل ويندوز: {e}")
            } else {
                format!("Failed to start Windows restart: {e}")
            }
        })?;
    if status.success() {
        Ok(())
    } else {
        Err(if lang == Language::Arabic {
            format!(
                "رفض ويندوز طلب إعادة التشغيل (رمز الخروج: {})",
                status.code().unwrap_or(-1)
            )
        } else {
            format!(
                "Windows declined the restart request (exit code: {})",
                status.code().unwrap_or(-1)
            )
        })
    }
}

#[cfg(not(windows))]
fn trigger_windows_restart_safe(lang: Language) -> Result<(), String> {
    Err(tr_logical(
        lang,
        "Windows restart is only supported on Windows.",
        "إعادة تشغيل ويندوز مدعومة على نظام ويندوز فقط.",
    )
    .to_owned())
}

/// Structured bilingual global status banner so switching English <-> Arabic immediately
/// updates displayed text and tone never relies on fragile error-keyword string scanning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusBanner {
    pub tone: SeverityTone,
    pub en: String,
    pub ar: String,
    pub is_default: bool,
}

const TRAY_HIDDEN_BANNER_EN: &str =
    "Monitoring continues quietly in the system tray; click the tray icon to restore";
const TRAY_HIDDEN_BANNER_AR: &str =
    "تستمر المراقبة بهدوء في شريط النظام؛ انقر على أيقونة التطبيق للاستعادة";

impl StatusBanner {
    pub fn default_ready() -> Self {
        Self {
            tone: SeverityTone::Ok,
            en: TextKey::ReadyBanner.en().to_owned(),
            ar: TextKey::ReadyBanner.ar().to_owned(),
            is_default: true,
        }
    }

    pub fn default_safe_mode() -> Self {
        Self {
            tone: SeverityTone::Info,
            en: TextKey::SafeModeBanner.en().to_owned(),
            ar: TextKey::SafeModeBanner.ar().to_owned(),
            is_default: true,
        }
    }

    pub fn custom(tone: SeverityTone, en: impl Into<String>, ar: impl Into<String>) -> Self {
        Self {
            tone,
            en: en.into(),
            ar: ar.into(),
            is_default: false,
        }
    }

    pub fn tray_hidden_notice() -> Self {
        Self::custom(
            SeverityTone::Info,
            TRAY_HIDDEN_BANNER_EN,
            TRAY_HIDDEN_BANNER_AR,
        )
    }

    pub fn is_tray_hidden_notice(&self) -> bool {
        !self.is_default && self.en == TRAY_HIDDEN_BANNER_EN
    }

    pub fn text(&self, lang: Language) -> &str {
        match lang {
            Language::English => &self.en,
            Language::Arabic => &self.ar,
        }
    }
}

fn parse_update_notice_banner_from_args() -> Option<StatusBanner> {
    let notice = std::env::args().find_map(|arg| {
        arg.strip_prefix("--update-notice=")
            .map(|v| v.trim().to_ascii_lowercase())
    })?;
    match notice.as_str() {
        "cancelled" => Some(StatusBanner::custom(
            SeverityTone::Warn,
            "Update cancelled at Windows UAC prompt; your previous PC Detective installation is unchanged.",
            "تم إلغاء التحديث عند نافذة موافقة ويندوز (UAC)؛ بقي تثبيت PC Detective السابق دون أي تغيير.",
        )),
        "hash_mismatch" => Some(StatusBanner::custom(
            SeverityTone::Critical,
            "Update aborted before launch because installer SHA-256 verification failed.",
            "تم إحباط التحديث قبل التشغيل لأن التحقق من بصمة SHA-256 للمثبّت فشل.",
        )),
        _ => Some(StatusBanner::custom(
            SeverityTone::Critical,
            "The update installer exited without completing; your previous PC Detective installation was relaunched safely.",
            "أغلق مثبّت التحديث دون اكتمال؛ أُعيد تشغيل تثبيت PC Detective السابق بأمان.",
        )),
    }
}

pub struct PcDetectiveApp {
    settings: AppSettings,
    last_saved_settings: AppSettings,
    active_area: AppArea,
    active_tab: ScreenTab,
    optimizer_ui: OptimizerUiState,
    channels: CollectorChannels,
    store: Arc<TelemetryStore>,
    startup_duration: Duration,
    history: VecDeque<TelemetryFrame>,
    events: Vec<WindowsSystemEvent>,
    inventory: Option<HardwareInventory>,
    findings: Vec<DiagnosticFinding>,
    process_search: String,
    status_banner: StatusBanner,
    ai_prompt: String,
    api_key_editor: String,
    ai_response: String,
    ai_result: Option<Receiver<Result<String, String>>>,
    ai_cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
    deep_scan_report: Option<DeepScanReport>,
    recovered_blackbox: Vec<RecoveredSample>,
    tray: Option<crate::windows::startup_tray::SystemTray>,
    main_window_hwnd: Option<isize>,
    hidden_in_tray: bool,
    initial_tray_hide_frames: u8,
    tray_hide_grace_until: Option<std::time::Instant>,
    force_exit: bool,
    pending_autostart_confirm: Option<bool>,

    // V4.0 State
    selected_incident_id: Option<String>,
    selected_event_record_id: Option<u64>,

    // Live Chart State
    live_range: LiveChartTimeRange,
    live_auto_scroll: bool,
    live_show_cpu: bool,
    live_show_ram: bool,
    live_show_gpu: bool,
    live_show_disk: bool,

    // Historical Chart State
    hist_range: HistTimeRange,
    hist_show_cpu: bool,
    hist_show_gpu: bool,
    hist_show_ram: bool,
    hist_show_commit: bool,
    hist_show_storage: bool,

    // Filtering & Sorting
    event_severity_filter: EventSeverityFilter,
    event_channel_filter: String,
    event_search: String,
    event_group_bursts: bool,

    ram_sort_col: RamSortCol,
    ram_sort_desc: bool,
    proc_sort_col: ProcSortCol,
    proc_sort_desc: bool,

    // V6.0 / V6.1 State
    game_detective: GameDetectiveState,
    ephemeral_lang_override: bool,
    headless_test_mode: bool,
    crash_search: String,
    event_sort_desc: bool,
    event_page: usize,
    gpu_show_util: bool,
    gpu_show_temp: bool,
    gpu_show_vram: bool,
    event_query_meta: Option<WindowsEventQueryMetadata>,
    screenshot_requested: bool,
    live_samples_received: usize,
    // V6.10 Persistent Game Session History & Storage Management
    session_store: GameSessionStore,
    settings_confirm_delete_all_unpinned: bool,
    settings_cleanup_feedback: Option<(String, bool)>,
    settings_recovery_warning: Option<(String, String)>,
    last_periodic_retention_ms: i64,
    disk_latency_history: VecDeque<crate::windows::disk_latency::DiskLatencySample>,
    // V6.15.7 Passive read-only network telemetry & strictly opt-in manual Ping state
    network_history: VecDeque<NetworkTelemetrySample>,
    ping_history: VecDeque<PingTestResult>,
    ping_result_rx: Option<Receiver<Result<PingTestResult, String>>>,
    ping_cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
    ping_error: Option<String>,
    // Native Rust Intel DTS sensor status (signed PawnIO IntelMSR when installed; zero HWiNFO dependency)
    native_cpu_status: NativeCpuSensorStatusSnapshot,
    // V6.15.8 Permanent read-only HWiNFO64 Shared Memory CPU Package temperature status
    hwinfo_status: HwinfoStatusSnapshot,
    hwinfo_launch_feedback: Option<(String, bool)>,
    cached_self_check: Option<(
        std::time::Instant,
        bool,
        bool,
        bool,
        LiveCaptureState,
        StartupSelfCheckReport,
    )>,
    cached_timeline_frames: Option<(
        std::time::Instant,
        HistTimeRange,
        usize,
        TelemetryDbHealth,
        Vec<TelemetryFrame>,
    )>,
    async_checkpoint_writer: AsyncCheckpointWriter,
    etw_permission_state: crate::windows::EtwMonitoringPermissionState,
    first_run_restart_modal_dismissed: bool,
    first_run_restart_confirm_armed: bool,
    first_run_restart_feedback: Option<(String, bool)>,
    welcome_guide_reopen_requested: bool,
    welcome_guide_restart_confirm_armed: bool,
    welcome_guide_restart_feedback: Option<(String, bool)>,
    settings_scroll_target: Option<SettingsFocusTarget>,
    settings_highlight_target: Option<SettingsFocusTarget>,
    settings_highlight_until: Option<std::time::Instant>,
    auto_run_health_check_once: bool,
    update_checker: crate::diagnostics::update_checker::UpdateCheckerController,
    essential_apps: crate::windows::winget_apps::EssentialAppsState,
    top_bar_geometry: TopBarGeometrySnapshot,
}

fn parse_cli_or_env_tab() -> Option<ScreenTab> {
    let args: Vec<String> = std::env::args().collect();
    let val = args
        .windows(2)
        .find(|w| w[0] == "--tab")
        .map(|w| w[1].clone())
        .or_else(|| std::env::var("PCDX_INITIAL_TAB").ok());
    let num = val?.trim().parse::<usize>().ok()?;
    ScreenTab::all().get(num.saturating_sub(1)).copied()
}

fn parse_cli_or_env_lang() -> Option<Language> {
    let args: Vec<String> = std::env::args().collect();
    let val = args
        .windows(2)
        .find(|w| w[0] == "--lang")
        .map(|w| w[1].clone())
        .or_else(|| std::env::var("PCDX_INITIAL_LANG").ok())?;
    match val.trim().to_ascii_lowercase().as_str() {
        "ar" | "arabic" => Some(Language::Arabic),
        "en" | "english" => Some(Language::English),
        _ => None,
    }
}

fn parse_cli_or_env_view_mode() -> Option<UiViewMode> {
    let args: Vec<String> = std::env::args().collect();
    let val = args
        .windows(2)
        .find(|w| w[0] == "--view-mode")
        .map(|w| w[1].clone())
        .or_else(|| std::env::var("PCDX_VIEW_MODE").ok())?;
    match val.trim().to_ascii_lowercase().as_str() {
        "simple" | "beginner" | "basic" => Some(UiViewMode::Simple),
        "advanced" | "expert" | "forensic" => Some(UiViewMode::Advanced),
        _ => None,
    }
}

fn parse_cli_or_env_game_subpage() -> Option<GameSubPage> {
    let args: Vec<String> = std::env::args().collect();
    let val = args
        .windows(2)
        .find(|w| w[0] == "--game-subpage")
        .map(|w| w[1].clone())
        .or_else(|| std::env::var("PCDX_GAME_SUBPAGE").ok())?;
    GameSubPage::from_arg(&val)
}

fn parse_cli_or_env_area() -> Option<AppArea> {
    let args: Vec<String> = std::env::args().collect();
    let val = args
        .windows(2)
        .find(|w| w[0] == "--area")
        .map(|w| w[1].clone())
        .or_else(|| std::env::var("PCDX_INITIAL_AREA").ok())?;
    AppArea::from_arg(&val)
}

fn parse_cli_or_env_optimizer_view() -> Option<OptimizerSubView> {
    let args: Vec<String> = std::env::args().collect();
    let val = args
        .windows(2)
        .find(|w| w[0] == "--optimizer-view")
        .map(|w| w[1].clone())
        .or_else(|| std::env::var("PCDX_OPTIMIZER_VIEW").ok())?;
    OptimizerSubView::from_arg(&val)
}

fn parse_cli_or_env_sidebar_compact() -> Option<bool> {
    if std::env::args().any(|a| a == "--compact-sidebar") {
        return Some(true);
    }
    let val = std::env::var("PCDX_SIDEBAR_COMPACT").ok()?;
    match val.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "compact" => Some(true),
        "0" | "false" | "no" | "expanded" => Some(false),
        _ => None,
    }
}

fn parse_cli_or_env_hist_range() -> Option<HistTimeRange> {
    let args: Vec<String> = std::env::args().collect();
    let val = args
        .windows(2)
        .find(|w| w[0] == "--hist-range")
        .map(|w| w[1].clone())
        .or_else(|| std::env::var("PCDX_HIST_RANGE").ok())?;
    match val.trim().to_ascii_lowercase().as_str() {
        "15m" | "15min" | "15" => Some(HistTimeRange::FifteenMinutes),
        "1h" | "1hour" | "60m" => Some(HistTimeRange::OneHour),
        "6h" | "6hours" => Some(HistTimeRange::SixHours),
        "24h" | "24hours" => Some(HistTimeRange::TwentyFourHours),
        "all" => Some(HistTimeRange::All),
        _ => None,
    }
}

/// Pure policy predicate deciding whether a viewport close request (`X` / `Alt+F4` /
/// `WM_CLOSE` / `SC_CLOSE`) should be intercepted to hide quietly in the system tray
/// instead of exiting the process.
pub fn should_intercept_close_to_tray(
    close_requested: bool,
    allows_background_tray: bool,
    has_tray: bool,
    force_exit: bool,
) -> bool {
    close_requested && allows_background_tray && has_tray && !force_exit
}

impl PcDetectiveApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        store: Arc<TelemetryStore>,
        startup_duration: Duration,
    ) -> Self {
        Self::new_with_options(cc, store, startup_duration, false)
    }

    pub fn new_with_options(
        _cc: &eframe::CreationContext<'_>,
        store: Arc<TelemetryStore>,
        startup_duration: Duration,
        cli_safe_mode: bool,
    ) -> Self {
        let settings_report = AppSettings::load_from_disk_with_report();
        let settings_recovery_warning = match (
            settings_report.warning_en.clone(),
            settings_report.warning_ar.clone(),
        ) {
            (Some(en), Some(ar)) => Some((en, ar)),
            (Some(en), None) => Some((en.clone(), en)),
            _ => None,
        };
        let mut settings = settings_report.settings;
        settings.runtime_safe_mode_override = cli_safe_mode;
        settings.sync_smart_auto_live_capture();
        settings.start_with_windows =
            crate::windows::startup_tray::is_start_with_windows_registered();
        let last_saved_settings = settings.clone();
        let lang_override = parse_cli_or_env_lang();
        if let Some(l) = lang_override {
            settings.language = l;
        }
        let view_override = parse_cli_or_env_view_mode();
        if let Some(v) = view_override {
            settings.view_mode = v;
        }
        if let Some(compact) = parse_cli_or_env_sidebar_compact() {
            settings.sidebar_compact = compact;
        }
        let subpage_override = parse_cli_or_env_game_subpage();
        let persisted = store.load_recent_frames(180);
        let mut history = VecDeque::with_capacity(MAX_IN_MEMORY_FRAMES);
        for f in persisted {
            history.push_back(f);
        }

        let recovered_blackbox = crate::storage::blackbox::BlackBox::open(
            &crate::settings::app_data_directory().join("blackbox_flight.ring"),
        )
        .map(|b| b.recover_unclean(600))
        .unwrap_or_default();
        if !recovered_blackbox.is_empty() {
            let _ = store.append_recovered_blackbox(&recovered_blackbox);
        }
        let channels = spawn_collector_worker(settings.clone(), store.clone());
        let tray = if settings.effective_safe_mode() {
            None
        } else {
            match crate::windows::startup_tray::create_tray() {
                Ok(t) => {
                    let msg = if t.is_shell_icon_registered() {
                        "System tray controller initialized (Shell_NotifyIconW icon registered)."
                    } else {
                        "System tray controller initialized (awaiting Explorer Shell_TrayWnd to register shell icon)."
                    };
                    tracing::info!("{msg}");
                    crate::windows::write_startup_diagnostic_log(
                        &crate::settings::app_data_directory(),
                        "INFO",
                        msg,
                    );
                    Some(t)
                }
                Err(err) => {
                    tracing::warn!("System tray initialization failed: {err}");
                    crate::windows::write_startup_diagnostic_log(
                        &crate::settings::app_data_directory(),
                        "WARN",
                        &format!("System tray initialization failed: {err}"),
                    );
                    None
                }
            }
        };
        let main_window_hwnd = crate::windows::find_own_main_window_hwnd();
        if let (Some(t), Some(hwnd)) = (&tray, main_window_hwnd) {
            t.set_main_hwnd(hwnd);
        }
        let hidden_in_tray = tray.is_some()
            && !settings.effective_safe_mode()
            && crate::settings::parse_start_minimized_from_args(std::env::args())
            && std::env::var("PCDX_SCREENSHOT_BMP").is_err();
        let initial_tray_hide_frames: u8 = if hidden_in_tray { 2 } else { 0 };
        let tray_hide_grace_until = if hidden_in_tray {
            Some(std::time::Instant::now() + Duration::from_millis(800))
        } else {
            None
        };
        if let Some(t) = &tray {
            t.set_hidden_pump_active(hidden_in_tray);
        }
        let status_banner = parse_update_notice_banner_from_args().unwrap_or_else(|| {
            if settings.effective_safe_mode() {
                StatusBanner::default_safe_mode()
            } else {
                StatusBanner::default_ready()
            }
        });

        let now_init_ms = chrono::Utc::now().timestamp_millis();
        let init_policy = RetentionPolicy::from_settings(&settings);
        let sessions_dir = default_game_sessions_dir();
        let mut optimizer_ui = OptimizerUiState::new();
        let baselines = &optimizer_ui.benchmark.library.baseline_session_ids;
        let session_store = GameSessionStore::open_with_baselines(
            &sessions_dir,
            init_policy,
            now_init_ms,
            baselines,
        )
        .unwrap_or_else(|_| {
            let fallback_dir = std::env::temp_dir().join("pc_detective_x_game_sessions_fallback");
            GameSessionStore::open_with_baselines(
                &fallback_dir,
                init_policy,
                now_init_ms,
                baselines,
            )
            .unwrap_or_else(|err| {
                tracing::warn!(
                    error = %err,
                    "Game session fallback directory unavailable; continuing in read-only memory mode"
                );
                GameSessionStore::open_degraded_in_memory(
                    &fallback_dir,
                    baselines,
                    &err.to_string(),
                )
            })
        });

        optimizer_ui.seed_verified_ready_from_settings(
            settings.last_verified_recovery_ready_utc.as_deref(),
        );
        let etw_permission_state = match std::env::var("PCDX_DEMO_ETW_STATE")
            .ok()
            .as_deref()
            .map(str::trim)
        {
            Some("pending_signout") => crate::windows::EtwMonitoringPermissionState::PendingSignOut,
            Some("not_configured") => crate::windows::EtwMonitoringPermissionState::NotConfigured,
            Some("ready") => crate::windows::EtwMonitoringPermissionState::Ready,
            _ => crate::windows::inspect_etw_monitoring_permission(),
        };
        if let Some(ov) = parse_cli_or_env_optimizer_view() {
            optimizer_ui.sub_view = ov;
        }
        if let Ok(sel_spec) = std::env::var("PCDX_OPTIMIZER_PREVIEW_SELECT") {
            for pair in sel_spec.split(',') {
                if let Some((id, val)) = pair.trim().split_once('=') {
                    let on = matches!(
                        val.trim().to_ascii_lowercase().as_str(),
                        "on" | "true" | "1"
                    );
                    if optimizer_ui.catalog.contains_key(id.trim()) {
                        optimizer_ui.selections.insert(id.trim().to_string(), on);
                    }
                }
            }
        }
        if let Ok(exp_spec) = std::env::var("PCDX_OPTIMIZER_EXPAND_TWEAK") {
            optimizer_ui.expand_tweak_details_from_csv(&exp_spec);
        }
        if let Ok(group_raw) = std::env::var("PCDX_OPTIMIZER_GROUP") {
            if let Some(group) = OptimizerCategoryGroup::from_arg(&group_raw) {
                optimizer_ui.group_filter = group;
            }
        }
        if let Ok(cat_raw) = std::env::var("PCDX_OPTIMIZER_SIMPLE_CAT") {
            if let Some(cat) = SimpleCategoryFilter::from_arg(&cat_raw) {
                optimizer_ui.group_filter = OptimizerCategoryGroup::All;
                optimizer_ui.simple_category_filter = cat;
            }
        }
        if std::env::var("PCDX_OPTIMIZER_CONFIRM_APPLY")
            .ok()
            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes"))
        {
            optimizer_ui.set_confirm_apply_for_preview(true);
        }
        if std::env::var("PCDX_OPTIMIZER_RECOVERY_OPEN")
            .ok()
            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes"))
        {
            optimizer_ui.open_recovery_drawer();
        }
        if let Ok(modal_id) = std::env::var("PCDX_OPTIMIZER_HIGH_RISK_MODAL") {
            let trimmed = modal_id.trim();
            if !trimmed.is_empty() {
                optimizer_ui.open_high_risk_modal_for_preview(trimmed);
            }
        }
        if let Ok(search_q) = std::env::var("PCDX_OPTIMIZER_SEARCH") {
            let trimmed = search_q.trim();
            if !trimmed.is_empty() {
                optimizer_ui.search_query = trimmed.to_owned();
            }
        }
        if std::env::var("PCDX_DEMO_AUTO_IDLE")
            .ok()
            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes"))
        {
            optimizer_ui.sub_view = OptimizerSubView::Benchmark;
            optimizer_ui.benchmark.active_tab =
                crate::ui::screens_optimizer_benchmark::BenchmarkViewTab::SystemResources;
            optimizer_ui.benchmark.library.auto_idle_before = Some(
                crate::diagnostics::v7_benchmark::SystemResourceSnapshot {
                    captured_at_utc: "2026-12-06T12:15:00Z".into(),
                    boot_utc: Some("2026-12-06T10:00:00Z".into()),
                    power_scheme: Some("Balanced".into()),
                    workload: "Best observed state with running apps: Brave (640 MB), Discord (380 MB)".into(),
                    auto_captured: true,
                    clean_desktop: false,
                    open_user_apps: vec![
                        crate::diagnostics::v7_benchmark::DetectedOpenApp {
                            name: "Brave".into(),
                            exe_path: r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe".into(),
                            working_set_mb: 640,
                        },
                        crate::diagnostics::v7_benchmark::DetectedOpenApp {
                            name: "Discord.exe".into(),
                            exe_path: r"C:\Users\Demo\AppData\Local\Discord\Discord.exe".into(),
                            working_set_mb: 380,
                        },
                    ],
                    process_count: 194,
                    thread_count: 2810,
                    handle_count: 94200,
                    running_services: Some(92),
                    ram_used_mb: Some(7420),
                    ram_total_mb: Some(32768),
                    cpu_pct: Some(3.8),
                    disk_io_mbps: Some(0.24),
                    sample_count: 18,
                    sample_span_ms: 32_000,
                    ..Default::default()
                },
            );
            optimizer_ui.benchmark.library.auto_idle_after_reboot =
                Some(crate::diagnostics::v7_benchmark::SystemResourceSnapshot {
                    captured_at_utc: "2026-12-06T14:40:00Z".into(),
                    boot_utc: Some("2026-12-06T14:25:00Z".into()),
                    power_scheme: Some("High Performance".into()),
                    workload: "Clean Desktop (no major user apps open)".into(),
                    auto_captured: true,
                    clean_desktop: true,
                    open_user_apps: Vec::new(),
                    process_count: 162,
                    thread_count: 2340,
                    handle_count: 79850,
                    running_services: Some(76),
                    ram_used_mb: Some(5810),
                    ram_total_mb: Some(32768),
                    cpu_pct: Some(1.6),
                    disk_io_mbps: Some(0.05),
                    sample_count: 20,
                    sample_span_ms: 34_000,
                    ..Default::default()
                });
        }
        if std::env::var("PCDX_PREVIEW_RECOVERY_READY")
            .ok()
            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes"))
        {
            optimizer_ui.seed_verified_ready_from_settings(Some("2026-12-06T00:00:00Z"));
        }
        if std::env::var("PCDX_PREVIEW_RECOVERY_UNLOCKED")
            .ok()
            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes"))
        {
            optimizer_ui.set_preview_recovery_state(true, true);
        } else if std::env::var("PCDX_PREVIEW_RECOVERY_LOCKED")
            .ok()
            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes"))
        {
            optimizer_ui.set_preview_recovery_state(true, false);
        }
        let auto_run_health_check_once = std::env::var("PCDX_OPTIMIZER_HEALTH_RUN")
            .ok()
            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes"));
        let settings_section_arg = {
            let args: Vec<String> = std::env::args().collect();
            args.windows(2)
                .find(|w| w[0] == "--settings-section")
                .map(|w| w[1].clone())
                .or_else(|| std::env::var("PCDX_SETTINGS_SECTION").ok())
        };
        let (settings_scroll_target, settings_highlight_target, settings_highlight_until) =
            match settings_section_arg
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .as_deref()
            {
                Some("cpu-temp" | "cpu_temp" | "temp" | "thermal") => (
                    Some(SettingsFocusTarget::CpuTempSensor),
                    Some(SettingsFocusTarget::CpuTempSensor),
                    Some(std::time::Instant::now() + Duration::from_secs(30)),
                ),
                _ => (None, None, None),
            };

        let requested_tab_num: Option<usize> = {
            let args: Vec<String> = std::env::args().collect();
            args.windows(2)
                .find(|w| w[0] == "--tab")
                .map(|w| w[1].clone())
                .or_else(|| std::env::var("PCDX_INITIAL_TAB").ok())
                .and_then(|v| v.trim().parse::<usize>().ok())
        };
        let requested_area = parse_cli_or_env_area().unwrap_or_else(|| {
            if requested_tab_num == Some(16) {
                AppArea::EssentialApps
            } else {
                AppArea::Detective
            }
        });
        let initial_area = if requested_area == AppArea::Recovery {
            optimizer_ui.open_recovery_drawer();
            AppArea::Optimizer
        } else {
            requested_area
        };

        let mut app = Self {
            last_saved_settings,
            settings,
            active_area: initial_area,
            active_tab: parse_cli_or_env_tab().unwrap_or(ScreenTab::CommandCenter),
            optimizer_ui,
            channels,
            store,
            startup_duration,
            history,
            events: Vec::new(),
            inventory: None,
            findings: Vec::new(),
            process_search: String::new(),
            status_banner,
            ai_prompt: String::new(),
            api_key_editor: String::new(),
            ai_response: String::new(),
            ai_result: None,
            ai_cancel: None,
            deep_scan_report: None,
            recovered_blackbox,
            tray,
            main_window_hwnd,
            hidden_in_tray,
            initial_tray_hide_frames,
            tray_hide_grace_until,
            force_exit: false,
            pending_autostart_confirm: None,

            selected_incident_id: None,
            selected_event_record_id: None,

            live_range: LiveChartTimeRange::FiveMinutes,
            live_auto_scroll: true,
            live_show_cpu: true,
            live_show_ram: true,
            live_show_gpu: true,
            live_show_disk: false,

            hist_range: parse_cli_or_env_hist_range().unwrap_or(HistTimeRange::OneHour),
            hist_show_cpu: true,
            hist_show_gpu: true,
            hist_show_ram: true,
            hist_show_commit: true,
            hist_show_storage: true,

            event_severity_filter: EventSeverityFilter::All,
            event_channel_filter: "All".into(),
            event_search: String::new(),
            event_group_bursts: false,

            ram_sort_col: RamSortCol::WorkingSet,
            ram_sort_desc: true,
            proc_sort_col: ProcSortCol::WorkingSet,
            proc_sort_desc: true,

            game_detective: GameDetectiveState::default(),
            ephemeral_lang_override: lang_override.is_some() || view_override.is_some(),
            headless_test_mode: false,
            crash_search: String::new(),
            event_sort_desc: true,
            event_page: 0,
            gpu_show_util: true,
            gpu_show_temp: true,
            gpu_show_vram: true,
            event_query_meta: None,
            screenshot_requested: false,
            live_samples_received: 0,
            session_store,
            settings_confirm_delete_all_unpinned: false,
            settings_cleanup_feedback: None,
            settings_recovery_warning,
            last_periodic_retention_ms: now_init_ms,
            disk_latency_history: VecDeque::with_capacity(900),
            network_history: VecDeque::with_capacity(MAX_NETWORK_HISTORY_SAMPLES),
            ping_history: VecDeque::with_capacity(MAX_PING_HISTORY_ENTRIES),
            ping_result_rx: None,
            ping_cancel: None,
            ping_error: None,
            native_cpu_status: NativeCpuSensorStatusSnapshot::default(),
            hwinfo_status: HwinfoStatusSnapshot::default(),
            hwinfo_launch_feedback: None,
            cached_self_check: None,
            cached_timeline_frames: None,
            async_checkpoint_writer: AsyncCheckpointWriter::new(),
            etw_permission_state,
            first_run_restart_modal_dismissed: false,
            first_run_restart_confirm_armed: false,
            first_run_restart_feedback: None,
            welcome_guide_reopen_requested: false,
            welcome_guide_restart_confirm_armed: false,
            welcome_guide_restart_feedback: None,
            settings_scroll_target,
            settings_highlight_target,
            settings_highlight_until,
            auto_run_health_check_once,
            update_checker: crate::diagnostics::update_checker::UpdateCheckerController::new(),
            essential_apps: crate::windows::winget_apps::EssentialAppsState::default(),
            top_bar_geometry: TopBarGeometrySnapshot::default(),
        };
        let suppress_update_net = std::env::var("PCDX_SCREENSHOT_BMP").is_ok()
            || std::env::var("PCDX_DEMO_MODE").is_ok()
            || std::env::var("PCDX_DEMO_TAB15").is_ok()
            || std::env::var("PCDX_DEMO_AUTO_IDLE").is_ok();
        app.update_checker.maybe_start_auto_check(
            &app.settings.github_updates_repo,
            app.settings.auto_check_updates,
            app.settings.effective_safe_mode(),
            app.headless_test_mode,
            suppress_update_net,
        );
        app.game_detective.etw_permission_state = etw_permission_state;
        if std::env::var("PCDX_DEMO_CRASHES")
            .ok()
            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes"))
            && app.findings.is_empty()
        {
            app.seed_demo_crash_findings_for_preview();
        }
        app.apply_tab15_demo_mode_if_requested();
        app.apply_v610_demo_session_history_if_requested();
        if std::env::var("PCDX_DEMO_SMART_AUTO").ok().as_deref() == Some("1") {
            app.settings.smart_auto_capture_enabled = true;
            app.settings.smart_auto_save_lightweight_normal = true;
            let now_demo_ms = chrono::Utc::now().timestamp_millis();
            if let Some(ref sess) = app.game_detective.active_session {
                let id = sess.identity.clone();
                app.game_detective.smart_auto.active_run_is_auto = true;
                app.game_detective.smart_auto.anomaly_detected_current = true;
                app.game_detective.smart_auto.detected_game =
                    crate::diagnostics::game_perf::detect_supported_game_candidate(
                        &[crate::collectors::ProcessTelemetry {
                            pid: id.pid,
                            name: id.name.clone(),
                            start_time_secs: id.start_time_secs,
                            exe_path: id.exe_path.clone(),
                            cpu_pct: 42.0,
                            working_set_mb: 6400,
                            private_bytes_mb: SourcedMetric::available(6400, "Win32"),
                            disk_read_kbps: 200,
                            disk_write_kbps: 20,
                            growth_rate_mb_per_min: 0.0,
                            r_squared: 0.0,
                            sample_count: 5,
                            observation_duration_mins: 0.5,
                            leak_assessment: ProcessLeakAssessment::Stable,
                        }],
                        std::process::id(),
                        Some(id.pid),
                    );
                app.game_detective.smart_auto.mark_run_finalized(
                    &id,
                    "demo_smart_auto_saved",
                    now_demo_ms,
                    true,
                    true,
                );
            } else {
                app.game_detective.smart_auto.last_saved_notice =
                    Some(crate::diagnostics::game_perf::SmartSavedNotice {
                        session_id: "demo_smart_auto_saved".to_owned(),
                        game_name: "Cyberpunk2077.exe".to_owned(),
                        saved_at_unix_ms: now_demo_ms,
                        is_full_diagnostic: false,
                        had_anomaly_or_crash: false,
                    });
            }
        }
        if let Some(sub) = subpage_override {
            app.game_detective.active_subpage = sub;
        }
        app
    }

    /// Populates synthetic deterministic V6.4 Tab 15 telemetry + PresentMon samples ONLY when
    /// explicitly launched with `PCDX_DEMO_TAB15=en` or `ar` for UI/layout screenshot verification.
    fn apply_tab15_demo_mode_if_requested(&mut self) {
        let Ok(mode) = std::env::var("PCDX_DEMO_TAB15") else {
            return;
        };
        let lang = match mode.trim().to_ascii_lowercase().as_str() {
            "ar" | "arabic" => Language::Arabic,
            "en" | "english" => Language::English,
            _ => return,
        };
        if let Ok(ep_str) = std::env::var("PCDX_DEMO_EPISODES") {
            if let Ok(ep_count) = ep_str.trim().parse::<usize>() {
                self.apply_tab15_synthetic_episodes_for_test(lang, ep_count);
            } else {
                self.apply_tab15_demo_mode(lang);
            }
        } else {
            self.apply_tab15_demo_mode(lang);
        }
        if let Some(sub) = parse_cli_or_env_game_subpage() {
            self.game_detective.active_subpage = sub;
        }
        if std::env::var("PCDX_DEMO_EXPAND").ok().as_deref() == Some("1") {
            self.game_detective.stutter_table_expanded = true;
        }
        if std::env::var("PCDX_DEMO_SHOW_ALL").ok().as_deref() == Some("1") {
            self.game_detective.stutter_show_all = true;
        }
        if let Ok(sort_v) = std::env::var("PCDX_DEMO_SORT") {
            self.game_detective.episode_sort = match sort_v.trim().to_ascii_lowercase().as_str() {
                "newest" => EpisodeSortField::NewestFirst,
                "worst" | "worst_ms" => EpisodeSortField::WorstFrameTime,
                "drop" | "largest_drop" => EpisodeSortField::LargestFpsDrop,
                "severity" => EpisodeSortField::Severity,
                _ => EpisodeSortField::OldestFirst,
            };
        }
        if let Ok(filter_v) = std::env::var("PCDX_DEMO_FILTER") {
            self.game_detective.episode_filter = match filter_v.trim().to_ascii_lowercase().as_str()
            {
                "severe" => EpisodeFilterMode::Severe,
                "high" => EpisodeFilterMode::High,
                "focused" => EpisodeFilterMode::ConfirmedFocused,
                "transition" | "bg" => EpisodeFilterMode::TransitionOrBackground,
                _ => EpisodeFilterMode::All,
            };
        }
        if let Ok(sel_str) = std::env::var("PCDX_DEMO_SELECT_IDX") {
            if let Ok(sel_idx) = sel_str.trim().parse::<usize>() {
                self.game_detective.selected_episode_idx = Some(sel_idx);
                self.game_detective.selected_episode_id = None;
            }
        }
    }

    pub fn apply_tab15_demo_mode(&mut self, lang: Language) {
        self.settings.language = lang;
        self.settings.presentmon_live_capture_enabled = true;
        self.active_tab = ScreenTab::GamePerformanceDetective;
        self.ephemeral_lang_override = true;
        self.live_samples_received = self.live_samples_received.max(1);

        let base_ms = chrono::Utc::now().timestamp_millis() - 32_000;
        let identity = TrackedGameIdentity {
            pid: 18420,
            name: "cod.exe".to_owned(),
            start_time_secs: 1_760_000_123,
            exe_path: r"C:\Program Files (x86)\Call of Duty\cod.exe".to_owned(),
        };
        self.history.clear();
        for sec in 0..=30i64 {
            let ts = base_ms + sec * 1000;
            let in_stutter = (14..=16).contains(&sec);
            let cpu = if in_stutter { 82.0 } else { 54.0 };
            let gpu_u = if in_stutter { 97 } else { 88 };
            let ram_in_use = if in_stutter { 27_900 } else { 22_400 };
            let chrome_ws = if in_stutter { 3420 } else { 1450 };
            let disk_r = if in_stutter { 185.0 } else { 12.0 };
            self.history.push_back(TelemetryFrame {
                timestamp_unix_ms: ts,
                uptime_secs: 3600 + sec as u64,
                cpu_total_pct: cpu,
                cpu_per_core_pct: vec![cpu; 8],
                cpu_frequency_mhz: 4850,
                cpu_temp_c: SourcedMetric::unavailable(
                    SensorAvailability::KernelDriverRequired,
                    "Demo read-only",
                ),
                gpu: GpuTelemetry {
                    model_name: "NVIDIA GeForce RTX 4070 Ti".to_owned(),
                    utilization_pct: SourcedMetric::available(gpu_u, "NVML"),
                    temperature_c: SourcedMetric::available(
                        if in_stutter { 74 } else { 69 },
                        "NVML",
                    ),
                    vram_used_mb: SourcedMetric::available(6840, "DXGI"),
                    dxgi_process_vram_mb: SourcedMetric::available(5920, "DXGI"),
                    vram_total_mb: SourcedMetric::available(12288, "DXGI"),
                    power_draw_w: SourcedMetric::available(235.0, "NVML"),
                    core_clock_mhz: SourcedMetric::available(
                        if in_stutter { 2145 } else { 2640 },
                        "NVML",
                    ),
                },
                memory: SystemMemoryDetails {
                    total_physical_mb: 32768,
                    available_physical_mb: 32768_u64.saturating_sub(ram_in_use),
                    in_use_physical_mb: ram_in_use,
                    commit_total_mb: SourcedMetric::available(29500, "GlobalMemoryStatusEx"),
                    commit_limit_mb: SourcedMetric::available(40960, "GlobalMemoryStatusEx"),
                    standby_cached_mb: SourcedMetric::available(3100, "Win32"),
                    page_faults_per_sec: SourcedMetric::unavailable(
                        SensorAvailability::UnsupportedByHardware,
                        "N/A",
                    ),
                },
                disk_total_read_mbps: disk_r,
                disk_total_write_mbps: 4.5,
                top_processes: vec![
                    ProcessTelemetry {
                        pid: identity.pid,
                        name: identity.name.clone(),
                        start_time_secs: identity.start_time_secs,
                        exe_path: identity.exe_path.clone(),
                        cpu_pct: if in_stutter { 46.0 } else { 32.0 },
                        working_set_mb: 9850,
                        private_bytes_mb: SourcedMetric::available(11200, "Win32"),
                        disk_read_kbps: if in_stutter { 90_000 } else { 1_200 },
                        disk_write_kbps: 120,
                        growth_rate_mb_per_min: 0.4,
                        r_squared: 0.12,
                        sample_count: 30,
                        observation_duration_mins: 0.5,
                        leak_assessment: ProcessLeakAssessment::Stable,
                    },
                    ProcessTelemetry {
                        pid: 9120,
                        name: "chrome.exe".to_owned(),
                        start_time_secs: 1_760_000_005,
                        exe_path: r"C:\Program Files\Google\Chrome\Application\chrome.exe"
                            .to_owned(),
                        cpu_pct: 6.5,
                        working_set_mb: chrome_ws,
                        private_bytes_mb: SourcedMetric::available(chrome_ws + 200, "Win32"),
                        disk_read_kbps: 800,
                        disk_write_kbps: 150,
                        growth_rate_mb_per_min: 1.5,
                        r_squared: 0.3,
                        sample_count: 30,
                        observation_duration_mins: 0.5,
                        leak_assessment: ProcessLeakAssessment::Stable,
                    },
                ],
                storage_health: Vec::new(),
                self_overhead: SelfResourceMetrics {
                    app_cpu_pct: 0.2,
                    app_working_set_mb: 72.0,
                    app_private_mb: 58.0,
                    db_size_kb: 256,
                    db_writes_total: 30,
                    collection_duration_us: 650,
                    blackbox_records_total: 30,
                    blackbox_session_records: 30,
                    blackbox_session_start_ms: base_ms,
                    blackbox_last_sample_ms: ts,
                },
            });
        }

        let mut samples = Vec::new();
        let mut t = 0.0_f64;
        // 3s background/lobby @ ~30 FPS (33.33 ms)
        while t < 3.0 {
            samples.push(FrameSample {
                time_s: t,
                frame_time_ms: 33.33,
                fps: 30.0,
                display_latency_ms: Some(26.0),
                gpu_active_ms: Some(12.0),
                dropped: Some(false),
                application: identity.name.clone(),
                process_id: Some(identity.pid),
                present_mode: Some("Hardware: Independent Flip".to_owned()),
                swap_chain_address: Some("0x7FF9A100".to_owned()),
                displayed_time_ms: Some(33.33),
                focus_state: GameFocusState::Background,
            });
            t += 0.03333;
        }
        // Alt-tab transition burst inside [3.0 .. 4.5s] (excluded from Focused Gameplay!)
        for k in 0..10 {
            let ft = if k < 3 { 85.0 } else { 11.0 };
            samples.push(FrameSample {
                time_s: t,
                frame_time_ms: ft,
                fps: 1000.0 / ft,
                display_latency_ms: Some(ft),
                gpu_active_ms: Some(5.0),
                dropped: Some(k == 0),
                application: identity.name.clone(),
                process_id: Some(identity.pid),
                present_mode: Some("Hardware: Independent Flip".to_owned()),
                swap_chain_address: Some("0x7FF9A100".to_owned()),
                displayed_time_ms: Some(ft),
                focus_state: GameFocusState::TransitionCooldown,
            });
            t += ft / 1000.0;
        }
        // Gameplay [4.5s .. 26.0s] @ ~155 FPS (6.45 ms) with one clustered episode at ~14.2s
        let mut ep_done = false;
        while t < 26.0 {
            if !ep_done && t >= 14.2 {
                ep_done = true;
                for ft in [48.5, 56.2, 41.0, 29.5] {
                    samples.push(FrameSample {
                        time_s: t,
                        frame_time_ms: ft,
                        fps: 1000.0 / ft,
                        display_latency_ms: Some(ft + 4.0),
                        gpu_active_ms: Some(18.0),
                        dropped: Some(false),
                        application: identity.name.clone(),
                        process_id: Some(identity.pid),
                        present_mode: Some("Hardware: Independent Flip".to_owned()),
                        swap_chain_address: Some("0x7FF9A100".to_owned()),
                        displayed_time_ms: Some(ft),
                        focus_state: GameFocusState::Foreground,
                    });
                    t += ft / 1000.0;
                }
            }
            let ft = 6.45;
            samples.push(FrameSample {
                time_s: t,
                frame_time_ms: ft,
                fps: 1000.0 / ft,
                display_latency_ms: Some(8.2),
                gpu_active_ms: Some(4.9),
                dropped: Some(false),
                application: identity.name.clone(),
                process_id: Some(identity.pid),
                present_mode: Some("Hardware: Independent Flip".to_owned()),
                swap_chain_address: Some("0x7FF9A100".to_owned()),
                displayed_time_ms: Some(6.45),
                focus_state: GameFocusState::Foreground,
            });
            t += ft / 1000.0;
        }

        let thresholds = FrameSpikeThresholds::from(&self.settings);
        let full_summary = summarize_frames_with_thresholds(&samples, true, thresholds);
        let mut focus_tl = FocusTimeline::new_for_identity(
            identity.clone(),
            self.settings.sanitized_focus_transition_cooldown_s(),
        );
        focus_tl.set_capture_anchor_unix_ms(base_ms);
        focus_tl.record_relative_transition(0.0, GameFocusState::Background, Some(0));
        focus_tl.record_relative_transition(3.0, GameFocusState::Foreground, Some(identity.pid));
        focus_tl.annotate_samples(&mut samples);

        self.game_detective.selected_candidate = Some(identity.clone());
        self.game_detective.active_session = Some(GameSession::start(identity, base_ms));
        self.game_detective.live_capture_started_unix_ms = Some(base_ms);
        self.game_detective.live_has_dropped_column = true;
        self.game_detective.demo_foreground_focused = Some(true);
        self.game_detective.focus_timeline = focus_tl;
        self.game_detective.analysis_scope = AnalysisScope::FocusedGameplay;
        self.game_detective.gameplay_segment = Some(GameplaySegmentWindow {
            start_time_s: 3.0,
            end_time_s: Some(26.0),
            transition_cooldown_s: DEFAULT_GAMEPLAY_TRANSITION_COOLDOWN_S,
            active: true,
        });
        self.game_detective.frame_capture = FrameCaptureStatus::Available {
            source_name: "PresentMon 2.6.0 — Demo Stream (cod.exe)".to_owned(),
            samples,
            summary: Box::new(full_summary),
            has_dropped_column: true,
        };
        self.game_detective.last_applied_thresholds = Some(thresholds);
        self.game_detective
            .recompute_gameplay_summary(thresholds, None);
        self.game_detective.selected_episode_idx = Some(0);
        self.game_detective.selected_episode_id = None;
        self.game_detective.sync_provider_state(&self.settings);
        self.game_detective.live_capture_state = LiveCaptureState::Ready;
    }

    /// Populates realistic persisted demo sessions ONLY when `PCDX_DEMO_SESSION_HISTORY=1`
    /// is explicitly set (used for visual screenshot verification under an isolated `PCDX_DATA_DIR`).
    fn apply_v610_demo_session_history_if_requested(&mut self) {
        if std::env::var("PCDX_DEMO_SESSION_HISTORY")
            .ok()
            .is_none_or(|v| v != "1")
        {
            return;
        }
        let open_archive = std::env::var("PCDX_OPEN_DEMO_ARCHIVE")
            .ok()
            .is_some_and(|v| v == "1");
        let keep_demo_tab15 = std::env::var("PCDX_DEMO_TAB15")
            .ok()
            .is_some_and(|v| v == "1");
        let saved_lang = self.settings.language;
        let saved_view = self.settings.view_mode;
        let now_ms = chrono::Utc::now().timestamp_millis();
        let policy = RetentionPolicy::from_settings(&self.settings);

        let build_demo = |app: &mut Self,
                          game_exe: &str,
                          pid: u32,
                          start_offset_ms: i64,
                          ep_count: usize,
                          fps_bias: f64,
                          pinned: bool,
                          status: SavedSessionStatus|
         -> Option<SavedGameSessionRecord> {
            app.apply_tab15_synthetic_episodes_for_test(saved_lang, ep_count);
            if let Some(ref mut sess) = app.game_detective.active_session {
                sess.identity.name = game_exe.to_owned();
                sess.identity.pid = pid;
                sess.session_start_unix_ms = now_ms - start_offset_ms;
                sess.ended_at_unix_ms = Some((now_ms - start_offset_ms) + 210_000);
                sess.is_active = false;
            }
            if let FrameCaptureStatus::Available {
                ref mut source_name,
                ref mut samples,
                ref mut summary,
                ..
            } = app.game_detective.frame_capture
            {
                *source_name = format!("PresentMon 2.6.0 — {game_exe}");
                if (fps_bias - 1.0).abs() > 1e-3 {
                    for s in samples.iter_mut() {
                        s.frame_time_ms = (s.frame_time_ms / fps_bias).clamp(2.5, 450.0);
                    }
                    let thresholds = FrameSpikeThresholds::from(&app.settings);
                    **summary = summarize_frames_with_thresholds(samples, true, thresholds);
                    app.game_detective
                        .recompute_gameplay_summary(thresholds, None);
                }
            }
            app.game_detective.active_persist_session_id = None;
            let hist_vec: Vec<TelemetryFrame> = app.history.iter().cloned().collect();
            let mut rec = app.game_detective.build_persist_record(
                status,
                (now_ms - start_offset_ms) + 210_000,
                &hist_vec,
                &[],
                None,
                pinned,
                pinned.then_some(now_ms - start_offset_ms + 220_000),
            )?;
            if status == SavedSessionStatus::Interrupted {
                rec.summary.capture_limitations.push(
                    "Application exited unexpectedly while recording; recovered on startup."
                        .to_owned(),
                );
            }
            Some(rec)
        };

        let rec_latest = build_demo(
            self,
            "cod.exe",
            14820,
            2 * 3_600_000,
            18,
            1.14,
            true,
            SavedSessionStatus::Completed,
        );
        let rec_baseline = build_demo(
            self,
            "cod.exe",
            9844,
            9 * 3_600_000,
            7,
            0.94,
            false,
            SavedSessionStatus::Completed,
        );
        let rec_interrupted = build_demo(
            self,
            "eldenring.exe",
            11410,
            22 * 3_600_000,
            4,
            0.78,
            false,
            SavedSessionStatus::Interrupted,
        );

        let compare_v613_ref = std::env::var("PCDX_DEMO_COMPARE_MISMATCH")
            .ok()
            .is_some_and(|v| v == "1");
        let mut recs: Vec<SavedGameSessionRecord> = [rec_latest, rec_baseline, rec_interrupted]
            .into_iter()
            .flatten()
            .collect();
        if compare_v613_ref && recs.len() >= 2 {
            // Shape Session B (recs[0]) vs Session A (recs[1]) into the exact V6.13 reference comparison scenario:
            // Session A: Avg 191.3, 1% Low 63.2, 0 stutters, 59.5s, GPU 46°C
            // Session B: Avg 200.6, 1% Low 45.1, 9 stutters, 221.2s, GPU 47°C
            if let Some(ref mut sb) = recs[0].focused_summary {
                sb.duration_s = 221.2;
                sb.frame_count = 44_372;
                sb.avg_fps = 200.6;
                sb.low_1_pct_fps = Some(45.1);
                sb.tail_1_pct_avg_fps = Some(45.1);
                sb.low_0_1_pct_fps = Some(28.5);
                sb.tail_0_1_pct_avg_fps = Some(28.5);
                sb.p99_frame_time_ms = 1000.0 / 45.1;
                sb.confirmed_focused_stutter_count = 9;
                sb.stutter_episode_count = 9;
                sb.worst_frame_time_ms = 94.5;
            }
            recs[0].summary.avg_fps = Some(200.6);
            recs[0].summary.low_1_pct_fps = Some(45.1);
            recs[0].summary.low_0_1_pct_fps = Some(28.5);
            recs[0].summary.stutter_count = 9;
            recs[0].summary.stutters_per_min = Some(9.0 / (221.2 / 60.0));
            recs[0].summary.duration_ms = 221_200;
            recs[0].summary.telemetry_agg.sample_count = recs[0].telemetry_frames.len().max(12);
            recs[0].summary.telemetry_agg.has_gpu_util = true;
            recs[0].summary.telemetry_agg.has_gpu_temp = true;
            recs[0].summary.telemetry_agg.gpu_util_avg_pct = Some(98.0);
            recs[0].summary.telemetry_agg.gpu_temp_max_c = Some(47);
            for tf in &mut recs[0].telemetry_frames {
                tf.gpu.utilization_pct.value = Some(98);
                tf.gpu.temperature_c.value = Some(47);
            }
            if let Some(ref mut sa) = recs[1].focused_summary {
                sa.duration_s = 59.5;
                sa.frame_count = 11_382;
                sa.avg_fps = 191.3;
                sa.low_1_pct_fps = Some(63.2);
                sa.tail_1_pct_avg_fps = Some(63.2);
                sa.low_0_1_pct_fps = Some(48.0);
                sa.tail_0_1_pct_avg_fps = Some(48.0);
                sa.p99_frame_time_ms = 1000.0 / 63.2;
                sa.confirmed_focused_stutter_count = 0;
                sa.stutter_episode_count = 0;
                sa.worst_frame_time_ms = 21.4;
            }
            recs[1].summary.avg_fps = Some(191.3);
            recs[1].summary.low_1_pct_fps = Some(63.2);
            recs[1].summary.low_0_1_pct_fps = Some(48.0);
            recs[1].summary.stutter_count = 0;
            recs[1].summary.stutters_per_min = Some(0.0);
            recs[1].summary.duration_ms = 59_500;
            recs[1].summary.telemetry_agg.sample_count = recs[1].telemetry_frames.len().max(12);
            recs[1].summary.telemetry_agg.has_gpu_util = true;
            recs[1].summary.telemetry_agg.has_gpu_temp = true;
            recs[1].summary.telemetry_agg.gpu_util_avg_pct = Some(96.0);
            recs[1].summary.telemetry_agg.gpu_temp_max_c = Some(46);
            for tf in &mut recs[1].telemetry_frames {
                tf.gpu.utilization_pct.value = Some(96);
                tf.gpu.temperature_c.value = Some(46);
            }
        }

        let mut persisted_ids = Vec::new();
        for rec in recs {
            let id = rec.summary.session_id.clone();
            let _ = self.session_store.upsert_session(rec, policy, now_ms, None);
            persisted_ids.push(id);
        }

        // Restore clean live state unless PCDX_DEMO_TAB15=1 requested an active demo stream
        self.game_detective = GameDetectiveState::default();
        self.history.clear();
        if keep_demo_tab15 {
            self.apply_tab15_demo_mode_if_requested();
        }
        self.settings.language = saved_lang;
        self.settings.view_mode = saved_view;

        if persisted_ids.len() >= 2 {
            self.game_detective.compare_session_a_id = Some(persisted_ids[1].clone());
            self.game_detective.compare_session_b_id = Some(persisted_ids[0].clone());
            self.game_detective.compare_loaded_a = self
                .session_store
                .load_session(&persisted_ids[1])
                .ok()
                .map(Arc::new);
            self.game_detective.compare_loaded_b = self
                .session_store
                .load_session(&persisted_ids[0])
                .ok()
                .map(Arc::new);
            if let Some(ref rec_a) = self.game_detective.compare_loaded_a {
                self.game_detective
                    .session_async_loader
                    .insert_cached(Arc::clone(rec_a));
            }
            if let Some(ref rec_b) = self.game_detective.compare_loaded_b {
                self.game_detective
                    .session_async_loader
                    .insert_cached(Arc::clone(rec_b));
            }
            self.game_detective.history_selected_id = Some(persisted_ids[0].clone());
        }
        if open_archive {
            if let Some(id) = persisted_ids.first() {
                if let Ok(loaded) = self.session_store.load_session(id) {
                    self.game_detective.open_saved_session_record(loaded);
                }
            }
        }
    }

    /// Populates a deterministic synthetic Tab 15 dataset with `target_episodes` clustered stutter
    /// episodes (`0`, `1`, `7`, `18`, `120+`) and aligned hardware telemetry for UI verification.
    pub fn apply_tab15_synthetic_episodes_for_test(
        &mut self,
        lang: Language,
        target_episodes: usize,
    ) {
        self.settings.language = lang;
        self.settings.presentmon_live_capture_enabled = true;
        self.active_tab = ScreenTab::GamePerformanceDetective;
        self.ephemeral_lang_override = true;
        self.live_samples_received = self.live_samples_received.max(1);

        let stride_s = 2.0_f64;
        let total_dur_s = if target_episodes == 0 {
            24.0
        } else {
            6.0 + (target_episodes as f64) * stride_s + 6.0
        };
        let base_ms = chrono::Utc::now().timestamp_millis() - ((total_dur_s as i64) + 5) * 1000;
        let identity = TrackedGameIdentity {
            pid: 18420,
            name: "cod.exe".to_owned(),
            start_time_secs: 1_760_000_123,
            exe_path: r"C:\Program Files (x86)\Call of Duty\cod.exe".to_owned(),
        };

        let mut samples = Vec::new();
        let push_sample = |samples: &mut Vec<FrameSample>,
                           t_s: f64,
                           ft: f64,
                           focus: GameFocusState,
                           dropped: bool| {
            samples.push(FrameSample {
                time_s: t_s,
                frame_time_ms: ft,
                fps: if ft > 0.0 { 1000.0 / ft } else { 0.0 },
                display_latency_ms: Some(ft + 2.5),
                gpu_active_ms: Some((ft * 0.72).min(45.0)),
                dropped: Some(dropped),
                application: identity.name.clone(),
                process_id: Some(identity.pid),
                present_mode: Some("Hardware: Independent Flip".to_owned()),
                swap_chain_address: Some("0x7FF9A100".to_owned()),
                displayed_time_ms: Some(ft),
                focus_state: focus,
            });
        };

        // Initial warmup baseline frames (~0.0 .. 4.0s at ~155 FPS)
        let mut t = 0.0_f64;
        while t < 4.0 {
            push_sample(&mut samples, t, 6.45, GameFocusState::Foreground, false);
            t += 0.025;
        }

        let mut ep_centers_s = Vec::with_capacity(target_episodes);
        for idx in 0..target_episodes {
            let center_t = 5.0 + (idx as f64) * stride_s;
            ep_centers_s.push(center_t);

            while t + 0.05 < center_t {
                push_sample(&mut samples, t, 6.45, GameFocusState::Foreground, false);
                t += 0.05;
            }
            let pattern: &[f64] = match idx % 5 {
                0 => &[138.0, 94.0, 62.0],
                1 => &[38.0, 58.0, 44.0, 64.0, 40.0],
                2 => &[58.4, 43.2, 31.0],
                3 => &[29.5, 27.8, 26.2],
                _ => &[175.0 + ((idx % 6) as f64) * 10.0, 76.0],
            };
            let mut ep_t = center_t;
            for (k, &ft) in pattern.iter().enumerate() {
                push_sample(
                    &mut samples,
                    ep_t,
                    ft,
                    GameFocusState::Foreground,
                    k == 0 && idx % 3 == 0,
                );
                ep_t += ft / 1000.0;
            }
            t = ep_t + 0.02;
            // Closing baseline frames inside cluster gap so consecutive episodes never merge
            for _ in 0..14 {
                push_sample(&mut samples, t, 6.45, GameFocusState::Foreground, false);
                t += 0.02;
            }
        }
        while t < total_dur_s {
            push_sample(&mut samples, t, 6.45, GameFocusState::Foreground, false);
            t += 0.05;
        }

        // Build bounded aligned telemetry frames matching Before / During / After slices
        self.history.clear();
        let total_secs = total_dur_s.ceil() as i64;
        let step_secs = ((total_secs / 340) + 1).max(1);
        let mut sec = 0_i64;
        while sec <= total_secs {
            let sec_f = sec as f64;
            let hit_idx = ep_centers_s.iter().position(|&c| (sec_f - c).abs() <= 1.25);
            let ts = base_ms + sec * 1000;
            let (cpu, gpu_u, ram_in_use, chrome_ws, disk_r, gpu_clk) = match hit_idx {
                Some(i) => match i % 4 {
                    0 => (58.0, 99, 22_800, 1450, 14.0, 2115),
                    1 => (94.0, 72, 23_100, 1450, 18.0, 2580),
                    2 => (66.0, 76, 29_900, 4800, 32.0, 2520),
                    _ => (71.0, 78, 23_400, 1600, 210.0, 2490),
                },
                None => (46.0, 74, 21_200, 1300, 8.0, 2640),
            };
            self.history.push_back(TelemetryFrame {
                timestamp_unix_ms: ts,
                uptime_secs: 3600 + sec as u64,
                cpu_total_pct: cpu,
                cpu_per_core_pct: vec![cpu; 8],
                cpu_frequency_mhz: 4850,
                cpu_temp_c: SourcedMetric::unavailable(
                    SensorAvailability::KernelDriverRequired,
                    "Demo read-only",
                ),
                gpu: GpuTelemetry {
                    model_name: "NVIDIA GeForce RTX 4070 Ti".to_owned(),
                    utilization_pct: SourcedMetric::available(gpu_u, "NVML"),
                    temperature_c: SourcedMetric::available(
                        if hit_idx.is_some() { 76 } else { 67 },
                        "NVML",
                    ),
                    vram_used_mb: SourcedMetric::available(
                        if hit_idx.is_some_and(|i| i % 4 == 0) {
                            11_400
                        } else {
                            6840
                        },
                        "DXGI",
                    ),
                    dxgi_process_vram_mb: SourcedMetric::available(5920, "DXGI"),
                    vram_total_mb: SourcedMetric::available(12288, "DXGI"),
                    power_draw_w: SourcedMetric::available(
                        if hit_idx.is_some() { 265.0 } else { 215.0 },
                        "NVML",
                    ),
                    core_clock_mhz: SourcedMetric::available(gpu_clk, "NVML"),
                },
                memory: SystemMemoryDetails {
                    total_physical_mb: 32768,
                    available_physical_mb: 32768_u64.saturating_sub(ram_in_use),
                    in_use_physical_mb: ram_in_use,
                    commit_total_mb: SourcedMetric::available(
                        ram_in_use + 1800,
                        "GlobalMemoryStatusEx",
                    ),
                    commit_limit_mb: SourcedMetric::available(40960, "GlobalMemoryStatusEx"),
                    standby_cached_mb: SourcedMetric::available(3100, "Win32"),
                    page_faults_per_sec: SourcedMetric::unavailable(
                        SensorAvailability::UnsupportedByHardware,
                        "N/A",
                    ),
                },
                disk_total_read_mbps: disk_r,
                disk_total_write_mbps: 4.5,
                top_processes: vec![
                    ProcessTelemetry {
                        pid: identity.pid,
                        name: identity.name.clone(),
                        start_time_secs: identity.start_time_secs,
                        exe_path: identity.exe_path.clone(),
                        cpu_pct: if hit_idx.is_some() { 52.0 } else { 31.0 },
                        working_set_mb: 9850,
                        private_bytes_mb: SourcedMetric::available(11200, "Win32"),
                        disk_read_kbps: if hit_idx.is_some() { 95_000 } else { 1_200 },
                        disk_write_kbps: 120,
                        growth_rate_mb_per_min: 0.3,
                        r_squared: 0.1,
                        sample_count: 30,
                        observation_duration_mins: 0.5,
                        leak_assessment: ProcessLeakAssessment::Stable,
                    },
                    ProcessTelemetry {
                        pid: 9120,
                        name: "chrome.exe".to_owned(),
                        start_time_secs: 1_760_000_005,
                        exe_path: r"C:\Program Files\Google\Chrome\Application\chrome.exe"
                            .to_owned(),
                        cpu_pct: 6.5,
                        working_set_mb: chrome_ws,
                        private_bytes_mb: SourcedMetric::available(chrome_ws + 200, "Win32"),
                        disk_read_kbps: 800,
                        disk_write_kbps: 150,
                        growth_rate_mb_per_min: 1.5,
                        r_squared: 0.3,
                        sample_count: 30,
                        observation_duration_mins: 0.5,
                        leak_assessment: ProcessLeakAssessment::Stable,
                    },
                ],
                storage_health: Vec::new(),
                self_overhead: SelfResourceMetrics {
                    app_cpu_pct: 0.2,
                    app_working_set_mb: 72.0,
                    app_private_mb: 58.0,
                    db_size_kb: 256,
                    db_writes_total: 30,
                    collection_duration_us: 650,
                    blackbox_records_total: 30,
                    blackbox_session_records: 30,
                    blackbox_session_start_ms: base_ms,
                    blackbox_last_sample_ms: ts,
                },
            });
            sec += step_secs;
        }

        let thresholds = FrameSpikeThresholds::from(&self.settings);
        let full_summary = summarize_frames_with_thresholds(&samples, true, thresholds);
        let mut focus_tl = FocusTimeline::new_for_identity(
            identity.clone(),
            self.settings.sanitized_focus_transition_cooldown_s(),
        );
        focus_tl.set_capture_anchor_unix_ms(base_ms);
        focus_tl.record_relative_transition(0.0, GameFocusState::Foreground, Some(identity.pid));
        focus_tl.annotate_samples(&mut samples);

        self.game_detective.selected_candidate = Some(identity.clone());
        self.game_detective.active_session = Some(GameSession::start(identity, base_ms));
        self.game_detective.live_capture_started_unix_ms = Some(base_ms);
        self.game_detective.live_has_dropped_column = true;
        self.game_detective.demo_foreground_focused = Some(true);
        self.game_detective.focus_timeline = focus_tl;
        self.game_detective.analysis_scope = AnalysisScope::FocusedGameplay;
        self.game_detective.gameplay_segment = None;
        self.game_detective.frame_capture = FrameCaptureStatus::Available {
            source_name: "PresentMon 2.6.0 — Demo Stream (cod.exe)".to_owned(),
            samples,
            summary: Box::new(full_summary),
            has_dropped_column: true,
        };
        self.game_detective.last_applied_thresholds = Some(thresholds);
        self.game_detective
            .recompute_gameplay_summary(thresholds, None);
        self.game_detective.selected_episode_idx = None;
        self.game_detective.selected_episode_id = None;
        self.game_detective.stutter_table_expanded = false;
        self.game_detective.stutter_show_all = false;
        self.game_detective.episode_filter = EpisodeFilterMode::All;
        self.game_detective.episode_sort = EpisodeSortField::OldestFirst;
        self.game_detective.sync_provider_state(&self.settings);
        self.game_detective.live_capture_state = LiveCaptureState::Ready;
    }

    pub fn new_headless_for_test(
        store: Arc<TelemetryStore>,
        settings: AppSettings,
        frames: Vec<TelemetryFrame>,
        events: Vec<WindowsSystemEvent>,
        inventory: Option<HardwareInventory>,
        active_tab: ScreenTab,
    ) -> Self {
        let (app, _frame_tx, _events_tx) = Self::new_headless_with_channels_for_test(
            store, settings, frames, events, inventory, active_tab,
        );
        app
    }

    #[allow(clippy::type_complexity)]
    pub fn new_headless_with_channels_for_test(
        store: Arc<TelemetryStore>,
        settings: AppSettings,
        frames: Vec<TelemetryFrame>,
        events: Vec<WindowsSystemEvent>,
        inventory: Option<HardwareInventory>,
        active_tab: ScreenTab,
    ) -> (
        Self,
        Sender<TelemetryFrame>,
        Sender<Vec<WindowsSystemEvent>>,
    ) {
        let (frame_tx, frame_rx) = crossbeam_channel::bounded(64);
        let (_disk_lat_tx, disk_latency_rx) = crossbeam_channel::bounded(128);
        let (_network_tx, network_rx) = crossbeam_channel::bounded(32);
        let (_native_cpu_status_tx, native_cpu_status_rx) = crossbeam_channel::bounded(8);
        let (_hwinfo_status_tx, hwinfo_status_rx) = crossbeam_channel::bounded(8);
        let (events_tx, events_rx) = crossbeam_channel::bounded(16);
        let (_event_meta_tx, event_meta_rx) = crossbeam_channel::bounded(1);
        let (_inventory_tx, inventory_rx) = crossbeam_channel::bounded(1);
        let (cmd_tx, _cmd_rx) = crossbeam_channel::bounded(16);
        let (_deep_scan_tx, deep_scan_rx) = crossbeam_channel::bounded(1);
        let channels = CollectorChannels {
            frame_rx,
            disk_latency_rx,
            network_rx,
            native_cpu_status_rx,
            hwinfo_status_rx,
            events_rx,
            event_meta_rx,
            inventory_rx,
            cmd_tx,
            deep_scan_rx,
            worker_handle: None,
        };
        let mut history = VecDeque::with_capacity(MAX_IN_MEMORY_FRAMES);
        let mut game_detective = GameDetectiveState::default();
        for f in frames {
            let _ = game_detective.on_new_frame(&f);
            if history.len() >= MAX_IN_MEMORY_FRAMES {
                history.pop_front();
            }
            history.push_back(f);
        }
        let mut hist_mut = history;
        let slice = hist_mut.make_contiguous();
        let findings = analyze_system_state(slice, &events);
        let status_banner = if settings.effective_safe_mode() {
            StatusBanner::default_safe_mode()
        } else {
            StatusBanner::default_ready()
        };

        let test_sessions_dir = store
            .path()
            .parent()
            .map(|p| p.join("game_sessions_test"))
            .unwrap_or_else(|| {
                std::env::temp_dir().join(format!("pcdx_test_sessions_{}", std::process::id()))
            });
        let now_init_ms = hist_mut
            .back()
            .map(|f| f.timestamp_unix_ms)
            .unwrap_or_else(|| chrono::Utc::now().timestamp_millis());
        let init_policy = RetentionPolicy::from_settings(&settings);
        let session_store = GameSessionStore::open(test_sessions_dir, init_policy, now_init_ms)
            .expect("open isolated headless test session store");

        let test_profiles_dir = store
            .path()
            .parent()
            .map(|p| p.join("optimizer_profiles_test"))
            .unwrap_or_else(|| {
                std::env::temp_dir().join(format!("pcdx_test_profiles_{}", std::process::id()))
            });
        let mut optimizer_ui = OptimizerUiState::new_with_data_dir(test_profiles_dir);
        optimizer_ui.disable_auto_scan_for_test = true;

        let app = Self {
            last_saved_settings: settings.clone(),
            settings,
            active_area: AppArea::Detective,
            active_tab,
            optimizer_ui,
            channels,
            store,
            startup_duration: Duration::from_millis(12),
            history: hist_mut,
            events,
            inventory,
            findings,
            process_search: String::new(),
            status_banner,
            ai_prompt: String::new(),
            api_key_editor: String::new(),
            ai_response: String::new(),
            ai_result: None,
            ai_cancel: None,
            deep_scan_report: None,
            recovered_blackbox: Vec::new(),
            tray: None,
            main_window_hwnd: None,
            hidden_in_tray: false,
            initial_tray_hide_frames: 0,
            tray_hide_grace_until: None,
            force_exit: false,
            pending_autostart_confirm: None,
            selected_incident_id: None,
            selected_event_record_id: None,
            live_range: LiveChartTimeRange::FiveMinutes,
            live_auto_scroll: true,
            live_show_cpu: true,
            live_show_ram: true,
            live_show_gpu: true,
            live_show_disk: false,
            hist_range: HistTimeRange::OneHour,
            hist_show_cpu: true,
            hist_show_gpu: true,
            hist_show_ram: true,
            hist_show_commit: true,
            hist_show_storage: true,
            event_severity_filter: EventSeverityFilter::All,
            event_channel_filter: "All".into(),
            event_search: String::new(),
            event_group_bursts: false,
            ram_sort_col: RamSortCol::WorkingSet,
            ram_sort_desc: true,
            proc_sort_col: ProcSortCol::WorkingSet,
            proc_sort_desc: true,
            game_detective,
            ephemeral_lang_override: true,
            headless_test_mode: true,
            crash_search: String::new(),
            event_sort_desc: true,
            event_page: 0,
            gpu_show_util: true,
            gpu_show_temp: true,
            gpu_show_vram: true,
            event_query_meta: None,
            screenshot_requested: false,
            live_samples_received: 0,
            session_store,
            settings_confirm_delete_all_unpinned: false,
            settings_cleanup_feedback: None,
            settings_recovery_warning: None,
            last_periodic_retention_ms: now_init_ms,
            disk_latency_history: VecDeque::with_capacity(900),
            network_history: VecDeque::with_capacity(MAX_NETWORK_HISTORY_SAMPLES),
            ping_history: VecDeque::with_capacity(MAX_PING_HISTORY_ENTRIES),
            ping_result_rx: None,
            ping_cancel: None,
            ping_error: None,
            native_cpu_status: NativeCpuSensorStatusSnapshot::default(),
            hwinfo_status: HwinfoStatusSnapshot::default(),
            hwinfo_launch_feedback: None,
            cached_self_check: None,
            cached_timeline_frames: None,
            async_checkpoint_writer: AsyncCheckpointWriter::new(),
            etw_permission_state: crate::windows::EtwMonitoringPermissionState::NotConfigured,
            first_run_restart_modal_dismissed: false,
            first_run_restart_confirm_armed: false,
            first_run_restart_feedback: None,
            welcome_guide_reopen_requested: false,
            welcome_guide_restart_confirm_armed: false,
            welcome_guide_restart_feedback: None,
            settings_scroll_target: None,
            settings_highlight_target: None,
            settings_highlight_until: None,
            auto_run_health_check_once: false,
            update_checker: crate::diagnostics::update_checker::UpdateCheckerController::new(),
            essential_apps: crate::windows::winget_apps::EssentialAppsState {
                disable_auto_scan_for_test: true,
                ..Default::default()
            },
            top_bar_geometry: TopBarGeometrySnapshot::default(),
        };
        (app, frame_tx, events_tx)
    }

    fn active_gaming_gate_names(&self) -> Vec<String> {
        let mut hits: Vec<String> = Vec::new();
        if let Some(sess) = &self.game_detective.active_session {
            if sess.is_active && !sess.identity.name.trim().is_empty() {
                let name = sess.identity.name.clone();
                if !hits.iter().any(|h| h.eq_ignore_ascii_case(&name)) {
                    hits.push(name);
                }
            }
        }
        if let Some(det) = &self.game_detective.smart_auto.detected_game {
            if !det.identity.name.trim().is_empty() {
                let name = det.identity.name.clone();
                if !hits.iter().any(|h| h.eq_ignore_ascii_case(&name)) {
                    hits.push(name);
                }
            }
        }
        if let Some(frame) = self.history.back() {
            for proc_item in &frame.top_processes {
                let low = proc_item.name.to_ascii_lowercase();
                let is_gate_proc = low.contains("easyanticheat")
                    || low.contains("battleye")
                    || low == "vgc.exe"
                    || low.starts_with("valorant")
                    || low == "league of legends.exe"
                    || low == "cod.exe"
                    || low == "blackops3.exe"
                    || low == "discovery.exe"
                    || low == "overwatch.exe"
                    || low == "cs2.exe"
                    || low == "r5apex.exe"
                    || low.starts_with("fortniteclient")
                    || low.contains("gameoverlayui");
                if is_gate_proc && !hits.iter().any(|h| h.eq_ignore_ascii_case(&proc_item.name)) {
                    hits.push(proc_item.name.clone());
                }
            }
        }
        hits
    }

    pub fn navigate_to_settings_section(&mut self, target: SettingsFocusTarget) {
        self.active_area = AppArea::Detective;
        self.active_tab = ScreenTab::SettingsAndPerformance;
        self.settings_scroll_target = Some(target);
        self.settings_highlight_target = Some(target);
        self.settings_highlight_until = Some(std::time::Instant::now() + Duration::from_secs(6));
    }

    pub fn settings_scroll_target_for_test(&self) -> Option<SettingsFocusTarget> {
        self.settings_scroll_target
    }

    pub fn set_etw_permission_state_for_test(
        &mut self,
        state: crate::windows::EtwMonitoringPermissionState,
    ) {
        self.etw_permission_state = state;
        self.game_detective.etw_permission_state = state;
    }

    pub fn is_first_run_restart_modal_visible_for_test(&self) -> bool {
        should_show_first_run_restart_modal(
            self.etw_permission_state,
            self.first_run_restart_modal_dismissed,
            false,
        )
    }

    pub fn dismiss_first_run_restart_modal_for_test(&mut self) {
        self.first_run_restart_modal_dismissed = true;
        self.first_run_restart_confirm_armed = false;
    }

    pub fn set_active_area_and_tab_for_test(&mut self, area: AppArea, tab: ScreenTab) {
        self.active_area = area;
        self.active_tab = tab;
    }

    pub fn open_welcome_guide_for_test(&mut self) {
        self.welcome_guide_reopen_requested = true;
    }

    pub fn complete_welcome_guide_for_test(&mut self) {
        self.settings.welcome_guide_completed = true;
        self.welcome_guide_reopen_requested = false;
        self.welcome_guide_restart_confirm_armed = false;
    }

    pub fn is_welcome_guide_visible_for_test(&self) -> bool {
        should_show_first_run_welcome_guide(
            self.settings.welcome_guide_completed,
            self.welcome_guide_reopen_requested,
            false,
        )
    }

    pub fn setup_readiness_for_test(&self) -> SetupReadinessSummary {
        evaluate_setup_readiness(
            self.etw_permission_state,
            self.optimizer_ui.is_live_recovery_ready(),
            &self.settings,
        )
    }

    pub fn set_update_status_for_test(
        &mut self,
        status: crate::diagnostics::update_checker::UpdateStatus,
    ) {
        self.update_checker.set_status_for_test(status);
    }

    pub fn update_status_for_test(&self) -> &crate::diagnostics::update_checker::UpdateStatus {
        &self.update_checker.status
    }

    pub fn top_bar_geometry_for_test(&self) -> TopBarGeometrySnapshot {
        self.top_bar_geometry
    }

    pub fn settings_highlight_target_for_test(&self) -> Option<SettingsFocusTarget> {
        self.settings_highlight_target
    }

    pub fn localized_status_banner(&self, lang: Language) -> String {
        self.status_banner.text(lang).to_owned()
    }

    fn seed_demo_crash_findings_for_preview(&mut self) {
        let now_ms = chrono::Utc::now().timestamp_millis();
        self.findings.push(DiagnosticFinding {
            id: "demo-kp41".into(),
            title_en: "Unexpected System Restart (Kernel-Power 41)".into(),
            title_ar: "إعادة تشغيل مفاجئة للنظام (انقطاع طاقة غير متوقع)".into(),
            status: crate::diagnostics::EvidenceStatus::InsufficientEvidence,
            facts_observed_en: vec![
                "Windows logged Event ID 41 (Microsoft-Windows-Kernel-Power) indicating the system rebooted without cleanly shutting down first.".into(),
                "No matching BugCheck or WHEA-Logger record was captured in the same 5-minute window.".into(),
            ],
            facts_observed_ar: vec![
                "سجّل ويندوز الحدث Event ID 41 من المصدر Microsoft-Windows-Kernel-Power مما يشير إلى إعادة تشغيل النظام دون إيقاف تشغيل سليم.".into(),
                "لم يُرصد سجل BugCheck أو WHEA-Logger مطابق في نفس نافذة الخمس دقائق.".into(),
            ],
            root_cause_explanation_en: "Event ID 41 is a post-boot symptom recorded after power loss, a forced reset, or a hard system freeze. Checking C:\\Windows\\Minidump and WHEA-Logger helps determine whether power delivery (24-pin / 8-pin EPS) or a driver fault triggered the reset.".into(),
            root_cause_explanation_ar: "الحدث Event ID 41 هو عرض يُسجَّل بعد عودة التشغيل نتيجة انقطاع الطاقة أو إعادة تشغيل قسرية أو تجمد مفاجئ. مراجعة C:\\Windows\\Minidump و WHEA-Logger تساعد على تحديد ما إذا كان السبب من مزود الطاقة (24-pin / 8-pin EPS) أو تعريف جهاز.".into(),
            remediation_steps_en: vec![
                "Inspect C:\\Windows\\Minidump for recent crash dump files.".into(),
                "Check 24-pin ATX and 8-pin EPS PSU cables if restarts happen under load.".into(),
                "Update graphics and chipset drivers and monitor CPU/GPU temperatures.".into(),
            ],
            remediation_steps_ar: vec![
                "افحص مجلد C:\\Windows\\Minidump بحثاً عن ملفات تفريغ حديثة.".into(),
                "تحقق من ثبات كابلات الطاقة 24-pin ATX و 8-pin EPS إذا تكرر الأمر تحت الضغط.".into(),
                "حدّث تعريفات بطاقة الرسوميات واللوحة الأم وراقب درجات الحرارة.".into(),
            ],
            incident_timestamp_ms: Some(now_ms - 3_600_000),
            source: "Microsoft-Windows-Kernel-Power".into(),
            missing_evidence_en: vec![
                "Pre-restart telemetry and minidump files were not present in the retrieved log subset.".into(),
            ],
            missing_evidence_ar: vec![
                "لم تتوفر قياسات ما قبل الإغلاق أو ملفات Minidump ضمن مجموعة السجل المسترجعة.".into(),
            ],
        });
        self.findings.push(DiagnosticFinding {
            id: "demo-tdr".into(),
            title_en: "Graphics Driver Reset Recovered (Display TDR)".into(),
            title_ar: "توقف مؤقت لتعريف بطاقة الرسوميات وتمت استعادته".into(),
            status: crate::diagnostics::EvidenceStatus::SupportedHypothesis,
            facts_observed_en: vec![
                "Windows Display Driver Model (TDR) detected a GPU timeout and reset the display adapter.".into(),
            ],
            facts_observed_ar: vec![
                "رصد نظام عرض ويندوز (TDR) توقف استجابة بطاقة الرسوميات وأعاد تهيئة التعريف بنجاح.".into(),
            ],
            root_cause_explanation_en: "A graphics driver stall or unstable GPU clock/power state caused Windows to reset the display driver (nvlddmkm / amdkmdag) instead of crashing the entire system.".into(),
            root_cause_explanation_ar: "تسبب تعثّر مؤقت في تعريف الرسوميات أو عدم استقرار تردد البطاقة في قيام ويندوز بإعادة تهيئة التعريف لتفادي انهيار النظام بالكامل.".into(),
            remediation_steps_en: vec![
                "Perform a clean update of your GPU driver from NVIDIA/AMD/Intel.".into(),
                "Disable experimental GPU overclocks or undervolts and check GPU temperatures.".into(),
            ],
            remediation_steps_ar: vec![
                "قم بتحديث نظيف لتعريف بطاقة الرسوميات من الموقع الرسمي.".into(),
                "أوقف أي كسر سرعة أو خفض فولتية للبطاقة وراقب درجة حرارتها أثناء اللعب.".into(),
            ],
            incident_timestamp_ms: Some(now_ms - 18_000_000),
            source: "Display".into(),
            missing_evidence_en: Vec::new(),
            missing_evidence_ar: Vec::new(),
        });
        self.selected_incident_id = Some("demo-kp41".into());
    }

    pub fn set_active_tab_for_test(&mut self, tab: ScreenTab) {
        self.active_tab = tab;
    }

    pub fn active_tab_for_test(&self) -> ScreenTab {
        self.active_tab
    }

    pub fn set_active_area_for_test(&mut self, area: AppArea) {
        self.active_area = area;
    }

    pub fn active_area_for_test(&self) -> AppArea {
        self.active_area
    }

    pub fn optimizer_ui_for_test(&self) -> &OptimizerUiState {
        &self.optimizer_ui
    }

    pub fn optimizer_ui_mut_for_test(&mut self) -> &mut OptimizerUiState {
        &mut self.optimizer_ui
    }

    pub fn hist_range_for_test(&self) -> HistTimeRange {
        self.hist_range
    }

    pub fn has_cached_timeline_for_test(&self) -> bool {
        self.cached_timeline_frames.is_some()
    }

    pub fn set_settings_for_test(&mut self, settings: AppSettings) {
        self.settings = settings.clone();
        self.last_saved_settings = settings;
    }

    pub fn set_deep_scan_for_test(&mut self, report: Option<DeepScanReport>) {
        self.deep_scan_report = report;
    }

    pub fn set_native_cpu_status_for_test(&mut self, status: NativeCpuSensorStatusSnapshot) {
        self.native_cpu_status = status;
    }

    pub fn set_hwinfo_status_for_test(&mut self, status: HwinfoStatusSnapshot) {
        self.hwinfo_status = status;
    }

    pub fn game_detective_for_test(&self) -> &GameDetectiveState {
        &self.game_detective
    }

    pub fn game_detective_mut_for_test(&mut self) -> &mut GameDetectiveState {
        &mut self.game_detective
    }

    pub fn session_store_for_test(&self) -> &GameSessionStore {
        &self.session_store
    }

    pub fn session_store_mut_for_test(&mut self) -> &mut GameSessionStore {
        &mut self.session_store
    }

    pub fn sync_game_session_persistence_for_test(&mut self, finalize_on_shutdown: bool) {
        self.sync_game_session_persistence(finalize_on_shutdown);
    }

    pub fn push_network_sample_for_test(&mut self, sample: NetworkTelemetrySample) {
        if self.network_history.len() >= MAX_NETWORK_HISTORY_SAMPLES {
            self.network_history.pop_front();
        }
        self.network_history.push_back(sample);
    }

    pub fn set_ping_result_for_test(&mut self, result: Option<PingTestResult>) {
        self.ping_history.clear();
        if let Some(r) = result {
            self.ping_history.push_back(r);
        }
        self.ping_error = None;
    }

    fn trigger_opt_in_ping_test(&mut self) {
        if !self.settings.allows_network_ping_test() {
            self.ping_error = Some(
                tr_logical(
                    self.settings.language,
                    "Enable Ping opt-in (disabled in Safe Mode) to run a check.",
                    "فعّل خيار اختبار Ping (معطّل في الوضع الآمن) لتشغيل الفحص.",
                )
                .to_owned(),
            );
            return;
        }
        if self.ping_result_rx.is_some() {
            return;
        }
        let target = self.settings.network_ping_target.trim().to_owned();
        if let Err(msg) = sanitize_ping_target_ipv4(&target) {
            self.ping_error = Some(msg);
            return;
        }
        self.ping_error = None;
        let (tx, rx) = crossbeam_channel::bounded::<Result<PingTestResult, String>>(1);
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cancel_bg = Arc::clone(&cancel);
        let safe_mode = self.settings.effective_safe_mode();
        let opt_in = self.settings.network_ping_test_enabled;
        if std::thread::Builder::new()
            .name("pcdx-optin-ping".into())
            .spawn(move || {
                let res = run_opt_in_ping_test(&target, opt_in, safe_mode, Some(&cancel_bg));
                let _ = tx.try_send(res);
            })
            .is_ok()
        {
            self.ping_result_rx = Some(rx);
            self.ping_cancel = Some(cancel);
        } else {
            self.ping_error = Some("Failed to spawn ping worker thread.".to_owned());
        }
    }

    fn drain_incoming_channels(&mut self) {
        let lang = self.settings.language;
        if let Some(receiver) = &self.ping_result_rx {
            match receiver.try_recv() {
                Ok(result) => {
                    match result {
                        Ok(res) => {
                            self.ping_error = res.error_note.clone();
                            if self.ping_history.len() >= MAX_PING_HISTORY_ENTRIES {
                                self.ping_history.pop_front();
                            }
                            self.ping_history.push_back(res);
                        }
                        Err(e) => {
                            self.ping_error = Some(e);
                        }
                    }
                    self.ping_result_rx = None;
                    self.ping_cancel = None;
                }
                Err(crossbeam_channel::TryRecvError::Disconnected) => {
                    self.ping_error = Some(
                        tr_logical(
                            lang,
                            "Ping worker stopped unexpectedly before returning a result.",
                            "توقف فحص Ping بشكل غير متوقع قبل إرجاع النتيجة.",
                        )
                        .to_owned(),
                    );
                    self.ping_result_rx = None;
                    self.ping_cancel = None;
                }
                Err(crossbeam_channel::TryRecvError::Empty) => {}
            }
        }
        while let Ok(net) = self.channels.network_rx.try_recv() {
            if self.network_history.len() >= MAX_NETWORK_HISTORY_SAMPLES {
                self.network_history.pop_front();
            }
            self.network_history.push_back(net);
        }
        while let Ok(nat_st) = self.channels.native_cpu_status_rx.try_recv() {
            self.native_cpu_status = nat_st;
        }
        while let Ok(hw_st) = self.channels.hwinfo_status_rx.try_recv() {
            self.hwinfo_status = hw_st;
        }
        if let Some(receiver) = &self.ai_result {
            match receiver.try_recv() {
                Ok(result) => {
                    self.ai_response = match result {
                        Ok(text) => text,
                        Err(e) => format!(
                            "{}: {e}",
                            tr_logical(lang, "AI request failed", "فشل طلب المساعد الذكي")
                        ),
                    };
                    self.ai_result = None;
                    self.ai_cancel = None;
                }
                Err(crossbeam_channel::TryRecvError::Disconnected) => {
                    self.ai_response = tr_logical(
                        lang,
                        "AI request stopped unexpectedly before returning a response.",
                        "توقف طلب المساعد الذكي بشكل غير متوقع قبل استلام الرد.",
                    )
                    .to_owned();
                    self.ai_result = None;
                    self.ai_cancel = None;
                }
                Err(crossbeam_channel::TryRecvError::Empty) => {}
            }
        }
        while let Ok(report) = self.channels.deep_scan_rx.try_recv() {
            self.deep_scan_report = Some(report);
        }
        while let Ok(dl) = self.channels.disk_latency_rx.try_recv() {
            if self.disk_latency_history.len() >= 900 {
                self.disk_latency_history.pop_front();
            }
            self.game_detective.record_disk_latency_sample(dl.clone());
            self.disk_latency_history.push_back(dl);
        }
        let mut updated = false;
        let mut exited_game_session = false;
        while let Ok(mut frame) = self.channels.frame_rx.try_recv() {
            if let Ok(demo_mode) = std::env::var("PCDX_DEMO_LOAD") {
                if demo_mode.eq_ignore_ascii_case("low") {
                    frame.cpu_total_pct = 11.4;
                    frame.gpu.utilization_pct.value = Some(14);
                    frame.gpu.temperature_c.value = Some(36);
                    frame.memory.in_use_physical_mb =
                        ((frame.memory.total_physical_mb as f64) * 0.415).round() as u64;
                    frame.memory.available_physical_mb = frame
                        .memory
                        .total_physical_mb
                        .saturating_sub(frame.memory.in_use_physical_mb);
                    for d in &mut frame.storage_health {
                        if d.capacity_gb > 0 {
                            d.used_gb = ((d.capacity_gb as f64) * 0.56).round() as u64;
                            d.available_gb = d.capacity_gb.saturating_sub(d.used_gb);
                        }
                    }
                } else if demo_mode.eq_ignore_ascii_case("high") {
                    frame.cpu_total_pct = 86.4;
                    frame.gpu.utilization_pct.value = Some(98);
                    frame.gpu.temperature_c.value = Some(78);
                    frame.memory.in_use_physical_mb =
                        ((frame.memory.total_physical_mb as f64) * 0.885).round() as u64;
                    frame.memory.available_physical_mb = frame
                        .memory
                        .total_physical_mb
                        .saturating_sub(frame.memory.in_use_physical_mb);
                    for d in &mut frame.storage_health {
                        if d.capacity_gb > 0 {
                            d.used_gb = ((d.capacity_gb as f64) * 0.912).round() as u64;
                            d.available_gb = d.capacity_gb.saturating_sub(d.used_gb);
                        }
                    }
                }
            }
            if self.game_detective.on_new_frame(&frame) {
                exited_game_session = true;
            }
            if self.history.len() >= MAX_IN_MEMORY_FRAMES {
                self.history.pop_front();
            }
            self.history.push_back(frame);
            self.live_samples_received = self.live_samples_received.saturating_add(1);
            updated = true;
        }
        if exited_game_session {
            let _ = self
                .channels
                .cmd_tx
                .try_send(CollectorCommand::RefreshEventsAndInventory);
            // Finalize the exited game session before scanning for a subsequent launch on the same tick.
            self.sync_game_session_persistence(false);
        }

        let mut events_updated = false;
        while let Ok(evts) = self.channels.events_rx.try_recv() {
            self.events = evts;
            updated = true;
            events_updated = true;
        }

        while let Ok(meta) = self.channels.event_meta_rx.try_recv() {
            self.event_query_meta = Some(meta);
        }

        while let Ok(inv) = self.channels.inventory_rx.try_recv() {
            self.inventory = Some(inv);
        }

        let latest_ts_ms = self
            .history
            .back()
            .map(|f| f.timestamp_unix_ms)
            .unwrap_or_else(|| chrono::Utc::now().timestamp_millis());

        // Never trigger Smart Auto Attach on startup stale DB history frames before the first
        // live telemetry sample arrives from the collector worker.
        if (updated || self.game_detective.live_capture_handle.is_some())
            && self.live_samples_received > 0
        {
            let latest_procs = self
                .history
                .back()
                .map(|f| f.top_processes.as_slice())
                .unwrap_or(&[]);
            self.game_detective.tick_smart_auto_monitor(
                &self.settings,
                latest_procs,
                &self.channels.cmd_tx,
                Some(&self.session_store),
                latest_ts_ms,
            );
            // Continuous read-only "Best Idle State" tracking (strictly paused while gaming or in Safe Mode).
            if !self.optimizer_ui.disable_auto_scan_for_test
                && self.settings.allows_auto_best_idle()
            {
                let game_active = self
                    .game_detective
                    .active_session
                    .as_ref()
                    .is_some_and(|s| s.is_active)
                    || self.game_detective.smart_auto.detected_game.is_some()
                    || self.game_detective.live_capture_handle.is_some()
                    || latest_procs.iter().any(|p| {
                        let low = p.name.to_ascii_lowercase();
                        low.contains("easyanticheat")
                            || low.contains("battleye")
                            || low == "vgc.exe"
                            || low.starts_with("valorant")
                            || low == "league of legends.exe"
                            || low.contains("gameoverlayui")
                    });
                let history_slice = self.history.make_contiguous();
                let power_plan = self
                    .optimizer_ui
                    .hardware
                    .as_ref()
                    .and_then(|h| h.active_power_plan.as_deref())
                    .map(str::to_owned);
                let scan_utc = self.optimizer_ui.scan_timestamp_utc.clone();
                let scan_clone = self.optimizer_ui.scan.as_ref();
                self.optimizer_ui.benchmark.observe_auto_idle_tick(
                    scan_clone,
                    scan_utc.as_deref(),
                    power_plan.as_deref(),
                    history_slice,
                    game_active,
                    latest_ts_ms,
                    windows_boot_uptime_secs(),
                );
            }
        }
        self.game_detective
            .drain_live_capture(&self.settings, latest_ts_ms);
        self.game_detective.sync_provider_state(&self.settings);

        // If refreshed Windows crash/WER/TDR events arrived shortly after a game exited,
        // promote that same saved session (no duplicate ID) cleanly to FullDiagnostic.
        if events_updated {
            if let Some(sess) = self.game_detective.active_session.clone() {
                if sess
                    .ended_at_unix_ms
                    .is_some_and(|end_ms| (latest_ts_ms - end_ms).abs() <= 90_000)
                {
                    let history_slice = self.history.make_contiguous();
                    let diag = diagnose_game_session_with_meta(
                        &sess,
                        history_slice,
                        &self.events,
                        self.event_query_meta.as_ref(),
                    );
                    if diag.has_confirmed_incident {
                        self.game_detective.last_diagnosis = Some(diag);
                        self.game_detective.smart_auto.anomaly_detected_current = true;
                        self.game_detective.needs_finalize_current = true;
                    }
                }
            }
        }

        if updated {
            let slice = self.history.make_contiguous();
            self.findings = analyze_system_state(slice, &self.events);
        }
        self.sync_game_session_persistence(false);
    }

    fn apply_async_checkpoint_outcomes(
        &mut self,
        outcomes: Vec<AsyncCheckpointWriteOutcome>,
        policy: RetentionPolicy,
        now_ms: i64,
    ) {
        let active_id = self
            .game_detective
            .active_session
            .as_ref()
            .filter(|s| s.is_active)
            .and(self.game_detective.active_persist_session_id.as_deref())
            .map(str::to_owned);
        for outcome in outcomes {
            match outcome {
                AsyncCheckpointWriteOutcome::Written {
                    summary,
                    disk_latency,
                } => {
                    self.session_store
                        .commit_prewritten_checkpoint(*summary, &disk_latency);
                }
                AsyncCheckpointWriteOutcome::NeedsSyncBudgetCheck {
                    record,
                    disk_latency,
                } => {
                    let saved_id = record.summary.session_id.clone();
                    let save_out = self.session_store.upsert_session(
                        *record,
                        policy,
                        now_ms,
                        active_id.as_deref(),
                    );
                    if save_out.persisted && !disk_latency.is_empty() {
                        self.session_store
                            .save_session_disk_latency(&saved_id, &disk_latency);
                    }
                }
                AsyncCheckpointWriteOutcome::Failed(err) => {
                    tracing::warn!(error = %err, "Async game session checkpoint failed");
                }
            }
        }
    }

    fn flush_async_checkpoints(&mut self, policy: RetentionPolicy, now_ms: i64) {
        let outcomes = self
            .async_checkpoint_writer
            .cancel_pending_and_wait_in_flight();
        self.apply_async_checkpoint_outcomes(outcomes, policy, now_ms);
    }

    /// Persists active/completed/switched game sessions locally in `<app_data>/game_sessions`,
    /// coalesces non-blocking async checkpoints (~60s periodic / ~15s on anomaly) off the GUI
    /// thread, and synchronously finalizes `Completed` sessions on natural game exit or shutdown.
    fn sync_game_session_persistence(&mut self, finalize_on_shutdown: bool) {
        let now_ms = self
            .history
            .back()
            .map(|f| f.timestamp_unix_ms)
            .unwrap_or_else(|| chrono::Utc::now().timestamp_millis());
        let policy = RetentionPolicy::from_settings(&self.settings);

        let polled = self.async_checkpoint_writer.poll_completed();
        self.apply_async_checkpoint_outcomes(polled, policy, now_ms);

        if !self.game_detective.pending_finalize_queue.is_empty() {
            self.flush_async_checkpoints(policy, now_ms);
        }
        while let Some(mut outgoing) = self.game_detective.pending_finalize_queue.pop_front() {
            if let Some(previous) = self
                .session_store
                .list_summaries()
                .iter()
                .find(|s| s.session_id == outgoing.summary.session_id)
            {
                outgoing.summary.pinned = previous.pinned;
                outgoing.summary.pinned_at_unix_ms = previous.pinned_at_unix_ms;
                outgoing
                    .summary
                    .optimizer_context
                    .clone_from(&previous.optimizer_context);
            }
            let active_id = self
                .game_detective
                .active_session
                .as_ref()
                .filter(|s| s.is_active)
                .and(self.game_detective.active_persist_session_id.as_deref());
            let _ = self
                .session_store
                .upsert_session(outgoing, policy, now_ms, active_id);
        }

        const MIN_SMART_AUTO_NORMAL_PERSIST_MS: i64 = 5_000;

        let active_meta = self.game_detective.active_session.as_ref().map(|s| {
            let natural_exit = !s.is_active || s.ended_at_unix_ms.is_some();
            let is_finished = finalize_on_shutdown || natural_exit;
            (is_finished, natural_exit, s.session_start_unix_ms)
        });

        if let Some((is_finished, natural_exit, start_ms)) = active_meta {
            let status = if is_finished {
                SavedSessionStatus::Completed
            } else {
                SavedSessionStatus::Recording
            };
            let existing_entry = self
                .game_detective
                .active_persist_session_id
                .as_deref()
                .and_then(|id| {
                    self.session_store
                        .list_summaries()
                        .iter()
                        .find(|s| s.session_id == id)
                        .cloned()
                });

            let already_saved_completed = !finalize_on_shutdown
                && !self.game_detective.needs_finalize_current
                && is_finished
                && existing_entry
                    .as_ref()
                    .is_some_and(|e| e.status == SavedSessionStatus::Completed);

            let is_auto = self.game_detective.smart_auto.active_run_is_auto;
            let has_anom_hint = self.game_detective.smart_auto.anomaly_detected_current
                || self.game_detective.rolling_windows.has_anomaly();
            let has_focused_frames = self
                .game_detective
                .focused_summary_cache
                .as_ref()
                .is_some_and(|s| s.frame_count > 0);
            let elapsed_ms = now_ms.saturating_sub(start_ms);
            // Suppress transient <5s empty Smart Auto records caused by quick app restarts
            // (e.g., reopening elevated), while preserving manual, anomaly/crash, focused-FPS,
            // and genuine >=5s sessions.
            let defer_trivial_smart_auto = is_auto
                && existing_entry.is_none()
                && !has_anom_hint
                && !has_focused_frames
                && elapsed_ms < MIN_SMART_AUTO_NORMAL_PERSIST_MS
                && (!natural_exit || finalize_on_shutdown);

            let initial_due = existing_entry.is_none()
                && (self.game_detective.last_session_checkpoint_ms == 0
                    || (now_ms - self.game_detective.last_session_checkpoint_ms) >= 15_000);
            let due_anomaly = !is_finished
                && self.game_detective.needs_finalize_current
                && (now_ms - self.game_detective.last_session_checkpoint_ms) >= 15_000;
            let due_periodic =
                !is_finished && (now_ms - self.game_detective.last_session_checkpoint_ms) >= 60_000;

            let should_write = if already_saved_completed || defer_trivial_smart_auto {
                false
            } else if is_finished || finalize_on_shutdown {
                true
            } else {
                initial_due || due_anomaly || due_periodic
            };

            if should_write {
                if is_finished || finalize_on_shutdown || existing_entry.is_none() {
                    self.flush_async_checkpoints(policy, now_ms);
                }
                let (pinned, pinned_at) = existing_entry
                    .as_ref()
                    .map(|e| (e.pinned, e.pinned_at_unix_ms))
                    .unwrap_or((false, None));
                let history_slice = self.history.make_contiguous();
                let save_lw = self.settings.smart_auto_save_lightweight_normal;
                if let Some(mut rec) = self.game_detective.build_persist_record_with_mode(
                    status,
                    now_ms,
                    history_slice,
                    &self.events,
                    self.event_query_meta.as_ref(),
                    pinned,
                    pinned_at,
                    is_auto,
                    save_lw,
                ) {
                    // Freeze conditions at the first saved checkpoint. A later inspection of
                    // this PC must never retrofit new hardware or power settings onto old runs.
                    rec.summary.optimizer_context = match &existing_entry {
                        Some(entry) => entry.optimizer_context.clone(),
                        None => {
                            let library = &self.optimizer_ui.benchmark.library;
                            Some(crate::storage::game_sessions::RecordedOptimizerContext {
                                recorded_at_ms: now_ms,
                                scan_utc: self.optimizer_ui.scan_timestamp_utc.clone(),
                                power_plan: self
                                    .optimizer_ui
                                    .hardware
                                    .as_ref()
                                    .and_then(|h| h.active_power_plan.as_deref())
                                    .and_then(
                                        crate::ui::screens_optimizer::readable_power_plan_name,
                                    )
                                    .map(str::to_owned),
                                cpu_model: self.inventory.as_ref().map(|i| i.cpu_brand.clone()),
                                gpu_model: history_slice
                                    .last()
                                    .map(|f| f.gpu.model_name.clone())
                                    .filter(|s| !s.trim().is_empty()),
                                tracked_transaction_ids: library
                                    .series_transactions
                                    .difference(&library.restored_transactions)
                                    .copied()
                                    .collect(),
                            })
                        }
                    };
                    let suppress_empty_restart_artifact = existing_entry.is_none()
                        && rec.summary.trigger_kind == SessionTriggerKind::SmartAutoNormal
                        && rec.summary.duration_ms < MIN_SMART_AUTO_NORMAL_PERSIST_MS
                        && rec
                            .focused_summary
                            .as_ref()
                            .is_none_or(|s| s.frame_count == 0)
                        && (!natural_exit || finalize_on_shutdown);
                    if !suppress_empty_restart_artifact {
                        if is_finished || finalize_on_shutdown || existing_entry.is_none() {
                            let saved_id = rec.summary.session_id.clone();
                            let saved_sess = rec.session.clone();
                            let is_full =
                                rec.summary.detail_level == SavedSessionDetailLevel::FullDiagnostic;
                            let had_anom = matches!(
                                rec.summary.trigger_kind,
                                SessionTriggerKind::SmartAutoAnomaly
                                    | SessionTriggerKind::SmartAutoCrashOrHang
                            ) || !rec.preserved_event_windows.is_empty();
                            let active_id = if is_finished {
                                None
                            } else {
                                self.game_detective.active_persist_session_id.as_deref()
                            };
                            let save_out = self
                                .session_store
                                .upsert_session(rec, policy, now_ms, active_id);
                            self.game_detective.last_session_checkpoint_ms = now_ms;
                            self.game_detective.needs_finalize_current = false;
                            if save_out.persisted {
                                self.session_store.save_session_disk_latency(
                                    &saved_id,
                                    &self.game_detective.session_disk_latency_buffer,
                                );
                            }
                            if is_finished && save_out.persisted {
                                self.game_detective.smart_auto.mark_run_finalized(
                                    &saved_sess.identity,
                                    &saved_id,
                                    now_ms,
                                    is_full,
                                    had_anom,
                                );
                            }
                        } else {
                            let (other_bytes, other_count) = self
                                .session_store
                                .projected_other_usage(&rec.summary.session_id);
                            let root_dir = self.session_store.root_dir().to_path_buf();
                            let disk_latency =
                                self.game_detective.session_disk_latency_buffer.clone();
                            self.async_checkpoint_writer.submit(AsyncCheckpointJob {
                                root_dir,
                                record: rec,
                                disk_latency,
                                other_bytes,
                                other_count,
                                policy,
                            });
                            self.game_detective.last_session_checkpoint_ms = now_ms;
                            self.game_detective.needs_finalize_current = false;
                        }
                    }
                }
            }
        }

        if (now_ms - self.last_periodic_retention_ms) >= 60_000 {
            self.last_periodic_retention_ms = now_ms;
            self.flush_async_checkpoints(policy, now_ms);
            let active_id = self
                .game_detective
                .active_session
                .as_ref()
                .filter(|s| s.is_active)
                .and(self.game_detective.active_persist_session_id.as_deref());
            let _ = self.session_store.enforce_retention(
                policy,
                now_ms,
                CleanupTrigger::Periodic,
                active_id,
            );
        }
    }

    fn sanitize_drive_model(raw: &str, idx: usize) -> String {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return format!("Storage Drive #{idx}");
        }
        if trimmed.starts_with('(') {
            let inner = trimmed
                .trim_start_matches('(')
                .trim_end_matches(')')
                .trim()
                .trim_end_matches(['\\', '/']);
            if inner.is_empty() {
                return format!("Storage Drive #{idx}");
            }
            return format!("Storage Drive {inner}");
        }
        trimmed.trim_end_matches(['\\', '/']).replace("\\)", ")")
    }

    fn is_latest_sample_stale(&self, latest: &TelemetryFrame) -> bool {
        if self.channels.worker_handle.is_none() {
            return false;
        }
        let max_age_ms =
            (self.settings.active_intervals().cpu_ram_gpu.as_millis() as i64 * 4).max(15_000);
        rtl::is_sample_stale(
            latest.timestamp_unix_ms,
            chrono::Utc::now().timestamp_millis(),
            max_age_ms,
        )
    }

    fn format_sourced<T: std::fmt::Display>(
        &self,
        metric: &SourcedMetric<T>,
        unit: &str,
    ) -> (String, Color32) {
        if let (Some(v), SensorAvailability::Available) = (&metric.value, metric.status) {
            return (format!("{v} {unit}"), Palette::ACCENT_CYAN);
        }
        let color = match metric.status {
            SensorAvailability::Available => Palette::ACCENT_CYAN,
            SensorAvailability::PermissionRequired
            | SensorAvailability::AdminPrivilegeRequired
            | SensorAvailability::KernelDriverRequired
            | SensorAvailability::TemporarilyUnavailable => Palette::ACCENT_AMBER,
            _ => Palette::TEXT_MUTED,
        };
        (
            sensor_status_text(metric.status, self.settings.language).to_string(),
            color,
        )
    }

    fn render_tab_v65_header_and_guide(&self, ui: &mut Ui, tab: ScreenTab) {
        let lang = self.settings.language;
        let is_ar = lang == Language::Arabic;
        let adv = self.settings.view_mode.is_advanced();
        let latest = self.history.back();
        let finding_count = self.findings.len();
        let crit_events = self
            .events
            .iter()
            .filter(|e| e.level == 1 || e.level == 2 || e.kind.is_incident_marker())
            .count();

        let (title, purpose, status_tone, status_badge) = match tab {
            ScreenTab::CommandCenter => (
                if adv {
                    TextKey::CmdHeading.logical(lang)
                } else {
                    tr_logical(lang, "PC Overview", "نظرة عامة على الجهاز")
                },
                if adv {
                    tr_logical(
                        lang,
                        "Overview of your PC hardware identity, live CPU/GPU/RAM/Disk health, and top prioritized findings.",
                        "نظرة شاملة لهوية عتاد جهازك وحالة المعالج والبطاقة والذاكرة والقرص وأهم النتائج المرتبة حسب الأولوية.",
                    )
                } else {
                    tr_logical(
                        lang,
                        "Live CPU, GPU, memory, storage, and overall PC health at a glance.",
                        "حالة المعالج وكرت الشاشة والذاكرة والتخزين وصحة جهازك بنظرة واحدة.",
                    )
                },
                if finding_count == 0 {
                    SeverityTone::Ok
                } else {
                    SeverityTone::Warn
                },
                if !adv && finding_count == 0 {
                    tr_logical(lang, "Good", "سليم").to_owned()
                } else if is_ar {
                    format!("ملاحظات نشطة: {finding_count}")
                } else {
                    format!("Active Findings: {finding_count}")
                },
            ),
            ScreenTab::LiveHardwareMonitor => (
                if adv {
                    TextKey::LiveHeading.logical(lang)
                } else {
                    tr_logical(lang, "Live Monitor", "المراقبة المباشرة")
                },
                if adv {
                    tr_logical(
                        lang,
                        "Real-time charts of CPU, memory, GPU, and disk activity with honest gap indicators when sampling pauses.",
                        "رسوم بيانية مباشرة لنشاط المعالج والذاكرة والرسوميات والقرص مع إظهار أي فجوات تسجيل بوضوح.",
                    )
                } else {
                    tr_logical(
                        lang,
                        "Live graphs showing CPU, GPU, memory, and disk activity in real time.",
                        "رسوم مباشرة لنشاط المعالج وكرت الشاشة والذاكرة والقرص لحظة بلحظة.",
                    )
                },
                if let Some(f) = latest {
                    if f.cpu_total_pct > 90.0 {
                        SeverityTone::Warn
                    } else {
                        SeverityTone::Ok
                    }
                } else {
                    SeverityTone::Neutral
                },
                if let Some(f) = latest {
                    if !adv {
                        if lang == Language::Arabic {
                            format!("المعالج {:.0}%", f.cpu_total_pct)
                        } else {
                            format!("CPU {:.0}%", f.cpu_total_pct)
                        }
                    } else if lang == Language::Arabic {
                        format!(
                            "المعالج {:.0}% | {} عينة",
                            f.cpu_total_pct,
                            self.history.len()
                        )
                    } else {
                        format!("CPU {:.0}% | {} frames", f.cpu_total_pct, self.history.len())
                    }
                } else {
                    tr_logical(lang, "Collecting samples...", "جارٍ جمع العينات...").to_owned()
                },
            ),
            ScreenTab::CpuDetective => (
                if adv {
                    TextKey::CpuHeading.logical(lang)
                } else {
                    tr_logical(lang, "Processor (CPU)", "المعالج (CPU)")
                },
                if adv {
                    tr_logical(
                        lang,
                        "Monitors processor load across all threads, clock behavior, and single-core bottlenecks.",
                        "يراقب ضغط المعالج وتوزيع الحمل عبر الخيوط وسرعة التردد واكتشاف اختناق النواة الواحدة.",
                    )
                } else {
                    tr_logical(
                        lang,
                        "Live processor usage, clock speed, and temperature across your CPU cores.",
                        "استهلاك المعالج وسرعته وحرارته عبر الأنوية بشكل مباشر.",
                    )
                },
                if let Some(f) = latest {
                    let peak = f.cpu_per_core_pct.iter().copied().fold(0.0f32, f32::max);
                    if peak > 90.0 {
                        SeverityTone::Warn
                    } else {
                        SeverityTone::Ok
                    }
                } else {
                    SeverityTone::Neutral
                },
                if let Some(f) = latest {
                    if lang == Language::Arabic {
                        format!("المعالج {:.1}%", f.cpu_total_pct)
                    } else {
                        format!("CPU {:.1}%", f.cpu_total_pct)
                    }
                } else {
                    tr_logical(lang, "Waiting for CPU sample", "بانتظار عينة المعالج").to_owned()
                },
            ),
            ScreenTab::GpuDetective => (
                if adv {
                    TextKey::GpuHeading.logical(lang)
                } else {
                    tr_logical(lang, "Graphics Card (GPU)", "كرت الشاشة (GPU)")
                },
                if adv {
                    tr_logical(
                        lang,
                        "Tracks graphics utilization, verified temperature, VRAM usage, and clock telemetry without kernel drivers.",
                        "يتتبع استهلاك البطاقة الرسومية وحرارتها وذاكرة VRAM وترددها بأمان دون تعريفات نواة.",
                    )
                } else {
                    tr_logical(
                        lang,
                        "Live graphics card usage, temperature, video memory (VRAM), and clock speed.",
                        "استهلاك كرت الشاشة وحرارته وذاكرة الفيديو وتردده بشكل مباشر.",
                    )
                },
                if let Some(f) = latest {
                    if f.gpu.temperature_c.value.is_some_and(|t| t >= 88) {
                        SeverityTone::Warn
                    } else {
                        SeverityTone::Info
                    }
                } else {
                    SeverityTone::Neutral
                },
                if let Some(f) = latest {
                    let na = tr_logical(lang, "N/A", "غير متاح");
                    let u = f
                        .gpu
                        .utilization_pct
                        .value
                        .map(|v| format!("{v}%"))
                        .unwrap_or_else(|| na.to_owned());
                    let t = f
                        .gpu
                        .temperature_c
                        .value
                        .map(|v| format!("{v}°C"))
                        .unwrap_or_else(|| na.to_owned());
                    if lang == Language::Arabic {
                        format!("الرسوميات {u} | {t}")
                    } else {
                        format!("GPU {u} | {t}")
                    }
                } else {
                    tr_logical(lang, "Waiting for GPU sample", "بانتظار عينة الرسوميات").to_owned()
                },
            ),
            ScreenTab::RamDetective => (
                if adv {
                    TextKey::RamHeading.logical(lang)
                } else {
                    tr_logical(lang, "Memory (RAM)", "الذاكرة (RAM)")
                },
                if adv {
                    tr_logical(
                        lang,
                        "Checks physical memory pressure, virtual commit headroom, and long-running per-process memory growth trends.",
                        "يفحص ضغط الذاكرة الفعلية والالتزام الافتراضي ويتتبع اتجاهات نمو الذاكرة لكل عملية.",
                    )
                } else {
                    tr_logical(
                        lang,
                        "Shows how much RAM is in use, how much is free, and which apps use the most memory.",
                        "يعرض كمية الذاكرة المستخدمة والمتاحة وأكثر البرامج استهلاكاً للرام.",
                    )
                },
                if let Some(f) = latest {
                    let pct = (f.memory.in_use_physical_mb as f64
                        / f.memory.total_physical_mb.max(1) as f64)
                        * 100.0;
                    if pct >= 88.0 {
                        SeverityTone::Warn
                    } else {
                        SeverityTone::Ok
                    }
                } else {
                    SeverityTone::Neutral
                },
                if let Some(f) = latest {
                    let pct = (f.memory.in_use_physical_mb as f64
                        / f.memory.total_physical_mb.max(1) as f64)
                        * 100.0;
                    if lang == Language::Arabic {
                        format!(
                            "الذاكرة {pct:.0}% ({}/{})",
                            f.memory.in_use_physical_mb, f.memory.total_physical_mb
                        )
                    } else {
                        format!(
                            "RAM {pct:.0}% ({}/{})",
                            f.memory.in_use_physical_mb, f.memory.total_physical_mb
                        )
                    }
                } else {
                    tr_logical(lang, "Waiting for RAM sample", "بانتظار عينة الذاكرة").to_owned()
                },
            ),
            ScreenTab::SsdStorageHealth => (
                if adv {
                    TextKey::StorageHeading.logical(lang)
                } else {
                    tr_logical(lang, "Storage & Disks", "الأقراص والتخزين")
                },
                if adv {
                    tr_logical(
                        lang,
                        "Monitors disk read/write throughput and read-only SMART drive health attributes reported by Windows.",
                        "يراقب سرعة القراءة والكتابة وحالة صحة الأقراص (SMART) بوضع القراءة فقط.",
                    )
                } else {
                    tr_logical(
                        lang,
                        "Checks drive health, free space, temperature, and live disk activity.",
                        "يفحص صحة الأقراص والمساحة المتاحة والحرارة ونشاط القراءة والكتابة.",
                    )
                },
                SeverityTone::Info,
                if let Some(f) = latest {
                    if is_ar {
                        format!("الأقراص المرصودة: {}", f.storage_health.len())
                    } else {
                        format!("Drives monitored: {}", f.storage_health.len())
                    }
                } else {
                    tr_logical(lang, "Waiting for storage sample", "بانتظار عينة التخزين").to_owned()
                },
            ),
            ScreenTab::FreezeCrashDetective => (
                if adv {
                    TextKey::FreezeHeading.logical(lang)
                } else {
                    tr_logical(lang, "Crashes & Freezes", "الأعطال والتجمّد")
                },
                if adv {
                    tr_logical(
                        lang,
                        "Inspects BlackBox pre-incident flight logs and verified Windows crash/freeze evidence around system incidents.",
                        "يفحص مسجّل الصندوق الأسود وأدلة Windows المؤكدة للأعطال أو التوقف المفاجئ.",
                    )
                } else {
                    tr_logical(
                        lang,
                        "Checks for recent unexpected restarts, freezes, and app or driver crashes.",
                        "يبحث عن إعادة التشغيل المفاجئة أو التجمّد أو أعطال البرامج والتعريفات.",
                    )
                },
                if crit_events > 0 {
                    SeverityTone::Warn
                } else {
                    SeverityTone::Ok
                },
                if !adv && crit_events == 0 {
                    tr_logical(lang, "Good — No Crashes", "سليم — لا توجد أعطال").to_owned()
                } else if is_ar {
                    format!("أحداث حرجة: {crit_events}")
                } else {
                    format!("Critical/Error events: {crit_events}")
                },
            ),
            ScreenTab::WindowsEventAnalyzer => (
                if adv {
                    TextKey::EventsHeading.logical(lang)
                } else {
                    tr_logical(lang, "Windows Events", "أحداث ويندوز")
                },
                if adv {
                    tr_logical(
                        lang,
                        "Browse, filter, and group Windows System and Application event logs without modifying log state.",
                        "تصفح وفلترة وتجميع سجلات أحداث النظام والتطبيقات في Windows بأمان دون تعديل السجلات.",
                    )
                } else {
                    tr_logical(
                        lang,
                        "Search recent Windows warnings and errors in plain view.",
                        "تصفح أحدث أخطاء وتحذيرات ويندوز بوضوح وسهولة.",
                    )
                },
                if crit_events > 0 {
                    SeverityTone::Warn
                } else {
                    SeverityTone::Ok
                },
                if is_ar {
                    format!("{} حدث | {} خطأ", self.events.len(), crit_events)
                } else {
                    format!("{} events | {} errors", self.events.len(), crit_events)
                },
            ),
            ScreenTab::ProcessExplorer => (
                if adv {
                    TextKey::ProcHeading.logical(lang)
                } else {
                    tr_logical(lang, "Running Apps & Processes", "البرامج والعمليات الجارية")
                },
                tr_logical(
                    lang,
                    "Live list of running apps sorted by CPU, memory, or disk usage.",
                    "قائمة مباشرة بالبرامج الجارية مرتبة حسب استهلاك المعالج أو الذاكرة أو القرص.",
                ),
                SeverityTone::Info,
                if let Some(f) = latest {
                    if lang == Language::Arabic {
                        format!("{} برنامج/عملية", f.top_processes.len())
                    } else {
                        format!("{} processes", f.top_processes.len())
                    }
                } else {
                    tr_logical(lang, "Scanning apps...", "جارٍ فحص البرامج...").to_owned()
                },
            ),
            ScreenTab::BottleneckAnalyzer => (
                if adv {
                    TextKey::BottleneckHeading.logical(lang)
                } else {
                    tr_logical(lang, "Performance Bottlenecks", "تحليل اختناق الأداء")
                },
                if adv {
                    tr_logical(
                        lang,
                        "Highlights whether CPU threads, GPU utilization, memory commit, or storage I/O show sustained saturation.",
                        "يوضح بأسلوب مبسط هل يظهر تشبع مستمر في خيوط المعالج أو البطاقة الرسومية أو الذاكرة أو القرص.",
                    )
                } else {
                    tr_logical(
                        lang,
                        "Shows whether your CPU, GPU, or RAM is currently limiting performance.",
                        "يوضح لك هل المعالج أم كرت الشاشة أم الذاكرة هو ما يحدّ من الأداء حالياً.",
                    )
                },
                SeverityTone::Info,
                if let Some(f) = latest {
                    format!("CPU {:.0}%", f.cpu_total_pct)
                } else {
                    tr_logical(lang, "Waiting for samples", "بانتظار العينات").to_owned()
                },
            ),
            ScreenTab::HistoricalTimeline => (
                if adv {
                    TextKey::HistHeading.logical(lang)
                } else {
                    tr_logical(lang, "History Timeline", "السجل الزمني")
                },
                if adv {
                    tr_logical(
                        lang,
                        "Reviews persisted multi-hour BlackBox telemetry history and detects recording gaps accurately.",
                        "يعرض السجل التاريخي المحفوظ في الصندوق الأسود ويميز فجوات التوقف بدقة.",
                    )
                } else {
                    tr_logical(
                        lang,
                        "Review how your CPU, GPU, memory, and disk performed over time.",
                        "استعرض أداء المعالج وكرت الشاشة والذاكرة والقرص خلال الساعات الماضية.",
                    )
                },
                SeverityTone::Info,
                if !adv {
                    if is_ar {
                        format!("{} نقطة مسجلة", self.history.len())
                    } else {
                        format!("{} recorded points", self.history.len())
                    }
                } else if is_ar {
                    format!(
                        "{} إطار | قاعدة البيانات {} KB",
                        self.history.len(),
                        self.store.file_size_kb()
                    )
                } else {
                    format!(
                        "{} frames | DB {} KB",
                        self.history.len(),
                        self.store.file_size_kb()
                    )
                },
            ),
            ScreenTab::AiAssistant => (
                TextKey::AiHeading.logical(lang),
                tr_logical(
                    lang,
                    "Optional, opt-in AI helper that summarizes local findings only when Safe Mode is off and you click send.",
                    "مساعد اختياري يعمل بموافقتك الصريحة فقط لتلخيص النتائج المحلية عندما يكون الوضع الآمن مغلقاً.",
                ),
                if self.settings.effective_safe_mode() || !self.settings.ai_assistant_enabled {
                    SeverityTone::Ok
                } else {
                    SeverityTone::Info
                },
                if self.settings.effective_safe_mode() {
                    tr_logical(lang, "Blocked by Safe Mode", "معطّل بالوضع الآمن").to_owned()
                } else if self.settings.ai_assistant_enabled {
                    tr_logical(lang, "Opt-In Enabled", "مفعّل بإذنك").to_owned()
                } else {
                    tr_logical(lang, "Opt-In Disabled (Offline)", "معطّل افتراضياً (محلي)").to_owned()
                },
            ),
            ScreenTab::ReportCenter => (
                TextKey::ReportsHeading.logical(lang),
                tr_logical(
                    lang,
                    "Export clean JSON diagnostics or self-contained HTML reports with optional PII redaction.",
                    "تصدير تقارير JSON منظمة أو تقارير HTML شاملة مع خيار إخفاء المعلومات الشخصية تلقائياً.",
                ),
                if self.settings.redact_pii_on_export {
                    SeverityTone::Ok
                } else {
                    SeverityTone::Warn
                },
                if self.settings.redact_pii_on_export {
                    tr_logical(lang, "PII Redaction ON", "إخفاء الهوية مفعّل").to_owned()
                } else {
                    tr_logical(lang, "PII Redaction OFF", "إخفاء الهوية متوقف").to_owned()
                },
            ),
            ScreenTab::SettingsAndPerformance => (
                TextKey::SettingsHeading.logical(lang),
                tr_logical(
                    lang,
                    "Configure view complexity, interface scaling, polling cadence, Safe Mode, and opt-in diagnostic captures.",
                    "تخصيص وضع العرض البسيط أو المتقدم، وحجم الواجهة، ومعدل المسح، والوضع الآمن وخيارات الالتقاط.",
                ),
                if self.settings.effective_safe_mode() {
                    SeverityTone::Ok
                } else {
                    SeverityTone::Info
                },
                format!(
                    "{} | {}",
                    self.settings.view_mode.label(lang),
                    match self.settings.language {
                        Language::English => "English",
                        Language::Arabic => "العربية",
                    }
                ),
            ),
            ScreenTab::GamePerformanceDetective => return,
        };

        rtl::page_header_card(ui, lang, title, purpose, status_tone, &status_badge);
        ui.add_space(6.0);

        if matches!(
            tab,
            ScreenTab::CommandCenter
                | ScreenTab::CpuDetective
                | ScreenTab::GpuDetective
                | ScreenTab::RamDetective
                | ScreenTab::SsdStorageHealth
        ) {
            return;
        }

        if !self.settings.view_mode.is_advanced() {
            let (performing, detected, next_step, guide_tone) = match tab {
                ScreenTab::CommandCenter => (
                    if finding_count == 0 {
                        tr_logical(
                            lang,
                            "Normal — no active warnings or confirmed faults",
                            "طبيعي — لا توجد تحذيرات نشطة أو أعطال مؤكدة",
                        )
                        .to_owned()
                    } else if is_ar {
                        format!("توجد {finding_count} ملاحظات تشخيصية تستحق المراجعة أدناه")
                    } else {
                        format!("{finding_count} diagnostic finding(s) flagged below for review")
                    },
                    if let Some(first) = self.findings.first() {
                        if is_ar {
                            first.title_ar.clone()
                        } else {
                            first.title_en.clone()
                        }
                    } else if let Some(f) = latest {
                        if is_ar {
                            format!(
                                "عينة حية: المعالج {:.0}%، الذاكرة {}/{} MB، {} حدث محمّل.",
                                f.cpu_total_pct,
                                f.memory.in_use_physical_mb,
                                f.memory.total_physical_mb,
                                self.events.len()
                            )
                        } else {
                            format!(
                                "Live sample: CPU {:.0}%, RAM {}/{} MB, {} Windows events loaded.",
                                f.cpu_total_pct,
                                f.memory.in_use_physical_mb,
                                f.memory.total_physical_mb,
                                self.events.len()
                            )
                        }
                    } else {
                        tr_logical(
                            lang,
                            "Waiting for first collector telemetry frame.",
                            "بانتظار وصول أول عينة قياس من النظام.",
                        )
                        .to_owned()
                    },
                    tr_logical(
                        lang,
                        "Open Tab 15 for game FPS/stutters, or review any finding card below in read-only safety.",
                        "انتقل للتبويب 15 لمراقبة إطارات الألعاب وتقطيعها، أو راجع أي بطاقة ملاحظة أدناه بأمان تام.",
                    )
                    .to_owned(),
                    status_tone,
                ),
                ScreenTab::FreezeCrashDetective => (
                    if crit_events == 0 {
                        tr_logical(
                            lang,
                            "Normal — no recent critical crash or hang markers",
                            "طبيعي — لم يُرصد عطل أو توقف حرج مؤخراً",
                        )
                        .to_owned()
                    } else if is_ar {
                        format!("{crit_events} أحداث خطأ/حرجة في نافذة البحث")
                    } else {
                        format!("{crit_events} critical/error Windows event(s) in window")
                    },
                    if crit_events == 0 {
                        tr_logical(
                            lang,
                            "No confirmed system crash logged in loaded Windows events.",
                            "لا يوجد عطل نظام مؤكد مسجل في الأحداث المحمّلة.",
                        )
                        .to_owned()
                    } else {
                        tr_logical(
                            lang,
                            "Critical Windows event entries require timestamp verification.",
                            "توجد سجلات أحداث حرجة تتطلب مراجعة التوقيت.",
                        )
                        .to_owned()
                    },
                    tr_logical(
                        lang,
                        "Verify event timestamps match an actual freeze/reboot before concluding a hardware fault.",
                        "تأكد من تطابق توقيت الحدث مع توقيت التجمد الفعلي قبل الاستنتاج بوجود عطل عتادي.",
                    )
                    .to_owned(),
                    status_tone,
                ),
                ScreenTab::SettingsAndPerformance => (
                    if self.settings.effective_safe_mode() {
                        tr_logical(
                            lang,
                            "Safe Mode active — strict read-only monitoring",
                            "الوضع الآمن نشط — مراقبة للقراءة فقط",
                        )
                    } else {
                        tr_logical(
                            lang,
                            "Settings configured and active",
                            "الإعدادات مهيّأة ونشطة",
                        )
                    }
                    .to_owned(),
                    tr_logical(
                        lang,
                        "Configure language, system tray startup, automatic game FPS capture, CPU temperature sensor, and updates below.",
                        "يمكنك ضبط اللغة والتشغيل الصامت في شريط النظام وتسجيل فريمات الألعاب التلقائي ومستشعر حرارة المعالج والتحديثات أدناه.",
                    )
                    .to_owned(),
                    tr_logical(
                        lang,
                        "Switch to Advanced View in the top bar anytime to unlock raw technical controls and retention policies.",
                        "بدّل إلى «العرض المتقدم» من الشريط العلوي في أي وقت لإظهار الخيارات التقنية المتقدمة وسياسات الاحتفاظ.",
                    )
                    .to_owned(),
                    status_tone,
                ),
                ScreenTab::GamePerformanceDetective => unreachable!(),
                _ => {
                    let ev_sum = if let Some(f) = latest {
                        let ram_pct = (f.memory.in_use_physical_mb as f64
                            / f.memory.total_physical_mb.max(1) as f64)
                            * 100.0;
                        if is_ar {
                            format!(
                                "المعالج {:.1}% | الذاكرة {:.0}% | {} عملية | {} قرص",
                                f.cpu_total_pct,
                                ram_pct,
                                f.top_processes.len(),
                                f.storage_health.len()
                            )
                        } else {
                            format!(
                                "CPU {:.1}% | RAM {:.0}% | {} processes | {} storage devices",
                                f.cpu_total_pct,
                                ram_pct,
                                f.top_processes.len(),
                                f.storage_health.len()
                            )
                        }
                    } else {
                        tr_logical(
                            lang,
                            "Waiting for first telemetry sample.",
                            "بانتظار وصول أول عينة قياس.",
                        )
                        .to_owned()
                    };
                    (
                        if finding_count == 0 {
                            tr_logical(
                                lang,
                                "Metrics within healthy range",
                                "المؤشرات ضمن الوضع الطبيعي",
                            )
                            .to_owned()
                        } else {
                            status_badge.clone()
                        },
                        if finding_count == 0 && crit_events == 0 {
                            ev_sum
                        } else if is_ar {
                            format!("نتائج النظام: {finding_count} | أحداث حرجة محمّلة: {crit_events}")
                        } else {
                            format!(
                                "System findings: {finding_count} | Critical events loaded: {crit_events}"
                            )
                        },
                        tr_logical(
                            lang,
                            "Switch to Advanced View in the top bar anytime if you want full raw diagnostic tables.",
                            "يمكنك التبديل إلى «العرض المتقدم» من الشريط العلوي في أي وقت لرؤية الجداول الخام الكاملة.",
                        )
                        .to_owned(),
                        status_tone,
                    )
                }
            };

            rtl::compact_status_action_card(
                ui,
                lang,
                guide_tone,
                &performing,
                &detected,
                Some(&next_step),
            );
            ui.add_space(6.0);
        }
    }

    pub fn render_ui_frame_for_test(&mut self, ctx: &egui::Context) {
        crate::diagnostics::crash_log::update_crash_breadcrumbs(
            crate::diagnostics::crash_log::CrashBreadcrumbs {
                active_tab: format!("{:?}", self.active_tab),
                active_subpage: format!("{:?}", self.game_detective.active_subpage),
                language: format!("{:?}", self.settings.language),
                view_mode: format!("{:?}", self.settings.view_mode),
                safe_mode: self.settings.effective_safe_mode(),
                compare_session_a_id: self.game_detective.compare_session_a_id.clone(),
                compare_session_b_id: self.game_detective.compare_session_b_id.clone(),
                viewed_saved_session_id: self
                    .game_detective
                    .viewed_saved_session
                    .as_ref()
                    .map(|r| r.summary.session_id.clone()),
            },
        );
        self.drain_incoming_channels();

        // Apply Configurable Interface Scaling (Priority 7)
        ctx.set_zoom_factor(self.settings.ui_scale);

        if !self.headless_test_mode && self.main_window_hwnd.is_none() {
            if let Some(hwnd) = crate::windows::find_own_main_window_hwnd() {
                self.main_window_hwnd = Some(hwnd);
                if let Some(tray) = &self.tray {
                    tray.set_main_hwnd(hwnd);
                }
            }
        }

        if let Some(tray) = &self.tray {
            let mut restore_from_tray = false;
            let mut quit_from_tray = false;
            for action in tray.poll_actions() {
                match action {
                    crate::windows::startup_tray::TrayAction::Show => {
                        restore_from_tray = true;
                    }
                    crate::windows::startup_tray::TrayAction::Quit => {
                        quit_from_tray = true;
                    }
                }
            }
            if quit_from_tray {
                self.hidden_in_tray = false;
                self.initial_tray_hide_frames = 0;
                self.tray_hide_grace_until = None;
                self.force_exit = true;
                tray.set_hidden_pump_active(false);
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                tray.trigger_hidden_wakeup();
            } else if restore_from_tray {
                self.hidden_in_tray = false;
                self.initial_tray_hide_frames = 0;
                self.tray_hide_grace_until = None;
                if self.status_banner.is_tray_hidden_notice() {
                    self.status_banner = if self.settings.effective_safe_mode() {
                        StatusBanner::default_safe_mode()
                    } else {
                        StatusBanner::default_ready()
                    };
                }
                tray.set_hidden_pump_active(false);
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                if let Some(hwnd) = self.main_window_hwnd {
                    crate::windows::show_and_focus_window_handle(hwnd);
                }
                ctx.request_repaint();
            }
        }

        // eframe 0.29 unconditionally calls `window.set_visible(true)` inside `post_rendering()`
        // on the very first rendered frame (ignoring `ViewportBuilder::with_visible(false)`).
        // Enforce `Visible(false)` + native `SW_HIDE` across the initial startup frames so
        // `--minimized` / `--tray` launches remain strictly hidden (`IsWindowVisible == false`).
        if self.hidden_in_tray && self.initial_tray_hide_frames > 0 {
            let step = self.initial_tray_hide_frames;
            self.initial_tray_hide_frames = step.saturating_sub(1);
            // Frame 1 (`step == 2`): queue `ViewportCommand::Visible(false)` so `handle_viewport_output`
            // immediately counteracts `eframe::post_rendering`'s first-frame `window.set_visible(true)`.
            // Frame 2 (`step == 1`): enforce native `SW_HIDE` only if somehow still visible so we do
            // not schedule another `request_repaint_of` spin once cleanly hidden.
            if step >= 2 {
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            }
            if let Some(hwnd) = self.main_window_hwnd {
                if crate::windows::is_window_handle_visible(hwnd) {
                    crate::windows::hide_window_handle(hwnd);
                }
            }
            if let Some(tray) = &self.tray {
                tray.set_hidden_pump_active(true);
            }
        }

        // Once the initial hide / close-to-tray grace period has settled, detect when another
        // single-instance launch restored our hidden tray window via Win32 `ShowWindow(SW_SHOW)`
        // (even if Windows focus-stealing rules did not grant `focused == Some(true)`), and
        // un-suspend UI painting immediately.
        let hide_grace_active = self
            .tray_hide_grace_until
            .is_some_and(|until| std::time::Instant::now() < until);
        if self.hidden_in_tray && self.initial_tray_hide_frames == 0 && !hide_grace_active {
            let externally_restored = if let Some(hwnd) = self.main_window_hwnd {
                crate::windows::is_window_handle_visible(hwnd)
            } else {
                ctx.input(|i| i.viewport().focused == Some(true))
            };
            if externally_restored {
                self.hidden_in_tray = false;
                self.tray_hide_grace_until = None;
                if self.status_banner.is_tray_hidden_notice() {
                    self.status_banner = if self.settings.effective_safe_mode() {
                        StatusBanner::default_safe_mode()
                    } else {
                        StatusBanner::default_ready()
                    };
                }
                if let Some(tray) = &self.tray {
                    tray.set_hidden_pump_active(false);
                }
                // Keep winit's cached WindowFlags::VISIBLE in sync after an external Win32 ShowWindow.
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                ctx.request_repaint();
            }
        }

        let close_requested = ctx.input(|i| i.viewport().close_requested());
        if should_intercept_close_to_tray(
            close_requested,
            self.settings.allows_background_tray(),
            self.tray.is_some(),
            self.force_exit,
        ) {
            self.hidden_in_tray = true;
            self.initial_tray_hide_frames = 0;
            self.tray_hide_grace_until =
                Some(std::time::Instant::now() + Duration::from_millis(600));
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            if let Some(hwnd) = self.main_window_hwnd {
                crate::windows::hide_window_handle(hwnd);
            }
            if let Some(tray) = &self.tray {
                tray.set_hidden_pump_active(true);
            }
            self.status_banner = StatusBanner::tray_hidden_notice();
        }

        // Always keep update-checker polling and safe self-update exit active even while the
        // window is minimized, and set `force_exit = true` so Minimize-to-Tray never blocks
        // closing the app when a verified update is ready to install.
        self.update_checker
            .sync_safe_mode(self.settings.effective_safe_mode());
        let update_poll_busy = self.update_checker.poll();
        let essential_apps_changed = self.essential_apps.poll_background();
        let essential_apps_busy = essential_apps_changed
            || self.essential_apps.is_scanning()
            || self.essential_apps.is_busy();
        if self.update_checker.take_ready_to_exit_for_update() && !self.headless_test_mode {
            self.hidden_in_tray = false;
            self.initial_tray_hide_frames = 0;
            self.tray_hide_grace_until = None;
            self.force_exit = true;
            if let Some(tray) = &self.tray {
                tray.set_hidden_pump_active(false);
                tray.trigger_hidden_wakeup();
            }
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }

        if let Some(tray) = &self.tray {
            tray.set_hidden_pump_active(self.hidden_in_tray && !self.force_exit);
            tray.set_hidden_pump_fast(
                self.game_detective.live_capture_handle.is_some()
                    || self.update_checker.is_updating()
                    || update_poll_busy,
            );
            tray.set_language_arabic(self.settings.language == Language::Arabic);
        }

        let intervals = self.settings.active_intervals();
        let is_minimized =
            self.hidden_in_tray || ctx.input(|i| i.viewport().minimized.unwrap_or(false));
        if is_minimized && self.settings.suspend_ui_when_minimized {
            // While hidden (`SW_HIDE`) with our native Win32 tray active, DO NOT call
            // `ctx.request_repaint_after(...)` because `eframe 0.29` switches winit to
            // `ControlFlow::Poll` when a hidden window's `RedrawWindow` timer expires.
            // Our native tray's low-overhead Win32 `WM_TIMER` pumps `WM_PAINT` cleanly
            // while keeping the event loop in `ControlFlow::Wait` (~0.02% CPU).
            if !(self.hidden_in_tray && self.tray.is_some()) {
                let wakeup = if self.game_detective.live_capture_handle.is_some()
                    || self.update_checker.is_updating()
                    || update_poll_busy
                {
                    std::time::Duration::from_millis(250).min(intervals.ui_repaint_minimized)
                } else {
                    intervals.ui_repaint_minimized
                };
                ctx.request_repaint_after(wakeup);
            }
            return;
        } else {
            let repaint_dur = if self.game_detective.live_capture_handle.is_some()
                || self.update_checker.is_updating()
                || update_poll_busy
            {
                std::time::Duration::from_millis(250).min(intervals.ui_repaint_active)
            } else {
                intervals.ui_repaint_active
            };
            ctx.request_repaint_after(repaint_dur);
        }

        if self.optimizer_ui.poll_async_jobs() || essential_apps_busy {
            ctx.request_repaint_after(std::time::Duration::from_millis(180));
        }

        let lang = self.settings.language;

        // Global intuitive keyboard shortcuts (`Esc` closes active modals or clears active search;
        // `Ctrl+F` focuses the active screen's search field).
        let (esc_pressed, ctrl_f_pressed) = ctx.input(|i| {
            (
                i.key_pressed(egui::Key::Escape),
                i.modifiers.command && i.key_pressed(egui::Key::F),
            )
        });
        if esc_pressed {
            let mut handled = false;
            if self.welcome_guide_reopen_requested {
                self.welcome_guide_reopen_requested = false;
                self.welcome_guide_restart_confirm_armed = false;
                handled = true;
            } else if !self.settings.welcome_guide_completed && !self.headless_test_mode {
                self.settings.welcome_guide_completed = true;
                let _ = self.settings.save_to_disk();
                handled = true;
            } else if self.optimizer_ui.dismiss_active_modal() {
                handled = true;
            } else if self.essential_apps.pending_delete_confirm_id.is_some()
                || self.essential_apps.pending_gaming_warning_confirm
            {
                self.essential_apps.pending_delete_confirm_id = None;
                self.essential_apps.pending_gaming_warning_confirm = false;
                handled = true;
            }
            if !handled {
                match self.active_area {
                    AppArea::Optimizer => match self.optimizer_ui.sub_view {
                        OptimizerSubView::Tweaks => self.optimizer_ui.search_query.clear(),
                        OptimizerSubView::Profiles => {
                            self.optimizer_ui.profiles.search_query.clear()
                        }
                        OptimizerSubView::Benchmark => {
                            self.optimizer_ui.benchmark.game_filter_query.clear()
                        }
                        _ => {}
                    },
                    AppArea::EssentialApps => self.essential_apps.search_query.clear(),
                    AppArea::Detective => match self.active_tab {
                        ScreenTab::ProcessExplorer => self.process_search.clear(),
                        ScreenTab::FreezeCrashDetective => self.crash_search.clear(),
                        ScreenTab::GamePerformanceDetective => {
                            self.game_detective.history_search_query.clear()
                        }
                        _ => {}
                    },
                    AppArea::Recovery => {}
                }
            }
        }
        if ctrl_f_pressed {
            let target_id: Option<&'static str> = match self.active_area {
                AppArea::Optimizer => match self.optimizer_ui.sub_view {
                    OptimizerSubView::Tweaks => Some("pcdx_search_optimizer"),
                    OptimizerSubView::Profiles => Some("pcdx_search_profiles"),
                    OptimizerSubView::Benchmark => Some("pcdx_search_benchmark"),
                    _ => None,
                },
                AppArea::EssentialApps => Some("pcdx_search_essential_apps"),
                AppArea::Detective => match self.active_tab {
                    ScreenTab::ProcessExplorer => Some("pcdx_search_processes"),
                    ScreenTab::FreezeCrashDetective => Some("pcdx_search_crashes"),
                    ScreenTab::GamePerformanceDetective => Some("pcdx_search_game_history"),
                    _ => None,
                },
                AppArea::Recovery => None,
            };
            if let Some(id_key) = target_id {
                ctx.memory_mut(|m| m.request_focus(egui::Id::new(id_key)));
            }
        }

        let adv_view = self.settings.view_mode.is_advanced();

        // Top Bar: Directional Primary Leading Nav (LEFT in EN LTR, RIGHT in AR RTL) +
        // Opposite-Corner Isolated Language Switcher & Single Update Notification Badge
        let top_bar_frame = egui::Frame::side_top_panel(&ctx.style())
            .fill(Palette::BG_SIDEBAR)
            .stroke(egui::Stroke::new(1.0, Palette::BORDER_SUBTLE));
        let is_ar = lang == Language::Arabic;
        let leading_layout = if is_ar {
            Layout::right_to_left(Align::Center)
        } else {
            Layout::left_to_right(Align::Center)
        };
        let opposite_corner_layout = if is_ar {
            Layout::left_to_right(Align::Center)
        } else {
            Layout::right_to_left(Align::Center)
        };
        let available_update_tag = self
            .update_checker
            .available_release()
            .map(|r| r.tag_name.clone());
        let smart_ind = if self.active_tab != ScreenTab::GamePerformanceDetective {
            let top_now_ms = self
                .history
                .back()
                .map(|f| f.timestamp_unix_ms)
                .unwrap_or_else(|| chrono::Utc::now().timestamp_millis());
            self.game_detective
                .smart_auto_indicators(&self.settings, lang, top_now_ms)
        } else {
            Vec::new()
        };
        let min_top_bar_h = if adv_view { 64.0 } else { 36.0 };

        egui::TopBottomPanel::top("top_header_bar")
            .frame(top_bar_frame)
            .min_height(min_top_bar_h)
            .show(ctx, |ui| {
                ui.add_space(4.0);
                ui.spacing_mut().item_spacing.x = 5.0;
                ui.spacing_mut().button_padding = egui::vec2(7.0, 4.0);
                let panel_rect = ui.max_rect();
                let mut nav_detective_rect = egui::Rect::NOTHING;
                let mut nav_optimizer_rect = egui::Rect::NOTHING;
                let mut nav_essential_apps_rect = egui::Rect::NOTHING;
                let mut nav_settings_rect = egui::Rect::NOTHING;
                let mut lang_switch_rect = egui::Rect::NOTHING;
                let mut update_pill_rect: Option<egui::Rect> = None;

                let mut corner_rendered_inline = false;
                let mut smart_ind_rendered_inline = false;
                let min_corner_width = if available_update_tag.is_some() {
                    520.0
                } else {
                    365.0
                };

                let mut jump_to_settings = false;
                let mut switch_lang_clicked: Option<Language> = None;
                let mut selected_view_mode: Option<UiViewMode> = None;

                let settings_selected = self.active_area == AppArea::Detective
                    && self.active_tab == ScreenTab::SettingsAndPerformance;
                let settings_tip = tr_logical(
                    lang,
                    "Settings — Language, software updates, tray integration, and safety",
                    "الإعدادات — اللغة وتحديثات التطبيق وشريط النظام وإعدادات السلامة",
                );

                let row_h = ui.spacing().interact_size.y.max(28.0);
                // Row 1: Leading Primary Modes (Detective | Optimizer | Essential Apps + Auto Monitoring)
                //      | Trailing Controls (Simple View | Advanced View | Gear Settings | Language Switcher)
                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width(), row_h),
                    leading_layout,
                    |ui| {
                    let sidebar_tip = tr_logical(
                        lang,
                        "Collapse or expand the navigation sidebar",
                        "طي أو توسيع القائمة الجانبية للتنقل",
                    );
                    if rtl::button_styled_with_min_width(
                        ui,
                        lang,
                        ButtonVariant::Icon,
                        "☰",
                        self.settings.sidebar_compact,
                        true,
                        Some(sidebar_tip),
                        None,
                        Some(28.0),
                    )
                    .clicked()
                    {
                        self.settings.sidebar_compact = !self.settings.sidebar_compact;
                    }

                    ui.label(
                        RichText::new("PC Detective")
                            .size(15.5)
                            .color(Palette::ACCENT_CYAN)
                            .strong(),
                    );

                    ui.separator();
                    let detective_selected = self.active_area == AppArea::Detective
                        && self.active_tab != ScreenTab::SettingsAndPerformance;
                    let det_resp = rtl::button_styled_with_min_width(
                        ui,
                        lang,
                        ButtonVariant::Tab,
                        AppArea::Detective.label_logical(lang),
                        detective_selected,
                        true,
                        Some(AppArea::Detective.tooltip_logical(lang)),
                        None,
                        Some(64.0),
                    );
                    nav_detective_rect = det_resp.rect;
                    if det_resp.clicked() {
                        if self.active_area != AppArea::Detective {
                            self.optimizer_ui.release_transient_caches();
                        }
                        self.active_area = AppArea::Detective;
                        if self.active_tab == ScreenTab::SettingsAndPerformance {
                            self.active_tab = ScreenTab::CommandCenter;
                        }
                    }

                    let optimizer_selected =
                        matches!(self.active_area, AppArea::Optimizer | AppArea::Recovery);
                    let opt_resp = rtl::button_styled_with_min_width(
                        ui,
                        lang,
                        ButtonVariant::Tab,
                        AppArea::Optimizer.label_logical(lang),
                        optimizer_selected,
                        true,
                        Some(AppArea::Optimizer.tooltip_logical(lang)),
                        None,
                        Some(68.0),
                    );
                    nav_optimizer_rect = opt_resp.rect;
                    if opt_resp.clicked() {
                        self.active_area = AppArea::Optimizer;
                    }

                    let apps_selected = self.active_area == AppArea::EssentialApps;
                    let apps_resp = rtl::button_styled_with_min_width(
                        ui,
                        lang,
                        ButtonVariant::Tab,
                        AppArea::EssentialApps.label_logical(lang),
                        apps_selected,
                        true,
                        Some(AppArea::EssentialApps.tooltip_logical(lang)),
                        None,
                        Some(96.0),
                    );
                    nav_essential_apps_rect = apps_resp.rect;
                    if apps_resp.clicked() {
                        if self.active_area == AppArea::Optimizer {
                            self.optimizer_ui.release_transient_caches();
                        }
                        self.active_area = AppArea::EssentialApps;
                    }

                    if !adv_view
                        && !smart_ind.is_empty()
                        && ui.available_width() > min_corner_width + 140.0
                    {
                        smart_ind_rendered_inline = true;
                        ui.separator();
                        for (tone, text) in &smart_ind {
                            rtl::pill(ui, lang, *tone, text);
                        }
                    }

                    // Trailing Controls Side: [Update?] [Simple View] [Advanced View] [Gear Settings] [Language Switcher]
                    if ui.available_width() >= min_corner_width {
                        corner_rendered_inline = true;
                        ui.allocate_ui_with_layout(
                            egui::vec2(ui.available_width(), row_h),
                            opposite_corner_layout,
                            |ui| {
                            let (switch_lang, switch_label) = match lang {
                                Language::English => (Language::Arabic, TextKey::SwitchToArabic.ar()),
                                Language::Arabic => (Language::English, TextKey::SwitchToEnglish.en()),
                            };
                            let switch_tip = tr_logical(
                                lang,
                                "Switch interface language between English (LTR) and Arabic (RTL)",
                                "تبديل لغة الواجهة بين العربية (RTL) والإنجليزية (LTR)",
                            );
                            let lang_btn = egui::Button::new(
                                rtl::rich(switch_lang, switch_label)
                                    .size(12.5)
                                    .strong()
                                    .color(Color32::from_rgb(224, 246, 255)),
                            )
                            .fill(Color32::from_rgb(18, 33, 49))
                            .stroke(egui::Stroke::new(1.2, Palette::ACCENT_CYAN))
                            .rounding(egui::Rounding::same(8.0))
                            .wrap_mode(egui::TextWrapMode::Extend)
                            .min_size(egui::vec2(114.0, 26.0));
                            let lang_resp = ui
                                .add(lang_btn)
                                .on_hover_text(rtl::tooltip_job(ui, lang, switch_tip));
                            lang_switch_rect = lang_resp.rect;
                            if lang_resp.clicked() {
                                switch_lang_clicked = Some(switch_lang);
                            }

                            // Crisp vector Gear Icon button for Settings
                            let gear_resp = paint_settings_gear_button(
                                ui,
                                lang,
                                settings_selected,
                                settings_tip,
                            );
                            nav_settings_rect = gear_resp.rect;
                            if gear_resp.clicked() {
                                jump_to_settings = true;
                            }

                            ui.separator();

                            // In opposite_corner_layout (right-to-left in EN, left-to-right in AR),
                            // emit Advanced first then Simple so visual reading order is Simple | Advanced | Gear | Lang!
                            for vm in [UiViewMode::Advanced, UiViewMode::Simple] {
                                let vm_tip = match vm {
                                    UiViewMode::Simple => tr_logical(
                                        lang,
                                        "Clean everyday view focused on clear answers",
                                        "عرض مبسط يركّز على النتائج الواضحة دون تعقيد",
                                    ),
                                    UiViewMode::Advanced => tr_logical(
                                        lang,
                                        "Full technical telemetry, PIDs, paths, and sampling controls",
                                        "العرض المتقدم مع القياسات الفنية والمعرّفات وإعدادات المسح",
                                    ),
                                };
                                if rtl::button_styled_with_min_width(
                                    ui,
                                    lang,
                                    ButtonVariant::Tab,
                                    vm.label(lang),
                                    self.settings.view_mode == vm,
                                    true,
                                    Some(vm_tip),
                                    None,
                                    Some(56.0),
                                )
                                .clicked()
                                {
                                    selected_view_mode = Some(vm);
                                }
                            }

                            if let Some(ref tag) = available_update_tag {
                                ui.add_space(6.0);
                                let upd_label = if is_ar {
                                    format!("تحديث متاح: {tag}")
                                } else {
                                    format!("Update Available: {tag}")
                                };
                                let upd_btn = egui::Button::new(
                                    rtl::rich(lang, &upd_label)
                                        .size(12.0)
                                        .strong()
                                        .color(Color32::from_rgb(236, 253, 245)),
                                )
                                .fill(Color32::from_rgb(14, 72, 56))
                                .stroke(egui::Stroke::new(1.3, Color32::from_rgb(52, 211, 153)))
                                .rounding(egui::Rounding::same(8.0))
                                .wrap_mode(egui::TextWrapMode::Extend)
                                .min_size(egui::vec2(150.0, 26.0));
                                let upd_resp = ui.add(upd_btn).on_hover_text(rtl::tooltip_job(
                                    ui,
                                    lang,
                                    tr_logical(
                                        lang,
                                        "Click to view release details or install the verified update in Settings.",
                                        "اضغط لعرض تفاصيل الإصدار أو تثبيت التحديث الموثّق من الإعدادات.",
                                    ),
                                ));
                                update_pill_rect = Some(upd_resp.rect);
                                if upd_resp.clicked() {
                                    jump_to_settings = true;
                                }
                            }
                        });
                    }
                });

                // Fallback trailing controls row on ultra-narrow viewports so controls never clip
                if !corner_rendered_inline {
                    ui.add_space(3.0);
                    ui.allocate_ui_with_layout(
                        egui::vec2(ui.available_width(), row_h),
                        opposite_corner_layout,
                        |ui| {
                        let (switch_lang, switch_label) = match lang {
                            Language::English => (Language::Arabic, TextKey::SwitchToArabic.ar()),
                            Language::Arabic => (Language::English, TextKey::SwitchToEnglish.en()),
                        };
                        let switch_tip = tr_logical(
                            lang,
                            "Switch interface language between English (LTR) and Arabic (RTL)",
                            "تبديل لغة الواجهة بين العربية (RTL) والإنجليزية (LTR)",
                        );
                        let lang_btn = egui::Button::new(
                            rtl::rich(switch_lang, switch_label)
                                .size(12.5)
                                .strong()
                                .color(Color32::from_rgb(224, 246, 255)),
                        )
                        .fill(Color32::from_rgb(18, 33, 49))
                        .stroke(egui::Stroke::new(1.2, Palette::ACCENT_CYAN))
                        .rounding(egui::Rounding::same(8.0))
                        .wrap_mode(egui::TextWrapMode::Extend)
                        .min_size(egui::vec2(114.0, 26.0));
                        let lang_resp = ui
                            .add(lang_btn)
                            .on_hover_text(rtl::tooltip_job(ui, lang, switch_tip));
                        lang_switch_rect = lang_resp.rect;
                        if lang_resp.clicked() {
                            switch_lang_clicked = Some(switch_lang);
                        }

                        let gear_resp = paint_settings_gear_button(
                            ui,
                            lang,
                            settings_selected,
                            settings_tip,
                        );
                        nav_settings_rect = gear_resp.rect;
                        if gear_resp.clicked() {
                            jump_to_settings = true;
                        }

                        ui.separator();

                        for vm in [UiViewMode::Advanced, UiViewMode::Simple] {
                            if rtl::button_styled_with_min_width(
                                ui,
                                lang,
                                ButtonVariant::Tab,
                                vm.label(lang),
                                self.settings.view_mode == vm,
                                true,
                                None,
                                None,
                                Some(56.0),
                            )
                            .clicked()
                            {
                                selected_view_mode = Some(vm);
                            }
                        }

                        if let Some(ref tag) = available_update_tag {
                            ui.add_space(6.0);
                            let upd_label = if is_ar {
                                format!("تحديث متاح: {tag}")
                            } else {
                                format!("Update Available: {tag}")
                            };
                            let upd_btn = egui::Button::new(
                                rtl::rich(lang, &upd_label)
                                    .size(12.0)
                                    .strong()
                                    .color(Color32::from_rgb(236, 253, 245)),
                            )
                            .fill(Color32::from_rgb(14, 72, 56))
                            .stroke(egui::Stroke::new(1.3, Color32::from_rgb(52, 211, 153)))
                            .rounding(egui::Rounding::same(8.0))
                            .wrap_mode(egui::TextWrapMode::Extend)
                            .min_size(egui::vec2(150.0, 26.0));
                            let upd_resp = ui.add(upd_btn).on_hover_text(rtl::tooltip_job(
                                ui,
                                lang,
                                tr_logical(
                                    lang,
                                    "Open Settings -> Software Updates",
                                    "افتح الإعدادات ← تحديثات البرنامج",
                                ),
                            ));
                            update_pill_rect = Some(upd_resp.rect);
                            if upd_resp.clicked() {
                                jump_to_settings = true;
                            }
                        }
                    });
                }

                if let Some(vm) = selected_view_mode {
                    self.settings.view_mode = vm;
                    if vm == UiViewMode::Simple
                        && !self.game_detective.active_subpage.is_simple_primary()
                    {
                        self.game_detective.active_subpage = GameSubPage::LiveFpsMonitor;
                    }
                }

                // Row 2: Active Smart Auto status pills (when not inline on Row 1) and/or Advanced View controls.
                // Kept on a dedicated strip below Row 1 so status/mode pills never crowd or blend into the corner language switcher.
                let show_smart_row2 = !smart_ind.is_empty() && !smart_ind_rendered_inline;
                if adv_view || show_smart_row2 {
                    ui.add_space(3.0);
                    ui.allocate_ui_with_layout(
                        egui::vec2(ui.available_width(), ui.spacing().interact_size.y.max(24.0)),
                        leading_layout,
                        |ui| {
                            if show_smart_row2 {
                                for (tone, text) in &smart_ind {
                                    rtl::pill(ui, lang, *tone, text);
                                }
                                if adv_view {
                                    ui.separator();
                                }
                            }
                            if !adv_view {
                                return;
                            }

                        if let Some(latest) = self.history.back() {
                            let oh = &latest.self_overhead;
                            let summary = if lang == Language::Arabic {
                                format!(
                                    "الاستهلاك: {:.2}% | {:.0} MB | {} KB ({} μs)",
                                    oh.app_cpu_pct,
                                    oh.app_working_set_mb,
                                    oh.db_size_kb,
                                    oh.collection_duration_us
                                )
                            } else {
                                format!(
                                    "Overhead: {:.2}% | {:.1} MB | {} KB ({} tx) | {} μs",
                                    oh.app_cpu_pct,
                                    oh.app_working_set_mb,
                                    oh.db_size_kb,
                                    oh.db_writes_total,
                                    oh.collection_duration_us
                                )
                            };
                            rtl::small(ui, lang, &summary, Palette::ACCENT_EMERALD);
                            ui.separator();
                        }

                        let safe_active = self.settings.effective_safe_mode();
                        let safe_label = if self.settings.runtime_safe_mode_override {
                            TextKey::SafeModeLocked.logical(lang)
                        } else if safe_active {
                            TextKey::SafeModeOn.logical(lang)
                        } else {
                            TextKey::SafeModeOff.logical(lang)
                        };
                        let safe_tip = tr_logical(
                            lang,
                            "Read-only Safe Mode blocks optional diagnostic captures or changes",
                            "الوضع الآمن للقراءة فقط يمنع أي خيارات التقاط أو تعديل اختيارية",
                        );
                        let safe_disabled_reason = tr_logical(
                            lang,
                            "Locked ON by --safe-mode startup option",
                            "مقفول في وضع التشغيل عبر خيار --safe-mode",
                        );
                        if rtl::button_styled(
                            ui,
                            lang,
                            ButtonVariant::Secondary,
                            safe_label,
                            safe_active,
                            !self.settings.runtime_safe_mode_override,
                            Some(safe_tip),
                            Some(safe_disabled_reason),
                        )
                        .clicked()
                        {
                            self.settings.safe_mode = !self.settings.safe_mode;
                            self.pending_autostart_confirm = None;
                        }

                        ui.separator();
                        for (mode, key) in [
                            (PerformanceMode::Eco, TextKey::ModeEcoShort),
                            (PerformanceMode::Balanced, TextKey::ModeBalancedShort),
                            (PerformanceMode::DeepDiagnostic, TextKey::ModeDeepShort),
                        ] {
                            let selected = self.settings.mode == mode;
                            if rtl::button_styled_with_min_width(
                                ui,
                                lang,
                                ButtonVariant::Tab,
                                key.logical(lang),
                                selected,
                                true,
                                None,
                                None,
                                Some(48.0),
                            )
                            .clicked()
                            {
                                self.settings.mode = mode;
                            }
                        }
                    });
                }

                if jump_to_settings {
                    if self.active_area != AppArea::Detective {
                        self.optimizer_ui.release_transient_caches();
                    }
                    self.active_area = AppArea::Detective;
                    self.active_tab = ScreenTab::SettingsAndPerformance;
                }
                if let Some(next_lang) = switch_lang_clicked {
                    self.ephemeral_lang_override = false;
                    self.settings.language = next_lang;
                }

                self.top_bar_geometry = TopBarGeometrySnapshot {
                    panel_rect,
                    nav_detective_rect,
                    nav_optimizer_rect,
                    nav_essential_apps_rect,
                    nav_settings_rect,
                    lang_switch_rect,
                    update_pill_rect,
                };
                ui.add_space(4.0);
            });

        // Navigation Sidebar (6 Functional Groups covering all 15 Workstation Screens)
        let compact = self.settings.sidebar_compact;
        let nav_w = sidebar_width_mode(ctx.screen_rect().width(), lang, compact);
        let nav_panel = if lang == Language::Arabic {
            egui::SidePanel::right("navigation_sidebar")
                .resizable(false)
                .default_width(nav_w)
                .min_width(nav_w)
                .max_width(nav_w)
        } else {
            egui::SidePanel::left("navigation_sidebar")
                .resizable(false)
                .default_width(nav_w)
                .min_width(nav_w)
                .max_width(nav_w)
        };

        let sidebar_frame = egui::Frame::side_top_panel(&ctx.style())
            .fill(Palette::BG_SIDEBAR)
            .stroke(egui::Stroke::new(1.0, Palette::BORDER_SUBTLE));
        nav_panel.frame(sidebar_frame).show(ctx, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                ui.add_space(6.0);
                if !compact {
                    rtl::small(
                        ui,
                        lang,
                        if adv_view {
                            TextKey::AppSubtitle.logical(lang)
                        } else {
                            tr_logical(
                                lang,
                                "Safe PC Diagnostics & Optimizer",
                                "فحص وتحسين آمن لجهازك",
                            )
                        },
                        Palette::TEXT_MUTED,
                    );
                    ui.add_space(4.0);
                }
                ScrollArea::vertical()
                    .id_salt(("sidebar_scroll", self.active_area, compact, adv_view))
                    .show(ui, |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            let btn_w = (nav_w - 16.0).max(if compact { 48.0 } else { 180.0 });
                            match self.active_area {
                                AppArea::Detective => {
                                    for group in SidebarGroup::ALL {
                                        if !compact {
                                            ui.add_space(4.0);
                                            rtl::small(
                                                ui,
                                                lang,
                                                group.title_logical(lang),
                                                Palette::TEXT_MUTED,
                                            );
                                            ui.add_space(2.0);
                                        }
                                        for &tab in group.tabs() {
                                            let is_active = self.active_tab == tab;
                                            let label = tab.sidebar_label_logical(
                                                lang,
                                                self.settings.view_mode,
                                                compact,
                                            );
                                            let tip = compact.then(|| tab.logical_title(lang));
                                            if rtl::button_styled_with_min_width(
                                                ui,
                                                lang,
                                                ButtonVariant::Navigation,
                                                label,
                                                is_active,
                                                true,
                                                tip,
                                                None,
                                                Some(btn_w),
                                            )
                                            .clicked()
                                            {
                                                self.active_tab = tab;
                                            }
                                        }
                                    }
                                    // Quick Recovery link at bottom of Detective sidebar (keeps top bar uncluttered)
                                    ui.add_space(6.0);
                                    ui.separator();
                                    ui.add_space(4.0);
                                    let rec_lbl = if compact {
                                        tr_logical(lang, "Rec", "استرداد")
                                    } else {
                                        tr_logical(lang, "Recovery & Restore", "الاسترداد والاستعادة")
                                    };
                                    if rtl::button_styled_with_min_width(
                                        ui,
                                        lang,
                                        ButtonVariant::Navigation,
                                        rec_lbl,
                                        false,
                                        true,
                                        Some(tr_logical(
                                            lang,
                                            "Open integrated Recovery & Windows System Restore tools",
                                            "فتح أدوات الاسترداد المدمجة واستعادة نظام ويندوز",
                                        )),
                                        None,
                                        Some(btn_w),
                                    )
                                    .clicked()
                                    {
                                        self.active_area = AppArea::Optimizer;
                                        self.optimizer_ui.sub_view = OptimizerSubView::Tweaks;
                                        self.optimizer_ui.open_recovery_drawer();
                                    }
                                }
                                AppArea::EssentialApps => {
                                    render_essential_apps_sidebar(
                                        ui,
                                        &mut self.essential_apps,
                                        lang,
                                        compact,
                                        btn_w,
                                    );
                                }
                                AppArea::Optimizer | AppArea::Recovery => {
                                    if !self
                                        .optimizer_ui
                                        .sub_view
                                        .visible_in(self.settings.view_mode)
                                    {
                                        self.optimizer_ui.sub_view = OptimizerSubView::Tweaks;
                                    }
                                    render_optimizer_sidebar_for_view(
                                        ui,
                                        &mut self.optimizer_ui,
                                        lang,
                                        compact,
                                        btn_w,
                                        self.settings.view_mode,
                                    );
                                }
                            }
                        });
                    });
            });
        });

        // Release historical timeline cache immediately when navigating off Tab 11.
        if (self.active_area != AppArea::Detective
            || self.active_tab != ScreenTab::HistoricalTimeline)
            && self.cached_timeline_frames.is_some()
        {
            self.cached_timeline_frames = None;
        }

        // Automatically probe the protected worker / recovery boundary once on startup so Welcome
        // Guide, Settings, and Games & FPS accurately reflect readiness without visiting Optimizer first.
        // Strictly skipped while Safe Mode is active so Safe Mode stays 100% passive.
        if !self.optimizer_ui.recovery_probe_requested_once
            && !self.optimizer_ui.disable_auto_scan_for_test
            && !self.headless_test_mode
            && !self.settings.effective_safe_mode()
        {
            self.optimizer_ui.trigger_async_recovery_probe();
        }
        // Poll live recovery/setup jobs BEFORE mounting sticky bottom Apply bar so status &
        // buttons never lag by a frame, and sync verified Recovery readiness & monitoring setup.
        self.optimizer_ui.poll_live_recovery_early(ctx, lang);
        if let Some(verified_ts) = self.optimizer_ui.verified_recovery_ready_utc() {
            if self.settings.last_verified_recovery_ready_utc.as_deref() != Some(verified_ts) {
                self.settings.last_verified_recovery_ready_utc = Some(verified_ts.to_owned());
            }
        }
        if self.optimizer_ui.take_setup_monitoring_succeeded() {
            self.etw_permission_state = crate::windows::inspect_etw_monitoring_permission();
            self.game_detective.etw_permission_state = self.etw_permission_state;
            self.game_detective.live_capture_notice = None;
            self.settings.monitoring_setup_completed = true;
            self.settings.enable_automatic_session_recording();
            if self.etw_permission_state == crate::windows::EtwMonitoringPermissionState::Ready {
                self.settings.first_launch_setup_dismissed = true;
            } else if self.etw_permission_state
                == crate::windows::EtwMonitoringPermissionState::PendingSignOut
                && self.game_detective.live_capture_state == LiveCaptureState::AccessDenied
            {
                self.game_detective.smart_auto.status_reason = Some((
                    "Monitoring permission is configured! Click \"Start Live FPS Now (No Restart)\" to record FPS immediately without restarting."
                        .to_owned(),
                    "تم إعداد صلاحية المراقبة بنجاح! اضغط «بدء قياس الفريمات الآن (بدون إعادة تشغيل)» لبدء قياس الفريمات فوراً بدون إعادة تشغيل."
                        .to_owned(),
                ));
            }
        }
        if self.optimizer_ui.take_setup_thermal_sensor_succeeded() {
            self.settings.native_cpu_temp_enabled = true;
            self.settings.native_thermal_broker_enabled = true;
            let _ = self
                .channels
                .cmd_tx
                .try_send(CollectorCommand::UpdateSettings(self.settings.clone()));
            let _ = self
                .channels
                .cmd_tx
                .try_send(CollectorCommand::RefreshNativeCpuSensor);
        }
        self.game_detective.etw_permission_state = self.etw_permission_state;
        self.game_detective.worker_verified_for_instant = self.optimizer_ui.is_worker_verified();
        self.game_detective.setup_monitoring_busy = self.optimizer_ui.is_recovery_busy();
        self.optimizer_ui.host_safe_mode = self.settings.effective_safe_mode();
        self.optimizer_ui.host_headless_test_mode = self.headless_test_mode;
        if std::mem::take(&mut self.optimizer_ui.request_windows_restart_from_optimizer) {
            if self.settings.effective_safe_mode() || self.headless_test_mode {
                self.optimizer_ui.post_apply_restart_feedback = Some((
                    tr_logical(
                        lang,
                        "Windows restart is blocked in Safe Mode or test mode.",
                        "إعادة تشغيل ويندوز محظورة في الوضع الآمن أو وضع الاختبار.",
                    )
                    .to_owned(),
                    false,
                ));
            } else {
                match trigger_windows_restart_safe(lang) {
                    Ok(()) => {
                        self.optimizer_ui.post_apply_restart_feedback = Some((
                            tr_logical(
                                lang,
                                "Windows restart scheduled in 5 seconds. Saving app state…",
                                "تمت جدولة إعادة تشغيل ويندوز خلال 5 ثوانٍ. جارٍ حفظ حالة التطبيق…",
                            )
                            .to_owned(),
                            true,
                        ));
                    }
                    Err(err) => {
                        self.optimizer_ui.post_apply_restart_feedback = Some((err, false));
                    }
                }
            }
        }

        // Persistent Sticky Bottom Apply Changes Bar for Optimizer -> Tweaks
        if self.active_area == AppArea::Optimizer
            && self.optimizer_ui.sub_view == OptimizerSubView::Tweaks
        {
            let apply_bar_frame = egui::Frame::side_top_panel(&ctx.style())
                .fill(Color32::from_rgb(15, 15, 22))
                .stroke(egui::Stroke::new(1.0, Palette::BORDER_SUBTLE))
                .inner_margin(egui::Margin::symmetric(14.0, 9.0));
            egui::TopBottomPanel::bottom("optimizer_sticky_apply_bar")
                .frame(apply_bar_frame)
                .show(ctx, |ui| {
                    render_optimizer_apply_bar(ui, &mut self.optimizer_ui, lang, adv_view);
                });
            if std::mem::take(&mut self.optimizer_ui.request_pre_apply_safety_baseline) {
                let history_slice = self.history.make_contiguous();
                let power_plan = self
                    .optimizer_ui
                    .hardware
                    .as_ref()
                    .and_then(|h| h.active_power_plan.as_deref())
                    .map(str::to_owned);
                let scan_utc = self.optimizer_ui.scan_timestamp_utc.clone();
                let scan_ref = self.optimizer_ui.scan.as_ref();
                self.optimizer_ui
                    .benchmark
                    .capture_pre_apply_safety_baseline(
                        scan_ref,
                        scan_utc.as_deref(),
                        power_plan.as_deref(),
                        history_slice,
                        windows_boot_uptime_secs(),
                    );
            }
        }

        // Main Content Area (Detective 15 Tabs | Optimizer | Recovery)
        let central_frame = egui::Frame::central_panel(&ctx.style()).fill(Palette::BG_CANVAS);
        egui::CentralPanel::default()
            .frame(central_frame)
            .show(ctx, |ui| {
                let mut scroll_area = ScrollArea::vertical().id_salt((
                    "central_panel_scroll",
                    self.active_area,
                    self.active_tab as u8,
                    self.optimizer_ui.sub_view,
                    self.optimizer_ui.group_filter,
                    self.optimizer_ui.simple_category_filter,
                    self.optimizer_ui.category_filter.map(|c| c as u8),
                    self.essential_apps.category_filter,
                    self.game_detective.active_subpage,
                ));
                if let Ok(raw_y) = std::env::var("PCDX_DEMO_SCROLL_Y") {
                    if let Ok(y) = raw_y.trim().parse::<f32>() {
                        if y.is_finite() && y >= 0.0 {
                            scroll_area = scroll_area.vertical_scroll_offset(y);
                        }
                    }
                }
                scroll_area.show(ui, |ui| {
                    // Global dismissible feedback banner for export/settings/action results across all screens
                    let is_default_banner = self.status_banner.is_default;
                    let on_report_center = self.active_area == AppArea::Detective
                        && self.active_tab == ScreenTab::ReportCenter;
                    if !is_default_banner && !on_report_center {
                        let live_msg = self.localized_status_banner(lang);
                        let tone = self.status_banner.tone;
                        let (border, txt_color, pill_lbl) = match tone {
                            SeverityTone::Critical => (
                                Palette::ACCENT_ROSE,
                                Palette::ACCENT_ROSE,
                                tr_logical(lang, "Error", "خطأ"),
                            ),
                            SeverityTone::Warn => (
                                Palette::ACCENT_AMBER,
                                Palette::ACCENT_AMBER,
                                tr_logical(lang, "Notice", "تنبيه"),
                            ),
                            SeverityTone::Info | SeverityTone::Neutral => (
                                Palette::ACCENT_CYAN,
                                Palette::ACCENT_CYAN,
                                tr_logical(lang, "Notice", "تنبيه"),
                            ),
                            SeverityTone::Ok => (
                                Palette::ACCENT_EMERALD,
                                Palette::ACCENT_EMERALD,
                                tr_logical(lang, "Status", "الحالة"),
                            ),
                        };
                        let mut dismiss_banner = false;
                        card_frame()
                            .stroke(egui::Stroke::new(1.1, border))
                            .inner_margin(egui::Margin::symmetric(12.0, 8.0))
                            .show(ui, |ui| {
                                rtl::card_scope(ui, lang, |ui| {
                                    rtl::row_wrapped(ui, lang, |ui| {
                                        rtl::pill(ui, lang, tone, pill_lbl);
                                        rtl::label_colored(ui, lang, &live_msg, txt_color);
                                        if rtl::button_styled_with_min_width(
                                            ui,
                                            lang,
                                            ButtonVariant::Secondary,
                                            tr_logical(lang, "Dismiss", "إغلاق"),
                                            false,
                                            true,
                                            None,
                                            None,
                                            Some(64.0),
                                        )
                                        .clicked()
                                        {
                                            dismiss_banner = true;
                                        }
                                    });
                                });
                            });
                        if dismiss_banner {
                            self.status_banner = if self.settings.effective_safe_mode() {
                                StatusBanner::default_safe_mode()
                            } else {
                                StatusBanner::default_ready()
                            };
                        }
                        ui.add_space(6.0);
                    }
                    self.render_first_launch_permission_setup_banner(ui, lang);
                    match self.active_area {
                        AppArea::Optimizer => {
                            let host_ctx = OptimizerHostContext {
                                session_store: Some(&self.session_store),
                                latest_frame: self.history.back(),
                                recent_frames: Some(&self.history),
                                events: &self.events,
                                inventory: self.inventory.as_ref(),
                                latest_network: self.network_history.back(),
                                last_ping: self.ping_history.back(),
                                view_mode: self.settings.view_mode,
                                apply_bar_pinned_externally: true,
                            };
                            if self.auto_run_health_check_once
                                && self.optimizer_ui.scan.is_some()
                                && self.inventory.is_some()
                                && !self.optimizer_ui.health.is_checking()
                            {
                                self.auto_run_health_check_once = false;
                                let scan_clone = self.optimizer_ui.scan.clone();
                                let cat_clone = self.optimizer_ui.catalog.clone();
                                let recovery_ready = self.optimizer_ui.is_live_recovery_ready();
                                self.optimizer_ui.health.trigger_single_shot_health_check(
                                    scan_clone,
                                    cat_clone,
                                    &host_ctx,
                                    recovery_ready,
                                );
                            }
                            render_optimizer_screen_with_context(
                                ui,
                                &mut self.optimizer_ui,
                                lang,
                                &host_ctx,
                            );
                            if std::mem::take(&mut self.optimizer_ui.request_switch_to_advanced_view)
                            {
                                self.settings.view_mode = UiViewMode::Advanced;
                            }
                            if std::mem::take(
                                &mut self.optimizer_ui.request_pre_apply_safety_baseline,
                            ) {
                                let history_slice = self.history.make_contiguous();
                                let power_plan = self
                                    .optimizer_ui
                                    .hardware
                                    .as_ref()
                                    .and_then(|h| h.active_power_plan.as_deref())
                                    .map(str::to_owned);
                                let scan_utc = self.optimizer_ui.scan_timestamp_utc.clone();
                                let scan_ref = self.optimizer_ui.scan.as_ref();
                                self.optimizer_ui.benchmark.capture_pre_apply_safety_baseline(
                                    scan_ref,
                                    scan_utc.as_deref(),
                                    power_plan.as_deref(),
                                    history_slice,
                                    windows_boot_uptime_secs(),
                                );
                            }
                            if std::mem::take(
                                &mut self.optimizer_ui.benchmark.baseline_selection_changed,
                            ) {
                                self.session_store.set_benchmark_baselines(
                                    &self.optimizer_ui.benchmark.library.baseline_session_ids,
                                );
                            }
                        }
                        AppArea::EssentialApps => {
                            let active_games = self.active_gaming_gate_names();
                            let safe_mode = self.settings.effective_safe_mode();
                            render_essential_apps_screen(
                                ui,
                                &mut self.essential_apps,
                                lang,
                                safe_mode,
                                &active_games,
                            );
                        }
                        AppArea::Recovery => {
                            render_recovery_screen_with_mode(
                                ui,
                                &mut self.optimizer_ui,
                                lang,
                                self.settings.view_mode,
                            );
                        }
                        AppArea::Detective => match self.active_tab {
                            ScreenTab::CommandCenter => self.render_command_center(ui),
                            ScreenTab::LiveHardwareMonitor => self.render_live_monitor(ui),
                            ScreenTab::CpuDetective => self.render_cpu_detective(ui),
                            ScreenTab::GpuDetective => self.render_gpu_detective(ui),
                            ScreenTab::RamDetective => self.render_ram_detective(ui),
                            ScreenTab::SsdStorageHealth => self.render_storage_health(ui),
                            ScreenTab::FreezeCrashDetective => self.render_freeze_detective(ui),
                            ScreenTab::WindowsEventAnalyzer => self.render_event_analyzer(ui),
                            ScreenTab::ProcessExplorer => self.render_process_explorer(ui),
                            ScreenTab::BottleneckAnalyzer => self.render_bottleneck_analyzer(ui),
                            ScreenTab::HistoricalTimeline => self.render_historical_timeline(ui),
                            ScreenTab::AiAssistant => self.render_ai_assistant(ui),
                            ScreenTab::ReportCenter => self.render_report_center(ui),
                            ScreenTab::SettingsAndPerformance => self.render_settings(ui),
                            ScreenTab::GamePerformanceDetective => {
                                if !self.optimizer_ui.recovery_probe_requested_once
                                    && !self.optimizer_ui.disable_auto_scan_for_test
                                {
                                    self.optimizer_ui.trigger_async_recovery_probe();
                                }
                                let slice = self.history.make_contiguous();
                                let mut nav = None;
                                render_game_detective_screen_with_store(
                                    ui,
                                    &mut self.game_detective,
                                    &mut self.settings,
                                    slice,
                                    &self.events,
                                    self.event_query_meta.as_ref(),
                                    &self.channels.cmd_tx,
                                    &mut nav,
                                    Some(&mut self.session_store),
                                );
                                if std::mem::take(&mut self.game_detective.request_setup_monitoring)
                                {
                                    self.optimizer_ui.launch_setup_monitoring();
                                }
                                if self.game_detective.export_report_requested {
                                    self.game_detective.export_report_requested = false;
                                    let json_path = report_path("pc_detective_x_game_report.json");
                                    let html_path = report_path("pc_detective_x_game_report.html");
                                    let lang = self.settings.language;
                                    let (
                                        capture_source,
                                        frame_summary,
                                        gameplay_summary,
                                        correlated_spikes,
                                        correlated_episodes,
                                    ) = match &self.game_detective.frame_capture {
                                        FrameCaptureStatus::Available {
                                            source_name,
                                            summary,
                                            ..
                                        } => {
                                            let (active_sum, gp_opt, _) = self
                                                .game_detective
                                                .active_display_summary(summary.as_ref());
                                            let anchor_ms =
                                                self.game_detective.resolved_csv_anchor_ms(
                                                    self.game_detective.active_session.as_ref(),
                                                    summary.duration_s,
                                                );
                                            let eff_frames = self
                                                .game_detective
                                                .build_effective_telemetry_view(slice);
                                            let correlated = self
                                                .game_detective
                                                .active_session
                                                .as_ref()
                                                .map(|sess| {
                                                    correlate_spikes_with_telemetry(
                                                        &active_sum.spikes,
                                                        &eff_frames,
                                                        anchor_ms,
                                                        &sess.identity,
                                                    )
                                                })
                                                .unwrap_or_default();
                                            let episodes = self
                                                .game_detective
                                                .active_session
                                                .as_ref()
                                                .map(|sess| {
                                                    correlate_episodes_with_telemetry_and_events(
                                                        &active_sum.stutter_episodes,
                                                        &eff_frames,
                                                        &self.events,
                                                        anchor_ms,
                                                        &sess.identity,
                                                        false,
                                                    )
                                                })
                                                .unwrap_or_default();
                                            (
                                                source_name.as_str(),
                                                Some(summary.as_ref()),
                                                gp_opt,
                                                correlated,
                                                episodes,
                                            )
                                        }
                                        FrameCaptureStatus::Unavailable(_) => {
                                            ("None", None, None, Vec::new(), Vec::new())
                                        }
                                    };
                                    match export_game_performance_report_scoped(
                                        &json_path,
                                        &html_path,
                                        lang,
                                        self.game_detective.live_capture_state,
                                        capture_source,
                                        self.game_detective.active_session.as_ref(),
                                        frame_summary,
                                        frame_summary
                                            .and(self.game_detective.focused_summary_cache.as_ref())
                                            .filter(|f| f.frame_count > 0),
                                        frame_summary.and(gameplay_summary),
                                        &correlated_spikes,
                                        &correlated_episodes,
                                        self.game_detective.last_diagnosis.as_ref(),
                                        self.settings.redact_pii_on_export,
                                    ) {
                                        Ok(()) => {
                                            self.game_detective.export_status_banner = Some((
                                                format!(
                                                    "{}: {} & {}",
                                                    tr_logical(
                                                        lang,
                                                        "Exported game performance report",
                                                        "تم تصدير تقرير أداء اللعبة"
                                                    ),
                                                    json_path.display(),
                                                    html_path.display()
                                                ),
                                                true,
                                            ));
                                        }
                                        Err(e) => {
                                            self.game_detective.export_status_banner = Some((
                                                format!(
                                                    "{}: {e}",
                                                    tr_logical(
                                                        lang,
                                                        "Game report export failed",
                                                        "فشل تصدير تقرير اللعبة"
                                                    )
                                                ),
                                                false,
                                            ));
                                        }
                                    }
                                }
                                if let Some(saved_rec) =
                                    self.game_detective.export_saved_session_request.take()
                                {
                                    let lang = self.settings.language;
                                    let safe_id: String = saved_rec
                                        .summary
                                        .session_id
                                        .chars()
                                        .map(|c| {
                                            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                                                c
                                            } else {
                                                '_'
                                            }
                                        })
                                        .collect();
                                    let json_path = report_path(&format!(
                                        "pc_detective_x_saved_{safe_id}_report.json"
                                    ));
                                    let html_path = report_path(&format!(
                                        "pc_detective_x_saved_{safe_id}_report.html"
                                    ));
                                    match export_game_performance_report_scoped(
                                        &json_path,
                                        &html_path,
                                        lang,
                                        LiveCaptureState::Stopped,
                                        &saved_rec.summary.capture_source_label,
                                        Some(&saved_rec.session),
                                        saved_rec.full_summary.as_ref(),
                                        saved_rec
                                            .focused_summary
                                            .as_ref()
                                            .filter(|f| f.frame_count > 0),
                                        saved_rec
                                            .gameplay_summary
                                            .as_ref()
                                            .filter(|g| g.frame_count > 0),
                                        &saved_rec.correlated_spikes,
                                        &saved_rec.correlated_episodes,
                                        Some(&saved_rec.diagnosis),
                                        self.settings.redact_pii_on_export,
                                    ) {
                                        Ok(()) => {
                                            let msg = format!(
                                                "{}: {} & {}",
                                                tr_logical(
                                                    lang,
                                                    "Exported archived session report",
                                                    "تم تصدير تقرير الجلسة المحفوظة"
                                                ),
                                                json_path.display(),
                                                html_path.display()
                                            );
                                            self.game_detective.export_status_banner =
                                                Some((msg.clone(), true));
                                            self.game_detective.history_action_banner =
                                                Some((msg, true));
                                        }
                                        Err(e) => {
                                            let msg = format!(
                                                "{}: {e}",
                                                tr_logical(
                                                    lang,
                                                    "Saved session export failed",
                                                    "فشل تصدير تقرير الجلسة المحفوظة"
                                                )
                                            );
                                            self.game_detective.export_status_banner =
                                                Some((msg.clone(), false));
                                            self.game_detective.history_action_banner =
                                                Some((msg, false));
                                        }
                                    }
                                }
                                self.sync_game_session_persistence(false);
                                if self.game_detective.open_optimizer_benchmark_requested {
                                    self.game_detective.open_optimizer_benchmark_requested = false;
                                    self.active_area = AppArea::Optimizer;
                                    self.optimizer_ui.sub_view = OptimizerSubView::Benchmark;
                                    self.optimizer_ui.benchmark.active_tab =
                                        crate::ui::screens_optimizer_benchmark::BenchmarkViewTab::GameplayFps;
                                    if let (Some(a), Some(b)) = (
                                        self.game_detective.compare_session_a_id.clone(),
                                        self.game_detective.compare_session_b_id.clone(),
                                    ) {
                                        if a != b {
                                            self.optimizer_ui.benchmark.selected_baseline_ids.clear();
                                            self.optimizer_ui.benchmark.selected_candidate_ids.clear();
                                            self.optimizer_ui.benchmark.selected_baseline_ids.insert(a);
                                            self.optimizer_ui.benchmark.selected_candidate_ids.insert(b);
                                        }
                                    }
                                }
                                if let Some(target) = nav {
                                    self.active_tab = target;
                                }
                            }
                        },
                    }
                });
            });

        let welcome_open = self.render_first_run_welcome_guide_modal(ctx, lang);
        if !welcome_open {
            self.render_first_run_restart_modal(ctx, lang);
        }

        if self.settings != self.last_saved_settings {
            self.settings.sync_smart_auto_live_capture();
            let smart_auto_just_turned_on = !self.last_saved_settings.allows_smart_auto_capture()
                && self.settings.allows_smart_auto_capture();
            if smart_auto_just_turned_on {
                self.game_detective.sync_provider_state(&self.settings);
                self.game_detective
                    .smart_auto
                    .clear_manual_stops_on_reenable();
                if self.live_samples_received > 0 {
                    if let Some(latest_f) = self.history.back() {
                        self.game_detective.tick_smart_auto_monitor(
                            &self.settings,
                            latest_f.top_processes.as_slice(),
                            &self.channels.cmd_tx,
                            Some(&self.session_store),
                            latest_f.timestamp_unix_ms,
                        );
                    }
                }
            }
            if self.headless_test_mode {
                self.last_saved_settings = self.settings.clone();
            } else {
                match self
                    .channels
                    .cmd_tx
                    .try_send(CollectorCommand::UpdateSettings(self.settings.clone()))
                {
                    Ok(()) => {
                        if self.ephemeral_lang_override {
                            self.last_saved_settings = self.settings.clone();
                        } else if let Err(e) = self.settings.save_to_disk() {
                            self.status_banner = StatusBanner::custom(
                                SeverityTone::Critical,
                                format!("Settings persistence error: {e}"),
                                format!("خطأ في حفظ الإعدادات: {e}"),
                            );
                        } else {
                            self.last_saved_settings = self.settings.clone();
                        }
                    }
                    Err(e) => {
                        self.status_banner = StatusBanner::custom(
                            SeverityTone::Warn,
                            format!("Collector busy; settings will retry: {e}"),
                            format!("الجامع مشغول؛ سيتم إعادة محاولة حفظ الإعدادات: {e}"),
                        );
                    }
                }
            }
        }
    }
}

fn write_color_image_bmp(path: &std::path::Path, img: &egui::ColorImage) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let w = img.width() as u32;
    let h = img.height() as u32;
    let pixel_bytes = w.saturating_mul(h).saturating_mul(4);
    let file_size = 54u32.saturating_add(pixel_bytes);
    let mut buf = Vec::with_capacity(file_size as usize);
    buf.extend_from_slice(b"BM");
    buf.extend_from_slice(&file_size.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&54u32.to_le_bytes());
    buf.extend_from_slice(&40u32.to_le_bytes());
    buf.extend_from_slice(&(w as i32).to_le_bytes());
    buf.extend_from_slice(&(-(h as i32)).to_le_bytes());
    buf.extend_from_slice(&1u16.to_le_bytes());
    buf.extend_from_slice(&32u16.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&pixel_bytes.to_le_bytes());
    buf.extend_from_slice(&2835i32.to_le_bytes());
    buf.extend_from_slice(&2835i32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    for p in &img.pixels {
        buf.extend_from_slice(&[p.b(), p.g(), p.r(), 255]);
    }
    std::fs::write(path, buf)
}

impl eframe::App for PcDetectiveApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if let Ok(bmp_path) = std::env::var("PCDX_SCREENSHOT_BMP") {
            let trimmed = bmp_path.trim();
            if !trimmed.is_empty() {
                if let Some(img) = ctx.input(|i| {
                    i.events.iter().find_map(|e| {
                        if let egui::Event::Screenshot { image, .. } = e {
                            Some(image.clone())
                        } else {
                            None
                        }
                    })
                }) {
                    let _ = write_color_image_bmp(std::path::Path::new(trimmed), &img);
                    self.force_exit = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    return;
                }
            }
        }
        self.render_ui_frame_for_test(ctx);
        if let Ok(bmp_path) = std::env::var("PCDX_SCREENSHOT_BMP") {
            if !bmp_path.trim().is_empty() && !self.screenshot_requested {
                let pass = ctx.cumulative_pass_nr();
                let optimizer_waiting = self.active_area == AppArea::Optimizer
                    && (self.optimizer_ui.scan.is_none()
                        || self.auto_run_health_check_once
                        || self.optimizer_ui.health.is_checking());
                let events_waiting = self.active_area == AppArea::Detective
                    && self.active_tab == ScreenTab::WindowsEventAnalyzer
                    && self.events.is_empty()
                    && pass < 120;
                let essential_apps_waiting = self.active_area == AppArea::EssentialApps
                    && self.essential_apps.is_scanning()
                    && pass < 220;
                let max_wait_passes = if optimizer_waiting { 900 } else { 220 };
                if (self.live_samples_received == 0
                    || self.inventory.is_none()
                    || (self.network_history.is_empty() && pass < 40)
                    || self.game_detective.session_async_loader.is_loading_any()
                    || optimizer_waiting
                    || events_waiting
                    || essential_apps_waiting)
                    && pass < max_wait_passes
                {
                    std::thread::sleep(Duration::from_millis(35));
                    ctx.request_repaint();
                } else if pass >= 8 {
                    self.screenshot_requested = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot);
                    ctx.request_repaint();
                } else {
                    ctx.request_repaint();
                }
            } else if !bmp_path.trim().is_empty() {
                ctx.request_repaint();
            }
        }
    }
}

impl PcDetectiveApp {
    // ------------------------------------------------------------------------
    // TAB 1: COMMAND CENTER
    // ------------------------------------------------------------------------
    fn render_command_center(&mut self, ui: &mut Ui) {
        use crate::ui::dashboard::{
            build_gaming_dashboard_snapshot, evaluate_gpu_dashboard_state,
            evaluate_ram_dashboard_state, evaluate_ssd_drives_dashboard_state,
            render_compact_hardware_card, render_gaming_dashboard_card,
            render_network_dashboard_card, render_overview_health_header,
            select_top_priority_warning, CompactHardwareCardSpec, NetworkCardAction,
        };

        let lang = self.settings.language;
        let is_ar = lang == Language::Arabic;
        let safe_mode = self.settings.effective_safe_mode();

        let overview_diag =
            crate::diagnostics::game_perf::build_plain_system_health_diagnosis_for_findings(
                self.history.back(),
                &self.findings,
            );
        let top_warning = select_top_priority_warning(self.history.back(), &self.findings);

        let (clicked_deep_scan, clicked_games, warn_nav_tab) = render_overview_health_header(
            ui,
            lang,
            self.inventory.as_ref(),
            safe_mode,
            &overview_diag,
            top_warning.as_ref(),
            self.findings.len(),
        );
        if clicked_deep_scan {
            let _ = self.channels.cmd_tx.send(CollectorCommand::RunDeepScan);
            self.status_banner = StatusBanner::custom(
                SeverityTone::Info,
                "Deep Scan requested in background thread",
                "تم إرسال طلب الفحص العميق للعمل في الخلفية",
            );
        }
        if clicked_games {
            self.active_tab = ScreenTab::GamePerformanceDetective;
        }
        if let Some(tab) = warn_nav_tab {
            self.active_tab = tab;
        }
        ui.add_space(6.0);

        if let Some(latest) = self.history.back().cloned() {
            let mut next_tab: Option<ScreenTab> = None;
            let mut net_action = NetworkCardAction::default();
            let action_txt = tr_logical(lang, "View Details →", "عرض التفاصيل ←");

            // --- 1. CPU CARD DATA ---
            let cpu_model = self
                .inventory
                .as_ref()
                .map(|i| i.cpu_brand.clone())
                .unwrap_or_else(|| tr_logical(lang, "System Processor", "معالج النظام").to_owned());
            let cpu_val = latest.cpu_total_pct.clamp(0.0, 100.0);
            let cpu_display = format!("{cpu_val:.1}%");
            let peak_thread = latest
                .cpu_per_core_pct
                .iter()
                .copied()
                .filter(|v| v.is_finite())
                .fold(0.0f32, f32::max);
            let cpu_clock_txt = if latest.cpu_frequency_mhz > 0 {
                format!("{:.2} GHz", latest.cpu_frequency_mhz as f32 / 1000.0)
            } else {
                tr_logical(lang, "N/A", "غير متاح").to_owned()
            };
            let (cpu_temp_txt, cpu_temp_col) = match latest.cpu_temp_c.value {
                Some(t) => (
                    format!("{t:.0}°C"),
                    if t >= 95.0 {
                        Palette::ACCENT_ROSE
                    } else if t >= 88.0 {
                        Palette::ACCENT_AMBER
                    } else {
                        Palette::TEXT_PRIMARY
                    },
                ),
                None => (
                    tr_logical(lang, "Unavailable", "غير متاح").to_owned(),
                    Palette::TEXT_MUTED,
                ),
            };
            let cpu_topology = self
                .inventory
                .as_ref()
                .map(|i| {
                    format!(
                        "{peak_thread:.0}% ({}C/{}T)",
                        i.physical_cores, i.logical_cores
                    )
                })
                .unwrap_or_else(|| format!("{peak_thread:.0}%"));
            let cpu_bar_tone = if latest.cpu_temp_c.value.is_some_and(|t| t >= 95.0) {
                SeverityTone::Critical
            } else if latest.cpu_temp_c.value.is_some_and(|t| t >= 88.0) || cpu_val >= 85.0 {
                SeverityTone::Warn
            } else {
                SeverityTone::Ok
            };
            let cpu_badge = if latest.cpu_temp_c.value.is_some_and(|t| t >= 95.0) {
                Some((
                    tr_logical(lang, "Thermal Limit", "حد الحرارة"),
                    SeverityTone::Critical,
                ))
            } else if latest.cpu_temp_c.value.is_some_and(|t| t >= 88.0) {
                Some((
                    tr_logical(lang, "High Temp", "حرارة مرتفعة"),
                    SeverityTone::Warn,
                ))
            } else {
                None
            };
            let cpu_rows = vec![
                (
                    tr_logical(lang, "Temp", "الحرارة"),
                    cpu_temp_txt,
                    cpu_temp_col,
                ),
                (
                    tr_logical(lang, "Clock", "التردد"),
                    cpu_clock_txt,
                    Palette::TEXT_PRIMARY,
                ),
                (
                    tr_logical(lang, "Peak Thread", "أعلى خيط"),
                    cpu_topology,
                    Palette::TEXT_SECONDARY,
                ),
            ];
            let cpu_note_txt = if !self.settings.view_mode.is_advanced() {
                if latest.cpu_temp_c.value.is_some() {
                    Some((
                        tr_logical(
                            lang,
                            "Live CPU temperature sensor active",
                            "مستشعر حرارة المعالج نشط",
                        ),
                        Palette::TEXT_MUTED,
                    ))
                } else if matches!(
                    self.native_cpu_status.state,
                    NativeCpuSensorState::PausedForGameOrAntiCheat
                ) {
                    Some((
                        tr_logical(
                            lang,
                            "Paused safely while a game is running",
                            "متوقف مؤقتاً بأمان أثناء تشغيل لعبة",
                        ),
                        Palette::TEXT_MUTED,
                    ))
                } else {
                    Some((
                        tr_logical(
                            lang,
                            "CPU temperature not enabled yet — open CPU tab to turn on",
                            "حرارة المعالج غير مفعّلة بعد — افتح تبويب المعالج لتفعيلها",
                        ),
                        Palette::TEXT_MUTED,
                    ))
                }
            } else if latest.cpu_temp_c.value.is_some() {
                let src_label = if latest.cpu_temp_c.source.contains("Thermal Broker") {
                    tr_logical(
                        lang,
                        "CPU Package via Demand-Start Thermal Broker (zero UAC, read-only)",
                        "حرارة حزمة المعالج عبر الوسيط التلقائي عند الطلب (بدون UAC، قراءة فقط)",
                    )
                } else if latest.cpu_temp_c.source.contains("PawnIO Helper") {
                    tr_logical(
                        lang,
                        "CPU Package via isolated read-only helper (UI stays standard user)",
                        "حرارة حزمة المعالج عبر المساعد المعزول للقراءة فقط (الواجهة كمستخدم قياسي)",
                    )
                } else if latest.cpu_temp_c.source.contains("Native Intel DTS") {
                    tr_logical(
                        lang,
                        "CPU Package via Native Intel DTS (read-only MSR)",
                        "حرارة حزمة المعالج عبر Intel DTS الأصلي (قراءة فقط)",
                    )
                } else if latest.cpu_temp_c.source.contains("HWiNFO") {
                    tr_logical(
                        lang,
                        "CPU Package via HWiNFO64 Shared Memory (read-only)",
                        "حرارة حزمة المعالج عبر ذاكرة HWiNFO64 (قراءة فقط)",
                    )
                } else {
                    tr_logical(
                        lang,
                        "CPU thermal sensor active (read-only)",
                        "مستشعر حرارة المعالج نشط (قراءة فقط)",
                    )
                };
                Some((src_label, Palette::TEXT_MUTED))
            } else {
                let reason = match self.native_cpu_status.state {
                    NativeCpuSensorState::DisabledBySafeMode => tr_logical(
                        lang,
                        "Temp disabled in Safe Mode (read-only)",
                        "الحرارة معطّلة في الوضع الآمن (قراءة فقط)",
                    ),
                    NativeCpuSensorState::HelperStarting => tr_logical(
                        lang,
                        "Connecting to isolated read-only thermal helper...",
                        "جارٍ الاتصال بمساعد الحرارة المعزول...",
                    ),
                    NativeCpuSensorState::PausedForGameOrAntiCheat => tr_logical(
                        lang,
                        "Paused safely while game or anti-cheat is active",
                        "متوقف مؤقتاً بأمان أثناء تشغيل لعبة أو مضاد غش",
                    ),
                    NativeCpuSensorState::AdminPrivilegeRequired
                        if self.native_cpu_status.broker_installed
                            && self.settings.allows_native_thermal_broker() =>
                    {
                        tr_logical(
                            lang,
                            "Connecting automatically to Demand-Start Thermal Broker...",
                            "جارٍ الاتصال التلقائي بالوسيط الحراري عند الطلب...",
                        )
                    }
                    NativeCpuSensorState::AdminPrivilegeRequired
                        if self.native_cpu_status.helper_exe_available =>
                    {
                        tr_logical(
                            lang,
                            "Start isolated thermal helper (UAC) in CPU / Settings",
                            "شغّل مساعد الحرارة المعزول (UAC) من المعالج أو الإعدادات",
                        )
                    }
                    NativeCpuSensorState::AdminPrivilegeRequired => tr_logical(
                        lang,
                        "Native DTS needs Admin UAC (or check Settings)",
                        "مستشعر DTS الأصلي يتطلب صلاحية المسؤول (راجع الإعدادات)",
                    ),
                    NativeCpuSensorState::DriverNotInstalled
                        if self.native_cpu_status.env.has_residual_stopped_driver =>
                    {
                        tr_logical(
                            lang,
                            "PawnIO driver stopped (residual entry) — check Settings",
                            "تعريف PawnIO متوقف حالياً (أثر متبقٍّ) — راجع الإعدادات",
                        )
                    }
                    NativeCpuSensorState::DriverNotInstalled => match self.hwinfo_status.state {
                        HwinfoProviderState::StaleOrSessionExpired => tr_logical(
                            lang,
                            "HWiNFO sensor paused/expired (reopen HWiNFO)",
                            "قراءة HWiNFO متوقفة أو منتهية (أعد فتح HWiNFO)",
                        ),
                        _ => tr_logical(
                            lang,
                            "CPU temperature unavailable — optional native driver not installed",
                            "حرارة المعالج غير متاحة — التعريف الاختياري غير مثبّت",
                        ),
                    },
                    NativeCpuSensorState::ModuleMissing => tr_logical(
                        lang,
                        "Signed IntelMSR.bin missing — check Settings",
                        "ملف IntelMSR.bin مفقود — راجع الإعدادات",
                    ),
                    NativeCpuSensorState::UnsupportedCpu => tr_logical(
                        lang,
                        "Native Intel DTS requires an Intel CPU (HWiNFO64 optional)",
                        "مستشعر Intel DTS الأصلي يتطلب معالج Intel (يمكن استخدام HWiNFO64)",
                    ),
                    NativeCpuSensorState::DisabledByUser
                        if self.hwinfo_status.state != HwinfoProviderState::Connected =>
                    {
                        tr_logical(
                            lang,
                            "Native CPU temperature disabled in Settings",
                            "مستشعر حرارة المعالج الأصلي معطّل من الإعدادات",
                        )
                    }
                    NativeCpuSensorState::Error
                        if self.native_cpu_status.broker_installed
                            && self.settings.allows_native_thermal_broker() =>
                    {
                        tr_logical(
                            lang,
                            "Thermal broker error — check Settings or click Recheck",
                            "خطأ في الوسيط الحراري — راجع الإعدادات أو أعد الفحص",
                        )
                    }
                    NativeCpuSensorState::Error => tr_logical(
                        lang,
                        "Native CPU sensor read error — check Settings",
                        "تعذّرت قراءة مستشعر الحرارة الأصلي — راجع الإعدادات",
                    ),
                    _ => match self.hwinfo_status.state {
                        HwinfoProviderState::StaleOrSessionExpired => tr_logical(
                            lang,
                            "HWiNFO sensor paused/expired (reopen HWiNFO)",
                            "قراءة HWiNFO متوقفة أو منتهية (أعد فتح HWiNFO)",
                        ),
                        HwinfoProviderState::DisabledBySafeMode => tr_logical(
                            lang,
                            "Temp disabled in Safe Mode (read-only)",
                            "الحرارة معطّلة في الوضع الآمن (قراءة فقط)",
                        ),
                        HwinfoProviderState::NotRunningOrSharedMemoryDisabled
                            if self.hwinfo_status.install.exe_path.is_some() =>
                        {
                            tr_logical(
                                lang,
                                "CPU sensor inactive — configure in Settings",
                                "مستشعر حرارة المعالج غير نشط — راجع الإعدادات",
                            )
                        }
                        _ => tr_logical(
                            lang,
                            "Temp unavailable — configure native sensor in Settings",
                            "الحرارة غير متاحة — راجع إعداد المستشعر الأصلي في الإعدادات",
                        ),
                    },
                };
                Some((reason, Palette::TEXT_MUTED))
            };
            let cpu_quiet_status = if cpu_val < 40.0 {
                tr_logical(lang, "Routine Load", "حمل اعتيادي")
            } else if cpu_val < 70.0 {
                tr_logical(lang, "Moderate Load", "حمل متوسط")
            } else if cpu_val < 90.0 {
                tr_logical(lang, "High Load", "حمل مرتفع")
            } else {
                tr_logical(lang, "Heavy Load", "حمل كثيف")
            };
            let cpu_spec = CompactHardwareCardSpec {
                id_source: "cmd_card_cpu",
                tag: tr_logical(lang, "CPU", "المعالج (CPU)"),
                model: &cpu_model,
                primary_value: &cpu_display,
                primary_caption: tr_logical(lang, "CPU Usage", "استهلاك المعالج"),
                quiet_status: Some(cpu_quiet_status),
                bar_fraction: Some(cpu_val / 100.0),
                bar_tone: cpu_bar_tone,
                card_tone: cpu_bar_tone,
                badge: cpu_badge,
                rows: &cpu_rows,
                note: cpu_note_txt,
                action_label: action_txt,
            };

            // --- 2. GPU CARD DATA ---
            let gpu_eval = evaluate_gpu_dashboard_state(&latest.gpu);
            let gpu_display = tr_logical(
                lang,
                &gpu_eval.primary_display_en,
                &gpu_eval.primary_display_ar,
            );
            let gpu_caption = tr_logical(
                lang,
                gpu_eval.primary_caption_en,
                gpu_eval.primary_caption_ar,
            );
            let (gpu_temp_txt, gpu_temp_col) = match latest.gpu.temperature_c.value {
                Some(t) => (
                    format!("{t}°C"),
                    if t >= 90 {
                        Palette::ACCENT_ROSE
                    } else if t >= 85 {
                        Palette::ACCENT_AMBER
                    } else {
                        Palette::TEXT_PRIMARY
                    },
                ),
                None => (
                    tr_logical(lang, "Unavailable", "غير متاح").to_owned(),
                    Palette::TEXT_MUTED,
                ),
            };
            let gpu_vram_txt = match (
                latest.gpu.vram_used_mb.value,
                latest.gpu.vram_total_mb.value,
            ) {
                (Some(u), Some(tot)) => {
                    format!("{:.1} / {:.1} GB", u as f32 / 1024.0, tot as f32 / 1024.0)
                }
                _ => match latest.gpu.dxgi_process_vram_mb.value {
                    Some(self_mb) => format!("Self {self_mb} MB"),
                    None => tr_logical(lang, "Unavailable", "غير متاح").to_owned(),
                },
            };
            let (gpu_extra_lbl, gpu_extra_val) = if let Some(w) = latest.gpu.power_draw_w.value {
                (tr_logical(lang, "Power", "الطاقة"), format!("{w:.0} W"))
            } else if let Some(clk) = latest.gpu.core_clock_mhz.value {
                (tr_logical(lang, "Clock", "التردد"), format!("{clk} MHz"))
            } else {
                (
                    tr_logical(lang, "Power", "الطاقة"),
                    tr_logical(lang, "Unavailable", "غير متاح").to_owned(),
                )
            };
            let gpu_rows = vec![
                (
                    tr_logical(lang, "Temp", "الحرارة"),
                    gpu_temp_txt,
                    gpu_temp_col,
                ),
                ("VRAM", gpu_vram_txt, Palette::TEXT_PRIMARY),
                (gpu_extra_lbl, gpu_extra_val, Palette::TEXT_SECONDARY),
            ];
            let gpu_badge = match (gpu_eval.badge_en, gpu_eval.badge_ar) {
                (Some(en), Some(ar)) => Some((tr_logical(lang, en, ar), gpu_eval.badge_tone)),
                _ => None,
            };
            let gpu_note = if gpu_eval.thermal_warning {
                Some((
                    if gpu_eval.status_en == "Fully Utilized" {
                        tr_logical(
                            lang,
                            "Fully Utilized — GPU running hot; check cooling.",
                            "استغلال كامل — حرارة البطاقة مرتفعة؛ راجع التبريد.",
                        )
                    } else {
                        tr_logical(
                            lang,
                            "GPU running hot — check fan curve and airflow.",
                            "حرارة البطاقة مرتفعة — راجع المراوح وتدفق الهواء.",
                        )
                    },
                    gpu_eval.bar_tone.color(),
                ))
            } else {
                None
            };
            let gpu_quiet = if gpu_eval.status_en.is_empty() {
                None
            } else {
                Some(tr_logical(lang, gpu_eval.status_en, gpu_eval.status_ar))
            };
            let gpu_spec = CompactHardwareCardSpec {
                id_source: "cmd_card_gpu",
                tag: tr_logical(lang, "GPU", "الرسوميات (GPU)"),
                model: &latest.gpu.model_name,
                primary_value: gpu_display,
                primary_caption: gpu_caption,
                quiet_status: gpu_quiet,
                bar_fraction: gpu_eval.primary_value.map(|v| v / 100.0),
                bar_tone: gpu_eval.bar_tone,
                card_tone: if gpu_eval.thermal_warning {
                    gpu_eval.bar_tone
                } else {
                    SeverityTone::Info
                },
                badge: gpu_badge,
                rows: &gpu_rows,
                note: gpu_note,
                action_label: action_txt,
            };

            // --- 3. RAM CARD DATA ---
            let ram_eval = evaluate_ram_dashboard_state(
                latest.memory.in_use_physical_mb,
                latest.memory.available_physical_mb,
                latest.memory.total_physical_mb,
                latest.memory.commit_total_mb.value,
                latest.memory.commit_limit_mb.value,
            );
            let ram_display = format!("{:.1}%", ram_eval.used_pct);
            let ram_model = if lang == Language::Arabic {
                format!("ذاكرة عشوائية فعلية ({:.1} GB)", ram_eval.total_gb)
            } else {
                format!("{:.1} GB Physical RAM", ram_eval.total_gb)
            };
            let ram_avail_col = if ram_eval.is_severe_pressure {
                Palette::ACCENT_ROSE
            } else if ram_eval.tone == SeverityTone::Warn {
                Palette::ACCENT_AMBER
            } else {
                Palette::ACCENT_EMERALD
            };
            let ram_rows = vec![
                (
                    tr_logical(lang, "Used / Total", "المستخدم / الكلي"),
                    format!("{:.1} / {:.1} GB", ram_eval.used_gb, ram_eval.total_gb),
                    Palette::TEXT_PRIMARY,
                ),
                (
                    tr_logical(lang, "Available", "المتاح"),
                    format!("{:.1} GB", ram_eval.avail_gb),
                    ram_avail_col,
                ),
            ];
            let ram_badge = match (ram_eval.badge_en, ram_eval.badge_ar) {
                (Some(en), Some(ar)) => Some((tr_logical(lang, en, ar), ram_eval.tone)),
                _ => None,
            };
            let ram_note_col = if ram_eval.is_severe_pressure {
                Palette::ACCENT_ROSE
            } else if ram_eval.tone == SeverityTone::Warn {
                Palette::ACCENT_AMBER
            } else {
                Palette::TEXT_MUTED
            };
            let ram_spec = CompactHardwareCardSpec {
                id_source: "cmd_card_ram",
                tag: tr_logical(lang, "RAM", "الذاكرة (RAM)"),
                model: &ram_model,
                primary_value: &ram_display,
                primary_caption: tr_logical(lang, "RAM Used", "الذاكرة المستخدمة"),
                quiet_status: Some(tr_logical(lang, ram_eval.status_en, ram_eval.status_ar)),
                bar_fraction: Some(ram_eval.used_pct / 100.0),
                bar_tone: ram_eval.tone,
                card_tone: ram_eval.tone,
                badge: ram_badge,
                rows: &ram_rows,
                note: Some((
                    tr_logical(lang, &ram_eval.note_en, &ram_eval.note_ar),
                    ram_note_col,
                )),
                action_label: action_txt,
            };

            // --- 4. SSD / STORAGE CARD DATA ---
            // Evaluate per-drive so a critically full C: drive is never masked by an empty D: drive.
            let any_smart_fail = latest
                .storage_health
                .iter()
                .any(|d| d.predicted_failure.value == Some(true));
            let any_smart_ok = latest
                .storage_health
                .iter()
                .any(|d| d.predicted_failure.value == Some(false));
            let ssd_eval = evaluate_ssd_drives_dashboard_state(&latest.storage_health);
            let ssd_model = match latest.storage_health.first() {
                Some(d) => {
                    let clean = Self::sanitize_drive_model(&d.model, 0);
                    if latest.storage_health.len() > 1 {
                        format!("{clean} (+{})", latest.storage_health.len() - 1)
                    } else {
                        clean
                    }
                }
                None => {
                    tr_logical(lang, "Local Storage Volumes", "أقراص التخزين المحلية").to_owned()
                }
            };
            let ssd_display = match ssd_eval.used_pct {
                Some(pct) => format!("{pct:.1}%"),
                None => tr_logical(lang, "Capacity N/A", "السعة غير متاحة").to_owned(),
            };
            let ssd_free_txt = if ssd_eval.has_capacity {
                format!("{} / {} GB", ssd_eval.avail_gb, ssd_eval.capacity_gb)
            } else {
                tr_logical(lang, "N/A", "غير متاح").to_owned()
            };
            let ssd_health_txt =
                tr_logical(lang, &ssd_eval.health_en, &ssd_eval.health_ar).to_owned();
            let ssd_health_col = if any_smart_fail {
                Palette::ACCENT_ROSE
            } else if any_smart_ok {
                Palette::ACCENT_EMERALD
            } else {
                Palette::TEXT_SECONDARY
            };
            let ssd_rows = vec![
                (
                    tr_logical(lang, "Free / Total", "المتاح / الكلي"),
                    ssd_free_txt,
                    Palette::TEXT_PRIMARY,
                ),
                (
                    tr_logical(lang, "Health", "الصحة"),
                    ssd_health_txt,
                    ssd_health_col,
                ),
            ];
            let ssd_badge = match (ssd_eval.badge_en, ssd_eval.badge_ar) {
                (Some(en), Some(ar)) => Some((tr_logical(lang, en, ar), ssd_eval.tone)),
                _ => None,
            };
            let ssd_note_col = if ssd_eval.is_actionable_warning {
                ssd_eval.tone.color()
            } else {
                Palette::TEXT_MUTED
            };
            let ssd_spec = CompactHardwareCardSpec {
                id_source: "cmd_card_ssd",
                tag: tr_logical(lang, "SSD", "التخزين (SSD)"),
                model: &ssd_model,
                primary_value: &ssd_display,
                primary_caption: tr_logical(lang, "Disk Space Used", "المساحة المستخدمة"),
                quiet_status: Some(tr_logical(lang, ssd_eval.status_en, ssd_eval.status_ar)),
                bar_fraction: ssd_eval.used_pct.map(|p| p / 100.0),
                bar_tone: ssd_eval.tone,
                card_tone: ssd_eval.tone,
                badge: ssd_badge,
                rows: &ssd_rows,
                note: Some((
                    tr_logical(lang, &ssd_eval.note_en, &ssd_eval.note_ar),
                    ssd_note_col,
                )),
                action_label: action_txt,
            };

            // --- 5. GAMING CARD DATA ---
            let gaming_snap =
                build_gaming_dashboard_snapshot(&self.game_detective, &self.session_store);

            // --- 6. NETWORK CARD DATA ---
            let latest_net = self.network_history.back().cloned();
            let latest_ping = self.ping_history.back().cloned();
            let ping_in_flight = self.ping_result_rx.is_some();
            let ping_enabled = self.settings.network_ping_test_enabled;
            let ping_target = self.settings.network_ping_target.clone();
            let ping_err = self.ping_error.clone();

            // Render 6 compact cards in responsive 3x2 (1280x800+), 2x3, or 1x6 grid
            let avail_w = ui.available_width();
            let grid_cols = if avail_w >= 900.0 {
                3
            } else if avail_w >= 540.0 {
                2
            } else {
                1
            };

            let draw_card = |ui: &mut Ui,
                             idx: usize,
                             next_tab: &mut Option<ScreenTab>,
                             net_action: &mut NetworkCardAction| {
                match idx {
                    0 => {
                        if render_compact_hardware_card(ui, lang, &cpu_spec) {
                            *next_tab = Some(ScreenTab::CpuDetective);
                        }
                    }
                    1 => {
                        if render_compact_hardware_card(ui, lang, &gpu_spec) {
                            *next_tab = Some(ScreenTab::GpuDetective);
                        }
                    }
                    2 => {
                        if render_compact_hardware_card(ui, lang, &ram_spec) {
                            *next_tab = Some(ScreenTab::RamDetective);
                        }
                    }
                    3 => {
                        if render_compact_hardware_card(ui, lang, &ssd_spec) {
                            *next_tab = Some(ScreenTab::SsdStorageHealth);
                        }
                    }
                    4 => {
                        if render_gaming_dashboard_card(ui, lang, &gaming_snap) {
                            *next_tab = Some(ScreenTab::GamePerformanceDetective);
                        }
                    }
                    _ => {
                        *net_action = render_network_dashboard_card(
                            ui,
                            lang,
                            latest_net.as_ref(),
                            ping_enabled,
                            safe_mode,
                            &ping_target,
                            ping_in_flight,
                            latest_ping.as_ref(),
                            ping_err.as_deref(),
                        );
                    }
                }
            };

            if grid_cols == 3 {
                let order: [usize; 3] = if is_ar { [2, 1, 0] } else { [0, 1, 2] };
                ui.columns(3, |cols| {
                    for (slot, &card_offset) in order.iter().enumerate() {
                        draw_card(&mut cols[slot], card_offset, &mut next_tab, &mut net_action);
                    }
                });
                ui.add_space(8.0);
                ui.columns(3, |cols| {
                    for (slot, &card_offset) in order.iter().enumerate() {
                        draw_card(
                            &mut cols[slot],
                            3 + card_offset,
                            &mut next_tab,
                            &mut net_action,
                        );
                    }
                });
            } else if grid_cols == 2 {
                let order: [usize; 2] = if is_ar { [1, 0] } else { [0, 1] };
                for row in 0..3 {
                    if row > 0 {
                        ui.add_space(8.0);
                    }
                    ui.columns(2, |cols| {
                        for (slot, &card_offset) in order.iter().enumerate() {
                            draw_card(
                                &mut cols[slot],
                                row * 2 + card_offset,
                                &mut next_tab,
                                &mut net_action,
                            );
                        }
                    });
                }
            } else {
                for idx in 0..6 {
                    if idx > 0 {
                        ui.add_space(8.0);
                    }
                    draw_card(ui, idx, &mut next_tab, &mut net_action);
                }
            }

            // Apply card navigation & opt-in Ping actions
            if net_action.toggle_ping_opt_in && !safe_mode {
                self.settings.network_ping_test_enabled = !self.settings.network_ping_test_enabled;
                if !self.settings.network_ping_test_enabled {
                    self.ping_error = None;
                }
            }
            if net_action.run_ping_now {
                self.trigger_opt_in_ping_test();
            }
            if net_action.open_network_settings {
                next_tab = Some(ScreenTab::SettingsAndPerformance);
            }
            if let Some(tab) = next_tab {
                self.active_tab = tab;
            }

            // Compact BlackBox & Telemetry Status Footer
            ui.add_space(8.0);
            crate::ui::theme::status_strip_frame().show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    let oh = &latest.self_overhead;
                    rtl::row_wrapped(ui, lang, |ui| {
                        let bb_label = if self.settings.view_mode.is_advanced() {
                            TextKey::CmdBlackBoxState.logical(lang)
                        } else {
                            tr_logical(lang, "ACTIVE (Flight Recorder)", "نشط (مسجّل النظام)")
                        };
                        rtl::pill(ui, lang, SeverityTone::Ok, bb_label);
                        let overhead_line = if lang == Language::Arabic {
                            format!(
                                "{}: {}  •  {}: {}  •  معالج التطبيق {:.2}%  •  الذاكرة {:.0} MB",
                                TextKey::FreezeSessionRecords.logical(lang),
                                oh.blackbox_session_records,
                                TextKey::FreezeCrashRecovery.logical(lang),
                                self.recovered_blackbox.len(),
                                oh.app_cpu_pct,
                                oh.app_working_set_mb
                            )
                        } else {
                            format!(
                                "{}: {}  •  {}: {}  •  App CPU {:.2}%  •  RAM {:.0} MB",
                                TextKey::FreezeSessionRecords.logical(lang),
                                oh.blackbox_session_records,
                                TextKey::FreezeCrashRecovery.logical(lang),
                                self.recovered_blackbox.len(),
                                oh.app_cpu_pct,
                                oh.app_working_set_mb
                            )
                        };
                        rtl::small(ui, lang, &overhead_line, Palette::TEXT_MUTED);
                    });
                });
            });

            // Advanced View preserves live trend charts (only when >= 2 samples exist; zero empty graphs)
            // and top consumer process table.
            if self.settings.view_mode.is_advanced() {
                if self.history.len() >= 2 {
                    ui.add_space(8.0);
                    card_frame().show(ui, |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            rtl::subheading(
                                ui,
                                lang,
                                TextKey::CmdLiveTrendsHeading.logical(lang),
                                Palette::ACCENT_CYAN,
                            );
                            let slice = self.history.make_contiguous();
                            let visible = filter_frames_by_window(slice, Some(180));
                            let cpu_segs =
                                extract_segments(visible, 8.0, |f| Some(f.cpu_total_pct as f64));
                            let gpu_segs = extract_segments(visible, 8.0, |f| {
                                f.gpu.utilization_pct.value.map(|u| u as f64)
                            });
                            let ram_segs = extract_segments(visible, 8.0, |f| {
                                Some(
                                    (f.memory.in_use_physical_mb as f64
                                        / f.memory.total_physical_mb.max(1) as f64)
                                        * 100.0,
                                )
                            });
                            let chart_cols = responsive_cols(ui, 260.0, 3);
                            ui.columns(chart_cols, |cols| {
                                Plot::new("cmd_mini_cpu")
                                    .height(88.0)
                                    .include_y(0.0)
                                    .include_y(100.0)
                                    .show_axes([false, true])
                                    .allow_drag(false)
                                    .allow_zoom(false)
                                    .show(&mut cols[0], |plot_ui| {
                                        for seg in cpu_segs {
                                            plot_ui.line(
                                                Line::new(seg)
                                                    .name(rtl::visual_str(
                                                        lang,
                                                        tr_logical(lang, "CPU %", "المعالج %"),
                                                    ))
                                                    .color(Palette::ACCENT_CYAN)
                                                    .width(1.8),
                                            );
                                        }
                                    });
                                if chart_cols >= 2 {
                                    Plot::new("cmd_mini_gpu")
                                        .height(88.0)
                                        .include_y(0.0)
                                        .include_y(100.0)
                                        .show_axes([false, true])
                                        .allow_drag(false)
                                        .allow_zoom(false)
                                        .show(&mut cols[1], |plot_ui| {
                                            for seg in gpu_segs {
                                                plot_ui.line(
                                                    Line::new(seg)
                                                        .name(rtl::visual_str(
                                                            lang,
                                                            tr_logical(
                                                                lang,
                                                                "GPU %",
                                                                "الرسوميات %",
                                                            ),
                                                        ))
                                                        .color(Palette::ACCENT_EMERALD)
                                                        .width(1.8),
                                                );
                                            }
                                        });
                                }
                                if chart_cols >= 3 {
                                    Plot::new("cmd_mini_ram")
                                        .height(88.0)
                                        .include_y(0.0)
                                        .include_y(100.0)
                                        .show_axes([false, true])
                                        .allow_drag(false)
                                        .allow_zoom(false)
                                        .show(&mut cols[2], |plot_ui| {
                                            for seg in ram_segs {
                                                plot_ui.line(
                                                    Line::new(seg)
                                                        .name(rtl::visual_str(
                                                            lang,
                                                            tr_logical(lang, "RAM %", "الذاكرة %"),
                                                        ))
                                                        .color(Palette::ACCENT_VIOLET)
                                                        .width(1.8),
                                                );
                                            }
                                        });
                                }
                            });
                        });
                    });
                }

                let mut open_procs = false;
                ui.add_space(8.0);
                card_frame().show(ui, |ui| {
                    rtl::card_scope(ui, lang, |ui| {
                        rtl::row_wrapped(ui, lang, |ui| {
                            rtl::subheading(
                                ui,
                                lang,
                                TextKey::CmdTopConsumers.logical(lang),
                                Palette::ACCENT_CYAN,
                            );
                            if rtl::button(ui, lang, TextKey::BtnOpenProcessExplorer.logical(lang))
                                .clicked()
                            {
                                open_procs = true;
                            }
                        });
                        ui.add_space(4.0);
                        rtl::ltr_grid_scope(ui, |ui| {
                            ScrollArea::horizontal()
                                .id_salt("cmd_top_procs_hscroll")
                                .show(ui, |ui| {
                                    egui::Grid::new("cmd_top_procs_grid")
                                        .striped(true)
                                        .spacing([14.0, 4.0])
                                        .show(ui, |ui| {
                                            rtl::strong(
                                                ui,
                                                lang,
                                                TextKey::RamColPid.logical(lang),
                                                Palette::TEXT_SECONDARY,
                                            );
                                            rtl::strong(
                                                ui,
                                                lang,
                                                TextKey::RamColName.logical(lang),
                                                Palette::TEXT_SECONDARY,
                                            );
                                            rtl::strong(
                                                ui,
                                                lang,
                                                TextKey::ProcColCpu.logical(lang),
                                                Palette::TEXT_SECONDARY,
                                            );
                                            rtl::strong(
                                                ui,
                                                lang,
                                                TextKey::ProcColWorkingSet.logical(lang),
                                                Palette::TEXT_SECONDARY,
                                            );
                                            rtl::strong(
                                                ui,
                                                lang,
                                                TextKey::ProcColPrivate.logical(lang),
                                                Palette::TEXT_SECONDARY,
                                            );
                                            rtl::strong(
                                                ui,
                                                lang,
                                                TextKey::ProcColRead.logical(lang),
                                                Palette::TEXT_SECONDARY,
                                            );
                                            rtl::strong(
                                                ui,
                                                lang,
                                                TextKey::ProcColWrite.logical(lang),
                                                Palette::TEXT_SECONDARY,
                                            );
                                            ui.end_row();

                                            for p in latest.top_processes.iter().take(5) {
                                                ui.label(format!("{}", p.pid));
                                                ui.label(RichText::new(&p.name).strong());
                                                ui.label(format!("{:.1}%", p.cpu_pct));
                                                ui.label(format!("{}", p.working_set_mb));
                                                rtl::label(
                                                    ui,
                                                    lang,
                                                    &self
                                                        .format_sourced(&p.private_bytes_mb, "MB")
                                                        .0,
                                                );
                                                ui.label(format!("{} KB/s", p.disk_read_kbps));
                                                ui.label(format!("{} KB/s", p.disk_write_kbps));
                                                ui.end_row();
                                            }
                                        });
                                });
                        });
                    });
                });
                if open_procs {
                    self.active_tab = ScreenTab::ProcessExplorer;
                }
            }
        } else {
            rtl::empty_state(
                ui,
                lang,
                SeverityTone::Info,
                TextKey::EmptyTelemetryTitle.logical(lang),
                TextKey::EmptyTelemetryDetail.logical(lang),
            );
        }

        // Below the 6-card above-the-fold dashboard: show consolidated Prioritized Findings
        // cleanly (Simple View consolidates repeated KP41/RADAR events into 1 card) plus Self-Check.
        ui.add_space(10.0);
        rtl::subheading(
            ui,
            lang,
            TextKey::CmdPrioritizedFindings.logical(lang),
            Palette::ACCENT_CYAN,
        );
        self.render_findings_list(ui);

        if self.settings.view_mode.is_advanced() {
            ui.add_space(8.0);
            self.render_startup_self_check_card(ui);
        }
    }

    // ------------------------------------------------------------------------
    // TAB 2: LIVE HARDWARE MONITOR (Priority 1: Discontinuous Line Integrity)
    // ------------------------------------------------------------------------
    fn render_live_monitor(&mut self, ui: &mut Ui) {
        let lang = self.settings.language;
        self.render_tab_v65_header_and_guide(ui, ScreenTab::LiveHardwareMonitor);

        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::label(ui, lang, TextKey::LabelTimeRange.logical(lang));
                    for (range, key) in [
                        (LiveChartTimeRange::OneMinute, TextKey::Range1Min),
                        (LiveChartTimeRange::FiveMinutes, TextKey::Range5Min),
                        (LiveChartTimeRange::FifteenMinutes, TextKey::Range15Min),
                        (LiveChartTimeRange::All, TextKey::RangeAll),
                    ] {
                        let selected = self.live_range == range;
                        if rtl::selectable(ui, lang, selected, key.logical(lang)).clicked() {
                            self.live_range = range;
                        }
                    }
                    ui.separator();
                    rtl::checkbox(
                        ui,
                        lang,
                        &mut self.live_auto_scroll,
                        TextKey::LiveAutoScroll.logical(lang),
                    );
                    if !self.live_auto_scroll {
                        rtl::small(
                            ui,
                            lang,
                            tr_logical(
                                lang,
                                "Pan & zoom unlocked — re-check Auto-scroll to follow live telemetry",
                                "التكبير والتمرير الحر مفعّلان — أعد تفعيل التحريك التلقائي لمتابعة البث الحي",
                            ),
                            Palette::TEXT_MUTED,
                        );
                    }
                });
            });
        });

        let window_secs = match self.live_range {
            LiveChartTimeRange::OneMinute => Some(60),
            LiveChartTimeRange::FiveMinutes => Some(300),
            LiveChartTimeRange::FifteenMinutes => Some(900),
            LiveChartTimeRange::All => None,
        };

        let slice = self.history.make_contiguous();
        let visible_frames = filter_frames_by_window(slice, window_secs);

        let max_gap_secs = match self.settings.mode {
            PerformanceMode::Eco => 12.0,
            PerformanceMode::Balanced => 6.0,
            PerformanceMode::DeepDiagnostic => 3.0,
        };

        let cpu_segs = extract_segments(visible_frames, max_gap_secs, |f| {
            Some(f.cpu_total_pct as f64)
        });
        let ram_segs = extract_segments(visible_frames, max_gap_secs, |f| {
            Some(
                (f.memory.in_use_physical_mb as f64 / f.memory.total_physical_mb.max(1) as f64)
                    * 100.0,
            )
        });
        let gpu_segs = extract_segments(visible_frames, max_gap_secs, |f| {
            f.gpu.utilization_pct.value.map(|u| u as f64)
        });
        let disk_segs = extract_segments(visible_frames, max_gap_secs, |f| {
            Some(f.disk_total_read_mbps + f.disk_total_write_mbps)
        });
        let recording_gaps = detect_time_gaps(visible_frames, max_gap_secs);

        if !visible_frames.is_empty() {
            let cpu_vals: Vec<f32> = visible_frames.iter().map(|f| f.cpu_total_pct).collect();
            let cpu_min = cpu_vals.iter().copied().fold(f32::INFINITY, f32::min);
            let cpu_max = cpu_vals.iter().copied().fold(0.0f32, f32::max);
            let cpu_avg = cpu_vals.iter().sum::<f32>() / cpu_vals.len() as f32;

            let ram_vals: Vec<f32> = visible_frames
                .iter()
                .map(|f| {
                    (f.memory.in_use_physical_mb as f32 / f.memory.total_physical_mb.max(1) as f32)
                        * 100.0
                })
                .collect();
            let ram_min = ram_vals.iter().copied().fold(f32::INFINITY, f32::min);
            let ram_max = ram_vals.iter().copied().fold(0.0f32, f32::max);
            let ram_avg = ram_vals.iter().sum::<f32>() / ram_vals.len() as f32;

            let span_secs = match (visible_frames.first(), visible_frames.last()) {
                (Some(first), Some(last)) if visible_frames.len() > 1 => {
                    (last.timestamp_unix_ms - first.timestamp_unix_ms) / 1000
                }
                _ => 0,
            };

            ui.add_space(6.0);
            subcard_frame(false).show(ui, |ui| {
                rtl::row_wrapped(ui, lang, |ui| {
                    let cpu_span_txt = if lang == Language::Arabic {
                        format!(
                            "المدى: {span_secs}ث ({} عينة) | المعالج: أدنى {cpu_min:.1}% / أعلى {cpu_max:.1}% / متوسط {cpu_avg:.1}%",
                            visible_frames.len()
                        )
                    } else {
                        format!(
                            "Span: {}s ({} frames) | CPU Min {:.1}% / Max {:.1}% / Avg {:.1}%",
                            span_secs,
                            visible_frames.len(),
                            cpu_min,
                            cpu_max,
                            cpu_avg
                        )
                    };
                    rtl::small(ui, lang, &cpu_span_txt, Palette::ACCENT_CYAN);
                    ui.separator();
                    let ram_span_txt = if lang == Language::Arabic {
                        format!("الذاكرة: أدنى {ram_min:.1}% / أعلى {ram_max:.1}% / متوسط {ram_avg:.1}%")
                    } else {
                        format!("RAM Min {ram_min:.1}% / Max {ram_max:.1}% / Avg {ram_avg:.1}%")
                    };
                    rtl::small(ui, lang, &ram_span_txt, Palette::ACCENT_VIOLET);
                    if !recording_gaps.is_empty() {
                        ui.separator();
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::Warn,
                            &format!(
                                "{} {}",
                                recording_gaps.len(),
                                TextKey::LiveRecordingGap.logical(lang)
                            ),
                        );
                    }
                });
            });
        } else {
            ui.add_space(6.0);
            rtl::empty_state(
                ui,
                lang,
                SeverityTone::Info,
                TextKey::EmptyTelemetryTitle.logical(lang),
                TextKey::EmptyTelemetryDetail.logical(lang),
            );
        }

        ui.add_space(6.0);
        let mut live_hidden = std::collections::BTreeSet::new();
        if !self.live_show_cpu {
            live_hidden.insert("live_cpu".to_owned());
        }
        if !self.live_show_ram {
            live_hidden.insert("live_ram".to_owned());
        }
        if !self.live_show_gpu {
            live_hidden.insert("live_gpu".to_owned());
        }
        if !self.live_show_disk {
            live_hidden.insert("live_disk".to_owned());
        }
        rtl::interactive_chart_legend(
            ui,
            lang,
            &[
                (
                    "live_cpu",
                    TextKey::LiveSeriesCpu.logical(lang),
                    Palette::ACCENT_CYAN,
                ),
                (
                    "live_ram",
                    TextKey::LiveSeriesRam.logical(lang),
                    Palette::ACCENT_VIOLET,
                ),
                (
                    "live_gpu",
                    TextKey::LiveSeriesGpu.logical(lang),
                    Palette::ACCENT_EMERALD,
                ),
                (
                    "live_disk",
                    TextKey::LiveSeriesDisk.logical(lang),
                    Palette::ACCENT_AMBER,
                ),
            ],
            &mut live_hidden,
        );
        self.live_show_cpu = !live_hidden.contains("live_cpu");
        self.live_show_ram = !live_hidden.contains("live_ram");
        self.live_show_gpu = !live_hidden.contains("live_gpu");
        self.live_show_disk = !live_hidden.contains("live_disk");
        ui.add_space(4.0);

        let mut live_plot = Plot::new("live_hardware_monitor_plot")
            .height(340.0)
            .include_y(0.0)
            .include_y(100.0)
            .allow_drag(!self.live_auto_scroll)
            .allow_scroll(!self.live_auto_scroll)
            .allow_boxed_zoom(!self.live_auto_scroll)
            .x_axis_formatter(|mark, _range| format_local_timestamp(mark.value));
        if self.live_auto_scroll {
            live_plot = live_plot.reset();
        }
        live_plot.show(ui, |plot_ui| {
            for (g_start, g_end) in &recording_gaps {
                let band = vec![
                    [*g_start, 0.0],
                    [*g_start, 100.0],
                    [*g_end, 100.0],
                    [*g_end, 0.0],
                ];
                plot_ui.polygon(
                    Polygon::new(band)
                        .name(rtl::visual_str(
                            lang,
                            TextKey::LiveRecordingGap.logical(lang),
                        ))
                        .fill_color(Color32::from_rgba_unmultiplied(251, 191, 36, 40)),
                );
            }

            if self.live_show_cpu {
                for (idx, seg) in cpu_segs.into_iter().enumerate() {
                    let line = Line::new(seg).color(Palette::ACCENT_CYAN).width(2.0);
                    let line = if idx == 0 {
                        line.name(rtl::visual_str(lang, TextKey::LiveSeriesCpu.logical(lang)))
                    } else {
                        line.name("")
                    };
                    plot_ui.line(line);
                }
            }

            if self.live_show_ram {
                for (idx, seg) in ram_segs.into_iter().enumerate() {
                    let line = Line::new(seg).color(Palette::ACCENT_VIOLET).width(2.0);
                    let line = if idx == 0 {
                        line.name(rtl::visual_str(lang, TextKey::LiveSeriesRam.logical(lang)))
                    } else {
                        line.name("")
                    };
                    plot_ui.line(line);
                }
            }

            if self.live_show_gpu {
                for (idx, seg) in gpu_segs.into_iter().enumerate() {
                    let line = Line::new(seg).color(Palette::ACCENT_EMERALD).width(2.0);
                    let line = if idx == 0 {
                        line.name(rtl::visual_str(lang, TextKey::LiveSeriesGpu.logical(lang)))
                    } else {
                        line.name("")
                    };
                    plot_ui.line(line);
                }
            }

            if self.live_show_disk {
                for (idx, seg) in disk_segs.into_iter().enumerate() {
                    let line = Line::new(seg).color(Palette::ACCENT_AMBER).width(1.8);
                    let line = if idx == 0 {
                        line.name(rtl::visual_str(lang, TextKey::LiveSeriesDisk.logical(lang)))
                    } else {
                        line.name("")
                    };
                    plot_ui.line(line);
                }
            }
        });
    }

    // ------------------------------------------------------------------------
    // TAB 3: CPU DETECTIVE
    // ------------------------------------------------------------------------
    fn render_cpu_detective(&mut self, ui: &mut Ui) {
        let lang = self.settings.language;
        let is_ar = lang == Language::Arabic;
        self.render_tab_v65_header_and_guide(ui, ScreenTab::CpuDetective);

        if let Some(latest) = self.history.back() {
            let is_stale = self.is_latest_sample_stale(latest);
            let cpu_model = self
                .inventory
                .as_ref()
                .map(|i| i.cpu_brand.clone())
                .unwrap_or_else(|| tr_logical(lang, "System Processor", "معالج النظام").to_owned());
            let cpu_subtitle = self
                .inventory
                .as_ref()
                .map(|i| {
                    if is_ar {
                        format!(
                            "{} نواة / {} خيط | {} MHz",
                            i.physical_cores, i.logical_cores, latest.cpu_frequency_mhz
                        )
                    } else {
                        format!(
                            "{} Cores / {} Threads | {} MHz",
                            i.physical_cores, i.logical_cores, latest.cpu_frequency_mhz
                        )
                    }
                })
                .unwrap_or_else(|| format!("{} MHz", latest.cpu_frequency_mhz));
            let cpu_pct = latest.cpu_total_pct.clamp(0.0, 100.0);
            let cpu_pct_disp = format!("{cpu_pct:.1}%");
            let max_core = latest
                .cpu_per_core_pct
                .iter()
                .copied()
                .filter(|v| v.is_finite())
                .fold(0.0f32, f32::max);
            let util_secondary = vec![
                (
                    tr_logical(lang, "Clock", "التردد"),
                    format!("{:.2} GHz", latest.cpu_frequency_mhz as f32 / 1000.0),
                ),
                (
                    tr_logical(lang, "Peak Thread", "أعلى خيط"),
                    format!("{max_core:.1}%"),
                ),
                (
                    tr_logical(lang, "Threads", "الخيوط"),
                    format!("{}", latest.cpu_per_core_pct.len()),
                ),
            ];
            let cpu_util_spec = rtl::HardwareGaugeCard {
                id_source: "cpu_detective_util_gauge",
                category_icon: "[CPU]",
                title: tr_logical(lang, "CPU Load", "حمل المعالج"),
                hardware_model: &cpu_model,
                hardware_subtitle: &cpu_subtitle,
                metric_kind: rtl::GaugeMetricKind::CpuUtilization,
                value: Some(cpu_pct),
                min_value: 0.0,
                max_value: 100.0,
                display_value: &cpu_pct_disp,
                unit_label: "%",
                metric_caption: tr_logical(lang, "CPU Usage", "استهلاك المعالج"),
                secondary_metrics: &util_secondary,
                is_stale,
                interactive: false,
                ..Default::default()
            };

            let (cpu_temp_val, cpu_temp_disp, cpu_temp_unit) = match latest.cpu_temp_c.value {
                Some(t) => (Some(t.clamp(0.0, 120.0)), format!("{t:.1}°C"), "°C"),
                None => (
                    None,
                    tr_logical(lang, "Unavailable", "غير متاح").to_owned(),
                    "",
                ),
            };
            let temp_secondary = vec![
                (
                    tr_logical(lang, "Source", "المصدر"),
                    latest.cpu_temp_c.source.clone(),
                ),
                (
                    tr_logical(lang, "Safety Mode", "الوضع الأمني"),
                    tr_logical(lang, "Read-Only", "قراءة فقط").to_owned(),
                ),
            ];
            let cpu_temp_spec = rtl::HardwareGaugeCard {
                id_source: "cpu_detective_temp_gauge",
                category_icon: "[TEMP]",
                title: tr_logical(lang, "Package Temperature", "حرارة المعالج"),
                hardware_model: &cpu_model,
                hardware_subtitle: sensor_status_text(latest.cpu_temp_c.status, lang),
                metric_kind: rtl::GaugeMetricKind::CpuTemperature,
                value: cpu_temp_val,
                min_value: 0.0,
                max_value: 100.0,
                display_value: &cpu_temp_disp,
                unit_label: cpu_temp_unit,
                metric_caption: tr_logical(lang, "CPU Temperature", "حرارة المعالج"),
                secondary_metrics: &temp_secondary,
                is_stale,
                interactive: false,
                ..Default::default()
            };

            if ui.available_width() >= 500.0 {
                let (c0, c1) = if lang == Language::Arabic {
                    (1, 0)
                } else {
                    (0, 1)
                };
                ui.columns(2, |cols| {
                    rtl::hardware_gauge_card(&mut cols[c0], lang, &cpu_util_spec);
                    rtl::hardware_gauge_card(&mut cols[c1], lang, &cpu_temp_spec);
                });
            } else {
                rtl::hardware_gauge_card(ui, lang, &cpu_util_spec);
                ui.add_space(6.0);
                rtl::hardware_gauge_card(ui, lang, &cpu_temp_spec);
            }

            ui.add_space(6.0);
            let cpu_eval = rtl::evaluate_gauge_metric(
                rtl::GaugeMetricKind::CpuUtilization,
                Some(cpu_pct),
                is_stale,
                lang,
            );
            let is_adv = self.settings.view_mode.is_advanced();
            let cpu_temp_note = if latest.cpu_temp_c.value.is_some() {
                if !is_adv {
                    if latest.cpu_temp_c.source.contains("HWiNFO") {
                        tr_logical(
                            lang,
                            "Live CPU temperature is being read passively from HWiNFO64.",
                            "تُقرأ حرارة المعالج المباشرة بشكل سلبي وآمن من HWiNFO64.",
                        )
                    } else {
                        tr_logical(
                            lang,
                            "Live CPU temperature active via signed PawnIO sensor (pauses automatically while gaming).",
                            "قراءة حرارة المعالج المباشرة نشطة عبر مستشعر PawnIO الموقّع (تتوقف تلقائياً أثناء اللعب).",
                        )
                    }
                } else if latest.cpu_temp_c.source.contains("Thermal Broker") {
                    tr_logical(
                        lang,
                        "Main UI runs as standard user (zero repeated UAC) • Verified Intel CPU Package DTS via demand-start PcdxThermalBroker (0x1A2 / 0x1B1 read-only, stops automatically on app exit or game launch).",
                        "الواجهة الرئيسية تعمل كمستخدم قياسي (بدون UAC متكرر) • حرارة حزمة Intel الحقيقية عبر الوسيط التلقائي PcdxThermalBroker (0x1A2 / 0x1B1 للقراءة فقط، يتوقف تلقائياً عند الخروج أو بدء أي لعبة).",
                    )
                } else if latest.cpu_temp_c.source.contains("PawnIO Helper") {
                    tr_logical(
                        lang,
                        "Main UI runs as standard user • Verified Intel CPU Package DTS read via isolated read-only pcdx-sensor-helper (0x1A2 / 0x1B1 only, zero persistent service, zero HWiNFO64 dependency).",
                        "الواجهة الرئيسية تعمل كمستخدم قياسي • تُقرأ حرارة حزمة Intel الحقيقية عبر المساعد المعزول للقراءة فقط pcdx-sensor-helper (0x1A2 / 0x1B1 فقط، بدون خدمة دائمة، وبدون HWiNFO64).",
                    )
                } else if latest.cpu_temp_c.source.contains("Native Intel DTS") {
                    tr_logical(
                        lang,
                        "Verified Intel CPU Package DTS temperature read directly via read-only MSR (0x1A2 / 0x1B1) with zero HWiNFO64 dependency.",
                        "حرارة حزمة معالج Intel الحقيقية تُقرأ مباشرة عبر سجلّات DTS (0x1A2 / 0x1B1 للقراءة فقط) بدون أي اعتماد على HWiNFO64.",
                    )
                } else if latest.cpu_temp_c.source.contains("HWiNFO") {
                    tr_logical(
                        lang,
                        "Verified CPU Package temperature read passively from HWiNFO64 Shared Memory (read-only, zero kernel drivers loaded by PC Detective).",
                        "حرارة حزمة المعالج الحقيقية تُقرأ بشكل سلبي من ذاكرة HWiNFO64 المشتركة (قراءة فقط، دون تحميل أي تعريف نواة داخل PC Detective).",
                    )
                } else {
                    TextKey::CpuSensorHonestyNote.logical(lang)
                }
            } else {
                match self.native_cpu_status.state {
                    NativeCpuSensorState::DisabledBySafeMode => tr_logical(
                        lang,
                        "CPU temperature sensors are disabled while Safe Mode is active.",
                        "مستشعرات حرارة المعالج معطّلة أثناء تفعيل الوضع الآمن.",
                    ),
                    NativeCpuSensorState::HelperStarting => tr_logical(
                        lang,
                        "Starting native CPU temperature sensor (check Windows UAC prompt)…",
                        "جارٍ تشغيل مستشعر حرارة المعالج الأصلي (تحقق من نافذة UAC)…",
                    ),
                    NativeCpuSensorState::PausedForGameOrAntiCheat => {
                        if is_adv {
                            tr_logical(
                                lang,
                                "Native thermal broker/helper is safely stopped while a game or anti-cheat is active. Note: stopping the broker pauses MSR reads cleanly, but does NOT unload PawnIO itself.",
                                "تم إيقاف الوسيط/المساعد الحراري الأصلي بأمان أثناء تشغيل لعبة أو مضاد غش. تنبيه: إيقاف الوسيط يوقف قراءة MSR بنظافة، لكنه لا يُلغي تحميل PawnIO نفسه.",
                            )
                        } else {
                            tr_logical(
                                lang,
                                "CPU temperature sensor is paused automatically while a game is running.",
                                "توقفت قراءة حرارة المعالج مؤقتاً بأمان أثناء تشغيل اللعبة.",
                            )
                        }
                    }
                    NativeCpuSensorState::AdminPrivilegeRequired
                        if self.native_cpu_status.broker_installed
                            && self.settings.allows_native_thermal_broker() =>
                    {
                        tr_logical(
                            lang,
                            "Reconnecting to the native CPU temperature sensor automatically…",
                            "جارٍ إعادة الاتصال بمستشعر حرارة المعالج تلقائياً…",
                        )
                    }
                    NativeCpuSensorState::AdminPrivilegeRequired
                        if self.native_cpu_status.helper_exe_available =>
                    {
                        tr_logical(
                            lang,
                            "Signed PawnIO is ready. Click 'Enable Native CPU Temperature Now' below to activate live readings.",
                            "تعريف PawnIO الموقّع جاهز. اضغط «تفعيل حرارة المعالج الآن» أدناه لبدء القراءة المباشرة.",
                        )
                    }
                    NativeCpuSensorState::AdminPrivilegeRequired => tr_logical(
                        lang,
                        "Signed PawnIO is detected. Click 'Enable Native CPU Temperature Now' below to finish one-time activation.",
                        "تم اكتشاف PawnIO الموقّع. اضغط «تفعيل حرارة المعالج الآن» أدناه لإكمال التفعيل لمرة واحدة.",
                    ),
                    NativeCpuSensorState::DriverNotInstalled
                        if self.native_cpu_status.env.has_residual_stopped_driver =>
                    {
                        tr_logical(
                            lang,
                            "Signed PawnIO driver is stopped. Click 'Enable Native CPU Temperature Now' below to reactivate it cleanly.",
                            "تعريف PawnIO متوقف حالياً. اضغط «تفعيل حرارة المعالج الآن» أدناه لإعادة تفعيله بنظافة.",
                        )
                    }
                    NativeCpuSensorState::DriverNotInstalled => match self.hwinfo_status.state {
                        HwinfoProviderState::StaleOrSessionExpired => tr_logical(
                            lang,
                            "HWiNFO64 Shared Memory stopped updating (paused or 12-hour Free session limit reached). Restart HWiNFO64 or click 'Enable Native CPU Temperature Now' below.",
                            "توقّف تحديث ذاكرة HWiNFO64 المشتركة (متوقف مؤقتاً أو انتهت مهلة 12 ساعة للنسخة المجانية). أعد تشغيل HWiNFO64 أو اضغط «تفعيل حرارة المعالج الآن» أدناه.",
                        ),
                        _ => tr_logical(
                            lang,
                            "CPU temperature is unavailable because the optional native driver (PawnIO) is not installed. Click 'Enable Native CPU Temperature Now' below for one-time activation, or use HWiNFO64.",
                            "حرارة المعالج غير متاحة لأن التعريف الاختياري (PawnIO) غير مثبّت. اضغط «تفعيل حرارة المعالج الآن» أدناه للتفعيل بضغطة واحدة، أو استخدم HWiNFO64.",
                        ),
                    },
                    NativeCpuSensorState::ModuleMissing => tr_logical(
                        lang,
                        "Signed PawnIO is present, but the verified Intel temperature module is missing. Click 'Enable Native CPU Temperature Now' below to restore it.",
                        "تعريف PawnIO موجود، لكن وحدة قراءة حرارة Intel غير موجودة. اضغط «تفعيل حرارة المعالج الآن» أدناه لاستعادتها.",
                    ),
                    NativeCpuSensorState::UnsupportedCpu => {
                        if is_adv {
                            tr_logical(
                                lang,
                                "Native Intel DTS requires a GenuineIntel CPU with CPUID.06H DTS. You can use optional read-only HWiNFO64 Shared Memory on non-Intel CPUs; fake ACPI values are never shown.",
                                "يتطلب مستشعر Intel DTS الأصلي معالج Intel يدعم CPUID.06H DTS. على المعالجات الأخرى يمكنك استخدام ذاكرة HWiNFO64 المشتركة (للقراءة فقط)؛ لا يتم عرض قيم ACPI وهمية أبداً.",
                            )
                        } else {
                            tr_logical(
                                lang,
                                "The built-in native sensor currently supports Intel CPUs. On AMD or other CPUs, use HWiNFO64 below for live temperature.",
                                "المستشعر الأصلي المدمج يدعم معالجات Intel حالياً. لمعالجات AMD أو غيرها، استخدم خيار HWiNFO64 أدناه لعرض الحرارة المباشرة.",
                            )
                        }
                    }
                    NativeCpuSensorState::DisabledByUser
                        if self.hwinfo_status.state != HwinfoProviderState::Connected =>
                    {
                        tr_logical(
                            lang,
                            "Native CPU temperature sensor is turned off. Click 'Enable Native CPU Temperature Now' below to turn it back on.",
                            "مستشعر حرارة المعالج الأصلي متوقف حالياً. اضغط «تفعيل حرارة المعالج الآن» أدناه لإعادة تشغيله.",
                        )
                    }
                    NativeCpuSensorState::Error
                        if self.native_cpu_status.broker_installed
                            && self.settings.allows_native_thermal_broker() =>
                    {
                        tr_logical(
                            lang,
                            "Native temperature service needs a permission refresh. Click 'Enable Native CPU Temperature Now' below to repair it in one click.",
                            "تحتاج خدمة قراءة الحرارة إلى تحديث صلاحيات. اضغط «تفعيل حرارة المعالج الآن» أدناه لإصلاحها بضغطة واحدة.",
                        )
                    }
                    NativeCpuSensorState::Error => tr_logical(
                        lang,
                        "Unable to read native CPU temperature right now. Click 'Enable Native CPU Temperature Now' or check Settings.",
                        "تعذّرت قراءة حرارة المعالج الأصلية حالياً. اضغط «تفعيل حرارة المعالج الآن» أو راجع الإعدادات.",
                    ),
                    _ => match self.hwinfo_status.state {
                        HwinfoProviderState::StaleOrSessionExpired => tr_logical(
                            lang,
                            "HWiNFO64 Shared Memory stopped updating (paused or 12-hour Free session limit reached). Restart HWiNFO64 or enable the native sensor below.",
                            "توقّف تحديث ذاكرة HWiNFO64 المشتركة (متوقف مؤقتاً أو انتهت مهلة 12 ساعة للنسخة المجانية). أعد تشغيل HWiNFO64 أو فعّل المستشعر الأصلي أدناه.",
                        ),
                        HwinfoProviderState::DisabledBySafeMode => tr_logical(
                            lang,
                            "HWiNFO64 Shared Memory CPU temperature is disabled while Safe Mode is active.",
                            "قراءة حرارة المعالج عبر ذاكرة HWiNFO64 معطّلة أثناء تفعيل الوضع الآمن.",
                        ),
                        _ => {
                            if is_adv {
                                TextKey::CpuSensorHonestyNote.logical(lang)
                            } else {
                                tr_logical(
                                    lang,
                                    "PC Detective never shows fake or guessed CPU temperatures. Enable a verified temperature source below.",
                                    "لا يعرض PC Detective أبداً درجات حرارة وهمية أو تقديرية. فعّل مصدراً موثوقاً لحرارة المعالج أدناه.",
                                )
                            }
                        }
                    },
                }
            };
            rtl::compact_status_action_card(
                ui,
                lang,
                if latest.cpu_temp_c.value.is_some_and(|t| t >= 88.0) {
                    SeverityTone::Warn
                } else {
                    SeverityTone::Info
                },
                &cpu_eval.status_text,
                &cpu_eval.status_explanation,
                Some(cpu_temp_note),
            );
            let broker_auto_authorized = self.native_cpu_status.broker_installed
                && self.settings.allows_native_thermal_broker();
            let can_start_helper = !self.settings.effective_safe_mode()
                && self.settings.native_cpu_temp_enabled
                && self.native_cpu_status.helper_exe_available
                && !self.native_cpu_status.broker_active
                && !broker_auto_authorized
                && matches!(
                    self.native_cpu_status.state,
                    NativeCpuSensorState::AdminPrivilegeRequired | NativeCpuSensorState::Error
                );
            let can_stop_helper = self.native_cpu_status.helper_active
                || self.native_cpu_status.state == NativeCpuSensorState::HelperStarting;
            let safe_mode_now = self.settings.effective_safe_mode();
            let thermal_setup_busy =
                self.optimizer_ui.active_recovery_op() == Some("setup-thermal-sensor");
            let recovery_any_busy = self.optimizer_ui.is_recovery_busy();
            let thermal_feedback_owned = self
                .optimizer_ui
                .thermal_setup_feedback()
                .map(|(en, ar, ok)| (en.to_owned(), ar.to_owned(), ok));
            let hwinfo_installed_exe = self.hwinfo_status.install.exe_path.clone();
            let mut trigger_enable_native_temp = false;
            let mut launch_hwinfo_exe: Option<String> = None;
            let mut jump_to_hwinfo_in_apps = false;
            let mut jump_to_cpu_temp_settings = false;
            if latest.cpu_temp_c.value.is_none() {
                ui.add_space(10.0);
                card_frame()
                    .fill(Color32::from_rgb(16, 24, 38))
                    .stroke(egui::Stroke::new(1.3, Palette::ACCENT_CYAN))
                    .show(ui, |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            rtl::row_wrapped(ui, lang, |ui| {
                                rtl::subheading(
                                    ui,
                                    lang,
                                    tr_logical(
                                        lang,
                                        "How to Enable Live CPU Temperature",
                                        "كيف تفعّل قراءة حرارة المعالج المباشرة؟",
                                    ),
                                    Palette::ACCENT_CYAN,
                                );
                                rtl::pill(
                                    ui,
                                    lang,
                                    SeverityTone::Info,
                                    tr_logical(lang, "1-Click Activation", "تفعيل بضغطة واحدة"),
                                );
                            });
                            ui.add_space(4.0);
                            rtl::label_colored(
                                ui,
                                lang,
                                tr_logical(
                                    lang,
                                    "Windows restricts direct CPU temperature access until you approve a verified sensor source. Activate live readings directly below — no reinstalling required:",
                                    "يقيّد ويندوز قراءة حرارة المعالج المباشرة حتى توافق على مصدر استشعار موثوق. فعّل القراءة المباشرة أدناه بضغطة واحدة دون إعادة التثبيت:",
                                ),
                                Palette::TEXT_SECONDARY,
                            );
                            ui.add_space(8.0);

                            let mut render_opt1 = |ui: &mut Ui| {
                                subcard_frame(false).show(ui, |ui| {
                                    rtl::card_scope(ui, lang, |ui| {
                                        rtl::row_wrapped(ui, lang, |ui| {
                                            rtl::strong(
                                                ui,
                                                lang,
                                                tr_logical(
                                                    lang,
                                                    "Option 1: Native Signed PawnIO Driver",
                                                    "الخيار 1: تعريف PawnIO الأصلي الموقّع",
                                                ),
                                                Palette::ACCENT_EMERALD,
                                            );
                                            rtl::pill(
                                                ui,
                                                lang,
                                                SeverityTone::Ok,
                                                tr_logical(lang, "Recommended", "موصى به"),
                                            );
                                        });
                                        ui.add_space(4.0);
                                        rtl::label_colored(
                                            ui,
                                            lang,
                                            tr_logical(
                                                lang,
                                                "Reads live CPU temperature directly with zero third-party apps running and pauses automatically whenever a game launches.",
                                                "يقرأ حرارة المعالج الحقيقية مباشرة دون برامج خارجية، ويتوقف تلقائياً بمجرد تشغيل أي لعبة.",
                                            ),
                                            Palette::TEXT_SECONDARY,
                                        );
                                        ui.add_space(8.0);
                                        let btn_lbl = if thermal_setup_busy {
                                            tr_logical(
                                                lang,
                                                "Activating CPU Temperature (check UAC)…",
                                                "جارٍ تفعيل حرارة المعالج (تحقق من نافذة UAC)…",
                                            )
                                        } else {
                                            tr_logical(
                                                lang,
                                                "Enable Native CPU Temperature Now",
                                                "تفعيل حرارة المعالج الآن",
                                            )
                                        };
                                        let can_click = !safe_mode_now
                                            && !recovery_any_busy
                                            && self.native_cpu_status.state
                                                != NativeCpuSensorState::UnsupportedCpu;
                                        if ui
                                            .add_enabled_ui(can_click, |ui| {
                                                rtl::btn_primary(
                                                    ui,
                                                    lang,
                                                    btn_lbl,
                                                    Some(tr_logical(
                                                        lang,
                                                        "One-time Windows UAC approval — installs signed PawnIO driver safely and enables live CPU temperature immediately",
                                                        "موافقة مسؤول ويندوز (UAC) لمرة واحدة — يثبّت تعريف PawnIO الموقّع بأمان ويفعّل حرارة المعالج فوراً",
                                                    )),
                                                )
                                            })
                                            .inner
                                            .clicked()
                                        {
                                            trigger_enable_native_temp = true;
                                        }
                                        ui.add_space(3.0);
                                        rtl::small(
                                            ui,
                                            lang,
                                            tr_logical(
                                                lang,
                                                "One-time Windows UAC approval — installs signed PawnIO driver safely",
                                                "موافقة مسؤول ويندوز (UAC) لمرة واحدة — يثبّت تعريف PawnIO الموقّع بأمان",
                                            ),
                                            Palette::TEXT_MUTED,
                                        );
                                        if let Some((ref fb_en, ref fb_ar, fb_ok)) =
                                            thermal_feedback_owned
                                        {
                                            ui.add_space(4.0);
                                            rtl::small(
                                                ui,
                                                lang,
                                                tr_logical(lang, fb_en, fb_ar),
                                                if fb_ok {
                                                    Palette::ACCENT_EMERALD
                                                } else {
                                                    Palette::ACCENT_AMBER
                                                },
                                            );
                                        }
                                    });
                                });
                            };
                            let mut render_opt2 = |ui: &mut Ui| {
                                subcard_frame(false).show(ui, |ui| {
                                    rtl::card_scope(ui, lang, |ui| {
                                        rtl::row_wrapped(ui, lang, |ui| {
                                            rtl::strong(
                                                ui,
                                                lang,
                                                tr_logical(
                                                    lang,
                                                    "Option 2: HWiNFO64 Shared Memory",
                                                    "الخيار 2: ذاكرة HWiNFO64 المشتركة",
                                                ),
                                                Palette::ACCENT_CYAN,
                                            );
                                            rtl::pill(
                                                ui,
                                                lang,
                                                SeverityTone::Neutral,
                                                tr_logical(
                                                    lang,
                                                    "Zero-Driver Alternative",
                                                    "بديل بدون تثبيت تعريف",
                                                ),
                                            );
                                        });
                                        ui.add_space(4.0);
                                        rtl::label_colored(
                                            ui,
                                            lang,
                                            tr_logical(
                                                lang,
                                                "Prefer not to install PawnIO? Open HWiNFO64 in Sensors-Only mode with Shared Memory enabled and leave it in the tray — PC Detective reads temperature passively.",
                                                "تفضّل عدم تثبيت PawnIO؟ افتح HWiNFO64 بوضع الحساسات فقط مع تفعيل Shared Memory واتركه في شريط النظام ليقرأ PC Detective الحرارة تلقائياً.",
                                            ),
                                            Palette::TEXT_SECONDARY,
                                        );
                                        ui.add_space(8.0);
                                        if let Some(ref exe) = hwinfo_installed_exe {
                                            if ui
                                                .add_enabled_ui(!safe_mode_now, |ui| {
                                                    rtl::btn_secondary(
                                                        ui,
                                                        lang,
                                                        tr_logical(
                                                            lang,
                                                            "Launch Installed HWiNFO64",
                                                            "تشغيل HWiNFO64 المثبّت",
                                                        ),
                                                        None,
                                                    )
                                                })
                                                .inner
                                                .clicked()
                                            {
                                                launch_hwinfo_exe = Some(exe.clone());
                                            }
                                        } else if rtl::btn_secondary(
                                            ui,
                                            lang,
                                            tr_logical(
                                                lang,
                                                "Install HWiNFO in Essential Apps",
                                                "تثبيت HWiNFO من التطبيقات الأساسية",
                                            ),
                                            None,
                                        )
                                        .clicked()
                                        {
                                            jump_to_hwinfo_in_apps = true;
                                        }
                                    });
                                });
                            };

                            if ui.available_width() >= 760.0 {
                                ui.columns(2, |cols| {
                                    if lang == Language::Arabic {
                                        render_opt1(&mut cols[1]);
                                        render_opt2(&mut cols[0]);
                                    } else {
                                        render_opt1(&mut cols[0]);
                                        render_opt2(&mut cols[1]);
                                    }
                                });
                            } else {
                                render_opt1(ui);
                                ui.add_space(6.0);
                                render_opt2(ui);
                            }

                            ui.add_space(10.0);
                            rtl::row_wrapped(ui, lang, |ui| {
                                if rtl::btn_secondary(
                                    ui,
                                    lang,
                                    tr_logical(
                                        lang,
                                        "Configure CPU Temperature Sensor",
                                        "إعداد مستشعر حرارة المعالج في الإعدادات",
                                    ),
                                    Some(tr_logical(
                                        lang,
                                        "Jump directly to the CPU Temperature Sensor setup card in Settings",
                                        "الانتقال مباشرة إلى بطاقة إعداد مستشعر حرارة المعالج في الإعدادات",
                                    )),
                                )
                                .clicked()
                                {
                                    jump_to_cpu_temp_settings = true;
                                }
                                if can_start_helper
                                    && rtl::btn_secondary(
                                        ui,
                                        lang,
                                        tr_logical(
                                            lang,
                                            "Start Native Thermal Helper (UAC)",
                                            "تشغيل مساعد الحرارة الأصلي (UAC)",
                                        ),
                                        None,
                                    )
                                    .clicked()
                                {
                                    let _ = self
                                        .channels
                                        .cmd_tx
                                        .try_send(CollectorCommand::StartNativeThermalHelper);
                                }
                                if can_stop_helper
                                    && rtl::btn_secondary(
                                        ui,
                                        lang,
                                        tr_logical(
                                            lang,
                                            "Stop Thermal Helper",
                                            "إيقاف مساعد الحرارة",
                                        ),
                                        None,
                                    )
                                    .clicked()
                                {
                                    let _ = self
                                        .channels
                                        .cmd_tx
                                        .try_send(CollectorCommand::StopNativeThermalHelper);
                                }
                            });
                        });
                    });
            } else if can_stop_helper {
                ui.add_space(6.0);
                rtl::row_wrapped(ui, lang, |ui| {
                    if rtl::btn_secondary(
                        ui,
                        lang,
                        tr_logical(lang, "Stop Thermal Helper", "إيقاف مساعد الحرارة"),
                        None,
                    )
                    .clicked()
                    {
                        let _ = self
                            .channels
                            .cmd_tx
                            .try_send(CollectorCommand::StopNativeThermalHelper);
                    }
                });
            }

            ui.add_space(10.0);

            let num_threads = latest.cpu_per_core_pct.len();
            let cols_count = responsive_cols(ui, 225.0, 4);
            let prefix_w = 44.0;
            let pct_w = 58.0;
            let bar_w =
                ((ui.available_width() - 32.0) / cols_count as f32 - prefix_w - pct_w - 22.0)
                    .clamp(68.0, 148.0);

            let render_core_grid = |ui: &mut Ui| {
                card_frame().show(ui, |ui| {
                    rtl::ltr_grid_scope(ui, |ui| {
                        egui::Grid::new("cpu_cores_full_grid")
                            .striped(true)
                            .spacing([12.0, 6.0])
                            .show(ui, |ui| {
                                for (idx, usage) in latest.cpu_per_core_pct.iter().enumerate() {
                                    let clamped = usage.clamp(0.0, 100.0);
                                    let bar_color = if clamped > 90.0 {
                                        Palette::ACCENT_AMBER
                                    } else if clamped > 55.0 {
                                        Palette::ACCENT_TEAL
                                    } else {
                                        Palette::ACCENT_CYAN
                                    };

                                    ui.horizontal(|ui| {
                                        ui.add_sized(
                                            [prefix_w, 18.0],
                                            egui::Label::new(
                                                RichText::new(format!("T#{idx:02}"))
                                                    .monospace()
                                                    .color(Palette::TEXT_SECONDARY),
                                            ),
                                        );
                                        let (bar_rect, _) = ui.allocate_exact_size(
                                            egui::vec2(bar_w, 13.0),
                                            egui::Sense::hover(),
                                        );
                                        ui.painter().rect_filled(
                                            bar_rect,
                                            egui::Rounding::same(4.0),
                                            Palette::BG_ELEVATED,
                                        );
                                        if clamped > 0.0 {
                                            let fill_rect = egui::Rect::from_min_size(
                                                bar_rect.min,
                                                egui::vec2(
                                                    (bar_rect.width() * (clamped / 100.0)).max(3.0),
                                                    bar_rect.height(),
                                                ),
                                            );
                                            ui.painter().rect_filled(
                                                fill_rect,
                                                egui::Rounding::same(4.0),
                                                bar_color,
                                            );
                                        }
                                        ui.painter().rect_stroke(
                                            bar_rect,
                                            egui::Rounding::same(4.0),
                                            egui::Stroke::new(1.0, Palette::BORDER_SUBTLE),
                                        );
                                        ui.add_sized(
                                            [pct_w, 18.0],
                                            egui::Label::new(
                                                RichText::new(format!("{clamped:5.1}%"))
                                                    .monospace()
                                                    .color(Palette::TEXT_PRIMARY),
                                            ),
                                        );
                                    });

                                    if (idx + 1) % cols_count == 0 || idx + 1 == num_threads {
                                        ui.end_row();
                                    }
                                }
                            });
                    });
                });
            };
            card_frame().show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    if self.settings.view_mode.is_advanced() {
                        rtl::subheading(
                            ui,
                            lang,
                            TextKey::CpuPerCoreHeading.logical(lang),
                            Palette::ACCENT_CYAN,
                        );
                        ui.add_space(4.0);
                        render_core_grid(ui);
                    } else {
                        let default_open = std::env::var("PCDX_CPU_EXPAND_GRID")
                            .ok()
                            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes"));
                        rtl::collapsing_section_colored(
                            ui,
                            lang,
                            ("v65_cpu_cores", self.settings.view_mode.is_advanced()),
                            TextKey::CpuPerCoreHeading.logical(lang),
                            Palette::ACCENT_CYAN,
                            default_open,
                            render_core_grid,
                        );
                    }
                });
            });

            let max_core = latest
                .cpu_per_core_pct
                .iter()
                .cloned()
                .fold(0.0f32, f32::max);
            if max_core > 90.0 && latest.cpu_total_pct < 40.0 {
                ui.add_space(6.0);
                rtl::card_scope(ui, lang, |ui| {
                    let msg = if lang == Language::Arabic {
                        format!(
                            "ملاحظة: رُصد تشبع في خيط معالجة منفرد ({max_core:.1}%) بينما الحمل الكلي للمعالج {0:.1}% فقط.",
                            latest.cpu_total_pct
                        )
                    } else {
                        format!(
                            "Notice: Single-thread contention observed (Peak thread {max_core:.1}%, total CPU {:.1}%).",
                            latest.cpu_total_pct
                        )
                    };
                    rtl::label_colored(ui, lang, &msg, Palette::ACCENT_AMBER);
                });
            }
            if trigger_enable_native_temp {
                self.trigger_one_click_native_cpu_temp(safe_mode_now);
            }
            if let Some(exe_path) = launch_hwinfo_exe {
                self.settings.hwinfo_cpu_temp_enabled = true;
                match launch_installed_hwinfo_with_consent(
                    std::path::Path::new(&exe_path),
                    safe_mode_now,
                ) {
                    Ok(()) => {
                        let _ = self
                            .channels
                            .cmd_tx
                            .try_send(CollectorCommand::RefreshHwinfoSensor);
                        self.hwinfo_launch_feedback = Some((
                            tr_logical(
                                lang,
                                "HWiNFO64 launched. Once Shared Memory is enabled, CPU temperature connects automatically.",
                                "تم تشغيل HWiNFO64. بمجرد تفعيل الذاكرة المشتركة ستظهر حرارة المعالج تلقائياً.",
                            )
                            .to_owned(),
                            true,
                        ));
                    }
                    Err(err) => {
                        self.hwinfo_launch_feedback = Some((err, false));
                    }
                }
            }
            if jump_to_hwinfo_in_apps {
                self.active_area = AppArea::EssentialApps;
                self.essential_apps.category_filter = None;
                self.essential_apps.search_query = "HWiNFO".to_owned();
            }
            if jump_to_cpu_temp_settings {
                self.navigate_to_settings_section(SettingsFocusTarget::CpuTempSensor);
            }
        } else {
            rtl::empty_state(
                ui,
                lang,
                SeverityTone::Info,
                TextKey::EmptyTelemetryTitle.logical(lang),
                TextKey::EmptyTelemetryDetail.logical(lang),
            );
        }
    }

    // ------------------------------------------------------------------------
    // TAB 4: GPU DETECTIVE
    // ------------------------------------------------------------------------
    fn render_gpu_detective(&mut self, ui: &mut Ui) {
        let lang = self.settings.language;
        let is_ar = lang == Language::Arabic;
        self.render_tab_v65_header_and_guide(ui, ScreenTab::GpuDetective);

        if let Some(latest) = self.history.back() {
            let is_stale = self.is_latest_sample_stale(latest);
            let g = &latest.gpu;
            let (c_str, c_col) = self.format_sourced(&g.core_clock_mhz, "MHz");
            let (p_str, p_col) = self.format_sourced(&g.power_draw_w, "W");
            let vram_note = match (g.vram_used_mb.value, g.vram_total_mb.value) {
                (Some(used), Some(tot)) => {
                    format!("{:.1}/{:.1} GB", used as f32 / 1024.0, tot as f32 / 1024.0)
                }
                _ => tr_logical(lang, "Unavailable", "غير متاح").to_owned(),
            };
            let gpu_subtitle = match g.vram_total_mb.value {
                Some(tot) => {
                    let gb = tot as f32 / 1024.0;
                    if is_ar {
                        format!("{gb:.1} GB ذاكرة فيديو مخصصة (VRAM)")
                    } else {
                        format!("{gb:.1} GB Dedicated VRAM")
                    }
                }
                None => sensor_status_text(g.utilization_pct.status, lang).to_owned(),
            };

            let (util_val, util_disp, util_unit) = match g.utilization_pct.value {
                Some(u) => (Some((u as f32).clamp(0.0, 100.0)), format!("{u}%"), "%"),
                None => (
                    None,
                    tr_logical(lang, "Unavailable", "غير متاح").to_owned(),
                    "",
                ),
            };
            let (temp_val, temp_disp, temp_unit) = match g.temperature_c.value {
                Some(t) => (Some((t as f32).clamp(0.0, 120.0)), format!("{t}°C"), "°C"),
                None => (
                    None,
                    tr_logical(lang, "Unavailable", "غير متاح").to_owned(),
                    "",
                ),
            };

            let util_secondary = vec![
                (TextKey::GpuClock.logical(lang), c_str.clone()),
                (TextKey::GpuPower.logical(lang), p_str.clone()),
            ];
            let temp_secondary = vec![
                ("VRAM", vram_note.clone()),
                (TextKey::GpuClock.logical(lang), c_str.clone()),
            ];

            let util_spec = rtl::HardwareGaugeCard {
                id_source: "gpu_detective_util_gauge",
                category_icon: "[GPU]",
                title: TextKey::GpuCoreUtil.logical(lang),
                hardware_model: &g.model_name,
                hardware_subtitle: &gpu_subtitle,
                metric_kind: rtl::GaugeMetricKind::GpuUtilization,
                value: util_val,
                min_value: 0.0,
                max_value: 100.0,
                display_value: &util_disp,
                unit_label: util_unit,
                metric_caption: tr_logical(lang, "GPU Usage", "استهلاك الرسوميات"),
                secondary_metrics: &util_secondary,
                is_stale,
                interactive: false,
                ..Default::default()
            };
            let temp_subtitle = if self.settings.view_mode.is_advanced() {
                g.temperature_c.source.as_str()
            } else {
                tr_logical(lang, "Live GPU sensor", "مستشعر البطاقة المباشر")
            };
            let temp_spec = rtl::HardwareGaugeCard {
                id_source: "gpu_detective_temp_gauge",
                category_icon: "[TEMP]",
                title: TextKey::GpuCoreTemp.logical(lang),
                hardware_model: &g.model_name,
                hardware_subtitle: temp_subtitle,
                metric_kind: rtl::GaugeMetricKind::GpuTemperature,
                value: temp_val,
                min_value: 0.0,
                max_value: 100.0,
                display_value: &temp_disp,
                unit_label: temp_unit,
                metric_caption: tr_logical(lang, "GPU Temperature", "حرارة الرسوميات"),
                secondary_metrics: &temp_secondary,
                is_stale,
                interactive: false,
                ..Default::default()
            };

            if ui.available_width() >= 500.0 {
                let (c0, c1) = if lang == Language::Arabic {
                    (1, 0)
                } else {
                    (0, 1)
                };
                ui.columns(2, |cols| {
                    rtl::hardware_gauge_card(&mut cols[c0], lang, &util_spec);
                    rtl::hardware_gauge_card(&mut cols[c1], lang, &temp_spec);
                });
            } else {
                rtl::hardware_gauge_card(ui, lang, &util_spec);
                ui.add_space(6.0);
                rtl::hardware_gauge_card(ui, lang, &temp_spec);
            }

            ui.add_space(8.0);
            let cols = responsive_cols(ui, 210.0, 2);
            let render_clock_card = |ui: &mut Ui| {
                subcard_frame(false).show(ui, |ui| {
                    rtl::card_scope(ui, lang, |ui| {
                        rtl::small(
                            ui,
                            lang,
                            TextKey::GpuClock.logical(lang),
                            Palette::TEXT_MUTED,
                        );
                        ui.heading(RichText::new(rtl::visual_str(lang, &c_str)).color(c_col));
                    });
                });
            };
            let render_power_card = |ui: &mut Ui| {
                subcard_frame(false).show(ui, |ui| {
                    rtl::card_scope(ui, lang, |ui| {
                        rtl::small(
                            ui,
                            lang,
                            TextKey::GpuPower.logical(lang),
                            Palette::TEXT_MUTED,
                        );
                        ui.heading(RichText::new(rtl::visual_str(lang, &p_str)).color(p_col));
                    });
                });
            };
            if cols >= 2 {
                ui.columns(2, |c| {
                    render_clock_card(&mut c[0]);
                    render_power_card(&mut c[1]);
                });
            } else {
                render_clock_card(ui);
                ui.add_space(4.0);
                render_power_card(ui);
            }

            ui.add_space(8.0);
            card_frame().show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::subheading(
                        ui,
                        lang,
                        TextKey::GpuVramBreakdown.logical(lang),
                        Palette::ACCENT_CYAN,
                    );
                    let (v_str, _) = self.format_sourced(&g.vram_used_mb, "MB");
                    let (tot_str, _) = self.format_sourced(&g.vram_total_mb, "MB");
                    rtl::label(
                        ui,
                        lang,
                        &format!(
                            "{}: {v_str} / {tot_str}",
                            tr_logical(lang, "System VRAM", "ذاكرة الفيديو للنظام"),
                        ),
                    );
                    if let (Some(used), Some(tot)) = (g.vram_used_mb.value, g.vram_total_mb.value) {
                        if tot > 0 {
                            ui.add(
                                egui::ProgressBar::new(used as f32 / tot as f32).show_percentage(),
                            );
                        }
                    }
                    let (app_vram, _) = self.format_sourced(&g.dxgi_process_vram_mb, "MB");
                    rtl::small(
                        ui,
                        lang,
                        &format!(
                            "{}: {app_vram}",
                            if self.settings.view_mode.is_advanced() {
                                tr_logical(
                                    lang,
                                    "PC Detective DXGI Process VRAM (Self)",
                                    "ذاكرة فيديو البرنامج عبر DXGI (الحصة الذاتية)",
                                )
                            } else {
                                tr_logical(
                                    lang,
                                    "PC Detective VRAM Usage",
                                    "استهلاك البرنامج لذاكرة الفيديو",
                                )
                            }
                        ),
                        Palette::TEXT_MUTED,
                    );
                });
            });

            ui.add_space(8.0);
            card_frame().show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::subheading(
                            ui,
                            lang,
                            TextKey::GpuTempVramHistoryTitle.logical(lang),
                            Palette::ACCENT_CYAN,
                        );
                        rtl::checkbox(
                            ui,
                            lang,
                            &mut self.gpu_show_util,
                            tr_logical(lang, "GPU Core %", "استهلاك النواة %"),
                        );
                        rtl::checkbox(
                            ui,
                            lang,
                            &mut self.gpu_show_temp,
                            tr_logical(lang, "Temp (°C)", "الحرارة °C"),
                        );
                        rtl::checkbox(
                            ui,
                            lang,
                            &mut self.gpu_show_vram,
                            tr_logical(lang, "VRAM Used %", "ذاكرة الفيديو %"),
                        );
                    });
                    let slice = self.history.make_contiguous();
                    let gpu_segs = extract_segments(slice, 8.0, |f| {
                        f.gpu.utilization_pct.value.map(|u| u as f64)
                    });
                    let gpu_temp_segs = extract_segments(slice, 8.0, |f| {
                        f.gpu.temperature_c.value.map(|t| t as f64)
                    });
                    let gpu_vram_segs = extract_segments(slice, 8.0, |f| {
                        let u = f.gpu.vram_used_mb.value? as f64;
                        let tot = f.gpu.vram_total_mb.value?.max(1) as f64;
                        Some((u / tot) * 100.0)
                    });
                    if gpu_segs.is_empty() && gpu_temp_segs.is_empty() && gpu_vram_segs.is_empty() {
                        rtl::small(
                            ui,
                            lang,
                            TextKey::GpuNoHistoryYet.logical(lang),
                            Palette::TEXT_MUTED,
                        );
                    } else {
                        let mut gpu_hidden = std::collections::BTreeSet::new();
                        if !self.gpu_show_util {
                            gpu_hidden.insert("gpu_util".to_owned());
                        }
                        if !self.gpu_show_temp {
                            gpu_hidden.insert("gpu_temp".to_owned());
                        }
                        if !self.gpu_show_vram {
                            gpu_hidden.insert("gpu_vram".to_owned());
                        }
                        rtl::interactive_chart_legend(
                            ui,
                            lang,
                            &[
                                (
                                    "gpu_util",
                                    tr_logical(lang, "GPU Core %", "نواة البطاقة %"),
                                    Palette::ACCENT_EMERALD,
                                ),
                                (
                                    "gpu_temp",
                                    tr_logical(lang, "GPU Temp °C", "الحرارة °C"),
                                    Palette::ACCENT_AMBER,
                                ),
                                (
                                    "gpu_vram",
                                    tr_logical(lang, "VRAM Used %", "VRAM %"),
                                    Palette::ACCENT_VIOLET,
                                ),
                            ],
                            &mut gpu_hidden,
                        );
                        self.gpu_show_util = !gpu_hidden.contains("gpu_util");
                        self.gpu_show_temp = !gpu_hidden.contains("gpu_temp");
                        self.gpu_show_vram = !gpu_hidden.contains("gpu_vram");
                        ui.add_space(4.0);
                        Plot::new("gpu_history_plot")
                            .height(230.0)
                            .include_y(0.0)
                            .include_y(100.0)
                            .x_axis_formatter(|mark, _range| format_local_timestamp(mark.value))
                            .show(ui, |plot_ui| {
                                if self.gpu_show_util {
                                    for (idx, seg) in gpu_segs.into_iter().enumerate() {
                                        let line = Line::new(seg)
                                            .color(Palette::ACCENT_EMERALD)
                                            .width(2.0);
                                        let line = if idx == 0 {
                                            line.name(rtl::visual_str(
                                                lang,
                                                tr_logical(lang, "GPU Core %", "نواة البطاقة %"),
                                            ))
                                        } else {
                                            line.name("")
                                        };
                                        plot_ui.line(line);
                                    }
                                }
                                if self.gpu_show_temp {
                                    for (idx, seg) in gpu_temp_segs.into_iter().enumerate() {
                                        let line =
                                            Line::new(seg).color(Palette::ACCENT_AMBER).width(1.8);
                                        let line = if idx == 0 {
                                            line.name(rtl::visual_str(
                                                lang,
                                                tr_logical(lang, "GPU Temp °C", "الحرارة °C"),
                                            ))
                                        } else {
                                            line.name("")
                                        };
                                        plot_ui.line(line);
                                    }
                                }
                                if self.gpu_show_vram {
                                    for (idx, seg) in gpu_vram_segs.into_iter().enumerate() {
                                        let line =
                                            Line::new(seg).color(Palette::ACCENT_VIOLET).width(1.8);
                                        let line = if idx == 0 {
                                            line.name(rtl::visual_str(
                                                lang,
                                                tr_logical(lang, "VRAM Used %", "VRAM %"),
                                            ))
                                        } else {
                                            line.name("")
                                        };
                                        plot_ui.line(line);
                                    }
                                }
                            });
                    }
                });
            });
        } else {
            rtl::empty_state(
                ui,
                lang,
                SeverityTone::Info,
                TextKey::EmptyTelemetryTitle.logical(lang),
                TextKey::EmptyTelemetryDetail.logical(lang),
            );
        }
    }

    // ------------------------------------------------------------------------
    // TAB 5: RAM DETECTIVE
    // ------------------------------------------------------------------------
    fn render_ram_detective(&mut self, ui: &mut Ui) {
        let lang = self.settings.language;
        let is_ar = lang == Language::Arabic;
        self.render_tab_v65_header_and_guide(ui, ScreenTab::RamDetective);

        if let Some(latest) = self.history.back().cloned() {
            let is_stale = self.is_latest_sample_stale(&latest);
            let m = &latest.memory;
            let phys_pct = (m.in_use_physical_mb as f32 / m.total_physical_mb.max(1) as f32
                * 100.0)
                .clamp(0.0, 100.0);
            let phys_disp = format!("{phys_pct:.1}%");
            let total_gb = m.total_physical_mb as f64 / 1024.0;
            let used_gb = m.in_use_physical_mb as f64 / 1024.0;
            let avail_gb = m.available_physical_mb as f64 / 1024.0;
            let phys_model = format!(
                "{total_gb:.1} GB {}",
                tr_logical(lang, "Physical RAM", "ذاكرة فعلية")
            );
            let phys_subtitle = if is_ar {
                format!("السعة المثبتة: {} MB", m.total_physical_mb)
            } else {
                format!("Installed Capacity: {} MB", m.total_physical_mb)
            };
            let phys_secondary = vec![
                (
                    tr_logical(lang, "Used", "المستخدم"),
                    format!("{used_gb:.1} GB"),
                ),
                (
                    tr_logical(lang, "Available", "المتاح"),
                    format!("{avail_gb:.1} GB"),
                ),
            ];
            let phys_spec = rtl::HardwareGaugeCard {
                id_source: "ram_detective_phys_gauge",
                category_icon: "[RAM]",
                title: TextKey::RamPhysicalTitle.logical(lang),
                hardware_model: &phys_model,
                hardware_subtitle: &phys_subtitle,
                metric_kind: rtl::GaugeMetricKind::PhysicalRamUsage,
                value: Some(phys_pct),
                min_value: 0.0,
                max_value: 100.0,
                display_value: &phys_disp,
                unit_label: "%",
                metric_caption: tr_logical(lang, "RAM Used", "الذاكرة المستخدمة"),
                secondary_metrics: &phys_secondary,
                is_stale,
                interactive: false,
                ..Default::default()
            };

            let (commit_val, commit_disp, commit_unit, commit_sub, commit_sec) =
                match (m.commit_total_mb.value, m.commit_limit_mb.value) {
                    (Some(used), Some(limit)) if limit > 0 => {
                        let c_pct = ((used as f32 / limit as f32) * 100.0).clamp(0.0, 100.0);
                        let ugb = used as f64 / 1024.0;
                        let lgb = limit as f64 / 1024.0;
                        let fg = (limit.saturating_sub(used)) as f64 / 1024.0;
                        (
                            Some(c_pct),
                            format!("{c_pct:.1}%"),
                            "%",
                            format!("Win32 Commit Charge ({used} / {limit} MB)"),
                            vec![
                                (
                                    tr_logical(lang, "Committed", "المحجوز"),
                                    format!("{ugb:.1}/{lgb:.1} GB"),
                                ),
                                (
                                    tr_logical(lang, "Headroom", "المتبقي"),
                                    format!("{fg:.1} GB"),
                                ),
                            ],
                        )
                    }
                    _ => (
                        None,
                        tr_logical(lang, "Unavailable", "غير متاح").to_owned(),
                        "",
                        TextKey::RamCommitHint.logical(lang).to_owned(),
                        vec![],
                    ),
                };
            let commit_spec = rtl::HardwareGaugeCard {
                id_source: "ram_detective_commit_gauge",
                category_icon: "[VM]",
                title: TextKey::RamCommitTitle.logical(lang),
                hardware_model: tr_logical(
                    lang,
                    "Windows Virtual Commit Pool",
                    "نطاق الالتزام الافتراضي (RAM + Pagefile)",
                ),
                hardware_subtitle: &commit_sub,
                metric_kind: rtl::GaugeMetricKind::MemoryCommitPressure,
                value: commit_val,
                min_value: 0.0,
                max_value: 100.0,
                display_value: &commit_disp,
                unit_label: commit_unit,
                metric_caption: tr_logical(lang, "Commit Charge", "نسبة الالتزام الافتراضي"),
                secondary_metrics: &commit_sec,
                is_stale,
                interactive: false,
                ..Default::default()
            };

            if ui.available_width() >= 500.0 {
                let (c0, c1) = if lang == Language::Arabic {
                    (1, 0)
                } else {
                    (0, 1)
                };
                ui.columns(2, |cols| {
                    rtl::hardware_gauge_card(&mut cols[c0], lang, &phys_spec);
                    rtl::hardware_gauge_card(&mut cols[c1], lang, &commit_spec);
                });
            } else {
                rtl::hardware_gauge_card(ui, lang, &phys_spec);
                ui.add_space(6.0);
                rtl::hardware_gauge_card(ui, lang, &commit_spec);
            }

            ui.add_space(6.0);
            let (standby, standby_col) = self.format_sourced(&m.standby_cached_mb, "MB");
            card_frame().show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::strong(
                            ui,
                            lang,
                            TextKey::RamStandbyTitle.logical(lang),
                            Palette::TEXT_PRIMARY,
                        );
                        ui.separator();
                        rtl::strong(ui, lang, &standby, standby_col);
                        ui.separator();
                        let standby_hint = if self.settings.view_mode.is_advanced() {
                            TextKey::RamStandbyHint.logical(lang)
                        } else {
                            tr_logical(
                                lang,
                                "Clean file cache released automatically by Windows on demand — not a memory leak.",
                                "ذاكرة تخزين مؤقت نظيفة يحررها ويندوز تلقائياً عند الحاجة وليست تسريباً للذاكرة.",
                            )
                        };
                        rtl::small(ui, lang, standby_hint, Palette::TEXT_MUTED);
                    });
                });
            });

            if self.settings.view_mode.is_advanced() {
                ui.add_space(8.0);
                card_frame().show(ui, |ui| {
                    rtl::card_scope(ui, lang, |ui| {
                        let mut render_ram_section = |ui: &mut Ui| {
                        rtl::row_wrapped(ui, lang, |ui| {
                            rtl::label(ui, lang, TextKey::LabelSearch.logical(lang));
                            ui.text_edit_singleline(&mut self.process_search);
                            ui.separator();
                            rtl::label(ui, lang, TextKey::LabelSortBy.logical(lang));
                            for (col, key) in [
                                (RamSortCol::WorkingSet, TextKey::RamColWorkingSet),
                                (RamSortCol::PrivateCommit, TextKey::RamColPrivateCommit),
                                (RamSortCol::GrowthRate, TextKey::RamColGrowthRate),
                                (RamSortCol::R2, TextKey::RamColR2),
                                (RamSortCol::Name, TextKey::RamColName),
                            ] {
                                let selected = self.ram_sort_col == col;
                                if rtl::selectable(ui, lang, selected, key.logical(lang)).clicked()
                                {
                                    if selected {
                                        self.ram_sort_desc = !self.ram_sort_desc;
                                    } else {
                                        self.ram_sort_col = col;
                                        self.ram_sort_desc = true;
                                    }
                                }
                            }
                            ui.label(if self.ram_sort_desc { "▼" } else { "▲" });
                        });

                        ui.add_space(6.0);
                        let filter = self.process_search.to_lowercase();
                        let mut procs: Vec<_> = latest
                            .top_processes
                            .iter()
                            .filter(|p| {
                                filter.is_empty() || p.name.to_lowercase().contains(&filter)
                            })
                            .cloned()
                            .collect();

                        procs.sort_by(|a, b| {
                            let ord = match self.ram_sort_col {
                                RamSortCol::Pid => a.pid.cmp(&b.pid),
                                RamSortCol::Name => {
                                    a.name.to_lowercase().cmp(&b.name.to_lowercase())
                                }
                                RamSortCol::WorkingSet => a.working_set_mb.cmp(&b.working_set_mb),
                                RamSortCol::PrivateCommit => a
                                    .private_bytes_mb
                                    .value
                                    .unwrap_or(0)
                                    .cmp(&b.private_bytes_mb.value.unwrap_or(0)),
                                RamSortCol::GrowthRate => a
                                    .growth_rate_mb_per_min
                                    .partial_cmp(&b.growth_rate_mb_per_min)
                                    .unwrap_or(std::cmp::Ordering::Equal),
                                RamSortCol::R2 => a
                                    .r_squared
                                    .partial_cmp(&b.r_squared)
                                    .unwrap_or(std::cmp::Ordering::Equal),
                            };
                            if self.ram_sort_desc {
                                ord.reverse()
                            } else {
                                ord
                            }
                        });

                        if procs.is_empty() {
                            rtl::small(
                                ui,
                                lang,
                                TextKey::EmptyProcessSearch.logical(lang),
                                Palette::TEXT_MUTED,
                            );
                        } else {
                            rtl::ltr_grid_scope(ui, |ui| {
                                ScrollArea::horizontal()
                                    .id_salt("ram_leak_hscroll")
                                    .show(ui, |ui| {
                                        egui::Grid::new("ram_leak_full_grid")
                                            .striped(true)
                                            .spacing([12.0, 4.0])
                                            .show(ui, |ui| {
                                                rtl::strong(ui, lang, TextKey::RamColPid.logical(lang), Palette::TEXT_SECONDARY);
                                                rtl::strong(ui, lang, TextKey::RamColName.logical(lang), Palette::TEXT_SECONDARY);
                                                rtl::strong(ui, lang, TextKey::RamColWorkingSet.logical(lang), Palette::TEXT_SECONDARY);
                                                rtl::strong(ui, lang, TextKey::RamColPrivateCommit.logical(lang), Palette::TEXT_SECONDARY);
                                                rtl::strong(ui, lang, TextKey::RamColGrowthRate.logical(lang), Palette::TEXT_SECONDARY);
                                                rtl::strong(ui, lang, TextKey::RamColR2.logical(lang), Palette::TEXT_SECONDARY);
                                                rtl::strong(ui, lang, TextKey::RamColSamples.logical(lang), Palette::TEXT_SECONDARY);
                                                rtl::strong(ui, lang, TextKey::RamColAssessment.logical(lang), Palette::TEXT_SECONDARY);
                                                ui.end_row();

                                                for p in &procs {
                                                    ui.label(format!("{}", p.pid));
                                                    ui.label(RichText::new(&p.name).strong());
                                                    ui.label(format!("{} MB", p.working_set_mb));
                                                    rtl::label(ui, lang, &self.format_sourced(&p.private_bytes_mb, "MB").0);

                                                    let rate_col = match p.leak_assessment {
                                                        crate::collectors::ProcessLeakAssessment::SustainedGrowth => {
                                                            Palette::ACCENT_ROSE
                                                        }
                                                        crate::collectors::ProcessLeakAssessment::SuspectedGrowth => {
                                                            Palette::ACCENT_AMBER
                                                        }
                                                        crate::collectors::ProcessLeakAssessment::Stable => {
                                                            Palette::ACCENT_EMERALD
                                                        }
                                                        crate::collectors::ProcessLeakAssessment::InsufficientEvidence => {
                                                            Palette::ACCENT_SLATE
                                                        }
                                                    };
                                                    let status_text = leak_assessment_text(
                                                        p.leak_assessment,
                                                        p.sample_count,
                                                        p.observation_duration_mins,
                                                        p.growth_rate_mb_per_min,
                                                        lang,
                                                    );

                                                    ui.label(
                                                        RichText::new(format!("{:+.2} MB/min", p.growth_rate_mb_per_min))
                                                            .color(rate_col)
                                                            .strong(),
                                                    );
                                                    ui.label(format!("{:.2}", p.r_squared));
                                                    ui.label(format!("{}", p.sample_count));
                                                    rtl::label_colored(ui, lang, &status_text, rate_col);
                                                    ui.end_row();
                                                }
                                            });
                                    });
                            });
                        }
                    };
                        render_ram_section(ui);
                    });
                });
            }

            ui.add_space(8.0);

            card_frame().show(ui, |ui| {
                let is_advanced = self.settings.view_mode.is_advanced();
                rtl::card_scope(ui, lang, |ui| {
                    rtl::subheading(
                        ui,
                        lang,
                        if is_advanced {
                            TextKey::RamWorkflowHeading.logical(lang)
                        } else {
                            tr_logical(lang, "Memory Health & Top Apps", "حالة الذاكرة وأكثر البرامج استهلاكاً")
                        },
                        Palette::ACCENT_CYAN,
                    );

                    let mem_assessment =
                        crate::diagnostics::memory_pressure::evaluate_memory_pressure(&latest);
                    let status_title = if lang == Language::Arabic {
                        &mem_assessment.title_ar
                    } else {
                        &mem_assessment.title_en
                    };
                    let status_col = match mem_assessment.severity {
                        crate::diagnostics::memory_pressure::MemorySeverity::Critical => {
                            Palette::ACCENT_ROSE
                        }
                        crate::diagnostics::memory_pressure::MemorySeverity::Warning => {
                            Palette::ACCENT_AMBER
                        }
                        crate::diagnostics::memory_pressure::MemorySeverity::Elevated => {
                            Color32::from_rgb(253, 224, 71)
                        }
                        crate::diagnostics::memory_pressure::MemorySeverity::Normal => {
                            Palette::ACCENT_EMERALD
                        }
                    };

                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::strong(
                            ui,
                            lang,
                            TextKey::RamCurrentState.logical(lang),
                            Palette::TEXT_PRIMARY,
                        );
                        rtl::strong(ui, lang, status_title, status_col);
                    });
                    let detail_text = if lang == Language::Arabic {
                        &mem_assessment.short_summary_ar
                    } else {
                        &mem_assessment.short_summary_en
                    };
                    rtl::small(ui, lang, detail_text, Palette::TEXT_SECONDARY);

                    if !is_advanced {
                        if !latest.top_processes.is_empty() {
                            ui.add_space(6.0);
                            rtl::strong(
                                ui,
                                lang,
                                tr_logical(lang, "Top Apps Using RAM", "أكثر البرامج استخداماً للذاكرة"),
                                Palette::TEXT_PRIMARY,
                            );
                            for p in latest.top_processes.iter().take(5) {
                                rtl::small(
                                    ui,
                                    lang,
                                    &format!("• {} — {} MB", p.name, p.working_set_mb),
                                    Palette::TEXT_SECONDARY,
                                );
                            }
                        }
                    } else {
                        ui.add_space(6.0);
                        rtl::collapsing_section(
                            ui,
                            lang,
                            "ram_sec_1_residents",
                            tr_logical(
                                lang,
                                "1. Top Resident Consumers Breakdown (Working Set vs Private Commit)",
                                "1. تفصيل أعلى العمليات استهلاكاً (مساحة العمل الفيزيائية مقابل الالتزام الخاص)",
                            ),
                            true,
                            |ui| {
                                rtl::label(
                                    ui,
                                    lang,
                                    tr_logical(
                                        lang,
                                        "Working Set represents physical RAM currently occupied by the process. Private Commit is virtual memory guaranteed by the OS.",
                                        "مساحة العمل (Working Set) تمثل الرام الفيزيائي المشغول حالياً، بينما الالتزام الخاص يمثل الذاكرة الافتراضية المحجوزة للعملية.",
                                    ),
                                );
                                for p in latest.top_processes.iter().take(4) {
                                    let priv_str = self.format_sourced(&p.private_bytes_mb, "MB").0;
                                    let ws_lbl = tr_logical(lang, "Working Set", "مساحة العمل");
                                    let priv_lbl = tr_logical(lang, "Private Commit", "الالتزام الخاص");
                                    rtl::small(
                                        ui,
                                        lang,
                                        &format!(
                                            "• {} (PID {}): {} MB {ws_lbl} | {} {priv_lbl}",
                                            p.name, p.pid, p.working_set_mb, priv_str
                                        ),
                                        Palette::TEXT_SECONDARY,
                                    );
                                }
                            },
                        );

                        ui.add_space(6.0);
                        rtl::collapsing_section(
                            ui,
                            lang,
                            "ram_sec_2_taxonomy",
                            tr_logical(
                                lang,
                                "2. Reclaimable vs Non-Reclaimable Memory Taxonomy",
                                "2. تصنيف الذاكرة القابلة للاسترداد وغير القابلة للاسترداد",
                            ),
                            true,
                            |ui| {
                                let tax_cols = responsive_cols(ui, 290.0, 2);
                                let render_reclaim = |ui: &mut Ui| {
                                    subcard_frame(false).show(ui, |ui| {
                                        rtl::card_scope(ui, lang, |ui| {
                                            rtl::strong(
                                                ui,
                                                lang,
                                                tr_logical(
                                                    lang,
                                                    "Reclaimable Memory:",
                                                    "ذاكرة قابلة للاسترداد تلقائياً:",
                                                ),
                                                Palette::ACCENT_EMERALD,
                                            );
                                            rtl::small(
                                                ui,
                                                lang,
                                                tr_logical(
                                                    lang,
                                                    "• Windows Standby / File Cache: Clean cached files (read-only binaries, game assets, DLLs). Instantly released upon demand with ZERO disk writes.",
                                                    "• الذاكرة الاحتياطية (Standby Cache): ملفات مخبأة نظيفة يتم تحريرها فوراً عند الحاجة دون أي كتابة على القرص.",
                                                ),
                                                Palette::TEXT_SECONDARY,
                                            );
                                            rtl::small(
                                                ui,
                                                lang,
                                                tr_logical(
                                                    lang,
                                                    "• Unmodified Working Set Pages: Clean executable code pages that can be discarded without paging to disk.",
                                                    "• صفحات مساحة العمل غير المعدلة: صفحات كود نظيفة يمكن التخلص منها دون ترحيل للقرص.",
                                                ),
                                                Palette::TEXT_SECONDARY,
                                            );
                                            rtl::small(
                                                ui,
                                                lang,
                                                tr_logical(
                                                    lang,
                                                    "• Pageable Idle Private Pages: Modified heap pages that can be paged out to disk pagefile if critical pressure occurs.",
                                                    "• صفحات الذاكرة الخاصة القابلة للترحيل: صفحات يمكن كتابتها في ملف الترحيل إذا اشتد الضغط.",
                                                ),
                                                Palette::TEXT_SECONDARY,
                                            );
                                        });
                                    });
                                };
                                let render_nonreclaim = |ui: &mut Ui| {
                                    subcard_frame(false).show(ui, |ui| {
                                        rtl::card_scope(ui, lang, |ui| {
                                            rtl::strong(
                                                ui,
                                                lang,
                                                tr_logical(
                                                    lang,
                                                    "Non-Reclaimable Memory:",
                                                    "ذاكرة غير قابلة للاسترداد الفوري:",
                                                ),
                                                Palette::ACCENT_AMBER,
                                            );
                                            rtl::small(
                                                ui,
                                                lang,
                                                tr_logical(
                                                    lang,
                                                    "• Non-Paged Pool: Kernel drivers, network socket buffers, and core Windows NT subsystem structures.",
                                                    "• التجمع غير القابل للترحيل (Non-Paged Pool): برامج التشغيل ومخازن الشبكة وبنية نواة النظام.",
                                                ),
                                                Palette::TEXT_SECONDARY,
                                            );
                                            rtl::small(
                                                ui,
                                                lang,
                                                tr_logical(
                                                    lang,
                                                    "• Locked / Pinned Physical RAM: Direct Memory Access (DMA) buffers and DirectX/Vulkan staging memory.",
                                                    "• الذاكرة المثبتة (Pinned RAM): مخازن النفاذ المباشر للذاكرة وحجوزات DirectX/Vulkan.",
                                                ),
                                                Palette::TEXT_SECONDARY,
                                            );
                                            rtl::small(
                                                ui,
                                                lang,
                                                tr_logical(
                                                    lang,
                                                    "• Active Working Set: Pages actively accessed by running threads within the current working-set reference interval.",
                                                    "• مساحة العمل النشطة: صفحات برمجية تقرأها أو تكتبها العمليات في اللحظة الراهنة.",
                                                ),
                                                Palette::TEXT_SECONDARY,
                                            );
                                        });
                                    });
                                };
                                if tax_cols >= 2 {
                                    ui.columns(2, |cols| {
                                        if lang == Language::Arabic {
                                            render_reclaim(&mut cols[1]);
                                            render_nonreclaim(&mut cols[0]);
                                        } else {
                                            render_reclaim(&mut cols[0]);
                                            render_nonreclaim(&mut cols[1]);
                                        }
                                    });
                                } else {
                                    render_reclaim(ui);
                                    ui.add_space(4.0);
                                    render_nonreclaim(ui);
                                }
                            },
                        );

                        ui.add_space(6.0);
                        rtl::collapsing_section(
                            ui,
                            lang,
                            "ram_sec_3_workload_vs_leak",
                            tr_logical(
                                lang,
                                "3. Heavy Workload Pressure vs. True Memory Leak",
                                "3. التمييز العلمي بين ضغط أحمال العمل الكبيرة والتسريب الفعلي للذاكرة",
                            ),
                            true,
                            |ui| {
                                rtl::strong(
                                    ui,
                                    lang,
                                    tr_logical(
                                        lang,
                                        "Normal Heavy Workload (Unreal Engine, 3D Editors, Compilers, Browsers):",
                                        "أحمال العمل الثقيلة الطبيعية (مثل محرك Unreal وتطبيقات التصميم ومحركات التصفح):",
                                    ),
                                    Palette::TEXT_PRIMARY,
                                );
                                rtl::small(
                                    ui,
                                    lang,
                                    tr_logical(
                                        lang,
                                        "Allocates large heaps on project or scene loading, then plateaus. Working sets expand to fill available RAM to accelerate execution. This does NOT indicate a leak.",
                                        "تحجز أكواماً ضخمة عند فتح المشاريع ثم تستقر. تتوسع مساحة العمل لتملأ الرام المتاح لتسريع الأداء. هذا ليس تسريباً.",
                                    ),
                                    Palette::TEXT_SECONDARY,
                                );
                                rtl::strong(
                                    ui,
                                    lang,
                                    tr_logical(lang, "True Software Memory Leak:", "تسريب الذاكرة البرمجي الحقيقي:"),
                                    Palette::TEXT_PRIMARY,
                                );
                                rtl::small(
                                    ui,
                                    lang,
                                    tr_logical(
                                        lang,
                                        "Monotonic, unbounded growth in Private Commit that never plateaus, even during prolonged idle periods (+MB/min and R² >= 0.85 over 15+ min).",
                                        "نمو مستمر وغير محدود في الالتزام الخاص لا يستقر حتى أثناء الخمول، بمعدل تزايد موجب ومعامل R² >= 0.85 على مدار 15 دقيقة فأكثر.",
                                    ),
                                    Palette::TEXT_SECONDARY,
                                );
                            },
                        );

                        ui.add_space(6.0);
                        rtl::collapsing_section(
                            ui,
                            lang,
                            "ram_sec_4_paging_proof",
                            tr_logical(
                                lang,
                                "4. Additional Measurements Required to Prove Paging or Thrashing",
                                "4. القياسات الإضافية اللازمة لإثبات الترحيل للقرص أو التقطيع",
                            ),
                            false,
                            |ui| {
                                rtl::small(
                                    ui,
                                    lang,
                                    tr_logical(
                                        lang,
                                        "• Hard Page Faults: Standard counters report total faults (including soft faults from RAM cache). Confirming true paging latency requires ETW MemoryPageAccess tracing.",
                                        "• أخطاء الصفحات الصلبة: عدادات الأداء تجمع بين الأخطاء الخفيفة والصلبة؛ إثبات الترحيل الفعلي يتطلب تتبع ETW لمسار MemoryPageAccess.",
                                    ),
                                    Palette::TEXT_MUTED,
                                );
                                rtl::small(
                                    ui,
                                    lang,
                                    tr_logical(
                                        lang,
                                        "• Pagefile Disk Queue Depth: Disk throughput alone does not distinguish asset file I/O from pagefile writes without per-file ETW DiskIO instrumentation.",
                                        "• عمق صف كتابة ملف الترحيل: سرعة القرص وحدها لا تميز بين قراءة ملفات اللعبة والترحيل دون تتبع تفصيلي لكل ملف.",
                                    ),
                                    Palette::TEXT_MUTED,
                                );
                                rtl::small(
                                    ui,
                                    lang,
                                    tr_logical(
                                        lang,
                                        "• Heap Allocation Call Stacks: Use Windows UMDH or Windows Performance Recorder (WPR) to pinpoint exact allocation call stacks.",
                                        "• تتبع نداءات حجز الذاكرة: لتحديد الدالة المتسببة في التسريب بدقة، يتم استخدام أدوات مثل UMDH أو مسجل أداء ويندوز WPR.",
                                    ),
                                    Palette::TEXT_MUTED,
                                );
                            },
                        );

                        ui.add_space(6.0);
                        rtl::small(
                            ui,
                            lang,
                            TextKey::RamScientificNote.logical(lang),
                            Palette::TEXT_MUTED,
                        );
                    }
                });
            });
        } else {
            rtl::empty_state(
                ui,
                lang,
                SeverityTone::Info,
                TextKey::EmptyTelemetryTitle.logical(lang),
                TextKey::EmptyTelemetryDetail.logical(lang),
            );
        }
    }

    // ------------------------------------------------------------------------
    // TAB 6: SSD & STORAGE HEALTH
    // ------------------------------------------------------------------------
    fn render_storage_health(&mut self, ui: &mut Ui) {
        let lang = self.settings.language;
        self.render_tab_v65_header_and_guide(ui, ScreenTab::SsdStorageHealth);

        if let Some(latest) = self.history.back() {
            card_frame().show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::strong(
                            ui,
                            lang,
                            TextKey::StorageActivityLabel.logical(lang),
                            Palette::TEXT_PRIMARY,
                        );
                        rtl::label(
                            ui,
                            lang,
                            &format!(
                                "{}: {:.2} MB/s",
                                tr_logical(lang, "Read", "قراءة"),
                                latest.disk_total_read_mbps
                            ),
                        );
                        ui.separator();
                        rtl::label(
                            ui,
                            lang,
                            &format!(
                                "{}: {:.2} MB/s",
                                tr_logical(lang, "Write", "كتابة"),
                                latest.disk_total_write_mbps
                            ),
                        );
                        ui.separator();
                        rtl::label(
                            ui,
                            lang,
                            &format!(
                                "{}: {:.2} MB/s",
                                tr_logical(lang, "Total", "الإجمالي"),
                                latest.disk_total_read_mbps + latest.disk_total_write_mbps
                            ),
                        );
                    });
                });
            });

            ui.add_space(8.0);
            rtl::subheading(
                ui,
                lang,
                TextKey::StorageDrivesHeading.logical(lang),
                Palette::ACCENT_CYAN,
            );
            ui.add_space(4.0);

            let storage_note = if self.settings.view_mode.is_advanced() {
                TextKey::StorageTechNote.logical(lang)
            } else {
                tr_logical(
                    lang,
                    "PC Detective reads standard Windows drive health and temperature when supported, and never invents fake wear percentages.",
                    "يقرأ PC Detective صحة الأقراص وحرارتها من ويندوز بشكل قياسي عند توفرها، ولا يخترع نسب تآكل وهمية أبداً.",
                )
            };
            if latest.storage_health.is_empty() {
                rtl::empty_state(
                    ui,
                    lang,
                    SeverityTone::Neutral,
                    TextKey::StorageEmpty.logical(lang),
                    storage_note,
                );
            } else {
                let drv_cols = if ui.available_width() >= 540.0 && latest.storage_health.len() > 1 {
                    2
                } else {
                    1
                };
                let is_stale = self.is_latest_sample_stale(latest);
                for (chunk_idx, chunk) in latest.storage_health.chunks(drv_cols).enumerate() {
                    let render_drive_card =
                        |ui: &mut Ui, d: &crate::windows::StorageSmartHealth, slot: usize| {
                            let card_id = format!(
                                "storage_drive_cap_gauge_{chunk_idx}_{slot}_{}",
                                d.drive_index
                            );
                            let clean_model =
                                Self::sanitize_drive_model(&d.model, d.drive_index as usize);
                            let has_cap =
                                d.capacity_gb > 0 && (d.used_gb > 0 || d.available_gb > 0);
                            let (cap_val, cap_disp, cap_unit) = if has_cap {
                                let pct = ((d.used_gb as f32 / d.capacity_gb as f32) * 100.0)
                                    .clamp(0.0, 100.0);
                                (Some(pct), format!("{pct:.1}%"), "%")
                            } else {
                                (
                                    None,
                                    tr_logical(lang, "Capacity N/A", "السعة غير متاحة").to_owned(),
                                    "",
                                )
                            };
                            let title = if lang == Language::Arabic {
                                format!("القرص #{}", d.drive_index)
                            } else {
                                format!("Drive #{}", d.drive_index)
                            };
                            let (t_txt, _) = self.format_sourced(&d.temperature_c, "°C");
                            let smart_short = match d.predicted_failure.value {
                                Some(true) => "SMART Warning",
                                Some(false) => "SMART Healthy",
                                None => tr_logical(lang, "SMART N/A", "SMART غير متاح"),
                            };
                            let subtitle =
                                format!("{} GB Volume | {}", d.capacity_gb, d.serial_redacted);
                            let secondary_metrics = vec![
                                (
                                    tr_logical(lang, "Used", "المستخدم"),
                                    if has_cap {
                                        format!("{}/{} GB", d.used_gb, d.capacity_gb)
                                    } else {
                                        "N/A".to_owned()
                                    },
                                ),
                                (
                                    tr_logical(lang, "Free", "المتاح"),
                                    if has_cap {
                                        format!("{} GB", d.available_gb)
                                    } else {
                                        "N/A".to_owned()
                                    },
                                ),
                                (
                                    tr_logical(lang, "Drive", "القرص"),
                                    format!("{smart_short} • {t_txt}"),
                                ),
                            ];
                            let spec = rtl::HardwareGaugeCard {
                                id_source: &card_id,
                                category_icon: "[DISK]",
                                title: &title,
                                hardware_model: &clean_model,
                                hardware_subtitle: &subtitle,
                                metric_kind: rtl::GaugeMetricKind::StorageCapacityUsed,
                                value: cap_val,
                                min_value: 0.0,
                                max_value: 100.0,
                                display_value: &cap_disp,
                                unit_label: cap_unit,
                                metric_caption: tr_logical(
                                    lang,
                                    "Disk Space Used",
                                    "المساحة المستخدمة",
                                ),
                                secondary_metrics: &secondary_metrics,
                                is_stale,
                                interactive: false,
                                ..Default::default()
                            };
                            rtl::hardware_gauge_card(ui, lang, &spec);
                        };

                    let render_smart_card =
                        |ui: &mut Ui, d: &crate::windows::StorageSmartHealth| {
                            let clean_model =
                                Self::sanitize_drive_model(&d.model, d.drive_index as usize);
                            card_frame().show(ui, |ui| {
                                rtl::card_scope(ui, lang, |ui| {
                                    rtl::subheading(
                                        ui,
                                        lang,
                                        &format!(
                                            "{} — {clean_model}",
                                            tr_logical(
                                                lang,
                                                "SMART Health & Firmware Telemetry",
                                                "صحة SMART وقراءات البرامج الثابتة",
                                            )
                                        ),
                                        Palette::ACCENT_CYAN,
                                    );
                                    ui.add_space(6.0);
                                    let (fail_key, fail_tone) = match d.predicted_failure.value {
                                        Some(true) => {
                                            (TextKey::StorageFailing, SeverityTone::Critical)
                                        }
                                        Some(false) => (TextKey::StorageHealthy, SeverityTone::Ok),
                                        None => (
                                            TextKey::StorageStatusUnavailable,
                                            SeverityTone::Neutral,
                                        ),
                                    };
                                    rtl::pill(ui, lang, fail_tone, fail_key.logical(lang));
                                    ui.add_space(6.0);
                                    let (t_txt, t_col) =
                                        self.format_sourced(&d.temperature_c, "°C");
                                    rtl::label_colored(
                                        ui,
                                        lang,
                                        &format!(
                                            "{}: {t_txt}",
                                            tr_logical(lang, "SMART Temp", "حرارة SMART")
                                        ),
                                        t_col,
                                    );
                                    rtl::label(
                                        ui,
                                        lang,
                                        &format!(
                                            "{}: {} GB ({}: {} GB | {}: {} GB)",
                                            tr_logical(lang, "Volume Capacity", "سعة القرص"),
                                            d.capacity_gb,
                                            tr_logical(lang, "Used", "المستخدم"),
                                            d.used_gb,
                                            tr_logical(lang, "Free", "المتاح"),
                                            d.available_gb
                                        ),
                                    );
                                    rtl::small(
                                        ui,
                                        lang,
                                        &format!(
                                            "{}: {}",
                                            tr_logical(lang, "Volume Identifier", "معرف الوحدة"),
                                            d.serial_redacted
                                        ),
                                        Palette::TEXT_MUTED,
                                    );
                                });
                            });
                        };

                    if drv_cols == 2 && chunk.len() == 2 {
                        let (c0, c1) = if lang == Language::Arabic {
                            (1, 0)
                        } else {
                            (0, 1)
                        };
                        ui.columns(2, |cols| {
                            render_drive_card(&mut cols[c0], &chunk[0], 0);
                            render_drive_card(&mut cols[c1], &chunk[1], 1);
                        });
                        ui.add_space(6.0);
                        ui.columns(2, |cols| {
                            render_smart_card(&mut cols[c0], &chunk[0]);
                            render_smart_card(&mut cols[c1], &chunk[1]);
                        });
                    } else if ui.available_width() >= 540.0 {
                        let d = &chunk[0];
                        let (c0, c1) = if lang == Language::Arabic {
                            (1, 0)
                        } else {
                            (0, 1)
                        };
                        ui.columns(2, |cols| {
                            render_drive_card(&mut cols[c0], d, 0);
                            render_smart_card(&mut cols[c1], d);
                        });
                    } else {
                        for (slot, d) in chunk.iter().enumerate() {
                            render_drive_card(ui, d, slot);
                            ui.add_space(4.0);
                            render_smart_card(ui, d);
                        }
                    }
                    ui.add_space(6.0);
                }
            }

            ui.add_space(6.0);
            subcard_frame(false).show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::small(ui, lang, storage_note, Palette::TEXT_MUTED);
                });
            });
        } else {
            rtl::empty_state(
                ui,
                lang,
                SeverityTone::Info,
                TextKey::EmptyTelemetryTitle.logical(lang),
                TextKey::EmptyTelemetryDetail.logical(lang),
            );
        }
    }

    // ------------------------------------------------------------------------
    // TAB 7: FREEZE & CRASH DETECTIVE (Priority 3 & 4: Structured Incident Browser)
    // ------------------------------------------------------------------------
    fn render_freeze_detective(&mut self, ui: &mut Ui) {
        let lang = self.settings.language;
        self.render_tab_v65_header_and_guide(ui, ScreenTab::FreezeCrashDetective);

        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    TextKey::FreezeBlackBoxStatus.logical(lang),
                    Palette::ACCENT_CYAN,
                );
                ui.add_space(4.0);
                if let Some(latest) = self.history.back() {
                    let oh = &latest.self_overhead;
                    let cols = responsive_cols(ui, 185.0, 4);
                    let render_rec = |ui: &mut Ui| {
                        subcard_frame(false).show(ui, |ui| {
                            rtl::card_scope(ui, lang, |ui| {
                                rtl::small(
                                    ui,
                                    lang,
                                    TextKey::FreezeRecordingState.logical(lang),
                                    Palette::TEXT_MUTED,
                                );
                                let bb_state_txt = if self.settings.view_mode.is_advanced() {
                                    TextKey::CmdBlackBoxState.logical(lang)
                                } else {
                                    tr_logical(
                                        lang,
                                        "ACTIVE (Flight Recorder)",
                                        "نشط (مسجّل النظام)",
                                    )
                                };
                                rtl::strong(ui, lang, bb_state_txt, Palette::ACCENT_EMERALD);
                            });
                        });
                    };
                    let render_sess = |ui: &mut Ui| {
                        subcard_frame(false).show(ui, |ui| {
                            rtl::card_scope(ui, lang, |ui| {
                                rtl::small(
                                    ui,
                                    lang,
                                    TextKey::FreezeSessionRecords.logical(lang),
                                    Palette::TEXT_MUTED,
                                );
                                ui.heading(format!("{}", oh.blackbox_session_records));
                                let total_txt = match lang {
                                    Language::English => {
                                        format!("Total: {}", oh.blackbox_records_total)
                                    }
                                    Language::Arabic => {
                                        format!("الإجمالي: {}", oh.blackbox_records_total)
                                    }
                                };
                                rtl::small(ui, lang, &total_txt, Palette::TEXT_MUTED);
                            });
                        });
                    };
                    let render_recov = |ui: &mut Ui| {
                        subcard_frame(false).show(ui, |ui| {
                            rtl::card_scope(ui, lang, |ui| {
                                rtl::small(
                                    ui,
                                    lang,
                                    TextKey::FreezeCrashRecovery.logical(lang),
                                    Palette::TEXT_MUTED,
                                );
                                let rec_txt = match lang {
                                    Language::English => {
                                        format!("{} frames", self.recovered_blackbox.len())
                                    }
                                    Language::Arabic => rtl::visual_str(
                                        lang,
                                        &format!("{} إطار", self.recovered_blackbox.len()),
                                    ),
                                };
                                ui.heading(RichText::new(rec_txt).color(
                                    if self.recovered_blackbox.is_empty() {
                                        Palette::ACCENT_SLATE
                                    } else {
                                        Palette::ACCENT_AMBER
                                    },
                                ));
                            });
                        });
                    };
                    let render_db = |ui: &mut Ui| {
                        subcard_frame(false).show(ui, |ui| {
                            rtl::card_scope(ui, lang, |ui| {
                                rtl::small(
                                    ui,
                                    lang,
                                    if self.settings.view_mode.is_advanced() {
                                        TextKey::FreezeDatabaseStatus.logical(lang)
                                    } else {
                                        tr_logical(lang, "Saved History", "السجل المحفوظ")
                                    },
                                    Palette::TEXT_MUTED,
                                );
                                if self.settings.view_mode.is_advanced() {
                                    ui.heading(format!("{} KB (redb)", oh.db_size_kb));
                                    rtl::small(
                                        ui,
                                        lang,
                                        &format!(
                                            "{} {}",
                                            oh.db_writes_total,
                                            tr_logical(lang, "commits (tx)", "عملية كتابة (tx)")
                                        ),
                                        Palette::TEXT_MUTED,
                                    );
                                } else {
                                    ui.heading(format!("{} KB", oh.db_size_kb));
                                    rtl::small(
                                        ui,
                                        lang,
                                        tr_logical(lang, "Stored locally", "محفوظ محلياً"),
                                        Palette::TEXT_MUTED,
                                    );
                                }
                            });
                        });
                    };
                    if cols >= 4 {
                        ui.columns(4, |c| {
                            render_rec(&mut c[0]);
                            render_sess(&mut c[1]);
                            render_recov(&mut c[2]);
                            render_db(&mut c[3]);
                        });
                    } else if cols >= 2 {
                        ui.columns(2, |c| {
                            render_rec(&mut c[0]);
                            render_sess(&mut c[1]);
                        });
                        ui.add_space(4.0);
                        ui.columns(2, |c| {
                            render_recov(&mut c[0]);
                            render_db(&mut c[1]);
                        });
                    } else {
                        render_rec(ui);
                        render_sess(ui);
                        render_recov(ui);
                        render_db(ui);
                    }
                }

                ui.add_space(6.0);
                rtl::row_wrapped(ui, lang, |ui| {
                    if rtl::button(ui, lang, TextKey::BtnRunDeepScan.logical(lang)).clicked() {
                        let _ = self.channels.cmd_tx.try_send(CollectorCommand::RunDeepScan);
                        self.status_banner = StatusBanner::custom(
                            SeverityTone::Info,
                            "Deep Scan initiated in background...",
                            "بدأ الفحص العميق في الخلفية...",
                        );
                    }
                    rtl::small(
                        ui,
                        lang,
                        TextKey::FreezeUncleanDisclaimer.logical(lang),
                        Palette::TEXT_MUTED,
                    );
                });
            });
        });

        if let Some(report) = &self.deep_scan_report {
            ui.add_space(6.0);
            card_frame().show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::collapsing_section_colored(
                        ui,
                        lang,
                        "freeze_deep_scan_results",
                        TextKey::FreezeDeepScanTitle.logical(lang),
                        Palette::ACCENT_CYAN,
                        true,
                        |ui| {
                            for stage in &report.stages {
                                subcard_frame(false).show(ui, |ui| {
                                    rtl::card_scope(ui, lang, |ui| {
                                        rtl::strong(
                                            ui,
                                            lang,
                                            stage.localized_name(lang),
                                            Palette::ACCENT_CYAN,
                                        );
                                        for item in stage.localized_observations(lang) {
                                            rtl::label(ui, lang, &format!("• {item}"));
                                        }
                                        for limitation in stage.localized_limitations(lang) {
                                            rtl::small(
                                                ui,
                                                lang,
                                                &format!("• {limitation}"),
                                                Palette::ACCENT_AMBER,
                                            );
                                        }
                                    });
                                });
                                ui.add_space(4.0);
                            }
                        },
                    );
                });
            });
        }

        ui.add_space(10.0);
        rtl::row_wrapped(ui, lang, |ui| {
            rtl::subheading(
                ui,
                lang,
                TextKey::FreezeBrowserHeading.logical(lang),
                Palette::ACCENT_CYAN,
            );
            rtl::label(ui, lang, TextKey::LabelSearch.logical(lang));
            ui.add(
                egui::TextEdit::singleline(&mut self.crash_search)
                    .id(egui::Id::new("pcdx_search_crashes"))
                    .desired_width(210.0)
                    .hint_text(rtl::visual_str(
                        lang,
                        tr_logical(
                            lang,
                            "Filter incidents / source...",
                            "تصفية الحوادث أو المصدر...",
                        ),
                    )),
            );
            if !self.crash_search.is_empty()
                && rtl::button_styled_with_min_width(
                    ui,
                    lang,
                    ButtonVariant::Secondary,
                    "×",
                    false,
                    true,
                    Some(tr_logical(lang, "Clear search", "مسح البحث")),
                    None,
                    Some(28.0),
                )
                .clicked()
            {
                self.crash_search.clear();
            }
        });
        ui.add_space(4.0);

        let q = self.crash_search.trim().to_lowercase();
        let incidents: Vec<DiagnosticFinding> = self
            .findings
            .iter()
            .filter(|f| {
                if q.is_empty() {
                    return true;
                }
                f.title_en.to_lowercase().contains(&q)
                    || f.title_ar.to_lowercase().contains(&q)
                    || f.source.to_lowercase().contains(&q)
                    || f.root_cause_explanation_en.to_lowercase().contains(&q)
                    || f.root_cause_explanation_ar.to_lowercase().contains(&q)
            })
            .cloned()
            .collect();
        if incidents.is_empty() {
            if !q.is_empty() && !self.findings.is_empty() {
                rtl::empty_state(
                    ui,
                    lang,
                    SeverityTone::Neutral,
                    tr_logical(
                        lang,
                        "No incidents match your search filter",
                        "لا توجد حوادث مطابقة لفلتر البحث الحالي",
                    ),
                    tr_logical(
                        lang,
                        "Try a broader keyword or clear the search box to see all detected incidents.",
                        "جرّب كلمة بحث أعم أو امسح حقل البحث لعرض جميع الحوادث المرصودة.",
                    ),
                );
                ui.add_space(6.0);
                rtl::row_wrapped(ui, lang, |ui| {
                    if rtl::btn_secondary(
                        ui,
                        lang,
                        tr_logical(lang, "Clear Search Filter", "مسح فلتر البحث"),
                        None,
                    )
                    .clicked()
                    {
                        self.crash_search.clear();
                    }
                });
            } else {
                rtl::empty_state(
                    ui,
                    lang,
                    SeverityTone::Ok,
                    TextKey::FreezeNoIncidents.logical(lang),
                    if self.settings.view_mode.is_advanced() {
                        TextKey::CmdSystemCleanTitle.logical(lang)
                    } else {
                        tr_logical(
                            lang,
                            "Your PC is healthy — no unexpected restarts or crashes detected.",
                            "جهازك سليم — لم يتم رصد أعطال أو إعادة تشغيل مفاجئة.",
                        )
                    },
                );
            }
            return;
        }

        if self
            .selected_incident_id
            .as_deref()
            .is_none_or(|id| !incidents.iter().any(|inc| inc.id == id))
        {
            self.selected_incident_id = incidents.first().map(|f| f.id.clone());
        }

        let selected_snapshot = self.selected_incident_id.clone();
        let mut clicked_incident_id: Option<String> = None;

        let mut render_incident_list = |ui: &mut Ui| {
            card_frame().show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::strong(
                        ui,
                        lang,
                        TextKey::FreezeDetectedIncidents.logical(lang),
                        Palette::TEXT_PRIMARY,
                    );
                    ui.separator();
                    ScrollArea::vertical()
                        .id_salt("freeze_incidents_scroll")
                        .max_height(460.0)
                        .show(ui, |ui| {
                            for inc in &incidents {
                                let is_selected = selected_snapshot.as_deref() == Some(&inc.id);
                                subcard_frame(is_selected).show(ui, |ui| {
                                    rtl::card_scope(ui, lang, |ui| {
                                        rtl::row_wrapped(ui, lang, |ui| {
                                            rtl::pill(
                                                ui,
                                                lang,
                                                SeverityTone::from_evidence(inc.status),
                                                evidence_status_badge(inc.status, lang),
                                            );
                                            if let Some(ts) = inc.incident_timestamp_ms {
                                                ui.small(format_local_datetime(ts as f64 / 1000.0));
                                            }
                                        });
                                        let title_text = match lang {
                                            Language::English => &inc.title_en,
                                            Language::Arabic => &inc.title_ar,
                                        };
                                        if rtl::selectable(ui, lang, is_selected, title_text)
                                            .clicked()
                                        {
                                            clicked_incident_id = Some(inc.id.clone());
                                        }
                                        rtl::small(ui, lang, &inc.source, Palette::TEXT_MUTED);
                                    });
                                });
                                ui.add_space(4.0);
                            }
                        });
                });
            });
        };

        let is_advanced_view = self.settings.view_mode.is_advanced();
        let render_incident_detail = |ui: &mut Ui| {
            card_frame().show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    if let Some(selected_id) = &selected_snapshot {
                        if let Some(inc) = incidents.iter().find(|i| &i.id == selected_id) {
                            ScrollArea::vertical()
                                .id_salt("freeze_details_scroll")
                                .max_height(520.0)
                                .show(ui, |ui| {
                                    rtl::card_scope(ui, lang, |ui| {
                                        rtl::row_wrapped(ui, lang, |ui| {
                                            rtl::pill(
                                                ui,
                                                lang,
                                                SeverityTone::from_evidence(inc.status),
                                                evidence_status_badge(inc.status, lang),
                                            );
                                            if let Some(ts) = inc.incident_timestamp_ms {
                                                ui.label(
                                                    RichText::new(format_local_datetime(
                                                        ts as f64 / 1000.0,
                                                    ))
                                                    .strong(),
                                                );
                                            }
                                            if is_advanced_view {
                                                rtl::small(
                                                    ui,
                                                    lang,
                                                    &inc.source,
                                                    Palette::TEXT_MUTED,
                                                );
                                            }
                                        });
                                        ui.add_space(4.0);
                                        let title = match lang {
                                            Language::English => &inc.title_en,
                                            Language::Arabic => &inc.title_ar,
                                        };
                                        rtl::subheading(ui, lang, title, Palette::TEXT_PRIMARY);
                                        ui.separator();

                                        let render_forensic_blocks = |ui: &mut Ui| {
                                            rtl::collapsing_section(
                                                ui,
                                                lang,
                                                ("freeze_facts", &inc.id),
                                                TextKey::FreezeSectionFacts.logical(lang),
                                                true,
                                                |ui| {
                                                    for fact in match lang {
                                                        Language::English => &inc.facts_observed_en,
                                                        Language::Arabic => &inc.facts_observed_ar,
                                                    } {
                                                        rtl::label_colored(
                                                            ui,
                                                            lang,
                                                            &format!("• {fact}"),
                                                            Palette::TEXT_SECONDARY,
                                                        );
                                                    }
                                                },
                                            );
                                            ui.add_space(4.0);
                                            rtl::collapsing_section(
                                                ui,
                                                lang,
                                                ("freeze_root", &inc.id),
                                                TextKey::FreezeSectionRootCause.logical(lang),
                                                true,
                                                |ui| {
                                                    let expl = match lang {
                                                        Language::English => {
                                                            &inc.root_cause_explanation_en
                                                        }
                                                        Language::Arabic => {
                                                            &inc.root_cause_explanation_ar
                                                        }
                                                    };
                                                    rtl::label(ui, lang, expl);
                                                },
                                            );
                                            if !inc.missing_evidence_en.is_empty() {
                                                ui.add_space(4.0);
                                                rtl::collapsing_section_colored(
                                                    ui,
                                                    lang,
                                                    ("freeze_missing", &inc.id),
                                                    TextKey::FreezeSectionMissing.logical(lang),
                                                    Palette::ACCENT_AMBER,
                                                    true,
                                                    |ui| {
                                                        for miss in match lang {
                                                            Language::English => {
                                                                &inc.missing_evidence_en
                                                            }
                                                            Language::Arabic => {
                                                                &inc.missing_evidence_ar
                                                            }
                                                        } {
                                                            rtl::label_colored(
                                                                ui,
                                                                lang,
                                                                &format!("• {miss}"),
                                                                Palette::ACCENT_AMBER,
                                                            );
                                                        }
                                                    },
                                                );
                                            }
                                            if !inc.remediation_steps_en.is_empty() {
                                                ui.add_space(4.0);
                                                rtl::collapsing_section_colored(
                                                    ui,
                                                    lang,
                                                    ("freeze_actions", &inc.id),
                                                    TextKey::FreezeSectionActions.logical(lang),
                                                    Palette::ACCENT_EMERALD,
                                                    true,
                                                    |ui| {
                                                        for (idx, step) in (match lang {
                                                            Language::English => {
                                                                &inc.remediation_steps_en
                                                            }
                                                            Language::Arabic => {
                                                                &inc.remediation_steps_ar
                                                            }
                                                        })
                                                        .iter()
                                                        .enumerate()
                                                        {
                                                            rtl::label(
                                                                ui,
                                                                lang,
                                                                &format!("{}. {step}", idx + 1),
                                                            );
                                                        }
                                                    },
                                                );
                                            }
                                        };

                                        if !is_advanced_view {
                                            let plain = build_plain_incident_summary(inc, lang);
                                            // Card 1: What Happened
                                            subcard_frame(false).show(ui, |ui| {
                                                rtl::card_scope(ui, lang, |ui| {
                                                    rtl::strong(
                                                        ui,
                                                        lang,
                                                        tr_logical(
                                                            lang,
                                                            "What Happened",
                                                            "ماذا حدث؟",
                                                        ),
                                                        Palette::ACCENT_CYAN,
                                                    );
                                                    ui.add_space(3.0);
                                                    rtl::label(ui, lang, &plain.what_happened);
                                                });
                                            });
                                            ui.add_space(6.0);

                                            // Card 2: Possible Causes
                                            subcard_frame(false).show(ui, |ui| {
                                                rtl::card_scope(ui, lang, |ui| {
                                                    rtl::strong(
                                                        ui,
                                                        lang,
                                                        tr_logical(
                                                            lang,
                                                            "Possible Causes",
                                                            "الأسباب المحتملة",
                                                        ),
                                                        Palette::ACCENT_AMBER,
                                                    );
                                                    ui.add_space(3.0);
                                                    for cause in &plain.possible_causes {
                                                        rtl::label_colored(
                                                            ui,
                                                            lang,
                                                            &format!("• {cause}"),
                                                            Palette::TEXT_SECONDARY,
                                                        );
                                                    }
                                                });
                                            });
                                            ui.add_space(6.0);

                                            // Card 3: Recommended Steps
                                            subcard_frame(false).show(ui, |ui| {
                                                rtl::card_scope(ui, lang, |ui| {
                                                    rtl::strong(
                                                        ui,
                                                        lang,
                                                        tr_logical(
                                                            lang,
                                                            "Recommended Steps",
                                                            "ماذا تفعل الآن؟",
                                                        ),
                                                        Palette::ACCENT_EMERALD,
                                                    );
                                                    ui.add_space(3.0);
                                                    for (idx, step) in
                                                        plain.recommended_steps.iter().enumerate()
                                                    {
                                                        rtl::label(
                                                            ui,
                                                            lang,
                                                            &format!("{}. {step}", idx + 1),
                                                        );
                                                    }
                                                });
                                            });
                                            ui.add_space(8.0);

                                            rtl::collapsing_section_colored(
                                                ui,
                                                lang,
                                                ("freeze_forensic_details", &inc.id),
                                                tr_logical(
                                                    lang,
                                                    "Technical Forensic Details",
                                                    "التفاصيل التقنية الجنائية",
                                                ),
                                                Palette::TEXT_SECONDARY,
                                                false,
                                                |ui| {
                                                    rtl::small(
                                                        ui,
                                                        lang,
                                                        &format!(
                                                            "{}: {}",
                                                            tr_logical(lang, "Source", "المصدر"),
                                                            inc.source
                                                        ),
                                                        Palette::TEXT_MUTED,
                                                    );
                                                    ui.add_space(4.0);
                                                    render_forensic_blocks(ui);
                                                },
                                            );
                                        } else {
                                            render_forensic_blocks(ui);
                                        }
                                    });
                                });
                            return;
                        }
                    }
                    rtl::small(
                        ui,
                        lang,
                        TextKey::FreezeSelectPrompt.logical(lang),
                        Palette::TEXT_MUTED,
                    );
                });
            });
        };

        let available_width = ui.available_width();
        if available_width >= 820.0 {
            let list_width = (available_width * 0.36).clamp(300.0, 440.0);
            let detail_width = (available_width - list_width - 12.0).max(360.0);
            ui.horizontal_top(|ui| {
                if lang == Language::Arabic {
                    // Arabic RTL: Selected incident details on the LEFT, Detected Incidents list on the RIGHT.
                    ui.allocate_ui_with_layout(
                        egui::vec2(detail_width, ui.available_height()),
                        egui::Layout::top_down(rtl::text_align(lang)),
                        |ui| render_incident_detail(ui),
                    );
                    ui.add_space(8.0);
                    ui.allocate_ui_with_layout(
                        egui::vec2(list_width, ui.available_height()),
                        egui::Layout::top_down(rtl::text_align(lang)),
                        |ui| render_incident_list(ui),
                    );
                } else {
                    ui.allocate_ui_with_layout(
                        egui::vec2(list_width, ui.available_height()),
                        egui::Layout::top_down(rtl::text_align(lang)),
                        |ui| render_incident_list(ui),
                    );
                    ui.add_space(8.0);
                    ui.allocate_ui_with_layout(
                        egui::vec2(detail_width, ui.available_height()),
                        egui::Layout::top_down(rtl::text_align(lang)),
                        |ui| render_incident_detail(ui),
                    );
                }
            });
        } else {
            render_incident_list(ui);
            ui.add_space(8.0);
            render_incident_detail(ui);
        }
        if let Some(id) = clicked_incident_id {
            self.selected_incident_id = Some(id);
        }
    }

    // ------------------------------------------------------------------------
    // FINDINGS LIST (USED IN COMMAND CENTER)
    // ------------------------------------------------------------------------
    fn render_findings_list(&mut self, ui: &mut Ui) {
        let lang = self.settings.language;
        if self.findings.is_empty() {
            rtl::empty_state(
                ui,
                lang,
                SeverityTone::Ok,
                if self.settings.view_mode.is_advanced() {
                    TextKey::CmdSystemCleanTitle.logical(lang)
                } else {
                    tr_logical(
                        lang,
                        "No problems found — your PC looks healthy.",
                        "لا توجد مشاكل — جهازك يعمل بشكل سليم.",
                    )
                },
                TextKey::FreezeNoIncidents.logical(lang),
            );
            return;
        }

        let mut navigate_to: Option<ScreenTab> = None;

        // V6.8 Simple View Overview Decluttering: group repeated unconfirmed KP41 symptom
        // findings into a single clear card and keep walls of raw bullets in Freeze/Crash Detective
        // or Advanced View.
        if !self.settings.view_mode.is_advanced() {
            let mut kp41_count = 0usize;
            let mut others = Vec::new();
            for f in &self.findings {
                if f.id.starts_with("kp41-symptom-") {
                    kp41_count += 1;
                } else {
                    others.push(f);
                }
            }

            if kp41_count > 0 {
                card_frame().show(ui, |ui| {
                    rtl::card_scope(ui, lang, |ui| {
                        let title = if lang == Language::Arabic {
                            format!("تم تسجيل إعادة تشغيل غير متوقعة لنظام Windows ({kp41_count}) — السبب غير مؤكد")
                        } else if kp41_count == 1 {
                            "Unexpected Windows Restart Recorded — Cause Not Confirmed".to_owned()
                        } else {
                            format!("Unexpected Windows Restarts Recorded ({kp41_count} events) — Cause Not Confirmed")
                        };
                        let expl = tr_logical(
                            lang,
                            "Windows logged unclean restart event(s) (Kernel-Power 41). By itself, this is not proof of a CPU, GPU, or PSU hardware fault.",
                            "سجل النظام أحداث إعادة تشغيل غير نظيفة (Kernel-Power 41). هذا العَرَض وحده ليس دليلاً على عطل في المعالج أو البطاقة أو مزود الطاقة.",
                        );
                        rtl::row_wrapped(ui, lang, |ui| {
                            rtl::pill(
                                ui,
                                lang,
                                SeverityTone::Neutral,
                                evidence_status_badge(
                                    crate::diagnostics::EvidenceStatus::InsufficientEvidence,
                                    lang,
                                ),
                            );
                            rtl::subheading(ui, lang, &title, Palette::TEXT_PRIMARY);
                        });
                        rtl::label(ui, lang, expl);
                        ui.add_space(4.0);
                        if rtl::button(ui, lang, TextKey::BtnInvestigateFreeze.logical(lang))
                            .clicked()
                        {
                            navigate_to = Some(ScreenTab::FreezeCrashDetective);
                        }
                    });
                });
                ui.add_space(6.0);
            }

            let max_other = if kp41_count > 0 { 2 } else { 3 };
            for f in others.into_iter().take(max_other) {
                card_frame().show(ui, |ui| {
                    rtl::card_scope(ui, lang, |ui| {
                        rtl::row_wrapped(ui, lang, |ui| {
                            rtl::pill(
                                ui,
                                lang,
                                SeverityTone::from_evidence(f.status),
                                evidence_status_badge(f.status, lang),
                            );
                            let title = match lang {
                                Language::English => &f.title_en,
                                Language::Arabic => &f.title_ar,
                            };
                            rtl::subheading(ui, lang, title, Palette::TEXT_PRIMARY);
                        });
                        let expl = match lang {
                            Language::English => &f.root_cause_explanation_en,
                            Language::Arabic => &f.root_cause_explanation_ar,
                        };
                        rtl::label(ui, lang, expl);
                        ui.add_space(4.0);
                        if (f.id.starts_with("whea") || f.id.starts_with("kp41"))
                            && rtl::button(ui, lang, TextKey::BtnInvestigateFreeze.logical(lang))
                                .clicked()
                        {
                            navigate_to = Some(ScreenTab::FreezeCrashDetective);
                        } else if (f.id.starts_with("leak") || f.id.starts_with("commit"))
                            && rtl::button(ui, lang, TextKey::BtnInvestigateRam.logical(lang))
                                .clicked()
                        {
                            navigate_to = Some(ScreenTab::RamDetective);
                        } else if f.id.starts_with("storage")
                            && rtl::button(ui, lang, TextKey::BtnInvestigateStorage.logical(lang))
                                .clicked()
                        {
                            navigate_to = Some(ScreenTab::SsdStorageHealth);
                        }
                    });
                });
                ui.add_space(6.0);
            }

            if let Some(tab) = navigate_to {
                self.active_tab = tab;
            }
            return;
        }

        for f in &self.findings {
            card_frame().show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::from_evidence(f.status),
                            evidence_status_badge(f.status, lang),
                        );
                        let title = match lang {
                            Language::English => &f.title_en,
                            Language::Arabic => &f.title_ar,
                        };
                        rtl::subheading(ui, lang, title, Palette::TEXT_PRIMARY);
                    });

                    let expl = match lang {
                        Language::English => &f.root_cause_explanation_en,
                        Language::Arabic => &f.root_cause_explanation_ar,
                    };
                    rtl::label(ui, lang, expl);

                    ui.add_space(4.0);
                    rtl::small(
                        ui,
                        lang,
                        TextKey::FreezeSectionFacts.logical(lang),
                        Palette::ACCENT_CYAN,
                    );
                    for fact in match lang {
                        Language::English => &f.facts_observed_en,
                        Language::Arabic => &f.facts_observed_ar,
                    } {
                        rtl::label_colored(ui, lang, &format!("• {fact}"), Palette::TEXT_SECONDARY);
                    }

                    if !f.remediation_steps_en.is_empty() {
                        ui.add_space(4.0);
                        rtl::small(
                            ui,
                            lang,
                            TextKey::FreezeSectionActions.logical(lang),
                            Palette::ACCENT_EMERALD,
                        );
                        for step in match lang {
                            Language::English => &f.remediation_steps_en,
                            Language::Arabic => &f.remediation_steps_ar,
                        } {
                            let step_line = if lang == Language::Arabic {
                                format!("← {step}")
                            } else {
                                format!("→ {step}")
                            };
                            rtl::label(ui, lang, &step_line);
                        }
                    }

                    ui.add_space(4.0);
                    if (f.id.starts_with("whea") || f.id.starts_with("kp41"))
                        && rtl::button(ui, lang, TextKey::BtnInvestigateFreeze.logical(lang))
                            .clicked()
                    {
                        navigate_to = Some(ScreenTab::FreezeCrashDetective);
                    } else if (f.id.starts_with("leak") || f.id.starts_with("commit"))
                        && rtl::button(ui, lang, TextKey::BtnInvestigateRam.logical(lang)).clicked()
                    {
                        navigate_to = Some(ScreenTab::RamDetective);
                    } else if f.id.starts_with("storage")
                        && rtl::button(ui, lang, TextKey::BtnInvestigateStorage.logical(lang))
                            .clicked()
                    {
                        navigate_to = Some(ScreenTab::SsdStorageHealth);
                    }
                });
            });
            ui.add_space(6.0);
        }

        if let Some(tab) = navigate_to {
            self.active_tab = tab;
        }
    }

    // ------------------------------------------------------------------------
    // TAB 8: WINDOWS EVENT ANALYZER (Priority 5)
    // ------------------------------------------------------------------------
    fn render_event_analyzer(&mut self, ui: &mut Ui) {
        let lang = self.settings.language;
        self.render_tab_v65_header_and_guide(ui, ScreenTab::WindowsEventAnalyzer);
        rtl::row_wrapped(ui, lang, |ui| {
            if rtl::button(ui, lang, TextKey::BtnRefreshEvents.logical(lang)).clicked() {
                let _ = self
                    .channels
                    .cmd_tx
                    .try_send(CollectorCommand::RefreshEventsAndInventory);
            }
        });
        ui.add_space(4.0);

        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::label(ui, lang, TextKey::LabelSearch.logical(lang));
                    ui.text_edit_singleline(&mut self.event_search);
                    ui.separator();
                    rtl::label(ui, lang, TextKey::EventsSeverity.logical(lang));
                    for (f, key) in [
                        (EventSeverityFilter::All, TextKey::LabelAll),
                        (
                            EventSeverityFilter::CriticalError,
                            TextKey::EventsSeverityCrit,
                        ),
                        (EventSeverityFilter::Warning, TextKey::EventsSeverityWarn),
                        (
                            EventSeverityFilter::Information,
                            TextKey::EventsSeverityInfo,
                        ),
                    ] {
                        let selected = self.event_severity_filter == f;
                        if rtl::selectable(ui, lang, selected, key.logical(lang)).clicked() {
                            self.event_severity_filter = f;
                        }
                    }
                    ui.separator();
                    rtl::label(ui, lang, TextKey::EventsChannel.logical(lang));
                    for (ch, lbl) in [
                        ("All", TextKey::LabelAll.logical(lang)),
                        ("System", tr_logical(lang, "System", "النظام")),
                        ("Application", tr_logical(lang, "Application", "التطبيقات")),
                        ("Security", tr_logical(lang, "Security", "الأمان")),
                    ] {
                        let selected = self.event_channel_filter == ch;
                        if rtl::selectable(ui, lang, selected, lbl).clicked() {
                            self.event_channel_filter = ch.to_string();
                            self.event_page = 0;
                        }
                    }
                    ui.separator();
                    rtl::checkbox(
                        ui,
                        lang,
                        &mut self.event_group_bursts,
                        TextKey::EventsGroupBursts.logical(lang),
                    );
                    if rtl::selectable(
                        ui,
                        lang,
                        self.event_sort_desc,
                        tr_logical(lang, "Newest First", "الأحدث أولاً"),
                    )
                    .clicked()
                    {
                        self.event_sort_desc = !self.event_sort_desc;
                        self.event_page = 0;
                    }
                });
            });
        });

        ui.add_space(6.0);

        let search_text = self.event_search.trim().to_lowercase();
        let mut filtered_events: Vec<&WindowsSystemEvent> = self
            .events
            .iter()
            .filter(|e| {
                if self.event_channel_filter == "All" {
                    true
                } else {
                    e.channel.eq_ignore_ascii_case(&self.event_channel_filter)
                }
            })
            .filter(|e| match self.event_severity_filter {
                EventSeverityFilter::All => true,
                EventSeverityFilter::CriticalError => {
                    e.level == 1 || e.level == 2 || e.kind.is_incident_marker()
                }
                EventSeverityFilter::Warning => e.level == 3,
                EventSeverityFilter::Information => e.level > 3 || e.level == 0,
            })
            .filter(|e| {
                if search_text.is_empty() {
                    return true;
                }
                let loc_sum = event_summary_localized(e, lang).to_lowercase();
                let loc_kind = event_kind_label(e.kind, lang).to_lowercase();
                let loc_chan = localized_event_channel(&e.channel, lang).to_lowercase();
                e.provider_name.to_lowercase().contains(&search_text)
                    || e.summary.to_lowercase().contains(&search_text)
                    || e.channel.to_lowercase().contains(&search_text)
                    || loc_sum.contains(&search_text)
                    || loc_kind.contains(&search_text)
                    || loc_chan.contains(&search_text)
                    || format!("{}", e.event_id).contains(&search_text)
            })
            .collect();

        if self.event_sort_desc {
            filtered_events.sort_by(|a, b| b.timestamp_unix_ms.cmp(&a.timestamp_unix_ms));
        } else {
            filtered_events.sort_by(|a, b| a.timestamp_unix_ms.cmp(&b.timestamp_unix_ms));
        }

        if filtered_events.is_empty() {
            let has_active_filter = !self.event_search.trim().is_empty()
                || self.event_channel_filter != "All"
                || self.event_severity_filter != EventSeverityFilter::All;
            rtl::empty_state(
                ui,
                lang,
                SeverityTone::Neutral,
                TextKey::EventsEmpty.logical(lang),
                if has_active_filter {
                    tr_logical(
                        lang,
                        "No loaded Windows events match the active channel, severity, or search filters.",
                        "لا توجد أحداث ويندوز محمّلة تطابق فلاتر القناة أو الخطورة أو البحث الحالية.",
                    )
                } else {
                    ""
                },
            );
            if has_active_filter {
                ui.add_space(6.0);
                rtl::row_wrapped(ui, lang, |ui| {
                    if rtl::btn_secondary(
                        ui,
                        lang,
                        tr_logical(lang, "Clear Filters", "مسح الفلاتر"),
                        None,
                    )
                    .clicked()
                    {
                        self.event_search.clear();
                        self.event_channel_filter = "All".to_owned();
                        self.event_severity_filter = EventSeverityFilter::All;
                        self.event_page = 0;
                    }
                });
            }
            return;
        }

        if self.event_group_bursts {
            let deref_events: Vec<WindowsSystemEvent> =
                filtered_events.iter().map(|&e| e.clone()).collect();
            let bursts = group_bursts(&deref_events, 180_000);

            card_frame().show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::small(
                        ui,
                        lang,
                        &format!(
                            "{} {}",
                            bursts.len(),
                            tr_logical(lang, "burst patterns", "أنماط متكررة")
                        ),
                        Palette::ACCENT_CYAN,
                    );
                    ui.add_space(4.0);
                    let table_w = ui.available_width().max(760.0);
                    let col_widths = [
                        table_w * 0.09,
                        table_w * 0.09,
                        table_w * 0.25,
                        table_w * 0.21,
                        table_w * 0.12,
                        table_w * 0.24,
                    ];
                    ScrollArea::horizontal()
                        .id_salt("win_event_bursts_hscroll")
                        .show(ui, |ui| {
                            rtl::table_row_proportional(
                                ui,
                                lang,
                                &col_widths,
                                Palette::BG_ELEVATED,
                                egui::Stroke::new(1.0, Palette::BORDER_SUBTLE),
                                |ui, col_idx, _| {
                                    let hdr = match col_idx {
                                        0 => TextKey::EventsColCount.logical(lang),
                                        1 => TextKey::EventsColId.logical(lang),
                                        2 => TextKey::EventsColProvider.logical(lang),
                                        3 => TextKey::EventsColKind.logical(lang),
                                        4 => TextKey::EventsColChannel.logical(lang),
                                        _ => TextKey::EventsColWindow.logical(lang),
                                    };
                                    rtl::strong(ui, lang, hdr, Palette::TEXT_SECONDARY);
                                },
                            );
                            ui.add_space(3.0);
                            for (row_idx, b) in bursts.iter().enumerate() {
                                let fill = if row_idx % 2 == 0 {
                                    Palette::BG_CARD
                                } else {
                                    Palette::BG_CARD_ALT
                                };
                                rtl::table_row_proportional(
                                    ui,
                                    lang,
                                    &col_widths,
                                    fill,
                                    egui::Stroke::NONE,
                                    |ui, col_idx, _| match col_idx {
                                        0 => {
                                            ui.label(
                                                RichText::new(format!("×{}", b.members.len()))
                                                    .strong()
                                                    .color(Palette::ACCENT_AMBER),
                                            );
                                        }
                                        1 => {
                                            ui.label(format!("{}", b.event_id));
                                        }
                                        2 => {
                                            rtl::label(ui, lang, &b.provider);
                                        }
                                        3 => {
                                            rtl::label(ui, lang, event_kind_label(b.kind, lang));
                                        }
                                        4 => {
                                            rtl::label(
                                                ui,
                                                lang,
                                                localized_event_channel(&b.channel, lang),
                                            );
                                        }
                                        _ => {
                                            let t_first =
                                                format_local_timestamp(b.first_ms as f64 / 1000.0);
                                            let t_last =
                                                format_local_timestamp(b.last_ms as f64 / 1000.0);
                                            ui.label(format!("{t_first} -> {t_last}"));
                                        }
                                    },
                                );
                            }
                        });
                });
            });
        } else {
            const PAGE_SIZE: usize = 100;
            let total_matched = filtered_events.len();
            let total_pages = total_matched.div_ceil(PAGE_SIZE).max(1);
            if self.event_page >= total_pages {
                self.event_page = total_pages - 1;
            }
            let start_idx = self.event_page * PAGE_SIZE;
            let end_idx = (start_idx + PAGE_SIZE).min(total_matched);

            card_frame().show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::row_wrapped(ui, lang, |ui| {
                        let count_lbl = if lang == Language::Arabic {
                            format!(
                                "عرض {}–{} من {} حدث مطابق",
                                start_idx + 1,
                                end_idx,
                                total_matched
                            )
                        } else {
                            format!(
                                "Showing {}–{} of {} matched events",
                                start_idx + 1,
                                end_idx,
                                total_matched
                            )
                        };
                        rtl::small(ui, lang, &count_lbl, Palette::ACCENT_CYAN);
                        if self.event_page > 0
                            && rtl::button(ui, lang, tr_logical(lang, "Prev Page", "السابق"))
                                .clicked()
                        {
                            self.event_page -= 1;
                        }
                        if end_idx < total_matched
                            && rtl::button(ui, lang, tr_logical(lang, "Next Page", "التالي"))
                                .clicked()
                        {
                            self.event_page += 1;
                        }
                    });
                    ui.add_space(6.0);

                    let table_w = (ui.available_width() - 14.0).max(860.0);
                    let col_widths = [
                        table_w * 0.08, // Record
                        table_w * 0.12, // Kind
                        table_w * 0.07, // Event ID
                        table_w * 0.16, // Provider
                        table_w * 0.08, // Channel
                        table_w * 0.14, // Timestamp
                        table_w * 0.35, // Summary (wide, wrapped, right-aligned in AR)
                    ];
                    let mut clicked_record_id: Option<u64> = None;

                    ScrollArea::both()
                        .id_salt("win_events_hscroll")
                        .max_height(460.0)
                        .show(ui, |ui| {
                            rtl::table_row_proportional(
                                ui,
                                lang,
                                &col_widths,
                                Palette::BG_ELEVATED,
                                egui::Stroke::new(1.0, Palette::BORDER_SUBTLE),
                                |ui, col_idx, _| {
                                    let hdr = match col_idx {
                                        0 => TextKey::EventsColRecord.logical(lang),
                                        1 => TextKey::EventsColKind.logical(lang),
                                        2 => TextKey::EventsColId.logical(lang),
                                        3 => TextKey::EventsColProvider.logical(lang),
                                        4 => TextKey::EventsColChannel.logical(lang),
                                        5 => TextKey::EventsColTimestamp.logical(lang),
                                        _ => TextKey::EventsColSummary.logical(lang),
                                    };
                                    rtl::strong(ui, lang, hdr, Palette::TEXT_SECONDARY);
                                },
                            );
                            ui.add_space(3.0);

                            for (row_idx, e) in
                                filtered_events[start_idx..end_idx].iter().enumerate()
                            {
                                let selected = self.selected_event_record_id == Some(e.record_id);
                                let fill = if selected {
                                    Palette::BG_ACTIVE
                                } else if row_idx % 2 == 0 {
                                    Palette::BG_CARD
                                } else {
                                    Palette::BG_CARD_ALT
                                };
                                let stroke = if selected {
                                    egui::Stroke::new(1.0, Palette::ACCENT_PURPLE_SOFT)
                                } else {
                                    egui::Stroke::NONE
                                };
                                if rtl::table_row_proportional_clickable(
                                    ui,
                                    ("win_event_row", e.record_id, row_idx),
                                    lang,
                                    &col_widths,
                                    fill,
                                    stroke,
                                    |ui, col_idx, _| match col_idx {
                                        0 => {
                                            if ui
                                                .selectable_label(
                                                    selected,
                                                    RichText::new(format!("{}", e.record_id))
                                                        .strong(),
                                                )
                                                .clicked()
                                            {
                                                clicked_record_id = Some(e.record_id);
                                            }
                                        }
                                        1 => {
                                            let kind_col = match e.kind {
                                                EventKind::WheaFatal
                                                | EventKind::BugCheckReport
                                                | EventKind::KernelPowerUnclean => {
                                                    Palette::ACCENT_ROSE
                                                }
                                                EventKind::WheaCorrected
                                                | EventKind::DisplayTimeout
                                                | EventKind::ResourceExhaustion
                                                | EventKind::ApplicationCrash
                                                | EventKind::ApplicationHang => {
                                                    Palette::ACCENT_AMBER
                                                }
                                                _ => Palette::TEXT_SECONDARY,
                                            };
                                            rtl::label_colored(
                                                ui,
                                                lang,
                                                event_kind_label(e.kind, lang),
                                                kind_col,
                                            );
                                        }
                                        2 => {
                                            ui.label(format!("{}", e.event_id));
                                        }
                                        3 => {
                                            rtl::small(
                                                ui,
                                                lang,
                                                &e.provider_name,
                                                Palette::TEXT_PRIMARY,
                                            );
                                        }
                                        4 => {
                                            rtl::label(
                                                ui,
                                                lang,
                                                localized_event_channel(&e.channel, lang),
                                            );
                                        }
                                        5 => {
                                            ui.label(format_local_datetime(
                                                e.timestamp_unix_ms as f64 / 1000.0,
                                            ));
                                        }
                                        _ => {
                                            let sum = event_summary_localized(e, lang);
                                            rtl::small(ui, lang, &sum, Palette::TEXT_SECONDARY);
                                        }
                                    },
                                ) {
                                    clicked_record_id = Some(e.record_id);
                                }
                            }
                        });
                    if let Some(rid) = clicked_record_id {
                        self.selected_event_record_id = Some(rid);
                    }
                });
            });
        }

        if let Some(record_id) = self.selected_event_record_id {
            if let Some(ev) = self.events.iter().find(|e| e.record_id == record_id) {
                ui.add_space(8.0);
                card_frame().show(ui, |ui| {
                    rtl::card_scope(ui, lang, |ui| {
                        rtl::row_wrapped(ui, lang, |ui| {
                            let rec_title = if lang == Language::Arabic {
                                format!("تفاصيل سجل الحدث #{}", ev.record_id)
                            } else {
                                format!("Event Record #{}", ev.record_id)
                            };
                            rtl::subheading(ui, lang, &rec_title, Palette::ACCENT_CYAN);
                            rtl::pill(
                                ui,
                                lang,
                                SeverityTone::Info,
                                event_kind_label(ev.kind, lang),
                            );
                        });
                        ui.separator();
                        let prov_line = if self.settings.view_mode.is_advanced() {
                            format!(
                                "{}: {} (GUID: {})",
                                TextKey::EventsColProvider.logical(lang),
                                ev.provider_name,
                                ev.provider_guid.as_deref().unwrap_or("-")
                            )
                        } else {
                            format!(
                                "{}: {}",
                                TextKey::EventsColProvider.logical(lang),
                                ev.provider_name
                            )
                        };
                        rtl::label(ui, lang, &prov_line);
                        rtl::label(
                            ui,
                            lang,
                            &format!(
                                "{}: {} | {}: {} | {}: {}",
                                TextKey::EventsColId.logical(lang),
                                ev.event_id,
                                TextKey::EventsColChannel.logical(lang),
                                localized_event_channel(&ev.channel, lang),
                                tr_logical(lang, "Level", "المستوى"),
                                ev.level
                            ),
                        );
                        rtl::label(
                            ui,
                            lang,
                            &format!(
                                "{}: {}",
                                TextKey::EventsColTimestamp.logical(lang),
                                format_local_datetime(ev.timestamp_unix_ms as f64 / 1000.0)
                            ),
                        );
                        let sum = event_summary_localized(ev, lang);
                        rtl::label(ui, lang, &sum);

                        if !ev.event_data.is_empty() {
                            ui.add_space(4.0);
                            let render_raw_ev = |ui: &mut Ui| {
                                rtl::strong(
                                    ui,
                                    lang,
                                    TextKey::EventsInspectorFields.logical(lang),
                                    Palette::ACCENT_CYAN,
                                );
                                rtl::ltr_grid_scope(ui, |ui| {
                                    egui::Grid::new("event_data_fields_grid")
                                        .striped(true)
                                        .show(ui, |ui| {
                                            for (k, v) in &ev.event_data {
                                                ui.monospace(k);
                                                ui.monospace(v);
                                                ui.end_row();
                                            }
                                        });
                                });
                            };
                            if self.settings.view_mode.is_advanced() {
                                render_raw_ev(ui);
                            } else {
                                rtl::collapsing_section(
                                    ui,
                                    lang,
                                    ("v65_ev_fields", ev.record_id),
                                    &format!(
                                        "{} ({})",
                                        TextKey::EventsInspectorFields.logical(lang),
                                        ev.event_data.len()
                                    ),
                                    false,
                                    render_raw_ev,
                                );
                            }
                        }
                    });
                });
            }
        }
    }

    // ------------------------------------------------------------------------
    // TAB 9: PROCESS EXPLORER
    // ------------------------------------------------------------------------
    fn render_process_explorer(&mut self, ui: &mut Ui) {
        let lang = self.settings.language;
        self.render_tab_v65_header_and_guide(ui, ScreenTab::ProcessExplorer);

        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::label(ui, lang, TextKey::ProcFilterLabel.logical(lang));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.process_search)
                            .id(egui::Id::new("pcdx_search_processes"))
                            .desired_width(180.0),
                    );
                    if !self.process_search.is_empty()
                        && rtl::button_styled_with_min_width(
                            ui,
                            lang,
                            ButtonVariant::Secondary,
                            "×",
                            false,
                            true,
                            Some(tr_logical(lang, "Clear filter", "مسح التصفية")),
                            None,
                            Some(28.0),
                        )
                        .clicked()
                    {
                        self.process_search.clear();
                    }
                    ui.separator();
                    rtl::label(ui, lang, TextKey::LabelSortBy.logical(lang));
                    for (col, key) in [
                        (ProcSortCol::WorkingSet, TextKey::RamColWorkingSet),
                        (ProcSortCol::Cpu, TextKey::ProcColCpu),
                        (ProcSortCol::PrivateBytes, TextKey::RamColPrivateCommit),
                        (ProcSortCol::DiskRead, TextKey::ProcColRead),
                        (ProcSortCol::DiskWrite, TextKey::ProcColWrite),
                        (ProcSortCol::Name, TextKey::RamColName),
                    ] {
                        let selected = self.proc_sort_col == col;
                        if rtl::selectable(ui, lang, selected, key.logical(lang)).clicked() {
                            if selected {
                                self.proc_sort_desc = !self.proc_sort_desc;
                            } else {
                                self.proc_sort_col = col;
                                self.proc_sort_desc = true;
                            }
                        }
                    }
                    ui.label(if self.proc_sort_desc { "▼" } else { "▲" });
                });
            });
        });

        ui.add_space(6.0);

        if let Some(latest) = self.history.back() {
            let filter = self.process_search.to_lowercase();
            let mut procs: Vec<_> = latest
                .top_processes
                .iter()
                .filter(|p| {
                    if filter.is_empty() {
                        return true;
                    }
                    let friendly = crate::ui::app_names::resolve_friendly_app_name(
                        Some(p.exe_path.as_str()),
                        &p.name,
                    );
                    p.name.to_lowercase().contains(&filter)
                        || friendly.display_name.to_lowercase().contains(&filter)
                })
                .cloned()
                .collect();

            procs.sort_by(|a, b| {
                let ord = match self.proc_sort_col {
                    ProcSortCol::Pid => a.pid.cmp(&b.pid),
                    ProcSortCol::Name => {
                        let fa = crate::ui::app_names::resolve_friendly_app_name(
                            Some(a.exe_path.as_str()),
                            &a.name,
                        );
                        let fb = crate::ui::app_names::resolve_friendly_app_name(
                            Some(b.exe_path.as_str()),
                            &b.name,
                        );
                        fa.display_name
                            .to_lowercase()
                            .cmp(&fb.display_name.to_lowercase())
                            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
                    }
                    ProcSortCol::Cpu => a
                        .cpu_pct
                        .partial_cmp(&b.cpu_pct)
                        .unwrap_or(std::cmp::Ordering::Equal),
                    ProcSortCol::WorkingSet => a.working_set_mb.cmp(&b.working_set_mb),
                    ProcSortCol::PrivateBytes => a
                        .private_bytes_mb
                        .value
                        .unwrap_or(0)
                        .cmp(&b.private_bytes_mb.value.unwrap_or(0)),
                    ProcSortCol::DiskRead => a.disk_read_kbps.cmp(&b.disk_read_kbps),
                    ProcSortCol::DiskWrite => a.disk_write_kbps.cmp(&b.disk_write_kbps),
                };
                if self.proc_sort_desc {
                    ord.reverse()
                } else {
                    ord
                }
            });

            if procs.is_empty() {
                subcard_frame(false).show(ui, |ui| {
                    rtl::card_scope(ui, lang, |ui| {
                        rtl::empty_state(
                            ui,
                            lang,
                            SeverityTone::Neutral,
                            TextKey::EmptyProcessSearch.logical(lang),
                            tr_logical(
                                lang,
                                "Try a shorter app name or clear the search box to show all running processes.",
                                "جرّب اسم تطبيق أقصر أو امسح مربع البحث لإظهار جميع العمليات النشطة.",
                            ),
                        );
                        if !self.process_search.is_empty() {
                            ui.add_space(6.0);
                            if rtl::btn_secondary(
                                ui,
                                lang,
                                tr_logical(lang, "Clear Filter", "مسح التصفية"),
                                None,
                            )
                            .clicked()
                            {
                                self.process_search.clear();
                            }
                        }
                    });
                });
            } else {
                card_frame().show(ui, |ui| {
                    rtl::card_scope(ui, lang, |ui| {
                        let table_w = ui.available_width().max(760.0);
                        // Logical columns: Name, PID, CPU %, Working Set, Private Commit, Read, Write
                        // Automatically mirrored right-to-left in Arabic so `اسم العملية` starts on the right edge!
                        let col_widths = [
                            table_w * 0.28,
                            table_w * 0.09,
                            table_w * 0.10,
                            table_w * 0.14,
                            table_w * 0.15,
                            table_w * 0.12,
                            table_w * 0.12,
                        ];
                        ScrollArea::horizontal()
                            .id_salt("proc_explorer_hscroll")
                            .show(ui, |ui| {
                                rtl::table_row_proportional(
                                    ui,
                                    lang,
                                    &col_widths,
                                    Palette::BG_ELEVATED,
                                    egui::Stroke::new(1.0, Palette::BORDER_SUBTLE),
                                    |ui, col_idx, _| {
                                        let hdr = match col_idx {
                                            0 => TextKey::RamColName.logical(lang),
                                            1 => TextKey::RamColPid.logical(lang),
                                            2 => TextKey::ProcColCpu.logical(lang),
                                            3 => TextKey::ProcColWorkingSet.logical(lang),
                                            4 => TextKey::ProcColPrivate.logical(lang),
                                            5 => TextKey::ProcColRead.logical(lang),
                                            _ => TextKey::ProcColWrite.logical(lang),
                                        };
                                        rtl::strong(ui, lang, hdr, Palette::TEXT_SECONDARY);
                                    },
                                );
                                ui.add_space(3.0);

                                for (row_idx, p) in procs.iter().enumerate() {
                                    let fill = if row_idx % 2 == 0 {
                                        Palette::BG_CARD
                                    } else {
                                        Palette::BG_CARD_ALT
                                    };
                                    let priv_txt = self.format_sourced(&p.private_bytes_mb, "MB").0;
                                    rtl::table_row_proportional(
                                        ui,
                                        lang,
                                        &col_widths,
                                        fill,
                                        egui::Stroke::NONE,
                                        |ui, col_idx, _| match col_idx {
                                            0 => {
                                                let friendly =
                                                    crate::ui::app_names::resolve_friendly_app_name(
                                                        Some(p.exe_path.as_str()),
                                                        &p.name,
                                                    );
                                                rtl::row_wrapped(ui, lang, |ui| {
                                                    crate::ui::icons::draw_process_icon(
                                                        ui,
                                                        Some(p.exe_path.as_str()),
                                                        &p.name,
                                                        false,
                                                        20.0,
                                                    );
                                                    crate::ui::app_names::render_friendly_name_stacked(
                                                        ui,
                                                        lang,
                                                        &friendly,
                                                        Palette::TEXT_PRIMARY,
                                                    );
                                                });
                                            }
                                            1 => {
                                                ui.label(format!("{}", p.pid));
                                            }
                                            2 => {
                                                let cpu_col = if p.cpu_pct > 15.0 {
                                                    Palette::ACCENT_ROSE
                                                } else {
                                                    Palette::TEXT_PRIMARY
                                                };
                                                ui.label(
                                                    RichText::new(format!("{:.1}%", p.cpu_pct))
                                                        .color(cpu_col)
                                                        .strong(),
                                                );
                                            }
                                            3 => {
                                                ui.label(format!("{} MB", p.working_set_mb));
                                            }
                                            4 => {
                                                rtl::label(ui, lang, &priv_txt);
                                            }
                                            5 => {
                                                ui.label(format!("{} KB/s", p.disk_read_kbps));
                                            }
                                            _ => {
                                                ui.label(format!("{} KB/s", p.disk_write_kbps));
                                            }
                                        },
                                    );
                                }
                            });
                    });
                });
            }

            ui.add_space(6.0);
            rtl::card_scope(ui, lang, |ui| {
                rtl::small(
                    ui,
                    lang,
                    TextKey::ProcNormNote.logical(lang),
                    Palette::TEXT_MUTED,
                );
            });
        } else {
            rtl::empty_state(
                ui,
                lang,
                SeverityTone::Info,
                TextKey::EmptyTelemetryTitle.logical(lang),
                TextKey::EmptyTelemetryDetail.logical(lang),
            );
        }
    }

    // ------------------------------------------------------------------------
    // TAB 10: BOTTLENECK ANALYZER
    // ------------------------------------------------------------------------
    fn render_bottleneck_analyzer(&mut self, ui: &mut Ui) {
        let lang = self.settings.language;
        self.render_tab_v65_header_and_guide(ui, ScreenTab::BottleneckAnalyzer);

        if let Some(latest) = self.history.back() {
            let max_single_core = latest
                .cpu_per_core_pct
                .iter()
                .cloned()
                .fold(0.0f32, f32::max);
            let gpu_u = latest.gpu.utilization_pct.value;
            let commit_pct = match (
                latest.memory.commit_total_mb.value,
                latest.memory.commit_limit_mb.value,
            ) {
                (Some(used), Some(limit)) if limit > 0 => (used as f32 / limit as f32) * 100.0,
                _ => 0.0,
            };

            card_frame().show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::subheading(
                        ui,
                        lang,
                        TextKey::BottleneckIndicators.logical(lang),
                        Palette::ACCENT_CYAN,
                    );
                    ui.add_space(4.0);
                    let cols = responsive_cols(ui, 185.0, 4);
                    let (gpu_txt, gpu_col) = self.format_sourced(&latest.gpu.utilization_pct, "%");
                    ui.columns(cols, |c| {
                        subcard_frame(false).show(&mut c[0], |ui| {
                            rtl::card_scope(ui, lang, |ui| {
                                rtl::small(
                                    ui,
                                    lang,
                                    TextKey::BottleneckTotalCpu.logical(lang),
                                    Palette::TEXT_MUTED,
                                );
                                ui.heading(format!("{:.1}%", latest.cpu_total_pct));
                                ui.add(egui::ProgressBar::new(latest.cpu_total_pct / 100.0));
                            });
                        });
                        if cols >= 2 {
                            subcard_frame(false).show(&mut c[1], |ui| {
                                rtl::card_scope(ui, lang, |ui| {
                                    rtl::small(
                                        ui,
                                        lang,
                                        TextKey::BottleneckPeakThread.logical(lang),
                                        Palette::TEXT_MUTED,
                                    );
                                    ui.heading(format!("{max_single_core:.1}%"));
                                    ui.add(egui::ProgressBar::new(max_single_core / 100.0));
                                });
                            });
                        }
                        if cols >= 3 {
                            subcard_frame(false).show(&mut c[2], |ui| {
                                rtl::card_scope(ui, lang, |ui| {
                                    rtl::small(
                                        ui,
                                        lang,
                                        TextKey::BottleneckGpuLoad.logical(lang),
                                        Palette::TEXT_MUTED,
                                    );
                                    ui.heading(
                                        RichText::new(rtl::visual_str(lang, &gpu_txt))
                                            .color(gpu_col),
                                    );
                                    if let Some(u) = gpu_u {
                                        ui.add(egui::ProgressBar::new(u as f32 / 100.0));
                                    }
                                });
                            });
                        }
                        if cols >= 4 {
                            subcard_frame(false).show(&mut c[3], |ui| {
                                rtl::card_scope(ui, lang, |ui| {
                                    rtl::small(
                                        ui,
                                        lang,
                                        if self.settings.view_mode.is_advanced() {
                                            TextKey::BottleneckCommitPressure.logical(lang)
                                        } else {
                                            tr_logical(lang, "Memory Load", "ضغط الذاكرة")
                                        },
                                        Palette::TEXT_MUTED,
                                    );
                                    ui.heading(format!("{commit_pct:.1}%"));
                                    ui.add(egui::ProgressBar::new(commit_pct / 100.0));
                                });
                            });
                        }
                    });
                });
            });

            ui.add_space(8.0);
            card_frame().show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::subheading(
                        ui,
                        lang,
                        TextKey::BottleneckDiagnosisHeading.logical(lang),
                        Palette::ACCENT_CYAN,
                    );
                    let mem_assessment =
                        crate::diagnostics::memory_pressure::evaluate_memory_pressure(latest);

                    match gpu_u {
                        Some(load) if max_single_core > 90.0 && load < 65 => {
                            let idx = latest
                                .cpu_per_core_pct
                                .iter()
                                .position(|&x| (x - max_single_core).abs() < 0.1)
                                .unwrap_or(0);
                            let msg = if lang == Language::Arabic {
                                format!(
                                    "تزاحم محتمل في خيط معالجة منفرد: الخيط #{idx:02} عند {max_single_core:.1}% بينما استهلاك البطاقة الرسومية {load}% فقط."
                                )
                            } else {
                                format!(
                                    "Potential Single-Thread CPU Contention: Thread #{idx:02} is at {max_single_core:.1}%, while GPU load is only {load}%."
                                )
                            };
                            rtl::strong(ui, lang, &msg, Palette::ACCENT_AMBER);
                        }
                        Some(load) if load >= 95 => {
                            rtl::strong(
                                ui,
                                lang,
                                TextKey::BottleneckGpuBound.logical(lang),
                                Palette::ACCENT_EMERALD,
                            );
                        }
                        _ if mem_assessment.pressure_type
                            != crate::diagnostics::memory_pressure::MemoryPressureType::Balanced =>
                        {
                            let (title, summary, lims) = match lang {
                                Language::English => (
                                    &mem_assessment.title_en,
                                    &mem_assessment.short_summary_en,
                                    &mem_assessment.limitations_en,
                                ),
                                Language::Arabic => (
                                    &mem_assessment.title_ar,
                                    &mem_assessment.short_summary_ar,
                                    &mem_assessment.limitations_ar,
                                ),
                            };
                            let text_col = match mem_assessment.severity {
                                crate::diagnostics::memory_pressure::MemorySeverity::Critical => {
                                    Palette::ACCENT_ROSE
                                }
                                crate::diagnostics::memory_pressure::MemorySeverity::Warning => {
                                    Palette::ACCENT_AMBER
                                }
                                crate::diagnostics::memory_pressure::MemorySeverity::Elevated => {
                                    Color32::from_rgb(253, 224, 71)
                                }
                                crate::diagnostics::memory_pressure::MemorySeverity::Normal => {
                                    Palette::ACCENT_EMERALD
                                }
                            };
                            rtl::strong(ui, lang, title, text_col);
                            rtl::label(ui, lang, summary);
                            for lim in lims {
                                rtl::small(ui, lang, &format!("• {lim}"), Palette::TEXT_MUTED);
                            }
                        }
                        Some(_) => {
                            rtl::label(
                                ui,
                                lang,
                                TextKey::BottleneckBalanced.logical(lang),
                            );
                        }
                        None => {
                            rtl::label(
                                ui,
                                lang,
                                TextKey::BottleneckGpuUnknown.logical(lang),
                            );
                        }
                    }

                    if self.settings.view_mode.is_advanced() {
                        ui.add_space(6.0);
                        rtl::small(
                            ui,
                            lang,
                            TextKey::BottleneckConstraint.logical(lang),
                            Palette::TEXT_MUTED,
                        );
                    }
                });
            });
        } else {
            rtl::empty_state(
                ui,
                lang,
                SeverityTone::Info,
                TextKey::EmptyTelemetryTitle.logical(lang),
                TextKey::EmptyTelemetryDetail.logical(lang),
            );
        }
    }

    // ------------------------------------------------------------------------
    // TAB 11: HISTORICAL TIMELINE (Priority 2: Separate, Aligned, Linked Plots)
    // ------------------------------------------------------------------------
    fn refresh_timeline_cache_if_needed(&mut self, hist_secs: Option<u64>) -> TelemetryDbHealth {
        let needs_rebuild = match &self.cached_timeline_frames {
            Some((ts, cached_range, cached_live, _, cached_frames)) => {
                *cached_range != self.hist_range
                    || ts.elapsed() >= Duration::from_secs(5)
                    || *cached_live != self.live_samples_received
                    || (cached_frames.is_empty() && !self.history.is_empty())
            }
            None => true,
        };
        if needs_rebuild {
            let db_health = self.store.health_details();
            let mut merged = self.store.load_timeline_frames(hist_secs);
            let last_db_ts = merged.last().map(|f| f.timestamp_unix_ms);
            for f in &self.history {
                if last_db_ts.is_none_or(|ts| f.timestamp_unix_ms > ts) {
                    let mut compact = f.clone();
                    compact.top_processes.clear();
                    compact.top_processes.shrink_to_fit();
                    compact.storage_health.clear();
                    compact.storage_health.shrink_to_fit();
                    compact.cpu_per_core_pct.clear();
                    compact.cpu_per_core_pct.shrink_to_fit();
                    merged.push(compact);
                }
            }
            merged.sort_by_key(|f| f.timestamp_unix_ms);
            merged.dedup_by_key(|f| f.timestamp_unix_ms);
            self.cached_timeline_frames = Some((
                std::time::Instant::now(),
                self.hist_range,
                self.live_samples_received,
                db_health,
                merged,
            ));
            return db_health;
        }
        self.cached_timeline_frames
            .as_ref()
            .map(|(_, _, _, h, _)| *h)
            .unwrap_or_else(|| self.store.health_details())
    }

    fn render_historical_timeline(&mut self, ui: &mut Ui) {
        let lang = self.settings.language;
        self.render_tab_v65_header_and_guide(ui, ScreenTab::HistoricalTimeline);

        let range_to_secs = |range: HistTimeRange| -> Option<u64> {
            match range {
                HistTimeRange::FifteenMinutes => Some(900),
                HistTimeRange::OneHour => Some(3600),
                HistTimeRange::SixHours => Some(21600),
                HistTimeRange::TwentyFourHours => Some(86400),
                HistTimeRange::All => None,
            }
        };

        let mut hist_secs = range_to_secs(self.hist_range);
        let mut db_health = self.refresh_timeline_cache_if_needed(hist_secs);
        let prev_range = self.hist_range;

        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::strong(
                        ui,
                        lang,
                        TextKey::LabelTimeRange.logical(lang),
                        Palette::TEXT_SECONDARY,
                    );
                    for (range, label) in [
                        (
                            HistTimeRange::FifteenMinutes,
                            tr_logical(lang, "15 Min", "15 دقيقة"),
                        ),
                        (HistTimeRange::OneHour, tr_logical(lang, "1 Hour", "ساعة")),
                        (
                            HistTimeRange::SixHours,
                            tr_logical(lang, "6 Hours", "6 ساعات"),
                        ),
                        (
                            HistTimeRange::TwentyFourHours,
                            tr_logical(lang, "24 Hours", "24 ساعة"),
                        ),
                        (HistTimeRange::All, TextKey::LabelAll.logical(lang)),
                    ] {
                        let selected = self.hist_range == range;
                        if rtl::selectable(ui, lang, selected, label).clicked() {
                            self.hist_range = range;
                        }
                    }
                });

                if self.hist_range != prev_range {
                    hist_secs = range_to_secs(self.hist_range);
                    db_health = self.refresh_timeline_cache_if_needed(hist_secs);
                }

                let max_gap_secs_hdr = if self.hist_range == HistTimeRange::FifteenMinutes {
                    15.0
                } else {
                    120.0
                };
                let (history_len, gap_count, recorded_span_secs) = {
                    let slice = self
                        .cached_timeline_frames
                        .as_ref()
                        .map(|(_, _, _, _, f)| f.as_slice())
                        .unwrap_or(&[]);
                    let visible = filter_frames_by_window(slice, hist_secs);
                    let span = match (visible.first(), visible.last()) {
                        (Some(first), Some(last)) if visible.len() >= 2 => {
                            (last.timestamp_unix_ms - first.timestamp_unix_ms).max(0) as f64
                                / 1000.0
                        }
                        _ => 0.0,
                    };
                    (
                        visible.len(),
                        detect_time_gaps(visible, max_gap_secs_hdr).len(),
                        span,
                    )
                };

                ui.add_space(4.0);
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Info,
                        &format!("{}: {}", tr_logical(lang, "Frames", "العينات"), history_len),
                    );
                    let span_fmt = if recorded_span_secs >= 3600.0 {
                        if lang == Language::Arabic {
                            format!("{:.1} ساعة", recorded_span_secs / 3600.0)
                        } else {
                            format!("{:.1}h", recorded_span_secs / 3600.0)
                        }
                    } else if lang == Language::Arabic {
                        format!("{:.0} د", (recorded_span_secs / 60.0).floor())
                    } else {
                        format!("{:.0}m", (recorded_span_secs / 60.0).floor())
                    };
                    let req_lbl = match self.hist_range {
                        HistTimeRange::FifteenMinutes => tr_logical(lang, "15m", "15د"),
                        HistTimeRange::OneHour => tr_logical(lang, "1h", "1س"),
                        HistTimeRange::SixHours => tr_logical(lang, "6h", "6س"),
                        HistTimeRange::TwentyFourHours => tr_logical(lang, "24h", "24س"),
                        HistTimeRange::All => tr_logical(lang, "All", "الكل"),
                    };
                    let (cov_tone, cov_text) = match hist_secs {
                        Some(req_s) if recorded_span_secs + 120.0 < req_s as f64 => (
                            SeverityTone::Warn,
                            if lang == Language::Arabic {
                                format!("المتاح المسجّل: {span_fmt} / {req_lbl}")
                            } else {
                                format!("Recorded: {span_fmt} / {req_lbl} (earlier unavailable)")
                            },
                        ),
                        _ => (
                            SeverityTone::Ok,
                            if lang == Language::Arabic {
                                format!("المدى الفعلي: {span_fmt}")
                            } else {
                                format!("Recorded Span: {span_fmt}")
                            },
                        ),
                    };
                    rtl::pill(ui, lang, cov_tone, &cov_text);

                    if self.settings.view_mode.is_advanced() {
                        let db_size_str = if db_health.file_size_kb >= 1024 {
                            format!("{:.1} MiB", db_health.file_size_kb as f64 / 1024.0)
                        } else {
                            format!("{} KB", db_health.file_size_kb)
                        };
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::Neutral,
                            &format!(
                                "{}: {} ({} {})",
                                tr_logical(lang, "DB", "القاعدة"),
                                db_size_str,
                                db_health.row_count,
                                tr_logical(lang, "rows", "سجل")
                            ),
                        );
                    }
                    if gap_count > 0 {
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::Warn,
                            &format!("{}: {}", TextKey::LiveRecordingGap.logical(lang), gap_count),
                        );
                    }
                });

                ui.add_space(4.0);
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::strong(
                        ui,
                        lang,
                        TextKey::HistShowPlots.logical(lang),
                        Palette::TEXT_SECONDARY,
                    );
                    rtl::checkbox(
                        ui,
                        lang,
                        &mut self.hist_show_cpu,
                        tr_logical(lang, "CPU %", "المعالج %"),
                    );
                    rtl::checkbox(
                        ui,
                        lang,
                        &mut self.hist_show_gpu,
                        tr_logical(lang, "GPU %", "الرسوميات %"),
                    );
                    rtl::checkbox(
                        ui,
                        lang,
                        &mut self.hist_show_ram,
                        tr_logical(lang, "RAM MB", "الذاكرة MB"),
                    );
                    rtl::checkbox(
                        ui,
                        lang,
                        &mut self.hist_show_commit,
                        tr_logical(lang, "Commit MB", "الالتزام MB"),
                    );
                    rtl::checkbox(
                        ui,
                        lang,
                        &mut self.hist_show_storage,
                        tr_logical(lang, "Storage MB/s", "التخزين MB/s"),
                    );
                });
            });
        });

        let max_gap_secs = if self.hist_range == HistTimeRange::FifteenMinutes {
            15.0
        } else {
            120.0
        };
        let slice = self
            .cached_timeline_frames
            .as_ref()
            .map(|(_, _, _, _, f)| f.as_slice())
            .unwrap_or(&[]);
        let visible_frames = filter_frames_by_window(slice, hist_secs);
        let recording_gaps = detect_time_gaps(visible_frames, max_gap_secs);

        if visible_frames.is_empty() {
            section_spacer(ui);
            rtl::empty_state(
                ui,
                lang,
                SeverityTone::Neutral,
                TextKey::EmptyTelemetryTitle.logical(lang),
                TextKey::HistNoFrames.logical(lang),
            );
            return;
        }

        let cpu_segs = extract_segments(visible_frames, max_gap_secs, |f| {
            Some(f.cpu_total_pct as f64)
        });
        let gpu_segs = extract_segments(visible_frames, max_gap_secs, |f| {
            f.gpu.utilization_pct.value.map(|u| u as f64)
        });
        let ram_segs = extract_segments(visible_frames, max_gap_secs, |f| {
            Some(f.memory.in_use_physical_mb as f64)
        });
        let commit_segs = extract_segments(visible_frames, max_gap_secs, |f| {
            f.memory.commit_total_mb.value.map(|m| m as f64)
        });
        let disk_segs = extract_segments(visible_frames, max_gap_secs, |f| {
            Some(f.disk_total_read_mbps + f.disk_total_write_mbps)
        });

        let (effective_min_x, effective_max_x) =
            compute_synchronized_time_bounds(visible_frames, hist_secs);

        let visible_incident_events: Vec<(f64, u32)> = self
            .events
            .iter()
            .filter(|e| e.kind.is_incident_marker())
            .filter_map(|e| {
                let t = e.timestamp_unix_ms as f64 / 1000.0;
                if t >= effective_min_x && t <= effective_max_x {
                    Some((t, e.event_id))
                } else {
                    None
                }
            })
            .collect();

        let blackout = self.recovered_blackbox.last().and_then(|last| {
            self.events
                .iter()
                .filter(|e| e.kind == EventKind::KernelPowerUnclean)
                .filter(|e| e.timestamp_unix_ms > last.timestamp_ms)
                .min_by_key(|e| e.timestamp_unix_ms)
                .and_then(|e| {
                    let start = last.timestamp_ms as f64 / 1000.0;
                    let end = e.timestamp_unix_ms as f64 / 1000.0;
                    if end >= effective_min_x && start <= effective_max_x {
                        Some((start.max(effective_min_x), end.min(effective_max_x)))
                    } else {
                        None
                    }
                })
        });

        struct HistPlotSpec<'a> {
            id: &'a str,
            visible: bool,
            title: &'a str,
            series_name: &'a str,
            color: Color32,
            segs: Vec<Vec<[f64; 2]>>,
            y_100: bool,
            show_blackout: bool,
        }

        let plots = [
            HistPlotSpec {
                id: "hist_cpu_plot",
                visible: self.hist_show_cpu,
                title: TextKey::HistPlotCpu.logical(lang),
                series_name: tr_logical(lang, "CPU %", "المعالج %"),
                color: Palette::ACCENT_CYAN,
                segs: cpu_segs,
                y_100: true,
                show_blackout: true,
            },
            HistPlotSpec {
                id: "hist_gpu_plot",
                visible: self.hist_show_gpu,
                title: TextKey::HistPlotGpu.logical(lang),
                series_name: tr_logical(lang, "GPU %", "الرسوميات %"),
                color: Palette::ACCENT_EMERALD,
                segs: gpu_segs,
                y_100: true,
                show_blackout: true,
            },
            HistPlotSpec {
                id: "hist_ram_plot",
                visible: self.hist_show_ram,
                title: TextKey::HistPlotRam.logical(lang),
                series_name: tr_logical(lang, "RAM Used (MB)", "الذاكرة المستخدمة (MB)"),
                color: Palette::ACCENT_VIOLET,
                segs: ram_segs,
                y_100: false,
                show_blackout: false,
            },
            HistPlotSpec {
                id: "hist_commit_plot",
                visible: self.hist_show_commit,
                title: TextKey::HistPlotCommit.logical(lang),
                series_name: tr_logical(lang, "Commit (MB)", "الالتزام الافتراضي (MB)"),
                color: Palette::ACCENT_AMBER,
                segs: commit_segs,
                y_100: false,
                show_blackout: false,
            },
            HistPlotSpec {
                id: "hist_storage_plot",
                visible: self.hist_show_storage,
                title: TextKey::HistPlotStorage.logical(lang),
                series_name: tr_logical(lang, "Disk I/O (MB/s)", "تدفق التخزين (MB/s)"),
                color: Palette::ACCENT_ROSE,
                segs: disk_segs,
                y_100: false,
                show_blackout: true,
            },
        ];

        let range_salt = self.hist_range as u8;
        let link_id = egui::Id::new(("hist_timeline_axis", range_salt));
        let cursor_id = egui::Id::new(("hist_timeline_cursor", range_salt));
        let use_datetime_axis = (effective_max_x - effective_min_x) >= 18.0 * 3600.0;

        for spec in plots {
            if !spec.visible {
                continue;
            }
            let data_max_y = spec
                .segs
                .iter()
                .flat_map(|s| s.iter().map(|pt| pt[1]))
                .fold(0.0_f64, f64::max);
            let y_upper = if spec.y_100 {
                100.0
            } else {
                compute_non_negative_y_upper(data_max_y, 10.0)
            };
            section_spacer(ui);
            card_frame().show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::subheading(ui, lang, spec.title, spec.color);
                });
                let plot = Plot::new(egui::Id::new((spec.id, range_salt)))
                    .height(132.0)
                    .include_x(effective_min_x)
                    .include_x(effective_max_x)
                    .include_y(0.0)
                    .include_y(y_upper)
                    .set_margin_fraction(egui::vec2(0.02, 0.0))
                    .link_axis(link_id, true, false)
                    .link_cursor(cursor_id, true, false)
                    .x_axis_formatter(move |mark, _| {
                        if use_datetime_axis {
                            format_local_short_datetime(mark.value)
                        } else {
                            format_local_timestamp(mark.value)
                        }
                    });
                plot.show(ui, |plot_ui| {
                    for (idx, seg) in spec.segs.into_iter().enumerate() {
                        let line = Line::new(seg).color(spec.color);
                        let line = if idx == 0 {
                            line.name(rtl::visual_str(lang, spec.series_name))
                        } else {
                            line.name("")
                        };
                        plot_ui.line(line);
                    }
                    for gap in &recording_gaps {
                        plot_ui.vline(
                            VLine::new(gap.0)
                                .name(rtl::visual_str(
                                    lang,
                                    TextKey::LiveRecordingGap.logical(lang),
                                ))
                                .color(Color32::from_rgba_unmultiplied(239, 68, 68, 80)),
                        );
                    }
                    for &(t, id) in &visible_incident_events {
                        let ev_lbl = if lang == Language::Arabic {
                            format!("حدث {id}")
                        } else {
                            format!("Event {id}")
                        };
                        plot_ui.vline(
                            VLine::new(t)
                                .name(rtl::visual_str(lang, &ev_lbl))
                                .color(Palette::ACCENT_AMBER),
                        );
                    }
                    if let (Some((a, b)), true) = (blackout, spec.show_blackout) {
                        let band: PlotPoints =
                            vec![[a, 0.0], [a, y_upper], [b, y_upper], [b, 0.0]].into();
                        plot_ui.polygon(
                            Polygon::new(band)
                                .name(rtl::visual_str(
                                    lang,
                                    tr_logical(
                                        lang,
                                        "Pre-Reboot Unobserved Interval",
                                        "فترة غير مرصودة قبل إعادة التشغيل",
                                    ),
                                ))
                                .fill_color(Color32::from_rgba_unmultiplied(248, 113, 113, 35)),
                        );
                    }
                });
            });
        }

        if let Some((a, b)) = blackout {
            section_spacer(ui);
            rtl::small(
                ui,
                lang,
                &format!(
                    "{}: {:.1}s",
                    tr_logical(
                        lang,
                        "Observation Gap elapsed between last BlackBox sample and Kernel-Power reboot event",
                        "الفجوة الزمنية غير المرصودة بين آخر عينة في BlackBox وحدث إعادة التشغيل غير النظيف",
                    ),
                    b - a
                ),
                Palette::ACCENT_AMBER,
            );
        }
    }

    // ------------------------------------------------------------------------
    // TAB 12: AI DIAGNOSTIC ASSISTANT
    // ------------------------------------------------------------------------
    fn render_ai_assistant(&mut self, ui: &mut Ui) {
        let lang = self.settings.language;
        self.render_tab_v65_header_and_guide(ui, ScreenTab::AiAssistant);

        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                if self.settings.effective_safe_mode() {
                    rtl::label_colored(
                        ui,
                        lang,
                        TextKey::AiSafeModeBlocked.logical(lang),
                        Palette::ACCENT_EMERALD,
                    );
                    return;
                }

                rtl::checkbox(
                    ui,
                    lang,
                    &mut self.settings.ai_assistant_enabled,
                    TextKey::AiEnableToggle.logical(lang),
                );

                if !self.settings.ai_assistant_enabled {
                    rtl::label_colored(
                        ui,
                        lang,
                        TextKey::AiDisabledNotice.logical(lang),
                        Palette::TEXT_MUTED,
                    );
                    return;
                }

                ui.add_space(4.0);
                let cols = responsive_cols(ui, 300.0, 2);
                ui.columns(cols, |cols_ui| {
                    rtl::card_scope(&mut cols_ui[0], lang, |ui| {
                        rtl::strong(ui, lang, TextKey::AiEndpoint.logical(lang), Palette::TEXT_SECONDARY);
                        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.settings.ai_endpoint_url)
                                    .desired_width(f32::INFINITY),
                            );
                        });
                    });
                    let model_col = if cols > 1 { &mut cols_ui[1] } else { &mut cols_ui[0] };
                    rtl::card_scope(model_col, lang, |ui| {
                        rtl::strong(ui, lang, TextKey::AiModel.logical(lang), Palette::TEXT_SECONDARY);
                        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.settings.ai_model)
                                    .desired_width(f32::INFINITY),
                            );
                        });
                    });
                });

                ui.add_space(4.0);
                rtl::checkbox(
                    ui,
                    lang,
                    &mut self.settings.allow_remote_ai,
                    TextKey::AiAllowRemote.logical(lang),
                );

                ui.add_space(6.0);
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::strong(ui, lang, TextKey::AiPrompt.logical(lang), Palette::TEXT_SECONDARY);
                    ui.add(
                        egui::TextEdit::singleline(&mut self.ai_prompt).desired_width(340.0),
                    );
                    if rtl::button_enabled(
                        ui,
                        lang,
                        self.ai_result.is_none() && !self.ai_prompt.trim().is_empty(),
                        TextKey::AiAskButton.logical(lang),
                    )
                    .clicked()
                    {
                        let trimmed_prompt = self.ai_prompt.trim();
                        if trimmed_prompt.is_empty() {
                            return;
                        }
                        let summaries: Vec<String> = self
                            .findings
                            .iter()
                            .take(10)
                            .map(|f| f.title_en.clone())
                            .collect();
                        let prompt = format!(
                            "Explain the evidence carefully without claiming confirmed root causes.\nUser question: {}\nObservations: {:?}\nDo not infer or repeat private identifiers that are not explicitly present in the observations.",
                            trimmed_prompt, summaries
                        );
                        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
                        self.ai_result = Some(crate::ai::request_explanation_checked(
                            self.settings.ai_endpoint_url.clone(),
                            self.settings.ai_model.clone(),
                            prompt,
                            self.settings.allow_remote_ai,
                            self.settings.effective_safe_mode(),
                            Some(Arc::clone(&cancel)),
                        ));
                        self.ai_cancel = Some(cancel);
                        self.ai_response = tr_logical(
                            lang,
                            "Requesting AI explanation from configured endpoint...",
                            "جاري إرسال طلب التفسير إلى الخادم المحدد...",
                        )
                        .to_string();
                    }
                    if self.ai_result.is_some()
                        && rtl::button(ui, lang, TextKey::AiCancelButton.logical(lang)).clicked()
                    {
                        if let Some(cancel) = self.ai_cancel.take() {
                            cancel.store(true, std::sync::atomic::Ordering::Release);
                        }
                        self.ai_result = None;
                        self.ai_response = tr_logical(
                            lang,
                            "AI request cancelled by user.",
                            "تم إلغاء طلب المساعد الذكي من قِبل المستخدم.",
                        )
                        .to_string();
                    }
                });
            });
        });

        if !self.ai_response.is_empty() {
            section_spacer(ui);
            card_frame().show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::subheading(
                        ui,
                        lang,
                        TextKey::AiResponseTitle.logical(lang),
                        Palette::ACCENT_CYAN,
                    );
                    rtl::label(ui, lang, &self.ai_response);
                });
            });
        }
    }

    // ------------------------------------------------------------------------
    // TAB 13: REPORT CENTER
    // ------------------------------------------------------------------------
    fn render_report_center(&mut self, ui: &mut Ui) {
        let lang = self.settings.language;
        self.render_tab_v65_header_and_guide(ui, ScreenTab::ReportCenter);

        // 1. Privacy Toggle + Localized Live Status Bar
        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::subheading(
                        ui,
                        lang,
                        tr_logical(
                            lang,
                            "Export Privacy & Collector Status",
                            "خصوصية التصدير وحالة جامع القياسات",
                        ),
                        Palette::ACCENT_CYAN,
                    );
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Ok,
                        tr_logical(lang, "Read-Only Collector", "قراءة فقط"),
                    );
                });
                ui.add_space(6.0);
                rtl::checkbox(
                    ui,
                    lang,
                    &mut self.settings.redact_pii_on_export,
                    TextKey::ReportsRedactPii.logical(lang),
                );
                ui.add_space(6.0);
                let live_banner = self.localized_status_banner(lang);
                let banner_tone = self.status_banner.tone;
                let banner_pill_lbl = match banner_tone {
                    SeverityTone::Critical => tr_logical(lang, "Error", "خطأ"),
                    SeverityTone::Warn => tr_logical(lang, "Notice", "تنبيه"),
                    SeverityTone::Info | SeverityTone::Neutral => {
                        tr_logical(lang, "Notice", "تنبيه")
                    }
                    SeverityTone::Ok => tr_logical(lang, "Status", "الحالة"),
                };
                subcard_frame(false).show(ui, |ui| {
                    rtl::card_scope(ui, lang, |ui| {
                        rtl::row_wrapped(ui, lang, |ui| {
                            rtl::pill(ui, lang, banner_tone, banner_pill_lbl);
                            rtl::label_colored(
                                ui,
                                lang,
                                &live_banner,
                                match banner_tone {
                                    SeverityTone::Critical => Palette::ACCENT_ROSE,
                                    SeverityTone::Warn => Palette::ACCENT_AMBER,
                                    SeverityTone::Info | SeverityTone::Neutral => {
                                        Palette::ACCENT_CYAN
                                    }
                                    SeverityTone::Ok => Palette::ACCENT_EMERALD,
                                },
                            );
                        });
                    });
                });
            });
        });

        section_spacer(ui);

        // 2. Spacious 2x2 Export Action Cards
        let mut trigger_json = false;
        let mut trigger_html = false;
        let mut trigger_csv = false;
        let mut trigger_open_folder = false;

        let render_export_card = |ui: &mut Ui,
                                  title: &str,
                                  badge: &str,
                                  tone: SeverityTone,
                                  desc: &str,
                                  btn_lbl: &str,
                                  variant: ButtonVariant|
         -> bool {
            let mut clicked = false;
            card_frame().show(ui, |ui| {
                ui.set_min_height(148.0);
                rtl::card_scope(ui, lang, |ui| {
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::subheading(ui, lang, title, Palette::TEXT_PRIMARY);
                        rtl::pill(ui, lang, tone, badge);
                    });
                    ui.add_space(6.0);
                    rtl::label_colored(ui, lang, desc, Palette::TEXT_SECONDARY);
                    ui.add_space(12.0);
                    let btn_w = (ui.available_width() - 8.0).clamp(180.0, 340.0);
                    if rtl::button_styled_with_min_width(
                        ui,
                        lang,
                        variant,
                        btn_lbl,
                        false,
                        true,
                        None,
                        None,
                        Some(btn_w),
                    )
                    .clicked()
                    {
                        clicked = true;
                    }
                });
            });
            clicked
        };

        let render_json_card = |ui: &mut Ui| {
            render_export_card(
                ui,
                tr_logical(lang, "Structured JSON Report", "تقرير JSON التشخيصي الكامل"),
                "JSON",
                SeverityTone::Info,
                tr_logical(
                    lang,
                    "Exports full hardware inventory, diagnostic findings, Windows system events, live telemetry snapshot, and game forensics in machine-readable JSON.",
                    "يصدّر مواصفات العتاد والنتائج التشخيصية وسجل أحداث ويندوز وآخر لقطة قياسات وتشخيص الألعاب بصيغة JSON منظّمة للتحليل أو الدعم الفني.",
                ),
                TextKey::ReportsExportJson.logical(lang),
                ButtonVariant::Primary,
            )
        };
        let render_html_card = |ui: &mut Ui| {
            render_export_card(
                ui,
                tr_logical(lang, "Visual HTML Summary", "تقرير HTML المرئي القابل للطباعة"),
                "HTML",
                SeverityTone::Ok,
                tr_logical(
                    lang,
                    "Generates a clean, self-contained HTML diagnostic report formatted in your selected language — ready to view in any browser or share.",
                    "ينشئ تقريراً مرئياً أنيقاً ومنسّقاً بلغتك المختارة يمكنك فتحه مباشرة في أي متصفح أو مشاركته بسهولة.",
                ),
                TextKey::ReportsExportHtml.logical(lang),
                ButtonVariant::Primary,
            )
        };
        let render_csv_card = |ui: &mut Ui| {
            render_export_card(
                ui,
                tr_logical(lang, "Telemetry Time-Series CSV", "جدول قياسات الأداء CSV"),
                "CSV",
                SeverityTone::Neutral,
                tr_logical(
                    lang,
                    "Exports recorded per-second CPU, GPU, RAM, temperature, and disk samples as a spreadsheet-ready CSV file for Excel or charting tools.",
                    "يصدّر السلسلة الزمنية المسجّلة لاستهلاك المعالج والبطاقة والذاكرة والحرارة والأقراص بملف CSV جاهز لبرنامج Excel أو الرسوم البيانية.",
                ),
                TextKey::ReportsExportCsv.logical(lang),
                ButtonVariant::Secondary,
            )
        };
        let render_folder_card = |ui: &mut Ui| {
            render_export_card(
                ui,
                tr_logical(lang, "Local Reports Folder", "مجلد التقارير المحلي"),
                tr_logical(lang, "Explorer", "المجلد"),
                SeverityTone::Neutral,
                tr_logical(
                    lang,
                    "Opens the dedicated local folder where PC Detective saves your exported JSON, HTML, and CSV reports.",
                    "يفتح المجلد المحلي المخصّص الذي يحفظ فيه PC Detective جميع تقارير JSON و HTML و CSV المصدّرة.",
                ),
                TextKey::ReportsOpenFolder.logical(lang),
                ButtonVariant::Secondary,
            )
        };

        if ui.available_width() >= 760.0 {
            ui.columns(2, |cols| {
                if lang == Language::Arabic {
                    trigger_json = render_json_card(&mut cols[1]);
                    trigger_html = render_html_card(&mut cols[0]);
                } else {
                    trigger_json = render_json_card(&mut cols[0]);
                    trigger_html = render_html_card(&mut cols[1]);
                }
            });
            ui.add_space(10.0);
            ui.columns(2, |cols| {
                if lang == Language::Arabic {
                    trigger_csv = render_csv_card(&mut cols[1]);
                    trigger_open_folder = render_folder_card(&mut cols[0]);
                } else {
                    trigger_csv = render_csv_card(&mut cols[0]);
                    trigger_open_folder = render_folder_card(&mut cols[1]);
                }
            });
        } else {
            trigger_json = render_json_card(ui);
            ui.add_space(8.0);
            trigger_html = render_html_card(ui);
            ui.add_space(8.0);
            trigger_csv = render_csv_card(ui);
            ui.add_space(8.0);
            trigger_open_folder = render_folder_card(ui);
        }

        if trigger_json {
            if let Some(inv) = &self.inventory {
                let path = report_path("pc_detective_x_report.json");
                match export_json_report_with_game(
                    &path,
                    inv,
                    &self.findings,
                    &self.events,
                    self.history.back(),
                    self.game_detective.last_diagnosis.as_ref(),
                    self.settings.redact_pii_on_export,
                ) {
                    Ok(_) => {
                        self.status_banner = StatusBanner::custom(
                            SeverityTone::Ok,
                            format!("Saved JSON report: {}", path.display()),
                            format!("تم حفظ تقرير JSON: {}", path.display()),
                        );
                    }
                    Err(e) => {
                        self.status_banner = StatusBanner::custom(
                            SeverityTone::Critical,
                            format!("JSON export failed: {e}"),
                            format!("فشل تصدير JSON: {e}"),
                        );
                    }
                }
            } else {
                self.status_banner = StatusBanner::custom(
                    SeverityTone::Warn,
                    "Hardware inventory is still loading — wait a moment and try exporting JSON again.",
                    "جارٍ تحميل بيانات العتاد — انتظر لحظة ثم أعد محاولة تصدير JSON.",
                );
            }
        }
        if trigger_html {
            if let Some(inv) = &self.inventory {
                let path = report_path("pc_detective_x_report.html");
                match export_html_report_localized(
                    &path,
                    inv,
                    &self.findings,
                    &self.events,
                    self.settings.redact_pii_on_export,
                    self.settings.language,
                    self.game_detective.last_diagnosis.as_ref(),
                ) {
                    Ok(()) => {
                        self.status_banner = StatusBanner::custom(
                            SeverityTone::Ok,
                            format!("Saved HTML report: {}", path.display()),
                            format!("تم حفظ تقرير HTML: {}", path.display()),
                        );
                    }
                    Err(e) => {
                        self.status_banner = StatusBanner::custom(
                            SeverityTone::Critical,
                            format!("HTML export failed: {e}"),
                            format!("فشل تصدير HTML: {e}"),
                        );
                    }
                }
            } else {
                self.status_banner = StatusBanner::custom(
                    SeverityTone::Warn,
                    "Hardware inventory is still loading — wait a moment and try exporting HTML again.",
                    "جارٍ تحميل بيانات العتاد — انتظر لحظة ثم أعد محاولة تصدير HTML.",
                );
            }
        }
        if trigger_csv {
            let path = report_path("pc_detective_x_telemetry.csv");
            let vec_hist: Vec<TelemetryFrame> = self.history.iter().cloned().collect();
            match export_csv_telemetry(&path, &vec_hist) {
                Ok(_) => {
                    self.status_banner = StatusBanner::custom(
                        SeverityTone::Ok,
                        format!("Saved CSV telemetry: {}", path.display()),
                        format!("تم حفظ قياسات CSV: {}", path.display()),
                    );
                }
                Err(e) => {
                    self.status_banner = StatusBanner::custom(
                        SeverityTone::Critical,
                        format!("CSV export failed: {e}"),
                        format!("فشل تصدير CSV: {e}"),
                    );
                }
            }
        }
        if trigger_open_folder {
            let dir = crate::settings::app_data_directory().join("reports");
            if self.settings.effective_safe_mode() {
                self.status_banner = StatusBanner::custom(
                    SeverityTone::Warn,
                    format!(
                        "Safe Mode active (external explorer.exe launch disabled). Reports path: {}",
                        dir.display()
                    ),
                    format!(
                        "الوضع الآمن مفعل (تم تعطيل فتح مجلد النظام خارجياً). مسار التقارير: {}",
                        dir.display()
                    ),
                );
            } else {
                let _ = std::fs::create_dir_all(&dir);
                let explorer_exe = std::env::var_os("SystemRoot")
                    .map(|r| std::path::PathBuf::from(r).join("explorer.exe"))
                    .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows\explorer.exe"));
                let _ = std::process::Command::new(explorer_exe).arg(&dir).spawn();
            }
        }

        // 3. Live Report Contents Summary (4 clean tiles)
        section_spacer(ui);
        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    TextKey::ReportsPreviewHeading.logical(lang),
                    Palette::ACCENT_CYAN,
                );
                ui.add_space(6.0);
                let host_str = if let Some(inv) = &self.inventory {
                    if self.settings.redact_pii_on_export {
                        format!("[REDACTED-HOST] • {}", inv.os_version)
                    } else {
                        format!("{} • {}", inv.hostname, inv.os_version)
                    }
                } else {
                    tr_logical(
                        lang,
                        "Loading system info...",
                        "جارٍ تحميل معلومات النظام...",
                    )
                    .to_owned()
                };
                let tiles: [(&str, String, Color32); 4] = [
                    (
                        tr_logical(lang, "Target System", "الجهاز والنظام"),
                        host_str,
                        Palette::TEXT_PRIMARY,
                    ),
                    (
                        tr_logical(lang, "Diagnostic Findings", "النتائج التشخيصية"),
                        self.findings.len().to_string(),
                        Palette::ACCENT_CYAN,
                    ),
                    (
                        tr_logical(lang, "Windows Events", "أحداث ويندوز"),
                        self.events.len().to_string(),
                        Palette::ACCENT_PURPLE_SOFT,
                    ),
                    (
                        tr_logical(lang, "Telemetry Samples", "عينات القياسات"),
                        self.history.len().to_string(),
                        Palette::ACCENT_EMERALD,
                    ),
                ];
                let cols = responsive_cols(ui, 210.0, 4);
                if cols >= 4 {
                    ui.columns(4, |c| {
                        for (i, (lbl, val, col)) in tiles.iter().enumerate() {
                            let target = if lang == Language::Arabic { 3 - i } else { i };
                            subcard_frame(false).show(&mut c[target], |ui| {
                                rtl::card_scope(ui, lang, |ui| {
                                    rtl::small(ui, lang, lbl, Palette::TEXT_MUTED);
                                    ui.add_space(4.0);
                                    rtl::strong(ui, lang, val, *col);
                                });
                            });
                        }
                    });
                } else {
                    for (lbl, val, col) in &tiles {
                        subcard_frame(false).show(ui, |ui| {
                            rtl::card_scope(ui, lang, |ui| {
                                rtl::small(ui, lang, lbl, Palette::TEXT_MUTED);
                                rtl::strong(ui, lang, val, *col);
                            });
                        });
                        ui.add_space(4.0);
                    }
                }

                if let Some(diag) = &self.game_detective.last_diagnosis {
                    ui.add_space(8.0);
                    let cause = match lang {
                        Language::English => &diag.cause_en,
                        Language::Arabic => &diag.cause_ar,
                    };
                    rtl::label_colored(
                        ui,
                        lang,
                        &format!(
                            "{}: {} — {}",
                            tr_logical(
                                lang,
                                "Included Game Forensics Verdict",
                                "حكم محقق أداء الألعاب المرفق"
                            ),
                            diag.category.label(lang),
                            cause
                        ),
                        Palette::ACCENT_AMBER,
                    );
                }
            });
        });
    }

    /// Renders the First-Launch Permission Setup banner ONLY inside `Games & FPS` when needed,
    /// never globally across unrelated screens (`Running Apps`, `System Resources`, `Tweaks`, etc.)
    /// and never duplicating the instant/setup card already rendered inside `Games & FPS`.
    fn render_first_launch_permission_setup_banner(&mut self, ui: &mut Ui, lang: Language) {
        use crate::windows::EtwMonitoringPermissionState;
        if !should_show_first_launch_banner_on_screen(self.active_area, self.active_tab)
            || self.settings.first_launch_setup_dismissed
            || self.headless_test_mode
            || (self.etw_permission_state == EtwMonitoringPermissionState::Ready
                && self.settings.smart_auto_capture_enabled)
            || self
                .game_detective
                .should_offer_instant_fps_fallback(&self.settings)
            || std::env::var("PCDX_DEMO_MODE").is_ok()
            || std::env::var("PCDX_OPTIMIZER_PREVIEW_SELECT").is_ok()
        {
            return;
        }
        // Probe worker boundary on demand once if not probed yet so we know if installed in Program Files.
        if !self.optimizer_ui.recovery_probe_requested_once
            && !self.optimizer_ui.disable_auto_scan_for_test
        {
            self.optimizer_ui.trigger_async_recovery_probe();
        }
        let busy = self.optimizer_ui.is_recovery_busy();
        let worker_ok = self.optimizer_ui.is_worker_verified();
        card_frame()
            .stroke(egui::Stroke::new(1.1, Palette::ACCENT_PURPLE))
            .inner_margin(egui::Margin::symmetric(14.0, 10.0))
            .show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::strong(
                            ui,
                            lang,
                            tr_logical(
                                lang,
                                "First-Time Permission Setup",
                                "إعداد الصلاحيات لأول مرة",
                            ),
                            Palette::ACCENT_PURPLE_SOFT,
                        );
                        match self.etw_permission_state {
                            EtwMonitoringPermissionState::PendingSignOut => {
                                rtl::pill(
                                    ui,
                                    lang,
                                    SeverityTone::Warn,
                                    self.etw_permission_state.label_logical(lang),
                                );
                            }
                            EtwMonitoringPermissionState::NotConfigured => {
                                rtl::pill(
                                    ui,
                                    lang,
                                    SeverityTone::Info,
                                    self.etw_permission_state.label_logical(lang),
                                );
                            }
                            EtwMonitoringPermissionState::Ready => {}
                        }
                    });
                    ui.add_space(4.0);
                    let body_txt = match self.etw_permission_state {
                        EtwMonitoringPermissionState::PendingSignOut => tr_logical(
                            lang,
                            "Monitoring permission is configured! You do not need to restart right now — open Games & FPS and click \"Start Live FPS Now (No Restart)\" for instant recording this session. After your next normal Windows sign-in or restart, recording switches automatically to silent zero-UAC mode.",
                            "تم تفعيل صلاحية المراقبة بنجاح! لا تحتاج لإعادة التشغيل الآن — افتح «أداء الألعاب وFPS» واضغط «بدء قياس الفريمات الآن (بدون إعادة تشغيل)» للقياس فوراً في هذه الجلسة. وبعد تسجيل الدخول أو إعادة التشغيل القادمة ينتقل التسجيل تلقائياً للوضع الصامت بدون UAC.",
                        ),
                        EtwMonitoringPermissionState::NotConfigured => tr_logical(
                            lang,
                            "Allow automatic FPS recording and local session saving for supported games. Windows asks once for monitoring permission and checks Recovery.",
                            "اسمح بتسجيل إطارات الألعاب المدعومة وحفظ جلساتها محلياً. سيطلب ويندوز الموافقة على صلاحية المراقبة ويتحقق من جاهزية الاسترداد.",
                        ),
                        EtwMonitoringPermissionState::Ready => tr_logical(lang, "Automatically record FPS and save sessions when a supported game runs?", "هل تريد تسجيل معدل الإطارات وحفظ الجلسات تلقائياً عند تشغيل لعبة مدعومة؟"),
                    };
                    rtl::small(ui, lang, body_txt, Palette::TEXT_SECONDARY);
                    ui.add_space(6.0);
                    rtl::row_wrapped(ui, lang, |ui| {
                        if self.etw_permission_state == EtwMonitoringPermissionState::Ready &&
                            rtl::button(ui, lang, tr_logical(lang, "Enable automatic recording", "تفعيل التسجيل التلقائي")).clicked() {
                            self.settings.enable_automatic_session_recording();
                            self.settings.first_launch_setup_dismissed = true;
                        }
                        if self.etw_permission_state == EtwMonitoringPermissionState::PendingSignOut
                            && rtl::button_styled_with_min_width(
                                ui,
                                lang,
                                ButtonVariant::Primary,
                                tr_logical(
                                    lang,
                                    "Open Games & FPS (Start Now)",
                                    "فتح أداء الألعاب وFPS (ابدأ الآن)",
                                ),
                                false,
                                true,
                                None,
                                None,
                                Some(196.0),
                            )
                            .clicked()
                        {
                            self.active_area = AppArea::Detective;
                            self.active_tab = ScreenTab::GamePerformanceDetective;
                            self.game_detective.active_subpage =
                                crate::ui::screens_game::GameSubPage::LiveFpsMonitor;
                        }
                        if self.etw_permission_state == EtwMonitoringPermissionState::NotConfigured {
                            let setup_lbl = if busy
                                && self.optimizer_ui.active_recovery_op()
                                    == Some("setup-monitoring")
                            {
                                tr_logical(
                                    lang,
                                    "Completing Setup (check UAC)…",
                                    "جارٍ إكمال الإعداد (تحقق من UAC)…",
                                )
                            } else {
                                tr_logical(lang, "Complete Setup", "إكمال الإعداد")
                            };
                            let disabled_tip = tr_logical(
                                lang,
                                "Install PC Detective into Program Files to run one-time administrator setup.",
                                "ثبّت PC Detective في Program Files لتشغيل إعداد الصلاحيات.",
                            );
                            if rtl::button_styled_with_min_width(
                                ui,
                                lang,
                                ButtonVariant::Primary,
                                setup_lbl,
                                false,
                                !busy && worker_ok,
                                Some(tr_logical(
                                    lang,
                                    "Grants standard-user Performance Log Users access for live FPS capture and verifies protected Recovery (one UAC approval).",
                                    "يمنح حسابك صلاحية مجموعة Performance Log Users لتسجيل الإطارات تلقائياً ويتحقق من الاسترداد المحمي (موافقة UAC واحدة).",
                                )),
                                Some(disabled_tip),
                                Some(148.0),
                            )
                            .clicked()
                            {
                                self.optimizer_ui.launch_setup_monitoring();
                            }
                        }
                        let dismiss_lbl = if self.etw_permission_state
                            == EtwMonitoringPermissionState::PendingSignOut
                        {
                            tr_logical(lang, "Got It", "حسناً")
                        } else {
                            tr_logical(lang, "Skip for Now", "تخطي الآن")
                        };
                        if rtl::button_styled_with_min_width(
                            ui,
                            lang,
                            ButtonVariant::Secondary,
                            dismiss_lbl,
                            false,
                            !busy,
                            None,
                            None,
                            Some(110.0),
                        )
                        .clicked()
                        {
                            self.settings.first_launch_setup_dismissed = true;
                        }
                    });
                });
            });
        ui.add_space(8.0);
    }

    /// Renders the beginner-friendly First-Time Welcome & Quick Setup Guide modal (shown once
    /// on first launch, and re-openable anytime from Settings). Returns `true` if visible this frame
    /// so the separate Smart Restart modal never overlaps it.
    fn render_first_run_welcome_guide_modal(
        &mut self,
        ctx: &egui::Context,
        lang: Language,
    ) -> bool {
        use crate::windows::EtwMonitoringPermissionState;
        let force_demo_welcome = std::env::var("PCDX_DEMO_WELCOME_GUIDE")
            .ok()
            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes"));
        let suppressed = if force_demo_welcome {
            false
        } else {
            self.headless_test_mode
                || std::env::var("PCDX_DEMO_MODE").is_ok()
                || std::env::var("PCDX_DEMO_TAB15").is_ok()
                || std::env::var("PCDX_DEMO_AUTO_IDLE").is_ok()
                || std::env::var("PCDX_DEMO_RESTART_MODAL").is_ok()
                || std::env::var("PCDX_OPTIMIZER_PREVIEW_SELECT").is_ok()
                || std::env::var("PCDX_SCREENSHOT_BMP").is_ok()
        };
        if !should_show_first_run_welcome_guide(
            self.settings.welcome_guide_completed,
            self.welcome_guide_reopen_requested || force_demo_welcome,
            suppressed,
        ) {
            return false;
        }

        let safe_mode = self.settings.effective_safe_mode();
        let readiness = evaluate_setup_readiness(
            self.etw_permission_state,
            self.optimizer_ui.is_live_recovery_ready(),
            &self.settings,
        );
        let worker_ok = self.optimizer_ui.is_worker_verified();
        let busy = self.optimizer_ui.is_recovery_busy();
        let screen_rect = ctx.screen_rect();

        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            self.settings.welcome_guide_completed = true;
            self.welcome_guide_reopen_requested = false;
            self.welcome_guide_restart_confirm_armed = false;
            self.first_run_restart_modal_dismissed = true;
            ctx.request_repaint();
            return false;
        }

        egui::Area::new(egui::Id::new("first_run_welcome_modal_backdrop"))
            .order(egui::Order::Foreground)
            .fixed_pos(screen_rect.min)
            .show(ctx, |ui| {
                let _ = ui.allocate_rect(screen_rect, egui::Sense::click());
                ui.painter().rect_filled(
                    screen_rect,
                    0.0,
                    Color32::from_rgba_unmultiplied(8, 10, 18, 185),
                );
            });

        let modal_w = (screen_rect.width() - 48.0).clamp(420.0, 680.0);
        let modal_max_h = (screen_rect.height() - 48.0).clamp(320.0, 900.0);
        let steps_scroll_max_h = (modal_max_h - 220.0).clamp(160.0, 580.0);
        egui::Window::new("first_run_welcome_guide_window")
            .id(egui::Id::new("first_run_welcome_guide_window"))
            .title_bar(false)
            .collapsible(false)
            .resizable(false)
            .movable(false)
            .order(egui::Order::Foreground)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .default_width(modal_w)
            .max_width(modal_w)
            .default_height(modal_max_h)
            .max_height(modal_max_h)
            .frame(
                egui::Frame::window(&ctx.style())
                    .fill(Palette::BG_CARD)
                    .stroke(egui::Stroke::new(1.5, Palette::ACCENT_PURPLE))
                    .rounding(egui::Rounding::same(12.0))
                    .inner_margin(egui::Margin::same(20.0)),
            )
            .show(ctx, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    let all_ready = readiness.auto_monitoring_enabled
                        && readiness.recovery_ready
                        && readiness.fps_permission_active;
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::subheading(
                            ui,
                            lang,
                            tr_logical(
                                lang,
                                "Welcome to PC Detective V7",
                                "مرحباً بك في PC Detective V7",
                            ),
                            Palette::ACCENT_CYAN,
                        );
                        rtl::pill(
                            ui,
                            lang,
                            if all_ready {
                                SeverityTone::Ok
                            } else {
                                SeverityTone::Info
                            },
                            if all_ready {
                                tr_logical(
                                    lang,
                                    "All Core Systems Ready",
                                    "جميع الأنظمة الأساسية جاهزة",
                                )
                            } else {
                                tr_logical(lang, "Quick Setup Guide", "دليل الإعداد السريع")
                            },
                        );
                    });
                    ui.add_space(7.0);
                    rtl::small(
                        ui,
                        lang,
                        if all_ready {
                            tr_logical(
                                lang,
                                "Automatic FPS recording, lightest-idle baseline tracking, and Protected Recovery are ready out of the box — close this card to start immediately.",
                                "التسجيل التلقائي للفريمات وتتبع أخف حالة سكون والاسترداد المحمي جاهزة للعمل فوراً — يمكنك إغلاق هذه النافذة والبدء مباشرة.",
                            )
                        } else {
                            tr_logical(
                                lang,
                                "Clean first-run setup — zero kernel drivers, zero leftover sample data, and encrypted rollback before every system change.",
                                "بداية نظيفة لأول مرة — بدون تعريفات نواة، وبدون بيانات تجريبية متبقية، مع نسخة استرداد مشفّرة قبل كل تعديل على النظام.",
                            )
                        },
                        if all_ready {
                            Palette::ACCENT_EMERALD
                        } else {
                            Palette::TEXT_SECONDARY
                        },
                    );
                    ui.add_space(12.0);

                    let step_margin = egui::Margin::symmetric(15.0, 12.0);
                    ScrollArea::vertical()
                        .id_salt("first_run_welcome_steps_scroll")
                        .auto_shrink([false, true])
                        .max_height(steps_scroll_max_h)
                        .show(ui, |ui| {
                            rtl::card_scope(ui, lang, |ui| {

                    // Step 1: Automatic Background FPS & Idle Monitoring
                    subcard_frame(false)
                        .inner_margin(step_margin)
                        .show(ui, |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            let (step1_tone, step1_lbl) = if readiness.auto_monitoring_enabled {
                                (SeverityTone::Ok, tr_logical(lang, "Enabled", "مفعّلة"))
                            } else if readiness.paused_by_safe_mode {
                                (
                                    SeverityTone::Warn,
                                    tr_logical(lang, "Paused (Safe Mode)", "متوقفة (الوضع الآمن)"),
                                )
                            } else {
                                (SeverityTone::Neutral, tr_logical(lang, "Paused", "متوقفة مؤقتاً"))
                            };
                            rtl::row_wrapped(ui, lang, |ui| {
                                rtl::strong(
                                    ui,
                                    lang,
                                    tr_logical(
                                        lang,
                                        "1. Automatic Background FPS & Idle Monitoring",
                                        "1. المراقبة التلقائية للفريمات وحالة السكون",
                                    ),
                                    Palette::TEXT_PRIMARY,
                                );
                                rtl::pill(ui, lang, step1_tone, step1_lbl);
                            });
                            ui.add_space(6.0);
                            rtl::small(
                                ui,
                                lang,
                                tr_logical(
                                    lang,
                                    "Records real PresentMon FPS automatically when a game launches and tracks your lightest idle Windows baseline (strictly paused while gaming).",
                                    "يسجّل فريمات PresentMon الحقيقية تلقائياً عند تشغيل الألعاب ويتتبع أخف حالة سكون لويندوز (ويتوقف تلقائياً أثناء اللعب).",
                                ),
                                Palette::TEXT_SECONDARY,
                            );
                            if !readiness.auto_monitoring_enabled && !safe_mode {
                                ui.add_space(8.0);
                                if rtl::button_styled_with_min_width(
                                    ui,
                                    lang,
                                    ButtonVariant::Secondary,
                                    tr_logical(
                                        lang,
                                        "Enable Auto Monitoring",
                                        "تفعيل المراقبة التلقائية",
                                    ),
                                    false,
                                    true,
                                    None,
                                    None,
                                    Some(168.0),
                                )
                                .clicked()
                                {
                                    self.settings.enable_automatic_session_recording();
                                }
                            }
                        });
                    });
                    ui.add_space(10.0);

                    // Step 2: Protected Recovery Setup (Prepare Recovery)
                    subcard_frame(false)
                        .inner_margin(step_margin)
                        .show(ui, |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            let (step2_tone, step2_lbl) = if readiness.recovery_ready {
                                (SeverityTone::Ok, tr_logical(lang, "Ready", "جاهز"))
                            } else {
                                (SeverityTone::Warn, tr_logical(lang, "Needs Setup", "يحتاج تهيئة"))
                            };
                            rtl::row_wrapped(ui, lang, |ui| {
                                rtl::strong(
                                    ui,
                                    lang,
                                    tr_logical(
                                        lang,
                                        "2. Protected Recovery Setup (Prepare Recovery)",
                                        "2. تهيئة الاسترداد المحمي (Prepare Recovery)",
                                    ),
                                    Palette::TEXT_PRIMARY,
                                );
                                rtl::pill(ui, lang, step2_tone, step2_lbl);
                            });
                            ui.add_space(6.0);
                            rtl::small(
                                ui,
                                lang,
                                tr_logical(
                                    lang,
                                    "Run Prepare Recovery once before applying Windows tweaks so every change saves an encrypted rollback snapshot and Windows System Restore point.",
                                    "شغّل «تهيئة الاسترداد» مرة واحدة قبل تطبيق أي تعديلات على ويندوز لحفظ نسخة تراجع مشفّرة ونقطة استعادة نظام قبل كل تغيير.",
                                ),
                                Palette::TEXT_SECONDARY,
                            );
                            if !readiness.recovery_ready {
                                ui.add_space(8.0);
                                rtl::row_wrapped(ui, lang, |ui| {
                                    if worker_ok && !safe_mode {
                                        if rtl::button_styled_with_min_width(
                                            ui,
                                            lang,
                                            ButtonVariant::Secondary,
                                            tr_logical(
                                                lang,
                                                "Prepare Recovery (UAC)",
                                                "تهيئة الاسترداد (UAC)",
                                            ),
                                            false,
                                            !busy,
                                            None,
                                            None,
                                            Some(168.0),
                                        )
                                        .clicked()
                                        {
                                            self.optimizer_ui.launch_prepare_recovery();
                                        }
                                    } else if rtl::button_styled_with_min_width(
                                        ui,
                                        lang,
                                        ButtonVariant::Secondary,
                                        tr_logical(lang, "Open Optimizer Recovery", "فتح استرداد المحسّن"),
                                        false,
                                        true,
                                        None,
                                        None,
                                        Some(168.0),
                                    )
                                    .clicked()
                                    {
                                        self.settings.welcome_guide_completed = true;
                                        self.welcome_guide_reopen_requested = false;
                                        self.first_run_restart_modal_dismissed = true;
                                        self.active_area = AppArea::Optimizer;
                                        self.optimizer_ui.sub_view = OptimizerSubView::Tweaks;
                                        self.optimizer_ui.open_recovery_drawer();
                                    }
                                });
                            }
                        });
                    });
                    ui.add_space(10.0);

                    // Step 3: Smart Restart Guidance
                    subcard_frame(false)
                        .inner_margin(step_margin)
                        .stroke(egui::Stroke::new(1.0, Palette::ACCENT_AMBER))
                        .show(ui, |ui| {
                            rtl::card_scope(ui, lang, |ui| {
                                let (step3_tone, step3_lbl) = match self.etw_permission_state {
                                    EtwMonitoringPermissionState::Ready => {
                                        (SeverityTone::Ok, tr_logical(lang, "Active", "نشطة"))
                                    }
                                    EtwMonitoringPermissionState::PendingSignOut => (
                                        SeverityTone::Warn,
                                        tr_logical(lang, "Restart Required", "يتطلب إعادة التشغيل"),
                                    ),
                                    EtwMonitoringPermissionState::NotConfigured => (
                                        SeverityTone::Info,
                                        tr_logical(lang, "Optional Setup", "إعداد اختياري"),
                                    ),
                                };
                                rtl::row_wrapped(ui, lang, |ui| {
                                    rtl::strong(
                                        ui,
                                        lang,
                                        tr_logical(
                                            lang,
                                            "3. Smart Restart Guidance",
                                            "3. إرشادات إعادة التشغيل الذكية",
                                        ),
                                        Palette::TEXT_PRIMARY,
                                    );
                                    rtl::pill(ui, lang, step3_tone, step3_lbl);
                                });
                                ui.add_space(6.0);
                                rtl::small(
                                    ui,
                                    lang,
                                    tr_logical(
                                        lang,
                                        "A single Windows restart is needed after installation (to enable silent zero-UAC FPS recording) or after applying tweaks that require a reboot. Always finish active downloads and save open work before restarting — or continue using the app immediately now.",
                                        "تحتاج إعادة تشغيل ويندوز لمرة واحدة بعد التثبيت (لتفعيل تسجيل الفريمات الصامت بدون UAC) أو بعد تطبيق تعديلات تتطلب إعادة التشغيل. تأكد دائماً من اكتمال التحميلات النشطة وحفظ الأعمال المفتوحة قبل إعادة التشغيل — أو واصل استخدام التطبيق فوراً الآن.",
                                    ),
                                    Palette::ACCENT_AMBER,
                                );
                                if let Some((ref fb, ok)) = self.welcome_guide_restart_feedback {
                                    ui.add_space(6.0);
                                    rtl::small(
                                        ui,
                                        lang,
                                        fb,
                                        if ok {
                                            Palette::ACCENT_EMERALD
                                        } else {
                                            Palette::ACCENT_ROSE
                                        },
                                    );
                                }
                                if self.etw_permission_state
                                    == EtwMonitoringPermissionState::PendingSignOut
                                {
                                    let restart_blocked = safe_mode
                                        || self.headless_test_mode
                                        || force_demo_welcome;
                                    ui.add_space(8.0);
                                    rtl::row_wrapped(ui, lang, |ui| {
                                        if !self.welcome_guide_restart_confirm_armed {
                                            if rtl::button_styled_with_min_width(
                                                ui,
                                                lang,
                                                ButtonVariant::Secondary,
                                                tr_logical(
                                                    lang,
                                                    "Restart Windows Now",
                                                    "إعادة تشغيل ويندوز الآن",
                                                ),
                                                false,
                                                !restart_blocked,
                                                Some(tr_logical(
                                                    lang,
                                                    "Finish active downloads and save open work first. Opens a final 5-second confirmation.",
                                                    "أنهِ التحميلات النشطة واحفظ الأعمال المفتوحة أولاً. يفتح تأكيداً نهائياً خلال 5 ثوانٍ.",
                                                )),
                                                Some(tr_logical(
                                                    lang,
                                                    "Disabled in Safe Mode or preview/test mode.",
                                                    "معطّل في الوضع الآمن أو وضع المعاينة/الاختبار.",
                                                )),
                                                Some(176.0),
                                            )
                                            .clicked()
                                            {
                                                self.welcome_guide_restart_confirm_armed = true;
                                                self.welcome_guide_restart_feedback = None;
                                            }
                                        } else {
                                            if rtl::btn_destructive(
                                                ui,
                                                lang,
                                                tr_logical(
                                                    lang,
                                                    "Confirm Restart (5s)",
                                                    "تأكيد إعادة التشغيل (5 ثوانٍ)",
                                                ),
                                                None,
                                            )
                                            .clicked()
                                                && !restart_blocked
                                            {
                                                match trigger_windows_restart_safe(lang) {
                                                    Ok(()) => {
                                                        self.settings.welcome_guide_completed =
                                                            true;
                                                        self.first_run_restart_modal_dismissed =
                                                            true;
                                                        self.welcome_guide_restart_feedback =
                                                            Some((
                                                                tr_logical(
                                                                    lang,
                                                                    "Windows restart scheduled in 5 seconds.",
                                                                    "تمت جدولة إعادة تشغيل ويندوز خلال 5 ثوانٍ.",
                                                                )
                                                                .to_owned(),
                                                                true,
                                                            ));
                                                    }
                                                    Err(err) => {
                                                        self.welcome_guide_restart_feedback =
                                                            Some((err, false));
                                                    }
                                                }
                                                self.welcome_guide_restart_confirm_armed = false;
                                            }
                                            if rtl::button_styled_with_min_width(
                                                ui,
                                                lang,
                                                ButtonVariant::Secondary,
                                                tr_logical(lang, "Cancel", "إلغاء"),
                                                false,
                                                true,
                                                None,
                                                None,
                                                Some(84.0),
                                            )
                                            .clicked()
                                            {
                                                self.welcome_guide_restart_confirm_armed = false;
                                            }
                                        }
                                    });
                                }
                            });
                        });
                            });
                        });

                    ui.add_space(12.0);
                    rtl::row_wrapped(ui, lang, |ui| {
                        if rtl::button_styled_with_min_width(
                            ui,
                            lang,
                            ButtonVariant::Primary,
                            tr_logical(
                                lang,
                                "Continue Using App Now",
                                "المتابعة لاستخدام التطبيق الآن",
                            ),
                            false,
                            true,
                            None,
                            None,
                            Some(210.0),
                        )
                        .clicked()
                        {
                            self.settings.welcome_guide_completed = true;
                            self.welcome_guide_reopen_requested = false;
                            self.welcome_guide_restart_confirm_armed = false;
                            self.first_run_restart_modal_dismissed = true;
                        }
                        rtl::small(
                            ui,
                            lang,
                            tr_logical(
                                lang,
                                "You can re-open this Welcome Guide anytime from Settings (or press Esc).",
                                "يمكنك إعادة فتح دليل الترحيب هذا في أي وقت من الإعدادات (أو الضغط على Esc).",
                            ),
                            Palette::TEXT_MUTED,
                        );
                    });
                });
            });
        true
    }

    /// Renders a clean, one-time First-Run Smart Restart modal when `PendingSignOut` is active
    /// (i.e. Performance Log Users membership has been granted but Windows has not been restarted
    /// or signed out yet). Dismisses cleanly for the current session on "Later (Run Temporarily Now)"
    /// and disappears permanently once Windows is restarted/signed in (`EtwMonitoringPermissionState::Ready`).
    fn render_first_run_restart_modal(&mut self, ctx: &egui::Context, lang: Language) {
        let force_demo_modal = std::env::var("PCDX_DEMO_RESTART_MODAL")
            .ok()
            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes"));
        let suppressed = if force_demo_modal {
            false
        } else {
            self.headless_test_mode
                || std::env::var("PCDX_DEMO_MODE").is_ok()
                || std::env::var("PCDX_DEMO_TAB15").is_ok()
                || std::env::var("PCDX_DEMO_AUTO_IDLE").is_ok()
                || std::env::var("PCDX_OPTIMIZER_PREVIEW_SELECT").is_ok()
                || std::env::var("PCDX_SCREENSHOT_BMP").is_ok()
        };
        if !should_show_first_run_restart_modal(
            self.etw_permission_state,
            self.first_run_restart_modal_dismissed,
            suppressed,
        ) {
            return;
        }

        let safe_mode = self.settings.effective_safe_mode();
        let screen_rect = ctx.screen_rect();
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            self.first_run_restart_modal_dismissed = true;
            self.first_run_restart_confirm_armed = false;
            ctx.request_repaint();
            return;
        }
        egui::Area::new(egui::Id::new("first_run_restart_modal_backdrop"))
            .order(egui::Order::Foreground)
            .fixed_pos(screen_rect.min)
            .show(ctx, |ui| {
                let _ = ui.allocate_rect(screen_rect, egui::Sense::click());
                ui.painter().rect_filled(
                    screen_rect,
                    0.0,
                    Color32::from_rgba_unmultiplied(8, 10, 18, 180),
                );
            });

        let modal_w = (screen_rect.width() - 48.0).clamp(360.0, 560.0);
        let modal_max_h = (screen_rect.height() - 48.0).clamp(240.0, 620.0);
        egui::Window::new("first_run_restart_modal_window")
            .id(egui::Id::new("first_run_restart_modal_window"))
            .title_bar(false)
            .collapsible(false)
            .resizable(false)
            .movable(false)
            .order(egui::Order::Foreground)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .default_width(modal_w)
            .max_width(modal_w)
            .default_height(modal_max_h)
            .max_height(modal_max_h)
            .frame(
                egui::Frame::window(&ctx.style())
                    .fill(Palette::BG_CARD)
                    .stroke(egui::Stroke::new(1.5, Palette::ACCENT_CYAN))
                    .rounding(egui::Rounding::same(12.0))
                    .inner_margin(egui::Margin::same(18.0)),
            )
            .show(ctx, |ui| {
                ScrollArea::vertical()
                    .id_salt("first_run_restart_modal_scroll")
                    .auto_shrink([false, true])
                    .max_height((modal_max_h - 36.0).max(160.0))
                    .show(ui, |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::subheading(
                            ui,
                            lang,
                            tr_logical(
                                lang,
                                "One-Time Windows Restart Recommended",
                                "يُوصى بإعادة تشغيل ويندوز لمرة واحدة",
                            ),
                            Palette::ACCENT_CYAN,
                        );
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::Warn,
                            self.etw_permission_state.label_logical(lang),
                        );
                    });

                    ui.add_space(8.0);
                    rtl::label_colored(
                        ui,
                        lang,
                        tr_logical(
                            lang,
                            "FPS monitoring permission has been added to your Windows account. Restarting Windows once activates silent automatic FPS capture whenever you launch a game — with zero future UAC prompts.",
                            "تمت إضافة صلاحية مراقبة الفريمات إلى حسابك في ويندوز بنجاح. إعادة تشغيل ويندوز لمرة واحدة تفعّل التسجيل التلقائي الصامت للفريمات عند تشغيل أي لعبة — بدون أي نوافذ موافقة (UAC) مستقبلاً.",
                        ),
                        Palette::TEXT_PRIMARY,
                    );

                    ui.add_space(8.0);
                    subcard_frame(false)
                        .stroke(egui::Stroke::new(1.0, Palette::ACCENT_AMBER))
                        .show(ui, |ui| {
                            rtl::card_scope(ui, lang, |ui| {
                                rtl::small(
                                    ui,
                                    lang,
                                    tr_logical(
                                        lang,
                                        "Reminder before restarting: please save any open work/documents and wait for active downloads or file transfers to finish first.",
                                        "تذكير قبل إعادة التشغيل: يرجى حفظ أي أعمال أو ملفات مفتوحة والتأكد من اكتمال التحميلات النشطة أولاً.",
                                    ),
                                    Palette::ACCENT_AMBER,
                                );
                            });
                        });

                    if let Some((ref msg, ok)) = self.first_run_restart_feedback {
                        ui.add_space(6.0);
                        rtl::small(
                            ui,
                            lang,
                            msg,
                            if ok {
                                Palette::ACCENT_EMERALD
                            } else {
                                Palette::ACCENT_ROSE
                            },
                        );
                    }

                    ui.add_space(12.0);
                    rtl::row_wrapped(ui, lang, |ui| {
                        let restart_blocked =
                            safe_mode || self.headless_test_mode || force_demo_modal;
                        let restart_disabled_tip = if safe_mode {
                            tr_logical(
                                lang,
                                "Blocked while Safe Mode is enabled",
                                "محظور أثناء تفعيل الوضع الآمن",
                            )
                        } else {
                            tr_logical(
                                lang,
                                "Disabled in preview / test mode",
                                "معطّل في وضع المعاينة / الاختبار",
                            )
                        };

                        if !self.first_run_restart_confirm_armed {
                            if rtl::button_styled_with_min_width(
                                ui,
                                lang,
                                ButtonVariant::Primary,
                                tr_logical(
                                    lang,
                                    "Restart Windows Now",
                                    "إعادة تشغيل ويندوز الآن",
                                ),
                                false,
                                !restart_blocked,
                                Some(tr_logical(
                                    lang,
                                    "Save your open work and finish downloads first. Opens a final 5-second restart confirmation.",
                                    "احفظ أعمالك المفتوحة وأنهِ التحميلات أولاً. يفتح خطوة تأكيد نهائية قبل إعادة التشغيل خلال 5 ثوانٍ.",
                                )),
                                Some(restart_disabled_tip),
                                Some(180.0),
                            )
                            .clicked()
                            {
                                self.first_run_restart_confirm_armed = true;
                                self.first_run_restart_feedback = None;
                            }
                        } else {
                            if rtl::btn_destructive(
                                ui,
                                lang,
                                tr_logical(
                                    lang,
                                    "Confirm Restart (5s)",
                                    "تأكيد إعادة التشغيل (5 ثوانٍ)",
                                ),
                                Some(tr_logical(
                                    lang,
                                    "Make sure all open work is saved and downloads are complete before confirming.",
                                    "تأكد من حفظ جميع الأعمال المفتوحة واكتمال التحميلات قبل التأكيد.",
                                )),
                            )
                            .clicked()
                                && !restart_blocked
                            {
                                match trigger_windows_restart_safe(lang) {
                                    Ok(()) => {
                                        self.first_run_restart_feedback = Some((
                                            tr_logical(
                                                lang,
                                                "Windows restart scheduled in 5 seconds. Saving app state…",
                                                "تمت جدولة إعادة تشغيل ويندوز خلال 5 ثوانٍ. جارٍ حفظ حالة التطبيق…",
                                            )
                                            .to_owned(),
                                            true,
                                        ));
                                        self.first_run_restart_confirm_armed = false;
                                    }
                                    Err(err) => {
                                        self.first_run_restart_feedback = Some((err, false));
                                        self.first_run_restart_confirm_armed = false;
                                    }
                                }
                            }
                            if rtl::button_styled_with_min_width(
                                ui,
                                lang,
                                ButtonVariant::Secondary,
                                tr_logical(lang, "Cancel", "إلغاء"),
                                false,
                                true,
                                None,
                                None,
                                Some(90.0),
                            )
                            .clicked()
                            {
                                self.first_run_restart_confirm_armed = false;
                            }
                        }

                        if rtl::button_styled_with_min_width(
                            ui,
                            lang,
                            ButtonVariant::Secondary,
                            tr_logical(
                                lang,
                                "Later (Run Temporarily Now)",
                                "لاحقاً (التشغيل مؤقتاً الآن)",
                            ),
                            false,
                            true,
                            Some(tr_logical(
                                lang,
                                "Dismiss for this session. You can still start live FPS immediately from Games & FPS without restarting.",
                                "إغلاق لهذه الجلسة فقط. يمكنك بدء قياس الفريمات فوراً من «أداء الألعاب وFPS» بدون إعادة تشغيل.",
                            )),
                            None,
                            Some(210.0),
                        )
                        .clicked()
                        {
                            self.first_run_restart_modal_dismissed = true;
                            self.first_run_restart_confirm_armed = false;
                        }
                    });
                        });
                    });
            });
    }

    // ------------------------------------------------------------------------
    // TAB 14: SETTINGS & PERFORMANCE (Priority 7: Scaling & Profiles)
    // ------------------------------------------------------------------------
    fn render_settings(&mut self, ui: &mut Ui) {
        let lang = self.settings.language;
        let safe_mode = self.settings.effective_safe_mode();
        self.render_tab_v65_header_and_guide(ui, ScreenTab::SettingsAndPerformance);

        if let Some((warn_en, warn_ar)) = &self.settings_recovery_warning {
            let warn_txt = tr_logical(lang, warn_en, warn_ar);
            subcard_frame(false).show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::label_colored(ui, lang, warn_txt, Palette::ACCENT_AMBER);
                });
            });
            ui.add_space(6.0);
        }

        if ui.available_width() >= 1060.0 {
            ui.columns(2, |cols| {
                if lang == Language::Arabic {
                    self.render_settings_readiness_checklist_card(&mut cols[1], lang, safe_mode);
                    self.render_settings_updates_card(&mut cols[0], lang, safe_mode);
                } else {
                    self.render_settings_readiness_checklist_card(&mut cols[0], lang, safe_mode);
                    self.render_settings_updates_card(&mut cols[1], lang, safe_mode);
                }
            });
        } else {
            self.render_settings_readiness_checklist_card(ui, lang, safe_mode);
            ui.add_space(8.0);
            self.render_settings_updates_card(ui, lang, safe_mode);
        }
        ui.add_space(8.0);

        // =====================================================================
        // TIER 1 — TOP: ESSENTIAL & RECOMMENDED EVERYDAY SETTINGS
        // =====================================================================
        rtl::card_scope(ui, lang, |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Essential & Recommended Settings",
                        "الإعدادات الأساسية والموصى بها للاستخدام اليومي",
                    ),
                    Palette::ACCENT_PURPLE_SOFT,
                );
                rtl::pill(
                    ui,
                    lang,
                    SeverityTone::Ok,
                    tr_logical(lang, "Recommended", "موصى به"),
                );
            });
        });
        ui.add_space(6.0);

        if ui.available_width() >= 1060.0 {
            ui.columns(2, |cols| {
                if lang == Language::Arabic {
                    self.render_settings_auto_fps_card(&mut cols[1], lang, safe_mode);
                    self.render_settings_windows_integration_card(&mut cols[0], lang, safe_mode);
                } else {
                    self.render_settings_auto_fps_card(&mut cols[0], lang, safe_mode);
                    self.render_settings_windows_integration_card(&mut cols[1], lang, safe_mode);
                }
            });
        } else {
            self.render_settings_auto_fps_card(ui, lang, safe_mode);
            ui.add_space(8.0);
            self.render_settings_windows_integration_card(ui, lang, safe_mode);
        }

        ui.add_space(10.0);
        self.render_settings_cpu_temp_setup_card(ui, lang, safe_mode);

        // =====================================================================
        // TIER 2 — MIDDLE: GAME SESSION HISTORY, DISPLAY & OPTIONAL PING
        // =====================================================================
        section_spacer(ui);
        rtl::card_scope(ui, lang, |ui| {
            rtl::subheading(
                ui,
                lang,
                tr_logical(
                    lang,
                    "Game Session History, Display & Optional Network Ping",
                    "سجل جلسات الألعاب وتفضيلات العرض واختبار الشبكة الاختياري",
                ),
                Palette::ACCENT_CYAN,
            );
        });
        ui.add_space(6.0);
        self.render_settings_game_history_card(ui, lang);
        section_spacer(ui);
        self.render_settings_network_ping_card(ui, lang, safe_mode);
        section_spacer(ui);
        self.render_settings_display_and_profiles_card(ui, lang);

        // =====================================================================
        // TIER 3 — BOTTOM COLLAPSIBLE: ADVANCED TECHNICAL SETTINGS
        // =====================================================================
        section_spacer(ui);
        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::collapsing_section_colored(
                    ui,
                    lang,
                    "settings_advanced_technical",
                    tr_logical(
                        lang,
                        "Advanced Technical Settings (Safe Mode, Thresholds, API Key, Self-Check & Telemetry)",
                        "الإعدادات التقنية المتقدمة (الوضع الآمن، عتبات التقطيع، مفتاح API، الفحص الذاتي والمراقبة)",
                    ),
                    Palette::TEXT_SECONDARY,
                    self.settings.view_mode.is_advanced(),
                    |ui| {
                        self.render_settings_advanced_safety_card(ui, lang, safe_mode);
                        section_spacer(ui);
                        self.render_startup_self_check_card(ui);
                        section_spacer(ui);
                        self.render_settings_advanced_tail_cards(ui, lang, safe_mode);
                    },
                );
            });
        });

        section_spacer(ui);
        rtl::card_scope(ui, lang, |ui| {
            if rtl::btn_destructive(ui, lang, TextKey::SettingsExitApp.logical(lang), None)
                .clicked()
            {
                self.hidden_in_tray = false;
                self.initial_tray_hide_frames = 0;
                self.tray_hide_grace_until = None;
                self.force_exit = true;
                if let Some(tray) = &self.tray {
                    tray.set_hidden_pump_active(false);
                }
                ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
            }
        });
    }

    /// Renders the Setup Readiness Checklist inside `Settings` alongside a button to re-open
    /// the First-Time Welcome & Quick Setup Guide anytime.
    fn render_settings_readiness_checklist_card(
        &mut self,
        ui: &mut Ui,
        lang: Language,
        safe_mode: bool,
    ) {
        let readiness = evaluate_setup_readiness(
            self.etw_permission_state,
            self.optimizer_ui.is_live_recovery_ready(),
            &self.settings,
        );
        card_frame()
            .stroke(egui::Stroke::new(1.1, Palette::ACCENT_CYAN))
            .show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::subheading(
                            ui,
                            lang,
                            tr_logical(lang, "Setup Readiness Checklist", "قائمة جاهزية الإعداد"),
                            Palette::ACCENT_CYAN,
                        );
                        if rtl::button_styled_with_min_width(
                            ui,
                            lang,
                            ButtonVariant::Secondary,
                            tr_logical(
                                lang,
                                "Open Welcome & Quick Setup Guide",
                                "فتح دليل الترحيب والإعداد السريع",
                            ),
                            false,
                            true,
                            Some(tr_logical(
                                lang,
                                "Re-open the beginner-friendly first-run guide anytime.",
                                "إعادة فتح دليل البداية السريعة في أي وقت.",
                            )),
                            None,
                            Some(224.0),
                        )
                        .clicked()
                        {
                            self.welcome_guide_reopen_requested = true;
                            self.welcome_guide_restart_confirm_armed = false;
                            self.welcome_guide_restart_feedback = None;
                        }
                    });
                    ui.add_space(6.0);

                    // Item 1: FPS Permission Status (with one-click Complete Setup / Games & FPS action)
                    let worker_ok = self.optimizer_ui.is_worker_verified();
                    let recovery_busy = self.optimizer_ui.is_recovery_busy();
                    let (fps_tone, fps_badge) = if readiness.fps_permission_active {
                        (SeverityTone::Ok, tr_logical(lang, "Active", "نشطة"))
                    } else if readiness.fps_restart_required {
                        (
                            SeverityTone::Warn,
                            tr_logical(lang, "Restart Required", "يتطلب إعادة التشغيل"),
                        )
                    } else {
                        (
                            SeverityTone::Info,
                            tr_logical(lang, "Needs Setup", "يحتاج إعداد"),
                        )
                    };
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::strong(
                            ui,
                            lang,
                            tr_logical(lang, "FPS Permission:", "صلاحية قياس الإطارات (FPS):"),
                            Palette::TEXT_PRIMARY,
                        );
                        rtl::pill(ui, lang, fps_tone, fps_badge);
                        if !readiness.fps_permission_active && !readiness.fps_restart_required {
                            if worker_ok && !safe_mode {
                                if rtl::button_styled_with_min_width(
                                    ui,
                                    lang,
                                    ButtonVariant::Secondary,
                                    tr_logical(lang, "Complete Setup (UAC)", "إكمال الإعداد (UAC)"),
                                    false,
                                    !recovery_busy,
                                    Some(tr_logical(
                                        lang,
                                        "Adds your Windows user to Performance Log Users (one-time UAC) so future game sessions record FPS silently.",
                                        "يضيف حسابك إلى مجموعة Performance Log Users (بموافقة UAC لمرة واحدة) لتسجيل فريمات الألعاب تلقائياً مستقبلاً.",
                                    )),
                                    None,
                                    Some(148.0),
                                )
                                .clicked()
                                {
                                    self.optimizer_ui.launch_setup_monitoring();
                                }
                            } else if rtl::button_styled_with_min_width(
                                ui,
                                lang,
                                ButtonVariant::Secondary,
                                tr_logical(lang, "Open Games & FPS", "فتح الألعاب والفريمات"),
                                false,
                                true,
                                None,
                                None,
                                Some(132.0),
                            )
                            .clicked()
                            {
                                self.active_area = AppArea::Detective;
                                self.active_tab = ScreenTab::GamePerformanceDetective;
                                self.game_detective.active_subpage =
                                    crate::ui::screens_game::GameSubPage::LiveFpsMonitor;
                            }
                        } else if readiness.fps_restart_required
                            && rtl::button_styled_with_min_width(
                                ui,
                                lang,
                                ButtonVariant::Secondary,
                                tr_logical(lang, "Open Games & FPS", "فتح الألعاب والفريمات"),
                                false,
                                true,
                                Some(tr_logical(
                                    lang,
                                    "Restart Windows once to activate silent FPS capture, or start temporary capture in Games & FPS now.",
                                    "أعد تشغيل ويندوز لمرة واحدة لتفعيل القياس الصامت، أو ابدأ قياساً مؤقتاً الآن من تبويب الألعاب والفريمات.",
                                )),
                                None,
                                Some(132.0),
                            )
                            .clicked()
                        {
                            self.active_area = AppArea::Detective;
                            self.active_tab = ScreenTab::GamePerformanceDetective;
                            self.game_detective.active_subpage =
                                crate::ui::screens_game::GameSubPage::LiveFpsMonitor;
                        }
                    });
                    ui.add_space(4.0);

                    // Item 2: Protected Recovery Status
                    let (rec_tone, rec_badge) = if readiness.recovery_ready {
                        (SeverityTone::Ok, tr_logical(lang, "Ready", "جاهز"))
                    } else {
                        (
                            SeverityTone::Warn,
                            tr_logical(lang, "Needs Setup", "يحتاج تهيئة"),
                        )
                    };
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::strong(
                            ui,
                            lang,
                            tr_logical(lang, "Protected Recovery:", "الاسترداد المحمي:"),
                            Palette::TEXT_PRIMARY,
                        );
                        rtl::pill(ui, lang, rec_tone, rec_badge);
                        if !readiness.recovery_ready
                            && rtl::button_styled_with_min_width(
                                ui,
                                lang,
                                ButtonVariant::Secondary,
                                tr_logical(lang, "Open Recovery", "فتح الاسترداد"),
                                false,
                                true,
                                None,
                                None,
                                Some(112.0),
                            )
                            .clicked()
                        {
                            self.active_area = AppArea::Optimizer;
                            self.optimizer_ui.sub_view = OptimizerSubView::Tweaks;
                            self.optimizer_ui.open_recovery_drawer();
                        }
                    });
                    ui.add_space(4.0);

                    // Item 3: Automatic Background Monitoring Status
                    let (mon_tone, mon_badge) = if readiness.auto_monitoring_enabled {
                        (SeverityTone::Ok, tr_logical(lang, "Enabled", "مفعّلة"))
                    } else if readiness.paused_by_safe_mode {
                        (
                            SeverityTone::Warn,
                            tr_logical(lang, "Paused (Safe Mode)", "متوقفة (الوضع الآمن)"),
                        )
                    } else {
                        (
                            SeverityTone::Neutral,
                            tr_logical(lang, "Paused", "متوقفة مؤقتاً"),
                        )
                    };
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::strong(
                            ui,
                            lang,
                            tr_logical(
                                lang,
                                "Automatic Background Monitoring:",
                                "المراقبة التلقائية في الخلفية:",
                            ),
                            Palette::TEXT_PRIMARY,
                        );
                        rtl::pill(ui, lang, mon_tone, mon_badge);
                        if !readiness.auto_monitoring_enabled
                            && !safe_mode
                            && rtl::button_styled_with_min_width(
                                ui,
                                lang,
                                ButtonVariant::Secondary,
                                tr_logical(lang, "Enable Now", "تفعيل الآن"),
                                false,
                                true,
                                None,
                                None,
                                Some(96.0),
                            )
                            .clicked()
                        {
                            self.settings.enable_automatic_session_recording();
                        }
                    });
                });
            });
    }

    /// Renders the built-in GitHub Releases Software Updates card inside `Settings`.
    /// Read-only, non-blocking, strictly paused in Safe Mode, never auto-downloads or auto-installs.
    fn render_settings_updates_card(&mut self, ui: &mut Ui, lang: Language, safe_mode: bool) {
        use crate::diagnostics::update_checker::{open_verified_release_url, UpdateStatus};
        let is_checking = self.update_checker.is_checking();
        let (badge_tone, badge_label) = match &self.update_checker.status {
            UpdateStatus::UpdateAvailable(rel) => (
                SeverityTone::Ok,
                if lang == Language::Arabic {
                    format!("تحديث متاح: {}", rel.tag_name)
                } else {
                    format!("Update Available: {}", rel.tag_name)
                },
            ),
            UpdateStatus::UpToDate { .. } => (
                SeverityTone::Ok,
                tr_logical(lang, "Up to Date", "محدّث").to_owned(),
            ),
            UpdateStatus::Checking => (
                SeverityTone::Info,
                tr_logical(lang, "Checking…", "جارٍ الفحص…").to_owned(),
            ),
            UpdateStatus::BlockedBySafeMode => (
                SeverityTone::Warn,
                tr_logical(lang, "Paused (Safe Mode)", "متوقف (الوضع الآمن)").to_owned(),
            ),
            UpdateStatus::OfflineOrError { .. } => (
                SeverityTone::Neutral,
                tr_logical(lang, "Offline / Unavailable", "غير متصل / غير متاح").to_owned(),
            ),
            UpdateStatus::Idle => (
                SeverityTone::Neutral,
                tr_logical(lang, "Not Checked", "لم يُفحص بعد").to_owned(),
            ),
        };
        let border_color = if self.update_checker.has_update() {
            Palette::ACCENT_EMERALD
        } else {
            Palette::BORDER_SUBTLE
        };

        card_frame()
            .stroke(egui::Stroke::new(1.1, border_color))
            .show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::subheading(
                            ui,
                            lang,
                            tr_logical(lang, "Software Updates", "تحديثات التطبيق"),
                            if self.update_checker.has_update() {
                                Palette::ACCENT_EMERALD
                            } else {
                                Palette::ACCENT_CYAN
                            },
                        );
                        rtl::pill(ui, lang, badge_tone, &badge_label);
                    });
                    ui.add_space(6.0);

                    let ver_display =
                        crate::diagnostics::update_checker::format_app_display_version();
                    let current_line = if let Some(rel) = self.update_checker.available_release() {
                        if lang == Language::Arabic {
                            format!(
                                "الإصدار الحالي: {}  •  الإصدار الجديد المتاح: {}",
                                crate::ui::i18n::isolate_ltr(&ver_display),
                                crate::ui::i18n::isolate_ltr(&rel.tag_name),
                            )
                        } else {
                            format!(
                                "Current Version: {ver_display}  •  Available: {}",
                                rel.tag_name
                            )
                        }
                    } else if lang == Language::Arabic {
                        format!(
                            "الإصدار الحالي: {}",
                            crate::ui::i18n::isolate_ltr(&ver_display)
                        )
                    } else {
                        format!("Current Version: {ver_display}")
                    };
                    rtl::strong(ui, lang, &current_line, Palette::TEXT_PRIMARY);
                    ui.add_space(3.0);
                    let official_repo =
                        crate::diagnostics::update_checker::DEFAULT_GITHUB_UPDATES_REPO;
                    let repo_line = if lang == Language::Arabic {
                        format!(
                            "المستودع المعتمد: {}",
                            crate::ui::i18n::isolate_ltr(&format!("github.com/{official_repo}"))
                        )
                    } else {
                        format!("Repository: github.com/{official_repo}")
                    };
                    rtl::small(ui, lang, &repo_line, Palette::TEXT_MUTED);
                    ui.add_space(4.0);

                    let status_summary = self.update_checker.status.summary_text(lang);
                    rtl::small(
                        ui,
                        lang,
                        &status_summary,
                        if self.update_checker.has_update() {
                            Palette::ACCENT_EMERALD
                        } else {
                            Palette::TEXT_SECONDARY
                        },
                    );
                    if let Some(rel) = self.update_checker.available_release() {
                        if let Some(ref notes) = rel.notes_summary {
                            ui.add_space(4.0);
                            if crate::ui::i18n::contains_arabic(notes) {
                                rtl::small(ui, lang, notes, Palette::TEXT_MUTED);
                            } else {
                                ui.with_layout(Layout::top_down(Align::LEFT), |ui| {
                                    ui.set_min_width(ui.available_width());
                                    rtl::small(ui, Language::English, notes, Palette::TEXT_MUTED);
                                });
                            }
                        }
                    }
                    ui.add_space(8.0);

                    let release_url_to_open = match &self.update_checker.status {
                        UpdateStatus::UpdateAvailable(rel) => Some((rel.html_url.clone(), true)),
                        UpdateStatus::UpToDate { release_url, .. } => {
                            Some((release_url.clone(), false))
                        }
                        _ => None,
                    };
                    let can_install_in_app = self
                        .update_checker
                        .available_release()
                        .is_some_and(|r| r.can_self_update());
                    let is_updating = self.update_checker.is_updating();
                    let recovery_busy = self.optimizer_ui.is_recovery_busy();
                    let active_game_now = self
                        .game_detective
                        .active_session
                        .as_ref()
                        .is_some_and(|s| s.is_active)
                        || self.game_detective.smart_auto.detected_game.is_some()
                        || self.game_detective.live_capture_handle.is_some()
                        || self.optimizer_ui.benchmark.auto_idle_paused_for_gaming;

                    rtl::row_wrapped(ui, lang, |ui| {
                        if self.update_checker.has_update() {
                            let upd_lbl = if is_updating {
                                tr_logical(lang, "Updating…", "جارٍ التحديث…")
                            } else {
                                tr_logical(lang, "Update", "تحديث")
                            };
                            let upd_enabled = !safe_mode
                                && !is_updating
                                && !active_game_now
                                && !recovery_busy
                                && can_install_in_app;
                            let upd_disabled_reason = if safe_mode {
                                tr_logical(
                                    lang,
                                    "In-app updates are blocked while Safe Mode is active.",
                                    "التحديث داخل التطبيق محظور أثناء تفعيل الوضع الآمن.",
                                )
                            } else if active_game_now {
                                tr_logical(
                                    lang,
                                    "Close active games before installing an update (Gaming Safety Gate active).",
                                    "أغلق الألعاب النشطة أولاً قبل تثبيت التحديث (بوابة أمان اللعب مفعّلة).",
                                )
                            } else if recovery_busy {
                                tr_logical(
                                    lang,
                                    "Wait for the active Recovery or Optimizer operation to finish before updating.",
                                    "انتظر انتهاء عملية الاسترداد أو التحسين النشطة قبل بدء التحديث.",
                                )
                            } else if !can_install_in_app {
                                tr_logical(
                                    lang,
                                    "This release has no verified Setup.exe + SHA-256 asset attached yet — open the GitHub release page instead.",
                                    "لا يتضمن هذا الإصدار ملف Setup.exe وبصمة SHA-256 موثّقة بعد — افتح صفحة GitHub بدلاً من ذلك.",
                                )
                            } else {
                                tr_logical(lang, "Update is already in progress.", "عملية التحديث قيد التنفيذ.")
                            };
                            if rtl::button_styled_with_min_width(
                                ui,
                                lang,
                                ButtonVariant::Primary,
                                upd_lbl,
                                false,
                                upd_enabled,
                                Some(tr_logical(
                                    lang,
                                    "Downloads the verified Setup.exe from GitHub, verifies SHA-256 before running, closes this window, installs the update, and relaunches PC Detective automatically.",
                                    "ينزّل ملف التثبيت الموثّق من GitHub ويتحقق من بصمة SHA-256 قبل التشغيل، ثم يغلق النافذة لتثبيت التحديث وإعادة تشغيل PC Detective تلقائياً.",
                                )),
                                Some(upd_disabled_reason),
                                Some(112.0),
                            )
                            .clicked()
                            {
                                self.update_checker.start_self_update_with_options(
                                    official_repo,
                                    safe_mode,
                                    self.headless_test_mode,
                                    active_game_now,
                                    recovery_busy,
                                    lang,
                                );
                            }
                        }

                        let check_lbl = if is_checking {
                            tr_logical(lang, "Checking…", "جارٍ الفحص…")
                        } else {
                            tr_logical(lang, "Check for Updates", "فحص التحديثات")
                        };
                        if rtl::button_styled_with_min_width(
                            ui,
                            lang,
                            if self.update_checker.has_update() {
                                ButtonVariant::Secondary
                            } else {
                                ButtonVariant::Primary
                            },
                            check_lbl,
                            false,
                            !safe_mode && !is_checking && !is_updating,
                            Some(tr_logical(
                                lang,
                                "Read-only check against GitHub Releases (never downloads automatically).",
                                "فحص للقراءة فقط عبر GitHub Releases (لا ينزّل أي ملفات تلقائياً).",
                            )),
                            Some(tr_logical(
                                lang,
                                "Disabled while Safe Mode is active or an update check is in progress.",
                                "معطّل أثناء تفعيل الوضع الآمن أو أثناء جريان الفحص.",
                            )),
                            Some(142.0),
                        )
                        .clicked()
                        {
                            self.update_checker.trigger_check(
                                &self.settings.github_updates_repo,
                                safe_mode,
                                self.headless_test_mode,
                            );
                        }

                        if let Some((url_str, is_newer)) = release_url_to_open {
                            let btn_lbl = if is_newer {
                                tr_logical(
                                    lang,
                                    "Open GitHub Release Page",
                                    "فتح صفحة الإصدار على GitHub",
                                )
                            } else {
                                tr_logical(lang, "View GitHub Releases", "عرض إصدارات GitHub")
                            };
                            if rtl::button_styled_with_min_width(
                                ui,
                                lang,
                                ButtonVariant::Secondary,
                                btn_lbl,
                                false,
                                !safe_mode,
                                Some(tr_logical(
                                    lang,
                                    "Opens the verified https://github.com release page in your default browser.",
                                    "يفتح صفحة الإصدار الموثّقة على https://github.com في متصفحك الافتراضي.",
                                )),
                                Some(tr_logical(
                                    lang,
                                    "Blocked while Safe Mode is active.",
                                    "محظور أثناء تفعيل الوضع الآمن.",
                                )),
                                Some(186.0),
                            )
                            .clicked()
                            {
                                match open_verified_release_url(
                                    &url_str,
                                    safe_mode,
                                    self.headless_test_mode,
                                    lang,
                                ) {
                                    Ok(()) => {
                                        self.update_checker.open_link_feedback = Some((
                                            tr_logical(
                                                lang,
                                                "Opened GitHub Release page in your browser.",
                                                "تم فتح صفحة الإصدار على GitHub في المتصفح.",
                                            )
                                            .to_owned(),
                                            true,
                                        ));
                                    }
                                    Err(err) => {
                                        self.update_checker.open_link_feedback =
                                            Some((err, false));
                                    }
                                }
                            }
                        }
                    });

                    if let Some(su_msg) = self.update_checker.self_update.message(lang) {
                        ui.add_space(6.0);
                        let su_color = match self.update_checker.self_update {
                            crate::diagnostics::update_checker::SelfUpdateStatus::Failed {
                                ..
                            } => Palette::ACCENT_ROSE,
                            crate::diagnostics::update_checker::SelfUpdateStatus::Launching {
                                ..
                            } => Palette::ACCENT_EMERALD,
                            _ => Palette::ACCENT_CYAN,
                        };
                        rtl::small(ui, lang, &su_msg, su_color);
                    }

                    ui.add_space(6.0);
                    rtl::checkbox_enabled(
                        ui,
                        lang,
                        !safe_mode,
                        &mut self.settings.auto_check_updates,
                        tr_logical(
                            lang,
                            "Auto-Check Updates on Startup (read-only GitHub Releases check; paused in Safe Mode)",
                            "فحص التحديثات تلقائياً عند بدء التشغيل (قراءة فقط من GitHub؛ يتوقف في الوضع الآمن)",
                        ),
                    );

                    if let Some((ref msg, ok)) = self.update_checker.open_link_feedback {
                        ui.add_space(4.0);
                        rtl::small(
                            ui,
                            lang,
                            msg,
                            if ok {
                                Palette::ACCENT_EMERALD
                            } else {
                                Palette::ACCENT_AMBER
                            },
                        );
                    }
                });
            });
    }

    fn render_settings_auto_fps_card(&mut self, ui: &mut Ui, lang: Language, safe_mode: bool) {
        use crate::windows::EtwMonitoringPermissionState;
        let (tone, badge, desc) = match self.etw_permission_state {
            EtwMonitoringPermissionState::Ready => (
                SeverityTone::Ok,
                self.etw_permission_state.label_logical(lang),
                tr_logical(
                    lang,
                    "Live FPS monitoring permission is active. Games are recorded automatically under your standard Windows account with zero UAC.",
                    "صلاحية مراقبة معدل الإطارات نشطة. يتم تسجيل أداء الألعاب تلقائياً تحت حسابك العادي في ويندوز بدون أي نافذة UAC.",
                ),
            ),
            EtwMonitoringPermissionState::PendingSignOut => (
                SeverityTone::Warn,
                self.etw_permission_state.label_logical(lang),
                tr_logical(
                    lang,
                    "Your account is configured in Performance Log Users. No restart is required right now: use \"Start Live FPS Now (No Restart)\" in Games & FPS for this session, and after your next normal sign-in it switches automatically to silent zero-UAC mode.",
                    "حسابك مضاف بالفعل إلى مجموعة Performance Log Users. لا تحتاج لإعادة التشغيل الآن: استخدم «بدء قياس الفريمات الآن (بدون إعادة تشغيل)» في شاشة الألعاب لهذه الجلسة، وبعد تسجيل الدخول القادم ينتقل تلقائياً للوضع الصامت بدون UAC.",
                ),
            ),
            EtwMonitoringPermissionState::NotConfigured => (
                SeverityTone::Info,
                self.etw_permission_state.label_logical(lang),
                tr_logical(
                    lang,
                    "Complete one-time setup so live PresentMon FPS monitoring works automatically with zero UAC after your next sign-in, or start instant recording right now in Games & FPS.",
                    "أكمل الإعداد لمرة واحدة لتعمل مراقبة PresentMon تلقائياً بدون UAC بعد تسجيل الدخول القادم، أو ابدأ القياس الفوري الآن من شاشة أداء الألعاب.",
                ),
            ),
        };
        let busy = self.optimizer_ui.is_recovery_busy();
        let worker_ok = self.optimizer_ui.is_worker_verified();
        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::subheading(
                        ui,
                        lang,
                        tr_logical(
                            lang,
                            "Automatic Game FPS Recording",
                            "التسجيل التلقائي لأداء الألعاب (FPS)",
                        ),
                        Palette::ACCENT_PURPLE_SOFT,
                    );
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Ok,
                        tr_logical(lang, "Recommended", "موصى به"),
                    );
                    rtl::pill(ui, lang, tone, badge);
                });
                ui.add_space(4.0);
                rtl::small(ui, lang, desc, Palette::TEXT_SECONDARY);
                ui.add_space(6.0);
                if rtl::checkbox_enabled(
                    ui,
                    lang,
                    !safe_mode,
                    &mut self.settings.smart_auto_capture_enabled,
                    tr_logical(
                        lang,
                        "Smart Auto Capture — automatically detect supported games and record FPS & stutters",
                        "الالتقاط الذكي التلقائي — اكتشاف الألعاب تلقائياً وتسجيل الإطارات والتقطيع",
                    ),
                )
                .changed()
                {
                    self.settings.sync_smart_auto_live_capture();
                }
                rtl::checkbox_enabled(
                    ui,
                    lang,
                    !safe_mode && self.settings.smart_auto_capture_enabled,
                    &mut self.settings.smart_auto_save_lightweight_normal,
                    tr_logical(
                        lang,
                        "Save lightweight summaries for normal sessions (full diagnostics on anomalies or crashes)",
                        "حفظ ملخصات خفيفة للجلسات السليمة (وتشخيص كامل تلقائياً عند رصد خلل أو انهيار)",
                    ),
                );
                if self.etw_permission_state != EtwMonitoringPermissionState::Ready {
                    ui.add_space(6.0);
                    rtl::row_wrapped(ui, lang, |ui| {
                        let setup_disabled_reason = if safe_mode {
                            tr_logical(
                                lang,
                                "Disabled while Safe Mode is active.",
                                "معطّل أثناء تفعيل الوضع الآمن.",
                            )
                        } else if busy {
                            tr_logical(
                                lang,
                                "Another setup or recovery operation is currently running.",
                                "توجد عملية إعداد أو استرداد أخرى قيد التنفيذ حالياً.",
                            )
                        } else {
                            tr_logical(
                                lang,
                                "Install PC Detective into Program Files to enable verified one-time UAC setup (or use Instant FPS in Games & FPS).",
                                "ثبّت PC Detective في Program Files لتفعيل الإعداد الموثّق لمرة واحدة (أو استخدم القياس الفوري في شاشة أداء الألعاب).",
                            )
                        };
                        if self.etw_permission_state
                            == EtwMonitoringPermissionState::NotConfigured
                            && rtl::button_styled_with_min_width(
                                ui,
                                lang,
                                ButtonVariant::Primary,
                                tr_logical(lang, "Complete Setup", "إكمال الإعداد"),
                                false,
                                !safe_mode && !busy && worker_ok,
                                Some(tr_logical(
                                    lang,
                                    "Adds your account to Windows Performance Log Users once via UAC so future FPS recording needs zero prompts.",
                                    "يضيف حسابك لمرة واحدة إلى مجموعة Performance Log Users عبر UAC لتعمل مراقبة الفريمات مستقبلاً بدون أي نافذة.",
                                )),
                                Some(setup_disabled_reason),
                                Some(140.0),
                            )
                            .clicked()
                        {
                            self.optimizer_ui.launch_setup_monitoring();
                        }
                        if self.etw_permission_state
                            == EtwMonitoringPermissionState::NotConfigured
                            && (!worker_ok || safe_mode)
                        {
                            rtl::small(ui, lang, setup_disabled_reason, Palette::TEXT_MUTED);
                        }
                        if self.etw_permission_state
                            == EtwMonitoringPermissionState::PendingSignOut
                            && rtl::button_styled_with_min_width(
                                ui,
                                lang,
                                ButtonVariant::Primary,
                                tr_logical(
                                    lang,
                                    "Open Games & FPS",
                                    "فتح أداء الألعاب وFPS",
                                ),
                                false,
                                true,
                                None,
                                None,
                                Some(148.0),
                            )
                            .clicked()
                        {
                            self.active_area = AppArea::Detective;
                            self.active_tab = ScreenTab::GamePerformanceDetective;
                            self.game_detective.active_subpage =
                                crate::ui::screens_game::GameSubPage::LiveFpsMonitor;
                        }
                        if rtl::button_styled_with_min_width(
                            ui,
                            lang,
                            ButtonVariant::Secondary,
                            tr_logical(lang, "Re-check Status", "إعادة الفحص"),
                            false,
                            !busy,
                            None,
                            None,
                            Some(120.0),
                        )
                        .clicked()
                        {
                            self.etw_permission_state =
                                crate::windows::inspect_etw_monitoring_permission();
                        }
                    });
                }
            });
        });
    }

    fn render_settings_display_and_profiles_card(&mut self, ui: &mut Ui, lang: Language) {
        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Interface Complexity Mode (Simple vs Advanced View)",
                        "وضع بساطة الواجهة (العرض البسيط مقابل العرض المتقدم)",
                    ),
                    Palette::ACCENT_CYAN,
                );
                rtl::small(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Both views analyze the exact same underlying diagnostics, PresentMon capture, and safety rules. Simple View highlights key outcomes first; Advanced View expands dense forensic tables and hardware charts.",
                        "يعتمد كلا الوضعين على نفس المحرك التشخيصي الدقيق ونفس قواعد الأمان. يُبرز العرض البسيط الخلاصة الواضحة أولاً، بينما يفتح العرض المتقدم الجداول والرسوم التفصيلية.",
                    ),
                    Palette::TEXT_MUTED,
                );
                ui.add_space(4.0);
                rtl::row_wrapped(ui, lang, |ui| {
                    for (mode, lbl) in [
                        (
                            UiViewMode::Simple,
                            tr_logical(
                                lang,
                                "Simple View (Recommended)",
                                "العرض البسيط (موصى به)",
                            ),
                        ),
                        (UiViewMode::Advanced, UiViewMode::Advanced.label(lang)),
                    ] {
                        if rtl::selectable(ui, lang, self.settings.view_mode == mode, lbl).clicked()
                        {
                            self.settings.view_mode = mode;
                        }
                    }
                });
            });
        });
        section_spacer(ui);

        let intervals = self.settings.active_intervals();
        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    TextKey::SettingsProfilesHeading.logical(lang),
                    Palette::ACCENT_CYAN,
                );
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::strong(
                        ui,
                        lang,
                        TextKey::SettingsSelectProfile.logical(lang),
                        Palette::TEXT_SECONDARY,
                    );
                    for (mode, label) in [
                        (PerformanceMode::Eco, TextKey::ModeEcoFull.logical(lang)),
                        (
                            PerformanceMode::Balanced,
                            TextKey::ModeBalancedFull.logical(lang),
                        ),
                        (
                            PerformanceMode::DeepDiagnostic,
                            TextKey::ModeDeepFull.logical(lang),
                        ),
                    ] {
                        let selected = self.settings.mode == mode;
                        if rtl::selectable(ui, lang, selected, label).clicked() {
                            self.settings.mode = mode;
                        }
                    }
                });

                ui.add_space(6.0);
                let cols = responsive_cols(ui, 210.0, 4);
                ui.columns(cols, |cols_ui| {
                    let items = [
                        format!(
                            "{}: {:?}",
                            tr_logical(lang, "CPU/RAM/GPU", "المعالج والذاكرة والرسوميات"),
                            intervals.cpu_ram_gpu
                        ),
                        format!(
                            "{}: {:?}",
                            tr_logical(lang, "Temperatures", "درجات الحرارة"),
                            intervals.temperatures
                        ),
                        format!(
                            "{}: {:?}",
                            tr_logical(lang, "Processes/Disks", "العمليات والأقراص"),
                            intervals.disk_and_processes
                        ),
                        format!(
                            "{}: {:?}",
                            tr_logical(lang, "DB Batch Flush", "تخزين قاعدة البيانات"),
                            intervals.db_flush_batch
                        ),
                    ];
                    for (idx, text) in items.iter().enumerate() {
                        let c = &mut cols_ui[idx % cols];
                        subcard_frame(false).show(c, |ui| {
                            rtl::card_scope(ui, lang, |ui| {
                                rtl::small(ui, lang, text, Palette::TEXT_SECONDARY);
                            });
                        });
                    }
                });
            });
        });

        section_spacer(ui);
        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    TextKey::SettingsScaleHeading.logical(lang),
                    Palette::ACCENT_CYAN,
                );
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::strong(
                        ui,
                        lang,
                        TextKey::SettingsScaleLabel.logical(lang),
                        Palette::TEXT_SECONDARY,
                    );
                    for (scale, label) in [
                        (0.85f32, TextKey::SettingsScaleCompact.logical(lang)),
                        (1.00f32, TextKey::SettingsScaleDefault.logical(lang)),
                        (1.15f32, TextKey::SettingsScaleLarge.logical(lang)),
                        (1.25f32, TextKey::SettingsScaleXLarge.logical(lang)),
                    ] {
                        let selected = (self.settings.ui_scale - scale).abs() < 0.01;
                        if rtl::selectable(ui, lang, selected, label).clicked() {
                            self.settings.ui_scale = scale;
                        }
                    }
                });
            });
        });
    }

    fn render_settings_advanced_safety_card(
        &mut self,
        ui: &mut Ui,
        lang: Language,
        safe_mode: bool,
    ) {
        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    TextKey::SettingsV5SafetyHeading.logical(lang),
                    Palette::ACCENT_EMERALD,
                );
                if self.settings.runtime_safe_mode_override {
                    rtl::label_colored(
                        ui,
                        lang,
                        TextKey::SettingsSafeModeLockNotice.logical(lang),
                        Palette::ACCENT_EMERALD,
                    );
                } else {
                    rtl::checkbox(
                        ui,
                        lang,
                        &mut self.settings.safe_mode,
                        TextKey::SettingsSafeModeToggle.logical(lang),
                    );
                }
                rtl::checkbox_enabled(
                    ui,
                    lang,
                    !safe_mode,
                    &mut self.settings.presentmon_import_enabled,
                    TextKey::SettingsPresentMonConsent.logical(lang),
                );
                rtl::checkbox_enabled(
                    ui,
                    lang,
                    !safe_mode,
                    &mut self.settings.presentmon_live_capture_enabled,
                    TextKey::SettingsPresentMonLiveConsent.logical(lang),
                );
                rtl::small(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Smart Auto Capture uses process-scoped ETW PresentMon (--process_id) only for recognized games with zero hooks, zero anti-cheat interference, and no continuous desktop capture.",
                        "تعتمد المراقبة الذكية على PresentMon المحدد برقم عملية اللعبة فقط (--process_id) دون أي حقن أو تدخل مع أنظمة مكافحة الغش ودون التقاط مستمر لسطح المكتب.",
                    ),
                    Palette::TEXT_MUTED,
                );
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::label(
                        ui,
                        lang,
                        TextKey::SettingsPresentMonExePathLabel.logical(lang),
                    );
                    ui.add_enabled(
                        !safe_mode,
                        egui::TextEdit::singleline(&mut self.settings.presentmon_exe_path)
                            .desired_width(340.0)
                            .hint_text(r"C:\Program Files\...\PresentMon_x64.exe"),
                    );
                });
                ui.add_space(4.0);
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::strong(
                        ui,
                        lang,
                        TextKey::GameSpikeThresholdsHeading.logical(lang),
                        Palette::TEXT_SECONDARY,
                    );
                    rtl::small(
                        ui,
                        lang,
                        TextKey::GameSpikeThresholdMinMs.logical(lang),
                        Palette::TEXT_MUTED,
                    );
                    ui.add(
                        egui::DragValue::new(&mut self.settings.frame_spike_threshold_ms)
                            .speed(0.5)
                            .range(8.0..=500.0)
                            .suffix(" ms"),
                    );
                    rtl::small(
                        ui,
                        lang,
                        TextKey::GameSpikeThresholdMult.logical(lang),
                        Palette::TEXT_MUTED,
                    );
                    ui.add(
                        egui::DragValue::new(&mut self.settings.frame_spike_multiplier)
                            .speed(0.05)
                            .range(1.2..=10.0)
                            .suffix("x"),
                    );
                    rtl::small(
                        ui,
                        lang,
                        TextKey::GameSpikeThresholdDeltaMs.logical(lang),
                        Palette::TEXT_MUTED,
                    );
                    ui.add(
                        egui::DragValue::new(&mut self.settings.frame_stutter_delta_ms)
                            .speed(0.5)
                            .range(2.0..=250.0)
                            .suffix(" ms"),
                    );
                });
                let display_dir = if self.headless_test_mode
                    && std::env::var_os("PCDX_DATA_DIR")
                        .filter(|v| !v.is_empty())
                        .is_none()
                {
                    self.store
                        .path()
                        .parent()
                        .map(|p| p.to_path_buf())
                        .unwrap_or_else(crate::settings::app_data_directory)
                } else {
                    crate::settings::app_data_directory()
                };
                let dir_note = if lang == Language::Arabic {
                    format!(
                        "{}: {} ({}: {} ساعة، الحد 1–720 ساعة)",
                        tr_logical(lang, "Dedicated Storage Directory", "مجلد التخزين المخصص"),
                        display_dir.display(),
                        tr_logical(lang, "bounded retention", "فترة الاحتفاظ المحدودة"),
                        self.settings.effective_retention_hours()
                    )
                } else {
                    format!(
                        "{}: {} ({}: {}h, capped 1–720h)",
                        tr_logical(lang, "Dedicated Storage Directory", "مجلد التخزين المخصص"),
                        display_dir.display(),
                        tr_logical(lang, "bounded retention", "فترة الاحتفاظ المحدودة"),
                        self.settings.effective_retention_hours()
                    )
                };
                rtl::small(ui, lang, &dir_note, Palette::TEXT_MUTED);
            });
        });
    }

    fn render_settings_network_ping_card(&mut self, ui: &mut Ui, lang: Language, safe_mode: bool) {
        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Network Monitor & Optional Ping Test",
                        "مراقبة الشبكة واختبار Ping الاختياري",
                    ),
                    Palette::ACCENT_CYAN,
                );
                rtl::small(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Live download/upload monitoring reads native Windows GetIfTable2 counters locally (read-only, zero outbound traffic, no admin needed, excludes VPN/virtual interfaces from double-counting).",
                        "تقرأ مراقبة التنزيل والرفع عدادات نظام Windows الأصلية (GetIfTable2) محلياً للقراءة فقط، بدون أي اتصال خارجي أو صلاحيات مسؤول، مع استبعاد محولات VPN والافتراضية لتجنب الحساب المزدوج.",
                    ),
                    Palette::TEXT_SECONDARY,
                );
                ui.add_space(4.0);
                rtl::checkbox_enabled(
                    ui,
                    lang,
                    !safe_mode,
                    &mut self.settings.network_ping_test_enabled,
                    tr_logical(
                        lang,
                        "Allow manual ICMP Ping & Packet-Loss test (opt-in only; never runs automatically)",
                        "السماح باختبار Ping وفقدان الحزم يدوياً (اختياري فقط؛ لا يعمل تلقائياً أبداً)",
                    ),
                );
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::label(
                        ui,
                        lang,
                        tr_logical(lang, "Ping Target IPv4:", "عنوان هدف Ping (IPv4):"),
                    );
                    ui.add_enabled(
                        !safe_mode && self.settings.network_ping_test_enabled,
                        egui::TextEdit::singleline(&mut self.settings.network_ping_target)
                            .desired_width(140.0)
                            .hint_text("1.1.1.1"),
                    );
                    for (ip, label) in [
                        ("1.1.1.1", "1.1.1.1 (Cloudflare)"),
                        ("8.8.8.8", "8.8.8.8 (Google)"),
                        ("9.9.9.9", "9.9.9.9 (Quad9)"),
                    ] {
                        let sel = self.settings.network_ping_target.trim() == ip;
                        if ui
                            .add_enabled(
                                !safe_mode && self.settings.network_ping_test_enabled,
                                egui::SelectableLabel::new(sel, label),
                            )
                            .clicked()
                        {
                            self.settings.network_ping_target = ip.to_owned();
                            self.ping_error = None;
                        }
                    }
                    let ping_btn_lbl = if self.ping_result_rx.is_some() {
                        tr_logical(lang, "Pinging (4 probes)…", "جارٍ الاختبار (4 حزم)…")
                    } else {
                        tr_logical(lang, "Run 4-Probe Ping Now", "تشغيل اختبار Ping (4 حزم)")
                    };
                    if ui
                        .add_enabled(
                            self.settings.allows_network_ping_test()
                                && self.ping_result_rx.is_none(),
                            egui::Button::new(rtl::visual_str(lang, ping_btn_lbl)),
                        )
                        .clicked()
                    {
                        self.trigger_opt_in_ping_test();
                    }
                });
                if let Some(ref err) = self.ping_error {
                    ui.add_space(3.0);
                    rtl::small(ui, lang, err, Palette::ACCENT_AMBER);
                } else if let Some(res) = self.ping_history.back() {
                    ui.add_space(3.0);
                    let summary = if let Some(avg) = res.avg_rtt_ms {
                        if lang == Language::Arabic {
                            format!(
                                "آخر نتيجة ({}): المتوسط {:.1} ms • حزم مستلمة {}/{} • فقدان {:.0}%",
                                res.target_ip,
                                avg,
                                res.probes_received,
                                res.probes_sent,
                                res.packet_loss_pct
                            )
                        } else {
                            format!(
                                "Latest result ({}): Avg {:.1} ms • {}/{} replies • {:.0}% loss",
                                res.target_ip,
                                avg,
                                res.probes_received,
                                res.probes_sent,
                                res.packet_loss_pct
                            )
                        }
                    } else if lang == Language::Arabic {
                        format!(
                            "آخر نتيجة ({}): لا يوجد رد ({}/{} حزم، فقدان {:.0}%)",
                            res.target_ip, res.probes_received, res.probes_sent, res.packet_loss_pct
                        )
                    } else {
                        format!(
                            "Latest result ({}): No reply ({}/{} received, {:.0}% loss)",
                            res.target_ip, res.probes_received, res.probes_sent, res.packet_loss_pct
                        )
                    };
                    rtl::small(
                        ui,
                        lang,
                        &summary,
                        if res.packet_loss_pct > 0.0 || res.avg_rtt_ms.is_none() {
                            Palette::ACCENT_AMBER
                        } else {
                            Palette::ACCENT_EMERALD
                        },
                    );
                }
                rtl::small(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Note: Generic ICMP ping to a public IP measures general internet reachability only — it does NOT represent game-server latency, and network traffic is never blamed for game stutters without evidence.",
                        "ملاحظة: يقيس اختبار Ping العام الاستجابة العامة للإنترنت فقط ولا يمثل زمن استجابة خادم اللعبة، ولا يتم ربط تقطيع الألعاب بالشبكة دون دليل مؤكد.",
                    ),
                    Palette::TEXT_MUTED,
                );
            });
        });
    }

    fn render_settings_game_history_card(&mut self, ui: &mut Ui, lang: Language) {
        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Game Session History & Storage",
                        "سجل جلسات الألعاب والتخزين",
                    ),
                    Palette::ACCENT_CYAN,
                );
                rtl::small(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Saves game FPS summaries, stutter episodes, hardware evidence, and crash context locally in an isolated folder with bounded retention.",
                        "يحفظ ملخصات FPS ولحظات التقطيع وأدلة العتاد والأعطال محلياً في مجلد معزول مع احتفاظ تلقائي محدود الحجم.",
                    ),
                    Palette::TEXT_SECONDARY,
                );
                ui.add_space(4.0);

                rtl::checkbox(
                    ui,
                    lang,
                    &mut self.settings.game_session_auto_cleanup,
                    tr_logical(
                        lang,
                        "Automatically remove oldest unpinned expired sessions when limits are reached",
                        "حذف أقدم الجلسات غير المثبتة تلقائياً عند انتهاء المدة أو اكتمال السعة",
                    ),
                );

                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::label(
                        ui,
                        lang,
                        tr_logical(
                            lang,
                            "Max Session Retention Age (default 72 hours / 3 days):",
                            "مدة الاحتفاظ بالجلسات (الافتراضي 72 ساعة / 3 أيام):",
                        ),
                    );
                    ui.add(
                        egui::DragValue::new(&mut self.settings.game_session_retention_hours)
                            .speed(1)
                            .range(1..=720)
                            .suffix(" h"),
                    );
                });
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::label(
                        ui,
                        lang,
                        tr_logical(
                            lang,
                            "Max Session Storage Limit (default 500 MiB):",
                            "الحد الأقصى لتخزين الجلسات (الافتراضي 500 MiB):",
                        ),
                    );
                    ui.add(
                        egui::DragValue::new(&mut self.settings.game_session_max_storage_mib)
                            .speed(10)
                            .range(1..=4096)
                            .suffix(" MiB"),
                    );
                    rtl::label(
                        ui,
                        lang,
                        tr_logical(
                            lang,
                            "Max Saved Session Count (default 20):",
                            "الحد الأقصى لعدد الجلسات (الافتراضي 20):",
                        ),
                    );
                    ui.add(
                        egui::DragValue::new(&mut self.settings.game_session_max_count)
                            .speed(1)
                            .range(1..=500),
                    );
                });

                let cur_policy = RetentionPolicy::from_settings(&self.settings);
                let stats = self.session_store.storage_stats(cur_policy);
                let used_mib = (stats.total_bytes as f64) / (1024.0 * 1024.0);
                let cap_mib = (stats.max_storage_bytes as f64) / (1024.0 * 1024.0);
                ui.add_space(4.0);
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::pill(
                        ui,
                        lang,
                        if stats.recording_halted_due_to_storage {
                            SeverityTone::Warn
                        } else {
                            SeverityTone::Info
                        },
                        &format!(
                            "{}: {:.2} / {:.0} MiB",
                            tr_logical(lang, "Used", "المستخدم"),
                            used_mib,
                            cap_mib
                        ),
                    );
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Neutral,
                        &format!(
                            "{}: {} / {}",
                            tr_logical(lang, "Saved", "المحفوظة"),
                            stats.total_sessions,
                            stats.max_sessions
                        ),
                    );
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Info,
                        &format!(
                            "{}: {} | {}: {}",
                            tr_logical(lang, "Pinned", "مثبتة"),
                            stats.pinned_sessions,
                            tr_logical(lang, "Unpinned", "غير مثبتة"),
                            stats.unpinned_sessions
                        ),
                    );
                    if stats.corrupted_file_count > 0 {
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::Warn,
                            &format!(
                                "{}: {}",
                                tr_logical(lang, "Corrupted files", "ملفات تالفة"),
                                stats.corrupted_file_count
                            ),
                        );
                    }
                });

                if self.settings.view_mode.is_advanced() {
                    let sess_dir_note = format!(
                        "{}: {}",
                        tr_logical(lang, "Game Session Directory", "مجلد سجل جلسات الألعاب"),
                        stats.storage_dir.display()
                    );
                    rtl::small(ui, lang, &sess_dir_note, Palette::TEXT_MUTED);
                }

                ui.add_space(4.0);
                let now_ms = chrono::Utc::now().timestamp_millis();
                let active_id = self
                    .game_detective
                    .active_session
                    .as_ref()
                    .filter(|s| s.is_active)
                    .and(self.game_detective.active_persist_session_id.as_deref())
                    .map(str::to_owned);

                rtl::row_wrapped(ui, lang, |ui| {
                    if rtl::btn_secondary(
                        ui,
                        lang,
                        tr_logical(
                            lang,
                            "Clean Expired Sessions",
                            "تنظيف الجلسات المنتهية",
                        ),
                        Some(tr_logical(
                            lang,
                            "Remove expired unpinned sessions and trim excess unpinned sessions under your configured limits",
                            "حذف الجلسات غير المثبتة المنتهية الصلاحية وتقليص الزيادة عن الحد الأقصى",
                        )),
                    )
                    .clicked()
                    {
                        self.settings_confirm_delete_all_unpinned = false;
                        self.flush_async_checkpoints(cur_policy, now_ms);
                        let outcome = self.session_store.enforce_retention(
                            cur_policy,
                            now_ms,
                            CleanupTrigger::ManualExpired,
                            active_id.as_deref(),
                        );
                        self.prune_deleted_session_ui_references();
                        let summary_msg = outcome.localized_summary(lang);
                        let ok = !outcome.blocked_by_pinned_or_policy;
                        self.settings_cleanup_feedback = Some((summary_msg, ok));
                    }

                    if self.settings_confirm_delete_all_unpinned {
                        if rtl::btn_destructive(
                            ui,
                            lang,
                            tr_logical(
                                lang,
                                "Confirm Delete All Unpinned",
                                "تأكيد حذف كل غير المثبتة",
                            ),
                            None,
                        )
                        .clicked()
                        {
                            self.settings_confirm_delete_all_unpinned = false;
                            self.flush_async_checkpoints(cur_policy, now_ms);
                            let outcome = self.session_store.delete_all_unpinned(
                                now_ms,
                                active_id.as_deref(),
                            );
                            self.prune_deleted_session_ui_references();
                            self.settings_cleanup_feedback =
                                Some((outcome.localized_summary(lang), true));
                        }
                        if rtl::btn_secondary(
                            ui,
                            lang,
                            tr_logical(lang, "Cancel", "إلغاء"),
                            None,
                        )
                        .clicked()
                        {
                            self.settings_confirm_delete_all_unpinned = false;
                        }
                    } else if rtl::button_styled(
                        ui,
                        lang,
                        ButtonVariant::Destructive,
                        tr_logical(
                            lang,
                            "Delete All Unpinned Sessions",
                            "حذف جميع الجلسات غير المثبتة",
                        ),
                        false,
                        stats.unpinned_sessions > 0,
                        Some(tr_logical(
                            lang,
                            "Delete all unpinned saved game sessions (pinned sessions are preserved)",
                            "حذف جميع الجلسات غير المثبتة مع الإبقاء على الجلسات المثبتة",
                        )),
                        None,
                    )
                    .clicked()
                    {
                        self.settings_confirm_delete_all_unpinned = true;
                    }
                });

                if let Some((ref msg, ok)) = self.settings_cleanup_feedback {
                    ui.add_space(4.0);
                    rtl::small(
                        ui,
                        lang,
                        msg,
                        if ok {
                            Palette::ACCENT_EMERALD
                        } else {
                            Palette::ACCENT_AMBER
                        },
                    );
                }
            });
        });
    }

    fn prune_deleted_session_ui_references(&mut self) {
        let remaining_ids: std::collections::HashSet<String> = self
            .session_store
            .list_summaries()
            .iter()
            .map(|s| s.session_id.clone())
            .collect();
        if let Some(ref cur_view) = self.game_detective.viewed_saved_session {
            if !remaining_ids.contains(&cur_view.summary.session_id) {
                self.game_detective.viewed_saved_session = None;
            }
        }
        if let Some(ref a_id) = self.game_detective.compare_session_a_id {
            if !remaining_ids.contains(a_id) {
                self.game_detective.compare_session_a_id = None;
            }
        }
        if let Some(ref b_id) = self.game_detective.compare_session_b_id {
            if !remaining_ids.contains(b_id) {
                self.game_detective.compare_session_b_id = None;
            }
        }
        self.game_detective.session_async_loader.clear_all_cached();
    }

    fn trigger_one_click_native_cpu_temp(&mut self, safe_mode: bool) {
        if safe_mode {
            self.optimizer_ui.set_thermal_setup_feedback(
                "CPU temperature setup is paused while Safe Mode is active.".into(),
                "إعداد حرارة المعالج متوقف مؤقتاً أثناء تفعيل الوضع الآمن.".into(),
                false,
            );
            return;
        }
        if self.native_cpu_status.state == NativeCpuSensorState::UnsupportedCpu {
            self.optimizer_ui.set_thermal_setup_feedback(
                "The built-in native sensor supports Intel CPUs only. Use HWiNFO64 Shared Memory below for AMD or other CPUs."
                    .into(),
                "المستشعر الأصلي يدعم معالجات Intel فقط حالياً. استخدم ذاكرة HWiNFO64 المشتركة أدناه لمعالجات AMD أو غيرها."
                    .into(),
                false,
            );
            return;
        }
        if self.native_cpu_status.broker_installed && self.native_cpu_status.env.service_running {
            self.settings.native_cpu_temp_enabled = true;
            self.settings.native_thermal_broker_enabled = true;
            let _ = self
                .channels
                .cmd_tx
                .try_send(CollectorCommand::UpdateSettings(self.settings.clone()));
            let _ = self
                .channels
                .cmd_tx
                .try_send(CollectorCommand::RefreshNativeCpuSensor);
            self.optimizer_ui.set_thermal_setup_feedback(
                "Native CPU temperature enabled — live temperature readings will appear in a moment."
                    .into(),
                "تم تفعيل حرارة المعالج المباشرة — ستظهر درجة الحرارة خلال لحظات.".into(),
                true,
            );
            return;
        }
        if self.native_cpu_status.env.service_running
            && self.native_cpu_status.helper_exe_available
            && !self.optimizer_ui.is_worker_verified()
        {
            self.settings.native_cpu_temp_enabled = true;
            let _ = self
                .channels
                .cmd_tx
                .try_send(CollectorCommand::UpdateSettings(self.settings.clone()));
            let _ = self
                .channels
                .cmd_tx
                .try_send(CollectorCommand::StartNativeThermalHelper);
            self.optimizer_ui.set_thermal_setup_feedback(
                "Starting isolated thermal helper (check Windows UAC prompt)…".into(),
                "جارٍ تشغيل مساعد الحرارة المعزول (تحقق من نافذة UAC)…".into(),
                true,
            );
            return;
        }
        if self.optimizer_ui.is_worker_verified() {
            self.optimizer_ui.launch_setup_thermal_sensor();
        } else {
            self.optimizer_ui.set_thermal_setup_feedback(
                "One-click driver setup requires the installed PC Detective release in Program Files, or you can use HWiNFO64 Shared Memory below."
                    .into(),
                "التفعيل بضغطة واحدة يتطلب النسخة المثبّتة من PC Detective داخل Program Files، أو يمكنك استخدام HWiNFO64 أدناه."
                    .into(),
                false,
            );
        }
    }

    fn render_settings_cpu_temp_setup_card(
        &mut self,
        ui: &mut Ui,
        lang: Language,
        safe_mode: bool,
    ) {
        let is_adv = self.settings.view_mode.is_advanced();
        let now = std::time::Instant::now();
        let is_highlighted = self.settings_highlight_target
            == Some(SettingsFocusTarget::CpuTempSensor)
            && self
                .settings_highlight_until
                .is_some_and(|until| now < until);
        if let Some(until) = self.settings_highlight_until {
            if now >= until {
                self.settings_highlight_target = None;
                self.settings_highlight_until = None;
            } else {
                ui.ctx()
                    .request_repaint_after(until.saturating_duration_since(now));
            }
        }

        let frame = if is_highlighted {
            card_frame()
                .fill(Color32::from_rgb(16, 28, 46))
                .stroke(egui::Stroke::new(2.5, Palette::ACCENT_CYAN))
        } else {
            card_frame()
        };

        let card_resp = frame.show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::subheading(
                        ui,
                        lang,
                        tr_logical(
                            lang,
                            "CPU Temperature Sensor Setup",
                            "إعداد مستشعر حرارة المعالج",
                        ),
                        Palette::ACCENT_CYAN,
                    );
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Ok,
                        tr_logical(lang, "Recommended", "موصى به"),
                    );
                    if is_highlighted {
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::Info,
                            tr_logical(
                                lang,
                                "Selected from CPU Screen",
                                "مُحدّد من شاشة المعالج",
                            ),
                        );
                    }
                });
                ui.add_space(4.0);
                rtl::small(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Activate direct live CPU temperature with one click using signed PawnIO, or connect passively via HWiNFO64.",
                        "فعّل قراءة حرارة المعالج المباشرة بضغطة واحدة عبر PawnIO الموقّع، أو اتصل بشكل سلبي عبر HWiNFO64.",
                    ),
                    Palette::TEXT_SECONDARY,
                );
                ui.add_space(8.0);
                if is_adv && ui.available_width() >= 1040.0 {
                    ui.columns(2, |cols| {
                        if lang == Language::Arabic {
                            self.render_settings_native_cpu_temp_subcard(
                                &mut cols[1],
                                lang,
                                safe_mode,
                            );
                            self.render_settings_hwinfo_subcard(&mut cols[0], lang, safe_mode);
                        } else {
                            self.render_settings_native_cpu_temp_subcard(
                                &mut cols[0],
                                lang,
                                safe_mode,
                            );
                            self.render_settings_hwinfo_subcard(&mut cols[1], lang, safe_mode);
                        }
                    });
                } else {
                    self.render_settings_native_cpu_temp_subcard(ui, lang, safe_mode);
                    ui.add_space(8.0);
                    if is_adv {
                        self.render_settings_hwinfo_subcard(ui, lang, safe_mode);
                    } else {
                        let hwinfo_open = self.hwinfo_status.state
                            == HwinfoProviderState::Connected
                            || self.settings.hwinfo_cpu_temp_enabled;
                        rtl::collapsing_section_colored(
                            ui,
                            lang,
                            "settings_hwinfo_secondary_option",
                            tr_logical(
                                lang,
                                "Alternative Option: HWiNFO64 Shared Memory (Zero-Driver)",
                                "خيار بديل: ذاكرة HWiNFO64 المشتركة (بدون تثبيت تعريف)",
                            ),
                            Palette::TEXT_SECONDARY,
                            hwinfo_open,
                            |ui| {
                                self.render_settings_hwinfo_subcard(ui, lang, safe_mode);
                            },
                        );
                    }
                }
            });
        });

        if self.settings_scroll_target == Some(SettingsFocusTarget::CpuTempSensor) {
            card_resp.response.scroll_to_me(Some(egui::Align::Center));
            self.settings_scroll_target = None;
        }
    }

    fn render_settings_native_cpu_temp_subcard(
        &mut self,
        ui: &mut Ui,
        lang: Language,
        safe_mode: bool,
    ) {
        let is_adv = self.settings.view_mode.is_advanced();
        subcard_frame(false).show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    if is_adv {
                        tr_logical(
                            lang,
                            "Native CPU Package Sensor (Intel DTS via Signed PawnIO)",
                            "مستشعر حرارة المعالج الأصلي (Intel DTS عبر PawnIO الموقّع)",
                        )
                    } else {
                        tr_logical(
                            lang,
                            "Native CPU Temperature (Signed PawnIO)",
                            "حرارة المعالج الأصلية (تعريف PawnIO الموقّع)",
                        )
                    },
                    Palette::ACCENT_CYAN,
                );
                rtl::small(
                    ui,
                    lang,
                    if is_adv {
                        tr_logical(
                            lang,
                            "Reads real Intel CPU Package DTS registers (MSR 0x1A2 / 0x1B1) without HWiNFO64 using signed PawnIO v2.2.0 + IntelMSR.bin when explicitly approved (one-click in-app UAC setup installs demand-start PcdxThermalBroker with zero repeated UAC). Never installs drivers silently and stays disabled in Safe Mode. Note: may conflict with strict kernel anti-cheat systems such as Riot Vanguard and FACEIT Anti-Cheat.",
                            "يقرأ سجلّات حرارة حزمة Intel الحقيقية (MSR 0x1A2 / 0x1B1) بدون HWiNFO64 عبر PawnIO v2.2.0 و IntelMSR.bin الموقّعين بعد موافقتك الصريحة فقط (تفعيل بضغطة واحدة عبر UAC لمرة واحدة بدون UAC متكرر). لا يثبّت أي تعريف بصمت ويتوقف تلقائياً في الوضع الآمن. ملاحظة: قد يتعارض مع مضادات الغش الصارمة على مستوى النواة مثل Riot Vanguard و FACEIT Anti-Cheat.",
                        )
                    } else {
                        tr_logical(
                            lang,
                            "Reads live CPU temperature directly with zero third-party apps. Never installs drivers silently, pauses automatically while gaming, and stays disabled in Safe Mode.",
                            "يقرأ حرارة المعالج المباشرة دون برامج خارجية. لا يثبّت أي تعريف بالخفاء، ويتوقف تلقائياً أثناء اللعب وفي الوضع الآمن.",
                        )
                    },
                    Palette::TEXT_SECONDARY,
                );
                ui.add_space(6.0);

                // Prominent 1-click activation button whenever sensor is not live yet
                let thermal_setup_busy =
                    self.optimizer_ui.active_recovery_op() == Some("setup-thermal-sensor");
                let recovery_any_busy = self.optimizer_ui.is_recovery_busy();
                let show_one_click = self.native_cpu_status.state != NativeCpuSensorState::Connected
                    && self.native_cpu_status.state != NativeCpuSensorState::UnsupportedCpu;
                if show_one_click {
                    let btn_lbl = if thermal_setup_busy {
                        tr_logical(
                            lang,
                            "Activating CPU Temperature (check UAC)…",
                            "جارٍ تفعيل حرارة المعالج (تحقق من نافذة UAC)…",
                        )
                    } else {
                        tr_logical(
                            lang,
                            "Enable Native CPU Temperature Now",
                            "تفعيل حرارة المعالج الآن",
                        )
                    };
                    if ui
                        .add_enabled_ui(!safe_mode && !recovery_any_busy, |ui| {
                            rtl::btn_primary(
                                ui,
                                lang,
                                btn_lbl,
                                Some(tr_logical(
                                    lang,
                                    "One-time Windows UAC approval — installs signed PawnIO driver safely",
                                    "موافقة مسؤول ويندوز (UAC) لمرة واحدة — يثبّت تعريف PawnIO الموقّع بأمان",
                                )),
                            )
                        })
                        .inner
                        .clicked()
                    {
                        self.trigger_one_click_native_cpu_temp(safe_mode);
                    }
                    ui.add_space(2.0);
                    rtl::small(
                        ui,
                        lang,
                        tr_logical(
                            lang,
                            "One-time Windows UAC approval — installs signed PawnIO driver safely",
                            "موافقة مسؤول ويندوز (UAC) لمرة واحدة — يثبّت تعريف PawnIO الموقّع بأمان",
                        ),
                        Palette::TEXT_MUTED,
                    );
                    if let Some((fb_en, fb_ar, fb_ok)) = self
                        .optimizer_ui
                        .thermal_setup_feedback()
                        .map(|(e, a, ok)| (e.to_owned(), a.to_owned(), ok))
                    {
                        ui.add_space(3.0);
                        rtl::small(
                            ui,
                            lang,
                            tr_logical(lang, &fb_en, &fb_ar),
                            if fb_ok {
                                Palette::ACCENT_EMERALD
                            } else {
                                Palette::ACCENT_AMBER
                            },
                        );
                    }
                    ui.add_space(6.0);
                }

                rtl::checkbox_enabled(
                    ui,
                    lang,
                    !safe_mode,
                    &mut self.settings.native_cpu_temp_enabled,
                    tr_logical(
                        lang,
                        "Use native CPU temperature sensor when available",
                        "استخدام مستشعر حرارة المعالج الأصلي عند توفره",
                    ),
                );

                let (nat_badge_text, nat_badge_tone) = match self.native_cpu_status.state {
                    NativeCpuSensorState::Connected => {
                        let t_txt = self
                            .native_cpu_status
                            .sample
                            .as_ref()
                            .map(|s| {
                                if is_adv {
                                    let lat_txt = self
                                        .native_cpu_status
                                        .last_read_latency_us
                                        .map(|u| format!(", {u}µs"))
                                        .unwrap_or_default();
                                    format!("{:.1}°C (TjMax {}°C{lat_txt})", s.temp_c, s.tj_max_c)
                                } else {
                                    format!("{:.1}°C", s.temp_c)
                                }
                            })
                            .unwrap_or_else(|| "Live".into());
                        let mode_lbl = if !is_adv {
                            tr_logical(lang, "Active", "نشط")
                        } else if self.native_cpu_status.broker_active {
                            tr_logical(
                                lang,
                                "Thermal Broker Live (Zero UAC)",
                                "متصل عبر الوسيط التلقائي (بدون UAC)",
                            )
                        } else if self.native_cpu_status.helper_active {
                            tr_logical(lang, "Native Helper Live", "متصل عبر المساعد المعزول")
                        } else {
                            tr_logical(lang, "Native Live", "متصل أصلياً")
                        };
                        (format!("{mode_lbl} — {t_txt}"), SeverityTone::Ok)
                    }
                    NativeCpuSensorState::HelperStarting => (
                        tr_logical(
                            lang,
                            "Starting Native Sensor…",
                            "جارٍ تشغيل المستشعر الأصلي…",
                        )
                        .to_owned(),
                        SeverityTone::Info,
                    ),
                    NativeCpuSensorState::PausedForGameOrAntiCheat => (
                        tr_logical(
                            lang,
                            "Paused Safely (Game Active)",
                            "متوقف مؤقتاً بأمان (لعبة نشطة)",
                        )
                        .to_owned(),
                        SeverityTone::Warn,
                    ),
                    NativeCpuSensorState::DisabledBySafeMode => (
                        tr_logical(lang, "Disabled in Safe Mode", "معطّل في الوضع الآمن").to_owned(),
                        SeverityTone::Neutral,
                    ),
                    NativeCpuSensorState::DisabledByUser => (
                        tr_logical(lang, "Disabled in Settings", "معطّل من الإعدادات").to_owned(),
                        SeverityTone::Neutral,
                    ),
                    NativeCpuSensorState::DriverNotInstalled
                        if self.native_cpu_status.env.has_residual_stopped_driver =>
                    (
                        tr_logical(
                            lang,
                            "PawnIO Stopped (Click Enable Above)",
                            "تعريف PawnIO متوقف (اضغط التفعيل أعلاه)",
                        )
                        .to_owned(),
                        SeverityTone::Warn,
                    ),
                    NativeCpuSensorState::DriverNotInstalled => (
                        tr_logical(
                            lang,
                            "Not Activated Yet (1-Click Setup Ready)",
                            "غير مفعّل بعد (جاهز للتفعيل بضغطة واحدة)",
                        )
                        .to_owned(),
                        SeverityTone::Info,
                    ),
                    NativeCpuSensorState::ModuleMissing => (
                        tr_logical(
                            lang,
                            "Sensor Module Missing (Click Enable Above)",
                            "وحدة المستشعر مفقودة (اضغط التفعيل أعلاه)",
                        )
                        .to_owned(),
                        SeverityTone::Warn,
                    ),
                    NativeCpuSensorState::AdminPrivilegeRequired => (
                        if self.native_cpu_status.broker_installed
                            && self.settings.allows_native_thermal_broker()
                        {
                            tr_logical(
                                lang,
                                "Reconnecting Automatically…",
                                "جارٍ إعادة الاتصال تلقائياً…",
                            )
                        } else {
                            tr_logical(
                                lang,
                                "Ready — Click Enable Above (One-Time UAC)",
                                "جاهز — اضغط التفعيل أعلاه (موافقة UAC لمرة واحدة)",
                            )
                        }
                        .to_owned(),
                        SeverityTone::Warn,
                    ),
                    NativeCpuSensorState::UnsupportedCpu => (
                        tr_logical(
                            lang,
                            "Non-Intel CPU (Use HWiNFO64 Option)",
                            "معالج غير Intel (استخدم خيار HWiNFO64)",
                        )
                        .to_owned(),
                        SeverityTone::Neutral,
                    ),
                    NativeCpuSensorState::Error => (
                        tr_logical(
                            lang,
                            "Needs Refresh (Click Enable Above)",
                            "يحتاج تحديثاً (اضغط التفعيل أعلاه)",
                        )
                        .to_owned(),
                        SeverityTone::Warn,
                    ),
                };

                ui.add_space(4.0);
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::pill(ui, lang, nat_badge_tone, &nat_badge_text);
                    if is_adv && self.native_cpu_status.cpu_caps.supports_package_dts {
                        rtl::small(
                            ui,
                            lang,
                            tr_logical(
                                lang,
                                "CPUID.06H Package DTS: Supported",
                                "دعم CPUID.06H Package DTS: مدعوم",
                            ),
                            Palette::TEXT_SECONDARY,
                        );
                    }
                    let settings_broker_authorized = self.native_cpu_status.broker_installed
                        && self.settings.allows_native_thermal_broker();
                    let can_start_helper = is_adv
                        && !safe_mode
                        && self.settings.native_cpu_temp_enabled
                        && self.native_cpu_status.helper_exe_available
                        && !self.native_cpu_status.broker_active
                        && !settings_broker_authorized
                        && matches!(
                            self.native_cpu_status.state,
                            NativeCpuSensorState::AdminPrivilegeRequired
                                | NativeCpuSensorState::Error
                        );
                    let can_stop_helper = self.native_cpu_status.helper_active
                        || self.native_cpu_status.state == NativeCpuSensorState::HelperStarting;
                    if can_start_helper
                        && rtl::btn_secondary(
                            ui,
                            lang,
                            tr_logical(
                                lang,
                                "Start Native Thermal Helper (UAC)",
                                "تشغيل مساعد الحرارة الأصلي (UAC)",
                            ),
                            None,
                        )
                        .clicked()
                    {
                        let _ = self
                            .channels
                            .cmd_tx
                            .try_send(CollectorCommand::StartNativeThermalHelper);
                    }
                    if can_stop_helper
                        && rtl::btn_secondary(
                            ui,
                            lang,
                            tr_logical(lang, "Stop Thermal Helper", "إيقاف مساعد الحرارة"),
                            None,
                        )
                        .clicked()
                    {
                        let _ = self
                            .channels
                            .cmd_tx
                            .try_send(CollectorCommand::StopNativeThermalHelper);
                    }
                    if rtl::btn_secondary(
                        ui,
                        lang,
                        tr_logical(lang, "Recheck Sensor", "إعادة فحص الحساس"),
                        None,
                    )
                    .clicked()
                    {
                        let _ = self
                            .channels
                            .cmd_tx
                            .try_send(CollectorCommand::RefreshNativeCpuSensor);
                    }
                });

                let localized_detail = match self.native_cpu_status.state {
                    NativeCpuSensorState::Connected if self.native_cpu_status.broker_active => {
                        tr_logical(
                            lang,
                            "Main UI stays standard user (zero UAC); demand-start read-only PcdxThermalBroker streams Intel DTS (0x1A2 / 0x1B1) over an authenticated local pipe and stops itself automatically on app exit or game launch.",
                            "تبقى الواجهة كمستخدم قياسي (بدون UAC)؛ يقوم الوسيط المعزول عند الطلب PcdxThermalBroker بقراءة Intel DTS (0x1A2 / 0x1B1) عبر قناة محلية موثّقة ويتوقف تلقائياً عند إغلاق التطبيق أو تشغيل أي لعبة.",
                        )
                    }
                    NativeCpuSensorState::Connected if self.native_cpu_status.helper_active => {
                        tr_logical(
                            lang,
                            "Main UI stays standard user; isolated read-only pcdx-sensor-helper streams Intel DTS (0x1A2 / 0x1B1) over an authenticated local pipe and exits automatically when the app closes or a game launches.",
                            "تبقى الواجهة كمستخدم قياسي؛ يقوم المساعد المعزول للقراءة فقط pcdx-sensor-helper بقراءة Intel DTS (0x1A2 / 0x1B1) عبر قناة محلية موثّقة ويتوقف تلقائياً عند إغلاق التطبيق أو تشغيل أي لعبة.",
                        )
                    }
                    NativeCpuSensorState::Connected => tr_logical(
                        lang,
                        "Reading verified Intel CPU Package DTS directly via signed PawnIO IntelMSR (read-only 0x1A2 / 0x1B1).",
                        "تتم قراءة حرارة حزمة Intel الحقيقية مباشرة عبر PawnIO IntelMSR الموقّع (0x1A2 / 0x1B1 للقراءة فقط).",
                    ),
                    NativeCpuSensorState::HelperStarting => tr_logical(
                        lang,
                        "Waiting for isolated read-only pcdx-sensor-helper to authenticate its per-session local pipe...",
                        "بانتظار مصادقة القناة المحلية للمساعد المعزول للقراءة فقط pcdx-sensor-helper...",
                    ),
                    NativeCpuSensorState::PausedForGameOrAntiCheat => tr_logical(
                        lang,
                        "Native thermal broker/helper stopped safely because an active game or anti-cheat was detected. Note: stopping or disabling the broker pauses MSR reads cleanly, but does NOT unload PawnIO itself.",
                        "تم إيقاف الوسيط/المساعد الحراري الأصلي بأمان لوجود لعبة أو مضاد غش نشط حالياً. تنبيه: إيقاف أو تعطيل الوسيط يوقف قراءة MSR بنظافة، لكنه لا يُلغي تحميل PawnIO نفسه.",
                    ),
                    NativeCpuSensorState::AdminPrivilegeRequired
                        if self.native_cpu_status.detail.contains("declined") =>
                    {
                        tr_logical(
                            lang,
                            "Windows UAC prompt was declined; PC Detective continues safely as a standard user without changing any system permissions.",
                            "تم رفض نافذة UAC من قِبلك؛ يواصل PC Detective العمل بأمان كمستخدم قياسي دون تعديل أي صلاحيات للنظام.",
                        )
                    }
                    NativeCpuSensorState::AdminPrivilegeRequired
                        if self.native_cpu_status.detail.contains("integrity") =>
                    {
                        tr_logical(
                            lang,
                            "Isolated helper refused to start because PawnIO.sys, PawnIOLib.dll, or IntelMSR.bin failed SHA-256 / path verification. Click 'Enable Native CPU Temperature Now' to reinstall verified files.",
                            "رفض المساعد المعزول التشغيل لأن PawnIO.sys أو PawnIOLib.dll أو IntelMSR.bin فشل في التحقق من SHA-256. اضغط «تفعيل حرارة المعالج الآن» لإعادة التثبيت الموثّق.",
                        )
                    }
                    NativeCpuSensorState::AdminPrivilegeRequired
                        if self.native_cpu_status.broker_installed
                            && self.settings.allows_native_thermal_broker() =>
                    {
                        tr_logical(
                            lang,
                            "Demand-start PcdxThermalBroker is authorized and reconnecting automatically with zero UAC prompts. Use Recheck Sensor if needed.",
                            "الوسيط التلقائي PcdxThermalBroker مُفوّض ويعيد الاتصال تلقائياً بدون نوافذ UAC. يمكنك الضغط على «إعادة فحص الحساس» عند الحاجة.",
                        )
                    }
                    NativeCpuSensorState::AdminPrivilegeRequired => tr_logical(
                        lang,
                        "Signed PawnIO requires one-time demand-start broker registration so the standard-user GUI can read CPU temperature with zero repeated UAC.",
                        "يتطلب PawnIO تسجيل الوسيط التلقائي لمرة واحدة حتى تقرأ الواجهة حرارة المعالج بدون نوافذ UAC متكررة.",
                    ),
                    NativeCpuSensorState::DriverNotInstalled => tr_logical(
                        lang,
                        "Signed PawnIO v2.2.0 is not installed yet. Click 'Enable Native CPU Temperature Now' above for explicit one-time UAC activation; PC Detective never installs drivers silently.",
                        "تعريف PawnIO v2.2.0 الموقّع غير مثبّت بعد. اضغط «تفعيل حرارة المعالج الآن» أعلاه للتفعيل الصريح عبر UAC لمرة واحدة؛ لا يثبّت PC Detective أي تعريف في الخلفية أبداً.",
                    ),
                    NativeCpuSensorState::ModuleMissing => tr_logical(
                        lang,
                        "Signed PawnIO is detected, but verified IntelMSR.bin (v0.2.12) needs to be staged. Click 'Enable Native CPU Temperature Now' above.",
                        "تم اكتشاف تعريف PawnIO، لكن ملف الوحدة الموقّعة IntelMSR.bin يحتاج تهيئة. اضغط «تفعيل حرارة المعالج الآن» أعلاه.",
                    ),
                    NativeCpuSensorState::DisabledBySafeMode => tr_logical(
                        lang,
                        "Disabled while Safe Mode is active (strict OS-only telemetry).",
                        "معطّل أثناء تفعيل الوضع الآمن (قراءات نظام التشغيل الآمنة فقط).",
                    ),
                    NativeCpuSensorState::DisabledByUser => tr_logical(
                        lang,
                        "Disabled by user preference in Settings.",
                        "معطّل حسب تفضيلك في الإعدادات.",
                    ),
                    NativeCpuSensorState::UnsupportedCpu => tr_logical(
                        lang,
                        "Native Intel DTS requires a GenuineIntel CPU advertising CPUID.06H thermal sensors.",
                        "يتطلب مستشعر Intel DTS الأصلي معالج Intel يدعم قراءات CPUID.06H الحرارية.",
                    ),
                    NativeCpuSensorState::Error
                        if self.native_cpu_status.detail.contains("permission denied") =>
                    {
                        tr_logical(
                            lang,
                            "Thermal broker service start permission was denied by Windows SCM. Click 'Enable Native CPU Temperature Now' above to restore least-privilege service permissions.",
                            "تم رفض إذن تشغيل خدمة الوسيط الحراري من نظام ويندوز. اضغط «تفعيل حرارة المعالج الآن» أعلاه لاستعادة أذونات الخدمة.",
                        )
                    }
                    NativeCpuSensorState::Error
                        if self.native_cpu_status.detail.contains("PID mismatch") =>
                    {
                        tr_logical(
                            lang,
                            "Security check rejected an unexpected broker pipe server PID mismatch. Close other tools and click Recheck Sensor.",
                            "رفض التحقق الأمني اتصال قناة الوسيط لاختلاف معرّف العملية (PID). أغلق الأدوات الأخرى ثم اضغط «إعادة فحص الحساس».",
                        )
                    }
                    NativeCpuSensorState::Error
                        if self.native_cpu_status.detail.contains("out-of-range") =>
                    {
                        tr_logical(
                            lang,
                            "Thermal broker returned an implausible out-of-range temperature reading and disconnected safely. Click Recheck Sensor.",
                            "أعاد الوسيط الحراري قراءة غير منطقية خارج النطاق وتم فصله بأمان. اضغط «إعادة فحص الحساس».",
                        )
                    }
                    NativeCpuSensorState::Error => tr_logical(
                        lang,
                        "Unable to read native CPU temperature sensor right now. Click 'Enable Native CPU Temperature Now' or Recheck Sensor.",
                        "تعذّرت قراءة مستشعر حرارة المعالج الأصلي حالياً. اضغط «تفعيل حرارة المعالج الآن» أو «إعادة فحص الحساس».",
                    ),
                };

                let render_tech_details = |ui: &mut Ui, settings: &mut AppSettings, broker_installed: bool| {
                    rtl::small(ui, lang, localized_detail, Palette::TEXT_MUTED);
                    if broker_installed || settings.native_thermal_broker_enabled {
                        ui.add_space(4.0);
                        rtl::checkbox_enabled(
                            ui,
                            lang,
                            !safe_mode && settings.native_cpu_temp_enabled,
                            &mut settings.native_thermal_broker_enabled,
                            tr_logical(
                                lang,
                                "Automatic Demand-Start Thermal Broker (zero repeated UAC; stops when app exits or game starts)",
                                "الوسيط الحراري التلقائي عند الطلب (بدون UAC متكرر؛ يتوقف عند إغلاق التطبيق أو بدء أي لعبة)",
                            ),
                        );
                        if settings.native_thermal_broker_enabled && !broker_installed {
                            ui.add_space(2.0);
                            rtl::small(
                                ui,
                                lang,
                                tr_logical(
                                    lang,
                                    "Note: Automatic broker preference is enabled, but the broker service is not yet installed. Click 'Enable Native CPU Temperature Now' above to install it in one click.",
                                    "تنبيه: خيار الوسيط التلقائي مفعّل، لكن الخدمة غير مثبّتة بعد. اضغط «تفعيل حرارة المعالج الآن» أعلاه لتثبيتها بضغطة واحدة.",
                                ),
                                Palette::ACCENT_AMBER,
                            );
                        }
                        ui.add_space(2.0);
                        rtl::small(
                            ui,
                            lang,
                            tr_logical(
                                lang,
                                "Anti-cheat note: Stopping or disabling PcdxThermalBroker pauses MSR reads immediately, but does NOT unload PawnIO or guarantee anti-cheat compatibility while PawnIO remains installed.",
                                "تنبيه مضادات الغش: إيقاف أو تعطيل PcdxThermalBroker يوقف قراءة MSR فوراً، لكنه لا يُلغي تحميل PawnIO ولا يضمن التوافق مع جميع مضادات الغش طالما بقي PawnIO مثبّتاً.",
                            ),
                            Palette::TEXT_MUTED,
                        );
                    }
                };

                ui.add_space(3.0);
                let broker_installed_now = self.native_cpu_status.broker_installed;
                if is_adv {
                    render_tech_details(ui, &mut self.settings, broker_installed_now);
                } else {
                    rtl::collapsing_section_colored(
                        ui,
                        lang,
                        "settings_native_cpu_tech_details",
                        tr_logical(lang, "Technical details", "التفاصيل التقنية"),
                        Palette::TEXT_MUTED,
                        false,
                        |ui| {
                            render_tech_details(ui, &mut self.settings, broker_installed_now);
                        },
                    );
                }
            });
        });
    }

    fn render_settings_hwinfo_subcard(&mut self, ui: &mut Ui, lang: Language, safe_mode: bool) {
        let is_adv = self.settings.view_mode.is_advanced();
        subcard_frame(false).show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "CPU Temperature Sensor (HWiNFO64 Shared Memory)",
                        "مستشعر حرارة المعالج (ذاكرة HWiNFO64 المشتركة)",
                    ),
                    Palette::ACCENT_CYAN,
                );
                rtl::small(
                    ui,
                    lang,
                    if is_adv {
                        tr_logical(
                            lang,
                            "Reads verified CPU Package temperature passively via HWiNFO64 Shared Memory (read-only FILE_MAP_READ). Never bundles HWiNFO, never loads kernel drivers, never substitutes motherboard/ACPI temps, and automatically reconnects if HWiNFO restarts.",
                            "يقرأ حرارة حزمة المعالج الحقيقية بشكل سلبي من ذاكرة HWiNFO64 المشتركة (للقراءة فقط FILE_MAP_READ). لا يدمج ملفات HWiNFO ولا يحمّل تعريفات نواة ولا يستبدل حرارة اللوحة أو ACPI، ويعيد الاتصال تلقائياً عند إعادة تشغيل HWiNFO.",
                        )
                    } else {
                        tr_logical(
                            lang,
                            "Reads CPU temperature passively from HWiNFO64 when running in the tray with Shared Memory enabled — zero extra drivers installed by PC Detective.",
                            "يقرأ حرارة المعالج بشكل سلبي من HWiNFO64 أثناء عمله في شريط النظام مع تفعيل الذاكرة المشتركة — بدون تثبيت أي تعريف إضافي.",
                        )
                    },
                    Palette::TEXT_SECONDARY,
                );
                ui.add_space(4.0);

                rtl::checkbox_enabled(
                    ui,
                    lang,
                    !safe_mode,
                    &mut self.settings.hwinfo_cpu_temp_enabled,
                    tr_logical(
                        lang,
                        "Automatically read CPU Package temperature from HWiNFO64 Shared Memory (persists across launches)",
                        "قراءة حرارة حزمة المعالج تلقائياً من ذاكرة HWiNFO64 المشتركة (يُحفظ بين مرات التشغيل)",
                    ),
                );

                let (hw_badge_text, hw_badge_tone) = match self.hwinfo_status.state {
                    HwinfoProviderState::Connected => {
                        let t_txt = self
                            .hwinfo_status
                            .reading
                            .as_ref()
                            .map(|r| format!("{:.1}°C", r.temp_c))
                            .unwrap_or_else(|| "Live".into());
                        (
                            if lang == Language::Arabic {
                                format!("متصل — {t_txt}")
                            } else {
                                format!("Connected — {t_txt}")
                            },
                            SeverityTone::Ok,
                        )
                    }
                    HwinfoProviderState::DisabledBySafeMode => (
                        tr_logical(lang, "Disabled in Safe Mode", "معطّل في الوضع الآمن").to_owned(),
                        SeverityTone::Neutral,
                    ),
                    HwinfoProviderState::DisabledByUser => (
                        tr_logical(lang, "Disabled in Settings", "معطّل من الإعدادات").to_owned(),
                        SeverityTone::Neutral,
                    ),
                    HwinfoProviderState::StaleOrSessionExpired => (
                        tr_logical(
                            lang,
                            "Session Expired / Stale",
                            "انتهت الجلسة / قراءة قديمة",
                        )
                        .to_owned(),
                        SeverityTone::Warn,
                    ),
                    HwinfoProviderState::SharedMemoryClosed => (
                        tr_logical(lang, "Shared Memory Closed", "الذاكرة المشتركة مغلقة")
                            .to_owned(),
                        SeverityTone::Warn,
                    ),
                    HwinfoProviderState::CpuPackageSensorNotFound => (
                        tr_logical(
                            lang,
                            "CPU Package Sensor Missing",
                            "لم يُعثر على حساس حزمة المعالج",
                        )
                        .to_owned(),
                        SeverityTone::Warn,
                    ),
                    HwinfoProviderState::InvalidLayout => (
                        tr_logical(lang, "Invalid Shared Memory Layout", "بنية ذاكرة غير صالحة")
                            .to_owned(),
                        SeverityTone::Warn,
                    ),
                    HwinfoProviderState::NotRunningOrSharedMemoryDisabled => (
                        tr_logical(
                            lang,
                            "Provider Unavailable (Not Running / SM Off)",
                            "المزوّد غير متاح (غير مشغّل أو الذاكرة المشتركة متوقفة)",
                        )
                        .to_owned(),
                        SeverityTone::Info,
                    ),
                };

                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::label(ui, lang, tr_logical(lang, "Status:", "الحالة:"));
                    rtl::pill(ui, lang, hw_badge_tone, &hw_badge_text);
                    if let Some(ref reading) = self.hwinfo_status.reading {
                        let sensor_info = if lang == Language::Arabic {
                            format!(
                                "الحساس: {} — {} (آخر تحديث منذ {}ث)",
                                reading.sensor_name, reading.reading_label, reading.age_secs
                            )
                        } else {
                            format!(
                                "Sensor: {} — {} (updated {}s ago)",
                                reading.sensor_name, reading.reading_label, reading.age_secs
                            )
                        };
                        rtl::small(ui, lang, &sensor_info, Palette::TEXT_SECONDARY);
                    } else if let Some(age) = self.hwinfo_status.stale_age_secs {
                        let stale_info = if lang == Language::Arabic {
                            format!("توقّف التحديث منذ {age} ثانية — لم يتم عرض قيم قديمة.")
                        } else {
                            format!("Stopped updating {age}s ago — stale values are never shown.")
                        };
                        rtl::small(ui, lang, &stale_info, Palette::ACCENT_AMBER);
                    }
                });

                if let Some(ref exe) = self.hwinfo_status.install.exe_path {
                    let ini_note = match (
                        self.hwinfo_status.install.ini_sensors_sm_enabled,
                        self.hwinfo_status.install.ini_sensors_only,
                    ) {
                        (Some(true), Some(true)) => tr_logical(
                            lang,
                            "INI verified: Sensors-Only + Shared Memory Support enabled",
                            "تم التحقق من INI: وضع الحساسات فقط + الذاكرة المشتركة مفعّلان",
                        ),
                        (Some(true), _) => tr_logical(
                            lang,
                            "INI verified: Shared Memory Support enabled",
                            "تم التحقق من INI: دعم الذاكرة المشتركة مفعّل",
                        ),
                        (Some(false), _) => tr_logical(
                            lang,
                            "INI note: enable Shared Memory Support inside HWiNFO Settings",
                            "ملاحظة INI: فعّل Shared Memory Support من إعدادات HWiNFO",
                        ),
                        _ => tr_logical(
                            lang,
                            "HWiNFO64 installation detected",
                            "تم اكتشاف تثبيت HWiNFO64",
                        ),
                    };
                    let path_line = format!("{exe}  •  {ini_note}");
                    rtl::small(ui, lang, &path_line, Palette::TEXT_MUTED);
                }

                ui.add_space(4.0);
                rtl::small(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "One-time setup: (1) Open HWiNFO64 in Sensors-Only mode, (2) Enable 'Shared Memory Support' & 'Minimize on Close' in HWiNFO Settings, (3) Leave HWiNFO minimized in the system tray — PC Detective connects automatically.",
                        "إعداد لمرة واحدة: (1) افتح HWiNFO64 بوضع Sensors-Only، (2) فعّل Shared Memory Support و Minimize on Close في إعدادات HWiNFO، (3) اتركه مصغّراً في شريط النظام — وسيتصل PC Detective تلقائياً.",
                    ),
                    Palette::TEXT_SECONDARY,
                );

                ui.add_space(4.0);
                rtl::row_wrapped(ui, lang, |ui| {
                    if rtl::btn_secondary(
                        ui,
                        lang,
                        tr_logical(lang, "Recheck Sensor Now", "إعادة فحص الحساس الآن"),
                        None,
                    )
                    .clicked()
                    {
                        let _ = self
                            .channels
                            .cmd_tx
                            .try_send(CollectorCommand::RefreshHwinfoSensor);
                        self.hwinfo_launch_feedback = None;
                    }

                    if let Some(exe_path) = self.hwinfo_status.install.exe_path.clone() {
                        let can_launch = !safe_mode
                            && self.settings.hwinfo_cpu_temp_enabled
                            && self.hwinfo_status.state != HwinfoProviderState::Connected;
                        if ui
                            .add_enabled(
                                can_launch,
                                egui::Button::new(rtl::visual_str(
                                    lang,
                                    tr_logical(
                                        lang,
                                        "Launch Installed HWiNFO64 (User Consent)",
                                        "تشغيل HWiNFO64 المثبّت (بموافقتك)",
                                    ),
                                )),
                            )
                            .clicked()
                        {
                            match launch_installed_hwinfo_with_consent(
                                std::path::Path::new(&exe_path),
                                safe_mode,
                            ) {
                                Ok(()) => {
                                    let _ = self
                                        .channels
                                        .cmd_tx
                                        .try_send(CollectorCommand::RefreshHwinfoSensor);
                                    self.hwinfo_launch_feedback = Some((
                                        tr_logical(
                                            lang,
                                            "Launch requested for installed HWiNFO64. Once running with Shared Memory enabled, CPU temperature will connect automatically.",
                                            "تم طلب تشغيل HWiNFO64 المثبّت. بمجرد تشغيله مع تفعيل الذاكرة المشتركة ستتصل حرارة المعالج تلقائياً.",
                                        )
                                        .to_owned(),
                                        true,
                                    ));
                                }
                                Err(err) => {
                                    self.hwinfo_launch_feedback = Some((err, false));
                                }
                            }
                        }
                    }
                });

                if let Some((ref msg, ok)) = self.hwinfo_launch_feedback {
                    ui.add_space(2.0);
                    rtl::small(
                        ui,
                        lang,
                        msg,
                        if ok {
                            Palette::ACCENT_EMERALD
                        } else {
                            Palette::ACCENT_AMBER
                        },
                    );
                }

                ui.add_space(2.0);
                rtl::small(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Licensing & Session Notice: HWiNFO Free is for personal/non-commercial use and limits Shared Memory to 12 continuous hours per session (HWiNFO Pro removes this limit). PC Detective never launches or elevates HWiNFO silently.",
                        "تنويه الترخيص والمدة: نسخة HWiNFO المجانية للاستخدام الشخصي غير التجاري وتحدد الذاكرة المشتركة بـ 12 ساعة متواصلة لكل جلسة (نسخة Pro تزيل القيد). لا يقوم PC Detective بتشغيل أو رفع صلاحيات HWiNFO بالخفاء أبداً.",
                    ),
                    Palette::TEXT_MUTED,
                );
            });
        });
    }

    fn render_settings_windows_integration_card(
        &mut self,
        ui: &mut Ui,
        lang: Language,
        safe_mode: bool,
    ) {
        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::subheading(
                        ui,
                        lang,
                        TextKey::SettingsIntegrationHeading.logical(lang),
                        Palette::ACCENT_AMBER,
                    );
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Ok,
                        tr_logical(lang, "Recommended", "موصى به"),
                    );
                });
                ui.add_space(4.0);
                rtl::small(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Keep PC Detective running quietly in the tray so game sessions are recorded automatically with near-zero background overhead.",
                        "أبقِ PC Detective يعمل بهدوء في شريط النظام حتى يسجّل جلسات الألعاب تلقائياً بأقل استهلاك ممكن للموارد.",
                    ),
                    Palette::TEXT_SECONDARY,
                );
                ui.add_space(4.0);
                rtl::checkbox_enabled(
                    ui,
                    lang,
                    !safe_mode,
                    &mut self.settings.minimize_to_tray_on_close,
                    TextKey::SettingsMinimizeTray.logical(lang),
                );

                let desired_autostart = self.settings.start_with_windows;
                let mut autostart_ui = desired_autostart;
                let autostart_resp = rtl::checkbox_enabled(
                    ui,
                    lang,
                    !safe_mode,
                    &mut autostart_ui,
                    TextKey::SettingsAutostart.logical(lang),
                );
                if autostart_resp.changed() {
                    self.pending_autostart_confirm = Some(autostart_ui);
                }

                if let Some(pending_enable) = self.pending_autostart_confirm {
                    ui.add_space(4.0);
                    subcard_frame(true).show(ui, |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            let action_desc = if pending_enable {
                                tr_logical(
                                    lang,
                                    "ADD / UPDATE per-user startup value \"PCDetectiveX\" under HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                                    "إضافة / تحديث قيمة التشغيل التلقائي للمستخدم \"PCDetectiveX\" ضمن HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                                )
                            } else {
                                tr_logical(
                                    lang,
                                    "REMOVE per-user startup value \"PCDetectiveX\" from HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                                    "إزالة قيمة التشغيل التلقائي للمستخدم \"PCDetectiveX\" من HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                                )
                            };
                            rtl::label_colored(
                                ui,
                                lang,
                                &format!(
                                    "{}:\n{}",
                                    tr_logical(
                                        lang,
                                        "Explicit Registry Modification Consent Required",
                                        "موافقة صريحة مطلوبة لتعديل سجل النظام",
                                    ),
                                    action_desc
                                ),
                                Palette::ACCENT_AMBER,
                            );
                            rtl::row_wrapped(ui, lang, |ui| {
                                if rtl::button(
                                    ui,
                                    lang,
                                    TextKey::SettingsConfirmRegistryBtn.logical(lang),
                                )
                                .clicked()
                                {
                                    match crate::windows::startup_tray::set_start_with_windows_with_guard(
                                        pending_enable,
                                        self.settings.effective_safe_mode(),
                                    ) {
                                        Ok(()) => {
                                            self.settings.start_with_windows = pending_enable;
                                            self.status_banner = if pending_enable {
                                                StatusBanner::custom(
                                                    SeverityTone::Ok,
                                                    "Confirmed: Added per-user HKCU Run startup entry.",
                                                    "تم التأكيد: أُضيفت قيمة التشغيل التلقائي ضمن HKCU Run.",
                                                )
                                            } else {
                                                StatusBanner::custom(
                                                    SeverityTone::Ok,
                                                    "Confirmed: Removed per-user HKCU Run startup entry.",
                                                    "تم التأكيد: أُزيلت قيمة التشغيل التلقائي من HKCU Run.",
                                                )
                                            };
                                        }
                                        Err(e) => {
                                            self.status_banner = StatusBanner::custom(
                                                SeverityTone::Critical,
                                                format!("Autostart change aborted: {e}"),
                                                format!("تم إحباط تعديل التشغيل التلقائي: {e}"),
                                            );
                                        }
                                    }
                                    self.pending_autostart_confirm = None;
                                }
                                if rtl::button(ui, lang, TextKey::BtnCancel.logical(lang)).clicked() {
                                    self.pending_autostart_confirm = None;
                                    self.status_banner = StatusBanner::custom(
                                        SeverityTone::Neutral,
                                        "Startup registry change cancelled by user.",
                                        "تم إلغاء تعديل سجل التشغيل التلقائي.",
                                    );
                                }
                            });
                        });
                    });
                }

                rtl::checkbox(
                    ui,
                    lang,
                    &mut self.settings.suspend_ui_when_minimized,
                    TextKey::SettingsSuspendMinimized.logical(lang),
                );
                rtl::checkbox_enabled(
                    ui,
                    lang,
                    !safe_mode,
                    &mut self.settings.auto_best_idle_enabled,
                    tr_logical(
                        lang,
                        "Auto-Best-Idle baseline tracking (auto-pauses during games & Safe Mode)",
                        "تتبع أخف حالة سكون تلقائياً للمقارنة قبل وبعد التحسين (يتوقف تلقائياً أثناء اللعب وفي الوضع الآمن)",
                    ),
                );
            });
        });
    }

    fn render_settings_advanced_tail_cards(
        &mut self,
        ui: &mut Ui,
        lang: Language,
        safe_mode: bool,
    ) {
        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    TextKey::SettingsPrivilegeHeading.logical(lang),
                    Palette::ACCENT_CYAN,
                );
                rtl::small(
                    ui,
                    lang,
                    TextKey::SettingsPrivilegeBullet1.logical(lang),
                    Palette::TEXT_SECONDARY,
                );
                rtl::small(
                    ui,
                    lang,
                    TextKey::SettingsPrivilegeBullet2.logical(lang),
                    Palette::TEXT_SECONDARY,
                );
            });
        });

        section_spacer(ui);
        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    TextKey::SettingsCredHeading.logical(lang),
                    Palette::ACCENT_CYAN,
                );
                rtl::label(ui, lang, TextKey::SettingsCredHint.logical(lang));
                rtl::row_wrapped(ui, lang, |ui| {
                    ui.add_enabled(
                        !safe_mode,
                        egui::TextEdit::singleline(&mut self.api_key_editor)
                            .password(true)
                            .desired_width(260.0),
                    );
                    if rtl::button_enabled(
                        ui,
                        lang,
                        !safe_mode,
                        TextKey::SettingsSaveToken.logical(lang),
                    )
                    .clicked()
                    {
                        self.status_banner =
                            match crate::windows::credentials::save_api_token(&self.api_key_editor)
                            {
                                Ok(_) => StatusBanner::custom(
                                    SeverityTone::Ok,
                                    "API key stored in Windows Credential Manager",
                                    "تم حفظ مفتاح API في مدير اعتماد ويندوز",
                                ),
                                Err(e) => StatusBanner::custom(
                                    SeverityTone::Critical,
                                    format!("Credential Manager store failed: {e}"),
                                    format!("فشل حفظ المفتاح في مدير الاعتماد: {e}"),
                                ),
                            };
                        self.api_key_editor.clear();
                    }
                });
            });
        });

        section_spacer(ui);
        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    TextKey::SettingsSelfOverheadHeading.logical(lang),
                    Palette::ACCENT_CYAN,
                );
                if let Some(latest) = self.history.back() {
                    let oh = &latest.self_overhead;
                    let cols = responsive_cols(ui, 200.0, 4);
                    ui.columns(cols, |cols_ui| {
                        let metrics = [
                            format!(
                                "{}: {:.3}%",
                                tr_logical(lang, "Process CPU", "استهلاك المعالج"),
                                oh.app_cpu_pct
                            ),
                            format!(
                                "{}: {:.1} MB",
                                tr_logical(lang, "Working Set", "الذاكرة النشطة"),
                                oh.app_working_set_mb
                            ),
                            format!(
                                "{}: {:.1} MB",
                                tr_logical(lang, "Private Commit", "الذاكرة المحجوزة"),
                                oh.app_private_mb
                            ),
                            format!(
                                "{}: {} KB",
                                tr_logical(lang, "redb Store", "حجم redb"),
                                oh.db_size_kb
                            ),
                        ];
                        for (idx, text) in metrics.iter().enumerate() {
                            let c = &mut cols_ui[idx % cols];
                            subcard_frame(false).show(c, |ui| {
                                rtl::card_scope(ui, lang, |ui| {
                                    rtl::label(ui, lang, text);
                                });
                            });
                        }
                    });
                }
                ui.add_space(4.0);
                rtl::small(
                    ui,
                    lang,
                    &format!(
                        "{}: {:?}",
                        tr_logical(lang, "Startup Initialization Duration", "زمن تهيئة الإقلاع"),
                        self.startup_duration
                    ),
                    Palette::TEXT_MUTED,
                );
            });
        });
    }

    fn get_or_refresh_self_check(&mut self) -> StartupSelfCheckReport {
        let safe_mode = self.settings.effective_safe_mode();
        let pm_opt_in = self.settings.presentmon_live_capture_enabled;
        let smart_auto = self.settings.smart_auto_capture_enabled;
        let cap_state = self.game_detective.live_capture_state;
        let has_validated_provider = self.game_detective.validated_provider.is_some();

        if let Some((ts, cached_safe, cached_pm, cached_auto, cached_cap, ref report)) =
            self.cached_self_check
        {
            let pm_row_ready = report
                .items
                .first()
                .is_some_and(|i| i.state == SelfCheckState::Ready);
            if ts.elapsed() < Duration::from_secs(5)
                && cached_safe == safe_mode
                && cached_pm == pm_opt_in
                && cached_auto == smart_auto
                && cached_cap == cap_state
                && (!has_validated_provider || pm_row_ready)
            {
                return report.clone();
            }
        }

        let db_health = self.store.health_details();
        let policy = RetentionPolicy::from_settings(&self.settings);
        let sess_stats = self.session_store.storage_stats(policy);
        let custom_pm_exists = !self.settings.presentmon_exe_path.trim().is_empty()
            && std::path::Path::new(self.settings.presentmon_exe_path.trim()).is_file();
        let pm_cand_exists = custom_pm_exists || !discover_presentmon_candidates().is_empty();
        let etw_ok = crate::windows::has_etw_trace_permission();

        let report = build_startup_self_check_report(&StartupSelfCheckInput {
            safe_mode,
            presentmon_live_opt_in: pm_opt_in,
            smart_auto_enabled: smart_auto,
            presentmon_provider: self.game_detective.validated_provider.as_ref(),
            presentmon_candidate_exists: pm_cand_exists,
            etw_permitted: etw_ok,
            live_capture_state: cap_state,
            latest_frame: self.history.back(),
            telemetry_db_size_kb: db_health.file_size_kb,
            telemetry_db_rows: db_health.row_count,
            telemetry_db_coverage_hours: db_health.coverage_hours,
            session_count: sess_stats.total_sessions,
            session_max_count: sess_stats.max_sessions,
            session_used_bytes: sess_stats.total_bytes,
            session_max_bytes: sess_stats.max_storage_bytes,
            session_retention_hours: policy.retention_hours,
            session_storage_halted: sess_stats.recording_halted_due_to_storage,
            session_corrupted_count: sess_stats.corrupted_file_count,
        });

        self.cached_self_check = Some((
            std::time::Instant::now(),
            safe_mode,
            pm_opt_in,
            smart_auto,
            cap_state,
            report.clone(),
        ));
        report
    }

    fn render_startup_self_check_card(&mut self, ui: &mut Ui) {
        let lang = self.settings.language;
        let report = self.get_or_refresh_self_check();
        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::subheading(
                        ui,
                        lang,
                        tr_logical(
                            lang,
                            "Startup & Subsystem Self-Check",
                            "الفحص الذاتي لجاهزية النظام والملحقات",
                        ),
                        Palette::ACCENT_CYAN,
                    );
                    rtl::pill(
                        ui,
                        lang,
                        self_check_tone(report.overall),
                        report.overall.label(lang),
                    );
                });
                ui.add_space(4.0);
                let cols = responsive_cols(ui, 260.0, 3);
                for chunk in report.items.chunks(cols) {
                    ui.columns(cols, |cols_ui| {
                        for (idx, item) in chunk.iter().enumerate() {
                            let c = &mut cols_ui[idx];
                            subcard_frame(false).show(c, |ui| {
                                rtl::card_scope(ui, lang, |ui| {
                                    rtl::row_wrapped(ui, lang, |ui| {
                                        let title = match lang {
                                            Language::English => item.title_en,
                                            Language::Arabic => item.title_ar,
                                        };
                                        rtl::strong(ui, lang, title, Palette::TEXT_PRIMARY);
                                        rtl::pill(
                                            ui,
                                            lang,
                                            self_check_tone(item.state),
                                            item.state.label(lang),
                                        );
                                    });
                                    let detail = match lang {
                                        Language::English => &item.detail_en,
                                        Language::Arabic => &item.detail_ar,
                                    };
                                    rtl::small(ui, lang, detail, Palette::TEXT_MUTED);
                                });
                            });
                        }
                    });
                    ui.add_space(4.0);
                }
            });
        });
    }
}

fn self_check_tone(state: SelfCheckState) -> SeverityTone {
    match state {
        SelfCheckState::Ready => SeverityTone::Ok,
        SelfCheckState::Limited => SeverityTone::Info,
        SelfCheckState::PermissionRequired => SeverityTone::Warn,
        SelfCheckState::Unavailable => SeverityTone::Critical,
    }
}

/// Plain-language consumer summary rendered in Simple View on the Crashes & Freezes screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlainIncidentSummary {
    pub what_happened: String,
    pub possible_causes: Vec<String>,
    pub recommended_steps: Vec<String>,
}

/// Converts a forensic [`DiagnosticFinding`] into plain, jargon-free EN/AR cards for ordinary users.
pub fn build_plain_incident_summary(
    inc: &DiagnosticFinding,
    lang: Language,
) -> PlainIncidentSummary {
    let hay = format!(
        "{} {} {}",
        inc.id.to_ascii_lowercase(),
        inc.source.to_ascii_lowercase(),
        inc.title_en.to_ascii_lowercase()
    );

    if hay.contains("kernel-power") || hay.contains("kp41") || hay.contains("41") {
        return match lang {
            Language::English => PlainIncidentSummary {
                what_happened: "Windows restarted unexpectedly without going through a normal shutdown.".into(),
                possible_causes: vec![
                    "A sudden power interruption, loose power cable, or holding the power/reset button.".into(),
                    "A sudden system freeze that forced the PC to restart on its own.".into(),
                    "An unstable graphics driver, overclock, or high CPU/GPU temperature under load.".into(),
                ],
                recommended_steps: vec![
                    "If this only happened once after a power cut or forced reboot, no action is needed.".into(),
                    "If restarts repeat during gaming, update your graphics driver and check CPU/GPU temperatures.".into(),
                    "Check that your power strip and PC power cables are firmly plugged in.".into(),
                ],
            },
            Language::Arabic => PlainIncidentSummary {
                what_happened: "أعاد ويندوز التشغيل بشكل مفاجئ دون إيقاف تشغيل طبيعي.".into(),
                possible_causes: vec![
                    "انقطاع مفاجئ في الكهرباء أو ارتخاء كابل الطاقة أو الضغط المطوّل على زر التشغيل.".into(),
                    "تجمد مفاجئ في النظام أدى إلى إعادة تشغيل الجهاز تلقائياً.".into(),
                    "عدم استقرار في تعريف بطاقة الرسوميات أو كسر سرعة أو ارتفاع حرارة الجهاز تحت الضغط.".into(),
                ],
                recommended_steps: vec![
                    "إذا حدث ذلك مرة واحدة فقط بعد انقطاع كهرباء أو إعادة تشغيل يدوية، فلا حاجة لأي إجراء.".into(),
                    "إذا تكررت إعادة التشغيل أثناء اللعب، حدّث تعريف بطاقة الرسوميات وراقب درجات الحرارة.".into(),
                    "تأكد من ثبات سلك الكهرباء وموصلات الطاقة بشكل جيد.".into(),
                ],
            },
        };
    }

    if hay.contains("tdr")
        || hay.contains("display")
        || hay.contains("nvlddmkm")
        || hay.contains("amdkmdag")
        || hay.contains("gpu")
    {
        return match lang {
            Language::English => PlainIncidentSummary {
                what_happened: "The graphics driver stopped responding briefly and Windows recovered it automatically.".into(),
                possible_causes: vec![
                    "An outdated, corrupted, or newly updated graphics driver.".into(),
                    "Unstable GPU overclocking or undervolting settings.".into(),
                    "High graphics card temperature or a game rendering bug.".into(),
                ],
                recommended_steps: vec![
                    "Install the latest stable graphics driver directly from NVIDIA, AMD, or Intel.".into(),
                    "Reset any custom GPU overclock or undervolt back to default settings.".into(),
                    "Watch GPU temperatures during gameplay in the GPU screen.".into(),
                ],
            },
            Language::Arabic => PlainIncidentSummary {
                what_happened: "توقف تعريف بطاقة الرسوميات عن الاستجابة للحظات ثم استعاده ويندوز تلقائياً.".into(),
                possible_causes: vec![
                    "تعريف بطاقة رسوميات قديم أو غير مستقر بعد تحديث حديث.".into(),
                    "إعدادات كسر سرعة أو خفض فولتية غير مستقرة لبطاقة الرسوميات.".into(),
                    "ارتفاع حرارة بطاقة الرسوميات أو خلل برمجي داخل لعبة معينة.".into(),
                ],
                recommended_steps: vec![
                    "ثبّت أحدث تعريف مستقر لبطاقة الرسوميات من الموقع الرسمي للشركة المصنّعة.".into(),
                    "أعد إعدادات كسر السرعة أو الفولتية لبطاقة الرسوميات إلى الوضع الافتراضي.".into(),
                    "راقب درجة حرارة بطاقة الرسوميات أثناء اللعب من شاشة بطاقة الرسوميات.".into(),
                ],
            },
        };
    }

    if hay.contains("bugcheck") || hay.contains("bsod") || hay.contains("blue") {
        return match lang {
            Language::English => PlainIncidentSummary {
                what_happened: "Windows stopped suddenly with a blue screen to protect your computer from a serious error.".into(),
                possible_causes: vec![
                    "A faulty or outdated hardware driver (graphics, network, or chipset).".into(),
                    "Unstable RAM profile (XMP/EXPO) or CPU overclock.".into(),
                    "A corrupted Windows system file or recent update conflict.".into(),
                ],
                recommended_steps: vec![
                    "Update Windows and install the latest stable graphics and motherboard drivers.".into(),
                    "If blue screens repeat, temporarily test with default RAM/BIOS settings.".into(),
                    "Open Technical Forensic Details below only if you want to share error codes with support.".into(),
                ],
            },
            Language::Arabic => PlainIncidentSummary {
                what_happened: "توقف ويندوز فجأة بشاشة زرقاء لحماية جهازك من خطأ حرج.".into(),
                possible_causes: vec![
                    "تعريف جهاز قديم أو غير متوافق (الرسوميات أو الشبكة أو اللوحة الأم).".into(),
                    "عدم استقرار إعدادات الذاكرة (XMP/EXPO) أو كسر سرعة المعالج.".into(),
                    "ملف نظام تالف أو تعارض بعد تحديث حديث لويندوز.".into(),
                ],
                recommended_steps: vec![
                    "حدّث ويندوز وثبّت أحدث التعريفات المستقرة لبطاقة الرسوميات واللوحة الأم.".into(),
                    "إذا تكررت الشاشة الزرقاء، جرّب العودة مؤقتاً إلى إعدادات الذاكرة والبيوس الافتراضية.".into(),
                    "افتح «التفاصيل التقنية الجنائية» أدناه فقط إذا أردت مشاركة الرموز مع الدعم الفني.".into(),
                ],
            },
        };
    }

    if hay.contains("whea") || hay.contains("hardware") {
        return match lang {
            Language::English => PlainIncidentSummary {
                what_happened: "Windows recorded a hardware error reported by the processor, memory, or motherboard.".into(),
                possible_causes: vec![
                    "Unstable CPU undervolt/overclock or high-speed RAM profile.".into(),
                    "Outdated motherboard BIOS or chipset drivers.".into(),
                    "Excessive temperature or unstable power delivery under heavy load.".into(),
                ],
                recommended_steps: vec![
                    "Reset CPU/RAM overclocks or undervolts to stock defaults and test stability.".into(),
                    "Update your motherboard chipset drivers and check for a newer stable BIOS.".into(),
                    "Keep an eye on CPU and GPU temperatures under heavy workloads.".into(),
                ],
            },
            Language::Arabic => PlainIncidentSummary {
                what_happened: "سجّل ويندوز خطأً في العتاد صادراً عن المعالج أو الذاكرة أو اللوحة الأم.".into(),
                possible_causes: vec![
                    "كسر سرعة أو خفض فولتية غير مستقر للمعالج أو تردد ذاكرة غير مستقر.".into(),
                    "إصدار BIOS قديم للوحة الأم أو تعريفات شرائح قديمة.".into(),
                    "ارتفاع كبير في الحرارة أو عدم استقرار الطاقة تحت الحمل العالي.".into(),
                ],
                recommended_steps: vec![
                    "أعد إعدادات المعالج والذاكرة إلى الوضع الافتراضي واختبر استقرار الجهاز.".into(),
                    "حدّث تعريفات شرائح اللوحة الأم وتحقق من توفر تحديث BIOS مستقر.".into(),
                    "راقب درجات حرارة المعالج والبطاقة أثناء الضغط العالي.".into(),
                ],
            },
        };
    }

    // Generic plain-language fallback for application crashes, hangs, or other incidents
    let title = match lang {
        Language::English => &inc.title_en,
        Language::Arabic => &inc.title_ar,
    };
    match lang {
        Language::English => PlainIncidentSummary {
            what_happened: format!("Windows recorded a stability incident: {title}."),
            possible_causes: vec![
                "An application or background driver stopped responding unexpectedly.".into(),
                "Temporary memory pressure or a recent software/driver update.".into(),
            ],
            recommended_steps: vec![
                "Update the affected app and your main Windows/graphics drivers.".into(),
                "Restart your PC if the problem continues, and expand Technical Forensic Details if you need error codes.".into(),
            ],
        },
        Language::Arabic => PlainIncidentSummary {
            what_happened: format!("سجّل ويندوز حادثة عدم استقرار في النظام: {title}."),
            possible_causes: vec![
                "توقف أحد التطبيقات أو التعريفات في الخلفية عن الاستجابة بشكل مفاجئ.".into(),
                "ضغط مؤقت على الذاكرة أو تعارض بعد تحديث حديث لبرنامج أو تعريف.".into(),
            ],
            recommended_steps: vec![
                "حدّث التطبيق المعني وتأكد من تحديث تعريفات ويندوز وبطاقة الرسوميات.".into(),
                "أعد تشغيل الجهاز إذا استمرت المشكلة، وافتح «التفاصيل التقنية الجنائية» عند الحاجة للرموز التفصيلية.".into(),
            ],
        },
    }
}

fn windows_boot_uptime_secs() -> u64 {
    #[cfg(windows)]
    {
        unsafe { windows::Win32::System::SystemInformation::GetTickCount64() / 1000 }
    }
    #[cfg(not(windows))]
    {
        0
    }
}

fn report_path(file: &str) -> std::path::PathBuf {
    let dir = crate::settings::app_data_directory().join("reports");
    let _ = std::fs::create_dir_all(&dir);
    dir.join(file)
}

impl Drop for PcDetectiveApp {
    fn drop(&mut self) {
        if let Some(cancel) = self.ping_cancel.take() {
            cancel.store(true, std::sync::atomic::Ordering::Release);
        }
        self.game_detective.stop_live_capture();
        self.sync_game_session_persistence(true);
        if !self.headless_test_mode
            && !self.ephemeral_lang_override
            && self.settings != self.last_saved_settings
        {
            let _ = self.settings.save_to_disk();
        }
        let _ = self
            .channels
            .cmd_tx
            .send_timeout(CollectorCommand::Shutdown, Duration::from_secs(2));
        if let Some(worker) = self.channels.worker_handle.take() {
            let _ = worker.join();
        }
    }
}
