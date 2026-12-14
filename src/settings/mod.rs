use serde::{Deserialize, Serialize};
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static SETTINGS_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn write_atomic_settings_file(
    dir: &std::path::Path,
    target: &std::path::Path,
    bytes: &[u8],
) -> std::io::Result<()> {
    let seq = SETTINGS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let temporary = dir.join(format!("settings.json.tmp.{}.{seq}", std::process::id()));
    let write_res = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&temporary)?;
        f.write_all(bytes)?;
        f.flush()?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&temporary);
        return Err(err);
    }
    if let Err(err) = pcdx_recovery::keystore::atomic_replace_file(&temporary, target) {
        let _ = std::fs::remove_file(&temporary);
        return Err(std::io::Error::other(err));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum PerformanceMode {
    /// Minimal CPU (<0.3%), slower polling, 24/7 crash blackbox recording
    Eco,
    /// Standard diagnostic intervals (2s CPU/RAM/GPU, 3s Temp, 5s Disk/Proc)
    #[default]
    Balanced,
    /// High-resolution 500ms-1s polling + extended process handle/fault inspection
    DeepDiagnostic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Language {
    #[default]
    English,
    Arabic,
}

/// V6.5 presentation mode. Both modes render the exact same underlying measurements; Simple View
/// (default) explains them in plain language and tucks raw forensic detail into expandable panels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum UiViewMode {
    #[default]
    Simple,
    Advanced,
}

impl UiViewMode {
    pub fn is_advanced(self) -> bool {
        self == UiViewMode::Advanced
    }

    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (UiViewMode::Simple, Language::English) => "Simple View",
            (UiViewMode::Simple, Language::Arabic) => "العرض المبسط",
            (UiViewMode::Advanced, Language::English) => "Advanced View",
            (UiViewMode::Advanced, Language::Arabic) => "العرض المتقدم",
        }
    }

    pub fn toggled(self) -> Self {
        match self {
            UiViewMode::Simple => UiViewMode::Advanced,
            UiViewMode::Advanced => UiViewMode::Simple,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SamplingIntervals {
    pub cpu_ram_gpu: Duration,
    pub temperatures: Duration,
    pub disk_and_processes: Duration,
    pub db_flush_batch: Duration,
    pub ui_repaint_active: Duration,
    pub ui_repaint_minimized: Duration,
}

impl Default for SamplingIntervals {
    fn default() -> Self {
        PerformanceMode::Balanced.intervals()
    }
}

impl PerformanceMode {
    pub fn intervals(&self) -> SamplingIntervals {
        match self {
            PerformanceMode::Eco => SamplingIntervals {
                cpu_ram_gpu: Duration::from_secs(5),
                temperatures: Duration::from_secs(6),
                disk_and_processes: Duration::from_secs(12),
                db_flush_batch: Duration::from_secs(30),
                ui_repaint_active: Duration::from_secs(3),
                ui_repaint_minimized: Duration::from_secs(30),
            },
            PerformanceMode::Balanced => SamplingIntervals {
                cpu_ram_gpu: Duration::from_secs(2),
                temperatures: Duration::from_secs(3),
                disk_and_processes: Duration::from_secs(5),
                db_flush_batch: Duration::from_secs(15),
                ui_repaint_active: Duration::from_secs(2),
                ui_repaint_minimized: Duration::from_secs(15),
            },
            PerformanceMode::DeepDiagnostic => SamplingIntervals {
                cpu_ram_gpu: Duration::from_millis(1000),
                temperatures: Duration::from_millis(1000),
                disk_and_processes: Duration::from_secs(2),
                db_flush_batch: Duration::from_secs(5),
                ui_repaint_active: Duration::from_millis(1000),
                ui_repaint_minimized: Duration::from_secs(10),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub mode: PerformanceMode,
    pub language: Language,
    pub custom_intervals: Option<SamplingIntervals>,
    pub retention_hours: u32,
    pub redact_pii_on_export: bool,
    pub ai_assistant_enabled: bool,
    pub ai_endpoint_url: String,
    #[serde(default)]
    pub allow_remote_ai: bool,
    #[serde(default = "default_ai_model")]
    pub ai_model: String,
    pub suspend_ui_when_minimized: bool,
    #[serde(default = "default_minimize_to_tray_on_close")]
    pub minimize_to_tray_on_close: bool,
    #[serde(default)]
    pub start_with_windows: bool,
    /// R6.5.5 Automatic Before & After lightest-idle baseline tracking (auto-pauses during gaming and in Safe Mode).
    #[serde(default = "default_auto_best_idle_enabled")]
    pub auto_best_idle_enabled: bool,
    #[serde(default = "default_ui_scale")]
    pub ui_scale: f32,
    /// Strict unprivileged read-only mode: disables optional PresentMon import, AI HTTP calls,
    /// background tray persistence, HKCU autostart writes, raw storage IOCTLs, NVML, and external process VM reads.
    #[serde(default)]
    pub safe_mode: bool,
    /// Optional external PresentMon CSV ingestion (%LOCALAPPDATA%\PCDetectiveX\imports\presentmon.csv). Off by default.
    #[serde(default)]
    pub presentmon_import_enabled: bool,
    /// Intel PresentMon console live stdout CSV streaming. Enabled by default on fresh installs;
    /// strictly blocked in Safe Mode and scoped strictly to active game processes.
    #[serde(default = "default_presentmon_live_capture_enabled")]
    pub presentmon_live_capture_enabled: bool,
    /// User-configured path to an existing trusted PresentMon console executable (e.g., PresentMon.exe / PresentMon_x64.exe).
    #[serde(default)]
    pub presentmon_exe_path: String,
    /// Configurable fixed frame-time spike threshold in milliseconds (default 33.34 ms).
    #[serde(default = "default_frame_spike_threshold_ms")]
    pub frame_spike_threshold_ms: f64,
    /// Configurable relative frame-time spike multiplier vs median frame time (default 2.0x).
    #[serde(default = "default_frame_spike_multiplier")]
    pub frame_spike_multiplier: f64,
    /// Minimum additional delta above median frame time in milliseconds to classify stutter spikes (default 12.0 ms).
    #[serde(default = "default_frame_stutter_delta_ms")]
    pub frame_stutter_delta_ms: f64,
    /// Cooldown window (seconds) around Alt+Tab / window focus transitions excluded from focused gameplay FPS (default 1.5 s).
    #[serde(default = "default_focus_transition_cooldown_s")]
    pub focus_transition_cooldown_s: f64,
    /// V6.5 Simple (default) vs Advanced presentation mode.
    #[serde(default)]
    pub view_mode: UiViewMode,
    /// V6.6 Compact/collapsible sidebar mode for lower-resolution laptops.
    #[serde(default)]
    pub sidebar_compact: bool,
    /// V6.10 Persistent Game Session History retention (hours; default 72h = 3 days).
    #[serde(default = "default_game_session_retention_hours")]
    pub game_session_retention_hours: u32,
    /// V6.10 Maximum storage quota across all managed saved game sessions (MiB; default 500 MiB).
    #[serde(default = "default_game_session_max_storage_mib")]
    pub game_session_max_storage_mib: u32,
    /// V6.10 Maximum number of saved game sessions (default 20).
    #[serde(default = "default_game_session_max_count")]
    pub game_session_max_count: usize,
    /// V6.10 Automatically prune expired and oldest unpinned saved sessions when limits are reached.
    #[serde(default = "default_game_session_auto_cleanup")]
    pub game_session_auto_cleanup: bool,
    /// V6.11/R6.5.5 Smart Automatic Game Monitoring: automatically detects supported games and
    /// captures PresentMon FPS + rolling pre/post-event hardware telemetry only while a game runs.
    /// Enabled by default on fresh installs; blocked in Safe Mode; never captures desktop continuously.
    #[serde(default = "default_smart_auto_capture_enabled")]
    pub smart_auto_capture_enabled: bool,
    /// V6.11 Save lightweight summaries (FPS percentiles & hardware aggregates without full frame plots)
    /// when a smart-monitored game session finishes normally without anomalies or crashes.
    #[serde(default = "default_smart_auto_save_lightweight_normal")]
    pub smart_auto_save_lightweight_normal: bool,
    /// V6.15.7 Opt-in manual ICMP Ping & Packet-Loss check. Off by default; blocked in Safe Mode;
    /// never runs automatically on startup or in background polling.
    #[serde(default)]
    pub network_ping_test_enabled: bool,
    /// V6.15.7 Explicit IPv4 destination used ONLY when the user opts in and triggers a manual Ping test.
    #[serde(default = "default_network_ping_target")]
    pub network_ping_target: String,
    /// Native Rust Intel CPU Package DTS temperature sensor (via signed PawnIO IntelMSR when installed).
    /// Zero HWiNFO64 dependency; strictly disabled in Safe Mode; never installs or loads drivers silently.
    #[serde(default = "default_native_cpu_temp_enabled")]
    pub native_cpu_temp_enabled: bool,
    /// Experimental opt-in: automatically start the least-privilege demand-start `PcdxThermalBroker`
    /// service when installed (zero repeated UAC, stops immediately on exit or game/anti-cheat launch).
    /// Defaults to `false` (strictly explicit opt-in).
    #[serde(default)]
    pub native_thermal_broker_enabled: bool,
    /// Optional 100% driverless Windows 11 Energy Meter Interface (EMI / RAPL) CPU Package Power reader.
    /// Measures CPU Package Power (Watts) via inbox `intelppm.sys` / `amdppm.sys`; strictly disabled in Safe Mode.
    #[serde(default)]
    pub emi_cpu_power_enabled: bool,
    /// V6.15.8 Permanent read-only HWiNFO64 Shared Memory CPU Package temperature integration.
    /// Automatically detects HWiNFO64 Shared Memory (`FILE_MAP_READ` only) when enabled; blocked in Safe Mode.
    #[serde(default = "default_hwinfo_cpu_temp_enabled")]
    pub hwinfo_cpu_temp_enabled: bool,
    /// V7 First-Launch permission setup banner dismissed/deferred by the user (non-nagging).
    #[serde(default)]
    pub first_launch_setup_dismissed: bool,
    /// V7 Whether the one-time First-Time Welcome & Quick Setup Guide has been completed/dismissed.
    /// Can always be re-opened manually from Settings.
    #[serde(default)]
    pub welcome_guide_completed: bool,
    /// V7 Whether first-launch monitoring permission setup (`Performance Log Users`) was completed.
    #[serde(default)]
    pub monitoring_setup_completed: bool,
    /// V7 Last UTC timestamp when elevated `Prepare Recovery` / `setup-monitoring` verified Recovery Ready.
    #[serde(default)]
    pub last_verified_recovery_ready_utc: Option<String>,
    /// V7 Read-only non-blocking GitHub Releases update check on startup (strictly blocked in Safe Mode).
    #[serde(default = "default_auto_check_updates")]
    pub auto_check_updates: bool,
    /// V7 GitHub `owner/repo` slug queried by the read-only Releases update checker.
    #[serde(default = "default_github_updates_repo")]
    pub github_updates_repo: String,
    /// Ephemeral override from `--safe-mode` / `PCDX_SAFE_MODE` CLI/env; never persisted into settings.json.
    #[serde(skip)]
    pub runtime_safe_mode_override: bool,
}

fn default_minimize_to_tray_on_close() -> bool {
    true
}

fn default_auto_best_idle_enabled() -> bool {
    true
}

fn default_presentmon_live_capture_enabled() -> bool {
    true
}

fn default_smart_auto_capture_enabled() -> bool {
    true
}

fn default_native_cpu_temp_enabled() -> bool {
    true
}

fn default_hwinfo_cpu_temp_enabled() -> bool {
    true
}

fn default_network_ping_target() -> String {
    String::from("1.1.1.1")
}

fn default_game_session_retention_hours() -> u32 {
    72
}

fn default_game_session_max_storage_mib() -> u32 {
    500
}

fn default_game_session_max_count() -> usize {
    20
}

fn default_game_session_auto_cleanup() -> bool {
    true
}

fn default_smart_auto_save_lightweight_normal() -> bool {
    true
}

fn default_ui_scale() -> f32 {
    1.0
}

fn default_frame_spike_threshold_ms() -> f64 {
    33.34
}

fn default_frame_spike_multiplier() -> f64 {
    2.0
}

fn default_frame_stutter_delta_ms() -> f64 {
    12.0
}

fn default_focus_transition_cooldown_s() -> f64 {
    3.0
}

fn default_auto_check_updates() -> bool {
    true
}

fn default_github_updates_repo() -> String {
    String::from(crate::diagnostics::update_checker::DEFAULT_GITHUB_UPDATES_REPO)
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            mode: PerformanceMode::Balanced,
            language: Language::English,
            custom_intervals: None,
            retention_hours: 48,
            redact_pii_on_export: true,
            ai_assistant_enabled: false, // Disabled by default per security rules
            ai_endpoint_url: String::from("http://127.0.0.1:11434/api/generate"),
            allow_remote_ai: false,
            ai_model: default_ai_model(),
            suspend_ui_when_minimized: true,
            minimize_to_tray_on_close: default_minimize_to_tray_on_close(),
            start_with_windows: false,
            auto_best_idle_enabled: default_auto_best_idle_enabled(),
            ui_scale: 1.0,
            safe_mode: false,
            presentmon_import_enabled: false,
            presentmon_live_capture_enabled: default_presentmon_live_capture_enabled(),
            presentmon_exe_path: String::new(),
            frame_spike_threshold_ms: default_frame_spike_threshold_ms(),
            frame_spike_multiplier: default_frame_spike_multiplier(),
            frame_stutter_delta_ms: default_frame_stutter_delta_ms(),
            focus_transition_cooldown_s: default_focus_transition_cooldown_s(),
            view_mode: UiViewMode::Simple,
            sidebar_compact: false,
            game_session_retention_hours: default_game_session_retention_hours(),
            game_session_max_storage_mib: default_game_session_max_storage_mib(),
            game_session_max_count: default_game_session_max_count(),
            game_session_auto_cleanup: default_game_session_auto_cleanup(),
            smart_auto_capture_enabled: default_smart_auto_capture_enabled(),
            smart_auto_save_lightweight_normal: default_smart_auto_save_lightweight_normal(),
            network_ping_test_enabled: false,
            network_ping_target: default_network_ping_target(),
            native_cpu_temp_enabled: default_native_cpu_temp_enabled(),
            native_thermal_broker_enabled: false,
            emi_cpu_power_enabled: false,
            hwinfo_cpu_temp_enabled: default_hwinfo_cpu_temp_enabled(),
            first_launch_setup_dismissed: false,
            welcome_guide_completed: false,
            monitoring_setup_completed: false,
            last_verified_recovery_ready_utc: None,
            auto_check_updates: default_auto_check_updates(),
            github_updates_repo: default_github_updates_repo(),
            runtime_safe_mode_override: false,
        }
    }
}

impl AppSettings {
    pub fn enable_automatic_session_recording(&mut self) {
        self.presentmon_live_capture_enabled = true;
        self.smart_auto_capture_enabled = true;
        self.smart_auto_save_lightweight_normal = true;
    }

    /// Synchronizes `presentmon_live_capture_enabled = true` whenever `smart_auto_capture_enabled`
    /// is enabled outside Safe Mode so older `settings.json` files or Settings toggles never leave
    /// Games & FPS stuck on "capture not enabled".
    pub fn sync_smart_auto_live_capture(&mut self) {
        if self.smart_auto_capture_enabled && !self.effective_safe_mode() {
            self.presentmon_live_capture_enabled = true;
        }
    }

    pub fn active_intervals(&self) -> SamplingIntervals {
        self.custom_intervals
            .clone()
            .unwrap_or_else(|| self.mode.intervals())
    }

    /// Returns clamped `(min_spike_ms, baseline_multiplier, min_delta_ms)` so corrupt or extreme
    /// user inputs never cause NaNs or division anomalies.
    pub fn sanitized_frame_spike_thresholds(&self) -> (f64, f64, f64) {
        let min_spike_ms = if self.frame_spike_threshold_ms.is_finite() {
            self.frame_spike_threshold_ms.clamp(8.0, 500.0)
        } else {
            default_frame_spike_threshold_ms()
        };
        let multiplier = if self.frame_spike_multiplier.is_finite() {
            self.frame_spike_multiplier.clamp(1.2, 10.0)
        } else {
            default_frame_spike_multiplier()
        };
        let delta_ms = if self.frame_stutter_delta_ms.is_finite() {
            self.frame_stutter_delta_ms.clamp(2.0, 250.0)
        } else {
            default_frame_stutter_delta_ms()
        };
        (min_spike_ms, multiplier, delta_ms)
    }

    /// Returns clamped focus transition cooldown in seconds (`0.2..=10.0`).
    pub fn sanitized_focus_transition_cooldown_s(&self) -> f64 {
        if self.focus_transition_cooldown_s.is_finite() {
            self.focus_transition_cooldown_s.clamp(0.2, 10.0)
        } else {
            default_focus_transition_cooldown_s()
        }
    }

    pub fn effective_safe_mode(&self) -> bool {
        self.safe_mode || self.runtime_safe_mode_override
    }

    pub fn allows_presentmon_import(&self) -> bool {
        self.presentmon_import_enabled && !self.effective_safe_mode()
    }

    pub fn allows_presentmon_live_capture(&self) -> bool {
        self.presentmon_live_capture_enabled && !self.effective_safe_mode()
    }

    pub fn allows_smart_auto_capture(&self) -> bool {
        self.smart_auto_capture_enabled && !self.effective_safe_mode()
    }

    /// Authorizes scoped PresentMon live capture targeting an explicit tracked game PID either
    /// through manual live-capture consent or through opt-in Smart Auto Game Monitoring.
    pub fn allows_scoped_live_capture_for_game(&self, is_smart_auto_game: bool) -> bool {
        !self.effective_safe_mode()
            && (self.presentmon_live_capture_enabled
                || (self.smart_auto_capture_enabled && is_smart_auto_game))
    }

    pub fn allows_ai_network(&self) -> bool {
        self.ai_assistant_enabled && !self.effective_safe_mode()
    }

    pub fn allows_network_ping_test(&self) -> bool {
        self.network_ping_test_enabled && !self.effective_safe_mode()
    }

    pub fn allows_native_cpu_temp(&self) -> bool {
        self.native_cpu_temp_enabled && !self.effective_safe_mode()
    }

    pub fn allows_native_thermal_broker(&self) -> bool {
        self.native_cpu_temp_enabled
            && self.native_thermal_broker_enabled
            && !self.effective_safe_mode()
    }

    pub fn allows_emi_cpu_power(&self) -> bool {
        self.emi_cpu_power_enabled && !self.effective_safe_mode()
    }

    pub fn allows_hwinfo_cpu_temp(&self) -> bool {
        self.hwinfo_cpu_temp_enabled && !self.effective_safe_mode()
    }

    pub fn allows_registry_autostart(&self) -> bool {
        !self.effective_safe_mode()
    }

    pub fn allows_background_tray(&self) -> bool {
        self.minimize_to_tray_on_close && !self.effective_safe_mode()
    }

    pub fn allows_auto_best_idle(&self) -> bool {
        self.auto_best_idle_enabled && !self.effective_safe_mode()
    }

    pub fn effective_retention_hours(&self) -> u32 {
        self.retention_hours.clamp(1, 720)
    }

    pub fn effective_game_session_retention_hours(&self) -> u32 {
        self.game_session_retention_hours.clamp(1, 720)
    }

    pub fn effective_game_session_max_storage_mib(&self) -> u32 {
        self.game_session_max_storage_mib.clamp(50, 4096)
    }

    pub fn effective_game_session_max_storage_bytes(&self) -> u64 {
        (self.effective_game_session_max_storage_mib() as u64) * 1024 * 1024
    }

    pub fn effective_game_session_max_count(&self) -> usize {
        self.game_session_max_count.clamp(1, 200)
    }
}

/// Writable per-user application data path on Windows; never the CWD or Program Files.
pub fn app_data_directory() -> std::path::PathBuf {
    // Explicit override (benchmarks, tests, portable use). Never set implicitly.
    if let Some(dir) = std::env::var_os("PCDX_DATA_DIR").filter(|v| !v.is_empty()) {
        return std::path::PathBuf::from(dir);
    }
    // Portable isolated test mode: if `portable_data_dir.marker` exists next to the executable,
    // route all telemetry, logs, sessions, and settings into `<exe_dir>\test_data` so a portable
    // test build never touches or locks the user's real `%LOCALAPPDATA%\PCDetectiveX\data`.
    if let Some(exe_dir) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(std::path::Path::to_path_buf))
    {
        if exe_dir.join("portable_data_dir.marker").is_file() {
            return exe_dir.join("test_data");
        }
    }
    directories::ProjectDirs::from("", "", "PCDetectiveX")
        .map(|p| p.data_local_dir().to_path_buf())
        .unwrap_or_else(|| std::env::temp_dir().join("PCDetectiveX"))
}

/// Result of loading `settings.json`, capturing non-fatal recovery details when a file
/// has UTF-8 BOM, partial keys, or malformed fields.
#[derive(Debug, Clone, PartialEq)]
pub struct SettingsLoadReport {
    pub settings: AppSettings,
    pub warning_en: Option<String>,
    pub warning_ar: Option<String>,
    pub recovered_partially: bool,
}

fn strip_utf8_bom_and_ws(raw: &str) -> &str {
    raw.trim_start_matches('\u{FEFF}').trim()
}

fn parse_mode_lenient(v: &serde_json::Value) -> Option<PerformanceMode> {
    if let Ok(m) = serde_json::from_value::<PerformanceMode>(v.clone()) {
        return Some(m);
    }
    let s = v.as_str()?.trim().to_ascii_lowercase();
    match s.as_str() {
        "eco" => Some(PerformanceMode::Eco),
        "balanced" => Some(PerformanceMode::Balanced),
        "deep" | "deepdiagnostic" | "deep_diagnostic" => Some(PerformanceMode::DeepDiagnostic),
        _ => None,
    }
}

fn parse_lang_lenient(v: &serde_json::Value) -> Option<Language> {
    if let Ok(l) = serde_json::from_value::<Language>(v.clone()) {
        return Some(l);
    }
    let s = v.as_str()?.trim().to_ascii_lowercase();
    match s.as_str() {
        "english" | "en" => Some(Language::English),
        "arabic" | "ar" => Some(Language::Arabic),
        _ => None,
    }
}

fn parse_view_mode_lenient(v: &serde_json::Value) -> Option<UiViewMode> {
    if let Ok(vm) = serde_json::from_value::<UiViewMode>(v.clone()) {
        return Some(vm);
    }
    let s = v.as_str()?.trim().to_ascii_lowercase();
    match s.as_str() {
        "simple" | "beginner" | "basic" => Some(UiViewMode::Simple),
        "advanced" | "expert" | "forensic" => Some(UiViewMode::Advanced),
        _ => None,
    }
}

fn decode_map_field<T: serde::de::DeserializeOwned>(
    map: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    dest: &mut T,
    bad_keys: &mut Vec<String>,
) {
    if let Some(val) = map.get(key) {
        match serde_json::from_value::<T>(val.clone()) {
            Ok(parsed) => *dest = parsed,
            Err(_) => bad_keys.push(key.to_owned()),
        }
    }
}

fn scan_malformed_json_token<'a>(raw: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let pos = raw.find(&needle)?;
    let after_key = &raw[pos + needle.len()..];
    let colon = after_key.find(':')?;
    Some(after_key[colon + 1..].trim_start())
}

fn extract_raw_bool(raw: &str, key: &str) -> Option<bool> {
    let rest = scan_malformed_json_token(raw, key)?;
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn extract_raw_string(raw: &str, key: &str) -> Option<String> {
    let rest = scan_malformed_json_token(raw, key)?;
    if !rest.starts_with('"') {
        return None;
    }
    let inner = &rest[1..];
    let mut out = String::new();
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            match ch {
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            }
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Some(out);
        } else if ch == '\n' || ch == '\r' {
            return None;
        } else {
            out.push(ch);
        }
    }
    None
}

fn extract_raw_f64(raw: &str, key: &str) -> Option<f64> {
    let rest = scan_malformed_json_token(raw, key)?;
    let token: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || matches!(c, '.' | '-' | '+' | 'e' | 'E'))
        .collect();
    token.parse::<f64>().ok().filter(|v| v.is_finite())
}

fn extract_raw_u32(raw: &str, key: &str) -> Option<u32> {
    let rest = scan_malformed_json_token(raw, key)?;
    let token: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    token.parse::<u32>().ok()
}

impl AppSettings {
    /// Clamps numeric thresholds & quotas to safe bounds without mutating valid opt-in toggles.
    pub fn sanitize_bounds(&mut self) {
        if !self.ui_scale.is_finite() {
            self.ui_scale = default_ui_scale();
        } else {
            self.ui_scale = self.ui_scale.clamp(0.75, 1.5);
        }
        if !self.frame_spike_threshold_ms.is_finite() || self.frame_spike_threshold_ms <= 0.0 {
            self.frame_spike_threshold_ms = default_frame_spike_threshold_ms();
        } else {
            self.frame_spike_threshold_ms = self.frame_spike_threshold_ms.clamp(1.0, 5000.0);
        }
        if !self.frame_spike_multiplier.is_finite() || self.frame_spike_multiplier <= 1.0 {
            self.frame_spike_multiplier = default_frame_spike_multiplier();
        } else {
            self.frame_spike_multiplier = self.frame_spike_multiplier.clamp(1.1, 20.0);
        }
        if !self.frame_stutter_delta_ms.is_finite() || self.frame_stutter_delta_ms <= 0.0 {
            self.frame_stutter_delta_ms = default_frame_stutter_delta_ms();
        } else {
            self.frame_stutter_delta_ms = self.frame_stutter_delta_ms.clamp(1.0, 1000.0);
        }
        if !self.focus_transition_cooldown_s.is_finite() || self.focus_transition_cooldown_s < 0.0 {
            self.focus_transition_cooldown_s = default_focus_transition_cooldown_s();
        } else {
            self.focus_transition_cooldown_s = self.focus_transition_cooldown_s.clamp(0.2, 10.0);
        }
        if self.ai_endpoint_url.trim().is_empty() {
            self.ai_endpoint_url = String::from("http://127.0.0.1:11434/api/generate");
        }
        if self.ai_model.trim().is_empty() {
            self.ai_model = default_ai_model();
        }
        if self.network_ping_target.trim().is_empty() {
            self.network_ping_target = default_network_ping_target();
        }
        let repo_trimmed = self.github_updates_repo.trim();
        if repo_trimmed.is_empty()
            || repo_trimmed.eq_ignore_ascii_case("pc-detective-x/pc-detective-x")
        {
            self.github_updates_repo = default_github_updates_repo();
        }
        self.retention_hours = self.effective_retention_hours();
        self.game_session_retention_hours = self.effective_game_session_retention_hours();
        self.game_session_max_storage_mib = self.effective_game_session_max_storage_mib();
        self.game_session_max_count = self.effective_game_session_max_count();
        self.sync_smart_auto_live_capture();
    }

    /// Parses settings text with full UTF-8 BOM stripping, partial JSON field preservation,
    /// and key-level recovery so unrelated malformed entries never silently disable
    /// Smart Auto Capture or PresentMon opt-ins.
    pub fn from_json_str_with_report(raw: &str) -> SettingsLoadReport {
        let had_bom = raw.starts_with('\u{FEFF}');
        let clean = strip_utf8_bom_and_ws(raw);
        if clean.is_empty() {
            return SettingsLoadReport {
                settings: Self::default(),
                warning_en: Some(
                    "settings.json was empty; initialized safe default settings.".to_owned(),
                ),
                warning_ar: Some(
                    "كان ملف الإعدادات settings.json فارغاً؛ تم اعتماد الإعدادات الافتراضية الآمنة."
                        .to_owned(),
                ),
                recovered_partially: true,
            };
        }

        if let Ok(mut full) = serde_json::from_str::<Self>(clean) {
            full.sanitize_bounds();
            let _ = had_bom;
            return SettingsLoadReport {
                settings: full,
                warning_en: None,
                warning_ar: None,
                recovered_partially: false,
            };
        }

        // Field-by-field recovery when JSON is valid Object syntax but contains unknown/invalid values.
        let mut recovered = Self::default();
        let mut bad_keys = Vec::new();
        if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(clean)
        {
            if let Some(v) = map.get("mode") {
                match parse_mode_lenient(v) {
                    Some(m) => recovered.mode = m,
                    None => bad_keys.push("mode".to_owned()),
                }
            }
            if let Some(v) = map.get("language") {
                match parse_lang_lenient(v) {
                    Some(l) => recovered.language = l,
                    None => bad_keys.push("language".to_owned()),
                }
            }
            if let Some(v) = map.get("view_mode") {
                match parse_view_mode_lenient(v) {
                    Some(vm) => recovered.view_mode = vm,
                    None => bad_keys.push("view_mode".to_owned()),
                }
            }
            decode_map_field(
                &map,
                "custom_intervals",
                &mut recovered.custom_intervals,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "retention_hours",
                &mut recovered.retention_hours,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "redact_pii_on_export",
                &mut recovered.redact_pii_on_export,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "ai_assistant_enabled",
                &mut recovered.ai_assistant_enabled,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "ai_endpoint_url",
                &mut recovered.ai_endpoint_url,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "allow_remote_ai",
                &mut recovered.allow_remote_ai,
                &mut bad_keys,
            );
            decode_map_field(&map, "ai_model", &mut recovered.ai_model, &mut bad_keys);
            decode_map_field(
                &map,
                "suspend_ui_when_minimized",
                &mut recovered.suspend_ui_when_minimized,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "minimize_to_tray_on_close",
                &mut recovered.minimize_to_tray_on_close,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "start_with_windows",
                &mut recovered.start_with_windows,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "auto_best_idle_enabled",
                &mut recovered.auto_best_idle_enabled,
                &mut bad_keys,
            );
            decode_map_field(&map, "ui_scale", &mut recovered.ui_scale, &mut bad_keys);
            decode_map_field(&map, "safe_mode", &mut recovered.safe_mode, &mut bad_keys);
            decode_map_field(
                &map,
                "presentmon_import_enabled",
                &mut recovered.presentmon_import_enabled,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "presentmon_live_capture_enabled",
                &mut recovered.presentmon_live_capture_enabled,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "presentmon_exe_path",
                &mut recovered.presentmon_exe_path,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "frame_spike_threshold_ms",
                &mut recovered.frame_spike_threshold_ms,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "frame_spike_multiplier",
                &mut recovered.frame_spike_multiplier,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "frame_stutter_delta_ms",
                &mut recovered.frame_stutter_delta_ms,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "focus_transition_cooldown_s",
                &mut recovered.focus_transition_cooldown_s,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "sidebar_compact",
                &mut recovered.sidebar_compact,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "game_session_retention_hours",
                &mut recovered.game_session_retention_hours,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "game_session_max_storage_mib",
                &mut recovered.game_session_max_storage_mib,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "game_session_max_count",
                &mut recovered.game_session_max_count,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "game_session_auto_cleanup",
                &mut recovered.game_session_auto_cleanup,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "smart_auto_capture_enabled",
                &mut recovered.smart_auto_capture_enabled,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "smart_auto_save_lightweight_normal",
                &mut recovered.smart_auto_save_lightweight_normal,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "network_ping_test_enabled",
                &mut recovered.network_ping_test_enabled,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "network_ping_target",
                &mut recovered.network_ping_target,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "native_cpu_temp_enabled",
                &mut recovered.native_cpu_temp_enabled,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "native_thermal_broker_enabled",
                &mut recovered.native_thermal_broker_enabled,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "emi_cpu_power_enabled",
                &mut recovered.emi_cpu_power_enabled,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "hwinfo_cpu_temp_enabled",
                &mut recovered.hwinfo_cpu_temp_enabled,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "first_launch_setup_dismissed",
                &mut recovered.first_launch_setup_dismissed,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "welcome_guide_completed",
                &mut recovered.welcome_guide_completed,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "monitoring_setup_completed",
                &mut recovered.monitoring_setup_completed,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "last_verified_recovery_ready_utc",
                &mut recovered.last_verified_recovery_ready_utc,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "auto_check_updates",
                &mut recovered.auto_check_updates,
                &mut bad_keys,
            );
            decode_map_field(
                &map,
                "github_updates_repo",
                &mut recovered.github_updates_repo,
                &mut bad_keys,
            );
            recovered.sanitize_bounds();
            let (warn_en, warn_ar) = if bad_keys.is_empty() {
                (None, None)
            } else {
                let joined = bad_keys.join(", ");
                (
                    Some(format!(
                        "Recovered settings.json safely; invalid field(s) [{joined}] used defaults while preserving valid opt-ins."
                    )),
                    Some(format!(
                        "تم استرداد ملف الإعدادات بأمان؛ استخدمت الحقول غير الصالحة [{joined}] القيم الافتراضية مع الحفاظ على خياراتك المفعّلة."
                    )),
                )
            };
            return SettingsLoadReport {
                settings: recovered,
                warning_en: warn_en,
                warning_ar: warn_ar,
                recovered_partially: !bad_keys.is_empty(),
            };
        }

        // Fallback scalar scan when JSON syntax itself is damaged/truncated:
        // still preserve recognizable Smart Auto, PresentMon, language, view, and retention choices.
        if let Some(b) = extract_raw_bool(clean, "smart_auto_capture_enabled") {
            recovered.smart_auto_capture_enabled = b;
        }
        if let Some(b) = extract_raw_bool(clean, "auto_best_idle_enabled") {
            recovered.auto_best_idle_enabled = b;
        }
        if let Some(b) = extract_raw_bool(clean, "minimize_to_tray_on_close") {
            recovered.minimize_to_tray_on_close = b;
        }
        if let Some(b) = extract_raw_bool(clean, "smart_auto_save_lightweight_normal") {
            recovered.smart_auto_save_lightweight_normal = b;
        }
        if let Some(b) = extract_raw_bool(clean, "presentmon_live_capture_enabled") {
            recovered.presentmon_live_capture_enabled = b;
        }
        if let Some(b) = extract_raw_bool(clean, "presentmon_import_enabled") {
            recovered.presentmon_import_enabled = b;
        }
        if let Some(b) = extract_raw_bool(clean, "safe_mode") {
            recovered.safe_mode = b;
        }
        if let Some(b) = extract_raw_bool(clean, "redact_pii_on_export") {
            recovered.redact_pii_on_export = b;
        }
        if let Some(b) = extract_raw_bool(clean, "game_session_auto_cleanup") {
            recovered.game_session_auto_cleanup = b;
        }
        if let Some(b) = extract_raw_bool(clean, "sidebar_compact") {
            recovered.sidebar_compact = b;
        }
        if let Some(b) = extract_raw_bool(clean, "native_cpu_temp_enabled") {
            recovered.native_cpu_temp_enabled = b;
        }
        if let Some(b) = extract_raw_bool(clean, "native_thermal_broker_enabled") {
            recovered.native_thermal_broker_enabled = b;
        }
        if let Some(b) = extract_raw_bool(clean, "emi_cpu_power_enabled") {
            recovered.emi_cpu_power_enabled = b;
        }
        if let Some(b) = extract_raw_bool(clean, "hwinfo_cpu_temp_enabled") {
            recovered.hwinfo_cpu_temp_enabled = b;
        }
        if let Some(b) = extract_raw_bool(clean, "first_launch_setup_dismissed") {
            recovered.first_launch_setup_dismissed = b;
        }
        if let Some(b) = extract_raw_bool(clean, "welcome_guide_completed") {
            recovered.welcome_guide_completed = b;
        }
        if let Some(b) = extract_raw_bool(clean, "monitoring_setup_completed") {
            recovered.monitoring_setup_completed = b;
        }
        if let Some(s) = extract_raw_string(clean, "last_verified_recovery_ready_utc") {
            if !s.trim().is_empty() {
                recovered.last_verified_recovery_ready_utc = Some(s);
            }
        }
        if let Some(b) = extract_raw_bool(clean, "auto_check_updates") {
            recovered.auto_check_updates = b;
        }
        if let Some(s) = extract_raw_string(clean, "github_updates_repo") {
            recovered.github_updates_repo = s;
        }
        if let Some(s) = extract_raw_string(clean, "presentmon_exe_path") {
            recovered.presentmon_exe_path = s;
        }
        if let Some(s) = extract_raw_string(clean, "language") {
            if let Some(l) = parse_lang_lenient(&serde_json::Value::String(s)) {
                recovered.language = l;
            }
        }
        if let Some(s) = extract_raw_string(clean, "view_mode") {
            if let Some(vm) = parse_view_mode_lenient(&serde_json::Value::String(s)) {
                recovered.view_mode = vm;
            }
        }
        if let Some(s) = extract_raw_string(clean, "mode") {
            if let Some(m) = parse_mode_lenient(&serde_json::Value::String(s)) {
                recovered.mode = m;
            }
        }
        if let Some(v) = extract_raw_f64(clean, "frame_spike_threshold_ms") {
            recovered.frame_spike_threshold_ms = v;
        }
        if let Some(v) = extract_raw_f64(clean, "frame_spike_multiplier") {
            recovered.frame_spike_multiplier = v;
        }
        if let Some(v) = extract_raw_f64(clean, "frame_stutter_delta_ms") {
            recovered.frame_stutter_delta_ms = v;
        }
        if let Some(v) = extract_raw_u32(clean, "retention_hours") {
            recovered.retention_hours = v;
        }
        if let Some(v) = extract_raw_u32(clean, "game_session_retention_hours") {
            recovered.game_session_retention_hours = v;
        }
        if let Some(v) = extract_raw_u32(clean, "game_session_max_storage_mib") {
            recovered.game_session_max_storage_mib = v;
        }
        if let Some(v) = extract_raw_u32(clean, "game_session_max_count") {
            recovered.game_session_max_count = v as usize;
        }
        recovered.sanitize_bounds();

        SettingsLoadReport {
            settings: recovered,
            warning_en: Some(
                "Malformed JSON syntax detected in settings.json; recovered intact settings including Smart Auto/PresentMon flags without silent reset."
                    .to_owned(),
            ),
            warning_ar: Some(
                "تم رصد خطأ صياغي في ملف settings.json؛ جرى استرداد الخيارات السليمة بما في ذلك المراقبة الذكية وPresentMon دون تصفير صامت."
                    .to_owned(),
            ),
            recovered_partially: true,
        }
    }

    pub fn load_from_disk_with_report() -> SettingsLoadReport {
        let dir = app_data_directory();
        let path = dir.join("settings.json");
        match std::fs::read(&path) {
            Ok(bytes) => {
                let raw = String::from_utf8_lossy(&bytes);
                let report = Self::from_json_str_with_report(&raw);
                if report.recovered_partially {
                    let ts = chrono::Utc::now().timestamp_millis();
                    let backup = dir.join(format!("settings.json.corrupt_backup.{ts}"));
                    if !backup.exists() {
                        let _ = std::fs::copy(&path, &backup);
                    }
                    if let Some(ref w) = report.warning_en {
                        tracing::warn!("{w}");
                        crate::windows::write_startup_diagnostic_log(&dir, "WARN", w);
                    }
                }
                report
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => SettingsLoadReport {
                settings: Self::default(),
                warning_en: None,
                warning_ar: None,
                recovered_partially: false,
            },
            Err(e) => {
                let msg_en = format!("Unable to read settings.json ({e}); using defaults cleanly.");
                let msg_ar =
                    format!("تعذر قراءة ملف settings.json ({e})؛ تم استخدام الإعدادات الافتراضية.");
                crate::windows::write_startup_diagnostic_log(&dir, "WARN", &msg_en);
                SettingsLoadReport {
                    settings: Self::default(),
                    warning_en: Some(msg_en),
                    warning_ar: Some(msg_ar),
                    recovered_partially: true,
                }
            }
        }
    }

    pub fn load_from_disk() -> Self {
        Self::load_from_disk_with_report().settings
    }

    pub fn save_to_dir(&self, dir: &std::path::Path) -> std::io::Result<()> {
        std::fs::create_dir_all(dir)?;
        let mut sanitized = self.clone();
        sanitized.sanitize_bounds();
        let json = serde_json::to_vec_pretty(&sanitized).map_err(std::io::Error::other)?;
        // Crash-safe write: unique temp file + flush + sync_all + write-through atomic replace.
        write_atomic_settings_file(dir, &dir.join("settings.json"), &json)?;
        Ok(())
    }

    pub fn save_to_disk(&self) -> std::io::Result<()> {
        let dir = app_data_directory();
        self.save_to_dir(&dir)
    }

    /// Applies an authorized installer/uninstaller change to `native_thermal_broker_enabled`
    /// (and `native_cpu_temp_enabled` when enabling) inside `dir\settings.json` WITHOUT
    /// overwriting any unrelated user preferences, including unknown/custom JSON fields.
    pub fn configure_authorized_thermal_broker_in_dir(
        dir: &std::path::Path,
        enable: bool,
    ) -> std::io::Result<Self> {
        let path = dir.join("settings.json");

        match std::fs::read(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !enable {
                    return Ok(Self::default());
                }
                std::fs::create_dir_all(dir)?;
                let settings = Self {
                    native_cpu_temp_enabled: true,
                    native_thermal_broker_enabled: true,
                    ..Self::default()
                };
                settings.save_to_dir(dir)?;
                Ok(settings)
            }
            Err(e) => Err(e),
            Ok(bytes) => {
                std::fs::create_dir_all(dir)?;
                let raw = String::from_utf8_lossy(&bytes);
                let clean = strip_utf8_bom_and_ws(&raw);
                if let Ok(serde_json::Value::Object(mut map)) =
                    serde_json::from_str::<serde_json::Value>(clean)
                {
                    if enable {
                        map.insert(
                            "native_cpu_temp_enabled".to_owned(),
                            serde_json::Value::Bool(true),
                        );
                        map.insert(
                            "native_thermal_broker_enabled".to_owned(),
                            serde_json::Value::Bool(true),
                        );
                    } else {
                        map.insert(
                            "native_thermal_broker_enabled".to_owned(),
                            serde_json::Value::Bool(false),
                        );
                    }
                    let json = serde_json::to_vec_pretty(&serde_json::Value::Object(map))
                        .map_err(std::io::Error::other)?;
                    write_atomic_settings_file(dir, &path, &json)?;
                    let parsed_text = String::from_utf8_lossy(&json);
                    let report = Self::from_json_str_with_report(&parsed_text);
                    Ok(report.settings)
                } else {
                    let report = Self::from_json_str_with_report(&raw);
                    if report.recovered_partially {
                        let ts = chrono::Utc::now().timestamp_millis();
                        let backup = dir.join(format!("settings.json.corrupt_backup.{ts}"));
                        if !backup.exists() {
                            let _ = std::fs::copy(&path, &backup);
                        }
                    }
                    let mut settings = report.settings;
                    if enable {
                        settings.native_cpu_temp_enabled = true;
                        settings.native_thermal_broker_enabled = true;
                    } else {
                        settings.native_thermal_broker_enabled = false;
                    }
                    settings.save_to_dir(dir)?;
                    Ok(settings)
                }
            }
        }
    }

    /// Headless helper entry point applying `configure_authorized_thermal_broker_in_dir`
    /// to the active `app_data_directory()` (`PCDX_DATA_DIR`, `portable_data_dir.marker`, or LocalAppData).
    pub fn configure_authorized_thermal_broker(enable: bool) -> std::io::Result<Self> {
        let dir = app_data_directory();
        Self::configure_authorized_thermal_broker_in_dir(&dir, enable)
    }
}

fn default_ai_model() -> String {
    "llama3.2".to_owned()
}

/// Parses `--minimized`, `--tray`, or `--start-minimized` from CLI arguments (case-insensitive)
/// so Windows startup entries launch PC Detective silently in the system tray without popping up a window.
pub fn parse_start_minimized_from_args<I, S>(args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    args.into_iter().any(|arg| {
        let trimmed = arg.as_ref().trim();
        trimmed.eq_ignore_ascii_case("--minimized")
            || trimmed.eq_ignore_ascii_case("--tray")
            || trimmed.eq_ignore_ascii_case("--start-minimized")
    })
}
