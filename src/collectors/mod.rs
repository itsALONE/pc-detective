use crate::settings::AppSettings;
use crate::storage::TelemetryStore;
use crate::windows::disk_latency::DiskLatencySample;
use crate::windows::hwinfo_shm::{
    detect_installed_hwinfo, poll_hwinfo_cpu_package_temp, HwinfoInstallInfo, HwinfoProviderState,
    HwinfoStatusSnapshot,
};
use crate::windows::native_cpu_sensor::{
    select_preferred_cpu_temp_metric, NativeCpuSensorState, NativeCpuSensorStatusSnapshot,
    NativeCpuTempProvider,
};
use crate::windows::network::{NetworkTelemetrySample, WindowsNetworkSampler};
use crate::windows::{
    is_process_elevated, query_motherboard_and_bios, query_private_bytes,
    query_recent_windows_events_with_meta, query_windows_memory_details, HardwareInventory,
    SensorAvailability, SourcedMetric, StorageSmartHealth, SystemMemoryDetails,
    WindowsEventQueryMetadata, WindowsSystemEvent,
};
use crossbeam_channel::{Receiver, Sender};
use nvml_wrapper::Nvml;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use sysinfo::{Components, DiskKind, Disks, Pid, ProcessRefreshKind, ProcessesToUpdate, System};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuTelemetry {
    pub model_name: String,
    pub utilization_pct: SourcedMetric<u32>,
    pub temperature_c: SourcedMetric<u32>,
    pub vram_used_mb: SourcedMetric<u64>,
    /// VRAM belonging only to this application, NOT total system VRAM.
    pub dxgi_process_vram_mb: SourcedMetric<u64>,
    pub vram_total_mb: SourcedMetric<u64>,
    pub power_draw_w: SourcedMetric<f32>,
    pub core_clock_mhz: SourcedMetric<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProcessLeakAssessment {
    /// Insufficient observation window (< 3.0 min or < 12 samples)
    InsufficientEvidence,
    /// Stable or decreasing memory usage over observation window
    Stable,
    /// Elevated growth during transient burst, project load, or warming (duration < 8 min or R² moderate)
    SuspectedGrowth,
    /// Sustained upward trend over >= 8 minutes with R² >= 0.80, slope >= 15 MB/min, and continued growth in the recent half
    SustainedGrowth,
}

fn default_leak_assessment() -> ProcessLeakAssessment {
    ProcessLeakAssessment::InsufficientEvidence
}

/// Minimum time window of process memory samples retained for regression analysis (20 minutes, covering >= 15 min).
pub const PROCESS_MEMORY_RETENTION_MINS: f64 = 20.0;
/// Hard cap on retained samples per process (600 samples * 16 bytes = 9.6 KB max per process).
/// Polling rates faster than 2s trigger time-uniform compaction so the full 20-minute time span
/// is preserved within this memory budget without dropping historical bounds.
pub const MAX_PROCESS_MEMORY_SAMPLES: usize = 600;

/// Appends a new `(elapsed_minutes, private_mb)` sample to process history,
/// maintaining sorted timestamp order, applying bounded timestamp-based retention
/// (purging samples older than `retention_mins`), and using time-uniform compaction
/// if total count exceeds `max_samples` so time coverage is preserved.
pub fn record_process_memory_sample(
    history: &mut Vec<(f64, f64)>,
    elapsed_min: f64,
    private_mb: f64,
    retention_mins: f64,
    max_samples: usize,
) {
    // Maintain sorted timestamp order and merge duplicate timestamps
    if let Some(last) = history.last_mut() {
        if (elapsed_min - last.0).abs() < 1e-9 {
            last.1 = private_mb;
        } else if elapsed_min > last.0 {
            history.push((elapsed_min, private_mb));
        } else {
            let idx = history.partition_point(|&(t, _)| t < elapsed_min);
            if idx < history.len() && (history[idx].0 - elapsed_min).abs() < 1e-9 {
                history[idx].1 = private_mb;
            } else {
                history.insert(idx, (elapsed_min, private_mb));
            }
        }
    } else {
        history.push((elapsed_min, private_mb));
    }

    // Bounded timestamp-based retention: purge samples older than (latest_t - retention_mins)
    let latest_t = history.last().map(|&(t, _)| t).unwrap_or(elapsed_min);
    let cutoff_min = latest_t - retention_mins;
    let retain_from = history.partition_point(|&(t, _)| t < cutoff_min);
    if retain_from > 0 {
        history.drain(0..retain_from);
    }

    // Time-preserving hard sample cap so high-frequency polling never shrinks the time window
    if max_samples >= 4 && history.len() > max_samples {
        let first_t = history[0].0;
        let last_t = history[history.len() - 1].0;
        let span = last_t - first_t;
        if span > 1e-9 {
            let target_interior = ((max_samples * 3) / 4).saturating_sub(2).max(1);
            let min_step = (span / (target_interior as f64 + 1.0)) * 0.99;
            let mut compacted = Vec::with_capacity(target_interior + 2);
            compacted.push(history[0]);
            let mut last_kept_t = first_t;
            for &sample in &history[1..history.len() - 1] {
                if sample.0 - last_kept_t >= min_step && compacted.len() < max_samples - 1 {
                    compacted.push(sample);
                    last_kept_t = sample.0;
                }
            }
            compacted.push(history[history.len() - 1]);
            *history = compacted;
        } else {
            let drain_count = history.len() - max_samples;
            history.drain(0..drain_count);
        }
    } else if max_samples > 0 && history.len() > max_samples {
        let drain_count = history.len() - max_samples;
        history.drain(0..drain_count);
    }
}

/// Evaluates memory growth characteristics to scientifically distinguish
/// short-lived allocation bursts/warming from genuine sustained software leaks.
///
/// Note: Does NOT require strictly monotonic sample-by-sample increases;
/// OLS regression with R² >= 0.80 accommodates real-world GC cycles and temporary drops.
pub fn evaluate_leak_suspicion(
    sample_count: usize,
    duration_mins: f32,
    growth_rate_mb_per_min: f64,
    r_squared: f64,
) -> ProcessLeakAssessment {
    // Scientific requirement: At least 12 samples AND at least 3.0 minutes of active monitoring
    if sample_count < 12 || duration_mins < 3.0 {
        return ProcessLeakAssessment::InsufficientEvidence;
    }

    // Flat, negligible growth, or non-linear fluctuations (GC cycles, freeing caches)
    if growth_rate_mb_per_min < 5.0 || r_squared < 0.60 {
        return ProcessLeakAssessment::Stable;
    }

    // Sustained growth: extended observation (>= 8.0 min, >= 20 samples),
    // rapid expansion (>= 15.0 MB/min), and robust linear trend (R² >= 0.80).
    // Accommodates realistic GC cycles, allocation waves, and memory trim jitter.
    if duration_mins >= 8.0
        && sample_count >= 20
        && growth_rate_mb_per_min >= 15.0
        && r_squared >= 0.80
    {
        ProcessLeakAssessment::SustainedGrowth
    } else if growth_rate_mb_per_min >= 10.0 && r_squared >= 0.65 {
        // Elevated growth during transient burst or project initialization
        ProcessLeakAssessment::SuspectedGrowth
    } else {
        ProcessLeakAssessment::Stable
    }
}

/// Evaluates full process memory history, combining global OLS trend metrics with a
/// second-half plateau check to distinguish transient loading bursts that stabilized
/// from ongoing sustained growth.
/// Returns `(slope_mb_per_min, r_squared, sample_count, duration_mins, assessment)`.
pub fn assess_process_memory_trend(
    history: &[(f64, f64)],
) -> (f64, f64, usize, f32, ProcessLeakAssessment) {
    let sample_count = history.len();
    if sample_count < 2 {
        return (
            0.0,
            0.0,
            sample_count,
            0.0,
            ProcessLeakAssessment::InsufficientEvidence,
        );
    }

    let (Some(first), Some(last)) = (history.first(), history.last()) else {
        return (
            0.0,
            0.0,
            sample_count,
            0.0,
            ProcessLeakAssessment::InsufficientEvidence,
        );
    };
    let first_t = first.0;
    let last_t = last.0;
    let duration_mins = (last_t - first_t).max(0.0) as f32;
    let (slope, r2) = crate::diagnostics::compute_ols_slope_and_r2(history);
    let mut assessment = evaluate_leak_suspicion(sample_count, duration_mins, slope, r2);

    // Plateau rejection: if a long window (>= 8 min, >= 20 samples) looks elevated overall
    // due to an early startup/loading ramp, check whether growth continues in the second half.
    if duration_mins >= 8.0
        && sample_count >= 20
        && matches!(
            assessment,
            ProcessLeakAssessment::SustainedGrowth | ProcessLeakAssessment::SuspectedGrowth
        )
    {
        let mid_t = first_t + (duration_mins as f64) * 0.5;
        let mid_idx = history.partition_point(|&(t, _)| t < mid_t);
        let second_half = &history[mid_idx..];
        if second_half.len() >= 5 {
            if let (Some(sh_first), Some(sh_last)) = (second_half.first(), second_half.last()) {
                let second_span = sh_last.0 - sh_first.0;
                if second_span >= 3.0 {
                    let (recent_slope, _) =
                        crate::diagnostics::compute_ols_slope_and_r2(second_half);
                    if recent_slope < 3.0 {
                        assessment = ProcessLeakAssessment::Stable;
                    }
                }
            }
        }
    }

    (slope, r2, sample_count, duration_mins, assessment)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessTelemetry {
    pub pid: u32,
    pub name: String,
    #[serde(default)]
    pub start_time_secs: u64,
    #[serde(default)]
    pub exe_path: String,
    pub cpu_pct: f32,
    pub working_set_mb: u64,
    pub private_bytes_mb: SourcedMetric<u64>,
    pub disk_read_kbps: u64,
    pub disk_write_kbps: u64,
    pub growth_rate_mb_per_min: f64,
    pub r_squared: f64,
    pub sample_count: usize,
    #[serde(default)]
    pub observation_duration_mins: f32,
    #[serde(default = "default_leak_assessment")]
    pub leak_assessment: ProcessLeakAssessment,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackedGameIdentity {
    pub pid: u32,
    pub name: String,
    pub start_time_secs: u64,
    pub exe_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfResourceMetrics {
    pub app_cpu_pct: f32,
    pub app_working_set_mb: f64,
    pub app_private_mb: f64,
    pub db_size_kb: u64,
    pub db_writes_total: u64,
    pub collection_duration_us: u64,
    #[serde(default)]
    pub blackbox_records_total: u64,
    #[serde(default)]
    pub blackbox_session_records: u64,
    #[serde(default)]
    pub blackbox_session_start_ms: i64,
    #[serde(default)]
    pub blackbox_last_sample_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryFrame {
    pub timestamp_unix_ms: i64,
    pub uptime_secs: u64,
    pub cpu_total_pct: f32,
    pub cpu_per_core_pct: Vec<f32>,
    pub cpu_frequency_mhz: u64,
    pub cpu_temp_c: SourcedMetric<f32>,
    pub gpu: GpuTelemetry,
    pub memory: SystemMemoryDetails,
    pub disk_total_read_mbps: f64,
    pub disk_total_write_mbps: f64,
    pub top_processes: Vec<ProcessTelemetry>,
    pub storage_health: Vec<StorageSmartHealth>,
    pub self_overhead: SelfResourceMetrics,
}

#[allow(clippy::large_enum_variant)]
pub enum CollectorCommand {
    UpdateSettings(AppSettings),
    TrackGameProcess(Option<TrackedGameIdentity>),
    RefreshEventsAndInventory,
    RefreshHwinfoSensor,
    RefreshNativeCpuSensor,
    StartNativeThermalHelper,
    StopNativeThermalHelper,
    RunDeepScan,
    Shutdown,
}

pub struct CollectorChannels {
    pub frame_rx: Receiver<TelemetryFrame>,
    pub disk_latency_rx: Receiver<DiskLatencySample>,
    pub network_rx: Receiver<NetworkTelemetrySample>,
    pub native_cpu_status_rx: Receiver<NativeCpuSensorStatusSnapshot>,
    pub hwinfo_status_rx: Receiver<HwinfoStatusSnapshot>,
    pub events_rx: Receiver<Vec<WindowsSystemEvent>>,
    pub event_meta_rx: Receiver<WindowsEventQueryMetadata>,
    pub inventory_rx: Receiver<HardwareInventory>,
    pub cmd_tx: Sender<CollectorCommand>,
    pub deep_scan_rx: Receiver<crate::diagnostics::deep_scan::DeepScanReport>,
    pub worker_handle: Option<std::thread::JoinHandle<()>>,
}

type ProcessHistoryEntry = (u64, Vec<(f64, f64)>);

mod poll_clock;
use poll_clock::poll_due;

struct ResetFlagOnDrop(Arc<AtomicBool>);
impl Drop for ResetFlagOnDrop {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_collector_command(
    cmd: CollectorCommand,
    settings: &mut AppSettings,
    tracked_game: &mut Option<TrackedGameIdentity>,
    sys: &System,
    store: &Arc<TelemetryStore>,
    inv_tx: &Sender<HardwareInventory>,
    events_tx: &Sender<Vec<WindowsSystemEvent>>,
    event_meta_tx: &Sender<WindowsEventQueryMetadata>,
    deep_scan_tx: &Sender<crate::diagnostics::deep_scan::DeepScanReport>,
    pending_db_frames: &[TelemetryFrame],
    blackbox: &mut Option<crate::storage::blackbox::BlackBox>,
    shutdown_flag: &Arc<AtomicBool>,
    deep_scan_in_flight: &Arc<AtomicBool>,
    last_temp_poll: &mut Option<Instant>,
    cached_hwinfo_install: &mut HwinfoInstallInfo,
    native_cpu_provider: &mut NativeCpuTempProvider,
) -> ControlFlow<()> {
    match cmd {
        CollectorCommand::UpdateSettings(next) => {
            let temp_cfg_changed = next.native_cpu_temp_enabled != settings.native_cpu_temp_enabled
                || next.native_thermal_broker_enabled != settings.native_thermal_broker_enabled
                || next.hwinfo_cpu_temp_enabled != settings.hwinfo_cpu_temp_enabled
                || next.effective_safe_mode() != settings.effective_safe_mode();
            *settings = next;
            if temp_cfg_changed {
                if !settings.allows_native_cpu_temp() {
                    native_cpu_provider.close_handle();
                } else if !settings.allows_native_thermal_broker() {
                    native_cpu_provider.stop_broker();
                } else {
                    native_cpu_provider.clear_broker_retry_backoff();
                }
                *last_temp_poll = None;
            }
            ControlFlow::Continue(())
        }
        CollectorCommand::TrackGameProcess(next) => {
            *tracked_game = next;
            ControlFlow::Continue(())
        }
        CollectorCommand::RefreshHwinfoSensor => {
            *cached_hwinfo_install = detect_installed_hwinfo();
            *last_temp_poll = None;
            ControlFlow::Continue(())
        }
        CollectorCommand::RefreshNativeCpuSensor => {
            native_cpu_provider.refresh_environment();
            *last_temp_poll = None;
            ControlFlow::Continue(())
        }
        CollectorCommand::StartNativeThermalHelper => {
            native_cpu_provider.start_helper_with_uac(
                settings.native_cpu_temp_enabled,
                settings.effective_safe_mode(),
            );
            *last_temp_poll = None;
            ControlFlow::Continue(())
        }
        CollectorCommand::StopNativeThermalHelper => {
            native_cpu_provider.stop_helper();
            *last_temp_poll = None;
            ControlFlow::Continue(())
        }
        CollectorCommand::RefreshEventsAndInventory => {
            let _ = inv_tx.try_send(build_hardware_inventory(sys));
            let (events, meta) = query_recent_windows_events_with_meta(
                200,
                Duration::from_secs(4),
                Some(shutdown_flag.as_ref()),
            );
            let _ = events_tx.try_send(events);
            let _ = event_meta_tx.try_send(meta);
            ControlFlow::Continue(())
        }
        CollectorCommand::RunDeepScan => {
            if deep_scan_in_flight
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return ControlFlow::Continue(());
            }
            let scan_store = Arc::clone(store);
            let scan_tx = deep_scan_tx.clone();
            let scan_events_tx = events_tx.clone();
            let scan_meta_tx = event_meta_tx.clone();
            let pending = pending_db_frames.to_vec();
            let cancel = Arc::clone(shutdown_flag);
            let in_flight = Arc::clone(deep_scan_in_flight);
            let enable_presentmon = settings.allows_presentmon_import();
            if std::thread::Builder::new()
                .name("pcdx-readonly-deep-scan".into())
                .spawn(move || {
                    let _guard = ResetFlagOnDrop(in_flight);
                    let (events, meta) = query_recent_windows_events_with_meta(
                        200,
                        Duration::from_secs(4),
                        Some(cancel.as_ref()),
                    );
                    if cancel.load(Ordering::Acquire) {
                        return;
                    }
                    let mut frames = scan_store.load_recent_frames(600);
                    frames.extend(pending);
                    frames.sort_by_key(|f| f.timestamp_unix_ms);
                    let report = crate::diagnostics::deep_scan::run_deep_scan_with_options(
                        &frames,
                        &events,
                        enable_presentmon,
                        Some(cancel.as_ref()),
                    );
                    if !cancel.load(Ordering::Acquire) {
                        let _ = scan_tx.try_send(report);
                        let _ = scan_events_tx.try_send(events);
                        let _ = scan_meta_tx.try_send(meta);
                    }
                })
                .is_err()
            {
                deep_scan_in_flight.store(false, Ordering::Release);
            }
            ControlFlow::Continue(())
        }
        CollectorCommand::Shutdown => {
            shutdown_flag.store(true, Ordering::Release);
            native_cpu_provider.close_handle();
            if !pending_db_frames.is_empty() {
                let _ = store.append_batch(pending_db_frames, settings.effective_retention_hours());
            }
            if let Some(bb) = blackbox.as_mut() {
                let _ = bb.close_cleanly();
            }
            ControlFlow::Break(())
        }
    }
}

/// Spawns the single low-overhead background collector thread using bounded channels
pub fn spawn_collector_worker(
    initial_settings: AppSettings,
    store: Arc<TelemetryStore>,
) -> CollectorChannels {
    let (frame_tx, frame_rx) = crossbeam_channel::bounded::<TelemetryFrame>(64);
    let (disk_latency_tx, disk_latency_rx) = crossbeam_channel::bounded::<DiskLatencySample>(128);
    let (network_tx, network_rx) = crossbeam_channel::bounded::<NetworkTelemetrySample>(32);
    let (native_cpu_status_tx, native_cpu_status_rx) =
        crossbeam_channel::bounded::<NativeCpuSensorStatusSnapshot>(8);
    let (hwinfo_status_tx, hwinfo_status_rx) =
        crossbeam_channel::bounded::<HwinfoStatusSnapshot>(8);
    let (events_tx, events_rx) = crossbeam_channel::bounded::<Vec<WindowsSystemEvent>>(2);
    let (event_meta_tx, event_meta_rx) = crossbeam_channel::bounded::<WindowsEventQueryMetadata>(2);
    let (inv_tx, inventory_rx) = crossbeam_channel::bounded::<HardwareInventory>(2);
    let (cmd_tx, cmd_rx) = crossbeam_channel::bounded::<CollectorCommand>(8);
    let (deep_scan_tx, deep_scan_rx) = crossbeam_channel::bounded(2);

    let worker_handle = std::thread::Builder::new()
        .name("pcdx-telemetry-collector".into())
        .spawn(move || {
            let mut sys = System::new_all();
            let mut components = Components::new_with_refreshed_list();
            let mut disks = Disks::new_with_refreshed_list();
            let mut nvml: Option<Nvml> = None;
            let mut nvml_attempted = false;
            let self_pid = Pid::from_u32(std::process::id());
            let mut self_cpu_meter = crate::windows::SelfCpuMeter::new();
            let mut disk_latency_sampler = crate::windows::disk_latency::DiskResponsePdhSampler::new();
            let mut network_sampler = WindowsNetworkSampler::new();
            // Prime passive OS interface counter baseline once at startup (read-only GetIfTable2, zero traffic).
            let initial_net = network_sampler.sample(chrono::Utc::now().timestamp_millis());
            let _ = network_tx.try_send(initial_net);

            let mut settings = initial_settings;
            let shutdown_flag = Arc::new(AtomicBool::new(false));
            let deep_scan_in_flight = Arc::new(AtomicBool::new(false));

            // Open the BlackBox mmap ring alongside the active TelemetryStore so tests using a
            // temporary store or PCDX_DATA_DIR never touch the real user AppData ring.
            let blackbox_dir = store
                .path()
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(|p| p.to_path_buf())
                .or_else(|| {
                    std::env::var_os("PCDX_DATA_DIR")
                        .filter(|v| !v.is_empty())
                        .map(std::path::PathBuf::from)
                })
                .unwrap_or_else(crate::settings::app_data_directory);
            let mut blackbox = crate::storage::blackbox::BlackBox::open(
                &blackbox_dir.join("blackbox_flight.ring")
            ).ok();
            if let Some(bb) = blackbox.as_mut() { let _ = bb.start_session(); }
            // Include process start time and process name: Windows can reuse PIDs after a process exits.
            let mut proc_history: HashMap<(u32, String), ProcessHistoryEntry> = HashMap::new();
            let start_instant = Instant::now();

            // 1. Emit initial Hardware Inventory & Windows Events (time-bounded & cancellable) once at startup
            let inventory = build_hardware_inventory(&sys);
            let _ = inv_tx.try_send(inventory);

            let (initial_events, initial_meta) = query_recent_windows_events_with_meta(
                60,
                Duration::from_secs(3),
                Some(shutdown_flag.as_ref()),
            );
            let _ = events_tx.try_send(initial_events);
            let _ = event_meta_tx.try_send(initial_meta);

            let mut last_temp_poll = None;
            let mut last_disk_proc_poll = None;
            let mut last_disk_latency_poll = None;
            let mut last_network_poll = None;
            let mut last_db_flush = Instant::now();
            let mut cached_cpu_temp = SourcedMetric::unavailable(
                SensorAvailability::UnsupportedByHardware,
                "WMI / ACPI ThermalZone",
            );
            let mut cached_hwinfo_install = detect_installed_hwinfo();
            let mut native_cpu_provider = NativeCpuTempProvider::new();
            let mut last_disk_read_mbps = 0.0;
            let mut last_disk_write_mbps = 0.0;
            let mut cached_processes: Vec<ProcessTelemetry> = Vec::new();
            let mut tracked_game: Option<TrackedGameIdentity> = None;
            let mut cached_storage: Vec<StorageSmartHealth> = Vec::new();
            let mut pending_db_frames: Vec<TelemetryFrame> = Vec::with_capacity(16);
            let mut total_db_writes = 0u64;

            loop {
                // Handle commands from BOTH try_recv and recv_timeout via a single shared handler.
                while let Ok(cmd) = cmd_rx.try_recv() {
                    if handle_collector_command(
                        cmd,
                        &mut settings,
                        &mut tracked_game,
                        &sys,
                        &store,
                        &inv_tx,
                        &events_tx,
                        &event_meta_tx,
                        &deep_scan_tx,
                        &pending_db_frames,
                        &mut blackbox,
                        &shutdown_flag,
                        &deep_scan_in_flight,
                        &mut last_temp_poll,
                        &mut cached_hwinfo_install,
                        &mut native_cpu_provider,
                    )
                    .is_break()
                    {
                        return;
                    }
                }

                let intervals = settings.active_intervals();
                let safe_mode = settings.effective_safe_mode();
                let loop_start = Instant::now();

                // Lazy-initialize optional NVML only when Safe Mode is disabled.
                if !safe_mode && !nvml_attempted {
                    nvml = Nvml::init().ok();
                    nvml_attempted = true;
                }

                // 1. Refresh CPU & Memory (Every 2s in Balanced Mode)
                sys.refresh_cpu_all();
                sys.refresh_memory();
                // Refresh our own process memory without corrupting CPU delta sampling intervals
                sys.refresh_processes_specifics(
                    ProcessesToUpdate::Some(&[self_pid]),
                    true,
                    ProcessRefreshKind::new().with_memory(),
                );

                // Sample self CPU meter on stable wall-clock loop interval
                let current_self_cpu = self_cpu_meter.sample(sys.cpus().len());

                // 2. Refresh Temperatures (Every 3s in Balanced Mode):
                //    Priority 1: Native Rust Intel DTS (signed PawnIO IntelMSR — zero HWiNFO64 dependency)
                //    Priority 2: Optional HWiNFO64 Shared Memory fallback (FILE_MAP_READ)
                //    Priority 3: Honest Unavailable status (never invents fake ACPI temperatures)
                if poll_due(last_temp_poll, loop_start, intervals.temperatures) {
                    let now_ms = chrono::Utc::now().timestamp_millis();
                    let native_poll = native_cpu_provider.poll_with_broker_opt_in(
                        settings.native_cpu_temp_enabled,
                        settings.allows_native_thermal_broker(),
                        safe_mode,
                    );
                    let _ = native_cpu_status_tx.try_send(native_poll.status.clone());

                    let hwinfo_poll = poll_hwinfo_cpu_package_temp(
                        settings.hwinfo_cpu_temp_enabled,
                        safe_mode,
                        &cached_hwinfo_install,
                        now_ms,
                    );
                    let _ = hwinfo_status_tx.try_send(hwinfo_poll.status.clone());

                    if native_poll.status.state == NativeCpuSensorState::Connected
                        && native_poll.metric.value.is_some()
                    {
                        cached_cpu_temp = native_poll.metric;
                    } else {
                        let os_temp = if matches!(
                            hwinfo_poll.status.state,
                            HwinfoProviderState::NotRunningOrSharedMemoryDisabled
                                | HwinfoProviderState::DisabledByUser
                        ) {
                            components.refresh();
                            extract_cpu_temperature(&components, is_process_elevated())
                        } else {
                            SourcedMetric::unavailable(
                                hwinfo_poll.metric.status,
                                "HWiNFO64 Shared Memory",
                            )
                        };
                        let hw_connected = hwinfo_poll.status.state == HwinfoProviderState::Connected;
                        cached_cpu_temp = select_preferred_cpu_temp_metric(
                            &native_poll,
                            hwinfo_poll.metric,
                            hw_connected,
                            os_temp,
                        );
                    }
                    last_temp_poll = Some(Instant::now());
                }

                // 3. Refresh Disks & Processes (Every 5s in Balanced Mode)
                let mut disk_read_mbps = 0.0;
                let mut disk_write_mbps = 0.0;

                if poll_due(last_disk_proc_poll, loop_start, intervals.disk_and_processes) {
                    // Preserve the historical first-sample normalization without backdating the clock.
                    let dt_secs = last_disk_proc_poll.map_or(60.0, |last| {
                        loop_start.saturating_duration_since(last).as_secs_f64().max(1.0)
                    });
                    disks.refresh();

                    // Only refresh process memory, CPU, disk I/O & exe path once per new PID
                    sys.refresh_processes_specifics(
                        ProcessesToUpdate::All,
                        true,
                        ProcessRefreshKind::new()
                            .with_cpu()
                            .with_memory()
                            .with_disk_usage()
                            .with_exe(sysinfo::UpdateKind::OnlyIfNotSet),
                    );

                    let elapsed_min = start_instant.elapsed().as_secs_f64() / 60.0;
                    let mut procs: Vec<ProcessTelemetry> = Vec::with_capacity(64);

                    for (pid, proc_info) in sys.processes() {
                        let pid_u32 = pid.as_u32();
                        let ws_mb = proc_info.memory() / (1024 * 1024);
                        let du = proc_info.disk_usage();
                        let r_kbps = (du.read_bytes as f64 / 1024.0 / dt_secs) as u64;
                        let w_kbps = (du.written_bytes as f64 / 1024.0 / dt_secs) as u64;
                        disk_read_mbps += (du.read_bytes as f64 / (1024.0 * 1024.0)) / dt_secs;
                        disk_write_mbps += (du.written_bytes as f64 / (1024.0 * 1024.0)) / dt_secs;

                        let is_self = pid_u32 == self_pid.as_u32();
                        let is_tracked = tracked_game.as_ref().is_some_and(|t| {
                            t.pid == pid_u32
                                && (t.start_time_secs == 0
                                    || proc_info.start_time() == t.start_time_secs)
                        });
                        if ws_mb >= 25 || proc_info.cpu_usage() > 0.5 || is_self || is_tracked {
                            // Only open process handles for candidates worth displaying/monitoring.
                            let proc_name = proc_info.name().to_string_lossy().into_owned();
                            let exe_path = proc_info
                                .exe()
                                .map(|p| p.to_string_lossy().into_owned())
                                .unwrap_or_default();
                            let private_bytes = if safe_mode && !is_self {
                                SourcedMetric::unavailable(
                                    SensorAvailability::DisabledBySafeMode,
                                    "Cross-process VM query disabled in Safe Mode (unprivileged read-only telemetry)",
                                )
                            } else {
                                query_private_bytes(pid_u32)
                            };
                            let priv_mb = private_bytes.value.map(|b| b / (1024 * 1024));
                            let (slope, r2, sample_count, duration_mins, assessment) = if let Some(private_mb) = priv_mb {
                                let key = (pid_u32, proc_name.clone());
                                let entry = proc_history.entry(key)
                                    .or_insert_with(|| (proc_info.start_time(), Vec::new()));
                                if entry.0 != proc_info.start_time() {
                                    *entry = (proc_info.start_time(), Vec::new());
                                }
                                record_process_memory_sample(
                                    &mut entry.1,
                                    elapsed_min,
                                    private_mb as f64,
                                    PROCESS_MEMORY_RETENTION_MINS,
                                    MAX_PROCESS_MEMORY_SAMPLES,
                                );
                                assess_process_memory_trend(&entry.1)
                            } else {
                                (0.0, 0.0, 0, 0.0, ProcessLeakAssessment::InsufficientEvidence)
                            };

                            let proc_cpu = if is_self {
                                current_self_cpu
                            } else {
                                proc_info.cpu_usage() / (sys.cpus().len().max(1) as f32)
                            };

                            procs.push(ProcessTelemetry {
                                pid: pid_u32,
                                name: proc_name,
                                start_time_secs: proc_info.start_time(),
                                exe_path,
                                cpu_pct: proc_cpu,
                                working_set_mb: ws_mb,
                                private_bytes_mb: private_bytes.value.map(|b| SourcedMetric::available(b / (1024 * 1024), "K32GetProcessMemoryInfo PrivateUsage"))
                                    .unwrap_or_else(|| SourcedMetric::unavailable(private_bytes.status, "K32GetProcessMemoryInfo")),
                                disk_read_kbps: r_kbps,
                                disk_write_kbps: w_kbps,
                                growth_rate_mb_per_min: slope,
                                r_squared: r2,
                                sample_count,
                                observation_duration_mins: duration_mins,
                                leak_assessment: assessment,
                            });
                        }
                    }

                    // Drop dead PIDs or reused PID slots to avoid history growth or stale identity mixing during long 24/7 sessions.
                    proc_history.retain(|(pid, name), (start_time, _)| {
                        (!safe_mode || *pid == self_pid.as_u32())
                            && sys.process(Pid::from_u32(*pid)).is_some_and(|p| {
                                p.start_time() == *start_time
                                    && p.name().to_string_lossy() == name.as_str()
                            })
                    });
                    procs.sort_by(|a, b| b.working_set_mb.cmp(&a.working_set_mb));
                    if procs.len() > 35 {
                        let tail = procs.drain(35..).collect::<Vec<_>>();
                        let mut tracked_tail: Vec<ProcessTelemetry> = Vec::new();
                        let mut game_tail: Vec<ProcessTelemetry> = Vec::new();
                        let mut leak_tail: Vec<ProcessTelemetry> = Vec::new();
                        let mut rest_tail: Vec<ProcessTelemetry> = Vec::new();
                        let self_pid_u32 = self_pid.as_u32();
                        for p in tail {
                            let is_tracked = tracked_game.as_ref().is_some_and(|t| {
                                t.pid == p.pid
                                    && (t.start_time_secs == 0
                                        || p.start_time_secs == t.start_time_secs)
                            });
                            if is_tracked {
                                tracked_tail.push(p);
                            } else if game_tail.len() < 8
                                && crate::diagnostics::game_perf::is_supported_game_process(
                                    &p,
                                    self_pid_u32,
                                )
                                .is_some()
                            {
                                game_tail.push(p);
                            } else if matches!(
                                p.leak_assessment,
                                ProcessLeakAssessment::SustainedGrowth
                                    | ProcessLeakAssessment::SuspectedGrowth
                            ) && leak_tail.len() < 10
                            {
                                leak_tail.push(p);
                            } else {
                                rest_tail.push(p);
                            }
                        }
                        // R6.5.5: Also preserve heavy background Disk I/O downloaders/updaters
                        // (>= 1 MB/s) and heavy CPU processes (>= 5%) even when their RAM footprint
                        // falls outside the top-35 working-set cutoff.
                        let mut io_indices: Vec<usize> = rest_tail
                            .iter()
                            .enumerate()
                            .filter(|(_, p)| {
                                p.disk_read_kbps.saturating_add(p.disk_write_kbps) >= 1024
                            })
                            .map(|(idx, _)| idx)
                            .collect();
                        io_indices.sort_by(|&a, &b| {
                            let io_b = rest_tail[b]
                                .disk_read_kbps
                                .saturating_add(rest_tail[b].disk_write_kbps);
                            let io_a = rest_tail[a]
                                .disk_read_kbps
                                .saturating_add(rest_tail[a].disk_write_kbps);
                            io_b.cmp(&io_a)
                        });
                        let mut cpu_indices: Vec<usize> = rest_tail
                            .iter()
                            .enumerate()
                            .filter(|(_, p)| p.cpu_pct.is_finite() && p.cpu_pct >= 5.0)
                            .map(|(idx, _)| idx)
                            .collect();
                        cpu_indices.sort_by(|&a, &b| {
                            rest_tail[b].cpu_pct.total_cmp(&rest_tail[a].cpu_pct)
                        });
                        let mut keep_rest = std::collections::HashSet::new();
                        for idx in io_indices.into_iter().take(6) {
                            keep_rest.insert(idx);
                        }
                        for idx in cpu_indices.into_iter().take(5) {
                            keep_rest.insert(idx);
                        }
                        let mut active_tail: Vec<ProcessTelemetry> = rest_tail
                            .into_iter()
                            .enumerate()
                            .filter_map(|(idx, p)| keep_rest.contains(&idx).then_some(p))
                            .collect();
                        procs.extend(tracked_tail);
                        procs.extend(game_tail);
                        procs.extend(leak_tail);
                        procs.append(&mut active_tail);
                    }
                    last_disk_read_mbps = disk_read_mbps;
                    last_disk_write_mbps = disk_write_mbps;
                    cached_processes = procs;
                    cached_storage = collect_storage_overview(&disks, safe_mode);
                    last_disk_proc_poll = Some(Instant::now());
                }

                // 4. Query GPU Telemetry via NVML (if NVIDIA GPU present & Safe Mode is off)
                let gpu = poll_gpu_nvml(if safe_mode { None } else { nvml.as_ref() }, safe_mode);

                // 5. Query Windows Memory & Commit Charge
                let memory = query_windows_memory_details(&sys);

                // 6. Measure Self Overhead
                let (self_cpu, self_ws_mb, self_priv_mb) = sys
                    .process(self_pid)
                    .map(|p| {
                        (
                            current_self_cpu,
                            p.memory() as f64 / (1024.0 * 1024.0),
                            query_private_bytes(std::process::id()).value.unwrap_or(0) as f64 / (1024.0 * 1024.0),
                        )
                    })
                    .unwrap_or((0.0, 0.0, 0.0));

                let cpu_per_core: Vec<f32> =
                    sys.cpus().iter().map(|c| c.cpu_usage()).collect();
                let cpu_freq = sys.cpus().first().map(|c| c.frequency()).unwrap_or(0);

                let collection_duration_us = loop_start.elapsed().as_micros() as u64;

                let frame = TelemetryFrame {
                    timestamp_unix_ms: chrono::Utc::now().timestamp_millis(),
                    uptime_secs: System::uptime(),
                    cpu_total_pct: sys.global_cpu_usage(),
                    cpu_per_core_pct: cpu_per_core,
                    cpu_frequency_mhz: cpu_freq,
                    cpu_temp_c: cached_cpu_temp.clone(),
                    gpu,
                    memory,
                    disk_total_read_mbps: last_disk_read_mbps,
                    disk_total_write_mbps: last_disk_write_mbps,
                    top_processes: cached_processes.clone(),
                    storage_health: cached_storage.clone(),
                    self_overhead: SelfResourceMetrics {
                        app_cpu_pct: self_cpu,
                        app_working_set_mb: self_ws_mb,
                        app_private_mb: self_priv_mb,
                        db_size_kb: store.file_size_kb(),
                        db_writes_total: total_db_writes,
                        collection_duration_us,
                        blackbox_records_total: blackbox.as_ref().map(|b| b.current_sequence()).unwrap_or(0),
                        blackbox_session_records: blackbox.as_ref().map(|b| b.session_records_count()).unwrap_or(0),
                        blackbox_session_start_ms: blackbox.as_ref().map(|b| b.session_start_ts()).unwrap_or(0),
                        blackbox_last_sample_ms: blackbox.as_ref().map(|b| b.last_sample_ts()).unwrap_or(0),
                    },
                };

                // Compact crash journal: update before writing the batch so at most
                // an OS/device flush window of evidence is at risk.
                if let Some(bb) = blackbox.as_mut() { let _ = bb.record(&frame); }
                // Bound memory even if the disk becomes unavailable for hours.
                // BlackBox is an independent limited-size last-resort evidence store.
                if pending_db_frames.len() >= 256 {
                    pending_db_frames.remove(0);
                    tracing::warn!("Telemetry DB write backlog is full: discarding oldest unsaved frame");
                }
                pending_db_frames.push(frame.clone());

                // Batch write to redb to minimize disk I/O overhead
                if last_db_flush.elapsed() >= intervals.db_flush_batch && !pending_db_frames.is_empty() {
                    match store.append_batch(&pending_db_frames, settings.effective_retention_hours()) {
                        Ok(()) => {
                            total_db_writes += 1;
                            pending_db_frames.clear();
                        }
                        Err(e) => tracing::error!(error = %e, "Telemetry DB batch failed; retaining bounded backlog"),
                    }
                    last_db_flush = Instant::now();
                }

                let disk_lat_interval = if tracked_game.is_some() {
                    intervals.cpu_ram_gpu
                } else {
                    intervals.disk_and_processes
                };
                if poll_due(last_disk_latency_poll, loop_start, disk_lat_interval) {
                    let disk_sample =
                        disk_latency_sampler.sample(frame.timestamp_unix_ms, safe_mode);
                    let _ = disk_latency_tx.try_send(disk_sample);
                    last_disk_latency_poll = Some(Instant::now());
                }

                // Passive read-only Windows interface throughput poll (1-2s cadence in Balanced/Deep, 5s in Eco).
                // Works even in Safe Mode: pure local GetIfTable2 kernel read, zero sockets, zero outbound traffic.
                let net_interval = intervals
                    .cpu_ram_gpu
                    .clamp(Duration::from_secs(1), Duration::from_secs(5));
                if poll_due(last_network_poll, loop_start, net_interval) {
                    let net_sample = network_sampler.sample(frame.timestamp_unix_ms);
                    let _ = network_tx.try_send(net_sample);
                    last_network_poll = Some(Instant::now());
                }

                let _ = frame_tx.try_send(frame);

                // Sleep until next sample or command
                let wait = intervals
                    .cpu_ram_gpu
                    .saturating_sub(loop_start.elapsed())
                    .max(Duration::from_millis(100));
                match cmd_rx.recv_timeout(wait) {
                    Ok(cmd) => {
                        if handle_collector_command(
                            cmd,
                            &mut settings,
                            &mut tracked_game,
                            &sys,
                            &store,
                            &inv_tx,
                            &events_tx,
                            &event_meta_tx,
                            &deep_scan_tx,
                            &pending_db_frames,
                            &mut blackbox,
                            &shutdown_flag,
                            &deep_scan_in_flight,
                            &mut last_temp_poll,
                            &mut cached_hwinfo_install,
                            &mut native_cpu_provider,
                        )
                        .is_break()
                        {
                            return;
                        }
                    }
                    Err(crossbeam_channel::RecvTimeoutError::Disconnected) => {
                        shutdown_flag.store(true, Ordering::Release);
                        if let Some(bb) = blackbox.as_mut() { let _ = bb.close_cleanly(); }
                        return;
                    }
                    Err(crossbeam_channel::RecvTimeoutError::Timeout) => {},
                }
            }
        })
        .expect("Failed to spawn telemetry collector thread");

    CollectorChannels {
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
        worker_handle: Some(worker_handle),
    }
}

fn build_hardware_inventory(sys: &System) -> HardwareInventory {
    let (mb_vendor, mb_prod, bios_ver, bios_date) = query_motherboard_and_bios();
    let cpu_brand = sys
        .cpus()
        .first()
        .map(|c| c.brand().trim().to_string())
        .unwrap_or_else(|| "Unknown Processor".into());

    HardwareInventory {
        hostname: System::host_name().unwrap_or_else(|| "UNKNOWN-HOST".into()),
        os_version: format!(
            "{} {}",
            System::name().unwrap_or_else(|| "Windows".into()),
            System::os_version().unwrap_or_default()
        ),
        cpu_brand,
        physical_cores: sys.physical_core_count().unwrap_or(1),
        logical_cores: sys.cpus().len(),
        motherboard_vendor: mb_vendor,
        motherboard_product: mb_prod,
        bios_version: bios_ver,
        bios_release_date: bios_date,
        is_elevated_admin: is_process_elevated(),
    }
}

fn extract_cpu_temperature(components: &Components, _is_elevated: bool) -> SourcedMetric<f32> {
    for comp in components {
        let label = comp.label().to_lowercase();
        if label.contains("cpu") || label.contains("package") || label.contains("tctl") {
            let temp = comp.temperature();
            if temp > 1.0 && temp < 135.0 {
                return SourcedMetric::available(temp, "OS Thermal Sensor Component");
            }
        }
    }
    SourcedMetric::unavailable(
        SensorAvailability::KernelDriverRequired,
        "Direct CPU DTS MSR Sensor (Standard Windows user-mode security model does not expose CPU core DTS MSRs directly; dedicated ring-0 kernel driver required)",
    )
}

fn poll_gpu_nvml(nvml: Option<&Nvml>, safe_mode: bool) -> GpuTelemetry {
    if safe_mode {
        fn safe_unavailable<T>(source: &'static str) -> SourcedMetric<T> {
            SourcedMetric::unavailable(SensorAvailability::DisabledBySafeMode, source)
        }
        let dxgi = crate::windows::dxgi::query_preferred_dxgi_adapter();
        let model_name = dxgi
            .as_ref()
            .map(|a| format!("{} (Safe Mode)", a.name))
            .unwrap_or_else(|| "Safe Mode (Unprivileged DXGI Budget Only)".into());
        let dxgi_process_vram_mb = dxgi
            .as_ref()
            .and_then(|a| a.process_local_vram_mb)
            .map(|v| SourcedMetric::available(v, "DXGI IDXGIAdapter3 process-local VRAM usage"))
            .unwrap_or_else(|| {
                SourcedMetric::unavailable(
                    SensorAvailability::ApiUnavailable,
                    "DXGI QueryVideoMemoryInfo unavailable",
                )
            });
        let vram_total_mb = dxgi
            .as_ref()
            .filter(|a| !a.is_software && a.dedicated_vram_mb > 0)
            .map(|a| {
                SourcedMetric::available(
                    a.dedicated_vram_mb,
                    "DXGI IDXGIAdapter1 DedicatedVideoMemory",
                )
            })
            .unwrap_or_else(|| safe_unavailable("NVML disabled in Safe Mode"));
        return GpuTelemetry {
            model_name,
            utilization_pct: safe_unavailable("NVML disabled in Safe Mode"),
            temperature_c: safe_unavailable("NVML disabled in Safe Mode"),
            dxgi_process_vram_mb,
            vram_used_mb: safe_unavailable("NVML disabled in Safe Mode"),
            vram_total_mb,
            power_draw_w: safe_unavailable("NVML disabled in Safe Mode"),
            core_clock_mhz: safe_unavailable("NVML disabled in Safe Mode"),
        };
    }

    if let Some(nvml) = nvml {
        // On multi-GPU NVIDIA workstations, select the primary discrete card with the highest
        // dedicated VRAM rather than assuming index 0 is always the rendering GPU.
        let device_count = nvml.device_count().unwrap_or(1).clamp(1, 8);
        let mut selected_idx = 0u32;
        let mut best_vram = 0u64;
        for idx in 0..device_count {
            if let Ok(dev) = nvml.device_by_index(idx) {
                let total = dev.memory_info().map(|m| m.total).unwrap_or(0);
                if idx == 0 || total > best_vram {
                    best_vram = total;
                    selected_idx = idx;
                }
            }
        }
        if let Ok(device) = nvml.device_by_index(selected_idx) {
            let name = device.name().unwrap_or_else(|_| "NVIDIA GPU".into());
            let util = device
                .utilization_rates()
                .map(|u| SourcedMetric::available(u.gpu, "NVML nvmlDeviceGetUtilizationRates"))
                .unwrap_or_else(|_| {
                    SourcedMetric::unavailable(SensorAvailability::ApiUnavailable, "NVML")
                });
            let temp = device
                .temperature(nvml_wrapper::enum_wrappers::device::TemperatureSensor::Gpu)
                .map(|t| SourcedMetric::available(t, "NVML Thermal Sensor"))
                .unwrap_or_else(|_| {
                    SourcedMetric::unavailable(SensorAvailability::ApiUnavailable, "NVML")
                });
            let (vram_used, vram_total) = match device.memory_info() {
                Ok(m) => (
                    SourcedMetric::available(m.used / (1024 * 1024), "NVML MemoryInfo"),
                    SourcedMetric::available(m.total / (1024 * 1024), "NVML MemoryInfo"),
                ),
                Err(_) => (
                    SourcedMetric::unavailable(SensorAvailability::ApiUnavailable, "NVML"),
                    SourcedMetric::unavailable(SensorAvailability::ApiUnavailable, "NVML"),
                ),
            };
            let power = device
                .power_usage()
                .map(|mw| SourcedMetric::available(mw as f32 / 1000.0, "NVML PowerUsage"))
                .unwrap_or_else(|_| {
                    SourcedMetric::unavailable(SensorAvailability::UnsupportedByHardware, "NVML")
                });
            let clock = device
                .clock_info(nvml_wrapper::enum_wrappers::device::Clock::Graphics)
                .map(|c| SourcedMetric::available(c, "NVML Clock::Graphics"))
                .unwrap_or_else(|_| {
                    SourcedMetric::unavailable(SensorAvailability::ApiUnavailable, "NVML")
                });

            return GpuTelemetry {
                model_name: name,
                utilization_pct: util,
                temperature_c: temp,
                vram_used_mb: vram_used,
                dxgi_process_vram_mb: SourcedMetric::unavailable(
                    SensorAvailability::ApiUnavailable,
                    "NVIDIA NVML selected; DXGI fallback not polled",
                ),
                vram_total_mb: vram_total,
                power_draw_w: power,
                core_clock_mhz: clock,
            };
        }
    }

    // Non-NVIDIA (AMD Radeon, Intel Arc / UHD, or VM/RDP): populate real GPU name, dedicated VRAM
    // total, and process-local VRAM usage from the preferred hardware DXGI adapter.
    let dxgi = crate::windows::dxgi::query_preferred_dxgi_adapter();
    let (model_name, vram_total_mb, dxgi_process_vram_mb, fallback_avail) = match dxgi {
        Some(adp) if adp.is_software => (
            format!("{} (Virtual / Software Display)", adp.name),
            SourcedMetric::unavailable(
                SensorAvailability::UnsupportedByHardware,
                "Virtual / Software Display Adapter",
            ),
            adp.process_local_vram_mb
                .map(|v| SourcedMetric::available(v, "DXGI IDXGIAdapter3 process-local VRAM usage"))
                .unwrap_or_else(|| {
                    SourcedMetric::unavailable(
                        SensorAvailability::UnsupportedByHardware,
                        "Virtual / Software Display Adapter",
                    )
                }),
            SensorAvailability::UnsupportedByHardware,
        ),
        Some(adp) => (
            adp.name,
            if adp.dedicated_vram_mb > 0 {
                SourcedMetric::available(
                    adp.dedicated_vram_mb,
                    "DXGI IDXGIAdapter1 DedicatedVideoMemory",
                )
            } else {
                SourcedMetric::unavailable(
                    SensorAvailability::UnsupportedByHardware,
                    "Integrated GPU (Shared System Memory)",
                )
            },
            adp.process_local_vram_mb
                .map(|v| SourcedMetric::available(v, "DXGI IDXGIAdapter3 process-local VRAM usage"))
                .unwrap_or_else(|| {
                    SourcedMetric::unavailable(
                        SensorAvailability::ApiUnavailable,
                        "DXGI QueryVideoMemoryInfo unavailable",
                    )
                }),
            SensorAvailability::ApiUnavailable,
        ),
        None => (
            "Non-NVIDIA or NVML Unavailable".into(),
            SourcedMetric::unavailable(SensorAvailability::ApiUnavailable, "NVML (nvml.dll)"),
            SourcedMetric::unavailable(
                SensorAvailability::ApiUnavailable,
                "DXGI QueryVideoMemoryInfo unavailable",
            ),
            SensorAvailability::ApiUnavailable,
        ),
    };

    GpuTelemetry {
        model_name,
        utilization_pct: SourcedMetric::unavailable(fallback_avail, "NVML (nvml.dll)"),
        temperature_c: SourcedMetric::unavailable(fallback_avail, "NVML (nvml.dll)"),
        dxgi_process_vram_mb,
        vram_used_mb: SourcedMetric::unavailable(fallback_avail, "NVML (nvml.dll)"),
        vram_total_mb,
        power_draw_w: SourcedMetric::unavailable(fallback_avail, "NVML (nvml.dll)"),
        core_clock_mhz: SourcedMetric::unavailable(fallback_avail, "NVML (nvml.dll)"),
    }
}

fn collect_storage_overview(disks: &Disks, safe_mode: bool) -> Vec<StorageSmartHealth> {
    const MAX_VOLUMES_PER_POLL: usize = 16;
    const STORAGE_IOCTL_BUDGET: Duration = Duration::from_millis(1500);

    let poll_start = Instant::now();
    let mut disk_cache: HashMap<u32, crate::windows::storage_io::PhysicalDriveSensors> =
        HashMap::new();

    disks
        .iter()
        .take(MAX_VOLUMES_PER_POLL)
        .enumerate()
        .map(|(idx, d)| {
            let (drive_index, temperature_c, predicted_failure) = if safe_mode {
                (
                    idx as u32,
                    SourcedMetric::unavailable(
                        SensorAvailability::DisabledBySafeMode,
                        "PhysicalDrive raw IOCTL disabled in Safe Mode (unprivileged read-only telemetry)",
                    ),
                    SourcedMetric::unavailable(
                        SensorAvailability::DisabledBySafeMode,
                        "PhysicalDrive raw IOCTL disabled in Safe Mode (unprivileged read-only telemetry)",
                    ),
                )
            } else if !matches!(d.kind(), DiskKind::HDD | DiskKind::SSD) {
                (
                    idx as u32,
                    SourcedMetric::unavailable(
                        SensorAvailability::UnsupportedByHardware,
                        "Removable/virtual volume raw SMART skipped",
                    ),
                    SourcedMetric::unavailable(
                        SensorAvailability::UnsupportedByHardware,
                        "Removable/virtual volume raw SMART skipped",
                    ),
                )
            } else if poll_start.elapsed() >= STORAGE_IOCTL_BUDGET {
                (
                    idx as u32,
                    SourcedMetric::unavailable(
                        SensorAvailability::TemporarilyUnavailable,
                        "Storage SMART IOCTL poll time budget exceeded",
                    ),
                    SourcedMetric::unavailable(
                        SensorAvailability::TemporarilyUnavailable,
                        "Storage SMART IOCTL poll time budget exceeded",
                    ),
                )
            } else if let Some(phys_num) =
                crate::windows::storage_io::volume_disk_number(d.mount_point())
            {
                let sensors = disk_cache
                    .entry(phys_num)
                    .or_insert_with(|| crate::windows::storage_io::query_drive(phys_num))
                    .clone();
                (
                    sensors.index,
                    sensors.temperature_c,
                    sensors.predicted_failure,
                )
            } else {
                (
                    idx as u32,
                    SourcedMetric::unavailable(
                        SensorAvailability::ApiUnavailable,
                        "Cannot map volume to physical disk",
                    ),
                    SourcedMetric::unavailable(
                        SensorAvailability::ApiUnavailable,
                        "Cannot map volume to physical disk",
                    ),
                )
            };

            let total_bytes = d.total_space();
            let avail_bytes = d.available_space().min(total_bytes);
            let used_bytes = total_bytes.saturating_sub(avail_bytes);
            let capacity_gb = total_bytes / (1024 * 1024 * 1024);
            let available_gb = avail_bytes / (1024 * 1024 * 1024);
            let used_gb = used_bytes / (1024 * 1024 * 1024);

            let mount_raw = d.mount_point().to_string_lossy();
            let mount_clean = mount_raw.trim().trim_end_matches(['\\', '/']);
            let vol_label = d.name().to_string_lossy();
            let vol_label = vol_label.trim();
            let hw_model = if !safe_mode {
                crate::windows::storage_io::query_volume_product_model(d.mount_point())
            } else {
                None
            };
            let model = if let Some(hw) = hw_model.filter(|s| !s.trim().is_empty()) {
                if mount_clean.is_empty() {
                    hw
                } else {
                    format!("{hw} ({mount_clean})")
                }
            } else if !vol_label.is_empty() {
                if mount_clean.is_empty() {
                    vol_label.to_owned()
                } else {
                    format!("{vol_label} ({mount_clean})")
                }
            } else if !mount_clean.is_empty() {
                format!("Storage Drive {mount_clean}")
            } else {
                "Storage Drive".to_owned()
            };

            StorageSmartHealth {
                drive_index,
                model,
                serial_redacted: format!("VOL-{}", idx),
                capacity_gb,
                used_gb,
                available_gb,
                temperature_c,
                remaining_life_pct: SourcedMetric::unavailable(
                    SensorAvailability::ApiUnavailable,
                    "NVMe SMART endurance (protocol-specific read not implemented)",
                ),
                predicted_failure,
                unsafe_shutdowns: SourcedMetric::unavailable(
                    SensorAvailability::ApiUnavailable,
                    "NVMe SMART log not implemented",
                ),
                media_errors: SourcedMetric::unavailable(
                    SensorAvailability::ApiUnavailable,
                    "NVMe SMART log not implemented",
                ),
            }
        })
        .collect()
}
