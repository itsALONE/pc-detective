mod common;

use common::IsolatedDataDirGuard;
use pc_detective_x::app::PcDetectiveApp;
use pc_detective_x::collectors::{
    GpuTelemetry, ProcessLeakAssessment, ProcessTelemetry, SelfResourceMetrics, TelemetryFrame,
    TrackedGameIdentity,
};
use pc_detective_x::diagnostics::game_perf::{
    correlate_episodes_with_telemetry, correlate_spikes_with_telemetry,
    diagnose_game_session_with_meta, summarize_frames_with_thresholds, AnalysisScope,
    FocusTimeline, FrameCaptureStatus, FrameSample, FrameSpikeThresholds, GameFocusState,
    GameSession,
};
use pc_detective_x::settings::{AppSettings, Language, UiViewMode};
use pc_detective_x::storage::game_sessions::{
    build_summary_for_record, compare_saved_sessions, default_game_sessions_dir,
    downsample_frame_samples, downsample_telemetry_frames, is_valid_session_id, make_session_id,
    CleanupTrigger, ComparisonScopeMode, GameSessionStore, RetentionPolicy, SavedDataOrigin,
    SavedGameSessionRecord, SavedSessionStatus, SessionLoadFailure, GAME_SESSION_MAGIC,
    GAME_SESSION_SCHEMA_VERSION, MAX_SAVED_PLOT_SAMPLES, MAX_SAVED_TELEMETRY_FRAMES,
};
use pc_detective_x::storage::TelemetryStore;
use pc_detective_x::ui::i18n::shape_arabic_for_egui;
use pc_detective_x::ui::screens_game::GameSubPage;
use pc_detective_x::ui::{configure_workstation_theme_and_fonts, ScreenTab};
use pc_detective_x::windows::{SensorAvailability, SourcedMetric, SystemMemoryDetails};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let unique = format!(
            "pcdx_v610_{prefix}_{}_{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        let path = std::env::temp_dir().join(unique);
        let _ = fs::create_dir_all(&path);
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn make_sample_frames(
    _start_ms: i64,
    count: usize,
    base_ft_ms: f64,
    with_stutter_at: Option<usize>,
) -> Vec<FrameSample> {
    let mut out = Vec::with_capacity(count);
    let mut t_s = 0.0_f64;
    for i in 0..count {
        let is_stutter = with_stutter_at.is_some_and(|idx| i >= idx && i < idx + 4);
        let ft = if is_stutter {
            132.0 + (i as f64 % 3.0) * 14.0
        } else {
            base_ft_ms + ((i % 5) as f64 - 2.0) * 0.25
        };
        out.push(FrameSample {
            time_s: t_s,
            frame_time_ms: ft,
            fps: 1000.0 / ft.max(0.1),
            display_latency_ms: None,
            gpu_active_ms: None,
            dropped: Some(is_stutter),
            application: "cod.exe".to_owned(),
            process_id: None,
            present_mode: None,
            swap_chain_address: Some("0x100".to_owned()),
            displayed_time_ms: Some(ft),
            focus_state: GameFocusState::Foreground,
        });
        t_s += ft / 1000.0;
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn make_telemetry_series(
    identity: &TrackedGameIdentity,
    start_ms: i64,
    count: usize,
    cpu_pct: f32,
    gpu_util: Option<u32>,
    gpu_temp: Option<u32>,
    cpu_temp: Option<f32>,
    ram_used_mb: u64,
    vram_used_mb: Option<u64>,
) -> Vec<TelemetryFrame> {
    (0..count)
        .map(|i| {
            let ts = start_ms + (i as i64) * 1000;
            TelemetryFrame {
                timestamp_unix_ms: ts,
                uptime_secs: 5000 + i as u64,
                cpu_total_pct: cpu_pct + (i % 3) as f32,
                cpu_per_core_pct: vec![cpu_pct; 8],
                cpu_frequency_mhz: 4700,
                cpu_temp_c: match cpu_temp {
                    Some(t) => SourcedMetric::available(t, "LHM"),
                    None => SourcedMetric::unavailable(
                        SensorAvailability::KernelDriverRequired,
                        "Unavailable",
                    ),
                },
                gpu: GpuTelemetry {
                    model_name: "NVIDIA GeForce RTX 4070 Ti".to_owned(),
                    utilization_pct: match gpu_util {
                        Some(u) => SourcedMetric::available(u, "NVML"),
                        None => {
                            SourcedMetric::unavailable(SensorAvailability::ApiUnavailable, "N/A")
                        }
                    },
                    temperature_c: match gpu_temp {
                        Some(t) => SourcedMetric::available(t, "NVML"),
                        None => {
                            SourcedMetric::unavailable(SensorAvailability::ApiUnavailable, "N/A")
                        }
                    },
                    vram_used_mb: match vram_used_mb {
                        Some(v) => SourcedMetric::available(v, "DXGI"),
                        None => {
                            SourcedMetric::unavailable(SensorAvailability::ApiUnavailable, "N/A")
                        }
                    },
                    dxgi_process_vram_mb: SourcedMetric::unavailable(
                        SensorAvailability::UnsupportedByHardware,
                        "N/A",
                    ),
                    vram_total_mb: SourcedMetric::available(12288, "DXGI"),
                    power_draw_w: SourcedMetric::available(220.0, "NVML"),
                    core_clock_mhz: SourcedMetric::available(2580, "NVML"),
                },
                memory: SystemMemoryDetails {
                    total_physical_mb: 32768,
                    available_physical_mb: 32768_u64.saturating_sub(ram_used_mb),
                    in_use_physical_mb: ram_used_mb,
                    commit_total_mb: SourcedMetric::available(ram_used_mb + 2048, "Win32"),
                    commit_limit_mb: SourcedMetric::available(40960, "Win32"),
                    standby_cached_mb: SourcedMetric::available(2048, "Win32"),
                    page_faults_per_sec: SourcedMetric::unavailable(
                        SensorAvailability::UnsupportedByHardware,
                        "N/A",
                    ),
                },
                disk_total_read_mbps: 12.0,
                disk_total_write_mbps: 3.0,
                top_processes: vec![ProcessTelemetry {
                    pid: identity.pid,
                    name: identity.name.clone(),
                    start_time_secs: identity.start_time_secs,
                    exe_path: identity.exe_path.clone(),
                    cpu_pct: cpu_pct * 0.65,
                    working_set_mb: 7200,
                    private_bytes_mb: SourcedMetric::available(8200, "Win32"),
                    disk_read_kbps: 2400,
                    disk_write_kbps: 100,
                    growth_rate_mb_per_min: 0.1,
                    r_squared: 0.1,
                    sample_count: 10,
                    observation_duration_mins: 0.5,
                    leak_assessment: ProcessLeakAssessment::Stable,
                }],
                storage_health: Vec::new(),
                self_overhead: SelfResourceMetrics {
                    app_cpu_pct: 0.2,
                    app_working_set_mb: 68.0,
                    app_private_mb: 55.0,
                    db_size_kb: 128,
                    db_writes_total: 10,
                    collection_duration_us: 400,
                    blackbox_records_total: 10,
                    blackbox_session_records: 10,
                    blackbox_session_start_ms: start_ms,
                    blackbox_last_sample_ms: ts,
                },
            }
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn build_synthetic_record(
    game_name: &str,
    pid: u32,
    seq: u32,
    started_ms: i64,
    duration_ms: i64,
    status: SavedSessionStatus,
    pinned: bool,
    base_ft_ms: f64,
    with_stutter_at: Option<usize>,
    include_focused: bool,
    cpu_temp: Option<f32>,
) -> SavedGameSessionRecord {
    let identity = TrackedGameIdentity {
        pid,
        start_time_secs: (started_ms / 1000).max(1) as u64,
        name: game_name.to_owned(),
        exe_path: format!(r"C:\Games\{game_name}"),
    };
    let mut session = GameSession::start(identity.clone(), started_ms);
    let end_ms = started_ms + duration_ms;
    if status == SavedSessionStatus::Completed {
        session.ended_at_unix_ms = Some(end_ms);
        session.is_active = false;
    }

    let samples = make_sample_frames(started_ms, 260, base_ft_ms, with_stutter_at);
    let thresholds = FrameSpikeThresholds::default();
    let full_sum = summarize_frames_with_thresholds(&samples, true, thresholds);
    let focused_sum = if include_focused {
        Some(full_sum.clone())
    } else {
        None
    };

    let frames = make_telemetry_series(
        &identity,
        started_ms,
        30,
        if base_ft_ms < 10.0 { 48.0 } else { 72.0 },
        Some(if base_ft_ms < 10.0 { 82 } else { 97 }),
        Some(if base_ft_ms < 10.0 { 66 } else { 77 }),
        cpu_temp,
        if base_ft_ms < 10.0 { 18_400 } else { 22_900 },
        Some(if base_ft_ms < 10.0 { 6_400 } else { 9_200 }),
    );
    let diagnosis = diagnose_game_session_with_meta(&session, &frames, &[], None);
    let primary_ref = focused_sum.as_ref().unwrap_or(&full_sum);
    let correlated_episodes = correlate_episodes_with_telemetry(
        &primary_ref.stutter_episodes,
        &frames,
        Some(started_ms),
        &identity,
    );
    let correlated_spikes =
        correlate_spikes_with_telemetry(&primary_ref.spikes, &frames, Some(started_ms), &identity);

    let session_id = make_session_id(&identity, started_ms, seq);
    let mut focus_timeline = FocusTimeline::new_for_identity(identity, 2.0);
    focus_timeline.set_capture_anchor_unix_ms(started_ms);
    focus_timeline.record_relative_transition(0.0, GameFocusState::Foreground, Some(pid));

    let mut summary = build_summary_for_record(
        session_id,
        &session,
        status,
        pinned,
        pinned.then_some(end_ms),
        end_ms,
        format!("PresentMon 2.6.0 — {game_name}"),
        SavedDataOrigin::LivePresentMon,
        Some(&full_sum),
        focused_sum.as_ref(),
        None,
        true,
        &frames,
        &diagnosis,
        Vec::new(),
    );
    summary.duration_ms = duration_ms;

    SavedGameSessionRecord {
        schema_version: GAME_SESSION_SCHEMA_VERSION,
        summary,
        session,
        focus_timeline,
        gameplay_segment: None,
        capture_anchor_unix_ms: Some(started_ms),
        full_summary: Some(full_sum),
        focused_summary: focused_sum,
        gameplay_summary: None,
        plot_samples: samples,
        correlated_episodes,
        correlated_spikes,
        telemetry_frames: frames,
        diagnosis,
        provider_info: None,
        methodology_notes: vec!["Synthetic test session".to_owned()],
        preserved_event_windows: Vec::new(),
    }
}

fn contains_unshaped_nominal_arabic_run(rendered: &str) -> bool {
    let mut run_len = 0usize;
    for ch in rendered.chars() {
        let code = ch as u32;
        // Nominal Arabic alphabet letters U+0621..=U+064A must be reshaped to presentation forms
        if (0x0621..=0x064A).contains(&code) {
            run_len += 1;
            if run_len >= 2 {
                return true;
            }
        } else {
            run_len = 0;
        }
    }
    false
}

#[test]
fn test_v610_settings_defaults_and_isolated_directory_name() {
    let iso = IsolatedDataDirGuard::new("v610_defaults");
    let s = AppSettings::default();
    assert_eq!(s.effective_game_session_retention_hours(), 72);
    assert_eq!(s.effective_game_session_max_storage_mib(), 500);
    assert_eq!(
        s.effective_game_session_max_storage_bytes(),
        500_u64 * 1024 * 1024
    );
    assert_eq!(s.effective_game_session_max_count(), 20);
    assert!(s.game_session_auto_cleanup);

    let dir = default_game_sessions_dir();
    assert!(
        dir.starts_with(iso.path()),
        "default_game_sessions_dir must resolve inside isolated PCDX_DATA_DIR: {}",
        dir.display()
    );
    assert_eq!(
        dir.file_name().and_then(|n| n.to_str()),
        Some("game_sessions")
    );
}

#[test]
fn test_v610_persist_restart_and_reopen_full_fidelity() {
    let dir = TempTestDir::new("restart_reopen");
    let now_ms = 1_770_000_000_000_i64;
    let mut rec = build_synthetic_record(
        "cod.exe",
        4200,
        1,
        now_ms - 600_000,
        180_000,
        SavedSessionStatus::Completed,
        false,
        8.5,
        Some(120),
        true,
        Some(64.0),
    );
    let session_id = rec.summary.session_id.clone();
    let expected_fps = rec.summary.avg_fps.expect("avg_fps");
    let context = pc_detective_x::storage::game_sessions::RecordedOptimizerContext {
        recorded_at_ms: now_ms,
        scan_utc: None,
        power_plan: Some("Custom scheme".into()),
        cpu_model: None,
        gpu_model: None,
        tracked_transaction_ids: vec![7, 12],
    };
    rec.summary.optimizer_context = Some(context.clone());
    let expected_episodes = rec.correlated_episodes.len();
    assert!(expected_episodes >= 1);

    {
        let mut store =
            GameSessionStore::open(dir.path(), RetentionPolicy::default(), now_ms).unwrap();
        let outcome = store.upsert_session(rec, RetentionPolicy::default(), now_ms, None);
        assert!(outcome.persisted);
        assert!(!outcome.storage_full_halted);
        assert_eq!(store.list_summaries().len(), 1);
    }

    // Reopen cleanly as a brand-new application startup
    let store2 =
        GameSessionStore::open(dir.path(), RetentionPolicy::default(), now_ms + 5_000).unwrap();
    assert_eq!(store2.list_summaries().len(), 1);
    let reopened = store2
        .load_session(&session_id)
        .expect("load reopened session");
    assert_eq!(reopened.summary.optimizer_context, Some(context));
    assert_eq!(reopened.summary.game_name, "cod.exe");
    assert_eq!(reopened.summary.status, SavedSessionStatus::Completed);
    assert!((reopened.summary.avg_fps.unwrap() - expected_fps).abs() < 1e-6);
    assert_eq!(reopened.correlated_episodes.len(), expected_episodes);
    assert!(!reopened.telemetry_frames.is_empty());
    assert!(reopened.summary.telemetry_agg.has_cpu_temp);
}

#[test]
fn test_v610_retention_72h_expiry_preserves_pinned_and_fresh() {
    let dir = TempTestDir::new("retention_72h");
    let now_ms = 1_770_500_000_000_i64;
    let expired_ts = now_ms - (73 * 3_600_000);
    let fresh_ts = now_ms - (24 * 3_600_000);

    let mut store = GameSessionStore::open(dir.path(), RetentionPolicy::default(), now_ms).unwrap();
    let old_unpinned = build_synthetic_record(
        "oldgame.exe",
        101,
        1,
        expired_ts - 60_000,
        60_000,
        SavedSessionStatus::Completed,
        false,
        10.0,
        None,
        true,
        None,
    );
    let old_pinned = build_synthetic_record(
        "pinnedgame.exe",
        102,
        2,
        expired_ts - 60_000,
        60_000,
        SavedSessionStatus::Completed,
        true,
        10.0,
        None,
        true,
        None,
    );
    let fresh_unpinned = build_synthetic_record(
        "freshgame.exe",
        103,
        3,
        fresh_ts - 60_000,
        60_000,
        SavedSessionStatus::Completed,
        false,
        10.0,
        None,
        true,
        None,
    );

    let old_unpinned_id = old_unpinned.summary.session_id.clone();
    let old_pinned_id = old_pinned.summary.session_id.clone();
    let fresh_id = fresh_unpinned.summary.session_id.clone();

    let no_auto = RetentionPolicy {
        auto_cleanup: false,
        ..Default::default()
    };
    store.upsert_session(old_unpinned, no_auto, now_ms, None);
    store.upsert_session(old_pinned, no_auto, now_ms, None);
    store.upsert_session(fresh_unpinned, no_auto, now_ms, None);
    assert_eq!(store.list_summaries().len(), 3);
    drop(store);

    // Restart with default auto_cleanup=true and 72h policy -> removes old unpinned only
    let store2 = GameSessionStore::open(dir.path(), RetentionPolicy::default(), now_ms).unwrap();
    let ids: Vec<&str> = store2
        .list_summaries()
        .iter()
        .map(|s| s.session_id.as_str())
        .collect();
    assert!(!ids.contains(&old_unpinned_id.as_str()));
    assert!(ids.contains(&old_pinned_id.as_str()));
    assert!(ids.contains(&fresh_id.as_str()));
}

#[test]
fn saved_benchmark_baseline_survives_startup_and_bulk_cleanup_until_released() {
    let dir = TempTestDir::new("saved_benchmark_baseline");
    let now = 1_770_600_000_000_i64;
    let record = build_synthetic_record(
        "baseline.exe",
        107,
        1,
        now,
        60_000,
        SavedSessionStatus::Completed,
        false,
        10.0,
        None,
        true,
        None,
    );
    let id = record.summary.session_id.clone();
    let policy = RetentionPolicy::default();
    let mut store = GameSessionStore::open(dir.path(), policy, now).unwrap();
    store.upsert_session(record, policy, now, None);
    drop(store);
    let later = now + policy.retention_ms() + 120_000;
    let mut reopened =
        GameSessionStore::open_with_baselines(dir.path(), policy, later, std::slice::from_ref(&id))
            .unwrap();
    assert_eq!(reopened.list_summaries()[0].session_id, id);
    assert!(!reopened.list_summaries()[0].pinned);
    assert_eq!(
        reopened
            .delete_all_unpinned(later, None)
            .removed_unpinned_all_count,
        0
    );
    reopened.set_benchmark_baselines(&[]);
    assert_eq!(
        reopened
            .delete_all_unpinned(later, None)
            .removed_unpinned_all_count,
        1
    );
}

#[test]
fn test_v610_retention_20_session_limit_and_oldest_unpinned_eviction() {
    let dir = TempTestDir::new("limit_20");
    let now_ms = 1_770_600_000_000_i64;
    let mut store = GameSessionStore::open(dir.path(), RetentionPolicy::default(), now_ms).unwrap();

    let mut oldest_two = Vec::new();
    for i in 0..22_i64 {
        let start = now_ms - (25 - i) * 3_600_000;
        let rec = build_synthetic_record(
            "apex.exe",
            (2000 + i) as u32,
            (i + 1) as u32,
            start,
            60_000,
            SavedSessionStatus::Completed,
            false,
            9.0,
            None,
            true,
            None,
        );
        if i < 2 {
            oldest_two.push(rec.summary.session_id.clone());
        }
        let res = store.upsert_session(rec, RetentionPolicy::default(), now_ms, None);
        assert!(res.persisted);
    }

    assert_eq!(store.list_summaries().len(), 20);
    for gone_id in &oldest_two {
        assert!(!store
            .list_summaries()
            .iter()
            .any(|s| &s.session_id == gone_id));
    }
}

#[test]
fn test_v610_storage_cap_evicts_oldest_unpinned_and_protects_active_and_pinned() {
    let dir = TempTestDir::new("storage_cap");
    let now_ms = 1_770_700_000_000_i64;

    let pinned_old = build_synthetic_record(
        "pinned.exe",
        301,
        1,
        now_ms - 10 * 3_600_000,
        60_000,
        SavedSessionStatus::Completed,
        true,
        9.0,
        Some(90),
        true,
        None,
    );
    let active_rec = build_synthetic_record(
        "active.exe",
        302,
        2,
        now_ms - 9 * 3_600_000,
        60_000,
        SavedSessionStatus::Recording,
        false,
        9.0,
        Some(90),
        true,
        None,
    );
    let old_unpinned = build_synthetic_record(
        "evictme.exe",
        303,
        3,
        now_ms - 8 * 3_600_000,
        60_000,
        SavedSessionStatus::Completed,
        false,
        9.0,
        Some(90),
        true,
        None,
    );
    let newest_rec = build_synthetic_record(
        "newest.exe",
        304,
        4,
        now_ms - 3_600_000,
        60_000,
        SavedSessionStatus::Completed,
        false,
        9.0,
        Some(90),
        true,
        None,
    );

    let wide_policy = RetentionPolicy {
        retention_hours: 72,
        max_storage_bytes: 500 * 1024 * 1024,
        max_sessions: 20,
        auto_cleanup: true,
    };
    let mut store = GameSessionStore::open(dir.path(), wide_policy, now_ms).unwrap();
    let pinned_id = pinned_old.summary.session_id.clone();
    let active_id = active_rec.summary.session_id.clone();
    let evict_id = old_unpinned.summary.session_id.clone();

    let sz1 = store
        .upsert_session(pinned_old, wide_policy, now_ms, None)
        .file_size_bytes;
    let sz2 = store
        .upsert_session(active_rec, wide_policy, now_ms, Some(&active_id))
        .file_size_bytes;
    let sz3 = store
        .upsert_session(old_unpinned, wide_policy, now_ms, Some(&active_id))
        .file_size_bytes;
    assert!(sz1 > 0 && sz2 > 0 && sz3 > 0);

    // Set max_storage_bytes just big enough for 3 records (pinned + active + newest) so 1 must be evicted
    let tight_cap = sz1 + sz2 + sz3 + 4096;
    let tight_policy = RetentionPolicy {
        retention_hours: 72,
        max_storage_bytes: tight_cap,
        max_sessions: 20,
        auto_cleanup: true,
    };
    let newest_id = newest_rec.summary.session_id.clone();
    let res = store.upsert_session(newest_rec, tight_policy, now_ms, Some(&active_id));
    assert!(res.persisted);
    assert!(store.storage_stats(tight_policy).total_bytes <= tight_cap);

    let remaining: Vec<&str> = store
        .list_summaries()
        .iter()
        .map(|s| s.session_id.as_str())
        .collect();
    assert!(remaining.contains(&pinned_id.as_str()));
    assert!(remaining.contains(&active_id.as_str()));
    assert!(remaining.contains(&newest_id.as_str()));
    assert!(!remaining.contains(&evict_id.as_str()));
}

#[test]
fn test_v610_pinned_quota_full_halts_persistence_gracefully_with_live_fps_unaffected() {
    let _iso = IsolatedDataDirGuard::new("v610_pinned_halt");
    let dir = TempTestDir::new("pinned_halt");
    let db_dir = TempTestDir::new("pinned_halt_db");
    let now_ms = 1_770_800_000_000_i64;
    let policy = RetentionPolicy {
        retention_hours: 72,
        max_storage_bytes: 500 * 1024 * 1024,
        max_sessions: 20,
        auto_cleanup: true,
    };
    let mut store = GameSessionStore::open(dir.path(), policy, now_ms).unwrap();
    for i in 0..20_i64 {
        let rec = build_synthetic_record(
            "pinned_fill.exe",
            (4000 + i) as u32,
            (i + 1) as u32,
            now_ms - (22 - i) * 3_600_000,
            60_000,
            SavedSessionStatus::Completed,
            true,
            10.0,
            None,
            true,
            None,
        );
        let res = store.upsert_session(rec, policy, now_ms, None);
        assert!(res.persisted);
    }

    // 21st unpinned session cannot fit without evicting pinned sessions -> halt gracefully with warning!
    let extra = build_synthetic_record(
        "extra_unpinned.exe",
        4999,
        99,
        now_ms - 10_000,
        10_000,
        SavedSessionStatus::Completed,
        false,
        10.0,
        None,
        true,
        None,
    );
    let halted = store.upsert_session(extra, policy, now_ms, None);
    assert!(!halted.persisted);
    assert!(halted.storage_full_halted);
    assert!(halted.warning_en.is_some());
    assert!(store.storage_halt_warning(Language::English).is_some());
    assert!(store.storage_halt_warning(Language::Arabic).is_some());
    assert_eq!(store.list_summaries().len(), 20);
    assert!(store.list_summaries().iter().all(|s| s.pinned));

    // Confirm auto_cleanup = false also refuses to silently delete unpinned sessions
    let no_auto_dir = TempTestDir::new("no_auto_halt");
    let no_auto = RetentionPolicy {
        retention_hours: 72,
        max_storage_bytes: 500 * 1024 * 1024,
        max_sessions: 2,
        auto_cleanup: false,
    };
    let mut store_no_auto = GameSessionStore::open(no_auto_dir.path(), no_auto, now_ms).unwrap();
    for i in 0..2_i64 {
        let r = build_synthetic_record(
            "game.exe",
            (500 + i) as u32,
            (i + 1) as u32,
            now_ms - (80 - i) * 3_600_000,
            30_000,
            SavedSessionStatus::Completed,
            false,
            10.0,
            None,
            true,
            None,
        );
        assert!(
            store_no_auto
                .upsert_session(r, no_auto, now_ms, None)
                .persisted
        );
    }
    let third = build_synthetic_record(
        "third.exe",
        503,
        3,
        now_ms - 5_000,
        5_000,
        SavedSessionStatus::Completed,
        false,
        10.0,
        None,
        true,
        None,
    );
    let third_res = store_no_auto.upsert_session(third, no_auto, now_ms, None);
    assert!(!third_res.persisted);
    assert!(third_res.storage_full_halted);
    assert_eq!(store_no_auto.list_summaries().len(), 2);

    // Live FPS monitoring in PcDetectiveApp continues unaffected even when store is full
    let tstore = Arc::new(TelemetryStore::open(&db_dir.path().join("t.db")).unwrap());
    let mut app = PcDetectiveApp::new_headless_for_test(
        tstore,
        AppSettings::default(),
        Vec::new(),
        Vec::new(),
        None,
        ScreenTab::GamePerformanceDetective,
    );
    app.apply_tab15_demo_mode(Language::English);
    assert!(matches!(
        app.game_detective_mut_for_test().frame_capture,
        FrameCaptureStatus::Available { .. }
    ));
}

#[test]
fn test_v610_interrupted_recovery_and_corrupt_schema_isolation_and_path_safety() {
    let dir = TempTestDir::new("recovery_corrupt");
    let now_ms = 1_770_900_000_000_i64;
    let rec_recording = build_synthetic_record(
        "crashed_app.exe",
        701,
        1,
        now_ms - 120_000,
        90_000,
        SavedSessionStatus::Recording,
        false,
        11.0,
        Some(80),
        true,
        None,
    );
    let rec_id = rec_recording.summary.session_id.clone();

    {
        let mut store =
            GameSessionStore::open(dir.path(), RetentionPolicy::default(), now_ms).unwrap();
        let active_str = rec_id.clone();
        let res = store.upsert_session(
            rec_recording,
            RetentionPolicy::default(),
            now_ms,
            Some(&active_str),
        );
        assert!(res.persisted);
    }

    // Write stale temp file, truncated/corrupted file, and future schema version v99 file
    fs::write(dir.path().join("orphan.tmp"), b"temp").unwrap();
    fs::write(dir.path().join("broken.pcdxs"), b"NOT_VALID_DATA").unwrap();
    let mut future_bytes = Vec::new();
    future_bytes.extend_from_slice(&GAME_SESSION_MAGIC);
    future_bytes.extend_from_slice(&99_u32.to_le_bytes());
    future_bytes.extend_from_slice(&0_u64.to_le_bytes());
    future_bytes.extend_from_slice(&0_u64.to_le_bytes());
    fs::write(dir.path().join("future_schema.pcdxs"), future_bytes).unwrap();

    let mut store2 =
        GameSessionStore::open(dir.path(), RetentionPolicy::default(), now_ms + 5_000).unwrap();
    // Stale temp cleaned
    assert!(!dir.path().join("orphan.tmp").exists());
    // Recording recovered cleanly as Interrupted
    assert_eq!(store2.list_summaries().len(), 1);
    let recovered = &store2.list_summaries()[0];
    assert_eq!(recovered.session_id, rec_id);
    assert_eq!(recovered.status, SavedSessionStatus::Interrupted);
    let full = store2.load_session(&rec_id).expect("load interrupted");
    assert_eq!(full.summary.status, SavedSessionStatus::Interrupted);
    assert!(!full.summary.capture_limitations.is_empty());

    // Corrupted + schema mismatch isolated into notices
    assert_eq!(store2.corrupted_notices().len(), 2);
    assert!(store2
        .corrupted_notices()
        .iter()
        .any(|c| c.file_name == "broken.pcdxs" && !c.schema_mismatch));
    assert!(store2
        .corrupted_notices()
        .iter()
        .any(|c| c.file_name == "future_schema.pcdxs" && c.schema_mismatch));

    // Path safety rejects traversal & deletes valid corrupted file cleanly
    assert!(!is_valid_session_id("../evil"));
    assert!(!is_valid_session_id("a/b"));
    assert!(matches!(
        store2.load_session("../evil"),
        Err(SessionLoadFailure::UnsafePath(_))
    ));
    assert!(matches!(
        store2.delete_corrupted_file("..\\outside.pcdxs"),
        Err(SessionLoadFailure::UnsafePath(_))
    ));
    store2.delete_corrupted_file("broken.pcdxs").unwrap();
    assert_eq!(store2.corrupted_notices().len(), 1);
}

#[test]
fn test_v610_downsample_preserves_peaks_and_episode_priority_telemetry() {
    let start_ms = 1_771_000_000_000_i64;
    let mut big_frames = make_sample_frames(start_ms, 2_500, 8.0, None);
    big_frames[1337].frame_time_ms = 412.5; // distinct peak outside grid boundaries
    let ds_frames = downsample_frame_samples(&big_frames, MAX_SAVED_PLOT_SAMPLES);
    assert!(ds_frames.len() <= MAX_SAVED_PLOT_SAMPLES);
    assert_eq!(
        ds_frames.first().unwrap().time_s,
        big_frames.first().unwrap().time_s
    );
    assert_eq!(
        ds_frames.last().unwrap().time_s,
        big_frames.last().unwrap().time_s
    );
    assert!(ds_frames
        .iter()
        .any(|s| (s.frame_time_ms - 412.5).abs() < 1e-6));

    let id = TrackedGameIdentity {
        pid: 888,
        start_time_secs: 1000,
        name: "test.exe".to_owned(),
        exe_path: String::new(),
    };
    let tele = make_telemetry_series(
        &id,
        start_ms,
        1_500,
        50.0,
        Some(80),
        Some(70),
        Some(65.0),
        16_000,
        Some(6_000),
    );
    let priority_ts = tele[923].timestamp_unix_ms;
    let ds_tele = downsample_telemetry_frames(&tele, &[priority_ts], MAX_SAVED_TELEMETRY_FRAMES);
    assert!(ds_tele.len() <= MAX_SAVED_TELEMETRY_FRAMES);
    assert!(ds_tele
        .iter()
        .any(|f| (f.timestamp_unix_ms - priority_ts).abs() <= 1_000));
}

#[test]
fn test_v610_comparison_accuracy_and_incompatible_scope_sensor_warnings() {
    let base_ms = 1_771_100_000_000_i64;
    // Session A: lower FPS (~80 FPS -> 12.5ms), with stutter, missing CPU temp
    let rec_a = build_synthetic_record(
        "cod.exe",
        111,
        1,
        base_ms - 7_200_000,
        120_000,
        SavedSessionStatus::Completed,
        false,
        12.5,
        Some(100),
        true,
        None,
    );
    // Session B: higher FPS (~125 FPS -> 8.0ms), smoother, CPU temp available
    let rec_b = build_synthetic_record(
        "cod.exe",
        222,
        2,
        base_ms - 600_000,
        120_000,
        SavedSessionStatus::Completed,
        false,
        8.0,
        None,
        true,
        Some(63.0),
    );

    let cmp_ok = compare_saved_sessions(
        &rec_a,
        &rec_b,
        ComparisonScopeMode::AutoMatchBest,
        ComparisonScopeMode::AutoMatchBest,
    );
    assert!(cmp_ok.scopes_compatible);
    assert!(cmp_ok.fps_metrics_comparable);
    assert_eq!(
        cmp_ok.resolved_scope_a,
        Some(AnalysisScope::FocusedGameplay)
    );
    assert_eq!(
        cmp_ok.resolved_scope_b,
        Some(AnalysisScope::FocusedGameplay)
    );
    let avg_row = cmp_ok
        .metrics
        .iter()
        .find(|m| m.key == "avg_fps")
        .expect("avg_fps row");
    assert!(avg_row.comparable);
    assert!(avg_row.pct_delta.unwrap() > 20.0);
    // Missing CPU temp in Session A -> percentage delta must be suppressed (`None`, `comparable == false`)
    let cpu_temp_row = cmp_ok
        .metrics
        .iter()
        .find(|m| m.key == "cpu_temp")
        .expect("cpu_temp row");
    assert!(!cpu_temp_row.comparable);
    assert!(cpu_temp_row.pct_delta.is_none());
    assert!(!cmp_ok.causation_disclaimer_en.is_empty());
    assert!(!cmp_ok.causation_disclaimer_ar.is_empty());

    // Incompatible scope comparison: FullSession vs FocusedGameplay -> hide % deltas on FPS metrics + emit warning
    let rec_full_only = build_synthetic_record(
        "cod.exe",
        333,
        3,
        base_ms - 3_600_000,
        120_000,
        SavedSessionStatus::Completed,
        false,
        12.5,
        Some(100),
        false,
        Some(68.0),
    );
    let cmp_mismatch = compare_saved_sessions(
        &rec_full_only,
        &rec_b,
        ComparisonScopeMode::Exact(AnalysisScope::FullSession),
        ComparisonScopeMode::Exact(AnalysisScope::FocusedGameplay),
    );
    assert!(!cmp_mismatch.scopes_compatible);
    assert!(!cmp_mismatch.fps_metrics_comparable);
    let avg_mismatch = cmp_mismatch
        .metrics
        .iter()
        .find(|m| m.key == "avg_fps")
        .unwrap();
    assert!(!avg_mismatch.comparable);
    assert!(avg_mismatch.pct_delta.is_none());
    assert!(!cmp_mismatch.warnings.is_empty());
}

#[test]
fn test_v610_headless_ui_history_archive_compare_settings_en_ar_and_safe_mode() {
    let base_ms = 1_771_200_000_000_i64;

    let strip_isolates = |s: &str| -> String {
        s.chars()
            .filter(|&c| {
                c != '\u{2066}'
                    && c != '\u{2067}'
                    && c != '\u{2068}'
                    && c != '\u{2069}'
                    && c != '\u{200E}'
                    && c != '\u{200F}'
            })
            .collect()
    };

    let _iso = IsolatedDataDirGuard::new("v610_headless_ui");
    for (lang, safe_mode) in [
        (Language::English, false),
        (Language::Arabic, false),
        (Language::English, true),
    ] {
        let db_dir = TempTestDir::new("ui_e2e");
        let store = Arc::new(TelemetryStore::open(&db_dir.path().join("t.db")).unwrap());
        let mut settings = AppSettings {
            language: lang,
            view_mode: UiViewMode::Advanced,
            safe_mode,
            ..Default::default()
        };
        if safe_mode {
            settings.runtime_safe_mode_override = true;
        }

        let mut app = PcDetectiveApp::new_headless_for_test(
            store.clone(),
            settings,
            Vec::new(),
            Vec::new(),
            None,
            ScreenTab::SettingsAndPerformance,
        );

        let rec_pinned = build_synthetic_record(
            "cod.exe",
            1001,
            1,
            base_ms - 80 * 3_600_000, // expired (>72h) AND pinned -> protected
            180_000,
            SavedSessionStatus::Completed,
            true,
            8.4,
            Some(100),
            true,
            Some(62.0),
        );
        let rec_expired = build_synthetic_record(
            "expired_unpinned.exe",
            1002,
            2,
            base_ms - 80 * 3_600_000, // expired (>72h) AND unpinned
            180_000,
            SavedSessionStatus::Completed,
            false,
            12.0,
            Some(80),
            true,
            Some(70.0),
        );
        let rec_fresh = build_synthetic_record(
            "cod.exe",
            1003,
            3,
            base_ms - 1_800_000,
            180_000,
            SavedSessionStatus::Completed,
            false,
            9.5,
            Some(110),
            true,
            Some(66.0),
        );
        let no_auto = RetentionPolicy {
            auto_cleanup: false,
            ..Default::default()
        };
        let pinned_id = rec_pinned.summary.session_id.clone();
        let fresh_id = rec_fresh.summary.session_id.clone();

        {
            let sstore = app.session_store_mut_for_test();
            assert!(
                sstore
                    .upsert_session(rec_pinned.clone(), no_auto, base_ms, None)
                    .persisted
            );
            assert!(
                sstore
                    .upsert_session(rec_expired, no_auto, base_ms, None)
                    .persisted
            );
            assert!(
                sstore
                    .upsert_session(rec_fresh.clone(), no_auto, base_ms, None)
                    .persisted
            );
        }

        let render_and_collect = |app: &mut PcDetectiveApp, w: f32, h: f32| -> String {
            let ctx = egui::Context::default();
            configure_workstation_theme_and_fonts(&ctx);
            let raw_input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(w, h),
                )),
                ..Default::default()
            };
            let settings_page = app.active_tab_for_test() == ScreenTab::SettingsAndPerformance;
            let mut shapes = ctx
                .run(raw_input.clone(), |ctx| app.render_ui_frame_for_test(ctx))
                .shapes;
            if settings_page {
                // The storage card may be below the fold when a long path or status wraps.
                // Exercise scrolling at the original viewport size and inspect the painted frames.
                for frame in 1..=12 {
                    let mut input = raw_input.clone();
                    input.time = Some(frame as f64 / 30.0);
                    input.events = vec![
                        egui::Event::PointerMoved(egui::pos2(w * 0.6, h * 0.5)),
                        egui::Event::MouseWheel {
                            unit: egui::MouseWheelUnit::Point,
                            delta: egui::vec2(0.0, -90.0),
                            modifiers: egui::Modifiers::NONE,
                        },
                    ];
                    shapes.extend(
                        ctx.run(input, |ctx| app.render_ui_frame_for_test(ctx))
                            .shapes,
                    );
                }
            }
            let text = strip_isolates(
                &shapes
                    .iter()
                    .filter_map(|s| match &s.shape {
                        egui::epaint::Shape::Text(t) => Some(t.galley.text()),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
                    .join("\n"),
            );
            assert!(
                !contains_unshaped_nominal_arabic_run(&text),
                "Detected unshaped Arabic text in lang={lang:?}, tab={:?}",
                app.active_tab_for_test()
            );
            text
        };

        // 1) Viewing Settings MUST NOT auto-delete expired unpinned session!
        let count_before_settings = app.session_store_for_test().list_summaries().len();
        let settings_text = render_and_collect(&mut app, 1440.0, 1200.0);
        assert_eq!(
            app.session_store_for_test().list_summaries().len(),
            count_before_settings
        );
        if lang == Language::English {
            assert!(
                settings_text.contains("Game Session History & Storage"),
                "settings text: {settings_text}"
            );
        } else {
            let shaped_ar = strip_isolates(&shape_arabic_for_egui("سجل جلسات الألعاب والتخزين"));
            assert!(settings_text.contains(&shaped_ar));
        }

        // Clean Expired removes expired unpinned, preserves pinned & fresh
        let policy_def = RetentionPolicy::default();
        let clean_out = app.session_store_mut_for_test().enforce_retention(
            policy_def,
            base_ms,
            CleanupTrigger::ManualExpired,
            None,
        );
        assert_eq!(clean_out.removed_expired_count, 1);
        assert_eq!(app.session_store_for_test().list_summaries().len(), 2);

        // 2) Render Game Performance Detective -> Session History, Saved Archive (Stutters Before/During/After), Compare
        app.set_active_tab_for_test(ScreenTab::GamePerformanceDetective);
        // Simulate another live cod.exe process running concurrently -> archive must never merge!
        app.apply_tab15_demo_mode(lang);

        app.game_detective_mut_for_test().active_subpage = GameSubPage::SessionHistory;
        let hist_text = render_and_collect(&mut app, 1440.0, 1000.0);
        assert!(hist_text.contains("cod.exe"));

        // Open archived session with stutters (works in Safe Mode too!)
        app.game_detective_mut_for_test()
            .open_saved_session_record(rec_pinned.clone());
        app.game_detective_mut_for_test().active_subpage = GameSubPage::GameplayAndStutters;
        let archive_stutter_text = render_and_collect(&mut app, 1280.0, 900.0);
        if lang == Language::English {
            assert!(archive_stutter_text.contains("SAVED SESSION (READ-ONLY ARCHIVE)"));
            assert!(archive_stutter_text.contains("Correlated Stutter Episodes"));
        } else {
            let shaped_banner =
                strip_isolates(&shape_arabic_for_egui("جلسة محفوظة (أرشيف للقراءة فقط)"));
            assert!(archive_stutter_text.contains(&shaped_banner));
        }

        // Compare two saved sessions
        {
            let gd = app.game_detective_mut_for_test();
            gd.compare_session_a_id = Some(fresh_id.clone());
            gd.compare_session_b_id = Some(pinned_id.clone());
            gd.compare_loaded_a = Some(std::sync::Arc::new(rec_fresh.clone()));
            gd.compare_loaded_b = Some(std::sync::Arc::new(rec_pinned.clone()));
            gd.active_subpage = GameSubPage::CompareSessions;
        }
        let cmp_text = render_and_collect(&mut app, 1600.0, 1200.0);
        assert!(cmp_text.contains("FPS"));
    }
}
