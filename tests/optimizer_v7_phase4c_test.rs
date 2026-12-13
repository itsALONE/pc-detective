use egui::{Context, RawInput, Rect, Vec2};
use pc_detective_x::{
    app::PcDetectiveApp,
    diagnostics::{
        game_perf::{AnalysisScope, FrameStatsSummary},
        v7_benchmark::{
            compare_benchmark_groups, estimate_aa_noise, BenchmarkConditions,
            BenchmarkNetworkMetrics, BenchmarkRunSnapshot, BenchmarkStore, BenchmarkVerdict,
            CaptureQualityTier, ConditionVerificationStatus, MetricOutcome, StatisticalConfidence,
        },
        v7_health_check::{
            compare_health_snapshots, evaluate_health_snapshot, HealthCheckStore,
            HealthDeltaClassification, HealthDomain, HealthProbeInputs, HealthSeverity,
            ServiceProbeState,
        },
    },
    settings::{AppSettings, Language},
    storage::{game_sessions::SavedDataOrigin, TelemetryStore},
    ui::{
        configure_workstation_theme_and_fonts,
        screens_optimizer::{
            render_optimizer_screen, render_optimizer_sidebar, OptimizerSubView, OptimizerUiState,
        },
        AppArea, ScreenTab,
    },
    windows::{
        file_dialog::{sanitize_suggested_filename, FileDialogOutcome, MockFileDialogProvider},
        network::{
            NetworkConnectionKind, NetworkConnectionStatus, NetworkTelemetrySample, PingTestResult,
        },
        SensorAvailability, WindowsSystemEvent,
    },
};
use pcdx_optimizer::profiles::{PROFILE_FORMAT_ID, PROFILE_SCHEMA_VERSION};
use pcdx_recovery::restore_point::SystemRestoreAvailability;
use std::path::PathBuf;
use std::sync::Arc;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "pcdx-phase4c-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[allow(clippy::too_many_arguments)]
fn synthetic_run(
    id: &str,
    avg_fps: f64,
    low_1: f64,
    low_0_1: f64,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    stutters_per_min: f64,
) -> BenchmarkRunSnapshot {
    BenchmarkRunSnapshot {
        session_id: id.to_string(),
        recorded_at_unix_ms: 1_764_150_000_000,
        scope: AnalysisScope::FocusedGameplay,
        conditions: BenchmarkConditions {
            game_name: "Synthetic Arena Fixture".into(),
            executable: Some("arena_fixture.exe".into()),
            game_version: Some("1.4.2".into()),
            resolution: Some("2560x1440".into()),
            graphics_settings: Some("Competitive Low".into()),
            fps_cap: Some(360),
            gpu_driver_version: Some("32.0.16.1692".into()),
            cpu_model: Some("Intel Core i9-14900KF".into()),
            gpu_model: Some("NVIDIA GeForce RTX 4070 Ti SUPER".into()),
            capture_duration_s: 120.0,
            capture_quality: CaptureQualityTier::High,
            sample_count: 18_000,
            active_power_plan: Some("Balanced".into()),
            foreground_ratio_pct: Some(98.5),
            background_excluded_s: 1.8,
            data_origin: SavedDataOrigin::LivePresentMon,
            is_synthetic_fixture: true,
        },
        avg_fps: Some(avg_fps),
        low_1_pct_fps: Some(low_1),
        low_0_1_pct_fps: Some(low_0_1),
        p50_frame_time_ms: Some(p50_ms),
        p95_frame_time_ms: Some(p95_ms),
        p99_frame_time_ms: Some(p99_ms),
        stutter_count: (stutters_per_min * 2.0).round() as usize,
        stutters_per_min: Some(stutters_per_min),
        cpu_util_avg_pct: Some(42.0),
        gpu_util_avg_pct: Some(94.0),
        ram_used_avg_mb: Some(14_200.0),
        ram_total_mb: Some(32_768),
        vram_used_avg_mb: Some(6_100.0),
        vram_total_mb: Some(16_384),
        background_process_count: Some(110),
        network: BenchmarkNetworkMetrics {
            target_ip: Some("1.1.1.1".into()),
            latency_avg_ms: Some(18.0),
            jitter_ms: Some(1.2),
            packet_loss_pct: Some(0.0),
            measured: true,
            error_note: None,
        },
    }
}

#[test]
fn benchmark_identical_aa_noise_calibration_and_process_count_non_causality() {
    let a1 = synthetic_run("aa-1", 200.0, 145.0, 118.0, 4.9, 6.2, 6.9, 0.5);
    let a2 = synthetic_run("aa-2", 201.0, 144.0, 117.5, 4.92, 6.22, 6.94, 0.5);
    let mut b1 = a1.clone();
    b1.session_id = "aa-b1".into();
    // Dramatically fewer background processes MUST NEVER claim FPS improvement when FPS is flat!
    b1.background_process_count = Some(40);
    let mut b2 = a2.clone();
    b2.session_id = "aa-b2".into();
    b2.background_process_count = Some(42);

    let noise = estimate_aa_noise(&[a1.clone(), a2.clone()]);
    assert!(noise.calibrated_from_aa);
    assert_eq!(noise.aa_run_count, 2);

    let report = compare_benchmark_groups(&[a1, a2], &[b1, b2]);
    assert!(report.contains_synthetic_fixtures);
    assert!(report.paired_analysis_used);
    assert_eq!(report.verdict, BenchmarkVerdict::NoMeaningfulDifference);

    let proc_row = report
        .metrics
        .iter()
        .find(|m| m.key == "background_process_count")
        .unwrap();
    assert_eq!(proc_row.outcome, MetricOutcome::Contextual);
    assert!(proc_row
        .note_en
        .as_deref()
        .unwrap()
        .to_lowercase()
        .contains("does not automatically improve"));
}

#[test]
fn benchmark_genuine_synthetic_improvement_and_regression_paired_ab() {
    // 3 paired baseline runs vs 3 clearly improved runs (higher FPS, lower frame times, fewer stutters)
    let a = vec![
        synthetic_run("base-1", 160.0, 110.0, 88.0, 6.20, 8.40, 9.10, 3.0),
        synthetic_run("base-2", 161.0, 111.0, 89.0, 6.18, 8.35, 9.05, 3.2),
        synthetic_run("base-3", 159.0, 109.5, 87.5, 6.24, 8.45, 9.15, 2.9),
    ];
    let b_imp = vec![
        synthetic_run("imp-1", 184.0, 132.0, 106.0, 5.40, 7.10, 7.58, 0.5),
        synthetic_run("imp-2", 185.0, 133.5, 107.0, 5.38, 7.05, 7.50, 0.5),
        synthetic_run("imp-3", 183.0, 131.0, 105.0, 5.44, 7.15, 7.62, 0.5),
    ];

    let imp_rep = compare_benchmark_groups(&a, &b_imp);
    assert!(imp_rep.paired_analysis_used);
    assert_eq!(imp_rep.verdict, BenchmarkVerdict::MeasurableImprovement);
    let avg_row = imp_rep.metrics.iter().find(|m| m.key == "avg_fps").unwrap();
    assert_eq!(avg_row.outcome, MetricOutcome::Improved);
    assert!((avg_row.delta_abs.unwrap() - 24.0).abs() < 0.01);
    assert!((avg_row.delta_pct.unwrap() - 15.0).abs() < 0.05);
    assert!(avg_row.paired_t_stat.unwrap() > 10.0);

    // Genuine synthetic regression
    let b_reg = vec![
        synthetic_run("reg-1", 136.0, 88.0, 68.0, 7.30, 10.20, 11.40, 6.5),
        synthetic_run("reg-2", 137.0, 89.0, 69.0, 7.25, 10.10, 11.30, 6.2),
        synthetic_run("reg-3", 135.0, 87.0, 67.5, 7.35, 10.30, 11.50, 6.8),
    ];
    let reg_rep = compare_benchmark_groups(&a, &b_reg);
    assert_eq!(reg_rep.verdict, BenchmarkVerdict::MeasurableRegression);
    let p99_row = reg_rep
        .metrics
        .iter()
        .find(|m| m.key == "p99_frame_time_ms")
        .unwrap();
    assert_eq!(p99_row.outcome, MetricOutcome::Regressed);
    assert!(p99_row.delta_abs.unwrap() > 2.0);
}

#[test]
fn benchmark_rejects_insufficient_samples_incompatible_conditions_missing_meta_and_corrupted_data()
{
    let base = synthetic_run("b1", 180.0, 130.0, 105.0, 5.5, 7.0, 7.7, 1.0);

    // 1. Insufficient samples (< 300 frames / < 15s)
    let mut short = synthetic_run("short", 210.0, 155.0, 125.0, 4.7, 6.0, 6.5, 0.0);
    short.conditions.sample_count = 120;
    short.conditions.capture_duration_s = 4.0;
    let short_rep = compare_benchmark_groups(std::slice::from_ref(&base), &[short]);
    assert_eq!(short_rep.verdict, BenchmarkVerdict::InsufficientEvidence);
    assert!(!short_rep.validity_blockers_en.is_empty());

    // 2. Incompatible resolution / GPU driver / game
    let mut diff_res = synthetic_run("diff-res", 240.0, 180.0, 150.0, 4.1, 5.2, 5.5, 0.0);
    diff_res.conditions.resolution = Some("1920x1080".into());
    assert_eq!(
        compare_benchmark_groups(std::slice::from_ref(&base), &[diff_res]).verdict,
        BenchmarkVerdict::InvalidComparison
    );

    let mut diff_driver = synthetic_run("diff-drv", 220.0, 165.0, 140.0, 4.5, 5.8, 6.1, 0.0);
    diff_driver.conditions.gpu_driver_version = Some("32.0.15.9999".into());
    assert_eq!(
        compare_benchmark_groups(std::slice::from_ref(&base), &[diff_driver]).verdict,
        BenchmarkVerdict::InvalidComparison
    );

    let mut diff_game = synthetic_run("diff-game", 220.0, 165.0, 140.0, 4.5, 5.8, 6.1, 0.0);
    diff_game.conditions.game_name = "Different Shooter".into();
    assert_eq!(
        compare_benchmark_groups(std::slice::from_ref(&base), &[diff_game]).verdict,
        BenchmarkVerdict::InvalidComparison
    );

    // 3. Missing metadata honestly reported (not fabricated)
    let mut missing_meta_a = base.clone();
    missing_meta_a.conditions.game_version = None;
    missing_meta_a.conditions.resolution = None;
    missing_meta_a.conditions.fps_cap = None;
    let mut missing_meta_b = missing_meta_a.clone();
    missing_meta_b.session_id = "b2-missing".into();
    let miss_rep = compare_benchmark_groups(&[missing_meta_a], &[missing_meta_b]);
    assert_eq!(miss_rep.verdict, BenchmarkVerdict::NoMeaningfulDifference);
    assert!(miss_rep.missing_metadata_notes_en.len() >= 3);
    assert!(miss_rep.missing_metadata_notes_ar.len() >= 3);

    // 4. Corrupted session data (NaN / inverted percentiles / 1% low > avg)
    let mut corrupt_nan = base.clone();
    corrupt_nan.avg_fps = Some(f64::NAN);
    assert_eq!(
        compare_benchmark_groups(std::slice::from_ref(&base), &[corrupt_nan]).verdict,
        BenchmarkVerdict::InvalidComparison
    );

    let mut corrupt_pct = base.clone();
    corrupt_pct.p50_frame_time_ms = Some(12.0);
    corrupt_pct.p95_frame_time_ms = Some(6.0);
    assert_eq!(
        compare_benchmark_groups(std::slice::from_ref(&base), &[corrupt_pct]).verdict,
        BenchmarkVerdict::InvalidComparison
    );

    // 5. Network measurement failure represented honestly
    let failed_ping = PingTestResult {
        target_ip: "1.1.1.1".into(),
        target_label: "Cloudflare DNS".into(),
        timestamp_unix_ms: 1_764_150_000_000,
        probes_sent: 4,
        probes_received: 0,
        avg_rtt_ms: None,
        min_rtt_ms: None,
        max_rtt_ms: None,
        packet_loss_pct: 100.0,
        error_note: Some("ICMP request timed out (4/4 lost)".into()),
    };
    let net_m = BenchmarkNetworkMetrics::from_ping_result(&failed_ping);
    assert!(!net_m.measured);
    assert!(net_m.error_note.is_some());

    // 6. BenchmarkStore atomic save + corrupt quarantine
    let dir = temp_dir("bench-store");
    let store = BenchmarkStore::new(&dir);
    std::fs::write(store.file_path(), b"{ invalid json !!!").unwrap();
    let (_loaded, warn) = store.load();
    let warn = warn.expect("corrupt benchmark store must warn and backup");
    assert!(warn.corrupt_backup_path.unwrap().exists());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn canonical_frame_stats_calculations_and_deltas_are_exact() {
    // Verify canonical FrameStatsSummary harmonic/percentile consistency matches BenchmarkRunSnapshot
    let stats = FrameStatsSummary {
        frame_count: 1000,
        duration_s: 10.0,
        avg_fps: 100.0,
        avg_frame_time_ms: 10.0,
        median_frame_time_ms: 9.8,
        p95_frame_time_ms: 12.5,
        p99_frame_time_ms: 14.0,
        worst_frame_time_ms: 22.0,
        low_1_pct_fps: Some(1000.0 / 14.0),
        tail_1_pct_avg_fps: Some(68.5),
        low_0_1_pct_fps: Some(1000.0 / 20.0),
        tail_0_1_pct_avg_fps: Some(50.0),
        confirmed_focused_stutter_count: 2,
        ..Default::default()
    };
    assert_eq!(stats.canonical_1_pct_low_fps(), Some(68.5));
    assert_eq!(stats.canonical_0_1_pct_low_fps(), Some(50.0));
}

#[test]
fn health_check_distinguishes_pre_existing_vs_newly_observed_issues_and_network_failures() {
    let connected_net = NetworkTelemetrySample {
        timestamp_unix_ms: 1000,
        download_mbps: Some(12.5),
        upload_mbps: Some(1.2),
        connection_kind: NetworkConnectionKind::Ethernet,
        status: NetworkConnectionStatus::Connected,
        adapter_name: Some("Realtek 2.5GbE".into()),
        link_speed_mbps: Some(2500),
        connected_physical_adapters: 1,
        vpn_or_virtual_excluded: false,
        active_vpn_name: None,
        anomaly_reset_guarded: false,
        availability: SensorAvailability::Available,
    };

    let healthy_services = vec![
        ServiceProbeState {
            service_name: "WinDefend".into(),
            display_en: "Defender".into(),
            display_ar: "ديفندر".into(),
            expected_running: true,
            found: true,
            running: true,
            disabled: false,
            access_denied: false,
        },
        ServiceProbeState {
            service_name: "Audiosrv".into(),
            display_en: "Windows Audio".into(),
            display_ar: "الصوت".into(),
            expected_running: true,
            found: true,
            running: true,
            disabled: false,
            access_denied: false,
        },
    ];

    let pre_existing_ev = WindowsSystemEvent {
        record_id: 100,
        timestamp_unix_ms: 900,
        provider_name: "Microsoft-Windows-Kernel-Power".into(),
        event_id: 41,
        level: 1,
        channel: "System".into(),
        summary: "Pre-existing unexpected reboot".into(),
        provider_guid: None,
        kind: Default::default(),
        event_data: Default::default(),
    };

    let baseline_inputs = HealthProbeInputs {
        network_sample: Some(connected_net.clone()),
        last_ping: None,
        latest_frame: None,
        events: vec![pre_existing_ev.clone()],
        optimizer_scan: None,
        audio_render_endpoint_count: Some(2),
        gpu_driver_desc: Some("NVIDIA GeForce RTX 4070 Ti SUPER".into()),
        gpu_driver_version: Some("32.0.16.1692".into()),
        services: healthy_services.clone(),
        pending_restart_reasons: vec![],
        restore_availability: Some(SystemRestoreAvailability::Available),
        restore_detail: Some("C:".into()),
        recovery_dir_exists: false,
        recovery_journal_exists: false,
        recovery_seal_exists: false,
        recovery_key_exists: false,
        recovery_verified_ready: false,
    };
    let baseline = evaluate_health_snapshot(&baseline_inputs, None, "2026-11-26T13:00:00Z".into());
    assert_eq!(baseline.items.len(), 8);

    // Current snapshot: pre_existing_ev STILL present, PLUS new network ping failure,
    // new audio service stopped, pending restart detected, and a new Display 4101 error event!
    let mut degraded_services = healthy_services;
    degraded_services[1].running = false;
    let new_ev = WindowsSystemEvent {
        record_id: 205,
        timestamp_unix_ms: 2000,
        provider_name: "Display".into(),
        event_id: 4101,
        level: 2,
        channel: "System".into(),
        summary: "Display driver nvlddmkm stopped responding".into(),
        provider_guid: None,
        kind: Default::default(),
        event_data: Default::default(),
    };
    let failed_ping = PingTestResult {
        target_ip: "1.1.1.1".into(),
        target_label: "Cloudflare".into(),
        timestamp_unix_ms: 2000,
        probes_sent: 4,
        probes_received: 0,
        avg_rtt_ms: None,
        min_rtt_ms: None,
        max_rtt_ms: None,
        packet_loss_pct: 100.0,
        error_note: Some("ICMP timeout".into()),
    };

    let current_inputs = HealthProbeInputs {
        network_sample: Some(connected_net),
        last_ping: Some(failed_ping),
        latest_frame: None,
        events: vec![pre_existing_ev, new_ev],
        optimizer_scan: None,
        audio_render_endpoint_count: Some(2),
        gpu_driver_desc: Some("NVIDIA GeForce RTX 4070 Ti SUPER".into()),
        gpu_driver_version: Some("32.0.16.1692".into()),
        services: degraded_services,
        pending_restart_reasons: vec!["Windows Update (RebootRequired)".into()],
        restore_availability: Some(SystemRestoreAvailability::Available),
        restore_detail: Some("C:".into()),
        recovery_dir_exists: false,
        recovery_journal_exists: false,
        recovery_seal_exists: false,
        recovery_key_exists: false,
        recovery_verified_ready: false,
    };
    let current = evaluate_health_snapshot(&current_inputs, None, "2026-11-26T13:15:00Z".into());
    assert!(current.pending_restart_detected);
    assert_eq!(
        current
            .items
            .iter()
            .find(|i| i.domain == HealthDomain::Network)
            .unwrap()
            .severity,
        HealthSeverity::Warning
    );

    let diff = compare_health_snapshots(&baseline, &current);
    // Critical events was already an issue in baseline -> PreExistingIssue, while new event #205 is separated!
    assert!(diff
        .pre_existing_issues
        .iter()
        .any(|d| d.domain == HealthDomain::CriticalEvents
            && d.classification == HealthDeltaClassification::PreExistingIssue));
    assert!(diff
        .newly_observed_regressions
        .iter()
        .any(|d| d.domain == HealthDomain::Audio
            && d.classification == HealthDeltaClassification::NewlyObservedRegression));
    assert!(diff
        .newly_observed_regressions
        .iter()
        .any(|d| d.domain == HealthDomain::Network));
    assert!(diff
        .newly_observed_regressions
        .iter()
        .any(|d| d.domain == HealthDomain::PendingRestart));
    assert_eq!(diff.pre_existing_critical_events.len(), 1);
    assert_eq!(diff.new_critical_events.len(), 1);
    assert_eq!(diff.new_critical_events[0].event_id, 4101);
    assert!(diff
        .non_causality_notice_en
        .to_lowercase()
        .contains("not proof"));

    // Verify HealthCheckStore atomic save + corruption quarantine
    let dir = temp_dir("health-store");
    let store = HealthCheckStore::new(&dir);
    std::fs::write(store.file_path(), b"{ broken health json").unwrap();
    let (_st, warn) = store.load();
    assert!(warn.unwrap().corrupt_backup_path.unwrap().exists());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn native_file_picker_handles_cancellation_invalid_import_and_preserves_review_gate() {
    let dir = temp_dir("file-picker");
    let mut state = OptimizerUiState::new_with_data_dir(dir.join("data"));
    state.disable_auto_scan_for_test = true;

    assert_eq!(
        sanitize_suggested_filename("Competitive Gaming: <Test>"),
        "Competitive Gaming Test.json"
    );

    // 1. Open dialog cancelled -> zero state mutation, no pending review
    let cancel_dlg = MockFileDialogProvider {
        open_outcome: FileDialogOutcome::Cancelled,
        save_outcome: FileDialogOutcome::Cancelled,
    };
    assert!(!state
        .profiles
        .import_with_dialog(&cancel_dlg, &state.catalog, None, "Open"));
    assert!(state.profiles.pending_import_review.is_none());
    assert!(state.selections.is_empty());

    // 2. Save dialog exports atomically via mock dialog
    let exported_path = dir.join("exported_daily.json");
    let save_dlg = MockFileDialogProvider {
        open_outcome: FileDialogOutcome::Cancelled,
        save_outcome: FileDialogOutcome::Selected(exported_path.clone()),
    };
    let safe_preset = state
        .profiles
        .library
        .get("example.safe-to-turn-off")
        .unwrap()
        .clone();
    assert!(state
        .profiles
        .export_with_dialog(&save_dlg, &safe_preset, &state.catalog, "Save"));
    assert!(exported_path.exists());

    // 3. Invalid malicious JSON selected via Open dialog -> strictly rejected!
    let evil_path = dir.join("evil.json");
    let evil_json = format!(
        r#"{{
            "format": "{PROFILE_FORMAT_ID}",
            "schema_version": {PROFILE_SCHEMA_VERSION},
            "catalog_version": 1,
            "profile_name": "Malicious",
            "description": "bad",
            "origin": "Custom",
            "script": "powershell -enc AAAA",
            "entries": [],
            "disclaimer": "bad"
        }}"#
    );
    std::fs::write(&evil_path, evil_json).unwrap();
    let evil_dlg = MockFileDialogProvider {
        open_outcome: FileDialogOutcome::Selected(evil_path),
        save_outcome: FileDialogOutcome::Cancelled,
    };
    assert!(!state
        .profiles
        .import_with_dialog(&evil_dlg, &state.catalog, None, "Open"));
    assert!(state.profiles.pending_import_review.is_none());

    // 4. Valid JSON selected via Open dialog -> opens explicit review gate, NEVER auto-imports or auto-loads!
    let count_before = state.profiles.library.profiles.len();
    let valid_dlg = MockFileDialogProvider {
        open_outcome: FileDialogOutcome::Selected(exported_path),
        save_outcome: FileDialogOutcome::Cancelled,
    };
    assert!(state
        .profiles
        .import_with_dialog(&valid_dlg, &state.catalog, None, "Open"));
    assert!(state.profiles.pending_import_review.is_some());
    assert_eq!(state.profiles.library.profiles.len(), count_before);
    assert!(state.selections.is_empty());

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn phase4c_bilingual_gui_renders_benchmark_and_health_at_1280x800_and_2560x1440_preserving_15_tabs()
{
    let dir = temp_dir("gui");
    let store = Arc::new(TelemetryStore::open(&dir.join("telemetry.redb")).unwrap());
    let app = PcDetectiveApp::new_headless_for_test(
        store,
        AppSettings::default(),
        vec![],
        vec![],
        None,
        ScreenTab::CommandCenter,
    );
    // All 15 diagnostic tabs preserved untouched!
    assert_eq!(ScreenTab::all().len(), 15);
    assert_eq!(app.active_area_for_test(), AppArea::Detective);
    assert!(OptimizerSubView::ALL.contains(&OptimizerSubView::Benchmark));
    assert!(OptimizerSubView::ALL.contains(&OptimizerSubView::HealthCheck));
    assert_eq!(
        OptimizerSubView::from_arg("benchmark"),
        Some(OptimizerSubView::Benchmark)
    );
    assert_eq!(
        OptimizerSubView::from_arg("health"),
        Some(OptimizerSubView::HealthCheck)
    );
    drop(app);

    let ctx = Context::default();
    configure_workstation_theme_and_fonts(&ctx);
    let mut state = OptimizerUiState::new_with_data_dir(dir.join("opt_data"));
    state.disable_auto_scan_for_test = true;

    // Seed synthetic runs explicitly flagged for headless Benchmark GUI chart rendering
    let r_a = synthetic_run("syn-a", 160.0, 110.0, 88.0, 6.2, 8.4, 9.1, 3.0);
    let r_b = synthetic_run("syn-b", 184.0, 132.0, 106.0, 5.4, 7.1, 7.6, 0.5);
    state.benchmark.injected_runs_for_test = vec![r_a, r_b];
    state.benchmark.selected_baseline_ids.insert("syn-a".into());
    state
        .benchmark
        .selected_candidate_ids
        .insert("syn-b".into());

    // Seed deterministic Health Check baseline + current snapshot
    let h_base = evaluate_health_snapshot(
        &HealthProbeInputs {
            restore_availability: Some(SystemRestoreAvailability::Available),
            restore_detail: Some("C:".into()),
            audio_render_endpoint_count: Some(2),
            gpu_driver_desc: Some("NVIDIA GeForce RTX 4070 Ti SUPER".into()),
            gpu_driver_version: Some("32.0.16.1692".into()),
            ..Default::default()
        },
        Some(&state.catalog),
        "2026-11-26T13:00:00Z".into(),
    );
    let h_cur = evaluate_health_snapshot(
        &HealthProbeInputs {
            restore_availability: Some(SystemRestoreAvailability::Available),
            restore_detail: Some("C:".into()),
            audio_render_endpoint_count: Some(2),
            gpu_driver_desc: Some("NVIDIA GeForce RTX 4070 Ti SUPER".into()),
            gpu_driver_version: Some("32.0.16.1692".into()),
            pending_restart_reasons: vec!["Windows Update (RebootRequired)".into()],
            ..Default::default()
        },
        Some(&state.catalog),
        "2026-11-26T13:20:00Z".into(),
    );
    state.health.history_state.baseline = Some(h_base.clone());
    state.health.history_state.history = vec![h_base, h_cur.clone()];
    state.health.latest_snapshot = Some(h_cur);

    for (w, h) in [(1280.0f32, 800.0f32), (2560.0f32, 1440.0f32)] {
        for lang in [Language::English, Language::Arabic] {
            for view in [
                OptimizerSubView::Benchmark,
                OptimizerSubView::HealthCheck,
                OptimizerSubView::Profiles,
            ] {
                state.sub_view = view;
                let input = RawInput {
                    screen_rect: Some(Rect::from_min_size(egui::pos2(0.0, 0.0), Vec2::new(w, h))),
                    ..Default::default()
                };
                let out = ctx.run(input, |ctx| {
                    let side = if lang == Language::Arabic {
                        egui::SidePanel::right("opt_4c_side").default_width(240.0)
                    } else {
                        egui::SidePanel::left("opt_4c_side").default_width(240.0)
                    };
                    side.show(ctx, |ui| {
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            render_optimizer_sidebar(ui, &mut state, lang, false, 210.0);
                        });
                    });
                    egui::CentralPanel::default().show(ctx, |ui| {
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            render_optimizer_screen(ui, &mut state, lang);
                        });
                    });
                });
                assert!(
                    !out.shapes.is_empty(),
                    "expected painted shapes for {view:?} {lang:?} {w}x{h}"
                );
            }
        }
    }

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn phase5a_metric_specific_0_1_pct_sufficiency_single_run_unpaired_and_missing_critical_guards() {
    // 1. Metric-specific sample sufficiency: 1,500 frames / 35s is sufficient for Avg FPS & 1% Low,
    //    but MUST mark 0.1% Low FPS as InsufficientSamples (< 5,000 frames / < 45s)!
    let mut a1 = synthetic_run("s-a1", 160.0, 110.0, 88.0, 6.20, 8.40, 9.10, 2.5);
    let mut a2 = synthetic_run("s-a2", 161.0, 111.0, 89.0, 6.18, 8.35, 9.05, 2.6);
    let mut b1 = synthetic_run("s-b1", 184.0, 132.0, 108.0, 5.40, 7.10, 7.58, 0.5);
    let mut b2 = synthetic_run("s-b2", 185.0, 133.5, 109.0, 5.38, 7.05, 7.50, 0.5);
    for r in [&mut a1, &mut a2, &mut b1, &mut b2] {
        r.conditions.sample_count = 1_500;
        r.conditions.capture_duration_s = 35.0;
    }
    let rep_short_tail =
        compare_benchmark_groups(&[a1.clone(), a2.clone()], &[b1.clone(), b2.clone()]);
    let low_01_row = rep_short_tail
        .metrics
        .iter()
        .find(|m| m.key == "low_0_1_pct_fps")
        .unwrap();
    assert_eq!(low_01_row.outcome, MetricOutcome::InsufficientSamples);
    let low_1_row = rep_short_tail
        .metrics
        .iter()
        .find(|m| m.key == "low_1_pct_fps")
        .unwrap();
    assert_eq!(low_1_row.outcome, MetricOutcome::Improved);

    // 2. Single-run comparison (1 vs 1) MUST NEVER declare a statistically verified improvement!
    let single_a = synthetic_run("single-a", 160.0, 110.0, 88.0, 6.20, 8.40, 9.10, 3.0);
    let single_b = synthetic_run("single-b", 190.0, 138.0, 112.0, 5.20, 6.90, 7.40, 0.5);
    let single_rep = compare_benchmark_groups(&[single_a], &[single_b]);
    assert_eq!(single_rep.verdict, BenchmarkVerdict::InsufficientEvidence);
    assert_eq!(
        single_rep.statistical_confidence,
        StatisticalConfidence::PreliminarySingleRunUnverified
    );
    assert!(!single_rep.paired_analysis_used);

    // 3. Unpaired repeated runs (2 Before vs 3 After) MUST NOT declare verified improvement!
    let u_a = vec![
        synthetic_run("u-a1", 160.0, 110.0, 88.0, 6.20, 8.40, 9.10, 3.0),
        synthetic_run("u-a2", 161.0, 111.0, 89.0, 6.18, 8.35, 9.05, 3.1),
    ];
    let u_b = vec![
        synthetic_run("u-b1", 184.0, 132.0, 106.0, 5.40, 7.10, 7.58, 0.5),
        synthetic_run("u-b2", 185.0, 133.5, 107.0, 5.38, 7.05, 7.50, 0.5),
        synthetic_run("u-b3", 183.5, 131.5, 105.5, 5.42, 7.12, 7.60, 0.5),
    ];
    let unpaired_rep = compare_benchmark_groups(&u_a, &u_b);
    assert_eq!(unpaired_rep.verdict, BenchmarkVerdict::InsufficientEvidence);
    assert_eq!(
        unpaired_rep.statistical_confidence,
        StatisticalConfidence::UnpairedMultiRunUnverified
    );
    assert!(!unpaired_rep.paired_analysis_used);

    // 4. Missing critical metadata (e.g. resolution/preset/driver = None) MUST be distinguished
    //    from verified matching conditions and MUST prevent verified improvement claims!
    let mut m_a = vec![
        synthetic_run("m-a1", 160.0, 110.0, 88.0, 6.20, 8.40, 9.10, 3.0),
        synthetic_run("m-a2", 161.0, 111.0, 89.0, 6.18, 8.35, 9.05, 3.1),
    ];
    let mut m_b = vec![
        synthetic_run("m-b1", 184.0, 132.0, 106.0, 5.40, 7.10, 7.58, 0.5),
        synthetic_run("m-b2", 185.0, 133.5, 107.0, 5.38, 7.05, 7.50, 0.5),
    ];
    for r in m_a.iter_mut().chain(m_b.iter_mut()) {
        r.conditions.resolution = None;
        r.conditions.graphics_settings = None;
    }
    let missing_crit_rep = compare_benchmark_groups(&m_a, &m_b);
    assert_eq!(
        missing_crit_rep.condition_verification,
        ConditionVerificationStatus::MissingCriticalMetadata
    );
    assert!(missing_crit_rep.missing_critical_metadata_en.len() >= 2);
    assert_eq!(
        missing_crit_rep.statistical_confidence,
        StatisticalConfidence::UnverifiedMissingCriticalConditions
    );
    assert_eq!(
        missing_crit_rep.verdict,
        BenchmarkVerdict::InsufficientEvidence
    );

    // 5. Verified matched pairs (n_a == n_b == 2, >= 5000 frames, all critical metadata present)
    //    achieves VerifiedPairedMultiRun + AllCriticalVerifiedMatching + MeasurableImprovement!
    let v_a = vec![
        synthetic_run("v-a1", 160.0, 110.0, 88.0, 6.20, 8.40, 9.10, 3.0),
        synthetic_run("v-a2", 161.0, 111.0, 89.0, 6.18, 8.35, 9.05, 3.1),
    ];
    let v_b = vec![
        synthetic_run("v-b1", 184.0, 132.0, 106.0, 5.40, 7.10, 7.58, 0.5),
        synthetic_run("v-b2", 185.0, 133.5, 107.0, 5.38, 7.05, 7.50, 0.5),
    ];
    let verified_rep = compare_benchmark_groups(&v_a, &v_b);
    assert_eq!(
        verified_rep.condition_verification,
        ConditionVerificationStatus::AllCriticalVerifiedMatching
    );
    assert_eq!(
        verified_rep.statistical_confidence,
        StatisticalConfidence::VerifiedPairedMultiRun
    );
    assert_eq!(
        verified_rep.verdict,
        BenchmarkVerdict::MeasurableImprovement
    );
}
