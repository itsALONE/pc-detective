//! Comprehensive v1.0.2 Regression & QA Audit Test Suite.
//!
//! Covers:
//! 1. Stutter detection & filtering:
//!    (a) Smooth 180-240 FPS gameplay -> zero false stutters / spikes.
//!    (b) Loading screen 1200 ms freezes + 6000 FPS uncapped menu bursts -> zero false stutters, realistic Max FPS & 1% Low.
//!    (c) Real background CPU/RAM stutter episodes -> accurate detection + inline Top Stutter Causes breakdown.
//!    (d) >400 episodes / >1200 spikes cap transparency -> true uncapped totals + `(top 400 detailed)` + top-1200 severe retention.
//!    (e) Alt+Tab boundary frame exclusion & `resolved_scope_exact` 0-frame rejection + `stutter_freq` delta tone.
//! 2. Zero "Re-run Setup" dead ends + 1-click Native CPU Temperature CTA + Simple View jargon hiding.
//! 3. SSD >= 1 TB threshold fix & multi-drive critically-full C: drive non-masking.
//! 4. Essential Apps pipe-draining deadlock prevention (>64 KiB stdout).
//! 5. Auto-Best-Idle post-reset recapture when active tweaks exist.

mod common;

use common::IsolatedDataDirGuard;
use pc_detective_x::app::PcDetectiveApp;
use pc_detective_x::collectors::{
    GpuTelemetry, SelfResourceMetrics, TelemetryFrame, TrackedGameIdentity,
};
use pc_detective_x::diagnostics::game_perf::{
    correlate_episodes_with_telemetry, correlate_spikes_with_telemetry,
    diagnose_game_session_with_meta, filter_focused_gameplay_samples,
    summarize_frames_with_thresholds, AnalysisScope, FocusTimeline, FrameSample, FrameSpikeEvent,
    FrameSpikeThresholds, GameFocusState, GameSession, GameTelemetryAggregates,
};
use pc_detective_x::diagnostics::stutter_evidence::{
    build_session_stutter_diagnosis_summary, compute_top_stutter_causes,
    DiagnosticCandidateCategory,
};
use pc_detective_x::diagnostics::v7_benchmark::SystemResourceSnapshot;
use pc_detective_x::settings::{AppSettings, Language, UiViewMode};
use pc_detective_x::storage::game_sessions::{
    build_summary_for_record, compare_saved_sessions, make_session_id, ComparisonDeltaTone,
    ComparisonScopeMode, SavedDataOrigin, SavedGameSessionRecord, SavedSessionStatus,
    GAME_SESSION_SCHEMA_VERSION,
};
use pc_detective_x::storage::TelemetryStore;
use pc_detective_x::ui::dashboard::{
    evaluate_ssd_dashboard_state, evaluate_ssd_drives_dashboard_state,
};
use pc_detective_x::ui::screens_optimizer_benchmark::OptimizerBenchmarkUiState;
use pc_detective_x::ui::theme::SeverityTone;
use pc_detective_x::ui::{configure_workstation_theme_and_fonts, ScreenTab};
use pc_detective_x::windows::winget_apps::wait_child_draining_pipes_with_cancel;
use pc_detective_x::windows::{
    SensorAvailability, SourcedMetric, StorageSmartHealth, SystemMemoryDetails,
};
use std::process::{Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

fn make_frame(time_s: f64, ft_ms: f64, focus: GameFocusState) -> FrameSample {
    FrameSample {
        time_s,
        frame_time_ms: ft_ms,
        fps: if ft_ms > 0.0 { 1000.0 / ft_ms } else { 0.0 },
        display_latency_ms: Some(ft_ms * 1.1),
        gpu_active_ms: Some(ft_ms * 0.75),
        dropped: Some(false),
        application: "ROB RUN.exe".to_owned(),
        process_id: Some(4242),
        present_mode: Some("Hardware: Independent Flip".to_owned()),
        swap_chain_address: Some("0x1000".to_owned()),
        displayed_time_ms: Some(ft_ms),
        focus_state: focus,
    }
}

fn collect_rendered_text(out: &egui::FullOutput) -> String {
    let mut buf = String::new();
    for clipped in &out.shapes {
        collect_shape_text(&clipped.shape, &mut buf);
    }
    buf
}

fn collect_shape_text(shape: &egui::Shape, out: &mut String) {
    match shape {
        egui::Shape::Text(t) => {
            out.push_str(t.galley.text());
            out.push('\n');
        }
        egui::Shape::Vec(v) => {
            for s in v {
                collect_shape_text(s, out);
            }
        }
        _ => {}
    }
}

fn minimal_telemetry_frame(now_ms: i64) -> TelemetryFrame {
    TelemetryFrame {
        timestamp_unix_ms: now_ms,
        uptime_secs: 5000,
        cpu_total_pct: 12.0,
        cpu_per_core_pct: vec![10.0, 14.0, 11.0, 13.0],
        cpu_frequency_mhz: 4500,
        cpu_temp_c: SourcedMetric::unavailable(
            SensorAvailability::KernelDriverRequired,
            "Unavailable",
        ),
        gpu: GpuTelemetry {
            model_name: "NVIDIA GeForce RTX 4070".to_owned(),
            utilization_pct: SourcedMetric::available(15, "NVML"),
            temperature_c: SourcedMetric::available(42, "NVML"),
            vram_used_mb: SourcedMetric::available(1800, "DXGI"),
            dxgi_process_vram_mb: SourcedMetric::unavailable(
                SensorAvailability::UnsupportedByHardware,
                "N/A",
            ),
            vram_total_mb: SourcedMetric::available(12288, "DXGI"),
            power_draw_w: SourcedMetric::available(25.0, "NVML"),
            core_clock_mhz: SourcedMetric::available(1800, "NVML"),
        },
        memory: SystemMemoryDetails {
            total_physical_mb: 32768,
            in_use_physical_mb: 12000,
            available_physical_mb: 20768,
            commit_total_mb: SourcedMetric::available(15000, "Win32"),
            commit_limit_mb: SourcedMetric::available(36864, "Win32"),
            standby_cached_mb: SourcedMetric::available(2048, "Win32"),
            page_faults_per_sec: SourcedMetric::unavailable(
                SensorAvailability::UnsupportedByHardware,
                "N/A",
            ),
        },
        disk_total_read_mbps: 1.2,
        disk_total_write_mbps: 0.8,
        storage_health: vec![],
        top_processes: vec![],
        self_overhead: SelfResourceMetrics {
            app_cpu_pct: 0.1,
            app_working_set_mb: 60.0,
            app_private_mb: 48.0,
            db_size_kb: 64,
            db_writes_total: 1,
            collection_duration_us: 250,
            blackbox_records_total: 1,
            blackbox_session_records: 1,
            blackbox_session_start_ms: now_ms,
            blackbox_last_sample_ms: now_ms,
        },
    }
}

#[test]
fn stutter_scenario_a_smooth_180_to_240_fps_has_zero_false_positives() {
    let mut samples = Vec::new();
    let mut t = 0.0;
    for i in 0..800 {
        let ft = 4.16 + ((i % 20) as f64 / 19.0) * 1.39;
        t += ft / 1000.0;
        samples.push(make_frame(t, ft, GameFocusState::Foreground));
    }

    let summary = summarize_frames_with_thresholds(&samples, true, FrameSpikeThresholds::default());
    assert_eq!(summary.frame_count, 800);
    assert_eq!(summary.confirmed_focused_stutter_count, 0);
    assert_eq!(summary.stutter_episode_count, 0);
    assert_eq!(summary.stutter_spike_count, 0);
    assert!(!summary.stutter_episodes_capped);
    assert!(!summary.stutter_spikes_capped);
    assert!(summary.avg_fps > 185.0 && summary.avg_fps < 235.0);
    assert!(summary.canonical_1_pct_low_fps().unwrap_or(0.0) > 170.0);
    assert!(summary.max_fps < 260.0);
}

#[test]
fn stutter_scenario_b_loading_freezes_and_6000fps_menus_are_filtered_cleanly() {
    let mut samples = Vec::new();
    let mut t = 0.0;

    for _ in 0..250 {
        t += 0.005;
        samples.push(make_frame(t, 5.0, GameFocusState::Foreground));
    }
    // 45 uncapped menu / splash frames at 0.148 ms (~6756 FPS!)
    for _ in 0..45 {
        t += 0.000148;
        samples.push(make_frame(t, 0.148, GameFocusState::Foreground));
    }
    // 3 severe loading-screen freezes (1235.5 ms, 850.0 ms, 620.0 ms)
    for freeze_ms in [1235.5, 850.0, 620.0] {
        t += freeze_ms / 1000.0;
        samples.push(make_frame(t, freeze_ms, GameFocusState::Foreground));
        for _ in 0..40 {
            t += 0.005;
            samples.push(make_frame(t, 5.0, GameFocusState::Foreground));
        }
    }
    for _ in 0..250 {
        t += 0.005;
        samples.push(make_frame(t, 5.0, GameFocusState::Foreground));
    }

    let raw_summary =
        summarize_frames_with_thresholds(&samples, true, FrameSpikeThresholds::default());
    assert_eq!(
        raw_summary.confirmed_focused_stutter_count, 0,
        "Loading freezes and uncapped menus must produce ZERO confirmed gameplay stutters"
    );
    assert!(
        raw_summary.max_fps < 300.0,
        "Max FPS must not be corrupted to 6756 FPS by 0.148 ms menu bursts; got {}",
        raw_summary.max_fps
    );
    assert_eq!(raw_summary.uncapped_menu_frames_excluded, 45);
    assert_eq!(raw_summary.loading_frames_excluded, 3);
    assert!(raw_summary.loading_transition_episode_count >= 3);

    let filtered = filter_focused_gameplay_samples(&samples, None, None);
    assert_eq!(filtered.uncapped_menu_frames_excluded, 45);
    assert_eq!(filtered.loading_frames_excluded, 3);
    let focused_summary = summarize_frames_with_thresholds(
        &filtered.kept_samples,
        true,
        FrameSpikeThresholds::default(),
    );
    assert_eq!(focused_summary.confirmed_focused_stutter_count, 0);
    assert!(
        focused_summary.canonical_1_pct_low_fps().unwrap_or(0.0) > 180.0,
        "1% Low must stay healthy (>180 FPS) after excluding loading freezes; got {:?}",
        focused_summary.canonical_1_pct_low_fps()
    );
    assert!(
        focused_summary.worst_frame_time_ms < 20.0,
        "Worst focused gameplay frame time must not be 1235.5 ms; got {}",
        focused_summary.worst_frame_time_ms
    );
}

#[test]
fn stutter_scenario_c_real_background_stutters_detected_and_cause_breakdown_computed() {
    let mut samples = Vec::new();
    let mut t = 0.0;

    for _ in 0..300 {
        t += 0.00555;
        samples.push(make_frame(t, 5.55, GameFocusState::Foreground));
    }
    for ft in [65.0, 72.0, 58.0] {
        t += ft / 1000.0;
        samples.push(make_frame(t, ft, GameFocusState::Foreground));
    }
    for _ in 0..250 {
        t += 0.00555;
        samples.push(make_frame(t, 5.55, GameFocusState::Foreground));
    }
    for ft in [88.0, 52.0] {
        t += ft / 1000.0;
        samples.push(make_frame(t, ft, GameFocusState::Foreground));
    }
    for _ in 0..200 {
        t += 0.00555;
        samples.push(make_frame(t, 5.55, GameFocusState::Foreground));
    }

    let summary = summarize_frames_with_thresholds(&samples, true, FrameSpikeThresholds::default());
    assert_eq!(
        summary.confirmed_focused_stutter_count, 2,
        "Expected 2 real confirmed stutter episodes"
    );
    assert!(summary.stutter_spike_count >= 5);

    let identity = TrackedGameIdentity {
        pid: 4242,
        start_time_secs: 100,
        name: "ROB RUN.exe".into(),
        exe_path: r"C:\Games\ROB RUN.exe".into(),
    };
    let mut correlated =
        correlate_episodes_with_telemetry(&summary.stutter_episodes, &[], None, &identity);
    assert_eq!(correlated.len(), 2);
    if let Some(ev) = correlated[0].evidence.as_mut() {
        ev.primary_category = DiagnosticCandidateCategory::BackgroundWorkloadInterference;
    }
    if let Some(ev) = correlated[1].evidence.as_mut() {
        ev.primary_category = DiagnosticCandidateCategory::GpuRenderingPressure;
    }

    let breakdown = compute_top_stutter_causes(&correlated, 3);
    assert_eq!(breakdown.len(), 2);
    assert!((breakdown[0].pct_of_confirmed - 50.0).abs() < 0.2);

    let diag = build_session_stutter_diagnosis_summary(
        &summary,
        &correlated,
        &GameTelemetryAggregates::default(),
        false,
    );
    assert_eq!(diag.top_cause_breakdown.len(), 2);
}

#[test]
fn stutter_scenario_d_transparent_cap_totals_and_most_severe_spike_retention() {
    let mut samples = Vec::new();
    let mut t = 0.0;

    for _ in 0..60 {
        t += 0.005;
        samples.push(make_frame(t, 5.0, GameFocusState::Foreground));
    }

    // 450 distinct confirmed episodes x 3 spikes each (= 1,350 spikes > 1,200 cap)
    for ep_i in 0..450 {
        let peak_ms = if ep_i >= 445 { 240.0 } else { 55.0 };
        for _ in 0..3 {
            t += peak_ms / 1000.0;
            samples.push(make_frame(t, peak_ms, GameFocusState::Foreground));
        }
        for _ in 0..150 {
            t += 0.005;
            samples.push(make_frame(t, 5.0, GameFocusState::Foreground));
        }
    }

    let summary = summarize_frames_with_thresholds(&samples, true, FrameSpikeThresholds::default());
    assert!(
        summary.confirmed_focused_stutter_count > 400,
        "True uncapped confirmed episode count must exceed 400; got {}",
        summary.confirmed_focused_stutter_count
    );
    assert_eq!(summary.stutter_episodes.len(), 400);
    assert!(summary.stutter_episodes_capped);
    assert!(summary.stutter_spikes_capped);
    let label_en =
        summary.format_stutter_count_label(AnalysisScope::FocusedGameplay, Language::English);
    assert!(
        label_en.contains("top 400 detailed"),
        "Capped label must disclose detail limit transparently; got: {label_en}"
    );

    let mut raw_spikes = Vec::with_capacity(1300);
    for idx in 0..1300 {
        raw_spikes.push(FrameSpikeEvent {
            time_s: idx as f64 * 0.5,
            frame_time_ms: if idx >= 1290 { 240.0 } else { 42.0 },
            baseline_ms: 5.0,
            verified_dropped: Some(false),
            focus_state: GameFocusState::Foreground,
        });
    }
    let identity = TrackedGameIdentity {
        pid: 4242,
        start_time_secs: 100,
        name: "ROB RUN.exe".into(),
        exe_path: r"C:\Games\ROB RUN.exe".into(),
    };
    let correlated = correlate_spikes_with_telemetry(&raw_spikes, &[], None, &identity);
    assert_eq!(correlated.len(), 1200);
    assert!(
        correlated.iter().any(|s| s.spike.frame_time_ms >= 230.0),
        "Severe late 240 ms spikes must be retained in the top-1200 severe correlation list"
    );
}

#[test]
fn stutter_scenario_e_alttab_boundary_stall_and_scope_compare_fixes() {
    let identity = TrackedGameIdentity {
        pid: 4242,
        start_time_secs: 100,
        name: "Game.exe".into(),
        exe_path: r"C:\Games\Game.exe".into(),
    };
    let mut tl = FocusTimeline::new_for_identity(identity.clone(), 3.0);
    tl.set_capture_anchor_unix_ms(1_000_000);
    tl.record_relative_transition(0.0, GameFocusState::Foreground, Some(4242));
    tl.record_relative_transition(10.0, GameFocusState::Background, Some(9999));

    // A 350 ms frame finishing at t = 10.2s started at 9.85s (spanning Alt+Tab boundary)
    let st = tl.classify_sample_time_with_duration(10.2, 350.0);
    assert_ne!(
        st,
        GameFocusState::Foreground,
        "Frame spanning across Alt+Tab boundary must be excluded from Foreground gameplay"
    );

    let make_rec = |seq: u32, focused_frames: usize, stutters: usize| {
        let started_ms = 1_700_000_000_000 + (seq as i64) * 100_000;
        let end_ms = started_ms + 60_000;
        let mut session = GameSession::start(identity.clone(), started_ms);
        session.ended_at_unix_ms = Some(end_ms);
        session.is_active = false;
        let mut focused_sum =
            summarize_frames_with_thresholds(&[], true, FrameSpikeThresholds::default());
        focused_sum.frame_count = focused_frames;
        focused_sum.duration_s = 60.0;
        focused_sum.avg_fps = 180.0;
        focused_sum.tail_1_pct_avg_fps = Some(140.0);
        focused_sum.low_1_pct_fps = Some(140.0);
        focused_sum.confirmed_focused_stutter_count = stutters;
        focused_sum.stutter_episode_count = stutters;
        let mut full_sum = focused_sum.clone();
        full_sum.frame_count = 600;
        let diagnosis = diagnose_game_session_with_meta(&session, &[], &[], None);
        let session_id = make_session_id(&identity, started_ms, seq);
        let mut summary = build_summary_for_record(
            session_id,
            &session,
            SavedSessionStatus::Completed,
            false,
            None,
            end_ms,
            "PresentMon 2.6.0".into(),
            SavedDataOrigin::LivePresentMon,
            Some(&full_sum),
            Some(&focused_sum),
            None,
            true,
            &[],
            &diagnosis,
            Vec::new(),
        );
        summary.duration_ms = 60_000;
        SavedGameSessionRecord {
            schema_version: GAME_SESSION_SCHEMA_VERSION,
            summary,
            session,
            focus_timeline: tl.clone(),
            gameplay_segment: None,
            capture_anchor_unix_ms: Some(started_ms),
            full_summary: Some(full_sum),
            focused_summary: Some(focused_sum),
            gameplay_summary: None,
            plot_samples: vec![],
            correlated_episodes: vec![],
            correlated_spikes: vec![],
            telemetry_frames: vec![],
            diagnosis,
            provider_info: None,
            methodology_notes: vec![],
            preserved_event_windows: vec![],
        }
    };

    let empty_focused = make_rec(1, 0, 0);
    assert_eq!(
        empty_focused.resolved_scope_exact(AnalysisScope::FocusedGameplay),
        None,
        "0-frame focused_summary must not satisfy resolved_scope_exact"
    );

    let sess_a = make_rec(2, 600, 10);
    let sess_b = make_rec(3, 600, 2);
    let cmp = compare_saved_sessions(
        &sess_a,
        &sess_b,
        ComparisonScopeMode::Exact(AnalysisScope::FocusedGameplay),
        ComparisonScopeMode::Exact(AnalysisScope::FocusedGameplay),
    );
    let freq_row = cmp
        .metrics
        .iter()
        .find(|d| d.key == "stutter_freq")
        .expect("stutter_freq delta row must exist");
    assert_eq!(
        freq_row.delta_tone,
        ComparisonDeltaTone::Improved,
        "Fewer stutters/min must classify as Improved, not Neutral"
    );
}

#[test]
fn cpu_temp_has_zero_rerun_setup_dead_ends_and_hides_simple_view_jargon() {
    let _guard = IsolatedDataDirGuard::new("v102_cpu_temp_ux");
    let app_src = std::fs::read_to_string("src/app.rs").expect("read src/app.rs");
    let sensor_src = std::fs::read_to_string("src/windows/native_cpu_sensor.rs")
        .expect("read native_cpu_sensor.rs");

    for forbidden in [
        "Re-run Setup",
        "re-run Setup",
        "Re-run the PC Detective installer",
    ] {
        assert!(
            !app_src.contains(forbidden),
            "src/app.rs must not contain dead-end '{forbidden}'"
        );
        assert!(
            !sensor_src.contains(forbidden),
            "native_cpu_sensor.rs must not contain dead-end '{forbidden}'"
        );
    }
    assert!(app_src.contains("Enable Native CPU Temperature Now"));
    assert!(app_src.contains("تفعيل حرارة المعالج الآن"));

    let db_path = _guard.path().join("telemetry.redb");
    let store = Arc::new(TelemetryStore::open(&db_path).expect("open temp store"));
    let settings = AppSettings {
        language: Language::English,
        view_mode: UiViewMode::Simple,
        ..Default::default()
    };
    let mut app = PcDetectiveApp::new_headless_for_test(
        store,
        settings,
        vec![minimal_telemetry_frame(1_700_000_000_000)],
        vec![],
        None,
        ScreenTab::CpuDetective,
    );
    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);
    let cpu_out = ctx.run(
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1920.0, 1080.0),
            )),
            ..Default::default()
        },
        |c| app.render_ui_frame_for_test(c),
    );
    let cpu_txt = collect_rendered_text(&cpu_out);
    assert!(
        cpu_txt.contains("Enable Native CPU Temperature Now"),
        "CPU screen must render prominent 1-click CPU temperature button"
    );
    assert!(
        !cpu_txt.contains("0x1A2") && !cpu_txt.contains("CPUID.06H"),
        "Simple View CPU screen must hide low-level MSR/CPUID jargon"
    );
}

#[test]
fn ssd_threshold_fixes_large_drive_inversion_and_multi_drive_c_masking() {
    let large_87 = evaluate_ssd_dashboard_state(1740, 260, 2000, false, true, Some(40));
    assert_eq!(large_87.status_en, "Filling Up");
    assert_ne!(large_87.status_en, "Ample Space");

    let make_drive = |idx: u32, cap: u64, used: u64, avail: u64| StorageSmartHealth {
        drive_index: idx,
        model: format!("NVMe Drive {idx}"),
        serial_redacted: format!("VOL-{idx}"),
        capacity_gb: cap,
        used_gb: used,
        available_gb: avail,
        temperature_c: SourcedMetric::available(38, "SMART"),
        remaining_life_pct: SourcedMetric::unavailable(
            SensorAvailability::UnsupportedByHardware,
            "N/A",
        ),
        predicted_failure: SourcedMetric::available(false, "SMART"),
        unsafe_shutdowns: SourcedMetric::unavailable(
            SensorAvailability::UnsupportedByHardware,
            "N/A",
        ),
        media_errors: SourcedMetric::unavailable(SensorAvailability::UnsupportedByHardware, "N/A"),
    };
    let eval = evaluate_ssd_drives_dashboard_state(&[
        make_drive(0, 250, 242, 8),
        make_drive(1, 2000, 50, 1950),
    ]);
    assert_eq!(eval.tone, SeverityTone::Critical);
    assert!(eval.is_actionable_warning);
    assert_eq!(eval.avail_gb, 8);
}

#[test]
fn winget_pipe_drain_never_deadlocks_on_64kib_stdout() {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut cmd = Command::new("powershell.exe");
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Write-Output ('X' * 70000)",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(0x0800_0000);
        let mut child = cmd.spawn().expect("spawn powershell stdout emitter");
        let cancel = AtomicBool::new(false);
        let out = wait_child_draining_pipes_with_cancel(&mut child, &cancel)
            .expect("wait_child_draining_pipes_with_cancel must not deadlock");
        assert!(!out.cancelled);
        assert_eq!(out.exit_code, Some(0));
        assert!(
            out.stdout.len() >= 70_000,
            "Expected >= 70,000 drained stdout bytes; got {}",
            out.stdout.len()
        );
    }
}

#[test]
fn auto_idle_baseline_recovers_after_reset_when_tweaks_active() {
    let dir = std::env::temp_dir().join(format!(
        "pcdx_v102_bench_reset_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let mut bench = OptimizerBenchmarkUiState::load_from_dir(dir.clone());
    bench.library.series_transactions.insert(42);
    bench.library.auto_idle_before = None;
    bench.library.auto_idle_after_reboot = None;
    bench.library.system_before = None;
    bench.library.system_after = None;

    let fresh_snap = SystemResourceSnapshot {
        captured_at_utc: "2026-12-12T10:00:00Z".into(),
        boot_utc: Some("2026-12-12T09:00:00Z".into()),
        auto_captured: true,
        clean_desktop: true,
        process_count: 145,
        ram_used_mb: Some(5000),
        cpu_pct: Some(1.5),
        ..Default::default()
    };
    assert!(
        bench.apply_auto_idle_candidate(fresh_snap.clone()),
        "Auto-Best-Idle must capture a fresh baseline after Reset Auto Baseline instead of stalling permanently"
    );
    assert_eq!(bench.library.auto_idle_before, Some(fresh_snap));
    let _ = std::fs::remove_dir_all(dir);
}
