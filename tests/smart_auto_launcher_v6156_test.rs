mod common;

use common::IsolatedDataDirGuard;
use crossbeam_channel::bounded;
use pc_detective_x::app::PcDetectiveApp;
use pc_detective_x::collectors::{
    CollectorCommand, GpuTelemetry, ProcessLeakAssessment, ProcessTelemetry, SelfResourceMetrics,
    TelemetryFrame, TrackedGameIdentity,
};
use pc_detective_x::diagnostics::game_perf::{
    classify_process_candidate, detect_best_smart_auto_candidate, is_supported_game_process,
    push_bounded_live_frame, summarize_frames_with_thresholds, FrameCaptureStatus, FrameSample,
    FrameSpikeThresholds, GameFocusState, ProcessCandidateKind, SmartAutoMonitorState,
};
use pc_detective_x::settings::AppSettings;
use pc_detective_x::storage::game_sessions::{
    GameSessionStore, RetentionPolicy, SavedSessionStatus,
};
use pc_detective_x::storage::TelemetryStore;
use pc_detective_x::ui::screens_game::GameDetectiveState;
use pc_detective_x::ui::{configure_workstation_theme_and_fonts, ScreenTab};
use pc_detective_x::windows::{SensorAvailability, SourcedMetric, SystemMemoryDetails};
use std::collections::VecDeque;
use std::sync::Arc;

fn make_proc(
    pid: u32,
    name: &str,
    exe_path: &str,
    start_time_secs: u64,
    cpu_pct: f32,
    ws_mb: u64,
) -> ProcessTelemetry {
    ProcessTelemetry {
        pid,
        name: name.to_owned(),
        start_time_secs,
        exe_path: exe_path.to_owned(),
        cpu_pct,
        working_set_mb: ws_mb,
        private_bytes_mb: SourcedMetric::available(ws_mb + 128, "Win32"),
        disk_read_kbps: 0,
        disk_write_kbps: 0,
        growth_rate_mb_per_min: 0.0,
        r_squared: 0.0,
        sample_count: 5,
        observation_duration_mins: 0.5,
        leak_assessment: ProcessLeakAssessment::Stable,
    }
}

fn make_telemetry(ts_ms: i64, procs: Vec<ProcessTelemetry>) -> TelemetryFrame {
    TelemetryFrame {
        timestamp_unix_ms: ts_ms,
        uptime_secs: 7200,
        cpu_total_pct: 32.0,
        cpu_per_core_pct: vec![30.0; 8],
        cpu_frequency_mhz: 4800,
        cpu_temp_c: SourcedMetric::unavailable(
            SensorAvailability::KernelDriverRequired,
            "Unavailable",
        ),
        gpu: GpuTelemetry {
            model_name: "NVIDIA GeForce RTX 4070 Ti SUPER".to_owned(),
            utilization_pct: SourcedMetric::available(65, "NVML"),
            temperature_c: SourcedMetric::available(52, "NVML"),
            vram_used_mb: SourcedMetric::available(5200, "NVML"),
            dxgi_process_vram_mb: SourcedMetric::unavailable(
                SensorAvailability::ApiUnavailable,
                "Unavailable",
            ),
            vram_total_mb: SourcedMetric::available(16376, "NVML"),
            power_draw_w: SourcedMetric::available(175.0, "NVML"),
            core_clock_mhz: SourcedMetric::available(2820, "NVML"),
        },
        memory: SystemMemoryDetails {
            total_physical_mb: 32_768,
            available_physical_mb: 16_000,
            in_use_physical_mb: 16_768,
            standby_cached_mb: SourcedMetric::unavailable(
                SensorAvailability::ApiUnavailable,
                "Unavailable",
            ),
            commit_total_mb: SourcedMetric::available(20_000, "Win32"),
            commit_limit_mb: SourcedMetric::available(56_000, "Win32"),
            page_faults_per_sec: SourcedMetric::unavailable(
                SensorAvailability::ApiUnavailable,
                "Unavailable",
            ),
        },
        disk_total_read_mbps: 10.0,
        disk_total_write_mbps: 1.0,
        top_processes: procs,
        storage_health: Vec::new(),
        self_overhead: SelfResourceMetrics {
            app_cpu_pct: 0.2,
            app_working_set_mb: 350.0,
            app_private_mb: 370.0,
            db_size_kb: 1024,
            db_writes_total: 1,
            collection_duration_us: 1000,
            blackbox_records_total: 10,
            blackbox_session_records: 5,
            blackbox_session_start_ms: ts_ms,
            blackbox_last_sample_ms: ts_ms,
        },
    }
}

fn make_frame(time_s: f64, ft_ms: f64) -> FrameSample {
    FrameSample {
        time_s,
        frame_time_ms: ft_ms,
        fps: 1000.0 / ft_ms,
        display_latency_ms: Some(ft_ms + 1.0),
        gpu_active_ms: Some(ft_ms * 0.7),
        dropped: Some(false),
        application: "ROB RUN.exe".to_owned(),
        process_id: Some(11564),
        present_mode: Some("Hardware: Independent Flip".to_owned()),
        swap_chain_address: Some("0x7FF80001".to_owned()),
        displayed_time_ms: Some(ft_ms),
        focus_state: GameFocusState::Foreground,
    }
}

fn smart_auto_settings(presentmon_live: bool) -> AppSettings {
    AppSettings {
        smart_auto_capture_enabled: true,
        presentmon_live_capture_enabled: presentmon_live,
        smart_auto_save_lightweight_normal: true,
        ..Default::default()
    }
}

#[test]
fn test_v6156_start_protected_game_excluded_and_rob_run_selected() {
    let eac_boot = make_proc(
        36728,
        "start_protected_game.exe",
        r"C:\Program Files (x86)\Steam\steamapps\common\Rob Run\start_protected_game.exe",
        100,
        1.2,
        173,
    );
    let rob_run = make_proc(
        11564,
        "ROB RUN.exe",
        r"C:\Program Files (x86)\Steam\steamapps\common\Rob Run\Rob Run\Binaries\Win64\ROB RUN-Win64-Shipping.exe",
        102,
        24.0,
        4047,
    );

    assert_eq!(
        classify_process_candidate(&eac_boot, 9999),
        ProcessCandidateKind::ExcludedUtilityOrLauncher
    );
    assert!(is_supported_game_process(&eac_boot, 9999).is_none());
    assert!(is_supported_game_process(&rob_run, 9999).is_some());

    let (cmd_tx, _cmd_rx) = bounded::<CollectorCommand>(16);
    let mut gd = GameDetectiveState::default();
    let settings = smart_auto_settings(false);
    let base_ms = 1_795_122_132_000_i64;

    // t=0s: only start_protected_game.exe is running -> MUST NOT attach
    gd.tick_smart_auto_monitor(
        &settings,
        std::slice::from_ref(&eac_boot),
        &cmd_tx,
        None,
        base_ms,
    );
    assert!(
        gd.active_session.is_none(),
        "must never select start_protected_game.exe launcher/protection process"
    );

    // t=2s: ROB RUN.exe spawns while start_protected_game.exe remains alive -> MUST attach to ROB RUN.exe
    gd.tick_smart_auto_monitor(
        &settings,
        &[eac_boot, rob_run],
        &cmd_tx,
        None,
        base_ms + 2_000,
    );
    let sess = gd.active_session.as_ref().expect("ROB RUN session started");
    assert_eq!(sess.identity.pid, 11564);
    assert_eq!(sess.identity.name, "ROB RUN.exe");
}

#[test]
fn test_v6156_unknown_wrapper_promotes_to_delayed_child_game_without_duplicates() {
    let _guard = IsolatedDataDirGuard::new("v6156_promote");
    let store_dir = _guard.path().join("sessions");
    let policy = RetentionPolicy::default();
    let mut store = GameSessionStore::open(&store_dir, policy, 1_795_122_132_000).unwrap();

    // Unknown custom wrapper in Steam library folder (not in filename deny-list)
    let wrapper = make_proc(
        40001,
        "CustomPreStartStub.exe",
        r"C:\Program Files (x86)\Steam\steamapps\common\Rob Run\CustomPreStartStub.exe",
        200,
        0.5,
        95,
    );
    let rob_run = make_proc(
        40002,
        "ROB RUN.exe",
        r"C:\Program Files (x86)\Steam\steamapps\common\Rob Run\ROB RUN.exe",
        203,
        28.0,
        4100,
    );

    let (cmd_tx, _cmd_rx) = bounded::<CollectorCommand>(16);
    let mut gd = GameDetectiveState::default();
    let settings = smart_auto_settings(false);
    let base_ms = 1_795_122_132_000_i64;

    // t=0s: wrapper starts alone -> Smart Auto attaches transiently with 0 frames
    gd.tick_smart_auto_monitor(
        &settings,
        std::slice::from_ref(&wrapper),
        &cmd_tx,
        Some(&store),
        base_ms,
    );
    assert_eq!(gd.active_session.as_ref().unwrap().identity.pid, 40001);

    // t=3s: actual game ROB RUN.exe launches while wrapper still produces 0 frames -> promotes automatically!
    gd.demo_foreground_focused = None;
    gd.tick_smart_auto_monitor(
        &settings,
        &[wrapper.clone(), rob_run.clone()],
        &cmd_tx,
        Some(&store),
        base_ms + 3_000,
    );
    let active = gd.active_session.as_ref().expect("promoted session");
    assert_eq!(
        active.identity.pid, 40002,
        "must promote from zero-frame wrapper to ROB RUN.exe"
    );
    assert_eq!(active.identity.name, "ROB RUN.exe");
    assert!(
        gd.smart_auto
            .is_non_rendering_wrapper(&TrackedGameIdentity {
                pid: 40001,
                name: "CustomPreStartStub.exe".to_owned(),
                start_time_secs: 200,
                exe_path: wrapper.exe_path.clone(),
            }),
        "wrapper must be remembered as non-rendering so Smart Auto never bounces back"
    );
    assert!(
        gd.pending_finalize_queue.is_empty(),
        "unpersisted <5s zero-frame wrapper must not leave phantom queued sessions"
    );

    // Record real frames on ROB RUN.exe and exit naturally while wrapper stays alive
    let thresholds = FrameSpikeThresholds::default();
    let mut frames: Vec<FrameSample> = (0..120)
        .map(|i| make_frame(i as f64 * 0.005, 5.4))
        .collect();
    gd.push_live_batch_to_aggregators(&mut frames, true, thresholds);
    for s in frames {
        push_bounded_live_frame(&mut gd.live_frames, s);
    }
    gd.recompute_live_summaries_now(thresholds, base_ms + 6_000);

    // ROB RUN exits (2 missing frames) while wrapper stays alive
    let tf_only_wrapper_1 = make_telemetry(base_ms + 8_000, vec![wrapper.clone()]);
    let tf_only_wrapper_2 = make_telemetry(base_ms + 10_000, vec![wrapper.clone()]);
    assert!(!gd.on_new_frame(&tf_only_wrapper_1));
    assert!(gd.on_new_frame(&tf_only_wrapper_2));

    let rec = gd
        .build_persist_record_with_mode(
            SavedSessionStatus::Completed,
            base_ms + 10_000,
            &[],
            &[],
            None,
            false,
            None,
            true,
            true,
        )
        .expect("completed ROB RUN record");
    let out = store.upsert_session(rec, policy, base_ms + 10_000, None);
    assert!(out.persisted);

    // Subsequent tick while wrapper remains running must NOT re-attach to wrapper
    gd.tick_smart_auto_monitor(
        &settings,
        &[wrapper],
        &cmd_tx,
        Some(&store),
        base_ms + 12_000,
    );
    assert!(
        gd.active_session.as_ref().is_none_or(|s| !s.is_active),
        "must not bounce back to still-running wrapper after ROB RUN exits"
    );
    assert_eq!(store.list_summaries().len(), 1);
    assert_eq!(store.list_summaries()[0].game_name, "ROB RUN.exe");
    assert_eq!(
        store.list_summaries()[0].status,
        SavedSessionStatus::Completed
    );
    assert!(store.list_summaries()[0].avg_fps.is_some_and(|v| v > 150.0));
}

#[test]
fn test_v6156_launcher_restart_starts_fresh_game_tracking() {
    let (cmd_tx, _cmd_rx) = bounded::<CollectorCommand>(16);
    let mut gd = GameDetectiveState::default();
    let settings = smart_auto_settings(false);
    let base_ms = 1_795_122_132_000_i64;

    let wrapper1 = make_proc(
        5001,
        "CustomPreStartStub.exe",
        r"C:\Program Files (x86)\Steam\steamapps\common\Rob Run\CustomPreStartStub.exe",
        300,
        0.5,
        80,
    );
    let game1 = make_proc(
        5002,
        "ROB RUN.exe",
        r"C:\Program Files (x86)\Steam\steamapps\common\Rob Run\ROB RUN.exe",
        302,
        25.0,
        3900,
    );
    gd.tick_smart_auto_monitor(&settings, &[wrapper1, game1], &cmd_tx, None, base_ms);
    assert_eq!(gd.active_session.as_ref().unwrap().identity.pid, 5002);

    // Simulate game exit
    assert!(!gd.on_new_frame(&make_telemetry(base_ms + 4_000, vec![])));
    assert!(gd.on_new_frame(&make_telemetry(base_ms + 6_000, vec![])));

    // Launcher & game restart with fresh PIDs and start_time_secs
    let wrapper2 = make_proc(
        6001,
        "CustomPreStartStub.exe",
        r"C:\Program Files (x86)\Steam\steamapps\common\Rob Run\CustomPreStartStub.exe",
        400,
        0.5,
        80,
    );
    let game2 = make_proc(
        6002,
        "ROB RUN.exe",
        r"C:\Program Files (x86)\Steam\steamapps\common\Rob Run\ROB RUN.exe",
        402,
        25.0,
        4050,
    );
    gd.tick_smart_auto_monitor(
        &settings,
        &[wrapper2, game2],
        &cmd_tx,
        None,
        base_ms + 10_000,
    );
    assert_eq!(gd.active_session.as_ref().unwrap().identity.pid, 6002);
}

#[test]
fn test_v6156_multiple_games_locks_onto_frame_producer_and_flags_ambiguity() {
    let game_a = make_proc(
        7001,
        "GameAlpha.exe",
        r"D:\SteamLibrary\steamapps\common\Alpha\GameAlpha.exe",
        500,
        15.0,
        2000,
    );
    let game_b = make_proc(
        7002,
        "GameBeta.exe",
        r"D:\SteamLibrary\steamapps\common\Beta\GameBeta.exe",
        501,
        16.0,
        2100,
    );

    // Two non-foreground candidates with near-identical scores -> ambiguity reported
    let sa = SmartAutoMonitorState::default();
    let (cand, ambiguous) =
        detect_best_smart_auto_candidate(&[game_a.clone(), game_b.clone()], 9999, None, &sa);
    assert!(cand.is_some());
    assert!(
        ambiguous,
        "near-identical non-foreground supported games must flag ambiguity"
    );

    // Once foreground focuses GameAlpha, ambiguity clears and GameAlpha wins
    let (cand_fg, ambiguous_fg) =
        detect_best_smart_auto_candidate(&[game_a.clone(), game_b.clone()], 9999, Some(7001), &sa);
    assert_eq!(cand_fg.unwrap().identity.pid, 7001);
    assert!(!ambiguous_fg);

    // Once active session has confirmed PresentMon frames, Smart Auto MUST NOT switch even if GameBeta grows larger
    let (cmd_tx, _cmd_rx) = bounded::<CollectorCommand>(16);
    let mut gd = GameDetectiveState::default();
    let settings = smart_auto_settings(false);
    let base_ms = 1_795_122_132_000_i64;
    gd.tick_smart_auto_monitor(
        &settings,
        std::slice::from_ref(&game_a),
        &cmd_tx,
        None,
        base_ms,
    );
    assert_eq!(gd.active_session.as_ref().unwrap().identity.pid, 7001);

    let mut samples = vec![make_frame(0.1, 6.0), make_frame(0.2, 6.0)];
    gd.push_live_batch_to_aggregators(&mut samples, true, FrameSpikeThresholds::default());
    gd.live_frames = VecDeque::from(samples);

    let heavy_b = make_proc(
        7002,
        "GameBeta.exe",
        r"D:\SteamLibrary\steamapps\common\Beta\GameBeta.exe",
        501,
        40.0,
        9000,
    );
    gd.tick_smart_auto_monitor(
        &settings,
        &[game_a, heavy_b],
        &cmd_tx,
        None,
        base_ms + 5_000,
    );
    assert_eq!(
        gd.active_session.as_ref().unwrap().identity.pid,
        7001,
        "must never switch away from confirmed frame-producing game"
    );
}

#[test]
fn test_v6156_manual_selection_override_preserved() {
    let (cmd_tx, _cmd_rx) = bounded::<CollectorCommand>(16);
    let mut gd = GameDetectiveState::default();
    let settings = smart_auto_settings(false);
    let base_ms = 1_795_122_132_000_i64;

    // User manually started tracking PID 8001 (active_run_is_auto == false)
    let manual_id = TrackedGameIdentity {
        pid: 8001,
        name: "ManualApp.exe".to_owned(),
        start_time_secs: 600,
        exe_path: r"C:\Tools\ManualApp.exe".to_owned(),
    };
    gd.active_session = Some(pc_detective_x::diagnostics::game_perf::GameSession::start(
        manual_id, base_ms,
    ));
    gd.smart_auto.active_run_is_auto = false;

    let rob_run = make_proc(
        8002,
        "ROB RUN.exe",
        r"C:\Program Files (x86)\Steam\steamapps\common\Rob Run\ROB RUN.exe",
        605,
        35.0,
        4500,
    );
    gd.tick_smart_auto_monitor(&settings, &[rob_run], &cmd_tx, None, base_ms + 5_000);
    assert_eq!(
        gd.active_session.as_ref().unwrap().identity.pid,
        8001,
        "manual process selection must never be overridden by Smart Auto"
    );
}

#[test]
fn test_v6156_minimized_headless_app_tracks_rob_run_and_completes_session() {
    let _guard = IsolatedDataDirGuard::new("v6156_e2e_headless");
    let store = Arc::new(TelemetryStore::open(&_guard.path().join("t.db")).unwrap());
    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);
    let minimized_raw_input = || {
        let mut raw = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1280.0, 800.0),
            )),
            ..Default::default()
        };
        raw.viewports
            .entry(egui::ViewportId::ROOT)
            .or_default()
            .minimized = Some(true);
        raw
    };

    let (mut app, frame_tx, _events_tx) = PcDetectiveApp::new_headless_with_channels_for_test(
        store,
        AppSettings {
            smart_auto_capture_enabled: true,
            presentmon_live_capture_enabled: false,
            suspend_ui_when_minimized: true,
            smart_auto_save_lightweight_normal: true,
            presentmon_exe_path: r"Z:\__nonexistent__\PresentMon_test.exe".to_owned(),
            ..Default::default()
        },
        Vec::new(),
        Vec::new(),
        None,
        ScreenTab::CommandCenter,
    );

    let step_minimized = |app: &mut PcDetectiveApp| {
        let _ = ctx.run(minimized_raw_input(), |c| app.render_ui_frame_for_test(c));
    };

    let eac_boot = make_proc(
        36728,
        "start_protected_game.exe",
        r"C:\Program Files (x86)\Steam\steamapps\common\Rob Run\start_protected_game.exe",
        100,
        1.0,
        173,
    );
    let rob_run = make_proc(
        11564,
        "ROB RUN.exe",
        r"C:\Program Files (x86)\Steam\steamapps\common\Rob Run\ROB RUN.exe",
        102,
        30.0,
        4050,
    );
    let base_ms = 1_795_122_132_000_i64;

    // 1. Launcher arrives first while app is minimized -> ignored
    frame_tx
        .send(make_telemetry(base_ms, vec![eac_boot.clone()]))
        .unwrap();
    step_minimized(&mut app);
    assert!(app.game_detective_mut_for_test().active_session.is_none());

    // 2. ROB RUN arrives 2s later while app is STILL minimized -> selected immediately while launcher remains alive
    frame_tx
        .send(make_telemetry(
            base_ms + 2_000,
            vec![eac_boot.clone(), rob_run],
        ))
        .unwrap();
    step_minimized(&mut app);
    {
        let gd = app.game_detective_mut_for_test();
        let sess = gd.active_session.as_ref().expect("ROB RUN active");
        assert_eq!(sess.identity.pid, 11564);
        assert_eq!(sess.identity.name, "ROB RUN.exe");

        // Attach real FPS samples to ROB RUN.exe
        let samples: Vec<FrameSample> = (0..180)
            .map(|i| make_frame(i as f64 * 0.005, 5.4))
            .collect();
        let sum = summarize_frames_with_thresholds(&samples, true, FrameSpikeThresholds::default());
        gd.focused_summary_cache = Some(sum.clone());
        gd.frame_capture = FrameCaptureStatus::Available {
            source_name: "Live PresentMon 2.6.0 (ROB RUN.exe)".to_owned(),
            samples,
            summary: Box::new(sum),
            has_dropped_column: true,
        };
    }

    // 3. ROB RUN runs for 6s then exits naturally while start_protected_game.exe remains alive
    frame_tx
        .send(make_telemetry(base_ms + 8_000, vec![eac_boot.clone()]))
        .unwrap();
    frame_tx
        .send(make_telemetry(base_ms + 10_000, vec![eac_boot]))
        .unwrap();
    step_minimized(&mut app);

    let summaries = app.session_store_for_test().list_summaries();
    assert_eq!(
        summaries.len(),
        1,
        "must record exactly 1 session (no launcher session)"
    );
    assert_eq!(summaries[0].game_name, "ROB RUN.exe");
    assert_eq!(summaries[0].status, SavedSessionStatus::Completed);
    assert!(summaries[0].avg_fps.is_some_and(|v| v > 150.0));
}
