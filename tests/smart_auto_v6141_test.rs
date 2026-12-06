mod common;

use common::IsolatedDataDirGuard;
use pc_detective_x::app::PcDetectiveApp;
use pc_detective_x::collectors::{
    GpuTelemetry, ProcessLeakAssessment, ProcessTelemetry, SelfResourceMetrics, TelemetryFrame,
    TrackedGameIdentity,
};
use pc_detective_x::diagnostics::game_perf::{
    build_presentmon_command_args, detect_supported_game_candidate, is_supported_game_process,
    reclassify_exit_with_code, summarize_frames_with_thresholds, validate_presentmon_provider,
    AnomalyWindowKind, FrameCaptureStatus, FrameSample, FrameSpikeThresholds, GameFocusState,
    GameSession, LiveCaptureState, LivePresentMonCaptureHandle, LivePresentMonStreamParser,
    PresentMonProviderInfo, SmartAutoPhase, SupportedGameMatchReason,
};
use pc_detective_x::settings::{AppSettings, Language, UiViewMode};
use pc_detective_x::storage::game_sessions::{
    build_summary_for_record, make_session_id, RetentionPolicy, SavedDataOrigin,
    SavedGameSessionRecord, SavedSessionStatus, SessionTriggerKind, GAME_SESSION_SCHEMA_VERSION,
};
use pc_detective_x::storage::TelemetryStore;
use pc_detective_x::ui::i18n::shape_arabic_for_egui;
use pc_detective_x::ui::screens_game::{GameDetectiveState, GameSubPage};
use pc_detective_x::ui::{configure_workstation_theme_and_fonts, ScreenTab};
use pc_detective_x::windows::{SensorAvailability, SourcedMetric, SystemMemoryDetails};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let unique = format!(
            "pcdx_v6141_{prefix}_{}_{}",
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

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn make_proc(
    pid: u32,
    name: &str,
    exe_path: &str,
    start_time_secs: u64,
    cpu_pct: f32,
    working_set_mb: u64,
) -> ProcessTelemetry {
    ProcessTelemetry {
        pid,
        name: name.to_owned(),
        start_time_secs,
        exe_path: exe_path.to_owned(),
        cpu_pct,
        working_set_mb,
        private_bytes_mb: SourcedMetric::available(working_set_mb, "Win32"),
        disk_read_kbps: 200,
        disk_write_kbps: 20,
        growth_rate_mb_per_min: 0.0,
        r_squared: 0.0,
        sample_count: 4,
        observation_duration_mins: 0.2,
        leak_assessment: ProcessLeakAssessment::Stable,
    }
}

fn make_frame(
    ts_ms: i64,
    gpu_util: u32,
    cpu_pct: f32,
    procs: Vec<ProcessTelemetry>,
) -> TelemetryFrame {
    TelemetryFrame {
        timestamp_unix_ms: ts_ms,
        uptime_secs: (ts_ms / 1000).max(1) as u64,
        cpu_total_pct: cpu_pct,
        cpu_per_core_pct: vec![cpu_pct; 8],
        cpu_frequency_mhz: 4800,
        cpu_temp_c: SourcedMetric::available(63.0, "LHM"),
        gpu: GpuTelemetry {
            model_name: "NVIDIA GeForce RTX 4070 Ti".to_owned(),
            utilization_pct: SourcedMetric::available(gpu_util, "NVML"),
            temperature_c: SourcedMetric::available(62, "NVML"),
            vram_used_mb: SourcedMetric::available(6358, "DXGI"),
            dxgi_process_vram_mb: SourcedMetric::unavailable(
                SensorAvailability::UnsupportedByHardware,
                "N/A",
            ),
            vram_total_mb: SourcedMetric::available(16376, "DXGI"),
            power_draw_w: SourcedMetric::available(210.0, "NVML"),
            core_clock_mhz: SourcedMetric::available(2610, "NVML"),
        },
        memory: SystemMemoryDetails {
            total_physical_mb: 32524,
            available_physical_mb: 13000,
            in_use_physical_mb: 19524,
            commit_total_mb: SourcedMetric::available(22000, "Win32"),
            commit_limit_mb: SourcedMetric::available(40960, "Win32"),
            standby_cached_mb: SourcedMetric::available(2048, "Win32"),
            page_faults_per_sec: SourcedMetric::unavailable(
                SensorAvailability::UnsupportedByHardware,
                "N/A",
            ),
        },
        disk_total_read_mbps: 14.0,
        disk_total_write_mbps: 3.0,
        top_processes: procs,
        storage_health: Vec::new(),
        self_overhead: SelfResourceMetrics {
            app_cpu_pct: 0.2,
            app_working_set_mb: 64.0,
            app_private_mb: 52.0,
            db_size_kb: 128,
            db_writes_total: 10,
            collection_duration_us: 350,
            blackbox_records_total: 10,
            blackbox_session_records: 10,
            blackbox_session_start_ms: ts_ms,
            blackbox_last_sample_ms: ts_ms,
        },
    }
}

fn make_frame_samples(
    start_t_s: f64,
    count: usize,
    base_ft_ms: f64,
    spike_idx_and_ms: Option<(usize, f64)>,
    focus: GameFocusState,
    app_name: &str,
) -> Vec<FrameSample> {
    let mut out = Vec::with_capacity(count);
    let mut t_s = start_t_s;
    for i in 0..count {
        let is_spike = spike_idx_and_ms.is_some_and(|(idx, _)| i == idx);
        let ft = spike_idx_and_ms
            .filter(|(idx, _)| *idx == i)
            .map(|(_, ms)| ms)
            .unwrap_or(base_ft_ms);
        out.push(FrameSample {
            time_s: t_s,
            frame_time_ms: ft,
            fps: 1000.0 / ft.max(0.1),
            display_latency_ms: None,
            gpu_active_ms: None,
            dropped: Some(is_spike),
            application: app_name.to_owned(),
            process_id: None,
            present_mode: None,
            swap_chain_address: Some("0x100".to_owned()),
            displayed_time_ms: Some(ft),
            focus_state: focus,
        });
        t_s += ft / 1000.0;
    }
    out
}

fn strip_isolates(s: &str) -> String {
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
}

fn contains_unshaped_nominal_arabic_run(rendered: &str) -> bool {
    let mut run_len = 0usize;
    for ch in rendered.chars() {
        let code = ch as u32;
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

fn render_ui_text(ctx: &egui::Context, app: &mut PcDetectiveApp) -> String {
    let raw = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(1280.0, 860.0),
        )),
        ..Default::default()
    };
    let out = ctx.run(raw, |c| app.render_ui_frame_for_test(c));
    strip_isolates(
        &out.shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::epaint::Shape::Text(t) => Some(t.galley.text()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n"),
    )
}

fn make_completed_manual_record(
    session_id: String,
    identity: TrackedGameIdentity,
    start_ms: i64,
    end_ms: i64,
) -> SavedGameSessionRecord {
    let mut sess = GameSession::start(identity, start_ms);
    sess.ended_at_unix_ms = Some(end_ms);
    sess.last_seen_unix_ms = end_ms;
    sess.is_active = false;
    sess.stopped_by_user = true;
    let diag = pc_detective_x::diagnostics::game_perf::diagnose_game_session(&sess, &[], &[]);
    let sum = build_summary_for_record(
        session_id,
        &sess,
        SavedSessionStatus::Completed,
        false,
        None,
        end_ms,
        "Live PresentMon v2.6.0 (ROB RUN.exe)".to_owned(),
        SavedDataOrigin::LivePresentMon,
        None,
        None,
        None,
        false,
        &[],
        &diag,
        Vec::new(),
    );
    SavedGameSessionRecord {
        schema_version: GAME_SESSION_SCHEMA_VERSION,
        summary: sum,
        session: sess,
        focus_timeline: Default::default(),
        gameplay_segment: None,
        capture_anchor_unix_ms: Some(start_ms),
        full_summary: None,
        focused_summary: None,
        gameplay_summary: None,
        plot_samples: Vec::new(),
        correlated_episodes: Vec::new(),
        correlated_spikes: Vec::new(),
        telemetry_frames: Vec::new(),
        diagnosis: diag,
        provider_info: None,
        methodology_notes: Vec::new(),
        preserved_event_windows: Vec::new(),
    }
}

#[test]
fn v6141_rob_run_exact_repro_prior_completed_sessions_attaches_and_never_sticks_not_selected() {
    let _iso = IsolatedDataDirGuard::new("v6141_rob_run_repro");
    let dir = TempTestDir::new("rob_run_repro");
    let store = Arc::new(TelemetryStore::open(&dir.path().join("t.db")).unwrap());
    let settings = AppSettings {
        language: Language::English,
        view_mode: UiViewMode::Advanced,
        safe_mode: false,
        presentmon_live_capture_enabled: true,
        smart_auto_capture_enabled: true,
        smart_auto_save_lightweight_normal: true,
        presentmon_exe_path: r"Z:\__nonexistent__\PresentMon_test.exe".to_owned(),
        ..Default::default()
    };

    let (mut app, frame_tx, _events_tx) = PcDetectiveApp::new_headless_with_channels_for_test(
        store,
        settings,
        Vec::new(),
        Vec::new(),
        None,
        ScreenTab::GamePerformanceDetective,
    );

    let rob_id = TrackedGameIdentity {
        pid: 35384,
        name: "ROB RUN.exe".to_owned(),
        start_time_secs: 1_794_842_190,
        exe_path: r"C:\Program Files (x86)\Steam\steamapps\common\Rob Run\ROB RUN.exe".to_owned(),
    };
    let earlier_start_ms = 1_794_850_067_719i64;
    let earlier_end_ms = 1_794_855_067_682i64;
    let existing_rec = make_completed_manual_record(
        "sess_1794850067719_35384_rob_run_exe_1".to_owned(),
        rob_id.clone(),
        earlier_start_ms,
        earlier_end_ms,
    );
    assert!(
        app.session_store_mut_for_test()
            .upsert_session(
                existing_rec,
                RetentionPolicy::default(),
                earlier_end_ms,
                None
            )
            .persisted
    );

    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);
    let rob_proc = make_proc(
        35384,
        "ROB RUN.exe",
        &rob_id.exe_path,
        1_794_842_190,
        13.9,
        3469,
    );

    // Feed live telemetry frame with ROB RUN.exe running (~13.9% CPU, 3469 MB WS)
    let now_ms = earlier_end_ms + 3_500_000;
    frame_tx
        .send(make_frame(now_ms, 66, 31.0, vec![rob_proc.clone()]))
        .unwrap();
    let ui_text_sel = render_ui_text(&ctx, &mut app);

    // 1. Must attach ROB RUN.exe immediately, NEVER leaving `Game Not Selected`
    {
        let gd = app.game_detective_mut_for_test();
        let sess = gd
            .active_session
            .as_ref()
            .expect("ROB RUN.exe must be auto-attached even with prior Completed archive");
        assert!(sess.is_active);
        assert_eq!(sess.identity.pid, 35384);
        assert_eq!(sess.identity.name, "ROB RUN.exe");
        assert!(gd.smart_auto.active_run_is_auto);
        let new_sid = gd
            .active_persist_session_id
            .as_deref()
            .expect("persist session id allocated");
        assert_ne!(new_sid, "sess_1794850067719_35384_rob_run_exe_1");
    }
    assert!(ui_text_sel.contains("AUTO MONITORING"));
    assert!(ui_text_sel.contains("GAME DETECTED"));
    assert!(ui_text_sel.contains("ROB RUN.exe"));
    assert!(
        !ui_text_sel.contains("Game Not Selected"),
        "Must never leave UI in Game Not Selected while ROB RUN.exe is detected"
    );
    assert!(
        !ui_text_sel.contains("No game process is currently tracked"),
        "Must never say No game process is currently tracked after ROB RUN.exe auto-attaches"
    );

    // 2. Subsequent polls while running must NEVER duplicate sessions
    for i in 1..=5_i64 {
        frame_tx
            .send(make_frame(
                now_ms + i * 2_000,
                68,
                32.0,
                vec![rob_proc.clone()],
            ))
            .unwrap();
        let _ = render_ui_text(&ctx, &mut app);
    }
    assert_eq!(
        app.session_store_for_test().list_summaries().len(),
        2,
        "Must preserve prior archive + exactly 1 active session without duplicates"
    );

    // 3. Switch to Live FPS Monitor subpage (Simple View): must show honest error rather than dead state
    app.game_detective_mut_for_test().active_subpage = GameSubPage::LiveFpsMonitor;
    let fps_ui = render_ui_text(&ctx, &mut app);
    assert!(
        fps_ui.contains("Provider Unavailable") || fps_ui.contains("PresentMon"),
        "Missing PresentMon must surface actionable failure in Simple View too"
    );
}

#[test]
fn v6141_spaces_in_executable_names_discovery_csv_stream_and_session_ids() {
    let spaced_games = [
        (
            1001,
            "ROB RUN.exe",
            r"C:\Program Files (x86)\Steam\steamapps\common\Rob Run\ROB RUN.exe",
        ),
        (
            1002,
            "Grand Theft Auto V.exe",
            r"D:\Epic Games\GTAV\Grand Theft Auto V.exe",
        ),
        (
            1003,
            "Red Dead Redemption 2.exe",
            r"D:\SteamLibrary\steamapps\common\Red Dead Redemption 2\Red Dead Redemption 2.exe",
        ),
    ];

    for &(pid, name, path) in &spaced_games {
        let p = make_proc(pid, name, path, 1_794_840_000, 20.0, 2800);
        assert_eq!(
            is_supported_game_process(&p, 9999),
            Some(SupportedGameMatchReason::GameLibraryInstallPath),
            "Game executable with spaces {name} must be supported"
        );
        let det = detect_supported_game_candidate(std::slice::from_ref(&p), 9999, Some(pid))
            .expect("must select spaced executable");
        assert_eq!(det.identity.name, name);

        let sid = make_session_id(&det.identity, 1_794_850_000_000, 1);
        assert!(
            pc_detective_x::storage::game_sessions::is_valid_session_id(&sid),
            "Session ID `{sid}` for spaced game `{name}` must pass validation"
        );

        let pmon_info = PresentMonProviderInfo {
            path: PathBuf::from(r"tools\PresentMon\PresentMon-2.6.0-x64.exe"),
            version: Some("2.6.0".to_owned()),
            file_size_bytes: 980_320,
            supports_stdout_csv: true,
            supports_process_id: true,
            supports_no_console_stats: true,
            supports_terminate_on_proc_exit: true,
            supports_session_name: true,
            supports_terminate_existing_session: true,
            is_valid: true,
            is_bundled: true,
            is_official_v2: true,
            ..Default::default()
        };
        let args = build_presentmon_command_args(&pmon_info, pid, "PCDX_Live_Test");
        assert!(args
            .windows(2)
            .any(|w| w == ["--process_id", &pid.to_string()]));

        // LivePresentMonStreamParser accepts both quoted and unquoted Application columns with spaces
        let mut parser = LivePresentMonStreamParser::new(det.identity.clone());
        let header = "Application,ProcessID,SwapChainAddress,PresentMode,Dropped,TimeInSeconds,MsBetweenPresents,MsUntilDisplayed,MsGPUActive";
        assert!(parser.push_line(header).is_none());
        assert!(parser.header_detected());

        let row_quoted =
            format!("\"{name}\",{pid},0x1234,Hardware: Independent Flip,0,0.016,8.40,12.1,6.2");
        let s1 = parser
            .push_line(&row_quoted)
            .expect("quoted CSV row with space exe must parse");
        assert_eq!(s1.application, name);

        let bare_stem = name.strip_suffix(".exe").unwrap();
        let row_unquoted =
            format!("{bare_stem},{pid},0x1234,Hardware: Independent Flip,0,0.025,8.50,12.2,6.3");
        let s2 = parser
            .push_line(&row_unquoted)
            .expect("unquoted CSV stem with spaces must parse");
        assert!((s2.frame_time_ms - 8.50).abs() < 1e-6);
    }
}

#[test]
fn v6141_smart_auto_disabled_safe_mode_and_reenable_transition() {
    let _iso = IsolatedDataDirGuard::new("v6141_safe_reenable");
    let dir = TempTestDir::new("safe_and_disabled");
    let store = Arc::new(TelemetryStore::open(&dir.path().join("t.db")).unwrap());
    let settings = AppSettings {
        smart_auto_capture_enabled: false,
        safe_mode: true,
        presentmon_exe_path: r"Z:\__nonexistent__\PresentMon_test.exe".to_owned(),
        ..Default::default()
    };
    let (mut app, frame_tx, _events_tx) = PcDetectiveApp::new_headless_with_channels_for_test(
        store,
        settings,
        Vec::new(),
        Vec::new(),
        None,
        ScreenTab::GamePerformanceDetective,
    );

    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);
    let rob_proc = make_proc(
        35384,
        "ROB RUN.exe",
        r"C:\Program Files (x86)\Steam\steamapps\common\Rob Run\ROB RUN.exe",
        1_794_842_190,
        13.9,
        3469,
    );
    let base_ms = 1_794_900_000_000i64;
    frame_tx
        .send(make_frame(base_ms, 60, 28.0, vec![rob_proc.clone()]))
        .unwrap();
    let _ = render_ui_text(&ctx, &mut app);
    assert!(app.game_detective_mut_for_test().active_session.is_none());

    // Even with smart_auto_capture_enabled = true, Safe Mode blocks auto-attach
    let mut safe_on_settings = AppSettings {
        smart_auto_capture_enabled: true,
        safe_mode: true,
        presentmon_exe_path: r"Z:\__nonexistent__\PresentMon_test.exe".to_owned(),
        ..Default::default()
    };
    app.set_settings_for_test(safe_on_settings.clone());
    frame_tx
        .send(make_frame(
            base_ms + 2_000,
            62,
            29.0,
            vec![rob_proc.clone()],
        ))
        .unwrap();
    let _ = render_ui_text(&ctx, &mut app);
    assert!(app.game_detective_mut_for_test().active_session.is_none());

    // Disabling Safe Mode (enabling allows_smart_auto_capture) immediately attaches on frame!
    safe_on_settings.safe_mode = false;
    app.set_settings_for_test(safe_on_settings);
    frame_tx
        .send(make_frame(base_ms + 4_000, 64, 30.0, vec![rob_proc]))
        .unwrap();
    let _ = render_ui_text(&ctx, &mut app);
    assert!(
        app.game_detective_mut_for_test()
            .active_session
            .as_ref()
            .is_some_and(|s| s.is_active && s.identity.pid == 35384),
        "Turning Safe Mode OFF with Smart Auto ON must attach running ROB RUN.exe"
    );
}

#[test]
fn v6141_manual_stop_respects_same_run_allows_pid_reuse_and_new_run_and_shows_paused_reason() {
    let _iso = IsolatedDataDirGuard::new("v6141_manual_stop");
    let dir = TempTestDir::new("manual_stop_and_pid_reuse");
    let store = Arc::new(TelemetryStore::open(&dir.path().join("t.db")).unwrap());
    let settings = AppSettings {
        language: Language::Arabic,
        view_mode: UiViewMode::Advanced,
        smart_auto_capture_enabled: true,
        presentmon_live_capture_enabled: true,
        presentmon_exe_path: r"Z:\__nonexistent__\PresentMon_test.exe".to_owned(),
        ..Default::default()
    };
    let (mut app, frame_tx, _events_tx) = PcDetectiveApp::new_headless_with_channels_for_test(
        store,
        settings,
        Vec::new(),
        Vec::new(),
        None,
        ScreenTab::GamePerformanceDetective,
    );
    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);

    let rob_proc = make_proc(
        35384,
        "ROB RUN.exe",
        r"C:\Program Files (x86)\Steam\steamapps\common\Rob Run\ROB RUN.exe",
        1_794_842_190,
        14.0,
        3400,
    );
    let base_ms = 1_794_910_000_000i64;
    frame_tx
        .send(make_frame(base_ms, 65, 30.0, vec![rob_proc.clone()]))
        .unwrap();
    let _ = render_ui_text(&ctx, &mut app);
    assert!(app.game_detective_mut_for_test().active_session.is_some());

    // User clicks manual Stop Capture AND clears active session while game keeps running
    {
        let gd = app.game_detective_mut_for_test();
        gd.stop_live_capture_manual();
        assert!(gd.smart_auto.is_manually_stopped(&TrackedGameIdentity {
            pid: 35384,
            name: "ROB RUN.exe".to_owned(),
            start_time_secs: 1_794_842_190,
            exe_path: rob_proc.exe_path.clone(),
        }));
        gd.active_session = None;
    }

    // Next telemetry frame: must NOT auto-reattach same run, and MUST show Auto Paused badge & shaped Arabic reason
    frame_tx
        .send(make_frame(base_ms + 2_000, 65, 30.0, vec![rob_proc]))
        .unwrap();
    let ar_paused_text = render_ui_text(&ctx, &mut app);
    assert!(
        app.game_detective_mut_for_test().active_session.is_none(),
        "Manual stop must suppress re-attaching same (pid, start_time) run"
    );
    assert!(
        !contains_unshaped_nominal_arabic_run(&ar_paused_text),
        "Arabic RTL paused indicator must be properly shaped"
    );
    let ar_paused_badge = strip_isolates(&shape_arabic_for_egui(
        SmartAutoPhase::CapturePaused.label_logical(Language::Arabic),
    ));
    assert!(
        ar_paused_text.contains(&ar_paused_badge),
        "Arabic UI must clearly indicate AUTO PAUSED rather than stranded GAME DETECTED"
    );

    // Now test OS PID REUSE: same PID 35384 with NEW start_time_secs! Must auto-attach!
    let pid_reused_proc = make_proc(
        35384,
        "ROB RUN.exe",
        r"C:\Program Files (x86)\Steam\steamapps\common\Rob Run\ROB RUN.exe",
        1_794_915_555,
        18.0,
        3600,
    );
    frame_tx
        .send(make_frame(
            base_ms + 10_000,
            72,
            35.0,
            vec![pid_reused_proc],
        ))
        .unwrap();
    let _ = render_ui_text(&ctx, &mut app);
    let new_sess = app
        .game_detective_mut_for_test()
        .active_session
        .as_ref()
        .expect("Reused PID with new start_time_secs must be auto-attached as a fresh game run");
    assert_eq!(new_sess.identity.start_time_secs, 1_794_915_555);
}

#[test]
fn v6141_manual_stop_works_even_if_run_was_never_in_handled_runs_and_bounded_retry() {
    let mut state = GameDetectiveState::default();
    let id = TrackedGameIdentity {
        pid: 4412,
        name: "ROB RUN.exe".to_owned(),
        start_time_secs: 55555,
        exe_path: r"D:\Games\Rob Run\ROB RUN.exe".to_owned(),
    };
    state.active_session = Some(GameSession::start(id.clone(), 1_000_000));
    state.stop_live_capture_manual();
    assert!(
        !state.smart_auto.can_auto_attach_run(&id),
        "mark_manual_stop must suppress auto-attach even for manually started runs not yet in handled_runs"
    );

    state.smart_auto.clear_manual_stop(&id);
    assert!(state.smart_auto.can_auto_attach_run(&id));

    // Bounded retry policy: max 2 retries with >= 4_000 ms cooldown
    assert!(state.smart_auto.can_retry_transient_failure(&id, 10_000));
    state.smart_auto.record_retry_attempt(&id, 10_000);
    assert!(!state.smart_auto.can_retry_transient_failure(&id, 11_000));
    assert!(state.smart_auto.can_retry_transient_failure(&id, 14_500));
    state.smart_auto.record_retry_attempt(&id, 14_500);
    assert!(!state.smart_auto.can_retry_transient_failure(&id, 30_000));

    state.smart_auto.reset_retry(&id);
    assert!(state.smart_auto.can_retry_transient_failure(&id, 31_000));

    // Exit reclassification keeps stderr detail cleanly
    let (exit_s, exit_d) = reclassify_exit_with_code(
        LiveCaptureState::Error,
        "error: failed to start trace session: access denied",
        1,
        false,
        0,
    );
    assert_eq!(exit_s, LiveCaptureState::AccessDenied);
    assert!(exit_d.contains("access denied"));
}

#[test]
fn v6141_end_to_end_anomaly_preservation_and_exit_finalize_for_rob_run() {
    let _iso = IsolatedDataDirGuard::new("v6141_lifecycle");
    let dir = TempTestDir::new("rob_run_lifecycle");
    let store = Arc::new(TelemetryStore::open(&dir.path().join("t.db")).unwrap());
    let settings = AppSettings {
        smart_auto_capture_enabled: true,
        smart_auto_save_lightweight_normal: true,
        presentmon_exe_path: r"Z:\__nonexistent__\PresentMon_test.exe".to_owned(),
        ..Default::default()
    };
    let (mut app, frame_tx, _events_tx) = PcDetectiveApp::new_headless_with_channels_for_test(
        store,
        settings,
        Vec::new(),
        Vec::new(),
        None,
        ScreenTab::GamePerformanceDetective,
    );
    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);

    let base_ms = 1_794_920_000_000i64;
    let rob_proc = make_proc(
        35384,
        "ROB RUN.exe",
        r"C:\Program Files (x86)\Steam\steamapps\common\Rob Run\ROB RUN.exe",
        1_794_842_190,
        19.2,
        3520,
    );

    for sec in 0..18_i64 {
        frame_tx
            .send(make_frame(
                base_ms + sec * 1_000,
                if sec == 16 { 98 } else { 66 },
                if sec == 16 { 84.0 } else { 31.0 },
                vec![rob_proc.clone()],
            ))
            .unwrap();
        let _ = render_ui_text(&ctx, &mut app);
    }

    {
        let gd = app.game_detective_mut_for_test();
        assert!(gd.smart_auto.active_run_is_auto);
        let samples = make_frame_samples(
            0.0,
            150,
            8.6,
            Some((80, 162.0)),
            GameFocusState::Foreground,
            "ROB RUN.exe",
        );
        let sum = summarize_frames_with_thresholds(&samples, true, FrameSpikeThresholds::default());
        gd.live_capture_started_unix_ms = Some(base_ms + 5_000);
        gd.rolling_windows.observe_frame_batch(
            &samples,
            Some(base_ms + 5_000),
            base_ms + 18_000,
            Some(8.6),
            FrameSpikeThresholds::default(),
        );
        gd.focused_summary_cache = Some(sum.clone());
        gd.frame_capture = FrameCaptureStatus::Available {
            source_name: "Live PresentMon v2.6.0 (ROB RUN.exe)".to_owned(),
            samples,
            summary: Box::new(sum),
            has_dropped_column: true,
        };
        gd.smart_auto.anomaly_detected_current = true;
        gd.needs_finalize_current = true;
    }

    // Post-event frames (+10s) then 2 missing polls confirming game exit
    for sec in 19..30_i64 {
        frame_tx
            .send(make_frame(
                base_ms + sec * 1_000,
                64,
                30.0,
                vec![rob_proc.clone()],
            ))
            .unwrap();
        let _ = render_ui_text(&ctx, &mut app);
    }
    let desktop_only = vec![make_proc(
        101,
        "dwm.exe",
        r"C:\Windows\System32\dwm.exe",
        1,
        2.0,
        320,
    )];
    frame_tx
        .send(make_frame(base_ms + 32_000, 3, 5.0, desktop_only.clone()))
        .unwrap();
    frame_tx
        .send(make_frame(base_ms + 33_000, 3, 5.0, desktop_only))
        .unwrap();
    let _ = render_ui_text(&ctx, &mut app);

    let sums = app.session_store_for_test().list_summaries();
    assert_eq!(sums.len(), 1);
    assert_eq!(sums[0].game_name, "ROB RUN.exe");
    assert_eq!(sums[0].status, SavedSessionStatus::Completed);
    assert_eq!(sums[0].trigger_kind, SessionTriggerKind::SmartAutoAnomaly);

    let rec = app
        .session_store_for_test()
        .load_session(&sums[0].session_id)
        .expect("load persisted ROB RUN.exe anomaly session");
    assert!(!rec.preserved_event_windows.is_empty());
    assert!(rec
        .preserved_event_windows
        .iter()
        .any(|w| w.kind == AnomalyWindowKind::FrametimeSpike));
}

#[test]
fn v6141_real_os_spaced_game_process_discovery_and_live_presentmon_spawn_probe() {
    let _iso = IsolatedDataDirGuard::new("v6141_real_proc_probe");
    // Spawn a benign isolated Windows system copy inside a space-containing Steam library path
    // to exercise REAL sysinfo discovery, real PresentMon provider validation, and real child
    // process targeting (--process_id) end-to-end without affecting any external apps or user data.
    let ping_src = PathBuf::from(r"C:\Windows\System32\PING.EXE");
    let pmon_bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tools")
        .join("PresentMon")
        .join("PresentMon-2.6.0-x64.exe");
    if !ping_src.is_file() || !pmon_bin.is_file() {
        return;
    }

    let tmp = TempTestDir::new("real_proc_probe");
    let game_dir = tmp.path().join("steamapps").join("common").join("Rob Run");
    fs::create_dir_all(&game_dir).expect("create isolated game dir");
    let fake_game_exe = game_dir.join("ROB RUN.exe");
    fs::copy(&ping_src, &fake_game_exe).expect("copy benign console executable");

    let child = Command::new(&fake_game_exe)
        .args(["127.0.0.1", "-n", "12"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn isolated ROB RUN.exe test process");
    let child_pid = child.id();
    let _guard = ChildGuard(Some(child));

    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::new()
            .with_cpu()
            .with_memory()
            .with_exe(UpdateKind::OnlyIfNotSet),
    );
    let sys_proc = sys
        .process(sysinfo::Pid::from_u32(child_pid))
        .expect("sysinfo must observe live ROB RUN.exe process");
    let proc_telem = make_proc(
        child_pid,
        &sys_proc.name().to_string_lossy(),
        &sys_proc
            .exe()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default(),
        sys_proc.start_time(),
        2.5,
        128,
    );
    assert_eq!(proc_telem.name, "ROB RUN.exe");
    assert!(proc_telem.start_time_secs > 0);
    assert!(
        is_supported_game_process(&proc_telem, std::process::id()).is_some(),
        "Real OS process ROB RUN.exe with Steam path must be detected"
    );

    let pinfo =
        validate_presentmon_provider(&pmon_bin).expect("bundled PresentMon 2.6.0 validates");
    assert!(pinfo.is_valid);
    assert_eq!(pinfo.version.as_deref(), Some("2.6.0"));

    // Wire through GameDetectiveState::tick_smart_auto_monitor against real PresentMon spawn
    let mut gd = GameDetectiveState::default();
    let (cmd_tx, _cmd_rx) = crossbeam_channel::bounded(8);
    let settings = AppSettings {
        smart_auto_capture_enabled: true,
        presentmon_live_capture_enabled: true,
        presentmon_exe_path: pmon_bin.to_string_lossy().into_owned(),
        ..Default::default()
    };
    let now_ms = chrono::Utc::now().timestamp_millis();
    gd.tick_smart_auto_monitor(
        &settings,
        std::slice::from_ref(&proc_telem),
        &cmd_tx,
        None,
        now_ms,
    );

    // Must have attached session immediately (NOT stuck in Game Not Selected)
    assert!(
        gd.active_session
            .as_ref()
            .is_some_and(|s| s.is_active && s.identity.pid == child_pid),
        "Smart Auto must attach real OS ROB RUN.exe PID immediately"
    );

    // Drain PresentMon startup result cleanly for up to 1.5s: on elevated/PermLogUsers hosts it stays
    // Starting/Capturing with live_capture_handle; on non-elevated hosts it must classify AccessDenied
    // with an explicit actionable reason instead of hanging or falling back to "stdout pipe terminated unexpectedly"
    for _ in 0..15 {
        std::thread::sleep(std::time::Duration::from_millis(100));
        gd.drain_live_capture(&settings, chrono::Utc::now().timestamp_millis());
        gd.tick_smart_auto_monitor(
            &settings,
            std::slice::from_ref(&proc_telem),
            &cmd_tx,
            None,
            chrono::Utc::now().timestamp_millis(),
        );
        if matches!(
            gd.live_capture_state,
            LiveCaptureState::AccessDenied | LiveCaptureState::Capturing
        ) {
            break;
        }
    }
    assert!(
        matches!(
            gd.live_capture_state,
            LiveCaptureState::Starting
                | LiveCaptureState::Capturing
                | LiveCaptureState::AccessDenied
        ),
        "Unexpected PresentMon state: {:?} ({})",
        gd.live_capture_state,
        gd.live_capture_detail
    );
    if gd.live_capture_state == LiveCaptureState::AccessDenied {
        assert!(
            gd.smart_auto.status_reason.is_some(),
            "AccessDenied must populate explicit UI status_reason"
        );
    }
    let _ = LivePresentMonCaptureHandle::spawn(
        &pinfo,
        gd.active_session.as_ref().unwrap().identity.clone(),
        now_ms,
    )
    .map(|mut h| h.stop());
    gd.stop_live_capture();
}

#[test]
fn v6141_smart_auto_phases_and_live_fps_monitor_attachable_button_work_in_en_and_ar() {
    let _iso = IsolatedDataDirGuard::new("v6141_phases_en_ar");
    for lang in [Language::English, Language::Arabic] {
        let dir = TempTestDir::new("phases_en_ar");
        let store = Arc::new(TelemetryStore::open(&dir.path().join("t.db")).unwrap());
        let settings = AppSettings {
            language: lang,
            view_mode: UiViewMode::Advanced,
            smart_auto_capture_enabled: true,
            presentmon_live_capture_enabled: false,
            presentmon_exe_path: r"Z:\__nonexistent__\PresentMon_test.exe".to_owned(),
            ..Default::default()
        };
        let (mut app, frame_tx, _events_tx) = PcDetectiveApp::new_headless_with_channels_for_test(
            store,
            settings,
            Vec::new(),
            Vec::new(),
            None,
            ScreenTab::GamePerformanceDetective,
        );
        let ctx = egui::Context::default();
        configure_workstation_theme_and_fonts(&ctx);

        let rob_proc = make_proc(
            35384,
            "ROB RUN.exe",
            r"C:\Program Files (x86)\Steam\steamapps\common\Rob Run\ROB RUN.exe",
            1_794_842_190,
            13.9,
            3469,
        );
        let base_ms = 1_794_930_000_000i64;
        frame_tx
            .send(make_frame(base_ms, 66, 31.0, vec![rob_proc]))
            .unwrap();
        let _ = render_ui_text(&ctx, &mut app);

        {
            let gd = app.game_detective_mut_for_test();
            // Simulate user having paused/cleared session while ROB RUN.exe remains detected
            gd.stop_live_capture_manual();
            gd.active_session = None;
            gd.active_subpage = GameSubPage::LiveFpsMonitor;
        }
        let raw_text = render_ui_text(&ctx, &mut app);
        assert!(!contains_unshaped_nominal_arabic_run(&raw_text));
        assert!(raw_text.contains("ROB RUN.exe"));
        assert!(
            !raw_text.contains("No game process is currently tracked"),
            "Live FPS Monitor / Game Selection must not strand user on No game process tracked"
        );
        if lang == Language::English {
            assert!(raw_text.contains("AUTO PAUSED"));
            assert!(
                raw_text.contains("Start FPS Capture")
                    || raw_text.contains("Enable & Start Live FPS Monitoring")
            );
        } else {
            let ar_paused = strip_isolates(&shape_arabic_for_egui(
                SmartAutoPhase::CapturePaused.label_logical(Language::Arabic),
            ));
            assert!(raw_text.contains(&ar_paused));
        }

        // Verify all SmartAutoPhase labels shape cleanly without nominal Arabic runs
        for phase in [
            SmartAutoPhase::AutoMonitoring,
            SmartAutoPhase::GameDetected,
            SmartAutoPhase::Attaching,
            SmartAutoPhase::StartingCapture,
            SmartAutoPhase::Capturing,
            SmartAutoPhase::CapturePaused,
            SmartAutoPhase::CaptureFailed,
            SmartAutoPhase::AnomalyDetected,
            SmartAutoPhase::SessionSaved,
        ] {
            let shaped = strip_isolates(&shape_arabic_for_egui(
                phase.label_logical(Language::Arabic),
            ));
            assert!(!contains_unshaped_nominal_arabic_run(&shaped));
        }
    }
}
