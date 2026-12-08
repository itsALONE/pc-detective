mod common;

use common::IsolatedDataDirGuard;
use pc_detective_x::app::PcDetectiveApp;
use pc_detective_x::collectors::{
    GpuTelemetry, ProcessLeakAssessment, ProcessTelemetry, SelfResourceMetrics, TelemetryFrame,
    TrackedGameIdentity,
};
use pc_detective_x::diagnostics::game_perf::{
    build_presentmon_command_args, detect_batch_frametime_anomalies,
    detect_supported_game_candidate, is_supported_game_process, summarize_frames_with_thresholds,
    AnomalyWindowKind, FrameCaptureStatus, FrameSample, FrameSpikeThresholds, GameFocusState,
    PresentMonProviderInfo, RollingEventWindowTracker, SmartAutoPhase, SupportedGameMatchReason,
    DEFAULT_POST_EVENT_WINDOW_MS, DEFAULT_PRE_EVENT_WINDOW_MS,
};
use pc_detective_x::settings::{AppSettings, Language, UiViewMode};
use pc_detective_x::storage::game_sessions::{
    build_summary_for_record, compare_saved_sessions, ComparisonScopeMode, GameSessionStore,
    RetentionPolicy, SavedDataOrigin, SavedGameSessionRecord, SavedSessionDetailLevel,
    SavedSessionStatus, SessionTriggerKind, GAME_SESSION_SCHEMA_VERSION,
};
use pc_detective_x::storage::TelemetryStore;
use pc_detective_x::ui::i18n::shape_arabic_for_egui;
use pc_detective_x::ui::screens_game::GameSubPage;
use pc_detective_x::ui::{configure_workstation_theme_and_fonts, ScreenTab};
use pc_detective_x::windows::classify::EventKind;
use pc_detective_x::windows::{
    SensorAvailability, SourcedMetric, SystemMemoryDetails, WindowsSystemEvent,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let unique = format!(
            "pcdx_v611_{prefix}_{}_{}",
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
    top_processes: Vec<ProcessTelemetry>,
) -> TelemetryFrame {
    TelemetryFrame {
        timestamp_unix_ms: ts_ms,
        uptime_secs: (ts_ms / 1000).max(1) as u64,
        cpu_total_pct: cpu_pct,
        cpu_per_core_pct: vec![cpu_pct; 8],
        cpu_frequency_mhz: 4800,
        cpu_temp_c: SourcedMetric::available(62.0, "LHM"),
        gpu: GpuTelemetry {
            model_name: "NVIDIA GeForce RTX 4070 Ti".to_owned(),
            utilization_pct: SourcedMetric::available(gpu_util, "NVML"),
            temperature_c: SourcedMetric::available(66, "NVML"),
            vram_used_mb: SourcedMetric::available(5120, "DXGI"),
            dxgi_process_vram_mb: SourcedMetric::unavailable(
                SensorAvailability::UnsupportedByHardware,
                "N/A",
            ),
            vram_total_mb: SourcedMetric::available(12288, "DXGI"),
            power_draw_w: SourcedMetric::available(215.0, "NVML"),
            core_clock_mhz: SourcedMetric::available(2610, "NVML"),
        },
        memory: SystemMemoryDetails {
            total_physical_mb: 32768,
            available_physical_mb: 16384,
            in_use_physical_mb: 16384,
            commit_total_mb: SourcedMetric::available(18000, "Win32"),
            commit_limit_mb: SourcedMetric::available(40960, "Win32"),
            standby_cached_mb: SourcedMetric::available(2048, "Win32"),
            page_faults_per_sec: SourcedMetric::unavailable(
                SensorAvailability::UnsupportedByHardware,
                "N/A",
            ),
        },
        disk_total_read_mbps: 10.0,
        disk_total_write_mbps: 2.0,
        top_processes,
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
        let ft = if let Some((idx, ms)) = spike_idx_and_ms {
            if i == idx {
                ms
            } else {
                base_ft_ms
            }
        } else {
            base_ft_ms
        };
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

#[test]
fn v611_smart_auto_defaults_opt_in_safe_mode_and_process_scoping() {
    let defaults = AppSettings::default();
    // R6.5.5: Fresh installs enable Smart Auto-Capture & PresentMon Live Capture out of the box
    // (always strictly blocked in Safe Mode and scoped to active game sessions).
    assert!(defaults.smart_auto_capture_enabled);
    assert!(defaults.presentmon_live_capture_enabled);
    assert!(defaults.smart_auto_save_lightweight_normal);
    assert!(defaults.allows_smart_auto_capture());
    assert!(defaults.allows_scoped_live_capture_for_game(true));

    let disabled = AppSettings {
        smart_auto_capture_enabled: false,
        presentmon_live_capture_enabled: false,
        ..Default::default()
    };
    assert!(!disabled.allows_smart_auto_capture());
    assert!(!disabled.allows_scoped_live_capture_for_game(true));
    assert!(!disabled.allows_scoped_live_capture_for_game(false));

    let opt_in = AppSettings {
        smart_auto_capture_enabled: true,
        presentmon_live_capture_enabled: false,
        ..Default::default()
    };
    assert!(opt_in.allows_smart_auto_capture());
    assert!(opt_in.allows_scoped_live_capture_for_game(true));
    // Arbitrary non-auto processes still require explicit manual live opt-in
    assert!(!opt_in.allows_scoped_live_capture_for_game(false));

    let safe_persisted = AppSettings {
        smart_auto_capture_enabled: true,
        presentmon_live_capture_enabled: true,
        safe_mode: true,
        ..opt_in.clone()
    };
    assert!(!safe_persisted.allows_smart_auto_capture());
    assert!(!safe_persisted.allows_scoped_live_capture_for_game(true));

    let safe_runtime = AppSettings {
        safe_mode: false,
        runtime_safe_mode_override: true,
        ..safe_persisted
    };
    assert!(!safe_runtime.allows_smart_auto_capture());
    assert!(!safe_runtime.allows_scoped_live_capture_for_game(true));

    // Verify PresentMon CLI launch args strictly scope to --process_id and never capture desktop continuously
    let pmon_info = PresentMonProviderInfo {
        path: PathBuf::from(r"tools\PresentMon\PresentMon-2.6.0-x64.exe"),
        version: Some("2.6.0".to_owned()),
        file_size_bytes: 1_000_000,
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
    let args = build_presentmon_command_args(&pmon_info, 8812, "pcdx_smart_auto_test");
    assert!(args.windows(2).any(|w| w == ["--process_id", "8812"]));
    assert!(args.contains(&"--output_stdout".to_owned()));
    assert!(args.contains(&"--terminate_on_proc_exit".to_owned()));
    assert!(!args.iter().any(|a| a.contains("desktop") || a == "--all"));
}

#[test]
fn v611_supported_game_detection_rejects_desktop_browsers_launchers_and_anticheat() {
    let non_game_procs = vec![
        make_proc(101, "dwm.exe", r"C:\Windows\System32\dwm.exe", 10, 4.5, 420),
        make_proc(
            102,
            "explorer.exe",
            r"C:\Windows\explorer.exe",
            11,
            2.0,
            280,
        ),
        make_proc(
            103,
            "chrome.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            12,
            18.0,
            1400,
        ),
        make_proc(
            104,
            "steam.exe",
            r"C:\Program Files (x86)\Steam\steam.exe",
            13,
            3.0,
            450,
        ),
        make_proc(
            105,
            "Battle.net.exe",
            r"C:\Program Files (x86)\Battle.net\Battle.net.exe",
            14,
            2.5,
            310,
        ),
        make_proc(
            106,
            "EasyAntiCheat_EOS.exe",
            r"C:\Program Files (x86)\EasyAntiCheat_EOS\EasyAntiCheat_EOS.exe",
            15,
            0.8,
            45,
        ),
        make_proc(
            107,
            "BEService.exe",
            r"C:\Program Files (x86)\Common Files\BattlEye\BEService.exe",
            16,
            0.5,
            30,
        ),
        make_proc(
            108,
            "vgc.exe",
            r"C:\Program Files\Riot Vanguard\vgc.exe",
            17,
            1.2,
            60,
        ),
        make_proc(
            109,
            "VideoEditor.exe",
            r"C:\Users\demo\Apps\VideoEditor.exe",
            18,
            42.0,
            2400,
        ),
        make_proc(
            110,
            "Discord.exe",
            r"C:\Users\demo\AppData\Local\Discord\Discord.exe",
            19,
            3.0,
            410,
        ),
    ];

    for p in &non_game_procs {
        assert!(
            is_supported_game_process(p, 9999).is_none(),
            "Non-game process {} ({}) must never be auto-captured",
            p.name,
            p.exe_path
        );
    }
    assert!(
        detect_supported_game_candidate(&non_game_procs, 9999, Some(103)).is_none(),
        "Desktop/browser/launcher/utility workload must produce None"
    );

    // Known game executable match
    let mut with_known_game = non_game_procs.clone();
    with_known_game.push(make_proc(
        4200,
        "Cyberpunk2077.exe",
        r"D:\Apps\Custom\bin\x64\Cyberpunk2077.exe",
        500,
        35.0,
        6200,
    ));
    let detected_known = detect_supported_game_candidate(&with_known_game, 9999, Some(4200))
        .expect("Known supported game executable must be detected");
    assert_eq!(detected_known.identity.name, "Cyberpunk2077.exe");
    assert_eq!(
        detected_known.reason,
        SupportedGameMatchReason::KnownGameExecutable
    );

    // Game library install path match (not in fixed exe table, e.g. indie game in Steam Library)
    let mut with_lib_game = non_game_procs;
    with_lib_game.push(make_proc(
        4300,
        "my_custom_indie_adventure.exe",
        r"D:\SteamLibrary\steamapps\common\My Custom Adventure\my_custom_indie_adventure.exe",
        600,
        22.0,
        1800,
    ));
    let detected_lib = detect_supported_game_candidate(&with_lib_game, 9999, None)
        .expect("Game running from verified game library directory must be detected");
    assert_eq!(detected_lib.identity.name, "my_custom_indie_adventure.exe");
    assert_eq!(
        detected_lib.reason,
        SupportedGameMatchReason::GameLibraryInstallPath
    );
}

#[test]
fn v611_rolling_pre_and_post_event_window_preservation_and_focus_filtering() {
    let base_ms: i64 = 1_760_000_000_000;
    let game_proc = make_proc(
        5100,
        "eldenring.exe",
        r"D:\Games\ELDEN RING\Game\eldenring.exe",
        1000,
        40.0,
        7500,
    );
    let thresholds = FrameSpikeThresholds::default();

    let mut tracker = RollingEventWindowTracker::default();
    // Feed pre-event telemetry chronologically up to t = 20s
    for sec in 0..=20_i64 {
        tracker.observe_telemetry_frame(&make_frame(
            base_ms + sec * 1_000,
            if (18..=20).contains(&sec) { 99 } else { 62 },
            if (18..=20).contains(&sec) { 78.0 } else { 25.0 },
            vec![game_proc.clone()],
        ));
    }

    // Background (Alt+Tab) slow frames must NOT false-trigger anomaly detection
    let bg_samples = make_frame_samples(
        10.0,
        20,
        16.6,
        Some((5, 180.0)),
        GameFocusState::Background,
        "eldenring.exe",
    );
    assert!(
        detect_batch_frametime_anomalies(&bg_samples, Some(16.6), thresholds).is_none(),
        "Background Alt+Tab frame spike must be ignored"
    );

    // Foreground abnormal frametime spike at t = 20.0s (base_ms + 20_000)
    let fg_samples = make_frame_samples(
        19.8,
        30,
        16.6,
        Some((12, 145.0)),
        GameFocusState::Foreground,
        "eldenring.exe",
    );
    let anomaly = tracker
        .observe_frame_batch(
            &fg_samples,
            Some(base_ms),
            base_ms + 20_200,
            Some(16.6),
            thresholds,
        )
        .expect("Foreground frametime spike exceeding threshold must trigger anomaly");
    assert!(anomaly.peak_frame_time_ms >= 145.0);
    assert!(tracker.has_anomaly());

    // Continue streaming through t = 35s and verify post-event window is pinned
    for sec in 21..35_i64 {
        tracker.observe_telemetry_frame(&make_frame(
            base_ms + sec * 1_000,
            65,
            30.0,
            vec![game_proc.clone()],
        ));
    }
    // Wait a moment: frames BEFORE the anomaly (`t = 5s..19s`, i.e., `15s` pre-event) were already in
    // `rolling_telemetry` when `observe_frame_batch` ran, and frames `20s..30s` (`10s` post-event) were
    // pinned as they arrived!
    let w = &tracker.windows[0];
    assert_eq!(w.kind, AnomalyWindowKind::FrametimeSpike);
    assert!(w.pre_start_ms <= base_ms + 20_000 - DEFAULT_PRE_EVENT_WINDOW_MS);
    assert!(w.post_end_ms >= base_ms + 19_990 + DEFAULT_POST_EVENT_WINDOW_MS);

    let pre_pinned = tracker
        .pinned_telemetry
        .keys()
        .filter(|&&ts| ts >= w.pre_start_ms && ts < w.start_ms)
        .count();
    let post_pinned = tracker
        .pinned_telemetry
        .keys()
        .filter(|&&ts| ts >= w.end_ms && ts <= w.post_end_ms)
        .count();
    assert!(
        pre_pinned >= 15,
        "expected 15s pre-event pinned frames, got {pre_pinned}"
    );
    assert!(
        post_pinned >= 10,
        "expected >=10s post-event pinned frames, got {post_pinned}"
    );
}

#[test]
fn v611_end_to_end_smart_auto_normal_vs_anomaly_vs_delayed_crash_no_duplicates() {
    let _iso = IsolatedDataDirGuard::new("v611_e2e");
    let db_dir = TempTestDir::new("e2e_lifecycle");
    let store = Arc::new(TelemetryStore::open(&db_dir.path().join("t.db")).unwrap());
    let settings = AppSettings {
        smart_auto_capture_enabled: true,
        smart_auto_save_lightweight_normal: true,
        // Prevent invoking external PresentMon binary during synthetic headless test
        presentmon_exe_path: r"Z:\__nonexistent__\PresentMon_test.exe".to_owned(),
        ..Default::default()
    };

    let base_ms: i64 = 1_760_100_000_000;
    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);
    let raw_input = || egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(1280.0, 800.0),
        )),
        ..Default::default()
    };

    let (mut app, frame_tx, events_tx) = PcDetectiveApp::new_headless_with_channels_for_test(
        store,
        settings,
        Vec::new(),
        Vec::new(),
        None,
        ScreenTab::CommandCenter,
    );

    let step_ui = |app: &mut PcDetectiveApp| -> String {
        let out = ctx.run(raw_input(), |c| app.render_ui_frame_for_test(c));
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
    };

    // Phase A: Desktop/Browser idle — must NOT capture or create sessions
    let desktop_procs = vec![
        make_proc(101, "dwm.exe", r"C:\Windows\System32\dwm.exe", 1, 2.5, 350),
        make_proc(
            102,
            "chrome.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            2,
            12.0,
            1200,
        ),
    ];
    for sec in 0..16_i64 {
        frame_tx
            .send(make_frame(
                base_ms + sec * 1_000,
                5,
                8.0,
                desktop_procs.clone(),
            ))
            .unwrap();
    }
    let idle_text = step_ui(&mut app);
    assert!(idle_text.contains(SmartAutoPhase::AutoMonitoring.label_logical(Language::English)));
    assert!(!idle_text.contains(SmartAutoPhase::GameDetected.label_logical(Language::English)));
    assert!(app.game_detective_mut_for_test().active_session.is_none());
    assert_eq!(app.session_store_for_test().list_summaries().len(), 0);

    // Phase B: Clean supported game launch -> telemetry + smooth FPS -> clean exit -> LightweightSummary
    let cp_proc = make_proc(
        4100,
        "Cyberpunk2077.exe",
        r"D:\SteamLibrary\steamapps\common\Cyberpunk 2077\bin\x64\Cyberpunk2077.exe",
        1001,
        45.0,
        6800,
    );
    for sec in 16..22_i64 {
        frame_tx
            .send(make_frame(
                base_ms + sec * 1_000,
                74,
                38.0,
                vec![cp_proc.clone()],
            ))
            .unwrap();
        let _ = step_ui(&mut app);
    }
    {
        let gd = app.game_detective_mut_for_test();
        assert!(gd.smart_auto.active_run_is_auto);
        let sess = gd
            .active_session
            .as_ref()
            .expect("Cyberpunk session auto-started");
        assert!(sess.is_active);
        assert_eq!(sess.identity.pid, 4100);
        // Supply smooth Live PresentMon FPS samples (no spikes) before exit
        let clean_samples = make_frame_samples(
            0.0,
            240,
            11.1,
            None,
            GameFocusState::Foreground,
            "Cyberpunk2077.exe",
        );
        let clean_sum =
            summarize_frames_with_thresholds(&clean_samples, true, FrameSpikeThresholds::default());
        gd.focused_summary_cache = Some(clean_sum.clone());
        gd.frame_capture = FrameCaptureStatus::Available {
            source_name: "Live PresentMon 2.6.0 (Cyberpunk2077.exe)".to_owned(),
            samples: clean_samples,
            summary: Box::new(clean_sum),
            has_dropped_column: true,
        };
    }

    // Multiple ticks while still running -> still 1 session ID, never duplicate!
    frame_tx
        .send(make_frame(base_ms + 23_000, 72, 36.0, vec![cp_proc]))
        .unwrap();
    let active_text = step_ui(&mut app);
    assert!(active_text.contains(SmartAutoPhase::GameDetected.label_logical(Language::English)));
    assert_eq!(app.session_store_for_test().list_summaries().len(), 1);

    // Game exits cleanly (2 consecutive missing polls confirm process exit)
    frame_tx
        .send(make_frame(base_ms + 25_000, 4, 7.0, desktop_procs.clone()))
        .unwrap();
    frame_tx
        .send(make_frame(base_ms + 26_000, 4, 7.0, desktop_procs.clone()))
        .unwrap();
    let saved_text = step_ui(&mut app);
    assert!(saved_text.contains(SmartAutoPhase::SessionSaved.label_logical(Language::English)));

    let sums_after_clean = app.session_store_for_test().list_summaries().to_vec();
    assert_eq!(
        sums_after_clean.len(),
        1,
        "clean run must produce exactly 1 session"
    );
    let clean_sum_entry = &sums_after_clean[0];
    assert_eq!(clean_sum_entry.status, SavedSessionStatus::Completed);
    assert_eq!(
        clean_sum_entry.detail_level,
        SavedSessionDetailLevel::LightweightSummary
    );
    assert_eq!(
        clean_sum_entry.trigger_kind,
        SessionTriggerKind::SmartAutoNormal
    );
    assert!(clean_sum_entry.avg_fps.is_some_and(|v| v > 80.0));
    let clean_rec = app
        .session_store_for_test()
        .load_session(&clean_sum_entry.session_id)
        .expect("load lightweight summary session");
    assert!(clean_rec.plot_samples.is_empty());
    assert!(clean_rec.telemetry_frames.is_empty());
    assert!(clean_rec.preserved_event_windows.is_empty());
    assert!(clean_rec.summary.telemetry_agg.gpu_util_avg_pct.is_some());

    // Phase C: Supported game with confirmed frametime anomaly -> FullDiagnostic + rolling pre/post window
    let elden_proc = make_proc(
        5200,
        "eldenring.exe",
        r"D:\Games\ELDEN RING\Game\eldenring.exe",
        2002,
        52.0,
        8100,
    );
    for sec in 28..45_i64 {
        frame_tx
            .send(make_frame(
                base_ms + sec * 1_000,
                if sec == 42 { 99 } else { 70 },
                if sec == 42 { 88.0 } else { 40.0 },
                vec![elden_proc.clone()],
            ))
            .unwrap();
        let _ = step_ui(&mut app);
    }
    {
        let gd = app.game_detective_mut_for_test();
        let spike_samples = make_frame_samples(
            0.0,
            120,
            16.6,
            Some((60, 165.0)),
            GameFocusState::Foreground,
            "eldenring.exe",
        );
        let spike_sum =
            summarize_frames_with_thresholds(&spike_samples, true, FrameSpikeThresholds::default());
        gd.live_capture_started_unix_ms = Some(base_ms + 40_000);
        gd.rolling_windows.observe_frame_batch(
            &spike_samples,
            Some(base_ms + 40_000),
            base_ms + 45_000,
            Some(16.6),
            FrameSpikeThresholds::default(),
        );
        gd.focused_summary_cache = Some(spike_sum.clone());
        gd.frame_capture = FrameCaptureStatus::Available {
            source_name: "Live PresentMon 2.6.0 (eldenring.exe)".to_owned(),
            samples: spike_samples,
            summary: Box::new(spike_sum),
            has_dropped_column: true,
        };
        gd.smart_auto.anomaly_detected_current = true;
        gd.needs_finalize_current = true;
    }
    let anom_ui_text = step_ui(&mut app);
    assert!(anom_ui_text.contains(SmartAutoPhase::AnomalyDetected.label_logical(Language::English)));

    // Post-event telemetry (+10s) before exit
    for sec in 46..58_i64 {
        frame_tx
            .send(make_frame(
                base_ms + sec * 1_000,
                68,
                35.0,
                vec![elden_proc.clone()],
            ))
            .unwrap();
        let _ = step_ui(&mut app);
    }
    // Exit eldenring.exe (2 consecutive missing polls)
    frame_tx
        .send(make_frame(base_ms + 60_000, 4, 8.0, desktop_procs.clone()))
        .unwrap();
    frame_tx
        .send(make_frame(base_ms + 61_000, 4, 8.0, desktop_procs.clone()))
        .unwrap();
    let _ = step_ui(&mut app);

    let sums_after_anom = app.session_store_for_test().list_summaries().to_vec();
    assert_eq!(
        sums_after_anom.len(),
        2,
        "must now have clean + anomaly sessions"
    );
    let elden_sum = sums_after_anom
        .iter()
        .find(|s| s.game_name == "eldenring.exe")
        .expect("eldenring session");
    assert_eq!(
        elden_sum.detail_level,
        SavedSessionDetailLevel::FullDiagnostic
    );
    assert_eq!(elden_sum.trigger_kind, SessionTriggerKind::SmartAutoAnomaly);
    let elden_rec = app
        .session_store_for_test()
        .load_session(&elden_sum.session_id)
        .expect("load full diagnostic anomaly session");
    assert!(!elden_rec.plot_samples.is_empty());
    assert!(!elden_rec.telemetry_frames.is_empty());
    assert!(!elden_rec.preserved_event_windows.is_empty());

    // Comparison between lightweight clean session and full anomaly session stays supported
    let cmp = compare_saved_sessions(
        &clean_rec,
        &elden_rec,
        ComparisonScopeMode::AutoMatchBest,
        ComparisonScopeMode::AutoMatchBest,
    );
    assert!(cmp.scopes_compatible);
    assert!(!cmp.metrics.is_empty());

    // Phase D: Crash exit followed by delayed Windows crash log -> promotes SAME session without duplicate!
    let val_proc = make_proc(
        6300,
        "VALORANT-Win64-Shipping.exe",
        r"C:\Riot Games\VALORANT\live\ShooterGame\Binaries\Win64\VALORANT-Win64-Shipping.exe",
        3003,
        60.0,
        5400,
    );
    for sec in 65..70_i64 {
        frame_tx
            .send(make_frame(
                base_ms + sec * 1_000,
                85,
                55.0,
                vec![val_proc.clone()],
            ))
            .unwrap();
        let _ = step_ui(&mut app);
    }
    // Abrupt exit with no frames and no crash event arrived yet (2 consecutive missing polls)
    let crash_ts = base_ms + 71_000;
    frame_tx
        .send(make_frame(crash_ts, 3, 6.0, desktop_procs.clone()))
        .unwrap();
    frame_tx
        .send(make_frame(crash_ts + 1_000, 3, 6.0, desktop_procs.clone()))
        .unwrap();
    let _ = step_ui(&mut app);
    assert_eq!(app.session_store_for_test().list_summaries().len(), 3);
    let val_id_before_wer = app
        .session_store_for_test()
        .list_summaries()
        .iter()
        .find(|s| s.game_name == "VALORANT-Win64-Shipping.exe")
        .unwrap()
        .session_id
        .clone();

    // Two seconds later, refreshed Windows Event Log delivers ApplicationCrash for VALORANT!
    events_tx
        .send(vec![WindowsSystemEvent {
            record_id: 9001,
            timestamp_unix_ms: crash_ts,
            provider_name: "Application Error".to_owned(),
            event_id: 1000,
            level: 2,
            channel: "Application".to_owned(),
            summary: "Faulting application name: VALORANT-Win64-Shipping.exe, version: 1.0, Exception code: 0xc0000005".to_owned(),
            provider_guid: None,
            kind: EventKind::ApplicationCrash,
            event_data: BTreeMap::new(),
        }])
        .unwrap();
    // Plus post-crash telemetry
    frame_tx
        .send(make_frame(crash_ts + 3_000, 4, 6.0, desktop_procs))
        .unwrap();
    let _ = step_ui(&mut app);

    let sums_after_crash = app.session_store_for_test().list_summaries().to_vec();
    assert_eq!(
        sums_after_crash.len(),
        3,
        "Delayed crash event must upgrade same session without creating duplicate"
    );
    let upgraded = sums_after_crash
        .iter()
        .find(|s| s.session_id == val_id_before_wer)
        .expect("exact same Valorant session ID preserved");
    assert_eq!(
        upgraded.detail_level,
        SavedSessionDetailLevel::FullDiagnostic
    );
    assert_eq!(
        upgraded.trigger_kind,
        SessionTriggerKind::SmartAutoCrashOrHang
    );
    assert!(upgraded.has_confirmed_crash_or_hang);
}

#[test]
fn v611_duplicate_prevention_manual_stop_suppression_recovery_and_retention() {
    let dir = TempTestDir::new("dedupe_recovery");
    let now_ms: i64 = 1_760_200_000_000;
    let settings = AppSettings {
        smart_auto_capture_enabled: true,
        smart_auto_save_lightweight_normal: true,
        presentmon_exe_path: r"Z:\__nonexistent__\PresentMon_test.exe".to_owned(),
        ..Default::default()
    };
    let (cmd_tx, _cmd_rx) = crossbeam_channel::bounded(16);

    // 1) Simulate interrupted cs2.exe session saved before unexpected shutdown
    let cs2_identity = TrackedGameIdentity {
        pid: 7700,
        start_time_secs: 4444,
        name: "cs2.exe".to_owned(),
        exe_path: r"D:\SteamLibrary\steamapps\common\Counter-Strike Global Offensive\game\bin\win64\cs2.exe".to_owned(),
    };
    let mut store =
        GameSessionStore::open(dir.path(), RetentionPolicy::default(), now_ms).expect("open store");

    // Seed one existing V6.10 pinned archive to confirm Smart Auto never overwrites/deletes it
    let old_pinned_sum = build_summary_for_record(
        "v610_pinned_cod_100".to_owned(),
        &pc_detective_x::diagnostics::game_perf::GameSession::start(
            TrackedGameIdentity {
                pid: 100,
                start_time_secs: 50,
                name: "cod.exe".to_owned(),
                exe_path: r"C:\Games\cod.exe".to_owned(),
            },
            now_ms - 10 * 3_600_000,
        ),
        SavedSessionStatus::Completed,
        true,
        Some(now_ms - 10 * 3_600_000),
        now_ms - 10 * 3_600_000,
        "Live PresentMon".to_owned(),
        SavedDataOrigin::LivePresentMon,
        None,
        None,
        None,
        false,
        &[],
        &pc_detective_x::diagnostics::game_perf::diagnose_game_session(
            &pc_detective_x::diagnostics::game_perf::GameSession::start(
                TrackedGameIdentity {
                    pid: 100,
                    start_time_secs: 50,
                    name: "cod.exe".to_owned(),
                    exe_path: r"C:\Games\cod.exe".to_owned(),
                },
                now_ms - 10 * 3_600_000,
            ),
            &[],
            &[],
        ),
        Vec::new(),
    );
    let old_pinned_rec = SavedGameSessionRecord {
        schema_version: GAME_SESSION_SCHEMA_VERSION,
        summary: old_pinned_sum,
        session: pc_detective_x::diagnostics::game_perf::GameSession::start(
            TrackedGameIdentity {
                pid: 100,
                start_time_secs: 50,
                name: "cod.exe".to_owned(),
                exe_path: r"C:\Games\cod.exe".to_owned(),
            },
            now_ms - 10 * 3_600_000,
        ),
        focus_timeline: Default::default(),
        gameplay_segment: None,
        capture_anchor_unix_ms: None,
        full_summary: None,
        focused_summary: None,
        gameplay_summary: None,
        plot_samples: Vec::new(),
        correlated_episodes: Vec::new(),
        correlated_spikes: Vec::new(),
        telemetry_frames: Vec::new(),
        diagnosis: pc_detective_x::diagnostics::game_perf::diagnose_game_session(
            &pc_detective_x::diagnostics::game_perf::GameSession::start(
                TrackedGameIdentity {
                    pid: 100,
                    start_time_secs: 50,
                    name: "cod.exe".to_owned(),
                    exe_path: r"C:\Games\cod.exe".to_owned(),
                },
                now_ms - 10 * 3_600_000,
            ),
            &[],
            &[],
        ),
        provider_info: None,
        methodology_notes: Vec::new(),
        preserved_event_windows: Vec::new(),
    };
    assert!(
        store
            .upsert_session(old_pinned_rec, RetentionPolicy::default(), now_ms, None)
            .persisted
    );

    // Save Recording session then reopen store -> marks Interrupted
    let cs2_sess = pc_detective_x::diagnostics::game_perf::GameSession::start(
        cs2_identity.clone(),
        now_ms - 60_000,
    );
    let cs2_id = "smart_cs2_7700_4444".to_owned();
    let cs2_rec = SavedGameSessionRecord {
        schema_version: GAME_SESSION_SCHEMA_VERSION,
        summary: build_summary_for_record(
            cs2_id.clone(),
            &cs2_sess,
            SavedSessionStatus::Recording,
            false,
            None,
            now_ms - 30_000,
            "Live PresentMon".to_owned(),
            SavedDataOrigin::LivePresentMon,
            None,
            None,
            None,
            false,
            &[],
            &pc_detective_x::diagnostics::game_perf::diagnose_game_session(&cs2_sess, &[], &[]),
            Vec::new(),
        ),
        session: cs2_sess,
        focus_timeline: Default::default(),
        gameplay_segment: None,
        capture_anchor_unix_ms: None,
        full_summary: None,
        focused_summary: None,
        gameplay_summary: None,
        plot_samples: Vec::new(),
        correlated_episodes: Vec::new(),
        correlated_spikes: Vec::new(),
        telemetry_frames: Vec::new(),
        diagnosis: pc_detective_x::diagnostics::game_perf::diagnose_game_session(
            &pc_detective_x::diagnostics::game_perf::GameSession::start(
                cs2_identity.clone(),
                now_ms - 60_000,
            ),
            &[],
            &[],
        ),
        provider_info: None,
        methodology_notes: Vec::new(),
        preserved_event_windows: Vec::new(),
    };
    assert!(
        store
            .upsert_session(
                cs2_rec,
                RetentionPolicy::default(),
                now_ms - 30_000,
                Some(&cs2_id)
            )
            .persisted
    );
    drop(store);

    let reopened = GameSessionStore::open(dir.path(), RetentionPolicy::default(), now_ms)
        .expect("reopen after crash");
    let rec_entry = reopened
        .list_summaries()
        .iter()
        .find(|s| s.session_id == cs2_id)
        .expect("recovered interrupted cs2 session");
    assert_eq!(rec_entry.status, SavedSessionStatus::Interrupted);

    // 2) Same cs2.exe process still running after reopen -> Smart Auto resumes SAME session_id (zero duplicate)
    let mut gd = pc_detective_x::ui::screens_game::GameDetectiveState::default();
    let cs2_proc = make_proc(7700, "cs2.exe", &cs2_identity.exe_path, 4444, 48.0, 5200);
    gd.tick_smart_auto_monitor(
        &settings,
        std::slice::from_ref(&cs2_proc),
        &cmd_tx,
        Some(&reopened),
        now_ms,
    );
    assert_eq!(
        gd.active_persist_session_id.as_deref(),
        Some(cs2_id.as_str()),
        "Recovered interrupted session must resume exact session_id without creating a duplicate"
    );
    assert_eq!(
        gd.active_session.as_ref().map(|s| s.session_start_unix_ms),
        Some(now_ms - 60_000)
    );

    // 3) Manual Stop Capture suppresses auto re-attach while same run continues
    gd.stop_live_capture_manual();
    assert!(!gd.smart_auto.can_auto_attach_run(&cs2_identity));
    gd.tick_smart_auto_monitor(
        &settings,
        &[cs2_proc],
        &cmd_tx,
        Some(&reopened),
        now_ms + 4_000,
    );
    assert!(
        gd.live_capture_handle.is_none(),
        "Smart Auto must respect manual Stop Capture for the current process run"
    );

    // 4) New process launch (different pid + start_time) attaches cleanly
    gd.active_session = None;
    let cs2_relaunch = make_proc(7899, "cs2.exe", &cs2_identity.exe_path, 5555, 50.0, 5300);
    gd.tick_smart_auto_monitor(
        &settings,
        &[cs2_relaunch],
        &cmd_tx,
        Some(&reopened),
        now_ms + 10_000,
    );
    assert_ne!(
        gd.active_persist_session_id.as_deref(),
        Some(cs2_id.as_str()),
        "New launch must receive a fresh session ID"
    );

    // 5) Existing V6.10 pinned archive remains completely untouched
    assert!(reopened
        .list_summaries()
        .iter()
        .any(|s| s.session_id == "v610_pinned_cod_100"));
}

#[test]
fn v611_headless_ui_renders_indicators_settings_and_lightweight_history_en_and_ar_rtl() {
    let _iso = IsolatedDataDirGuard::new("v611_headless_ui");
    for lang in [Language::English, Language::Arabic] {
        let db_dir = TempTestDir::new("ui_indicators");
        let store = Arc::new(TelemetryStore::open(&db_dir.path().join("t.db")).unwrap());
        let base_ms: i64 = 1_760_300_000_000;
        let cp_proc = make_proc(
            4100,
            "Cyberpunk2077.exe",
            r"D:\Games\Cyberpunk2077.exe",
            1001,
            45.0,
            6400,
        );
        let settings = AppSettings {
            language: lang,
            view_mode: UiViewMode::Advanced,
            smart_auto_capture_enabled: true,
            smart_auto_save_lightweight_normal: true,
            presentmon_exe_path: r"Z:\__nonexistent__\PresentMon_test.exe".to_owned(),
            ..Default::default()
        };
        let mut app = PcDetectiveApp::new_headless_for_test(
            store,
            settings,
            vec![make_frame(base_ms, 70, 35.0, vec![cp_proc.clone()])],
            Vec::new(),
            None,
            ScreenTab::SettingsAndPerformance,
        );

        let ctx = egui::Context::default();
        configure_workstation_theme_and_fonts(&ctx);
        let render = |a: &mut PcDetectiveApp| -> String {
            let raw = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1400.0, 950.0),
                )),
                ..Default::default()
            };
            let out = ctx.run(raw, |c| a.render_ui_frame_for_test(c));
            let text = strip_isolates(
                &out.shapes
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
                "Unshaped Arabic detected in lang={lang:?}, tab={:?}",
                a.active_tab_for_test()
            );
            text
        };

        // 1) Render Settings in EN / AR RTL
        {
            let gd = app.game_detective_mut_for_test();
            gd.smart_auto.detected_game = detect_supported_game_candidate(&[cp_proc], 9999, None);
            gd.smart_auto.anomaly_detected_current = true;
            gd.smart_auto.mark_run_finalized(
                &TrackedGameIdentity {
                    pid: 4100,
                    start_time_secs: 1001,
                    name: "Cyberpunk2077.exe".to_owned(),
                    exe_path: r"D:\Games\Cyberpunk2077.exe".to_owned(),
                },
                "smart_demo_1",
                base_ms,
                false,
                false,
            );
        }
        let settings_text = render(&mut app);
        if lang == Language::English {
            assert!(settings_text.contains("Smart Auto Capture"));
            assert!(settings_text.contains("AUTO MONITORING"));
            assert!(settings_text.contains("GAME DETECTED"));
            assert!(settings_text.contains("ANOMALY DETECTED"));
            assert!(settings_text.contains("SESSION SAVED"));
        } else {
            let ar_auto = strip_isolates(&shape_arabic_for_egui(
                SmartAutoPhase::AutoMonitoring.label_logical(Language::Arabic),
            ));
            let ar_saved = strip_isolates(&shape_arabic_for_egui(
                SmartAutoPhase::SessionSaved.label_logical(Language::Arabic),
            ));
            assert!(settings_text.contains(&ar_auto));
            assert!(settings_text.contains(&ar_saved));
        }

        // 2) Render Tab 15 Status Strip + Subpage 7 Lightweight Summary Card + Open Lightweight Archive
        let lw_identity = TrackedGameIdentity {
            pid: 4100,
            start_time_secs: 1001,
            name: "Cyberpunk2077.exe".to_owned(),
            exe_path: r"D:\Games\Cyberpunk2077.exe".to_owned(),
        };
        let lw_sess = pc_detective_x::diagnostics::game_perf::GameSession::start(
            lw_identity.clone(),
            base_ms - 10_000,
        );
        let clean_samples = make_frame_samples(
            0.0,
            120,
            11.1,
            None,
            GameFocusState::Foreground,
            "Cyberpunk2077.exe",
        );
        let clean_sum =
            summarize_frames_with_thresholds(&clean_samples, true, FrameSpikeThresholds::default());
        let mut lw_sum = build_summary_for_record(
            "smart_lw_demo".to_owned(),
            &lw_sess,
            SavedSessionStatus::Completed,
            false,
            None,
            base_ms,
            "Live PresentMon".to_owned(),
            SavedDataOrigin::LivePresentMon,
            Some(&clean_sum),
            Some(&clean_sum),
            None,
            true,
            &[],
            &pc_detective_x::diagnostics::game_perf::diagnose_game_session(&lw_sess, &[], &[]),
            Vec::new(),
        );
        lw_sum.detail_level = SavedSessionDetailLevel::LightweightSummary;
        lw_sum.trigger_kind = SessionTriggerKind::SmartAutoNormal;
        let lw_rec = SavedGameSessionRecord {
            schema_version: GAME_SESSION_SCHEMA_VERSION,
            summary: lw_sum,
            session: lw_sess.clone(),
            focus_timeline: Default::default(),
            gameplay_segment: None,
            capture_anchor_unix_ms: Some(base_ms - 10_000),
            full_summary: Some(clean_sum.clone()),
            focused_summary: Some(clean_sum),
            gameplay_summary: None,
            plot_samples: Vec::new(),
            correlated_episodes: Vec::new(),
            correlated_spikes: Vec::new(),
            telemetry_frames: Vec::new(),
            diagnosis: pc_detective_x::diagnostics::game_perf::diagnose_game_session(
                &lw_sess,
                &[],
                &[],
            ),
            provider_info: None,
            methodology_notes: Vec::new(),
            preserved_event_windows: Vec::new(),
        };
        assert!(
            app.session_store_mut_for_test()
                .upsert_session(lw_rec.clone(), RetentionPolicy::default(), base_ms, None)
                .persisted
        );

        app.set_active_tab_for_test(ScreenTab::GamePerformanceDetective);
        app.game_detective_mut_for_test().active_subpage = GameSubPage::SessionHistory;
        let hist_text = render(&mut app);
        if lang == Language::English {
            assert!(hist_text.contains("Lightweight Summary"));
            assert!(hist_text.contains("Smart Auto (Clean)"));
        } else {
            let ar_lw = strip_isolates(&shape_arabic_for_egui("ملخص خفيف"));
            assert!(hist_text.contains(&ar_lw));
        }

        // Open Lightweight Summary archive in LiveFpsMonitor subpage -> informative card renders cleanly
        app.game_detective_mut_for_test()
            .open_saved_session_record(lw_rec);
        let viewer_text = render(&mut app);
        if lang == Language::English {
            assert!(viewer_text.contains("Lightweight Smart Auto Summary"));
        } else {
            let ar_note =
                strip_isolates(&shape_arabic_for_egui("ملخص تلقائي ذكي خفيف (تشغيل سليم)"));
            assert!(viewer_text.contains(&ar_note));
        }
    }
}
