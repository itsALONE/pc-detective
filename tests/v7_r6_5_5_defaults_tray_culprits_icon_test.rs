//! PC Detective V7 (R6.5.5) Regression Tests:
//! 1. Smart out-of-the-box fresh-install defaults, existing settings preservation, and Safe Mode lockdown
//! 2. Silent tray auto-start (`--minimized` / `--tray`), HKCU Run formatting, and Inno Setup task gates
//! 3. Read-only Background Culprit & Download Detector (Steam/downloaders, high CPU, OBS/recorder, EN & AR, `.pcdxs` compatibility)
//! 4. Custom multi-resolution application icon (`16..256` ICO, window RGBA, tray RGBA, byte parity with installer)

use pc_detective_x::{
    app::should_intercept_close_to_tray,
    collectors::{
        GpuTelemetry, ProcessLeakAssessment, ProcessTelemetry, SelfResourceMetrics, TelemetryFrame,
        TrackedGameIdentity,
    },
    diagnostics::{
        game_perf::{
            aggregate_session_background_culprits, detect_background_culprits_for_slice,
            is_known_downloader_or_updater_process, is_known_gpu_or_recorder_process,
            summarize_telemetry_slice, BackgroundCulpritKind, CorrelatedStutterEpisode,
            FrameStatsSummary, GameFocusState, GameTelemetryAggregates, SpikeCorrelationStatus,
            StutterCauseCandidate, StutterClassification, StutterEpisode, StutterEpisodeKind,
            StutterSeverity, TelemetrySliceMetrics, TelemetryWindowStatus,
        },
        stutter_evidence::{
            build_session_stutter_diagnosis_summary, evaluate_episode_evidence,
            DiagnosticCandidateCategory,
        },
        update_checker::{
            format_app_display_version, is_newer_release, APP_RELEASE_VERSION,
            DEFAULT_GITHUB_UPDATES_REPO,
        },
    },
    settings::{parse_start_minimized_from_args, AppSettings, Language},
    storage::{game_sessions::SavedSessionSummary, TelemetryStore},
    ui::{screens_game::compact_session_telemetry_frame, ScreenTab},
    windows::{
        startup_tray::{
            create_tray, decode_embedded_app_icon_rgba, format_autostart_command,
            load_egui_window_icon, parse_ico_entry_sizes, TrayAction, EMBEDDED_APP_ICON_ICO,
            TRAY_MENU_ID_EXIT, TRAY_MENU_ID_SHOW, TRAY_WINDOW_CLASS,
        },
        EtwMonitoringPermissionState, SensorAvailability, SourcedMetric, SystemMemoryDetails,
    },
};
use std::path::Path;
use std::sync::Arc;

fn make_proc(
    pid: u32,
    name: &str,
    cpu_pct: f32,
    ws_mb: u64,
    disk_r_kbps: u64,
    disk_w_kbps: u64,
) -> ProcessTelemetry {
    ProcessTelemetry {
        pid,
        name: name.to_owned(),
        start_time_secs: 1000 + pid as u64,
        exe_path: format!(r"C:\Apps\{name}"),
        cpu_pct,
        working_set_mb: ws_mb,
        private_bytes_mb: SourcedMetric::available(ws_mb, "Win32"),
        disk_read_kbps: disk_r_kbps,
        disk_write_kbps: disk_w_kbps,
        growth_rate_mb_per_min: 0.0,
        r_squared: 0.0,
        sample_count: 5,
        observation_duration_mins: 0.5,
        leak_assessment: ProcessLeakAssessment::Stable,
    }
}

fn make_frame(ts_ms: i64, procs: Vec<ProcessTelemetry>) -> TelemetryFrame {
    let total_r_mbps: f64 = procs.iter().map(|p| p.disk_read_kbps as f64 / 1024.0).sum();
    let total_w_mbps: f64 = procs
        .iter()
        .map(|p| p.disk_write_kbps as f64 / 1024.0)
        .sum();
    TelemetryFrame {
        timestamp_unix_ms: ts_ms,
        uptime_secs: (ts_ms / 1000).max(1) as u64,
        cpu_total_pct: 68.0,
        cpu_per_core_pct: vec![70.0, 66.0, 64.0, 72.0],
        cpu_frequency_mhz: 4600,
        cpu_temp_c: SourcedMetric::unavailable(
            SensorAvailability::KernelDriverRequired,
            "Unavailable without kernel driver",
        ),
        memory: SystemMemoryDetails {
            total_physical_mb: 16_384,
            in_use_physical_mb: 13_400, // ~81.8% RAM usage
            available_physical_mb: 2_984,
            standby_cached_mb: SourcedMetric::available(1_800, "Win32"),
            commit_total_mb: SourcedMetric::available(14_000, "Win32"),
            commit_limit_mb: SourcedMetric::available(24_000, "Win32"),
            page_faults_per_sec: SourcedMetric::available(12.0, "Win32"),
        },
        gpu: GpuTelemetry {
            model_name: "Test GPU".to_owned(),
            utilization_pct: SourcedMetric::available(62, "NVML"),
            temperature_c: SourcedMetric::available(65, "NVML"),
            vram_used_mb: SourcedMetric::available(4_200, "DXGI"),
            dxgi_process_vram_mb: SourcedMetric::available(3_900, "DXGI"),
            vram_total_mb: SourcedMetric::available(16_384, "DXGI"),
            power_draw_w: SourcedMetric::available(145.0, "NVML"),
            core_clock_mhz: SourcedMetric::available(2400, "NVML"),
        },
        disk_total_read_mbps: total_r_mbps,
        disk_total_write_mbps: total_w_mbps,
        storage_health: Vec::new(),
        top_processes: procs,
        self_overhead: SelfResourceMetrics {
            app_cpu_pct: 0.4,
            app_working_set_mb: 42.0,
            app_private_mb: 38.0,
            db_size_kb: 128,
            db_writes_total: 10,
            collection_duration_us: 250,
            blackbox_records_total: 5,
            blackbox_session_records: 5,
            blackbox_session_start_ms: ts_ms - 10_000,
            blackbox_last_sample_ms: ts_ms,
        },
    }
}

#[test]
fn r655_fresh_defaults_existing_config_preservation_and_safe_mode_lockdown() {
    assert_eq!(APP_RELEASE_VERSION, "1.0.5");
    assert_eq!(format_app_display_version(), "1.0.5");
    assert_eq!(DEFAULT_GITHUB_UPDATES_REPO, "itsALONE/pc-detective");
    assert!(is_newer_release("1.0.0", "v1.0.1"));
    assert!(is_newer_release("1.0.1", "v1.0.2"));
    assert!(is_newer_release("1.0.2", "v1.0.3"));
    assert!(is_newer_release("1.0.3", "v1.0.4"));
    assert!(is_newer_release("1.0.4", "v1.0.5"));
    assert!(is_newer_release("1.0.5", "v1.0.6"));
    assert!(is_newer_release("1.0.5", "v1.1.0"));
    assert!(!is_newer_release("1.0.5", "v1.0.5"));
    assert!(!is_newer_release("1.0.5", "v1.0.4"));

    // 1. Fresh-install out-of-the-box smart defaults
    let fresh = AppSettings::default();
    assert!(fresh.auto_best_idle_enabled);
    assert!(fresh.allows_auto_best_idle());
    assert!(fresh.smart_auto_capture_enabled);
    assert!(fresh.allows_smart_auto_capture());
    assert!(fresh.presentmon_live_capture_enabled);
    assert!(fresh.allows_presentmon_live_capture());
    assert!(fresh.minimize_to_tray_on_close);
    assert!(fresh.allows_background_tray());
    assert!(fresh.suspend_ui_when_minimized);
    assert!(fresh.auto_check_updates);
    assert_eq!(fresh.github_updates_repo, "itsALONE/pc-detective");

    // 2. Kernel drivers / privileged opt-ins / AI / Ping MUST stay strictly opt-in (false)
    assert!(!fresh.native_thermal_broker_enabled);
    assert!(!fresh.start_with_windows);
    assert!(!fresh.ai_assistant_enabled);
    assert!(!fresh.allow_remote_ai);
    assert!(!fresh.network_ping_test_enabled);
    assert!(!fresh.emi_cpu_power_enabled);
    assert!(!fresh.presentmon_import_enabled);

    // 3. Existing user settings.json with explicit `false` values MUST be preserved untouched
    let existing_json = r#"{
        "auto_best_idle_enabled": false,
        "smart_auto_capture_enabled": false,
        "presentmon_live_capture_enabled": false,
        "minimize_to_tray_on_close": false,
        "suspend_ui_when_minimized": false,
        "auto_check_updates": false
    }"#;
    let report = AppSettings::from_json_str_with_report(existing_json);
    assert!(!report.recovered_partially);
    assert!(!report.settings.auto_best_idle_enabled);
    assert!(!report.settings.smart_auto_capture_enabled);
    assert!(!report.settings.presentmon_live_capture_enabled);
    assert!(!report.settings.minimize_to_tray_on_close);
    assert!(!report.settings.suspend_ui_when_minimized);
    assert!(!report.settings.auto_check_updates);

    // 4. Older settings.json missing new R6.5.5 field receives safe default `true`
    let older_json = r#"{"language": "Arabic", "minimize_to_tray_on_close": false}"#;
    let older = AppSettings::from_json_str_with_report(older_json).settings;
    assert_eq!(older.language, Language::Arabic);
    assert!(!older.minimize_to_tray_on_close);
    assert!(older.auto_best_idle_enabled);

    // 5. Safe Mode (both persisted and CLI override) strictly blocks all active/background automation
    let safe_persisted = AppSettings {
        safe_mode: true,
        ..AppSettings::default()
    };
    assert!(!safe_persisted.allows_auto_best_idle());
    assert!(!safe_persisted.allows_smart_auto_capture());
    assert!(!safe_persisted.allows_presentmon_live_capture());
    assert!(!safe_persisted.allows_background_tray());
    assert!(!safe_persisted.allows_registry_autostart());

    let safe_cli = AppSettings {
        runtime_safe_mode_override: true,
        ..AppSettings::default()
    };
    assert!(!safe_cli.allows_auto_best_idle());
    assert!(!safe_cli.allows_smart_auto_capture());
    assert!(!safe_cli.allows_presentmon_live_capture());
    assert!(!safe_cli.allows_background_tray());
}

#[test]
fn r655_minimized_tray_cli_parsing_autostart_command_and_installer_tasks() {
    assert!(!parse_start_minimized_from_args(["pc-detective-x.exe"]));
    assert!(!parse_start_minimized_from_args([
        "pc-detective-x.exe",
        "--safe-mode",
        "--lang",
        "ar"
    ]));
    assert!(parse_start_minimized_from_args([
        "pc-detective-x.exe",
        "--minimized"
    ]));
    assert!(parse_start_minimized_from_args([
        "pc-detective-x.exe",
        "--TRAY"
    ]));
    assert!(parse_start_minimized_from_args([
        "pc-detective-x.exe",
        "--start-minimized"
    ]));

    let cmd = format_autostart_command(Path::new(
        r"C:\Program Files\PC Detective X\pc-detective-x.exe",
    ));
    assert_eq!(
        cmd,
        r#""C:\Program Files\PC Detective X\pc-detective-x.exe" --minimized"#
    );

    // Verify Inno Setup script defines clean 1.0.5 version, purple shield wizard art,
    // HKCU Run --minimized, and ordered tasks (4 recommended checked first, optional Recovery last).
    let iss_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(r"installer\PCDetectiveX_V7.iss");
    let iss = std::fs::read_to_string(&iss_path).expect("read PCDetectiveX_V7.iss");
    assert!(iss.contains(r#"#define MyAppVersion "1.0.5""#));
    assert!(iss.contains("SetupIconFile=pcdx.ico"));
    assert!(iss.contains("WizardImageFile=pcdx-wizard.bmp"));
    assert!(iss.contains("WizardSmallImageFile=pcdx-wizard-small.bmp"));
    assert!(iss.contains(r"UninstallDisplayIcon={app}\{#MyAppExeName}"));

    let task_lines: Vec<&str> = iss
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("Name: \""))
        .filter(|l| l.contains("Description: \"{cm:"))
        .collect();
    let ordered_names: Vec<&str> = task_lines
        .iter()
        .filter_map(|l| l.strip_prefix("Name: \"")?.split('"').next())
        .collect();
    assert_eq!(
        ordered_names,
        vec![
            "desktopicon",
            "autostart",
            "perflogusers",
            "initrecovery",
            "recoveryshortcut"
        ],
        "Installer tasks must list the 4 recommended defaults first and optional Recovery shortcut last"
    );
    for (idx, line) in task_lines.iter().enumerate() {
        let is_optional_recovery = idx == 4;
        if is_optional_recovery {
            assert!(
                line.to_ascii_lowercase().contains("unchecked"),
                "Optional recovery shortcut must be unchecked by default: {line}"
            );
        } else {
            assert!(
                !line.to_ascii_lowercase().contains("unchecked"),
                "Recommended task must be checked by default: {line}"
            );
            assert!(
                !line.to_ascii_lowercase().contains("fixed"),
                "Recommended task must remain user-uncheckable: {line}"
            );
        }
    }
    assert!(
        iss.contains(r#"ValueName: "PCDetectiveX"; ValueData: """{app}\{#MyAppExeName}"" --minimized"; Flags: uninsdeletevalue; Tasks: autostart"#),
        "HKCU Run entry must launch minimized with uninsdeletevalue and Tasks: autostart"
    );
}

#[test]
fn r655_smart_auto_capture_syncs_live_capture_from_legacy_settings_json_and_ui() {
    // Legacy settings.json had Smart Auto ON while presentmon_live_capture_enabled remained false.
    let legacy_json = r#"{
        "smart_auto_capture_enabled": true,
        "presentmon_live_capture_enabled": false,
        "safe_mode": false
    }"#;
    let loaded = AppSettings::from_json_str_with_report(legacy_json);
    assert!(!loaded.recovered_partially);
    assert!(loaded.settings.smart_auto_capture_enabled);
    assert!(
        loaded.settings.presentmon_live_capture_enabled,
        "Loading settings.json with smart_auto_capture_enabled=true must automatically sync presentmon_live_capture_enabled=true"
    );
    assert!(loaded.settings.allows_presentmon_live_capture());
    assert!(loaded.settings.allows_smart_auto_capture());

    // Safe Mode still strictly blocks live capture and refuses to auto-enable on load.
    let legacy_safe = AppSettings::from_json_str_with_report(
        r#"{"smart_auto_capture_enabled": true, "presentmon_live_capture_enabled": false, "safe_mode": true}"#,
    )
    .settings;
    assert!(!legacy_safe.presentmon_live_capture_enabled);
    assert!(!legacy_safe.allows_presentmon_live_capture());
    assert!(!legacy_safe.allows_smart_auto_capture());

    // Runtime toggle sync: turning Smart Auto ON immediately enables live capture.
    let mut toggled = AppSettings {
        smart_auto_capture_enabled: false,
        presentmon_live_capture_enabled: false,
        ..AppSettings::default()
    };
    assert!(!toggled.allows_presentmon_live_capture());
    toggled.smart_auto_capture_enabled = true;
    toggled.sync_smart_auto_live_capture();
    assert!(toggled.presentmon_live_capture_enabled);
    assert!(toggled.allows_presentmon_live_capture());

    // Headless Games & FPS UI with synced settings must NEVER show "capture not enabled".
    let work_dir =
        std::env::temp_dir().join(format!("pcdx_v100_fps_sync_ui_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work_dir);
    std::fs::create_dir_all(&work_dir).expect("create isolated test dir");
    let store = Arc::new(TelemetryStore::open(&work_dir.join("telemetry.redb")).expect("open db"));
    let ctx = egui::Context::default();
    pc_detective_x::ui::configure_workstation_theme_and_fonts(&ctx);
    let mut settings = loaded.settings;
    settings.language = Language::English;
    settings.welcome_guide_completed = true;
    let mut app = pc_detective_x::app::PcDetectiveApp::new_headless_for_test(
        store,
        settings,
        Vec::new(),
        Vec::new(),
        None,
        ScreenTab::GamePerformanceDetective,
    );
    app.set_etw_permission_state_for_test(EtwMonitoringPermissionState::Ready);
    let out = ctx.run(
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1440.0, 900.0),
            )),
            ..Default::default()
        },
        |c| app.render_ui_frame_for_test(c),
    );
    let mut rendered = String::new();
    for shape in &out.shapes {
        collect_text_recursive(&shape.shape, &mut rendered);
    }
    assert!(
        !rendered.contains("capture not enabled"),
        "Games & FPS must never show 'capture not enabled' when Smart Auto Capture is ON: {rendered}"
    );
    assert!(
        rendered.contains("Ready — Waiting for a Game to Launch"),
        "Games & FPS should show Ready waiting state when Smart Auto Capture is ON: {rendered}"
    );
    let _ = std::fs::remove_dir_all(&work_dir);
}

fn collect_text_recursive(shape: &egui::Shape, out: &mut String) {
    match shape {
        egui::Shape::Text(t) => {
            out.push_str(t.galley.text());
            out.push('\n');
        }
        egui::Shape::Vec(v) => {
            for s in v {
                collect_text_recursive(s, out);
            }
        }
        _ => {}
    }
}

#[test]
fn r655_background_culprit_detector_disk_download_cpu_recorder_and_bilingual_output() {
    assert!(is_known_downloader_or_updater_process("steam.exe"));
    assert!(is_known_downloader_or_updater_process(
        "EpicGamesLauncher.exe"
    ));
    assert!(is_known_downloader_or_updater_process("TiWorker.exe"));
    assert!(!is_known_downloader_or_updater_process("Cyberpunk2077.exe"));

    assert!(is_known_gpu_or_recorder_process("obs64.exe"));
    assert!(is_known_gpu_or_recorder_process("NVIDIA Share.exe"));
    assert!(!is_known_gpu_or_recorder_process("chrome.exe"));

    let game_id = TrackedGameIdentity {
        pid: 4242,
        name: "Cyberpunk2077.exe".to_owned(),
        start_time_secs: 5242,
        exe_path: r"C:\Games\Cyberpunk2077.exe".to_owned(),
    };

    // Build a frame with tracked game, Steam downloading at 48.5 MB/s (49664 KB/s),
    // Chrome using 21.5% CPU, OBS recording at 11.2% CPU, and self process (must be excluded!).
    let self_pid = std::process::id();
    let frame = make_frame(
        1_765_000_010_000,
        vec![
            make_proc(4242, "Cyberpunk2077.exe", 54.0, 6200, 2000, 100),
            make_proc(self_pid, "pc-detective-x.exe", 99.0, 9000, 100_000, 100_000),
            make_proc(7101, "steam.exe", 6.5, 420, 1024, 48_640), // 49_664 KB/s = 48.5 MB/s
            make_proc(7102, "chrome.exe", 21.5, 2400, 64, 32),
            make_proc(7103, "obs64.exe", 11.2, 680, 128, 256),
        ],
    );

    // 1. Frame compaction must retain the heavy disk downloader (steam.exe) & CPU leader (chrome.exe)
    let compacted = compact_session_telemetry_frame(&frame, Some(&game_id));
    assert!(
        compacted
            .top_processes
            .iter()
            .any(|p| p.name == "steam.exe"),
        "compact_session_telemetry_frame must retain high-disk-I/O background downloaders"
    );
    assert!(
        compacted
            .top_processes
            .iter()
            .any(|p| p.name == "chrome.exe"),
        "compact_session_telemetry_frame must retain high-CPU background apps"
    );

    // 2. Telemetry slice summarization must identify steam.exe (disk) & chrome.exe (CPU) while excluding game & self_pid
    let slice = summarize_telemetry_slice(&[&compacted], &game_id).expect("slice metrics");
    assert_eq!(
        slice.external_disk_leader_name.as_deref(),
        Some("steam.exe")
    );
    assert_eq!(
        slice.external_cpu_leader_name.as_deref(),
        Some("chrome.exe")
    );
    assert_ne!(slice.external_cpu_leader_pid, Some(self_pid));
    assert_ne!(slice.external_disk_leader_pid, Some(self_pid));

    // 3. Slice culprit attribution emits crisp EN + AR explanations
    let slice_culprits = detect_background_culprits_for_slice(&slice);
    let steam = slice_culprits
        .iter()
        .find(|c| c.process_name == "steam.exe")
        .expect("steam.exe downloader finding");
    assert_eq!(steam.kind, BackgroundCulpritKind::BackgroundDownloadOrPatch);
    assert!((steam.peak_metric_value - 48.5).abs() < 0.05);
    assert_eq!(
        steam.summary(Language::English),
        "High background download/disk activity: steam.exe (48.5 MB/s)"
    );
    assert!(steam
        .summary(Language::Arabic)
        .contains("نشاط تحميل/قرص مرتفع في الخلفية"));
    assert!(steam.summary(Language::Arabic).contains("steam.exe"));
    assert!(steam.summary(Language::Arabic).contains("48.5 MB/s"));

    let chrome = slice_culprits
        .iter()
        .find(|c| c.process_name == "chrome.exe")
        .expect("chrome.exe high CPU finding");
    assert_eq!(chrome.kind, BackgroundCulpritKind::HighCpuUsage);
    assert_eq!(
        chrome.summary(Language::English),
        "High background CPU usage: chrome.exe (21.5% CPU)"
    );
    assert!(chrome
        .summary(Language::Arabic)
        .contains("استهلاك معالج مرتفع في الخلفية"));
    assert!(chrome.summary(Language::Arabic).contains("chrome.exe"));
    assert!(chrome.summary(Language::Arabic).contains("21.5% CPU"));

    // 4. Stutter evidence & session-level aggregation propagate culprits (including OBS from session frames)
    let ep = StutterEpisode {
        episode_id: 1,
        start_time_s: 10.0,
        end_time_s: 10.4,
        duration_ms: 400.0,
        local_baseline_ms: 11.1,
        local_baseline_fps: 90.0,
        peak_frame_time_ms: 72.5,
        min_fps_during_episode: 13.8,
        slow_frame_count: 3,
        verified_dropped_frames: 1,
        kind: StutterEpisodeKind::FrameTimeCluster,
        severity: StutterSeverity::Severe,
        drop_ratio_pct: 84.7,
        focus_state: GameFocusState::Foreground,
        classification: StutterClassification::ConfirmedFocusedGameplayStutter,
    };
    let ev = evaluate_episode_evidence(
        &ep,
        SpikeCorrelationStatus::MatchedTelemetry,
        TelemetryWindowStatus::SamplesAvailable,
        TelemetryWindowStatus::SamplesAvailable,
        TelemetryWindowStatus::SamplesAvailable,
        None,
        Some(&slice),
        None,
        Some(1_765_000_010_000),
        &[],
        false,
    );
    assert!(
        ev.ranked_candidates.iter().any(|c| {
            matches!(
                c.category,
                DiagnosticCandidateCategory::BackgroundWorkloadInterference
                    | DiagnosticCandidateCategory::StorageIoCorrelation
            )
        }),
        "Episode evidence must include BackgroundWorkloadInterference or StorageIoCorrelation for Steam download"
    );

    let corr = CorrelatedStutterEpisode {
        episode: ep,
        estimated_unix_ms: Some(1_765_000_010_000),
        status: SpikeCorrelationStatus::MatchedTelemetry,
        before_status: TelemetryWindowStatus::NoSamplesYet,
        during_status: TelemetryWindowStatus::SamplesAvailable,
        after_status: TelemetryWindowStatus::NoSamplesYet,
        before: None,
        during: Some(slice),
        after: None,
        cause_candidate: StutterCauseCandidate::StorageIoActivity,
        evidence: Some(ev),
    };
    let aggregated = aggregate_session_background_culprits(
        std::slice::from_ref(&corr),
        std::slice::from_ref(&frame),
        Some(&game_id),
    );
    assert!(aggregated
        .iter()
        .any(|c| c.process_name == "steam.exe" && c.correlated_episode_count == 1));
    assert!(aggregated
        .iter()
        .any(|c| c.process_name == "chrome.exe" && c.correlated_episode_count == 1));
    assert!(aggregated.iter().any(|c| {
        c.process_name == "obs64.exe" && c.kind == BackgroundCulpritKind::ConcurrentGpuOrRecorder
    }));

    let frame_sum = FrameStatsSummary {
        frame_count: 120,
        duration_s: 2.0,
        avg_fps: 85.0,
        confirmed_focused_stutter_count: 1,
        stutter_episode_count: 1,
        worst_frame_time_ms: 72.5,
        ..Default::default()
    };
    let hw = GameTelemetryAggregates::from_telemetry_frames(std::slice::from_ref(&frame));
    let diag = build_session_stutter_diagnosis_summary(&frame_sum, &[corr], &hw, false)
        .with_session_frames_culprits(&[], &[frame], &game_id);
    assert!(!diag.background_culprits.is_empty());

    // 5. Backward compatibility: legacy JSON missing R6.5.5 fields still deserializes cleanly
    let legacy_slice_json = r#"{
        "sample_count": 3, "cpu_avg_pct": 40.0, "cpu_max_pct": 50.0,
        "cpu_temp_c": null, "gpu_util_pct": null, "gpu_temp_c": null, "gpu_power_w": null,
        "vram_used_mb": null, "vram_total_mb": null, "ram_pct": 55.0, "commit_pct": null,
        "disk_read_mbps": 1.0, "disk_write_mbps": 0.5,
        "game_cpu_pct": null, "game_ws_mb": null, "game_private_mb": null
    }"#;
    let parsed_slice: TelemetrySliceMetrics =
        serde_json::from_str(legacy_slice_json).expect("legacy TelemetrySliceMetrics");
    assert!(parsed_slice.external_disk_leader_name.is_none());

    // Verify SavedSessionSummary type exposes serde-defaulted top_background_culprits
    let _check_field: fn(&SavedSessionSummary) -> usize = |s| s.top_background_culprits.len();
}

#[test]
fn r655_custom_app_icon_multi_resolution_and_window_tray_decoding() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let asset_ico = std::fs::read(root.join(r"assets\pc_detective.ico"))
        .expect("assets/pc_detective.ico must exist");
    let installer_ico =
        std::fs::read(root.join(r"installer\pcdx.ico")).expect("installer/pcdx.ico must exist");
    assert_eq!(
        asset_ico, installer_ico,
        "assets/pc_detective.ico and installer/pcdx.ico must stay byte-identical"
    );
    assert_eq!(asset_ico.as_slice(), EMBEDDED_APP_ICON_ICO);

    let sizes = parse_ico_entry_sizes(&asset_ico).expect("valid ico header");
    assert_eq!(
        sizes,
        vec![
            (16, 16),
            (32, 32),
            (48, 48),
            (64, 64),
            (128, 128),
            (256, 256)
        ],
        "Custom .ico must pack all 6 crisp Windows icon resolutions (16..256)"
    );

    assert!(
        root.join(r"installer\pcdx-wizard.bmp").is_file(),
        "installer/pcdx-wizard.bmp must exist"
    );
    assert!(
        root.join(r"installer\pcdx-wizard-small.bmp").is_file(),
        "installer/pcdx-wizard-small.bmp must exist"
    );

    // Verify 32x32 (tray) and 64x64 (window) RGBA decoding yields the crisp dark rounded-square
    // purple-neon shield + white lightning-pulse icon with transparent corners and zero white halo.
    for target in [32u32, 64u32] {
        let (rgba, w, h) = decode_embedded_app_icon_rgba(target).expect("decode embedded icon");
        assert_eq!((w, h), (target, target));
        assert_eq!(rgba.len(), (target * target * 4) as usize);
        assert_eq!(
            rgba[3], 0,
            "Top-left rounded corner of {target}x{target} icon must be transparent"
        );
        let opaque_pixels = rgba.chunks_exact(4).filter(|px| px[3] > 200).count();
        let dark_obsidian_pixels = rgba
            .chunks_exact(4)
            .filter(|px| px[3] > 200 && px[0] < 60 && px[1] < 55 && px[2] < 85)
            .count();
        let neon_purple_pixels = rgba
            .chunks_exact(4)
            .filter(|px| px[3] > 200 && px[0] >= 100 && px[2] >= 145 && px[2] > px[1])
            .count();
        let white_bolt_pixels = rgba
            .chunks_exact(4)
            .filter(|px| px[3] > 200 && px[0] >= 200 && px[1] >= 200 && px[2] >= 200)
            .count();
        let total = (target * target) as usize;
        assert!(
            opaque_pixels >= (total * 7) / 10,
            "Decoded {target}x{target} icon must have a solid opaque rounded-square body (got {opaque_pixels}/{total})"
        );
        assert!(
            dark_obsidian_pixels >= total / 3,
            "Decoded {target}x{target} icon must preserve the dark obsidian shield background (got {dark_obsidian_pixels})"
        );
        assert!(
            neon_purple_pixels >= total / 20,
            "Decoded {target}x{target} icon must contain neon purple/violet shield glow pixels (got {neon_purple_pixels})"
        );
        assert!(
            white_bolt_pixels >= total / 64,
            "Decoded {target}x{target} icon must contain crisp white lightning-pulse pixels (got {white_bolt_pixels})"
        );
    }

    let egui_icon = load_egui_window_icon().expect("load egui window IconData");
    assert_eq!((egui_icon.width, egui_icon.height), (64, 64));
    assert_eq!(egui_icon.rgba.len(), 64 * 64 * 4);
}

#[test]
fn v100_tray_close_interception_policy_and_native_win32_tray_actions() {
    // Policy matrix: minimize-to-tray cancels close ONLY when close_requested &&
    // allows_background_tray && has_tray && !force_exit.
    assert!(should_intercept_close_to_tray(true, true, true, false));
    assert!(!should_intercept_close_to_tray(false, true, true, false));
    assert!(!should_intercept_close_to_tray(true, false, true, false));
    assert!(!should_intercept_close_to_tray(true, true, false, false));
    assert!(!should_intercept_close_to_tray(true, true, true, true));

    assert_eq!(TRAY_WINDOW_CLASS, "PcdxTrayWindowClass");
    assert_ne!(TRAY_MENU_ID_SHOW, TRAY_MENU_ID_EXIT);

    #[cfg(windows)]
    {
        use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
        use windows::Win32::UI::WindowsAndMessaging::{
            GetWindowTextLengthW, SendMessageW, WM_COMMAND,
        };

        let tray = create_tray().expect("native Win32 Shell_NotifyIconW tray must initialize");
        let hwnd_raw = tray.tray_window_hwnd();
        assert_ne!(hwnd_raw, 0, "native tray must own a valid hidden HWND");
        let hwnd = HWND(hwnd_raw as *mut _);
        unsafe {
            // Tray window must remain untitled so single-instance "PC Detective" lookup
            // never targets the tray message window instead of the main GUI window.
            assert_eq!(GetWindowTextLengthW(hwnd), 0);

            let _ = SendMessageW(hwnd, WM_COMMAND, WPARAM(TRAY_MENU_ID_SHOW), LPARAM(0));
            let _ = SendMessageW(hwnd, WM_COMMAND, WPARAM(TRAY_MENU_ID_EXIT), LPARAM(0));
        }
        let actions = tray.poll_actions();
        assert_eq!(actions, vec![TrayAction::Show, TrayAction::Quit]);
        drop(tray);
    }
}
