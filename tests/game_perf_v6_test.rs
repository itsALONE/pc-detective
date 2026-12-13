mod common;

use common::IsolatedDataDirGuard;
use pc_detective_x::app::PcDetectiveApp;
use pc_detective_x::collectors::{
    GpuTelemetry, ProcessLeakAssessment, ProcessTelemetry, SelfResourceMetrics, TelemetryFrame,
    TrackedGameIdentity,
};
use pc_detective_x::diagnostics::game_perf::StutterEpisode;
use pc_detective_x::diagnostics::game_perf::{
    analyze_adaptive_stutter_episodes, build_game_session_summary, build_incident_inspector,
    build_incident_inspector_with_mode, build_presentmon_command_args,
    classify_frame_pacing_regime, classify_spike_cause_candidate,
    correlate_episodes_with_telemetry, correlate_spikes_with_telemetry, diagnose_game_session,
    diagnose_game_session_with_meta, discover_presentmon_candidates, extract_pe_file_version,
    filter_focused_gameplay_samples, filter_gameplay_segment_samples, filter_session_frames,
    push_bounded_live_frame, rank_game_process_candidates, reclassify_exit_with_code,
    select_best_presentmon_provider_from, session_cpu_temp_availability, summarize_frames,
    validate_presentmon_provider, AnalysisScope, CorrelatedStutterEpisode, FocusTimeline,
    FrameCaptureProvider, FrameCaptureStatus, FrameCaptureUnavailableReason, FramePacingRegime,
    FrameSample, FrameSpikeThresholds, GameCrashCategory, GameFocusState, GameSession,
    GameTimeWindow, GameplaySegmentWindow, LiveCaptureState, LivePresentMonStreamParser,
    PresentMonFrameCapture, PresentMonProviderInfo, SpikeCorrelationStatus,
    StreamingFrameAggregator, StutterCauseCandidate, StutterClassification, StutterEpisodeKind,
    TelemetrySliceMetrics, TelemetryWindowStatus, DEFAULT_GAMEPLAY_TRANSITION_COOLDOWN_S,
    MAX_LIVE_FRAME_SAMPLES,
};
use pc_detective_x::diagnostics::EvidenceStatus;
use pc_detective_x::reports::{
    export_game_performance_report, export_game_performance_report_scoped,
    export_game_performance_report_with_segments,
};
use pc_detective_x::settings::{AppSettings, Language, UiViewMode};
use pc_detective_x::storage::TelemetryStore;
use pc_detective_x::ui::charts::{
    compute_non_negative_y_upper, compute_synchronized_game_x_bounds,
};
use pc_detective_x::ui::screens_game::{
    compact_cause_label, compact_classification_label, compute_episode_table_height,
    filter_and_sort_episode_indices, render_game_detective_screen_full,
    resolve_selected_episode_index, telemetry_window_status_label, EpisodeFilterMode,
    EpisodeSortField, GameDetectiveState, GameSubPage, DEFAULT_VISIBLE_EPISODE_CAP,
};
use pc_detective_x::ui::{configure_workstation_theme_and_fonts, ScreenTab, SidebarGroup};
use pc_detective_x::windows::{
    parse_event_xml_in_channel, SensorAvailability, SourcedMetric, SystemMemoryDetails,
    WindowsEventQueryMetadata, WindowsSystemEvent,
};

fn missing<T>() -> SourcedMetric<T> {
    SourcedMetric::unavailable(
        SensorAvailability::UnsupportedByHardware,
        "test unavailable",
    )
}

fn game_proc(pid: u32, name: &str, start_time_secs: u64, cpu_pct: f32) -> ProcessTelemetry {
    ProcessTelemetry {
        pid,
        name: name.into(),
        start_time_secs,
        exe_path: format!(r"C:\Games\{name}"),
        cpu_pct,
        working_set_mb: 4200,
        private_bytes_mb: SourcedMetric::available(5600, "test"),
        disk_read_kbps: 250,
        disk_write_kbps: 40,
        growth_rate_mb_per_min: 0.1,
        r_squared: 0.05,
        sample_count: 15,
        observation_duration_mins: 5.0,
        leak_assessment: ProcessLeakAssessment::Stable,
    }
}

fn make_frame(ts_ms: i64, cpu: f32, gpu: Option<u32>, proc_cpu: f32) -> TelemetryFrame {
    TelemetryFrame {
        timestamp_unix_ms: ts_ms,
        uptime_secs: 2000,
        cpu_total_pct: cpu,
        cpu_per_core_pct: vec![cpu; 8],
        cpu_frequency_mhz: 4500,
        cpu_temp_c: missing(),
        gpu: GpuTelemetry {
            model_name: "Test RTX 4080".into(),
            utilization_pct: gpu
                .map(|v| SourcedMetric::available(v, "NVML"))
                .unwrap_or_else(missing),
            temperature_c: SourcedMetric::available(72, "NVML"),
            vram_used_mb: SourcedMetric::available(8200, "DXGI"),
            dxgi_process_vram_mb: SourcedMetric::available(4100, "DXGI"),
            vram_total_mb: SourcedMetric::available(16384, "DXGI"),
            power_draw_w: SourcedMetric::available(240.0, "NVML"),
            core_clock_mhz: SourcedMetric::available(2610, "NVML"),
        },
        memory: SystemMemoryDetails {
            total_physical_mb: 32768,
            available_physical_mb: 14000,
            in_use_physical_mb: 18768,
            commit_total_mb: SourcedMetric::available(22000, "GlobalMemoryStatusEx"),
            commit_limit_mb: SourcedMetric::available(40960, "GlobalMemoryStatusEx"),
            standby_cached_mb: SourcedMetric::available(4000, "test"),
            page_faults_per_sec: missing(),
        },
        disk_total_read_mbps: 12.0,
        disk_total_write_mbps: 2.0,
        top_processes: vec![game_proc(9001, "CyberGame.exe", 1_700_000_000, proc_cpu)],
        storage_health: Vec::new(),
        self_overhead: SelfResourceMetrics {
            app_cpu_pct: 0.3,
            app_working_set_mb: 85.0,
            app_private_mb: 65.0,
            db_size_kb: 128,
            db_writes_total: 10,
            collection_duration_us: 800,
            blackbox_records_total: 10,
            blackbox_session_records: 10,
            blackbox_session_start_ms: ts_ms,
            blackbox_last_sample_ms: ts_ms,
        },
    }
}

fn make_event(
    provider: &str,
    id: u32,
    level: u8,
    time_iso: &str,
    rec: u64,
    data: &str,
    channel: &str,
) -> WindowsSystemEvent {
    let xml = format!(
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>\
         <Provider Name='{provider}'/><EventID>{id}</EventID><Level>{level}</Level>\
         <EventRecordID>{rec}</EventRecordID><TimeCreated SystemTime='{time_iso}'/></System>\
         <EventData>{data}</EventData></Event>"
    );
    parse_event_xml_in_channel(&xml, channel).expect("event XML must parse")
}

#[test]
fn game_session_tracks_identity_and_guards_pid_reuse() {
    let id = TrackedGameIdentity {
        pid: 9001,
        name: "CyberGame.exe".into(),
        start_time_secs: 1_700_000_000,
        exe_path: String::new(),
    };
    let mut session = GameSession::start(id, 10_000);
    assert!(session.is_active);

    // Matching PID + start_time_secs keeps session alive and fills exe_path.
    session.observe_processes(
        &[game_proc(9001, "CyberGame.exe", 1_700_000_000, 40.0)],
        12_000,
    );
    assert!(session.is_active);
    assert_eq!(session.identity.exe_path, r"C:\Games\CyberGame.exe");

    // PID reused by a different process instance (different start_time_secs): 1st miss leaves active, 2nd ends it cleanly.
    let reused = game_proc(9001, "CyberGame.exe", 1_700_000_500, 20.0);
    session.observe_processes(std::slice::from_ref(&reused), 14_000);
    assert!(session.is_active);
    assert_eq!(session.missing_poll_streak, 1);

    session.observe_processes(&[reused], 16_000);
    assert!(!session.is_active);
    assert_eq!(session.ended_at_unix_ms, Some(16_000));
}

#[test]
fn rank_candidates_excludes_system_and_self() {
    let list = vec![
        game_proc(4, "System", 1, 80.0),
        game_proc(1234, "pc-detective-x.exe", 10, 50.0),
        game_proc(5678, "svchost.exe", 20, 40.0),
        game_proc(9001, "CyberGame.exe", 30, 35.0),
    ];
    let ranked = rank_game_process_candidates(&list, 1234);
    assert_eq!(ranked.len(), 1);
    assert_eq!(ranked[0].name, "CyberGame.exe");
}

#[test]
fn presentmon_provider_honors_opt_in_and_safe_mode() {
    let provider = PresentMonFrameCapture::from_path(r"C:\nonexistent\presentmon.csv");
    match provider.acquire_frames(false, false, None) {
        FrameCaptureStatus::Unavailable(FrameCaptureUnavailableReason::CaptureNotEnabled) => {}
        other => panic!("expected CaptureNotEnabled, got {:?}", other),
    }

    match provider.acquire_frames(true, true, None) {
        FrameCaptureStatus::Unavailable(FrameCaptureUnavailableReason::BlockedBySafeMode) => {}
        other => panic!("expected BlockedBySafeMode, got {:?}", other),
    }

    let disabled_msg =
        FrameCaptureUnavailableReason::CaptureNotEnabled.localized_message(Language::English);
    assert!(disabled_msg.contains("FPS data unavailable"));
    let disabled_ar =
        FrameCaptureUnavailableReason::CaptureNotEnabled.localized_message(Language::Arabic);
    assert!(disabled_ar.contains("FPS"));
}

#[test]
fn presentmon_v1_and_v2_csv_math_and_honest_columns() {
    let target = TrackedGameIdentity {
        pid: 9001,
        name: "CyberGame.exe".into(),
        start_time_secs: 100,
        exe_path: String::new(),
    };

    // PresentMon 1.x WITHOUT Dropped column, with alternating 10ms and 30ms frames + other app rows.
    // True time-weighted avg FPS over (10+30ms) = 2 / 0.040s = 50.0 FPS (NOT arithmetic mean (100+33.33)/2 = 66.67).
    let mut csv_v1 = String::from("Application,ProcessID,TimeInSeconds,MsBetweenPresents\n");
    csv_v1.push_str("OtherApp.exe,111,0.000,100.0\n");
    for i in 0..40 {
        let t = i as f64 * 0.020;
        let ms = if i % 2 == 0 { 10.0 } else { 30.0 };
        csv_v1.push_str(&format!("CyberGame.exe,9001,{t:.3},{ms:.3}\n"));
    }

    match PresentMonFrameCapture::parse_csv_str(&csv_v1, "test_v1.csv", Some(&target)) {
        FrameCaptureStatus::Available {
            summary,
            has_dropped_column,
            samples,
            ..
        } => {
            assert_eq!(samples.len(), 40);
            assert!(!has_dropped_column);
            assert_eq!(summary.verified_display_drop_count, None);
            assert!(
                (summary.avg_fps - 50.0).abs() < 0.2,
                "got avg_fps {}",
                summary.avg_fps
            );
            // 40 frames >= 30 so 1% low is computed, < 200 so 0.1% low stays None.
            assert!(summary.low_1_pct_fps.is_some());
            assert!(summary.low_0_1_pct_fps.is_none());
            assert_eq!(summary.slow_frames_over_16_7ms, 20);
        }
        other => panic!("expected Available, got {:?}", other),
    }

    // PresentMon 2.x WITH CPUStartTime, FrameTime, Dropped, and 220 frames (>= 200 -> 0.1% low computed).
    let mut csv_v2 = String::from("Application,ProcessID,CPUStartTime,FrameTime,Dropped\n");
    for i in 0..220 {
        let t = i as f64 * 0.010;
        let ms = if i == 50 || i == 150 { 42.0 } else { 10.0 };
        let dropped = if i == 50 { 1 } else { 0 };
        csv_v2.push_str(&format!("CyberGame.exe,9001,{t:.3},{ms:.3},{dropped}\n"));
    }

    match PresentMonFrameCapture::parse_csv_str(&csv_v2, "test_v2.csv", Some(&target)) {
        FrameCaptureStatus::Available {
            summary,
            has_dropped_column,
            ..
        } => {
            assert!(has_dropped_column);
            assert_eq!(summary.verified_display_drop_count, Some(1));
            assert!(summary.low_1_pct_fps.is_some());
            assert!(summary.low_0_1_pct_fps.is_some());
            assert_eq!(summary.stutter_spike_count, 2);
        }
        other => panic!("expected Available for v2, got {:?}", other),
    }
}

#[test]
fn crash_classifier_covers_all_five_categories_strictly() {
    let base_ev = make_event("Test", 1, 4, "2026-11-11T18:35:00.000Z", 1, "", "System");
    let t0 = base_ev.timestamp_unix_ms;

    let session_id = TrackedGameIdentity {
        pid: 9001,
        name: "CyberGame.exe".into(),
        start_time_secs: 1_700_000_000,
        exe_path: r"C:\Games\CyberGame.exe".into(),
    };
    let mut session = GameSession::start(session_id.clone(), t0);
    session.last_seen_unix_ms = t0 + 120_000;
    session.ended_at_unix_ms = Some(t0 + 120_000);
    session.is_active = false;

    let frames = vec![
        make_frame(t0 + 100_000, 45.0, Some(95), 32.0),
        make_frame(t0 + 115_000, 52.0, Some(98), 35.0),
        make_frame(t0 + 120_000, 18.0, Some(10), 2.0),
    ];

    // 1. GameApplicationCrash (Event 1000 for CyberGame.exe)
    let ev_crash = make_event(
        "Application Error",
        1000,
        2,
        "2026-11-11T18:36:58.000Z",
        10,
        "<Data Name='AppName'>CyberGame.exe</Data><Data Name='ExceptionCode'>0xc0000005</Data>",
        "Application",
    );
    let diag1 = diagnose_game_session(&session, &frames, &[ev_crash]);
    assert_eq!(diag1.category, GameCrashCategory::GameApplicationCrash);
    assert_eq!(diag1.evidence_status, EvidenceStatus::VerifiedObservation);

    // 2. GameApplicationHang (Event 1002 for CyberGame.exe)
    let ev_hang = make_event(
        "Application Hang",
        1002,
        2,
        "2026-11-11T18:36:55.000Z",
        11,
        "<Data Name='AppName'>CyberGame.exe</Data>",
        "Application",
    );
    let diag2 = diagnose_game_session(&session, &frames, &[ev_hang]);
    assert_eq!(diag2.category, GameCrashCategory::GameApplicationHang);
    assert_eq!(diag2.evidence_status, EvidenceStatus::VerifiedObservation);

    // 3. GpuDriverResetTdr via WER 1001 LiveKernelEvent 141
    let ev_tdr = make_event(
        "Windows Error Reporting",
        1001,
        4,
        "2026-11-11T18:36:57.000Z",
        12,
        "<Data>Fault bucket , type 0</Data><Data>0</Data><Data>LiveKernelEvent</Data><Data>Not available</Data><Data>0</Data><Data>141</Data>",
        "Application",
    );
    let diag3 = diagnose_game_session(&session, &frames, &[ev_tdr]);
    assert_eq!(diag3.category, GameCrashCategory::GpuDriverResetTdr);

    // 4. FullOsFreezeOrUnexpectedReboot (Kernel-Power 41) MUST disclaim PSU/root-cause without proof
    let ev_kp41 = make_event(
        "Microsoft-Windows-Kernel-Power",
        41,
        1,
        "2026-11-11T18:37:00.000Z",
        13,
        "<Data Name='BugcheckCode'>0</Data>",
        "System",
    );
    let diag4 = diagnose_game_session(&session, &frames, &[ev_kp41]);
    assert_eq!(
        diag4.category,
        GameCrashCategory::FullOsFreezeOrUnexpectedReboot
    );
    let missing_joined = diag4.missing_evidence_en.join(" ").to_lowercase();
    assert!(
        missing_joined.contains("psu")
            || missing_joined.contains("power")
            || missing_joined.contains("41"),
        "expected PSU/KP41 evidence gap note, got {:?}",
        diag4.missing_evidence_en
    );

    // 5. InsufficientEvidence when only unrelated app crash occurred
    let ev_unrelated = make_event(
        "Application Error",
        1000,
        2,
        "2026-11-11T18:36:50.000Z",
        14,
        "<Data Name='AppName'>notepad.exe</Data>",
        "Application",
    );
    let diag5 = diagnose_game_session(&session, &frames, &[ev_unrelated]);
    assert_eq!(diag5.category, GameCrashCategory::InsufficientEvidence);
    assert_eq!(diag5.evidence_status, EvidenceStatus::InsufficientEvidence);

    // Window & inspector checks
    let filtered_1m = filter_session_frames(&frames, &session, GameTimeWindow::OneMin);
    assert_eq!(filtered_1m.len(), 3);
    assert_eq!(
        session_cpu_temp_availability(&filtered_1m),
        SensorAvailability::UnsupportedByHardware
    );
    let inspector = build_incident_inspector(&frames, &session_id, t0 + 115_000);
    assert!(inspector.before.is_some());
    assert!(inspector.during.is_some());
    assert!(inspector.after.is_some());
}

#[test]
fn non_game_utilities_excluded_from_auto_select_and_game_rankings() {
    use pc_detective_x::diagnostics::game_perf::{
        classify_process_candidate, rank_all_non_system_candidates, select_auto_game_candidate,
        ProcessCandidateKind,
    };

    let mut utilities = vec![
        game_proc(1010, "wallpaper64.exe", 100, 38.0),
        game_proc(1011, "brave.exe", 101, 22.0),
        game_proc(1012, "chrome.exe", 102, 18.0),
        game_proc(1013, "msedge.exe", 103, 16.0),
        game_proc(1014, "steam.exe", 104, 14.0),
        game_proc(1015, "EpicGamesLauncher.exe", 105, 12.0),
        game_proc(1016, "Discord.exe", 106, 9.0),
        game_proc(1017, "ChatGPT.exe", 107, 11.0),
    ];
    // Give wallpaper64 a Steam path and brave extra RAM to prove path/resource pressure doesn't spoof game classification
    utilities[0].exe_path =
        r"C:\Program Files (x86)\Steam\steamapps\common\wallpaper_engine\wallpaper64.exe".into();
    utilities[0].working_set_mb = 4200;
    utilities[1].exe_path =
        r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe".into();
    utilities[1].working_set_mb = 6400;
    utilities[4].exe_path = r"C:\Program Files (x86)\Steam\steam.exe".into();
    utilities[5].exe_path =
        r"C:\Program Files (x86)\Epic Games\Launcher\Portal\Binaries\Win64\EpicGamesLauncher.exe"
            .into();

    for p in &utilities {
        assert_eq!(
            classify_process_candidate(p, 99999),
            ProcessCandidateKind::ExcludedUtilityOrLauncher,
            "{} ({}) should be excluded from auto-selected games",
            p.name,
            p.exe_path
        );
    }
    assert!(
        select_auto_game_candidate(&utilities, 99999).is_none(),
        "auto-select must never pick wallpaper engines, browsers, launchers, overlays, or AI tools"
    );
    assert!(
        rank_game_process_candidates(&utilities, 99999).is_empty(),
        "strict game candidates must exclude utilities/launchers"
    );

    // Manual override list must still expose non-system candidates with their kind tag
    let manual = rank_all_non_system_candidates(&utilities, 99999);
    assert_eq!(manual.len(), utilities.len());

    // Once a real game is present, auto-select picks the game over heavier utilities
    let mut elden = game_proc(2200, "eldenring.exe", 200, 29.0);
    elden.exe_path = r"D:\SteamLibrary\steamapps\common\ELDEN RING\Game\eldenring.exe".into();
    elden.working_set_mb = 3800;
    let mut mixed = utilities.clone();
    mixed.push(elden);
    let chosen = select_auto_game_candidate(&mixed, 99999).expect("expected real game selection");
    assert_eq!(chosen.name, "eldenring.exe");
    assert_eq!(chosen.pid, 2200);
}

#[test]
fn presentmon_csv_validation_current_fps_p99_and_custom_thresholds() {
    use pc_detective_x::diagnostics::game_perf::{
        FrameSpikeThresholds, MAX_PRESENTMON_CSV_BYTES, MAX_PRESENTMON_CSV_ROWS,
    };

    let target = TrackedGameIdentity {
        pid: 4242,
        name: "CyberGame.exe".into(),
        start_time_secs: 100,
        exe_path: String::new(),
    };

    // Build 100 frames spanning 1.6s:
    // t=0.00..0.80 (~60fps -> ~16.6ms) + two 28ms hitches in t=0.90..1.50 + trailing ~1s frames
    let mut csv = String::from("Application,ProcessID,TimeInSeconds,MsBetweenPresents,Dropped\n");
    let mut t = 0.0_f64;
    for i in 0..80 {
        let dt_ms = if i == 30 || i == 65 {
            42.0
        } else if i == 50 {
            28.0
        } else {
            16.5
        };
        csv.push_str(&format!("CyberGame.exe,4242,{t:.4},{dt_ms:.2},0\n"));
        t += dt_ms / 1000.0;
    }

    let custom = FrameSpikeThresholds {
        min_spike_ms: 25.0,
        baseline_multiplier: 1.5,
        min_delta_ms: 8.0,
    };
    let status = PresentMonFrameCapture::parse_csv_str_with_thresholds(
        &csv,
        "custom.csv",
        Some(&target),
        custom,
    );
    let summary = match status {
        FrameCaptureStatus::Available { summary, .. } => summary,
        other => panic!("expected Available, got {other:?}"),
    };
    assert_eq!(summary.frame_count, 80);
    assert!(summary.current_fps.is_some());
    assert!(summary.p99_frame_time_ms >= summary.p95_frame_time_ms);
    assert!(
        (summary.effective_spike_threshold_ms - 25.0).abs() < 0.01,
        "expected threshold 25.0ms, got {}",
        summary.effective_spike_threshold_ms
    );
    // All 3 spikes (42.0, 28.0, 42.0) exceed custom threshold (25.0ms), while default threshold (33.34ms) flags only 2
    assert_eq!(summary.spikes.len(), 3);
    let default_status = PresentMonFrameCapture::parse_csv_str_with_thresholds(
        &csv,
        "default.csv",
        Some(&target),
        FrameSpikeThresholds::default(),
    );
    match default_status {
        FrameCaptureStatus::Available { summary, .. } => assert_eq!(summary.spikes.len(), 2),
        other => panic!("expected Available, got {other:?}"),
    }

    // Negative timestamp rejection
    let neg_csv =
        "Application,TimeInSeconds,MsBetweenPresents\nCyberGame.exe,-0.5,16.6\nCyberGame.exe,0.1,16.6\n";
    let neg_res = PresentMonFrameCapture::parse_csv_str_with_thresholds(
        neg_csv,
        "neg.csv",
        Some(&target),
        FrameSpikeThresholds::default(),
    );
    assert!(matches!(
        neg_res,
        FrameCaptureStatus::Unavailable(FrameCaptureUnavailableReason::ParseError(_))
    ));

    // Non-monotonic timestamp rejection
    let nonmono_csv =
        "Application,TimeInSeconds,MsBetweenPresents\nCyberGame.exe,1.0,16.6\nCyberGame.exe,0.9,16.6\n";
    let nonmono_res = PresentMonFrameCapture::parse_csv_str_with_thresholds(
        nonmono_csv,
        "nonmono.csv",
        Some(&target),
        FrameSpikeThresholds::default(),
    );
    assert!(matches!(
        nonmono_res,
        FrameCaptureStatus::Unavailable(FrameCaptureUnavailableReason::ParseError(_))
    ));

    // Oversized file guard (sparse write > 32 MiB on NTFS / seeks on temp file)
    let tmp_dir = std::env::temp_dir().join(format!(
        "pcdx_v61_big_csv_{}_{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let big_path = tmp_dir.join("too_big.csv");
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = std::fs::File::create(&big_path).unwrap();
        f.seek(SeekFrom::Start(MAX_PRESENTMON_CSV_BYTES + 1024))
            .unwrap();
        f.write_all(b"\n").unwrap();
    }
    let cap = PresentMonFrameCapture {
        csv_path: big_path.clone(),
    };
    let big_res = cap.acquire_frames_with_thresholds(
        true,
        false,
        Some(&target),
        FrameSpikeThresholds::default(),
    );
    assert!(matches!(
        big_res,
        FrameCaptureStatus::Unavailable(FrameCaptureUnavailableReason::ParseError(_))
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);

    // Row count limit (> MAX_PRESENTMON_CSV_ROWS) rejection
    let mut many_rows = String::from("TimeInSeconds,MsBetweenPresents\n");
    for i in 0..=MAX_PRESENTMON_CSV_ROWS {
        many_rows.push_str(&format!("{:.3},16.6\n", i as f64 * 0.016));
    }
    let row_res = PresentMonFrameCapture::parse_csv_str_with_thresholds(
        &many_rows,
        "many_rows.csv",
        None,
        FrameSpikeThresholds::default(),
    );
    assert!(matches!(
        row_res,
        FrameCaptureStatus::Unavailable(FrameCaptureUnavailableReason::ParseError(_))
    ));
}

#[test]
fn spike_correlation_validates_alignment_and_telemetry_windows() {
    use pc_detective_x::diagnostics::game_perf::{
        correlate_spikes_with_telemetry, FrameSpikeEvent, SpikeCorrelationStatus,
    };

    let t0 = 1_760_000_000_000_i64;
    let id = TrackedGameIdentity {
        pid: 9001,
        name: "CyberGame.exe".into(),
        start_time_secs: 1_700_000_000,
        exe_path: String::new(),
    };
    let frames = vec![
        make_frame(t0 + 10_000, 48.0, Some(82), 34.0),
        make_frame(t0 + 11_000, 62.0, Some(91), 44.0),
    ];
    let spikes = vec![FrameSpikeEvent {
        time_s: 11.0,
        frame_time_ms: 54.0,
        baseline_ms: 16.6,
        verified_dropped: Some(false),
        focus_state: pc_detective_x::diagnostics::game_perf::GameFocusState::Foreground,
    }];

    // 1. Valid anchor aligns inside frames
    let matched = correlate_spikes_with_telemetry(&spikes, &frames, Some(t0), &id);
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].status, SpikeCorrelationStatus::MatchedTelemetry);
    let m = matched[0].metrics.as_ref().expect("metrics expected");
    assert!(m.cpu_avg_pct > 45.0);
    assert!(m.gpu_util_pct.is_some());
    assert_eq!(m.game_ws_mb, Some(4200));

    // 2. Unaligned timestamp explicitly marked TimestampUnaligned, zero invented values
    let unaligned = correlate_spikes_with_telemetry(&spikes, &frames, None, &id);
    assert_eq!(
        unaligned[0].status,
        SpikeCorrelationStatus::TimestampUnaligned
    );
    assert!(unaligned[0].metrics.is_none());

    // 3. Out-of-window timestamp marked NoTelemetryInWindow, zero invented values
    let oow = correlate_spikes_with_telemetry(&spikes, &frames, Some(t0 - 120_000), &id);
    assert_eq!(oow[0].status, SpikeCorrelationStatus::NoTelemetryInWindow);
    assert!(oow[0].metrics.is_none());
}

#[test]
fn process_exit_without_fault_events_never_claims_crash_and_report_exports() {
    use pc_detective_x::reports::{export_html_report_localized, export_json_report_with_game};
    use pc_detective_x::windows::HardwareInventory;

    let t0 = 1_760_000_000_000_i64;
    let id = TrackedGameIdentity {
        pid: 9001,
        name: "CyberGame.exe".into(),
        start_time_secs: 1_700_000_000,
        exe_path: r"C:\Games\CyberGame.exe".into(),
    };
    let mut live_session = GameSession::start(id.clone(), t0);
    let p_live = vec![game_proc(9001, "CyberGame.exe", 1_700_000_000, 42.0)];
    live_session.observe_processes(&p_live, t0 + 10_000);
    // Process vanishes mid-session across > 2 consecutive polls
    for step in 1..=4 {
        live_session.observe_processes(&[], t0 + 10_000 + step * 2_000);
    }
    assert!(!live_session.is_active);
    assert!(live_session.observed_process_exit);
    assert!(!live_session.stopped_by_user);
    assert!(live_session.duration_ms(t0 + 20_000) >= 10_000);

    let frames = vec![
        make_frame(t0, 40.0, Some(78), 32.0),
        make_frame(t0 + 5_000, 50.0, Some(85), 39.0),
        make_frame(t0 + 10_000, 46.0, Some(80), 35.0),
    ];
    let diag = diagnose_game_session(&live_session, &frames, &[]);
    assert_eq!(diag.category, GameCrashCategory::ProcessExitedNoFaultLogged);
    assert_eq!(diag.evidence_status, EvidenceStatus::InsufficientEvidence);
    assert!(!diag.has_confirmed_incident);
    assert!(diag.incident_timestamp_ms.is_none());
    let exited_insp = diag
        .inspector
        .as_ref()
        .expect("manual telemetry snapshot remains inspectable when frames exist");
    assert!(!exited_insp.is_confirmed_incident);
    assert!(exited_insp.is_manual_snapshot);
    assert!(
        diag.timeline.len() >= 2,
        "expected chronological session timeline entries, got {:?}",
        diag.timeline
    );

    // Explicitly user-stopped session does NOT set observed_process_exit and classifies cleanly
    let mut stopped_session = GameSession::start(id, t0);
    stopped_session.mark_stopped_by_user(t0 + 5_000);
    assert!(!stopped_session.is_active);
    assert!(stopped_session.stopped_by_user);
    assert!(!stopped_session.observed_process_exit);
    let diag_stopped = diagnose_game_session(&stopped_session, &frames, &[]);
    assert_eq!(
        diag_stopped.category,
        GameCrashCategory::StoppedByUserNoIncident
    );
    assert!(!diag_stopped.has_confirmed_incident);
    assert!(diag_stopped.incident_timestamp_ms.is_none());

    // Export JSON & HTML with game diagnosis attached
    let tmp_dir = std::env::temp_dir().join(format!(
        "pcdx_v61_export_{}_{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let json_path = tmp_dir.join("report.json");
    let html_path = tmp_dir.join("report_ar.html");
    let inv = HardwareInventory {
        hostname: "SECRET-PC".into(),
        os_version: "Windows 11 Pro".into(),
        cpu_brand: "Test CPU".into(),
        physical_cores: 8,
        logical_cores: 16,
        motherboard_vendor: "Test".into(),
        motherboard_product: "Board".into(),
        bios_version: "1.0".into(),
        bios_release_date: "2025-01-01".into(),
        is_elevated_admin: false,
    };
    let mut diag_with_ev = diag.clone();
    diag_with_ev.evidence_events = vec![make_event(
        "Application Error",
        1000,
        2,
        "2026-11-11T18:36:50.000Z",
        77,
        "<Data>C:\\Users\\Alice\\Game.exe</Data>",
        "Application",
    )];

    export_json_report_with_game(
        &json_path,
        &inv,
        &[],
        &diag_with_ev.evidence_events,
        frames.last(),
        Some(&diag_with_ev),
        true,
    )
    .expect("json export");
    let json_text = std::fs::read_to_string(&json_path).unwrap();
    assert!(json_text.contains("\"game_diagnosis\""));
    assert!(json_text.contains("ProcessExitedNoFaultLogged"));
    assert!(!json_text.contains("SECRET-PC"));
    assert!(!json_text.contains("Alice"));

    export_html_report_localized(
        &html_path,
        &inv,
        &[],
        &diag_with_ev.evidence_events,
        true,
        Language::Arabic,
        Some(&diag_with_ev),
    )
    .expect("html export");
    let html_text = std::fs::read_to_string(&html_path).unwrap();
    assert!(html_text.contains("dir='rtl'"));
    assert!(html_text.contains("الخط الزمني"));
    assert!(!html_text.contains("SECRET-PC"));
    assert!(!html_text.contains("Alice"));
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn forensic_live_telemetry_session_never_claims_incident_or_crash_timestamp() {
    let t0 = 1_760_000_000_000_i64;
    let id = TrackedGameIdentity {
        pid: 4444,
        name: "LiveGame.exe".into(),
        start_time_secs: 1_700_000_123,
        exe_path: r"C:\Games\LiveGame.exe".into(),
    };
    let mut active_session = GameSession::start(id.clone(), t0);
    active_session.observe_processes(
        &[game_proc(4444, "LiveGame.exe", 1_700_000_123, 38.0)],
        t0 + 20_000,
    );
    assert!(active_session.is_active);

    let frames = vec![
        make_frame(t0, 30.0, Some(60), 22.0),
        make_frame(t0 + 10_000, 35.0, Some(70), 25.0),
        make_frame(t0 + 20_000, 36.0, Some(72), 26.0),
    ];
    let diag = diagnose_game_session(&active_session, &frames, &[]);
    assert_eq!(diag.category, GameCrashCategory::LiveMonitoringNoIncident);
    assert!(!diag.has_confirmed_incident);
    assert!(diag.incident_timestamp_ms.is_none());
    let exited_insp = diag
        .inspector
        .as_ref()
        .expect("manual telemetry snapshot remains inspectable when frames exist");
    assert!(!exited_insp.is_confirmed_incident);
    assert!(exited_insp.is_manual_snapshot);
    assert!(!diag.category.is_confirmed_or_supported_fault());

    // Manual telemetry snapshot explicitly marks itself as manual and NOT a confirmed incident.
    let snap = build_incident_inspector_with_mode(&frames, &id, t0 + 20_000, false, true);
    assert!(!snap.is_confirmed_incident);
    assert!(snap.is_manual_snapshot);
    assert_eq!(snap.during_status, TelemetryWindowStatus::SamplesAvailable);
    assert_eq!(snap.before_status, TelemetryWindowStatus::SamplesAvailable);
    assert_eq!(snap.after_status, TelemetryWindowStatus::NoSamplesYet);
}

#[test]
fn forensic_wer_crash_pid_corroboration_hang_and_gpu_tdr() {
    let t0 = chrono::DateTime::parse_from_rfc3339("2026-11-11T18:35:00Z")
        .unwrap()
        .timestamp_millis();
    let id = TrackedGameIdentity {
        pid: 9001,
        name: "CyberGame.exe".into(),
        start_time_secs: 1_700_000_000,
        exe_path: r"C:\Games\CyberGame.exe".into(),
    };
    let mut session = GameSession::start(id.clone(), t0);
    session.observe_processes(
        &[game_proc(9001, "CyberGame.exe", 1_700_000_000, 40.0)],
        t0 + 115_000,
    );
    session.observe_processes(&[], t0 + 118_000);
    session.observe_processes(&[], t0 + 120_000);
    assert!(session.observed_process_exit);

    let frames = vec![
        make_frame(t0 + 100_000, 45.0, Some(95), 32.0),
        make_frame(t0 + 115_000, 52.0, Some(98), 35.0),
        make_frame(t0 + 130_000, 14.0, Some(8), 0.0),
    ];

    // WER 1001 AppCrash + Application Error 1000 WITH matching PID confirms incident
    let ev_wer_crash = make_event(
        "Windows Error Reporting",
        1001,
        4,
        "2026-11-11T18:36:59.000Z",
        20,
        "<Data>Fault bucket 123, type 0</Data><Data>APPCRASH</Data><Data>Not available</Data><Data>0</Data><Data>CyberGame.exe</Data><Data Name='ProcessId'>9001</Data>",
        "Application",
    );
    let diag_wer = diagnose_game_session(&session, &frames, &[ev_wer_crash]);
    assert_eq!(diag_wer.category, GameCrashCategory::GameApplicationCrash);
    assert!(diag_wer.has_confirmed_incident);
    assert!(diag_wer.incident_timestamp_ms.is_some());
    assert!(diag_wer
        .inspector
        .as_ref()
        .is_some_and(|i| i.is_confirmed_incident));

    // Same exe name but MISMATCHED PID in event -> NOT counted as confirmed crash for PID 9001
    let ev_other_pid = make_event(
        "Application Error",
        1000,
        2,
        "2026-11-11T18:36:58.000Z",
        21,
        "<Data Name='AppName'>CyberGame.exe</Data><Data Name='ProcessId'>0x7777</Data>",
        "Application",
    );
    let diag_wrong_pid = diagnose_game_session(&session, &frames, &[ev_other_pid]);
    assert_eq!(
        diag_wrong_pid.category,
        GameCrashCategory::ProcessExitedNoFaultLogged
    );
    assert!(!diag_wrong_pid.has_confirmed_incident);
    assert!(diag_wrong_pid.incident_timestamp_ms.is_none());

    // Application Hang (Event 1002 + matching PID)
    let ev_hang = make_event(
        "Application Hang",
        1002,
        2,
        "2026-11-11T18:36:58.000Z",
        22,
        "<Data Name='AppName'>CyberGame.exe</Data><Data Name='ProcessId'>9001</Data>",
        "Application",
    );
    let diag_hang = diagnose_game_session(&session, &frames, &[ev_hang]);
    assert_eq!(diag_hang.category, GameCrashCategory::GameApplicationHang);
    assert!(diag_hang.has_confirmed_incident);

    // GPU TDR (Display 4101)
    let ev_tdr = make_event(
        "Display",
        4101,
        3,
        "2026-11-11T18:36:57.000Z",
        23,
        "<Data>Display driver nvlddmkm stopped responding and has successfully recovered.</Data>",
        "System",
    );
    let diag_tdr = diagnose_game_session(&session, &frames, &[ev_tdr]);
    assert_eq!(diag_tdr.category, GameCrashCategory::GpuDriverResetTdr);
    assert!(diag_tdr.has_confirmed_incident);
}

#[test]
fn forensic_missing_post_event_samples_distinguishes_no_samples_and_recording_gap() {
    let t0 = 1_760_000_000_000_i64;
    let id = TrackedGameIdentity {
        pid: 5511,
        name: "GapGame.exe".into(),
        start_time_secs: 1_700_000_000,
        exe_path: r"C:\Games\GapGame.exe".into(),
    };

    // Case A: Only samples BEFORE target_ms, NO samples after target_ms -> NoSamplesYet
    let frames_only_before = vec![
        make_frame(t0, 40.0, Some(70), 30.0),
        make_frame(t0 + 5_000, 45.0, Some(75), 35.0),
        make_frame(t0 + 10_000, 48.0, Some(78), 36.0),
    ];
    let insp_no_after =
        build_incident_inspector_with_mode(&frames_only_before, &id, t0 + 10_000, false, true);
    assert_eq!(
        insp_no_after.before_status,
        TelemetryWindowStatus::SamplesAvailable
    );
    assert_eq!(
        insp_no_after.during_status,
        TelemetryWindowStatus::SamplesAvailable
    );
    assert_eq!(
        insp_no_after.after_status,
        TelemetryWindowStatus::NoSamplesYet
    );
    assert!(insp_no_after.after.is_none());

    // Even when post-event samples are completely missing and process exited, NEVER fabricate a crash.
    let mut exited = GameSession::start(id.clone(), t0);
    exited.observe_processes(
        &[game_proc(5511, "GapGame.exe", 1_700_000_000, 35.0)],
        t0 + 10_000,
    );
    exited.observe_processes(&[], t0 + 11_000);
    exited.observe_processes(&[], t0 + 12_000);
    let diag_no_after = diagnose_game_session(&exited, &frames_only_before, &[]);
    assert_eq!(
        diag_no_after.category,
        GameCrashCategory::ProcessExitedNoFaultLogged
    );
    assert!(!diag_no_after.has_confirmed_incident);
    assert!(diag_no_after.incident_timestamp_ms.is_none());

    // Case B: Frame exists BEFORE (+10s) and LATER (+40s), skipping +12s..+25s -> RecordingGap
    let frames_with_gap = vec![
        make_frame(t0, 40.0, Some(70), 30.0),
        make_frame(t0 + 10_000, 48.0, Some(78), 36.0),
        make_frame(t0 + 40_000, 20.0, Some(10), 0.0),
    ];
    let insp_gap =
        build_incident_inspector_with_mode(&frames_with_gap, &id, t0 + 10_000, false, true);
    assert_eq!(insp_gap.after_status, TelemetryWindowStatus::RecordingGap);
    assert!(insp_gap.after.is_none());
    let during = insp_gap.during.expect("during metrics present");
    assert_eq!(
        during.sensor_statuses.cpu_temp,
        SensorAvailability::UnsupportedByHardware
    );
    assert!(during.cpu_temp_c.is_none());
}

#[test]
fn forensic_session_summary_and_event_search_scope_metadata() {
    let t0 = chrono::DateTime::parse_from_rfc3339("2026-11-11T18:35:00Z")
        .unwrap()
        .timestamp_millis();
    let id = TrackedGameIdentity {
        pid: 9001,
        name: "CyberGame.exe".into(),
        start_time_secs: 1_700_000_000,
        exe_path: r"C:\Games\CyberGame.exe".into(),
    };
    let mut session = GameSession::start(id, t0);
    session.observe_processes(
        &[game_proc(9001, "CyberGame.exe", 1_700_000_000, 32.0)],
        t0 + 60_000,
    );
    let frames = vec![
        make_frame(t0 + 10_000, 40.0, Some(80), 25.0),
        make_frame(t0 + 60_000, 50.0, Some(90), 35.0),
    ];

    let meta = WindowsEventQueryMetadata {
        channels_queried: vec!["System".into(), "Application".into()],
        max_events_requested: 60,
        per_channel_limit: 30,
        truncated_to_subset: true,
        timed_out: false,
        oldest_returned_ms: Some(t0),
        newest_returned_ms: Some(t0 + 120_000),
        total_scanned_records: 120,
        returned_count: 60,
    };
    let diag = diagnose_game_session_with_meta(&session, &frames, &[], Some(&meta));
    assert!(diag.event_search_scope.subset_limited);
    assert_eq!(diag.event_search_scope.window_start_unix_ms, t0 - 5_000);
    assert!(diag.event_search_scope.window_end_unix_ms >= t0 + 150_000);
    assert!(diag
        .event_search_scope
        .limit_note_en
        .to_ascii_lowercase()
        .contains("subset limited"));

    // Without PresentMon FPS source, frametime spike count MUST remain None (never fabricated).
    let no_fps = FrameCaptureStatus::Unavailable(FrameCaptureUnavailableReason::CaptureNotEnabled);
    let sum_no_fps = build_game_session_summary(&session, &frames, &diag, &no_fps, t0 + 60_000);
    assert_eq!(sum_no_fps.duration_ms, 60_000);
    assert_eq!(sum_no_fps.verified_incidents_count, 0);
    assert_eq!(sum_no_fps.detected_frametime_spikes, None);
    assert_eq!(sum_no_fps.gpu_temp_latest_c, Some(72.0));
    assert_eq!(sum_no_fps.gpu_temp_status, SensorAvailability::Available);
    assert_eq!(sum_no_fps.vram_latest_used_mb, Some(8200));

    // With real PresentMon CSV capture containing 1 clear spike, summary reports real spike count.
    let csv = "\
Application,TimeInSeconds,MsBetweenPresents,Dropped\n\
CyberGame.exe,0.000,10.0,0\n\
CyberGame.exe,0.010,10.2,0\n\
CyberGame.exe,0.020,10.1,0\n\
CyberGame.exe,0.030,10.0,0\n\
CyberGame.exe,0.040,10.3,0\n\
CyberGame.exe,0.050,62.0,0\n";
    let with_fps = PresentMonFrameCapture::parse_csv_str_with_thresholds(
        csv,
        "test_presentmon.csv",
        None,
        FrameSpikeThresholds::default(),
    );
    assert!(matches!(with_fps, FrameCaptureStatus::Available { .. }));
    let sum_with_fps = build_game_session_summary(&session, &frames, &diag, &with_fps, t0 + 60_000);
    assert_eq!(sum_with_fps.detected_frametime_spikes, Some(1));
    assert_eq!(sum_with_fps.max_frametime_spike_ms, Some(62.0));
}

#[test]
fn forensic_cod_manual_close_ignores_historical_watchdog_and_wer_lke_193() {
    use chrono::{Local, TimeZone};
    // Simulate a Nov 14, 2026 Call of Duty session (`cod.exe`) closed manually outside the app
    // while Windows Error Reporting flushes historical LiveKernelEvent 193 & old WATCHDOG dumps.
    let t0 = chrono::DateTime::parse_from_rfc3339("2026-11-14T08:15:00.000Z")
        .unwrap()
        .timestamp_millis();
    let cod_id = TrackedGameIdentity {
        pid: 24800,
        name: "cod.exe".into(),
        start_time_secs: 1_763_108_000,
        exe_path: r"C:\Games\Call of Duty\cod.exe".into(),
    };
    let mut session = GameSession::start(cod_id, t0);
    session.observe_processes(
        &[game_proc(24800, "cod.exe", 1_763_108_000, 62.0)],
        t0 + 60_000,
    );
    session.observe_processes(
        &[game_proc(24800, "cod.exe", 1_763_108_000, 58.0)],
        t0 + 95_000,
    );
    // User closes cod.exe externally outside PC DETECTIVE X.
    for step in 1..=3 {
        session.observe_processes(&[], t0 + 95_000 + step * 2_000);
    }
    assert!(!session.is_active);
    assert!(session.observed_process_exit);
    assert!(!session.stopped_by_user);

    let frames = vec![
        make_frame(t0 + 10_000, 55.0, Some(82), 115.0),
        make_frame(t0 + 60_000, 58.0, Some(80), 118.0),
        make_frame(t0 + 95_000, 54.0, Some(78), 114.0),
    ];

    // Real-world WER Event 1001 batch written on 2026-11-14T08:16:41-42Z referencing older
    // October & earlier-November WATCHDOG dumps (including LKE 193 and even a historical LKE 141),
    // plus a same-session diagnostic LKE 193 with a current local dump timestamp.
    let current_dump_suffix = Local
        .timestamp_millis_opt(t0 + 60_000)
        .single()
        .expect("local ts")
        .format("%Y%m%d-%H%M")
        .to_string();
    let events = vec![
        make_event(
            "Windows Error Reporting",
            1001,
            4,
            "2026-11-14T08:16:41.5000000Z",
            115150,
            "<Data Name='Bucket'></Data><Data Name='EventName'>LiveKernelEvent</Data><Data Name='P1'>193</Data><Data Name='AttachedFiles'>\\\\?\\C:\\WINDOWS\\LiveKernelReports\\WATCHDOG\\WATCHDOG-20261019-1300.dmp</Data><Data Name='StorePath'>\\\\?\\C:\\ProgramData\\Microsoft\\Windows\\WER\\ReportQueue\\Kernel_193_aabb_00141</Data>",
            "Application",
        ),
        make_event(
            "Windows Error Reporting",
            1001,
            4,
            "2026-11-14T08:16:42.8074033Z",
            115198,
            "<Data Name='Bucket'></Data><Data Name='EventName'>LiveKernelEvent</Data><Data Name='P1'>193</Data><Data Name='AttachedFiles'>\\\\?\\C:\\WINDOWS\\LiveKernelReports\\WATCHDOG\\WATCHDOG-20261112-1536.dmp</Data><Data Name='StorePath'>\\\\?\\C:\\ProgramData\\Microsoft\\Windows\\WER\\ReportQueue\\Kernel_193_ccdd</Data>",
            "Application",
        ),
        make_event(
            "Windows Error Reporting",
            1001,
            4,
            "2026-11-14T08:16:42.9000000Z",
            115199,
            "<Data Name='Bucket'></Data><Data Name='EventName'>LiveKernelEvent</Data><Data Name='P1'>141</Data><Data Name='AttachedFiles'>\\\\?\\C:\\WINDOWS\\LiveKernelReports\\WATCHDOG\\WATCHDOG-20261028-1317.dmp</Data>",
            "Application",
        ),
        make_event(
            "Windows Error Reporting",
            1001,
            4,
            "2026-11-14T08:16:43.1000000Z",
            115200,
            &format!(
                "<Data Name='EventName'>LiveKernelEvent</Data><Data Name='P1'>193</Data><Data Name='AttachedFiles'>\\\\?\\C:\\WINDOWS\\LiveKernelReports\\WATCHDOG\\WATCHDOG-{current_dump_suffix}.dmp</Data>"
            ),
            "Application",
        ),
    ];

    let diag = diagnose_game_session(&session, &frames, &events);
    assert_eq!(
        diag.category,
        GameCrashCategory::ProcessExitedNoFaultLogged,
        "Manual close of cod.exe with only historical WATCHDOG dumps / LKE 193 must never fabricate a TDR or crash: cause={}",
        diag.cause_en
    );
    assert_eq!(
        diag.category.label(Language::English),
        "Process Exited — No Confirmed Crash"
    );
    assert!(!diag.has_confirmed_incident);
    assert!(diag.incident_timestamp_ms.is_none());
    assert_eq!(diag.excluded_historical_wer_count, 3);
    assert!(diag.evidence_events.is_empty());
    assert!(diag.suspected_events.is_empty());
    assert_eq!(diag.event_search_scope.matched_events_count, 0);

    let obs_joined = diag.observed_en.join(" ");
    assert!(obs_joined.contains("Excluded 3 historical WER"));
    assert!(obs_joined.contains("LiveKernelEvent code 193"));

    let summary = build_game_session_summary(
        &session,
        &frames,
        &diag,
        &FrameCaptureStatus::Unavailable(FrameCaptureUnavailableReason::CaptureNotEnabled),
        t0 + 101_000,
    );
    assert_eq!(summary.verified_incidents_count, 0);
    assert_eq!(summary.suspected_issues_count, 0);
}

#[test]
fn forensic_uncorroborated_gpu_event_does_not_confirm_tdr_and_separates_wer_dump_time() {
    use chrono::{Local, TimeZone};
    let t0 = chrono::DateTime::parse_from_rfc3339("2026-11-14T10:00:00.000Z")
        .unwrap()
        .timestamp_millis();
    let id = TrackedGameIdentity {
        pid: 7744,
        name: "Shooter.exe".into(),
        start_time_secs: 1_763_114_400,
        exe_path: r"C:\Games\Shooter.exe".into(),
    };

    // Case A: Display 4101 logged mid-session with NO game name match, NO crash, and steady FPS/GPU
    // right until external close -> MUST remain suspected only, classifying as Process Exited — No Confirmed Crash.
    let mut exited_session = GameSession::start(id.clone(), t0);
    exited_session.observe_processes(
        &[game_proc(7744, "Shooter.exe", 1_763_114_400, 50.0)],
        t0 + 100_000,
    );
    for s in 1..=3 {
        exited_session.observe_processes(&[], t0 + 100_000 + s * 2_000);
    }
    let steady_frames = vec![
        make_frame(t0 + 30_000, 48.0, Some(78), 110.0),
        make_frame(t0 + 60_000, 50.0, Some(80), 112.0),
        make_frame(t0 + 100_000, 49.0, Some(79), 108.0),
    ];
    let uncorroborated_4101 = make_event(
        "Display",
        4101,
        3,
        "2026-11-14T10:00:45.000Z",
        501,
        "<Data>Display driver nvlddmkm stopped responding and has successfully recovered.</Data>",
        "System",
    );
    let diag_a = diagnose_game_session(&exited_session, &steady_frames, &[uncorroborated_4101]);
    assert_eq!(
        diag_a.category,
        GameCrashCategory::ProcessExitedNoFaultLogged
    );
    assert!(!diag_a.has_confirmed_incident);
    assert!(diag_a.incident_timestamp_ms.is_none());
    assert_eq!(diag_a.suspected_events.len(), 1);

    // Case B: User clicked Stop Tracking inside PC DETECTIVE X -> StoppedByUserNoIncident remains distinct.
    let mut stopped = GameSession::start(id.clone(), t0);
    stopped.mark_stopped_by_user(t0 + 40_000);
    let diag_b = diagnose_game_session(&stopped, &steady_frames, &[]);
    assert_eq!(diag_b.category, GameCrashCategory::StoppedByUserNoIncident);
    assert!(!diag_b.has_confirmed_incident);

    // Case C: Confirmed in-session LiveKernelEvent 141 WITH attached local WATCHDOG dump + delayed WER
    // submission + telemetry collapse -> confirms TDR using original dump time & preserves WER submission time.
    let dump_local_dt = Local
        .timestamp_millis_opt(t0 + 60_000)
        .single()
        .expect("local dump ts");
    let expected_dump_ms = Local
        .from_local_datetime(&chrono::NaiveDateTime::new(
            dump_local_dt.date_naive(),
            chrono::NaiveTime::from_hms_opt(
                dump_local_dt.format("%H").to_string().parse().unwrap(),
                dump_local_dt.format("%M").to_string().parse().unwrap(),
                0,
            )
            .unwrap(),
        ))
        .earliest()
        .unwrap()
        .timestamp_millis();
    let dump_stamp = dump_local_dt.format("%Y%m%d-%H%M").to_string();
    let delayed_wer_141 = make_event(
        "Windows Error Reporting",
        1001,
        4,
        "2026-11-14T10:02:10.000Z", // submitted 70s after incident (after 100s exit, inside 90s slack)
        502,
        &format!(
            "<Data Name='EventName'>LiveKernelEvent</Data><Data Name='P1'>141</Data><Data Name='AttachedFiles'>\\\\?\\C:\\WINDOWS\\LiveKernelReports\\WATCHDOG\\WATCHDOG-{dump_stamp}.dmp</Data>"
        ),
        "Application",
    );
    let tdr_frames = vec![
        make_frame(t0 + 45_000, 48.0, Some(96), 100.0),
        make_frame(t0 + 60_000, 50.0, Some(98), 95.0),
        make_frame(t0 + 65_000, 15.0, Some(8), 2.0),
    ];
    let diag_c = diagnose_game_session(
        &exited_session,
        &tdr_frames,
        std::slice::from_ref(&delayed_wer_141),
    );
    assert_eq!(diag_c.category, GameCrashCategory::GpuDriverResetTdr);
    assert!(diag_c.has_confirmed_incident);
    assert_eq!(diag_c.incident_timestamp_ms, Some(expected_dump_ms));
    assert_eq!(
        diag_c.wer_submission_timestamp_ms,
        Some(delayed_wer_141.timestamp_unix_ms)
    );
    assert_ne!(
        diag_c.incident_timestamp_ms,
        diag_c.wer_submission_timestamp_ms
    );
}

#[test]
fn v63_settings_opt_in_default_and_safe_mode_blocking() {
    let defaults = AppSettings::default();
    // R6.5.5: Smart out-of-the-box live PresentMon capture is enabled by default on fresh installs,
    // strictly scoped to active games and blocked in Safe Mode.
    assert!(defaults.presentmon_live_capture_enabled);
    assert!(defaults.presentmon_exe_path.is_empty());
    assert!(defaults.allows_presentmon_live_capture());

    let disabled = AppSettings {
        presentmon_live_capture_enabled: false,
        ..AppSettings::default()
    };
    assert!(!disabled.allows_presentmon_live_capture());

    let mut enabled = AppSettings {
        presentmon_live_capture_enabled: true,
        safe_mode: false,
        ..AppSettings::default()
    };
    assert!(enabled.allows_presentmon_live_capture());

    enabled.safe_mode = true;
    assert!(
        !enabled.allows_presentmon_live_capture(),
        "Safe Mode must block live PresentMon capture even when opt-in is saved true"
    );

    let mut ui_state = GameDetectiveState::default();
    ui_state.sync_provider_state(&enabled);
    assert_eq!(ui_state.live_capture_state, LiveCaptureState::Disabled);
}

#[test]
fn v63_provider_validation_missing_unsupported_and_pe_version_extraction() {
    let missing_path = std::env::temp_dir().join("pcdx_nonexistent_presentmon_12345.exe");
    let _ = std::fs::remove_file(&missing_path);
    let err_missing = validate_presentmon_provider(&missing_path).unwrap_err();
    assert_eq!(err_missing.0, LiveCaptureState::ProviderMissing);

    let fake_bin = std::env::temp_dir().join("pcdx_fake_non_pe_presentmon.exe");
    std::fs::write(&fake_bin, b"NOT_A_VALID_PE_EXECUTABLE").unwrap();
    let err_invalid = validate_presentmon_provider(&fake_bin).unwrap_err();
    let _ = std::fs::remove_file(&fake_bin);
    assert_eq!(err_invalid.0, LiveCaptureState::Unsupported);

    // Construct minimal UTF-16LE VS_FIXEDFILEINFO signature (0xFEEF04BD) + FileVersion 1.9.12728.0
    let mut synthetic_pe = Vec::new();
    synthetic_pe.extend_from_slice(b"MZ");
    synthetic_pe.resize(0x40, 0);
    synthetic_pe[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    synthetic_pe.extend_from_slice(b"PE\0\0");
    // VS_FIXEDFILEINFO is 52 bytes long (signature + version fields + 36 remaining bytes)
    synthetic_pe.extend_from_slice(&0xFEEF_04BDu32.to_le_bytes());
    synthetic_pe.extend_from_slice(&0x0001_0000u32.to_le_bytes());
    synthetic_pe.extend_from_slice(&0x0001_0009u32.to_le_bytes());
    synthetic_pe.extend_from_slice(&(12728u32 << 16).to_le_bytes());
    synthetic_pe.extend_from_slice(&[0u8; 40]);
    assert_eq!(
        extract_pe_file_version(&synthetic_pe).as_deref(),
        Some("1.9.12728.0")
    );
}

#[test]
fn v63_presentmon_cli_args_never_escalate_and_scope_session() {
    let info = PresentMonProviderInfo {
        path: std::path::PathBuf::from(r"C:\Tools\PresentMon.exe"),
        version: Some("1.9.12728.0".into()),
        file_size_bytes: 2_000_000,
        supports_stdout_csv: true,
        supports_process_id: true,
        supports_no_console_stats: true,
        supports_terminate_on_proc_exit: true,
        supports_session_name: true,
        supports_terminate_existing_session: true,
        is_valid: true,
        ..Default::default()
    };
    let args = build_presentmon_command_args(&info, 4242, "PCDX_Live_999_1");
    assert!(args.windows(2).any(|w| w == ["--process_id", "4242"]));
    assert!(args.iter().any(|a| a == "--output_stdout"));
    assert!(args.iter().any(|a| a == "--no_console_stats"));
    assert!(args.iter().any(|a| a == "--terminate_on_proc_exit"));
    assert!(args
        .windows(2)
        .any(|w| w == ["--session_name", "PCDX_Live_999_1"]));
    assert!(!args.iter().any(|a| a.contains("restart_as_admin")));
    assert!(!args.iter().any(|a| a == "--stop_existing_session"));
}

#[test]
fn v63_streaming_stdout_parser_chunks_malformed_dropped_and_swapchain_failover() {
    let target = TrackedGameIdentity {
        pid: 9001,
        name: "CyberGame.exe".into(),
        start_time_secs: 1_700_000_000,
        exe_path: r"C:\Games\CyberGame.exe".into(),
    };
    let mut parser = LivePresentMonStreamParser::new(target);

    // Split header + multiple rows across arbitrary chunk boundaries
    let chunk1 = "Application,ProcessID,SwapChainAddress,TimeInSeconds,MsBetweenPresents,MsBetweenDisplayChange,Dropped,PresentMode\n";
    let chunk2 = "OverlayHelper.exe,1111,0xAAAA,0.100,16.6,16.6,0,Composed: Flip\nCyberGame.exe,9001,0x1111,0.100,10.0,10.0,0,Ha";
    let chunk3 = "rdware: Independent Flip\nCyberGame.exe,9001,0x2222,0.105,5.0,5.0,0,Composed: Flip\nCyberGame.exe,9001,0x1111,0.110,BAD_NUM,10.0,0,Flip\nCyberGame.exe,9001,0x1111,0.120,20.0,40.0,1,Hardware: Independent Flip\n";

    assert!(parser.push_chunk(chunk1).is_empty());
    let f1 = parser.push_chunk(chunk2);
    assert_eq!(f1.len(), 0, "Incomplete final line must wait in buffer");
    let f2 = parser.push_chunk(chunk3);
    // Row 0x1111 @ 0.100 accepted, 0x2222 filtered as secondary swap chain, BAD_NUM skipped, 0x1111 @ 0.120 accepted
    assert_eq!(f2.len(), 2);
    assert_eq!(f2[0].dropped, Some(false));
    assert_eq!(f2[1].dropped, Some(true));
    assert_eq!(f2[1].displayed_time_ms, Some(40.0));
    assert!(parser.has_dropped_column);
    assert_eq!(parser.target_filtered_out, 1);
    assert_eq!(parser.malformed_rows_skipped, 1);
    assert_eq!(parser.swap_filter.secondary_frames_filtered, 1);
    assert_eq!(parser.swap_filter.distinct_count(), 2);

    // Simulate >1.0s silence on 0x1111 while new primary swap chain 0x3333 renders >= 3 frames
    let failover_chunk = concat!(
        "CyberGame.exe,9001,0x3333,1.500,16.0,16.0,0,Hardware: Independent Flip\n",
        "CyberGame.exe,9001,0x3333,1.516,16.0,16.0,0,Hardware: Independent Flip\n",
        "CyberGame.exe,9001,0x3333,1.532,16.0,16.0,0,Hardware: Independent Flip\n",
        "CyberGame.exe,9001,0x3333,1.548,16.0,16.0,0,Hardware: Independent Flip" // no trailing newline
    );
    let mut failover_frames = parser.push_chunk(failover_chunk);
    if let Some(last) = parser.finish_eof() {
        failover_frames.push(last);
    }
    assert!(!failover_frames.is_empty());
    assert_eq!(
        parser.swap_filter.primary_swap_chain.as_deref(),
        Some("0x3333")
    );

    // Bounded frame buffer must never exceed MAX_LIVE_FRAME_SAMPLES
    let mut ring = std::collections::VecDeque::new();
    for i in 0..(MAX_LIVE_FRAME_SAMPLES + 50) {
        push_bounded_live_frame(
            &mut ring,
            FrameSample {
                time_s: i as f64 * 0.01,
                frame_time_ms: 10.0,
                fps: 100.0,
                display_latency_ms: None,
                gpu_active_ms: None,
                dropped: None,
                application: "CyberGame.exe".into(),
                process_id: Some(9001),
                present_mode: None,
                swap_chain_address: Some("0x1111".into()),
                displayed_time_ms: None,
                focus_state: GameFocusState::Unknown,
            },
        );
    }
    assert_eq!(ring.len(), MAX_LIVE_FRAME_SAMPLES);
}

#[test]
fn v63_frame_math_percentiles_tail_1pct_and_windows() {
    assert_eq!(GameTimeWindow::ThirtySec.duration_ms(), Some(30_000));

    let mut t_s = 0.0;
    let mut samples = Vec::new();
    // 220 fast frames @ 10ms, 25 medium @ 20ms, 5 slow @ 50ms (total 250)
    // Mark first 3 slow frames as Dropped=true
    for i in 0..250usize {
        let ft = if i < 220 {
            10.0
        } else if i < 245 {
            20.0
        } else {
            50.0
        };
        t_s += ft / 1000.0;
        samples.push(FrameSample {
            time_s: t_s,
            frame_time_ms: ft,
            fps: 1000.0 / ft,
            display_latency_ms: Some(ft),
            gpu_active_ms: Some(8.0),
            dropped: Some((245..248).contains(&i)),
            application: "CyberGame.exe".into(),
            process_id: Some(9001),
            present_mode: Some("Hardware: Independent Flip".into()),
            swap_chain_address: Some("0x1111".into()),
            displayed_time_ms: Some(ft),
            focus_state: GameFocusState::Unknown,
        });
    }

    let summary = summarize_frames(&samples, true);
    assert_eq!(summary.frame_count, 250);
    let expected_avg_ft = (220.0 * 10.0 + 25.0 * 20.0 + 5.0 * 50.0) / 250.0;
    assert!((summary.avg_frame_time_ms - expected_avg_ft).abs() < 1e-6);
    assert!((summary.avg_fps - (1000.0 / expected_avg_ft)).abs() < 1e-6);
    assert!(summary.current_fps.is_some());
    assert!((summary.median_frame_time_ms - 10.0).abs() < 1e-6);
    assert!((summary.p95_frame_time_ms - 20.0).abs() < 1e-6);
    assert!((summary.p99_frame_time_ms - 50.0).abs() < 1e-6);
    assert!((summary.low_1_pct_fps.unwrap() - 20.0).abs() < 1e-6);
    assert!((summary.tail_1_pct_avg_fps.unwrap() - 20.0).abs() < 1e-6);
    assert!((summary.low_0_1_pct_fps.unwrap() - 20.0).abs() < 1e-6);
    assert_eq!(summary.verified_display_drop_count, Some(3));
    assert!(summary.displayed_avg_fps.unwrap() < summary.avg_fps);

    // Enforce min-sample honesty: <30 hides 1% & 0.1% Low; 100 shows 1% Low but hides 0.1% Low
    assert!(summarize_frames(&samples[..29], true)
        .low_1_pct_fps
        .is_none());
    let s100 = summarize_frames(&samples[..100], true);
    assert!(s100.low_1_pct_fps.is_some());
    assert!(s100.low_0_1_pct_fps.is_none());
}

#[test]
fn v63_all_seven_stutter_cause_candidates_and_report_export() {
    let base = TelemetrySliceMetrics {
        sample_count: 5,
        cpu_avg_pct: 35.0,
        cpu_max_pct: 40.0,
        cpu_temp_c: None,
        gpu_util_pct: Some(55.0),
        gpu_temp_c: Some(68.0),
        gpu_power_w: Some(150.0),
        vram_used_mb: Some(4000),
        vram_total_mb: Some(16384),
        ram_pct: 45.0,
        commit_pct: Some(50.0),
        disk_read_mbps: 5.0,
        disk_write_mbps: 1.0,
        game_cpu_pct: Some(25.0),
        game_ws_mb: Some(4200),
        game_private_mb: Some(5000),
        sensor_statuses: Default::default(),
        ..Default::default()
    };

    assert_eq!(
        classify_spike_cause_candidate(SpikeCorrelationStatus::TimestampUnaligned, Some(&base)),
        StutterCauseCandidate::InsufficientEvidence
    );

    let gpu_m = TelemetrySliceMetrics {
        gpu_util_pct: Some(97.0),
        ..base.clone()
    };
    assert_eq!(
        classify_spike_cause_candidate(SpikeCorrelationStatus::MatchedTelemetry, Some(&gpu_m)),
        StutterCauseCandidate::GpuSaturationCandidate
    );

    let cpu_m = TelemetrySliceMetrics {
        cpu_max_pct: 96.0,
        ..base.clone()
    };
    assert_eq!(
        classify_spike_cause_candidate(SpikeCorrelationStatus::MatchedTelemetry, Some(&cpu_m)),
        StutterCauseCandidate::CpuProcessingPressureCandidate
    );

    let ram_m = TelemetrySliceMetrics {
        ram_pct: 91.0,
        ..base.clone()
    };
    assert_eq!(
        classify_spike_cause_candidate(SpikeCorrelationStatus::MatchedTelemetry, Some(&ram_m)),
        StutterCauseCandidate::PhysicalRamPressure
    );

    let vram_m = TelemetrySliceMetrics {
        vram_used_mb: Some(15500),
        ..base.clone()
    };
    assert_eq!(
        classify_spike_cause_candidate(SpikeCorrelationStatus::MatchedTelemetry, Some(&vram_m)),
        StutterCauseCandidate::VramPressure
    );

    let disk_m = TelemetrySliceMetrics {
        disk_read_mbps: 75.0,
        ..base.clone()
    };
    assert_eq!(
        classify_spike_cause_candidate(SpikeCorrelationStatus::MatchedTelemetry, Some(&disk_m)),
        StutterCauseCandidate::StorageIoActivity
    );

    let mixed_m = TelemetrySliceMetrics {
        gpu_util_pct: Some(96.0),
        cpu_avg_pct: 92.0,
        ..base.clone()
    };
    assert_eq!(
        classify_spike_cause_candidate(SpikeCorrelationStatus::MatchedTelemetry, Some(&mixed_m)),
        StutterCauseCandidate::MixedPressure
    );
    assert!(StutterCauseCandidate::GpuSaturationCandidate
        .disclaimer_note(Language::English)
        .contains("correlation"));

    // Verify clean game performance report export in EN and AR without error
    let json_p = std::env::temp_dir().join("pcdx_v63_test_report.json");
    let html_p = std::env::temp_dir().join("pcdx_v63_test_report.html");
    let sample_summary = summarize_frames(
        &[FrameSample {
            time_s: 0.5,
            frame_time_ms: 42.0,
            fps: 1000.0 / 42.0,
            display_latency_ms: None,
            gpu_active_ms: None,
            dropped: Some(false),
            application: "CyberGame.exe".into(),
            process_id: Some(9001),
            present_mode: None,
            swap_chain_address: Some("0x1".into()),
            displayed_time_ms: None,
            focus_state: GameFocusState::Unknown,
        }],
        true,
    );
    let id = TrackedGameIdentity {
        pid: 9001,
        name: "CyberGame.exe".into(),
        start_time_secs: 1_700_000_000,
        exe_path: r"C:\Users\Alice\Games\CyberGame.exe".into(),
    };
    let spikes = correlate_spikes_with_telemetry(
        &sample_summary.spikes,
        &[make_frame(1_700_000_000_500, 92.0, Some(98), 40.0)],
        Some(1_700_000_000_000),
        &id,
    );
    let sess = GameSession::start(id, 1_700_000_000_000);
    export_game_performance_report(
        &json_p,
        &html_p,
        Language::Arabic,
        LiveCaptureState::Stopped,
        "Live PresentMon v1.9",
        Some(&sess),
        Some(&sample_summary),
        &spikes,
        None,
        true,
    )
    .expect("arabic redacted game report export");
    let html = std::fs::read_to_string(&html_p).expect("read exported html");
    assert!(html.contains("dir='rtl'"));
    let _ = std::fs::remove_file(&json_p);
    let _ = std::fs::remove_file(&html_p);
}

#[test]
fn v63_exit_reclassification_and_pid_reuse_stops_live_state() {
    let (denied_state, _) = reclassify_exit_with_code(
        LiveCaptureState::Starting,
        "Access is denied starting ETW trace",
        1,
        false,
        0,
    );
    assert_eq!(denied_state, LiveCaptureState::AccessDenied);

    let (stopped_state, _) =
        reclassify_exit_with_code(LiveCaptureState::Stopping, "stopped", 0, true, 150);
    assert_eq!(stopped_state, LiveCaptureState::Stopped);

    let target = TrackedGameIdentity {
        pid: 9001,
        name: "CyberGame.exe".into(),
        start_time_secs: 1_700_000_000,
        exe_path: r"C:\Games\CyberGame.exe".into(),
    };
    let mut ui_state = GameDetectiveState {
        active_session: Some(GameSession::start(target, 1_700_000_000_000)),
        live_capture_state: LiveCaptureState::Capturing,
        ..Default::default()
    };

    // Frame with original PID + start_time keeps active
    let f1 = make_frame(1_700_000_002_000, 40.0, Some(70), 30.0);
    assert!(!ui_state.on_new_frame(&f1));
    assert!(ui_state.active_session.as_ref().unwrap().is_active);
    assert_eq!(ui_state.live_capture_state, LiveCaptureState::Capturing);

    // Frame with SAME PID 9001 but DIFFERENT start_time_secs (PID reuse!) does not match original game identity
    let mut f2 = make_frame(1_700_000_004_000, 15.0, Some(10), 2.0);
    f2.top_processes[0].start_time_secs = 1_700_000_999; // reused PID!
    assert!(!ui_state.on_new_frame(&f2)); // 1st miss
    let mut f3 = make_frame(1_700_000_006_000, 15.0, Some(10), 2.0);
    f3.top_processes[0].start_time_secs = 1_700_000_999; // 2nd miss -> confirms exit
    assert!(ui_state.on_new_frame(&f3));
    assert_eq!(ui_state.live_capture_state, LiveCaptureState::Stopped);
}

#[test]
fn v63_tab15_ui_renders_cleanly_in_english_and_arabic_rtl() {
    let _iso = IsolatedDataDirGuard::new("v63_tab15_ui");
    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);
    let (cmd_tx, _cmd_rx) = crossbeam_channel::bounded(4);
    let target = TrackedGameIdentity {
        pid: 9001,
        name: "CyberGame.exe".into(),
        start_time_secs: 1_700_000_000,
        exe_path: r"C:\Games\CyberGame.exe".into(),
    };
    let t0 = 1_700_000_000_000_i64;
    let history: Vec<TelemetryFrame> = (0..10)
        .map(|i| make_frame(t0 + i * 2_000, 45.0 + i as f32, Some(78), 35.0))
        .collect();
    let samples: Vec<FrameSample> = (0..250usize)
        .map(|i| {
            let ft = if i % 50 == 49 { 42.0 } else { 10.0 };
            FrameSample {
                time_s: i as f64 * 0.015,
                frame_time_ms: ft,
                fps: 1000.0 / ft,
                display_latency_ms: Some(ft),
                gpu_active_ms: Some(8.0),
                dropped: Some(false),
                application: "CyberGame.exe".into(),
                process_id: Some(9001),
                present_mode: Some("Hardware: Independent Flip".into()),
                swap_chain_address: Some("0x1111".into()),
                displayed_time_ms: Some(ft),
                focus_state: GameFocusState::Unknown,
            }
        })
        .collect();
    let summary = summarize_frames(&samples, true);
    for lang in [Language::English, Language::Arabic] {
        let mut settings = AppSettings {
            language: lang,
            presentmon_live_capture_enabled: true,
            ..AppSettings::default()
        };
        let mut state = GameDetectiveState {
            selected_candidate: Some(target.clone()),
            active_session: Some(GameSession::start(target.clone(), t0)),
            live_capture_state: LiveCaptureState::Capturing,
            live_capture_started_unix_ms: Some(t0),
            frame_capture: FrameCaptureStatus::Available {
                source_name: "Live PresentMon v1.9.12728.0".into(),
                samples: samples.clone(),
                summary: Box::new(summary.clone()),
                has_dropped_column: true,
            },
            ..Default::default()
        };
        let raw_input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1480.0, 900.0),
            )),
            ..Default::default()
        };
        let mut nav: Option<ScreenTab> = None;
        let out = ctx.run(raw_input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    render_game_detective_screen_full(
                        ui,
                        &mut state,
                        &mut settings,
                        &history,
                        &[],
                        None,
                        &cmd_tx,
                        &mut nav,
                    );
                });
            });
        });
        let clipped = ctx.tessellate(out.shapes, out.pixels_per_point);
        assert!(
            !clipped.is_empty(),
            "Tab 15 must produce valid UI primitives in {lang:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// V6.4 Smart Gameplay Analysis, Streaming Math & Integrated PresentMon 2.6.0
// ---------------------------------------------------------------------------

fn build_synthetic_pe(machine: u16, embedded_markers: &str) -> Vec<u8> {
    let mut bytes = vec![0u8; 512];
    bytes[0] = b'M';
    bytes[1] = b'Z';
    let lfanew: u32 = 0x80;
    bytes[0x3C..0x40].copy_from_slice(&lfanew.to_le_bytes());
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    bytes[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
    bytes.extend_from_slice(embedded_markers.as_bytes());
    bytes.extend_from_slice(&[0u8; 16]);
    bytes
}

#[test]
fn v64_bundled_presentmon_validation_and_priority_over_legacy_v1() {
    let _iso = IsolatedDataDirGuard::new("v64_bundled_pm");
    let bundled = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tools")
        .join("PresentMon")
        .join("PresentMon-2.6.0-x64.exe");
    let info =
        validate_presentmon_provider(&bundled).expect("bundled PresentMon 2.6.0 must validate");
    assert!(info.is_valid);
    assert!(info.is_official_v2);
    assert!(info.is_bundled);
    assert!(info.supports_stdout_csv);
    assert!(info.supports_process_id);
    assert!(info
        .version
        .as_deref()
        .is_some_and(|v| v.starts_with("2.6.0")));
    let label_en = info.ready_label(Language::English);
    assert!(label_en.contains("PresentMon 2.6.0"), "label={label_en}");
    assert!(label_en.contains("Ready"), "label={label_en}");

    let discovered = discover_presentmon_candidates();
    assert!(
        discovered.iter().any(|p| p == &bundled),
        "discover_presentmon_candidates must include bundled PresentMon-2.6.0-x64.exe"
    );

    // Embedded version fallback & PE arch validation
    let mock_v2_bytes = build_synthetic_pe(
        0x8664,
        "FrameTime\0output_stdout\0process_id\0no_console_stats\0terminate_on_proc_exit\0session_name\0PresentMon 2.6.0\0",
    );
    assert_eq!(
        extract_pe_file_version(&mock_v2_bytes).as_deref(),
        Some("2.6.0")
    );

    let tmp_dir = std::env::temp_dir().join("pcdx_v64_pm_priority_test");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    // Non-x64 (x86 0x014C) and corrupt PE must be rejected
    let x86_path = tmp_dir.join("PresentMon-x86.exe");
    std::fs::write(
        &x86_path,
        build_synthetic_pe(0x014C, "MsBetweenPresents\0output_stdout\0process_id\0"),
    )
    .unwrap();
    assert!(matches!(
        validate_presentmon_provider(&x86_path),
        Err((LiveCaptureState::Unsupported, _))
    ));

    let corrupt_path = tmp_dir.join("CorruptPresentMon.exe");
    std::fs::write(
        &corrupt_path,
        b"NOT_A_PE_HEADER_0000000000000000000000000000000000000000000000000000000000000",
    )
    .unwrap();
    assert!(matches!(
        validate_presentmon_provider(&corrupt_path),
        Err((LiveCaptureState::Unsupported, _))
    ));

    // Legacy 1.x copy listed BEFORE bundled 2.6.0 must still lose to official 2.6.0
    let legacy_v1_path = tmp_dir.join("FrameViewPresentMon1x.exe");
    std::fs::write(
        &legacy_v1_path,
        build_synthetic_pe(
            0x8664,
            "MsBetweenPresents\0output_stdout\0process_id\0no_console_stats\0",
        ),
    )
    .unwrap();
    assert!(
        select_best_presentmon_provider_from("", std::slice::from_ref(&legacy_v1_path)).is_err()
    );
    let best = select_best_presentmon_provider_from("", &[legacy_v1_path.clone(), bundled.clone()])
        .expect("auto-select best provider");
    assert_eq!(best.path, bundled);
    assert!(best.is_official_v2);

    // Explicit user override is respected if user deliberately picks another valid exe
    let explicit = select_best_presentmon_provider_from(
        &legacy_v1_path.to_string_lossy(),
        &[legacy_v1_path.clone(), bundled],
    )
    .expect("explicit override honored");
    assert_eq!(explicit.path, legacy_v1_path);

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn v64_presentmon_2_6_csv_columns_and_safe_mode_guard() {
    let settings_safe = AppSettings {
        safe_mode: true,
        presentmon_live_capture_enabled: true,
        ..AppSettings::default()
    };
    assert!(settings_safe.effective_safe_mode());

    let target = TrackedGameIdentity {
        pid: 4242,
        name: "cod.exe".into(),
        start_time_secs: 1_700_000_000,
        exe_path: r"C:\Games\cod.exe".into(),
    };
    // PresentMon 2.6.0 columns: CPUStartTimeInSeconds + FrameTime + DisplayedTime + GPUBusy + GPUTime
    let csv_260 = "\
Application,ProcessID,SwapChainAddress,CPUStartTimeInSeconds,FrameTime,DisplayedTime,GPUBusy,GPUTime\n\
cod.exe,4242,0xABCD0001,10.000,8.333,8.333,6.1,6.5\n\
cod.exe,4242,0xABCD0001,10.0083,8.333,NA,6.2,6.4\n\
cod.exe,4242,0xABCD0002,10.012,16.667,16.667,2.0,2.1\n\
cod.exe,4242,0xABCD0001,10.0166,12.500,12.500,7.0,7.3\n";
    let mut parser = LivePresentMonStreamParser::new(target.clone());
    let parsed = parser.push_chunk(csv_260);
    assert!(parser.header_detected());
    assert!(parser.has_dropped_column);
    // Secondary overlay swap chain 0xABCD0002 is filtered out, leaving 3 main frames
    assert_eq!(parsed.len(), 3);
    assert_eq!(parsed[0].dropped, Some(false));
    assert_eq!(parsed[1].dropped, Some(true));
    assert!((parsed[2].frame_time_ms - 12.5).abs() < 1e-6);

    // Static CSV parser supports the same PresentMon 2.6.0 headers
    match PresentMonFrameCapture::parse_csv_str_with_thresholds(
        csv_260,
        "pm260",
        Some(&target),
        FrameSpikeThresholds::default(),
    ) {
        FrameCaptureStatus::Available { summary, .. } => {
            assert_eq!(summary.frame_count, 3);
            assert_eq!(summary.verified_display_drop_count, Some(1));
            assert_eq!(summary.secondary_swapchain_frames_filtered, 1);
        }
        other => panic!("Expected Available summary for PM 2.6.0 CSV, got {other:?}"),
    }
}

#[test]
fn v64_gameplay_segment_cooldown_and_scope_isolation() {
    let mut samples = Vec::new();
    // 0..20s at 1 frame per 0.5s (40 frames)
    for i in 0..40usize {
        let t = i as f64 * 0.5;
        let ft = if t < 5.0 || (5.0..6.5).contains(&t) {
            85.0 // Lobby / Alt+Tab transition spike
        } else {
            8.0 // Clean gameplay
        };
        samples.push(FrameSample {
            time_s: t,
            frame_time_ms: ft,
            fps: 1000.0 / ft,
            display_latency_ms: None,
            gpu_active_ms: None,
            dropped: Some(false),
            application: "cod.exe".into(),
            process_id: Some(777),
            present_mode: None,
            swap_chain_address: Some("0x10".into()),
            displayed_time_ms: Some(ft),
            focus_state: GameFocusState::Unknown,
        });
    }

    let window = GameplaySegmentWindow {
        start_time_s: 5.0,
        end_time_s: Some(15.0),
        transition_cooldown_s: DEFAULT_GAMEPLAY_TRANSITION_COOLDOWN_S,
        active: false,
    };
    assert!((window.effective_start_s() - 8.0).abs() < 1e-9);

    let (kept, transition_excluded) = filter_gameplay_segment_samples(&samples, &window);
    // [5.0, 5.5, 6.0, 6.5, 7.0, 7.5] fall inside 3.0s transition cooldown after 5.0s mark
    assert_eq!(transition_excluded, 6);
    // [8.0 ..= 15.0] inclusive at 0.5s step = 15 samples
    assert_eq!(kept.len(), 15);
    assert!(kept.iter().all(|s| s.time_s >= 8.0 && s.time_s <= 15.0));
    assert!(kept.iter().all(|s| s.frame_time_ms < 10.0));

    let gp_summary = summarize_frames(&kept, true);
    assert_eq!(gp_summary.stutter_episode_count, 0);
    assert_ne!(
        AnalysisScope::GameplayOnly.label(Language::Arabic),
        AnalysisScope::FullSession.label(Language::Arabic)
    );
}

#[test]
fn v64_steady_30fps_lobby_has_zero_stutter_episodes_but_counts_raw_slow_frames() {
    let lobby: Vec<FrameSample> = (0..300usize)
        .map(|i| {
            let ft = if i % 2 == 0 { 33.2 } else { 33.5 };
            FrameSample {
                time_s: i as f64 * 0.03335,
                frame_time_ms: ft,
                fps: 1000.0 / ft,
                display_latency_ms: None,
                gpu_active_ms: None,
                dropped: Some(false),
                application: "LobbyGame.exe".into(),
                process_id: Some(1111),
                present_mode: None,
                swap_chain_address: Some("0x22".into()),
                displayed_time_ms: Some(ft),
                focus_state: GameFocusState::Unknown,
            }
        })
        .collect();

    let sum = summarize_frames(&lobby, true);
    assert_eq!(sum.stutter_episode_count, 0);
    assert!(sum.stutter_episodes.is_empty());
    assert_eq!(sum.slow_frames_over_16_7ms, 300);
    assert_eq!(sum.pacing_regime, FramePacingRegime::StableLowFpsCapOrLobby);
    assert_eq!(
        classify_frame_pacing_regime(
            sum.frame_count,
            sum.median_frame_time_ms,
            sum.p95_frame_time_ms,
            &sum.stutter_episodes
        ),
        FramePacingRegime::StableLowFpsCapOrLobby
    );
}

#[test]
fn v64_detects_single_hitch_cluster_and_200_to_60_fps_drop_episodes() {
    let mut t = 0.0;
    let mut frames = Vec::new();
    let mut push_ft = |ft: f64| {
        t += ft / 1000.0;
        frames.push(FrameSample {
            time_s: t,
            frame_time_ms: ft,
            fps: 1000.0 / ft,
            display_latency_ms: None,
            gpu_active_ms: None,
            dropped: Some(false),
            application: "FastShooter.exe".into(),
            process_id: Some(3333),
            present_mode: None,
            swap_chain_address: Some("0x99".into()),
            displayed_time_ms: Some(ft),
            focus_state: GameFocusState::Unknown,
        });
    };

    // Baseline warmup: 160 frames @ 200 FPS (5.0 ms)
    for _ in 0..160 {
        push_ft(5.0);
    }
    // Single severe hitch: 95 ms
    push_ft(95.0);
    for _ in 0..220 {
        push_ft(5.0);
    }
    // Frame-time cluster: several sharp ~28ms hitches separated by 2 baseline frames
    for _ in 0..4 {
        push_ft(28.0);
        push_ft(5.0);
    }
    for _ in 0..220 {
        push_ft(5.0);
    }
    // Sustained 200 -> 60 FPS drop for ~0.5s (32 frames @ 16.8 ms)
    for _ in 0..32 {
        push_ft(16.8);
    }
    for _ in 0..120 {
        push_ft(5.0);
    }

    let episodes = analyze_adaptive_stutter_episodes(&frames, FrameSpikeThresholds::default());
    assert!(
        episodes.iter().any(
            |e| e.kind == StutterEpisodeKind::SingleSevereHitch && e.peak_frame_time_ms >= 90.0
        ),
        "Expected SingleSevereHitch episode in {episodes:?}"
    );
    assert!(
        episodes.iter().any(|e| matches!(
            e.kind,
            StutterEpisodeKind::FrameTimeCluster | StutterEpisodeKind::SustainedFpsDrop
        )),
        "Expected cluster/sustained drop episode in {episodes:?}"
    );
    assert!(
        episodes
            .iter()
            .any(|e| e.kind == StutterEpisodeKind::SustainedFpsDrop && e.drop_ratio_pct >= 50.0),
        "Expected SustainedFpsDrop on 200->60 FPS drop in {episodes:?}"
    );

    let sum = summarize_frames(&frames, true);
    assert_eq!(sum.pacing_regime, FramePacingRegime::StutterImpacted);
    assert_eq!(sum.stutter_episode_count, sum.stutter_episodes.len());
}

#[test]
fn v64_tail_mean_vs_p99_fps_and_long_session_streaming_aggregator_accuracy() {
    // 1000 frames: 990 @ 10ms, 9 @ 25ms, 1 @ 100ms
    let mut frames = Vec::with_capacity(1000);
    let mut t = 0.0;
    for i in 0..1000usize {
        let ft = if i == 999 {
            100.0
        } else if i >= 990 {
            25.0
        } else {
            10.0
        };
        t += ft / 1000.0;
        frames.push(FrameSample {
            time_s: t,
            frame_time_ms: ft,
            fps: 1000.0 / ft,
            display_latency_ms: None,
            gpu_active_ms: None,
            dropped: Some(false),
            application: "MathGame.exe".into(),
            process_id: Some(5000),
            present_mode: None,
            swap_chain_address: Some("0x44".into()),
            displayed_time_ms: Some(ft),
            focus_state: GameFocusState::Unknown,
        });
    }
    let sum = summarize_frames(&frames, true);
    assert_eq!(sum.frame_count, 1000);
    // Slowest 1% (10 frames) total time = 9*25 + 100 = 325 ms -> tail mean = 10 / 0.325 = 30.769 FPS
    let expected_tail_1pct = 10_000.0 / 325.0;
    assert!(
        (sum.tail_1_pct_avg_fps.unwrap() - expected_tail_1pct).abs() < 0.05,
        "tail_1_pct_avg_fps={:?} expected={expected_tail_1pct}",
        sum.tail_1_pct_avg_fps
    );
    // Slowest 0.1% (1 frame @ 100ms) -> 10.0 FPS
    assert!((sum.tail_0_1_pct_avg_fps.unwrap() - 10.0).abs() < 0.05);
    assert!(sum.low_1_pct_fps.is_some());
    assert!(sum.low_0_1_pct_fps.is_some());
    assert!((sum.worst_frame_time_ms - 100.0).abs() < 1e-6);

    // StreamingFrameAggregator over 40,000 frames (> MAX_LIVE_FRAME_SAMPLES 36,000 ring cap)
    let mut agg = StreamingFrameAggregator::new();
    let thresholds = FrameSpikeThresholds::default();
    let mut t2 = 0.0;
    for i in 0..40_000usize {
        let ft = if i == 20_000 || i == 39_500 {
            110.0
        } else if i % 100 == 0 {
            24.0
        } else {
            8.0
        };
        t2 += ft / 1000.0;
        let s = FrameSample {
            time_s: t2,
            frame_time_ms: ft,
            fps: 1000.0 / ft,
            display_latency_ms: None,
            gpu_active_ms: None,
            dropped: Some(false),
            application: "LongRun.exe".into(),
            process_id: Some(6000),
            present_mode: None,
            swap_chain_address: Some("0x55".into()),
            displayed_time_ms: Some(ft),
            focus_state: GameFocusState::Unknown,
        };
        agg.push(&s, true, thresholds);
    }
    assert_eq!(agg.frame_count(), 40_000);
    assert!(agg.frame_count() > MAX_LIVE_FRAME_SAMPLES);
    let stream_sum = agg.summary(thresholds);
    assert_eq!(stream_sum.frame_count, 40_000);
    assert!((stream_sum.worst_frame_time_ms - 110.0).abs() < 1e-6);
    assert!(stream_sum.tail_1_pct_avg_fps.is_some());
    assert!(stream_sum.tail_0_1_pct_avg_fps.is_some());
    assert!(stream_sum.stutter_episode_count >= 2);
}

#[test]
fn v64_episode_hardware_correlation_external_ram_leader_and_report_export() {
    let t0 = 1_750_000_000_000_i64;
    let id = TrackedGameIdentity {
        pid: 9001,
        name: "CyberGame.exe".into(),
        start_time_secs: 1_700_000_000,
        exe_path: r"C:\Users\Alice\Games\CyberGame.exe".into(),
    };

    // Build 180 frames: smooth 8ms, then severe 95ms hitch at t=1.2s
    let mut frames = Vec::new();
    let mut t = 0.0;
    for i in 0..180usize {
        let ft = if i == 145 { 95.0 } else { 8.0 };
        t += ft / 1000.0;
        frames.push(FrameSample {
            time_s: t,
            frame_time_ms: ft,
            fps: 1000.0 / ft,
            display_latency_ms: None,
            gpu_active_ms: None,
            dropped: Some(false),
            application: "CyberGame.exe".into(),
            process_id: Some(9001),
            present_mode: None,
            swap_chain_address: Some("0x1".into()),
            displayed_time_ms: Some(ft),
            focus_state: GameFocusState::Unknown,
        });
    }
    let full_sum = summarize_frames(&frames, true);
    assert!(!full_sum.stutter_episodes.is_empty());

    // Telemetry across Before (-4s..0s relative to t0+1.2s? Wait: capture anchor = t0; hitch at ~1.2s -> put Before at t0-1s, During at t0+1s, After at t0+3s!)
    let make_rich = |ts_ms: i64, gpu_u: u32, clock_mhz: u32, ext_name: &str, ext_mb: u64| {
        let mut f = make_frame(ts_ms, 55.0, Some(gpu_u), 42.0);
        f.gpu.core_clock_mhz = SourcedMetric::available(clock_mhz, "NVML");
        f.top_processes.push(ProcessTelemetry {
            pid: 4444,
            name: ext_name.into(),
            start_time_secs: 1_700_000_010,
            exe_path: format!(r"C:\Apps\{ext_name}"),
            cpu_pct: 6.0,
            working_set_mb: ext_mb,
            private_bytes_mb: SourcedMetric::available(ext_mb, "GetProcessMemoryInfo"),
            disk_read_kbps: 0,
            disk_write_kbps: 0,
            growth_rate_mb_per_min: 0.0,
            r_squared: 0.0,
            sample_count: 10,
            observation_duration_mins: 1.0,
            leak_assessment: ProcessLeakAssessment::Stable,
        });
        f
    };
    let telemetry = vec![
        make_rich(t0 - 1_500, 62, 1850, "chrome.exe", 9500),
        make_rich(t0 + 1_200, 98, 1950, "chrome.exe", 11200),
        make_rich(t0 + 3_500, 58, 1800, "chrome.exe", 9400),
    ];

    let correlated: Vec<CorrelatedStutterEpisode> =
        correlate_episodes_with_telemetry(&full_sum.stutter_episodes, &telemetry, Some(t0), &id);
    assert_eq!(correlated.len(), full_sum.stutter_episodes.len());
    let ep0 = &correlated[0];
    assert_eq!(ep0.status, SpikeCorrelationStatus::MatchedTelemetry);
    let during = ep0.during.as_ref().expect("during telemetry metrics");
    assert_eq!(during.gpu_clock_mhz, Some(1950));
    assert_eq!(
        during.external_ram_leader_name.as_deref(),
        Some("chrome.exe")
    );
    assert_eq!(during.external_ram_leader_ws_mb, Some(11200));

    // Export report bundle with both Full Session and Gameplay Segment summaries + correlated episodes
    let gp_sum = summarize_frames(&frames[..140], true);
    let sess = GameSession::start(id, t0);
    let json_p = std::env::temp_dir().join("pcdx_v64_report_bundle.json");
    let html_p = std::env::temp_dir().join("pcdx_v64_report_bundle.html");
    export_game_performance_report_with_segments(
        &json_p,
        &html_p,
        Language::Arabic,
        LiveCaptureState::Stopped,
        "PresentMon 2.6.0 — Ready (Bundled Official 2.x)",
        Some(&sess),
        Some(&full_sum),
        Some(&gp_sum),
        &[],
        &correlated,
        None,
        true,
    )
    .expect("V6.4 segment report export");
    let html = std::fs::read_to_string(&html_p).unwrap();
    let json = std::fs::read_to_string(&json_p).unwrap();
    assert!(html.contains("dir='rtl'"));
    assert!(json.contains("gameplay_summary"));
    assert!(json.contains("correlated_episodes"));
    assert!(!json.contains(r"C:\Users\Alice"));
    let _ = std::fs::remove_file(&json_p);
    let _ = std::fs::remove_file(&html_p);
}

#[test]
fn v64_tab15_demo_mode_renders_en_and_ar_rtl_cleanly() {
    let _iso = IsolatedDataDirGuard::new("v64_demo_headless");
    let tmp_dir = std::env::temp_dir().join("pcdx_v64_demo_headless");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let db_path = tmp_dir.join("demo_store.db");
    let store = std::sync::Arc::new(TelemetryStore::open(&db_path).expect("open store"));

    for lang in [Language::English, Language::Arabic] {
        let mut app = PcDetectiveApp::new_headless_for_test(
            store.clone(),
            AppSettings::default(),
            Vec::new(),
            Vec::new(),
            None,
            ScreenTab::GamePerformanceDetective,
        );
        app.apply_tab15_demo_mode(lang);

        let ctx = egui::Context::default();
        configure_workstation_theme_and_fonts(&ctx);
        let raw_input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1480.0, 920.0),
            )),
            ..Default::default()
        };
        let out = ctx.run(raw_input, |ctx| {
            app.render_ui_frame_for_test(ctx);
        });
        assert!(
            !out.shapes.is_empty(),
            "Demo Tab 15 shapes missing in {lang:?}"
        );
        for s in &out.shapes {
            if let egui::epaint::Shape::Text(t) = &s.shape {
                if t.galley.text().trim().is_empty() {
                    continue;
                }
                let r = t.visual_bounding_rect();
                assert!(
                    r.min.x.is_finite()
                        && r.max.x.is_finite()
                        && r.min.y.is_finite()
                        && r.max.y.is_finite(),
                    "Non-finite text rect in {lang:?}: {r:?}"
                );
            }
        }
    }
    drop(store);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

// ---------------------------------------------------------------------------
// V6.4.1 Precision & Stability Hotfix — Focus-Aware Gameplay, Charts & Safety
// ---------------------------------------------------------------------------

fn make_v641_sample(time_s: f64, ft_ms: f64, focus_state: GameFocusState) -> FrameSample {
    FrameSample {
        time_s,
        frame_time_ms: ft_ms,
        fps: if ft_ms > 0.0 { 1000.0 / ft_ms } else { 0.0 },
        display_latency_ms: Some(ft_ms),
        gpu_active_ms: Some(ft_ms * 0.72),
        dropped: Some(false),
        application: "cod.exe".into(),
        process_id: Some(7777),
        present_mode: Some("Hardware: Independent Flip".into()),
        swap_chain_address: Some("0xCAFE0001".into()),
        displayed_time_ms: Some(ft_ms),
        focus_state,
    }
}

#[test]
fn test_v641_stable_30fps_background_or_lobby_capture() {
    let mut steady_lobby = Vec::new();
    let mut t = 0.0_f64;
    for _ in 0..360 {
        steady_lobby.push(make_v641_sample(t, 33.333, GameFocusState::Foreground));
        t += 0.033_333;
    }
    let lobby_sum = summarize_frames(&steady_lobby, true);
    assert_eq!(
        lobby_sum.pacing_regime,
        FramePacingRegime::StableLowFpsCapOrLobby
    );
    assert_eq!(lobby_sum.stutter_episode_count, 0);
    assert_eq!(lobby_sum.confirmed_focused_stutter_count, 0);
    assert_eq!(
        lobby_sum.overall_stutter_classification,
        StutterClassification::StableLowFpsPacing
    );

    let bg_capped: Vec<FrameSample> = (0..360)
        .map(|i| make_v641_sample(i as f64 * 0.033_333, 33.333, GameFocusState::Background))
        .collect();
    let filtered = filter_focused_gameplay_samples(&bg_capped, None, None);
    assert!(filtered.kept_samples.is_empty());
    assert_eq!(filtered.background_frames_excluded, 360);
    assert!(filtered.excluded_background_time_s > 11.5);
    assert_eq!(filtered.transition_frames_excluded, 0);

    let bg_sum = summarize_frames(&bg_capped, true);
    assert_eq!(bg_sum.confirmed_focused_stutter_count, 0);
    assert_eq!(bg_sum.background_cap_episode_count, 1);
    assert_eq!(
        bg_sum.overall_stutter_classification,
        StutterClassification::BackgroundFpsCap
    );
}

#[test]
fn test_v641_smooth_200fps_focused_gameplay() {
    let mut samples = Vec::new();
    let mut t = 0.0_f64;
    for i in 0..600 {
        let jitter = if i % 3 == 0 {
            4.85
        } else if i % 3 == 1 {
            5.0
        } else {
            5.15
        };
        samples.push(make_v641_sample(t, jitter, GameFocusState::Foreground));
        t += jitter / 1000.0;
    }

    let filtered = filter_focused_gameplay_samples(&samples, None, None);
    assert_eq!(filtered.kept_samples.len(), 600);
    assert_eq!(filtered.transition_frames_excluded, 0);
    assert_eq!(filtered.background_frames_excluded, 0);

    let summary = summarize_frames(&filtered.kept_samples, true);
    assert!(summary.avg_fps >= 195.0 && summary.avg_fps <= 205.0);
    assert!(summary.low_1_pct_fps.expect("1% low") >= 190.0);
    assert_eq!(summary.stutter_episode_count, 0);
    assert_eq!(summary.confirmed_focused_stutter_count, 0);
    assert_eq!(summary.pacing_regime, FramePacingRegime::SmoothHighRefresh);
}

#[test]
fn test_v641_alt_tab_transition_4_to_30_fps_excluded_from_focused_gameplay() {
    let target = TrackedGameIdentity {
        pid: 7777,
        name: "cod.exe".into(),
        start_time_secs: 1_700_000_000,
        exe_path: r"C:\Games\cod.exe".into(),
    };
    let mut tl = FocusTimeline::new_for_identity(target, 1.5);
    tl.record_relative_transition(0.0, GameFocusState::Foreground, Some(7777));
    tl.record_relative_transition(5.0, GameFocusState::Background, Some(1234));
    tl.record_relative_transition(10.0, GameFocusState::Foreground, Some(7777));

    let mut samples = Vec::new();
    let mut t = 0.0_f64;
    // 0..4.5s smooth 160 FPS foreground, then pre-transition hitch at 4.85s, Alt+Tab out (250ms),
    // 30 FPS background cap (5.25..10.0s), Alt+Tab return cooldown (10.0..11.5s) with 257.59ms hitch,
    // then 11.5..20.0s smooth 160 FPS foreground.
    while t < 20.0 {
        let ft = if (4.84..4.86).contains(&t) {
            190.0
        } else if (5.0..5.26).contains(&t) {
            250.0
        } else if (5.26..10.0).contains(&t) {
            33.333
        } else if (10.0..10.26).contains(&t) {
            257.59
        } else if (10.26..11.5).contains(&t) {
            28.0
        } else {
            6.25
        };
        samples.push(make_v641_sample(t, ft, GameFocusState::Unknown));
        t += ft / 1000.0;
    }
    tl.annotate_samples(&mut samples);

    let full_summary = summarize_frames(&samples, true);
    assert!(
        full_summary.worst_frame_time_ms >= 257.0,
        "full session retains worst transition spike"
    );
    assert!(
        full_summary.low_1_pct_fps.unwrap_or(999.0) < 60.0,
        "full session 1% low is dragged down by Alt+Tab transitions"
    );

    let filtered = filter_focused_gameplay_samples(&samples, Some(&tl), None);
    assert!(filtered.transition_frames_excluded > 0);
    assert!(filtered.excluded_transition_time_s > 1.2);
    assert!(filtered.background_frames_excluded > 0);
    assert!(filtered.excluded_background_time_s > 3.5);
    assert!(filtered
        .kept_samples
        .iter()
        .all(|s| s.focus_state == GameFocusState::Foreground));

    let focused_summary = summarize_frames(&filtered.kept_samples, true);
    assert!(
        focused_summary.avg_fps >= 150.0,
        "focused avg FPS={} expected >=150",
        focused_summary.avg_fps
    );
    assert!(
        focused_summary.low_1_pct_fps.unwrap_or(0.0) >= 150.0,
        "focused 1% low={:?} expected >=150",
        focused_summary.low_1_pct_fps
    );
    assert_eq!(focused_summary.confirmed_focused_stutter_count, 0);
}

#[test]
fn test_v641_real_stutter_while_game_is_foreground() {
    let target = TrackedGameIdentity {
        pid: 7777,
        name: "cod.exe".into(),
        start_time_secs: 1_700_000_000,
        exe_path: r"C:\Games\cod.exe".into(),
    };
    let t0 = 1_700_000_100_000_i64;
    let mut samples = Vec::new();
    let mut t = 0.0_f64;
    let mut injected = false;
    while t < 18.0 {
        let ft = if !injected && t >= 9.5 {
            injected = true;
            185.0
        } else {
            6.25
        };
        samples.push(make_v641_sample(t, ft, GameFocusState::Foreground));
        t += ft / 1000.0;
    }

    let filtered = filter_focused_gameplay_samples(&samples, None, None);
    assert_eq!(filtered.kept_samples.len(), samples.len());
    assert_eq!(filtered.transition_frames_excluded, 0);
    assert_eq!(filtered.background_frames_excluded, 0);

    let summary = summarize_frames(&filtered.kept_samples, true);
    assert!(
        summary.confirmed_focused_stutter_count >= 1,
        "real foreground hitch must be confirmed"
    );
    let first_ep = &summary.stutter_episodes[0];
    assert_eq!(
        first_ep.classification,
        StutterClassification::ConfirmedFocusedGameplayStutter
    );
    assert_eq!(first_ep.focus_state, GameFocusState::Foreground);

    let telemetry = vec![
        make_frame(t0 + 8_000, 45.0, Some(68), 35.0),
        make_frame(t0 + 9_500, 96.0, Some(99), 88.0),
        make_frame(t0 + 11_000, 48.0, Some(70), 36.0),
    ];
    let correlated =
        correlate_episodes_with_telemetry(&summary.stutter_episodes, &telemetry, Some(t0), &target);
    assert_eq!(correlated.len(), summary.stutter_episodes.len());
    assert_eq!(
        correlated[0].status,
        SpikeCorrelationStatus::MatchedTelemetry
    );
}

#[test]
fn test_v641_multiple_focus_changes_and_manual_segment_intersection() {
    let target = TrackedGameIdentity {
        pid: 7777,
        name: "cod.exe".into(),
        start_time_secs: 1_700_000_000,
        exe_path: r"C:\Games\cod.exe".into(),
    };
    let mut tl = FocusTimeline::new_for_identity(target, 1.5);
    tl.record_relative_transition(0.0, GameFocusState::Foreground, Some(7777));
    tl.record_relative_transition(6.0, GameFocusState::Background, Some(2222));
    tl.record_relative_transition(8.0, GameFocusState::Foreground, Some(7777));
    tl.record_relative_transition(14.0, GameFocusState::Background, Some(2222));
    tl.record_relative_transition(15.5, GameFocusState::Foreground, Some(7777));

    let mut samples = Vec::new();
    let mut t = 0.0_f64;
    while t <= 22.0 {
        samples.push(make_v641_sample(t, 10.0, GameFocusState::Unknown));
        t += 0.01;
    }
    tl.annotate_samples(&mut samples);

    let manual = GameplaySegmentWindow {
        start_time_s: 2.0,
        end_time_s: Some(18.0),
        transition_cooldown_s: 1.5,
        active: true,
    };

    let filtered = filter_focused_gameplay_samples(&samples, Some(&tl), Some(&manual));
    assert!(filtered.transition_frames_excluded > 0);
    assert!(filtered.background_frames_excluded > 0);
    assert!(filtered
        .kept_samples
        .iter()
        .all(|s| s.time_s >= 3.5 && s.time_s <= 18.0));
    assert!(filtered
        .kept_samples
        .iter()
        .all(|s| s.focus_state == GameFocusState::Foreground));

    use pc_detective_x::diagnostics::game_perf::filter_gameplay_segment_samples_with_duration;
    let (gp_kept, gp_tr, gp_tr_s) =
        filter_gameplay_segment_samples_with_duration(&samples, &manual);
    assert!(gp_tr >= 145);
    assert!(gp_tr_s >= 1.4);
    assert!(gp_kept.iter().all(|s| s.time_s >= 3.5 && s.time_s <= 18.0));
}

#[test]
fn test_v641_missing_foreground_samples_fallback() {
    use pc_detective_x::diagnostics::game_perf::FrameStatsSummary;
    let unknown_samples: Vec<FrameSample> = (0..120)
        .map(|i| make_v641_sample(i as f64 * 0.01, 10.0, GameFocusState::Unknown))
        .collect();
    let filtered = filter_focused_gameplay_samples(&unknown_samples, None, None);
    assert_eq!(filtered.kept_samples.len(), 120);
    assert_eq!(filtered.unknown_focus_frames, 120);
    assert_eq!(filtered.transition_frames_excluded, 0);
    assert_eq!(filtered.background_frames_excluded, 0);

    let full_sum = summarize_frames(&unknown_samples, true);
    let empty_focused = FrameStatsSummary::default();

    let (chosen, _, seg_waiting) = GameDetectiveState::select_display_summary(
        AnalysisScope::FocusedGameplay,
        &full_sum,
        None,
        Some(&empty_focused),
    );
    assert!(
        seg_waiting,
        "when focused subset has 0 samples yet, UI flags seg_waiting while falling back safely"
    );
    assert_eq!(
        chosen.frame_count, full_sum.frame_count,
        "when focused subset has 0 samples, display selector falls back cleanly"
    );

    let (chosen_none, _, waiting_none) = GameDetectiveState::select_display_summary(
        AnalysisScope::FocusedGameplay,
        &full_sum,
        None,
        None,
    );
    assert!(!waiting_none);
    assert_eq!(chosen_none.frame_count, full_sum.frame_count);

    let (compare_primary, compare_secondary, compare_waiting) =
        GameDetectiveState::select_display_summary(
            AnalysisScope::CompareBoth,
            &full_sum,
            Some(&full_sum),
            Some(&full_sum),
        );
    assert!(!compare_waiting);
    assert_eq!(compare_primary.frame_count, full_sum.frame_count);
    assert!(compare_secondary.is_some());
}

#[test]
fn test_v641_plot_bounds_never_negative_and_never_empty() {
    for (raw, ceil) in [
        (0.0, 10.0),
        (-25.0, 10.0),
        (f64::NAN, 100.0),
        (f64::INFINITY, 100.0),
        (257.59, 25.0),
    ] {
        let up = compute_non_negative_y_upper(raw, ceil);
        assert!(
            up.is_finite() && up >= ceil && up > 0.0,
            "raw={raw} -> {up}"
        );
    }

    // Telemetry + active window
    let (x0, x1) = compute_synchronized_game_x_bounds(Some((100.0, 160.0)), None, Some(60));
    assert!(x0.is_finite() && x1.is_finite() && x1 > x0);

    // Stopped PresentMon capture (frames at 0..45s) with telemetry continuing at 500..560s
    let (fx0, fx1) =
        compute_synchronized_game_x_bounds(Some((500.0, 560.0)), Some((0.0, 45.0)), Some(30));
    assert!(fx0.is_finite() && fx1.is_finite() && fx1 > fx0);

    // Degenerate identical bounds never collapse to zero width
    let (dx0, dx1) = compute_synchronized_game_x_bounds(Some((12.0, 12.0)), None, None);
    assert!(dx1 > dx0);
}

#[test]
fn test_v641_process_switching_and_pid_reuse_resets_focus_timeline() {
    let cod = TrackedGameIdentity {
        pid: 7777,
        name: "cod.exe".into(),
        start_time_secs: 1_700_000_000,
        exe_path: r"C:\Games\cod.exe".into(),
    };
    let anchor = 1_700_000_050_000_i64;
    let mut tl = FocusTimeline::new_for_identity(cod.clone(), 1.5);
    tl.set_capture_anchor_unix_ms(anchor);

    assert_eq!(
        tl.observe_foreground_pid(&cod, true, Some(7777), anchor + 200, Some(anchor)),
        GameFocusState::Foreground
    );
    // Switch foreground to browser -> enters brief exit transition cooldown, then Background
    assert_eq!(
        tl.observe_foreground_pid(&cod, true, Some(2048), anchor + 500, Some(anchor)),
        GameFocusState::TransitionCooldown
    );
    assert_eq!(
        tl.observe_foreground_pid(&cod, true, Some(2048), anchor + 1_300, Some(anchor)),
        GameFocusState::Background
    );
    // Return to game -> enters return transition cooldown, then steady Foreground after 1.5s
    assert_eq!(
        tl.observe_foreground_pid(&cod, true, Some(7777), anchor + 2_000, Some(anchor)),
        GameFocusState::TransitionCooldown
    );
    assert_eq!(
        tl.observe_foreground_pid(&cod, true, Some(7777), anchor + 3_700, Some(anchor)),
        GameFocusState::Foreground
    );
    // PID reuse / identity unverified alive: same PID 7777 must NOT map as Foreground
    assert_eq!(
        tl.observe_foreground_pid(&cod, false, Some(7777), anchor + 4_000, Some(anchor)),
        GameFocusState::Unknown
    );

    use pc_detective_x::diagnostics::game_perf::FrameStatsSummary;
    let mut ui_state = GameDetectiveState {
        focus_timeline: tl,
        focused_summary_cache: Some(FrameStatsSummary::default()),
        ..Default::default()
    };
    ui_state.clear_capture_and_focus_state(true);
    assert!(ui_state.focus_timeline.transitions.is_empty());
    assert!(ui_state.focus_timeline.intervals.is_empty());
    assert_eq!(
        ui_state.focus_timeline.current_state,
        GameFocusState::Unknown
    );
    assert!(ui_state.focused_summary_cache.is_none());
}

#[test]
fn test_v641_arabic_and_english_labels_for_focus_and_classifications() {
    let has_arabic = |s: &str| s.chars().any(|c| ('\u{0600}'..='\u{06FF}').contains(&c));

    for st in [
        GameFocusState::Unknown,
        GameFocusState::Foreground,
        GameFocusState::Background,
        GameFocusState::TransitionCooldown,
    ] {
        let en = st.label(Language::English);
        let ar = st.label(Language::Arabic);
        assert!(!en.trim().is_empty());
        assert!(
            has_arabic(ar),
            "Arabic focus label missing Arabic text: {ar}"
        );
    }

    for scope in AnalysisScope::ALL {
        let en = scope.label(Language::English);
        let ar = scope.label(Language::Arabic);
        assert!(!en.trim().is_empty());
        assert!(
            has_arabic(ar),
            "Arabic scope label missing Arabic text: {ar}"
        );
    }

    for cls in StutterClassification::ALL {
        let en_l = cls.label(Language::English);
        let ar_l = cls.label(Language::Arabic);
        let en_e = cls.explanation(Language::English);
        let ar_e = cls.explanation(Language::Arabic);
        assert!(!en_l.trim().is_empty() && !en_e.trim().is_empty());
        assert!(has_arabic(ar_l), "Arabic classification label: {ar_l}");
        assert!(
            has_arabic(ar_e),
            "Arabic classification explanation: {ar_e}"
        );
    }
}

#[test]
fn test_v641_presentmon_provider_lifecycle_and_safe_mode_preserved() {
    let _iso = IsolatedDataDirGuard::new("v641_pm_lifecycle");
    let discovered = discover_presentmon_candidates();
    assert!(!discovered.is_empty());
    let bundled = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tools")
        .join("PresentMon")
        .join("PresentMon-2.6.0-x64.exe");
    use pc_detective_x::diagnostics::game_perf::build_presentmon_command_args;
    let info = validate_presentmon_provider(&bundled).expect("bundled PresentMon 2.6.0 valid");
    let args = build_presentmon_command_args(&info, 7777, "PCDX_TEST_SESSION");
    assert!(args.contains(&"--process_id".to_owned()));
    assert!(args.contains(&"--output_stdout".to_owned()));
    assert!(args.contains(&"--no_console_stats".to_owned()));
    assert!(args.contains(&"--terminate_on_proc_exit".to_owned()));
    assert!(args.contains(&"--session_name".to_owned()));

    let mut s = AppSettings::default();
    assert!((s.focus_transition_cooldown_s - 3.0).abs() < 1e-6);
    assert!((s.sanitized_focus_transition_cooldown_s() - 3.0).abs() < 1e-6);

    s.focus_transition_cooldown_s = 0.05;
    assert!((s.sanitized_focus_transition_cooldown_s() - 0.2).abs() < 1e-6);
    s.focus_transition_cooldown_s = 42.0;
    assert!((s.sanitized_focus_transition_cooldown_s() - 10.0).abs() < 1e-6);
    s.focus_transition_cooldown_s = f64::NAN;
    assert!((s.sanitized_focus_transition_cooldown_s() - 3.0).abs() < 1e-6);

    s.safe_mode = true;
    assert!(s.effective_safe_mode());
}

// ---------------------------------------------------------------------------
// V6.5 Complete UI/UX Redesign, Scope Isolation & Diagnostic Clarity Tests
// ---------------------------------------------------------------------------

#[test]
fn test_v65_scope_isolation_and_no_cross_scope_mislabeling() {
    use pc_detective_x::diagnostics::game_perf::FrameStatsSummary;

    assert_eq!(UiViewMode::default(), UiViewMode::Simple);
    assert_eq!(AppSettings::default().view_mode, UiViewMode::Simple);

    let cod = TrackedGameIdentity {
        pid: 18420,
        name: "cod.exe".into(),
        start_time_secs: 1_760_000_123,
        exe_path: r"C:\Games\cod.exe".into(),
    };
    let mut tl = FocusTimeline::new_for_identity(cod, 1.5);
    tl.record_relative_transition(0.0, GameFocusState::Foreground, Some(18420));
    tl.record_relative_transition(4.0, GameFocusState::Background, Some(404));
    tl.record_relative_transition(7.0, GameFocusState::Foreground, Some(18420));

    let mut samples = Vec::new();
    let mut t = 0.0_f64;
    // 0..4s: Foreground ~160 FPS (6.25ms)
    for _ in 0..640 {
        if t >= 3.99 {
            break;
        }
        samples.push(make_v641_sample(t, 6.25, GameFocusState::Foreground));
        t += 0.00625;
    }
    // 4..7s: Background cap @ 30 FPS (33.33ms)
    t = 4.02;
    for _ in 0..88 {
        if t >= 6.95 {
            break;
        }
        samples.push(make_v641_sample(t, 33.333, GameFocusState::Background));
        t += 0.03333;
    }
    // 7..16s: Foreground ~150 FPS (6.67ms) with 1 genuine severe stutter @ t=11.0s
    t = 7.05;
    for i in 0..1300 {
        let in_stutter = t >= 11.0 && i % 320 < 4 && t < 11.4;
        let ft = if in_stutter { 82.0 } else { 6.67 };
        samples.push(make_v641_sample(t, ft, GameFocusState::Foreground));
        t += ft / 1000.0;
    }
    tl.annotate_samples(&mut samples);

    let thr = FrameSpikeThresholds::default();
    let full_sum = summarize_frames(&samples, true);
    let focused_only = filter_focused_gameplay_samples(&samples, Some(&tl), None);
    let focused_sum = summarize_frames(&focused_only.kept_samples, true);

    assert!(focused_only.kept_samples.len() < samples.len());
    assert!(focused_sum.avg_fps > full_sum.avg_fps);

    // State check: marking a narrower Manual Gameplay Segment (10s..13s) must NEVER alter
    // `focused_summary_cache`.
    let mut state = GameDetectiveState {
        focus_timeline: tl,
        analysis_scope: AnalysisScope::FocusedGameplay,
        frame_capture: FrameCaptureStatus::Available {
            source_name: "Test COD".into(),
            samples: samples.clone(),
            summary: Box::new(full_sum.clone()),
            has_dropped_column: true,
        },
        ..Default::default()
    };
    state.recompute_gameplay_summary(thr, Some(&samples));
    let before_focused = state
        .focused_summary_cache
        .clone()
        .expect("focused summary present");

    state.gameplay_segment = Some(GameplaySegmentWindow {
        start_time_s: 10.0,
        end_time_s: Some(13.0),
        transition_cooldown_s: 1.5,
        active: false,
    });
    state.recompute_gameplay_summary(thr, Some(&samples));
    let after_focused = state
        .focused_summary_cache
        .clone()
        .expect("focused summary still present");
    let manual_gp = state
        .gameplay_summary_cache
        .clone()
        .expect("manual gameplay segment summary present");

    assert_eq!(before_focused.frame_count, after_focused.frame_count);
    assert!((before_focused.avg_fps - after_focused.avg_fps).abs() < 1e-6);
    assert!(manual_gp.frame_count < after_focused.frame_count);

    // Selecting GameplayOnly when no manual segment exists must NEVER return FocusedGameplay data.
    let (sel_none, gp_opt, waiting) = GameDetectiveState::select_display_summary(
        AnalysisScope::GameplayOnly,
        &full_sum,
        None,
        Some(&after_focused),
    );
    assert!(gp_opt.is_none());
    assert!(waiting);
    assert_eq!(sel_none.frame_count, full_sum.frame_count);
    assert_eq!(
        GameDetectiveState::effective_display_scope(
            AnalysisScope::GameplayOnly,
            None,
            Some(&after_focused)
        ),
        AnalysisScope::FullSession
    );

    // Selecting FocusedGameplay when focused cache has 0 frames must fall back cleanly to FullSession.
    let zero_focused = FrameStatsSummary::default();
    assert_eq!(
        GameDetectiveState::effective_display_scope(
            AnalysisScope::FocusedGameplay,
            None,
            Some(&zero_focused)
        ),
        AnalysisScope::FullSession
    );
}

#[test]
fn test_v65_stutter_episode_count_agreement_across_views() {
    let cod = TrackedGameIdentity {
        pid: 18420,
        name: "cod.exe".into(),
        start_time_secs: 1_760_000_123,
        exe_path: r"C:\Games\cod.exe".into(),
    };
    let mut tl = FocusTimeline::new_for_identity(cod.clone(), 1.5);
    tl.record_relative_transition(0.0, GameFocusState::Foreground, Some(18420));
    tl.record_relative_transition(4.0, GameFocusState::Background, Some(404));
    tl.record_relative_transition(7.0, GameFocusState::Foreground, Some(18420));

    let mut samples = Vec::new();
    let mut t = 0.0_f64;
    for _ in 0..600 {
        samples.push(make_v641_sample(t, 6.25, GameFocusState::Foreground));
        t += 0.00625;
    }
    // Alt+Tab hitch + background slow interval
    samples.push(make_v641_sample(
        4.1,
        140.0,
        GameFocusState::TransitionCooldown,
    ));
    t = 4.3;
    for _ in 0..80 {
        samples.push(make_v641_sample(t, 33.33, GameFocusState::Background));
        t += 0.0333;
    }
    // Post-return focused steady gameplay with 1 real gameplay stutter burst at t=11.0s
    t = 8.6;
    for i in 0..1000 {
        let is_stutter = (11.0..=11.35).contains(&t) && i % 2 == 0;
        let ft = if is_stutter { 92.0 } else { 6.5 };
        samples.push(make_v641_sample(t, ft, GameFocusState::Foreground));
        t += ft / 1000.0;
    }
    tl.annotate_samples(&mut samples);

    let full_sum = summarize_frames(&samples, true);
    let focused_kept = filter_focused_gameplay_samples(&samples, Some(&tl), None).kept_samples;
    let focused_sum = summarize_frames(&focused_kept, true);
    let manual_seg = GameplaySegmentWindow {
        start_time_s: 9.0,
        end_time_s: Some(13.0),
        transition_cooldown_s: 1.5,
        active: false,
    };
    let (manual_kept, _) = filter_gameplay_segment_samples(&samples, &manual_seg);
    let manual_sum = summarize_frames(&manual_kept, true);

    assert_eq!(
        focused_sum.confirmed_gameplay_stutter_count(),
        focused_sum.confirmed_focused_stutter_count
    );
    assert!(focused_sum.confirmed_gameplay_stutter_count() >= 1);
    assert_eq!(
        focused_sum.non_gameplay_episode_count(),
        focused_sum
            .stutter_episode_count
            .saturating_sub(focused_sum.confirmed_focused_stutter_count)
    );

    let focused_lbl_en =
        focused_sum.format_stutter_count_label(AnalysisScope::FocusedGameplay, Language::English);
    let focused_lbl_ar =
        focused_sum.format_stutter_count_label(AnalysisScope::FocusedGameplay, Language::Arabic);
    assert!(focused_lbl_en.contains("confirmed"));
    assert!(!focused_lbl_ar.trim().is_empty());

    let narrative = focused_sum.plain_stutter_narrative(true, &[], Language::English);
    assert!(!narrative.trim().is_empty());

    let tmp_dir = std::env::temp_dir().join("pcdx_v65_report_agree");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let json_p = tmp_dir.join("v65_scoped.json");
    let html_p = tmp_dir.join("v65_scoped.html");

    let sess = GameSession::start(cod, 1_760_000_200_000);
    export_game_performance_report_scoped(
        &json_p,
        &html_p,
        Language::English,
        LiveCaptureState::Capturing,
        "Live PresentMon 2.6.0 (cod.exe)",
        Some(&sess),
        Some(&full_sum),
        Some(&focused_sum),
        Some(&manual_sum),
        &[],
        &[],
        None,
        true,
    )
    .expect("scoped report export succeeds");

    let json_val: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&json_p).unwrap()).unwrap();
    assert!(json_val.get("frame_summary").is_some());
    assert!(json_val.get("focused_gameplay_summary").is_some());
    assert!(json_val.get("gameplay_summary").is_some());
    let json_foc_confirmed = json_val["focused_gameplay_summary"]["confirmed_focused_stutter_count"]
        .as_u64()
        .unwrap() as usize;
    assert_eq!(
        json_foc_confirmed,
        focused_sum.confirmed_gameplay_stutter_count()
    );

    let html = std::fs::read_to_string(&html_p).unwrap();
    assert!(html.contains(&focused_lbl_en));
    assert!(html.contains("Focused Gameplay (Automatic, Foreground Window Only)"));
    assert!(html.contains("Full Session (All Frames) — FPS & Frame-Time Summary"));
    assert!(html.contains("Manual Gameplay Segment"));

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_v65_simple_and_advanced_view_all_15_tabs_and_dpi_matrix() {
    let _iso = IsolatedDataDirGuard::new("v65_15_tabs");
    let tmp_dir = std::env::temp_dir().join("pcdx_v65_ui_matrix");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let db_path = tmp_dir.join("ui_matrix.db");
    let store = std::sync::Arc::new(TelemetryStore::open(&db_path).expect("open store"));

    let assert_valid_frame =
        |app: &mut PcDetectiveApp, size: egui::Vec2, ppp: f32, lang_chk: Language, label: &str| {
            let ctx = egui::Context::default();
            configure_workstation_theme_and_fonts(&ctx);
            let raw_input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                viewports: [(
                    egui::ViewportId::ROOT,
                    egui::ViewportInfo {
                        native_pixels_per_point: Some(ppp),
                        ..Default::default()
                    },
                )]
                .into_iter()
                .collect(),
                ..Default::default()
            };
            let out = ctx.run(raw_input, |ctx| {
                ctx.set_pixels_per_point(ppp);
                app.render_ui_frame_for_test(ctx);
            });
            assert!(!out.shapes.is_empty(), "No shapes produced for {label}");
            for s in &out.shapes {
                if let egui::epaint::Shape::Text(t) = &s.shape {
                    let txt = t.galley.text();
                    if txt.trim().is_empty() {
                        continue;
                    }
                    let r = t.visual_bounding_rect();
                    assert!(
                        r.min.x.is_finite()
                            && r.max.x.is_finite()
                            && r.min.y.is_finite()
                            && r.max.y.is_finite(),
                        "Non-finite text rect for {label}: {r:?}"
                    );
                    if lang_chk == Language::Arabic {
                        let base_ar_letters = txt
                            .chars()
                            .filter(|c| ('\u{0621}'..='\u{064A}').contains(c))
                            .count();
                        let has_pres_form =
                            txt.chars().any(|c| ('\u{FE70}'..='\u{FEFC}').contains(&c));
                        assert!(
                        base_ar_letters < 2 || has_pres_form,
                        "Unshaped logical Arabic leaked into raw egui widget for {label}: {txt:?}"
                    );
                    }
                }
            }
        };

    for lang in [Language::English, Language::Arabic] {
        for view_mode in [UiViewMode::Simple, UiViewMode::Advanced] {
            let mut app = PcDetectiveApp::new_headless_for_test(
                store.clone(),
                AppSettings::default(),
                Vec::new(),
                Vec::new(),
                None,
                ScreenTab::GamePerformanceDetective,
            );
            app.apply_tab15_demo_mode(lang);
            let cfg = AppSettings {
                language: lang,
                view_mode,
                presentmon_live_capture_enabled: true,
                ..Default::default()
            };
            app.set_settings_for_test(cfg);

            for tab in ScreenTab::all() {
                app.set_active_tab_for_test(*tab);
                assert_valid_frame(
                    &mut app,
                    egui::vec2(1440.0, 900.0),
                    1.0,
                    lang,
                    &format!("{lang:?}/{view_mode:?}/{tab:?}"),
                );
            }

            // Matrix check across Windows resolutions & DPI scaling for Tab 1 & Tab 15
            for tab in [
                ScreenTab::CommandCenter,
                ScreenTab::GamePerformanceDetective,
            ] {
                app.set_active_tab_for_test(tab);
                for (w, h) in [
                    (1280.0f32, 720.0f32),
                    (1366.0, 768.0),
                    (1600.0, 900.0),
                    (1920.0, 1080.0),
                ] {
                    for ppp in [1.0f32, 1.25, 1.5] {
                        assert_valid_frame(
                            &mut app,
                            egui::vec2(w, h),
                            ppp,
                            lang,
                            &format!("{lang:?}/{view_mode:?}/{tab:?}@{w}x{h}@{ppp}"),
                        );
                    }
                }
            }
        }
    }

    drop(store);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_v66_tab15_six_subpages_isolation_and_labels_en_ar() {
    let _iso = IsolatedDataDirGuard::new("v66_subpages");
    use pc_detective_x::ui::i18n::shape_arabic_for_egui;
    use pc_detective_x::ui::locale_catalog::TextKey;

    let tmp_dir = std::env::temp_dir().join("pcdx_v66_subpages_iso");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let db_path = tmp_dir.join("subpages_iso.db");
    let store = std::sync::Arc::new(TelemetryStore::open(&db_path).expect("open store"));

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
    let expected_vis = |lang: Language, logical: &str| -> String {
        match lang {
            Language::English => strip_isolates(logical),
            Language::Arabic => strip_isolates(&shape_arabic_for_egui(logical)),
        }
    };
    let render_text = |app: &mut PcDetectiveApp| -> String {
        let ctx = egui::Context::default();
        configure_workstation_theme_and_fonts(&ctx);
        let raw_input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1440.0, 2200.0),
            )),
            ..Default::default()
        };
        let out = ctx.run(raw_input, |ctx| app.render_ui_frame_for_test(ctx));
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

    for lang in [Language::English, Language::Arabic] {
        let mut app = PcDetectiveApp::new_headless_for_test(
            store.clone(),
            AppSettings {
                language: lang,
                view_mode: UiViewMode::Simple,
                presentmon_live_capture_enabled: true,
                ..Default::default()
            },
            Vec::new(),
            Vec::new(),
            None,
            ScreenTab::GamePerformanceDetective,
        );
        app.apply_tab15_demo_mode(lang);

        let sel_marker = expected_vis(lang, TextKey::GameSessionSelectorTitle.logical(lang));
        let fps_marker = expected_vis(
            lang,
            if lang == Language::Arabic {
                "قياس حي أثناء التركيز"
            } else {
                "Live foreground gameplay"
            },
        );
        let stutter_marker = expected_vis(
            lang,
            if lang == Language::Arabic {
                "تفسير ذكي للتقطيع وسلاسة اللعب"
            } else {
                "Smart Stutter & Pacing Explanation"
            },
        );
        let hw_marker = expected_vis(lang, TextKey::GameTimelineTitle.logical(lang));
        let crash_marker = expected_vis(lang, TextKey::GameManualSnapshotTitle.logical(lang));
        let summary_marker = expected_vis(lang, TextKey::GameSessionSummaryTitle.logical(lang));

        let all_markers = [
            (GameSubPage::GameSelection, &sel_marker),
            (GameSubPage::LiveFpsMonitor, &fps_marker),
            (GameSubPage::GameplayAndStutters, &stutter_marker),
            (GameSubPage::HardwareCorrelation, &hw_marker),
            (GameSubPage::CrashAndFreezeAnalysis, &crash_marker),
            (GameSubPage::SessionSummaryAndReports, &summary_marker),
        ];

        for &(target_sub, expected_marker) in &all_markers {
            app.game_detective_mut_for_test().active_subpage = target_sub;
            let text = render_text(&mut app);
            assert!(
                text.contains(expected_marker),
                "Expected marker for {target_sub:?} in {lang:?}"
            );
            for &(other_sub, other_marker) in &all_markers {
                if other_sub != target_sub {
                    assert!(
                        !text.contains(other_marker),
                        "Subpage {target_sub:?} leaked content from {other_sub:?} in {lang:?}"
                    );
                }
            }
        }

        // Verify Simple View hides raw PID and start_time in GameSelection, while Advanced shows them
        app.game_detective_mut_for_test().active_subpage = GameSubPage::GameSelection;
        app.set_settings_for_test(AppSettings {
            language: lang,
            view_mode: UiViewMode::Simple,
            presentmon_live_capture_enabled: true,
            ..Default::default()
        });
        let simple_sel = render_text(&mut app);
        assert!(
            !simple_sel.contains("PID 18420") && !simple_sel.contains("start_time="),
            "Simple View must hide PID & start_time in GameSelection ({lang:?})"
        );

        app.set_settings_for_test(AppSettings {
            language: lang,
            view_mode: UiViewMode::Advanced,
            presentmon_live_capture_enabled: true,
            ..Default::default()
        });
        let adv_sel = render_text(&mut app);
        assert!(
            adv_sel.contains("PID 18420") && adv_sel.contains("start_time="),
            "Advanced View must expose PID & start_time in GameSelection ({lang:?})"
        );
    }

    drop(store);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_v66_capture_continuity_and_state_persistence_across_subpages() {
    let _iso = IsolatedDataDirGuard::new("v66_continuity");
    let tmp_dir = std::env::temp_dir().join("pcdx_v66_continuity");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let db_path = tmp_dir.join("continuity.db");
    let store = std::sync::Arc::new(TelemetryStore::open(&db_path).expect("open store"));

    let mut app = PcDetectiveApp::new_headless_for_test(
        store.clone(),
        AppSettings {
            language: Language::English,
            view_mode: UiViewMode::Simple,
            presentmon_live_capture_enabled: true,
            ..Default::default()
        },
        Vec::new(),
        Vec::new(),
        None,
        ScreenTab::GamePerformanceDetective,
    );
    app.apply_tab15_demo_mode(Language::English);
    {
        let gd = app.game_detective_mut_for_test();
        gd.live_capture_state = LiveCaptureState::Capturing;
    }

    let initial_sample_len = match &app.game_detective_mut_for_test().frame_capture {
        FrameCaptureStatus::Available { samples, .. } => samples.len(),
        _ => panic!("Expected demo FrameCaptureStatus::Available"),
    };
    let initial_pid = app
        .game_detective_mut_for_test()
        .active_session
        .as_ref()
        .expect("demo active session")
        .identity
        .pid;
    let initial_ep_idx = app.game_detective_mut_for_test().selected_episode_idx;
    let initial_seg = app.game_detective_mut_for_test().gameplay_segment.clone();

    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);
    for sub in GameSubPage::ALL {
        app.game_detective_mut_for_test().active_subpage = sub;
        let raw_input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1440.0, 900.0),
            )),
            ..Default::default()
        };
        let _ = ctx.run(raw_input, |ctx| app.render_ui_frame_for_test(ctx));

        let gd = app.game_detective_mut_for_test();
        assert_eq!(gd.live_capture_state, LiveCaptureState::Capturing);
        assert_eq!(
            gd.active_session.as_ref().map(|s| s.identity.pid),
            Some(initial_pid)
        );
        let cur_len = match &gd.frame_capture {
            FrameCaptureStatus::Available { samples, .. } => samples.len(),
            _ => panic!("Frame capture dropped when switching to {sub:?}"),
        };
        assert_eq!(cur_len, initial_sample_len);
        assert_eq!(gd.selected_episode_idx, initial_ep_idx);
        assert_eq!(gd.gameplay_segment, initial_seg);
    }

    drop(store);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_v66_grouped_sidebar_and_viewport_matrix() {
    let _iso = IsolatedDataDirGuard::new("v66_sidebar");
    use std::collections::HashSet;

    // Verify SidebarGroup::ALL partitions all 15 ScreenTab items cleanly with zero missing/dups
    let mut grouped_tabs = Vec::new();
    for group in SidebarGroup::ALL {
        assert!(!group.tabs().is_empty());
        grouped_tabs.extend_from_slice(group.tabs());
    }
    assert_eq!(grouped_tabs.len(), ScreenTab::all().len());
    let uniq: HashSet<ScreenTab> = grouped_tabs.iter().copied().collect();
    assert_eq!(uniq.len(), ScreenTab::all().len());
    for tab in ScreenTab::all() {
        assert!(uniq.contains(tab), "Missing {tab:?} from SidebarGroup::ALL");
    }

    let tmp_dir = std::env::temp_dir().join("pcdx_v66_matrix");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let db_path = tmp_dir.join("v66_matrix.db");
    let store = std::sync::Arc::new(TelemetryStore::open(&db_path).expect("open store"));

    let assert_frame_ok =
        |app: &mut PcDetectiveApp, size: egui::Vec2, ppp: f32, lang_chk: Language, tag: &str| {
            let ctx = egui::Context::default();
            configure_workstation_theme_and_fonts(&ctx);
            let raw_input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                viewports: [(
                    egui::ViewportId::ROOT,
                    egui::ViewportInfo {
                        native_pixels_per_point: Some(ppp),
                        ..Default::default()
                    },
                )]
                .into_iter()
                .collect(),
                ..Default::default()
            };
            let out = ctx.run(raw_input, |ctx| {
                ctx.set_pixels_per_point(ppp);
                app.render_ui_frame_for_test(ctx);
            });
            assert!(!out.shapes.is_empty(), "Empty frame shapes for {tag}");
            for s in &out.shapes {
                if let egui::epaint::Shape::Text(t) = &s.shape {
                    let txt = t.galley.text();
                    if txt.trim().is_empty() {
                        continue;
                    }
                    let r = t.visual_bounding_rect();
                    assert!(
                        r.min.x.is_finite()
                            && r.max.x.is_finite()
                            && r.min.y.is_finite()
                            && r.max.y.is_finite(),
                        "Non-finite text rect for {tag}: {r:?}"
                    );
                    if lang_chk == Language::Arabic {
                        let base_ar_letters = txt
                            .chars()
                            .filter(|c| ('\u{0621}'..='\u{064A}').contains(c))
                            .count();
                        let has_pres_form =
                            txt.chars().any(|c| ('\u{FE70}'..='\u{FEFC}').contains(&c));
                        assert!(
                            base_ar_letters < 2 || has_pres_form,
                            "Unshaped logical Arabic leaked in {tag}: {txt:?}"
                        );
                    }
                }
            }
        };

    for lang in [Language::English, Language::Arabic] {
        for compact in [false, true] {
            let mut app = PcDetectiveApp::new_headless_for_test(
                store.clone(),
                AppSettings {
                    language: lang,
                    view_mode: UiViewMode::Simple,
                    sidebar_compact: compact,
                    presentmon_live_capture_enabled: true,
                    ..Default::default()
                },
                Vec::new(),
                Vec::new(),
                None,
                ScreenTab::CommandCenter,
            );
            app.apply_tab15_demo_mode(lang);
            app.set_settings_for_test(AppSettings {
                language: lang,
                view_mode: UiViewMode::Simple,
                sidebar_compact: compact,
                presentmon_live_capture_enabled: true,
                ..Default::default()
            });

            for (w, h) in [
                (1280.0f32, 720.0f32),
                (1366.0, 768.0),
                (1600.0, 900.0),
                (1920.0, 1080.0),
            ] {
                for ppp in [1.0f32, 1.25, 1.5] {
                    app.set_active_tab_for_test(ScreenTab::CommandCenter);
                    assert_frame_ok(
                        &mut app,
                        egui::vec2(w, h),
                        ppp,
                        lang,
                        &format!("{lang:?}/compact={compact}/Tab1@{w}x{h}@{ppp}"),
                    );

                    app.set_active_tab_for_test(ScreenTab::GamePerformanceDetective);
                    for sub in GameSubPage::ALL {
                        app.game_detective_mut_for_test().active_subpage = sub;
                        assert_frame_ok(
                            &mut app,
                            egui::vec2(w, h),
                            ppp,
                            lang,
                            &format!("{lang:?}/compact={compact}/{sub:?}@{w}x{h}@{ppp}"),
                        );
                    }
                }
            }
        }
    }

    drop(store);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_v67_hardware_gauge_cards_and_detective_navigation() {
    let _iso = IsolatedDataDirGuard::new("v67_gauges");
    use pc_detective_x::ui::i18n::shape_arabic_for_egui;
    use pc_detective_x::ui::{hardware_gauge_card, GaugeMetricKind, HardwareGaugeCard};
    use pc_detective_x::windows::{HardwareInventory, StorageSmartHealth};

    let collect_rendered = |out: &egui::FullOutput| -> (Vec<String>, usize) {
        let mut texts = Vec::new();
        let mut polygons = 0usize;
        for s in &out.shapes {
            match &s.shape {
                egui::epaint::Shape::Text(t) => {
                    let txt = t.galley.text();
                    if !txt.trim().is_empty() {
                        texts.push(txt.to_owned());
                    }
                }
                egui::epaint::Shape::Path(p) if p.closed && p.points.len() == 4 => {
                    polygons += 1;
                }
                _ => {}
            }
        }
        (texts, polygons)
    };

    // 1. Direct HardwareGaugeCard rendering in EN and AR across available / warn / crit / N/A
    for lang in [Language::English, Language::Arabic] {
        for (kind, val, disp, caption) in [
            (
                GaugeMetricKind::CpuUtilization,
                Some(64.5f32),
                "64.5%",
                if lang == Language::Arabic {
                    "استهلاك المعالج"
                } else {
                    "CPU Usage"
                },
            ),
            (
                GaugeMetricKind::GpuTemperature,
                Some(82.0f32),
                "82°C",
                if lang == Language::Arabic {
                    "حرارة البطاقة"
                } else {
                    "GPU Temperature"
                },
            ),
            (
                GaugeMetricKind::PhysicalRamUsage,
                Some(96.0f32),
                "96.0%",
                if lang == Language::Arabic {
                    "استهلاك الذاكرة"
                } else {
                    "RAM Used"
                },
            ),
            (
                GaugeMetricKind::CpuTemperature,
                None,
                if lang == Language::Arabic {
                    "غير متاح"
                } else {
                    "Unavailable"
                },
                if lang == Language::Arabic {
                    "حرارة المعالج"
                } else {
                    "CPU Temperature"
                },
            ),
        ] {
            let ctx = egui::Context::default();
            configure_workstation_theme_and_fonts(&ctx);
            let raw_input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(520.0, 320.0),
                )),
                ..Default::default()
            };
            let title = if lang == Language::Arabic {
                "بطاقة اختبار"
            } else {
                "Hardware Metric"
            };
            let action = if lang == Language::Arabic {
                "← عرض التفاصيل"
            } else {
                "View Details →"
            };
            let secondary = vec![
                ("Clock", "2610 MHz".to_owned()),
                ("VRAM", "6.0/12.0 GB".to_owned()),
            ];
            let out = ctx.run(raw_input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    let spec = HardwareGaugeCard {
                        id_source: "unit_gauge_test",
                        category_icon: "[GPU]",
                        title,
                        hardware_model: "NVIDIA GeForce RTX 4070 Ti",
                        hardware_subtitle: "12.0 GB Dedicated VRAM",
                        metric_kind: kind,
                        value: val,
                        min_value: 0.0,
                        max_value: 100.0,
                        display_value: disp,
                        unit_label: if matches!(
                            kind,
                            GaugeMetricKind::CpuTemperature | GaugeMetricKind::GpuTemperature
                        ) {
                            "°C"
                        } else {
                            "%"
                        },
                        metric_caption: caption,
                        secondary_metrics: &secondary,
                        action_label: Some(action),
                        interactive: true,
                        ..Default::default()
                    };
                    hardware_gauge_card(ui, lang, &spec);
                });
            });
            let (texts, polygons) = collect_rendered(&out);
            assert!(
                polygons >= 24,
                "Expected 24 segmented arc polygons per gauge card, got {polygons}"
            );
            let joined = texts.join("\n");
            let expected_disp = match lang {
                Language::English => disp.to_owned(),
                Language::Arabic => shape_arabic_for_egui(disp),
            };
            assert!(
                joined.contains(&expected_disp),
                "Missing gauge display value {expected_disp:?} in {joined:?}"
            );
            if lang == Language::Arabic {
                for txt in &texts {
                    let base_ar = txt
                        .chars()
                        .filter(|c| ('\u{0621}'..='\u{064A}').contains(c))
                        .count();
                    let pres = txt.chars().any(|c| ('\u{FE70}'..='\u{FEFC}').contains(&c));
                    assert!(
                        base_ar < 2 || pres,
                        "Unshaped Arabic string in HardwareGaugeCard: {txt:?}"
                    );
                }
            }
        }
    }

    // 2. Command Center 2x2 Grid with real telemetry & storage separation
    let tmp_dir = std::env::temp_dir().join("pcdx_v67_gauge_nav");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let db_path = tmp_dir.join("v67_gauge.db");
    let store = std::sync::Arc::new(TelemetryStore::open(&db_path).expect("open store"));

    let inv = HardwareInventory {
        hostname: "WORKSTATION-V67".into(),
        os_version: "Windows 11 Pro".into(),
        cpu_brand: "AMD Ryzen 7 7800X3D".into(),
        physical_cores: 8,
        logical_cores: 16,
        motherboard_vendor: "ASUS".into(),
        motherboard_product: "ROG STRIX B650E".into(),
        bios_version: "2613".into(),
        bios_release_date: "2026-01-15".into(),
        is_elevated_admin: false,
    };

    let make_v67_frame = |gpu_temp: SourcedMetric<u32>,
                          gpu_util: SourcedMetric<u32>,
                          used_gb: u64,
                          avail_gb: u64| TelemetryFrame {
        timestamp_unix_ms: 1_763_000_000_000,
        uptime_secs: 4200,
        cpu_total_pct: 52.4,
        cpu_per_core_pct: vec![52.4; 16],
        cpu_frequency_mhz: 4850,
        cpu_temp_c: SourcedMetric::unavailable(
            SensorAvailability::KernelDriverRequired,
            "Direct CPU DTS MSR Sensor",
        ),
        gpu: GpuTelemetry {
            model_name: "NVIDIA GeForce RTX 4070 Ti".into(),
            utilization_pct: gpu_util,
            temperature_c: gpu_temp,
            vram_used_mb: SourcedMetric::available(4200, "NVML MemoryInfo"),
            dxgi_process_vram_mb: SourcedMetric::available(120, "DXGI"),
            vram_total_mb: SourcedMetric::available(12288, "NVML MemoryInfo"),
            power_draw_w: SourcedMetric::available(142.0, "NVML PowerUsage"),
            core_clock_mhz: SourcedMetric::available(2610, "NVML Clock::Graphics"),
        },
        memory: SystemMemoryDetails {
            total_physical_mb: 32768,
            available_physical_mb: 8192,
            in_use_physical_mb: 24576,
            standby_cached_mb: SourcedMetric::available(4096, "Win32"),
            commit_total_mb: SourcedMetric::available(28000, "GlobalMemoryStatusEx"),
            commit_limit_mb: SourcedMetric::available(40960, "GlobalMemoryStatusEx"),
            page_faults_per_sec: missing(),
        },
        disk_total_read_mbps: 18.4,
        disk_total_write_mbps: 6.2,
        top_processes: Vec::new(),
        storage_health: vec![StorageSmartHealth {
            drive_index: 0,
            model: "Samsung 990 PRO (C:\\)".into(),
            serial_redacted: "VOL-0".into(),
            capacity_gb: 1000,
            used_gb,
            available_gb: avail_gb,
            temperature_c: SourcedMetric::available(39, "SMART IOCTL"),
            remaining_life_pct: missing(),
            predicted_failure: SourcedMetric::available(false, "IOCTL_STORAGE_PREDICT_FAILURE"),
            unsafe_shutdowns: missing(),
            media_errors: missing(),
        }],
        self_overhead: SelfResourceMetrics {
            app_cpu_pct: 0.2,
            app_working_set_mb: 64.0,
            app_private_mb: 50.0,
            db_size_kb: 128,
            db_writes_total: 10,
            collection_duration_us: 450,
            blackbox_records_total: 10,
            blackbox_session_records: 10,
            blackbox_session_start_ms: 1_763_000_000_000,
            blackbox_last_sample_ms: 1_763_000_000_000,
        },
    };

    let render_once = |app: &mut PcDetectiveApp, size: egui::Vec2, ppp: f32| {
        let ctx = egui::Context::default();
        configure_workstation_theme_and_fonts(&ctx);
        let raw_input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
            viewports: [(
                egui::ViewportId::ROOT,
                egui::ViewportInfo {
                    native_pixels_per_point: Some(ppp),
                    ..Default::default()
                },
            )]
            .into_iter()
            .collect(),
            ..Default::default()
        };
        ctx.run(raw_input, |ctx| {
            ctx.set_pixels_per_point(ppp);
            app.render_ui_frame_for_test(ctx);
        })
    };

    let frame_main = make_v67_frame(
        SourcedMetric::available(68, "NVML Thermal Sensor"),
        SourcedMetric::available(84, "NVML Utilization"),
        600,
        400,
    );
    let mut app = PcDetectiveApp::new_headless_for_test(
        store.clone(),
        AppSettings {
            language: Language::English,
            view_mode: UiViewMode::Simple,
            ..Default::default()
        },
        vec![frame_main],
        Vec::new(),
        Some(inv.clone()),
        ScreenTab::CommandCenter,
    );

    let out = render_once(&mut app, egui::vec2(1440.0, 900.0), 1.0);
    let (texts, polygons) = collect_rendered(&out);
    let joined = texts.join("\n");
    assert!(
        polygons >= 96,
        "Expected 4 gauge cards x 24 segments (>= 96 polygons), got {polygons}"
    );
    assert!(joined.contains("52.4%"), "Missing CPU % in {joined}");
    assert!(joined.contains("84%"), "Missing GPU Usage % in {joined}");
    assert!(joined.contains("68°C"), "Missing GPU Temp in {joined}");
    assert!(joined.contains("75.0%"), "Missing RAM % in {joined}");
    assert!(
        joined.contains("60.0%"),
        "Missing Storage Capacity % in {joined}"
    );
    assert!(
        joined.contains("Disk Space Used"),
        "Missing capacity label in {joined}"
    );
    assert!(
        joined.contains("SMART Healthy"),
        "Missing distinct SMART status in {joined}"
    );
    assert!(
        joined.contains("Unavailable"),
        "Must show CPU temp unavailability honestly in {joined}"
    );

    // Fallback check: GPU Util unavailable -> shows real measured GPU Temperature °C
    let frame_gpu_temp_fallback = make_v67_frame(
        SourcedMetric::available(68, "NVML Thermal Sensor"),
        missing(),
        0,
        0,
    );
    let mut app_fb = PcDetectiveApp::new_headless_for_test(
        store.clone(),
        AppSettings {
            language: Language::English,
            view_mode: UiViewMode::Simple,
            ..Default::default()
        },
        vec![frame_gpu_temp_fallback],
        Vec::new(),
        Some(inv.clone()),
        ScreenTab::CommandCenter,
    );
    let out_fb = render_once(&mut app_fb, egui::vec2(1440.0, 900.0), 1.0);
    let (texts_fb, _) = collect_rendered(&out_fb);
    let joined_fb = texts_fb.join("\n");
    assert!(
        joined_fb.contains("68°C"),
        "Expected real GPU temp fallback 68°C in {joined_fb}"
    );
    assert!(joined_fb.contains("GPU Temperature"));
    assert!(
        joined_fb.contains("Capacity N/A"),
        "Must show Capacity N/A when both used_gb & available_gb are 0: {joined_fb}"
    );

    // 3. Click navigation from Command Center gauge cards to Detective Tabs 3, 4, 5, 6
    let click_targets = [
        ("CPU Usage", ScreenTab::CpuDetective),
        ("GPU Usage", ScreenTab::GpuDetective),
        ("RAM Used", ScreenTab::RamDetective),
        ("Disk Space Used", ScreenTab::SsdStorageHealth),
    ];
    for (caption, expected_tab) in click_targets {
        app.set_active_tab_for_test(ScreenTab::CommandCenter);
        let ctx = egui::Context::default();
        configure_workstation_theme_and_fonts(&ctx);
        let size = egui::vec2(1440.0, 900.0);
        let out_find = ctx.run(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                ..Default::default()
            },
            |ctx| app.render_ui_frame_for_test(ctx),
        );
        let click_pos = out_find
            .shapes
            .iter()
            .find_map(|s| {
                if let egui::epaint::Shape::Text(t) = &s.shape {
                    if t.galley.text() == caption {
                        return Some(t.visual_bounding_rect().center());
                    }
                }
                None
            })
            .unwrap_or_else(|| panic!("Could not locate Command Center gauge caption {caption:?}"));

        let _ = ctx.run(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                events: vec![
                    egui::Event::PointerMoved(click_pos),
                    egui::Event::PointerButton {
                        pos: click_pos,
                        button: egui::PointerButton::Primary,
                        pressed: true,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
                ..Default::default()
            },
            |ctx| app.render_ui_frame_for_test(ctx),
        );
        let _ = ctx.run(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                events: vec![
                    egui::Event::PointerMoved(click_pos),
                    egui::Event::PointerButton {
                        pos: click_pos,
                        button: egui::PointerButton::Primary,
                        pressed: false,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
                ..Default::default()
            },
            |ctx| app.render_ui_frame_for_test(ctx),
        );
        assert_eq!(
            app.active_tab_for_test(),
            expected_tab,
            "Clicking Command Center gauge {caption:?} should navigate to {expected_tab:?}"
        );
    }

    // 4. Responsive layout & Arabic shaping verification across Tabs 1, 3, 4, 5, 6
    for lang in [Language::English, Language::Arabic] {
        app.set_settings_for_test(AppSettings {
            language: lang,
            view_mode: UiViewMode::Simple,
            ..Default::default()
        });
        for tab in [
            ScreenTab::CommandCenter,
            ScreenTab::CpuDetective,
            ScreenTab::GpuDetective,
            ScreenTab::RamDetective,
            ScreenTab::SsdStorageHealth,
        ] {
            app.set_active_tab_for_test(tab);
            for (w, h) in [(1280.0f32, 720.0f32), (1920.0, 1080.0)] {
                for ppp in [1.0f32, 1.25, 1.5] {
                    let out = render_once(&mut app, egui::vec2(w, h), ppp);
                    let (texts, _) = collect_rendered(&out);
                    assert!(
                        !texts.is_empty(),
                        "No text rendered for {tab:?} in {lang:?}"
                    );
                    if lang == Language::Arabic {
                        for txt in &texts {
                            let base_ar = txt
                                .chars()
                                .filter(|c| ('\u{0621}'..='\u{064A}').contains(c))
                                .count();
                            let pres = txt.chars().any(|c| ('\u{FE70}'..='\u{FEFC}').contains(&c));
                            assert!(
                                base_ar < 2 || pres,
                                "Unshaped Arabic in {tab:?}@{w}x{h}@{ppp}: {txt:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    drop(store);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_v68_semantic_gauge_thresholds_and_math() {
    use pc_detective_x::ui::{
        compute_gauge_segments, evaluate_gauge_metric, is_sample_stale, GaugeMetricKind,
        GaugeSeverity, MetricState,
    };

    // 1. Segment fill math and clamp guards
    assert_eq!(compute_gauge_segments(0.0, 24), 0);
    assert_eq!(compute_gauge_segments(0.25, 24), 6);
    assert_eq!(compute_gauge_segments(0.50, 24), 12);
    assert_eq!(compute_gauge_segments(0.75, 24), 18);
    assert_eq!(compute_gauge_segments(0.90, 24), 22);
    assert_eq!(compute_gauge_segments(0.99, 24), 23);
    assert_eq!(compute_gauge_segments(1.00, 24), 24);
    assert_eq!(compute_gauge_segments(f32::NAN, 24), 0);
    assert_eq!(compute_gauge_segments(f32::INFINITY, 24), 0);
    assert_eq!(compute_gauge_segments(f32::NEG_INFINITY, 24), 0);
    assert_eq!(compute_gauge_segments(-0.5, 24), 0);
    assert_eq!(compute_gauge_segments(2.5, 24), 24);

    // 2. Non-finite / unavailable handling
    for kind in [
        GaugeMetricKind::CpuUtilization,
        GaugeMetricKind::GpuUtilization,
        GaugeMetricKind::CpuTemperature,
        GaugeMetricKind::GpuTemperature,
        GaugeMetricKind::PhysicalRamUsage,
        GaugeMetricKind::MemoryCommitPressure,
        GaugeMetricKind::StorageCapacityUsed,
        GaugeMetricKind::VramUsage,
    ] {
        for bad in [
            None,
            Some(f32::NAN),
            Some(f32::INFINITY),
            Some(f32::NEG_INFINITY),
        ] {
            let ev = evaluate_gauge_metric(kind, bad, false, Language::English);
            assert_eq!(ev.severity, GaugeSeverity::Unavailable);
            assert_eq!(ev.severity.to_metric_state(), MetricState::Neutral);
            assert_eq!(ev.lit_segments, 0);
            assert_eq!(ev.clamped_value, None);
            assert_eq!(ev.fraction, 0.0);
        }
    }

    let cpu_temp_na_en = evaluate_gauge_metric(
        GaugeMetricKind::CpuTemperature,
        None,
        false,
        Language::English,
    );
    assert_eq!(cpu_temp_na_en.status_text, "Temperature Unavailable");
    let cpu_temp_na_ar = evaluate_gauge_metric(
        GaugeMetricKind::CpuTemperature,
        None,
        false,
        Language::Arabic,
    );
    assert_eq!(cpu_temp_na_ar.status_text, "الحرارة غير متاحة");

    // 3. CPU Utilization exact thresholds
    assert_eq!(
        evaluate_gauge_metric(
            GaugeMetricKind::CpuUtilization,
            Some(25.0),
            false,
            Language::English
        )
        .severity,
        GaugeSeverity::Normal
    );
    assert_eq!(
        evaluate_gauge_metric(
            GaugeMetricKind::CpuUtilization,
            Some(40.0),
            false,
            Language::English
        )
        .severity,
        GaugeSeverity::Moderate
    );
    assert_eq!(
        evaluate_gauge_metric(
            GaugeMetricKind::CpuUtilization,
            Some(75.0),
            false,
            Language::English
        )
        .severity,
        GaugeSeverity::High
    );
    let cpu_99 = evaluate_gauge_metric(
        GaugeMetricKind::CpuUtilization,
        Some(99.0),
        false,
        Language::English,
    );
    assert_eq!(cpu_99.severity, GaugeSeverity::Critical);
    assert_eq!(cpu_99.status_text, "Heavy Load");
    assert_eq!(cpu_99.lit_segments, 23);

    // 4. GPU Utilization: 99% in a game is "Fully Utilized", NEVER a fault or failure
    let gpu_light = evaluate_gauge_metric(
        GaugeMetricKind::GpuUtilization,
        Some(18.0),
        false,
        Language::English,
    );
    assert_eq!(gpu_light.severity, GaugeSeverity::Normal);
    assert_eq!(gpu_light.status_text, "Light Load");

    let gpu_med = evaluate_gauge_metric(
        GaugeMetricKind::GpuUtilization,
        Some(62.0),
        false,
        Language::English,
    );
    assert_eq!(gpu_med.severity, GaugeSeverity::Moderate);
    assert_eq!(gpu_med.status_text, "Moderate Load");

    let gpu_high = evaluate_gauge_metric(
        GaugeMetricKind::GpuUtilization,
        Some(88.0),
        false,
        Language::English,
    );
    assert_eq!(gpu_high.severity, GaugeSeverity::Moderate);
    assert_eq!(gpu_high.severity.to_metric_state(), MetricState::Healthy);
    assert_eq!(gpu_high.status_text, "High Load");

    let gpu_99_en = evaluate_gauge_metric(
        GaugeMetricKind::GpuUtilization,
        Some(99.0),
        false,
        Language::English,
    );
    assert_eq!(gpu_99_en.severity, GaugeSeverity::Moderate);
    assert_eq!(gpu_99_en.severity.to_metric_state(), MetricState::Healthy);
    assert_eq!(gpu_99_en.status_text, "Fully Utilized");
    assert!(!gpu_99_en.status_text.contains("Critical"));
    assert!(!gpu_99_en.status_text.contains("Fault"));
    let gpu_99_ar = evaluate_gauge_metric(
        GaugeMetricKind::GpuUtilization,
        Some(99.0),
        false,
        Language::Arabic,
    );
    assert_eq!(gpu_99_ar.status_text, "استغلال كامل");

    // 5. GPU Temperature & CPU Temperature bands
    assert_eq!(
        evaluate_gauge_metric(
            GaugeMetricKind::GpuTemperature,
            Some(48.0),
            false,
            Language::English
        )
        .status_text,
        "Cool"
    );
    assert_eq!(
        evaluate_gauge_metric(
            GaugeMetricKind::GpuTemperature,
            Some(64.0),
            false,
            Language::English
        )
        .severity,
        GaugeSeverity::Moderate
    );
    assert_eq!(
        evaluate_gauge_metric(
            GaugeMetricKind::GpuTemperature,
            Some(74.0),
            false,
            Language::English
        )
        .severity,
        GaugeSeverity::Elevated
    );
    assert_eq!(
        evaluate_gauge_metric(
            GaugeMetricKind::GpuTemperature,
            Some(84.0),
            false,
            Language::English
        )
        .severity,
        GaugeSeverity::High
    );
    assert_eq!(
        evaluate_gauge_metric(
            GaugeMetricKind::GpuTemperature,
            Some(91.0),
            false,
            Language::English
        )
        .status_text,
        "High / Inspect"
    );
    assert_eq!(
        evaluate_gauge_metric(
            GaugeMetricKind::CpuTemperature,
            Some(88.0),
            false,
            Language::English
        )
        .status_text,
        "High / Inspect"
    );

    // 6. RAM & Commit & Storage Capacity distinct labels
    let ram_97 = evaluate_gauge_metric(
        GaugeMetricKind::PhysicalRamUsage,
        Some(97.0),
        false,
        Language::English,
    );
    assert_eq!(ram_97.severity, GaugeSeverity::Critical);
    assert_eq!(ram_97.status_text, "Severe Pressure Candidate");

    assert_eq!(
        evaluate_gauge_metric(
            GaugeMetricKind::StorageCapacityUsed,
            Some(55.0),
            false,
            Language::English
        )
        .status_text,
        "Ample Space"
    );
    assert_eq!(
        evaluate_gauge_metric(
            GaugeMetricKind::StorageCapacityUsed,
            Some(78.0),
            false,
            Language::English
        )
        .severity,
        GaugeSeverity::Elevated
    );
    assert_eq!(
        evaluate_gauge_metric(
            GaugeMetricKind::StorageCapacityUsed,
            Some(88.0),
            false,
            Language::English
        )
        .status_text,
        "Low Free Space"
    );
    assert_eq!(
        evaluate_gauge_metric(
            GaugeMetricKind::StorageCapacityUsed,
            Some(98.0),
            false,
            Language::English
        )
        .status_text,
        "Nearly Full"
    );
    assert_eq!(
        evaluate_gauge_metric(
            GaugeMetricKind::VramUsage,
            Some(96.0),
            false,
            Language::English
        )
        .status_text,
        "Near VRAM Limit"
    );

    // 7. Negative/overflow clamping + stale detection
    let neg_clamp = evaluate_gauge_metric(
        GaugeMetricKind::CpuUtilization,
        Some(-15.0),
        false,
        Language::English,
    );
    assert_eq!(neg_clamp.clamped_value, Some(0.0));
    assert_eq!(neg_clamp.lit_segments, 0);

    let over_clamp = evaluate_gauge_metric(
        GaugeMetricKind::CpuUtilization,
        Some(145.0),
        true,
        Language::English,
    );
    assert_eq!(over_clamp.clamped_value, Some(100.0));
    assert_eq!(over_clamp.lit_segments, 24);
    assert!(over_clamp.status_text.ends_with("(Stale Sample)"));

    assert!(!is_sample_stale(
        1_763_000_000_000,
        1_763_000_005_000,
        15_000
    ));
    assert!(is_sample_stale(
        1_763_000_000_000,
        1_763_000_020_000,
        15_000
    ));
    assert!(is_sample_stale(0, 1_763_000_020_000, 15_000));
}

#[test]
fn test_v68_headless_resolutions_dpi_and_semantic_states() {
    let _iso = IsolatedDataDirGuard::new("v68_resolutions");
    use pc_detective_x::windows::classify::EventKind;
    use pc_detective_x::windows::{HardwareInventory, StorageSmartHealth};

    let tmp_dir = std::env::temp_dir().join("pcdx_v68_headless_matrix");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let db_path = tmp_dir.join("v68_matrix.db");
    let store = std::sync::Arc::new(TelemetryStore::open(&db_path).expect("open store"));

    let inv = HardwareInventory {
        hostname: "WORKSTATION-V68".into(),
        os_version: "Windows 11 Pro".into(),
        cpu_brand: "Intel(R) Core(TM) i9-14900KF".into(),
        physical_cores: 24,
        logical_cores: 32,
        motherboard_vendor: "ASUS".into(),
        motherboard_product: "ROG MAXIMUS Z790".into(),
        bios_version: "2401".into(),
        bios_release_date: "2026-06-15".into(),
        is_elevated_admin: false,
    };

    let make_frame =
        |cpu: f32, gpu_u: u32, gpu_t: u32, ram_used_mb: u64, disk_used_gb: u64| TelemetryFrame {
            timestamp_unix_ms: 1_763_500_000_000,
            uptime_secs: 7200,
            cpu_total_pct: cpu,
            cpu_per_core_pct: vec![cpu.min(100.0); 32],
            cpu_frequency_mhz: 5600,
            cpu_temp_c: SourcedMetric::unavailable(
                SensorAvailability::KernelDriverRequired,
                "Direct CPU DTS MSR Sensor",
            ),
            gpu: GpuTelemetry {
                model_name: "NVIDIA GeForce RTX 4070 Ti SUPER".into(),
                utilization_pct: SourcedMetric::available(gpu_u, "NVML Utilization"),
                temperature_c: SourcedMetric::available(gpu_t, "NVML Thermal Sensor"),
                vram_used_mb: SourcedMetric::available(10240, "NVML MemoryInfo"),
                dxgi_process_vram_mb: SourcedMetric::available(256, "DXGI"),
                vram_total_mb: SourcedMetric::available(16384, "NVML MemoryInfo"),
                power_draw_w: SourcedMetric::available(210.0, "NVML PowerUsage"),
                core_clock_mhz: SourcedMetric::available(2640, "NVML Clock::Graphics"),
            },
            memory: SystemMemoryDetails {
                total_physical_mb: 32768,
                available_physical_mb: 32768u64.saturating_sub(ram_used_mb),
                in_use_physical_mb: ram_used_mb,
                standby_cached_mb: SourcedMetric::available(4096, "Win32"),
                commit_total_mb: SourcedMetric::available(ram_used_mb + 4096, "GetPerformanceInfo"),
                commit_limit_mb: SourcedMetric::available(65536, "GetPerformanceInfo"),
                page_faults_per_sec: missing(),
            },
            disk_total_read_mbps: 14.2,
            disk_total_write_mbps: 5.1,
            top_processes: Vec::new(),
            storage_health: vec![StorageSmartHealth {
                drive_index: 0,
                model: "Samsung SSD 990 PRO 2TB (C:)".into(),
                serial_redacted: "VOL-0".into(),
                capacity_gb: 1000,
                used_gb: disk_used_gb,
                available_gb: 1000u64.saturating_sub(disk_used_gb),
                temperature_c: SourcedMetric::available(41, "SMART IOCTL"),
                remaining_life_pct: missing(),
                predicted_failure: SourcedMetric::available(false, "IOCTL_STORAGE_PREDICT_FAILURE"),
                unsafe_shutdowns: missing(),
                media_errors: missing(),
            }],
            self_overhead: SelfResourceMetrics {
                app_cpu_pct: 0.2,
                app_working_set_mb: 62.0,
                app_private_mb: 48.0,
                db_size_kb: 128,
                db_writes_total: 12,
                collection_duration_us: 380,
                blackbox_records_total: 12,
                blackbox_session_records: 12,
                blackbox_session_start_ms: 1_763_500_000_000,
                blackbox_last_sample_ms: 1_763_500_000_000,
            },
        };

    // Include 3 KP41 symptom events so we verify grouping in Simple View Overview
    let kp_events: Vec<WindowsSystemEvent> = (1..=3u64)
        .map(|i| WindowsSystemEvent {
            record_id: 9000 + i,
            timestamp_unix_ms: 1_763_490_000_000 - (i as i64 * 3_600_000),
            provider_name: "Microsoft-Windows-Kernel-Power".into(),
            event_id: 41,
            level: 1,
            channel: "System".into(),
            summary: "Kernel-Power 41 test event".into(),
            provider_guid: None,
            kind: EventKind::KernelPowerUnclean,
            event_data: Default::default(),
        })
        .collect();

    let extract_texts = |out: &egui::FullOutput| -> Vec<String> {
        let mut texts = Vec::new();
        for s in &out.shapes {
            if let egui::epaint::Shape::Text(t) = &s.shape {
                let txt = t.galley.text();
                if !txt.trim().is_empty() {
                    texts.push(txt.to_owned());
                }
            }
        }
        texts
    };

    // Check low (15%), medium (62%), high (88%), near-capacity (99%) semantic readings
    for (cpu, gpu_u, gpu_t, ram_mb, disk_gb, expected_texts) in [
        (
            15.0f32,
            18u32,
            44u32,
            10_000u64,
            400u64,
            vec!["Routine Load", "Light Load", "Ample Space"],
        ),
        (
            62.0f32,
            65u32,
            72u32,
            24_576u64,
            780u64,
            vec!["Moderate Load", "Elevated Usage", "Filling Up"],
        ),
        (
            88.0f32,
            88u32,
            83u32,
            29_000u64,
            890u64,
            vec!["High Load", "High Memory Load", "Low Free Space"],
        ),
        (
            99.0f32,
            99u32,
            89u32,
            31_500u64,
            970u64,
            vec!["Heavy Load", "Fully Utilized", "Nearly Full"],
        ),
    ] {
        let frame = make_frame(cpu, gpu_u, gpu_t, ram_mb, disk_gb);
        let mut app = PcDetectiveApp::new_headless_for_test(
            store.clone(),
            AppSettings {
                language: Language::English,
                view_mode: UiViewMode::Simple,
                ..Default::default()
            },
            vec![frame],
            kp_events.clone(),
            Some(inv.clone()),
            ScreenTab::CommandCenter,
        );
        let ctx = egui::Context::default();
        configure_workstation_theme_and_fonts(&ctx);
        let out = ctx.run(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1440.0, 1200.0),
                )),
                ..Default::default()
            },
            |ctx| app.render_ui_frame_for_test(ctx),
        );
        let joined = extract_texts(&out).join("\n");
        for needle in expected_texts {
            assert!(
                joined.contains(needle),
                "Missing expected V6.8 semantic status {needle:?} in {joined}"
            );
        }
        assert!(
            joined.contains("Unexpected Windows Restarts Recorded (3 events)"),
            "Simple View Overview should consolidate repeated KP41 events into 1 card: {joined}"
        );
    }

    // Matrix check across 4 Windows resolutions x 4 UI scales x EN/AR x 5 hardware screens
    let sample_frame = make_frame(44.2, 86, 71, 22_000, 640);
    for lang in [Language::English, Language::Arabic] {
        let mut app = PcDetectiveApp::new_headless_for_test(
            store.clone(),
            AppSettings {
                language: lang,
                view_mode: UiViewMode::Simple,
                ..Default::default()
            },
            vec![sample_frame.clone()],
            kp_events.clone(),
            Some(inv.clone()),
            ScreenTab::CommandCenter,
        );
        for tab in [
            ScreenTab::CommandCenter,
            ScreenTab::CpuDetective,
            ScreenTab::GpuDetective,
            ScreenTab::RamDetective,
            ScreenTab::SsdStorageHealth,
        ] {
            app.set_active_tab_for_test(tab);
            for (w, h) in [
                (1280.0f32, 720.0f32),
                (1366.0, 768.0),
                (1600.0, 900.0),
                (1920.0, 1080.0),
            ] {
                for ppp in [0.85f32, 1.0, 1.25, 1.5] {
                    let ctx = egui::Context::default();
                    configure_workstation_theme_and_fonts(&ctx);
                    let raw_input = egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(w, h),
                        )),
                        viewports: [(
                            egui::ViewportId::ROOT,
                            egui::ViewportInfo {
                                native_pixels_per_point: Some(ppp),
                                ..Default::default()
                            },
                        )]
                        .into_iter()
                        .collect(),
                        ..Default::default()
                    };
                    let out = ctx.run(raw_input, |ctx| {
                        ctx.set_pixels_per_point(ppp);
                        app.render_ui_frame_for_test(ctx);
                    });
                    let texts = extract_texts(&out);
                    assert!(
                        !texts.is_empty(),
                        "No rendered shapes on {tab:?}@{w}x{h}@{ppp} ({lang:?})"
                    );
                    if lang == Language::Arabic {
                        for txt in &texts {
                            let base_ar = txt
                                .chars()
                                .filter(|c| ('\u{0621}'..='\u{064A}').contains(c))
                                .count();
                            let pres = txt.chars().any(|c| ('\u{FE70}'..='\u{FEFC}').contains(&c));
                            assert!(
                                base_ar < 2 || pres,
                                "Unshaped Arabic in V6.8 matrix {tab:?}@{w}x{h}@{ppp}: {txt:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    drop(store);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_v69_precision_gauge_geometry_and_luminous_hierarchy() {
    let _iso = IsolatedDataDirGuard::new("v69_precision");
    use pc_detective_x::ui::{
        compute_gauge_segments, compute_semicircle_gauge_geometry, evaluate_gauge_metric,
        GaugeMetricKind, GaugeSeverity,
    };
    use pc_detective_x::windows::{HardwareInventory, StorageSmartHealth};

    // 1. Exact semicircle geometry invariants in both LTR and RTL
    let center = egui::pos2(320.0, 210.0);
    let radius = 78.0f32;
    let thickness = 11.5f32;
    let ltr = compute_semicircle_gauge_geometry(center, radius, thickness, 24, false);
    let rtl = compute_semicircle_gauge_geometry(center, radius, thickness, 24, true);

    assert_eq!(ltr.center, center);
    assert_eq!(rtl.center, center);
    assert_eq!(ltr.segments.len(), 24);
    assert_eq!(rtl.segments.len(), 24);

    let signed_area_screen_cw = |pts: &[egui::Pos2; 4]| -> f32 {
        // Screen Y points down; shoelace sum(x_i*y_{i+1} - x_{i+1}*y_i) > 0 means clockwise on screen
        let mut sum = 0.0f32;
        for i in 0..4 {
            let a = pts[i];
            let b = pts[(i + 1) % 4];
            sum += a.x * b.y - b.x * a.y;
        }
        0.5 * sum
    };
    let dist_from_center =
        |p: egui::Pos2| -> f32 { ((p.x - center.x).powi(2) + (p.y - center.y).powi(2)).sqrt() };

    let expected_chord = ((ltr.segments[0].quad[2].x - ltr.segments[0].quad[1].x).powi(2)
        + (ltr.segments[0].quad[2].y - ltr.segments[0].quad[1].y).powi(2))
    .sqrt();
    let expected_span = (ltr.segments[0].a_start_rad - ltr.segments[0].a_end_rad).abs();

    for (seg_l, seg_r) in ltr.segments.iter().zip(rtl.segments.iter()) {
        assert_eq!(seg_l.index, seg_r.index);
        for (idx, p) in seg_l.quad.iter().enumerate() {
            let target_r = if idx == 0 || idx == 3 {
                ltr.inner_radius
            } else {
                ltr.outer_radius
            };
            assert!(
                (dist_from_center(*p) - target_r).abs() < 1e-3,
                "LTR segment {} corner {} drifted from uniform radius",
                seg_l.index,
                idx
            );
            assert!(
                p.y <= center.y + 1e-3,
                "LTR segment {} corner {} bled below semicircle baseline: {} > {}",
                seg_l.index,
                idx,
                p.y,
                center.y
            );
        }
        for (idx, p) in seg_r.quad.iter().enumerate() {
            let target_r = if idx == 0 || idx == 3 {
                rtl.inner_radius
            } else {
                rtl.outer_radius
            };
            assert!(
                (dist_from_center(*p) - target_r).abs() < 1e-3,
                "RTL segment {} corner {} drifted from uniform radius",
                seg_r.index,
                idx
            );
            assert!(
                p.y <= center.y + 1e-3,
                "RTL segment {} corner {} bled below semicircle baseline",
                seg_r.index,
                idx
            );
        }
        assert!(
            signed_area_screen_cw(&seg_l.quad) > 0.0,
            "LTR segment {} must have clockwise screen winding",
            seg_l.index
        );
        assert!(
            signed_area_screen_cw(&seg_r.quad) > 0.0,
            "RTL segment {} must have clockwise screen winding",
            seg_r.index
        );
        assert!(signed_area_screen_cw(&seg_l.glow_quad) > 0.0);
        assert!(signed_area_screen_cw(&seg_r.glow_quad) > 0.0);

        let chord_l = ((seg_l.quad[2].x - seg_l.quad[1].x).powi(2)
            + (seg_l.quad[2].y - seg_l.quad[1].y).powi(2))
        .sqrt();
        let chord_r = ((seg_r.quad[2].x - seg_r.quad[1].x).powi(2)
            + (seg_r.quad[2].y - seg_r.quad[1].y).powi(2))
        .sqrt();
        assert!((chord_l - expected_chord).abs() < 1e-3);
        assert!((chord_r - expected_chord).abs() < 1e-3);
        assert!(((seg_l.a_start_rad - seg_l.a_end_rad).abs() - expected_span).abs() < 1e-4);
        assert!(
            ((seg_l.mid_angle_rad + seg_r.mid_angle_rad) - std::f32::consts::PI).abs() < 1e-4,
            "LTR and RTL segment {} must mirror across center axis",
            seg_l.index
        );
    }

    // 2. Fraction-to-segment verification at 0%, 1%, 25%, 50%, 75%, 90%, 99%, 100%
    assert_eq!(compute_gauge_segments(0.0, 24), 0);
    assert_eq!(compute_gauge_segments(0.01, 24), 1);
    assert_eq!(compute_gauge_segments(0.25, 24), 6);
    assert_eq!(compute_gauge_segments(0.50, 24), 12);
    assert_eq!(compute_gauge_segments(0.75, 24), 18);
    assert_eq!(compute_gauge_segments(0.90, 24), 22);
    assert_eq!(compute_gauge_segments(0.99, 24), 23);
    assert_eq!(compute_gauge_segments(1.00, 24), 24);

    // Verify V6.9 5-band severity mapping
    assert_eq!(
        evaluate_gauge_metric(
            GaugeMetricKind::CpuUtilization,
            Some(15.0),
            false,
            Language::English
        )
        .severity,
        GaugeSeverity::Normal
    );
    assert_eq!(
        evaluate_gauge_metric(
            GaugeMetricKind::CpuUtilization,
            Some(52.0),
            false,
            Language::English
        )
        .severity,
        GaugeSeverity::Moderate
    );
    assert_eq!(
        evaluate_gauge_metric(
            GaugeMetricKind::StorageCapacityUsed,
            Some(76.0),
            false,
            Language::English
        )
        .severity,
        GaugeSeverity::Elevated
    );
    assert_eq!(
        evaluate_gauge_metric(
            GaugeMetricKind::CpuUtilization,
            Some(84.0),
            false,
            Language::English
        )
        .severity,
        GaugeSeverity::High
    );
    assert_eq!(
        evaluate_gauge_metric(
            GaugeMetricKind::GpuUtilization,
            Some(98.0),
            false,
            Language::English
        )
        .severity,
        GaugeSeverity::Moderate
    );
    assert_eq!(
        evaluate_gauge_metric(
            GaugeMetricKind::GpuTemperature,
            Some(92.0),
            false,
            Language::English
        )
        .severity,
        GaugeSeverity::Critical
    );

    // 3. Headless multi-resolution matrix (1280x720, 1366x768, 1440x900, 1600x900, 1920x1080) x 4 DPI scales x EN/AR
    let tmp_dir = std::env::temp_dir().join("pcdx_v69_headless_matrix");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let db_path = tmp_dir.join("v69_matrix.db");
    let store = std::sync::Arc::new(TelemetryStore::open(&db_path).expect("open store"));
    let inv = HardwareInventory {
        hostname: "WORKSTATION-V69".into(),
        os_version: "Windows 11 Pro".into(),
        cpu_brand: "Intel(R) Core(TM) i9-14900KF".into(),
        physical_cores: 24,
        logical_cores: 32,
        motherboard_vendor: "ASUS".into(),
        motherboard_product: "ROG MAXIMUS Z790".into(),
        bios_version: "2401".into(),
        bios_release_date: "2026-06-15".into(),
        is_elevated_admin: false,
    };
    let frame = TelemetryFrame {
        timestamp_unix_ms: 1_763_600_000_000,
        uptime_secs: 3600,
        cpu_total_pct: 48.2,
        cpu_per_core_pct: vec![48.2; 32],
        cpu_frequency_mhz: 5500,
        cpu_temp_c: SourcedMetric::unavailable(
            SensorAvailability::KernelDriverRequired,
            "Direct CPU DTS MSR Sensor",
        ),
        gpu: GpuTelemetry {
            model_name: "NVIDIA GeForce RTX 4070 Ti SUPER".into(),
            utilization_pct: SourcedMetric::available(62, "NVML Utilization"),
            temperature_c: SourcedMetric::available(64, "NVML Thermal Sensor"),
            vram_used_mb: SourcedMetric::available(4096, "NVML MemoryInfo"),
            dxgi_process_vram_mb: SourcedMetric::available(192, "DXGI"),
            vram_total_mb: SourcedMetric::available(16384, "NVML MemoryInfo"),
            power_draw_w: SourcedMetric::available(135.0, "NVML PowerUsage"),
            core_clock_mhz: SourcedMetric::available(2610, "NVML Clock::Graphics"),
        },
        memory: SystemMemoryDetails {
            total_physical_mb: 32768,
            available_physical_mb: 16384,
            in_use_physical_mb: 16384,
            standby_cached_mb: SourcedMetric::available(4096, "Win32"),
            commit_total_mb: SourcedMetric::available(18432, "GetPerformanceInfo"),
            commit_limit_mb: SourcedMetric::available(65536, "GetPerformanceInfo"),
            page_faults_per_sec: missing(),
        },
        disk_total_read_mbps: 10.0,
        disk_total_write_mbps: 3.5,
        top_processes: Vec::new(),
        storage_health: vec![StorageSmartHealth {
            drive_index: 0,
            model: "KINGSTON SNV2S2000G (C:)".into(),
            serial_redacted: "VOL-0".into(),
            capacity_gb: 2000,
            used_gb: 960,
            available_gb: 1040,
            temperature_c: SourcedMetric::available(39, "SMART IOCTL"),
            remaining_life_pct: missing(),
            predicted_failure: SourcedMetric::available(false, "IOCTL_STORAGE_PREDICT_FAILURE"),
            unsafe_shutdowns: missing(),
            media_errors: missing(),
        }],
        self_overhead: SelfResourceMetrics {
            app_cpu_pct: 0.2,
            app_working_set_mb: 62.0,
            app_private_mb: 48.0,
            db_size_kb: 128,
            db_writes_total: 8,
            collection_duration_us: 320,
            blackbox_records_total: 8,
            blackbox_session_records: 8,
            blackbox_session_start_ms: 1_763_600_000_000,
            blackbox_last_sample_ms: 1_763_600_000_000,
        },
    };

    for lang in [Language::English, Language::Arabic] {
        let mut app = PcDetectiveApp::new_headless_for_test(
            store.clone(),
            AppSettings {
                language: lang,
                view_mode: UiViewMode::Simple,
                ..Default::default()
            },
            vec![frame.clone()],
            Vec::new(),
            Some(inv.clone()),
            ScreenTab::CommandCenter,
        );
        for tab in [
            ScreenTab::CommandCenter,
            ScreenTab::CpuDetective,
            ScreenTab::GpuDetective,
            ScreenTab::RamDetective,
            ScreenTab::SsdStorageHealth,
        ] {
            app.set_active_tab_for_test(tab);
            for (w, h) in [
                (1280.0f32, 720.0f32),
                (1366.0, 768.0),
                (1440.0, 900.0),
                (1600.0, 900.0),
                (1920.0, 1080.0),
            ] {
                for ppp in [0.85f32, 1.0, 1.25, 1.5] {
                    let ctx = egui::Context::default();
                    configure_workstation_theme_and_fonts(&ctx);
                    let raw_input = egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(w, h),
                        )),
                        viewports: [(
                            egui::ViewportId::ROOT,
                            egui::ViewportInfo {
                                native_pixels_per_point: Some(ppp),
                                ..Default::default()
                            },
                        )]
                        .into_iter()
                        .collect(),
                        ..Default::default()
                    };
                    let out = ctx.run(raw_input, |ctx| {
                        ctx.set_pixels_per_point(ppp);
                        app.render_ui_frame_for_test(ctx);
                    });

                    let mut has_luminous_white_text = false;
                    for s in &out.shapes {
                        if let egui::epaint::Shape::Text(t) = &s.shape {
                            if t.override_text_color == Some(egui::Color32::WHITE)
                                || t.fallback_color == egui::Color32::WHITE
                            {
                                has_luminous_white_text = true;
                            }
                            if lang == Language::Arabic {
                                let txt = t.galley.text();
                                let base_ar = txt
                                    .chars()
                                    .filter(|c| ('\u{0621}'..='\u{064A}').contains(c))
                                    .count();
                                let pres =
                                    txt.chars().any(|c| ('\u{FE70}'..='\u{FEFC}').contains(&c));
                                assert!(
                                    base_ar < 2 || pres,
                                    "Unshaped Arabic in V6.9 matrix {tab:?}@{w}x{h}@{ppp}: {txt:?}"
                                );
                            }
                        }
                    }
                    assert!(
                        has_luminous_white_text,
                        "Expected luminous white typography on {tab:?}@{w}x{h}@{ppp} ({lang:?})"
                    );
                }
            }
        }
    }

    drop(store);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_v691_episode_filter_sort_and_selection_preservation() {
    use pc_detective_x::diagnostics::game_perf::StutterSeverity;

    let mk_ep = |id: usize,
                 t: f64,
                 peak_ms: f64,
                 drop_pct: f64,
                 sev: StutterSeverity,
                 cls: StutterClassification,
                 focus: GameFocusState| StutterEpisode {
        episode_id: id,
        start_time_s: t,
        end_time_s: t + 0.15,
        duration_ms: 150.0,
        local_baseline_ms: 6.45,
        local_baseline_fps: 155.0,
        peak_frame_time_ms: peak_ms,
        min_fps_during_episode: 1000.0 / peak_ms,
        slow_frame_count: 3,
        verified_dropped_frames: 0,
        kind: StutterEpisodeKind::FrameTimeCluster,
        severity: sev,
        drop_ratio_pct: drop_pct,
        focus_state: focus,
        classification: cls,
    };

    let episodes = vec![
        mk_ep(
            101,
            5.0,
            42.0,
            48.0,
            StutterSeverity::High,
            StutterClassification::ConfirmedFocusedGameplayStutter,
            GameFocusState::Foreground,
        ),
        mk_ep(
            102,
            10.0,
            165.0,
            90.0,
            StutterSeverity::Severe,
            StutterClassification::FocusTransitionHitch,
            GameFocusState::TransitionCooldown,
        ),
        mk_ep(
            103,
            15.0,
            120.0,
            82.0,
            StutterSeverity::Severe,
            StutterClassification::ConfirmedFocusedGameplayStutter,
            GameFocusState::Foreground,
        ),
        mk_ep(
            104,
            20.0,
            48.0,
            66.0,
            StutterSeverity::High,
            StutterClassification::SustainedFpsDegradation,
            GameFocusState::Foreground,
        ),
        mk_ep(
            105,
            25.0,
            34.0,
            50.0,
            StutterSeverity::Moderate,
            StutterClassification::BackgroundFpsCap,
            GameFocusState::Background,
        ),
    ];

    // Filters must subset cleanly without altering classifications
    let (all_idx, all_total) = filter_and_sort_episode_indices(
        &episodes,
        EpisodeFilterMode::All,
        EpisodeSortField::OldestFirst,
        false,
    );
    assert_eq!(all_idx, vec![0, 1, 2, 3, 4]);
    assert_eq!(all_total, 5);

    let (sev_idx, _) = filter_and_sort_episode_indices(
        &episodes,
        EpisodeFilterMode::Severe,
        EpisodeSortField::OldestFirst,
        false,
    );
    assert_eq!(sev_idx, vec![1, 2]);

    let (high_idx, _) = filter_and_sort_episode_indices(
        &episodes,
        EpisodeFilterMode::High,
        EpisodeSortField::OldestFirst,
        false,
    );
    assert_eq!(high_idx, vec![0, 3]);

    let (focused_idx, _) = filter_and_sort_episode_indices(
        &episodes,
        EpisodeFilterMode::ConfirmedFocused,
        EpisodeSortField::OldestFirst,
        false,
    );
    assert_eq!(focused_idx, vec![0, 2, 3]);

    let (trans_idx, _) = filter_and_sort_episode_indices(
        &episodes,
        EpisodeFilterMode::TransitionOrBackground,
        EpisodeSortField::OldestFirst,
        false,
    );
    assert_eq!(trans_idx, vec![1, 4]);

    // Sorting orders
    let (newest, _) = filter_and_sort_episode_indices(
        &episodes,
        EpisodeFilterMode::All,
        EpisodeSortField::NewestFirst,
        false,
    );
    assert_eq!(newest, vec![4, 3, 2, 1, 0]);

    let (worst, _) = filter_and_sort_episode_indices(
        &episodes,
        EpisodeFilterMode::All,
        EpisodeSortField::WorstFrameTime,
        false,
    );
    assert_eq!(worst, vec![1, 2, 3, 0, 4]);

    let (drop, _) = filter_and_sort_episode_indices(
        &episodes,
        EpisodeFilterMode::All,
        EpisodeSortField::LargestFpsDrop,
        false,
    );
    assert_eq!(drop, vec![1, 2, 3, 4, 0]);

    let (by_sev, _) = filter_and_sort_episode_indices(
        &episodes,
        EpisodeFilterMode::All,
        EpisodeSortField::Severity,
        false,
    );
    assert_eq!(by_sev, vec![2, 1, 3, 0, 4]);

    // Default 60-cap & Show All toggle on 120 episodes
    let big: Vec<StutterEpisode> = (0..120)
        .map(|i| {
            mk_ep(
                i + 1,
                (i as f64) * 2.0,
                40.0 + (i % 50) as f64,
                55.0,
                StutterSeverity::High,
                StutterClassification::ConfirmedFocusedGameplayStutter,
                GameFocusState::Foreground,
            )
        })
        .collect();
    let (capped, matching_120) = filter_and_sort_episode_indices(
        &big,
        EpisodeFilterMode::All,
        EpisodeSortField::OldestFirst,
        false,
    );
    assert_eq!(capped.len(), DEFAULT_VISIBLE_EPISODE_CAP);
    assert_eq!(matching_120, 120);

    let (uncapped, matching_all) = filter_and_sort_episode_indices(
        &big,
        EpisodeFilterMode::All,
        EpisodeSortField::OldestFirst,
        true,
    );
    assert_eq!(uncapped.len(), 120);
    assert_eq!(matching_all, 120);

    // Selection persists across sort/filter using episode_id
    let mut sel_id = Some(103);
    let mut sel_idx = Some(0);
    let resolved = resolve_selected_episode_index(&episodes, &mut sel_id, &mut sel_idx);
    assert_eq!(resolved, Some(2));
    assert_eq!(sel_idx, Some(2));
    assert_eq!(sel_id, Some(103));
}

#[test]
fn test_v691_compact_labels_window_status_and_table_heights() {
    for lang in [Language::English, Language::Arabic] {
        for cls in StutterClassification::ALL {
            let short = compact_classification_label(cls, lang);
            assert!(!short.trim().is_empty());
            if lang == Language::English {
                assert!(
                    short.len() <= 26,
                    "Compact classification label too long: {short:?}"
                );
            }
            assert!(!cls.label(lang).is_empty());
        }

        for cand in [
            StutterCauseCandidate::GpuSaturationCandidate,
            StutterCauseCandidate::CpuProcessingPressureCandidate,
            StutterCauseCandidate::PhysicalRamPressure,
            StutterCauseCandidate::VramPressure,
            StutterCauseCandidate::StorageIoActivity,
            StutterCauseCandidate::MixedPressure,
            StutterCauseCandidate::InsufficientEvidence,
        ] {
            let short = compact_cause_label(cand, lang);
            assert!(!short.trim().is_empty());
        }

        let no_samp =
            telemetry_window_status_label(TelemetryWindowStatus::NoSamplesYet, None, lang);
        let gap = telemetry_window_status_label(TelemetryWindowStatus::RecordingGap, None, lang);
        let dummy_slice = TelemetrySliceMetrics {
            sample_count: 4,
            ..Default::default()
        };
        let avail = telemetry_window_status_label(
            TelemetryWindowStatus::SamplesAvailable,
            Some(&dummy_slice),
            lang,
        );
        assert!(!no_samp.contains("NoSamplesYet"));
        assert!(!gap.contains("RecordingGap"));
        assert!(avail.contains('4'));
    }

    // Adaptive height for 1-11 rows fits exact rendered rows with zero excessive whitespace
    for rows in [1usize, 7, 10, 11] {
        let expected = (rows as f32) * 36.0 + 2.0;
        for vh in [720.0f32, 768.0, 900.0, 1080.0] {
            let h_std = compute_episode_table_height(vh, rows, false);
            let h_exp = compute_episode_table_height(vh, rows, true);
            assert!(
                (h_std - expected).abs() < 0.01,
                "Expected exact fit height {expected} for {rows} rows @{vh}, got {h_std}"
            );
            assert!(
                (h_exp - expected).abs() < 0.01,
                "Expanded mode should also avoid empty void beneath {rows} rows: got {h_exp} vs {expected}"
            );
        }
    }

    // Larger datasets (18, 120) cap height cleanly for internal scrolling and enlarge when expanded
    for vh in [720.0f32, 768.0, 900.0, 1080.0] {
        for rows in [18usize, 120] {
            let std_h = compute_episode_table_height(vh, rows, false);
            let exp_h = compute_episode_table_height(vh, rows, true);
            assert!(
                (324.0..=420.0).contains(&std_h),
                "Unexpected standard max height {std_h} for {rows} rows @{vh}"
            );
            assert!(
                exp_h > std_h,
                "Expanded height ({exp_h}) must exceed standard height ({std_h}) for {rows} rows @{vh}"
            );
        }
    }
    let panel_11_h = compute_episode_table_height(900.0, 11, false) + 34.0;
    assert!(
        (350.0..=450.0).contains(&panel_11_h),
        "1440x900 11-row panel height {panel_11_h} should fall cleanly within 350-450px"
    );
}

#[test]
fn test_v691_stutters_explorer_datasets_and_multiviewport_rtl() {
    let _iso = IsolatedDataDirGuard::new("v691_datasets");
    let tmp_dir = std::env::temp_dir().join("pcdx_v691_datasets");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let db_path = tmp_dir.join("v691_datasets.db");
    let store = std::sync::Arc::new(TelemetryStore::open(&db_path).expect("open store"));

    let render_texts =
        |app: &mut PcDetectiveApp, w: f32, h: f32, lang: Language, scroll_y: f32| -> Vec<String> {
            let ctx = egui::Context::default();
            configure_workstation_theme_and_fonts(&ctx);
            if scroll_y.abs() > 1.0 {
                // Frame 1 registers ScrollArea geometry & pointer hover near top of central panel.
                let init_in = egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(w, h),
                    )),
                    events: vec![egui::Event::PointerMoved(egui::pos2(w - 60.0, 78.0))],
                    ..Default::default()
                };
                let _ = ctx.run(init_in, |ctx| app.render_ui_frame_for_test(ctx));
            }
            if scroll_y.abs() > 1.0 {
                // Apply wheel event across steps so tall expanded tables scroll cleanly to the inspector.
                let step = scroll_y / 3.0;
                for _ in 0..3 {
                    let step_in = egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(w, h),
                        )),
                        events: vec![
                            egui::Event::PointerMoved(egui::pos2(w - 60.0, 78.0)),
                            egui::Event::MouseWheel {
                                unit: egui::MouseWheelUnit::Point,
                                delta: egui::vec2(0.0, -step),
                                modifiers: egui::Modifiers::NONE,
                            },
                        ],
                        ..Default::default()
                    };
                    let _ = ctx.run(step_in, |ctx| app.render_ui_frame_for_test(ctx));
                }
            }
            let settled_in = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(w, h),
                )),
                ..Default::default()
            };
            let out = ctx.run(settled_in, |ctx| app.render_ui_frame_for_test(ctx));
            let mut texts = Vec::new();
            for s in &out.shapes {
                if let egui::epaint::Shape::Text(t) = &s.shape {
                    let txt = t.galley.text().to_owned();
                    if lang == Language::Arabic {
                        let base_ar = txt
                            .chars()
                            .filter(|c| ('\u{0621}'..='\u{064A}').contains(c))
                            .count();
                        let pres = txt.chars().any(|c| ('\u{FE70}'..='\u{FEFC}').contains(&c));
                        assert!(
                            base_ar < 2 || pres,
                            "Unshaped Arabic text in V6.9.1 explorer @{w}x{h}: {txt:?}"
                        );
                    }
                    assert!(
                        !txt.contains("NoSamplesYet") && !txt.contains("RecordingGap"),
                        "Raw TelemetryWindowStatus leaked into UI: {txt:?}"
                    );
                    texts.push(txt);
                }
            }
            texts
        };

    for lang in [Language::English, Language::Arabic] {
        for &(ep_count, expanded, show_all, w, h) in &[
            (0usize, false, false, 1440.0f32, 900.0f32),
            (1, false, false, 1440.0, 900.0),
            (7, false, false, 1366.0, 768.0),
            (18, false, false, 1280.0, 720.0),
            (18, true, false, 1440.0, 900.0),
            (120, false, false, 1440.0, 900.0),
            (120, true, true, 1920.0, 1080.0),
        ] {
            let mut app = PcDetectiveApp::new_headless_for_test(
                store.clone(),
                AppSettings {
                    language: lang,
                    view_mode: UiViewMode::Simple,
                    presentmon_live_capture_enabled: true,
                    ..Default::default()
                },
                Vec::new(),
                Vec::new(),
                None,
                ScreenTab::GamePerformanceDetective,
            );
            app.apply_tab15_synthetic_episodes_for_test(lang, ep_count);
            {
                let gd = app.game_detective_mut_for_test();
                gd.active_subpage = GameSubPage::GameplayAndStutters;
                gd.stutter_table_expanded = expanded;
                gd.stutter_show_all = show_all;
                if ep_count >= 7 {
                    gd.episode_sort = EpisodeSortField::WorstFrameTime;
                }
            }
            let top_rendered = render_texts(&mut app, w, h, lang, 0.0).join("\n");
            let mid_rendered = render_texts(&mut app, w, h, lang, 450.0).join("\n");
            let bot_rendered = render_texts(&mut app, w, h, lang, 950.0).join("\n");
            let bot2_rendered = render_texts(&mut app, w, h, lang, 1400.0).join("\n");
            let rendered =
                format!("{top_rendered}\n{mid_rendered}\n{bot_rendered}\n{bot2_rendered}");
            let actual_count = app
                .game_detective_mut_for_test()
                .focused_summary_cache
                .as_ref()
                .map(|s| s.stutter_episode_count)
                .unwrap_or(0);
            assert_eq!(
                actual_count, ep_count,
                "Synthetic dataset expected {ep_count} episodes, got {actual_count}"
            );
            if ep_count == 0 {
                if lang == Language::English {
                    assert!(
                        rendered.contains("No stutter episodes recorded"),
                        "Expected empty-state message for 0 episodes ({w}x{h})"
                    );
                }
            } else if lang == Language::English {
                assert!(
                    rendered.contains("Expand Table") || rendered.contains("Collapse Table"),
                    "Expected Expand/Collapse button in explorer ({ep_count}@{w}x{h})"
                );
                assert!(
                    rendered.contains("Before")
                        && rendered.contains("During")
                        && rendered.contains("After"),
                    "Expected Before/During/After inspector sections ({ep_count}, exp={expanded} @{w}x{h}). Got:\n{rendered}"
                );
                if ep_count == 120 && !show_all {
                    assert!(
                        rendered.contains("Showing 60 of 120"),
                        "Expected capped count badge 'Showing 60 of 120', got: {rendered}"
                    );
                } else if ep_count == 120 && show_all {
                    assert!(
                        rendered.contains("Showing 120 of 120"),
                        "Expected uncapped count badge 'Showing 120 of 120'"
                    );
                }
            }
        }
    }

    // Explicitly exercise NoSamplesYet + RecordingGap inspector slices via sparse history
    let id = TrackedGameIdentity {
        pid: 4242,
        name: "gap_test.exe".into(),
        start_time_secs: 1_760_000_123,
        exe_path: r"C:\Games\gap_test.exe".into(),
    };
    let anchor_ms = 1_763_600_000_000_i64;
    let mut sess = GameSession::start(id.clone(), anchor_ms);
    sess.identity = id.clone();
    let mut gd_gap = GameDetectiveState {
        active_subpage: GameSubPage::GameplayAndStutters,
        selected_candidate: Some(id.clone()),
        active_session: Some(sess),
        live_capture_started_unix_ms: Some(anchor_ms),
        analysis_scope: AnalysisScope::FullSession,
        ..Default::default()
    };
    let mut gap_samples = Vec::new();
    let mut ts_s = 0.0_f64;
    for _ in 0..35 {
        gap_samples.push(FrameSample {
            time_s: ts_s,
            frame_time_ms: 6.45,
            fps: 155.0,
            display_latency_ms: Some(8.0),
            gpu_active_ms: Some(4.5),
            dropped: Some(false),
            application: id.name.clone(),
            process_id: Some(id.pid),
            present_mode: None,
            swap_chain_address: None,
            displayed_time_ms: Some(6.45),
            focus_state: GameFocusState::Foreground,
        });
        ts_s += 0.05;
    }
    // Episode at ~10s, with telemetry ONLY before (+1s) and way after (+45s) -> During=RecordingGap, After=RecordingGap
    ts_s = 10.0;
    for ft in [88.0, 74.0, 52.0] {
        gap_samples.push(FrameSample {
            time_s: ts_s,
            frame_time_ms: ft,
            fps: 1000.0 / ft,
            display_latency_ms: Some(ft),
            gpu_active_ms: Some(25.0),
            dropped: Some(false),
            application: id.name.clone(),
            process_id: Some(id.pid),
            present_mode: None,
            swap_chain_address: None,
            displayed_time_ms: Some(ft),
            focus_state: GameFocusState::Foreground,
        });
        ts_s += ft / 1000.0;
    }
    for k in 0..10 {
        gap_samples.push(FrameSample {
            time_s: ts_s + (k as f64) * 0.02,
            frame_time_ms: 6.45,
            fps: 155.0,
            display_latency_ms: Some(8.0),
            gpu_active_ms: Some(4.5),
            dropped: Some(false),
            application: id.name.clone(),
            process_id: Some(id.pid),
            present_mode: None,
            swap_chain_address: None,
            displayed_time_ms: Some(6.45),
            focus_state: GameFocusState::Foreground,
        });
    }
    let gap_summary = summarize_frames(&gap_samples, true);
    gd_gap.frame_capture = FrameCaptureStatus::Available {
        source_name: "Gap Test".into(),
        samples: gap_samples,
        summary: Box::new(gap_summary),
        has_dropped_column: true,
    };
    let sparse_history = vec![
        make_frame(anchor_ms + 1_000, 40.0, Some(70), 30.0),
        make_frame(anchor_ms + 45_000, 42.0, Some(72), 32.0),
    ];
    let (_tx, _rx) = std::sync::mpsc::channel::<()>();
    let (cmd_tx, _cmd_rx) = crossbeam_channel::bounded(1);
    for lang in [Language::English, Language::Arabic] {
        let mut s = AppSettings {
            language: lang,
            presentmon_live_capture_enabled: true,
            ..Default::default()
        };
        let mut nav = None;
        let ctx = egui::Context::default();
        configure_workstation_theme_and_fonts(&ctx);
        let raw_input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1440.0, 1400.0),
            )),
            ..Default::default()
        };
        let out = ctx.run(raw_input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    render_game_detective_screen_full(
                        ui,
                        &mut gd_gap,
                        &mut s,
                        &sparse_history,
                        &[],
                        None,
                        &cmd_tx,
                        &mut nav,
                    );
                });
            });
        });
        let joined: Vec<String> = out
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::epaint::Shape::Text(t) => Some(t.galley.text().to_owned()),
                _ => None,
            })
            .collect();
        for txt in &joined {
            assert!(
                !txt.contains("NoSamplesYet") && !txt.contains("RecordingGap"),
                "Raw debug enum string leaked in gap test: {txt:?}"
            );
            if lang == Language::Arabic {
                let base_ar = txt
                    .chars()
                    .filter(|c| ('\u{0621}'..='\u{064A}').contains(c))
                    .count();
                let pres = txt.chars().any(|c| ('\u{FE70}'..='\u{FEFC}').contains(&c));
                assert!(base_ar < 2 || pres, "Unshaped Arabic in gap test: {txt:?}");
            }
        }
        if lang == Language::English {
            assert!(
                joined.iter().any(|t| t.contains("Recording Gap")),
                "Expected localized 'Recording Gap' badge for gap slice"
            );
        }
    }

    drop(store);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_v692_adaptive_table_height_and_smart_show_all_across_datasets() {
    let _iso = IsolatedDataDirGuard::new("v692_adaptive");
    let tmp_dir = std::env::temp_dir().join("pcdx_v692_adaptive_datasets");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let db_path = tmp_dir.join("v692_datasets.db");
    let store = std::sync::Arc::new(TelemetryStore::open(&db_path).expect("open store"));

    let collect_texts = |out: &egui::FullOutput, lang: Language| -> Vec<(String, egui::Pos2)> {
        let mut res = Vec::new();
        for s in &out.shapes {
            if let egui::epaint::Shape::Text(t) = &s.shape {
                let txt = t.galley.text().to_owned();
                if lang == Language::Arabic {
                    let base_ar = txt
                        .chars()
                        .filter(|c| ('\u{0621}'..='\u{064A}').contains(c))
                        .count();
                    let pres = txt.chars().any(|c| ('\u{FE70}'..='\u{FEFC}').contains(&c));
                    assert!(base_ar < 2 || pres, "Unshaped Arabic in V6.9.2: {txt:?}");
                }
                res.push((txt, t.pos));
            }
        }
        res
    };

    let sweep_viewport = |app: &mut PcDetectiveApp,
                          w: f32,
                          h: f32,
                          lang: Language|
     -> Vec<Vec<(String, egui::Pos2)>> {
        let ctx = egui::Context::default();
        configure_workstation_theme_and_fonts(&ctx);
        let hover_x = if lang == Language::Arabic {
            18.0
        } else {
            w - 18.0
        };
        let hover_pos = egui::pos2(hover_x, 220.0);
        let mut frames = Vec::new();
        for step in 0..=14usize {
            let mut events = vec![egui::Event::PointerMoved(hover_pos)];
            if (1..=10).contains(&step) {
                events.push(egui::Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Point,
                    delta: egui::vec2(0.0, -200.0),
                    modifiers: egui::Modifiers::NONE,
                });
            }
            let out = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(w, h),
                    )),
                    time: Some((step as f64) * 0.12),
                    predicted_dt: 1.0 / 60.0,
                    events,
                    ..Default::default()
                },
                |ctx| app.render_ui_frame_for_test(ctx),
            );
            frames.push(collect_texts(&out, lang));
        }
        frames
    };

    for lang in [Language::English, Language::Arabic] {
        for &(ep_count, show_all, expanded, w, h) in &[
            (0usize, false, false, 1440.0f32, 900.0f32),
            (1, false, false, 1440.0, 900.0),
            (7, false, false, 1280.0, 720.0),
            (11, false, false, 1440.0, 900.0),
            (11, false, false, 1280.0, 720.0),
            (18, false, false, 1440.0, 900.0),
            (18, false, true, 1440.0, 900.0),
            (120, false, false, 1440.0, 900.0),
            (120, true, false, 1440.0, 900.0),
            (120, true, true, 1280.0, 720.0),
        ] {
            let mut app = PcDetectiveApp::new_headless_for_test(
                store.clone(),
                AppSettings {
                    language: lang,
                    view_mode: UiViewMode::Simple,
                    presentmon_live_capture_enabled: true,
                    ..Default::default()
                },
                Vec::new(),
                Vec::new(),
                None,
                ScreenTab::GamePerformanceDetective,
            );
            app.apply_tab15_synthetic_episodes_for_test(lang, ep_count);
            {
                let gd = app.game_detective_mut_for_test();
                gd.active_subpage = GameSubPage::GameplayAndStutters;
                gd.stutter_show_all = show_all;
                gd.stutter_table_expanded = expanded;
            }
            let frames = sweep_viewport(&mut app, w, h, lang);
            let items: Vec<(String, egui::Pos2)> =
                frames.iter().flat_map(|f| f.iter().cloned()).collect();
            let joined = items
                .iter()
                .map(|(t, _)| t.as_str())
                .collect::<Vec<_>>()
                .join("\n");

            if lang == Language::English {
                let expect_show_all = ep_count == 120 && !show_all;
                if expect_show_all {
                    assert!(
                        joined.contains("Show All Episodes (120)"),
                        "Expected Show All button for capped 120 episodes ({w}x{h})"
                    );
                } else {
                    assert!(
                        !joined.contains("Show All Episodes"),
                        "Show All Episodes button must stay hidden when all {ep_count} episodes are visible (show_all={show_all}, @{w}x{h})"
                    );
                }
            }

            if (1..=11).contains(&ep_count) {
                for id in 1..=ep_count {
                    let needle = format!("#{id}");
                    assert!(
                        items.iter().any(|(t, _)| t == &needle),
                        "Expected row {needle} rendered without clipping in {ep_count}-row adaptive table @{w}x{h}"
                    );
                }
                if lang == Language::English {
                    let mut saw_pair = false;
                    for frame_items in &frames {
                        if let (Some(last_row_pos), Some(insp_pos)) = (
                            frame_items
                                .iter()
                                .find(|(t, _)| t == &format!("#{ep_count}"))
                                .map(|(_, p)| *p),
                            frame_items
                                .iter()
                                .find(|(t, _)| t.contains("Before (-5s..-0.5s)"))
                                .map(|(_, p)| *p),
                        ) {
                            saw_pair = true;
                            let gap_to_inspector = insp_pos.y - last_row_pos.y;
                            assert!(
                                gap_to_inspector < 240.0,
                                "Excessive blank void ({gap_to_inspector}px) between last row #{ep_count} and Inspector in {ep_count}-episode table"
                            );
                        }
                    }
                    assert!(
                        saw_pair,
                        "Expected last row #{ep_count} and Before inspector visible together in {ep_count}-row adaptive layout @{w}x{h}"
                    );
                }
            }
        }
    }

    // Filtered dynamic count: High reduces 120 down to 24 (<= 60) -> Show All hidden;
    // Severe reduces 120 down to 96 (> 60) -> Show All dynamically shows (96).
    let mut app = PcDetectiveApp::new_headless_for_test(
        store.clone(),
        AppSettings {
            language: Language::English,
            view_mode: UiViewMode::Simple,
            presentmon_live_capture_enabled: true,
            ..Default::default()
        },
        Vec::new(),
        Vec::new(),
        None,
        ScreenTab::GamePerformanceDetective,
    );
    app.apply_tab15_synthetic_episodes_for_test(Language::English, 120);
    {
        let gd = app.game_detective_mut_for_test();
        if let Some(summary) = gd.focused_summary_cache.as_mut() {
            for (i, ep) in summary.stutter_episodes.iter_mut().enumerate() {
                ep.severity = if i % 5 == 3 {
                    pc_detective_x::diagnostics::game_perf::StutterSeverity::High
                } else {
                    pc_detective_x::diagnostics::game_perf::StutterSeverity::Severe
                };
            }
        }
        gd.active_subpage = GameSubPage::GameplayAndStutters;
        gd.episode_filter = EpisodeFilterMode::High;
    }
    let high_frames = sweep_viewport(&mut app, 1440.0, 900.0, Language::English);
    let high_txt = high_frames
        .into_iter()
        .flatten()
        .map(|(t, _)| t)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !high_txt.contains("Show All Episodes"),
        "Show All Episodes must hide when filtered subset has <= 60 matches: {high_txt}"
    );
    assert!(high_txt.contains("Showing 24 of 120 episodes"));

    app.game_detective_mut_for_test().episode_filter = EpisodeFilterMode::Severe;
    let sev_frames = sweep_viewport(&mut app, 1440.0, 900.0, Language::English);
    let sev_txt = sev_frames
        .into_iter()
        .flatten()
        .map(|(t, _)| t)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        sev_txt.contains("Show All Episodes (96)"),
        "Expected dynamic filtered Show All count 'Show All Episodes (96)', got: {sev_txt}"
    );

    drop(store);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn test_v692_worst_ms_sort_selection_persistence_and_live_inspector_updates() {
    let _iso = IsolatedDataDirGuard::new("v692_sort_inspector");
    let tmp_dir = std::env::temp_dir().join("pcdx_v692_sort_inspector");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let db_path = tmp_dir.join("v692_sort_inspector.db");
    let store = std::sync::Arc::new(TelemetryStore::open(&db_path).expect("open store"));

    let mut app = PcDetectiveApp::new_headless_for_test(
        store.clone(),
        AppSettings {
            language: Language::English,
            view_mode: UiViewMode::Simple,
            presentmon_live_capture_enabled: true,
            ..Default::default()
        },
        Vec::new(),
        Vec::new(),
        None,
        ScreenTab::GamePerformanceDetective,
    );
    app.apply_tab15_synthetic_episodes_for_test(Language::English, 18);
    {
        let gd = app.game_detective_mut_for_test();
        gd.active_subpage = GameSubPage::GameplayAndStutters;
        gd.episode_sort = EpisodeSortField::WorstFrameTime;
    }

    let sweep_1440 = |app: &mut PcDetectiveApp, lang: Language| -> Vec<Vec<(String, egui::Pos2)>> {
        let ctx = egui::Context::default();
        configure_workstation_theme_and_fonts(&ctx);
        let hover_x = if lang == Language::Arabic {
            18.0
        } else {
            1422.0
        };
        let hover_pos = egui::pos2(hover_x, 220.0);
        let mut frames = Vec::new();
        for step in 0..=14usize {
            let mut events = vec![egui::Event::PointerMoved(hover_pos)];
            if (1..=10).contains(&step) {
                events.push(egui::Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Point,
                    delta: egui::vec2(0.0, -200.0),
                    modifiers: egui::Modifiers::NONE,
                });
            }
            let out = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1440.0, 900.0),
                    )),
                    time: Some((step as f64) * 0.12),
                    predicted_dt: 1.0 / 60.0,
                    events,
                    ..Default::default()
                },
                |ctx| app.render_ui_frame_for_test(ctx),
            );
            let texts = out
                .shapes
                .iter()
                .filter_map(|s| match &s.shape {
                    egui::epaint::Shape::Text(t) => Some((t.galley.text().to_owned(), t.pos)),
                    _ => None,
                })
                .collect();
            frames.push(texts);
        }
        frames
    };

    // 1. Worst ms descending order verified visually in Y screen order: larger spikes appear first
    let frames_ep5 = sweep_1440(&mut app, Language::English);
    let table_items = frames_ep5
        .iter()
        .find(|f| {
            ["215.0 ms", "205.0 ms", "195.0 ms", "138.0 ms"]
                .iter()
                .all(|lbl| f.iter().any(|(t, _)| t == lbl))
        })
        .expect("Expected all 4 descending peak labels visible together in one frame");
    let peak_positions: Vec<f32> = ["215.0 ms", "205.0 ms", "195.0 ms", "138.0 ms"]
        .iter()
        .map(|lbl| {
            table_items
                .iter()
                .find(|(t, _)| t == lbl)
                .map(|(_, p)| p.y)
                .unwrap_or_else(|| panic!("Expected peak row value {lbl} in table"))
        })
        .collect();
    for pair in peak_positions.windows(2) {
        assert!(
            pair[0] < pair[1],
            "Worst ms must render strictly descending top-to-bottom: {:?}",
            peak_positions
        );
    }
    let top_insp = frames_ep5
        .iter()
        .flatten()
        .map(|(t, _)| t.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        top_insp.contains("Episode #5 ("),
        "Initial selection on Worst ms should select worst episode #5, got:\n{top_insp}"
    );

    // 2. Switching selected episodes updates Inspector title AND Before/During/After slice metrics
    app.game_detective_mut_for_test().selected_episode_id = Some(2);
    let txt_ep2 = sweep_1440(&mut app, Language::English)
        .into_iter()
        .flatten()
        .map(|(t, _)| t)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        txt_ep2.contains("Episode #2 ("),
        "Expected Inspector updated to Episode #2"
    );
    assert!(
        txt_ep2.contains("94.0%"),
        "Expected Episode #2 CPU pressure metrics inside Before/During/After panels, got:\n{txt_ep2}"
    );
    assert!(
        txt_ep2.contains("Temporal correlation candidate")
            && txt_ep2.contains("not definitive proof of root cause"),
        "Diagnostic disclaimers must remain preserved, got:\n{txt_ep2}"
    );

    app.game_detective_mut_for_test().selected_episode_id = Some(3);
    let txt_ep3 = sweep_1440(&mut app, Language::English)
        .into_iter()
        .flatten()
        .map(|(t, _)| t)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        txt_ep3.contains("Episode #3 ("),
        "Expected Inspector updated to Episode #3"
    );
    assert!(
        txt_ep3.contains("4800 MB"),
        "Expected Episode #3 External RAM Leader (chrome.exe 4800 MB) in inspector, got:\n{txt_ep3}"
    );

    // 3. Changing sort order preserves selected episode #3 by episode_id
    app.game_detective_mut_for_test().episode_sort = EpisodeSortField::NewestFirst;
    let txt_ep3_resorted = sweep_1440(&mut app, Language::English)
        .into_iter()
        .flatten()
        .map(|(t, _)| t)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        txt_ep3_resorted.contains("Episode #3 ("),
        "Selection must persist by episode_id across sort change"
    );

    // 4. Arabic RTL alignment order: '#' sits right of 't+13.00s', which sits right of '215.0 ms'
    let mut app_ar = PcDetectiveApp::new_headless_for_test(
        store.clone(),
        AppSettings {
            language: Language::Arabic,
            view_mode: UiViewMode::Simple,
            presentmon_live_capture_enabled: true,
            ..Default::default()
        },
        Vec::new(),
        Vec::new(),
        None,
        ScreenTab::GamePerformanceDetective,
    );
    app_ar.apply_tab15_synthetic_episodes_for_test(Language::Arabic, 18);
    {
        let gd = app_ar.game_detective_mut_for_test();
        gd.active_subpage = GameSubPage::GameplayAndStutters;
        gd.episode_sort = EpisodeSortField::WorstFrameTime;
    }
    let frames_ar = sweep_1440(&mut app_ar, Language::Arabic);
    let items_ar = frames_ar
        .iter()
        .find(|f| {
            f.iter().any(|(t, _)| t == "#")
                && f.iter().any(|(t, _)| t.contains("t+13.00s"))
                && f.iter().any(|(t, _)| t == "215.0 ms")
        })
        .expect("Arabic table headers and #5 row in one coherent frame");
    let hash_x = items_ar
        .iter()
        .find(|(t, _)| t == "#")
        .map(|(_, p)| p.x)
        .expect("Arabic table '#' header");
    let ts_x = items_ar
        .iter()
        .find(|(t, _)| t.contains("t+13.00s"))
        .map(|(_, p)| p.x)
        .expect("Arabic timestamp cell");
    let peak_x = items_ar
        .iter()
        .find(|(t, _)| t == "215.0 ms")
        .map(|(_, p)| p.x)
        .expect("Arabic peak ms cell");
    assert!(
        hash_x > ts_x && ts_x > peak_x,
        "Expected right-to-left Arabic column progression: # ({hash_x}) > timestamp ({ts_x}) > peak ({peak_x})"
    );

    drop(store);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn auto_selection_never_tracks_busy_desktop_apps_or_memory_compression() {
    use pc_detective_x::diagnostics::game_perf::select_auto_game_candidate;
    let mut list = Vec::new();
    for (i, name) in [
        "Memory Compression",
        "Photos.exe",
        "codex.exe",
        "example-editor.exe",
    ]
    .iter()
    .enumerate()
    {
        let mut proc = game_proc(100 + i as u32, name, 5, 80.0);
        proc.exe_path = if i == 0 {
            String::new()
        } else {
            format!(r"C:\Tools\{name}")
        };
        list.push(proc);
    }
    assert!(select_auto_game_candidate(&list, 777).is_none());
    let mut roblox = game_proc(312, "RobloxPlayerBeta.exe", 20, 0.2);
    roblox.exe_path =
        r"C:\Users\Guest\AppData\Local\Roblox\Versions\player\RobloxPlayerBeta.exe".into();
    list.push(roblox);
    assert_eq!(select_auto_game_candidate(&list, 777).unwrap().pid, 312);
}

#[test]
fn low_cpu_gpu_bound_games_detected_while_uwp_utilities_and_kernel_pseudo_procs_excluded() {
    use pc_detective_x::diagnostics::game_perf::{
        classify_process_candidate, detect_supported_game_candidate,
        rank_all_non_system_candidates, select_auto_game_candidate, ProcessCandidateKind,
    };
    let mut uwp_photos = game_proc(401, "Photos.exe", 10, 45.0);
    uwp_photos.exe_path =
        r"C:\Program Files\WindowsApps\Microsoft.Windows.Photos_2026.1\Photos.exe".into();
    let mut uwp_snip = game_proc(402, "SnippingTool.exe", 10, 35.0);
    uwp_snip.exe_path =
        r"C:\Program Files\WindowsApps\Microsoft.ScreenSketch_11.2409\SnippingTool\SnippingTool.exe"
            .into();
    let mut mem_comp = game_proc(403, "MemCompression", 1, 25.0);
    mem_comp.exe_path = String::new();
    let mut vmmem = game_proc(404, "vmmem", 1, 60.0);
    vmmem.exe_path = String::new();
    let mut term = game_proc(405, "WindowsTerminal.exe", 10, 30.0);
    term.exe_path =
        r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal\WindowsTerminal.exe".into();

    assert_eq!(
        classify_process_candidate(&uwp_photos, 777),
        ProcessCandidateKind::ExcludedUtilityOrLauncher
    );
    assert_eq!(
        classify_process_candidate(&uwp_snip, 777),
        ProcessCandidateKind::ExcludedUtilityOrLauncher
    );
    assert_eq!(
        classify_process_candidate(&mem_comp, 777),
        ProcessCandidateKind::SystemProcess
    );
    assert_eq!(
        classify_process_candidate(&vmmem, 777),
        ProcessCandidateKind::SystemProcess
    );
    assert_eq!(
        classify_process_candidate(&term, 777),
        ProcessCandidateKind::ExcludedUtilityOrLauncher
    );

    let non_games = vec![uwp_photos, uwp_snip, mem_comp, vmmem, term];
    assert!(select_auto_game_candidate(&non_games, 777).is_none());
    assert!(detect_supported_game_candidate(&non_games, 777, Some(401)).is_none());
    let all_non_sys = rank_all_non_system_candidates(&non_games, 777);
    assert!(
        !all_non_sys
            .iter()
            .any(|(p, _)| p.pid == 403 || p.pid == 404),
        "Kernel/virtual pseudo-processes must never appear in non-system candidate lists"
    );

    // Low-CPU (1.2% CPU, well below 20%) GPU-bound Steam library game must still be detected!
    let mut low_cpu_game = game_proc(512, "HollowKnight.exe", 40, 1.2);
    low_cpu_game.working_set_mb = 1450;
    low_cpu_game.exe_path =
        r"D:\SteamLibrary\steamapps\common\Hollow Knight\HollowKnight.exe".into();
    let mut combined = non_games;
    combined.push(low_cpu_game);
    let det = detect_supported_game_candidate(&combined, 777, Some(512))
        .expect("Low-CPU Steam game must be detected without needing >=20% CPU");
    assert_eq!(det.identity.pid, 512);
}
