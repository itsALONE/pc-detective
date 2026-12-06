mod common;

use common::IsolatedDataDirGuard;
use pc_detective_x::app::{HistTimeRange, PcDetectiveApp};
use pc_detective_x::collectors::{
    spawn_collector_worker, CollectorCommand, GpuTelemetry, ProcessLeakAssessment,
    ProcessTelemetry, SelfResourceMetrics, TelemetryFrame, TrackedGameIdentity,
};
use pc_detective_x::diagnostics::game_perf::{
    build_game_session_summary, build_plain_game_diagnosis,
    build_plain_system_health_diagnosis_for_findings, build_startup_self_check_report,
    classify_spike_cause_candidate, correlate_episodes_with_telemetry,
    correlate_spikes_with_telemetry, diagnose_game_session_with_meta,
    filter_focused_gameplay_samples, summarize_frames_with_thresholds, AnalysisScope,
    AnomalyWindowKind, FocusTimeline, FrameCaptureStatus, FrameSample, FrameSpikeEvent,
    FrameSpikeThresholds, GameDiagnosticInput, GameFocusState, GameSession,
    GameTelemetryAggregates, LiveCaptureState, PlainDiagnosticVerdict, SelfCheckState,
    SpikeCorrelationStatus, StartupSelfCheckInput, StutterCauseCandidate,
};
use pc_detective_x::diagnostics::stutter_evidence::{
    build_session_stutter_diagnosis_summary, evaluate_spike_forensics, EvidenceStrength,
    EvidenceTone, HonestSpikeSeverity, SpikeEvidenceCategory,
};
use pc_detective_x::diagnostics::{DiagnosticFinding, EvidenceStatus};
use pc_detective_x::settings::{
    app_data_directory, AppSettings, Language, PerformanceMode, UiViewMode,
};
use pc_detective_x::storage::blackbox::BlackBox;
use pc_detective_x::storage::game_sessions::{
    build_summary_for_record, compare_saved_sessions, default_game_sessions_dir, make_session_id,
    CleanupTrigger, ComparisonScopeMode, GameSessionStore, RetentionPolicy, SavedDataOrigin,
    SavedGameSessionRecord, SavedSessionStatus, SessionTriggerKind, GAME_SESSION_SCHEMA_VERSION,
};
use pc_detective_x::storage::{TelemetryStore, MAX_TELEMETRY_DB_ROWS, RECENT_FULL_RES_DB_ROWS};
use pc_detective_x::ui::i18n::{shape_arabic_for_egui, wrap_and_shape_arabic_with_measurer};
use pc_detective_x::ui::screens_game::{GameSubPage, SpikeFilterMode, SpikeSortField};
use pc_detective_x::ui::spike_explorer::filter_and_sort_spike_rows;
use pc_detective_x::ui::{configure_workstation_theme_and_fonts, ScreenTab};
use pc_detective_x::windows::{
    SensorAvailability, SourcedMetric, StorageSmartHealth, SystemMemoryDetails,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let unique = format!(
            "pcdx_v615_{prefix}_{}_{}",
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

fn strip_isolates(s: &str) -> String {
    s.chars()
        .filter(|c| !matches!(c, '\u{2066}' | '\u{2067}' | '\u{2068}' | '\u{2069}'))
        .collect()
}

fn render_ui_text_with_size(
    ctx: &egui::Context,
    app: &mut PcDetectiveApp,
    width: f32,
    height: f32,
) -> String {
    let raw = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(width, height),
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

fn make_sample_telemetry(ts_ms: i64, ram_used_mb: u64, ram_total_mb: u64) -> TelemetryFrame {
    let cores: Vec<f32> = (0..32)
        .map(|i| match i {
            8 => 94.5,
            10 => 82.4,
            12 => 68.7,
            _ => 24.0 + (i % 7) as f32 * 4.5,
        })
        .collect();
    TelemetryFrame {
        timestamp_unix_ms: ts_ms,
        uptime_secs: 4200,
        cpu_total_pct: 36.2,
        cpu_per_core_pct: cores,
        cpu_frequency_mhz: 4800,
        cpu_temp_c: SourcedMetric::unavailable(
            SensorAvailability::KernelDriverRequired,
            "Direct CPU DTS MSR Sensor",
        ),
        gpu: GpuTelemetry {
            model_name: "NVIDIA GeForce RTX 4070 Ti SUPER".to_owned(),
            utilization_pct: SourcedMetric::available(87, "NVML"),
            temperature_c: SourcedMetric::available(55, "NVML"),
            vram_used_mb: SourcedMetric::available(5300, "DXGI"),
            dxgi_process_vram_mb: SourcedMetric::unavailable(
                SensorAvailability::ApiUnavailable,
                "Unavailable",
            ),
            vram_total_mb: SourcedMetric::available(16376, "DXGI"),
            power_draw_w: SourcedMetric::available(230.0, "NVML"),
            core_clock_mhz: SourcedMetric::available(2850, "NVML"),
        },
        memory: SystemMemoryDetails {
            total_physical_mb: ram_total_mb,
            available_physical_mb: ram_total_mb.saturating_sub(ram_used_mb),
            in_use_physical_mb: ram_used_mb,
            commit_total_mb: SourcedMetric::available(ram_used_mb + 2000, "Win32"),
            commit_limit_mb: SourcedMetric::available(56000, "Win32"),
            standby_cached_mb: SourcedMetric::unavailable(
                SensorAvailability::ApiUnavailable,
                "Unavailable",
            ),
            page_faults_per_sec: SourcedMetric::unavailable(
                SensorAvailability::ApiUnavailable,
                "Unavailable",
            ),
        },
        disk_total_read_mbps: 1.2,
        disk_total_write_mbps: 0.5,
        top_processes: Vec::new(),
        storage_health: Vec::new(),
        self_overhead: SelfResourceMetrics {
            app_cpu_pct: 0.12,
            app_working_set_mb: 326.0,
            app_private_mb: 352.0,
            db_size_kb: 1552,
            db_writes_total: 4,
            collection_duration_us: 1200,
            blackbox_records_total: 10,
            blackbox_session_records: 10,
            blackbox_session_start_ms: ts_ms,
            blackbox_last_sample_ms: ts_ms,
        },
    }
}

#[test]
fn p0_settings_utf8_bom_partial_and_legacy_preserve_smart_auto_and_presentmon() {
    // 1. UTF-8 BOM + partial JSON (as produced by PowerShell tools / legacy configs)
    let bom_partial = "\u{FEFF}{\"mode\":\"Balanced\",\"language\":\"Arabic\",\"smart_auto_capture_enabled\":true,\"presentmon_live_capture_enabled\":true,\"view_mode\":\"Advanced\"}";
    let rep1 = AppSettings::from_json_str_with_report(bom_partial);
    assert!(!rep1.recovered_partially);
    assert!(rep1.warning_en.is_none());
    assert!(rep1.settings.smart_auto_capture_enabled);
    assert!(rep1.settings.presentmon_live_capture_enabled);
    assert!(rep1.settings.allows_smart_auto_capture());
    assert!(rep1.settings.allows_presentmon_live_capture());
    assert_eq!(rep1.settings.language, Language::Arabic);
    assert_eq!(rep1.settings.view_mode, UiViewMode::Advanced);
    assert_eq!(rep1.settings.game_session_retention_hours, 72);
    assert_eq!(rep1.settings.game_session_max_storage_mib, 500);

    // 2. Legacy V5/V4 style JSON without V6.10/V6.11 keys
    let legacy_json = r#"{
        "mode": "Eco",
        "language": "English",
        "retention_hours": 48,
        "redact_pii_on_export": true,
        "ai_assistant_enabled": false,
        "ai_endpoint_url": "http://127.0.0.1:11434/api/generate",
        "suspend_ui_when_minimized": true
    }"#;
    let rep2 = AppSettings::from_json_str_with_report(legacy_json);
    assert!(!rep2.recovered_partially);
    assert_eq!(rep2.settings.mode, PerformanceMode::Eco);
    assert_eq!(rep2.settings.effective_retention_hours(), 48);
    assert_eq!(rep2.settings.game_session_retention_hours, 72);
}

#[test]
fn p0_settings_invalid_fields_and_corrupt_json_never_silently_disable_optins() {
    // Valid JSON object with invalid enum + invalid numeric field alongside enabled Smart Auto + PresentMon
    let invalid_field_json = "\u{FEFF}{\
        \"mode\": \"FutureOverdriveMode\",\
        \"frame_spike_threshold_ms\": \"not_a_number\",\
        \"smart_auto_capture_enabled\": true,\
        \"presentmon_live_capture_enabled\": true,\
        \"language\": \"Arabic\",\
        \"presentmon_exe_path\": \"C:\\\\Tools\\\\PresentMon.exe\"\
    }";
    let rep = AppSettings::from_json_str_with_report(invalid_field_json);
    assert!(rep.recovered_partially);
    assert!(rep.warning_en.is_some());
    assert!(rep.warning_ar.is_some());
    assert!(
        rep.settings.smart_auto_capture_enabled,
        "Invalid unrelated field must NEVER disable smart_auto_capture_enabled"
    );
    assert!(
        rep.settings.presentmon_live_capture_enabled,
        "Invalid unrelated field must NEVER disable presentmon_live_capture_enabled"
    );
    assert_eq!(rep.settings.language, Language::Arabic);
    assert_eq!(rep.settings.mode, PerformanceMode::Balanced);
    assert!((rep.settings.frame_spike_threshold_ms - 33.34).abs() < 0.01);
    assert_eq!(rep.settings.presentmon_exe_path, r"C:\Tools\PresentMon.exe");

    // Truncated/damaged JSON syntax still preserves opt-in booleans via fallback scan
    let damaged_json = "\u{FEFF}{\n  \"language\": \"English\",\n  \"view_mode\": \"Advanced\",\n  \"smart_auto_capture_enabled\": true,\n  \"presentmon_live_capture_enabled\": true,\n  \"broken_trailing\": ";
    let rep_dmg = AppSettings::from_json_str_with_report(damaged_json);
    assert!(rep_dmg.recovered_partially);
    assert!(rep_dmg.warning_en.is_some());
    assert!(rep_dmg.settings.smart_auto_capture_enabled);
    assert!(rep_dmg.settings.presentmon_live_capture_enabled);
    assert_eq!(rep_dmg.settings.view_mode, UiViewMode::Advanced);
}

#[test]
fn p0_settings_disk_load_bom_preserves_smart_auto_and_backs_up_corrupt_file() {
    let iso = IsolatedDataDirGuard::new("settings_disk");
    let data_dir = app_data_directory();
    assert!(data_dir.starts_with(iso.path()));

    // Write UTF-8 BOM + partial settings file on disk
    let mut raw_bytes = vec![0xEFu8, 0xBB, 0xBF];
    raw_bytes.extend_from_slice(
        br#"{"smart_auto_capture_enabled":true,"presentmon_live_capture_enabled":true,"mode":"DeepDiagnostic"}"#,
    );
    fs::write(iso.path().join("settings.json"), raw_bytes).unwrap();

    let report = AppSettings::load_from_disk_with_report();
    assert!(!report.recovered_partially);
    assert!(report.settings.smart_auto_capture_enabled);
    assert!(report.settings.presentmon_live_capture_enabled);
    assert_eq!(report.settings.mode, PerformanceMode::DeepDiagnostic);

    // Also verify corrupt syntax writes a backup without losing Smart Auto flag
    fs::write(
        iso.path().join("settings.json"),
        b"{\"smart_auto_capture_enabled\": true, \"broken\": ",
    )
    .unwrap();
    let corrupt_rep = AppSettings::load_from_disk_with_report();
    assert!(corrupt_rep.recovered_partially);
    assert!(corrupt_rep.settings.smart_auto_capture_enabled);
    let has_backup = fs::read_dir(iso.path()).unwrap().flatten().any(|e| {
        e.file_name()
            .to_string_lossy()
            .starts_with("settings.json.corrupt_backup.")
    });
    assert!(has_backup, "Must preserve corrupt settings backup copy");
}

#[test]
fn p0_redb_lock_retry_corrupt_isolation_and_nonblocking_dual_launch() {
    let _iso = IsolatedDataDirGuard::new("db_lock_iso");
    let dir = TempTestDir::new("db_lock");
    let db_path = dir.path().join("telemetry.redb");

    // Hold active TelemetryStore lock in parent test process
    let store = TelemetryStore::open_resilient(&db_path, Duration::from_millis(200))
        .expect("initial DB open")
        .0;

    // 1. Secondary in-process open returns DatabaseAlreadyOpen cleanly after bounded retry
    let err = TelemetryStore::open_with_lock_retry(&db_path, Duration::from_millis(150))
        .err()
        .expect("must report DatabaseAlreadyOpen while held");
    assert!(matches!(err, redb::Error::DatabaseAlreadyOpen));

    // 2. Spawn actual pc-detective-x binary pointing at locked PCDX_DATA_DIR:
    //    must exit rapidly (< 6s) with non-zero code instead of hanging forever in MessageBoxW!
    if let Some(bin_path) = option_env!("CARGO_BIN_EXE_pc-detective-x") {
        let t0 = Instant::now();
        let output = Command::new(bin_path)
            .env("PCDX_DATA_DIR", dir.path())
            .env("PCDX_NON_INTERACTIVE", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("spawn duplicate instance");
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_secs(10),
            "Duplicate instance hung for {:?} — blocking startup MessageBox regression!",
            elapsed
        );
        assert_eq!(output.status.code(), Some(2));

        let startup_log = fs::read_to_string(dir.path().join("logs/pcdx_startup.log"))
            .expect("startup log must be written on DB lock");
        assert!(
            startup_log.contains("already running")
                || startup_log.contains("DatabaseAlreadyOpen")
                || startup_log.contains("lock")
        );
    }

    // 3. Releasing lock allows sequential open to succeed
    drop(store);
    let reopened = TelemetryStore::open_with_lock_retry(&db_path, Duration::from_millis(500));
    assert!(reopened.is_ok(), "must reopen cleanly once lock drops");
    drop(reopened);

    // 4. Corrupt telemetry.redb is isolated cleanly without wiping directory
    let corrupt_dir = TempTestDir::new("db_corrupt");
    let corrupt_db = corrupt_dir.path().join("telemetry.redb");
    fs::write(&corrupt_db, b"NOT_A_VALID_REDB_FILE_HEADER_1234567890").unwrap();
    let (recovered_store, note) =
        TelemetryStore::open_resilient(&corrupt_db, Duration::from_millis(200))
            .expect("corrupt DB should recover cleanly");
    assert!(note.is_some());
    drop(recovered_store);
    let has_corrupt_backup = fs::read_dir(corrupt_dir.path())
        .unwrap()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().contains(".corrupt."));
    assert!(has_corrupt_backup, "must preserve corrupt redb artifact");
}

#[test]
fn p1_p2_cpu_bars_arabic_rtl_and_command_center_accuracy_all_views() {
    let _iso = IsolatedDataDirGuard::new("v615_ui_matrix");
    let now_ms = 1_794_935_000_000i64;
    let frame = make_sample_telemetry(now_ms, 31_850, 32_524);

    // P2 Command Center Alert Accuracy: RAM saturation at 55°C GPU & 0 crashes
    // must NOT falsely mention thermal or crash signals!
    let mem_finding = DiagnosticFinding {
        id: "mem-pressure-PhysicalMemoryPressure".to_owned(),
        title_en: "Physical Memory Working-Set Pressure".to_owned(),
        title_ar: "ضغط الذاكرة الفعلية".to_owned(),
        status: EvidenceStatus::VerifiedObservation,
        facts_observed_en: vec!["97.9% physical RAM in use".to_owned()],
        facts_observed_ar: vec!["97.9% من الذاكرة مستخدمة".to_owned()],
        root_cause_explanation_en: "Heavy active workloads".to_owned(),
        root_cause_explanation_ar: "أحمال عمل نشطة".to_owned(),
        remediation_steps_en: Vec::new(),
        remediation_steps_ar: Vec::new(),
        incident_timestamp_ms: Some(now_ms),
        source: "Win32".to_owned(),
        missing_evidence_en: Vec::new(),
        missing_evidence_ar: Vec::new(),
    };
    let diag = build_plain_system_health_diagnosis_for_findings(Some(&frame), &[mem_finding]);
    assert_eq!(diag.badge_en, "Critical Attention");
    assert!(
        diag.what_happening_en.contains("critical memory pressure"),
        "Expected exact memory mention, got: {}",
        diag.what_happening_en
    );
    assert!(
        !diag.what_happening_en.contains("thermal") && !diag.what_happening_en.contains("crash"),
        "Must NOT mention thermal or crash when only memory pressure is active: {}",
        diag.what_happening_en
    );

    // Headless render matrix covering EN/AR x Simple/Advanced across CPU Detective, Command Center & Game History labels
    for (lang, view) in [
        (Language::English, UiViewMode::Simple),
        (Language::English, UiViewMode::Advanced),
        (Language::Arabic, UiViewMode::Simple),
        (Language::Arabic, UiViewMode::Advanced),
    ] {
        let dir = TempTestDir::new("ui_matrix");
        let store = Arc::new(TelemetryStore::open(&dir.path().join("t.db")).unwrap());
        let settings = AppSettings {
            language: lang,
            view_mode: view,
            smart_auto_capture_enabled: true,
            presentmon_live_capture_enabled: true,
            ..Default::default()
        };
        let (mut app, frame_tx, _ev_tx) = PcDetectiveApp::new_headless_with_channels_for_test(
            store,
            settings,
            Vec::new(),
            Vec::new(),
            None,
            ScreenTab::CommandCenter,
        );
        frame_tx.send(frame.clone()).unwrap();
        let ctx = egui::Context::default();
        configure_workstation_theme_and_fonts(&ctx);

        let overview_txt = render_ui_text_with_size(&ctx, &mut app, 1440.0, 920.0);
        if lang == Language::English {
            if view.is_advanced() {
                assert!(overview_txt.contains("15. Game Performance & Crashes"));
                assert!(overview_txt.contains("11. System Timeline"));
                assert!(!overview_txt.contains("Session History"));
            } else {
                assert!(overview_txt.contains("System Timeline"));
                assert!(!overview_txt.contains("Session History"));
            }
        } else {
            let timeline_ar = shape_arabic_for_egui(if view.is_advanced() {
                "11. الخط الزمني للنظام"
            } else {
                "الخط الزمني للنظام"
            });
            assert!(overview_txt.contains(&strip_isolates(&timeline_ar)));
        }

        // Verify Tab 3 CPU Detective renders separated percentages cleanly at high loads (94.5%, 82.4%)
        app.set_active_tab_for_test(ScreenTab::CpuDetective);
        let cpu_txt = render_ui_text_with_size(&ctx, &mut app, 1440.0, 1400.0);
        if view.is_advanced() {
            assert!(cpu_txt.contains("T#08"));
            assert!(cpu_txt.contains("94.5%"));
            assert!(cpu_txt.contains("82.4%"));
        }

        // Verify Tab 15.7 label clarification
        assert_eq!(
            GameSubPage::SessionHistory.label_logical(lang, !view.is_advanced()),
            match (lang, view.is_advanced()) {
                (Language::English, false) => "Game History",
                (Language::Arabic, false) => "سجل الألعاب",
                (Language::English, true) => "7. Saved Game Sessions",
                (Language::Arabic, true) => "٧. جلسات الألعاب المحفوظة",
            }
        );
    }
}

#[test]
fn p0_test_suite_never_reads_or_modifies_real_user_blackbox_or_appdata() {
    // Subprocess entry mode when testing `spawn_collector_worker` with `PCDX_DATA_DIR` explicitly removed:
    if std::env::var("PCDX_BB_ISOLATION_CHILD").as_deref() == Ok("1") {
        let store_dir = PathBuf::from(
            std::env::var("PCDX_BB_CHILD_STORE_DIR").expect("child store dir env required"),
        );
        assert!(
            std::env::var_os("PCDX_DATA_DIR").is_none(),
            "Child subcase intentionally removes PCDX_DATA_DIR to verify TelemetryStore parent routing"
        );
        let db_path = store_dir.join("telemetry.redb");
        let store = Arc::new(TelemetryStore::open(&db_path).expect("open isolated child store"));
        let channels = spawn_collector_worker(
            AppSettings {
                safe_mode: true,
                ..Default::default()
            },
            Arc::clone(&store),
        );
        let _ = channels.frame_rx.recv_timeout(Duration::from_secs(5));
        let _ = channels.cmd_tx.send(CollectorCommand::Shutdown);
        if let Some(h) = channels.worker_handle {
            let _ = h.join();
        }
        drop(store);
        assert!(
            store_dir.join("blackbox_flight.ring").exists(),
            "spawn_collector_worker must place blackbox_flight.ring alongside temporary store"
        );
        return;
    }

    // 1. With IsolatedDataDirGuard active, all app_data_directory()-based paths resolve strictly inside temp dir.
    let iso = IsolatedDataDirGuard::new("bb_isolation_parent");
    let resolved_data = app_data_directory();
    let resolved_sessions = default_game_sessions_dir();
    assert!(resolved_data.starts_with(iso.path()));
    assert!(resolved_sessions.starts_with(iso.path()));
    assert!(
        !resolved_data
            .to_string_lossy()
            .to_ascii_lowercase()
            .contains(r"\pcdetectivex\data"),
        "Test data directory must never resolve to real LocalAppData: {}",
        resolved_data.display()
    );

    let iso_ring = resolved_data.join("blackbox_flight.ring");
    {
        let mut bb = BlackBox::open(&iso_ring).expect("open isolated ring");
        bb.start_session().expect("start isolated session");
        bb.record(&make_sample_telemetry(1_794_940_000_000, 14_000, 32_768))
            .expect("record sample");
        bb.close_cleanly().expect("close isolated ring");
    }
    assert!(iso_ring.exists());

    // 2. Spawn child test process with PCDX_DATA_DIR removed and verify spawn_collector_worker
    //    creates blackbox_flight.ring strictly inside the temporary TelemetryStore directory.
    let child_store_dir = TempTestDir::new("bb_child_store");
    let current_exe = std::env::current_exe().expect("resolve test executable");
    let status = Command::new(current_exe)
        .arg("--exact")
        .arg("p0_test_suite_never_reads_or_modifies_real_user_blackbox_or_appdata")
        .env_remove("PCDX_DATA_DIR")
        .env("PCDX_BB_ISOLATION_CHILD", "1")
        .env("PCDX_BB_CHILD_STORE_DIR", child_store_dir.path())
        .status()
        .expect("spawn blackbox isolation child");
    assert!(status.success(), "Isolation child exited with {status}");
    let child_ring = child_store_dir.path().join("blackbox_flight.ring");
    assert!(
        child_ring.exists(),
        "Expected child blackbox ring inside temp dir: {}",
        child_ring.display()
    );
    let bb_child = BlackBox::open(&child_ring).expect("reopen child blackbox");
    assert!(bb_child.current_sequence() >= 1);
}

fn build_compare_session_record(
    seq: u32,
    started_ms: i64,
    duration_s: f64,
    avg_fps: f64,
    low1_fps: f64,
    confirmed_stutters: usize,
    pinned: bool,
) -> SavedGameSessionRecord {
    let identity = TrackedGameIdentity {
        pid: 12_000 + seq,
        start_time_secs: (started_ms / 1000).max(1) as u64,
        name: "cod.exe".to_owned(),
        exe_path: r"C:\Games\COD\cod.exe".to_owned(),
    };
    let dur_ms = (duration_s * 1000.0).round() as i64;
    let end_ms = started_ms + dur_ms;
    let mut session = GameSession::start(identity.clone(), started_ms);
    session.ended_at_unix_ms = Some(end_ms);
    session.is_active = false;

    let mut samples = Vec::with_capacity(240);
    let base_ft = 1000.0 / avg_fps.max(1.0);
    for i in 0..240_usize {
        let t_s = (i as f64) * 0.025;
        let is_spike = confirmed_stutters > 0 && i == 100;
        let ft = if is_spike { 95.0 } else { base_ft };
        samples.push(FrameSample {
            time_s: t_s,
            frame_time_ms: ft,
            fps: 1000.0 / ft,
            display_latency_ms: Some(ft + 1.5),
            gpu_active_ms: Some(ft * 0.7),
            dropped: Some(false),
            application: identity.name.clone(),
            process_id: Some(identity.pid),
            present_mode: Some("Hardware: Independent Flip".to_owned()),
            swap_chain_address: Some("0x1000".to_owned()),
            displayed_time_ms: Some(ft),
            focus_state: GameFocusState::Foreground,
        });
    }

    let mut stats =
        summarize_frames_with_thresholds(&samples, true, FrameSpikeThresholds::default());
    stats.duration_s = duration_s;
    stats.frame_count = ((avg_fps * duration_s).round() as usize).max(240);
    stats.avg_fps = avg_fps;
    stats.avg_frame_time_ms = 1000.0 / avg_fps;
    stats.low_1_pct_fps = Some(low1_fps);
    stats.tail_1_pct_avg_fps = Some(low1_fps);
    stats.low_0_1_pct_fps = Some((low1_fps * 0.55).max(1.0));
    stats.tail_0_1_pct_avg_fps = Some((low1_fps * 0.55).max(1.0));
    stats.p99_frame_time_ms = 1000.0 / low1_fps.max(1.0);
    stats.confirmed_focused_stutter_count = confirmed_stutters;
    stats.stutter_episode_count = confirmed_stutters;
    stats.worst_frame_time_ms = if confirmed_stutters > 0 { 188.6 } else { 24.0 };

    let mut frames = Vec::new();
    for step in 0..6_i64 {
        let mut f = make_sample_telemetry(started_ms + step * 1_000, 18_000, 32_768);
        f.top_processes.push(ProcessTelemetry {
            pid: identity.pid,
            name: identity.name.clone(),
            start_time_secs: identity.start_time_secs,
            exe_path: identity.exe_path.clone(),
            cpu_pct: 32.0,
            working_set_mb: 7200,
            private_bytes_mb: SourcedMetric::available(8200, "Win32"),
            disk_read_kbps: 200,
            disk_write_kbps: 50,
            growth_rate_mb_per_min: 0.0,
            r_squared: 0.0,
            sample_count: 6,
            observation_duration_mins: 0.1,
            leak_assessment: ProcessLeakAssessment::Stable,
        });
        frames.push(f);
    }

    let diagnosis = diagnose_game_session_with_meta(&session, &frames, &[], None);
    let correlated_episodes = correlate_episodes_with_telemetry(
        &stats.stutter_episodes,
        &frames,
        Some(started_ms),
        &identity,
    );
    let correlated_spikes =
        correlate_spikes_with_telemetry(&stats.spikes, &frames, Some(started_ms), &identity);
    let mut focus_timeline = FocusTimeline::new_for_identity(identity.clone(), 2.0);
    focus_timeline.set_capture_anchor_unix_ms(started_ms);
    focus_timeline.record_relative_transition(0.0, GameFocusState::Foreground, Some(identity.pid));

    let sid = make_session_id(&identity, started_ms, seq);
    let mut sum = build_summary_for_record(
        sid,
        &session,
        SavedSessionStatus::Completed,
        pinned,
        pinned.then_some(end_ms),
        end_ms,
        "PresentMon 2.6.0 — cod.exe".to_owned(),
        SavedDataOrigin::LivePresentMon,
        Some(&stats),
        Some(&stats),
        None,
        true,
        &frames,
        &diagnosis,
        Vec::new(),
    );
    sum.duration_ms = dur_ms;

    SavedGameSessionRecord {
        schema_version: GAME_SESSION_SCHEMA_VERSION,
        summary: sum,
        session,
        focus_timeline,
        gameplay_segment: None,
        capture_anchor_unix_ms: Some(started_ms),
        full_summary: Some(stats.clone()),
        focused_summary: Some(stats),
        gameplay_summary: None,
        plot_samples: samples,
        correlated_episodes,
        correlated_spikes,
        telemetry_frames: frames,
        diagnosis,
        provider_info: None,
        methodology_notes: vec!["V6.15 compare BiDi test".into()],
        preserved_event_windows: Vec::new(),
    }
}

#[test]
fn p1_arabic_compare_narrative_preserves_plus_fps_and_stutter_arrow_1440x920() {
    let _iso = IsolatedDataDirGuard::new("ar_compare_bidi");
    let now_ms = 1_794_960_000_000_i64;

    // Reproduce exact cod.exe comparison scenario:
    // Session A: 108.6 FPS, 8.0 1% Low, 7 stutters (~6.0s -> ~70/min)
    // Session B: 121.7 FPS, 8.4 1% Low, 18 stutters (~9.6s -> ~112.5/min) -> +13.1 FPS & 7 -> 18
    let rec_a = Arc::new(build_compare_session_record(
        1,
        now_ms - 600_000,
        6.0,
        108.6,
        8.0,
        7,
        false,
    ));
    let rec_b = Arc::new(build_compare_session_record(
        2,
        now_ms - 120_000,
        9.6,
        121.7,
        8.4,
        18,
        false,
    ));

    let cmp = compare_saved_sessions(
        &rec_a,
        &rec_b,
        ComparisonScopeMode::AutoMatchBest,
        ComparisonScopeMode::AutoMatchBest,
    );

    // Verify logical strings and single-line + wrapped visual shaping in Arabic
    let visual_conc = strip_isolates(&shape_arabic_for_egui(&cmp.conclusion_ar));
    assert!(
        visual_conc.contains("+13.1 FPS"),
        "Visual Arabic conclusion must preserve '+13.1 FPS', got: {visual_conc}"
    );
    assert!(
        visual_conc.contains("7 -> 18"),
        "Visual Arabic conclusion must preserve '7 -> 18', got: {visual_conc}"
    );
    assert!(
        !visual_conc.contains("13.1+") && !visual_conc.contains("18 <- 7"),
        "Reversed RTL operators found in Arabic conclusion: {visual_conc}"
    );

    let visual_avg_bullet = strip_isolates(&shape_arabic_for_egui(&cmp.avg_fps_summary_ar));
    assert!(
        visual_avg_bullet.contains("+13.1") && !visual_avg_bullet.contains("13.1+"),
        "Arabic avg FPS bullet reversed sign: {visual_avg_bullet}"
    );

    let wrapped_lines = wrap_and_shape_arabic_with_measurer(&cmp.conclusion_ar, 560.0, |_| 7.5);
    let wrapped_joined = strip_isolates(&wrapped_lines.join(" "));
    assert!(
        wrapped_joined.contains("+13.1 FPS"),
        "Wrapped Arabic conclusion must keep '+13.1 FPS' intact across wrap: {:?}",
        wrapped_lines
    );
    assert!(
        wrapped_joined.contains("7 -> 18"),
        "Wrapped Arabic conclusion must keep '7 -> 18' intact across wrap: {:?}",
        wrapped_lines
    );

    // Render full Tab 15.8 Compare Sessions at 1440x920 in BOTH English and Arabic
    for lang in [Language::Arabic, Language::English] {
        let dir = TempTestDir::new("cmp_render_1440");
        let store = Arc::new(TelemetryStore::open(&dir.path().join("t.db")).unwrap());
        let settings = AppSettings {
            language: lang,
            view_mode: UiViewMode::Advanced,
            ..Default::default()
        };
        let mut app = PcDetectiveApp::new_headless_for_test(
            store,
            settings,
            Vec::new(),
            Vec::new(),
            None,
            ScreenTab::GamePerformanceDetective,
        );
        {
            let policy = RetentionPolicy::default();
            let sstore = app.session_store_mut_for_test();
            let _ = sstore.upsert_session((*rec_a).clone(), policy, now_ms, None);
            let _ = sstore.upsert_session((*rec_b).clone(), policy, now_ms, None);
        }
        {
            let gd = app.game_detective_mut_for_test();
            gd.active_subpage = GameSubPage::CompareSessions;
            gd.compare_session_a_id = Some(rec_a.summary.session_id.clone());
            gd.compare_session_b_id = Some(rec_b.summary.session_id.clone());
            gd.compare_loaded_a = Some(Arc::clone(&rec_a));
            gd.compare_loaded_b = Some(Arc::clone(&rec_b));
        }

        let ctx = egui::Context::default();
        configure_workstation_theme_and_fonts(&ctx);
        let ui_txt = render_ui_text_with_size(&ctx, &mut app, 1440.0, 920.0);

        assert!(
            ui_txt.contains("+13.1 FPS"),
            "Tab 15.8 {:?} at 1440x920 must display '+13.1 FPS': {ui_txt}",
            lang
        );
        assert!(
            ui_txt.contains("7 -> 18"),
            "Tab 15.8 {:?} at 1440x920 must display '7 -> 18': {ui_txt}",
            lang
        );
        if lang == Language::Arabic {
            assert!(
                !ui_txt.contains("13.1+") && !ui_txt.contains("18 <- 7"),
                "Arabic Tab 15.8 must not contain reversed '13.1+' or '18 <- 7': {ui_txt}"
            );
        }
    }
}

#[test]
fn v615_retention_72h_500mib_preserves_pinned_and_cleans_expired_unpinned() {
    let _iso = IsolatedDataDirGuard::new("retention_v615");

    // 1. Verify defaults: 72h retention, 500 MiB storage limit, auto cleanup ON
    let defaults = AppSettings::default();
    assert_eq!(defaults.effective_game_session_retention_hours(), 72);
    assert_eq!(defaults.effective_game_session_max_storage_mib(), 500);
    assert_eq!(
        defaults.effective_game_session_max_storage_bytes(),
        500_u64 * 1024 * 1024
    );
    let default_policy = RetentionPolicy::from_settings(&defaults);
    assert_eq!(default_policy.retention_hours, 72);
    assert_eq!(default_policy.max_storage_bytes, 500 * 1024 * 1024);
    assert!(default_policy.auto_cleanup);

    let store_dir = TempTestDir::new("retention_store");
    let now_ms = 1_794_965_000_000_i64;
    let no_auto = RetentionPolicy {
        auto_cleanup: false,
        ..default_policy
    };

    // Seed: expired pinned (120h), expired unpinned (80h), fresh pinned (2h), fresh unpinned (1h)
    let expired_pinned =
        build_compare_session_record(1, now_ms - 120 * 3_600_000, 10.0, 120.0, 80.0, 0, true);
    let expired_unpinned =
        build_compare_session_record(2, now_ms - 80 * 3_600_000, 10.0, 120.0, 80.0, 0, false);
    let fresh_pinned =
        build_compare_session_record(3, now_ms - 2 * 3_600_000, 10.0, 120.0, 80.0, 0, true);
    let fresh_unpinned =
        build_compare_session_record(4, now_ms - 3_600_000, 10.0, 120.0, 80.0, 0, false);

    let ep_id = expired_pinned.summary.session_id.clone();
    let eu_id = expired_unpinned.summary.session_id.clone();
    let eu_file = expired_unpinned.summary.file_name.clone();
    let fp_id = fresh_pinned.summary.session_id.clone();
    let fu_id = fresh_unpinned.summary.session_id.clone();
    let fu_file = fresh_unpinned.summary.file_name.clone();

    let sz_ep = {
        let mut s = GameSessionStore::open(store_dir.path(), no_auto, now_ms).unwrap();
        let o1 = s.upsert_session(expired_pinned, no_auto, now_ms, None);
        let o2 = s.upsert_session(expired_unpinned, no_auto, now_ms, None);
        let o3 = s.upsert_session(fresh_pinned, no_auto, now_ms, None);
        let o4 = s.upsert_session(fresh_unpinned, no_auto, now_ms, None);
        assert!(o1.persisted && o2.persisted && o3.persisted && o4.persisted);
        o1.file_size_bytes
    };

    // 2. Startup retention check using default 72h / 500 MiB policy cleans ONLY expired unpinned
    let mut reopened = GameSessionStore::open(store_dir.path(), default_policy, now_ms).unwrap();
    let ids_after_expiry: Vec<&str> = reopened
        .list_summaries()
        .iter()
        .map(|s| s.session_id.as_str())
        .collect();
    assert!(ids_after_expiry.contains(&ep_id.as_str()));
    assert!(!ids_after_expiry.contains(&eu_id.as_str()));
    assert!(ids_after_expiry.contains(&fp_id.as_str()));
    assert!(ids_after_expiry.contains(&fu_id.as_str()));
    assert!(!store_dir.path().join(&eu_file).exists());

    // 3. Enforce tight storage cap equal to ~2.5 records: must evict fresh unpinned while keeping both pinned records intact!
    let cap_policy = RetentionPolicy {
        retention_hours: 72,
        max_storage_bytes: sz_ep * 2 + 2048,
        max_sessions: 20,
        auto_cleanup: true,
    };
    let cleanup = reopened.enforce_retention(cap_policy, now_ms, CleanupTrigger::Periodic, None);
    assert_eq!(cleanup.removed_capacity_count, 1);
    assert!(!store_dir.path().join(&fu_file).exists());
    let ids_after_cap: Vec<&str> = reopened
        .list_summaries()
        .iter()
        .map(|s| s.session_id.as_str())
        .collect();
    assert!(ids_after_cap.contains(&ep_id.as_str()));
    assert!(ids_after_cap.contains(&fp_id.as_str()));
    assert!(!ids_after_cap.contains(&fu_id.as_str()));
}

#[test]
fn v6152_zero_focused_duration_with_background_spikes_never_claims_gameplay_stutter() {
    let _iso = IsolatedDataDirGuard::new("zero_focus_v6152");
    let start_ms = 1_794_914_052_872_i64;
    let identity = TrackedGameIdentity {
        pid: 32128,
        name: "ROB RUN.exe".to_owned(),
        start_time_secs: 1_794_914_000,
        exe_path: r"C:\Games\Rob Run\ROB RUN.exe".to_owned(),
    };
    let thresholds = FrameSpikeThresholds::default();

    // Simulate a background-only session (0.0s Focused Gameplay) with rapid normal ticks
    // interspersed with >300ms background FPS-cap intervals causing spikes & a BackgroundFpsCap episode.
    let mut samples = Vec::new();
    let mut t = 0.0_f64;
    for i in 0..160 {
        let is_bg_throttle_burst = (30..38).contains(&i) || (85..93).contains(&i);
        let ft = if is_bg_throttle_burst {
            420.0
        } else if i % 29 == 0 && i > 10 {
            180.0
        } else {
            1.0
        };
        samples.push(FrameSample {
            time_s: t,
            frame_time_ms: ft,
            fps: 1000.0 / ft,
            display_latency_ms: None,
            gpu_active_ms: None,
            dropped: Some(false),
            application: identity.name.clone(),
            process_id: Some(identity.pid),
            swap_chain_address: None,
            present_mode: None,
            displayed_time_ms: None,
            focus_state: GameFocusState::Background,
        });
        t += ft / 1000.0;
    }

    let focused_filtered = filter_focused_gameplay_samples(&samples, None, None);
    let mut focused_sum =
        summarize_frames_with_thresholds(&focused_filtered.kept_samples, false, thresholds);
    focused_sum.background_frames_excluded = focused_filtered.background_frames_excluded;
    focused_sum.excluded_background_time_s = focused_filtered.excluded_background_time_s;
    focused_sum.transition_frames_excluded = focused_filtered.transition_frames_excluded;
    focused_sum.excluded_transition_time_s = focused_filtered.excluded_transition_time_s;

    let full_sum = summarize_frames_with_thresholds(&samples, false, thresholds);
    assert_eq!(focused_sum.frame_count, 0);
    assert_eq!(full_sum.confirmed_focused_stutter_count, 0);
    assert!(full_sum.background_cap_episode_count >= 1);
    assert!(!full_sum.spikes.is_empty());

    // Build synchronized telemetry with moderate background disk read throughput (75 MB/s)
    // and no PDH disk latency queue — must NOT blame StorageIoActivity.
    let mut tel = Vec::new();
    for k in 0..8 {
        let mut f = make_sample_telemetry(start_ms + k * 2_000, 12_000, 32_768);
        f.cpu_total_pct = 25.0;
        f.cpu_per_core_pct = vec![25.0; 32];
        f.disk_total_read_mbps = 75.0;
        f.gpu.utilization_pct = SourcedMetric::available(15, "NVML");
        f.gpu.temperature_c = SourcedMetric::available(45, "NVML");
        tel.push(f);
    }
    let hw_agg = GameTelemetryAggregates::from_telemetry_frames(&tel);
    let corr_eps = correlate_episodes_with_telemetry(
        &full_sum.stutter_episodes,
        &tel,
        Some(start_ms),
        &identity,
    );
    let corr_spikes =
        correlate_spikes_with_telemetry(&full_sum.spikes, &tel, Some(start_ms), &identity);

    // 1. Plain diagnosis on FullSession fallback with 0s Focused Gameplay
    let diag = build_plain_game_diagnosis(&GameDiagnosticInput {
        game_name: &identity.name,
        is_archived: true,
        frame_sum: Some(&full_sum),
        focused_sum: Some(&focused_sum),
        scope_used: AnalysisScope::FullSession,
        hw: &hw_agg,
        crash_diagnosis: None,
    });
    assert_eq!(diag.verdict, PlainDiagnosticVerdict::Insufficient);
    assert!(
        diag.what_happening_en
            .contains("0.0s of focused foreground gameplay")
            && diag
                .what_happening_en
                .contains("0 confirmed gameplay stutters"),
        "Unexpected English conclusion: {}",
        diag.what_happening_en
    );
    assert!(
        !diag.is_normal_en.contains("choppy pacing")
            && !diag
                .is_normal_en
                .contains("dipped noticeably during active gameplay")
            && !diag.is_normal_en.contains("minor stutters"),
        "Misleading active-gameplay stutter phrasing leaked: {}",
        diag.is_normal_en
    );
    assert!(
        diag.what_happening_ar.contains("0.0 ثانية من اللعب النشط")
            && diag.what_happening_ar.contains("0 نوبة تقطيع لعب مؤكدة"),
        "Unexpected Arabic conclusion: {}",
        diag.what_happening_ar
    );

    // 2. Stutter narrative must never claim '0.0s ... was excluded'
    let narrative_en = full_sum.plain_stutter_narrative(false, &corr_eps, Language::English);
    assert!(
        !narrative_en
            .starts_with("No confirmed in-game stutter episodes were observed in this scope. 0.0s"),
        "Must not print '0.0s of background ... was excluded': {narrative_en}"
    );
    assert!(
        !narrative_en.contains(" 0.0s of background"),
        "Zero excluded duration leaked in narrative: {narrative_en}"
    );

    // 3. Stutter Diagnosis Summary must not surface background spikes under Confirmed Anomalies
    //    or display a misleading "Strong correlation" amber warning badge when stutters == 0.
    let stutter_sum = build_session_stutter_diagnosis_summary(&full_sum, &corr_eps, &hw_agg, false);
    assert_eq!(stutter_sum.confirmed_anomaly_count, 0);
    assert_eq!(stutter_sum.isolated_spike_count, 0);
    assert_ne!(
        stutter_sum.dominant_evidence_strength,
        EvidenceStrength::Strong
    );
    let (badge_tone_en, badge_en) = stutter_sum.header_badge(Language::English);
    let (badge_tone_ar, badge_ar) = stutter_sum.header_badge(Language::Arabic);
    assert_eq!(badge_tone_en, EvidenceTone::Ok);
    assert_eq!(badge_tone_ar, EvidenceTone::Ok);
    assert_ne!(badge_en, "Strong correlation");
    assert_ne!(badge_ar, "ارتباط قوي");

    // 4. Spike Explorer & Spike Forensics Inspector must classify background spikes as Informational & non-SSD fault
    let rows = filter_and_sort_spike_rows(
        &corr_spikes,
        &corr_eps,
        None,
        SpikeFilterMode::All,
        SpikeSortField::WorstFrameTime,
    );
    assert!(!rows.is_empty());
    for (idx, row) in rows.iter().enumerate() {
        assert_eq!(
            row.evidence_category,
            SpikeEvidenceCategory::UnclassifiedInsufficientContext
        );
        assert_eq!(row.honest_severity, HonestSpikeSeverity::Informational);
        assert_eq!(
            corr_spikes[row.orig_idx].cause_candidate,
            StutterCauseCandidate::InsufficientEvidence
        );
        let detail = evaluate_spike_forensics(
            idx,
            &corr_spikes[row.orig_idx],
            &corr_spikes,
            &corr_eps,
            &tel,
            &[],
            &[],
            &identity,
            false,
            false,
            false,
        );
        assert_eq!(detail.honest_severity, HonestSpikeSeverity::Informational);
        assert_eq!(
            detail.evidence_category,
            SpikeEvidenceCategory::UnclassifiedInsufficientContext
        );
    }

    // Also test stale (>3.5s) vs aligned telemetry slice classification directly:
    let mut mock_slice = pc_detective_x::diagnostics::game_perf::TelemetrySliceMetrics {
        disk_read_mbps: 75.0,
        max_nearest_distance_ms: Some(4_500),
        ..Default::default()
    };
    assert_eq!(
        classify_spike_cause_candidate(SpikeCorrelationStatus::MatchedTelemetry, Some(&mock_slice)),
        StutterCauseCandidate::InsufficientEvidence
    );
    mock_slice.max_nearest_distance_ms = Some(400);
    assert_eq!(
        classify_spike_cause_candidate(SpikeCorrelationStatus::MatchedTelemetry, Some(&mock_slice)),
        StutterCauseCandidate::StorageIoActivity
    );

    // 5. build_game_session_summary must report 0 foreground spikes and 0 suspected issues
    let mut sess = GameSession::start(identity, start_ms);
    sess.ended_at_unix_ms = Some(start_ms + 30_000);
    sess.is_active = false;
    let diag_crash = diagnose_game_session_with_meta(&sess, &tel, &[], None);
    let sess_sum = build_game_session_summary(
        &sess,
        &tel,
        &diag_crash,
        &FrameCaptureStatus::Available {
            source_name: "PresentMon".into(),
            samples: Vec::new(),
            summary: Box::new(full_sum),
            has_dropped_column: false,
        },
        start_ms + 30_000,
    );
    assert_eq!(sess_sum.detected_frametime_spikes, Some(0));
    assert_eq!(sess_sum.suspected_issues_count, 0);
    let _ = FrameSpikeEvent {
        time_s: 0.0,
        frame_time_ms: 1.0,
        baseline_ms: 1.0,
        verified_dropped: None,
        focus_state: GameFocusState::Foreground,
    };
}

#[test]
fn v6152_telemetry_redb_bounded_row_cap_and_startup_self_check_states() {
    let _iso = IsolatedDataDirGuard::new("redb_selfcheck_v6152");
    let dir = TempTestDir::new("redb_cap");
    let db_path = dir.path().join("telemetry.redb");
    let store = TelemetryStore::open(&db_path).expect("open temp telemetry.redb");

    // 1. Insert more than MAX_TELEMETRY_DB_ROWS (e.g. +120 rows) in batches of 300;
    //    verify incremental ceiling keeps rows <= MAX_TELEMETRY_DB_ROWS while preserving newest samples.
    let total_to_insert = MAX_TELEMETRY_DB_ROWS + 120;
    let base_ts = chrono::Utc::now().timestamp_millis() - (total_to_insert as i64) * 1_000;
    let mut batch = Vec::with_capacity(300);
    for i in 0..total_to_insert {
        let mut frame = make_sample_telemetry(base_ts + (i as i64) * 1_000, 10_000, 32_768);
        if i == total_to_insert - 1 {
            // Attach 25 synthetic processes to verify persisted row top_processes trim <= 20
            for p in 0..25_u32 {
                frame.top_processes.push(ProcessTelemetry {
                    pid: 5000 + p,
                    name: format!("proc_{p}.exe"),
                    start_time_secs: 1_700_000_000 + p as u64,
                    exe_path: format!(r"C:\Apps\proc_{p}.exe"),
                    cpu_pct: 1.0,
                    working_set_mb: 100,
                    private_bytes_mb: SourcedMetric::available(100, "test"),
                    disk_read_kbps: 0,
                    disk_write_kbps: 0,
                    growth_rate_mb_per_min: 0.0,
                    r_squared: 0.0,
                    sample_count: 1,
                    observation_duration_mins: 0.1,
                    leak_assessment: ProcessLeakAssessment::InsufficientEvidence,
                });
            }
        }
        batch.push(frame);
        if batch.len() >= 300 || i + 1 == total_to_insert {
            store.append_batch(&batch, 720).expect("append batch");
            batch.clear();
        }
    }
    let (size_kb, rows) = store.health_stats();
    assert!(size_kb > 0);
    assert!(
        rows <= MAX_TELEMETRY_DB_ROWS,
        "Persisted row count ({rows}) exceeded MAX_TELEMETRY_DB_ROWS ({MAX_TELEMETRY_DB_ROWS})"
    );
    let recent = store.load_recent_frames(600);
    assert_eq!(recent.len(), 600);
    assert!(recent.last().unwrap().top_processes.len() <= 20);

    // 2. Verify Startup Self-Check clearly distinguishes Ready, Limited, PermissionRequired, and Unavailable
    let mut full_frame = make_sample_telemetry(base_ts, 12_000, 32_768);
    full_frame.gpu.utilization_pct = SourcedMetric::available(50, "NVML");
    full_frame.cpu_temp_c = SourcedMetric::available(62.0, "driver");

    let ready_report = build_startup_self_check_report(&StartupSelfCheckInput {
        safe_mode: false,
        presentmon_live_opt_in: true,
        smart_auto_enabled: true,
        presentmon_provider: None,
        presentmon_candidate_exists: true,
        etw_permitted: true,
        live_capture_state: LiveCaptureState::Ready,
        latest_frame: Some(&full_frame),
        telemetry_db_size_kb: 512,
        telemetry_db_rows: 100,
        telemetry_db_coverage_hours: 1.5,
        session_count: 2,
        session_max_count: 20,
        session_used_bytes: 10 * 1024 * 1024,
        session_max_bytes: 500 * 1024 * 1024,
        session_retention_hours: 72,
        session_storage_halted: false,
        session_corrupted_count: 0,
    });
    assert_eq!(ready_report.overall, SelfCheckState::Ready);
    assert_eq!(ready_report.items.len(), 6);
    assert!(ready_report
        .items
        .iter()
        .all(|i| i.state == SelfCheckState::Ready));

    let perm_report = build_startup_self_check_report(&StartupSelfCheckInput {
        safe_mode: false,
        presentmon_live_opt_in: true,
        smart_auto_enabled: true,
        presentmon_provider: None,
        presentmon_candidate_exists: true,
        etw_permitted: false,
        live_capture_state: LiveCaptureState::AccessDenied,
        latest_frame: Some(&full_frame),
        telemetry_db_size_kb: 512,
        telemetry_db_rows: 100,
        telemetry_db_coverage_hours: 1.5,
        session_count: 2,
        session_max_count: 20,
        session_used_bytes: 10 * 1024 * 1024,
        session_max_bytes: 500 * 1024 * 1024,
        session_retention_hours: 72,
        session_storage_halted: false,
        session_corrupted_count: 0,
    });
    assert_eq!(perm_report.overall, SelfCheckState::PermissionRequired);

    let unavail_report = build_startup_self_check_report(&StartupSelfCheckInput {
        safe_mode: false,
        presentmon_live_opt_in: true,
        smart_auto_enabled: true,
        presentmon_provider: None,
        presentmon_candidate_exists: false,
        etw_permitted: true,
        live_capture_state: LiveCaptureState::ProviderMissing,
        latest_frame: None,
        telemetry_db_size_kb: 0,
        telemetry_db_rows: 0,
        telemetry_db_coverage_hours: 0.0,
        session_count: 0,
        session_max_count: 20,
        session_used_bytes: 0,
        session_max_bytes: 500 * 1024 * 1024,
        session_retention_hours: 72,
        session_storage_halted: true,
        session_corrupted_count: 0,
    });
    assert_eq!(unavail_report.overall, SelfCheckState::Unavailable);
    assert!(unavail_report
        .items
        .iter()
        .any(|i| i.id == "presentmon" && i.state == SelfCheckState::Unavailable));
    assert!(unavail_report
        .items
        .iter()
        .any(|i| i.id == "smart_auto" && i.state == SelfCheckState::Limited));
}

#[test]
fn v6152_packaging_script_rejects_stale_or_incomplete_binaries_and_verifies_hashes() {
    let _iso = IsolatedDataDirGuard::new("pkg_guard_v6152");
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let script_path = repo_root.join("scripts").join("package_portable.ps1");
    let script_text = fs::read_to_string(&script_path).expect("read package_portable.ps1");

    // 1. Script defaults strictly to target\release\pc-detective-x.exe and never x86_64-pc-windows-msvc by default
    assert!(
        script_text.contains(r"target\release\pc-detective-x.exe"),
        "package_portable.ps1 must default to canonical target\\release binary"
    );
    assert!(
        script_text.contains("063FF08851F2010D63FE6BEECDF9FA511169FE5D01ED59A5B7D1C1E4DD18DE9E"),
        "package_portable.ps1 must explicitly block known stale V6.9.2 hash"
    );

    let tmp = TempTestDir::new("pkg_test");

    // 2. Undersized binary (< 13 MB) is rejected
    let small_exe = tmp.path().join("small_stale.exe");
    fs::write(&small_exe, b"MZ-stale-v692").expect("write small binary");
    let out_small = tmp.path().join("out_small");
    let res_small = Command::new("powershell")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            &script_path.to_string_lossy(),
            "-ExePath",
            &small_exe.to_string_lossy(),
            "-OutDir",
            &out_small.to_string_lossy(),
            "-AllowOlderBinary",
        ])
        .output()
        .expect("run package_portable.ps1 on undersized binary");
    assert!(
        !res_small.status.success(),
        "Packaging script must reject undersized stale binaries"
    );

    // 3. >=13 MB binary missing required V6.15.2 feature marker is rejected
    let incomplete_exe = tmp.path().join("incomplete.exe");
    let mut incomplete_buf = vec![b'A'; 13_100_000];
    let partial_marker = b"7. Saved Game Sessions";
    incomplete_buf[..partial_marker.len()].copy_from_slice(partial_marker);
    fs::write(&incomplete_exe, &incomplete_buf).expect("write incomplete binary");
    let out_inc = tmp.path().join("out_incomplete");
    let res_inc = Command::new("powershell")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            &script_path.to_string_lossy(),
            "-ExePath",
            &incomplete_exe.to_string_lossy(),
            "-OutDir",
            &out_inc.to_string_lossy(),
            "-AllowOlderBinary",
        ])
        .output()
        .expect("run package_portable.ps1 on incomplete binary");
    assert!(
        !res_inc.status.success(),
        "Packaging script must reject binaries missing V6.15.2 markers"
    );

    // 4. Valid >=13 MB binary with all required markers packages cleanly, stages PresentMon assets,
    //    verifies SHA-256, and writes RELEASE_MANIFEST.json into isolated TempTestDir
    let valid_dir = tmp.path().join("valid_src");
    fs::create_dir_all(&valid_dir).expect("mkdir valid_src");
    let valid_exe = valid_dir.join("pc-detective-x.exe");
    let mut valid_buf = vec![b'X'; 13_100_000];
    let markers = concat!(
        "7. Saved Game Sessions|",
        "8. Compare Sessions|",
        "smart_auto_capture_enabled|",
        "smart_auto_save_lightweight_normal|",
        "game_session_retention_hours|",
        "game_session_max_storage_mib|",
        "settings.json.corrupt_backup.|",
        "telemetry database lock held by an active instance|",
        "logical rows"
    );
    valid_buf[..markers.len()].copy_from_slice(markers.as_bytes());
    fs::write(&valid_exe, &valid_buf).expect("write synthetic complete binary");

    let out_ok = tmp.path().join("out_ok");
    let res_ok = Command::new("powershell")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            &script_path.to_string_lossy(),
            "-ExePath",
            &valid_exe.to_string_lossy(),
            "-OutDir",
            &out_ok.to_string_lossy(),
            "-AllowOlderBinary",
        ])
        .output()
        .expect("run package_portable.ps1 on complete binary");
    assert!(
        res_ok.status.success(),
        "Expected packaging success, stderr={}",
        String::from_utf8_lossy(&res_ok.stderr)
    );
    assert!(out_ok.join("pc-detective-x.exe").is_file());
    assert!(out_ok
        .join("tools")
        .join("PresentMon")
        .join("PresentMon-2.6.0-x64.exe")
        .is_file());
    assert!(out_ok.join("RELEASE_MANIFEST.json").is_file());
}

#[test]
fn v6153_two_tier_redb_pruning_preserves_6h_and_24h_timeline_and_blocks_startup_stale_phantom_session(
) {
    let _iso = IsolatedDataDirGuard::new("audit_v6153");
    let dir = TempTestDir::new("redb_22k_24h");
    let db_path = dir.path().join("telemetry.redb");
    let store = TelemetryStore::open(&db_path).expect("open temp telemetry.redb");

    // 1. Seed a legacy-scale 22,021-row database spanning 24 hours (~3.92s average interval,
    //    including full-density 2s recent samples over the last 40 minutes) and verify
    //    incremental bounded pruning converges cleanly to <= 3,600 rows while preserving
    //    6-hour, 24-hour, and recent 600-frame windows.
    let now_ms = chrono::Utc::now().timestamp_millis();
    let total_legacy = 22_021_usize;
    let recent_window_rows = RECENT_FULL_RES_DB_ROWS; // 1,200 @ 2s = 2,400s (40 mins)
    let older_rows = total_legacy - recent_window_rows; // 20,821 spanning previous 23h 20m (~4.03s step)
    let start_24h_ms = now_ms - 86_400_000;
    let older_span_ms = 86_400_000 - (recent_window_rows as i64 * 2_000);

    let mut legacy_seed = Vec::with_capacity(total_legacy);
    for i in 0..older_rows {
        let ts = start_24h_ms + ((i as i64 * older_span_ms) / older_rows as i64);
        let mut f = make_sample_telemetry(ts, 12_000, 32_768);
        f.top_processes.clear(); // lean synthetic row to keep unit test fast
        legacy_seed.push(f);
    }
    let recent_start_ms = now_ms - (recent_window_rows as i64 * 2_000);
    for i in 0..recent_window_rows {
        let ts = recent_start_ms + (i as i64 * 2_000);
        let mut f = make_sample_telemetry(ts, 12_000, 32_768);
        f.top_processes.clear();
        legacy_seed.push(f);
    }

    // Seed in 2 large batches -> >21,500 persisted rows before incremental loop begins.
    store
        .append_batch(&legacy_seed[..11_011], 72)
        .expect("seed batch 1");
    store
        .append_batch(&legacy_seed[11_011..], 72)
        .expect("seed batch 2");

    let (_, rows_before) = store.health_stats();
    assert!(
        rows_before > 20_000,
        "Expected >20,000 legacy seeded rows, got {rows_before}"
    );

    // Simulate regular 15-second live flushes of 7 new frames each and verify bounded progress
    let mut prev_rows = rows_before;
    let mut step_ts = now_ms + 2_000;
    for _tick in 0..85 {
        let mut live_batch = Vec::with_capacity(7);
        for _ in 0..7 {
            let mut f = make_sample_telemetry(step_ts, 12_000, 32_768);
            f.top_processes.clear();
            live_batch.push(f);
            step_ts += 2_000;
        }
        store
            .append_batch(&live_batch, 72)
            .expect("incremental batch append");
        let (_, cur_rows) = store.health_stats();
        if prev_rows > MAX_TELEMETRY_DB_ROWS {
            let net_drop = (prev_rows + 7).saturating_sub(cur_rows);
            assert!(
                net_drop <= 256,
                "Per-batch pruning must never exceed 256 rows (dropped {net_drop})"
            );
        }
        prev_rows = cur_rows;
        if cur_rows <= MAX_TELEMETRY_DB_ROWS {
            break;
        }
    }

    let (_, final_rows) = store.health_stats();
    assert!(
        final_rows <= MAX_TELEMETRY_DB_ROWS,
        "Database did not converge to <= {MAX_TELEMETRY_DB_ROWS} rows (got {final_rows})"
    );

    let recent_600 = store.load_recent_frames(600);
    assert_eq!(recent_600.len(), 600);

    let win_6h = store.load_timeline_frames(Some(21_600));
    assert!(!win_6h.is_empty());
    let span_6h_s = (win_6h.last().unwrap().timestamp_unix_ms
        - win_6h.first().unwrap().timestamp_unix_ms)
        / 1000;
    assert!(
        span_6h_s >= 21_000,
        "6-hour System Timeline must preserve >=21,000s span after pruning, got {span_6h_s}s ({} frames)",
        win_6h.len()
    );

    let win_24h = store.load_timeline_frames(Some(86_400));
    assert!(!win_24h.is_empty());
    let span_24h_s = (win_24h.last().unwrap().timestamp_unix_ms
        - win_24h.first().unwrap().timestamp_unix_ms)
        / 1000;
    assert!(
        span_24h_s >= 84_600,
        "24-hour System Timeline must preserve >=84,600s span after pruning, got {span_24h_s}s ({} frames)",
        win_24h.len()
    );

    // 2. Smooth 0-stutter foreground session summary must NEVER emit a "Strong correlation" badge
    let smooth_samples: Vec<FrameSample> = (0..120)
        .map(|i| FrameSample {
            time_s: i as f64 * (1.0 / 120.0),
            frame_time_ms: 8.33,
            fps: 120.0,
            display_latency_ms: None,
            gpu_active_ms: None,
            dropped: Some(false),
            application: "ROB RUN.exe".to_owned(),
            process_id: Some(23624),
            swap_chain_address: None,
            present_mode: None,
            displayed_time_ms: None,
            focus_state: GameFocusState::Foreground,
        })
        .collect();
    let smooth_sum =
        summarize_frames_with_thresholds(&smooth_samples, true, FrameSpikeThresholds::default());
    let smooth_hw = GameTelemetryAggregates::from_telemetry_frames(&recent_600[..10]);
    let smooth_diag = build_session_stutter_diagnosis_summary(&smooth_sum, &[], &smooth_hw, false);
    assert_eq!(smooth_diag.confirmed_anomaly_count, 0);
    assert_ne!(
        smooth_diag.dominant_evidence_strength,
        EvidenceStrength::Strong
    );
    let (smooth_tone_en, smooth_badge_en) = smooth_diag.header_badge(Language::English);
    let (smooth_tone_ar, smooth_badge_ar) = smooth_diag.header_badge(Language::Arabic);
    assert_eq!(smooth_tone_en, EvidenceTone::Ok);
    assert_eq!(smooth_tone_ar, EvidenceTone::Ok);
    assert_eq!(smooth_badge_en, "Normal & steady frame pacing");
    assert_eq!(smooth_badge_ar, "انتظام سليم ومستقر");

    // 3. Startup phantom-session guard + natural exit lifecycle:
    //    Historical DB frames seeded into `app.history` listing `ROB RUN.exe` MUST NOT trigger a
    //    0-FPS Smart Auto Capture session when `events_rx` fires before the first live frame.
    let app_dir = TempTestDir::new("startup_phantom_guard");
    let app_store = Arc::new(
        TelemetryStore::open(&app_dir.path().join("telemetry.redb")).expect("open app redb"),
    );
    let mut stale_frame = make_sample_telemetry(now_ms - 18_000_000, 12_000, 32_768);
    let rob_proc = ProcessTelemetry {
        pid: 23624,
        name: "ROB RUN.exe".to_owned(),
        start_time_secs: 1_794_995_220,
        exe_path: r"C:\Program Files (x86)\Steam\steamapps\common\Rob Run\ROB RUN.exe".to_owned(),
        cpu_pct: 18.0,
        working_set_mb: 3400,
        private_bytes_mb: SourcedMetric::available(3400, "test"),
        disk_read_kbps: 0,
        disk_write_kbps: 0,
        growth_rate_mb_per_min: 0.0,
        r_squared: 0.0,
        sample_count: 10,
        observation_duration_mins: 1.0,
        leak_assessment: ProcessLeakAssessment::Stable,
    };
    stale_frame.top_processes = vec![rob_proc.clone()];

    let settings = AppSettings {
        language: Language::English,
        view_mode: UiViewMode::Simple,
        presentmon_live_capture_enabled: true,
        smart_auto_capture_enabled: true,
        smart_auto_save_lightweight_normal: true,
        ..Default::default()
    };
    let (mut app, frame_tx, events_tx) = PcDetectiveApp::new_headless_with_channels_for_test(
        app_store,
        settings,
        vec![stale_frame],
        Vec::new(),
        None,
        ScreenTab::GamePerformanceDetective,
    );
    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);

    // Send startup events BEFORE any live telemetry frame (`live_samples_received == 0`)
    events_tx.send(Vec::new()).expect("send startup events");
    let _ = ctx.run(Default::default(), |c| app.render_ui_frame_for_test(c));
    assert!(
        app.game_detective_mut_for_test().active_session.is_none(),
        "Startup events before live telemetry must NEVER create a phantom Smart Auto session from stale DB history"
    );

    // Now send live telemetry without ROB RUN (confirms clean idle), then with ROB RUN, then natural exit
    let mut idle_live = make_sample_telemetry(now_ms, 10_000, 32_768);
    idle_live.top_processes.clear();
    frame_tx.send(idle_live).expect("send idle live frame");
    let _ = ctx.run(Default::default(), |c| app.render_ui_frame_for_test(c));
    assert!(app.game_detective_mut_for_test().active_session.is_none());

    let mut live_with_game = make_sample_telemetry(now_ms + 2_000, 12_000, 32_768);
    live_with_game.top_processes = vec![rob_proc];
    app.game_detective_mut_for_test().demo_foreground_focused = Some(true);
    frame_tx.send(live_with_game).expect("send game live frame");
    let _ = ctx.run(Default::default(), |c| app.render_ui_frame_for_test(c));
    assert!(
        app.game_detective_mut_for_test()
            .active_session
            .as_ref()
            .is_some_and(|s| s.is_active
                && s.identity.name == "ROB RUN.exe"
                && s.identity.pid == 23624),
        "Live frame containing active ROB RUN.exe must attach Smart Auto session cleanly"
    );

    // Simulate natural game exit (2 consecutive polls without ROB RUN.exe)
    for step in 1..=2_i64 {
        let mut exited_live = make_sample_telemetry(now_ms + 2_000 + step * 5_000, 10_000, 32_768);
        exited_live.top_processes.clear();
        frame_tx
            .send(exited_live)
            .expect("send post-exit live frame");
        let _ = ctx.run(Default::default(), |c| app.render_ui_frame_for_test(c));
    }
    let finalized_sess = app
        .game_detective_mut_for_test()
        .active_session
        .as_ref()
        .expect("session preserved after natural exit");
    assert!(!finalized_sess.is_active);
    assert!(finalized_sess.observed_process_exit);
    assert!(finalized_sess.ended_at_unix_ms.is_some());
    assert!(
        !app.session_store_for_test().list_summaries().is_empty(),
        "Natural game exit must preserve the completed session in GameSessionStore"
    );
}

fn collect_text_rects(out: &egui::FullOutput) -> Vec<(String, egui::Rect)> {
    fn walk(shape: &egui::epaint::Shape, dst: &mut Vec<(String, egui::Rect)>) {
        match shape {
            egui::epaint::Shape::Text(t) => {
                let rect = t.galley.rect.translate(t.pos.to_vec2());
                if rect.is_finite() {
                    dst.push((strip_isolates(&t.galley.job.text), rect));
                }
            }
            egui::epaint::Shape::Vec(children) => {
                for c in children {
                    walk(c, dst);
                }
            }
            _ => {}
        }
    }
    let mut dst = Vec::new();
    for cs in &out.shapes {
        walk(&cs.shape, &mut dst);
    }
    dst
}

fn step_headless_ui(
    ctx: &egui::Context,
    app: &mut PcDetectiveApp,
    click: Option<egui::Pos2>,
) -> egui::FullOutput {
    let mut events = Vec::new();
    if let Some(pos) = click {
        events.push(egui::Event::PointerMoved(pos));
        events.push(egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed: true,
            modifiers: egui::Modifiers::NONE,
        });
        events.push(egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed: false,
            modifiers: egui::Modifiers::NONE,
        });
    }
    let raw = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(1440.0, 920.0),
        )),
        events,
        ..Default::default()
    };
    ctx.run(raw, |c| app.render_ui_frame_for_test(c))
}

fn build_26h_realistic_timeline_batch(now_ms: i64) -> Vec<TelemetryFrame> {
    let mut frames = Vec::with_capacity(2_600);
    let gap_start_ms = now_ms - 3 * 3_600_000 - 1_200_000; // T - 3h20m
    let gap_end_ms = now_ms - 3 * 3_600_000; // T - 3h00m (20 min gap)

    // Older two-tier segment: 45s spacing from T-26h up to T-40m
    let start_26h_ms = now_ms - 26 * 3_600_000;
    let recent_start_ms = now_ms - 40 * 60_000;
    let mut ts = start_26h_ms;
    let mut idx = 0usize;
    while ts < recent_start_ms {
        if ts < gap_start_ms || ts > gap_end_ms {
            let phase = idx as f32 * 0.14;
            let mut f = make_sample_telemetry(ts, 12_200 + (idx % 12) as u64 * 180, 32_768);
            f.cpu_total_pct = (28.0 + 36.0 * (phase.sin() * 0.5 + 0.5)).clamp(5.0, 98.0);
            f.gpu.utilization_pct = SourcedMetric::available(
                (22 + ((phase * 1.3).cos() * 34.0 + 36.0) as u32).min(99),
                "NVML",
            );
            f.gpu.temperature_c = SourcedMetric::available(44 + ((idx % 18) as u32), "NVML");
            f.disk_total_read_mbps = 18.0 + (idx % 9) as f64 * 14.5;
            f.disk_total_write_mbps = 6.0 + (idx % 5) as f64 * 8.0;
            f.storage_health = vec![StorageSmartHealth {
                drive_index: 0,
                model: "NVMe0".to_owned(),
                serial_redacted: "VOL-0".to_owned(),
                capacity_gb: 1000,
                used_gb: 580,
                available_gb: 420,
                temperature_c: SourcedMetric::available(39, "SMART"),
                remaining_life_pct: SourcedMetric::available(99, "SMART"),
                predicted_failure: SourcedMetric::available(false, "SMART"),
                unsafe_shutdowns: SourcedMetric::available(2, "SMART"),
                media_errors: SourcedMetric::available(0, "SMART"),
            }];
            frames.push(f);
        }
        ts += 45_000;
        idx += 1;
    }

    // Recent full-res 2s window (~40 min = 1,200 rows)
    for r in 0..RECENT_FULL_RES_DB_ROWS {
        let r_ts = recent_start_ms + (r as i64 * 2_000);
        let phase = r as f32 * 0.08;
        let mut f = make_sample_telemetry(r_ts, 13_400 + (r % 15) as u64 * 120, 32_768);
        f.cpu_total_pct = (42.0 + 28.0 * (phase.sin() * 0.5 + 0.5)).clamp(8.0, 99.0);
        f.gpu.utilization_pct = SourcedMetric::available(
            (55 + ((phase * 0.9).cos() * 20.0 + 20.0) as u32).min(99),
            "NVML",
        );
        f.gpu.temperature_c = SourcedMetric::available(52 + ((r % 12) as u32), "NVML");
        f.disk_total_read_mbps = 12.0 + (r % 7) as f64 * 9.0;
        f.disk_total_write_mbps = 14.0 + (r % 6) as f64 * 11.0;
        f.storage_health = vec![StorageSmartHealth {
            drive_index: 0,
            model: "NVMe0".to_owned(),
            serial_redacted: "VOL-0".to_owned(),
            capacity_gb: 1000,
            used_gb: 580,
            available_gb: 420,
            temperature_c: SourcedMetric::available(41, "SMART"),
            remaining_life_pct: SourcedMetric::available(99, "SMART"),
            predicted_failure: SourcedMetric::available(false, "SMART"),
            unsafe_shutdowns: SourcedMetric::available(2, "SMART"),
            media_errors: SourcedMetric::available(0, "SMART"),
        }];
        frames.push(f);
    }
    frames
}

#[test]
fn v6154_system_timeline_range_clicks_and_24h_gap_accuracy() {
    let _iso = IsolatedDataDirGuard::new("timeline_clicks_v6154");
    let dir = TempTestDir::new("timeline_26h");
    let store = Arc::new(
        TelemetryStore::open(&dir.path().join("telemetry.redb")).expect("open temp telemetry.redb"),
    );

    let now_ms = chrono::Utc::now().timestamp_millis();
    let seeded = build_26h_realistic_timeline_batch(now_ms);
    for chunk in seeded.chunks(600) {
        store.append_batch(chunk, 48).expect("seed 26h batch");
    }

    let frames_1h = store.load_timeline_frames(Some(3_600));
    let frames_6h = store.load_timeline_frames(Some(21_600));
    let frames_24h = store.load_timeline_frames(Some(86_400));
    let frames_all = store.load_timeline_frames(None);

    assert!(frames_1h.len() > 1_000);
    assert!(frames_6h.len() > frames_1h.len() + 200);
    assert!(frames_24h.len() > frames_6h.len() + 1_000);
    assert!(frames_all.len() > frames_24h.len() + 50);

    // Stripped unused vectors cut RAM while keeping all 5 plotted telemetry series intact.
    for sample in [&frames_1h[0], frames_24h.last().unwrap()] {
        assert!(sample.top_processes.is_empty());
        assert!(sample.storage_health.is_empty());
        assert!(sample.cpu_per_core_pct.is_empty());
        assert!(sample.cpu_total_pct > 0.0);
        assert!(sample.gpu.utilization_pct.value.is_some());
        assert!(sample.memory.in_use_physical_mb > 0);
        assert!(sample.memory.commit_total_mb.value.is_some());
    }

    let settings = AppSettings {
        language: Language::English,
        ..Default::default()
    };
    let (mut app, _frame_tx, _events_tx) = PcDetectiveApp::new_headless_with_channels_for_test(
        Arc::clone(&store),
        settings,
        Vec::new(),
        Vec::new(),
        None,
        ScreenTab::HistoricalTimeline,
    );
    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);

    let out_initial = step_headless_ui(&ctx, &mut app, None);
    assert_eq!(app.hist_range_for_test(), HistTimeRange::OneHour);
    assert!(app.has_cached_timeline_for_test());

    let click_range = |ctx: &egui::Context, app: &mut PcDetectiveApp, label: &str| {
        let out = step_headless_ui(ctx, app, None);
        let texts = collect_text_rects(&out);
        let pos = texts
            .iter()
            .find(|(t, r)| t.trim() == label && r.min.x > 220.0 && r.min.y < 260.0)
            .map(|(_, r)| r.center())
            .unwrap_or_else(|| panic!("Timeline range button '{label}' not found"));
        step_headless_ui(ctx, app, Some(pos))
    };

    let texts_init = collect_text_rects(&out_initial);
    assert!(texts_init
        .iter()
        .any(|(t, _)| t.contains("Frames:") && t.contains(&frames_1h.len().to_string())));

    let out_6h = click_range(&ctx, &mut app, "6 Hours");
    assert_eq!(app.hist_range_for_test(), HistTimeRange::SixHours);
    let texts_6h: String = collect_text_rects(&out_6h)
        .into_iter()
        .map(|(t, _)| t)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        texts_6h.contains(&format!("Frames: {}", frames_6h.len())),
        "Header pill must immediately reflect 6h frame count ({}), got:\n{}",
        frames_6h.len(),
        &texts_6h[..texts_6h.len().min(600)]
    );
    assert!(
        texts_6h.contains("Recording Gap: 1") || texts_6h.contains("Gap"),
        "6h timeline must detect and display the intentional 20m recording gap"
    );

    let out_24h = click_range(&ctx, &mut app, "24 Hours");
    assert_eq!(app.hist_range_for_test(), HistTimeRange::TwentyFourHours);
    let texts_24h: String = collect_text_rects(&out_24h)
        .into_iter()
        .map(|(t, _)| t)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(texts_24h.contains(&format!("Frames: {}", frames_24h.len())));
    assert!(texts_24h.contains("24.0h"));

    let out_all = click_range(&ctx, &mut app, "All");
    assert_eq!(app.hist_range_for_test(), HistTimeRange::All);
    let texts_all: String = collect_text_rects(&out_all)
        .into_iter()
        .map(|(t, _)| t)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(texts_all.contains(&format!("Frames: {}", frames_all.len())));

    let _ = click_range(&ctx, &mut app, "1 Hour");
    assert_eq!(app.hist_range_for_test(), HistTimeRange::OneHour);

    // Leaving Tab 11 releases cached timeline frames immediately
    app.set_active_tab_for_test(ScreenTab::CommandCenter);
    let _ = step_headless_ui(&ctx, &mut app, None);
    assert!(
        !app.has_cached_timeline_for_test(),
        "Timeline cache must be released immediately after navigating away from Tab 11"
    );
}

#[test]
fn v6154_smart_auto_suppresses_sub5s_empty_restart_duplicates_while_preserving_real_sessions() {
    let _iso = IsolatedDataDirGuard::new("smart_auto_sub5s_v6154");
    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);

    let attach_smart_auto_game =
        |base_ms: i64, elapsed_ms: i64, with_anomaly: bool, is_auto: bool| {
            let dir = TempTestDir::new("sub5s_case");
            let store = Arc::new(TelemetryStore::open(&dir.path().join("t.redb")).unwrap());
            let settings = AppSettings {
                smart_auto_capture_enabled: is_auto,
                smart_auto_save_lightweight_normal: true,
                presentmon_live_capture_enabled: true,
                ..Default::default()
            };
            let (mut app, frame_tx, _) = PcDetectiveApp::new_headless_with_channels_for_test(
                store,
                settings,
                Vec::new(),
                Vec::new(),
                None,
                ScreenTab::GamePerformanceDetective,
            );
            let identity = TrackedGameIdentity {
                pid: 29096,
                name: "ROB RUN.exe".to_owned(),
                start_time_secs: 1_795_090_000,
                exe_path: r"C:\Games\RobRun\ROB RUN.exe".to_owned(),
            };
            {
                let gd = app.game_detective_mut_for_test();
                gd.active_session = Some(GameSession::start(identity.clone(), base_ms));
                gd.smart_auto.active_run_is_auto = is_auto;
                if with_anomaly {
                    gd.smart_auto.anomaly_detected_current = true;
                    gd.rolling_windows.record_anomaly_event(
                        base_ms + 1_000,
                        base_ms + 1_200,
                        AnomalyWindowKind::StutterEpisode,
                        Some(120.0),
                        "Test spike".to_owned(),
                    );
                }
            }
            let mut f = make_sample_telemetry(base_ms + elapsed_ms, 12_000, 32_768);
            f.top_processes = vec![ProcessTelemetry {
                pid: identity.pid,
                name: identity.name.clone(),
                start_time_secs: identity.start_time_secs,
                exe_path: identity.exe_path.clone(),
                cpu_pct: 25.0,
                working_set_mb: 3900,
                private_bytes_mb: SourcedMetric::available(3900, "test"),
                disk_read_kbps: 0,
                disk_write_kbps: 0,
                growth_rate_mb_per_min: 0.0,
                r_squared: 0.0,
                sample_count: 2,
                observation_duration_mins: 0.1,
                leak_assessment: ProcessLeakAssessment::Stable,
            }];
            frame_tx.send(f).expect("send frame");
            let _ = step_headless_ui(&ctx, &mut app, None);
            app.sync_game_session_persistence_for_test(true);
            app.session_store_for_test().list_summaries().to_vec()
        };

    let base_ms = 1_795_092_200_000;
    // Case 1 & 2: <5s empty Smart Auto restart artifacts must NOT be persisted
    assert!(attach_smart_auto_game(base_ms, 16, false, true).is_empty());
    assert!(attach_smart_auto_game(base_ms, 4_000, false, true).is_empty());

    // Case 3: <5s Smart Auto session WITH confirmed anomaly MUST still be preserved
    let anomaly_saved = attach_smart_auto_game(base_ms, 2_000, true, true);
    assert_eq!(anomaly_saved.len(), 1);
    assert_eq!(
        anomaly_saved[0].trigger_kind,
        SessionTriggerKind::SmartAutoAnomaly
    );

    // Case 4: >=5s genuine Smart Auto session without anomaly MUST be preserved
    let normal_saved = attach_smart_auto_game(base_ms, 8_000, false, true);
    assert_eq!(normal_saved.len(), 1);
    assert_eq!(
        normal_saved[0].trigger_kind,
        SessionTriggerKind::SmartAutoNormal
    );

    // Case 5: Manual user session even <5s MUST always be preserved
    let manual_saved = attach_smart_auto_game(base_ms, 1_000, false, false);
    assert_eq!(manual_saved.len(), 1);
    assert_eq!(manual_saved[0].trigger_kind, SessionTriggerKind::ManualUser);
}

#[test]
fn v6154_telemetry_db_health_details_and_self_check_honesty() {
    let _iso = IsolatedDataDirGuard::new("db_health_v6154");
    let dir = TempTestDir::new("db_health");
    let db_path = dir.path().join("telemetry.redb");
    let store = TelemetryStore::open(&db_path).expect("open temp telemetry.redb");

    let now_ms = chrono::Utc::now().timestamp_millis();
    let batch: Vec<TelemetryFrame> = (0..120)
        .map(|i| {
            let mut f = make_sample_telemetry(now_ms - ((120 - i) as i64) * 60_000, 12_000, 32_768);
            f.top_processes.clear();
            f
        })
        .collect();
    store.append_batch(&batch, 48).expect("append 2h batch");

    let details = store.health_details();
    assert_eq!(details.row_count, 120);
    assert!(!details.pruning_pending);
    assert!(
        details.coverage_hours >= 1.9 && details.coverage_hours <= 2.1,
        "Expected ~2h coverage, got {}",
        details.coverage_hours
    );

    // Simultaneous second open must return DatabaseAlreadyOpen safely without corrupting primary handle
    assert!(matches!(
        TelemetryStore::open_resilient(&db_path, Duration::from_millis(60)),
        Err(redb::Error::DatabaseAlreadyOpen)
    ));
    drop(store);

    // Corrupted closed file must be isolated to .corrupt.<ts> cleanly
    let corrupt_dir = TempTestDir::new("corrupt_iso");
    let corrupt_path = corrupt_dir.path().join("telemetry.redb");
    fs::write(&corrupt_path, b"NOT_A_VALID_REDB_FILE").expect("write damaged redb bytes");
    let (recovered_store, note) =
        TelemetryStore::open_resilient(&corrupt_path, Duration::from_millis(50))
            .expect("recover from damaged file");
    assert!(note.is_some());
    assert_eq!(recovered_store.health_details().row_count, 0);
    let backups: Vec<_> = fs::read_dir(corrupt_dir.path())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".corrupt."))
        .collect();
    assert_eq!(backups.len(), 1);

    // Self-check distinguishes legacy pruning active vs pruned within cap
    let legacy_pruning = build_startup_self_check_report(&StartupSelfCheckInput {
        safe_mode: false,
        presentmon_live_opt_in: true,
        smart_auto_enabled: true,
        presentmon_provider: None,
        presentmon_candidate_exists: true,
        etw_permitted: true,
        live_capture_state: LiveCaptureState::Ready,
        latest_frame: None,
        telemetry_db_size_kb: 526_860,
        telemetry_db_rows: 22_021,
        telemetry_db_coverage_hours: 26.4,
        session_count: 10,
        session_max_count: 20,
        session_used_bytes: 50 * 1024 * 1024,
        session_max_bytes: 500 * 1024 * 1024,
        session_retention_hours: 72,
        session_storage_halted: false,
        session_corrupted_count: 0,
    });
    let db_item_a = legacy_pruning
        .items
        .iter()
        .find(|i| i.id == "telemetry_db")
        .unwrap();
    assert_eq!(db_item_a.state, SelfCheckState::Limited);
    assert!(db_item_a.detail_en.contains("incremental pruning active"));
    assert!(db_item_a.detail_en.contains("26.4h span"));

    let legacy_pruned = build_startup_self_check_report(&StartupSelfCheckInput {
        safe_mode: false,
        presentmon_live_opt_in: true,
        smart_auto_enabled: true,
        presentmon_provider: None,
        presentmon_candidate_exists: true,
        etw_permitted: true,
        live_capture_state: LiveCaptureState::Ready,
        latest_frame: None,
        telemetry_db_size_kb: 526_860,
        telemetry_db_rows: MAX_TELEMETRY_DB_ROWS,
        telemetry_db_coverage_hours: 30.2,
        session_count: 10,
        session_max_count: 20,
        session_used_bytes: 50 * 1024 * 1024,
        session_max_bytes: 500 * 1024 * 1024,
        session_retention_hours: 72,
        session_storage_halted: false,
        session_corrupted_count: 0,
    });
    let db_item_b = legacy_pruned
        .items
        .iter()
        .find(|i| i.id == "telemetry_db")
        .unwrap();
    assert_eq!(db_item_b.state, SelfCheckState::Limited);
    assert!(db_item_b.detail_en.contains("within 3600 cap"));
    assert!(db_item_b.detail_ar.contains("ضمن حد 3600"));
}

#[test]
#[ignore = "Helper utility invoked explicitly during isolated visual audit screenshot seeding"]
fn seed_isolated_24h_timeline_db_for_visual_audit() {
    let out_dir =
        std::env::var("PCDX_SEED_DB_OUT_DIR").expect("PCDX_SEED_DB_OUT_DIR must be set explicitly");
    assert!(
        !out_dir.to_ascii_lowercase().contains("appdata"),
        "Refusing to write seeded DB inside AppData: {out_dir}"
    );
    let out_path = PathBuf::from(&out_dir);
    fs::create_dir_all(&out_path).expect("create visual audit data dir");
    let store = TelemetryStore::open(&out_path.join("telemetry.redb")).expect("open seed redb");
    let now_ms = chrono::Utc::now().timestamp_millis();
    let batch = build_26h_realistic_timeline_batch(now_ms);
    for chunk in batch.chunks(600) {
        store.append_batch(chunk, 48).expect("append seed batch");
    }
    let health = store.health_details();
    println!(
        "SEEDED_DB rows={} size_kb={} span_h={:.2}",
        health.row_count, health.file_size_kb, health.coverage_hours
    );
}
