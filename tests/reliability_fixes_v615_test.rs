mod common;

use common::IsolatedDataDirGuard;
use pc_detective_x::app::PcDetectiveApp;
use pc_detective_x::collectors::{
    spawn_collector_worker, CollectorCommand, GpuTelemetry, ProcessLeakAssessment,
    ProcessTelemetry, SelfResourceMetrics, TelemetryFrame, TrackedGameIdentity,
};
use pc_detective_x::diagnostics::game_perf::{
    build_plain_system_health_diagnosis_for_findings, correlate_episodes_with_telemetry,
    correlate_spikes_with_telemetry, diagnose_game_session_with_meta,
    summarize_frames_with_thresholds, FocusTimeline, FrameSample, FrameSpikeThresholds,
    GameFocusState, GameSession,
};
use pc_detective_x::diagnostics::{DiagnosticFinding, EvidenceStatus};
use pc_detective_x::settings::{
    app_data_directory, AppSettings, Language, PerformanceMode, UiViewMode,
};
use pc_detective_x::storage::blackbox::BlackBox;
use pc_detective_x::storage::game_sessions::{
    build_summary_for_record, compare_saved_sessions, default_game_sessions_dir, make_session_id,
    CleanupTrigger, ComparisonScopeMode, GameSessionStore, RetentionPolicy, SavedDataOrigin,
    SavedGameSessionRecord, SavedSessionStatus, GAME_SESSION_SCHEMA_VERSION,
};
use pc_detective_x::storage::TelemetryStore;
use pc_detective_x::ui::i18n::{shape_arabic_for_egui, wrap_and_shape_arabic_with_measurer};
use pc_detective_x::ui::screens_game::GameSubPage;
use pc_detective_x::ui::{configure_workstation_theme_and_fonts, ScreenTab};
use pc_detective_x::windows::{SensorAvailability, SourcedMetric, SystemMemoryDetails};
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
        let cpu_txt = render_ui_text_with_size(&ctx, &mut app, 1440.0, 920.0);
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
