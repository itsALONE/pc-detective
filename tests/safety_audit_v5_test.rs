mod common;

use common::IsolatedDataDirGuard;
use pc_detective_x::{
    ai::request_explanation_checked,
    collectors::{spawn_collector_worker, CollectorCommand},
    diagnostics::deep_scan::run_deep_scan_with_options,
    reports::{export_html_report, export_json_report},
    settings::AppSettings,
    storage::{blackbox::RecoveredSample, TelemetryStore},
    windows::{
        classify::EventKind, query_recent_windows_events_cancellable,
        startup_tray::set_start_with_windows_with_guard, HardwareInventory, SensorAvailability,
        WindowsSystemEvent,
    },
};
use std::collections::BTreeMap;
use std::sync::{atomic::AtomicBool, Arc};
use std::time::{Duration, Instant};

#[test]
fn v5_defaults_are_safe_read_only_and_opt_in() {
    let d = AppSettings::default();
    assert!(!d.safe_mode);
    assert!(!d.effective_safe_mode());
    assert!(!d.start_with_windows);
    assert!(d.minimize_to_tray_on_close);
    assert!(d.suspend_ui_when_minimized);
    assert!(d.auto_best_idle_enabled);
    assert!(!d.native_thermal_broker_enabled);
    assert!(!d.ai_assistant_enabled);
    assert!(!d.allow_remote_ai);
    assert!(!d.presentmon_import_enabled);
    assert!(d.redact_pii_on_export);
    assert_eq!(d.effective_retention_hours(), 48);

    // Retention hours must clamp out-of-range config values to bounded limits.
    let too_small = AppSettings {
        retention_hours: 0,
        ..Default::default()
    };
    assert_eq!(too_small.effective_retention_hours(), 1);

    let unbounded = AppSettings {
        retention_hours: 999_999,
        ..Default::default()
    };
    assert_eq!(unbounded.effective_retention_hours(), 720);
}

#[test]
fn v5_safe_mode_enforces_strict_feature_lockdown() {
    let mut s = AppSettings {
        ai_assistant_enabled: true,
        allow_remote_ai: true,
        presentmon_import_enabled: true,
        minimize_to_tray_on_close: true,
        runtime_safe_mode_override: true,
        ..Default::default()
    };
    assert!(s.effective_safe_mode());
    assert!(!s.allows_ai_network());
    assert!(!s.allows_presentmon_import());
    assert!(!s.allows_registry_autostart());
    assert!(!s.allows_background_tray());

    // Persistent safe_mode toggle must likewise block optional integrations.
    s.runtime_safe_mode_override = false;
    s.safe_mode = true;
    assert!(!s.allows_ai_network());
    assert!(!s.allows_presentmon_import());
    assert!(!s.allows_registry_autostart());
    assert!(!s.allows_background_tray());

    // Registry startup write guard rejects changes when Safe Mode is active.
    let reg_res = set_start_with_windows_with_guard(true, true);
    assert!(
        reg_res.is_err(),
        "Registry autostart write must be rejected in Safe Mode"
    );

    // AI network requests must be rejected immediately in Safe Mode (no HTTP thread dispatched).
    let rx = request_explanation_checked(
        "http://127.0.0.1:11434/api/generate".into(),
        "llama3.2".into(),
        "Explain".into(),
        true,
        true,
        None,
    );
    let ai_reply = rx
        .recv_timeout(Duration::from_millis(250))
        .expect("Safe Mode must reply immediately");
    assert!(ai_reply.is_err());

    // Pre-cancelled AI request must cancel without dispatching HTTP call.
    let cancel = Arc::new(AtomicBool::new(true));
    let rx_cancel = request_explanation_checked(
        "http://127.0.0.1:11434/api/generate".into(),
        "llama3.2".into(),
        "Explain".into(),
        false,
        false,
        Some(cancel),
    );
    let cancel_reply = rx_cancel
        .recv_timeout(Duration::from_millis(500))
        .expect("Cancelled AI request must terminate promptly");
    assert!(cancel_reply.is_err());
}

#[test]
fn v5_event_log_cancellation_and_deep_scan_opt_in_gating() {
    let cancel = AtomicBool::new(true);
    let t0 = Instant::now();
    let cancelled_events =
        query_recent_windows_events_cancellable(200, Duration::from_secs(5), Some(&cancel));
    assert!(cancelled_events.is_empty());
    assert!(
        t0.elapsed() < Duration::from_millis(250),
        "Pre-cancelled event log query must exit immediately"
    );

    // Deep scan with PresentMon opt-in disabled must report disabled limitation.
    let report = run_deep_scan_with_options(&[], &[], false, None);
    assert_eq!(report.stages.len(), 6);
    assert!(
        report.stages[3]
            .limitations
            .iter()
            .any(|l| l.contains("disabled by default")),
        "Stage 4 must explicitly state PresentMon CSV import is disabled by default"
    );

    // Pre-cancelled deep scan aborts early without running all 6 stages.
    let aborted = run_deep_scan_with_options(&[], &[], false, Some(&cancel));
    assert_eq!(aborted.stages.len(), 1);
}

#[test]
fn v5_collector_safe_mode_uses_unprivileged_telemetry_only_and_shuts_down_promptly() {
    let iso = IsolatedDataDirGuard::new("v5_safe_collector");
    let temp_dir = iso.path();
    let db_path = temp_dir.join("safe_mode_test.redb");
    let store = Arc::new(TelemetryStore::open(&db_path).expect("Open test DB"));

    let settings = AppSettings {
        safe_mode: true,
        ..Default::default()
    };

    let channels = spawn_collector_worker(settings, Arc::clone(&store));
    let mut received = None;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        if let Ok(frame) = channels.frame_rx.recv_timeout(Duration::from_millis(250)) {
            if !frame.top_processes.is_empty() || start.elapsed() > Duration::from_secs(3) {
                received = Some(frame);
                break;
            }
        }
    }

    let shutdown_t0 = Instant::now();
    let _ = channels.cmd_tx.send(CollectorCommand::Shutdown);
    if let Some(h) = channels.worker_handle {
        h.join().expect("Collector worker should join cleanly");
    }
    assert!(
        shutdown_t0.elapsed() < Duration::from_secs(5),
        "Collector shutdown must complete within timeout"
    );

    let frame = received.expect("Safe Mode collector must emit live unprivileged telemetry frame");
    assert!(frame.memory.total_physical_mb > 0);
    assert_eq!(
        frame.gpu.utilization_pct.status,
        SensorAvailability::DisabledBySafeMode
    );
    for disk in &frame.storage_health {
        assert_eq!(
            disk.temperature_c.status,
            SensorAvailability::DisabledBySafeMode
        );
        assert_eq!(
            disk.predicted_failure.status,
            SensorAvailability::DisabledBySafeMode
        );
    }

    let self_pid = std::process::id();
    for proc_entry in &frame.top_processes {
        if proc_entry.pid != self_pid {
            assert_eq!(
                proc_entry.private_bytes_mb.status,
                SensorAvailability::DisabledBySafeMode,
                "External PID {} must not open cross-process VM handle in Safe Mode",
                proc_entry.pid
            );
        }
    }

    drop(store);
}

#[test]
fn v5_storage_recovery_bounds_and_export_pii_redaction() {
    let temp_dir = std::env::temp_dir().join(format!("pcdx_v5_store_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).unwrap();
    let db_path = temp_dir.join("bounded_recovery.redb");
    let store = TelemetryStore::open(&db_path).expect("Open test DB");

    let samples: Vec<RecoveredSample> = (1..=2500)
        .map(|i| RecoveredSample {
            sequence: i,
            timestamp_ms: 1_700_000_000_000 + (i as i64 * 1000),
            cpu_pct: 12.5,
            gpu_temp_c: None,
            ram_used_mb: 4096,
            commit_mb: Some(6144),
        })
        .collect();
    store
        .append_recovered_blackbox(&samples)
        .expect("Bounded append_recovered_blackbox must succeed");
    assert!(
        store.file_size_kb() < 10_240,
        "Database file size {} KB should remain tightly bounded",
        store.file_size_kb()
    );

    let inv = HardwareInventory {
        hostname: "SECRET-WORKSTATION-99".into(),
        os_version: "Windows 11".into(),
        cpu_brand: "Test CPU".into(),
        physical_cores: 8,
        logical_cores: 16,
        motherboard_vendor: "TestVendor".into(),
        motherboard_product: "TestBoard".into(),
        bios_version: "1.0".into(),
        bios_release_date: "2026-01-01".into(),
        is_elevated_admin: false,
    };
    let mut evt_data = BTreeMap::new();
    evt_data.insert("User".into(), "alice_private".into());
    let evts = vec![WindowsSystemEvent {
        record_id: 1,
        timestamp_unix_ms: 1_700_000_000_000,
        provider_name: "TestProvider".into(),
        event_id: 100,
        level: 3,
        channel: "System".into(),
        summary: "Test summary".into(),
        provider_guid: None,
        kind: EventKind::Other,
        event_data: evt_data,
    }];

    let json_path = temp_dir.join("redacted.json");
    let html_path = temp_dir.join("redacted.html");
    export_json_report(&json_path, &inv, &[], &evts, None, true).unwrap();
    export_html_report(&html_path, &inv, &[], &evts, true).unwrap();

    let json_text = std::fs::read_to_string(&json_path).unwrap();
    let html_text = std::fs::read_to_string(&html_path).unwrap();
    assert!(!json_text.contains("SECRET-WORKSTATION-99"));
    assert!(!json_text.contains("alice_private"));
    assert!(!html_text.contains("SECRET-WORKSTATION-99"));

    drop(store);
    let _ = std::fs::remove_dir_all(&temp_dir);
}
