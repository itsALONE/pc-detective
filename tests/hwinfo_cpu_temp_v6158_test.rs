mod common;

use common::IsolatedDataDirGuard;
use pc_detective_x::app::PcDetectiveApp;
use pc_detective_x::collectors::{GpuTelemetry, SelfResourceMetrics, TelemetryFrame};
use pc_detective_x::diagnostics::analyze_system_state;
use pc_detective_x::diagnostics::game_perf::{
    build_plain_system_health_diagnosis, build_startup_self_check_report, LiveCaptureState,
    SelfCheckState, StartupSelfCheckInput,
};
use pc_detective_x::reports::export_csv_telemetry;
use pc_detective_x::settings::{AppSettings, Language};
use pc_detective_x::storage::TelemetryStore;
use pc_detective_x::ui::ScreenTab;
use pc_detective_x::windows::hwinfo_shm::{
    build_synthetic_sm2_buffer, detect_installed_hwinfo, interpret_parsed_hwinfo_outcome,
    launch_installed_hwinfo_with_consent, parse_hwinfo_ini_flags, parse_hwinfo_sm2_bytes,
    poll_hwinfo_cpu_package_temp, validate_hwinfo_launch_path, HwinfoCpuReading, HwinfoInstallInfo,
    HwinfoParseOutcome, HwinfoProviderState, HwinfoStatusSnapshot, SyntheticHwinfoReading,
    HWINFO_SENSOR_TYPE_TEMP, HWINFO_SM2_SIGNATURE, HWINFO_SM2_SIGNATURE_DEAD,
    MAX_HWINFO_STALE_SECS,
};
use pc_detective_x::windows::{
    HardwareInventory, SensorAvailability, SourcedMetric, SystemMemoryDetails,
};
use std::path::Path;
use std::sync::Arc;

fn sample_frame_with_cpu_temp(ts_ms: i64, cpu_temp: SourcedMetric<f32>) -> TelemetryFrame {
    TelemetryFrame {
        timestamp_unix_ms: ts_ms,
        uptime_secs: 7_200,
        cpu_total_pct: 24.5,
        cpu_per_core_pct: vec![22.0; 32],
        cpu_frequency_mhz: 5_200,
        cpu_temp_c: cpu_temp,
        gpu: GpuTelemetry {
            model_name: "NVIDIA GeForce RTX 4070 Ti SUPER".into(),
            utilization_pct: SourcedMetric::available(18, "NVML"),
            temperature_c: SourcedMetric::available(41, "NVML Thermal Sensor"),
            vram_used_mb: SourcedMetric::available(4_200, "NVML"),
            dxgi_process_vram_mb: SourcedMetric::unavailable(
                SensorAvailability::ApiUnavailable,
                "DXGI",
            ),
            vram_total_mb: SourcedMetric::available(16_376, "NVML"),
            power_draw_w: SourcedMetric::available(48.0, "NVML"),
            core_clock_mhz: SourcedMetric::available(2_100, "NVML"),
        },
        memory: SystemMemoryDetails {
            total_physical_mb: 32_524,
            available_physical_mb: 16_200,
            in_use_physical_mb: 16_324,
            standby_cached_mb: SourcedMetric::unavailable(
                SensorAvailability::ApiUnavailable,
                "Standby",
            ),
            commit_total_mb: SourcedMetric::available(24_500, "Win32"),
            commit_limit_mb: SourcedMetric::available(57_100, "Win32"),
            page_faults_per_sec: SourcedMetric::unavailable(
                SensorAvailability::ApiUnavailable,
                "PDH",
            ),
        },
        disk_total_read_mbps: 1.5,
        disk_total_write_mbps: 0.8,
        top_processes: Vec::new(),
        storage_health: Vec::new(),
        self_overhead: SelfResourceMetrics {
            app_cpu_pct: 0.14,
            app_working_set_mb: 185.0,
            app_private_mb: 190.0,
            db_size_kb: 2048,
            db_writes_total: 10,
            collection_duration_us: 900,
            blackbox_records_total: 120,
            blackbox_session_records: 120,
            blackbox_session_start_ms: ts_ms - 60_000,
            blackbox_last_sample_ms: ts_ms,
        },
    }
}

fn sample_inventory() -> HardwareInventory {
    HardwareInventory {
        hostname: "WORKSTATION".into(),
        os_version: "Windows 11 26200".into(),
        cpu_brand: "Intel(R) Core(TM) i9-14900KF".into(),
        physical_cores: 24,
        logical_cores: 32,
        motherboard_vendor: "ASUSTeK COMPUTER INC.".into(),
        motherboard_product: "PRIME B760-PLUS".into(),
        bios_version: "1825".into(),
        bios_release_date: "10/09/2025".into(),
        is_elevated_admin: false,
    }
}

#[test]
fn v6158_hwinfo_sm2_selects_real_cpu_package_dts_over_motherboard_and_enhanced() {
    let now_s = 1_795_250_000_i64;
    // Use extended v8.60-style element strides (392 / 460 bytes) to verify dynamic stride parsing.
    let buf = build_synthetic_sm2_buffer(
        HWINFO_SM2_SIGNATURE,
        1,
        1,
        now_s - 1,
        392,
        460,
        &[
            "ASUS PRIME B760-PLUS (Nuvoton NCT6798D)",
            "ACPI Thermal Zone",
            "CPU [#0]: Intel Core i9-14900KF: DTS",
            "CPU [#0]: Intel Core i9-14900KF: Enhanced",
            "GPU [#0]: NVIDIA GeForce RTX 4070 Ti SUPER",
        ],
        &[
            // Motherboard SuperIO CPU temp — MUST be rejected even if labeled "CPU Package"!
            SyntheticHwinfoReading {
                reading_type: HWINFO_SENSOR_TYPE_TEMP,
                sensor_index: 0,
                reading_id: 1,
                label_orig: "CPU Package",
                label_user: "CPU Package",
                unit_bytes: b"\xb0C",
                value: 39.0,
            },
            // Static ACPI zone — MUST be rejected!
            SyntheticHwinfoReading {
                reading_type: HWINFO_SENSOR_TYPE_TEMP,
                sensor_index: 1,
                reading_id: 2,
                label_orig: "CPU Package",
                label_user: "TZ00",
                unit_bytes: b"\xb0C",
                value: 27.85,
            },
            // Distance to TjMAX under CPU DTS — MUST be rejected!
            SyntheticHwinfoReading {
                reading_type: HWINFO_SENSOR_TYPE_TEMP,
                sensor_index: 2,
                reading_id: 3,
                label_orig: "Core Max Distance to TjMAX",
                label_user: "Distance to TjMAX",
                unit_bytes: b"\xb0C",
                value: 36.0,
            },
            // Per-core reading — MUST be rejected in favor of CPU Package!
            SyntheticHwinfoReading {
                reading_type: HWINFO_SENSOR_TYPE_TEMP,
                sensor_index: 2,
                reading_id: 4,
                label_orig: "Core #0",
                label_user: "Core #0",
                unit_bytes: b"\xb0C",
                value: 58.0,
            },
            // Enhanced CPU Package (score 96)
            SyntheticHwinfoReading {
                reading_type: HWINFO_SENSOR_TYPE_TEMP,
                sensor_index: 3,
                reading_id: 5,
                label_orig: "CPU Package",
                label_user: "CPU Package",
                unit_bytes: "\u{00b0}C".as_bytes(),
                value: 65.5,
            },
            // Genuine DTS CPU Package (score 100 — highest priority!)
            SyntheticHwinfoReading {
                reading_type: HWINFO_SENSOR_TYPE_TEMP,
                sensor_index: 2,
                reading_id: 6,
                label_orig: "CPU Package",
                label_user: "CPU Package",
                unit_bytes: b"\xb0C",
                value: 64.0,
            },
            // GPU Temp — rejected
            SyntheticHwinfoReading {
                reading_type: HWINFO_SENSOR_TYPE_TEMP,
                sensor_index: 4,
                reading_id: 7,
                label_orig: "GPU Temperature",
                label_user: "GPU Temperature",
                unit_bytes: b"\xb0C",
                value: 42.0,
            },
        ],
    );

    let outcome = parse_hwinfo_sm2_bytes(&buf, now_s, MAX_HWINFO_STALE_SECS);
    match outcome {
        HwinfoParseOutcome::Connected(r) => {
            assert!((r.temp_c - 64.0).abs() < 0.01);
            assert_eq!(r.sensor_name, "CPU [#0]: Intel Core i9-14900KF: DTS");
            assert_eq!(r.reading_label, "CPU Package");
            assert_eq!(r.unit_label, "°C");
            assert_eq!(r.age_secs, 1);
            assert_eq!(r.ranking_tier, "CPU Package (DTS)");
        }
        other => panic!("Expected Connected CPU Package DTS reading, got {other:?}"),
    }
}

#[test]
fn v6158_hwinfo_sm2_never_substitutes_motherboard_acpi_or_gpu_for_cpu_package() {
    let now_s = 1_795_250_000_i64;
    let buf = build_synthetic_sm2_buffer(
        HWINFO_SM2_SIGNATURE,
        1,
        1,
        now_s,
        264,
        316,
        &[
            "ASUS PRIME B760-PLUS (Nuvoton NCT6798D)",
            "ACPI Thermal Zone",
            "GPU [#0]: NVIDIA GeForce RTX 4070 Ti SUPER",
            "CPU [#0]: Intel Core i9-14900KF: DTS",
        ],
        &[
            SyntheticHwinfoReading {
                reading_type: HWINFO_SENSOR_TYPE_TEMP,
                sensor_index: 0,
                reading_id: 1,
                label_orig: "CPU",
                label_user: "CPU",
                unit_bytes: b"\xb0C",
                value: 43.0,
            },
            SyntheticHwinfoReading {
                reading_type: HWINFO_SENSOR_TYPE_TEMP,
                sensor_index: 1,
                reading_id: 2,
                label_orig: "TZ00",
                label_user: "TZ00",
                unit_bytes: b"\xb0C",
                value: 27.85,
            },
            SyntheticHwinfoReading {
                reading_type: HWINFO_SENSOR_TYPE_TEMP,
                sensor_index: 2,
                reading_id: 3,
                label_orig: "GPU Temperature",
                label_user: "GPU Temperature",
                unit_bytes: b"\xb0C",
                value: 46.0,
            },
            // Only non-package CPU reading ("Distance to TjMAX") present:
            SyntheticHwinfoReading {
                reading_type: HWINFO_SENSOR_TYPE_TEMP,
                sensor_index: 3,
                reading_id: 4,
                label_orig: "Core Distance to TjMAX",
                label_user: "Core Distance to TjMAX",
                unit_bytes: b"\xb0C",
                value: 38.0,
            },
        ],
    );

    let outcome = parse_hwinfo_sm2_bytes(&buf, now_s, MAX_HWINFO_STALE_SECS);
    assert_eq!(outcome, HwinfoParseOutcome::CpuPackageSensorNotFound);

    let res = interpret_parsed_hwinfo_outcome(outcome, &HwinfoInstallInfo::default(), now_s * 1000);
    assert!(res.metric.value.is_none());
    assert_eq!(res.metric.status, SensorAvailability::UnsupportedByHardware);
    assert_eq!(
        res.status.state,
        HwinfoProviderState::CpuPackageSensorNotFound
    );
}

#[test]
fn v6158_hwinfo_sm2_rejects_expired_stale_dead_and_malformed_data() {
    let now_s = 1_795_250_000_i64;
    let valid_sensors = &["CPU [#0]: Intel Core i9-14900KF: DTS"];
    let valid_readings = &[SyntheticHwinfoReading {
        reading_type: HWINFO_SENSOR_TYPE_TEMP,
        sensor_index: 0,
        reading_id: 1,
        label_orig: "CPU Package",
        label_user: "CPU Package",
        unit_bytes: b"\xb0C",
        value: 64.0,
    }];

    // 1. Expired (e.g. 12-hour Free Shared Memory session timeout or paused HWiNFO)
    let stale_buf = build_synthetic_sm2_buffer(
        HWINFO_SM2_SIGNATURE,
        1,
        1,
        now_s - (MAX_HWINFO_STALE_SECS + 5),
        264,
        316,
        valid_sensors,
        valid_readings,
    );
    let stale_out = parse_hwinfo_sm2_bytes(&stale_buf, now_s, MAX_HWINFO_STALE_SECS);
    assert!(matches!(
        stale_out,
        HwinfoParseOutcome::StaleOrExpired { age_secs: 20, .. }
    ));
    let stale_poll =
        interpret_parsed_hwinfo_outcome(stale_out, &HwinfoInstallInfo::default(), now_s * 1000);
    assert!(stale_poll.metric.value.is_none());
    assert_eq!(
        stale_poll.status.state,
        HwinfoProviderState::StaleOrSessionExpired
    );
    assert_eq!(stale_poll.status.stale_age_secs, Some(20));

    // 2. Closed ("DEAD" signature)
    let dead_buf = build_synthetic_sm2_buffer(
        HWINFO_SM2_SIGNATURE_DEAD,
        1,
        1,
        now_s,
        264,
        316,
        valid_sensors,
        valid_readings,
    );
    assert_eq!(
        parse_hwinfo_sm2_bytes(&dead_buf, now_s, MAX_HWINFO_STALE_SECS),
        HwinfoParseOutcome::Closed
    );

    // 3. Truncated / garbage / out-of-range / wrong unit
    assert!(matches!(
        parse_hwinfo_sm2_bytes(&[0u8; 16], now_s, MAX_HWINFO_STALE_SECS),
        HwinfoParseOutcome::InvalidLayout(_)
    ));
    let bad_unit_buf = build_synthetic_sm2_buffer(
        HWINFO_SM2_SIGNATURE,
        1,
        1,
        now_s,
        264,
        316,
        valid_sensors,
        &[SyntheticHwinfoReading {
            reading_type: HWINFO_SENSOR_TYPE_TEMP,
            sensor_index: 0,
            reading_id: 1,
            label_orig: "CPU Package",
            label_user: "CPU Package",
            unit_bytes: b"W",
            value: 64.0,
        }],
    );
    assert_eq!(
        parse_hwinfo_sm2_bytes(&bad_unit_buf, now_s, MAX_HWINFO_STALE_SECS),
        HwinfoParseOutcome::CpuPackageSensorNotFound
    );

    let out_of_range_buf = build_synthetic_sm2_buffer(
        HWINFO_SM2_SIGNATURE,
        1,
        1,
        now_s,
        264,
        316,
        valid_sensors,
        &[SyntheticHwinfoReading {
            reading_type: HWINFO_SENSOR_TYPE_TEMP,
            sensor_index: 0,
            reading_id: 1,
            label_orig: "CPU Package",
            label_user: "CPU Package",
            unit_bytes: b"\xb0C",
            value: 250.0,
        }],
    );
    assert_eq!(
        parse_hwinfo_sm2_bytes(&out_of_range_buf, now_s, MAX_HWINFO_STALE_SECS),
        HwinfoParseOutcome::CpuPackageSensorNotFound
    );
}

#[test]
fn v6158_hwinfo_sm2_converts_fahrenheit_and_supports_amd_tctl_tdie() {
    let now_s = 1_795_250_000_i64;
    let buf = build_synthetic_sm2_buffer(
        HWINFO_SM2_SIGNATURE,
        1,
        1,
        now_s - 2,
        264,
        316,
        &["CPU [#0]: AMD Ryzen 9 7950X3D"],
        &[SyntheticHwinfoReading {
            reading_type: HWINFO_SENSOR_TYPE_TEMP,
            sensor_index: 0,
            reading_id: 10,
            label_orig: "CPU (Tctl/Tdie)",
            label_user: "CPU (Tctl/Tdie)",
            unit_bytes: b"\xb0F",
            value: 147.2, // exact 64.0°C
        }],
    );
    match parse_hwinfo_sm2_bytes(&buf, now_s, MAX_HWINFO_STALE_SECS) {
        HwinfoParseOutcome::Connected(r) => {
            assert!((r.temp_c - 64.0).abs() < 0.05);
            assert_eq!(r.unit_label, "°F->°C");
            assert_eq!(r.ranking_tier, "CPU (Tctl/Tdie)");
        }
        other => panic!("Expected Connected AMD Tctl/Tdie reading, got {other:?}"),
    }
}

#[test]
fn v6158_hwinfo_reconnection_lifecycle_never_holds_stale_value() {
    let install = HwinfoInstallInfo {
        exe_path: Some(r"C:\Program Files\HWiNFO64\HWiNFO64.EXE".into()),
        ini_sensors_sm_enabled: Some(true),
        ini_sensors_only: Some(true),
    };
    let t0 = 1_795_250_000_i64;
    let sensors = &["CPU [#0]: Intel Core i9-14900KF: DTS"];

    // 1. Connected at 64.0°C
    let b1 = build_synthetic_sm2_buffer(
        HWINFO_SM2_SIGNATURE,
        1,
        1,
        t0,
        264,
        316,
        sensors,
        &[SyntheticHwinfoReading {
            reading_type: HWINFO_SENSOR_TYPE_TEMP,
            sensor_index: 0,
            reading_id: 1,
            label_orig: "CPU Package",
            label_user: "CPU Package",
            unit_bytes: b"\xb0C",
            value: 64.0,
        }],
    );
    let r1 = interpret_parsed_hwinfo_outcome(
        parse_hwinfo_sm2_bytes(&b1, t0 + 1, MAX_HWINFO_STALE_SECS),
        &install,
        (t0 + 1) * 1000,
    );
    assert_eq!(r1.status.state, HwinfoProviderState::Connected);
    assert_eq!(r1.metric.value, Some(64.0));

    // 2. HWiNFO closes -> DEAD -> drops to Unavailable immediately
    let b2 = build_synthetic_sm2_buffer(
        HWINFO_SM2_SIGNATURE_DEAD,
        1,
        1,
        t0 + 2,
        264,
        316,
        sensors,
        &[],
    );
    let r2 = interpret_parsed_hwinfo_outcome(
        parse_hwinfo_sm2_bytes(&b2, t0 + 3, MAX_HWINFO_STALE_SECS),
        &install,
        (t0 + 3) * 1000,
    );
    assert_eq!(r2.status.state, HwinfoProviderState::SharedMemoryClosed);
    assert!(r2.metric.value.is_none());

    // 3. HWiNFO restarts -> automatically reconnects at 66.5°C
    let b3 = build_synthetic_sm2_buffer(
        HWINFO_SM2_SIGNATURE,
        1,
        1,
        t0 + 10,
        264,
        316,
        sensors,
        &[SyntheticHwinfoReading {
            reading_type: HWINFO_SENSOR_TYPE_TEMP,
            sensor_index: 0,
            reading_id: 1,
            label_orig: "CPU Package",
            label_user: "CPU Package",
            unit_bytes: b"\xb0C",
            value: 66.5,
        }],
    );
    let r3 = interpret_parsed_hwinfo_outcome(
        parse_hwinfo_sm2_bytes(&b3, t0 + 11, MAX_HWINFO_STALE_SECS),
        &install,
        (t0 + 11) * 1000,
    );
    assert_eq!(r3.status.state, HwinfoProviderState::Connected);
    assert_eq!(r3.metric.value, Some(66.5));
}

#[test]
fn v6158_hwinfo_respects_safe_mode_settings_persistence_and_consent_guards() {
    let guard = IsolatedDataDirGuard::new("v6158_hwinfo_settings");
    let path = guard.path().join("settings.json");

    // 1. Default enables automatic read-only HWiNFO Shared Memory detection, blocked in Safe Mode.
    let mut cfg = AppSettings::default();
    assert!(cfg.hwinfo_cpu_temp_enabled);
    assert!(cfg.allows_hwinfo_cpu_temp());
    cfg.safe_mode = true;
    assert!(!cfg.allows_hwinfo_cpu_temp());
    cfg.safe_mode = false;
    cfg.runtime_safe_mode_override = true;
    assert!(!cfg.allows_hwinfo_cpu_temp());
    cfg.runtime_safe_mode_override = false;

    // 2. Preference persists across save/load inside isolated PCDX_DATA_DIR.
    cfg.hwinfo_cpu_temp_enabled = false;
    cfg.save_to_disk().expect("save settings");
    let loaded_report = AppSettings::load_from_disk_with_report();
    assert!(loaded_report.warning_en.is_none());
    assert!(!loaded_report.settings.hwinfo_cpu_temp_enabled);
    assert!(!loaded_report.settings.allows_hwinfo_cpu_temp());

    // 3. Backwards compatibility: V6.15.7 settings.json lacking hwinfo_cpu_temp_enabled defaults to true.
    std::fs::write(&path, r#"{"mode":"Balanced","language":"Arabic"}"#).expect("write legacy");
    let legacy_report = AppSettings::load_from_disk_with_report();
    assert!(legacy_report.warning_en.is_none());
    assert!(legacy_report.settings.hwinfo_cpu_temp_enabled);

    // 3b. Partial/malformed JSON recovery also preserves hwinfo_cpu_temp_enabled.
    let damaged = AppSettings::from_json_str_with_report(
        r#"{"mode":"Balanced","hwinfo_cpu_temp_enabled":false,"broken":"#,
    );
    assert!(damaged.recovered_partially);
    assert!(!damaged.settings.hwinfo_cpu_temp_enabled);

    // 4. Safe Mode strictly blocks polling & launch even if enabled.
    let poll_safe =
        poll_hwinfo_cpu_package_temp(true, true, &HwinfoInstallInfo::default(), 1_795_250_000_000);
    assert_eq!(
        poll_safe.status.state,
        HwinfoProviderState::DisabledBySafeMode
    );
    assert_eq!(
        poll_safe.metric.status,
        SensorAvailability::DisabledBySafeMode
    );
    assert!(poll_safe.metric.value.is_none());

    let poll_off = poll_hwinfo_cpu_package_temp(
        false,
        false,
        &HwinfoInstallInfo::default(),
        1_795_250_000_000,
    );
    assert_eq!(poll_off.status.state, HwinfoProviderState::DisabledByUser);
    assert!(poll_off.metric.value.is_none());

    assert!(launch_installed_hwinfo_with_consent(
        Path::new(r"C:\Program Files\HWiNFO64\HWiNFO64.EXE"),
        true
    )
    .is_err());

    // 5. INI parsing & executable path validation.
    let (sm, so) = parse_hwinfo_ini_flags("[Settings]\nSensorsOnly=1\nSensorsSM=1\nTheme=1\n");
    assert_eq!(sm, Some(true));
    assert_eq!(so, Some(true));
    let (sm2, so2) = parse_hwinfo_ini_flags("[Settings]\nSensorsOnly=0\nSensorsSM=0\n");
    assert_eq!(sm2, Some(false));
    assert_eq!(so2, Some(false));

    assert!(validate_hwinfo_launch_path(Path::new("HWiNFO64.EXE")).is_err());
    assert!(validate_hwinfo_launch_path(Path::new(r"C:\Windows\System32\cmd.exe")).is_err());
    assert!(validate_hwinfo_launch_path(Path::new(r"C:\NonExistent\HWiNFO64.EXE")).is_err());
}

#[test]
fn v6158_ui_overview_cpu_detective_settings_and_pipeline_with_hwinfo_temp() {
    let guard = IsolatedDataDirGuard::new("v6158_hwinfo_ui");
    let store = Arc::new(
        TelemetryStore::open(&guard.path().join("telemetry.redb")).expect("open test redb"),
    );
    let now_ms = 1_795_250_000_000_i64;
    let live_metric = SourcedMetric::available_owned(
        64.0,
        "HWiNFO64 Shared Memory (CPU [#0]: Intel Core i9-14900KF: DTS — CPU Package)".into(),
    );
    let frame = sample_frame_with_cpu_temp(now_ms, live_metric.clone());

    // 1. Diagnostics, Self-Check, and CSV Export reuse TelemetryFrame.cpu_temp_c automatically.
    let diag = build_plain_system_health_diagnosis(Some(&frame), 0, 0);
    assert!(
        diag.evidence
            .iter()
            .any(|e| e.label_en.contains("64°C") && e.label_en.contains("HWiNFO64")),
        "Expected live CPU temp evidence item, got: {:?}",
        diag.evidence
    );

    let hot_frame = sample_frame_with_cpu_temp(
        now_ms + 2_000,
        SourcedMetric::available_owned(
            93.5,
            "HWiNFO64 Shared Memory (CPU [#0]: Intel Core i9-14900KF: DTS — CPU Package)".into(),
        ),
    );
    let hot_findings = analyze_system_state(std::slice::from_ref(&hot_frame), &[]);
    assert!(hot_findings.iter().any(|f| f.id == "cpu-temp-high"));

    let self_check = build_startup_self_check_report(&StartupSelfCheckInput {
        safe_mode: false,
        presentmon_live_opt_in: false,
        smart_auto_enabled: false,
        presentmon_provider: None,
        presentmon_candidate_exists: true,
        etw_permitted: false,
        live_capture_state: LiveCaptureState::Ready,
        latest_frame: Some(&frame),
        telemetry_db_size_kb: 4,
        telemetry_db_rows: 1,
        telemetry_db_coverage_hours: 0.1,
        session_count: 0,
        session_max_count: 100,
        session_used_bytes: 0,
        session_max_bytes: 256 * 1024 * 1024,
        session_retention_hours: 168,
        session_storage_halted: false,
        session_corrupted_count: 0,
    });
    let sens = self_check
        .items
        .iter()
        .find(|i| i.id == "sensors")
        .expect("sensors item");
    assert_eq!(sens.state, SelfCheckState::Ready);

    let csv_path = guard.path().join("export.csv");
    export_csv_telemetry(&csv_path, std::slice::from_ref(&frame)).expect("export csv");
    let csv_text = std::fs::read_to_string(&csv_path).expect("read csv");
    assert!(csv_text.lines().next().unwrap().ends_with(",cpu_temp_c"));
    assert!(csv_text.contains(",64.0\n"));

    // 2. Render Overview, CPU Detective, and Settings in both English and Arabic RTL.
    let connected_status = HwinfoStatusSnapshot {
        state: HwinfoProviderState::Connected,
        reading: Some(HwinfoCpuReading {
            temp_c: 64.0,
            sensor_name: "CPU [#0]: Intel Core i9-14900KF: DTS".into(),
            reading_label: "CPU Package".into(),
            unit_label: "°C".into(),
            poll_time_unix_secs: now_ms / 1000,
            age_secs: 1,
            hwinfo_version: 1,
            hwinfo_revision: 1,
            ranking_tier: "CPU Package (DTS)".into(),
        }),
        install: HwinfoInstallInfo {
            exe_path: Some(r"C:\Program Files\HWiNFO64\HWiNFO64.EXE".into()),
            ini_sensors_sm_enabled: Some(true),
            ini_sensors_only: Some(true),
        },
        last_checked_unix_ms: now_ms,
        stale_age_secs: None,
    };

    for lang in [Language::English, Language::Arabic] {
        let settings = AppSettings {
            language: lang,
            ..Default::default()
        };
        let mut app = PcDetectiveApp::new_headless_for_test(
            Arc::clone(&store),
            settings,
            vec![frame.clone()],
            Vec::new(),
            Some(sample_inventory()),
            ScreenTab::CommandCenter,
        );
        app.set_hwinfo_status_for_test(connected_status.clone());

        let ctx = egui::Context::default();
        for tab in [
            ScreenTab::CommandCenter,
            ScreenTab::CpuDetective,
            ScreenTab::SettingsAndPerformance,
        ] {
            app.set_active_tab_for_test(tab);
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1440.0, 900.0),
                )),
                ..Default::default()
            };
            let output = ctx.run(input, |c| {
                app.render_ui_frame_for_test(c);
            });
            assert!(
                !output.shapes.is_empty(),
                "Expected non-empty shapes for {tab:?} in {lang:?}"
            );
        }
    }
}

/// Live host smoke test against an already-running HWiNFO64 instance with Shared Memory enabled.
/// Ignored by default in offline CI; run explicitly with `-- --ignored --nocapture`.
#[test]
#[ignore]
fn v6158_live_hwinfo_sm2_host_smoke() {
    let install = detect_installed_hwinfo();
    println!("LIVE_HWINFO_INSTALL: {install:?}");
    assert!(
        install.exe_path.is_some(),
        "Expected installed HWiNFO64.EXE on host"
    );

    let now1 = chrono::Utc::now().timestamp_millis();
    let res1 = poll_hwinfo_cpu_package_temp(true, false, &install, now1);
    println!("LIVE_POLL_1_STATE: {:?}", res1.status.state);
    println!("LIVE_POLL_1_METRIC: {:?}", res1.metric);
    println!("LIVE_POLL_1_READING: {:?}", res1.status.reading);

    assert_eq!(res1.status.state, HwinfoProviderState::Connected);
    let r1 = res1
        .status
        .reading
        .as_ref()
        .expect("Expected live HWiNFO CPU Package reading");
    assert!(
        (15.0..=115.0).contains(&r1.temp_c),
        "Unexpected live CPU Package temp: {}",
        r1.temp_c
    );
    assert_eq!(r1.reading_label, "CPU Package");
    assert_eq!(r1.unit_label, "°C");
    let lower_sensor = r1.sensor_name.to_ascii_lowercase();
    assert!(
        !lower_sensor.contains("asus")
            && !lower_sensor.contains("nuvoton")
            && !lower_sensor.contains("motherboard")
            && !lower_sensor.contains("acpi"),
        "Must never substitute motherboard/ACPI sensor: {}",
        r1.sensor_name
    );

    std::thread::sleep(std::time::Duration::from_millis(2200));
    let now2 = chrono::Utc::now().timestamp_millis();
    let res2 = poll_hwinfo_cpu_package_temp(true, false, &install, now2);
    let r2 = res2
        .status
        .reading
        .as_ref()
        .expect("Expected second live HWiNFO CPU Package reading");
    println!("LIVE_POLL_2_READING: {r2:?}");
    assert_eq!(res2.status.state, HwinfoProviderState::Connected);
    assert!(
        r2.poll_time_unix_secs >= r1.poll_time_unix_secs,
        "Expected poll_time to advance or stay fresh: r1={} r2={}",
        r1.poll_time_unix_secs,
        r2.poll_time_unix_secs
    );
    assert!(r2.age_secs <= MAX_HWINFO_STALE_SECS);

    // Verify Safe Mode & User-Disabled guards even while HWiNFO64 is live.
    let disabled = poll_hwinfo_cpu_package_temp(false, false, &install, now2);
    assert_eq!(disabled.status.state, HwinfoProviderState::DisabledByUser);
    assert!(disabled.metric.value.is_none());

    let safe = poll_hwinfo_cpu_package_temp(true, true, &install, now2);
    assert_eq!(safe.status.state, HwinfoProviderState::DisabledBySafeMode);
    assert!(safe.metric.value.is_none());
}
