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
use pc_detective_x::windows::hwinfo_shm::{HwinfoProviderState, HwinfoStatusSnapshot};
use pc_detective_x::windows::native_cpu_sensor::{
    compute_sha256_hex, decode_intel_core_dts, decode_intel_package_dts,
    decode_intel_tjmax_from_msr_1a2, detect_cpu_thermal_capabilities, detect_pawnio_environment,
    evaluate_native_validation_samples, format_pawnio_version, is_allowed_readonly_thermal_msr,
    read_intel_package_temp_via_reader, resolve_windows_driver_image_path,
    select_preferred_cpu_temp_metric, verify_file_sha256, CpuThermalCapabilities, IntelDtsSample,
    MsrReader, NativeCpuPollResult, NativeCpuSensorError, NativeCpuSensorState,
    NativeCpuSensorStatusSnapshot, NativeCpuTempProvider, NativeVsHwinfoSample,
    ALLOWED_READONLY_THERMAL_MSRS, MSR_IA32_PACKAGE_THERM_STATUS, MSR_IA32_THERM_STATUS,
    MSR_TEMPERATURE_TARGET, OFFICIAL_INTEL_MSR_BIN_SHA256,
};
use pc_detective_x::windows::{
    HardwareInventory, SensorAvailability, SourcedMetric, SystemMemoryDetails,
};
use std::collections::HashMap;
use std::sync::Arc;

struct MockIntelMsrReader {
    registers: HashMap<u32, Result<u64, NativeCpuSensorError>>,
    read_counts: HashMap<u32, usize>,
}

impl MockIntelMsrReader {
    fn with_i9_14900kf(tj_max_c: u64, delta_below_tjmax: u64, throttle_flags: u64) -> Self {
        let mut registers = HashMap::new();
        // MSR 0x1A2: TjMax in bits [23:16], TCC offset = 0
        let msr_1a2 = (tj_max_c & 0xFF) << 16;
        // MSR 0x1B1: Digital Readout delta in bits [22:16], bit 31 = 0 (reserved on Intel Package MSR!)
        let msr_1b1 = ((delta_below_tjmax & 0x7F) << 16) | (throttle_flags & 0xF);
        registers.insert(MSR_TEMPERATURE_TARGET, Ok(msr_1a2));
        registers.insert(MSR_IA32_PACKAGE_THERM_STATUS, Ok(msr_1b1));
        Self {
            registers,
            read_counts: HashMap::new(),
        }
    }

    fn access_denied() -> Self {
        let mut registers = HashMap::new();
        registers.insert(
            MSR_TEMPERATURE_TARGET,
            Err(NativeCpuSensorError::AdminPrivilegeRequired),
        );
        Self {
            registers,
            read_counts: HashMap::new(),
        }
    }
}

impl MsrReader for MockIntelMsrReader {
    fn read_msr(&mut self, msr: u32) -> Result<u64, NativeCpuSensorError> {
        *self.read_counts.entry(msr).or_insert(0) += 1;
        self.registers
            .get(&msr)
            .cloned()
            .unwrap_or(Err(NativeCpuSensorError::MsrReadFailed {
                msr,
                detail: "Unmocked MSR".into(),
            }))
    }

    fn backend_label(&self) -> &'static str {
        "Mock PawnIO IntelMSR"
    }
}

fn intel_package_caps() -> CpuThermalCapabilities {
    CpuThermalCapabilities {
        vendor_id: "GenuineIntel".to_string(),
        is_intel: true,
        supports_core_dts: true,
        supports_package_dts: true,
        supports_tm2: true,
    }
}

#[test]
fn native_poc_live_host_cpuid_confirms_intel_package_dts_capability() {
    let caps = detect_cpu_thermal_capabilities();
    println!(
        "HOST CPUID: vendor='{}' is_intel={} core_dts={} package_dts={} tm2={}",
        caps.vendor_id,
        caps.is_intel,
        caps.supports_core_dts,
        caps.supports_package_dts,
        caps.supports_tm2
    );
    assert!(!caps.vendor_id.is_empty());
    if caps.is_intel {
        assert!(
            caps.supports_package_dts,
            "Intel Core desktop CPU should advertise CPUID.06H:EAX[bit 6] Package Thermal Management"
        );
        assert!(caps.supports_core_dts);
    }
}

#[test]
fn native_poc_live_host_never_auto_installs_or_loads_missing_driver() {
    let env = detect_pawnio_environment();
    let mut provider = NativeCpuTempProvider::new();
    let poll = provider.poll(true, false);

    // On a host without PawnIO installed, provider must honestly report DriverNotInstalled
    // and never fabricate a temperature or silently install/load anything.
    if !env.is_driver_present() {
        assert_eq!(poll.status.state, NativeCpuSensorState::DriverNotInstalled);
        assert_eq!(poll.metric.value, None);
        assert_eq!(poll.metric.status, SensorAvailability::KernelDriverRequired);
    }

    // Safe Mode MUST always disable native MSR provider cleanly.
    let safe_poll = provider.poll(true, true);
    assert_eq!(
        safe_poll.status.state,
        NativeCpuSensorState::DisabledBySafeMode
    );
    assert_eq!(safe_poll.metric.value, None);
    assert_eq!(
        safe_poll.metric.status,
        SensorAvailability::DisabledBySafeMode
    );
}

#[test]
fn native_poc_intel_14900kf_msr_1a2_and_1b1_decoding_accuracy() {
    // 1. Standard i9-14900KF: TjMax = 100°C (0x64), delta = 37°C -> 63.0°C, bit 31 = 0 (reserved!)
    let msr_1a2 = 0x0064_0000u64;
    let msr_1b1 = 0x0025_0000u64; // 0x25 = 37, bit 31 = 0
    let (tjmax, tcc_offset) = decode_intel_tjmax_from_msr_1a2(msr_1a2).unwrap();
    assert_eq!(tjmax, 100);
    assert_eq!(tcc_offset, 0);

    let sample = decode_intel_package_dts(msr_1a2, msr_1b1).unwrap();
    assert!((sample.temp_c - 63.0).abs() < 0.01);
    assert_eq!(sample.tj_max_c, 100);
    assert_eq!(sample.digital_readout_delta_c, 37);
    assert!(!sample.thermal_throttle_active);
    assert!(!sample.prochot_active);
    assert_eq!(sample.msr_source, MSR_IA32_PACKAGE_THERM_STATUS);

    // 2. Thermal throttle + PROCHOT active at TjMax (delta = 0 -> 100°C)
    let msr_1b1_hot = 0x0000_0005u64; // delta=0, bit0=throttle, bit2=PROCHOT
    let hot = decode_intel_package_dts(msr_1a2, msr_1b1_hot).unwrap();
    assert!((hot.temp_c - 100.0).abs() < 0.01);
    assert!(hot.thermal_throttle_active);
    assert!(hot.prochot_active);

    // 3. Reject garbage TjMax = 0 or out-of-range temp (<5°C)
    assert!(decode_intel_tjmax_from_msr_1a2(0).is_err());
    let msr_1b1_bogus = 99u64 << 16; // 100 - 99 = 1°C < 5°C minimum plausibility
    assert!(decode_intel_package_dts(msr_1a2, msr_1b1_bogus).is_err());

    // 4. Per-core 0x19C fallback requires Bit 31 (Reading Valid) == 1
    let msr_19c_invalid = 30u64 << 16; // bit 31 = 0
    assert!(decode_intel_core_dts(msr_1a2, msr_19c_invalid).is_err());
    let msr_19c_valid = (1u64 << 31) | (30u64 << 16); // bit 31 = 1, delta = 30 -> 70°C
    let core_sample = decode_intel_core_dts(msr_1a2, msr_19c_valid).unwrap();
    assert!((core_sample.temp_c - 70.0).abs() < 0.01);
    assert_eq!(core_sample.msr_source, MSR_IA32_THERM_STATUS);
}

#[test]
fn native_poc_reader_caches_tjmax_and_prioritizes_native_over_hwinfo() {
    let caps = intel_package_caps();
    let mut reader = MockIntelMsrReader::with_i9_14900kf(100, 38, 0); // 62.0°C
    let mut cached_1a2 = None;

    let s1 = read_intel_package_temp_via_reader(&mut reader, &caps, &mut cached_1a2).unwrap();
    assert!((s1.temp_c - 62.0).abs() < 0.01);
    assert_eq!(reader.read_counts.get(&MSR_TEMPERATURE_TARGET), Some(&1));
    assert_eq!(
        reader.read_counts.get(&MSR_IA32_PACKAGE_THERM_STATUS),
        Some(&1)
    );

    // Second poll reuses cached TjMax (0x1A2) and performs only ONE MSR read (0x1B1)!
    let s2 = read_intel_package_temp_via_reader(&mut reader, &caps, &mut cached_1a2).unwrap();
    assert!((s2.temp_c - 62.0).abs() < 0.01);
    assert_eq!(reader.read_counts.get(&MSR_TEMPERATURE_TARGET), Some(&1));
    assert_eq!(
        reader.read_counts.get(&MSR_IA32_PACKAGE_THERM_STATUS),
        Some(&2)
    );

    // Standard-user E_ACCESSDENIED surfaces AdminPrivilegeRequired cleanly
    let mut denied_reader = MockIntelMsrReader::access_denied();
    let mut denied_cache = None;
    let err = read_intel_package_temp_via_reader(&mut denied_reader, &caps, &mut denied_cache)
        .unwrap_err();
    assert_eq!(err, NativeCpuSensorError::AdminPrivilegeRequired);

    // Priority arbitration: Native Intel DTS wins even when HWiNFO64 is absent/stopped OR also running!
    let native_live = NativeCpuPollResult {
        metric: SourcedMetric::available_owned(62.0, "Native Intel DTS (PawnIO IntelMSR)".into()),
        status: NativeCpuSensorStatusSnapshot {
            state: NativeCpuSensorState::Connected,
            cpu_caps: caps.clone(),
            sample: Some(s1),
            ..Default::default()
        },
    };
    let hwinfo_stopped =
        SourcedMetric::unavailable(SensorAvailability::ApiUnavailable, "HWiNFO64 Shared Memory");
    let os_unavail = SourcedMetric::unavailable(
        SensorAvailability::UnsupportedByHardware,
        "ACPI ThermalZone",
    );

    let chosen_no_hwinfo = select_preferred_cpu_temp_metric(
        &native_live,
        hwinfo_stopped.clone(),
        false,
        os_unavail.clone(),
    );
    assert_eq!(chosen_no_hwinfo.value, Some(62.0));
    assert!(chosen_no_hwinfo.source.contains("Native Intel DTS"));

    // When native driver is NOT installed, falls back cleanly to HWiNFO if connected, else honest Unavailable
    let native_missing = NativeCpuPollResult {
        metric: SourcedMetric::unavailable(
            SensorAvailability::KernelDriverRequired,
            "Native Intel DTS (PawnIO not installed)",
        ),
        status: NativeCpuSensorStatusSnapshot {
            state: NativeCpuSensorState::DriverNotInstalled,
            cpu_caps: caps,
            ..Default::default()
        },
    };
    let hwinfo_live = SourcedMetric::available(64.5, "HWiNFO64 Shared Memory");
    let fallback_hwinfo =
        select_preferred_cpu_temp_metric(&native_missing, hwinfo_live, true, os_unavail.clone());
    assert_eq!(fallback_hwinfo.value, Some(64.5));

    let neither_live =
        select_preferred_cpu_temp_metric(&native_missing, hwinfo_stopped, false, os_unavail);
    assert_eq!(neither_live.value, None);
    assert_eq!(
        neither_live.status,
        SensorAvailability::KernelDriverRequired
    );
}

#[test]
fn native_poc_settings_backwards_compat_and_safe_mode_gate() {
    // Legacy V6.15.8 settings.json without `native_cpu_temp_enabled` deserializes cleanly
    let legacy_json = r#"{"hwinfo_cpu_temp_enabled": true, "safe_mode": false}"#;
    let parsed: AppSettings = serde_json::from_str(legacy_json).unwrap();
    assert!(parsed.native_cpu_temp_enabled);
    assert!(parsed.allows_native_cpu_temp());

    // Safe Mode always blocks native CPU sensor regardless of toggle
    let mut safe = parsed;
    safe.safe_mode = true;
    assert!(!safe.allows_native_cpu_temp());
    assert!(!safe.allows_hwinfo_cpu_temp());
}

#[test]
fn native_poc_strict_readonly_msr_allowlist_blocks_all_writeable_and_other_msrs() {
    assert_eq!(ALLOWED_READONLY_THERMAL_MSRS, [0x1A2, 0x1B1, 0x19C]);
    for allowed in ALLOWED_READONLY_THERMAL_MSRS {
        assert!(is_allowed_readonly_thermal_msr(allowed));
    }
    // Every writeable MSR exposed in official IntelMSR.p plus sensitive architectural MSRs MUST be rejected
    let forbidden_msrs: &[u32] = &[
        0x150,      // MSR_OC_MAILBOX
        0x199,      // IA32_PERF_CTL
        0x1A4,      // MSR_MISC_FEATURE_CONTROL
        0x1AD,      // MSR_TURBO_RATIO_LIMIT
        0x601,      // MSR_VR_CURRENT_CONFIG
        0x607,      // MSR_VR_MAILBOX_INTERFACE
        0x608,      // MSR_VR_MAILBOX_DATA
        0x610,      // MSR_PKG_POWER_LIMIT
        0x620,      // MSR_UNCORE_RATIO_LIMIT
        0x650,      // MSR_SECONDARY_TURBO_RATIO_LIMIT
        0xC0000082, // IA32_LSTAR
        0x00000000,
    ];
    for &msr in forbidden_msrs {
        assert!(
            !is_allowed_readonly_thermal_msr(msr),
            "MSR 0x{msr:X} must NOT be in read-only thermal allowlist"
        );
    }
}

#[test]
fn native_poc_source_audit_confirms_zero_write_msr_ioctl_references() {
    let src = std::fs::read_to_string("src/windows/native_cpu_sensor.rs")
        .expect("read src/windows/native_cpu_sensor.rs for security audit");
    assert!(
        !src.contains("ioctl_write_msr"),
        "native_cpu_sensor.rs must NEVER reference ioctl_write_msr"
    );
    assert!(
        !src.contains("msr_write"),
        "native_cpu_sensor.rs must NEVER contain msr_write"
    );
    assert!(
        !src.contains("fn write_msr"),
        "native_cpu_sensor.rs must NEVER expose write_msr"
    );
    assert!(
        src.contains("b\"ioctl_read_msr\\0\""),
        "native_cpu_sensor.rs must hardcode read-only ioctl_read_msr"
    );
}

#[test]
fn native_poc_sha256_pinning_verifies_standard_vectors_and_rejects_mismatch() {
    // NIST FIPS 180-4 test vectors
    assert_eq!(
        compute_sha256_hex(b""),
        "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
    );
    assert_eq!(
        compute_sha256_hex(b"abc"),
        "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"
    );
    assert_eq!(format_pawnio_version(0x0002_0200), "2.2.0");

    // Verify rejection of mismatched IntelMSR.bin blob
    let tmp = std::env::temp_dir().join("pcdx_fake_intelmsr_test.bin");
    std::fs::write(&tmp, b"tampered-module-bytes").unwrap();
    let err = verify_file_sha256(&tmp, OFFICIAL_INTEL_MSR_BIN_SHA256).unwrap_err();
    let _ = std::fs::remove_file(&tmp);
    assert!(matches!(
        err,
        NativeCpuSensorError::ModuleHashMismatch { .. }
    ));

    // Verify DIRID 13 DriverStore and legacy ImagePath resolution (official PawnIO v2.2.0 INF uses DefaultDestDir = 13)
    let win = std::path::Path::new(r"C:\Windows");
    assert_eq!(
        resolve_windows_driver_image_path(
            r"\SystemRoot\System32\DriverStore\FileRepository\pawnio.inf_amd64_12345678\PawnIO.sys",
            win
        ),
        Some(std::path::PathBuf::from(
            r"C:\Windows\System32\DriverStore\FileRepository\pawnio.inf_amd64_12345678\PawnIO.sys"
        ))
    );
    assert_eq!(
        resolve_windows_driver_image_path(r"System32\drivers\PawnIO.sys", win),
        Some(std::path::PathBuf::from(
            r"C:\Windows\System32\drivers\PawnIO.sys"
        ))
    );
    assert_eq!(
        resolve_windows_driver_image_path(r"%SystemRoot%\System32\drivers\PawnIO.sys", win),
        Some(std::path::PathBuf::from(
            r"C:\Windows\System32\drivers\PawnIO.sys"
        ))
    );
    assert_eq!(
        resolve_windows_driver_image_path(r"\??\C:\Windows\System32\drivers\PawnIO.sys", win),
        Some(std::path::PathBuf::from(
            r"C:\Windows\System32\drivers\PawnIO.sys"
        ))
    );
    assert_eq!(resolve_windows_driver_image_path("   ", win), None);
}

#[test]
fn native_poc_validation_parity_evaluator_checks_tolerance_and_standalone_mode() {
    // 1. Paired samples within <= 2.5°C tolerance pass parity
    let paired = vec![
        NativeVsHwinfoSample {
            native_temp_c: 62.0,
            hwinfo_temp_c: Some(62.0),
            read_latency_us: 18,
        },
        NativeVsHwinfoSample {
            native_temp_c: 63.0,
            hwinfo_temp_c: Some(62.0),
            read_latency_us: 22,
        },
        NativeVsHwinfoSample {
            native_temp_c: 61.0,
            hwinfo_temp_c: Some(62.0),
            read_latency_us: 15,
        },
        NativeVsHwinfoSample {
            native_temp_c: 64.0,
            hwinfo_temp_c: Some(63.0),
            read_latency_us: 25,
        },
        NativeVsHwinfoSample {
            native_temp_c: 63.0,
            hwinfo_temp_c: Some(63.0),
            read_latency_us: 19,
        },
    ];
    let sum = evaluate_native_validation_samples(&paired, 5, 2.5).unwrap();
    assert!(sum.parity_passed);
    assert!(!sum.standalone_passed);
    assert_eq!(sum.paired_samples, 5);
    assert!((sum.max_abs_delta_c.unwrap() - 1.0).abs() < 0.01);
    assert_eq!(sum.max_read_latency_us, 25);

    // 2. Large drift fails parity cleanly
    let drifted = vec![
        NativeVsHwinfoSample {
            native_temp_c: 63.0,
            hwinfo_temp_c: Some(27.85), // fake ACPI comparison!
            read_latency_us: 12,
        };
        5
    ];
    let drift_sum = evaluate_native_validation_samples(&drifted, 5, 2.5).unwrap();
    assert!(!drift_sum.parity_passed);

    // 3. Standalone mode with HWiNFO64 fully stopped passes standalone acceptance
    let standalone = vec![
        NativeVsHwinfoSample {
            native_temp_c: 60.0,
            hwinfo_temp_c: None,
            read_latency_us: 14,
        };
        5
    ];
    let st_sum = evaluate_native_validation_samples(&standalone, 5, 2.5).unwrap();
    assert!(!st_sum.parity_passed);
    assert!(st_sum.standalone_passed);
    assert_eq!(st_sum.standalone_samples, 5);

    // 4. Out-of-range / NaN reading is rejected
    let invalid = vec![NativeVsHwinfoSample {
        native_temp_c: f32::NAN,
        hwinfo_temp_c: None,
        read_latency_us: 10,
    }];
    assert!(evaluate_native_validation_samples(&invalid, 1, 2.5).is_none());
}

#[test]
fn native_poc_end_to_end_headless_ui_diagnostics_self_check_and_csv_without_hwinfo() {
    let tmp_dir = std::env::temp_dir().join(format!(
        "pcdx_native_e2e_{}",
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(1)
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let db_path = tmp_dir.join("telemetry.redb");
    let store = Arc::new(TelemetryStore::open(&db_path).expect("open temp store"));
    let now_ms = chrono::Utc::now().timestamp_millis();

    let build_frame = |cpu_temp: SourcedMetric<f32>| TelemetryFrame {
        timestamp_unix_ms: now_ms,
        uptime_secs: 7_200,
        cpu_total_pct: 32.5,
        cpu_per_core_pct: vec![28.0; 32],
        cpu_frequency_mhz: 5_400,
        cpu_temp_c: cpu_temp,
        gpu: GpuTelemetry {
            model_name: "NVIDIA GeForce RTX 4070 Ti SUPER".into(),
            utilization_pct: SourcedMetric::available(24, "NVML"),
            temperature_c: SourcedMetric::available(36, "NVML Thermal Sensor"),
            vram_used_mb: SourcedMetric::available(4_096, "NVML"),
            dxgi_process_vram_mb: SourcedMetric::unavailable(
                SensorAvailability::ApiUnavailable,
                "DXGI",
            ),
            vram_total_mb: SourcedMetric::available(16_384, "NVML"),
            power_draw_w: SourcedMetric::available(48.0, "NVML"),
            core_clock_mhz: SourcedMetric::available(2_100, "NVML"),
        },
        memory: SystemMemoryDetails {
            total_physical_mb: 32_768,
            available_physical_mb: 16_384,
            in_use_physical_mb: 16_384,
            standby_cached_mb: SourcedMetric::available(4_096, "Win32"),
            commit_total_mb: SourcedMetric::available(18_000, "Win32"),
            commit_limit_mb: SourcedMetric::available(36_000, "Win32"),
            page_faults_per_sec: SourcedMetric::available(120.0, "Win32"),
        },
        disk_total_read_mbps: 1.2,
        disk_total_write_mbps: 0.5,
        top_processes: Vec::new(),
        storage_health: Vec::new(),
        self_overhead: SelfResourceMetrics {
            app_cpu_pct: 0.1,
            app_working_set_mb: 168.0,
            app_private_mb: 205.0,
            db_size_kb: 2048,
            db_writes_total: 1,
            collection_duration_us: 450,
            blackbox_records_total: 10,
            blackbox_session_records: 10,
            blackbox_session_start_ms: now_ms - 60_000,
            blackbox_last_sample_ms: now_ms,
        },
    };

    let inventory = HardwareInventory {
        hostname: "TEST-WORKSTATION".into(),
        os_version: "Windows 11 Pro (26200)".into(),
        cpu_brand: "Intel(R) Core(TM) i9-14900KF".into(),
        physical_cores: 24,
        logical_cores: 32,
        motherboard_vendor: "ASUSTeK COMPUTER INC.".into(),
        motherboard_product: "PRIME B760-PLUS".into(),
        bios_version: "1825".into(),
        bios_release_date: "2025-10-01".into(),
        is_elevated_admin: false,
    };

    // 1. Live Native Intel DTS reading (HWiNFO64 completely stopped!) -> Diagnostics, Self-Check, CSV
    let native_frame = build_frame(SourcedMetric::available_owned(
        63.0,
        "Native Intel DTS (PawnIO IntelMSR) (0x1B1, TjMax=100°C)".into(),
    ));
    let hot_native_frame = build_frame(SourcedMetric::available_owned(
        93.0,
        "Native Intel DTS (PawnIO IntelMSR) (0x1B1, TjMax=100°C)".into(),
    ));
    let findings = analyze_system_state(std::slice::from_ref(&hot_native_frame), &[]);
    let cpu_finding = findings
        .iter()
        .find(|f| f.id == "cpu-temp-high")
        .expect("High CPU temperature finding must fire for native Intel DTS >= 90°C");
    assert!(cpu_finding.source.contains("Native Intel DTS"));

    let diag = build_plain_system_health_diagnosis(Some(&native_frame), 0, 0);
    assert!(
        diag.evidence
            .iter()
            .any(|e| e.label_en.contains("63°C") && e.label_en.contains("Native Intel DTS")),
        "Expected live Native Intel DTS CPU temp evidence item, got: {:?}",
        diag.evidence
    );

    let self_check = build_startup_self_check_report(&StartupSelfCheckInput {
        safe_mode: false,
        presentmon_live_opt_in: false,
        smart_auto_enabled: false,
        presentmon_provider: None,
        presentmon_candidate_exists: true,
        etw_permitted: false,
        live_capture_state: LiveCaptureState::Ready,
        latest_frame: Some(&native_frame),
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
        .expect("sensors self-check item");
    assert_eq!(sens.state, SelfCheckState::Ready);

    let csv_path = tmp_dir.join("native_export.csv");
    export_csv_telemetry(&csv_path, std::slice::from_ref(&native_frame)).expect("export csv");
    let csv_text = std::fs::read_to_string(&csv_path).expect("read csv");
    assert!(csv_text.lines().next().unwrap().ends_with(",cpu_temp_c"));
    assert!(csv_text.contains(",63.0\n"));

    // 2. Render Overview, CPU Detective, and Settings in EN (LTR) & AR (RTL) across all 3 native states
    //    with HWiNFO64 completely stopped!
    let hwinfo_stopped = HwinfoStatusSnapshot {
        state: HwinfoProviderState::NotRunningOrSharedMemoryDisabled,
        ..Default::default()
    };

    let states_to_render = [
        (
            native_frame,
            NativeCpuSensorStatusSnapshot {
                state: NativeCpuSensorState::Connected,
                cpu_caps: intel_package_caps(),
                sample: Some(IntelDtsSample {
                    temp_c: 63.0,
                    tj_max_c: 100,
                    tcc_offset_c: 0,
                    digital_readout_delta_c: 37,
                    thermal_throttle_active: false,
                    prochot_active: false,
                    msr_source: MSR_IA32_PACKAGE_THERM_STATUS,
                }),
                detail: "Live Native Intel DTS".into(),
                pawnio_version: Some(0x0002_0200),
                ..Default::default()
            },
        ),
        (
            build_frame(SourcedMetric::unavailable(
                SensorAvailability::KernelDriverRequired,
                "Native Intel DTS (PawnIO not installed)",
            )),
            NativeCpuSensorStatusSnapshot {
                state: NativeCpuSensorState::DriverNotInstalled,
                cpu_caps: intel_package_caps(),
                ..Default::default()
            },
        ),
        (
            build_frame(SourcedMetric::unavailable(
                SensorAvailability::AdminPrivilegeRequired,
                "Native Intel DTS (Helper UAC Required)",
            )),
            NativeCpuSensorStatusSnapshot {
                state: NativeCpuSensorState::AdminPrivilegeRequired,
                cpu_caps: intel_package_caps(),
                helper_exe_available: true,
                ..Default::default()
            },
        ),
        (
            build_frame(SourcedMetric::unavailable(
                SensorAvailability::TemporarilyUnavailable,
                "Native Intel DTS (Starting Helper)",
            )),
            NativeCpuSensorStatusSnapshot {
                state: NativeCpuSensorState::HelperStarting,
                cpu_caps: intel_package_caps(),
                helper_exe_available: true,
                ..Default::default()
            },
        ),
        (
            build_frame(SourcedMetric::unavailable(
                SensorAvailability::TemporarilyUnavailable,
                "Native Intel DTS (Paused for Game/Anti-Cheat)",
            )),
            NativeCpuSensorStatusSnapshot {
                state: NativeCpuSensorState::PausedForGameOrAntiCheat,
                cpu_caps: intel_package_caps(),
                helper_exe_available: true,
                ..Default::default()
            },
        ),
    ];

    for (frame, native_status) in states_to_render {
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
                Some(inventory.clone()),
                ScreenTab::CommandCenter,
            );
            app.set_hwinfo_status_for_test(hwinfo_stopped.clone());
            app.set_native_cpu_status_for_test(native_status.clone());

            let ctx = egui::Context::default();
            for tab in [
                ScreenTab::CommandCenter,
                ScreenTab::CpuDetective,
                ScreenTab::SettingsAndPerformance,
            ] {
                app.set_active_tab_for_test(tab);
                for dims in [[1440.0, 900.0], [1280.0, 800.0]] {
                    let input = egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(dims[0], dims[1]),
                        )),
                        ..Default::default()
                    };
                    let output = ctx.run(input, |c| {
                        app.render_ui_frame_for_test(c);
                    });
                    assert!(
                        !output.shapes.is_empty(),
                        "Expected rendered UI shapes for {:?} / {tab:?} / {lang:?} @ {}x{}",
                        native_status.state,
                        dims[0],
                        dims[1]
                    );
                }
            }
        }
    }

    drop(store);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn native_helper_wire_protocol_validates_strict_bounds_and_rejects_invalid_inputs() {
    use pc_detective_x::windows::native_helper_ipc::{
        build_helper_pipe_name, ct_eq_16, decode_hex_exact, encode_hex_lower, HelperOpcode,
        HelperRequest, HelperStatusCode, HelperThermalSnapshot, HELPER_REQUEST_BYTES,
        HELPER_RESPONSE_BYTES,
    };

    let token = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x01,
    ];
    let mut wrong_token = token;
    wrong_token[15] ^= 0x01;
    assert!(ct_eq_16(&token, &token));
    assert!(!ct_eq_16(&token, &wrong_token));
    assert_eq!(
        decode_hex_exact::<16>(&encode_hex_lower(&token)).unwrap(),
        token
    );

    // Valid request encode/decode
    let req = HelperRequest {
        opcode: HelperOpcode::ReadSnapshot,
        seq: 42,
        token,
    };
    let raw = req.encode();
    assert_eq!(raw.len(), HELPER_REQUEST_BYTES);
    assert_eq!(HelperRequest::decode(&raw).unwrap(), req);

    // Reject bad magic, bad version, unknown opcode, and wrong length
    let mut bad_magic = raw;
    bad_magic[0] ^= 0xFF;
    assert!(HelperRequest::decode(&bad_magic).is_err());

    let mut bad_ver = raw;
    bad_ver[4] = 99;
    assert!(HelperRequest::decode(&bad_ver).is_err());

    let mut bad_op = raw;
    bad_op[6] = 99; // unknown opcode
    assert!(HelperRequest::decode(&bad_op).is_err());
    assert!(HelperRequest::decode(&raw[..16]).is_err());

    // Valid response encode/decode
    let sample = IntelDtsSample {
        temp_c: 47.0,
        tj_max_c: 100,
        tcc_offset_c: 0,
        digital_readout_delta_c: 53,
        thermal_throttle_active: false,
        prochot_active: false,
        msr_source: MSR_IA32_PACKAGE_THERM_STATUS,
    };
    let snap =
        HelperThermalSnapshot::from_dts_sample(&sample, 12, 0x0002_0000, 7, 1_795_000_000_000);
    let resp_raw = snap.encode();
    assert_eq!(resp_raw.len(), HELPER_RESPONSE_BYTES);
    let decoded = HelperThermalSnapshot::decode(&resp_raw).unwrap();
    assert_eq!(decoded, snap);
    assert_eq!(decoded.to_dts_sample().unwrap(), sample);

    // Reject out-of-range / NaN temperature in Ok response
    let mut bad_temp = snap.clone();
    bad_temp.temp_c = f32::NAN;
    assert!(HelperThermalSnapshot::decode(&bad_temp.encode()).is_err());
    bad_temp.temp_c = 250.0;
    assert!(HelperThermalSnapshot::decode(&bad_temp.encode()).is_err());

    // Status-only paused response decodes cleanly and produces None sample
    let paused =
        HelperThermalSnapshot::status_only(HelperStatusCode::PausedForGameOrAntiCheat, 8, 1234);
    let paused_dec = HelperThermalSnapshot::decode(&paused.encode()).unwrap();
    assert_eq!(
        paused_dec.status,
        HelperStatusCode::PausedForGameOrAntiCheat
    );
    assert!(paused_dec.to_dts_sample().is_none());

    // Strict pipe name validation
    assert_eq!(
        build_helper_pipe_name(1234, "0123456789abcdef").unwrap(),
        r"\\.\pipe\PCDX_NativeThermal_1234_0123456789abcdef"
    );
    assert!(build_helper_pipe_name(0, "0123456789abcdef").is_err());
    assert!(build_helper_pipe_name(1234, "short").is_err());
    assert!(build_helper_pipe_name(1234, "..\\..\\evil123456").is_err());
}

#[test]
fn native_helper_source_security_audit_proves_readonly_no_acl_weakening_no_service() {
    let helper_src = std::fs::read_to_string("src/bin/pcdx_sensor_helper.rs")
        .expect("read src/bin/pcdx_sensor_helper.rs");
    let ipc_src = std::fs::read_to_string("src/windows/native_helper_ipc.rs")
        .expect("read src/windows/native_helper_ipc.rs");

    for (name, src) in [
        ("src/bin/pcdx_sensor_helper.rs", helper_src.as_str()),
        ("src/windows/native_helper_ipc.rs", ipc_src.as_str()),
    ] {
        for forbidden in [
            "ioctl_write_msr",
            "write_msr",
            "CreateServiceW",
            "CreateServiceA",
            "SetNamedSecurityInfo",
            "SetKernelObjectSecurity",
            "PawnIO_setup",
            "schtasks",
            "Register-ScheduledTask",
        ] {
            assert!(
                !src.contains(forbidden),
                "{name} must NEVER contain forbidden primitive '{forbidden}'"
            );
        }
    }

    // Confirm mandatory hardened IPC & elevated anti-hijacking primitives are actively used
    assert!(ipc_src.contains("FILE_FLAG_FIRST_PIPE_INSTANCE"));
    assert!(ipc_src.contains("PIPE_REJECT_REMOTE_CLIENTS"));
    assert!(ipc_src.contains("GetNamedPipeClientProcessId"));
    assert!(ipc_src.contains("GetNamedPipeServerProcessId"));
    assert!(ipc_src.contains("FILE_ATTRIBUTE_REPARSE_POINT"));
    assert!(ipc_src.contains("BCryptGenRandom"));
    assert!(ipc_src.contains("SECURITY_IDENTIFICATION"));
    assert!(ipc_src.contains("ct_eq_16"));
    assert!(ipc_src.contains("last_seen_seq"));
    assert!(ipc_src.contains("zeroize_bytes_16"));

    assert!(helper_src.contains("OFFICIAL_PAWNIO_LIB_DLL_SHA256"));
    assert!(helper_src.contains("OFFICIAL_PAWNIO_SYS_AMD64_RESTRICTED_SHA256"));
    assert!(helper_src.contains("trusted_official_pawnio_dll_path"));
    assert!(helper_src.contains("is_trusted_pawnio_sys_path"));
    assert!(helper_src.contains("validate_helper_parent_affinity"));
    assert!(helper_src.contains("zeroize_bytes_16"));
}

#[test]
fn native_helper_path_pinning_parent_affinity_zeroize_and_memory_tuned_graphics_plan() {
    use pc_detective_x::windows::graphics::{
        format_graphics_init_failure_message, plan_backend_attempts_from_probes, ProbedAdapter,
    };
    use pc_detective_x::windows::native_cpu_sensor::{
        is_trusted_pawnio_sys_path, trusted_official_pawnio_dll_path,
    };
    use pc_detective_x::windows::native_helper_ipc::{
        consume_session_handoff_file, validate_helper_parent_affinity, zeroize_bytes_16,
    };
    use std::path::Path;

    // 1. Trusted PawnIO.sys path pinning (AMD64 DriverStore + legacy System32\drivers ONLY)
    let win = Path::new(r"C:\Windows");
    assert!(is_trusted_pawnio_sys_path(
        Path::new(
            r"C:\WINDOWS\system32\DriverStore\FileRepository\pawnio.inf_amd64_a72a2f969b8b7496\PawnIO.sys"
        ),
        win
    ));
    assert!(is_trusted_pawnio_sys_path(
        Path::new(r"C:\Windows\System32\drivers\PawnIO.sys"),
        win
    ));
    assert!(!is_trusted_pawnio_sys_path(
        Path::new(r"C:\Temp\PawnIO.sys"),
        win
    ));
    assert!(!is_trusted_pawnio_sys_path(
        Path::new(
            r"C:\Windows\System32\DriverStore\FileRepository\pawnio.inf_arm64_deadbeef\PawnIO.sys"
        ),
        win
    ));
    assert!(!is_trusted_pawnio_sys_path(
        Path::new(r"C:\Windows\System32\DriverStore\FileRepository\pawnio.inf_amd64_..\PawnIO.sys"),
        win
    ));
    assert!(trusted_official_pawnio_dll_path()
        .to_string_lossy()
        .to_ascii_lowercase()
        .ends_with(r"\pawnio\pawniolib.dll"));

    // 2. Strict parent affinity (co-located pc-detective-x.exe ONLY)
    assert!(validate_helper_parent_affinity(
        Path::new(r"C:\App\pcdx-sensor-helper.exe"),
        Path::new(r"C:\App\pc-detective-x.exe")
    )
    .is_ok());
    assert!(validate_helper_parent_affinity(
        Path::new(r"C:\App\tools\PawnIO\pcdx-sensor-helper.exe"),
        Path::new(r"C:\App\pc-detective-x.exe")
    )
    .is_ok());
    assert!(validate_helper_parent_affinity(
        Path::new(r"C:\App\pcdx-sensor-helper.exe"),
        Path::new(r"C:\App\cmd.exe")
    )
    .is_err());
    assert!(validate_helper_parent_affinity(
        Path::new(r"C:\App\pcdx-sensor-helper.exe"),
        Path::new(r"C:\OtherFolder\pc-detective-x.exe")
    )
    .is_err());

    // 3. Explicit session secret memory zeroization + reject directory as handoff file
    let mut secret = [0xA5u8; 16];
    zeroize_bytes_16(&mut secret);
    assert_eq!(secret, [0u8; 16]);
    assert!(consume_session_handoff_file(&std::env::temp_dir()).is_err());

    // 4. Pure offline memory-tuned DX12 backend plan verification (ZERO live GPU calls!)
    let hw_dx12 = vec![ProbedAdapter {
        backend: eframe::wgpu::Backend::Dx12,
        name: "NVIDIA GeForce RTX 4070 Ti SUPER".into(),
        device_type: eframe::wgpu::DeviceType::DiscreteGpu,
        vendor: 0x10DE,
        device: 0x2705,
        driver: "566.0".into(),
    }];
    let plan = plan_backend_attempts_from_probes(
        None,
        eframe::wgpu::PowerPreference::LowPower,
        &hw_dx12,
        &[],
        &[],
    );
    assert_eq!(plan[0].label, "DX12");
    assert!(!plan[0].is_software_fallback);
    let err_msg = format_graphics_init_failure_message(
        &[("DX12".into(), "test".into())],
        Path::new(r"C:\Temp"),
    );
    assert!(err_msg.contains("DirectX 12"));
    assert!(err_msg.contains("تعذّر تهيئة محرّك الرسوميات"));
}

#[cfg(target_os = "windows")]
#[test]
fn native_helper_live_windows_named_pipe_loopback_auth_and_shutdown() {
    use pc_detective_x::windows::native_helper_ipc::{
        build_helper_pipe_name, consume_session_handoff_file, encode_hex_lower, fill_secure_random,
        write_session_handoff_file, HardenedHelperPipeServer, HelperOpcode, HelperStatusCode,
        HelperThermalSnapshot, NativeHelperSession,
    };

    let pid = std::process::id();
    let self_exe = std::env::current_exe().expect("current_exe");

    let mut pipe_id_bytes = [0u8; 8];
    let mut token = [0u8; 16];
    fill_secure_random(&mut pipe_id_bytes).expect("CNG random pipe id");
    fill_secure_random(&mut token).expect("CNG random token");
    let pipe_id_hex = encode_hex_lower(&pipe_id_bytes);
    let pipe_name = build_helper_pipe_name(pid, &pipe_id_hex).expect("pipe name");

    // 1. Verify one-time owner-only session handoff file creation, read, and immediate deletion
    let tok_path = std::env::temp_dir().join(format!("pcdx_test_tok_{pid}_{pipe_id_hex}.tok"));
    write_session_handoff_file(&tok_path, &token, &self_exe).expect("write handoff file");
    assert!(tok_path.is_file());
    let (read_tok, read_exe) = consume_session_handoff_file(&tok_path).expect("consume handoff");
    assert_eq!(read_tok, token);
    assert_eq!(read_exe, self_exe);
    assert!(
        !tok_path.exists(),
        "One-time session handoff file must be deleted immediately on read"
    );

    // 2. Bind real Windows Named Pipe server (SID DACL + FIRST_PIPE_INSTANCE + REJECT_REMOTE_CLIENTS + peer PID pin)
    let server = HardenedHelperPipeServer::bind(&pipe_name, pid, self_exe, token)
        .expect("bind hardened named pipe server");

    let srv_thread = std::thread::spawn(move || {
        let mut should_stop = false;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !should_stop && std::time::Instant::now() < deadline {
            let _ = server.accept_one_request(250, |req| {
                let now_ms = chrono::Utc::now().timestamp_millis();
                match req.opcode {
                    HelperOpcode::ReadSnapshot => {
                        let s = IntelDtsSample {
                            temp_c: 47.0,
                            tj_max_c: 100,
                            tcc_offset_c: 0,
                            digital_readout_delta_c: 53,
                            thermal_throttle_active: false,
                            prochot_active: false,
                            msr_source: MSR_IA32_PACKAGE_THERM_STATUS,
                        };
                        HelperThermalSnapshot::from_dts_sample(&s, 11, 0x0002_0000, 1, now_ms)
                    }
                    HelperOpcode::Shutdown => {
                        should_stop = true;
                        HelperThermalSnapshot::status_only(
                            HelperStatusCode::ShuttingDown,
                            1,
                            now_ms,
                        )
                    }
                }
            });
        }
    });

    // 3a. Anti-squatting mutual peer auth: mismatched expected server PID MUST abort BEFORE sending token!
    let mut mismatch_client = NativeHelperSession::from_existing_pipe_with_expected_pid_for_test(
        pipe_name.clone(),
        token,
        pid.wrapping_add(99_999),
    );
    let mismatch_err = mismatch_client.poll_snapshot().unwrap_err();
    assert!(
        format!("{mismatch_err:?}").contains("PID mismatch"),
        "Expected Pipe server PID mismatch, got {mismatch_err:?}"
    );
    std::mem::forget(mismatch_client);

    // 3b. Wrong 128-bit session token MUST be rejected with HelperStatusCode::Unauthorized
    let mut bad_token = token;
    bad_token[0] ^= 0xFF;
    let mut rogue_client =
        NativeHelperSession::from_existing_pipe_for_test(pipe_name.clone(), bad_token);
    let rogue_resp = rogue_client.poll_snapshot().expect("pipe roundtrip");
    assert_eq!(rogue_resp.status, HelperStatusCode::Unauthorized);
    assert!(rogue_resp.to_dts_sample().is_none());
    std::mem::forget(rogue_client); // skip shutdown send with bad token

    // 3c. Authenticated client receives exact read-only thermal snapshot (seq=1)
    let mut good_client =
        NativeHelperSession::from_existing_pipe_for_test(pipe_name.clone(), token);
    let ok_resp = good_client.poll_snapshot().expect("authenticated poll");
    assert_eq!(ok_resp.status, HelperStatusCode::Ok);
    let sample = ok_resp.to_dts_sample().expect("valid DTS sample");
    assert!((sample.temp_c - 47.0).abs() < 0.01);
    assert_eq!(sample.tj_max_c, 100);
    assert_eq!(sample.msr_source, MSR_IA32_PACKAGE_THERM_STATUS);
    assert_eq!(ok_resp.read_latency_us, 11);

    // 3d. Replayed sequence number (fresh client resending seq=1 <= last_seen_seq=1) MUST be rejected!
    let mut replay_client = NativeHelperSession::from_existing_pipe_for_test(pipe_name, token);
    let replay_resp = replay_client.poll_snapshot().expect("replay roundtrip");
    assert_eq!(replay_resp.status, HelperStatusCode::Unauthorized);
    std::mem::forget(replay_client);

    // 3e. Explicit Shutdown (seq=2 > 1) cleanly tears down the server thread
    good_client.request_shutdown();
    srv_thread.join().expect("server thread exited cleanly");
}

#[test]
fn release_prep_manifest_installer_and_anticheat_disclosure_invariants() {
    // 1. Embedded Windows manifest MUST explicitly enforce standard-user asInvoker (never requireAdministrator)
    let manifest = std::fs::read_to_string("assets/app.manifest")
        .expect("read assets/app.manifest for least-privilege audit");
    assert!(
        manifest.contains(r#"level="asInvoker""#),
        "assets/app.manifest must declare level=\"asInvoker\""
    );
    assert!(
        manifest.contains(r#"uiAccess="false""#),
        "assets/app.manifest must declare uiAccess=\"false\""
    );
    assert!(
        !manifest.contains("requireAdministrator") && !manifest.contains("highestAvailable"),
        "assets/app.manifest must NEVER request Administrator elevation"
    );
    assert!(
        manifest.contains("{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"),
        "assets/app.manifest must declare Windows 10/11 compatibility GUID"
    );

    // 2. build.rs embeds the manifest into executables on Windows MSVC
    let build_rs = std::fs::read_to_string("build.rs").expect("read build.rs");
    assert!(build_rs.contains("/MANIFEST:EMBED"));
    assert!(build_rs.contains("app.manifest"));

    // 3. Anti-cheat & driver transparency disclosure MUST be honest (never claim driver-free or universal AC compatibility)
    let doc = std::fs::read_to_string("docs/NATIVE_CPU_SENSOR_AND_ANTICHEAT.md")
        .expect("read docs/NATIVE_CPU_SENSOR_AND_ANTICHEAT.md");
    assert!(doc.contains("NOT driver-free"));
    assert!(doc.contains("does NOT claim compatibility with every anti-cheat"));
    assert!(doc.contains("لا نضمن التوافق مع كل أنظمة مضادات الغش"));
    assert!(doc.contains("لا يُعد المنتج خالياً من تعريفات النواة"));
    assert!(doc.contains("1F519A22E47187F70A1379A48CA604981C4FCF694F4E65B734AAA74A9FBA3032"));
    assert!(doc.contains("30A5A302283DE1E080DFEE99E686ECA91D7E53E911095CB91A320FB961F1CE12"));

    // 4. Inno Setup template and PowerShell installer keep main app standard-user and PawnIO strictly opt-in
    let iss = std::fs::read_to_string("installer/PCDetectiveX.iss")
        .expect("read installer/PCDetectiveX.iss");
    assert!(iss.contains("PrivilegesRequired=lowest"));
    assert!(iss.contains("Flags: unchecked"));
    assert!(!iss.contains("PrivilegesRequired=admin"));

    let ps_inst = std::fs::read_to_string("installer/Install_PC_Detective_X.ps1")
        .expect("read installer/Install_PC_Detective_X.ps1");
    assert!(ps_inst.contains("SkipDriverInstall"));
    assert!(ps_inst.contains("SimulatePostCopyFailure"));
    assert!(ps_inst.contains("level=\"asInvoker\""));

    let ps_uninst = std::fs::read_to_string("installer/Uninstall_PC_Detective_X.ps1")
        .expect("read installer/Uninstall_PC_Detective_X.ps1");
    assert!(ps_uninst.contains("RemovePawnIO"));
    assert!(ps_uninst.contains("RemoveUserData"));
}
