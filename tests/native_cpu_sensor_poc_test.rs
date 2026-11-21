use pc_detective_x::settings::AppSettings;
use pc_detective_x::windows::native_cpu_sensor::{
    compute_sha256_hex, decode_intel_core_dts, decode_intel_package_dts,
    decode_intel_tjmax_from_msr_1a2, detect_cpu_thermal_capabilities, detect_pawnio_environment,
    format_pawnio_version, is_allowed_readonly_thermal_msr, read_intel_package_temp_via_reader,
    select_preferred_cpu_temp_metric, verify_file_sha256, CpuThermalCapabilities, MsrReader,
    NativeCpuPollResult, NativeCpuSensorError, NativeCpuSensorState, NativeCpuSensorStatusSnapshot,
    NativeCpuTempProvider, ALLOWED_READONLY_THERMAL_MSRS, MSR_IA32_PACKAGE_THERM_STATUS,
    MSR_IA32_THERM_STATUS, MSR_TEMPERATURE_TARGET, OFFICIAL_INTEL_MSR_BIN_SHA256,
};
use pc_detective_x::windows::{SensorAvailability, SourcedMetric};
use std::collections::HashMap;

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
}
