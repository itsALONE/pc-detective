use pc_detective_x::settings::AppSettings;
use pc_detective_x::windows::emi_power::{
    compute_emi_power_watts, parse_emi_metadata_v2, select_verified_cpu_package_channel,
    WindowsEmiCpuPowerProvider, EMI_UNIT_PICOWATT_HOURS,
};
use pc_detective_x::windows::native_cpu_sensor::{
    IntelDtsSample, NativeCpuSensorError, NativeCpuSensorState, NativeCpuTempProvider,
    PawnIoIntelMsrClient, MSR_IA32_PACKAGE_THERM_STATUS,
};
use pc_detective_x::windows::native_helper_ipc::HelperStatusCode;
use pc_detective_x::windows::thermal_broker_ipc::{
    evaluate_broker_token_posture, evaluate_pawnio_device_access_compatibility,
    inspect_current_process_token_posture, is_admin_only_broker_install_path,
    path_or_ancestors_have_reparse_point, query_broker_service_state,
    trusted_broker_intel_msr_path, validate_broker_client_image, BrokerAutoStopReason,
    BrokerClientRegistry, BrokerOpcode, BrokerRequest, BrokerResponse, BrokerServiceState,
    HardenedBrokerPipeServer, ProcessTokenPosture, ServiceSidTypePolicy, ThermalBrokerClient,
    ThermalBrokerError, ALLOWED_BROKER_CLIENT_EXE, BROKER_ALLOWED_PRIVILEGE,
    BROKER_PIPE_CLIENT_DESIRED_ACCESS, BROKER_PIPE_IU_ACCESS_MASK,
    BROKER_PIPE_RIGHT_CREATE_INSTANCE, BROKER_PIPE_RIGHT_DELETE, BROKER_PIPE_RIGHT_WRITE_DAC,
    BROKER_PIPE_RIGHT_WRITE_OWNER, BROKER_REQUEST_BYTES, BROKER_RESPONSE_BYTES,
    MAX_ACTIVE_BROKER_CLIENTS, THERMAL_BROKER_PIPE_SDDL, THERMAL_BROKER_SERVICE_SDDL,
};
use pc_detective_x::windows::SensorAvailability;
use std::path::Path;
use std::time::{Duration, Instant};

#[test]
fn exp_broker_fixed_wire_schema_and_static_security_audit() {
    // 1. Fixed 32B request / 64B response schema roundtrip with zero MSR/IOCTL/write fields
    let nonce = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x01,
    ];
    let req = BrokerRequest {
        opcode: BrokerOpcode::ReadSnapshot,
        seq: 7,
        client_nonce: nonce,
    };
    let mut enc = req.encode();
    assert_eq!(enc.len(), BROKER_REQUEST_BYTES);
    assert_eq!(BrokerRequest::decode(&enc), Some(req));

    // Reject reserved-byte smuggling in both request (bytes 12..16) and response (bytes 60..64)
    enc[12] = 0x01;
    assert_eq!(BrokerRequest::decode(&enc), None);

    // Reject unknown/write opcodes (only ReadSnapshot=1 and ReleaseClient=2 exist!)
    assert_eq!(BrokerOpcode::from_u16(0), None);
    assert_eq!(BrokerOpcode::from_u16(3), None);
    assert_eq!(BrokerOpcode::from_u16(0xFFFF), None);

    let sample = IntelDtsSample {
        temp_c: 54.0,
        tj_max_c: 100,
        tcc_offset_c: 0,
        digital_readout_delta_c: 46,
        thermal_throttle_active: false,
        prochot_active: false,
        msr_source: MSR_IA32_PACKAGE_THERM_STATUS,
    };
    let resp =
        BrokerResponse::from_dts_sample(7, nonce, &sample, 9, 0x0002_0200, 1_760_000_000_000);
    let mut resp_enc = resp.encode();
    assert_eq!(resp_enc.len(), BROKER_RESPONSE_BYTES);
    let resp_dec = BrokerResponse::decode(&resp_enc).expect("decode 64B response");
    assert_eq!(resp_dec, resp);
    assert_eq!(resp_dec.to_dts_sample().unwrap().temp_c, 54.0);
    resp_enc[60] = 0xFF;
    assert_eq!(BrokerResponse::decode(&resp_enc), None);

    // 2. Verify least-privilege SDDL strings & exact IU access mask bits:
    //    - Service IU gets ONLY RPWPLC (NO DC/WD/WO/SD!)
    //    - Pipe IU gets explicit 0x0012019B (NO GRGW/GW and ZERO FILE_CREATE_PIPE_INSTANCE 0x0004!)
    assert!(THERMAL_BROKER_SERVICE_SDDL.contains("(A;;RPWPLC;;;IU)"));
    assert!(!THERMAL_BROKER_SERVICE_SDDL.contains("DC;;;IU"));
    assert!(!THERMAL_BROKER_SERVICE_SDDL.contains("WD;;;IU"));
    assert!(!THERMAL_BROKER_SERVICE_SDDL.contains("WO;;;IU"));
    assert!(!THERMAL_BROKER_SERVICE_SDDL.contains("SD;;;IU"));
    assert_eq!(BROKER_PIPE_IU_ACCESS_MASK, 0x0012_019B);
    assert_eq!(BROKER_PIPE_CLIENT_DESIRED_ACCESS, 0x0010_0183);
    assert_eq!(
        BROKER_PIPE_IU_ACCESS_MASK & BROKER_PIPE_RIGHT_CREATE_INSTANCE,
        0
    );
    assert_eq!(
        BROKER_PIPE_IU_ACCESS_MASK
            & (BROKER_PIPE_RIGHT_DELETE
                | BROKER_PIPE_RIGHT_WRITE_DAC
                | BROKER_PIPE_RIGHT_WRITE_OWNER),
        0
    );
    assert_eq!(
        BROKER_PIPE_CLIENT_DESIRED_ACCESS & !BROKER_PIPE_IU_ACCESS_MASK,
        0
    );
    assert!(THERMAL_BROKER_PIPE_SDDL.contains("(A;;0x0012019B;;;IU)"));
    assert!(!THERMAL_BROKER_PIPE_SDDL.contains("GRGW"));
    assert!(!THERMAL_BROKER_PIPE_SDDL.contains("GW;;;IU"));
    assert!(!THERMAL_BROKER_PIPE_SDDL.contains(";;;WD)")); // NEVER grant Everyone!

    // 3. Static source-code security audit on broker binary, IPC module, PawnIO opener, and service script
    let broker_src =
        std::fs::read_to_string("src/bin/pcdx_thermal_broker.rs").expect("read broker bin");
    let ipc_src =
        std::fs::read_to_string("src/windows/thermal_broker_ipc.rs").expect("read broker ipc");
    let sensor_src =
        std::fs::read_to_string("src/windows/native_cpu_sensor.rs").expect("read sensor src");
    for (path, src) in [
        ("src/bin/pcdx_thermal_broker.rs", &broker_src),
        ("src/windows/thermal_broker_ipc.rs", &ipc_src),
    ] {
        assert!(
            !src.contains("ioctl_write_msr"),
            "{path} must NEVER reference ioctl_write_msr"
        );
        assert!(
            !src.contains("fn write_msr"),
            "{path} must NEVER expose write_msr"
        );
        assert!(
            !src.contains("SERVICE_AUTO_START"),
            "{path} must NEVER configure AUTO_START"
        );
        assert!(
            !src.contains("ChangeServiceConfig"),
            "{path} must NEVER mutate service config at runtime"
        );
    }
    assert!(broker_src.contains("SetDefaultDllDirectories"));
    assert!(broker_src.contains("harden_and_verify_broker_process_token"));
    assert!(broker_src.contains("trusted_broker_intel_msr_path"));
    assert!(broker_src.contains("AtomicIsize"));
    assert!(!broker_src.contains("static mut"));
    assert!(!broker_src.contains("env.intel_msr_module_path"));

    assert!(ipc_src.contains("SECURITY_SQOS_PRESENT"));
    assert!(ipc_src.contains("SECURITY_ANONYMOUS"));
    assert!(ipc_src.contains("BROKER_PIPE_CLIENT_DESIRED_ACCESS"));
    assert!(!ipc_src.contains("FlushFileBuffers("));

    let open_verified_start = sensor_src
        .find("pub fn open_verified(")
        .expect("open_verified exists");
    let open_section = &sensor_src[open_verified_start..open_verified_start + 2200];
    assert!(open_section.contains("open_with_module_bytes"));
    assert!(open_section.contains("LoadLibraryExW"));

    let script = std::fs::read_to_string("scripts/manage_thermal_broker_service.ps1")
        .expect("read manage_thermal_broker_service.ps1");
    assert!(script.contains("start= demand"));
    assert!(script.contains("sidtype $ServiceName unrestricted"));
    assert!(!script.contains("sidtype $ServiceName restricted"));
    assert!(script.contains("ExpectedBrokerSha256"));
    assert!(script.contains("Assert-NoReparsePoint"));
    assert!(script.contains("icacls.exe"));
    assert!(script.contains("Set-ProtectedAclTree"));
    assert!(script.contains("Assert-ProtectedAcl"));
    assert!(script.contains("lockedBrokerHash"));
    assert!(script.contains("ImagePath"));
    assert!(script.contains("if ($vStart -ne 3)"));
    assert!(script.contains("if ($vSid -ne 1)"));
    assert!(script.contains("PawnIoServiceStatus"));
    assert!(script.contains("sc.exe delete $ServiceName"));
    assert!(script.contains("ServiceController]::GetDevices()"));
    assert!(!script.contains("Win32_SystemDriver"));
    assert!(script.contains("ExpectedRollbackSha256"));
    assert!(script.contains("SeChangeNotifyPrivilege"));
    assert!(script.contains("(A;;RPWPLC;;;IU)"));
    assert!(!script.contains("start= auto"));
    assert!(script.contains("uninstall_pawnio_rollback.ps1"));

    let rollback_ps1 = std::fs::read_to_string("scripts/uninstall_pawnio_rollback.ps1")
        .expect("read uninstall_pawnio_rollback.ps1");
    assert!(rollback_ps1.contains("ServiceController]::GetDevices()"));
    assert!(!rollback_ps1.contains("Win32_SystemDriver"));
    assert!(rollback_ps1.contains("Assert-NoReparsePoint"));
    assert!(rollback_ps1.contains("PCDX_UninstVault_"));
    assert!(rollback_ps1.contains("REBOOT_REQUIRED (ExitCode=3010)"));

    let tx_install_ps1 = std::fs::read_to_string("scripts/controlled_broker_install_tx.ps1")
        .expect("read controlled_broker_install_tx.ps1");
    assert!(tx_install_ps1.contains("ExpectedManageScriptSha256"));
    assert!(tx_install_ps1.contains("ExpectedRollbackScriptSha256"));
    assert!(tx_install_ps1.contains("REBOOT_REQUIRED (3010)"));
    assert!(tx_install_ps1.contains("ROLLBACK_GUARD: Pre-existing PawnIO preserved untouched."));
    assert!(tx_install_ps1.contains("ServiceController]::GetDevices()"));
    assert!(!tx_install_ps1.contains("Win32_SystemDriver"));
    let install_param_header = tx_install_ps1
        .split("Set-StrictMode")
        .next()
        .expect("param header before Set-StrictMode");
    assert!(!install_param_header.contains("$PSScriptRoot"));
    assert!(tx_install_ps1.contains("[string]$ScriptsDir = \"\""));
    assert!(tx_install_ps1.contains("ScriptStackTrace"));
    assert!(tx_install_ps1.contains("ScriptLineNumber"));
    assert!(tx_install_ps1.contains("PreflightStage2Only"));

    let tx_uninst_ps1 = std::fs::read_to_string("scripts/controlled_broker_uninstall_tx.ps1")
        .expect("read controlled_broker_uninstall_tx.ps1");
    assert!(tx_uninst_ps1.contains("ExpectedManageScriptSha256"));
    assert!(tx_uninst_ps1.contains("ExpectedRollbackScriptSha256"));
    assert!(tx_uninst_ps1.contains("ServiceController]::GetDevices()"));
    assert!(!tx_uninst_ps1.contains("Win32_SystemDriver"));
    let uninst_param_header = tx_uninst_ps1
        .split("Set-StrictMode")
        .next()
        .expect("param header before Set-StrictMode");
    assert!(!uninst_param_header.contains("$PSScriptRoot"));
    assert!(tx_uninst_ps1.contains("[string]$ScriptsDir = \"\""));
    assert!(tx_uninst_ps1.contains("ScriptStackTrace"));
    assert!(tx_uninst_ps1.contains("ScriptLineNumber"));
    assert!(tx_uninst_ps1.contains("PreflightStage2Only"));
}

#[test]
fn exp_broker_admin_path_and_client_allowlist_prevent_lpe_and_rogue_clients() {
    let pf = Path::new(r"C:\Program Files");
    // Valid Admin-only Program Files path passes
    assert!(is_admin_only_broker_install_path(
        Path::new(r"C:\Program Files\PC Detective X Thermal Broker\pcdx-thermal-broker.exe"),
        pf
    ));
    // User-writable LocalAppData, Temp, UNC, and traversal paths MUST be rejected (anti-LPE!)
    assert!(!is_admin_only_broker_install_path(
        Path::new(r"C:\Users\Alice\AppData\Local\Programs\PC DETECTIVE X\pcdx-thermal-broker.exe"),
        pf
    ));
    assert!(!is_admin_only_broker_install_path(
        Path::new(r"C:\Temp\pcdx-thermal-broker.exe"),
        pf
    ));
    assert!(!is_admin_only_broker_install_path(
        Path::new(r"\\attacker\share\pcdx-thermal-broker.exe"),
        pf
    ));
    assert!(!is_admin_only_broker_install_path(
        Path::new(
            r"C:\Program Files\PC Detective X Thermal Broker\..\Temp\pcdx-thermal-broker.exe"
        ),
        pf
    ));

    // Strict client executable allowlist: ONLY pc-detective-x.exe
    assert!(validate_broker_client_image(
        Path::new(r"C:\Users\Alice\AppData\Local\Programs\PC DETECTIVE X\pc-detective-x.exe"),
        ALLOWED_BROKER_CLIENT_EXE
    )
    .is_ok());
    for rogue in [
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        r"C:\Windows\System32\cmd.exe",
        r"C:\Python312\python.exe",
        r"\\server\share\pc-detective-x.exe",
        r"C:\Temp\..\pc-detective-x.exe",
    ] {
        assert!(
            validate_broker_client_image(Path::new(rogue), ALLOWED_BROKER_CLIENT_EXE).is_err(),
            "Rogue client '{rogue}' must be rejected"
        );
    }
}

#[test]
fn exp_broker_simulated_demand_start_lifecycle_antireplay_ratelimit_and_autostop() {
    let t0 = Instant::now();
    let mut reg =
        BrokerClientRegistry::new(t0, Duration::from_secs(15), Duration::from_millis(100));

    // 1. Not idle yet right after start
    assert_eq!(
        reg.check_auto_stop(t0 + Duration::from_secs(5), false, false),
        None
    );

    // 2. Idle timeout stops broker if no client connects within 15s
    assert_eq!(
        reg.check_auto_stop(t0 + Duration::from_secs(16), false, false),
        Some(BrokerAutoStopReason::IdleTimeout)
    );

    // 3. Client 1001 connects (seq=1) -> allowed fresh MSR read
    let t1 = t0 + Duration::from_secs(1);
    assert_eq!(
        reg.authorize_request(1001, 999_001, BrokerOpcode::ReadSnapshot, 1, t1),
        Ok(true)
    );
    assert_eq!(reg.active_client_count(), 1);

    // 4. Replayed seq=1 MUST be rejected as Unauthorized
    assert_eq!(
        reg.authorize_request(
            1001,
            999_001,
            BrokerOpcode::ReadSnapshot,
            1,
            t1 + Duration::from_millis(200)
        ),
        Err(HelperStatusCode::Unauthorized)
    );

    // 5. Rate-limit: seq=2 only 20ms later returns Ok(false) (serve cached snapshot, skip MSR IOCTL)
    assert_eq!(
        reg.authorize_request(
            1001,
            999_001,
            BrokerOpcode::ReadSnapshot,
            2,
            t1 + Duration::from_millis(20)
        ),
        Ok(false)
    );
    // After >= 100ms, seq=3 allows fresh MSR read
    let t2 = t1 + Duration::from_millis(150);
    assert_eq!(
        reg.authorize_request(1001, 999_001, BrokerOpcode::ReadSnapshot, 3, t2),
        Ok(true)
    );

    // 6. Active game or anti-cheat triggers IMMEDIATE auto-stop
    assert_eq!(
        reg.check_auto_stop(t2, true, false),
        Some(BrokerAutoStopReason::GameOrAntiCheatActive)
    );

    // 7. Second client 2002 joins; client 1001 releases cleanly -> broker stays alive for 2002
    assert_eq!(
        reg.authorize_request(2002, 999_002, BrokerOpcode::ReadSnapshot, 1, t2),
        Ok(true)
    );
    assert_eq!(
        reg.authorize_request(
            1001,
            999_001,
            BrokerOpcode::ReleaseClient,
            4,
            t2 + Duration::from_millis(10)
        ),
        Ok(true)
    );
    assert_eq!(reg.active_client_count(), 1);
    assert_eq!(
        reg.check_auto_stop(t2 + Duration::from_millis(10), false, false),
        None
    );

    // 8. Client 2002 crashes -> prune detects dead PID -> IMMEDIATE auto-stop (AllClientsExited)
    let pruned = reg.prune_dead_clients(|_pid, _ct| false);
    assert_eq!(pruned, 1);
    assert_eq!(
        reg.check_auto_stop(t2 + Duration::from_secs(1), false, true),
        Some(BrokerAutoStopReason::AllClientsExited)
    );

    // 9. Single client explicit ReleaseClient -> IMMEDIATE auto-stop (AllClientsReleased)
    let mut reg2 =
        BrokerClientRegistry::new(t0, Duration::from_secs(15), Duration::from_millis(100));
    assert_eq!(
        reg2.authorize_request(3003, 555, BrokerOpcode::ReadSnapshot, 1, t1),
        Ok(true)
    );
    assert_eq!(
        reg2.authorize_request(3003, 555, BrokerOpcode::ReleaseClient, 2, t2),
        Ok(true)
    );
    assert_eq!(
        reg2.check_auto_stop(t2, false, false),
        Some(BrokerAutoStopReason::AllClientsReleased)
    );

    // 10. Unregistered ReleaseClient & new client seq != 1 MUST return Unauthorized and NOT reset idle clock
    let mut reg3 =
        BrokerClientRegistry::new(t0, Duration::from_secs(15), Duration::from_millis(100));
    assert_eq!(
        reg3.authorize_request(
            9001,
            777,
            BrokerOpcode::ReleaseClient,
            1,
            t0 + Duration::from_secs(10)
        ),
        Err(HelperStatusCode::Unauthorized)
    );
    assert_eq!(
        reg3.check_auto_stop(t0 + Duration::from_secs(10), false, false),
        None
    );
    assert_eq!(
        reg3.authorize_request(
            9001,
            777,
            BrokerOpcode::ReadSnapshot,
            2,
            t0 + Duration::from_secs(12)
        ),
        Err(HelperStatusCode::Unauthorized)
    );
    assert_eq!(
        reg3.check_auto_stop(t0 + Duration::from_secs(16), false, false),
        Some(BrokerAutoStopReason::IdleTimeout)
    );

    // 11. Replayed seq on an active client MUST NOT extend idle timeout
    let mut reg4 =
        BrokerClientRegistry::new(t0, Duration::from_secs(15), Duration::from_millis(100));
    assert_eq!(
        reg4.authorize_request(10, 100, BrokerOpcode::ReadSnapshot, 1, t1),
        Ok(true)
    );
    assert_eq!(
        reg4.authorize_request(
            10,
            100,
            BrokerOpcode::ReadSnapshot,
            1,
            t0 + Duration::from_secs(12)
        ),
        Err(HelperStatusCode::Unauthorized)
    );
    assert_eq!(
        reg4.check_auto_stop(t1 + Duration::from_secs(15), false, false),
        Some(BrokerAutoStopReason::IdleTimeout)
    );

    // 12. MAX_ACTIVE_BROKER_CLIENTS (8) anti-DoS cap blocks the 9th concurrent client
    let mut reg5 =
        BrokerClientRegistry::new(t0, Duration::from_secs(15), Duration::from_millis(100));
    for idx in 0..MAX_ACTIVE_BROKER_CLIENTS as u32 {
        assert_eq!(
            reg5.authorize_request(
                100 + idx,
                5000 + u64::from(idx),
                BrokerOpcode::ReadSnapshot,
                1,
                t1
            ),
            Ok(true)
        );
    }
    assert_eq!(reg5.active_client_count(), MAX_ACTIVE_BROKER_CLIENTS);
    assert_eq!(
        reg5.authorize_request(999, 9999, BrokerOpcode::ReadSnapshot, 1, t1),
        Err(HelperStatusCode::Unauthorized)
    );
}

#[test]
fn exp_broker_settings_opt_in_default_off_and_safe_offline_provider_behavior() {
    // 1. Legacy V6.15.8 / RC1 settings.json defaults BOTH experimental features to OFF (strict opt-in)
    let legacy = r#"{"native_cpu_temp_enabled": true, "safe_mode": false}"#;
    let parsed: AppSettings = serde_json::from_str(legacy).unwrap();
    assert!(!parsed.native_thermal_broker_enabled);
    assert!(!parsed.allows_native_thermal_broker());
    assert!(!parsed.emi_cpu_power_enabled);
    assert!(!parsed.allows_emi_cpu_power());

    // Safe Mode always blocks broker and EMI even when enabled
    let mut s = parsed;
    s.native_thermal_broker_enabled = true;
    s.emi_cpu_power_enabled = true;
    assert!(s.allows_native_thermal_broker());
    assert!(s.allows_emi_cpu_power());
    s.safe_mode = true;
    assert!(!s.allows_native_thermal_broker());
    assert!(!s.allows_emi_cpu_power());

    // 2. Host check without modifying Windows services/drivers:
    //    never start an installed broker when opt-in is OFF or Safe Mode is ON,
    //    and never silently install a missing broker when NotInstalled.
    let svc_state = query_broker_service_state();
    assert!(
        matches!(
            svc_state,
            BrokerServiceState::NotInstalled | BrokerServiceState::Stopped
        ),
        "Unexpected running broker state during offline unit tests: {svc_state:?}"
    );

    let mut prov = NativeCpuTempProvider::new();
    let res_off = prov.poll_with_broker_opt_in(true, false, false);
    assert!(!res_off.status.broker_active);
    assert_eq!(query_broker_service_state(), svc_state);

    let safe_res = prov.poll_with_broker_opt_in(true, true, true);
    assert_eq!(
        safe_res.status.state,
        NativeCpuSensorState::DisabledBySafeMode
    );
    assert!(!safe_res.status.broker_active);
    assert_eq!(query_broker_service_state(), svc_state);

    if svc_state == BrokerServiceState::NotInstalled {
        let res = prov.poll_with_broker_opt_in(true, true, false);
        assert!(!res.status.broker_installed);
        assert!(!res.status.broker_active);
        assert_eq!(
            query_broker_service_state(),
            BrokerServiceState::NotInstalled
        );
    }
}

#[test]
fn exp_windows_emi_v2_parser_channel_verification_and_power_math() {
    // Build synthetic 492-byte EMI_METADATA_V2 matching exact Windows 11 26200 Intel i9-14900KF structure
    let mut buf = vec![0u8; 68];
    let write_utf16 = |dst: &mut [u8], s: &str| {
        for (i, u) in s.encode_utf16().enumerate() {
            let off = i * 2;
            if off + 2 <= dst.len() {
                dst[off..off + 2].copy_from_slice(&u.to_le_bytes());
            }
        }
    };
    write_utf16(&mut buf[0..32], "Microsoft");
    write_utf16(&mut buf[32..64], "PPM");
    buf[64..66].copy_from_slice(&1u16.to_le_bytes()); // rev=1
    buf[66..68].copy_from_slice(&4u16.to_le_bytes()); // 4 channels

    for ch_name in [
        "RAPL_Package0_PKG",
        "RAPL_Package0_DRAM",
        "RAPL_Package0_PP0",
        "RAPL_Package0_PP1",
    ] {
        buf.extend_from_slice(&EMI_UNIT_PICOWATT_HOURS.to_le_bytes());
        buf.extend_from_slice(&100u16.to_le_bytes());
        let mut name_bytes = vec![0u8; 100];
        write_utf16(&mut name_bytes, ch_name);
        buf.extend_from_slice(&name_bytes);
    }
    assert_eq!(buf.len(), 492);

    let meta = parse_emi_metadata_v2(&buf).expect("parse exact 492B EMI_METADATA_V2");
    assert_eq!(meta.hardware_oem, "Microsoft");
    assert_eq!(meta.hardware_model, "PPM");
    assert_eq!(meta.channels.len(), 4);

    // Strictly selects ONLY verified CPU Package channel (`RAPL_Package0_PKG`)
    let pkg =
        select_verified_cpu_package_channel(&meta).expect("verified CPU Package RAPL channel");
    assert_eq!(pkg.index, 0);
    assert_eq!(pkg.name, "RAPL_Package0_PKG");

    // Rejects non-PKG / DRAM / GPU-only EMI devices honestly
    let mut non_pkg = meta.clone();
    non_pkg.channels.retain(|c| c.name != "RAPL_Package0_PKG");
    assert!(select_verified_cpu_package_channel(&non_pkg).is_none());

    // Verify exact power math from live i9-14900KF measurement: 21_273_394_167 pWh over 0.500s = 153.17 W
    let watts = compute_emi_power_watts(21_273_394_167, 5_000_000).expect("valid CPU watts");
    assert!((watts - 153.17).abs() < 0.05, "got {watts}");
    assert!(compute_emi_power_watts(0, 5_000_000).is_none());
    assert!(compute_emi_power_watts(1_000_000, 100).is_none()); // too short window

    // Safe Mode always blocks EMI provider cleanly
    let mut emi = WindowsEmiCpuPowerProvider::new();
    let safe = emi.poll(true, true);
    assert_eq!(safe.value, None);
    assert_eq!(safe.status, SensorAvailability::DisabledBySafeMode);
}

#[cfg(target_os = "windows")]
#[test]
fn exp_broker_live_local_named_pipe_loopback_antisquatting_and_release() {
    use pc_detective_x::windows::thermal_broker_ipc::{
        HardenedBrokerPipeServer, ThermalBrokerClient,
    };

    let self_pid = std::process::id();
    let self_exe_name = std::env::current_exe()
        .expect("current_exe")
        .file_name()
        .expect("file_name")
        .to_string_lossy()
        .to_string();
    let test_pipe = format!(r"\\.\pipe\pcdx_exp_broker_loopback_{self_pid}");

    // 1. Bind hardened pipe server in a background thread (ZERO Windows Service, ZERO PawnIO!)
    let server = HardenedBrokerPipeServer::bind(&test_pipe, self_exe_name.clone(), true)
        .expect("bind hardened broker loopback pipe");
    let srv_handle = std::thread::spawn(move || {
        let mut reg = BrokerClientRegistry::new(
            Instant::now(),
            Duration::from_secs(5),
            Duration::from_millis(10),
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let _ = server.accept_one_request(200, |client, req| {
                let ts_ms = chrono::Utc::now().timestamp_millis();
                if reg
                    .authorize_request(
                        client.pid,
                        client.creation_time_100ns,
                        req.opcode,
                        req.seq,
                        Instant::now(),
                    )
                    .is_err()
                {
                    return BrokerResponse::status_only(
                        HelperStatusCode::Unauthorized,
                        req.seq,
                        req.client_nonce,
                        ts_ms,
                    );
                }
                match req.opcode {
                    BrokerOpcode::ReadSnapshot => {
                        let s = IntelDtsSample {
                            temp_c: 51.0,
                            tj_max_c: 100,
                            tcc_offset_c: 0,
                            digital_readout_delta_c: 49,
                            thermal_throttle_active: false,
                            prochot_active: false,
                            msr_source: MSR_IA32_PACKAGE_THERM_STATUS,
                        };
                        BrokerResponse::from_dts_sample(
                            req.seq,
                            req.client_nonce,
                            &s,
                            8,
                            0x0002_0200,
                            ts_ms,
                        )
                    }
                    BrokerOpcode::ReleaseClient => BrokerResponse::status_only(
                        HelperStatusCode::ShuttingDown,
                        req.seq,
                        req.client_nonce,
                        ts_ms,
                    ),
                }
            });
            if reg.check_auto_stop(Instant::now(), false, false).is_some() {
                break;
            }
        }
    });

    // 2. Anti-squatting check: client expecting a DIFFERENT server PID MUST abort BEFORE writing!
    let mut wrong_pid_client =
        ThermalBrokerClient::from_loopback_for_test(test_pipe.clone(), self_pid.wrapping_add(7777));
    let err = wrong_pid_client.poll_snapshot().unwrap_err();
    assert!(
        format!("{err:?}").contains("PipeServerPidMismatch"),
        "Expected PipeServerPidMismatch, got {err:?}"
    );
    std::mem::forget(wrong_pid_client);

    // 3. Verified client connects, polls 51.0°C snapshot, then sends ReleaseClient -> server auto-stops!
    let mut good_client = ThermalBrokerClient::from_loopback_for_test(test_pipe, self_pid);
    let resp = good_client
        .poll_snapshot()
        .expect("authenticated broker poll");
    assert_eq!(resp.status, HelperStatusCode::Ok);
    assert_eq!(resp.to_dts_sample().unwrap().temp_c, 51.0);
    assert_eq!(resp.read_latency_us, 8);

    // ReleaseClient triggers immediate server auto-stop (AllClientsReleased)
    good_client.release_and_disconnect();
    srv_handle
        .join()
        .expect("broker loopback server auto-stopped cleanly");

    // 4. Unauthorized client allowlist check: server requiring `pc-detective-x.exe` MUST reject test runner exe!
    let reject_pipe = format!(r"\\.\pipe\pcdx_exp_broker_reject_{self_pid}");
    let reject_srv =
        HardenedBrokerPipeServer::bind(&reject_pipe, ALLOWED_BROKER_CLIENT_EXE.to_string(), true)
            .expect("bind strict allowlist pipe");
    let reject_thread = std::thread::spawn(move || {
        let _ = reject_srv.accept_one_request(2000, |_c, req| {
            BrokerResponse::status_only(
                HelperStatusCode::Ok,
                req.seq,
                req.client_nonce,
                chrono::Utc::now().timestamp_millis(),
            )
        });
    });
    let mut untrusted = ThermalBrokerClient::from_loopback_for_test(reject_pipe, self_pid);
    let denied = untrusted
        .poll_snapshot()
        .expect("roundtrip returns Unauthorized");
    assert_eq!(denied.status, HelperStatusCode::Unauthorized);
    assert!(denied.to_dts_sample().is_none());
    std::mem::forget(untrusted);
    reject_thread.join().expect("reject server thread joined");
}

#[test]
fn exp_broker_sid_type_pawnio_compatibility_and_token_posture_audit() {
    // 1. Model Windows SeAccessCheck compatibility against \\.\PawnIO (D:P(A;;GA;;;SY)(A;;GA;;;BA))
    assert!(evaluate_pawnio_device_access_compatibility(ServiceSidTypePolicy::Restricted).is_err());
    assert!(evaluate_pawnio_device_access_compatibility(ServiceSidTypePolicy::None).is_err());
    assert!(
        evaluate_pawnio_device_access_compatibility(ServiceSidTypePolicy::Unrestricted).is_ok()
    );

    // 2. Effective token posture evaluator: rejects restricted tokens & excess privileges
    assert!(evaluate_broker_token_posture(&ProcessTokenPosture {
        is_restricted: true,
        privileges: vec![BROKER_ALLOWED_PRIVILEGE.to_string()],
    })
    .is_err());
    for dangerous in [
        "SeDebugPrivilege",
        "SeImpersonatePrivilege",
        "SeTcbPrivilege",
        "SeLoadDriverPrivilege",
        "SeTakeOwnershipPrivilege",
    ] {
        assert!(
            evaluate_broker_token_posture(&ProcessTokenPosture {
                is_restricted: false,
                privileges: vec![BROKER_ALLOWED_PRIVILEGE.to_string(), dangerous.to_string(),],
            })
            .is_err(),
            "Token retaining {dangerous} MUST be rejected"
        );
    }
    assert!(evaluate_broker_token_posture(&ProcessTokenPosture {
        is_restricted: false,
        privileges: vec![BROKER_ALLOWED_PRIVILEGE.to_string()],
    })
    .is_ok());
    assert!(evaluate_broker_token_posture(&ProcessTokenPosture {
        is_restricted: false,
        privileges: vec![],
    })
    .is_ok());

    // 3. Live read-only current process token posture check (standard user, zero mutation)
    let live_posture =
        inspect_current_process_token_posture().expect("read-only token posture inspection");
    assert!(
        !live_posture.is_restricted,
        "Standard user test token should not carry restricted SIDs"
    );

    // 4. Pinned Admin-only IntelMSR.bin path, ADS rejection, and non-reparse check on current exe
    let pinned = trusted_broker_intel_msr_path(Path::new(r"C:\Program Files"));
    assert_eq!(
        pinned,
        Path::new(
            r"C:\Program Files\PC Detective X Thermal Broker\tools\PawnIO\modules\IntelMSR.bin"
        )
    );
    assert!(validate_broker_client_image(
        Path::new(r"C:\Apps\pc-detective-x.exe:evilstream"),
        ALLOWED_BROKER_CLIENT_EXE
    )
    .is_err());
    let exe = std::env::current_exe().expect("current_exe");
    assert_eq!(path_or_ancestors_have_reparse_point(&exe), Ok(false));
}

#[cfg(target_os = "windows")]
#[test]
fn exp_broker_live_pipe_dacl_blocks_create_instance_and_slowloris_dos() {
    use pc_detective_x::windows::is_process_elevated;
    use pc_detective_x::windows::thermal_broker_ipc::{
        HardenedBrokerPipeServer, ThermalBrokerClient,
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, HLOCAL, INVALID_HANDLE_VALUE,
    };
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, WriteFile, FILE_ATTRIBUTE_NORMAL, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_MODE,
        OPEN_EXISTING, PIPE_ACCESS_DUPLEX, SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT,
    };
    use windows::Win32::System::Pipes::{
        CreateNamedPipeW, PIPE_READMODE_MESSAGE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_MESSAGE,
        PIPE_WAIT,
    };

    let self_pid = std::process::id();
    let self_exe_name = std::env::current_exe()
        .expect("current_exe")
        .file_name()
        .expect("file_name")
        .to_string_lossy()
        .to_string();

    // 1. Live pipe squatting + FILE_CREATE_PIPE_INSTANCE (0x0004) kernel DACL verification:
    //    (a) Production server uses FILE_FLAG_FIRST_PIPE_INSTANCE | nMaxInstances=1, blocking 2nd bind.
    let pipe_dacl = format!(r"\\.\pipe\pcdx_exp_broker_sec_dacl_{self_pid}");
    let _dacl_srv = HardenedBrokerPipeServer::bind(&pipe_dacl, self_exe_name.clone(), true)
        .expect("bind hardened DACL test pipe");
    assert!(
        HardenedBrokerPipeServer::bind(&pipe_dacl, self_exe_name.clone(), true).is_err(),
        "Second CreateNamedPipeW must fail due to FILE_FLAG_FIRST_PIPE_INSTANCE"
    );

    //    (b) Even with nMaxInstances=2 and WITHOUT FILE_FLAG_FIRST_PIPE_INSTANCE, THERMAL_BROKER_PIPE_SDDL
    //        (0x0012019B for IU) denies FILE_CREATE_PIPE_INSTANCE at SeAccessCheck with ERROR_ACCESS_DENIED (5).
    let sddl_w: Vec<u16> = THERMAL_BROKER_PIPE_SDDL
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut psd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_w.as_ptr()),
            SDDL_REVISION_1,
            &mut psd,
            None,
        )
    }
    .expect("parse THERMAL_BROKER_PIPE_SDDL");
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: psd.0,
        bInheritHandle: false.into(),
    };
    let pipe_nmax2 = format!(r"\\.\pipe\pcdx_exp_broker_sec_dacl2_{self_pid}");
    let pipe_nmax2_w: Vec<u16> = pipe_nmax2
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let h1 = unsafe {
        CreateNamedPipeW(
            PCWSTR(pipe_nmax2_w.as_ptr()),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            2,
            64,
            32,
            250,
            Some(&sa),
        )
    };
    unsafe {
        let _ = LocalFree(HLOCAL(psd.0));
    }
    assert_ne!(h1, INVALID_HANDLE_VALUE, "initial nMax=2 pipe must bind");

    let h2 = unsafe {
        CreateNamedPipeW(
            PCWSTR(pipe_nmax2_w.as_ptr()),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            2,
            64,
            32,
            250,
            None,
        )
    };
    let h2_err = unsafe { GetLastError() };
    if !is_process_elevated() {
        assert_eq!(
            h2, INVALID_HANDLE_VALUE,
            "Standard-user 2nd CreateNamedPipeW MUST fail without FILE_CREATE_PIPE_INSTANCE"
        );
        assert_eq!(
            h2_err, ERROR_ACCESS_DENIED,
            "Expected ERROR_ACCESS_DENIED (5), got {h2_err:?}"
        );
    } else if h2 != INVALID_HANDLE_VALUE {
        unsafe {
            let _ = CloseHandle(h2);
        }
    }
    unsafe {
        let _ = CloseHandle(h1);
    }

    // 2. Slowloris anti-deadlock check: client sends request and NEVER reads for 1200ms.
    //    Server must disconnect in <= ~150ms (no FlushFileBuffers hang!) and serve the next honest client.
    let pipe_slow = format!(r"\\.\pipe\pcdx_exp_broker_sec_slowloris_{self_pid}");
    let slow_srv = HardenedBrokerPipeServer::bind(&pipe_slow, self_exe_name, true)
        .expect("bind Slowloris test pipe");

    let srv_thread = std::thread::spawn(move || -> Duration {
        let mut handled = 0usize;
        let mut first_post_handler_elapsed = Duration::from_secs(99);
        let deadline = Instant::now() + Duration::from_secs(5);
        while handled < 2 && Instant::now() < deadline {
            let ran_at = Arc::new(Mutex::new(None::<Instant>));
            let ran_at_cb = Arc::clone(&ran_at);
            let res = slow_srv.accept_one_request(250, |_client, req| {
                if handled == 0 {
                    *ran_at_cb.lock().unwrap() = Some(Instant::now());
                }
                let ts_ms = chrono::Utc::now().timestamp_millis();
                match req.opcode {
                    BrokerOpcode::ReadSnapshot => {
                        let s = IntelDtsSample {
                            temp_c: 52.0,
                            tj_max_c: 100,
                            tcc_offset_c: 0,
                            digital_readout_delta_c: 48,
                            thermal_throttle_active: false,
                            prochot_active: false,
                            msr_source: MSR_IA32_PACKAGE_THERM_STATUS,
                        };
                        BrokerResponse::from_dts_sample(
                            req.seq,
                            req.client_nonce,
                            &s,
                            5,
                            0x0002_0200,
                            ts_ms,
                        )
                    }
                    BrokerOpcode::ReleaseClient => BrokerResponse::status_only(
                        HelperStatusCode::ShuttingDown,
                        req.seq,
                        req.client_nonce,
                        ts_ms,
                    ),
                }
            });
            if matches!(res, Ok(true)) {
                if handled == 0 {
                    if let Some(t) = *ran_at.lock().unwrap() {
                        first_post_handler_elapsed = t.elapsed();
                    }
                }
                handled += 1;
            }
        }
        assert_eq!(handled, 2, "Expected both Slowloris and honest requests");
        first_post_handler_elapsed
    });

    let slow_pipe_name = pipe_slow.clone();
    let slowloris_sent = Arc::new(AtomicBool::new(false));
    let slowloris_sent_bg = Arc::clone(&slowloris_sent);
    let slowloris_thread = std::thread::spawn(move || {
        let slow_w: Vec<u16> = slow_pipe_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let h = unsafe {
            CreateFileW(
                PCWSTR(slow_w.as_ptr()),
                BROKER_PIPE_CLIENT_DESIRED_ACCESS,
                FILE_SHARE_MODE(0),
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(
                    FILE_ATTRIBUTE_NORMAL.0 | SECURITY_SQOS_PRESENT.0 | SECURITY_ANONYMOUS.0,
                ),
                None,
            )
        }
        .expect("Slowloris connects with valid client access mask");

        let req = BrokerRequest {
            opcode: BrokerOpcode::ReadSnapshot,
            seq: 1,
            client_nonce: [0xAB; 16],
        }
        .encode();
        let mut written = 0u32;
        unsafe { WriteFile(h, Some(&req), Some(&mut written), None) }
            .expect("Slowloris writes 32B request");
        assert_eq!(written as usize, BROKER_REQUEST_BYTES);
        slowloris_sent_bg.store(true, Ordering::SeqCst);

        // Intentionally refuse to ReadFile for 1200ms while holding pipe handle open.
        std::thread::sleep(Duration::from_millis(1200));
        unsafe {
            let _ = CloseHandle(h);
        }
    });

    let wait_deadline = Instant::now() + Duration::from_secs(2);
    while !slowloris_sent.load(Ordering::SeqCst) && Instant::now() < wait_deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        slowloris_sent.load(Ordering::SeqCst),
        "Slowloris client did not send request in time"
    );

    // Honest client immediately polls AFTER Slowloris stalls; must succeed without waiting 1200ms!
    let mut honest = ThermalBrokerClient::from_loopback_for_test(pipe_slow, self_pid);
    let honest_resp = honest
        .poll_snapshot()
        .expect("Honest client succeeds despite Slowloris peer");
    assert_eq!(honest_resp.status, HelperStatusCode::Ok);
    assert_eq!(honest_resp.to_dts_sample().unwrap().temp_c, 52.0);
    std::mem::forget(honest);

    let first_req_elapsed = srv_thread.join().expect("Slowloris server thread joined");
    assert!(
        first_req_elapsed < Duration::from_millis(600),
        "Slowloris request blocked server for {first_req_elapsed:?} (expected < 600ms)"
    );
    slowloris_thread.join().expect("Slowloris client joined");
}

#[test]
fn exp_installer_auto_config_fresh_upgrade_preservation_and_disable() {
    let unique = format!(
        "pcdx_broker_cfg_test_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let root = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&root).expect("create temp dir");

    // 1. Default no-driver baseline: broker is OFF by default!
    let defaults = AppSettings::default();
    assert!(!defaults.native_thermal_broker_enabled);
    assert!(!defaults.allows_native_thermal_broker());

    // 2. Fresh empty install dir + authorized opt-in -> sets native_thermal_broker_enabled=true automatically
    let fresh_dir = root.join("fresh");
    let fresh_cfg = AppSettings::configure_authorized_thermal_broker_in_dir(&fresh_dir, true)
        .expect("fresh broker opt-in config succeeds");
    assert!(fresh_cfg.native_cpu_temp_enabled);
    assert!(fresh_cfg.native_thermal_broker_enabled);
    assert!(fresh_cfg.allows_native_thermal_broker());
    let raw_fresh =
        std::fs::read_to_string(fresh_dir.join("settings.json")).expect("read fresh settings");
    let reloaded_fresh = AppSettings::from_json_str_with_report(&raw_fresh).settings;
    assert!(reloaded_fresh.allows_native_thermal_broker());

    // 3. Upgrade / existing user settings.json with UTF-8 BOM, custom preferences, and unknown JSON keys:
    //    applying broker opt-in MUST preserve every single unrelated field verbatim!
    let upgrade_dir = root.join("upgrade");
    std::fs::create_dir_all(&upgrade_dir).expect("create upgrade dir");
    let seeded_json = concat!(
        "\u{FEFF}{\n",
        "  \"mode\": \"Eco\",\n",
        "  \"language\": \"Arabic\",\n",
        "  \"view_mode\": \"Advanced\",\n",
        "  \"retention_hours\": 120,\n",
        "  \"ui_scale\": 1.25,\n",
        "  \"hwinfo_cpu_temp_enabled\": false,\n",
        "  \"presentmon_exe_path\": \"C:\\\\Tools\\\\PresentMon.exe\",\n",
        "  \"network_ping_target\": \"8.8.8.8\",\n",
        "  \"smart_auto_capture_enabled\": true,\n",
        "  \"future_user_pref\": \"preserve_me\"\n",
        "}\n"
    );
    std::fs::write(upgrade_dir.join("settings.json"), seeded_json).expect("write seeded settings");

    let merged = AppSettings::configure_authorized_thermal_broker_in_dir(&upgrade_dir, true)
        .expect("upgrade merge succeeds");
    assert!(merged.native_cpu_temp_enabled);
    assert!(merged.native_thermal_broker_enabled);
    assert!(merged.allows_native_thermal_broker());
    assert_eq!(merged.language, pc_detective_x::settings::Language::Arabic);
    assert_eq!(merged.mode, pc_detective_x::settings::PerformanceMode::Eco);
    assert_eq!(
        merged.view_mode,
        pc_detective_x::settings::UiViewMode::Advanced
    );
    assert_eq!(merged.retention_hours, 120);
    assert!((merged.ui_scale - 1.25).abs() < 0.001);
    assert!(!merged.hwinfo_cpu_temp_enabled);
    assert_eq!(merged.presentmon_exe_path, r"C:\Tools\PresentMon.exe");
    assert_eq!(merged.network_ping_target, "8.8.8.8");
    assert!(merged.smart_auto_capture_enabled);

    // Verify unknown JSON key survived intact across merge and re-parse!
    let merged_raw =
        std::fs::read_to_string(upgrade_dir.join("settings.json")).expect("read merged json");
    let val: serde_json::Value = serde_json::from_str(&merged_raw).expect("valid merged json");
    assert_eq!(
        val.get("future_user_pref").and_then(|v| v.as_str()),
        Some("preserve_me")
    );

    // 4. Simulated 1st launch -> 2nd launch persistence check
    let launch2 = AppSettings::from_json_str_with_report(&merged_raw).settings;
    assert!(launch2.allows_native_thermal_broker());
    assert_eq!(launch2.language, pc_detective_x::settings::Language::Arabic);
    assert!(!launch2.hwinfo_cpu_temp_enabled);

    // 5. Selective disable (during broker uninstall) flips ONLY native_thermal_broker_enabled=false
    let disabled = AppSettings::configure_authorized_thermal_broker_in_dir(&upgrade_dir, false)
        .expect("disable merge succeeds");
    assert!(!disabled.native_thermal_broker_enabled);
    assert!(!disabled.allows_native_thermal_broker());
    assert_eq!(
        disabled.language,
        pc_detective_x::settings::Language::Arabic
    );
    assert_eq!(disabled.retention_hours, 120);
    assert!(!disabled.hwinfo_cpu_temp_enabled);
    let disabled_raw =
        std::fs::read_to_string(upgrade_dir.join("settings.json")).expect("read disabled json");
    let disabled_val: serde_json::Value =
        serde_json::from_str(&disabled_raw).expect("valid disabled json");
    assert_eq!(
        disabled_val
            .get("future_user_pref")
            .and_then(|v| v.as_str()),
        Some("preserve_me")
    );

    // 6. Corrupt JSON input creates backup and safely enables opt-in without crashing
    let corrupt_dir = root.join("corrupt");
    std::fs::create_dir_all(&corrupt_dir).expect("create corrupt dir");
    std::fs::write(
        corrupt_dir.join("settings.json"),
        "{ \"language\": \"Arabic\", \"retention_hours\": BROKEN",
    )
    .expect("write corrupt settings");
    let recovered = AppSettings::configure_authorized_thermal_broker_in_dir(&corrupt_dir, true)
        .expect("corrupt recovery merge succeeds");
    assert!(recovered.allows_native_thermal_broker());
    assert_eq!(
        recovered.language,
        pc_detective_x::settings::Language::Arabic
    );
    let has_backup = std::fs::read_dir(&corrupt_dir)
        .unwrap()
        .filter_map(Result::ok)
        .any(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("settings.json.corrupt_backup.")
        });
    assert!(has_backup, "Corrupt settings backup file must be created");

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn exp_installer_static_security_and_honest_disclosure_audit() {
    let iss = std::fs::read_to_string("installer/PCDetectiveX_ThermalBroker_Exp.iss")
        .expect("read experimental .iss");
    assert!(iss.contains("PrivilegesRequired=lowest"));
    assert!(iss.contains("MinVersion=10.0"));
    assert!(iss.contains("UsePreviousTasks=no"));
    assert!(iss.contains("CloseApplications=no"));
    assert!(iss.contains("Name: \"enablebroker\""));
    assert!(iss.contains("Flags: unchecked"));
    assert!(iss.contains("Enable automatic native CPU temperature monitoring"));
    assert!(iss.contains("ExpectedInstallTxSha256"));
    assert!(iss.contains("ExpectedUninstallTxSha256"));
    assert!(iss.contains("ExpectedBrokerExeSha256"));
    assert!(iss.contains("ExpectedManageScriptSha256"));
    assert!(iss.contains("ExpectedRollbackScriptSha256"));
    assert!(iss.contains("ExpectedIntelMsrSha256"));
    assert!(iss.contains("UninstallOwnedPawnIoOnlyPrompt"));
    assert!(iss.contains("GetSHA256OfFile"));
    assert!(iss.contains("--enable-authorized-thermal-broker"));
    assert!(iss.contains("--disable-thermal-broker-config"));
    assert!(iss.contains("broker_install_receipt.json"));
    assert!(iss.contains("-RespectOwnershipReceipt"));
    assert!(iss.contains("-BrokerOnly"));
    assert!(iss.contains("tx_status_"));
    assert!(iss.contains("tx_uninst_status_"));
    assert!(iss.contains("does NOT unload PawnIO"));
    assert!(iss.contains("BrokerConsentConfirmed"));
    assert!(iss.contains("WizardSilent"));
    assert!(iss.contains("SafeQuotedArg"));
    assert!(iss.contains(r"{sys}\WindowsPowerShell\v1.0\powershell.exe"));
    assert!(iss.contains("UninstallUacCancelled"));
    assert!(iss.contains("WINDOWS_10_11_CLEAN_ENVIRONMENT_CHECKLIST_V617.md"));
    assert!(iss.contains("eldenring.exe"));

    for src_path in [
        "src/main.rs",
        "src/bin/pcdx_thermal_broker.rs",
        "src/bin/pcdx_sensor_helper.rs",
    ] {
        let src = std::fs::read_to_string(src_path).expect("read entrypoint source");
        assert!(
            src.contains("SetDefaultDllDirectories")
                && src.contains("LOAD_LIBRARY_SEARCH_SYSTEM32"),
            "{src_path} must harden DLL search order with LOAD_LIBRARY_SEARCH_SYSTEM32"
        );
    }

    let app_rs = std::fs::read_to_string("src/app.rs").expect("read src/app.rs");
    assert!(app_rs.contains("does NOT unload PawnIO"));
    assert!(app_rs.contains("optional native driver (PawnIO) is not installed"));

    for doc_path in [
        "installer/INFO_BEFORE_BROKER_EN.txt",
        "installer/INFO_BEFORE_BROKER_AR.txt",
    ] {
        let doc = std::fs::read_to_string(doc_path).expect("read bilingual INFO_BEFORE");
        assert!(!doc.is_empty(), "{doc_path} must not be empty");
    }
    let en_doc = std::fs::read_to_string("installer/INFO_BEFORE_BROKER_EN.txt").unwrap();
    assert!(en_doc.contains("NOT driver-free"));
    assert!(en_doc.contains("does NOT unload PawnIO"));
    assert!(en_doc
        .contains("does NOT guarantee anti-cheat compatibility while PawnIO remains installed"));
    assert!(en_doc.contains("OFF by default"));

    let ar_doc = std::fs::read_to_string("installer/INFO_BEFORE_BROKER_AR.txt").unwrap();
    let ar_norm = ar_doc.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(ar_norm.contains("لا يضمن التوافق مع جميع أنظمة مضادات الغش"));
    assert!(ar_norm.contains("ولا يُلغي تحميل تعريف PawnIO نفسه"));
    assert!(ar_norm.contains("PawnIO"));

    let tx_install = std::fs::read_to_string("scripts/controlled_broker_install_tx.ps1").unwrap();
    assert!(tx_install.contains("broker_install_receipt.json"));
    assert!(tx_install.contains("PawnIoInstalledByPcdx"));
    assert!(tx_install.contains("PawnIoPreExisting"));
    assert!(tx_install.contains("ROLLBACK_UPGRADE_RESTORED"));
    assert!(tx_install.contains("tx_status_"));
    assert!(tx_install.contains("OWNERSHIP_RECEIPT_PENDING_REBOOT"));
    assert!(tx_install.contains("PendingReboot"));
    assert!(tx_install.contains(r"System32\WindowsPowerShell\v1.0\powershell.exe"));

    let tx_uninst = std::fs::read_to_string("scripts/controlled_broker_uninstall_tx.ps1").unwrap();
    assert!(tx_uninst.contains("SELECTIVE_REMOVAL_GUARD"));
    assert!(tx_uninst.contains("RespectOwnershipReceipt"));
    assert!(tx_uninst.contains("BrokerOnly"));
    assert!(tx_uninst.contains("tx_uninst_status_"));
    assert!(tx_uninst.contains("OWNERSHIP_RECEIPT_CLEARED_ON_3010"));
    assert!(tx_uninst.contains("PCDetectiveX_617_EXP_RC2_STAGE"));
    assert!(tx_uninst.contains(r"System32\WindowsPowerShell\v1.0\powershell.exe"));

    let checklist_doc =
        std::fs::read_to_string("docs/WINDOWS_10_11_CLEAN_ENVIRONMENT_CHECKLIST_V617.md")
            .expect("read Windows 10/11 clean environment checklist");
    assert!(checklist_doc.contains("Windows 10") && checklist_doc.contains("Windows 11"));
    assert!(checklist_doc.contains("does NOT unload `PawnIO` itself"));

    let native_doc = std::fs::read_to_string("docs/NATIVE_CPU_SENSOR_AND_ANTICHEAT.md")
        .expect("read NATIVE_CPU_SENSOR_AND_ANTICHEAT.md");
    assert!(native_doc.contains("PcdxThermalBroker"));
    assert!(native_doc.contains("does NOT unload `PawnIO` itself"));

    assert!(iss.contains("6.17.0-exp-rc3"));
    assert!(iss.contains("6.17.0.3"));
    assert!(iss.contains(
        r#"JsonValueStartsWith(string(StatusAnsi), 'TxNonce', '"' + TxNonce + '"') and (JsonValueStartsWith(string(StatusAnsi), 'ExitCode', '3010')"#
    ));

    assert!(tx_install.contains("Assert-AdminOwnedAuditFile"));
    assert!(tx_install.contains("DEMAND_START"));
    assert!(tx_install.contains("UNRESTRICTED"));
    assert!(tx_install.contains(r"\(A;;RPWPLC;;;IU\)"));
    assert!(!tx_install.contains(r"C:\Program Files\PC Detective X Thermal Broker"));

    assert!(tx_uninst.contains("Assert-AdminOwnedAuditFile"));
    assert!(tx_uninst.contains("Get-SecuritySnapshotText"));
    assert!(tx_uninst.contains("Post-Uninstall Security"));

    let packager = std::fs::read_to_string("scripts/package_exp_broker_installer.ps1")
        .expect("read package_exp_broker_installer.ps1");
    assert!(packager.contains("617_exp_rc2_stage"));
    assert!(packager.contains("6.17.0-exp-rc3"));
    assert!(packager.contains("ParseFile"));
    assert!(packager.contains(r"PrivilegesRequired\s*=\s*admin"));

    let post_gaming = std::fs::read_to_string("scripts/run_rc3_post_gaming_validation.ps1")
        .expect("read run_rc3_post_gaming_validation.ps1");
    assert!(post_gaming.contains("GAMING_SAFE_ABORT"));
    assert!(post_gaming.contains("TASKS=\"enablebroker\""));
}

#[test]
fn exp_broker_malformed_ipc_stalled_server_abrupt_exit_and_partial_install_resilience() {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, ERROR_PIPE_BUSY, INVALID_HANDLE_VALUE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL, FILE_FLAGS_AND_ATTRIBUTES,
        FILE_FLAG_OVERLAPPED, FILE_SHARE_MODE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
        SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT,
    };
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, WaitNamedPipeW,
        PIPE_READMODE_MESSAGE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_MESSAGE, PIPE_WAIT,
    };

    // 1. Out-of-range / disallowed MSR fields in BrokerResponse must be rejected cleanly
    let valid_sample = IntelDtsSample {
        temp_c: 53.0,
        tj_max_c: 100,
        tcc_offset_c: 0,
        digital_readout_delta_c: 47,
        thermal_throttle_active: false,
        prochot_active: false,
        msr_source: MSR_IA32_PACKAGE_THERM_STATUS,
    };
    let nonce = [0x24u8; 16];
    let mut bad_msr = BrokerResponse::from_dts_sample(1, nonce, &valid_sample, 10, 0x0002_0200, 1);
    bad_msr.msr_source = 0x0000_0999; // disallowed arbitrary MSR
    assert!(bad_msr.to_dts_sample().is_none());

    let mut bad_tj_low =
        BrokerResponse::from_dts_sample(1, nonce, &valid_sample, 10, 0x0002_0200, 1);
    bad_tj_low.tj_max_c = 10;
    assert!(bad_tj_low.to_dts_sample().is_none());

    let mut bad_temp = BrokerResponse::from_dts_sample(1, nonce, &valid_sample, 10, 0x0002_0200, 1);
    bad_temp.temp_milli_c = 250_000;
    assert!(bad_temp.to_dts_sample().is_none());

    // 2. Real loopback server rejects 5 malformed client payloads, then still serves honest client #6
    let self_pid = std::process::id();
    let self_exe = std::env::current_exe().expect("current_exe");
    let self_exe_name = self_exe
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap()
        .to_string();
    let mal_pipe = format!(r"\\.\pipe\pcdx_exp_broker_malformed_{self_pid}");
    let srv = HardenedBrokerPipeServer::bind(&mal_pipe, self_exe_name, false)
        .expect("bind malformed test pipe");
    let srv_thread = std::thread::spawn(move || {
        let mut served_valid = false;
        let deadline = Instant::now() + Duration::from_secs(5);
        while !served_valid && Instant::now() < deadline {
            if let Ok(true) = srv.accept_one_request(400, |_c, req| {
                served_valid = true;
                BrokerResponse::from_dts_sample(
                    req.seq,
                    req.client_nonce,
                    &valid_sample,
                    5,
                    0x0002_0200,
                    1_760_000_000_000,
                )
            }) {}
        }
        assert!(
            served_valid,
            "Honest client must still be served after malformed frames"
        );
    });

    let mal_w: Vec<u16> = mal_pipe.encode_utf16().chain(std::iter::once(0)).collect();
    let mut bad_payloads: Vec<Vec<u8>> = Vec::new();
    bad_payloads.push(b"BAD!bad_magic_header_32bytes_000".to_vec());
    let mut wrong_ver = [0u8; BROKER_REQUEST_BYTES];
    wrong_ver[0..4].copy_from_slice(b"PCDB");
    wrong_ver[4..6].copy_from_slice(&99u16.to_le_bytes());
    bad_payloads.push(wrong_ver.to_vec());
    bad_payloads.push(vec![0u8; 16]); // truncated 16B
    let mut bad_res = BrokerRequest {
        opcode: BrokerOpcode::ReadSnapshot,
        seq: 1,
        client_nonce: nonce,
    }
    .encode();
    bad_res[13] = 0x7F; // reserved byte smuggling
    bad_payloads.push(bad_res.to_vec());
    let mut bad_op = BrokerRequest {
        opcode: BrokerOpcode::ReadSnapshot,
        seq: 1,
        client_nonce: nonce,
    }
    .encode();
    bad_op[6..8].copy_from_slice(&77u16.to_le_bytes());
    bad_payloads.push(bad_op.to_vec());

    for payload in bad_payloads {
        let mut h_opt = None;
        for _ in 0..10 {
            match unsafe {
                CreateFileW(
                    PCWSTR(mal_w.as_ptr()),
                    BROKER_PIPE_CLIENT_DESIRED_ACCESS,
                    FILE_SHARE_MODE(0),
                    None,
                    OPEN_EXISTING,
                    FILE_FLAGS_AND_ATTRIBUTES(
                        FILE_ATTRIBUTE_NORMAL.0 | SECURITY_SQOS_PRESENT.0 | SECURITY_ANONYMOUS.0,
                    ),
                    None,
                )
            } {
                Ok(handle) => {
                    h_opt = Some(handle);
                    break;
                }
                Err(err) if err.code() == ERROR_PIPE_BUSY.to_hresult() => {
                    let _ = unsafe { WaitNamedPipeW(PCWSTR(mal_w.as_ptr()), 250) };
                }
                Err(err) => panic!("unexpected connect error sending malformed frame: {err:?}"),
            }
        }
        let h = h_opt.expect("connect to send malformed frame");
        let mut written = 0u32;
        let _ = unsafe { WriteFile(h, Some(&payload), Some(&mut written), None) };
        unsafe {
            let _ = CloseHandle(h);
        }
    }

    let mut good = ThermalBrokerClient::from_loopback_for_test(mal_pipe, self_pid);
    let ok_resp = good
        .poll_snapshot()
        .expect("honest poll succeeds after malformed frames");
    assert_eq!(ok_resp.to_dts_sample().unwrap().temp_c, 53.0);
    std::mem::forget(good);
    srv_thread.join().expect("malformed test server joined");

    // 3. Stalled broker server test: client overlapped timeout fires within < 950 ms (no collector hang!)
    let stall_pipe = format!(r"\\.\pipe\pcdx_exp_broker_stall_{self_pid}");
    let stall_w: Vec<u16> = stall_pipe
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let stall_srv = std::thread::spawn(move || {
        let h_srv = unsafe {
            CreateNamedPipeW(
                PCWSTR(stall_w.as_ptr()),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                BROKER_RESPONSE_BYTES as u32,
                BROKER_REQUEST_BYTES as u32,
                250,
                None,
            )
        };
        assert_ne!(h_srv, INVALID_HANDLE_VALUE);
        let _ = unsafe { ConnectNamedPipe(h_srv, None) };
        let mut req = [0u8; BROKER_REQUEST_BYTES];
        let mut read = 0u32;
        let _ = unsafe { ReadFile(h_srv, Some(&mut req), Some(&mut read), None) };
        // Deliberately stall longer than client's 500ms overlapped read timeout without writing response
        std::thread::sleep(Duration::from_millis(1200));
        unsafe {
            let _ = DisconnectNamedPipe(h_srv);
            let _ = CloseHandle(h_srv);
        }
    });
    std::thread::sleep(Duration::from_millis(60));
    let mut stalled_client = ThermalBrokerClient::from_loopback_for_test(stall_pipe, self_pid);
    let t0 = Instant::now();
    let stall_res = stalled_client.poll_snapshot();
    let elapsed = t0.elapsed();
    assert!(
        matches!(stall_res, Err(ThermalBrokerError::PipeIo(_))),
        "Expected bounded PipeIo timeout on stalled server, got {stall_res:?}"
    );
    assert!(
        elapsed < Duration::from_millis(1000),
        "Stalled broker blocked client for {elapsed:?} (expected < 1000 ms)"
    );
    std::mem::forget(stalled_client);
    stall_srv.join().expect("stalled server joined");

    // 4. Abrupt service termination test: server disconnects immediately mid-transaction -> clean Err(PipeIo)
    let drop_pipe = format!(r"\\.\pipe\pcdx_exp_broker_drop_{self_pid}");
    let drop_w: Vec<u16> = drop_pipe.encode_utf16().chain(std::iter::once(0)).collect();
    let drop_srv = std::thread::spawn(move || {
        let h_srv = unsafe {
            CreateNamedPipeW(
                PCWSTR(drop_w.as_ptr()),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                BROKER_RESPONSE_BYTES as u32,
                BROKER_REQUEST_BYTES as u32,
                250,
                None,
            )
        };
        assert_ne!(h_srv, INVALID_HANDLE_VALUE);
        let _ = unsafe { ConnectNamedPipe(h_srv, None) };
        let mut req = [0u8; BROKER_REQUEST_BYTES];
        let mut read = 0u32;
        let _ = unsafe { ReadFile(h_srv, Some(&mut req), Some(&mut read), None) };
        unsafe {
            let _ = DisconnectNamedPipe(h_srv);
            let _ = CloseHandle(h_srv);
        }
    });
    std::thread::sleep(Duration::from_millis(60));
    let mut drop_client = ThermalBrokerClient::from_loopback_for_test(drop_pipe, self_pid);
    let drop_res = drop_client.poll_snapshot();
    assert!(
        matches!(drop_res, Err(ThermalBrokerError::PipeIo(_))),
        "Expected clean PipeIo on abrupt server drop, got {drop_res:?}"
    );
    std::mem::forget(drop_client);
    drop_srv.join().expect("drop server joined");

    // 5. Missing / tampered IntelMSR.bin partial-install failure checks (zero driver mutation)
    let tmp_base = std::env::temp_dir().join(format!("pcdx_partial_test_{self_pid}"));
    let _ = std::fs::create_dir_all(&tmp_base);
    let missing_mod = tmp_base.join("missing_IntelMSR.bin");
    let fake_dll = tmp_base.join("PawnIOLib.dll");
    let res_missing = PawnIoIntelMsrClient::open_verified(&fake_dll, &missing_mod, None);
    assert!(matches!(
        res_missing,
        Err(NativeCpuSensorError::ModuleLoadFailed(_))
    ));

    let bad_mod = tmp_base.join("tampered_IntelMSR.bin");
    std::fs::write(&bad_mod, b"NOT_A_VALID_PAWNIO_MODULE").expect("write dummy module");
    let res_tamper = PawnIoIntelMsrClient::open_verified(
        &fake_dll,
        &bad_mod,
        Some("30A5A302283DE1E080DFEE99E686ECA91D7E53E911095CB91A320FB961F1CE12"),
    );
    assert!(matches!(
        res_tamper,
        Err(NativeCpuSensorError::ModuleHashMismatch { .. })
    ));
    let _ = std::fs::remove_dir_all(&tmp_base);
}

#[test]
fn exp_hardening_edge_cases_config_helper_bounds_and_bilingual_ui() {
    use pc_detective_x::app::PcDetectiveApp;
    use pc_detective_x::collectors::{GpuTelemetry, SelfResourceMetrics, TelemetryFrame};
    use pc_detective_x::settings::Language;
    use pc_detective_x::storage::TelemetryStore;
    use pc_detective_x::ui::ScreenTab;
    use pc_detective_x::windows::hwinfo_shm::{HwinfoProviderState, HwinfoStatusSnapshot};
    use pc_detective_x::windows::native_cpu_sensor::{
        CpuThermalCapabilities, NativeCpuSensorStatusSnapshot, PawnIoEnvironmentInfo,
    };
    use pc_detective_x::windows::native_helper_ipc::HelperThermalSnapshot;
    use pc_detective_x::windows::{HardwareInventory, SourcedMetric, SystemMemoryDetails};
    use std::sync::Arc;

    // 1. Disabling broker config when %LOCALAPPDATA%\PCDetectiveX\data\settings.json does NOT exist
    //    must return Ok AND must NOT create phantom directories or settings.json.
    let tmp_root = std::env::temp_dir().join(format!(
        "pcdx_hardening_edge_{}",
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(1)
    ));
    let _ = std::fs::remove_dir_all(&tmp_root);
    let missing_data_dir = tmp_root.join("never_created_data");
    let dis_res = AppSettings::configure_authorized_thermal_broker_in_dir(&missing_data_dir, false)
        .expect("disable on missing dir succeeds");
    assert!(!dis_res.native_thermal_broker_enabled);
    assert!(
        !missing_data_dir.exists(),
        "Phantom data directory must NOT be created during uninstall disable"
    );
    assert!(
        !missing_data_dir.join("settings.json").exists(),
        "Phantom settings.json must NOT be created during uninstall disable"
    );

    // 2. HelperThermalSnapshot::to_dts_sample() bounds parity with BrokerResponse::to_dts_sample()
    let valid_sample = IntelDtsSample {
        temp_c: 52.0,
        tj_max_c: 100,
        tcc_offset_c: 0,
        digital_readout_delta_c: 48,
        thermal_throttle_active: false,
        prochot_active: false,
        msr_source: MSR_IA32_PACKAGE_THERM_STATUS,
    };
    let valid_snap = HelperThermalSnapshot::from_dts_sample(&valid_sample, 8, 0x0002_0200, 1, 1);
    assert_eq!(valid_snap.to_dts_sample(), Some(valid_sample.clone()));

    let mut bad_tj_low = valid_snap.clone();
    bad_tj_low.tj_max_c = 10;
    assert!(bad_tj_low.to_dts_sample().is_none());

    let mut bad_tj_high = valid_snap.clone();
    bad_tj_high.tj_max_c = 200;
    assert!(bad_tj_high.to_dts_sample().is_none());

    let mut bad_msr = valid_snap.clone();
    bad_msr.msr_source = 0x0000_0999;
    assert!(bad_msr.to_dts_sample().is_none());

    let mut zero_msr = valid_snap;
    zero_msr.msr_source = 0;
    assert_eq!(
        zero_msr.to_dts_sample().map(|s| s.msr_source),
        Some(MSR_IA32_PACKAGE_THERM_STATUS)
    );

    // 3. Headless software egui render across EN/AR & 3 tabs for new broker/residual/error/AMD UI states
    std::fs::create_dir_all(&tmp_root).expect("create test root");
    let db_path = tmp_root.join("telemetry.redb");
    let store = Arc::new(TelemetryStore::open(&db_path).expect("open temp store"));
    let now_ms = chrono::Utc::now().timestamp_millis();

    let build_frame = |cpu_temp: SourcedMetric<f32>| TelemetryFrame {
        timestamp_unix_ms: now_ms,
        uptime_secs: 7_200,
        cpu_total_pct: 25.0,
        cpu_per_core_pct: vec![20.0; 16],
        cpu_frequency_mhz: 5_200,
        cpu_temp_c: cpu_temp,
        gpu: GpuTelemetry {
            model_name: "Test DXGI Adapter".into(),
            utilization_pct: SourcedMetric::unavailable(SensorAvailability::ApiUnavailable, "DXGI"),
            temperature_c: SourcedMetric::unavailable(SensorAvailability::ApiUnavailable, "DXGI"),
            vram_used_mb: SourcedMetric::available(2_048, "DXGI"),
            dxgi_process_vram_mb: SourcedMetric::unavailable(
                SensorAvailability::ApiUnavailable,
                "DXGI",
            ),
            vram_total_mb: SourcedMetric::available(16_384, "DXGI"),
            power_draw_w: SourcedMetric::unavailable(SensorAvailability::ApiUnavailable, "DXGI"),
            core_clock_mhz: SourcedMetric::unavailable(SensorAvailability::ApiUnavailable, "DXGI"),
        },
        memory: SystemMemoryDetails {
            total_physical_mb: 32_768,
            available_physical_mb: 16_384,
            in_use_physical_mb: 16_384,
            standby_cached_mb: SourcedMetric::available(4_096, "Win32"),
            commit_total_mb: SourcedMetric::available(18_000, "Win32"),
            commit_limit_mb: SourcedMetric::available(36_000, "Win32"),
            page_faults_per_sec: SourcedMetric::available(100.0, "Win32"),
        },
        disk_total_read_mbps: 0.5,
        disk_total_write_mbps: 0.2,
        top_processes: Vec::new(),
        storage_health: Vec::new(),
        self_overhead: SelfResourceMetrics {
            app_cpu_pct: 0.1,
            app_working_set_mb: 150.0,
            app_private_mb: 180.0,
            db_size_kb: 1024,
            db_writes_total: 1,
            collection_duration_us: 300,
            blackbox_records_total: 5,
            blackbox_session_records: 5,
            blackbox_session_start_ms: now_ms - 30_000,
            blackbox_last_sample_ms: now_ms,
        },
    };

    let inventory = HardwareInventory {
        hostname: "TEST-HOST".into(),
        os_version: "Windows 11 Pro".into(),
        cpu_brand: "Intel Core i9-14900KF".into(),
        physical_cores: 24,
        logical_cores: 32,
        motherboard_vendor: "ASUSTeK".into(),
        motherboard_product: "PRIME".into(),
        bios_version: "1825".into(),
        bios_release_date: "2025-10-01".into(),
        is_elevated_admin: false,
    };

    let intel_caps = CpuThermalCapabilities {
        vendor_id: "GenuineIntel".into(),
        is_intel: true,
        supports_core_dts: true,
        supports_package_dts: true,
        supports_tm2: true,
    };
    let amd_caps = CpuThermalCapabilities {
        vendor_id: "AuthenticAMD".into(),
        is_intel: false,
        supports_core_dts: false,
        supports_package_dts: false,
        supports_tm2: false,
    };
    let hwinfo_stopped = HwinfoStatusSnapshot {
        state: HwinfoProviderState::NotRunningOrSharedMemoryDisabled,
        ..Default::default()
    };

    let cases: Vec<(TelemetryFrame, NativeCpuSensorStatusSnapshot, bool)> = vec![
        (
            build_frame(SourcedMetric::available_owned(
                52.0,
                "Native Intel DTS (Thermal Broker) (0x1B1, TjMax=100°C)".into(),
            )),
            NativeCpuSensorStatusSnapshot {
                state: NativeCpuSensorState::Connected,
                cpu_caps: intel_caps.clone(),
                sample: Some(valid_sample),
                detail: "Live Thermal Broker".into(),
                pawnio_version: Some(0x0002_0200),
                broker_installed: true,
                broker_active: true,
                last_read_latency_us: Some(9),
                ..Default::default()
            },
            true,
        ),
        (
            build_frame(SourcedMetric::unavailable(
                SensorAvailability::KernelDriverRequired,
                "Native Intel DTS (PawnIO stopped)",
            )),
            NativeCpuSensorStatusSnapshot {
                state: NativeCpuSensorState::DriverNotInstalled,
                cpu_caps: intel_caps.clone(),
                env: PawnIoEnvironmentInfo {
                    has_residual_stopped_driver: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            false,
        ),
        (
            build_frame(SourcedMetric::unavailable(
                SensorAvailability::AdminPrivilegeRequired,
                "Native Intel DTS (Broker Reconnecting)",
            )),
            NativeCpuSensorStatusSnapshot {
                state: NativeCpuSensorState::AdminPrivilegeRequired,
                cpu_caps: intel_caps.clone(),
                broker_installed: true,
                ..Default::default()
            },
            true,
        ),
        (
            build_frame(SourcedMetric::unavailable(
                SensorAvailability::TemporarilyUnavailable,
                "Native Intel DTS (Broker Permission Error)",
            )),
            NativeCpuSensorStatusSnapshot {
                state: NativeCpuSensorState::Error,
                cpu_caps: intel_caps.clone(),
                broker_installed: true,
                detail: "Demand-start broker permission denied".into(),
                ..Default::default()
            },
            true,
        ),
        (
            build_frame(SourcedMetric::unavailable(
                SensorAvailability::KernelDriverRequired,
                "Native Intel DTS (PawnIO not installed)",
            )),
            NativeCpuSensorStatusSnapshot {
                state: NativeCpuSensorState::DriverNotInstalled,
                cpu_caps: intel_caps,
                broker_installed: false,
                ..Default::default()
            },
            true,
        ),
        (
            build_frame(SourcedMetric::unavailable(
                SensorAvailability::UnsupportedByHardware,
                "Native Intel DTS",
            )),
            NativeCpuSensorStatusSnapshot {
                state: NativeCpuSensorState::UnsupportedCpu,
                cpu_caps: amd_caps,
                ..Default::default()
            },
            false,
        ),
    ];

    for (frame, nat_status, broker_pref) in cases {
        for lang in [Language::English, Language::Arabic] {
            let settings = AppSettings {
                language: lang,
                native_thermal_broker_enabled: broker_pref,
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
            app.set_native_cpu_status_for_test(nat_status.clone());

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
                    "Expected rendered UI shapes for {:?} / {tab:?} / {lang:?}",
                    nat_status.state
                );
            }
        }
    }

    drop(store);
    let _ = std::fs::remove_dir_all(&tmp_root);
}

#[test]
fn exp_broker_session_nonce_rotation_and_rate_limit_preservation() {
    let t0 = Instant::now();
    let mut reg =
        BrokerClientRegistry::new(t0, Duration::from_secs(15), Duration::from_millis(100));
    let pid = 4242u32;
    let creation = 999_999u64;
    let nonce_1 = [0x11u8; 16];
    let nonce_2 = [0x22u8; 16];
    let nonce_3 = [0x33u8; 16];

    // 1. Initial client connection with non-zero nonce and seq == 1 allows fresh sample
    assert_eq!(
        reg.authorize_session_request(pid, creation, nonce_1, BrokerOpcode::ReadSnapshot, 1, t0),
        Ok(true)
    );

    // 2. Reconnect rotation with a new non-zero nonce and seq == 1 for the same (pid, creation_time)
    //    within min_poll_interval succeeds cleanly WITHOUT returning Unauthorized, while preserving rate limit.
    let t_rot = t0 + Duration::from_millis(20);
    assert_eq!(
        reg.authorize_session_request(pid, creation, nonce_2, BrokerOpcode::ReadSnapshot, 1, t_rot),
        Ok(false)
    );

    // 3. Advancing past min_poll_interval under rotated nonce_2 allows fresh read cleanly
    let t_next = t0 + Duration::from_millis(120);
    assert_eq!(
        reg.authorize_session_request(
            pid,
            creation,
            nonce_2,
            BrokerOpcode::ReadSnapshot,
            2,
            t_next
        ),
        Ok(true)
    );

    // 4. Reject replay of seq <= last_seq under active nonce_2
    assert_eq!(
        reg.authorize_session_request(
            pid,
            creation,
            nonce_2,
            BrokerOpcode::ReadSnapshot,
            2,
            t0 + Duration::from_millis(250)
        ),
        Err(HelperStatusCode::Unauthorized)
    );

    // 5. Reject rotating onto a new nonce with seq != 1
    assert_eq!(
        reg.authorize_session_request(
            pid,
            creation,
            nonce_3,
            BrokerOpcode::ReadSnapshot,
            2,
            t0 + Duration::from_millis(260)
        ),
        Err(HelperStatusCode::Unauthorized)
    );

    // 6. Reject rotating back to an all-zero sentinel nonce
    assert_eq!(
        reg.authorize_session_request(
            pid,
            creation,
            [0u8; 16],
            BrokerOpcode::ReadSnapshot,
            1,
            t0 + Duration::from_millis(270)
        ),
        Err(HelperStatusCode::Unauthorized)
    );

    // 7. Reject ReleaseClient using stale nonce_1
    assert_eq!(
        reg.authorize_session_request(
            pid,
            creation,
            nonce_1,
            BrokerOpcode::ReleaseClient,
            3,
            t0 + Duration::from_millis(280)
        ),
        Err(HelperStatusCode::Unauthorized)
    );
    assert_eq!(reg.active_client_count(), 1);

    // 8. Accept ReleaseClient with active nonce_2 and monotonic seq, transitioning to AllClientsReleased
    assert_eq!(
        reg.authorize_session_request(
            pid,
            creation,
            nonce_2,
            BrokerOpcode::ReleaseClient,
            3,
            t0 + Duration::from_millis(300)
        ),
        Ok(true)
    );
    assert_eq!(reg.active_client_count(), 0);
    assert_eq!(
        reg.check_auto_stop(t0 + Duration::from_millis(301), false, false),
        Some(BrokerAutoStopReason::AllClientsReleased)
    );
}
