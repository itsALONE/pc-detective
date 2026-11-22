use pc_detective_x::settings::AppSettings;
use pc_detective_x::windows::emi_power::{
    compute_emi_power_watts, parse_emi_metadata_v2, select_verified_cpu_package_channel,
    WindowsEmiCpuPowerProvider, EMI_UNIT_PICOWATT_HOURS,
};
use pc_detective_x::windows::native_cpu_sensor::{
    IntelDtsSample, NativeCpuSensorState, NativeCpuTempProvider, MSR_IA32_PACKAGE_THERM_STATUS,
};
use pc_detective_x::windows::native_helper_ipc::HelperStatusCode;
use pc_detective_x::windows::thermal_broker_ipc::{
    is_admin_only_broker_install_path, query_broker_service_state, validate_broker_client_image,
    BrokerAutoStopReason, BrokerClientRegistry, BrokerOpcode, BrokerRequest, BrokerResponse,
    BrokerServiceState, ALLOWED_BROKER_CLIENT_EXE, BROKER_REQUEST_BYTES, BROKER_RESPONSE_BYTES,
    THERMAL_BROKER_PIPE_SDDL, THERMAL_BROKER_SERVICE_SDDL,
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

    // Reject reserved-byte smuggling (bytes 12..16 MUST be zero!)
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
    let resp_enc = resp.encode();
    assert_eq!(resp_enc.len(), BROKER_RESPONSE_BYTES);
    let resp_dec = BrokerResponse::decode(&resp_enc).expect("decode 64B response");
    assert_eq!(resp_dec, resp);
    assert_eq!(resp_dec.to_dts_sample().unwrap().temp_c, 54.0);

    // 2. Verify least-privilege SDDL strings: IU gets ONLY RPWPLC on service (NO DC/WD/WO/SD!) and GRGW on pipe
    assert!(THERMAL_BROKER_SERVICE_SDDL.contains("(A;;RPWPLC;;;IU)"));
    assert!(!THERMAL_BROKER_SERVICE_SDDL.contains("DC;;;IU"));
    assert!(!THERMAL_BROKER_SERVICE_SDDL.contains("WD;;;IU"));
    assert!(!THERMAL_BROKER_SERVICE_SDDL.contains("WO;;;IU"));
    assert!(!THERMAL_BROKER_SERVICE_SDDL.contains("SD;;;IU"));
    assert!(THERMAL_BROKER_PIPE_SDDL.contains("(A;;GRGW;;;IU)"));
    assert!(!THERMAL_BROKER_PIPE_SDDL.contains(";;;WD)")); // NEVER grant Everyone!

    // 3. Static source-code security audit on broker binary, IPC module, and service script
    for path in [
        "src/bin/pcdx_thermal_broker.rs",
        "src/windows/thermal_broker_ipc.rs",
    ] {
        let src = std::fs::read_to_string(path).expect("read broker source");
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

    let script = std::fs::read_to_string("scripts/manage_thermal_broker_service.ps1")
        .expect("read manage_thermal_broker_service.ps1");
    assert!(script.contains("start= demand"));
    assert!(script.contains("sidtype $ServiceName restricted"));
    assert!(script.contains("SeChangeNotifyPrivilege"));
    assert!(script.contains("(A;;RPWPLC;;;IU)"));
    assert!(!script.contains("start= auto"));
    assert!(script.contains("uninstall_pawnio_rollback.ps1"));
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

    // 2. Offline host check: broker service is NOT installed (strictly respecting offline dev mode)
    assert_eq!(
        query_broker_service_state(),
        BrokerServiceState::NotInstalled
    );

    // Provider with broker_opt_in=true never installs a service or touches PawnIO when absent
    let mut prov = NativeCpuTempProvider::new();
    let res = prov.poll_with_broker_opt_in(true, true, false);
    assert!(!res.status.broker_installed);
    assert!(!res.status.broker_active);
    let safe_res = prov.poll_with_broker_opt_in(true, true, true);
    assert_eq!(
        safe_res.status.state,
        NativeCpuSensorState::DisabledBySafeMode
    );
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
