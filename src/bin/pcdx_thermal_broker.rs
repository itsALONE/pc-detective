//! Experimental Demand-Start Windows Service (`PcdxThermalBroker`) for PC DETECTIVE X.
//!
//! Strict Security & Least-Privilege Guarantees:
//! - Runs ONLY when started on demand (`SERVICE_DEMAND_START`) by an explicitly opted-in user.
//! - Refuses to start as a service unless installed inside Administrator-only `%ProgramFiles%\PC Detective X Thermal Broker\`.
//! - Hardcodes read-only Intel architectural thermal MSRs `{0x1A2, 0x1B1, 0x19C}` via pinned signed
//!   `PawnIO.sys` + `PawnIOLib.dll` + `IntelMSR.bin` (`ioctl_read_msr` ONLY; ZERO MSR writes exist).
//! - Accepts ONLY fixed 32-byte IPC requests (`ReadSnapshot=1`, `ReleaseClient=2`) from verified
//!   interactive `pc-detective-x.exe` processes; rejects arbitrary MSRs, IOCTLs, writes, and file paths.
//! - Immediately closes `\\.\PawnIO` and stops itself (`SERVICE_STOPPED`) when:
//!   (a) the last `pc-detective-x.exe` sends `ReleaseClient`,
//!   (b) all connected `pc-detective-x.exe` processes exit/crash,
//!   (c) idle for `15` seconds with no active client,
//!   (d) ANY active game or anti-cheat process/kernel driver is detected, or
//!   (e) Windows SCM sends `SERVICE_CONTROL_STOP` / `SERVICE_CONTROL_SHUTDOWN`.

#![cfg_attr(not(debug_assertions), windows_subsystem = "console")]

use pc_detective_x::windows::native_cpu_sensor::{
    detect_cpu_thermal_capabilities, detect_pawnio_environment, ALLOWED_READONLY_THERMAL_MSRS,
};
use pc_detective_x::windows::native_helper_ipc::detect_active_games_or_anticheat_all;
use pc_detective_x::windows::thermal_broker_ipc::{
    inspect_current_process_token_posture, is_admin_only_broker_install_path,
    path_or_ancestors_have_reparse_point, query_broker_service_state,
    trusted_broker_intel_msr_path, ALLOWED_BROKER_CLIENT_EXE, BROKER_ALLOWED_PRIVILEGE,
    THERMAL_BROKER_IDLE_TIMEOUT_SECS, THERMAL_BROKER_MIN_POLL_INTERVAL_MS,
    THERMAL_BROKER_PIPE_NAME, THERMAL_BROKER_SERVICE_NAME,
};

fn print_self_check() {
    let caps = detect_cpu_thermal_capabilities();
    let env = detect_pawnio_environment();
    let svc_state = query_broker_service_state();
    let exe_path = std::env::current_exe().unwrap_or_default();
    let program_files = std::env::var_os("ProgramFiles")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Program Files"));
    let admin_dir_ok = is_admin_only_broker_install_path(&exe_path, &program_files);
    let exe_reparse = path_or_ancestors_have_reparse_point(&exe_path).unwrap_or(true);
    let pinned_mod_path = trusted_broker_intel_msr_path(&program_files);
    let token_posture = inspect_current_process_token_posture();
    let ac_blockers = detect_active_games_or_anticheat_all();

    println!("=== PC DETECTIVE X — EXPERIMENTAL DEMAND-START THERMAL BROKER SELF-CHECK ===");
    println!("Service Name     : {THERMAL_BROKER_SERVICE_NAME} (StartType=DemandStart)");
    println!(
        "Required SID/Priv: SERVICE_SID_TYPE_UNRESTRICTED (1) + {BROKER_ALLOWED_PRIVILEGE}-only (compatible with \\\\.\\PawnIO)"
    );
    match token_posture {
        Ok(posture) => println!(
            "Caller Token     : is_restricted={} | privilege_count={}",
            posture.is_restricted,
            posture.privileges.len()
        ),
        Err(err) => println!("Caller Token     : inspection error ({err})"),
    }
    println!("SCM State        : {svc_state:?}");
    println!("Broker EXE       : {}", exe_path.display());
    println!(
        "Admin-Only Path  : {admin_dir_ok} (reparse_point={exe_reparse}, required for --service mode)"
    );
    println!(
        "Pinned IntelMSR  : {} (exists={})",
        pinned_mod_path.display(),
        pinned_mod_path.is_file()
    );
    println!(
        "CPU CPUID        : vendor='{}' | is_intel={} | package_dts(0x1B1)={}",
        caps.vendor_id, caps.is_intel, caps.supports_package_dts
    );
    println!(
        "Read-Only MSRs   : {:X?} (zero write IOCTLs compiled)",
        ALLOWED_READONLY_THERMAL_MSRS
    );
    println!(
        "Allowed Client   : {ALLOWED_BROKER_CLIENT_EXE} (Interactive Session only, SQOS=Anonymous)"
    );
    println!("Named Pipe       : {THERMAL_BROKER_PIPE_NAME} (IU DACL=0x0012019B)");
    println!(
        "Idle Auto-Stop   : {THERMAL_BROKER_IDLE_TIMEOUT_SECS}s | Min Poll: {THERMAL_BROKER_MIN_POLL_INTERVAL_MS}ms"
    );
    println!(
        "PawnIO Status    : driver_sys_found={} | service_running={} | dll_found={}",
        env.driver_sys_path.is_some(),
        env.service_running,
        env.library_dll_path.is_some()
    );
    println!(
        "Game/AC Guard    : {}",
        if ac_blockers.is_empty() {
            "CLEAR".to_string()
        } else {
            format!("ACTIVE ({})", ac_blockers.join(", "))
        }
    );
    println!(
        "SELF-CHECK COMPLETE: strictly read-only inspection; no service registered and no driver opened."
    );
}

#[cfg(target_os = "windows")]
mod win_service {
    use super::*;
    use pc_detective_x::windows::native_cpu_sensor::{
        is_trusted_pawnio_sys_path, read_intel_package_temp_via_reader,
        trusted_official_pawnio_dll_path, verify_file_sha256, PawnIoIntelMsrClient,
        OFFICIAL_INTEL_MSR_BIN_SHA256, OFFICIAL_PAWNIO_LIB_DLL_SHA256,
        OFFICIAL_PAWNIO_SYS_AMD64_RESTRICTED_SHA256,
    };
    use pc_detective_x::windows::native_helper_ipc::HelperStatusCode;
    use pc_detective_x::windows::thermal_broker_ipc::{
        harden_and_verify_broker_process_token, is_broker_client_still_alive, BrokerClientRegistry,
        BrokerOpcode, BrokerResponse, HardenedBrokerPipeServer,
    };
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
    use std::time::{Duration, Instant};
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
        SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
        SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
        SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE, SERVICE_STOPPED,
        SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    };

    static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
    static STATUS_HANDLE: AtomicIsize = AtomicIsize::new(0);

    fn report_status(state: u32, win32_exit_code: u32, wait_hint_ms: u32) {
        let controls = if state == SERVICE_RUNNING.0 {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        };
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: SERVICE_STATUS_CURRENT_STATE(state),
            dwControlsAccepted: controls,
            dwWin32ExitCode: win32_exit_code,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: wait_hint_ms,
        };
        let raw = STATUS_HANDLE.load(Ordering::SeqCst);
        if raw != 0 {
            unsafe {
                let _ =
                    SetServiceStatus(SERVICE_STATUS_HANDLE(raw as *mut std::ffi::c_void), &status);
            }
        }
    }

    unsafe extern "system" fn service_ctrl_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut std::ffi::c_void,
        _context: *mut std::ffi::c_void,
    ) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                STOP_REQUESTED.store(true, Ordering::SeqCst);
                report_status(SERVICE_STOP_PENDING.0, 0, 2000);
                0
            }
            SERVICE_CONTROL_INTERROGATE => 0,
            _ => 120,
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
        let svc_w: Vec<u16> = THERMAL_BROKER_SERVICE_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let Ok(handle) =
            RegisterServiceCtrlHandlerExW(PCWSTR(svc_w.as_ptr()), Some(service_ctrl_handler), None)
        else {
            return;
        };
        STATUS_HANDLE.store(handle.0 as isize, Ordering::SeqCst);
        report_status(SERVICE_START_PENDING.0, 0, 3000);

        let exit_code = run_broker_service_body();
        report_status(SERVICE_STOPPED.0, exit_code, 0);
    }

    fn run_broker_service_body() -> u32 {
        // 1. Anti-LPE path & reparse-point self-guard: broker service MUST reside under Admin-only
        //    %ProgramFiles%\PC Detective X Thermal Broker\ with zero NTFS junctions/symlinks.
        let exe_path = match std::env::current_exe() {
            Ok(p) => p,
            Err(_) => return 5,
        };
        let program_files = std::env::var_os("ProgramFiles")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
        if !is_admin_only_broker_install_path(&exe_path, &program_files)
            || path_or_ancestors_have_reparse_point(&exe_path).unwrap_or(true)
        {
            return 5;
        }

        // 2. Fail-closed token hardening: reject restricted tokens (incompatible with \\.\PawnIO)
        //    and strip + reject any privilege other than SeChangeNotifyPrivilege.
        if harden_and_verify_broker_process_token().is_err() {
            return 8;
        }

        // 3. Refuse to open PawnIO if any game or anti-cheat is currently active.
        if !detect_active_games_or_anticheat_all().is_empty() {
            return 0;
        }

        // 4. Verify Intel DTS CPUID + PawnIO.sys + PawnIOLib.dll + pinned IntelMSR.bin (zero reparse/TOCTOU).
        let caps = detect_cpu_thermal_capabilities();
        if !caps.is_intel || (!caps.supports_package_dts && !caps.supports_core_dts) {
            return 6;
        }
        let env = detect_pawnio_environment();
        if !env.service_running {
            return 6;
        }
        let system_root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let Some(ref sys_path) = env.driver_sys_path else {
            return 6;
        };
        if !is_trusted_pawnio_sys_path(sys_path, &system_root)
            || path_or_ancestors_have_reparse_point(sys_path).unwrap_or(true)
        {
            return 6;
        }
        if verify_file_sha256(sys_path, OFFICIAL_PAWNIO_SYS_AMD64_RESTRICTED_SHA256).is_err() {
            return 6;
        }
        let dll_path = trusted_official_pawnio_dll_path();
        if path_or_ancestors_have_reparse_point(&dll_path).unwrap_or(true)
            || verify_file_sha256(&dll_path, OFFICIAL_PAWNIO_LIB_DLL_SHA256).is_err()
        {
            return 6;
        }
        let mod_path = trusted_broker_intel_msr_path(&program_files);
        if !mod_path.is_file() || path_or_ancestors_have_reparse_point(&mod_path).unwrap_or(true) {
            return 6;
        }

        let mut pawn_client = match PawnIoIntelMsrClient::open_verified(
            &dll_path,
            &mod_path,
            Some(OFFICIAL_INTEL_MSR_BIN_SHA256),
        ) {
            Ok(c) => c,
            Err(_) => return 6,
        };

        // 5. Bind hardened Named Pipe (FIRST_PIPE_INSTANCE | REJECT_REMOTE_CLIENTS | IU DACL 0x0012019B).
        let server = match HardenedBrokerPipeServer::bind(
            THERMAL_BROKER_PIPE_NAME,
            ALLOWED_BROKER_CLIENT_EXE.to_string(),
            true,
        ) {
            Ok(s) => s,
            Err(_) => return 7,
        };

        report_status(SERVICE_RUNNING.0, 0, 0);

        let mut registry = BrokerClientRegistry::new(
            Instant::now(),
            Duration::from_secs(THERMAL_BROKER_IDLE_TIMEOUT_SECS),
            Duration::from_millis(THERMAL_BROKER_MIN_POLL_INTERVAL_MS),
        );
        let mut cached_msr_1a2: Option<u64> = None;
        let mut cached_sample = None;
        let mut last_guard_check = Instant::now();

        while !STOP_REQUESTED.load(Ordering::SeqCst) {
            let now = Instant::now();
            let mut game_active = false;
            let mut pruned_dead = false;
            if now.saturating_duration_since(last_guard_check) >= Duration::from_millis(500) {
                last_guard_check = now;
                game_active = !detect_active_games_or_anticheat_all().is_empty();
                let before = registry.active_client_count();
                let removed = registry.prune_dead_clients(is_broker_client_still_alive);
                pruned_dead = before > 0 && removed > 0 && registry.active_client_count() == 0;
            }
            if registry
                .check_auto_stop(now, game_active, pruned_dead)
                .is_some()
            {
                break;
            }

            let _ = server.accept_one_request(250, |client, req| {
                let ts_ms = chrono::Utc::now().timestamp_millis();
                if STOP_REQUESTED.load(Ordering::SeqCst) {
                    return BrokerResponse::status_only(
                        HelperStatusCode::ShuttingDown,
                        req.seq,
                        req.client_nonce,
                        ts_ms,
                    );
                }
                if !detect_active_games_or_anticheat_all().is_empty() {
                    STOP_REQUESTED.store(true, Ordering::SeqCst);
                    return BrokerResponse::status_only(
                        HelperStatusCode::PausedForGameOrAntiCheat,
                        req.seq,
                        req.client_nonce,
                        ts_ms,
                    );
                }

                let allow_fresh = match registry.authorize_session_request(
                    client.pid,
                    client.creation_time_100ns,
                    req.client_nonce,
                    req.opcode,
                    req.seq,
                    Instant::now(),
                ) {
                    Ok(v) => v,
                    Err(code) => {
                        return BrokerResponse::status_only(code, req.seq, req.client_nonce, ts_ms)
                    }
                };

                match req.opcode {
                    BrokerOpcode::ReleaseClient => BrokerResponse::status_only(
                        HelperStatusCode::ShuttingDown,
                        req.seq,
                        req.client_nonce,
                        ts_ms,
                    ),
                    BrokerOpcode::ReadSnapshot => {
                        if !allow_fresh {
                            if let Some((ref sample, lat_us)) = cached_sample {
                                return BrokerResponse::from_dts_sample(
                                    req.seq,
                                    req.client_nonce,
                                    sample,
                                    lat_us,
                                    pawn_client.library_version(),
                                    ts_ms,
                                );
                            }
                        }
                        let t0 = Instant::now();
                        match read_intel_package_temp_via_reader(
                            &mut pawn_client,
                            &caps,
                            &mut cached_msr_1a2,
                        ) {
                            Ok(sample) => {
                                let lat_us = t0.elapsed().as_micros().min(u32::MAX as u128) as u32;
                                let resp = BrokerResponse::from_dts_sample(
                                    req.seq,
                                    req.client_nonce,
                                    &sample,
                                    lat_us,
                                    pawn_client.library_version(),
                                    ts_ms,
                                );
                                cached_sample = Some((sample, lat_us));
                                resp
                            }
                            Err(_) => BrokerResponse::status_only(
                                HelperStatusCode::ReadError,
                                req.seq,
                                req.client_nonce,
                                ts_ms,
                            ),
                        }
                    }
                }
            });

            if registry
                .check_auto_stop(Instant::now(), false, false)
                .is_some()
            {
                break;
            }
        }

        // Explicitly drop PawnIO client handle before reporting SERVICE_STOPPED
        drop(pawn_client);
        drop(server);
        0
    }

    pub fn dispatch_windows_service() -> i32 {
        let mut svc_w: Vec<u16> = THERMAL_BROKER_SERVICE_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: PWSTR(svc_w.as_mut_ptr()),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW::default(),
        ];
        match unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } {
            Ok(()) => 0,
            Err(err) => {
                eprintln!(
                    "StartServiceCtrlDispatcherW failed ({err}). Use --self-check for read-only CLI inspection."
                );
                2
            }
        }
    }
}

fn main() {
    #[cfg(target_os = "windows")]
    unsafe {
        let _ = windows::Win32::System::LibraryLoader::SetDefaultDllDirectories(
            windows::Win32::System::LibraryLoader::LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--self-check") {
        print_self_check();
        std::process::exit(0);
    }
    if args.iter().any(|a| a == "--service") {
        #[cfg(target_os = "windows")]
        std::process::exit(win_service::dispatch_windows_service());
        #[cfg(not(target_os = "windows"))]
        std::process::exit(2);
    }
    eprintln!(
        "Usage: pcdx-thermal-broker.exe [--self-check | --service]\n\
         This experimental demand-start broker must only be launched by Windows SCM when explicitly opted in."
    );
    std::process::exit(1);
}
