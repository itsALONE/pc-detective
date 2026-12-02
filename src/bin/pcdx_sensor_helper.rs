#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! Isolated, strictly read-only, on-demand Intel CPU Package DTS helper (`pcdx-sensor-helper.exe`).
//!
//! Security & Least-Privilege Guarantees:
//! - Launched ONLY with explicit user consent through normal Windows UAC (`runas`) by standard-user
//!   `pc-detective-x.exe` so the entire GUI, network stack, and storage remain non-elevated.
//! - NEVER creates a Windows Service or Scheduled Task, NEVER weakens `\\.\PawnIO` ACL/SDDL,
//!   NEVER installs or loads kernel drivers, and NEVER accepts MSR addresses, IOCTL names,
//!   voltage settings, or power limits over IPC.
//! - Strictly read-only: invokes ONLY `ioctl_read_msr` on `{0x1A2, 0x1B1, 0x19C}` via pinned
//!   `IntelMSR.bin` (`v0.2.12`, verified SHA-256).
//! - Immediately drops its `\\.\PawnIO` handle and exits cleanly if:
//!   1. The parent `pc-detective-x.exe` process exits or crashes (`SYNCHRONIZE` handle watchdog),
//!   2. The parent sends `HelperOpcode::Shutdown`,
//!   3. Any active game or anti-cheat process OR running anti-cheat kernel driver is detected,
//!   4. No authenticated client polls within the idle timeout.

use pc_detective_x::windows::is_process_elevated;
use pc_detective_x::windows::native_cpu_sensor::{
    detect_cpu_thermal_capabilities, detect_pawnio_environment, format_pawnio_version,
    is_trusted_pawnio_sys_path, read_intel_package_temp_via_reader,
    trusted_official_pawnio_dll_path, verify_file_sha256, ALLOWED_READONLY_THERMAL_MSRS,
    OFFICIAL_INTEL_MSR_BIN_SHA256, OFFICIAL_INTEL_MSR_BIN_VERSION, OFFICIAL_PAWNIO_LIB_DLL_SHA256,
    OFFICIAL_PAWNIO_SYS_AMD64_RESTRICTED_SHA256,
};
use pc_detective_x::windows::native_helper_ipc::{
    build_helper_pipe_name, consume_session_handoff_file, detect_active_games_or_anticheat_all,
    validate_helper_parent_affinity, zeroize_bytes_16, HelperOpcode, HelperStatusCode,
    HelperThermalSnapshot,
};
use std::path::PathBuf;
use std::time::{Duration, Instant};

struct HelperArgs {
    self_check: bool,
    parent_pid: Option<u32>,
    pipe_id: Option<String>,
    session_file: Option<PathBuf>,
    dll_path: Option<PathBuf>,
    module_path: Option<PathBuf>,
}

fn parse_args() -> HelperArgs {
    let mut args = std::env::args().skip(1);
    let mut out = HelperArgs {
        self_check: false,
        parent_pid: None,
        pipe_id: None,
        session_file: None,
        dll_path: None,
        module_path: None,
    };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--self-check" => out.self_check = true,
            "--parent-pid" => {
                out.parent_pid = args.next().and_then(|v| v.parse::<u32>().ok());
            }
            "--pipe-id" => out.pipe_id = args.next(),
            "--session-file" => out.session_file = args.next().map(PathBuf::from),
            "--dll" => out.dll_path = args.next().map(PathBuf::from),
            "--module" => out.module_path = args.next().map(PathBuf::from),
            "--help" | "-h" => {
                println!(
                    "PC DETECTIVE X — Isolated Read-Only Native Thermal Helper (pcdx-sensor-helper)\n\
                     Modes:\n\
                     \x20 --self-check   Read-only preflight inspection (no elevation, no driver opened)\n\
                     Security:\n\
                     \x20 - Strictly read-only thermal MSR allowlist: {:X?}\n\
                     \x20 - Pinned IntelMSR.bin v{OFFICIAL_INTEL_MSR_BIN_VERSION} SHA-256: {OFFICIAL_INTEL_MSR_BIN_SHA256}\n\
                     \x20 - Zero MSR writes, zero arbitrary IPC parameters, zero persistent service.",
                    ALLOWED_READONLY_THERMAL_MSRS
                );
                std::process::exit(0);
            }
            other => {
                eprintln!("Rejected unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }
    out
}

fn main() {
    #[cfg(target_os = "windows")]
    unsafe {
        let _ = windows::Win32::System::LibraryLoader::SetDefaultDllDirectories(
            windows::Win32::System::LibraryLoader::LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
    }
    let args = parse_args();
    let caps = detect_cpu_thermal_capabilities();
    let env = detect_pawnio_environment();
    let elevated = is_process_elevated();
    let blockers = detect_active_games_or_anticheat_all();

    if args.self_check {
        println!("=== PC DETECTIVE X — ISOLATED READ-ONLY THERMAL HELPER SELF-CHECK ===");
        println!(
            "CPU CPUID     : vendor='{}' | is_intel={} | package_dts(0x1B1)={}",
            caps.vendor_id, caps.is_intel, caps.supports_package_dts
        );
        println!("Elevated UAC  : {elevated}");
        println!(
            "Read-Only MSR : {:X?} (zero write IOCTLs compiled)",
            ALLOWED_READONLY_THERMAL_MSRS
        );
        println!(
            "PawnIO.sys    : {}",
            env.driver_sys_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "NOT INSTALLED".into())
        );
        let dll = args.dll_path.or(env.library_dll_path);
        let module = args.module_path.or(env.intel_msr_module_path);
        println!(
            "PawnIOLib.dll : {}",
            dll.as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "NOT FOUND".into())
        );
        println!(
            "IntelMSR.bin  : {}",
            module
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "NOT FOUND".into())
        );
        if let Some(ref mp) = module {
            match verify_file_sha256(mp, OFFICIAL_INTEL_MSR_BIN_SHA256) {
                Ok(h) => println!("Module SHA256 : MATCH (v{OFFICIAL_INTEL_MSR_BIN_VERSION}, {h})"),
                Err(e) => println!("Module SHA256 : FAILED ({e:?})"),
            }
        }
        println!(
            "Game/AC Guard : {}",
            if blockers.is_empty() {
                "CLEAR (zero active game/AC processes or kernel drivers)".into()
            } else {
                format!("BLOCKED — {}", blockers.join(", "))
            }
        );
        println!("SELF-CHECK COMPLETE: read-only inspection only; no driver opened.");
        return;
    }

    #[cfg(target_os = "windows")]
    {
        use pc_detective_x::windows::native_cpu_sensor::PawnIoIntelMsrClient;
        use pc_detective_x::windows::native_helper_ipc::HardenedHelperPipeServer;

        // Always consume & delete the one-time handoff file first so no secret ever lingers on disk.
        let Some(session_file) = args.session_file else {
            eprintln!("ABORTED (code 2): Missing --session-file");
            std::process::exit(2);
        };
        let (mut session_token, expected_parent_exe) =
            match consume_session_handoff_file(&session_file) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("ABORTED (code 3): {e}");
                    std::process::exit(3);
                }
            };

        // Strict parent affinity: only allow co-located `pc-detective-x.exe` as our peer.
        let self_exe = match std::env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                zeroize_bytes_16(&mut session_token);
                eprintln!("ABORTED (code 3): current_exe failed: {e}");
                std::process::exit(3);
            }
        };
        if let Err(e) = validate_helper_parent_affinity(&self_exe, &expected_parent_exe) {
            zeroize_bytes_16(&mut session_token);
            eprintln!("ABORTED (code 3): {e}");
            std::process::exit(3);
        }

        let Some(parent_pid) = args.parent_pid else {
            zeroize_bytes_16(&mut session_token);
            eprintln!("ABORTED (code 2): Missing --parent-pid");
            std::process::exit(2);
        };
        let Some(pipe_id) = args.pipe_id else {
            zeroize_bytes_16(&mut session_token);
            eprintln!("ABORTED (code 2): Missing --pipe-id");
            std::process::exit(2);
        };
        let pipe_name = match build_helper_pipe_name(parent_pid, &pipe_id) {
            Ok(p) => p,
            Err(e) => {
                zeroize_bytes_16(&mut session_token);
                eprintln!("ABORTED (code 2): {e}");
                std::process::exit(2);
            }
        };

        if !elevated {
            zeroize_bytes_16(&mut session_token);
            eprintln!("ABORTED (code 5): Helper requires explicit Administrator UAC elevation.");
            std::process::exit(5);
        }
        if !blockers.is_empty() {
            zeroize_bytes_16(&mut session_token);
            eprintln!(
                "ABORTED (code 4): Active game/anti-cheat detected: {}",
                blockers.join(", ")
            );
            std::process::exit(4);
        }
        if !caps.is_intel || (!caps.supports_package_dts && !caps.supports_core_dts) {
            zeroize_bytes_16(&mut session_token);
            eprintln!("ABORTED (code 6): Unsupported CPU for Intel DTS.");
            std::process::exit(6);
        }

        // Security defense against elevated DLL hijacking: NEVER trust an arbitrary CLI `--dll` path.
        // Strictly pin `%ProgramFiles%\PawnIO\PawnIOLib.dll` and its verified official v2.2.0 SHA-256,
        // AND verify the running kernel `PawnIO.sys` lives in the official Windows DriverStore/drivers
        // path with the exact restricted WHQL-signed AMD64 SHA-256.
        let system_root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let Some(ref sys_path) = env.driver_sys_path else {
            zeroize_bytes_16(&mut session_token);
            eprintln!("ABORTED (code 6): PawnIO.sys is not installed.");
            std::process::exit(6);
        };
        if !env.service_running {
            zeroize_bytes_16(&mut session_token);
            eprintln!("ABORTED (code 6): PawnIO kernel service is not running.");
            std::process::exit(6);
        }
        if !is_trusted_pawnio_sys_path(sys_path, &system_root) {
            zeroize_bytes_16(&mut session_token);
            eprintln!(
                "ABORTED (code 6): PawnIO.sys is in an untrusted path: {}",
                sys_path.display()
            );
            std::process::exit(6);
        }
        if let Err(e) = verify_file_sha256(sys_path, OFFICIAL_PAWNIO_SYS_AMD64_RESTRICTED_SHA256) {
            zeroize_bytes_16(&mut session_token);
            eprintln!("ABORTED (code 6): PawnIO.sys SHA-256 verification failed: {e:?}");
            std::process::exit(6);
        }

        let dll = trusted_official_pawnio_dll_path();
        if let Err(e) = verify_file_sha256(&dll, OFFICIAL_PAWNIO_LIB_DLL_SHA256) {
            zeroize_bytes_16(&mut session_token);
            eprintln!(
                "ABORTED (code 6): Trusted PawnIOLib.dll ('{}') failed SHA-256 verification: {e:?}",
                dll.display()
            );
            std::process::exit(6);
        }

        let Some(module) = args.module_path.or(env.intel_msr_module_path) else {
            zeroize_bytes_16(&mut session_token);
            eprintln!("ABORTED (code 6): Verified IntelMSR.bin module missing.");
            std::process::exit(6);
        };

        let server = match HardenedHelperPipeServer::bind(
            &pipe_name,
            parent_pid,
            expected_parent_exe,
            session_token,
        ) {
            Ok(s) => s,
            Err(e) => {
                zeroize_bytes_16(&mut session_token);
                eprintln!("ABORTED (code 7): Failed to bind hardened IPC pipe: {e}");
                std::process::exit(7);
            }
        };
        zeroize_bytes_16(&mut session_token);

        let mut client = match PawnIoIntelMsrClient::open_verified(
            &dll,
            &module,
            Some(OFFICIAL_INTEL_MSR_BIN_SHA256),
        ) {
            Ok(c) => Some(c),
            Err(e) => {
                eprintln!("ABORTED (code 7): Failed to open verified PawnIO client: {e:?}");
                std::process::exit(7);
            }
        };

        let mut cached_1a2: Option<u64> = None;
        let mut sample_seq: u64 = 0;
        let started_at = Instant::now();
        let mut last_activity = Instant::now();
        let mut last_ac_check = Instant::now();
        let mut ever_connected = false;
        let mut should_exit = false;
        let mut paused_for_game = false;

        let _ = format_pawnio_version(
            client
                .as_ref()
                .map(|c| c.library_version())
                .unwrap_or_default(),
        );

        while !should_exit {
            if !server.is_parent_alive() {
                break;
            }

            // Periodic background anti-cheat & game guard (every 1.5s): immediately release PawnIO!
            if last_ac_check.elapsed() >= Duration::from_millis(1500) {
                last_ac_check = Instant::now();
                if !detect_active_games_or_anticheat_all().is_empty() {
                    // Drop PawnIO device handle immediately so zero handles remain open while gaming.
                    client = None;
                    paused_for_game = true;
                }
            }

            let step = server.accept_one_request(250, |req| {
                last_activity = Instant::now();
                ever_connected = true;
                let now_ms = chrono::Utc::now().timestamp_millis();
                match req.opcode {
                    HelperOpcode::Shutdown => {
                        should_exit = true;
                        HelperThermalSnapshot::status_only(
                            HelperStatusCode::ShuttingDown,
                            sample_seq,
                            now_ms,
                        )
                    }
                    HelperOpcode::ReadSnapshot => {
                        if paused_for_game || !detect_active_games_or_anticheat_all().is_empty() {
                            client = None;
                            paused_for_game = true;
                            should_exit = true;
                            return HelperThermalSnapshot::status_only(
                                HelperStatusCode::PausedForGameOrAntiCheat,
                                sample_seq,
                                now_ms,
                            );
                        }
                        let Some(ref mut pio) = client else {
                            should_exit = true;
                            return HelperThermalSnapshot::status_only(
                                HelperStatusCode::DriverNotInstalled,
                                sample_seq,
                                now_ms,
                            );
                        };
                        let t0 = Instant::now();
                        match read_intel_package_temp_via_reader(pio, &caps, &mut cached_1a2) {
                            Ok(sample) => {
                                let lat_us = t0.elapsed().as_micros().min(u32::MAX as u128) as u32;
                                sample_seq = sample_seq.wrapping_add(1);
                                HelperThermalSnapshot::from_dts_sample(
                                    &sample,
                                    lat_us,
                                    pio.library_version(),
                                    sample_seq,
                                    now_ms,
                                )
                            }
                            Err(_) => HelperThermalSnapshot::status_only(
                                HelperStatusCode::ReadError,
                                sample_seq,
                                now_ms,
                            ),
                        }
                    }
                }
            });

            match step {
                Ok(_) => {}
                Err(_) => break, // Parent exited or pipe fatal error -> immediate clean teardown.
            }

            // If paused due to a newly launched game/anti-cheat, release PawnIO and exit cleanly
            // after giving the GUI one short window (<= 1.5s) to observe the pause status.
            if paused_for_game && last_ac_check.elapsed() >= Duration::from_millis(1500) {
                break;
            }
            if !ever_connected && started_at.elapsed() >= Duration::from_secs(15) {
                break;
            }
            if ever_connected && last_activity.elapsed() >= Duration::from_secs(30) {
                break;
            }
        }

        // Explicitly close PawnIO handle before exit.
        drop(client);
    }
}
