#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! Short-lived protected elevated worker binary (`pcdx-optimizer-worker`).
//!
//! Architecture invariants:
//! - Short-lived on-demand process (NO permanent Windows service, NO kernel driver).
//! - Main PC DETECTIVE X application stays non-elevated (`asInvoker`).
//! - Uses `windows_subsystem = "windows"` in release builds so UAC (`ShellExecuteExW("runas")`)
//!   NEVER flashes a console/CMD/WindowsTerminal window, while still inheriting redirected stdout/stderr
//!   pipes cleanly for CLI/QA invocations.
//! - Phase 3/3B CLI modes (`help`, `self-check`, `validate-request FILE`) are strictly non-mutating
//!   on the host machine; live host Windows mutations remain disabled until disposable VM acceptance.

use pcdx_optimizer::{
    adapters::{VisualAnimationBackend, Win32VisualAnimationBackend, PHASE3_EXECUTABLE_ALLOWLIST},
    host_acceptance::{preflight_host_canary_read_only, run_visual_animation_acceptance_workflow},
    worker::{
        parse_worker_request, InstallIntegrityPolicy, OsIdentityProvider, WindowsInstallInspector,
        WindowsOsIdentityProvider, MAX_REQUEST_BYTES, WORKER_PROTOCOL_VERSION,
    },
};
use pcdx_recovery::{
    crypto::crypto_backend_name,
    keystore::{
        WindowsDpapiProvider, WindowsStorageAclChecker, HOST_CANARY_ENV_VAR,
        HOST_CANARY_VISUAL_ANIMATION_RESOURCE,
    },
    restore_point::WindowsRestorePointBackend,
    TransactionState,
};
use std::{
    fs,
    io::{self, Read},
    path::PathBuf,
    process::{Command, ExitCode},
};

fn default_host_canary_store_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("PCDetectiveX").join("HostCanary_VisualAnimation")
}

#[path = "support/interactive.rs"]
mod interactive;

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let cmd = args.next().unwrap_or_else(|| "help".into());
    match cmd.as_str() {
        "recovery-ui" => interactive::dispatch(args.collect()),
        "fps-capture" => interactive::dispatch_fps_capture(args.collect()),
        "help" => {
            println!(
                "pcdx-optimizer-worker (protocol v{WORKER_PROTOCOL_VERSION}) — short-lived privileged worker (no service, no driver)\n\
                 Usage: self-check | validate-request (--stdin | REQUEST.json) | host-canary-visual-animation [--dry-run | --execute-approved-host-canary --approval-phrase PHRASE --store-dir DIR --emergency-cli PATH]\n\
                 عامل تنفيذ مؤقت محمي بدون خدمة دائمة أو تعريف نواة."
            );
            Ok(())
        }
        "self-check" => {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            let inspector = WindowsInstallInspector;
            let (inspection, hardlink_count) = inspector.inspect_for_self_check(&exe)?;
            let os_identity = WindowsOsIdentityProvider.inspect_current_caller()?;
            let roots = InstallIntegrityPolicy::default_protected_roots();
            let exe_lower = inspection
                .canonical_executable_path
                .to_string_lossy()
                .replace('/', "\\")
                .to_ascii_lowercase();
            let under_protected_root = roots.iter().any(|r| {
                let p = format!(
                    "{}\\",
                    r.to_string_lossy().replace('/', "\\").to_ascii_lowercase()
                );
                exe_lower.starts_with(&p)
            });
            let report = serde_json::json!({
                "protocol_version": WORKER_PROTOCOL_VERSION,
                "crypto_backend": crypto_backend_name(),
                "short_lived_worker": true,
                "permanent_service": false,
                "kernel_driver": false,
                "live_host_writes_enabled": false,
                "is_elevated": os_identity.is_elevated,
                "os_identity": os_identity,
                "under_protected_install_root": under_protected_root,
                "hardlink_count": hardlink_count,
                "has_hardlink": hardlink_count > 1,
                "executable_allowlist": PHASE3_EXECUTABLE_ALLOWLIST,
                "inspection": inspection,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "validate-request" => {
            let source_arg = args
                .next()
                .ok_or("expected --stdin or path to worker request JSON")?;
            if args.next().is_some() {
                return Err("expected a single --stdin flag or request JSON file path".into());
            }
            let input_mode = if source_arg == "--stdin" {
                "stdin"
            } else {
                "file"
            };
            let raw = if source_arg == "--stdin" {
                let mut buf = Vec::new();
                io::stdin()
                    .take((MAX_REQUEST_BYTES as u64) + 1)
                    .read_to_end(&mut buf)
                    .map_err(|e| e.to_string())?;
                buf
            } else {
                let path = PathBuf::from(source_arg);
                let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
                if meta.file_type().is_symlink() {
                    return Err("rejected symlink worker request path".into());
                }
                if meta.len() > MAX_REQUEST_BYTES as u64 {
                    return Err("worker request file exceeds maximum allowed size".into());
                }
                fs::read(path).map_err(|e| e.to_string())?
            };
            match parse_worker_request(&raw) {
                Ok(req) => {
                    let out = serde_json::json!({
                        "valid": true,
                        "input_mode": input_mode,
                        "request_id": req.request_id,
                        "protocol_version": req.protocol_version,
                        "timeout_ms": req.timeout_ms,
                        "zero_writes_performed": true,
                    });
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
                    );
                    Ok(())
                }
                Err(err) => {
                    let msg = err.bilingual();
                    let out = serde_json::json!({
                        "valid": false,
                        "error_en": msg.en,
                        "error_ar": msg.ar,
                        "zero_writes_performed": true,
                    });
                    eprintln!(
                        "{}",
                        serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
                    );
                    Err(msg.en.clone())
                }
            }
        }
        "host-canary-visual-animation" => {
            let mut execute_live = false;
            let mut approval_phrase = String::new();
            let mut store_dir = default_host_canary_store_dir();
            let mut emergency_cli: Option<PathBuf> = None;

            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--dry-run" => execute_live = false,
                    "--execute-approved-host-canary" => execute_live = true,
                    "--approval-phrase" => {
                        approval_phrase = args
                            .next()
                            .ok_or("missing value after --approval-phrase")?;
                    }
                    "--store-dir" => {
                        store_dir = PathBuf::from(
                            args.next().ok_or("missing value after --store-dir")?,
                        );
                    }
                    "--emergency-cli" => {
                        emergency_cli = Some(PathBuf::from(
                            args.next().ok_or("missing value after --emergency-cli")?,
                        ));
                    }
                    other => return Err(format!("unknown flag '{other}'")),
                }
            }

            if !execute_live {
                let report = preflight_host_canary_read_only(&store_dir)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
                return Ok(());
            }

            // Strictly gated live execution: requires protected install boundary + Elevated Admin + interactive session + matching user SID + env token + approval phrase + emergency CLI.
            let self_exe = std::env::current_exe().map_err(|e| e.to_string())?;
            pcdx_optimizer::worker::verify_self_install_boundary(&self_exe)
                .map_err(|e| format!("{} / {}", e.bilingual().en, e.bilingual().ar))?;
            let os_id = WindowsOsIdentityProvider.inspect_current_caller()?;
            if !os_id.is_elevated || !os_id.is_admin_member || os_id.worker_session_id == 0 {
                return Err(
                    "BLOCKED: --execute-approved-host-canary requires an interactive Elevated Administrator session."
                        .into(),
                );
            }
            let target_sid = os_id
                .linked_user_sid
                .clone()
                .unwrap_or_else(|| os_id.worker_process_sid.clone());
            let env_token = std::env::var(HOST_CANARY_ENV_VAR).unwrap_or_default();
            let emergency_path = emergency_cli.ok_or(
                "BLOCKED: --emergency-cli PATH to pcdx-emergency-recovery.exe is required for Step 10.",
            )?;
            let expected = self_exe.with_file_name("pcdx-emergency-recovery.exe");
            if emergency_path != expected {return Err("Emergency Recovery must be the installed companion executable".into());}
            pcdx_optimizer::worker::verify_recovery_binary(&expected,option_env!("PCDX_EMERGENCY_SHA256").ok_or("Missing Emergency Recovery build pin")?)?;
            if !emergency_path.is_file() {
                return Err(format!(
                    "BLOCKED: emergency CLI not found at '{}'",
                    emergency_path.display()
                ));
            }
            let gate = pcdx_optimizer::scan::check_gaming_safety_gate()?;
            if !gate.clear {
                return Err(pcdx_recovery::gaming::format_blockers_bilingual(&gate));
            }
            let gaming_clear = gate.clear;

            let mut backend =
                Win32VisualAnimationBackend::with_explicit_host_canary_write(
                    &approval_phrase,
                    &env_token,
                )?;
            let rp_backend = WindowsRestorePointBackend::with_explicit_host_canary_creation(
                &approval_phrase,
                &env_token,
            )
            .map_err(|e| e.bilingual().en.clone())?;
            let dpapi = WindowsDpapiProvider::for_explicitly_approved_host_canary(
                HOST_CANARY_VISUAL_ANIMATION_RESOURCE,
                &approval_phrase,
                &env_token,
            )
            .map_err(|e| format!("{e:?}"))?;
            let acl = WindowsStorageAclChecker;
            let now_secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let tx_tag = format!("HCN{now_secs}");
            let created_utc = format!("unix:{now_secs}");

            let report = run_visual_animation_acceptance_workflow(
                &store_dir,
                &approval_phrase,
                &env_token,
                gaming_clear,
                &target_sid,
                &os_id.worker_process_sid,
                &tx_tag,
                &created_utc,
                &mut backend,
                &rp_backend,
                &dpapi,
                &acl,
                |b, external_val| b.write_animation(external_val),
                |dir, tx_id, _b| {
                    let mut cmd = Command::new(&emergency_path);
                    cmd.args([
                        "host-canary-rollback",
                        &dir.display().to_string(),
                        &tx_id.to_string(),
                        "--confirm-host-canary-visual-animation",
                    ])
                    .env(HOST_CANARY_ENV_VAR, &env_token);
                    #[cfg(windows)]
                    {
                        use std::os::windows::process::CommandExt;
                        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                        cmd.creation_flags(CREATE_NO_WINDOW);
                    }
                    let out = cmd
                        .output()
                        .map_err(|e| format!("failed to launch emergency CLI: {e}"))?;
                    if !out.status.success() {
                        return Err(format!(
                            "emergency CLI rollback failed (exit={:?}): {}",
                            out.status.code(),
                            String::from_utf8_lossy(&out.stderr)
                        ));
                    }
                    Ok(TransactionState::RolledBack)
                },
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        _ => Err(format!(
            "unknown command '{cmd}' (expected: help | self-check | validate-request FILE | host-canary-visual-animation)"
        )),
    }
}

#[cfg(all(windows, not(debug_assertions)))]
fn attach_parent_console_if_cli() {
    let first_arg = std::env::args().nth(1).unwrap_or_default();
    if first_arg == "recovery-ui" || first_arg == "fps-capture" {
        return;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(n_std_handle: u32) -> isize;
        fn AttachConsole(dw_process_id: u32) -> i32;
    }
    const STD_OUTPUT_HANDLE: u32 = (-11i32) as u32;
    const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
    unsafe {
        let h = GetStdHandle(STD_OUTPUT_HANDLE);
        if h == 0 || h == -1 {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

fn main() -> ExitCode {
    #[cfg(all(windows, not(debug_assertions)))]
    attach_parent_console_if_cli();
    if let Err(e) = run() {
        eprintln!("{e}");
        if e == pcdx_optimizer::recovery_report::PROFILE_MISMATCH {
            return ExitCode::from(pcdx_optimizer::recovery_report::PROFILE_MISMATCH_EXIT);
        }
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
