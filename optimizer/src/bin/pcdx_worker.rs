//! Short-lived protected elevated worker binary (`pcdx-optimizer-worker`).
//!
//! Architecture invariants:
//! - Short-lived on-demand process (NO permanent Windows service, NO kernel driver).
//! - Main PC DETECTIVE X application stays non-elevated (`asInvoker`).
//! - Phase 3/3B CLI modes (`help`, `self-check`, `validate-request FILE`) are strictly non-mutating
//!   on the host machine; live host Windows mutations remain disabled until disposable VM acceptance.

use pcdx_optimizer::{
    adapters::PHASE3_EXECUTABLE_ALLOWLIST,
    worker::{
        parse_worker_request, InstallInspector, InstallIntegrityPolicy, OsIdentityProvider,
        WindowsInstallInspector, WindowsOsIdentityProvider, MAX_REQUEST_BYTES,
        WORKER_PROTOCOL_VERSION,
    },
};
use pcdx_recovery::crypto::crypto_backend_name;
use std::{
    fs,
    io::{self, Read},
    path::PathBuf,
    process::ExitCode,
};

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let cmd = args.next().unwrap_or_else(|| "help".into());
    match cmd.as_str() {
        "help" => {
            println!(
                "pcdx-optimizer-worker (protocol v{WORKER_PROTOCOL_VERSION}) — short-lived privileged worker (no service, no driver)\n\
                 Usage: self-check | validate-request (--stdin | REQUEST.json)\n\
                 عامل تنفيذ مؤقت محمي بدون خدمة دائمة أو تعريف نواة."
            );
            Ok(())
        }
        "self-check" => {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            let inspector = WindowsInstallInspector;
            let inspection = inspector.inspect(&exe, &[], None)?;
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
        _ => Err(format!(
            "unknown command '{cmd}' (expected: help | self-check | validate-request FILE)"
        )),
    }
}

fn main() -> ExitCode {
    if let Err(e) = run() {
        eprintln!("{e}");
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
