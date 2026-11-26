//! Standalone offline Emergency Recovery CLI (`pcdx-emergency-recovery`).
//!
//! Operates independently of the main GUI and NEVER requires creating a Windows System Restore point.
//!
//! Supported commands:
//! - Phase 1 isolated simulation commands (preserved for backwards compatibility):
//!   `status DIR`
//!   `rollback DIR TX [RESOURCE ...]`
//! - Phase 3B / 5A authenticated v2 recovery store inspection & VM-gated verification:
//!   `inspect-v2 DIR` (100% read-only: checks store files, ACLs, SE_DACL_PROTECTED, reparse points)
//!   `verify-v2-dpapi DIR --confirm-vm-dpapi` (requires CLI flag, env lock, AND OS SMBIOS VM
//!   hardware verification; verifies DPAPI LocalMachine unseal + HMAC journal/seal integrity
//!   without printing key bytes or regenerating a missing/corrupted key)

use pcdx_recovery::{
    engine::RecoveryEngine,
    keystore::{
        detect_disposable_vm_hardware_readonly, KeyStore, StorageAclChecker, WindowsDpapiProvider,
        WindowsStorageAclChecker, KEY_FILE_NAME,
    },
    Error, ResourceId, Result, Store,
};
use std::path::{Path, PathBuf};

fn inspect_v2_read_only(dir: &Path) -> std::result::Result<(), String> {
    let acl_report = WindowsStorageAclChecker
        .inspect_storage_acl(dir)
        .map_err(|e| format!("{e:?}"))?;
    let hw_vm = detect_disposable_vm_hardware_readonly();
    let report = serde_json::json!({
        "mode": "inspect-v2",
        "read_only": true,
        "zero_writes_performed": true,
        "dir": dir,
        "dir_exists": dir.exists(),
        "key_file_present": dir.join(KEY_FILE_NAME).exists(),
        "store_meta_present": dir.join("recovery-store.v2.meta").exists(),
        "journal_v2_present": dir.join("recovery-journal.v2").exists(),
        "head_seal_v2_present": dir.join("recovery-head.v2.seal").exists(),
        "acl_restrictive_admin_only": acl_report.is_restrictive_admin_only(),
        "acl_report": acl_report,
        "hardware_vm_evidence": hw_vm,
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn verify_v2_dpapi_vm_only(dir: &Path, confirm_flag: bool) -> std::result::Result<(), String> {
    if !confirm_flag {
        return Err(
            "BLOCKED: verify-v2-dpapi requires explicit --confirm-vm-dpapi flag (disposable VM only)."
                .into(),
        );
    }
    if std::env::var("PCDX_DISPOSABLE_VM_APPROVED").as_deref() != Ok("YES_DISPOSABLE_VM_ONLY") {
        return Err(
            "BLOCKED: verify-v2-dpapi requires PCDX_DISPOSABLE_VM_APPROVED=YES_DISPOSABLE_VM_ONLY."
                .into(),
        );
    }
    // Non-bypassable OS hardware SMBIOS check: caller-controlled CLI flags and env vars alone
    // can NEVER authorize live DPAPI unsealing on a physical bare-metal host!
    let (dpapi, hw_vm) =
        WindowsDpapiProvider::for_verified_disposable_vm().map_err(|e| format!("{e:?}"))?;
    let acl = WindowsStorageAclChecker;
    let loaded = KeyStore::load_existing(dir, &dpapi, &acl).map_err(|e| format!("{e:?}"))?;
    let engine = RecoveryEngine::open(dir, &loaded.key).map_err(|e| e.to_string())?;
    let fp = loaded.key.fingerprint_sha256_hex();
    let txs: Vec<serde_json::Value> = engine
        .transactions()
        .into_iter()
        .map(|(id, state)| {
            serde_json::json!({
                "tx_id": id,
                "state": format!("{state:?}"),
            })
        })
        .collect();
    let out = serde_json::json!({
        "mode": "verify-v2-dpapi",
        "dpapi_unseal_ok": true,
        "hardware_vm_evidence": hw_vm,
        "key_fingerprint_sha256_prefix": &fp[..16.min(fp.len())],
        "store_id": loaded.store_id,
        "healed_lagging_seal": engine.healed_lagging_seal(),
        "transaction_count": txs.len(),
        "transactions": txs,
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn run() -> std::result::Result<(), String> {
    let mut args = std::env::args_os().skip(1);
    let command = args
        .next()
        .ok_or_else(|| Error::Invalid("missing command").to_string())?;
    let dir = PathBuf::from(
        args.next()
            .ok_or_else(|| Error::Invalid("missing directory").to_string())?,
    );

    if command == "inspect-v2" && args.len() == 0 {
        return inspect_v2_read_only(&dir);
    }
    if command == "verify-v2-dpapi" {
        let confirm = args.next().is_some_and(|a| a == "--confirm-vm-dpapi") && args.len() == 0;
        return verify_v2_dpapi_vm_only(&dir, confirm);
    }

    // Backwards-compatible Phase 1 simulator commands
    let sim_res: Result<()> = (|| {
        if command == "status" && args.len() == 0 {
            for (id, state) in Store::open(&dir)?.transactions() {
                println!("{id} {state:?}")
            }
            Ok(())
        } else if command == "rollback" {
            let id = args
                .next()
                .and_then(|s| s.to_str()?.parse::<u64>().ok())
                .ok_or(Error::Invalid("expected transaction number"))?;
            let selected = args
                .map(|s| ResourceId::new(s.to_str().ok_or(Error::Invalid("invalid identifier"))?))
                .collect::<Result<Vec<_>>>()?;
            Store::open(&dir)?.rollback(id, &selected)?;
            println!("Simulated recovery complete / اكتمل استرداد المحاكاة");
            Ok(())
        } else {
            Err(Error::Invalid("invalid command or arguments"))
        }
    })();
    sim_res.map_err(|e| e.to_string())
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!(
                "Simulation error / خطأ في المحاكاة — {e}\nstatus DIR | rollback DIR TX [RESOURCE ...] | inspect-v2 DIR | verify-v2-dpapi DIR --confirm-vm-dpapi"
            );
            std::process::ExitCode::FAILURE
        }
    }
}
