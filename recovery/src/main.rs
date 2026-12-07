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
    engine::{AdapterRead, RecoveryEngine, ResourceAdapter},
    keystore::{
        detect_disposable_vm_hardware_readonly, KeyStore, StorageAclChecker, WindowsDpapiProvider,
        WindowsStorageAclChecker, HOST_CANARY_APPROVAL_PHRASE, HOST_CANARY_ENV_VAR,
        HOST_CANARY_VISUAL_ANIMATION_RESOURCE, KEY_FILE_NAME,
    },
    restore_point::{RestorePointBackend, WindowsRestorePointBackend},
    Error, ResourceId, Result, Store, Value,
};
use std::path::{Path, PathBuf};

/// Minimal standalone Win32 `SystemParametersInfoW` adapter strictly for `visual.animation`
/// emergency rollback via `pcdx-emergency-recovery.exe` without requiring the GUI or `optimizer`.
struct StandaloneVisualAnimationRollbackAdapter {
    allow_write: bool,
}

#[cfg(windows)]
mod win32_anim {
    use std::ffi::c_void;

    const SPI_GETANIMATION: u32 = 0x0048;
    const SPI_SETANIMATION: u32 = 0x0049;
    const SPIF_UPDATEINIFILE: u32 = 0x0001;
    const SPIF_SENDCHANGE: u32 = 0x0002;

    #[repr(C)]
    struct AnimationInfo {
        cb_size: u32,
        i_min_animate: i32,
    }

    #[link(name = "user32")]
    extern "system" {
        fn SystemParametersInfoW(
            ui_action: u32,
            ui_param: u32,
            pv_param: *mut c_void,
            f_win_ini: u32,
        ) -> i32;
    }

    pub fn get() -> std::result::Result<bool, String> {
        let mut info = AnimationInfo {
            cb_size: std::mem::size_of::<AnimationInfo>() as u32,
            i_min_animate: 0,
        };
        let ok = unsafe {
            SystemParametersInfoW(
                SPI_GETANIMATION,
                info.cb_size,
                (&mut info as *mut AnimationInfo).cast::<c_void>(),
                0,
            )
        };
        if ok == 0 {
            return Err("SystemParametersInfoW(SPI_GETANIMATION) failed".into());
        }
        Ok(info.i_min_animate != 0)
    }

    pub fn set(enabled: bool) -> std::result::Result<(), String> {
        let mut info = AnimationInfo {
            cb_size: std::mem::size_of::<AnimationInfo>() as u32,
            i_min_animate: i32::from(enabled),
        };
        let ok = unsafe {
            SystemParametersInfoW(
                SPI_SETANIMATION,
                info.cb_size,
                (&mut info as *mut AnimationInfo).cast::<c_void>(),
                SPIF_UPDATEINIFILE | SPIF_SENDCHANGE,
            )
        };
        if ok == 0 {
            return Err("SystemParametersInfoW(SPI_SETANIMATION) failed".into());
        }
        Ok(())
    }
}

impl ResourceAdapter for StandaloneVisualAnimationRollbackAdapter {
    fn read(&self, id: &ResourceId) -> AdapterRead {
        if id.as_str() != HOST_CANARY_VISUAL_ANIMATION_RESOURCE {
            return AdapterRead::Unsupported(format!(
                "standalone emergency rollback permits only '{}', got '{}'",
                HOST_CANARY_VISUAL_ANIMATION_RESOURCE,
                id.as_str()
            ));
        }
        #[cfg(windows)]
        {
            match win32_anim::get() {
                Ok(v) => AdapterRead::Observed {
                    value: Some(Value::Bool(v)),
                    policy_controlled:
                        match pcdx_recovery::animation_policy::animation_policy_controlled() {
                            Ok(v) => v,
                            Err(e) => return AdapterRead::Error(e),
                        },
                },
                Err(e) => AdapterRead::Error(e),
            }
        }
        #[cfg(not(windows))]
        {
            AdapterRead::Unsupported("Windows only".into())
        }
    }

    fn apply(
        &mut self,
        id: &ResourceId,
        desired: &Option<Value>,
    ) -> std::result::Result<(), String> {
        if !self.allow_write {
            return Err("standalone emergency rollback write not authorized".into());
        }
        if id.as_str() != HOST_CANARY_VISUAL_ANIMATION_RESOURCE {
            return Err(format!(
                "refusing emergency rollback of non-canary resource '{}'",
                id.as_str()
            ));
        }
        let Some(Value::Bool(target)) = desired else {
            return Err("visual.animation rollback requires boolean original value".into());
        };
        #[cfg(windows)]
        {
            pcdx_recovery::gaming::require_clear()?;
            if pcdx_recovery::animation_policy::animation_policy_controlled()? {
                return Err("Animation is policy-controlled".into());
            }
            win32_anim::set(*target)
        }
        #[cfg(not(windows))]
        {
            let _ = target;
            Err("Windows only".into())
        }
    }
}

fn probe_system_protection_read_only() -> std::result::Result<(), String> {
    let backend = WindowsRestorePointBackend::read_only();
    let info = backend
        .probe_protection()
        .map_err(|e| e.bilingual().en.clone())?;
    let (rp_count, rp_note) = match backend.list_restore_points() {
        Ok(list) => (Some(list.len()), "enumerated".to_string()),
        Err(e) => (None, e.bilingual().en.clone()),
    };
    let out = serde_json::json!({
        "mode": "probe-system-protection",
        "read_only": true,
        "zero_writes_performed": true,
        "protection": info,
        "restore_point_count": rp_count,
        "restore_point_enumeration_note": rp_note,
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn host_canary_rollback_visual_animation(
    dir: &Path,
    tx_id: u64,
    confirm_flag: bool,
) -> std::result::Result<(), String> {
    if !confirm_flag {
        return Err(
            "BLOCKED: host-canary-rollback requires --confirm-host-canary-visual-animation.".into(),
        );
    }
    let env_token = std::env::var(HOST_CANARY_ENV_VAR).unwrap_or_default();
    let dpapi = WindowsDpapiProvider::for_explicitly_approved_host_canary(
        HOST_CANARY_VISUAL_ANIMATION_RESOURCE,
        HOST_CANARY_APPROVAL_PHRASE,
        &env_token,
    )
    .map_err(|e| format!("{e:?}"))?;
    let acl = WindowsStorageAclChecker;
    pcdx_recovery::gaming::require_clear()?;
    let mut whoami = std::process::Command::new(r"C:\Windows\System32\whoami.exe");
    whoami.args(["/user", "/fo", "csv", "/nh"]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        whoami.creation_flags(CREATE_NO_WINDOW);
    }
    let identity = whoami.output().map_err(|e| e.to_string())?;
    let current_sid = if identity.status.success() {
        String::from_utf8_lossy(&identity.stdout)
            .trim()
            .rsplit(',')
            .next()
            .map(|v| v.trim_matches('"').to_string())
    } else {
        None
    };
    // Pre-validate tx ownership strictly read-only so a wrong-user invocation never mutates disk.
    {
        let inspected = RecoveryEngine::inspect_with_keystore(dir, &dpapi, &acl)
            .map_err(|e| format!("{e:?}"))?;
        let sid = &inspected
            .metadata(tx_id)
            .map_err(|e| e.to_string())?
            .target_user_sid;
        if current_sid.as_deref() != Some(sid.as_str()) {
            return Err("Recovery target user does not match the interactive identity".into());
        }
    }
    pcdx_recovery::gaming::require_clear()?;
    let mut engine =
        RecoveryEngine::open_with_keystore(dir, &dpapi, &acl).map_err(|e| format!("{e:?}"))?;
    let sid = &engine
        .metadata(tx_id)
        .map_err(|e| e.to_string())?
        .target_user_sid;
    if current_sid.as_deref() != Some(sid.as_str()) {
        return Err("Recovery target user does not match the interactive identity".into());
    }
    let mut adapter = StandaloneVisualAnimationRollbackAdapter { allow_write: true };
    engine
        .rollback_transaction(tx_id, &[], &mut adapter)
        .map_err(|e| e.to_string())?;
    let post_read = adapter
        .read(&ResourceId::new(HOST_CANARY_VISUAL_ANIMATION_RESOURCE).map_err(|e| e.to_string())?);
    let out = serde_json::json!({
        "mode": "host-canary-rollback",
        "resource": HOST_CANARY_VISUAL_ANIMATION_RESOURCE,
        "tx_id": tx_id,
        "final_state": format!("{:?}", engine.state(tx_id).map_err(|e| e.to_string())?),
        "post_rollback_observation": format!("{post_read:?}"),
        "gui_required": false,
        "new_restore_point_required": false,
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn inspect_v2_read_only(dir: &Path) -> std::result::Result<(), String> {
    let dir_exists = dir.exists();
    let acl_report = if dir_exists {
        Some(
            WindowsStorageAclChecker
                .inspect_storage_acl(dir)
                .map_err(|e| format!("{e:?}"))?,
        )
    } else {
        None
    };
    let acl_ok = acl_report
        .as_ref()
        .is_some_and(|r| r.is_restrictive_admin_only());
    let hw_vm = detect_disposable_vm_hardware_readonly();
    let report = serde_json::json!({
        "mode": "inspect-v2",
        "read_only": true,
        "zero_writes_performed": true,
        "dir": dir,
        "dir_exists": dir_exists,
        "key_file_present": dir_exists && dir.join(KEY_FILE_NAME).exists(),
        "store_meta_present": dir_exists && dir.join("recovery-store.v2.meta").exists(),
        "journal_v2_present": dir_exists && dir.join("recovery-journal.v2").exists(),
        "head_seal_v2_present": dir_exists && dir.join("recovery-head.v2.seal").exists(),
        "acl_restrictive_admin_only": acl_ok,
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
    // Strictly read-only inspection: never opens recovery files for write, never deletes
    // `.seal.tmp`, and never silently heals a lagging head seal.
    let inspected =
        RecoveryEngine::inspect_with_expected_store_id(dir, &loaded.key, &loaded.store_id)
            .map_err(|e| e.to_string())?;
    let lagging = inspected.lagging_seal_detected();
    let pending_tmp = inspected.pending_temp_seal_present();
    if !lagging {
        inspected.verify_journal().map_err(|e| e.to_string())?;
    }
    let fp = loaded.key.fingerprint_sha256_hex();
    let txs: Vec<serde_json::Value> = inspected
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
        "read_only": true,
        "zero_writes_performed": true,
        "dpapi_unseal_ok": true,
        "hardware_vm_evidence": hw_vm,
        "key_fingerprint_sha256_prefix": &fp[..16.min(fp.len())],
        "store_id": loaded.store_id,
        "healed_lagging_seal": inspected.healed_lagging_seal(),
        "lagging_seal_detected": lagging,
        "pending_temp_seal_present": pending_tmp,
        "recovery_required": lagging || pending_tmp,
        "integrity_verified": !lagging,
        "transaction_count": txs.len(),
        "transactions": txs,
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn emergency_rollback_v2(
    dir: &Path,
    tx_id: Option<u64>,
    confirm_flag: bool,
) -> std::result::Result<(), String> {
    if !confirm_flag {
        return Err("BLOCKED: emergency v2 rollback requires --confirm-emergency-rollback.".into());
    }
    let dpapi = WindowsDpapiProvider::with_explicit_vm_or_production_opt_in();
    let acl = WindowsStorageAclChecker;
    if !acl
        .inspect_storage_acl(dir)
        .map_err(|e| e.bilingual().en.clone())?
        .is_restrictive_admin_only()
    {
        return Err(
            "Protected recovery store ACL check failed / فشل فحص صلاحيات مخزن الاسترداد المحمي"
                .into(),
        );
    }
    pcdx_recovery::gaming::require_clear()?;
    let mut whoami = std::process::Command::new(r"C:\Windows\System32\whoami.exe");
    whoami.args(["/user", "/fo", "csv", "/nh"]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        whoami.creation_flags(CREATE_NO_WINDOW);
    }
    let identity = whoami.output().map_err(|e| e.to_string())?;
    let current_sid = if identity.status.success() {
        String::from_utf8_lossy(&identity.stdout)
            .trim()
            .rsplit(',')
            .next()
            .map(|v| v.trim_matches('"').to_string())
    } else {
        None
    };

    // Read-only preflight before opening the store for write
    let restore_scope = {
        let inspected =
            RecoveryEngine::inspect_with_keystore(dir, &dpapi, &acl).map_err(|e| e.to_string())?;
        if let Some(id) = tx_id {
            let meta = inspected.metadata(id).map_err(|e| e.to_string())?;
            let has_user_res = inspected
                .transaction_resources(id)
                .map_err(|e| e.to_string())?
                .iter()
                .any(|r| pcdx_recovery::real_adapters::is_user_scoped_resource(r.as_str()));
            if has_user_res && current_sid.as_deref() != Some(meta.target_user_sid.as_str()) {
                return Err(
                    "Transaction includes per-user settings; run as the same interactive administrator account / تتضمن المعاملة إعدادات مستخدم ويجب تشغيلها بنفس حساب المسؤول التفاعلي"
                        .into(),
                );
            }
            None
        } else {
            let scope = inspected
                .restore_all_scope()
                .ok_or("No active transactions to restore / لا توجد معاملات نشطة للاستعادة")?;
            for id in &scope.transactions {
                let meta = inspected.metadata(*id).map_err(|e| e.to_string())?;
                let has_user_res = inspected
                    .transaction_resources(*id)
                    .map_err(|e| e.to_string())?
                    .iter()
                    .any(|r| pcdx_recovery::real_adapters::is_user_scoped_resource(r.as_str()));
                if has_user_res && current_sid.as_deref() != Some(meta.target_user_sid.as_str()) {
                    return Err(
                        "Journal contains per-user settings for another account; run as that interactive administrator / يحتوي السجل على إعدادات مستخدم لحساب آخر"
                            .into(),
                    );
                }
            }
            Some(scope)
        }
    };

    pcdx_recovery::gaming::require_clear()?;
    let mut engine =
        RecoveryEngine::open_with_keystore(dir, &dpapi, &acl).map_err(|e| e.to_string())?;
    #[cfg(windows)]
    let mut adapter = pcdx_recovery::real_adapters::WindowsRealTweaksAdapter::writable(
        pcdx_recovery::real_adapters::win32::Win32RealTweakBackend::for_authorized_production_write(
        ),
    );
    #[cfg(not(windows))]
    return Err("Emergency v2 rollback is Windows-only".into());

    #[cfg(windows)]
    {
        let out = if let Some(id) = tx_id {
            engine
                .rollback_transaction(id, &[], &mut adapter)
                .map_err(|e| e.to_string())?;
            serde_json::json!({
                "mode": "rollback-v2",
                "tx_id": id,
                "final_state": format!("{:?}", engine.state(id).map_err(|e| e.to_string())?),
                "gui_required": false,
                "new_restore_point_required": false,
            })
        } else {
            let scope = restore_scope.ok_or("Missing restore scope")?;
            let rows = engine
                .restore_reviewed_scope(&scope, &mut adapter)
                .map_err(|e| e.to_string())?;
            let conflicts = rows
                .iter()
                .filter(|r| r.conflict_resource.is_some())
                .count();
            let adapter_errors = rows
                .iter()
                .filter(|r| r.adapter_error_resource.is_some())
                .count();
            let restored = rows.iter().filter(|r| !r.has_failure()).count();
            let out = serde_json::json!({
                "mode": "restore-all-v2",
                "ok": conflicts == 0 && adapter_errors == 0,
                "restored_count": restored,
                "total_count": rows.len(),
                "conflict_count": conflicts,
                "adapter_error_count": adapter_errors,
                "rows": rows,
                "gui_required": false,
                "new_restore_point_required": false,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
            );
            if conflicts > 0 || adapter_errors > 0 {
                return Err(format!(
                    "Restore All completed with {conflicts} conflict(s) and {adapter_errors} adapter error(s)"
                ));
            }
            return Ok(());
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
        );
        Ok(())
    }
}

fn run() -> std::result::Result<(), String> {
    let mut args = std::env::args_os().skip(1);
    let command = args
        .next()
        .ok_or_else(|| Error::Invalid("missing command").to_string())?;

    if command == "probe-system-protection" && args.len() == 0 {
        return probe_system_protection_read_only();
    }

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
    if command == "host-canary-rollback" {
        let tx_id = args
            .next()
            .and_then(|s| s.to_str()?.parse::<u64>().ok())
            .ok_or_else(|| Error::Invalid("expected transaction number").to_string())?;
        let confirm = args
            .next()
            .is_some_and(|a| a == "--confirm-host-canary-visual-animation")
            && args.len() == 0;
        return host_canary_rollback_visual_animation(&dir, tx_id, confirm);
    }
    if command == "rollback-v2" {
        let tx_id = args
            .next()
            .and_then(|s| s.to_str()?.parse::<u64>().ok())
            .ok_or_else(|| Error::Invalid("expected transaction number").to_string())?;
        let confirm = args
            .next()
            .is_some_and(|a| a == "--confirm-emergency-rollback")
            && args.len() == 0;
        return emergency_rollback_v2(&dir, Some(tx_id), confirm);
    }
    if command == "restore-all-v2" {
        let confirm = args
            .next()
            .is_some_and(|a| a == "--confirm-emergency-rollback")
            && args.len() == 0;
        return emergency_rollback_v2(&dir, None, confirm);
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
                "Recovery error / خطأ في الاسترداد — {e}\nstatus DIR | rollback DIR TX [RESOURCE ...] | inspect-v2 DIR | probe-system-protection | verify-v2-dpapi DIR --confirm-vm-dpapi | host-canary-rollback DIR TX --confirm-host-canary-visual-animation"
            );
            std::process::ExitCode::FAILURE
        }
    }
}
