//! Fixed commands shared by the bilingual Recovery tab and the protected worker.
use super::*;
use pcdx_optimizer::adapters::VisualAnimationAdapter;
use pcdx_recovery::{
    engine::RecoveryEngine,
    gaming::require_clear,
    keystore::{
        StorageAclChecker, HOST_CANARY_APPROVAL_PHRASE as APPROVAL, HOST_CANARY_ENV_VALUE as TOKEN,
    },
    restore_point::{create_verified_restore_point, RestorePointBackend},
    ResourceId,
};

pub(super) fn dispatch(args: Vec<String>) -> Result<(), String> {
    let (token, request) = args.split_last().ok_or("Missing report channel")?;
    if let [_, sid, _, _] = request {
        if *sid != pcdx_optimizer::worker::current_token_sid()? {
            return Err(pcdx_optimizer::recovery_report::PROFILE_MISMATCH.into());
        }
    }
    let mut output = pcdx_optimizer::recovery_report::ReportBuffer::open(token)?;
    let result = execute(request);
    let detail = match &result {
        Ok(s) => s.clone(),
        Err(e) => format!("Recovery stopped / توقف الاسترداد\n{e}"),
    };
    output.write_truncated(&detail)?;
    println!("{detail}");
    result.map(|_| ())
}

fn confirm_recovery(message: &str) -> bool {
    #[cfg(windows)]
    {
        #[link(name = "user32")]
        extern "system" {
            fn MessageBoxW(hwnd: isize, text: *const u16, title: *const u16, kind: u32) -> i32;
        }
        let msg: Vec<_> = message.encode_utf16().chain(Some(0)).collect();
        let title: Vec<_> = "Recovery — PC DETECTIVE X\0".encode_utf16().collect();
        unsafe { MessageBoxW(0, msg.as_ptr(), title.as_ptr(), 0x124) == 6 }
    }
    #[cfg(not(windows))]
    {
        let _ = message;
        false
    }
}

/// Atomically create only missing directories with a protected ACL. Never re-ACL or
/// replace an existing journal. A writable or redirected parent cannot host elevated I/O.
fn prepare_canary_store() -> Result<(), String> {
    let script = r#"
$ErrorActionPreference='Stop'
$env:PSModulePath=Join-Path $PSHOME 'Modules'
$base=[Environment]::GetFolderPath('CommonApplicationData')
if ($base -ne $env:ProgramData){throw 'Unexpected ProgramData path'}
if(([IO.DirectoryInfo]::new($base).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Redirected ProgramData root'}
$acl=New-Object System.Security.AccessControl.DirectorySecurity
$acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
foreach($name in 'PCDetectiveX','HostCanary_VisualAnimation'){
    $base=[IO.Path]::Combine($base,$name)
    $d=[IO.DirectoryInfo]::new($base)
    if(!$d.Exists){$d.Create($acl)}
    $d.Refresh()
    if(($d.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Redirected storage path'}
    $a=$d.GetAccessControl()
    if(-not $a.AreAccessRulesProtected){throw 'Unprotected inherited storage ACL'}
    if($a.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin 'S-1-5-32-544','S-1-5-18'){throw 'Untrusted storage owner'}
    foreach($rule in $a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        if($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin 'S-1-5-32-544','S-1-5-18' -and (([int]$rule.FileSystemRights) -band 0x500D0156)){throw 'Writable storage path'}
    }
}
"#;
    let out = Command::new(pcdx_recovery::gaming::system_powershell()?)
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

fn execute(args: &[String]) -> Result<String, String> {
    let [op, sid, store, tx] = args else {
        return Err("Invalid recovery request".into());
    };
    let self_exe = std::env::current_exe().map_err(|e| e.to_string())?;
    pcdx_optimizer::worker::verify_self_install_boundary(&self_exe)
        .map_err(|e| format!("{} / {}", e.bilingual().en, e.bilingual().ar))?;
    let os = WindowsOsIdentityProvider.inspect_current_caller()?;
    if !os.is_elevated
        || !os.is_admin_member
        || os.worker_session_id == 0
        || sid != &os.worker_process_sid
        || !pcdx_optimizer::worker::is_valid_interactive_user_sid(sid)
    {
        return Err(
            "Use the same interactive Windows administrator account for UAC / يتطلب التفويض حساب مسؤول ويندوز التفاعلي نفسه"
                .into(),
        );
    }
    let dir = match store.as_str() {
        "canary" => default_host_canary_store_dir(),
        "recovery" => default_host_canary_store_dir().with_file_name("Recovery"),
        _ => return Err("Unknown recovery store".into()),
    };
    require_clear()?;
    if op == "points" {
        let b = WindowsRestorePointBackend::read_only();
        let info = b.probe_protection().map_err(|e| e.to_string())?;
        let rows = b.list_restore_points().map_err(|e| e.to_string())?;
        return serde_json::to_string_pretty(&(info, rows)).map_err(|e| e.to_string());
    }
    if op == "point" {
        let mut tag = [0u8; 12];
        pcdx_recovery::crypto::fill_random(&mut tag).map_err(|e| e.to_string())?;
        let tag = pcdx_recovery::crypto::sha256_hex(&tag);
        let v = create_verified_restore_point(
            &WindowsRestorePointBackend::for_confirmed_restore_point(),
            &tag[..24],
            &format!(
                "unix:{}",
                std::time::UNIX_EPOCH
                    .elapsed()
                    .map_err(|e| e.to_string())?
                    .as_secs()
            ),
        )
        .map_err(|e| format!("{}\n{}", e.bilingual().ar, e.bilingual().en))?;
        return serde_json::to_string_pretty(&v).map_err(|e| e.to_string());
    }
    if op == "canary" && store == "canary" {
        let preview = preflight_host_canary_read_only(&dir)?;
        if !preview.gaming_safety_gate.clear
            || preview.visual_animation_observed.is_none()
            || preview.visual_animation_policy_controlled
            || preview.system_protection.protection_enabled != Some(true)
        {
            return Err(serde_json::to_string_pretty(&preview).map_err(|e| e.to_string())?);
        }
        let detail = serde_json::to_string_pretty(&preview).map_err(|e| e.to_string())?;
        if !confirm_recovery(&format!("{detail}\nCreate a restore point and run the live animation test? / هل توافق على إنشاء نقطة استعادة وتنفيذ اختبار الحركة؟")) {
            return Err("Cancelled / أُلغي الاختبار".into());
        }
        require_clear()?;
        prepare_canary_store()?;
        let pre = preflight_host_canary_read_only(&dir)?;
        if !pre.ready_for_explicit_approval
            || !pre.store_acl_restrictive_admin_only
            || fs::read_dir(&dir)
                .map_err(|e| e.to_string())?
                .next()
                .is_some()
        {
            return Err(format!("An empty protected canary store is required / يتطلب الاختبار مخزناً محمياً فارغاً\n{:?}",pre.preflight_notes));
        }
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let emergency = exe.with_file_name("pcdx-emergency-recovery.exe");
        let pin = option_env!("PCDX_EMERGENCY_SHA256")
            .ok_or("Missing emergency executable release pin")?;
        pcdx_optimizer::worker::verify_recovery_binary(&emergency, pin)?;
        let out = Command::new(exe)
            .args([
                "host-canary-visual-animation",
                "--execute-approved-host-canary",
                "--approval-phrase",
                APPROVAL,
                "--store-dir",
            ])
            .arg(dir)
            .arg("--emergency-cli")
            .arg(emergency)
            .env(HOST_CANARY_ENV_VAR, TOKEN)
            .output()
            .map_err(|e| e.to_string())?;
        return if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).into_owned())
        };
    }
    if !matches!(op.as_str(), "history" | "last" | "selected" | "all") {
        return Err("Unsupported recovery command".into());
    }
    let acl = WindowsStorageAclChecker;
    let dpapi = WindowsDpapiProvider::for_explicitly_approved_host_canary(
        HOST_CANARY_VISUAL_ANIMATION_RESOURCE,
        APPROVAL,
        TOKEN,
    )
    .map_err(|e| format!("{e:?}"))?;
    if op == "history" {
        let report =
            pcdx_optimizer::host_acceptance::inspect_protected_journal(&dir, &dpapi, &acl)?;
        return serde_json::to_string_pretty(&report).map_err(|e| e.to_string());
    }
    if !dir.exists() {
        return Err(
            "No protected recovery journal exists yet / لا يوجد سجل استرداد محمي بعد".into(),
        );
    }
    if !acl
        .inspect_storage_acl(&dir)
        .map_err(|e| format!("{e:?}"))?
        .is_restrictive_admin_only()
    {
        return Err("Protected recovery journal unavailable / تعذر فتح سجل الاسترداد المحمي".into());
    }
    // Pre-validate user ownership and explicit interactive confirmation strictly read-only
    // so a cross-user rejection or cancelled "Restore All" prompt NEVER mutates journal/seal files.
    let reviewed_scope = {
        let inspected = RecoveryEngine::inspect_with_keystore(&dir, &dpapi, &acl)
            .map_err(|e| format!("{e:?}"))?;
        for (id, state) in inspected.transactions() {
            if state != TransactionState::RolledBack
                && inspected
                    .metadata(id)
                    .map_err(|e| e.to_string())?
                    .target_user_sid
                    != *sid
            {
                return Err("Journal contains another user's active transaction".into());
            }
        }
        if op == "all" {
            let scope = inspected.restore_all_scope().ok_or(
                "No active transactions in this journal / لا توجد معاملات نشطة في هذا السجل",
            )?;
            if !confirm_recovery(&format!(
                "{}\nRestore all listed transactions? / هل تريد استعادة جميع المعاملات التالية؟\n{:?}",
                dir.display(),
                scope.transactions
            )) {
                return Err("Cancelled / أُلغيت الاستعادة".into());
            }
            Some(scope)
        } else {
            None
        }
    };
    require_clear()?;
    let mut engine =
        RecoveryEngine::open_with_keystore(&dir, &dpapi, &acl).map_err(|e| format!("{e:?}"))?;
    let history = engine.transactions();
    for (id, state) in &history {
        if *state != TransactionState::RolledBack
            && engine
                .metadata(*id)
                .map_err(|e| e.to_string())?
                .target_user_sid
                != *sid
        {
            return Err("Journal contains another user's active transaction".into());
        }
    }
    let mut adapter = VisualAnimationAdapter::new(
        Win32VisualAnimationBackend::with_explicit_host_canary_write(APPROVAL, TOKEN)?,
    );
    match op.as_str() {
        "last" => engine
            .undo_last_optimization(&mut adapter)
            .map(|tx| format!("Rolled back / تم التراجع: {tx}"))
            .map_err(|e| e.to_string()),
        "selected" => {
            let id = tx.parse::<u64>().map_err(|e| e.to_string())?;
            let r = ResourceId::new(HOST_CANARY_VISUAL_ANIMATION_RESOURCE)
                .map_err(|e| e.to_string())?;
            engine
                .rollback_transaction(id, &[r], &mut adapter)
                .map_err(|e| e.to_string())?;
            Ok(format!(
                "TX {id}: visual.animation — restored / تمت الاستعادة"
            ))
        }
        "all" => {
            let scope = reviewed_scope.ok_or(
                "No active transactions in this journal / لا توجد معاملات نشطة في هذا السجل",
            )?;
            let rows = engine
                .restore_reviewed_scope(&scope, &mut adapter)
                .map_err(|e| e.to_string())?;
            let report = serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?;
            if rows.iter().any(|r| r.conflict_resource.is_some()) {
                Err(report)
            } else {
                Ok(report)
            }
        }
        _ => unreachable!(),
    }
}
