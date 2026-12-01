//! Phase 5B: Narrowly Scoped Controlled Host Acceptance Workflow for `visual.animation` ONLY.
//!
//! Architectural & safety invariants:
//! - Strictly scoped to the single low-risk allowlisted resource `visual.animation`
//!   (`SystemParametersInfoW` `SPI_GETANIMATION` / `SPI_SETANIMATION`).
//! - NEVER bypasses or weakens any VM-only guard (`for_verified_disposable_vm()`,
//!   `verify-v2-dpapi`, or `PHASE3_EXECUTABLE_ALLOWLIST`).
//! - Keeps all other 144 catalog resources disabled for real writes.
//! - Default mode (`preflight_host_canary_read_only`) performs ZERO writes.
//! - Live execution requires ALL FIVE independent gates simultaneously:
//!   1. Explicit CLI flag (`--execute-approved-host-canary`)
//!   2. Exact approval phrase (`APPROVE-HOST-VISUAL-ANIMATION-ONLY`)
//!   3. Exact environment token (`PCDX_HOST_CANARY_VISUAL_ANIMATION=YES_SINGLE_LOW_RISK_TEST`)
//!   4. Elevated Administrator session + matching interactive user SID (`Scope::User` guard)
//!   5. Gaming Safety Gate clear + verified Windows System Protection & unique restore point
//! - Always verifies exact original-state restoration across:
//!   - Undo Last Optimization (without creating another restore point)
//!   - External modification conflict detection (refuses silent overwrite)
//!   - Independent Emergency Recovery without the GUI.

use crate::{
    adapters::{
        VisualAnimationAdapter, VisualAnimationBackend, VisualAnimationReading,
        Win32VisualAnimationBackend, VISUAL_ANIMATION_ID,
    },
    scan::{check_gaming_safety_gate, GamingSafetyGateReport},
};
use pcdx_recovery::{
    crypto::sha256_hex,
    engine::RecoveryEngine,
    keystore::{
        DpapiProvider, StorageAclChecker, WindowsStorageAclChecker, HOST_CANARY_APPROVAL_PHRASE,
        HOST_CANARY_ENV_VALUE, HOST_CANARY_VISUAL_ANIMATION_RESOURCE,
    },
    restore_point::{
        create_verified_restore_point, RestorePointBackend, RestorePointVerification,
        SystemProtectionInfo, WindowsRestorePointBackend,
    },
    Change, Error, ResourceId, TransactionState, Value,
};
use serde::Serialize;
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
pub struct HostCanaryPreflightReport {
    pub mode: &'static str,
    pub resource_id: &'static str,
    pub zero_writes_performed: bool,
    pub gaming_safety_gate: GamingSafetyGateReport,
    pub visual_animation_observed: Option<bool>,
    pub visual_animation_policy_controlled: bool,
    pub visual_animation_read_detail: String,
    pub proposed_test_toggle_value: Option<bool>,
    pub system_protection: SystemProtectionInfo,
    pub restore_point_count: Option<usize>,
    pub restore_point_enumeration_note: String,
    pub store_dir: String,
    pub store_acl_restrictive_admin_only: bool,
    pub ready_for_explicit_approval: bool,
    pub preflight_notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostCanaryExecutionReport {
    pub status: &'static str,
    pub resource_id: &'static str,
    pub original_value: bool,
    pub toggled_value: bool,
    pub restore_point: RestorePointVerification,
    pub tx1_apply_and_undo_id: u64,
    pub tx1_verified_toggled: bool,
    pub tx1_verified_restored: bool,
    pub tx2_conflict_tx_id: u64,
    pub tx2_external_conflict_detected: bool,
    pub tx2_conflict_resource: Option<String>,
    pub tx3_emergency_tx_id: u64,
    pub tx3_emergency_recovery_ok: bool,
    pub final_observed_value: bool,
    pub exact_original_state_restored: bool,
    pub new_restore_point_required_for_undo_or_emergency: bool,
}

/// 100% read-only pre-flight check for the `visual.animation` host canary test.
/// Performs ZERO writes to Windows settings, registry, System Restore, or recovery files.
pub fn preflight_host_canary_read_only(
    store_dir: &Path,
) -> Result<HostCanaryPreflightReport, String> {
    let gaming_gate = check_gaming_safety_gate()?;
    let anim = Win32VisualAnimationBackend::read_only().read_animation();
    let (observed, policy_ctrl, anim_detail) = match anim {
        VisualAnimationReading::Observed {
            enabled,
            policy_controlled,
        } => (
            Some(enabled),
            policy_controlled,
            format!("Observed(enabled={enabled}, policy_controlled={policy_controlled})"),
        ),
        VisualAnimationReading::Unsupported(m) => (None, false, format!("Unsupported({m})")),
        VisualAnimationReading::AccessDenied(m) => (None, false, format!("AccessDenied({m})")),
        VisualAnimationReading::Error(m) => (None, false, format!("Error({m})")),
    };

    let rp_backend = WindowsRestorePointBackend::read_only();
    let sys_prot = rp_backend.probe_protection().map_err(|e| {
        let b = e.bilingual();
        format!("{} / {}", b.en, b.ar)
    })?;
    let (rp_count, rp_note) = match rp_backend.list_restore_points() {
        Ok(list) => (Some(list.len()), "enumerated".to_string()),
        Err(e) => {
            let b = e.bilingual();
            (None, format!("{} / {}", b.en, b.ar))
        }
    };

    let acl_ok = if store_dir.exists() {
        WindowsStorageAclChecker
            .inspect_storage_acl(store_dir)
            .map(|r| r.is_restrictive_admin_only())
            .unwrap_or(false)
    } else {
        false
    };

    let mut notes = Vec::new();
    if !gaming_gate.clear {
        if let Some(ref err) = gaming_gate.error {
            notes.push(format!("Blocked: Gaming safety gate probe error: {err}"));
        } else {
            let items: Vec<&str> = gaming_gate
                .blockers
                .iter()
                .map(|b| b.raw.as_str())
                .collect();
            notes.push(format!(
                "Blocked: Active game/anti-cheat detected ({}) at {} via {}.",
                items.join(", "),
                gaming_gate.timestamp_utc,
                gaming_gate.detection_source
            ));
        }
    }
    if observed.is_none() {
        notes.push("Could not observe visual.animation via SystemParametersInfoW.".into());
    }
    if policy_ctrl {
        notes.push("Blocked: visual.animation is controlled by Windows Group Policy (TurnOffSPIAnimations).".into());
    }
    let sp_ready = sys_prot.protection_enabled == Some(true)
        && sys_prot.availability
            == pcdx_recovery::restore_point::SystemRestoreAvailability::Available;
    if !sp_ready {
        notes.push(format!(
            "System Protection not available ({:?}): {}. Ensure System Protection is enabled on C: and the VSS service is available before live canary.",
            sys_prot.availability, sys_prot.detail
        ));
    }
    if !acl_ok {
        notes.push("Isolated canary recovery directory not yet initialized with admin-only protected ACLs (expected prior to approval).".into());
    }

    let ready = gaming_gate.clear && observed.is_some() && !policy_ctrl && sp_ready && acl_ok;
    Ok(HostCanaryPreflightReport {
        mode: "host-canary-visual-animation-preflight",
        resource_id: VISUAL_ANIMATION_ID,
        zero_writes_performed: true,
        gaming_safety_gate: gaming_gate,
        visual_animation_observed: observed,
        visual_animation_policy_controlled: policy_ctrl,
        visual_animation_read_detail: anim_detail,
        proposed_test_toggle_value: observed.map(|v| !v),
        system_protection: sys_prot,
        restore_point_count: rp_count,
        restore_point_enumeration_note: rp_note,
        store_dir: store_dir.display().to_string(),
        store_acl_restrictive_admin_only: acl_ok,
        ready_for_explicit_approval: ready,
        preflight_notes: notes,
    })
}

/// Validates the narrow host-canary authorization envelope.
/// Strictly refuses any resource other than `visual.animation` or missing approval tokens.
pub fn validate_host_canary_gate(
    resource_id: &str,
    approval_phrase: &str,
    env_token: &str,
    gaming_gate_clear: bool,
    target_user_sid: &str,
    acting_user_sid: &str,
) -> Result<(), String> {
    if resource_id != HOST_CANARY_VISUAL_ANIMATION_RESOURCE {
        return Err(format!(
            "BLOCKED: Host canary mechanism permits ONLY '{}', refused '{resource_id}'.",
            HOST_CANARY_VISUAL_ANIMATION_RESOURCE
        ));
    }
    if approval_phrase != HOST_CANARY_APPROVAL_PHRASE {
        return Err("BLOCKED: Missing or invalid host canary approval phrase.".into());
    }
    if env_token != HOST_CANARY_ENV_VALUE {
        return Err("BLOCKED: Missing or invalid host canary environment token.".into());
    }
    if !gaming_gate_clear {
        return Err("BLOCKED: Active game or anti-cheat detected; host canary refused.".into());
    }
    if target_user_sid.is_empty()
        || acting_user_sid.is_empty()
        || target_user_sid != acting_user_sid
    {
        return Err(
            "BLOCKED (UserScopeProfileMismatch): Scope::User visual.animation canary must execute under the same interactive user SID."
                .into(),
        );
    }
    Ok(())
}

/// Complete 10-step controlled acceptance workflow for `visual.animation` ONLY:
/// 1. Original state detection (`SPI_GETANIMATION` + GP check)
/// 2. Verified recovery prerequisites (System Protection + unique marked restore point + ACL/DPAPI KeyStore)
/// 3. Protected original-state snapshot (HMAC-chained `recovery-journal.v2` + atomic `head.seal`)
/// 4. Explicit authorization gate (strict allowlist + approval phrase + env token + non-gaming + SID match)
/// 5. Apply toggled state (`!orig`)
/// 6. Independent verification (`observed == !orig`)
/// 7. Undo Last Optimization (NO new restore point)
/// 8. Exact original-state restoration verification (`observed == orig`)
/// 9. External modification conflict detection (apply tx2 -> external mutation -> verify `Error::Conflict` without silent overwrite -> restore `orig`)
/// 10. Independent Emergency Recovery without GUI (apply tx3 -> run `emergency_rollback_fn` -> verify `observed == orig` and `TransactionState::RolledBack`).
#[allow(clippy::too_many_arguments)]
pub fn run_visual_animation_acceptance_workflow<B, F>(
    store_dir: &Path,
    approval_phrase: &str,
    env_token: &str,
    gaming_gate_clear: bool,
    target_user_sid: &str,
    acting_user_sid: &str,
    tx_tag: &str,
    created_at_utc: &str,
    backend: &mut B,
    rp_backend: &dyn RestorePointBackend,
    dpapi: &dyn DpapiProvider,
    acl: &dyn StorageAclChecker,
    mut simulate_external_mutation: impl FnMut(&mut B, bool) -> Result<(), String>,
    mut independent_emergency_rollback: F,
) -> Result<HostCanaryExecutionReport, String>
where
    B: VisualAnimationBackend,
    F: FnMut(&Path, u64, &mut B) -> Result<TransactionState, String>,
{
    // Step 4 (pre-gate): Fail closed before ANY write or restore-point creation.
    validate_host_canary_gate(
        VISUAL_ANIMATION_ID,
        approval_phrase,
        env_token,
        gaming_gate_clear,
        target_user_sid,
        acting_user_sid,
    )?;

    // Step 1: Original state detection.
    let orig =
        match backend.read_animation() {
            VisualAnimationReading::Observed {
                enabled,
                policy_controlled: false,
            } => enabled,
            VisualAnimationReading::Observed {
                policy_controlled: true,
                ..
            } => return Err(
                "BLOCKED: visual.animation is controlled by Windows Group Policy; refusing canary."
                    .into(),
            ),
            other => {
                return Err(format!(
                    "BLOCKED: Unable to detect original visual.animation state: {other:?}"
                ))
            }
        };
    let toggled = !orig;

    // Step 2: Verified recovery prerequisites (System Protection + unique marked restore point + DPAPI/ACL store).
    let rp_verif =
        create_verified_restore_point(rp_backend, tx_tag, created_at_utc).map_err(|e| {
            let b = e.bilingual();
            format!("{} / {}", b.en, b.ar)
        })?;
    let mut engine = RecoveryEngine::create_with_keystore(store_dir, dpapi, acl)
        .map_err(|e| format!("KeyStore/RecoveryEngine init failed: {e:?}"))?;

    let rid = ResourceId::new(VISUAL_ANIMATION_ID).map_err(|e| e.to_string())?;
    let make_change = |val: bool| Change {
        id: rid.clone(),
        desired: Some(Value::Bool(val)),
        requires: vec![],
    };
    let plan_digest = sha256_hex(
        format!("host-canary:{VISUAL_ANIMATION_ID}:{orig}->{toggled}:{tx_tag}").as_bytes(),
    );

    // Steps 3, 5, 6: Protected original snapshot + Apply toggled state + Independent verification.
    let tx1_id = {
        let mut adapter = VisualAnimationAdapter::new(BackendBorrow(backend));
        engine
            .apply_transaction(
                plan_digest.clone(),
                target_user_sid.to_string(),
                Some(acting_user_sid.to_string()),
                rp_verif.clone(),
                vec![make_change(toggled)],
                &mut adapter,
            )
            .map_err(|e| format!("Step 5 (TX1 apply) failed: {e}"))?
    };
    let tx1_verified_toggled = matches!(
        backend.read_animation(),
        VisualAnimationReading::Observed {
            enabled,
            policy_controlled: false
        } if enabled == toggled
    );
    if !tx1_verified_toggled {
        return Err(
            "Step 6 failed: independent read did not observe toggled visual.animation state."
                .into(),
        );
    }

    // Steps 7 & 8: Undo Last Optimization (NO new restore point) + Exact restoration check.
    {
        let mut adapter = VisualAnimationAdapter::new(BackendBorrow(backend));
        let undone_tx = engine
            .undo_last_optimization(&mut adapter)
            .map_err(|e| format!("Step 7 (Undo Last Optimization) failed: {e}"))?;
        if undone_tx != tx1_id {
            return Err(format!(
                "Step 7 mismatch: expected undo of TX{tx1_id}, got TX{undone_tx}"
            ));
        }
    }
    let tx1_verified_restored = matches!(
        backend.read_animation(),
        VisualAnimationReading::Observed {
            enabled,
            policy_controlled: false
        } if enabled == orig
    );
    if !tx1_verified_restored {
        return Err(
            "Step 8 failed: Undo Last Optimization did not restore exact original state.".into(),
        );
    }

    // Step 9: External modification conflict handling (TX2: orig -> toggled, then external change -> orig).
    let tx2_id = {
        let mut adapter = VisualAnimationAdapter::new(BackendBorrow(backend));
        engine
            .apply_transaction(
                sha256_hex(format!("{plan_digest}:tx2").as_bytes()),
                target_user_sid.to_string(),
                Some(acting_user_sid.to_string()),
                rp_verif.clone(),
                vec![make_change(toggled)],
                &mut adapter,
            )
            .map_err(|e| format!("Step 9 (TX2 apply) failed: {e}"))?
    };

    // Simulate/apply external change outside RecoveryEngine back to `orig` so engine observes conflict!
    simulate_external_mutation(backend, orig)?;

    let (tx2_conflict_detected, tx2_conflict_res) = {
        let mut adapter = VisualAnimationAdapter::new(BackendBorrow(backend));
        match engine.rollback_transaction(tx2_id, &[], &mut adapter) {
            Err(Error::Conflict(conf_rid)) => (true, Some(conf_rid.as_str().to_string())),
            Ok(()) => {
                return Err(
                    "Step 9 FAILED: RecoveryEngine silently overwrote externally modified state instead of flagging Conflict!"
                        .into(),
                );
            }
            Err(other) => {
                return Err(format!("Step 9 unexpected rollback error: {other}"));
            }
        }
    };

    // Confirm original state is intact after conflict check before Step 10.
    if !matches!(
        backend.read_animation(),
        VisualAnimationReading::Observed {
            enabled,
            policy_controlled: false
        } if enabled == orig
    ) {
        return Err("External animation change; inspect the recovery journal.".into());
    }

    // Step 10: Independent Emergency Recovery WITHOUT GUI (TX3: orig -> toggled, then separate CLI/engine rollback).
    let tx3_id = {
        let mut adapter = VisualAnimationAdapter::new(BackendBorrow(backend));
        engine
            .apply_transaction(
                sha256_hex(format!("{plan_digest}:tx3").as_bytes()),
                target_user_sid.to_string(),
                Some(acting_user_sid.to_string()),
                rp_verif.clone(),
                vec![make_change(toggled)],
                &mut adapter,
            )
            .map_err(|e| format!("Step 10 (TX3 apply) failed: {e}"))?
    };
    // Release lock handle on `engine` before independent Emergency Recovery opens the same store!
    drop(engine);

    let emergency_state = independent_emergency_rollback(store_dir, tx3_id, backend)
        .map_err(|e| format!("Step 10 (Independent Emergency Recovery) failed: {e}"))?;
    if emergency_state != TransactionState::RolledBack {
        return Err(format!(
            "Step 10 failed: expected TX{tx3_id} state RolledBack, got {emergency_state:?}"
        ));
    }

    // Final independent verification that exact original state is restored!
    let final_observed = match backend.read_animation() {
        VisualAnimationReading::Observed {
            enabled,
            policy_controlled: false,
        } => enabled,
        other => {
            return Err(format!("Final verification read failed: {other:?}"));
        }
    };
    if final_observed != orig {
        return Err(format!(
            "Final verification mismatch: expected original={orig}, observed={final_observed}"
        ));
    }

    Ok(HostCanaryExecutionReport {
        status: "PASS",
        resource_id: VISUAL_ANIMATION_ID,
        original_value: orig,
        toggled_value: toggled,
        restore_point: rp_verif,
        tx1_apply_and_undo_id: tx1_id,
        tx1_verified_toggled,
        tx1_verified_restored,
        tx2_conflict_tx_id: tx2_id,
        tx2_external_conflict_detected: tx2_conflict_detected,
        tx2_conflict_resource: tx2_conflict_res,
        tx3_emergency_tx_id: tx3_id,
        tx3_emergency_recovery_ok: true,
        final_observed_value: final_observed,
        exact_original_state_restored: final_observed == orig,
        new_restore_point_required_for_undo_or_emergency: false,
    })
}

struct BackendBorrow<'a, B>(&'a mut B);

impl<B: VisualAnimationBackend> VisualAnimationBackend for BackendBorrow<'_, B> {
    fn read_animation(&self) -> VisualAnimationReading {
        self.0.read_animation()
    }

    fn write_animation(&mut self, enabled: bool) -> Result<(), String> {
        self.0.write_animation(enabled)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ProtectedJournalStatus {
    MissingStore,
    MissingJournalOrKey,
    IncompleteStore,
    RecoveryRequiredLaggingSeal,
    Verified,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProtectedJournalTxEntry {
    pub tx_id: u64,
    pub state: String,
    pub target_user_sid: String,
    pub acting_admin_sid: Option<String>,
    pub restore_point_sequence: u32,
    pub restore_point_marker: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProtectedJournalInspectionReport {
    pub status: ProtectedJournalStatus,
    pub store_dir: String,
    pub store_exists: bool,
    pub acl_restrictive_admin_only: bool,
    pub key_file_exists: bool,
    pub journal_file_exists: bool,
    pub seal_file_exists: bool,
    pub store_meta_exists: bool,
    pub integrity_verified: bool,
    pub lagging_seal_detected: bool,
    pub pending_temp_seal_present: bool,
    pub recovery_required: bool,
    pub transaction_count: usize,
    pub transactions: Vec<ProtectedJournalTxEntry>,
    pub message_en: String,
    pub message_ar: String,
}

/// Strictly read-only inspection of a protected recovery store: checks existence, ACL permissions,
/// missing/incomplete artifacts, and full HMAC journal/seal integrity without ever creating files,
/// deleting `.seal.tmp`, silently healing a lagging seal, or regenerating keys.
pub fn inspect_protected_journal<D: DpapiProvider, A: StorageAclChecker>(
    store_dir: &Path,
    dpapi: &D,
    acl: &A,
) -> Result<ProtectedJournalInspectionReport, String> {
    let dir_str = store_dir.display().to_string();
    if !store_dir.exists() {
        return Ok(ProtectedJournalInspectionReport {
            status: ProtectedJournalStatus::MissingStore,
            store_dir: dir_str,
            store_exists: false,
            acl_restrictive_admin_only: false,
            key_file_exists: false,
            journal_file_exists: false,
            seal_file_exists: false,
            store_meta_exists: false,
            integrity_verified: false,
            lagging_seal_detected: false,
            pending_temp_seal_present: false,
            recovery_required: false,
            transaction_count: 0,
            transactions: Vec::new(),
            message_en: "No protected recovery journal exists yet at this location.".into(),
            message_ar: "لا يوجد سجل استرداد محمي بعد في هذا المسار.".into(),
        });
    }

    let acl_report = acl.inspect_storage_acl(store_dir).map_err(|e| {
        format!(
            "Failed inspecting protected store permissions ({e:?}) / تعذر فحص صلاحيات مجلد الاسترداد المحمي"
        )
    })?;
    if !acl_report.is_restrictive_admin_only() {
        return Err(
            "Protected recovery directory permissions are not admin-only restrictive / صلاحيات مجلد الاسترداد المحمي ليست مقيدة بالمسؤولين فقط"
                .into(),
        );
    }

    let key_file_exists = store_dir.join("recovery-key.v1.dpapi").exists();
    let journal_file_exists = store_dir.join("recovery-journal.v2").exists();
    let seal_file_exists = store_dir.join("recovery-head.v2.seal").exists();
    let store_meta_exists = store_dir.join("recovery-store.v2.meta").exists();
    let pending_temp_seal_present = store_dir.join("recovery-head.v2.seal.tmp").exists();

    if !key_file_exists && !journal_file_exists && !seal_file_exists && !store_meta_exists {
        return Ok(ProtectedJournalInspectionReport {
            status: ProtectedJournalStatus::MissingJournalOrKey,
            store_dir: dir_str,
            store_exists: true,
            acl_restrictive_admin_only: true,
            key_file_exists: false,
            journal_file_exists: false,
            seal_file_exists: false,
            store_meta_exists: false,
            integrity_verified: false,
            lagging_seal_detected: false,
            pending_temp_seal_present,
            recovery_required: false,
            transaction_count: 0,
            transactions: Vec::new(),
            message_en: "Protected store directory exists with valid admin-only ACLs, but no recovery journal has been initialized yet.".into(),
            message_ar: "مجلد الاسترداد المحمي موجود بصلاحيات مسؤول صحيحة، ولم يُنشأ سجل استرداد بعد.".into(),
        });
    }

    if !(key_file_exists && journal_file_exists && seal_file_exists && store_meta_exists) {
        return Ok(ProtectedJournalInspectionReport {
            status: ProtectedJournalStatus::IncompleteStore,
            store_dir: dir_str,
            store_exists: true,
            acl_restrictive_admin_only: true,
            key_file_exists,
            journal_file_exists,
            seal_file_exists,
            store_meta_exists,
            integrity_verified: false,
            lagging_seal_detected: false,
            pending_temp_seal_present,
            recovery_required: true,
            transaction_count: 0,
            transactions: Vec::new(),
            message_en: "Protected recovery store is incomplete (one or more required key/journal/seal/metadata files are missing); existing files were preserved untouched.".into(),
            message_ar: "مخزن الاسترداد المحمي غير مكتمل (أحد ملفات المفتاح أو السجل أو الختم أو البيانات الوصفية مفقود)؛ تم الحفاظ على الملفات الموجودة دون تعديل.".into(),
        });
    }

    let inspected = RecoveryEngine::inspect_with_keystore(store_dir, dpapi, acl).map_err(|e| {
        format!("Protected journal open failed ({e:?}) / تعذر فتح سجل الاسترداد المحمي")
    })?;
    let lagging_seal_detected = inspected.lagging_seal_detected();
    let pending_temp_seal_present = inspected.pending_temp_seal_present();

    let mut transactions = Vec::new();
    for (tx_id, state) in inspected.transactions() {
        let meta = inspected.metadata(tx_id).map_err(|e| e.to_string())?;
        transactions.push(ProtectedJournalTxEntry {
            tx_id,
            state: format!("{state:?}"),
            target_user_sid: meta.target_user_sid.clone(),
            acting_admin_sid: meta.acting_admin_sid.clone(),
            restore_point_sequence: meta.restore_point.sequence_number,
            restore_point_marker: meta.restore_point.unique_marker.clone(),
        });
    }
    let transaction_count = transactions.len();

    if lagging_seal_detected {
        return Ok(ProtectedJournalInspectionReport {
            status: ProtectedJournalStatus::RecoveryRequiredLaggingSeal,
            store_dir: dir_str,
            store_exists: true,
            acl_restrictive_admin_only: true,
            key_file_exists: true,
            journal_file_exists: true,
            seal_file_exists: true,
            store_meta_exists: true,
            integrity_verified: false,
            lagging_seal_detected: true,
            pending_temp_seal_present,
            recovery_required: true,
            transaction_count,
            transactions,
            message_en: format!(
                "Protected recovery journal has 1 authenticated unsealed frame (lagging head seal across {transaction_count} transaction(s)). Read-only inspection preserved all files untouched; run authorized recovery to reconcile the seal."
            ),
            message_ar: format!(
                "يحتوي سجل الاسترداد المحمي على إطار موثّق واحد غير مختوم بعد (تأخّر في ختم الرأس ضمن {transaction_count} معاملة). حافظ الفحص للقراءة فقط على جميع الملفات دون أي تعديل؛ شغّل الاسترداد المصرح به لمزامنة الختم."
            ),
        });
    }

    inspected.verify_journal().map_err(|e| {
        format!(
            "Protected journal integrity check failed ({e:?}) / فشل التحقق من سلامة سجل الاسترداد المحمي"
        )
    })?;

    Ok(ProtectedJournalInspectionReport {
        status: ProtectedJournalStatus::Verified,
        store_dir: dir_str,
        store_exists: true,
        acl_restrictive_admin_only: true,
        key_file_exists: true,
        journal_file_exists: true,
        seal_file_exists: true,
        store_meta_exists: true,
        integrity_verified: true,
        lagging_seal_detected: false,
        pending_temp_seal_present,
        recovery_required: pending_temp_seal_present,
        transaction_count,
        transactions,
        message_en: format!(
            "Protected recovery journal and head seal verified ({transaction_count} transaction(s))."
        ),
        message_ar: format!(
            "تم التحقق من سلامة سجل الاسترداد المحمي وختم الرأس ({transaction_count} معاملة)."
        ),
    })
}
