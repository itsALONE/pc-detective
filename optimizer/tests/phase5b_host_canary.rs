//! Phase 5B automated tests for the narrowly scoped `visual.animation` host canary workflow.
//!
//! 100% isolated & zero-host-write: uses mock Win32/SystemRestore/DPAPI/ACL backends and temp dirs.
//! Also asserts that all existing VM-only guards remain completely intact on a bare-metal host.

use pcdx_optimizer::{
    adapters::{MockVisualAnimationBackend, VisualAnimationAdapter, VisualAnimationBackend},
    host_acceptance::{
        preflight_host_canary_read_only, run_visual_animation_acceptance_workflow,
        validate_host_canary_gate,
    },
};
use pcdx_recovery::{
    engine::RecoveryEngine,
    keystore::{
        MockDpapiProvider, MockStorageAclChecker, WindowsDpapiProvider,
        HOST_CANARY_APPROVAL_PHRASE, HOST_CANARY_ENV_VALUE, HOST_CANARY_VISUAL_ANIMATION_RESOURCE,
    },
    restore_point::{
        RestorePointBackend, RestorePointError, RestorePointRecord, SystemProtectionInfo,
        SystemRestoreAvailability,
    },
    TransactionState,
};
use std::{
    cell::RefCell,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "pcdx_phase5b_{label}_{}_{}",
        std::process::id(),
        id
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

struct MockRestoreBackend {
    enabled: bool,
    points: RefCell<Vec<RestorePointRecord>>,
    next_seq: RefCell<u32>,
    create_calls: RefCell<usize>,
}

impl MockRestoreBackend {
    fn new(enabled: bool) -> Self {
        Self {
            enabled,
            points: RefCell::new(vec![RestorePointRecord {
                sequence_number: 9,
                description: "Baseline Windows Restore Point".into(),
                creation_time: "20261127000000.000000-000".into(),
                restore_point_type: 12,
                event_type: 100,
            }]),
            next_seq: RefCell::new(10),
            create_calls: RefCell::new(0),
        }
    }
}

impl RestorePointBackend for MockRestoreBackend {
    fn probe_protection(&self) -> Result<SystemProtectionInfo, RestorePointError> {
        Ok(SystemProtectionInfo {
            availability: if self.enabled {
                SystemRestoreAvailability::Available
            } else {
                SystemRestoreAvailability::SystemProtectionDisabled
            },
            system_drive: "C:".into(),
            protection_enabled: Some(self.enabled),
            frequency_limit_minutes: Some(1440),
            detail: "mock SPP probe".into(),
        })
    }

    fn list_restore_points(&self) -> Result<Vec<RestorePointRecord>, RestorePointError> {
        Ok(self.points.borrow().clone())
    }

    fn create_restore_point(&self, description: &str) -> Result<(), RestorePointError> {
        *self.create_calls.borrow_mut() += 1;
        let mut seq = self.next_seq.borrow_mut();
        let cur = *seq;
        *seq += 1;
        self.points.borrow_mut().push(RestorePointRecord {
            sequence_number: cur,
            description: description.to_string(),
            creation_time: "20261127120000.000000-000".into(),
            restore_point_type: 12,
            event_type: 100,
        });
        Ok(())
    }
}

#[test]
fn phase5b_complete_10_step_visual_animation_canary_workflow_passes_and_restores_exact_original() {
    let dir = temp_dir("full_10_step");
    let mut backend = MockVisualAnimationBackend::new(false);
    let rp = MockRestoreBackend::new(true);
    let dpapi = MockDpapiProvider::for_machine(b"host-canary-machine-key");
    let acl = MockStorageAclChecker::admin_only_protected();

    let report = run_visual_animation_acceptance_workflow(
        &dir,
        HOST_CANARY_APPROVAL_PHRASE,
        HOST_CANARY_ENV_VALUE,
        true,
        "S-1-5-21-1001",
        "S-1-5-21-1001",
        "CANARY01",
        "2026-11-27T12:00:00Z",
        &mut backend,
        &rp,
        &dpapi,
        &acl,
        |b, external_val| {
            b.simulate_external_change(external_val);
            Ok(())
        },
        |store_dir, tx_id, b| {
            // Simulates independent pcdx-emergency-recovery.exe opening the sealed store without GUI!
            let mut engine = RecoveryEngine::open_with_keystore(store_dir, &dpapi, &acl)
                .map_err(|e| format!("{e:?}"))?;
            struct Borrow<'a>(&'a mut MockVisualAnimationBackend);
            impl VisualAnimationBackend for Borrow<'_> {
                fn read_animation(&self) -> pcdx_optimizer::adapters::VisualAnimationReading {
                    self.0.read_animation()
                }
                fn write_animation(&mut self, enabled: bool) -> Result<(), String> {
                    self.0.write_animation(enabled)
                }
            }
            let mut adapter = VisualAnimationAdapter::new(Borrow(b));
            engine
                .rollback_transaction(tx_id, &[], &mut adapter)
                .map_err(|e| e.to_string())?;
            engine.state(tx_id).map_err(|e| e.to_string())
        },
    )
    .expect("complete 10-step visual.animation acceptance workflow must pass");

    assert_eq!(report.status, "PASS");
    assert_eq!(report.resource_id, HOST_CANARY_VISUAL_ANIMATION_RESOURCE);
    assert!(!report.original_value);
    assert!(report.toggled_value);
    assert!(report.tx1_verified_toggled);
    assert!(report.tx1_verified_restored);
    assert!(report.tx2_external_conflict_detected);
    assert_eq!(
        report.tx2_conflict_resource.as_deref(),
        Some("visual.animation")
    );
    assert!(report.tx3_emergency_recovery_ok);
    assert!(!report.final_observed_value);
    assert!(report.exact_original_state_restored);
    assert!(!report.new_restore_point_required_for_undo_or_emergency);
    // Exactly ONE restore point created for the whole workflow (Undo & Emergency NEVER require a new one).
    assert_eq!(*rp.create_calls.borrow(), 1);
    assert!(!backend.current_enabled());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn phase5b_canary_gate_blocks_other_resources_wrong_tokens_gaming_separate_admin_policy_and_vm_guard_intact(
) {
    // 1. Refuses any non-visual.animation resource (all other 144 entries stay disabled!)
    assert!(validate_host_canary_gate(
        "reg.gamedvr-enabled",
        HOST_CANARY_APPROVAL_PHRASE,
        HOST_CANARY_ENV_VALUE,
        true,
        "S-1-5-21-1001",
        "S-1-5-21-1001",
    )
    .is_err());

    // 2. Refuses wrong phrase or env token
    assert!(validate_host_canary_gate(
        HOST_CANARY_VISUAL_ANIMATION_RESOURCE,
        "WRONG-PHRASE",
        HOST_CANARY_ENV_VALUE,
        true,
        "S-1-5-21-1001",
        "S-1-5-21-1001",
    )
    .is_err());
    assert!(validate_host_canary_gate(
        HOST_CANARY_VISUAL_ANIMATION_RESOURCE,
        HOST_CANARY_APPROVAL_PHRASE,
        "WRONG-ENV",
        true,
        "S-1-5-21-1001",
        "S-1-5-21-1001",
    )
    .is_err());

    // 3. Refuses when gaming safety gate is active
    assert!(validate_host_canary_gate(
        HOST_CANARY_VISUAL_ANIMATION_RESOURCE,
        HOST_CANARY_APPROVAL_PHRASE,
        HOST_CANARY_ENV_VALUE,
        false,
        "S-1-5-21-1001",
        "S-1-5-21-1001",
    )
    .is_err());

    // 4. Refuses Separate-Admin Scope::User mismatch
    assert!(validate_host_canary_gate(
        HOST_CANARY_VISUAL_ANIMATION_RESOURCE,
        HOST_CANARY_APPROVAL_PHRASE,
        HOST_CANARY_ENV_VALUE,
        true,
        "S-1-5-21-1001",
        "S-1-5-21-500",
    )
    .is_err());

    // 5. Refuses when Group Policy controls visual.animation (zero writes!)
    let dir_gp = temp_dir("gp_blocked");
    let mut gp_backend = MockVisualAnimationBackend::new(false);
    gp_backend.set_policy_controlled(true);
    let rp_ok = MockRestoreBackend::new(true);
    let dpapi = MockDpapiProvider::for_machine(b"gp-key");
    let acl = MockStorageAclChecker::admin_only_protected();
    let res_gp = run_visual_animation_acceptance_workflow(
        &dir_gp,
        HOST_CANARY_APPROVAL_PHRASE,
        HOST_CANARY_ENV_VALUE,
        true,
        "S-1-5-21-1001",
        "S-1-5-21-1001",
        "GPBLOCK",
        "2026-11-27T12:00:00Z",
        &mut gp_backend,
        &rp_ok,
        &dpapi,
        &acl,
        |_, _| Ok(()),
        |_, _, _| Ok(TransactionState::RolledBack),
    );
    assert!(res_gp.is_err());
    assert_eq!(gp_backend.write_count(), 0);
    assert_eq!(*rp_ok.create_calls.borrow(), 0);
    let _ = std::fs::remove_dir_all(&dir_gp);

    // 6. Refuses when System Protection is disabled (zero writes!)
    let dir_sr = temp_dir("sr_disabled");
    let mut sr_backend = MockVisualAnimationBackend::new(false);
    let rp_off = MockRestoreBackend::new(false);
    let res_sr = run_visual_animation_acceptance_workflow(
        &dir_sr,
        HOST_CANARY_APPROVAL_PHRASE,
        HOST_CANARY_ENV_VALUE,
        true,
        "S-1-5-21-1001",
        "S-1-5-21-1001",
        "SROFF",
        "2026-11-27T12:00:00Z",
        &mut sr_backend,
        &rp_off,
        &dpapi,
        &acl,
        |_, _| Ok(()),
        |_, _, _| Ok(TransactionState::RolledBack),
    );
    assert!(res_sr.is_err());
    assert_eq!(sr_backend.write_count(), 0);
    let _ = std::fs::remove_dir_all(&dir_sr);

    // 7. Existing VM-only SMBIOS DPAPI guard MUST remain intact (still blocks bare metal!).
    let hw = pcdx_recovery::keystore::detect_disposable_vm_hardware_readonly();
    if !hw.is_verified_hypervisor_vm {
        assert!(WindowsDpapiProvider::for_verified_disposable_vm().is_err());
    }

    // 8. Scoped host canary DPAPI refuses non-visual.animation resources
    assert!(WindowsDpapiProvider::for_explicitly_approved_host_canary(
        "power.performance",
        HOST_CANARY_APPROVAL_PHRASE,
        HOST_CANARY_ENV_VALUE,
    )
    .is_err());

    // 9. Live read-only preflight performs zero writes and observes real visual.animation cleanly.
    let dir_pf = temp_dir("preflight_ro");
    let pf = preflight_host_canary_read_only(&dir_pf).expect("read-only preflight must succeed");
    assert!(pf.zero_writes_performed);
    assert_eq!(pf.resource_id, HOST_CANARY_VISUAL_ANIMATION_RESOURCE);
    assert!(pf.visual_animation_observed.is_some());
    let _ = std::fs::remove_dir_all(&dir_pf);
}
