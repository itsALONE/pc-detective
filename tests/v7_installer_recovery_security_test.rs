//! PC DETECTIVE X V7 — Installer, Program Files ACL & Recovery Security Boundary Regression Suite.
//!
//! Purely isolated tests (zero host Windows writes, zero UAC, zero Program Files mutations)
//! validating the security contract between `installer/PCDetectiveX_V7.iss`,
//! `scripts/v7_harden_install_acl.ps1`, `optimizer/src/worker.rs`,
//! `optimizer/src/recovery_report.rs`, and `recovery/src/keystore.rs`.

use pc_detective_x::{
    settings::Language,
    ui::screens_optimizer::{format_uac_launch_error, transaction_state_label},
};
use pcdx_optimizer::{
    adapters::{
        nic_simulation::NicPropertyModel,
        service_simulation::plan_service_rehearsal,
        user_preferences::{
            UserPreferenceModel, STARTUP_PCDX_DETAIL_SCAN_KEY, STARTUP_PCDX_TARGET,
        },
    },
    catalog::catalog,
    host_acceptance::{inspect_protected_journal, ProtectedJournalStatus},
    scan::{Observation, Reading, Scan, Status},
    worker::{
        authorize_os_caller, seal_request_envelope, validate_install_integrity,
        verify_authenticated_request_envelope, verify_self_install_boundary, InstallInspector,
        InstallIntegrityPolicy, MockInstallInspector, MockOsIdentityProvider,
        ParentProcessAuthPolicy, UacAuthorizationMode, WindowsInstallInspector, WorkerError,
        WorkerOperation, WorkerRequest, WORKER_PROTOCOL_VERSION,
    },
    Selection,
};
use pcdx_recovery::{
    crypto::SecretKey32,
    engine::{AdapterRead, RecoveryEngine, ResourceAdapter},
    gaming::{format_blockers_bilingual, parse_gaming_safety_gate_json},
    keystore::{KeyStore, KeyStoreError, MockDpapiProvider, MockStorageAclChecker, KEY_FILE_NAME},
    restore_point::{
        create_verified_restore_point, RestorePointBackend, RestorePointError, RestorePointRecord,
        RestorePointVerification, SystemProtectionInfo, SystemRestoreAvailability,
    },
    Change, ResourceId, TransactionState, Value,
};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

fn isolated_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "pcdx-v7-sec-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn hardened_policy(worker_pin: &str) -> InstallIntegrityPolicy {
    InstallIntegrityPolicy {
        allowed_install_roots: InstallIntegrityPolicy::default_protected_roots(),
        expected_worker_sha256: worker_pin.into(),
        expected_dependencies_sha256: BTreeMap::new(),
        expected_manifest_name: None,
        expected_manifest_sha256: None,
        require_admin_only_acl: true,
        require_dacl_protected: true,
        require_parent_dir_hardened: true,
        forbid_reparse_points: true,
    }
}

fn compliant_inspector(worker_pin: &str) -> MockInstallInspector {
    MockInstallInspector {
        canonical_override: None,
        worker_sha256: worker_pin.into(),
        dependency_hashes: BTreeMap::new(),
        manifest_sha256: None,
        manifest_bytes: None,
        has_reparse_point_in_path: false,
        owner_is_privileged: true,
        non_admin_write_acl_present: false,
        dacl_protected_from_inheritance: true,
        parent_owner_is_privileged: true,
        parent_non_admin_write_acl_present: false,
        parent_dacl_protected: true,
    }
}

#[test]
fn program_files_acl_contract_enforces_protected_dacl_admin_owner_and_no_reparse() {
    let pin = "a".repeat(64);
    let policy = hardened_policy(&pin);
    let installed_worker = Path::new(r"C:\Program Files\PC Detective X\pcdx-optimizer-worker.exe");

    // 1. Fully hardened V7 Program Files install passes.
    let ok_inspector = compliant_inspector(&pin);
    assert!(validate_install_integrity(installed_worker, &policy, &ok_inspector).is_ok());

    // 2. Unhardened inherited DACL (SE_DACL_PROTECTED=0) on executable fails closed.
    let mut inherited_exe = ok_inspector.clone();
    inherited_exe.dacl_protected_from_inheritance = false;
    assert!(matches!(
        validate_install_integrity(installed_worker, &policy, &inherited_exe),
        Err(WorkerError::InstallIntegrityFailed(_))
    ));

    // 3. Unhardened inherited DACL on parent C:\Program Files\PC Detective X fails closed.
    let mut inherited_parent = ok_inspector.clone();
    inherited_parent.parent_dacl_protected = false;
    assert!(matches!(
        validate_install_integrity(installed_worker, &policy, &inherited_parent),
        Err(WorkerError::InstallIntegrityFailed(_))
    ));

    // 4. Non-admin write ACE on executable or parent directory fails closed.
    let mut writable_parent = ok_inspector.clone();
    writable_parent.parent_non_admin_write_acl_present = true;
    assert!(matches!(
        validate_install_integrity(installed_worker, &policy, &writable_parent),
        Err(WorkerError::InstallIntegrityFailed(_))
    ));

    // 5. Reparse point / junction or canonical path escape fails closed.
    let mut junction_escape = ok_inspector.clone();
    junction_escape.canonical_override = Some(PathBuf::from(
        r"C:\Users\Public\Evil\pcdx-optimizer-worker.exe",
    ));
    assert!(matches!(
        validate_install_integrity(installed_worker, &policy, &junction_escape),
        Err(WorkerError::InstallIntegrityFailed(_))
    ));

    let mut reparse_hit = ok_inspector.clone();
    reparse_hit.has_reparse_point_in_path = true;
    assert!(matches!(
        validate_install_integrity(installed_worker, &policy, &reparse_hit),
        Err(WorkerError::InstallIntegrityFailed(_))
    ));

    // 6. Portable/dev path, UNC path, and traversal path all fail self-boundary verification.
    for bad in [
        Path::new(r"C:\PCDX\pc-detective-x\target\release\pcdx-optimizer-worker.exe"),
        Path::new(r"\\fileserver\share\pcdx-optimizer-worker.exe"),
        Path::new(r"C:\Program Files\PC Detective X\..\Evil\pcdx-optimizer-worker.exe"),
    ] {
        assert!(matches!(
            verify_self_install_boundary(bad),
            Err(WorkerError::InstallIntegrityFailed(_))
        ));
    }
}

#[test]
fn uac_caller_authorization_and_hmac_key_separation_fail_closed() {
    let user_sid = "S-1-5-21-1047891111-323519963-375480350-1001";
    let admin_sid = "S-1-5-21-1047891111-323519963-375480350-500";
    let req = WorkerRequest {
        protocol_version: WORKER_PROTOCOL_VERSION,
        request_id: "req_v7_audit_01".into(),
        nonce: "0123456789abcdef0123456789abcdef".into(),
        issued_at_unix: 1_764_260_000,
        expires_at_unix: 1_764_260_120,
        timeout_ms: 15_000,
        target_user_sid: user_sid.into(),
        target_session_id: 1,
        operation: WorkerOperation::UndoLastOptimization,
    };

    // Split-token same-user admin passes with profile match.
    let split = MockOsIdentityProvider::split_token_elevated(user_sid, 1).identity;
    let verdict = authorize_os_caller(&split, &req).expect("split-token admin must pass");
    assert_eq!(verdict.uac_mode, UacAuthorizationMode::SplitTokenSameUser);
    assert!(verdict.target_user_profile_matches);

    // Non-admin elevated token (is_admin_member = false) fails closed.
    let mut non_admin = split.clone();
    non_admin.is_admin_member = false;
    assert!(matches!(
        authorize_os_caller(&non_admin, &req),
        Err(WorkerError::ElevationRequired(_))
    ));

    // Separate-admin Over-the-Shoulder UAC passes for machine/recovery ops but marks profile_matches = false.
    let ots = MockOsIdentityProvider::separate_admin_uac(admin_sid, user_sid, 1).identity;
    let ots_verdict = authorize_os_caller(&ots, &req).expect("OTS admin must pass");
    assert_eq!(
        ots_verdict.uac_mode,
        UacAuthorizationMode::SeparateAdminOverTheShoulder
    );
    assert!(!ots_verdict.target_user_profile_matches);

    // Strict HMAC key separation: reusing recovery master key as channel key MUST fail closed.
    let master_key = SecretKey32::from_slice(&[0x5Au8; 32]).unwrap();
    let distinct_channel_key = SecretKey32::from_slice(&[0xA5u8; 32]).unwrap();
    let zero_key = SecretKey32::from_slice(&[0x00u8; 32]).unwrap();
    let parent_policy = ParentProcessAuthPolicy {
        allowed_install_roots: InstallIntegrityPolicy::default_protected_roots(),
        expected_parent_sha256: Some("b".repeat(64)),
        require_parent_created_before_worker: true,
    };

    assert!(matches!(
        seal_request_envelope(req.clone(), 4242, 133_700_000_000_000_000, &zero_key),
        Err(WorkerError::UnauthorizedCaller(_))
    ));

    let env =
        seal_request_envelope(req.clone(), 4242, 133_700_000_000_000_000, &master_key).unwrap();
    let raw_reused = serde_json::to_vec(&env).unwrap();
    assert!(matches!(
        verify_authenticated_request_envelope(
            &raw_reused,
            &split,
            &master_key,
            &master_key,
            &parent_policy
        ),
        Err(WorkerError::UnauthorizedCaller(_))
    ));

    let good_env =
        seal_request_envelope(req, 4242, 133_700_000_000_000_000, &distinct_channel_key).unwrap();
    let raw_good = serde_json::to_vec(&good_env).unwrap();
    let (_, verified_verdict) = verify_authenticated_request_envelope(
        &raw_good,
        &split,
        &distinct_channel_key,
        &master_key,
        &parent_policy,
    )
    .expect("distinct channel key + hardened Program Files parent must verify");
    assert_eq!(
        verified_verdict.uac_mode,
        UacAuthorizationMode::SplitTokenSameUser
    );
}

#[test]
fn keystore_preserves_existing_recovery_store_and_never_silently_regenerates() {
    let dir = isolated_temp_dir("keystore-preserve");
    let dpapi = MockDpapiProvider::for_machine(b"v7-installer-upgrade-machine");
    let hardened_acl = MockStorageAclChecker::admin_only_protected();

    let initialized = KeyStore::initialize_new(&dir, &dpapi, &hardened_acl)
        .expect("fresh protected store initializes");

    // Re-running initialization (e.g. during upgrade/repair) MUST refuse to overwrite existing key.
    assert!(matches!(
        KeyStore::initialize_new(&dir, &dpapi, &hardened_acl),
        Err(KeyStoreError::AlreadyInitialized(_))
    ));

    // Insecure ACL (non-admin write or unprotected inheritance) fails closed on load.
    let mut weak_acl = hardened_acl.clone();
    weak_acl.dacl_protected_from_inheritance = false;
    assert!(matches!(
        KeyStore::load_existing(&dir, &dpapi, &weak_acl),
        Err(KeyStoreError::InsecureStorageAcl(_))
    ));

    // Existing key still loads identically after failed upgrade/weak-ACL probes.
    let reloaded = KeyStore::load_existing(&dir, &dpapi, &hardened_acl)
        .expect("existing key preserved intact");
    assert_eq!(reloaded.store_id, initialized.store_id);
    assert_eq!(reloaded.key, initialized.key);

    // Deleting the key file while recovery data exists MUST fail closed (never regenerate).
    std::fs::remove_file(dir.join(KEY_FILE_NAME)).unwrap();
    assert!(matches!(
        KeyStore::load_existing(&dir, &dpapi, &hardened_acl),
        Err(KeyStoreError::KeyMissingMustNotRegenerate(_))
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(windows)]
#[test]
fn recovery_report_buffer_handles_normal_and_oversized_bilingual_payloads_safely() {
    use pcdx_optimizer::recovery_report::ReportBuffer;

    let reader = ReportBuffer::create().expect("create session-local report buffer");
    let mut writer = ReportBuffer::open(reader.token()).expect("open writable mapping");

    // Normal bilingual payload round-trips verbatim.
    let msg = "Verified restore point / تم التحقق من نقطة الاستعادة";
    writer.write(msg).expect("write normal payload");
    assert_eq!(reader.read().expect("read normal payload"), msg);

    // Oversized UTF-8 Arabic payload: strict write() fails closed, while write_truncated()
    // truncates gracefully on a valid UTF-8 boundary for interactive UI reports.
    let huge_arabic = "نقطة استعادة موثّقة - ".repeat(20_000);
    assert!(huge_arabic.len() > 262_140);
    assert!(writer.write(&huge_arabic).is_err());
    writer
        .write_truncated(&huge_arabic)
        .expect("oversized interactive report must truncate gracefully rather than erroring");
    let truncated = reader.read().expect("read truncated bilingual payload");
    assert!(truncated.ends_with("...[truncated / تم اختصار التقرير]"));
    assert!(truncated.len() <= 262_140);
}

#[test]
fn uac_cancellation_reports_clear_bilingual_zero_changes_message() {
    let hresult_cancel = format_uac_launch_error(-2_147_023_673, "The operation was canceled");
    assert!(hresult_cancel.contains("UAC) was cancelled"));
    assert!(hresult_cancel.contains("zero system changes"));
    assert!(hresult_cancel.contains("لم يتم إجراء أي تغيير"));

    let win32_cancel = format_uac_launch_error(1223, "ERROR_CANCELLED");
    assert_eq!(hresult_cancel, win32_cancel);

    let other_err = format_uac_launch_error(5, "Access is denied (0x80070005)");
    assert!(other_err.contains("Access is denied"));
    assert!(other_err.contains("فشل طلب تفويض المسؤول"));
    assert!(!other_err.contains("0x800"));
}

#[cfg(windows)]
#[test]
fn windows_install_inspector_rejects_ntfs_hardlinked_worker_binary() {
    let dir = isolated_temp_dir("hardlink-worker");
    let worker_bin = dir.join("pcdx-optimizer-worker.exe");
    let alias_bin = dir.join("evil-hardlink-alias.exe");
    std::fs::write(&worker_bin, b"dummy-worker-bytes").unwrap();
    std::fs::hard_link(&worker_bin, &alias_bin).unwrap();

    let err = WindowsInstallInspector
        .inspect(&worker_bin, &[], None)
        .expect_err("NTFS hardlinked binary MUST be rejected by WindowsInstallInspector");
    assert!(
        err.to_ascii_lowercase().contains("hardlink"),
        "expected hardlink rejection error, got: {err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn recovery_engine_emergency_recovers_older_tx_when_newer_tx_has_adapter_failure() {
    struct PartialFailureAdapter {
        values: BTreeMap<ResourceId, Option<Value>>,
        broken_resource: Option<ResourceId>,
    }

    impl ResourceAdapter for PartialFailureAdapter {
        fn read(&self, id: &ResourceId) -> AdapterRead {
            if self.broken_resource.as_ref() == Some(id) {
                return AdapterRead::Error("missing custom power scheme".into());
            }
            AdapterRead::Observed {
                value: self.values.get(id).cloned().flatten(),
                policy_controlled: false,
            }
        }

        fn apply(&mut self, id: &ResourceId, desired: &Option<Value>) -> Result<(), String> {
            if self.broken_resource.as_ref() == Some(id) {
                return Err("missing custom power scheme".into());
            }
            self.values.insert(id.clone(), desired.clone());
            Ok(())
        }
    }

    let dir = isolated_temp_dir("emerg-partial-continue");
    let key = SecretKey32::from_slice(&[0x33u8; 32]).unwrap();
    let store_dir = dir.join("store");
    let mut engine = RecoveryEngine::create(&store_dir, &key).unwrap();

    let anim_id = ResourceId::new("visual.animation").unwrap();
    let power_id = ResourceId::new("power.scheme").unwrap();
    let mut adapter = PartialFailureAdapter {
        values: BTreeMap::from([
            (anim_id.clone(), Some(Value::Bool(true))),
            (
                power_id.clone(),
                Some(Value::Text("custom-oem-guid".into())),
            ),
        ]),
        broken_resource: None,
    };

    let rp1 = RestorePointVerification {
        verified: true,
        sequence_number: 2,
        previous_max_sequence: 1,
        unique_marker: "PCDX-V7-TX1".into(),
        description: "PC Detective X V7 [PCDX-V7-TX1]".into(),
        created_at_utc: "2026-11-27T17:00:00Z".into(),
    };
    let rp2 = RestorePointVerification {
        verified: true,
        sequence_number: 3,
        previous_max_sequence: 2,
        unique_marker: "PCDX-V7-TX2".into(),
        description: "PC Detective X V7 [PCDX-V7-TX2]".into(),
        created_at_utc: "2026-11-27T17:01:00Z".into(),
    };

    engine
        .apply_transaction(
            "a".repeat(64),
            "S-1-5-21-100-200-300-1001".into(),
            None,
            rp1,
            vec![Change {
                id: anim_id.clone(),
                desired: Some(Value::Bool(false)),
                requires: vec![],
            }],
            &mut adapter,
        )
        .unwrap();
    engine
        .apply_transaction(
            "b".repeat(64),
            "S-1-5-21-100-200-300-1001".into(),
            None,
            rp2,
            vec![Change {
                id: power_id.clone(),
                desired: Some(Value::Text("balanced-guid".into())),
                requires: vec![],
            }],
            &mut adapter,
        )
        .unwrap();

    // Break TX #2's power scheme resource; Emergency Recovery MUST still roll back TX #1!
    adapter.broken_resource = Some(power_id.clone());
    let outcomes = engine
        .emergency_recover_all(&mut adapter)
        .expect("emergency recovery should continue across independent transactions");
    assert_eq!(outcomes.len(), 2);
    assert_eq!(outcomes[0].tx_id, 2);
    assert_eq!(outcomes[0].conflict_resource, None);
    assert_eq!(outcomes[0].adapter_error_resource.as_ref(), Some(&power_id));
    assert!(outcomes[0].has_failure());
    assert_eq!(outcomes[1].tx_id, 1);
    assert_eq!(outcomes[1].conflict_resource, None);
    assert_eq!(outcomes[1].adapter_error_resource, None);
    assert!(!outcomes[1].has_failure());
    assert_eq!(engine.state(1).unwrap(), TransactionState::RolledBack);
    assert_eq!(adapter.values.get(&anim_id), Some(&Some(Value::Bool(true))));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn restore_point_rejects_empty_or_oversized_utc_timestamp() {
    struct DummyRpBackend;
    impl RestorePointBackend for DummyRpBackend {
        fn probe_protection(&self) -> Result<SystemProtectionInfo, RestorePointError> {
            Ok(SystemProtectionInfo {
                availability: SystemRestoreAvailability::Available,
                system_drive: "C:".into(),
                protection_enabled: Some(true),
                frequency_limit_minutes: None,
                detail: "OK".into(),
            })
        }
        fn list_restore_points(&self) -> Result<Vec<RestorePointRecord>, RestorePointError> {
            Ok(vec![])
        }
        fn create_restore_point(&self, _description: &str) -> Result<(), RestorePointError> {
            Ok(())
        }
    }

    assert!(matches!(
        create_verified_restore_point(&DummyRpBackend, "TX01", "   "),
        Err(RestorePointError::InvalidTransactionTag(_))
    ));
    let long_ts = "2".repeat(65);
    assert!(matches!(
        create_verified_restore_point(&DummyRpBackend, "TX01", &long_ts),
        Err(RestorePointError::InvalidTransactionTag(_))
    ));
}

#[test]
fn optimizer_adapters_reject_lolbin_startup_nic_delimiter_injection_and_reverse_bth_dep() {
    let cat = catalog().unwrap();
    let row = |k: &str, d: &str, e: Option<bool>| Reading {
        key: k.into(),
        detail: d.into(),
        enabled: e,
    };
    let known = |rows: Vec<Reading>| Observation {
        status: Status::Known,
        rows,
    };

    // 1. UserPreferenceModel rejects LOLBin/cmd wrapper in startup.pcdx
    let startup_scan = Scan::from([
        (
            "os".into(),
            known(vec![row("26300", "Microsoft Windows 11 Pro", Some(true))]),
        ),
        (
            "gaming".into(),
            known(vec![row("gate", "clear", Some(false))]),
        ),
        (
            "capture-user".into(),
            known(vec![row(
                "HKCU",
                "S-1-5-21-1047891111-323519963-375480350-1001",
                None,
            )]),
        ),
        (
            STARTUP_PCDX_DETAIL_SCAN_KEY.into(),
            known(vec![row(
                STARTUP_PCDX_TARGET,
                "String cmd.exe /c C:\\PCDX\\pc-detective-x.exe",
                Some(true),
            )]),
        ),
    ]);
    let startup_model = UserPreferenceModel::from_scan(&cat["startup.pcdx"], &startup_scan)
        .expect("read-only observation loads");
    let safe_desired = startup_model.desired_for_toggle(true).unwrap();
    // LOLBin wrapper must NOT be echoed back as a safe startup command!
    assert_ne!(
        safe_desired,
        Some(Value::Text(
            "cmd.exe /c C:\\PCDX\\pc-detective-x.exe".into()
        ))
    );

    // 2. NicPropertyModel rejects delimiter injection (';' or '=') in RegistryKeyword
    let bad_nic_scan = Scan::from([
        (
            "os".into(),
            known(vec![row("26300", "Microsoft Windows 11 Pro", Some(true))]),
        ),
        (
            "gaming".into(),
            known(vec![row("gate", "clear", Some(false))]),
        ),
        (
            "ethernet".into(),
            known(vec![row(
                "{11111111-2222-3333-4444-555555555555}",
                "Realtek 2.5GbE",
                None,
            )]),
        ),
        (
            "adapters".into(),
            known(vec![row(
                "Energy-Efficient Ethernet",
                "Ethernet / *EEE;value=999 / 1 / Enabled",
                None,
            )]),
        ),
    ]);
    assert!(
        NicPropertyModel::from_scan(&cat["nic.energy-efficient-ethernet"], &bad_nic_scan).is_err()
    );

    // 3. plan_service_rehearsal rejects enabling dependent svc.btagservice while svc.bthserv is disabled
    let bth_scan = Scan::from([
        (
            "os".into(),
            known(vec![row("26300", "Microsoft Windows 11 Pro", Some(true))]),
        ),
        (
            "gaming".into(),
            known(vec![row("gate", "clear", Some(false))]),
        ),
        ("bluetooth".into(), known(vec![])),
        (
            "services".into(),
            known(vec![
                row(
                    "bthserv",
                    "startup=Disabled;delayed=false;runtime=Stopped",
                    Some(false),
                ),
                row(
                    "BTAGService",
                    "startup=Disabled;delayed=false;runtime=Stopped",
                    Some(false),
                ),
            ]),
        ),
    ]);
    let sel = Selection::from([("svc.btagservice".into(), true)]);
    let err = plan_service_rehearsal(&cat, &bth_scan, &sel, &BTreeMap::new()).expect_err(
        "enabling dependent Bluetooth service while parent bthserv is disabled must fail",
    );
    assert!(err.contains("svc.bthserv"));
}

#[test]
fn gaming_safety_gate_formats_blockers_bilingual_without_debug_leak() {
    let raw_json = r#"{"timestamp_utc":"2026-11-27T21:00:00Z","caller_is_elevated":false,"hits":["Process:ROB RUN(PID 4242)","Driver:EasyAntiCheat_EOSSys"]}"#;
    let report = parse_gaming_safety_gate_json(raw_json).expect("valid gaming gate JSON");
    assert!(!report.clear);
    assert_eq!(report.blockers.len(), 2);

    let msg = format_blockers_bilingual(&report);
    assert!(msg.contains("Process:ROB RUN(PID 4242)"));
    assert!(msg.contains("Driver:EasyAntiCheat_EOSSys"));
    assert!(msg.contains("تم رصد لعبة أو نظام مكافحة غش نشط"));
    assert!(!msg.contains("GamingBlockerEntry"));
}

#[test]
fn inspect_protected_journal_detects_missing_store_metadata_as_incomplete() {
    let dir = isolated_temp_dir("missing-store-meta");
    let dpapi = MockDpapiProvider::for_machine(b"v7-meta-check-machine");
    let acl = MockStorageAclChecker::admin_only_protected();

    let engine =
        RecoveryEngine::create_with_keystore(&dir, &dpapi, &acl).expect("create protected store");
    drop(engine);

    let meta_path = dir.join("recovery-store.v2.meta");
    assert!(meta_path.exists());
    std::fs::remove_file(&meta_path).unwrap();

    let report = inspect_protected_journal(&dir, &dpapi, &acl)
        .expect("missing store metadata should return IncompleteStore cleanly");
    assert_eq!(report.status, ProtectedJournalStatus::IncompleteStore);
    assert!(!report.store_meta_exists);
    assert!(report.key_file_exists);
    assert!(report.journal_file_exists);
    assert!(report.seal_file_exists);
    assert!(!report.integrity_verified);
    assert!(
        !meta_path.exists(),
        "read-only inspection must never recreate missing metadata"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn inspect_protected_journal_reports_lagging_seal_read_only_without_mutating_store_hashes() {
    use pcdx_recovery::engine::{AdapterRead, ResourceAdapter};
    use std::cell::Cell;
    use std::collections::BTreeMap;

    struct FlipAfterSnapshot(Cell<bool>);
    impl ResourceAdapter for FlipAfterSnapshot {
        fn read(&self, _: &ResourceId) -> AdapterRead {
            // First read (snapshot): Bool(false). Second read (pre-intent): Bool(true) -> Conflict
            // right after writing exactly 1 frame (Prepare), leaving seal count = 1.
            let changed = self.0.replace(true);
            AdapterRead::Observed {
                value: Some(Value::Bool(changed)),
                policy_controlled: false,
            }
        }
        fn apply(&mut self, _: &ResourceId, _: &Option<Value>) -> Result<(), String> {
            Ok(())
        }
    }

    fn dir_hashes(dir: &Path) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().to_string_lossy().into_owned();
            let bytes = std::fs::read(entry.path()).unwrap();
            map.insert(name, pcdx_recovery::crypto::sha256_hex(&bytes));
        }
        map
    }

    let dir = isolated_temp_dir("ro-lagging-seal");
    let dpapi = MockDpapiProvider::for_machine(b"v7-lagging-seal-machine");
    let acl = MockStorageAclChecker::admin_only_protected();
    let rid = ResourceId::new("visual.animation").unwrap();
    let rp = RestorePointVerification {
        verified: true,
        sequence_number: 5,
        previous_max_sequence: 4,
        unique_marker: "PCDX-V7-RO-LAG".into(),
        description: "PC Detective X [PCDX-V7-RO-LAG]".into(),
        created_at_utc: "2026-11-28T10:00:00Z".into(),
    };

    let seal_path = dir.join("recovery-head.v2.seal");
    let tmp_seal_path = dir.join("recovery-head.v2.seal.tmp");
    let journal_path = dir.join("recovery-journal.v2");

    let seal_zero = {
        let mut engine = RecoveryEngine::create_with_keystore(&dir, &dpapi, &acl).unwrap();
        let initial_seal = std::fs::read(&seal_path).unwrap();
        let mut adapter = FlipAfterSnapshot(Cell::new(false));
        let res = engine.apply_transaction(
            pcdx_recovery::crypto::sha256_hex(b"ro-lagging-plan"),
            "S-1-5-21-101-202-303-1001".into(),
            None,
            rp,
            vec![Change {
                id: rid.clone(),
                desired: Some(Value::Bool(true)),
                requires: vec![],
            }],
            &mut adapter,
        );
        assert!(res.is_err(), "expected Conflict after Prepare frame");
        initial_seal
    };

    // Simulate a crash right after frame 0 (`Prepare`) synced to disk and BEFORE seal advanced 0 -> 1,
    // leaving an abandoned `.seal.tmp` behind as well.
    std::fs::write(&seal_path, &seal_zero).unwrap();
    std::fs::write(&tmp_seal_path, b"pending-temp-seal").unwrap();
    let hashes_before = dir_hashes(&dir);

    // Positive read-only check: accurately reports lagging seal WITHOUT healing or touching any file.
    let report = inspect_protected_journal(&dir, &dpapi, &acl)
        .expect("valid single-frame lagging seal must be reported accurately read-only");
    assert_eq!(
        report.status,
        ProtectedJournalStatus::RecoveryRequiredLaggingSeal
    );
    assert!(report.lagging_seal_detected);
    assert!(report.pending_temp_seal_present);
    assert!(report.recovery_required);
    assert!(!report.integrity_verified);
    assert_eq!(report.transaction_count, 1);
    assert_eq!(report.transactions[0].state, "Prepared");
    assert_eq!(
        dir_hashes(&dir),
        hashes_before,
        "read-only inspection MUST NOT modify, heal, or delete any file in the recovery store"
    );

    // Negative check: truncated journal fails closed AND leaves every file hash untouched.
    let good_journal = std::fs::read(&journal_path).unwrap();
    std::fs::write(&journal_path, &good_journal[..good_journal.len() - 4]).unwrap();
    let hashes_trunc = dir_hashes(&dir);
    assert!(inspect_protected_journal(&dir, &dpapi, &acl).is_err());
    assert_eq!(dir_hashes(&dir), hashes_trunc);
    std::fs::write(&journal_path, &good_journal).unwrap();

    // Authorized recovery open DOES heal the single-frame lagging seal and removes `.seal.tmp`.
    {
        let mut recovered = RecoveryEngine::open_with_keystore(&dir, &dpapi, &acl).unwrap();
        assert!(recovered.healed_lagging_seal());
        assert!(!tmp_seal_path.exists());
        let mut adapter = FlipAfterSnapshot(Cell::new(true));
        recovered
            .rollback_transaction(1, &[], &mut adapter)
            .unwrap();
    }

    // After authorized recovery, read-only inspection reports Verified with unchanged hashes.
    let hashes_verified = dir_hashes(&dir);
    let post = inspect_protected_journal(&dir, &dpapi, &acl).unwrap();
    assert_eq!(post.status, ProtectedJournalStatus::Verified);
    assert!(post.integrity_verified);
    assert!(!post.lagging_seal_detected);
    assert!(!post.pending_temp_seal_present);
    assert!(!post.recovery_required);
    assert_eq!(dir_hashes(&dir), hashes_verified);

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(windows)]
#[test]
fn windows_install_inspector_rejects_hardlinked_integrity_manifest() {
    let dir = isolated_temp_dir("hardlink-manifest");
    let worker_bin = dir.join("pcdx-optimizer-worker.exe");
    let manifest = dir.join("worker-integrity.manifest.json");
    let manifest_alias = dir.join("evil-manifest-alias.json");
    std::fs::write(&worker_bin, b"dummy-worker-bytes").unwrap();
    std::fs::write(&manifest, b"{}").unwrap();
    std::fs::hard_link(&manifest, &manifest_alias).unwrap();

    let err = WindowsInstallInspector
        .inspect(&worker_bin, &[], Some("worker-integrity.manifest.json"))
        .expect_err("NTFS hardlinked integrity manifest MUST fail closed");
    assert!(
        err.to_ascii_lowercase().contains("hardlink"),
        "expected hardlink rejection for manifest, got: {err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn recovery_engine_emergency_continues_when_newer_tx_fails_restore_verify() {
    struct VerifyFailAdapter {
        values: BTreeMap<ResourceId, Option<Value>>,
        fail_verify_on: Option<ResourceId>,
    }

    impl ResourceAdapter for VerifyFailAdapter {
        fn read(&self, id: &ResourceId) -> AdapterRead {
            AdapterRead::Observed {
                value: self.values.get(id).cloned().flatten(),
                policy_controlled: false,
            }
        }

        fn apply(&mut self, id: &ResourceId, desired: &Option<Value>) -> Result<(), String> {
            self.values.insert(id.clone(), desired.clone());
            Ok(())
        }

        fn verify(&self, id: &ResourceId, expected: &Option<Value>) -> Result<bool, String> {
            if self.fail_verify_on.as_ref() == Some(id) {
                return Ok(false);
            }
            Ok(self.values.get(id).cloned().flatten() == *expected)
        }
    }

    let dir = isolated_temp_dir("emerg-verify-fail");
    let key = SecretKey32::from_slice(&[0x44u8; 32]).unwrap();
    let store_dir = dir.join("store");
    let mut engine = RecoveryEngine::create(&store_dir, &key).unwrap();

    let anim_id = ResourceId::new("visual.animation").unwrap();
    let power_id = ResourceId::new("power.scheme").unwrap();
    let mut adapter = VerifyFailAdapter {
        values: BTreeMap::from([
            (anim_id.clone(), Some(Value::Bool(true))),
            (power_id.clone(), Some(Value::Text("oem-guid".into()))),
        ]),
        fail_verify_on: None,
    };

    let rp1 = RestorePointVerification {
        verified: true,
        sequence_number: 2,
        previous_max_sequence: 1,
        unique_marker: "PCDX-V7-V1".into(),
        description: "PC Detective X V7 [PCDX-V7-V1]".into(),
        created_at_utc: "2026-11-27T21:00:00Z".into(),
    };
    let rp2 = RestorePointVerification {
        verified: true,
        sequence_number: 3,
        previous_max_sequence: 2,
        unique_marker: "PCDX-V7-V2".into(),
        description: "PC Detective X V7 [PCDX-V7-V2]".into(),
        created_at_utc: "2026-11-27T21:01:00Z".into(),
    };

    engine
        .apply_transaction(
            "c".repeat(64),
            "S-1-5-21-100-200-300-1001".into(),
            None,
            rp1,
            vec![Change {
                id: anim_id.clone(),
                desired: Some(Value::Bool(false)),
                requires: vec![],
            }],
            &mut adapter,
        )
        .unwrap();
    engine
        .apply_transaction(
            "d".repeat(64),
            "S-1-5-21-100-200-300-1001".into(),
            None,
            rp2,
            vec![Change {
                id: power_id.clone(),
                desired: Some(Value::Text("balanced-guid".into())),
                requires: vec![],
            }],
            &mut adapter,
        )
        .unwrap();

    // Force post-restore verification mismatch on TX #2; Emergency Recovery MUST still recover TX #1!
    adapter.fail_verify_on = Some(power_id.clone());
    let outcomes = engine
        .emergency_recover_all(&mut adapter)
        .expect("verify failure on TX #2 must not abort recovery of independent TX #1");
    assert_eq!(outcomes.len(), 2);
    assert_eq!(outcomes[0].tx_id, 2);
    assert_eq!(outcomes[0].conflict_resource, None);
    assert_eq!(outcomes[0].adapter_error_resource.as_ref(), Some(&power_id));
    assert!(outcomes[0].has_failure());
    assert_eq!(outcomes[1].tx_id, 1);
    assert_eq!(outcomes[1].conflict_resource, None);
    assert_eq!(outcomes[1].adapter_error_resource, None);
    assert!(!outcomes[1].has_failure());
    assert_eq!(engine.state(1).unwrap(), TransactionState::RolledBack);
    assert_eq!(adapter.values.get(&anim_id), Some(&Some(Value::Bool(true))));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn simulated_transaction_state_label_never_misrepresents_simulation_as_real_apply() {
    let (en_lbl, _) = transaction_state_label(TransactionState::Committed, Language::English);
    let (ar_lbl, _) = transaction_state_label(TransactionState::Committed, Language::Arabic);
    assert!(
        en_lbl.contains("Simulated") && !en_lbl.contains("Committed"),
        "English simulated tx badge must explicitly state Simulated, got: {en_lbl}"
    );
    assert!(
        ar_lbl.contains("محاكى"),
        "Arabic simulated tx badge must explicitly state simulated, got: {ar_lbl}"
    );
}
