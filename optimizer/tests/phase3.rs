use pcdx_optimizer::{
    adapters::{
        has_executable_adapter, MockVisualAnimationBackend, VisualAnimationAdapter,
        VisualAnimationBackend, VisualAnimationReading, Win32VisualAnimationBackend,
        PHASE3_EXECUTABLE_ALLOWLIST, VISUAL_ANIMATION_ID,
    },
    catalog::{catalog, Class, VERSION},
    preview,
    scan::{Observation, Reading, Scan, Status},
    worker::{
        execute_worker_request, execute_worker_request_with_keystore, parse_worker_request,
        validate_install_integrity, Clock, InstallIntegrityPolicy, MockInstallInspector,
        MockOsIdentityProvider, OsCallerIdentity, StaticScanProvider, TokenElevationKind,
        UacAuthorizationMode, WorkerError, WorkerIntegrityManifest, WorkerOperation, WorkerRequest,
        WorkerResponse, WorkerRuntime, WORKER_MANIFEST_VERSION, WORKER_PROTOCOL_VERSION,
    },
    ExecutionReadiness, Selection,
};
use pcdx_recovery::{
    crypto::{sha256_hex, SecretKey32},
    engine::{AdapterRead, RecoveryEngine, ResourceAdapter},
    keystore::{KeyStoreError, MockDpapiProvider, MockStorageAclChecker, KEY_FILE_NAME},
    restore_point::{
        create_verified_restore_point, BilingualError, RestorePointBackend, RestorePointError,
        RestorePointRecord, RestorePointVerification, SystemProtectionInfo,
        SystemRestoreAvailability, WindowsRestorePointBackend,
    },
    Change, Error as RecoveryError, ResourceId, TransactionState, Value,
};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

const VALID_SID: &str = "S-1-5-21-3623811015-3361044348-30300820-1001";
const OTHER_SID: &str = "S-1-5-21-3623811015-3361044348-30300820-1002";
const BUILTIN_ADMIN_SID: &str = "S-1-5-21-3623811015-3361044348-30300820-500";
const PROTECTED_EXE: &str = r"C:\Program Files\PC Detective X\pcdx-optimizer-worker.exe";
const WORKER_HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DEP_HASH: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn temp_dir(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "pcdx-phase3-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

fn r(key: &str, enabled: Option<bool>) -> Reading {
    Reading {
        key: key.into(),
        detail: String::new(),
        enabled,
    }
}

fn known(rows: Vec<Reading>) -> Observation {
    Observation {
        status: Status::Known,
        rows,
    }
}

fn clear_scan(animation_enabled: bool) -> Scan {
    Scan::from([
        ("os".into(), known(vec![r("26300", Some(true))])),
        ("gaming".into(), known(vec![r("gate", Some(false))])),
        (
            "animation".into(),
            known(vec![r("user", Some(animation_enabled))]),
        ),
    ])
}

fn split_token_provider() -> MockOsIdentityProvider {
    MockOsIdentityProvider::split_token_elevated(VALID_SID, 1)
}

fn build_trusted_manifest() -> (Vec<u8>, String) {
    let manifest = WorkerIntegrityManifest {
        version: WORKER_MANIFEST_VERSION,
        worker_exe_name: "pcdx-optimizer-worker.exe".into(),
        worker_exe_sha256: WORKER_HASH.into(),
        companion_files_sha256: BTreeMap::from([("pcdx-manifest-dep.bin".into(), DEP_HASH.into())]),
    };
    let bytes = serde_json::to_vec(&manifest).unwrap();
    let hash = sha256_hex(&bytes);
    (bytes, hash)
}

fn valid_policy() -> InstallIntegrityPolicy {
    let (_, manifest_hash) = build_trusted_manifest();
    InstallIntegrityPolicy {
        allowed_install_roots: InstallIntegrityPolicy::default_protected_roots(),
        expected_worker_sha256: WORKER_HASH.into(),
        expected_dependencies_sha256: BTreeMap::from([(
            "pcdx-manifest-dep.bin".into(),
            DEP_HASH.into(),
        )]),
        expected_manifest_name: Some("worker-integrity.manifest.json".into()),
        expected_manifest_sha256: Some(manifest_hash),
        require_admin_only_acl: true,
        require_dacl_protected: true,
        require_parent_dir_hardened: true,
        forbid_reparse_points: true,
    }
}

fn valid_inspector() -> MockInstallInspector {
    let (manifest_bytes, manifest_hash) = build_trusted_manifest();
    MockInstallInspector {
        canonical_override: None,
        worker_sha256: WORKER_HASH.into(),
        dependency_hashes: BTreeMap::from([("pcdx-manifest-dep.bin".into(), DEP_HASH.into())]),
        manifest_sha256: Some(manifest_hash),
        manifest_bytes: Some(manifest_bytes),
        has_reparse_point_in_path: false,
        owner_is_privileged: true,
        non_admin_write_acl_present: false,
        dacl_protected_from_inheritance: true,
        parent_owner_is_privileged: true,
        parent_non_admin_write_acl_present: false,
        parent_dacl_protected: true,
    }
}

struct MockClock {
    now_unix: Cell<u64>,
    mono_ms: Cell<u64>,
    step_ms: u64,
}

impl MockClock {
    fn new(now_unix: u64) -> Self {
        Self {
            now_unix: Cell::new(now_unix),
            mono_ms: Cell::new(1_000),
            step_ms: 0,
        }
    }

    fn with_step(now_unix: u64, step_ms: u64) -> Self {
        Self {
            now_unix: Cell::new(now_unix),
            mono_ms: Cell::new(1_000),
            step_ms,
        }
    }
}

impl Clock for MockClock {
    fn now_unix(&self) -> u64 {
        self.now_unix.get()
    }

    fn monotonic_ms(&self) -> u64 {
        let cur = self.mono_ms.get();
        self.mono_ms.set(cur + self.step_ms);
        cur
    }
}

#[derive(Clone, Copy)]
enum RestoreMode {
    Normal,
    ProtectionDisabled,
    ServiceUnavailable,
    AccessDenied,
    FrequencyThrottled,
    SilentStaleSkip,
    WrongMarkerCreated,
    AlwaysFail,
}

struct MockRestoreBackend {
    mode: RestoreMode,
    points: RefCell<Vec<RestorePointRecord>>,
    create_calls: Cell<usize>,
}

impl MockRestoreBackend {
    fn new(mode: RestoreMode) -> Self {
        Self {
            mode,
            points: RefCell::new(vec![RestorePointRecord {
                sequence_number: 10,
                description: "Windows Update".into(),
                creation_time: "20261126090000.000000-000".into(),
                restore_point_type: 12,
                event_type: 100,
            }]),
            create_calls: Cell::new(0),
        }
    }

    fn create_calls(&self) -> usize {
        self.create_calls.get()
    }
}

impl RestorePointBackend for MockRestoreBackend {
    fn probe_protection(&self) -> Result<SystemProtectionInfo, RestorePointError> {
        match self.mode {
            RestoreMode::ProtectionDisabled => Ok(SystemProtectionInfo {
                availability: SystemRestoreAvailability::SystemProtectionDisabled,
                system_drive: "C:".into(),
                protection_enabled: Some(false),
                frequency_limit_minutes: None,
                detail: "DisableSR=1".into(),
            }),
            RestoreMode::ServiceUnavailable => Ok(SystemProtectionInfo {
                availability: SystemRestoreAvailability::ServiceUnavailable,
                system_drive: "C:".into(),
                protection_enabled: None,
                frequency_limit_minutes: None,
                detail: "VSS missing".into(),
            }),
            RestoreMode::AccessDenied => Ok(SystemProtectionInfo {
                availability: SystemRestoreAvailability::AccessDenied,
                system_drive: "C:".into(),
                protection_enabled: None,
                frequency_limit_minutes: None,
                detail: "Non-admin".into(),
            }),
            RestoreMode::AlwaysFail => {
                Err(RestorePointError::ServiceUnavailable(BilingualError::new(
                    "Simulated broken System Restore.",
                    "استعادة النظام غير متاحة في المحاكاة.",
                )))
            }
            _ => Ok(SystemProtectionInfo {
                availability: SystemRestoreAvailability::Available,
                system_drive: "C:".into(),
                protection_enabled: Some(true),
                frequency_limit_minutes: Some(1440),
                detail: "DisableSR=0; RPSessionInterval=1".into(),
            }),
        }
    }

    fn list_restore_points(&self) -> Result<Vec<RestorePointRecord>, RestorePointError> {
        if matches!(self.mode, RestoreMode::AlwaysFail) {
            return Err(RestorePointError::ServiceUnavailable(BilingualError::new(
                "Restore points unreadable.",
                "تعذّرت قراءة نقاط الاستعادة.",
            )));
        }
        Ok(self.points.borrow().clone())
    }

    fn create_restore_point(&self, description: &str) -> Result<(), RestorePointError> {
        self.create_calls.set(self.create_calls.get() + 1);
        match self.mode {
            RestoreMode::Normal => {
                let next = self
                    .points
                    .borrow()
                    .iter()
                    .map(|p| p.sequence_number)
                    .max()
                    .unwrap_or(0)
                    + 1;
                self.points.borrow_mut().push(RestorePointRecord {
                    sequence_number: next,
                    description: description.to_string(),
                    creation_time: "20261126120000.000000-000".into(),
                    restore_point_type: 12,
                    event_type: 100,
                });
                Ok(())
            }
            RestoreMode::FrequencyThrottled => {
                Err(RestorePointError::FrequencyThrottled(BilingualError::new(
                    "Windows restore point frequency limit active.",
                    "حد تكرار نقاط الاستعادة في ويندوز نشط حالياً.",
                )))
            }
            RestoreMode::SilentStaleSkip => Ok(()),
            RestoreMode::WrongMarkerCreated => {
                let next = self
                    .points
                    .borrow()
                    .iter()
                    .map(|p| p.sequence_number)
                    .max()
                    .unwrap_or(0)
                    + 1;
                self.points.borrow_mut().push(RestorePointRecord {
                    sequence_number: next,
                    description: "Unrelated Installer Point".into(),
                    creation_time: "20261126120000.000000-000".into(),
                    restore_point_type: 12,
                    event_type: 100,
                });
                Ok(())
            }
            RestoreMode::AlwaysFail
            | RestoreMode::ProtectionDisabled
            | RestoreMode::ServiceUnavailable
            | RestoreMode::AccessDenied => {
                Err(RestorePointError::BackendFailure(BilingualError::new(
                    "Restore point creation denied.",
                    "تم رفض إنشاء نقطة الاستعادة.",
                )))
            }
        }
    }
}

fn build_apply_request(
    req_id: &str,
    nonce_seed: &str,
    now: u64,
    plan_digest: String,
    selection: Selection,
) -> WorkerRequest {
    WorkerRequest {
        protocol_version: WORKER_PROTOCOL_VERSION,
        request_id: req_id.into(),
        nonce: sha256_hex(nonce_seed.as_bytes()),
        issued_at_unix: now,
        expires_at_unix: now + 120,
        timeout_ms: 10_000,
        target_user_sid: VALID_SID.into(),
        target_session_id: 1,
        operation: WorkerOperation::ApplyApprovedPlan {
            catalog_version: VERSION,
            plan_digest,
            selection,
            created_at_utc: "2026-11-26T12:30:00Z".into(),
        },
    }
}

#[test]
fn readiness_semantics_strictly_separate_dry_run_checkpoint_and_authorization() {
    let c = catalog().unwrap();
    let scan = clear_scan(true);
    let sel = Selection::from([(VISUAL_ANIMATION_ID.into(), false)]);
    let p = preview(&c, &scan, &sel);

    assert!(p.dry_run);
    assert!(p.dry_run_valid);
    assert!(p.all_items_eligible);
    assert!(!p.recovery_checkpoint_verified);
    assert!(!p.authorized_for_execution);
    assert_eq!(p.readiness, ExecutionReadiness::DryRunValidOnly);
    assert_eq!(
        p.evaluate_authorization(None, true),
        ExecutionReadiness::DryRunValidOnly
    );

    let stale_rp = RestorePointVerification {
        verified: true,
        sequence_number: 10,
        previous_max_sequence: 10,
        unique_marker: "PCDX-V7-tx1".into(),
        description: "PC Detective X V7 [PCDX-V7-tx1]".into(),
        created_at_utc: "2026-11-26T12:30:00Z".into(),
    };
    assert!(!stale_rp.is_valid());
    assert_eq!(
        p.evaluate_authorization(Some(&stale_rp), true),
        ExecutionReadiness::DryRunValidOnly
    );

    let valid_rp = RestorePointVerification {
        verified: true,
        sequence_number: 11,
        previous_max_sequence: 10,
        unique_marker: "PCDX-V7-tx1".into(),
        description: "PC Detective X V7 [PCDX-V7-tx1]".into(),
        created_at_utc: "2026-11-26T12:30:00Z".into(),
    };
    assert_eq!(
        p.evaluate_authorization(Some(&valid_rp), false),
        ExecutionReadiness::CheckpointVerifiedAwaitingAuthorization
    );
    assert_eq!(
        p.evaluate_authorization(Some(&valid_rp), true),
        ExecutionReadiness::AuthorizedExecutable
    );

    let blocked = preview(
        &c,
        &scan,
        &Selection::from([("svc.windefend".into(), false)]),
    );
    assert_eq!(blocked.readiness, ExecutionReadiness::Blocked);
    assert_eq!(
        blocked.evaluate_authorization(Some(&valid_rp), true),
        ExecutionReadiness::Blocked
    );

    let eligible: Vec<&str> = c
        .values()
        .filter(|d| d.class == Class::Eligible)
        .map(|d| d.id.as_str())
        .collect();
    assert_eq!(eligible, vec![VISUAL_ANIMATION_ID]);
    assert_eq!(PHASE3_EXECUTABLE_ALLOWLIST, &[VISUAL_ANIMATION_ID]);
    assert!(has_executable_adapter(VISUAL_ANIMATION_ID));
    assert!(!has_executable_adapter("svc.spooler"));
}

#[test]
fn restore_point_infrastructure_fails_closed_with_bilingual_errors_and_readonly_host_probe() {
    for (mode, expect_variant) in [
        (RestoreMode::ProtectionDisabled, "disabled"),
        (RestoreMode::ServiceUnavailable, "unavailable"),
        (RestoreMode::AccessDenied, "denied"),
        (RestoreMode::FrequencyThrottled, "throttled"),
        (RestoreMode::SilentStaleSkip, "stale"),
        (RestoreMode::WrongMarkerCreated, "marker"),
    ] {
        let backend = MockRestoreBackend::new(mode);
        let err = create_verified_restore_point(&backend, "tx_check_1", "2026-11-26T12:30:00Z")
            .unwrap_err();
        let msg = err.bilingual();
        assert!(msg.en.chars().any(|ch| ch.is_ascii_alphabetic()));
        assert!(msg
            .ar
            .chars()
            .any(|ch| ('\u{0621}'..='\u{064a}').contains(&ch)));
        match expect_variant {
            "disabled" => assert!(matches!(
                err,
                RestorePointError::SystemProtectionDisabled(_)
            )),
            "unavailable" => assert!(matches!(err, RestorePointError::ServiceUnavailable(_))),
            "denied" => assert!(matches!(err, RestorePointError::AccessDenied(_))),
            "throttled" => assert!(matches!(err, RestorePointError::FrequencyThrottled(_))),
            "stale" => assert!(matches!(
                err,
                RestorePointError::StaleOrReusedSequence { .. }
            )),
            "marker" => assert!(matches!(err, RestorePointError::MarkerNotFound { .. })),
            _ => unreachable!(),
        }
    }

    let host_backend = WindowsRestorePointBackend::read_only();
    let probe = host_backend.probe_protection().unwrap();
    assert!(!probe.system_drive.is_empty());
    let write_attempt = host_backend.create_restore_point("PC Detective X V7 [PCDX-V7-blocked]");
    assert!(matches!(
        write_attempt,
        Err(RestorePointError::AccessDenied(_))
    ));
}

#[test]
fn visual_animation_adapter_lifecycle_conflicts_policy_and_readonly_win32_smoke() {
    let mut adapter = VisualAnimationAdapter::new(MockVisualAnimationBackend::new(true));
    let id = ResourceId::new(VISUAL_ANIMATION_ID).unwrap();
    let other_id = ResourceId::new("svc.spooler").unwrap();

    assert!(matches!(
        adapter.read(&other_id),
        AdapterRead::Unsupported(_)
    ));
    assert!(adapter.apply(&other_id, &Some(Value::Bool(false))).is_err());
    assert!(adapter
        .verify(&other_id, &Some(Value::Bool(false)))
        .is_err());

    assert!(adapter.apply(&id, &None).is_err());
    assert!(adapter.apply(&id, &Some(Value::Integer(0))).is_err());

    assert_eq!(
        adapter.read(&id),
        AdapterRead::Observed {
            value: Some(Value::Bool(true)),
            policy_controlled: false
        }
    );
    adapter.apply(&id, &Some(Value::Bool(false))).unwrap();
    assert!(adapter.verify(&id, &Some(Value::Bool(false))).unwrap());
    assert_eq!(adapter.backend().write_count(), 1);

    adapter.backend_mut().set_silent_noop_write(true);
    adapter.apply(&id, &Some(Value::Bool(true))).unwrap();
    assert!(!adapter.verify(&id, &Some(Value::Bool(true))).unwrap());
    adapter.backend_mut().set_silent_noop_write(false);

    adapter.backend_mut().set_policy_controlled(true);
    let before_writes = adapter.backend().write_count();
    assert!(adapter.apply(&id, &Some(Value::Bool(true))).is_err());
    assert_eq!(adapter.backend().write_count(), before_writes);
    adapter.backend_mut().set_policy_controlled(false);

    adapter
        .backend_mut()
        .set_unsupported(Some("Headless server SKU"));
    assert!(matches!(adapter.read(&id), AdapterRead::Unsupported(_)));
    assert!(adapter.apply(&id, &Some(Value::Bool(true))).is_err());

    let mut host_win32 = Win32VisualAnimationBackend::read_only();
    assert!(!host_win32.allows_live_writes());
    let reading = host_win32.read_animation();
    assert!(matches!(reading, VisualAnimationReading::Observed { .. }));
    assert!(host_win32.write_animation(true).is_err());
}

#[test]
fn worker_hardening_blocks_toctou_path_substitution_acl_inheritance_manifest_tampering_and_replay()
{
    // 1. Malformed / malicious command, script, and registry-path injection attempts.
    for payload in [
        r#"{"protocol_version":1,"request_id":"req_123456","nonce":"0123456789abcdef0123456789abcdef","issued_at_unix":1000,"expires_at_unix":1060,"timeout_ms":5000,"target_user_sid":"S-1-5-21-1-2-3-1001","target_session_id":1,"command":"reg add HKLM\\foo","operation":{"kind":"UndoLastOptimization"}}"#,
        r#"{"protocol_version":1,"request_id":"req_123456","nonce":"0123456789abcdef0123456789abcdef","issued_at_unix":1000,"expires_at_unix":1060,"timeout_ms":5000,"target_user_sid":"S-1-5-21-1-2-3-1001","target_session_id":1,"operation":{"kind":"RunScript","script":"powershell -c calc"}}"#,
        r#"{"protocol_version":1,"request_id":"req_123456","nonce":"0123456789abcdef0123456789abcdef","issued_at_unix":1000,"expires_at_unix":1060,"timeout_ms":5000,"target_user_sid":"S-1-5-21-1-2-3-1001","target_session_id":1,"operation":{"kind":"WriteRegistry","registry_path":"HKCU\\Software\\Test"}}"#,
        r#"{"protocol_version":99,"request_id":"req_123456","nonce":"0123456789abcdef0123456789abcdef","issued_at_unix":1000,"expires_at_unix":1060,"timeout_ms":5000,"target_user_sid":"S-1-5-21-1-2-3-1001","target_session_id":1,"operation":{"kind":"UndoLastOptimization"}}"#,
        r#"{"protocol_version":1,"request_id":"req_123456","nonce":"short","issued_at_unix":1000,"expires_at_unix":1060,"timeout_ms":5000,"target_user_sid":"S-1-5-21-1-2-3-1001","target_session_id":1,"operation":{"kind":"UndoLastOptimization"}}"#,
        r#"{"protocol_version":1,"request_id":"req_123456","nonce":"0123456789abcdef0123456789abcdef","issued_at_unix":1000,"expires_at_unix":1060,"timeout_ms":999999,"target_user_sid":"S-1-5-21-1-2-3-1001","target_session_id":1,"operation":{"kind":"UndoLastOptimization"}}"#,
    ] {
        let err = parse_worker_request(payload.as_bytes()).unwrap_err();
        assert!(!err.bilingual().en.is_empty() && !err.bilingual().ar.is_empty());
    }

    // 2. Protected install location, handle-resolved canonical path substitution, reparse points,
    //    ACL inheritance (`SE_DACL_PROTECTED`), parent directory ACLs, and trusted manifest checks.
    let policy = valid_policy();
    let good_insp = valid_inspector();
    assert!(validate_install_integrity(Path::new(PROTECTED_EXE), &policy, &good_insp).is_ok());

    for bad_path in [
        r"C:\Users\alice\AppData\Local\Temp\pcdx-optimizer-worker.exe",
        r"\\attacker-smb\share\pcdx-optimizer-worker.exe",
        r"pcdx-optimizer-worker.exe",
        r"C:\Program Files\PC Detective X\..\Temp\pcdx-optimizer-worker.exe",
    ] {
        assert!(matches!(
            validate_install_integrity(Path::new(bad_path), &policy, &good_insp),
            Err(WorkerError::InstallIntegrityFailed(_))
        ));
    }

    // Kernel-resolved canonical final path escaping protected root (e.g. SUBST / mount / junction)!
    let mut path_sub_insp = good_insp.clone();
    path_sub_insp.canonical_override = Some(PathBuf::from(r"C:\Users\alice\evil\worker.exe"));
    assert!(matches!(
        validate_install_integrity(Path::new(PROTECTED_EXE), &policy, &path_sub_insp),
        Err(WorkerError::InstallIntegrityFailed(_))
    ));

    // Unprotected ACL inheritance on exe OR parent directory OR non-admin parent write -> REJECTED!
    for mut bad_insp in [
        {
            let mut x = good_insp.clone();
            x.has_reparse_point_in_path = true;
            x
        },
        {
            let mut x = good_insp.clone();
            x.non_admin_write_acl_present = true;
            x
        },
        {
            let mut x = good_insp.clone();
            x.owner_is_privileged = false;
            x
        },
        {
            let mut x = good_insp.clone();
            x.dacl_protected_from_inheritance = false;
            x
        },
        {
            let mut x = good_insp.clone();
            x.parent_non_admin_write_acl_present = true;
            x
        },
        {
            let mut x = good_insp.clone();
            x.parent_owner_is_privileged = false;
            x
        },
        {
            let mut x = good_insp.clone();
            x.parent_dacl_protected = false;
            x
        },
        {
            let mut x = good_insp.clone();
            x.worker_sha256 = "f".repeat(64);
            x
        },
        {
            let mut x = good_insp.clone();
            x.manifest_sha256 = Some("e".repeat(64));
            x
        },
        {
            let mut x = good_insp.clone();
            x.dependency_hashes
                .insert("pcdx-manifest-dep.bin".into(), "c".repeat(64));
            x
        },
    ] {
        // Silence unused mut lint cleanly.
        let _ = &mut bad_insp;
        assert!(matches!(
            validate_install_integrity(Path::new(PROTECTED_EXE), &policy, &bad_insp),
            Err(WorkerError::InstallIntegrityFailed(_))
        ));
    }

    // 3. OS-verified caller authorization, Separate Admin UAC safety guard, replay, tamper, timeout.
    let dir = temp_dir("worker-security");
    let master_key = SecretKey32::from_bytes([0x42u8; 32]);
    drop(RecoveryEngine::create(&dir, &master_key).unwrap());

    let c = catalog().unwrap();
    let scan = clear_scan(true);
    let sel = Selection::from([(VISUAL_ANIMATION_ID.into(), false)]);
    let plan = preview(&c, &scan, &sel);
    let now = 1_764_160_000u64;
    let base_req = build_apply_request(
        "req_apply_01",
        "nonce-1",
        now,
        plan.plan_digest.clone(),
        sel.clone(),
    );

    let scan_provider = StaticScanProvider::new(scan);
    let restore = MockRestoreBackend::new(RestoreMode::Normal);
    let clock = MockClock::new(now);
    let mut adapter = VisualAnimationAdapter::new(MockVisualAnimationBackend::new(true));

    // Unprivileged or non-admin token -> ElevationRequired.
    let no_uac = MockOsIdentityProvider {
        identity: OsCallerIdentity {
            is_elevated: false,
            ..split_token_provider().identity
        },
    };
    let err = execute_worker_request(
        &base_req,
        &mut WorkerRuntime {
            worker_exe_path: Path::new(PROTECTED_EXE),
            install_policy: &policy,
            install_inspector: &good_insp,
            identity_provider: &no_uac,
            recovery_dir: &dir,
            master_key: &master_key,
            scan_provider: &scan_provider,
            restore_backend: &restore,
            adapter: &mut adapter,
            clock: &clock,
        },
    )
    .unwrap_err();
    assert!(matches!(err, WorkerError::ElevationRequired(_)));
    assert_eq!(adapter.backend().write_count(), 0);

    // Mismatched OS caller SID without matching parent process -> UnauthorizedCaller.
    let rogue_admin = MockOsIdentityProvider {
        identity: OsCallerIdentity {
            worker_process_sid: OTHER_SID.into(),
            worker_session_id: 1,
            is_elevated: true,
            elevation_type: TokenElevationKind::Full,
            is_admin_member: true,
            linked_user_sid: Some(OTHER_SID.into()),
            parent_process_sid: Some(OTHER_SID.into()),
            parent_session_id: Some(1),
            ..split_token_provider().identity
        },
    };
    let err = execute_worker_request(
        &base_req,
        &mut WorkerRuntime {
            worker_exe_path: Path::new(PROTECTED_EXE),
            install_policy: &policy,
            install_inspector: &good_insp,
            identity_provider: &rogue_admin,
            recovery_dir: &dir,
            master_key: &master_key,
            scan_provider: &scan_provider,
            restore_backend: &restore,
            adapter: &mut adapter,
            clock: &clock,
        },
    )
    .unwrap_err();
    assert!(matches!(err, WorkerError::UnauthorizedCaller(_)));

    // SYSTEM SID S-1-5-18 rejected.
    let system_id = MockOsIdentityProvider {
        identity: OsCallerIdentity {
            worker_process_sid: "S-1-5-18".into(),
            ..split_token_provider().identity
        },
    };
    assert!(matches!(
        execute_worker_request(
            &base_req,
            &mut WorkerRuntime {
                worker_exe_path: Path::new(PROTECTED_EXE),
                install_policy: &policy,
                install_inspector: &good_insp,
                identity_provider: &system_id,
                recovery_dir: &dir,
                master_key: &master_key,
                scan_provider: &scan_provider,
                restore_backend: &restore,
                adapter: &mut adapter,
                clock: &clock,
            },
        ),
        Err(WorkerError::UnauthorizedCaller(_))
    ));

    // Separate-Admin Over-the-Shoulder UAC (Built-in Admin RID 500 elevating for Standard User 1001):
    // MUST fail closed on Scope::User `visual.animation` to avoid writing Admin's HKCU profile!
    let separate_admin =
        MockOsIdentityProvider::separate_admin_uac(BUILTIN_ADMIN_SID, VALID_SID, 1);
    let mut sep_req = base_req.clone();
    sep_req.nonce = sha256_hex(b"nonce-separate-admin-user-scope");
    let err = execute_worker_request(
        &sep_req,
        &mut WorkerRuntime {
            worker_exe_path: Path::new(PROTECTED_EXE),
            install_policy: &policy,
            install_inspector: &good_insp,
            identity_provider: &separate_admin,
            recovery_dir: &dir,
            master_key: &master_key,
            scan_provider: &scan_provider,
            restore_backend: &restore,
            adapter: &mut adapter,
            clock: &clock,
        },
    )
    .unwrap_err();
    assert!(matches!(err, WorkerError::UserScopeProfileMismatch(_)));
    assert_eq!(restore.create_calls(), 0);
    assert_eq!(adapter.backend().write_count(), 0);

    // Cross-session mismatch -> SessionMismatch.
    let wrong_session = MockOsIdentityProvider::split_token_elevated(VALID_SID, 2);
    assert!(matches!(
        execute_worker_request(
            &base_req,
            &mut WorkerRuntime {
                worker_exe_path: Path::new(PROTECTED_EXE),
                install_policy: &policy,
                install_inspector: &good_insp,
                identity_provider: &wrong_session,
                recovery_dir: &dir,
                master_key: &master_key,
                scan_provider: &scan_provider,
                restore_backend: &restore,
                adapter: &mut adapter,
                clock: &clock,
            },
        ),
        Err(WorkerError::SessionMismatch(_))
    ));

    // Expired request -> ExpiredOrFutureRequest.
    let expired_clock = MockClock::new(now + 121);
    assert!(matches!(
        execute_worker_request(
            &base_req,
            &mut WorkerRuntime {
                worker_exe_path: Path::new(PROTECTED_EXE),
                install_policy: &policy,
                install_inspector: &good_insp,
                identity_provider: &split_token_provider(),
                recovery_dir: &dir,
                master_key: &master_key,
                scan_provider: &scan_provider,
                restore_backend: &restore,
                adapter: &mut adapter,
                clock: &expired_clock,
            },
        ),
        Err(WorkerError::ExpiredOrFutureRequest(_))
    ));

    // Timeout exceeded -> TimeoutExceeded before restore point creation.
    let slow_clock = MockClock::with_step(now, 15_000);
    assert!(matches!(
        execute_worker_request(
            &base_req,
            &mut WorkerRuntime {
                worker_exe_path: Path::new(PROTECTED_EXE),
                install_policy: &policy,
                install_inspector: &good_insp,
                identity_provider: &split_token_provider(),
                recovery_dir: &dir,
                master_key: &master_key,
                scan_provider: &scan_provider,
                restore_backend: &restore,
                adapter: &mut adapter,
                clock: &slow_clock,
            },
        ),
        Err(WorkerError::TimeoutExceeded(_))
    ));
    assert_eq!(restore.create_calls(), 0);

    // Concurrent transaction lock -> TransactionLocked.
    let held_lock = RecoveryEngine::open(&dir, &master_key).unwrap();
    assert!(matches!(
        execute_worker_request(
            &base_req,
            &mut WorkerRuntime {
                worker_exe_path: Path::new(PROTECTED_EXE),
                install_policy: &policy,
                install_inspector: &good_insp,
                identity_provider: &split_token_provider(),
                recovery_dir: &dir,
                master_key: &master_key,
                scan_provider: &scan_provider,
                restore_backend: &restore,
                adapter: &mut adapter,
                clock: &clock,
            },
        ),
        Err(WorkerError::TransactionLocked(_))
    ));
    drop(held_lock);

    // Stale/tampered plan digest -> StaleOrTamperedPlan.
    let mut drifted_req = base_req.clone();
    drifted_req.nonce = sha256_hex(b"nonce-drift");
    if let WorkerOperation::ApplyApprovedPlan {
        ref mut plan_digest,
        ..
    } = drifted_req.operation
    {
        *plan_digest = "0".repeat(64);
    }
    assert!(matches!(
        execute_worker_request(
            &drifted_req,
            &mut WorkerRuntime {
                worker_exe_path: Path::new(PROTECTED_EXE),
                install_policy: &policy,
                install_inspector: &good_insp,
                identity_provider: &split_token_provider(),
                recovery_dir: &dir,
                master_key: &master_key,
                scan_provider: &scan_provider,
                restore_backend: &restore,
                adapter: &mut adapter,
                clock: &clock,
            },
        ),
        Err(WorkerError::StaleOrTamperedPlan(_))
    ));

    // Gaming active on fresh scan -> GamingActive.
    let mut gaming_scan = clear_scan(true);
    gaming_scan.insert("gaming".into(), known(vec![r("gate", Some(true))]));
    let gaming_provider = StaticScanProvider::new(gaming_scan);
    let mut gaming_req = base_req.clone();
    gaming_req.nonce = sha256_hex(b"nonce-gaming");
    assert!(matches!(
        execute_worker_request(
            &gaming_req,
            &mut WorkerRuntime {
                worker_exe_path: Path::new(PROTECTED_EXE),
                install_policy: &policy,
                install_inspector: &good_insp,
                identity_provider: &split_token_provider(),
                recovery_dir: &dir,
                master_key: &master_key,
                scan_provider: &gaming_provider,
                restore_backend: &restore,
                adapter: &mut adapter,
                clock: &clock,
            },
        ),
        Err(WorkerError::GamingActive(_))
    ));

    // Legitimate Split-Token UAC execution succeeds ONCE, then replay fails with ReplayDetected!
    let resp = execute_worker_request(
        &base_req,
        &mut WorkerRuntime {
            worker_exe_path: Path::new(PROTECTED_EXE),
            install_policy: &policy,
            install_inspector: &good_insp,
            identity_provider: &split_token_provider(),
            recovery_dir: &dir,
            master_key: &master_key,
            scan_provider: &scan_provider,
            restore_backend: &restore,
            adapter: &mut adapter,
            clock: &clock,
        },
    )
    .unwrap();
    assert!(matches!(
        resp,
        WorkerResponse::Applied {
            tx_id: 1,
            readiness: ExecutionReadiness::AuthorizedExecutable,
            uac_mode: UacAuthorizationMode::SplitTokenSameUser,
            acting_admin_sid: None,
            ..
        }
    ));
    assert!(!adapter.backend().current_enabled());

    assert!(matches!(
        execute_worker_request(
            &base_req,
            &mut WorkerRuntime {
                worker_exe_path: Path::new(PROTECTED_EXE),
                install_policy: &policy,
                install_inspector: &good_insp,
                identity_provider: &split_token_provider(),
                recovery_dir: &dir,
                master_key: &master_key,
                scan_provider: &scan_provider,
                restore_backend: &restore,
                adapter: &mut adapter,
                clock: &clock,
            },
        ),
        Err(WorkerError::ReplayDetected(_))
    ));

    // Tampering with HMAC-authenticated nonce ledger fails closed with ReplayLedgerTampered!
    let ledger_path = dir.join("worker-nonces.v2.jsonl");
    let raw_ledger = fs::read_to_string(&ledger_path).unwrap();
    fs::write(
        &ledger_path,
        raw_ledger.replacen("req_apply_01", "req_forged99", 1),
    )
    .unwrap();
    let fresh_req = WorkerRequest {
        protocol_version: WORKER_PROTOCOL_VERSION,
        request_id: "req_post_tamper".into(),
        nonce: sha256_hex(b"nonce-post-tamper"),
        issued_at_unix: now,
        expires_at_unix: now + 120,
        timeout_ms: 10_000,
        target_user_sid: VALID_SID.into(),
        target_session_id: 1,
        operation: WorkerOperation::UndoLastOptimization,
    };
    assert!(matches!(
        execute_worker_request(
            &fresh_req,
            &mut WorkerRuntime {
                worker_exe_path: Path::new(PROTECTED_EXE),
                install_policy: &policy,
                install_inspector: &good_insp,
                identity_provider: &split_token_provider(),
                recovery_dir: &dir,
                master_key: &master_key,
                scan_provider: &scan_provider,
                restore_backend: &restore,
                adapter: &mut adapter,
                clock: &clock,
            },
        ),
        Err(WorkerError::ReplayLedgerTampered(_))
    ));

    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn dpapi_keystore_worker_rollback_undo_and_emergency_recovery_work_without_restore_point() {
    let dir = temp_dir("worker-dpapi-recovery");
    fs::create_dir_all(&dir).unwrap();
    let dpapi = MockDpapiProvider::for_machine(b"vm-host-01");
    let good_acl = MockStorageAclChecker::admin_only_protected();
    drop(RecoveryEngine::create_with_keystore(&dir, &dpapi, &good_acl).unwrap());

    let c = catalog().unwrap();
    let scan = clear_scan(true);
    let sel = Selection::from([(VISUAL_ANIMATION_ID.into(), false)]);
    let plan = preview(&c, &scan, &sel);
    let now = 1_764_161_000u64;
    let policy = valid_policy();
    let insp = valid_inspector();
    let split_id = split_token_provider();
    let separate_admin =
        MockOsIdentityProvider::separate_admin_uac(BUILTIN_ADMIN_SID, VALID_SID, 1);
    let scan_provider = StaticScanProvider::new(scan);
    let ok_restore = MockRestoreBackend::new(RestoreMode::Normal);
    let broken_restore = MockRestoreBackend::new(RestoreMode::AlwaysFail);
    let clock = MockClock::new(now);
    let mut adapter = VisualAnimationAdapter::new(MockVisualAnimationBackend::new(true));

    // Apply tx 1 through DPAPI KeyStore entry point!
    let apply_req = build_apply_request("req_tx_01", "n-apply-1", now, plan.plan_digest, sel);
    let applied = execute_worker_request_with_keystore(
        &apply_req,
        Path::new(PROTECTED_EXE),
        &policy,
        &insp,
        &split_id,
        &dir,
        &dpapi,
        &good_acl,
        &scan_provider,
        &ok_restore,
        &mut adapter,
        &clock,
    )
    .unwrap();
    assert!(matches!(applied, WorkerResponse::Applied { tx_id: 1, .. }));
    assert!(!adapter.backend().current_enabled());

    // Missing DPAPI key file blocks worker WITHOUT silently regenerating or harming journal!
    let key_backup = fs::read(dir.join(KEY_FILE_NAME)).unwrap();
    fs::remove_file(dir.join(KEY_FILE_NAME)).unwrap();
    let missing_key_req = WorkerRequest {
        protocol_version: WORKER_PROTOCOL_VERSION,
        request_id: "req_no_key_1".into(),
        nonce: sha256_hex(b"n-missing-key"),
        issued_at_unix: now,
        expires_at_unix: now + 120,
        timeout_ms: 10_000,
        target_user_sid: VALID_SID.into(),
        target_session_id: 1,
        operation: WorkerOperation::UndoLastOptimization,
    };
    assert!(matches!(
        execute_worker_request_with_keystore(
            &missing_key_req,
            Path::new(PROTECTED_EXE),
            &policy,
            &insp,
            &split_id,
            &dir,
            &dpapi,
            &good_acl,
            &scan_provider,
            &broken_restore,
            &mut adapter,
            &clock,
        ),
        Err(WorkerError::KeyStoreFailed(
            KeyStoreError::KeyMissingMustNotRegenerate(_)
        ))
    ));
    assert!(!dir.join(KEY_FILE_NAME).exists());
    fs::write(dir.join(KEY_FILE_NAME), &key_backup).unwrap();

    // External modification detected on rollback -> refuses unsafe overwrite!
    adapter.backend_mut().simulate_external_change(true);
    let conflict_req = WorkerRequest {
        protocol_version: WORKER_PROTOCOL_VERSION,
        request_id: "req_rb_conflict".into(),
        nonce: sha256_hex(b"n-rb-conflict"),
        issued_at_unix: now,
        expires_at_unix: now + 120,
        timeout_ms: 10_000,
        target_user_sid: VALID_SID.into(),
        target_session_id: 1,
        operation: WorkerOperation::RollbackTransaction {
            tx_id: 1,
            resources: vec![],
        },
    };
    let conflict_err = execute_worker_request_with_keystore(
        &conflict_req,
        Path::new(PROTECTED_EXE),
        &policy,
        &insp,
        &split_id,
        &dir,
        &dpapi,
        &good_acl,
        &scan_provider,
        &broken_restore,
        &mut adapter,
        &clock,
    )
    .unwrap_err();
    assert!(matches!(conflict_err, WorkerError::RecoveryFailed(_)));
    assert!(conflict_err.bilingual().en.contains("conflict"));
    assert_eq!(broken_restore.create_calls(), 0);

    // Restore applied state (false) and Undo Last Optimization with BROKEN restore backend!
    adapter.backend_mut().simulate_external_change(false);
    let undo_req = WorkerRequest {
        protocol_version: WORKER_PROTOCOL_VERSION,
        request_id: "req_undo_last".into(),
        nonce: sha256_hex(b"n-undo-last"),
        issued_at_unix: now,
        expires_at_unix: now + 120,
        timeout_ms: 10_000,
        target_user_sid: VALID_SID.into(),
        target_session_id: 1,
        operation: WorkerOperation::UndoLastOptimization,
    };
    let undo_resp = execute_worker_request_with_keystore(
        &undo_req,
        Path::new(PROTECTED_EXE),
        &policy,
        &insp,
        &split_id,
        &dir,
        &dpapi,
        &good_acl,
        &scan_provider,
        &broken_restore,
        &mut adapter,
        &clock,
    )
    .unwrap();
    assert_eq!(
        undo_resp,
        WorkerResponse::UndoneLast {
            tx_id: 1,
            state: "RolledBack".into()
        }
    );
    assert!(adapter.backend().current_enabled());
    assert_eq!(broken_restore.create_calls(), 0);

    // Interrupted apply -> Separate-Admin Emergency Recovery works cleanly WITHOUT restore point!
    {
        let mut eng = RecoveryEngine::open_with_keystore(&dir, &dpapi, &good_acl).unwrap();
        adapter
            .backend_mut()
            .fail_next_write("injected mid-apply failure");
        let valid_rp = RestorePointVerification {
            verified: true,
            sequence_number: 12,
            previous_max_sequence: 11,
            unique_marker: "PCDX-V7-tx2".into(),
            description: "PC Detective X V7 [PCDX-V7-tx2]".into(),
            created_at_utc: "2026-11-26T12:35:00Z".into(),
        };
        assert!(eng
            .apply_transaction(
                sha256_hex(b"plan-2"),
                VALID_SID.into(),
                None,
                valid_rp,
                vec![Change {
                    id: ResourceId::new(VISUAL_ANIMATION_ID).unwrap(),
                    desired: Some(Value::Bool(false)),
                    requires: vec![],
                }],
                &mut adapter,
            )
            .is_err());
        assert_eq!(eng.state(2).unwrap(), TransactionState::Applying);
    }

    let emerg_req = WorkerRequest {
        protocol_version: WORKER_PROTOCOL_VERSION,
        request_id: "req_emergency".into(),
        nonce: sha256_hex(b"n-emergency"),
        issued_at_unix: now,
        expires_at_unix: now + 120,
        timeout_ms: 10_000,
        target_user_sid: VALID_SID.into(),
        target_session_id: 1,
        operation: WorkerOperation::EmergencyRecover,
    };
    let emerg_resp = execute_worker_request_with_keystore(
        &emerg_req,
        Path::new(PROTECTED_EXE),
        &policy,
        &insp,
        &separate_admin,
        &dir,
        &dpapi,
        &good_acl,
        &scan_provider,
        &broken_restore,
        &mut adapter,
        &clock,
    )
    .unwrap();
    match emerg_resp {
        WorkerResponse::EmergencyRecovered { outcomes } => {
            assert_eq!(outcomes.len(), 1);
            assert_eq!(outcomes[0].tx_id, 2);
            assert_eq!(outcomes[0].final_state, "RolledBack");
            assert_eq!(outcomes[0].conflict_resource, None);
        }
        other => panic!("expected EmergencyRecovered, got {other:?}"),
    }
    assert!(adapter.backend().current_enabled());
    assert_eq!(broken_restore.create_calls(), 0);

    // Tampering with authenticated journal fails closed on reopen!
    let journal_path = dir.join("recovery-journal.v2");
    let raw = fs::read_to_string(&journal_path).unwrap();
    fs::write(&journal_path, raw.replacen("PCDX-V7-tx2", "PCDX-V7-XXX", 1)).unwrap();
    assert!(matches!(
        RecoveryEngine::open_with_keystore(&dir, &dpapi, &good_acl),
        Err(KeyStoreError::CorruptedKeyRecord(_))
    ));
    let master = pcdx_recovery::keystore::KeyStore::load_existing(&dir, &dpapi, &good_acl)
        .unwrap()
        .key;
    assert!(matches!(
        RecoveryEngine::open(&dir, &master),
        Err(RecoveryError::Integrity(_))
    ));

    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn worker_fails_closed_on_snapshot_failure_restore_point_failure_and_non_eligible_targets() {
    let dir = temp_dir("worker-failclosed");
    let master_key = SecretKey32::from_bytes([0x55u8; 32]);
    drop(RecoveryEngine::create(&dir, &master_key).unwrap());

    let c = catalog().unwrap();
    let scan = clear_scan(true);
    let sel = Selection::from([(VISUAL_ANIMATION_ID.into(), false)]);
    let plan = preview(&c, &scan, &sel);
    let now = 1_764_162_000u64;
    let policy = valid_policy();
    let insp = valid_inspector();
    let split_id = split_token_provider();
    let scan_provider = StaticScanProvider::new(scan);
    let clock = MockClock::new(now);

    let throttled_restore = MockRestoreBackend::new(RestoreMode::FrequencyThrottled);
    let mut adapter = VisualAnimationAdapter::new(MockVisualAnimationBackend::new(true));
    let req_throttle = build_apply_request(
        "req_throttle_1",
        "n-throttle-1",
        now,
        plan.plan_digest.clone(),
        sel.clone(),
    );
    assert!(matches!(
        execute_worker_request(
            &req_throttle,
            &mut WorkerRuntime {
                worker_exe_path: Path::new(PROTECTED_EXE),
                install_policy: &policy,
                install_inspector: &insp,
                identity_provider: &split_id,
                recovery_dir: &dir,
                master_key: &master_key,
                scan_provider: &scan_provider,
                restore_backend: &throttled_restore,
                adapter: &mut adapter,
                clock: &clock,
            },
        ),
        Err(WorkerError::RestorePointFailed(
            RestorePointError::FrequencyThrottled(_)
        ))
    ));
    assert_eq!(adapter.backend().write_count(), 0);

    let stale_restore = MockRestoreBackend::new(RestoreMode::SilentStaleSkip);
    let req_stale = build_apply_request(
        "req_stale_rp_1",
        "n-stale-rp-1",
        now,
        plan.plan_digest.clone(),
        sel.clone(),
    );
    assert!(matches!(
        execute_worker_request(
            &req_stale,
            &mut WorkerRuntime {
                worker_exe_path: Path::new(PROTECTED_EXE),
                install_policy: &policy,
                install_inspector: &insp,
                identity_provider: &split_id,
                recovery_dir: &dir,
                master_key: &master_key,
                scan_provider: &scan_provider,
                restore_backend: &stale_restore,
                adapter: &mut adapter,
                clock: &clock,
            },
        ),
        Err(WorkerError::RestorePointFailed(
            RestorePointError::StaleOrReusedSequence { .. }
        ))
    ));
    assert_eq!(adapter.backend().write_count(), 0);

    let ok_restore = MockRestoreBackend::new(RestoreMode::Normal);
    adapter
        .backend_mut()
        .set_access_denied(Some("Simulated HKCU/SPI denial"));
    let req_snap = build_apply_request(
        "req_snap_fail_1",
        "n-snap-fail-1",
        now,
        plan.plan_digest,
        sel,
    );
    assert!(matches!(
        execute_worker_request(
            &req_snap,
            &mut WorkerRuntime {
                worker_exe_path: Path::new(PROTECTED_EXE),
                install_policy: &policy,
                install_inspector: &insp,
                identity_provider: &split_id,
                recovery_dir: &dir,
                master_key: &master_key,
                scan_provider: &scan_provider,
                restore_backend: &ok_restore,
                adapter: &mut adapter,
                clock: &clock,
            },
        ),
        Err(WorkerError::RecoveryFailed(_))
    ));
    assert_eq!(adapter.backend().write_count(), 0);
    let eng = RecoveryEngine::open(&dir, &master_key).unwrap();
    assert!(eng.transactions().is_empty());
    drop(eng);
    adapter.backend_mut().set_access_denied(None);

    let mut s_xps = clear_scan(true);
    s_xps.insert("xps".into(), known(vec![r("xps", Some(false))]));
    let xps_provider = StaticScanProvider::new(s_xps.clone());
    for (target_id, desired, nonce_seed) in [
        ("svc.windefend", false, "n-protected"),
        ("features.xps", true, "n-conditional"),
    ] {
        let target_sel = Selection::from([(target_id.into(), desired)]);
        let p_bad = preview(&c, &s_xps, &target_sel);
        let req_bad = build_apply_request(
            "req_non_elig_1",
            nonce_seed,
            now,
            p_bad.plan_digest,
            target_sel,
        );
        let restore_spy = MockRestoreBackend::new(RestoreMode::Normal);
        assert!(matches!(
            execute_worker_request(
                &req_bad,
                &mut WorkerRuntime {
                    worker_exe_path: Path::new(PROTECTED_EXE),
                    install_policy: &policy,
                    install_inspector: &insp,
                    identity_provider: &split_id,
                    recovery_dir: &dir,
                    master_key: &master_key,
                    scan_provider: &xps_provider,
                    restore_backend: &restore_spy,
                    adapter: &mut adapter,
                    clock: &clock,
                },
            ),
            Err(WorkerError::PlanRejected(_))
        ));
        assert_eq!(restore_spy.create_calls(), 0);
        assert_eq!(adapter.backend().write_count(), 0);
    }

    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn worker_cli_self_check_reports_windows_cng_os_identity_and_handle_canonical_path() {
    let worker_bin = env!("CARGO_BIN_EXE_pcdx-optimizer-worker");

    let help = Command::new(worker_bin).arg("help").output().unwrap();
    assert!(help.status.success());
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(help_text.contains("short-lived privileged worker"));

    let self_check = Command::new(worker_bin).arg("self-check").output().unwrap();
    assert!(self_check.status.success());
    let report: serde_json::Value = serde_json::from_slice(&self_check.stdout).unwrap();
    assert_eq!(report["crypto_backend"], "Windows CNG (bcrypt.dll)");
    assert_eq!(report["short_lived_worker"], true);
    assert_eq!(report["permanent_service"], false);
    assert_eq!(report["kernel_driver"], false);
    assert_eq!(report["live_host_writes_enabled"], false);
    assert_eq!(
        report["executable_allowlist"],
        serde_json::json!([VISUAL_ANIMATION_ID])
    );
    assert_eq!(
        report["inspection"]["worker_sha256"]
            .as_str()
            .unwrap()
            .len(),
        64
    );
    assert!(!report["inspection"]["canonical_executable_path"]
        .as_str()
        .unwrap()
        .is_empty());
    assert!(report["os_identity"]["worker_process_sid"]
        .as_str()
        .unwrap()
        .starts_with("S-1-5-21-"));
    assert!(report["os_identity"]["worker_session_id"].as_u64().unwrap() >= 1);

    let dir = temp_dir("worker-cli");
    fs::create_dir_all(&dir).unwrap();

    let valid_path = dir.join("valid.json");
    let valid_req = WorkerRequest {
        protocol_version: WORKER_PROTOCOL_VERSION,
        request_id: "req_cli_ok_1".into(),
        nonce: sha256_hex(b"cli-valid-nonce"),
        issued_at_unix: 1_764_160_000,
        expires_at_unix: 1_764_160_120,
        timeout_ms: 5_000,
        target_user_sid: VALID_SID.into(),
        target_session_id: 1,
        operation: WorkerOperation::EmergencyRecover,
    };
    fs::write(&valid_path, serde_json::to_vec_pretty(&valid_req).unwrap()).unwrap();
    let ok = Command::new(worker_bin)
        .args(["validate-request", valid_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(ok.status.success());
    let ok_json: serde_json::Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(ok_json["valid"], true);
    assert_eq!(ok_json["zero_writes_performed"], true);

    let bad_path = dir.join("malicious.json");
    fs::write(
        &bad_path,
        br#"{"protocol_version":1,"request_id":"req_evil_01","nonce":"0123456789abcdef0123456789abcdef","issued_at_unix":1000,"expires_at_unix":1060,"timeout_ms":5000,"target_user_sid":"S-1-5-21-1-2-3-1001","target_session_id":1,"command":"cmd.exe /c whoami","operation":{"kind":"EmergencyRecover"}}"#,
    )
    .unwrap();
    let bad = Command::new(worker_bin)
        .args(["validate-request", bad_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!bad.status.success());
    let bad_err = String::from_utf8_lossy(&bad.stderr);
    assert!(bad_err.contains("\"valid\": false"));
    assert!(bad_err.contains("error_ar"));

    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn phase5a_parent_process_auth_pid_reuse_guard_and_authenticated_request_envelope() {
    use pcdx_optimizer::worker::{
        authorize_os_caller_with_parent_policy, seal_request_envelope,
        verify_authenticated_request_envelope, verify_request_envelope, ParentProcessAuthPolicy,
        UacAuthorizationMode,
    };

    let mut req = WorkerRequest {
        protocol_version: WORKER_PROTOCOL_VERSION,
        request_id: "req_env_5a_01".into(),
        nonce: sha256_hex(b"phase5a-envelope-nonce"),
        issued_at_unix: 1_764_160_000,
        expires_at_unix: 1_764_160_120,
        timeout_ms: 5_000,
        target_user_sid: VALID_SID.into(),
        target_session_id: 1,
        operation: WorkerOperation::EmergencyRecover,
    };

    let good_parent_hash = sha256_hex(b"trusted-pc-detective-x.exe");
    let parent_policy = ParentProcessAuthPolicy {
        allowed_install_roots: vec![PathBuf::from(r"C:\Program Files\PC Detective X")],
        expected_parent_sha256: Some(good_parent_hash.clone()),
        require_parent_created_before_worker: true,
    };

    let mut os_id =
        MockOsIdentityProvider::separate_admin_uac(BUILTIN_ADMIN_SID, VALID_SID, 1).identity;
    os_id.parent_image_path = Some(PathBuf::from(
        r"C:\Program Files\PC Detective X\pc-detective-x.exe",
    ));
    os_id.parent_image_sha256 = Some(good_parent_hash.clone());
    os_id.parent_created_before_worker = true;

    // 1. Valid parent policy + older creation timestamp succeeds for SeparateAdminOverTheShoulder
    let auth = authorize_os_caller_with_parent_policy(&os_id, &req, &parent_policy).unwrap();
    assert_eq!(
        auth.uac_mode,
        UacAuthorizationMode::SeparateAdminOverTheShoulder
    );
    assert_eq!(auth.acting_admin_sid.as_deref(), Some(BUILTIN_ADMIN_SID));
    assert!(!auth.target_user_profile_matches);

    // 2. PID reuse attack (parent_created_before_worker == false) MUST fail closed!
    let mut reused_pid = os_id.clone();
    reused_pid.parent_created_before_worker = false;
    assert!(matches!(
        authorize_os_caller_with_parent_policy(&reused_pid, &req, &parent_policy),
        Err(WorkerError::UnauthorizedCaller(_))
    ));

    // 3. Untrusted parent binary path or tampered parent hash MUST fail closed!
    let mut rogue_parent = os_id.clone();
    rogue_parent.parent_image_path = Some(PathBuf::from(r"C:\Users\Public\rogue.exe"));
    assert!(matches!(
        authorize_os_caller_with_parent_policy(&rogue_parent, &req, &parent_policy),
        Err(WorkerError::UnauthorizedCaller(_))
    ));

    let mut bad_hash_parent = os_id.clone();
    bad_hash_parent.parent_image_sha256 = Some(sha256_hex(b"tampered-parent"));
    assert!(matches!(
        authorize_os_caller_with_parent_policy(&bad_hash_parent, &req, &parent_policy),
        Err(WorkerError::UnauthorizedCaller(_))
    ));

    // 4. Authenticated HMAC-SHA256 worker request envelope bound to parent PID + creation timestamp
    let zero_key = SecretKey32::from_bytes([0u8; 32]);
    assert!(matches!(
        seal_request_envelope(
            req.clone(),
            os_id.parent_pid.unwrap(),
            os_id.parent_creation_time_100ns.unwrap(),
            &zero_key,
        ),
        Err(WorkerError::UnauthorizedCaller(_))
    ));

    let channel_key = SecretKey32::from_bytes([0x5Au8; 32]);
    let recovery_master_key = SecretKey32::from_bytes([0xA5u8; 32]);
    let env = seal_request_envelope(
        req.clone(),
        os_id.parent_pid.unwrap(),
        os_id.parent_creation_time_100ns.unwrap(),
        &channel_key,
    )
    .unwrap();
    let raw_env = serde_json::to_vec(&env).unwrap();
    let verified = verify_request_envelope(&raw_env, &os_id, &channel_key).unwrap();
    assert_eq!(verified.request_id, req.request_id);

    // Full trust-boundary check: distinct keys + OS-verified parent policy PASSES
    let (auth_req, auth_verdict) = verify_authenticated_request_envelope(
        &raw_env,
        &os_id,
        &channel_key,
        &recovery_master_key,
        &parent_policy,
    )
    .unwrap();
    assert_eq!(auth_req.request_id, req.request_id);
    assert_eq!(
        auth_verdict.uac_mode,
        UacAuthorizationMode::SeparateAdminOverTheShoulder
    );

    // Trust-boundary violation: reusing recovery_master_key as channel_key MUST fail closed!
    assert!(matches!(
        verify_authenticated_request_envelope(
            &raw_env,
            &os_id,
            &channel_key,
            &channel_key,
            &parent_policy,
        ),
        Err(WorkerError::UnauthorizedCaller(_))
    ));

    // Rogue parent signing with its own channel key STILL fails OS parent policy check!
    assert!(matches!(
        verify_authenticated_request_envelope(
            &raw_env,
            &rogue_parent,
            &channel_key,
            &recovery_master_key,
            &parent_policy,
        ),
        Err(WorkerError::UnauthorizedCaller(_))
    ));

    // Tampering request body invalidates HMAC tag
    let mut tampered = env.clone();
    tampered.request.request_id = "req_tampered".into();
    let raw_tampered = serde_json::to_vec(&tampered).unwrap();
    assert!(matches!(
        verify_request_envelope(&raw_tampered, &os_id, &channel_key),
        Err(WorkerError::UnauthorizedCaller(_))
    ));

    // Replaying envelope from a different parent creation timestamp (PID reuse) fails closed!
    let mut shifted_parent = os_id.clone();
    shifted_parent.parent_creation_time_100ns = Some(999_999_999);
    assert!(matches!(
        verify_request_envelope(&raw_env, &shifted_parent, &channel_key),
        Err(WorkerError::UnauthorizedCaller(_))
    ));

    // Confirm --stdin mode works with zero temp files written to disk
    req.request_id = "req_stdin_5a".into();
    let worker_bin = env!("CARGO_BIN_EXE_pcdx-optimizer-worker");
    let mut child = Command::new(worker_bin)
        .args(["validate-request", "--stdin"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        let stdin = child.stdin.as_mut().unwrap();
        stdin.write_all(&serde_json::to_vec(&req).unwrap()).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["valid"], true);
    assert_eq!(parsed["input_mode"], "stdin");
    assert_eq!(parsed["zero_writes_performed"], true);
}
