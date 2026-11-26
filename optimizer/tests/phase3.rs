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
        execute_worker_request, parse_worker_request, validate_install_integrity, CallerContext,
        Clock, InstallIntegrityPolicy, MockInstallInspector, StaticScanProvider, WorkerError,
        WorkerOperation, WorkerRequest, WorkerResponse, WorkerRuntime, WORKER_PROTOCOL_VERSION,
    },
    ExecutionReadiness, Selection,
};
use pcdx_recovery::{
    crypto::sha256_hex,
    engine::{AdapterRead, RecoveryEngine, ResourceAdapter},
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

fn valid_caller() -> CallerContext {
    CallerContext {
        is_elevated: true,
        uac_explicitly_approved: true,
        caller_sid: VALID_SID.into(),
        session_id: 1,
    }
}

fn valid_policy() -> InstallIntegrityPolicy {
    InstallIntegrityPolicy {
        allowed_install_roots: InstallIntegrityPolicy::default_protected_roots(),
        expected_worker_sha256: WORKER_HASH.into(),
        expected_dependencies_sha256: BTreeMap::from([(
            "pcdx-manifest.json".into(),
            DEP_HASH.into(),
        )]),
        require_admin_only_acl: true,
        forbid_reparse_points: true,
    }
}

fn valid_inspector() -> MockInstallInspector {
    MockInstallInspector {
        worker_sha256: WORKER_HASH.into(),
        dependency_hashes: BTreeMap::from([("pcdx-manifest.json".into(), DEP_HASH.into())]),
        has_reparse_point_in_path: false,
        owner_is_privileged: true,
        non_admin_write_acl_present: false,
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

    // Conflict-free Dry Run MUST NOT report authorized execution or verified checkpoint.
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

    // Invalid/stale restore point keeps readiness at DryRunValidOnly.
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

    // Valid restore point without explicit authorization -> CheckpointVerifiedAwaitingAuthorization.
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

    // Valid restore point + explicit authorization -> AuthorizedExecutable.
    assert_eq!(
        p.evaluate_authorization(Some(&valid_rp), true),
        ExecutionReadiness::AuthorizedExecutable
    );

    // Blocked or Conditional preview ALWAYS evaluates to Blocked, even with checkpoint + auth.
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

    // Catalog classification review invariant: only visual.animation is Eligible + allowlisted in Phase 3.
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

    // Real Windows read-only backend: probe succeeds non-mutatingly, create is structurally refused!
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
    // 1. Mock adapter full read -> apply -> verify -> policy/unsupported/silent-noop guards.
    let mut adapter = VisualAnimationAdapter::new(MockVisualAnimationBackend::new(true));
    let id = ResourceId::new(VISUAL_ANIMATION_ID).unwrap();
    let other_id = ResourceId::new("svc.spooler").unwrap();

    // Non-allowlisted ID rejected everywhere.
    assert!(matches!(
        adapter.read(&other_id),
        AdapterRead::Unsupported(_)
    ));
    assert!(adapter.apply(&other_id, &Some(Value::Bool(false))).is_err());
    assert!(adapter
        .verify(&other_id, &Some(Value::Bool(false)))
        .is_err());

    // Non-boolean or absent value rejected.
    assert!(adapter.apply(&id, &None).is_err());
    assert!(adapter.apply(&id, &Some(Value::Integer(0))).is_err());

    // Normal read -> apply -> verify.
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

    // Silent OS no-op caught by verify().
    adapter.backend_mut().set_silent_noop_write(true);
    adapter.apply(&id, &Some(Value::Bool(true))).unwrap();
    assert!(!adapter.verify(&id, &Some(Value::Bool(true))).unwrap());
    adapter.backend_mut().set_silent_noop_write(false);

    // Policy-controlled setting refused before write.
    adapter.backend_mut().set_policy_controlled(true);
    assert_eq!(
        adapter.read(&id),
        AdapterRead::Observed {
            value: Some(Value::Bool(false)),
            policy_controlled: true
        }
    );
    let before_writes = adapter.backend().write_count();
    assert!(adapter.apply(&id, &Some(Value::Bool(true))).is_err());
    assert_eq!(adapter.backend().write_count(), before_writes);
    adapter.backend_mut().set_policy_controlled(false);

    // Unsupported state refused honestly.
    adapter
        .backend_mut()
        .set_unsupported(Some("Headless server SKU"));
    assert!(matches!(adapter.read(&id), AdapterRead::Unsupported(_)));
    assert!(adapter.apply(&id, &Some(Value::Bool(true))).is_err());

    // 2. Real Win32 backend in strictly read-only mode (zero writes to host Windows!).
    let mut host_win32 = Win32VisualAnimationBackend::read_only();
    assert!(!host_win32.allows_live_writes());
    let reading = host_win32.read_animation();
    assert!(
        matches!(reading, VisualAnimationReading::Observed { .. }),
        "expected Win32 SPI_GETANIMATION observation, got {reading:?}"
    );
    // Structurally refuses live write on host.
    assert!(host_win32.write_animation(true).is_err());
}

#[test]
fn worker_rejects_malicious_requests_bad_install_unauthorized_callers_replay_and_timeout() {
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

    // 2. Protected install location, reparse points, ACLs, and SHA-256 verification.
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

    let mut reparse_insp = good_insp.clone();
    reparse_insp.has_reparse_point_in_path = true;
    assert!(matches!(
        validate_install_integrity(Path::new(PROTECTED_EXE), &policy, &reparse_insp),
        Err(WorkerError::InstallIntegrityFailed(_))
    ));

    let mut bad_acl_insp = good_insp.clone();
    bad_acl_insp.non_admin_write_acl_present = true;
    assert!(matches!(
        validate_install_integrity(Path::new(PROTECTED_EXE), &policy, &bad_acl_insp),
        Err(WorkerError::InstallIntegrityFailed(_))
    ));

    let mut bad_owner_insp = good_insp.clone();
    bad_owner_insp.owner_is_privileged = false;
    assert!(matches!(
        validate_install_integrity(Path::new(PROTECTED_EXE), &policy, &bad_owner_insp),
        Err(WorkerError::InstallIntegrityFailed(_))
    ));

    let mut bad_exe_hash = good_insp.clone();
    bad_exe_hash.worker_sha256 = "f".repeat(64);
    assert!(matches!(
        validate_install_integrity(Path::new(PROTECTED_EXE), &policy, &bad_exe_hash),
        Err(WorkerError::InstallIntegrityFailed(_))
    ));

    let mut bad_dep_hash = good_insp.clone();
    bad_dep_hash
        .dependency_hashes
        .insert("pcdx-manifest.json".into(), "c".repeat(64));
    assert!(matches!(
        validate_install_integrity(Path::new(PROTECTED_EXE), &policy, &bad_dep_hash),
        Err(WorkerError::InstallIntegrityFailed(_))
    ));

    // 3. Unauthorized callers, missing UAC, Session 0, expired/future, replay, concurrent lock, timeout.
    let dir = temp_dir("worker-security");
    let hmac_key = [0x42u8; 32];
    let _eng = RecoveryEngine::create(&dir, hmac_key).unwrap();
    drop(_eng);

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

    let scan_provider = StaticScanProvider::new(scan.clone());
    let restore = MockRestoreBackend::new(RestoreMode::Normal);
    let clock = MockClock::new(now);
    let mut adapter = VisualAnimationAdapter::new(MockVisualAnimationBackend::new(true));

    // Unprivileged caller (no elevation) -> ElevationRequired.
    let mut no_uac = valid_caller();
    no_uac.is_elevated = false;
    let err = execute_worker_request(
        &base_req,
        &mut WorkerRuntime {
            worker_exe_path: Path::new(PROTECTED_EXE),
            install_policy: &policy,
            install_inspector: &good_insp,
            caller: &no_uac,
            recovery_dir: &dir,
            hmac_key,
            scan_provider: &scan_provider,
            restore_backend: &restore,
            adapter: &mut adapter,
            clock: &clock,
        },
    )
    .unwrap_err();
    assert!(matches!(err, WorkerError::ElevationRequired(_)));
    assert_eq!(adapter.backend().write_count(), 0);

    // Mismatched caller SID -> UnauthorizedCaller.
    let mut other_caller = valid_caller();
    other_caller.caller_sid = OTHER_SID.into();
    let err = execute_worker_request(
        &base_req,
        &mut WorkerRuntime {
            worker_exe_path: Path::new(PROTECTED_EXE),
            install_policy: &policy,
            install_inspector: &good_insp,
            caller: &other_caller,
            recovery_dir: &dir,
            hmac_key,
            scan_provider: &scan_provider,
            restore_backend: &restore,
            adapter: &mut adapter,
            clock: &clock,
        },
    )
    .unwrap_err();
    assert!(matches!(err, WorkerError::UnauthorizedCaller(_)));

    // SYSTEM SID S-1-5-18 rejected.
    let mut system_caller = valid_caller();
    system_caller.caller_sid = "S-1-5-18".into();
    let err = execute_worker_request(
        &base_req,
        &mut WorkerRuntime {
            worker_exe_path: Path::new(PROTECTED_EXE),
            install_policy: &policy,
            install_inspector: &good_insp,
            caller: &system_caller,
            recovery_dir: &dir,
            hmac_key,
            scan_provider: &scan_provider,
            restore_backend: &restore,
            adapter: &mut adapter,
            clock: &clock,
        },
    )
    .unwrap_err();
    assert!(matches!(err, WorkerError::UnauthorizedCaller(_)));

    // Cross-session mismatch -> SessionMismatch.
    let mut wrong_session = valid_caller();
    wrong_session.session_id = 2;
    let err = execute_worker_request(
        &base_req,
        &mut WorkerRuntime {
            worker_exe_path: Path::new(PROTECTED_EXE),
            install_policy: &policy,
            install_inspector: &good_insp,
            caller: &wrong_session,
            recovery_dir: &dir,
            hmac_key,
            scan_provider: &scan_provider,
            restore_backend: &restore,
            adapter: &mut adapter,
            clock: &clock,
        },
    )
    .unwrap_err();
    assert!(matches!(err, WorkerError::SessionMismatch(_)));

    // Expired request -> ExpiredOrFutureRequest.
    let expired_clock = MockClock::new(now + 121);
    let err = execute_worker_request(
        &base_req,
        &mut WorkerRuntime {
            worker_exe_path: Path::new(PROTECTED_EXE),
            install_policy: &policy,
            install_inspector: &good_insp,
            caller: &valid_caller(),
            recovery_dir: &dir,
            hmac_key,
            scan_provider: &scan_provider,
            restore_backend: &restore,
            adapter: &mut adapter,
            clock: &expired_clock,
        },
    )
    .unwrap_err();
    assert!(matches!(err, WorkerError::ExpiredOrFutureRequest(_)));

    // Timeout exceeded -> TimeoutExceeded (before touching restore point or adapter!).
    let slow_clock = MockClock::with_step(now, 15_000);
    let err = execute_worker_request(
        &base_req,
        &mut WorkerRuntime {
            worker_exe_path: Path::new(PROTECTED_EXE),
            install_policy: &policy,
            install_inspector: &good_insp,
            caller: &valid_caller(),
            recovery_dir: &dir,
            hmac_key,
            scan_provider: &scan_provider,
            restore_backend: &restore,
            adapter: &mut adapter,
            clock: &slow_clock,
        },
    )
    .unwrap_err();
    assert!(matches!(err, WorkerError::TimeoutExceeded(_)));
    assert_eq!(restore.create_calls(), 0);

    // Concurrent transaction lock -> TransactionLocked.
    let held_lock = RecoveryEngine::open(&dir, hmac_key).unwrap();
    let err = execute_worker_request(
        &base_req,
        &mut WorkerRuntime {
            worker_exe_path: Path::new(PROTECTED_EXE),
            install_policy: &policy,
            install_inspector: &good_insp,
            caller: &valid_caller(),
            recovery_dir: &dir,
            hmac_key,
            scan_provider: &scan_provider,
            restore_backend: &restore,
            adapter: &mut adapter,
            clock: &clock,
        },
    )
    .unwrap_err();
    assert!(matches!(err, WorkerError::TransactionLocked(_)));
    drop(held_lock);

    // Stale/tampered plan digest (system state drifted or digest modified) -> StaleOrTamperedPlan.
    let mut drifted_req = base_req.clone();
    drifted_req.nonce = sha256_hex(b"nonce-drift");
    if let WorkerOperation::ApplyApprovedPlan {
        ref mut plan_digest,
        ..
    } = drifted_req.operation
    {
        *plan_digest = "0".repeat(64);
    }
    let err = execute_worker_request(
        &drifted_req,
        &mut WorkerRuntime {
            worker_exe_path: Path::new(PROTECTED_EXE),
            install_policy: &policy,
            install_inspector: &good_insp,
            caller: &valid_caller(),
            recovery_dir: &dir,
            hmac_key,
            scan_provider: &scan_provider,
            restore_backend: &restore,
            adapter: &mut adapter,
            clock: &clock,
        },
    )
    .unwrap_err();
    assert!(matches!(err, WorkerError::StaleOrTamperedPlan(_)));

    // Gaming active on fresh worker scan -> GamingActive.
    let mut gaming_scan = clear_scan(true);
    gaming_scan.insert("gaming".into(), known(vec![r("gate", Some(true))]));
    let gaming_provider = StaticScanProvider::new(gaming_scan);
    let mut gaming_req = base_req.clone();
    gaming_req.nonce = sha256_hex(b"nonce-gaming");
    let err = execute_worker_request(
        &gaming_req,
        &mut WorkerRuntime {
            worker_exe_path: Path::new(PROTECTED_EXE),
            install_policy: &policy,
            install_inspector: &good_insp,
            caller: &valid_caller(),
            recovery_dir: &dir,
            hmac_key,
            scan_provider: &gaming_provider,
            restore_backend: &restore,
            adapter: &mut adapter,
            clock: &clock,
        },
    )
    .unwrap_err();
    assert!(matches!(err, WorkerError::GamingActive(_)));

    // Legitimate authorized execution succeeds ONCE, then replaying exact same request fails with ReplayDetected!
    let resp = execute_worker_request(
        &base_req,
        &mut WorkerRuntime {
            worker_exe_path: Path::new(PROTECTED_EXE),
            install_policy: &policy,
            install_inspector: &good_insp,
            caller: &valid_caller(),
            recovery_dir: &dir,
            hmac_key,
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
            ..
        }
    ));
    assert!(!adapter.backend().current_enabled());

    let replay_err = execute_worker_request(
        &base_req,
        &mut WorkerRuntime {
            worker_exe_path: Path::new(PROTECTED_EXE),
            install_policy: &policy,
            install_inspector: &good_insp,
            caller: &valid_caller(),
            recovery_dir: &dir,
            hmac_key,
            scan_provider: &scan_provider,
            restore_backend: &restore,
            adapter: &mut adapter,
            clock: &clock,
        },
    )
    .unwrap_err();
    assert!(matches!(replay_err, WorkerError::ReplayDetected(_)));

    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn rollback_conflict_undo_last_and_emergency_recovery_work_without_restore_point() {
    let dir = temp_dir("worker-recovery");
    let hmac_key = [0x99u8; 32];
    drop(RecoveryEngine::create(&dir, hmac_key).unwrap());

    let c = catalog().unwrap();
    let scan = clear_scan(true);
    let sel = Selection::from([(VISUAL_ANIMATION_ID.into(), false)]);
    let plan = preview(&c, &scan, &sel);
    let now = 1_764_161_000u64;
    let policy = valid_policy();
    let insp = valid_inspector();
    let caller = valid_caller();
    let scan_provider = StaticScanProvider::new(scan);
    let ok_restore = MockRestoreBackend::new(RestoreMode::Normal);
    let broken_restore = MockRestoreBackend::new(RestoreMode::AlwaysFail);
    let clock = MockClock::new(now);
    let mut adapter = VisualAnimationAdapter::new(MockVisualAnimationBackend::new(true));

    // Apply tx 1 (true -> false).
    let apply_req = build_apply_request("req_tx_01", "n-apply-1", now, plan.plan_digest, sel);
    let applied = execute_worker_request(
        &apply_req,
        &mut WorkerRuntime {
            worker_exe_path: Path::new(PROTECTED_EXE),
            install_policy: &policy,
            install_inspector: &insp,
            caller: &caller,
            recovery_dir: &dir,
            hmac_key,
            scan_provider: &scan_provider,
            restore_backend: &ok_restore,
            adapter: &mut adapter,
            clock: &clock,
        },
    )
    .unwrap();
    assert!(matches!(applied, WorkerResponse::Applied { tx_id: 1, .. }));
    assert!(!adapter.backend().current_enabled());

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
    let conflict_err = execute_worker_request(
        &conflict_req,
        &mut WorkerRuntime {
            worker_exe_path: Path::new(PROTECTED_EXE),
            install_policy: &policy,
            install_inspector: &insp,
            caller: &caller,
            recovery_dir: &dir,
            hmac_key,
            scan_provider: &scan_provider,
            restore_backend: &broken_restore,
            adapter: &mut adapter,
            clock: &clock,
        },
    )
    .unwrap_err();
    assert!(matches!(conflict_err, WorkerError::RecoveryFailed(_)));
    assert!(conflict_err.bilingual().en.contains("conflict"));
    // Broken restore backend was NEVER called during rollback!
    assert_eq!(broken_restore.create_calls(), 0);

    // Restore expected applied state (false) and execute Undo Last Optimization with BROKEN restore backend!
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
    let undo_resp = execute_worker_request(
        &undo_req,
        &mut WorkerRuntime {
            worker_exe_path: Path::new(PROTECTED_EXE),
            install_policy: &policy,
            install_inspector: &insp,
            caller: &caller,
            recovery_dir: &dir,
            hmac_key,
            scan_provider: &scan_provider,
            restore_backend: &broken_restore,
            adapter: &mut adapter,
            clock: &clock,
        },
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

    // Simulate an interrupted apply transaction (adapter write fails mid-flight) -> Emergency Recovery
    // must clean it up WITHOUT creating a new restore point!
    {
        let mut eng = RecoveryEngine::open(&dir, hmac_key).unwrap();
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

    // Emergency recovery via worker succeeds even with broken restore backend!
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
    let emerg_resp = execute_worker_request(
        &emerg_req,
        &mut WorkerRuntime {
            worker_exe_path: Path::new(PROTECTED_EXE),
            install_policy: &policy,
            install_inspector: &insp,
            caller: &caller,
            recovery_dir: &dir,
            hmac_key,
            scan_provider: &scan_provider,
            restore_backend: &broken_restore,
            adapter: &mut adapter,
            clock: &clock,
        },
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

    // Tampering with journal fails closed on next open!
    let journal_path = dir.join("recovery-journal.v2");
    let raw = fs::read_to_string(&journal_path).unwrap();
    fs::write(&journal_path, raw.replacen("PCDX-V7-tx2", "PCDX-V7-XXX", 1)).unwrap();
    assert!(matches!(
        RecoveryEngine::open(&dir, hmac_key),
        Err(RecoveryError::Integrity(_))
    ));

    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn worker_cli_self_check_and_request_validation_perform_zero_host_writes() {
    let worker_bin = env!("CARGO_BIN_EXE_pcdx-optimizer-worker");

    let help = Command::new(worker_bin).arg("help").output().unwrap();
    assert!(help.status.success());
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(help_text.contains("short-lived privileged worker"));

    let self_check = Command::new(worker_bin).arg("self-check").output().unwrap();
    assert!(self_check.status.success());
    let report: serde_json::Value = serde_json::from_slice(&self_check.stdout).unwrap();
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

    let dir = temp_dir("worker-cli");
    fs::create_dir_all(&dir).unwrap();

    // Valid typed request passes validation cleanly.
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

    // Malicious request injecting arbitrary shell command fails closed with bilingual JSON error.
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
fn worker_fails_closed_on_snapshot_failure_restore_point_failure_and_non_eligible_targets() {
    let dir = temp_dir("worker-failclosed");
    let hmac_key = [0x55u8; 32];
    drop(RecoveryEngine::create(&dir, hmac_key).unwrap());

    let c = catalog().unwrap();
    let scan = clear_scan(true);
    let sel = Selection::from([(VISUAL_ANIMATION_ID.into(), false)]);
    let plan = preview(&c, &scan, &sel);
    let now = 1_764_162_000u64;
    let policy = valid_policy();
    let insp = valid_inspector();
    let caller = valid_caller();
    let scan_provider = StaticScanProvider::new(scan);
    let clock = MockClock::new(now);

    // 1. Restore point frequency-throttled -> worker blocks BEFORE any adapter write!
    let throttled_restore = MockRestoreBackend::new(RestoreMode::FrequencyThrottled);
    let mut adapter = VisualAnimationAdapter::new(MockVisualAnimationBackend::new(true));
    let req_throttle = build_apply_request(
        "req_throttle_1",
        "n-throttle-1",
        now,
        plan.plan_digest.clone(),
        sel.clone(),
    );
    let err = execute_worker_request(
        &req_throttle,
        &mut WorkerRuntime {
            worker_exe_path: Path::new(PROTECTED_EXE),
            install_policy: &policy,
            install_inspector: &insp,
            caller: &caller,
            recovery_dir: &dir,
            hmac_key,
            scan_provider: &scan_provider,
            restore_backend: &throttled_restore,
            adapter: &mut adapter,
            clock: &clock,
        },
    )
    .unwrap_err();
    assert!(matches!(
        err,
        WorkerError::RestorePointFailed(RestorePointError::FrequencyThrottled(_))
    ));
    assert_eq!(adapter.backend().write_count(), 0);
    assert!(adapter.backend().current_enabled());

    // 2. Restore point silent stale skip -> worker blocks fail-closed!
    let stale_restore = MockRestoreBackend::new(RestoreMode::SilentStaleSkip);
    let req_stale = build_apply_request(
        "req_stale_rp_1",
        "n-stale-rp-1",
        now,
        plan.plan_digest.clone(),
        sel.clone(),
    );
    let err = execute_worker_request(
        &req_stale,
        &mut WorkerRuntime {
            worker_exe_path: Path::new(PROTECTED_EXE),
            install_policy: &policy,
            install_inspector: &insp,
            caller: &caller,
            recovery_dir: &dir,
            hmac_key,
            scan_provider: &scan_provider,
            restore_backend: &stale_restore,
            adapter: &mut adapter,
            clock: &clock,
        },
    )
    .unwrap_err();
    assert!(matches!(
        err,
        WorkerError::RestorePointFailed(RestorePointError::StaleOrReusedSequence { .. })
    ));
    assert_eq!(adapter.backend().write_count(), 0);

    // 3. Snapshot read failure (AccessDenied) -> zero writes, zero journaled transactions!
    let ok_restore = MockRestoreBackend::new(RestoreMode::Normal);
    adapter
        .backend_mut()
        .set_access_denied(Some("Simulated HKCU/SPI denial"));
    let req_snap = build_apply_request(
        "req_snap_fail_1",
        "n-snap-fail-1",
        now,
        plan.plan_digest.clone(),
        sel,
    );
    let err = execute_worker_request(
        &req_snap,
        &mut WorkerRuntime {
            worker_exe_path: Path::new(PROTECTED_EXE),
            install_policy: &policy,
            install_inspector: &insp,
            caller: &caller,
            recovery_dir: &dir,
            hmac_key,
            scan_provider: &scan_provider,
            restore_backend: &ok_restore,
            adapter: &mut adapter,
            clock: &clock,
        },
    )
    .unwrap_err();
    assert!(matches!(err, WorkerError::RecoveryFailed(_)));
    assert_eq!(adapter.backend().write_count(), 0);
    let eng = RecoveryEngine::open(&dir, hmac_key).unwrap();
    assert!(eng.transactions().is_empty());
    drop(eng);
    adapter.backend_mut().set_access_denied(None);

    // 4. Protected and Conditional targets rejected before restore point creation!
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
        let err = execute_worker_request(
            &req_bad,
            &mut WorkerRuntime {
                worker_exe_path: Path::new(PROTECTED_EXE),
                install_policy: &policy,
                install_inspector: &insp,
                caller: &caller,
                recovery_dir: &dir,
                hmac_key,
                scan_provider: &xps_provider,
                restore_backend: &restore_spy,
                adapter: &mut adapter,
                clock: &clock,
            },
        )
        .unwrap_err();
        assert!(matches!(err, WorkerError::PlanRejected(_)));
        assert_eq!(restore_spy.create_calls(), 0);
        assert_eq!(adapter.backend().write_count(), 0);
    }

    fs::remove_dir_all(dir).unwrap();
}
