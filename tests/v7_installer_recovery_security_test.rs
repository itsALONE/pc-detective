//! PC DETECTIVE X V7 — Installer, Program Files ACL & Recovery Security Boundary Regression Suite.
//!
//! Purely isolated tests (zero host Windows writes, zero UAC, zero Program Files mutations)
//! validating the security contract between `installer/PCDetectiveX_V7.iss`,
//! `scripts/v7_harden_install_acl.ps1`, `optimizer/src/worker.rs`,
//! `optimizer/src/recovery_report.rs`, and `recovery/src/keystore.rs`.

use pc_detective_x::ui::screens_optimizer::format_uac_launch_error;
use pcdx_optimizer::worker::{
    authorize_os_caller, seal_request_envelope, validate_install_integrity,
    verify_authenticated_request_envelope, verify_self_install_boundary, InstallInspector,
    InstallIntegrityPolicy, MockInstallInspector, MockOsIdentityProvider, ParentProcessAuthPolicy,
    UacAuthorizationMode, WindowsInstallInspector, WorkerError, WorkerOperation, WorkerRequest,
    WORKER_PROTOCOL_VERSION,
};
use pcdx_recovery::{
    crypto::SecretKey32,
    keystore::{KeyStore, KeyStoreError, MockDpapiProvider, MockStorageAclChecker, KEY_FILE_NAME},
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

    // Oversized UTF-8 Arabic payload truncates gracefully on valid UTF-8 boundary instead of failing.
    let huge_arabic = "نقطة استعادة موثّقة - ".repeat(20_000);
    assert!(huge_arabic.len() > 262_140);
    writer
        .write(&huge_arabic)
        .expect("oversized report must truncate gracefully rather than erroring");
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

    let other_err = format_uac_launch_error(5, "Access is denied");
    assert!(other_err.contains("Access is denied"));
    assert!(other_err.contains("فشل طلب تفويض المسؤول"));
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
