//! Only linked into the recovery library's Windows unit-test executable.
use super::*;
use crate::keystore::{WindowsDpapiProvider, WindowsStorageAclChecker};
use std::{env, time::Duration};

pub(super) struct Boundary {
    name: String,
    marker: PathBuf,
}

impl Boundary {
    pub(super) fn wait_after_sync(&self, event: &EngineEvent) -> Result<()> {
        let matched = matches!(
            (self.name.as_str(), event),
            ("apply", EngineEvent::Intent(1, 0)) | ("undo", EngineEvent::UndoIntent(1, 0))
        );
        if matched {
            let mut file = File::create_new(&self.marker)?;
            file.write_all(self.name.as_bytes())?;
            file.sync_all()?;
            drop(file);
            println!("PCDX_BOUNDARY {} pid={}", self.name, std::process::id());
            std::io::stdout().flush()?;
            // Returning here would allow the seal to advance. Deadline must fail the test.
            std::thread::sleep(Duration::from_secs(300));
            return Err(Error::Invalid(
                "fault deadline expired without interruption",
            ));
        }
        Ok(())
    }
}

// A persistent QA resource isolates this test from personal settings. The journal, key,
// ACL checker, HMAC, NTFS synchronization and atomic seal replacement are the real ones.
struct GuestFile(PathBuf);
impl ResourceAdapter for GuestFile {
    fn read(&self, _: &ResourceId) -> AdapterRead {
        match fs::read(&self.0).as_deref() {
            Ok(b"on") => AdapterRead::Observed {
                value: Some(Value::Bool(true)),
                policy_controlled: false,
            },
            Ok(b"off") => AdapterRead::Observed {
                value: Some(Value::Bool(false)),
                policy_controlled: false,
            },
            _ => AdapterRead::Error("unreadable guest fixture".into()),
        }
    }
    fn apply(&mut self, _: &ResourceId, value: &Option<Value>) -> std::result::Result<(), String> {
        let data: &[u8] = match value {
            Some(Value::Bool(true)) => b"on",
            Some(Value::Bool(false)) => b"off",
            _ => return Err("invalid guest fixture value".into()),
        };
        let mut f = File::create(&self.0).map_err(|e| e.to_string())?;
        f.write_all(data)
            .and_then(|()| f.sync_all())
            .map_err(|e| e.to_string())
    }
}

#[test]
#[ignore = "requires approved isolated Hyper-V guest, operator interruption, and protected fresh storage"]
fn authenticated_guest_transaction() {
    assert_eq!(
        env::var("PCDX_DISPOSABLE_VM_APPROVED").unwrap(),
        "YES_DISPOSABLE_VM_ONLY"
    );
    let guest = env::var("COMPUTERNAME").unwrap().to_ascii_uppercase();
    assert!(matches!(guest.as_str(), "PCDX-QA11" | "PCDX-QA10"));
    let (dpapi, _) = WindowsDpapiProvider::for_verified_disposable_vm().unwrap();
    crate::gaming::require_clear().unwrap();
    let run = env::var("PCDX_QA_RUN").unwrap();
    assert!(run.len() == 32 && run.bytes().all(|b| b.is_ascii_hexdigit()));
    let case = env::var("PCDX_QA_CASE").unwrap();
    assert!(matches!(case.as_str(), "apply" | "undo" | "power"));
    let action = env::var("PCDX_QA_ACTION").unwrap();
    let root = Path::new(r"C:\ProgramData\PCDXGuestQA")
        .join(run)
        .join(&case);
    let acl = WindowsStorageAclChecker;
    assert!(acl
        .inspect_storage_acl(&root)
        .unwrap()
        .is_restrictive_admin_only());
    let store = root.join("store");
    let mut resource = GuestFile(root.join("resource"));
    let id = ResourceId::new("qa.guest_file").unwrap();
    let boundary = if case == "undo" { "undo" } else { "apply" };
    let marker = root.join("boundary");
    if action == "interrupt" {
        let mut engine = RecoveryEngine::create_with_keystore(&store, &dpapi, &acl).unwrap();
        resource.apply(&id, &Some(Value::Bool(true))).unwrap();
        engine.boundary = Some(Boundary {
            marker,
            name: boundary.to_owned(),
        });
        // The restore-point record is a fixture for this file adapter only.
        let tx = engine
            .apply_transaction(
                phase3_tests::digest_hex(),
                "qa-file-only".into(),
                None,
                phase3_tests::valid_rp(2),
                vec![Change {
                    id,
                    desired: Some(Value::Bool(false)),
                    requires: vec![],
                }],
                &mut resource,
            )
            .unwrap();
        engine.rollback_transaction(tx, &[], &mut resource).unwrap();
        panic!("the intended boundary was never reached");
    }
    assert_eq!(action, "resume");
    assert_eq!(fs::read_to_string(marker).unwrap(), boundary);
    // Verify read-only inspection accurately detects the lagging seal without modifying a single byte.
    let before_inspect: BTreeMap<String, Vec<u8>> = fs::read_dir(&store)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            (
                entry.file_name().to_string_lossy().into_owned(),
                fs::read(entry.path()).unwrap(),
            )
        })
        .collect();
    {
        let inspected = RecoveryEngine::inspect_with_keystore(&store, &dpapi, &acl).unwrap();
        assert!(inspected.lagging_seal_detected());
        assert!(!inspected.healed_lagging_seal());
        assert_eq!(
            inspected.state(1).unwrap(),
            if boundary == "undo" {
                TransactionState::RollingBack
            } else {
                TransactionState::Applying
            }
        );
    }
    let after_inspect: BTreeMap<String, Vec<u8>> = fs::read_dir(&store)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            (
                entry.file_name().to_string_lossy().into_owned(),
                fs::read(entry.path()).unwrap(),
            )
        })
        .collect();
    assert_eq!(before_inspect, after_inspect);
    let mut engine = RecoveryEngine::open_with_keystore(&store, &dpapi, &acl).unwrap();
    assert!(engine.healed_lagging_seal());
    assert_eq!(
        engine.state(1).unwrap(),
        if boundary == "undo" {
            TransactionState::RollingBack
        } else {
            TransactionState::Applying
        }
    );
    assert_eq!(
        fs::read(&resource.0).unwrap(),
        if boundary == "undo" {
            b"off".as_slice()
        } else {
            b"on".as_slice()
        }
    );
    engine.rollback_transaction(1, &[], &mut resource).unwrap();
    engine.verify_journal().unwrap();
    assert_eq!(engine.state(1).unwrap(), TransactionState::RolledBack);
    drop(engine);
    let second = RecoveryEngine::open_with_keystore(&store, &dpapi, &acl).unwrap();
    assert!(!second.healed_lagging_seal());
    assert_eq!(second.state(1).unwrap(), TransactionState::RolledBack);
    assert_eq!(fs::read(resource.0).unwrap(), b"on");
    println!("PCDX_VERIFIED {case} healed=true restored=true reopened=true");
}
