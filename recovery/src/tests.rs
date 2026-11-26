use super::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
static SERIAL: AtomicU64 = AtomicU64::new(0);
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        Self(std::env::temp_dir().join(format!(
            "pcdx-simulation-{}-{epoch}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        )))
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap()
    }
}
fn id(s: &str) -> ResourceId {
    ResourceId::new(s).unwrap()
}
fn change(s: &str, n: i64) -> Change {
    Change {
        id: id(s),
        desired: Some(Value::Integer(n)),
        requires: vec![],
    }
}
#[test]
fn success_exact_absence_and_idempotence() {
    let d = Temp::new();
    let mut store = Store::create(&d.0).unwrap();
    store
        .simulate_write(id("existing"), Some(Value::Bytes(vec![])))
        .unwrap();
    let tx = store
        .apply(vec![change("missing", 1), change("existing", 2)])
        .unwrap();
    assert_eq!(store.state(tx).unwrap(), TransactionState::Committed);
    assert_eq!(store.value(&id("missing")), Some(Value::Integer(1)));
    store
        .simulate_write(id("unrelated"), Some(Value::Bool(false)))
        .unwrap();
    drop(store);
    let mut store = Store::open(&d.0).unwrap();
    store.rollback(tx, &[]).unwrap();
    assert_eq!(store.value(&id("missing")), None);
    assert_eq!(store.value(&id("existing")), Some(Value::Bytes(vec![])));
    assert_eq!(store.value(&id("unrelated")), Some(Value::Bool(false)));
    let before = [MOCK, JOURNAL].map(|p| fs::read(d.0.join(p)).unwrap());
    store.rollback(tx, &[]).unwrap();
    assert_eq!(
        before,
        [MOCK, JOURNAL].map(|p| fs::read(d.0.join(p)).unwrap())
    );
}
#[test]
fn interruption_on_either_side_of_write() {
    for point in [Fault::BeforeWrite, Fault::AfterWrite] {
        let d = Temp::new();
        let mut s = Store::create(&d.0).unwrap();
        let expected = if point == Fault::AfterWrite {
            Some(Value::Integer(1))
        } else {
            None
        };
        s.fault = Some(point);
        assert!(s
            .apply(vec![change("x", 1), change("untouched", 3)])
            .is_err());
        drop(s);
        let mut s = Store::open(&d.0).unwrap();
        assert_eq!(s.value(&id("x")), expected);
        s.simulate_write(id("untouched"), Some(Value::Integer(9)))
            .unwrap();
        s.rollback(1, &[]).unwrap();
        assert_eq!(s.state(1).unwrap(), TransactionState::RolledBack);
        assert_eq!(s.value(&id("x")), None);
        assert_eq!(s.value(&id("untouched")), Some(Value::Integer(9)));
    }
}
#[test]
fn same_resource_external_conflict_and_dependency_order() {
    let d = Temp::new();
    let mut s = Store::create(&d.0).unwrap();
    let mut b = change("b", 2);
    b.requires.push(id("a"));
    let first = s.apply(vec![change("a", 1), b]).unwrap();
    assert!(s.rollback(first, &[id("a")]).is_err());
    let second = s.apply(vec![change("a", 3)]).unwrap();
    assert!(matches!(s.rollback(first, &[]), Err(Error::Conflict(_))));
    s.simulate_write(id("a"), Some(Value::Integer(8))).unwrap();
    assert!(matches!(s.rollback(second, &[]), Err(Error::Conflict(_))));
    assert_eq!(s.value(&id("a")), Some(Value::Integer(8)));
    s.simulate_write(id("a"), Some(Value::Integer(3))).unwrap();
    s.rollback(second, &[]).unwrap();
    s.rollback(first, &[id("b")]).unwrap();
    assert_eq!(s.value(&id("a")), Some(Value::Integer(1)));
    s.rollback(first, &[]).unwrap();
    assert_eq!(s.value(&id("a")), None);
}
#[test]
fn reject_damage_before_any_recovery_write() {
    for damage in ["truncate", "snapshot", "version", "malformed"] {
        let d = Temp::new();
        let mut s = Store::create(&d.0).unwrap();
        s.simulate_write(id("x"), Some(Value::Text("original".into())))
            .unwrap();
        s.apply(vec![change("x", 1)]).unwrap();
        drop(s);
        let path = d.0.join(JOURNAL);
        let raw = fs::read_to_string(&path).unwrap();
        let edited = match damage {
            "truncate" => raw.trim_end().to_owned(),
            "snapshot" => raw.replace("original", "tampered"),
            "version" => raw.replacen("\"version\":1", "\"version\":2", 1),
            _ => format!("{raw}bad frame\n"),
        };
        assert_ne!(edited, raw);
        fs::write(path, edited).unwrap();
        let before = fs::read(d.0.join(MOCK)).unwrap();
        assert!(Store::open(&d.0).is_err());
        assert_eq!(fs::read(d.0.join(MOCK)).unwrap(), before);
    }
}
#[test]
fn rejects_invalid_plans_and_concurrent_writer() {
    let d = Temp::new();
    let mut s = Store::create(&d.0).unwrap();
    assert!(matches!(Store::open(&d.0), Err(Error::Busy)));
    let mut c = change("a", 1);
    c.requires.push(id("missing"));
    assert!(s.apply(vec![c]).is_err());
    assert!(s.apply(vec![change("a", 1), change("a", 2)]).is_err());
    assert!(ResourceId::new("../x").is_err());
    assert_eq!(s.transactions().count(), 0);
}
#[test]
fn storage_failure_before_intent_keeps_mock_unchanged() {
    let d = Temp::new();
    let mut s = Store::create(&d.0).unwrap();
    // Inject a storage backend that is unable to append.
    s.journal.make_read_only(&d.0.join(JOURNAL));
    assert!(matches!(s.apply(vec![change("x", 1)]), Err(Error::Io(_))));
    assert!(matches!(s.rollback(1, &[]), Err(Error::Reopen)));
    drop(s);
    let s = Store::open(&d.0).unwrap();
    assert_eq!(s.value(&id("x")), None);
    assert_eq!(s.transactions().count(), 0);
}

#[test]
fn interrupted_undo_resumes_from_durable_intent() {
    for already_restored in [false, true] {
        let d = Temp::new();
        let mut s = Store::create(&d.0).unwrap();
        s.apply(vec![change("x", 1)]).unwrap();
        s.record(Event::UndoIntent(1, 0)).unwrap();
        if already_restored {
            s.simulate_write(id("x"), None).unwrap();
        }
        drop(s);
        let mut reopened = Store::open(&d.0).unwrap();
        reopened.rollback(1, &[]).unwrap();
        assert_eq!(reopened.state(1).unwrap(), TransactionState::RolledBack);
        assert_eq!(reopened.value(&id("x")), None);
    }
}
#[test]
fn malformed_snapshot_and_illegal_receipt_rejected() {
    let missing_original = r#"{"change":{"id":"x","desired":null,"requires":[]}}"#;
    assert!(serde_json::from_str::<Snapshot>(missing_original).is_err());
    let mut history = History::new();
    transition(
        &mut history,
        Event::Prepare {
            tx: 1,
            snapshots: vec![Snapshot {
                change: change("x", 0),
                original: None,
            }],
        },
    )
    .unwrap();
    assert!(transition(&mut history, Event::Undone(1, 0)).is_err());
    assert!(transition(&mut history, Event::Commit(1)).is_err());
}

#[test]
fn reordered_or_missing_interior_frame_fails_closed() {
    for reorder in [true, false] {
        let dir = Temp::new();
        let mut store = Store::create(&dir.0).unwrap();
        store.apply(vec![change("a", 1), change("b", 2)]).unwrap();
        drop(store);
        let path = dir.0.join(JOURNAL);
        let raw = fs::read_to_string(&path).unwrap();
        let mut frames: Vec<_> = raw.split_inclusive('\n').collect();
        if reorder {
            frames.swap(1, 2);
        } else {
            frames.remove(1);
        }
        fs::write(&path, frames.concat()).unwrap();
        assert!(matches!(
            Store::open(&dir.0),
            Err(Error::Integrity(JOURNAL))
        ));
    }
}

#[test]
fn selective_recovery_preflights_then_reverses_dependency_chain() {
    let dir = Temp::new();
    let mut store = Store::create(&dir.0).unwrap();
    let mut b = change("b", 2);
    b.requires.push(id("a"));
    let mut c = change("c", 3);
    c.requires.push(id("b"));
    let tx = store
        .apply(vec![change("a", 1), b, c, change("other", 4)])
        .unwrap();
    let selection = [id("b"), id("c")];
    store
        .simulate_write(id("b"), Some(Value::Integer(99)))
        .unwrap();
    let before = [MOCK, JOURNAL].map(|p| fs::read(dir.0.join(p)).unwrap());
    assert!(matches!(store.rollback(tx, &selection), Err(Error::Conflict(key)) if key == id("b")));
    assert_eq!(
        before,
        [MOCK, JOURNAL].map(|p| fs::read(dir.0.join(p)).unwrap())
    );
    store
        .simulate_write(id("b"), Some(Value::Integer(2)))
        .unwrap();
    store.rollback(tx, &selection).unwrap();
    drop(store);
    let store = Store::open(&dir.0).unwrap();
    assert_eq!(store.value(&id("a")), Some(Value::Integer(1)));
    assert_eq!(store.value(&id("other")), Some(Value::Integer(4)));
    let (_, writes) = Log::open::<Write>(&dir.0, MOCK).unwrap();
    let restored: Vec<_> = writes
        .into_iter()
        .filter(|w| w.value.is_none())
        .map(|w| w.id)
        .collect();
    assert_eq!(restored, [id("c"), id("b")]);
}
