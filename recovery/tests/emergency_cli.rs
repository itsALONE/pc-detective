use pcdx_recovery::{Change, ResourceId, Store, Value};
use std::process::Command;
#[test]
fn independent_process_recovers_simulator() {
    let dir = std::env::temp_dir().join(format!(
        "pcdx-cli-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let mut s = Store::create(&dir).unwrap();
    let id = ResourceId::new("visual").unwrap();
    let tx = s
        .apply(vec![Change {
            id: id.clone(),
            desired: Some(Value::Bool(true)),
            requires: vec![],
        }])
        .unwrap();
    drop(s);
    let cli = env!("CARGO_BIN_EXE_pcdx-emergency-recovery");
    assert!(Command::new(cli)
        .arg("rollback")
        .arg(&dir)
        .arg(tx.to_string())
        .status()
        .unwrap()
        .success());
    assert_eq!(Store::open(&dir).unwrap().value(&id), None);
    assert!(!Command::new(cli)
        .arg("rollback")
        .arg(&dir)
        .arg("unknown")
        .status()
        .unwrap()
        .success());
    std::fs::remove_dir_all(dir).unwrap();
}
