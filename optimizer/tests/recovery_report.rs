#![cfg(windows)]
use pcdx_optimizer::recovery_report::ReportBuffer;

#[test]
fn report_round_trip_is_session_local_and_bounded() {
    let mut reader = ReportBuffer::create().unwrap();
    assert!(reader.read().is_err());
    assert!(reader.write("not a worker").is_err());
    assert!(ReportBuffer::open("../not-a-channel").is_err());
    let mut writer = ReportBuffer::open(reader.token()).unwrap();
    assert!(writer.write(&"a".repeat(256 * 1024)).is_err());
    writer.write("تعذر التراجع / rollback conflict").unwrap();
    drop(writer);
    assert_eq!(reader.read().unwrap(), "تعذر التراجع / rollback conflict");
}
