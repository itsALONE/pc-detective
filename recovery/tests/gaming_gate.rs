use pcdx_recovery::gaming::parse_gaming_safety_gate_json as parse;

#[test]
fn malformed_or_incomplete_gate_evidence_never_authorizes_a_write() {
    for raw in [
        "{}",
        r#"{"hits":[],"caller_is_elevated":true,"timestamp_utc":""}"#,
        r#"{"hits":[""],"caller_is_elevated":false,"timestamp_utc":"now"}"#,
    ] {
        assert!(parse(raw).is_err());
    }
    let active=parse(r#"{"hits":["Driver:EasyAntiCheat_EOSSys[Running]"],"caller_is_elevated":true,"timestamp_utc":"now"}"#).unwrap();
    assert!(!active.clear);
    assert_eq!(active.blockers[0].kind, "Driver");
    assert!(
        parse(r#"{"hits":[],"caller_is_elevated":true,"timestamp_utc":"now"}"#)
            .unwrap()
            .clear
    );
}
