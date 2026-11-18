use pc_detective_x::ai::endpoint_is_permitted;

#[test]
fn blocks_remote_without_consent_and_localhost_spoofing() {
    assert!(endpoint_is_permitted(
        "http://127.0.0.1:11434/api/generate",
        false
    ));
    assert!(endpoint_is_permitted(
        "http://localhost:11434/api/generate",
        false
    ));
    assert!(!endpoint_is_permitted(
        "http://127.0.0.1:11434@evil.example/",
        false
    ));
    assert!(!endpoint_is_permitted(
        "http://localhost:11434@evil.example/",
        false
    ));
    assert!(!endpoint_is_permitted("https://ai.example/api", false));
    assert!(endpoint_is_permitted("https://ai.example/api", true));
    assert!(!endpoint_is_permitted("http://ai.example/api", true));
    assert!(!endpoint_is_permitted("file:///etc/passwd", true));
}
