use pc_detective_x::windows::{parse_event_xml, parse_event_xml_in_channel};

#[test]
fn parses_realistic_whea_event_with_named_payload() {
    let xml = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
      <System><Provider Name='Microsoft-Windows-WHEA-Logger'/><EventID Qualifiers='0'>19</EventID>
        <Level>3</Level><EventRecordID>7388</EventRecordID>
        <TimeCreated SystemTime='2026-11-11T18:35:43.0000000Z'/></System>
      <EventData><Data Name='ErrorSource'>1</Data><Data Name='ApicId'>4</Data></EventData>
    </Event>"#;
    let found = parse_event_xml(xml).expect("valid Windows event XML must parse");
    assert_eq!(found.event_id, 19);
    assert_eq!(found.record_id, 7388);
    assert_eq!(
        found.event_data.get("ApicId").map(String::as_str),
        Some("4")
    );
    assert!(found.summary.contains("corrected"));
}

#[test]
fn parses_application_channel_and_escaped_payload() {
    let xml = r#"<Event><System><Provider Name='Application Error'/><EventID>1000</EventID>
      <Level>2</Level><TimeCreated SystemTime='2026-11-11T19:00:00Z'/></System>
      <EventData><Data Name='FaultingApplication'>test&amp;demo.exe</Data></EventData>
    </Event>"#;
    let found = parse_event_xml_in_channel(xml, "Application").unwrap();
    assert_eq!(found.channel, "Application");
    assert_eq!(
        found
            .event_data
            .get("FaultingApplication")
            .map(String::as_str),
        Some("test&demo.exe")
    );
}

#[test]
fn incomplete_events_are_not_given_fake_timestamps() {
    assert!(parse_event_xml("<Event><System><EventID>41</EventID></System></Event>").is_none());
}
