use pc_detective_x::windows::classify::{
    analyze_wer_report, group_bursts, is_gpu_tdr_wer_lke, EventKind,
};
use pc_detective_x::windows::{parse_event_xml_in_channel, WindowsSystemEvent};

fn xml(provider: &str, guid: &str, id: u32, level: u8, time: &str, rec: u64, data: &str) -> String {
    format!(
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>\
         <Provider Name='{provider}' Guid='{guid}'/><EventID>{id}</EventID><Level>{level}</Level>\
         <EventRecordID>{rec}</EventRecordID><TimeCreated SystemTime='{time}'/></System>\
         <EventData>{data}</EventData></Event>"
    )
}

fn parse(
    provider: &str,
    id: u32,
    level: u8,
    rec: u64,
    data: &str,
    channel: &str,
) -> WindowsSystemEvent {
    parse_event_xml_in_channel(
        &xml(
            provider,
            "{00000000-0000-0000-0000-000000000000}",
            id,
            level,
            "2026-11-11T18:35:43.0000000Z",
            rec,
            data,
        ),
        channel,
    )
    .expect("event must parse")
}

#[test]
fn windows_update_client_19_is_not_whea() {
    let e = parse(
        "Microsoft-Windows-WindowsUpdateClient",
        19,
        4,
        100,
        "<Data Name='updateTitle'>2026-11 Cumulative Update</Data>",
        "System",
    );
    assert_eq!(e.kind, EventKind::WindowsUpdate);
    assert!(!e.kind.is_whea());
    assert!(!e.summary.to_lowercase().contains("whea"));
    assert!(!e.summary.to_lowercase().contains("machine"));
}

#[test]
fn tpm_18_is_not_fatal_whea() {
    let e = parse("Microsoft-Windows-TPM-WMI", 18, 4, 101, "", "System");
    assert_eq!(e.kind, EventKind::TpmEvent);
    assert!(!e.kind.is_whea());
    assert!(!e.summary.to_lowercase().contains("fatal"));
}

#[test]
fn unknown_vendor_with_whea_ids_is_other() {
    for id in [17, 18, 19, 20, 47] {
        let e = parse("SomeVendor-Provider", id, 2, 102, "", "System");
        assert_eq!(e.kind, EventKind::Other, "id {id}");
    }
}

#[test]
fn whea_logger_severity_comes_from_provider_and_id() {
    let fatal = parse(
        "Microsoft-Windows-WHEA-Logger",
        18,
        2,
        1,
        "<Data Name='ErrorSource'>1</Data>",
        "System",
    );
    assert_eq!(fatal.kind, EventKind::WheaFatal);
    assert_eq!(
        fatal.provider_guid.as_deref(),
        Some("{00000000-0000-0000-0000-000000000000}")
    );
    assert_eq!(
        parse("Microsoft-Windows-WHEA-Logger", 19, 3, 2, "", "System").kind,
        EventKind::WheaCorrected
    );
    assert_eq!(
        parse("Microsoft-Windows-WHEA-Logger", 17, 3, 3, "", "System").kind,
        EventKind::WheaCorrected
    );
    // Unlisted WHEA ID: do not guess severity.
    assert_eq!(
        parse("Microsoft-Windows-WHEA-Logger", 99, 3, 4, "", "System").kind,
        EventKind::WheaUnknown
    );
}

#[test]
fn wer_1001_is_not_a_bugcheck_and_uses_payload() {
    let data = "<Data>Fault bucket 123, type 4</Data><Data>4</Data><Data>APPCRASH</Data><Data>Not available</Data>\
                <Data>0</Data><Data>chrome.exe</Data>";
    let e = parse(
        "Windows Error Reporting",
        1001,
        4,
        114210,
        data,
        "Application",
    );
    assert_eq!(e.kind, EventKind::WerReport);
    assert_ne!(e.kind, EventKind::BugCheckReport);
    assert!(e.summary.contains("APPCRASH"), "{}", e.summary);
    assert!(e.summary.contains("chrome.exe"), "{}", e.summary);
    assert_eq!(
        e.event_data.get("Data2").map(String::as_str),
        Some("APPCRASH")
    );
}

#[test]
fn wer_1001_without_payload_is_still_not_bugcheck() {
    let e = parse("Windows Error Reporting", 1001, 4, 5, "", "Application");
    assert_eq!(e.kind, EventKind::WerReport);
    assert!(!e.summary.to_lowercase().contains("bugcheck rebooted"));
}

#[test]
fn bugcheck_requires_provider_and_payload() {
    let good = parse(
        "Microsoft-Windows-WER-SystemErrorReporting",
        1001,
        2,
        7,
        "<Data Name='param1'>0x00000124 (0x0, 0x1, 0x2, 0x3)</Data>",
        "System",
    );
    assert_eq!(good.kind, EventKind::BugCheckReport);
    let no_payload = parse(
        "Microsoft-Windows-WER-SystemErrorReporting",
        1001,
        2,
        8,
        "",
        "System",
    );
    assert_eq!(no_payload.kind, EventKind::Other);
    let wrong_provider = parse(
        "Random",
        1001,
        2,
        9,
        "<Data Name='param1'>0x124</Data>",
        "System",
    );
    assert_eq!(wrong_provider.kind, EventKind::Other);
}

#[test]
fn kernel_power_41_requires_provider() {
    assert_eq!(
        parse("Microsoft-Windows-Kernel-Power", 41, 1, 1, "", "System").kind,
        EventKind::KernelPowerUnclean
    );
    assert_eq!(
        parse("Other-Power", 41, 1, 1, "", "System").kind,
        EventKind::Other
    );
}

#[test]
fn storage_and_display_need_correct_providers() {
    assert_eq!(
        parse("stornvme", 129, 3, 1, "", "System").kind,
        EventKind::StorageStall
    );
    assert_eq!(
        parse("disk", 153, 3, 1, "", "System").kind,
        EventKind::StorageError
    );
    assert_eq!(
        parse("Display", 4101, 3, 1, "", "System").kind,
        EventKind::DisplayTimeout
    );
    assert_eq!(
        parse("Unrelated", 129, 3, 1, "", "System").kind,
        EventKind::Other
    );
    assert_eq!(
        parse("Unrelated", 4101, 3, 1, "", "System").kind,
        EventKind::Other
    );
}

#[test]
fn bursts_group_without_dropping_distinct_records() {
    let mut events = Vec::new();
    for (i, ts) in [
        "2026-11-11T18:00:00Z",
        "2026-11-11T18:00:05Z",
        "2026-11-11T18:00:10Z",
        "2026-11-11T19:30:00Z",
    ]
    .iter()
    .enumerate()
    {
        events.push(
            parse_event_xml_in_channel(
                &xml("Windows Error Reporting", "{x}", 1001, 4, ts, 1000 + i as u64, "<Data>b</Data><Data>4</Data><Data>APPCRASH</Data><Data>r</Data><Data>0</Data><Data>a.exe</Data>"),
                "Application",
            )
            .unwrap(),
        );
    }
    // A different provider with the same ID must never merge with them.
    events.push(parse(
        "Microsoft-Windows-TPM-WMI",
        1001,
        4,
        9999,
        "",
        "Application",
    ));
    let groups = group_bursts(&events, 60_000);
    let total: usize = groups.iter().map(|g| g.members.len()).sum();
    assert_eq!(total, events.len(), "no record may be discarded");
    assert_eq!(
        groups.len(),
        3,
        "burst of 3, a later singleton, and the TPM record"
    );
    assert!(groups.iter().any(|g| g.members.len() == 3));
    let mut ids: Vec<u64> = groups
        .iter()
        .flat_map(|g| g.members.iter().map(|&i| events[i].record_id))
        .collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), events.len());
}

#[test]
fn wer_live_kernel_event_193_and_historical_watchdog_dump_parsing() {
    let xml_193 = xml(
        "Windows Error Reporting",
        "{00000000-0000-0000-0000-000000000000}",
        1001,
        4,
        "2026-11-14T08:16:42.8074033Z",
        115198,
        "<Data Name='Bucket'></Data>\
         <Data Name='BucketType'>0</Data>\
         <Data Name='EventName'>LiveKernelEvent</Data>\
         <Data Name='Response'>Not available</Data>\
         <Data Name='CabId'>0</Data>\
         <Data Name='P1'>193</Data>\
         <Data Name='P2'>810</Data>\
         <Data Name='AttachedFiles'>\n\\\\?\\C:\\WINDOWS\\LiveKernelReports\\WATCHDOG\\WATCHDOG-20261112-1536.dmp\n</Data>\
         <Data Name='StorePath'>\\\\?\\C:\\ProgramData\\Microsoft\\Windows\\WER\\ReportQueue\\Kernel_193_a1b2c3_0141_deadbeef</Data>",
    );
    let ev_193 = parse_event_xml_in_channel(&xml_193, "Application").expect("parse 193");
    assert_eq!(ev_193.kind, EventKind::WerReport);
    assert!(
        !is_gpu_tdr_wer_lke(&ev_193),
        "Code 193 with 0141 inside StorePath hash must NOT classify as GPU TDR"
    );
    let a_193 = analyze_wer_report(&ev_193).expect("wer analysis");
    assert_eq!(a_193.live_kernel_code.as_deref(), Some("193"));
    assert!(a_193.is_code_193_livedump);
    assert!(!a_193.is_gpu_tdr_code);
    assert_eq!(
        a_193.referenced_dumps,
        vec!["WATCHDOG-20261112-1536.dmp".to_string()]
    );
    let dump_ts = a_193
        .dump_incident_timestamp_ms
        .expect("WATCHDOG dump date must be parsed");
    assert!(
        a_193.wer_submission_timestamp_ms - dump_ts > 24 * 3600 * 1000,
        "WER submission timestamp on Nov 14 must stay separate from Nov 12 dump time"
    );

    let xml_141 = xml(
        "Windows Error Reporting",
        "{00000000-0000-0000-0000-000000000000}",
        1001,
        4,
        "2026-11-14T08:16:42Z",
        115199,
        "<Data Name='EventName'>LiveKernelEvent</Data><Data Name='P1'>141</Data>",
    );
    let ev_141 = parse_event_xml_in_channel(&xml_141, "Application").expect("parse 141");
    assert!(is_gpu_tdr_wer_lke(&ev_141));
    let a_141 = analyze_wer_report(&ev_141).expect("wer 141");
    assert_eq!(a_141.live_kernel_code.as_deref(), Some("141"));
    assert!(!a_141.is_code_193_livedump);
    assert!(a_141.is_gpu_tdr_code);
}
