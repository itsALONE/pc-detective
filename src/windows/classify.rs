//! Provider-aware Windows event classification.
//!
//! An Event ID is only meaningful together with its provider: ID 18/19 mean very different
//! things for WHEA-Logger, TPM-WMI and WindowsUpdateClient. Nothing in this module ever
//! decides on Event ID alone.
use chrono::{Local, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const WHEA_PROVIDER: &str = "Microsoft-Windows-WHEA-Logger";
pub const KERNEL_POWER_PROVIDER: &str = "Microsoft-Windows-Kernel-Power";
pub const BUGCHECK_PROVIDER: &str = "Microsoft-Windows-WER-SystemErrorReporting";
pub const WER_PROVIDER: &str = "Windows Error Reporting";

/// Semantic identity of an event after provider/ID/payload verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum EventKind {
    /// WHEA-Logger record reporting a fatal / uncorrectable hardware error.
    WheaFatal,
    /// WHEA-Logger record reporting a corrected hardware error.
    WheaCorrected,
    /// WHEA-Logger record whose severity cannot be established from ID/payload.
    WheaUnknown,
    KernelPowerUnclean,
    UnexpectedShutdownLog,
    /// System-log bugcheck report, verified by provider AND payload.
    BugCheckReport,
    /// Windows Error Reporting (Application log) record. Not a bugcheck.
    WerReport,
    /// Windows RADAR (Resource Exhaustion Detector and Resolver) heuristic snapshot.
    RadarPreLeak,
    ApplicationCrash,
    ApplicationHang,
    DisplayTimeout,
    GpuDriverEvent,
    StorageStall,
    StorageError,
    ResourceExhaustion,
    TpmEvent,
    WindowsUpdate,
    #[default]
    Other,
}

impl EventKind {
    /// Events worth marking on incident timelines.
    pub fn is_incident_marker(self) -> bool {
        matches!(
            self,
            EventKind::WheaFatal
                | EventKind::WheaCorrected
                | EventKind::WheaUnknown
                | EventKind::KernelPowerUnclean
                | EventKind::UnexpectedShutdownLog
                | EventKind::BugCheckReport
                | EventKind::RadarPreLeak
                | EventKind::DisplayTimeout
                | EventKind::StorageStall
                | EventKind::StorageError
                | EventKind::ResourceExhaustion
        )
    }

    pub fn is_whea(self) -> bool {
        matches!(
            self,
            EventKind::WheaFatal | EventKind::WheaCorrected | EventKind::WheaUnknown
        )
    }

    pub fn label(self) -> &'static str {
        match self {
            EventKind::WheaFatal => "WHEA fatal",
            EventKind::WheaCorrected => "WHEA corrected",
            EventKind::WheaUnknown => "WHEA (severity unknown)",
            EventKind::KernelPowerUnclean => "Kernel-Power unclean reboot",
            EventKind::UnexpectedShutdownLog => "Unexpected shutdown",
            EventKind::BugCheckReport => "Bugcheck report",
            EventKind::WerReport => "Error report",
            EventKind::RadarPreLeak => "RADAR pre-leak heuristic",
            EventKind::ApplicationCrash => "Application crash",
            EventKind::ApplicationHang => "Application hang",
            EventKind::DisplayTimeout => "Display driver timeout",
            EventKind::GpuDriverEvent => "GPU driver event",
            EventKind::StorageStall => "Storage stall/reset",
            EventKind::StorageError => "Storage error",
            EventKind::ResourceExhaustion => "Resource exhaustion",
            EventKind::TpmEvent => "TPM",
            EventKind::WindowsUpdate => "Windows Update",
            EventKind::Other => "Other",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classification {
    pub kind: EventKind,
    pub summary: String,
}

fn eq(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn contains_ci(haystack: &str, needle: &str) -> bool {
    haystack
        .to_ascii_lowercase()
        .contains(&needle.to_ascii_lowercase())
}

/// Positional data fields are stored as `Data0`, `Data1`, ... by the parser.
fn data_idx(data: &BTreeMap<String, String>, idx: usize) -> Option<&str> {
    data.get(&format!("Data{idx}"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
}

fn bugcheck_payload_verified(data: &BTreeMap<String, String>) -> bool {
    data.values().any(|v| {
        let lower = v.to_ascii_lowercase();
        lower.contains("bugcheck") || lower.trim_start().starts_with("0x")
    })
}

/// Classify using provider, event ID, channel, level and payload.
pub fn classify(
    provider: &str,
    event_id: u32,
    channel: &str,
    _level: u8,
    data: &BTreeMap<String, String>,
) -> Classification {
    let mk = |kind, s: &str| Classification {
        kind,
        summary: s.to_owned(),
    };
    // ---- WHEA: provider gate first. ID alone never reaches this arm.
    if eq(provider, WHEA_PROVIDER) {
        return match event_id {
            18 => mk(
                EventKind::WheaFatal,
                "WHEA-Logger: fatal hardware error reported (failing component not established by this record alone)",
            ),
            17 => mk(
                EventKind::WheaCorrected,
                "WHEA-Logger: corrected PCI Express hardware error (system continued)",
            ),
            19 => mk(
                EventKind::WheaCorrected,
                "WHEA-Logger: corrected hardware error (system continued)",
            ),
            _ => mk(
                EventKind::WheaUnknown,
                "WHEA-Logger record; severity not established from Event ID, inspect EventData",
            ),
        };
    }
    if eq(provider, KERNEL_POWER_PROVIDER) && event_id == 41 {
        return mk(
            EventKind::KernelPowerUnclean,
            "Kernel-Power 41: system restarted without a clean shutdown (cause not stated by this record)",
        );
    }
    if eq(provider, "EventLog") && event_id == 6008 {
        return mk(
            EventKind::UnexpectedShutdownLog,
            "Event log reports the previous shutdown was unexpected",
        );
    }
    if eq(provider, BUGCHECK_PROVIDER) && event_id == 1001 {
        return if bugcheck_payload_verified(data) {
            mk(
                EventKind::BugCheckReport,
                "Bugcheck report: the system rebooted after a Windows stop error (see EventData for the code)",
            )
        } else {
            mk(
                EventKind::Other,
                "WER-SystemErrorReporting 1001 without a verifiable bugcheck payload",
            )
        };
    }
    if eq(provider, WER_PROVIDER) && event_id == 1001 {
        let name = data_idx(data, 2)
            .or_else(|| data.get("EventName").map(|s| s.as_str().trim()))
            .filter(|s| !s.is_empty());
        let app = data_idx(data, 5)
            .or_else(|| data.get("AppName").map(|s| s.as_str().trim()))
            .filter(|s| !s.is_empty());

        // Check specifically for Windows RADAR Pre-Leak heuristic signatures
        let is_radar = data.values().any(|v| contains_ci(v, "RADAR_PRE_LEAK"))
            || name
                .map(|n| contains_ci(n, "RADAR_PRE_LEAK"))
                .unwrap_or(false);

        if is_radar {
            let proc_target = data
                .values()
                .find(|v| v.to_ascii_lowercase().ends_with(".exe"))
                .map(|s| s.as_str())
                .or(app)
                .unwrap_or("Application");

            return Classification {
                kind: EventKind::RadarPreLeak,
                summary: format!(
                    "Windows RADAR Pre-Leak Diagnostic: {} (Heuristic notification, NOT confirmed leak)",
                    proc_target
                ),
            };
        }

        let summary = if name.is_some_and(|n| eq(n, "LiveKernelEvent")) {
            let lke_code = extract_lke_code_from_map(data);
            let dumps = extract_wer_dumps_from_map(data, "");
            let dump_suffix = dumps
                .first()
                .map(|(f, _)| format!(" [dump: {f}]"))
                .unwrap_or_default();
            match lke_code.as_deref() {
                Some("193") => format!(
                    "Windows Error Reporting: LiveKernelEvent (code 193 — diagnostic live dump, not confirmed TDR){dump_suffix}"
                ),
                Some(code) => format!("Windows Error Reporting: LiveKernelEvent (code {code}){dump_suffix}"),
                None => match app {
                    Some(a) => format!("Windows Error Reporting: LiveKernelEvent ({a}){dump_suffix}"),
                    None => format!("Windows Error Reporting: LiveKernelEvent{dump_suffix}"),
                },
            }
        } else {
            let target = app.or_else(|| {
                data.get("P1")
                    .map(|s| s.as_str().trim())
                    .filter(|s| !s.is_empty())
            });
            match (name, target) {
                (Some(n), Some(a)) => format!("Windows Error Reporting: {n} ({a})"),
                (Some(n), None) => format!("Windows Error Reporting: {n}"),
                _ => "Windows Error Reporting record (not a bugcheck; no event name in payload)"
                    .into(),
            }
        };
        return Classification {
            kind: EventKind::WerReport,
            summary,
        };
    }
    if eq(provider, "Application Error") && event_id == 1000 {
        let app = data_idx(data, 0).or_else(|| data.get("AppName").map(|s| s.as_str()));
        let summary = match app {
            Some(a) => format!("Application crash: {a}"),
            None => "Application crash recorded".into(),
        };
        return Classification {
            kind: EventKind::ApplicationCrash,
            summary,
        };
    }
    if eq(provider, "Application Hang") && event_id == 1002 {
        return mk(EventKind::ApplicationHang, "Application stopped responding");
    }
    if eq(provider, "Display") && event_id == 4101 {
        return mk(
            EventKind::DisplayTimeout,
            "Display driver stopped responding and recovered (TDR)",
        );
    }
    if eq(provider, "nvlddmkm") || eq(provider, "amdkmdap") || eq(provider, "igfx") {
        return mk(
            EventKind::GpuDriverEvent,
            "Graphics driver event; inspect EventData",
        );
    }
    let storage_provider = ["storahci", "stornvme", "storport", "iaStorA", "iaStorAC"]
        .iter()
        .any(|p| eq(provider, p))
        || contains_ci(provider, "StorPort");
    if storage_provider && event_id == 129 {
        return mk(
            EventKind::StorageStall,
            "Storage: reset issued to a device (I/O did not complete in time)",
        );
    }
    if eq(provider, "disk") && matches!(event_id, 7 | 11 | 51 | 153) {
        let s = match event_id {
            153 => "Disk: an I/O operation was retried",
            7 => "Disk: device has a bad block",
            11 => "Disk: controller error on device",
            _ => "Disk: paging-operation error",
        };
        return mk(EventKind::StorageError, s);
    }
    if eq(provider, "Microsoft-Windows-Resource-Exhaustion-Detector") && event_id == 2004 {
        return mk(
            EventKind::ResourceExhaustion,
            "Windows reported low virtual memory (resource exhaustion)",
        );
    }
    if contains_ci(provider, "TPM") {
        return mk(
            EventKind::TpmEvent,
            "TPM / platform security event (not a WHEA hardware-error record)",
        );
    }
    if eq(provider, "Microsoft-Windows-WindowsUpdateClient") {
        let s = match event_id {
            19 => "Windows Update: update installed successfully",
            20 => "Windows Update: installation failed",
            _ => "Windows Update client event",
        };
        return mk(EventKind::WindowsUpdate, s);
    }
    let _ = channel;
    Classification {
        kind: EventKind::Other,
        summary: "Windows event; see provider and raw data".into(),
    }
}

/// A burst of consecutive same-identity events. All distinct record IDs are retained.
#[derive(Debug, Clone)]
pub struct EventGroup {
    pub provider: String,
    pub event_id: u32,
    pub channel: String,
    pub kind: EventKind,
    pub first_ms: i64,
    pub last_ms: i64,
    /// Indices into the input slice, in input order.
    pub members: Vec<usize>,
}

/// Group events with identical provider+ID+channel whose gaps are <= `window_ms`.
/// Input may be in any order; groups are returned newest-first. Never drops a record.
pub fn group_bursts(events: &[super::WindowsSystemEvent], window_ms: i64) -> Vec<EventGroup> {
    let mut order: Vec<usize> = (0..events.len()).collect();
    order.sort_by_key(|&i| events[i].timestamp_unix_ms);
    let mut groups: Vec<EventGroup> = Vec::new();
    let mut open: std::collections::HashMap<(String, u32, String), usize> =
        std::collections::HashMap::new();
    for i in order {
        let e = &events[i];
        let key = (e.provider_name.clone(), e.event_id, e.channel.clone());
        if let Some(&g) = open.get(&key) {
            if e.timestamp_unix_ms.saturating_sub(groups[g].last_ms) <= window_ms {
                groups[g].last_ms = e.timestamp_unix_ms;
                groups[g].members.push(i);
                continue;
            }
        }
        open.insert(key, groups.len());
        groups.push(EventGroup {
            provider: e.provider_name.clone(),
            event_id: e.event_id,
            channel: e.channel.clone(),
            kind: e.kind,
            first_ms: e.timestamp_unix_ms,
            last_ms: e.timestamp_unix_ms,
            members: vec![i],
        });
    }
    groups.sort_by_key(|g| std::cmp::Reverse(g.last_ms));
    groups
}

/// Structured forensic breakdown of a Windows Error Reporting (Event ID 1001) record,
/// keeping the WER report submission timestamp (`TimeCreated`) strictly separate from any
/// original dump creation timestamp (e.g. `WATCHDOG-YYYYMMDD-HHMM.dmp`) and precise `LiveKernelEvent` code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WerReportAnalysis {
    pub event_name: Option<String>,
    pub live_kernel_code: Option<String>,
    pub is_gpu_tdr_code: bool,
    pub is_code_193_livedump: bool,
    pub wer_submission_timestamp_ms: i64,
    pub dump_incident_timestamp_ms: Option<i64>,
    pub referenced_dumps: Vec<String>,
}

fn normalize_lke_code(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_matches(|c: char| !c.is_ascii_alphanumeric());
    if trimmed.is_empty() {
        return None;
    }
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    if hex.is_empty() || hex.len() > 8 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let stripped = hex.trim_start_matches('0');
    if stripped.is_empty() {
        Some("0".into())
    } else {
        Some(stripped.to_owned())
    }
}

fn extract_lke_code_from_map(data: &BTreeMap<String, String>) -> Option<String> {
    for key in ["P1", "Data5"] {
        if let Some(val) = data.get(key) {
            if let Some(code) = normalize_lke_code(val) {
                if code != "0" {
                    return Some(code);
                }
            }
        }
    }
    if let Some(bucket) = data.get("Bucket").or_else(|| data_idx(data, 0).and(None)) {
        let lower = bucket.to_ascii_lowercase();
        if let Some(idx) = lower.find("lkd_0x") {
            let after = &lower[idx + 6..];
            let tok: String = after
                .chars()
                .take_while(|c| c.is_ascii_hexdigit())
                .collect();
            if let Some(code) = normalize_lke_code(&tok) {
                return Some(code);
            }
        }
    }
    if let Some(store) = data.get("StorePath") {
        let lower = store.to_ascii_lowercase();
        if let Some(idx) = lower.find("kernel_") {
            let after = &lower[idx + 7..];
            if let Some(tok) = after.split('_').next() {
                if let Some(code) = normalize_lke_code(tok) {
                    return Some(code);
                }
            }
        }
    }
    None
}

fn extract_lke_code_from_summary(summary: &str) -> Option<String> {
    let lower = summary.to_ascii_lowercase();
    if let Some(idx) = lower.find("livekernelevent (code ") {
        let after = &lower[idx + "livekernelevent (code ".len()..];
        let tok: String = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric())
            .collect();
        return normalize_lke_code(&tok);
    }
    if let Some(idx) = lower.find("livekernelevent (") {
        let after = &lower[idx + "livekernelevent (".len()..];
        let inner = after.split(')').next().unwrap_or("");
        return normalize_lke_code(inner);
    }
    None
}

fn parse_dump_timestamp_from_filename(name: &str) -> Option<i64> {
    let base = name.rsplit(['\\', '/']).next().unwrap_or(name);
    let stem = if let Some(idx) = base.to_ascii_lowercase().rfind(".dmp") {
        &base[..idx]
    } else {
        base
    };
    let parts: Vec<&str> = stem.split(['-', '_']).filter(|s| !s.is_empty()).collect();
    for pair in parts.windows(2) {
        let d = pair[0];
        let t = pair[1];
        if d.len() == 8
            && d.chars().all(|c| c.is_ascii_digit())
            && (t.len() == 4 || t.len() == 6)
            && t.chars().all(|c| c.is_ascii_digit())
        {
            let year: i32 = d[0..4].parse().ok()?;
            let month: u32 = d[4..6].parse().ok()?;
            let day: u32 = d[6..8].parse().ok()?;
            if !(2000..=2100).contains(&year) {
                continue;
            }
            let hour: u32 = t[0..2].parse().ok()?;
            let min: u32 = t[2..4].parse().ok()?;
            let sec: u32 = if t.len() == 6 {
                t[4..6].parse().ok()?
            } else {
                0
            };
            let date = NaiveDate::from_ymd_opt(year, month, day)?;
            let time = NaiveTime::from_hms_opt(hour, min, sec)?;
            let ndt = NaiveDateTime::new(date, time);
            let ts = Local
                .from_local_datetime(&ndt)
                .earliest()
                .map(|dt| dt.timestamp_millis())
                .unwrap_or_else(|| Utc.from_utc_datetime(&ndt).timestamp_millis());
            return Some(ts);
        }
    }
    None
}

fn extract_wer_dumps_from_text(text: &str, out: &mut Vec<(String, Option<i64>)>) {
    let lower = text.to_ascii_lowercase();
    let mut start = 0usize;
    while let Some(rel_idx) = lower[start..].find(".dmp") {
        let end = start + rel_idx + 4;
        // Require boundary after `.dmp` so `.dmp2` etc. do not match falsely.
        let at_boundary = lower[end..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_ascii_alphanumeric());
        if at_boundary {
            let prefix = &text[..end];
            let fname_start = prefix
                .char_indices()
                .rev()
                .find(|&(_, c)| {
                    matches!(
                        c,
                        '\\' | '/' | '\r' | '\n' | ';' | '|' | '[' | ']' | '"' | '\''
                    ) || c.is_whitespace()
                })
                .map(|(i, c)| i + c.len_utf8())
                .unwrap_or(0);
            let fname = text[fname_start..end].trim();
            if !fname.is_empty() && !out.iter().any(|(existing, _)| eq(existing, fname)) {
                let parsed_ts = parse_dump_timestamp_from_filename(fname);
                out.push((fname.to_owned(), parsed_ts));
            }
        }
        start = end;
    }
}

fn extract_wer_dumps_from_map(
    data: &BTreeMap<String, String>,
    summary: &str,
) -> Vec<(String, Option<i64>)> {
    let mut out = Vec::new();
    for key in ["AttachedFiles", "StorePath"] {
        if let Some(val) = data.get(key) {
            extract_wer_dumps_from_text(val, &mut out);
        }
    }
    for val in data.values() {
        extract_wer_dumps_from_text(val, &mut out);
    }
    if !summary.is_empty() {
        extract_wer_dumps_from_text(summary, &mut out);
    }
    out
}

/// Parses a Windows Error Reporting (Event ID 1001) record to extract its exact `LiveKernelEvent`
/// code (distinguishing non-TDR `193` from TDR `141`/`117`/`1b8`) and separate the WER submission
/// timestamp from any attached dump creation timestamp (`WATCHDOG-YYYYMMDD-HHMM.dmp`).
pub fn analyze_wer_report(event: &super::WindowsSystemEvent) -> Option<WerReportAnalysis> {
    if !(eq(&event.provider_name, WER_PROVIDER) && event.event_id == 1001) {
        return None;
    }
    let event_name = data_idx(&event.event_data, 2)
        .or_else(|| event.event_data.get("EventName").map(|s| s.trim()))
        .filter(|s| !s.is_empty())
        .map(|s| s.to_owned())
        .or_else(|| {
            if contains_ci(&event.summary, "LiveKernelEvent") {
                Some("LiveKernelEvent".to_owned())
            } else {
                None
            }
        });
    let is_lke = event_name
        .as_deref()
        .is_some_and(|n| eq(n, "LiveKernelEvent"))
        || contains_ci(&event.summary, "LiveKernelEvent");

    let live_kernel_code = if is_lke {
        extract_lke_code_from_map(&event.event_data)
            .or_else(|| extract_lke_code_from_summary(&event.summary))
    } else {
        None
    };
    let is_code_193_livedump = live_kernel_code.as_deref() == Some("193");

    let has_explicit_gpu_fault_driver = !is_code_193_livedump
        && [
            "P1",
            "P2",
            "P3",
            "Data5",
            "Data6",
            "Bucket",
            "FaultingModuleName",
        ]
        .into_iter()
        .filter_map(|k| event.event_data.get(k))
        .chain(std::iter::once(&event.summary))
        .any(|v| {
            contains_ci(v, "nvlddmkm") || contains_ci(v, "amdkmdap") || contains_ci(v, "igfx")
        });

    // Code 193 (VIDEO_DXGKRNL_LIVEDUMP) is NEVER classified as an automatic GPU TDR.
    // Verified GPU TDR LiveKernelEvent codes are strictly 141, 117, or 1b8 (or explicit
    // driver fault module when no non-TDR numeric LKE code is present).
    let is_gpu_tdr_code = is_lke
        && !is_code_193_livedump
        && (live_kernel_code
            .as_deref()
            .is_some_and(|c| matches!(c, "141" | "117" | "1b8"))
            || (live_kernel_code.is_none() && has_explicit_gpu_fault_driver));

    let dumps = extract_wer_dumps_from_map(&event.event_data, &event.summary);
    let dump_incident_timestamp_ms = dumps.iter().filter_map(|(_, ts)| *ts).max();
    let referenced_dumps = dumps.into_iter().map(|(f, _)| f).collect();

    Some(WerReportAnalysis {
        event_name,
        live_kernel_code,
        is_gpu_tdr_code,
        is_code_193_livedump,
        wer_submission_timestamp_ms: event.timestamp_unix_ms,
        dump_incident_timestamp_ms,
        referenced_dumps,
    })
}

/// Extracts the verified original dump creation timestamp (e.g. from `WATCHDOG-YYYYMMDD-HHMM.dmp`)
/// when present inside a Windows Error Reporting Event 1001 payload.
pub fn extract_wer_dump_incident_timestamp_ms(event: &super::WindowsSystemEvent) -> Option<i64> {
    analyze_wer_report(event).and_then(|a| a.dump_incident_timestamp_ms)
}

/// Returns `true` when a Windows Error Reporting (Event ID 1001) record represents
/// a verified GPU LiveKernelEvent timeout/reset (`141` / `117` / `1b8`), excluding code `193`.
/// Note: callers correlating against a session MUST still check `analyze_wer_report` so historical
/// `WATCHDOG-*.dmp` records written later by WER are never attributed to a current session.
pub fn is_gpu_tdr_wer_lke(event: &super::WindowsSystemEvent) -> bool {
    analyze_wer_report(event).is_some_and(|a| a.is_gpu_tdr_code)
}

fn clean_exe_basename(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_matches(|c| c == '"' || c == '\'' || c == ',' || c == ';');
    let base = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed).trim();
    if base.len() > 4 && base.to_ascii_lowercase().ends_with(".exe") {
        Some(base.to_owned())
    } else {
        None
    }
}

/// Extracts the target executable filename (e.g. `Cyberpunk2077.exe`) from an event's structured
/// XML payload (`FaultingApplicationName`, `AppName`, positional `Data0`/`Data5`, etc.) or summary.
pub fn extract_event_target_process(event: &super::WindowsSystemEvent) -> Option<String> {
    const PRIORITY_KEYS: &[&str] = &[
        "FaultingApplicationName",
        "AppName",
        "ApplicationName",
        "ProcessName",
        "ExeName",
        "Data0",
        "Data1",
        "Data5",
        "Data6",
    ];
    for key in PRIORITY_KEYS {
        if let Some(val) = event.event_data.get(*key) {
            if let Some(exe) = clean_exe_basename(val) {
                return Some(exe);
            }
        }
    }
    for val in event.event_data.values() {
        if let Some(exe) = clean_exe_basename(val) {
            return Some(exe);
        }
    }
    for tok in event.summary.split_whitespace() {
        let clean = tok.trim_matches(|c: char| {
            !c.is_ascii_alphanumeric()
                && c != '.'
                && c != '_'
                && c != '-'
                && c != '\\'
                && c != '/'
                && c != ':'
        });
        if let Some(exe) = clean_exe_basename(clean) {
            return Some(exe);
        }
    }
    None
}
