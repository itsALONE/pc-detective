use crate::catalog::{catalog, Definition, Source};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, io::Write, process::Stdio};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Status {
    Known,
    Unsupported,
    Unavailable,
    Unknown,
    PolicyControlled,
    AccessDenied,
}
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Reading {
    pub key: String,
    pub detail: String,
    pub enabled: Option<bool>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    pub status: Status,
    pub rows: Vec<Reading>,
}
impl Observation {
    pub fn empty(status: Status) -> Self {
        Self {
            status,
            rows: vec![],
        }
    }
    pub fn toggle(&self) -> Option<bool> {
        if self.status != Status::Known || self.rows.len() != 1 {
            return None;
        }
        self.rows[0].enabled
    }
}
pub type Scan = BTreeMap<String, Observation>;
pub fn gaming_clear(s: &Scan) -> bool {
    s.get("gaming").and_then(Observation::toggle) == Some(false)
}

pub use pcdx_recovery::gaming::{
    check_gaming_safety_gate, parse_gaming_safety_gate_json, GamingBlockerEntry,
    GamingSafetyGateReport,
};
pub fn supported(d: &Definition, s: &Scan) -> bool {
    s.get("os").is_some_and(|os| {
        os.toggle() == Some(true)
            && os.rows[0].key.parse::<u32>().is_ok_and(|n| {
                (n == 19045 || n >= 22000) && (d.min_build..=d.max_build).contains(&n)
            })
    })
}
fn task_matches(target: &str, key: &str) -> bool {
    if key.eq_ignore_ascii_case(target) {
        return true;
    }
    // Some Brave registrations append a GUID. Match only that grammar in the same folder.
    if !target.starts_with("\\BraveSoftwareUpdateTaskMachine") {
        return false;
    }
    let Some(prefix) = key.get(..target.len()) else {
        return false;
    };
    let suffix = &key[target.len()..];
    let Some(guid) = suffix.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return false;
    };
    let groups: Vec<_> = guid.split('-').collect();
    prefix.eq_ignore_ascii_case(target)
        && groups.len() == 5
        && groups
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(g, n)| g.len() == n && g.bytes().all(|b| b.is_ascii_hexdigit()))
}
pub fn observe(d: &Definition, s: &Scan) -> Observation {
    if s.get("os")
        .is_some_and(|os| os.status == Status::Known && os.toggle().is_some())
        && !supported(d, s)
    {
        return Observation::empty(Status::Unsupported);
    }
    if d.source == Source::Adapter
        && s.get("ethernet")
            .is_some_and(|v| v.status == Status::Known && v.rows.is_empty())
    {
        return Observation::empty(Status::Unsupported);
    }
    let group = match d.source {
        Source::Service => "services",
        Source::Task
            if crate::adapters::feedback_tasks::is_candidate(&d.id) && s.contains_key(&d.id) =>
        {
            &d.id
        }
        Source::Task => "tasks",
        Source::Adapter => "adapters",
        Source::Fact => &d.target,
        _ => &d.id,
    };
    let Some(raw) = s.get(group) else {
        return Observation::empty(Status::Unknown);
    };
    if raw.status != Status::Known {
        return Observation::empty(raw.status);
    }
    let mut rows: Vec<_> = raw
        .rows
        .iter()
        .filter(|r| match d.source {
            Source::Service => match d.target.strip_suffix("_*") {
                Some(base) => r.key.rsplit_once('_').is_some_and(|(name, suffix)| {
                    name.eq_ignore_ascii_case(base)
                        && !suffix.is_empty()
                        && suffix.bytes().all(|b| b.is_ascii_hexdigit())
                }),
                None => r.key.eq_ignore_ascii_case(&d.target),
            },
            Source::Task => task_matches(&d.target, &r.key),
            Source::Adapter => r.key.eq_ignore_ascii_case(&d.target),
            _ => true,
        })
        .cloned()
        .collect();
    rows.sort();
    if rows.is_empty() {
        return Observation::empty(Status::Unavailable);
    }
    let policy = d.target.contains("\\Policies\\")
        || (matches!(
            d.id.as_str(),
            "reg.gamedvr-enabled" | "reg.appcaptureenabled"
        ) && s.get("reg.allowgamedvr").is_some_and(|v| {
            v.status == Status::Known
                && v.rows
                    .iter()
                    .any(|r| r.detail != "Absent" || r.enabled.is_some())
        }))
        || (d.id == "privacy.advertising"
            && s.get("privacy.advertising.policy").is_some_and(|v| {
                v.status == Status::Known
                    && v.rows
                        .iter()
                        .any(|r| r.detail != "Absent" || r.enabled.is_some())
            }));
    Observation {
        status: if policy {
            Status::PolicyControlled
        } else {
            Status::Known
        },
        rows,
    }
}
/// Run only the bundled, fixed Windows queries. Selections are never supplied as commands.
pub fn inspect() -> Result<Scan, String> {
    let c = catalog()?;

    let script = concat!(
        include_str!("../../scripts/game_safety.ps1"),
        "\n",
        include_str!("inspect.ps1")
    );
    let input: Vec<_> = c
        .values()
        .filter(|d| matches!(d.source, Source::Registry | Source::Tcp))
        .map(|d| serde_json::json!({"id":d.id,"source":d.source,"target":d.target}))
        .collect();
    let mut child = pcdx_recovery::gaming::background_powershell()?
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    child
        .stdin
        .take()
        .ok_or("missing stdin")?
        .write_all(
            serde_json::to_string(&input)
                .map_err(|e| e.to_string())?
                .as_bytes(),
        )
        .map_err(|e| e.to_string())?;
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).to_string());
    }
    let mut scan: Scan = serde_json::from_slice(&out.stdout).map_err(|e| {
        format!(
            "invalid scan: {e}: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    })?;
    for sensor in scan.values_mut() {
        sensor.rows.sort()
    }
    Ok(scan)
}
