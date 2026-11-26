use crate::scan::{Observation, Scan, Status};
use serde::Serialize;
use std::collections::BTreeMap;

/// Structured read-only hardware and host capability profile derived strictly from a live `Scan`.
/// Missing or denied probes remain `None` and are listed in `degraded_probes` rather than guessed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HardwareProfile {
    pub os_build: Option<u32>,
    pub os_caption: Option<String>,
    pub os_edition: Option<String>,
    pub is_client_os: Option<bool>,
    pub windows_supported: bool,
    pub cpu_vendor: Option<String>,
    pub cpu_summary: Option<String>,
    pub gpus: Vec<String>,
    pub ram_bytes: Option<u64>,
    pub storage_media: Vec<String>,
    pub chassis_types: Vec<u16>,
    pub has_battery: Option<bool>,
    pub is_portable: Option<bool>,
    pub has_ethernet: Option<bool>,
    pub has_wifi: Option<bool>,
    pub has_bluetooth: Option<bool>,
    pub has_printers: Option<bool>,
    pub has_xbox_app: Option<bool>,
    pub has_brave: Option<bool>,
    pub active_power_plan: Option<String>,
    pub gaming_active: Option<bool>,
    pub degraded_probes: BTreeMap<String, Status>,
}

const HARDWARE_PROBES: &[&str] = &[
    "os",
    "edition",
    "cpu",
    "gpu",
    "ram",
    "storage",
    "network",
    "ethernet",
    "wifi",
    "bluetooth",
    "printers",
    "chassis",
    "battery",
    "brave",
    "xbox",
    "power",
    "gaming",
];

fn presence(scan: &Scan, key: &str) -> Option<bool> {
    let obs = scan.get(key)?;
    match obs.status {
        Status::Known => Some(!obs.rows.is_empty()),
        Status::Unavailable => Some(false),
        _ => None,
    }
}

fn known_obs<'a>(scan: &'a Scan, key: &str) -> Option<&'a Observation> {
    scan.get(key).filter(|o| o.status == Status::Known)
}

pub fn detect(scan: &Scan) -> HardwareProfile {
    let mut degraded_probes = BTreeMap::new();
    for &key in HARDWARE_PROBES {
        match scan.get(key) {
            Some(obs) if obs.status == Status::Known => {}
            Some(obs) => {
                degraded_probes.insert(key.to_string(), obs.status);
            }
            None => {
                degraded_probes.insert(key.to_string(), Status::Unknown);
            }
        }
    }

    let os_obs = known_obs(scan, "os");
    let os_build = os_obs
        .and_then(|o| o.rows.first())
        .and_then(|r| r.key.parse::<u32>().ok());
    let os_caption = os_obs
        .and_then(|o| o.rows.first())
        .map(|r| r.detail.clone())
        .filter(|s| !s.is_empty());
    let is_client_os = os_obs.and_then(Observation::toggle);
    let windows_supported = is_client_os == Some(true)
        && os_build.is_some_and(|n| (n == 19045 || n >= 22000) && (19045..=26300).contains(&n));

    let os_edition = known_obs(scan, "edition")
        .and_then(|o| o.rows.first())
        .map(|r| r.key.clone());

    let cpu_row = known_obs(scan, "cpu").and_then(|o| o.rows.first());
    let cpu_vendor = cpu_row.map(|r| r.key.clone());
    let cpu_summary = cpu_row.map(|r| r.detail.clone());

    let gpus = known_obs(scan, "gpu")
        .map(|o| o.rows.iter().map(|r| r.detail.clone()).collect())
        .unwrap_or_default();

    let ram_bytes = known_obs(scan, "ram")
        .and_then(|o| o.rows.first())
        .and_then(|r| r.detail.parse::<u64>().ok());

    let mut storage_media: Vec<String> = known_obs(scan, "storage")
        .map(|o| {
            o.rows
                .iter()
                .map(|r| {
                    if r.detail.is_empty() {
                        r.key.clone()
                    } else {
                        format!("{} ({})", r.key, r.detail)
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    storage_media.sort();
    storage_media.dedup();

    let mut chassis_types: Vec<u16> = known_obs(scan, "chassis")
        .map(|o| {
            o.rows
                .iter()
                .flat_map(|r| r.detail.split(','))
                .filter_map(|part| part.trim().parse::<u16>().ok())
                .collect()
        })
        .unwrap_or_default();
    chassis_types.sort_unstable();
    chassis_types.dedup();

    let has_battery = presence(scan, "battery");
    // SMBIOS System Enclosure portable/mobile types: Portable(8), Laptop(9), Notebook(10),
    // Hand Held(11), Sub Notebook(14), Tablet(30), Convertible(31), Detachable(32).
    let portable_chassis = chassis_types
        .iter()
        .any(|t| matches!(t, 8 | 9 | 10 | 11 | 14 | 30 | 31 | 32));
    let is_portable = match (has_battery, chassis_types.is_empty()) {
        (Some(true), _) => Some(true),
        (_, false) if portable_chassis => Some(true),
        (Some(false), false) => Some(false),
        _ => None,
    };

    let active_power_plan = known_obs(scan, "power")
        .and_then(|o| o.rows.iter().find(|r| r.enabled == Some(true)))
        .map(|r| {
            if r.detail.is_empty() {
                r.key.clone()
            } else {
                r.detail.clone()
            }
        });

    let gaming_active = known_obs(scan, "gaming").and_then(Observation::toggle);

    HardwareProfile {
        os_build,
        os_caption,
        os_edition,
        is_client_os,
        windows_supported,
        cpu_vendor,
        cpu_summary,
        gpus,
        ram_bytes,
        storage_media,
        chassis_types,
        has_battery,
        is_portable,
        has_ethernet: presence(scan, "ethernet"),
        has_wifi: presence(scan, "wifi"),
        has_bluetooth: presence(scan, "bluetooth"),
        has_printers: presence(scan, "printers"),
        has_xbox_app: presence(scan, "xbox"),
        has_brave: presence(scan, "brave"),
        active_power_plan,
        gaming_active,
        degraded_probes,
    }
}
