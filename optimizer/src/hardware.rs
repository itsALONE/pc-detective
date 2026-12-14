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
    pub on_battery: Option<bool>,
    pub modern_standby_s0: Option<bool>,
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
        && os_build.is_some_and(|n| (n == 19045 || n >= 22000) && (19045..=29999).contains(&n));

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

    let storage_media: Vec<String> = known_obs(scan, "storage")
        .map(|o| {
            let mut entries: Vec<String> = o
                .rows
                .iter()
                .map(|r| format_physical_storage_row(&r.key, &r.detail))
                .collect();
            entries.sort();
            entries.dedup();
            entries
        })
        .unwrap_or_default();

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
    // Derive live AC vs. Battery state from native Win32 `GetSystemPowerStatus` (`ac-power`)
    // first, falling back cleanly to `Win32_Battery.BatteryStatus` (1 = Discharging/Battery,
    // 2/6/7/8/9 = AC / Charging) when only WMI scan data is present.
    let on_battery = known_obs(scan, "ac-power")
        .and_then(Observation::toggle)
        .map(|ac_online| !ac_online)
        .or_else(|| {
            known_obs(scan, "battery")
                .and_then(|o| o.rows.first())
                .and_then(|r| match r.detail.trim() {
                    "1" => Some(true),
                    "2" | "6" | "7" | "8" | "9" => Some(false),
                    _ => None,
                })
        });
    let modern_standby_s0 = known_obs(scan, "modern-standby").and_then(Observation::toggle);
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
        on_battery,
        modern_standby_s0,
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

fn format_thousands(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (idx, ch) in s.chars().enumerate() {
        if idx > 0 && (s.len() - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

pub fn format_capacity_bytes(bytes: u64) -> String {
    let dec_tb = bytes as f64 / 1_000_000_000_000.0;
    let gib = (bytes as f64 / (1024.0 * 1024.0 * 1024.0)).round() as u64;
    if dec_tb >= 0.95 {
        let tib = bytes as f64 / (1024.0 * 1024.0 * 1024.0 * 1024.0);
        format!(
            "{dec_tb:.1} TB ({tib:.2} TiB / {} GB)",
            format_thousands(gib)
        )
    } else {
        let dec_gb = (bytes as f64 / 1_000_000_000.0).round() as u64;
        format!(
            "{} GB ({} GiB)",
            format_thousands(dec_gb),
            format_thousands(gib)
        )
    }
}

pub fn format_physical_storage_row(media: &str, detail: &str) -> String {
    let media_clean = media.trim();
    let mut parts = detail.splitn(3, '|');
    let bus = parts.next().unwrap_or("").trim();
    let model = parts.next().unwrap_or("").trim();
    let size_bytes = parts.next().and_then(|s| s.trim().parse::<u64>().ok());

    let type_label = match (media_clean.is_empty(), bus.is_empty()) {
        (false, false) => format!("{media_clean} ({bus})"),
        (false, true) => media_clean.to_owned(),
        (true, false) => bus.to_owned(),
        (true, true) => String::new(),
    };

    let mut head = String::new();
    if !model.is_empty() {
        head.push_str(model);
        if !type_label.is_empty() {
            head.push_str(" — ");
            head.push_str(&type_label);
        }
    } else if !type_label.is_empty() {
        head.push_str(&type_label);
    }

    if let Some(bytes) = size_bytes.filter(|&b| b > 0) {
        let cap = format_capacity_bytes(bytes);
        if head.is_empty() {
            cap
        } else {
            format!("{head} • {cap}")
        }
    } else if head.is_empty() {
        "Unknown".to_owned()
    } else {
        head
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_physical_storage_with_model_bus_and_capacity_and_keeps_legacy_compat() {
        assert_eq!(
            format_physical_storage_row("SSD", "NVMe|KINGSTON SNV2S2000G|2000398934016"),
            "KINGSTON SNV2S2000G — SSD (NVMe) • 2.0 TB (1.82 TiB / 1,863 GB)"
        );
        assert_eq!(
            format_physical_storage_row("SSD", "SATA|Samsung 870 EVO|500107862016"),
            "Samsung 870 EVO — SSD (SATA) • 500 GB (466 GiB)"
        );
        // Legacy format without pipes remains cleanly supported
        assert_eq!(format_physical_storage_row("SSD", "NVMe"), "SSD (NVMe)");
    }

    #[test]
    fn detects_laptop_battery_vs_ac_and_modern_standby_s0() {
        use crate::scan::Reading;

        let mut laptop_scan = Scan::new();
        laptop_scan.insert(
            "battery".into(),
            Observation {
                status: Status::Known,
                rows: vec![Reading {
                    key: "battery status".into(),
                    detail: "1".into(),
                    enabled: None,
                }],
            },
        );
        laptop_scan.insert(
            "modern-standby".into(),
            Observation {
                status: Status::Known,
                rows: vec![Reading {
                    key: "AoAc".into(),
                    detail: "S0 Low Power Idle (Modern Standby)".into(),
                    enabled: Some(true),
                }],
            },
        );
        let prof = detect(&laptop_scan);
        assert_eq!(prof.has_battery, Some(true));
        assert_eq!(prof.is_portable, Some(true));
        assert_eq!(prof.on_battery, Some(true));
        assert_eq!(prof.modern_standby_s0, Some(true));

        // Explicit native `ac-power` overrides WMI cleanly when plugged in on AC.
        laptop_scan.insert(
            "ac-power".into(),
            Observation {
                status: Status::Known,
                rows: vec![Reading {
                    key: "ACLineStatus".into(),
                    detail: "AC Power (92%)".into(),
                    enabled: Some(true),
                }],
            },
        );
        let prof_ac = detect(&laptop_scan);
        assert_eq!(prof_ac.on_battery, Some(false));
        assert_eq!(prof_ac.modern_standby_s0, Some(true));
    }
}
