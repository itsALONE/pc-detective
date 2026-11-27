//! In-memory simulation adapter for 6 safe Wave 2 physical Ethernet NIC power-saving properties (Group D).
//!
//! Mandatory Network Safety Contract enforced in simulation:
//! - Strictly read-only detection & isolated in-memory simulation; NO NIC/CIM writer is linked here.
//! - Excludes high-risk Wave 3 properties (`nic.jumbo-packet`, `network.rss`).
//! - Binds strictly to a verified physical Ethernet `InterfaceGuid` (rejects Wi-Fi/VPN/vEthernet
//!   and fails closed on multi-NIC ambiguity when > 1 physical Ethernet adapter exists).
//! - Captures exact raw `RegistryKeyword` + `RegistryValue` (never relying on localized `DisplayValue`).
//! - Models the 15-second post-apply link-up watchdog: if simulated link recovery fails, automatically
//!   reverts to the prior raw `RegistryValue` and reports a bilingual watchdog rollback error.

use crate::{
    catalog::{Catalog, Definition, Scope, Source},
    scan::{gaming_clear, observe, supported, Scan, Status},
    Selection,
};
use pcdx_recovery::{engine::AdapterRead, Change, ResourceId, Value};
use std::collections::BTreeMap;

pub const CANDIDATE_IDS: &[&str] = &[
    "nic.energy-efficient-ethernet",
    "nic.advanced-eee",
    "nic.green-ethernet",
    "nic.power-saving-mode",
    "nic.gigabit-lite",
    "nic.interrupt-moderation",
];

pub fn is_candidate(id: &str) -> bool {
    CANDIDATE_IDS.contains(&id)
}

pub fn only_nic_candidates(selected: &Selection) -> bool {
    !selected.is_empty() && selected.keys().all(|id| is_candidate(id))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NicPropertySnapshot {
    pub interface_guid: String,
    pub adapter_name: String,
    pub registry_keyword: String,
    pub registry_value: String,
}

impl NicPropertySnapshot {
    pub fn to_snapshot_string(&self) -> String {
        format!(
            "guid={};keyword={};value={}",
            self.interface_guid, self.registry_keyword, self.registry_value
        )
    }

    pub fn parse_snapshot_string(raw: &str) -> Option<(String, String, String)> {
        let mut guid = None;
        let mut keyword = None;
        let mut value = None;
        for part in raw.split(';') {
            let Some((k, v)) = part.split_once('=') else {
                continue;
            };
            match k.trim() {
                "guid" if !v.trim().is_empty() => guid = Some(v.trim().to_owned()),
                "keyword" if !v.trim().is_empty() => keyword = Some(v.trim().to_owned()),
                "value" if !v.trim().is_empty() => value = Some(v.trim().to_owned()),
                _ => {}
            }
        }
        Some((guid?, keyword?, value?))
    }

    pub fn is_enabled(&self) -> Option<bool> {
        match self.registry_value.trim() {
            "0" => Some(false),
            "1" => Some(true),
            _ => None,
        }
    }
}

fn verified_single_ethernet(scan: &Scan) -> Result<(String, String), String> {
    let eth = scan
        .get("ethernet")
        .filter(|o| o.status == Status::Known)
        .ok_or("Physical Ethernet inventory unavailable / تعذر فحص محوّلات الإيثرنت الفعلية")?;
    match eth.rows.as_slice() {
        [] => Err(
            "No physical Ethernet adapter detected (Wi-Fi/VPN excluded) / لم يُرصد محوّل إيثرنت فعلي (الواي فاي والـ VPN مستبعدان)"
                .into(),
        ),
        [single] => {
            if single.key.trim().is_empty() {
                return Err("Missing Ethernet InterfaceGuid / معرّف واجهة الإيثرنت مفقود".into());
            }
            Ok((single.key.trim().to_owned(), single.detail.trim().to_owned()))
        }
        _ => Err(
            "Multiple physical Ethernet adapters detected; explicit single-NIC binding required / تم رصد أكثر من محوّل إيثرنت فعلي؛ يلزم تحديد محوّل واحد بدقة"
                .into(),
        ),
    }
}

/// Parse `inspect.ps1` `adapters` row detail: `"$Name / $RegistryKeyword / $RegistryValue / $DisplayValue"`.
fn parse_adapter_property_detail(detail: &str) -> Option<(String, String, String)> {
    let parts: Vec<&str> = detail.split(" / ").collect();
    if parts.len() < 3 {
        return None;
    }
    let name = parts[0].trim();
    let keyword = parts[1].trim();
    let value = parts[2].trim();
    if name.is_empty() || keyword.is_empty() || value.is_empty() {
        return None;
    }
    Some((name.to_owned(), keyword.to_owned(), value.to_owned()))
}

#[derive(Clone, Debug)]
pub struct NicPropertyModel {
    id: String,
    observed: NicPropertySnapshot,
    current: NicPropertySnapshot,
    pub simulate_link_loss_watchdog: bool,
    blocked: Option<String>,
}

impl NicPropertyModel {
    pub fn from_scan(def: &Definition, scan: &Scan) -> Result<Self, String> {
        if !is_candidate(&def.id) || def.source != Source::Adapter || def.scope != Scope::Machine {
            return Err(
                "Network setting is not an eligible Wave 2 Ethernet candidate / إعداد الشبكة غير مؤهل للمحاكاة"
                    .into(),
            );
        }
        if !supported(def, scan) || !gaming_clear(scan) {
            return Err(
                "Unsupported client or gaming gate active / إصدار غير مدعوم أو بوابة الألعاب نشطة"
                    .into(),
            );
        }
        let (eth_guid, _eth_desc) = verified_single_ethernet(scan)?;
        let obs = observe(def, scan);
        if obs.status != Status::Known {
            return Err(format!(
                "Ethernet property '{}' unavailable ({:?}) / خاصية محوّل الشبكة غير متاحة",
                def.target, obs.status
            ));
        }
        let [row] = obs.rows.as_slice() else {
            return Err(format!(
                "Ambiguous or multi-adapter property '{}' / تعذر تحديد خاصية محوّل الشبكة بدقة",
                def.target
            ));
        };
        let (adapter_name, registry_keyword, registry_value) =
            parse_adapter_property_detail(&row.detail).ok_or_else(|| {
                "Malformed NIC advanced property reading / قراءة غير مكتملة لخاصية محوّل الشبكة"
                    .to_owned()
            })?;
        // Require numeric raw RegistryValue (0/1 or integer) and delimiter-free GUID/keyword so snapshot encoding is injective.
        if eth_guid.contains(';')
            || eth_guid.contains('=')
            || registry_keyword.contains(';')
            || registry_keyword.contains('=')
            || registry_value.parse::<u32>().is_err()
        {
            return Err(
                "Malformed or non-numeric NIC RegistryValue unsupported / القيمة الخام أو معرّف خاصية الشبكة غير صالح"
                    .into(),
            );
        }
        let snap = NicPropertySnapshot {
            interface_guid: eth_guid,
            adapter_name,
            registry_keyword,
            registry_value,
        };
        Ok(Self {
            id: def.id.clone(),
            observed: snap.clone(),
            current: snap,
            simulate_link_loss_watchdog: false,
            blocked: None,
        })
    }

    pub fn current(&self) -> &NicPropertySnapshot {
        &self.current
    }

    pub fn check_scope(&self) -> Result<(), String> {
        self.blocked.clone().map_or(Ok(()), Err)
    }

    pub fn desired_snapshot_for_toggle(&self, desired_enabled: bool) -> NicPropertySnapshot {
        let mut next = self.current.clone();
        next.registry_value = if desired_enabled {
            if self.observed.registry_value != "0" {
                self.observed.registry_value.clone()
            } else {
                "1".into()
            }
        } else {
            "0".into()
        };
        next
    }

    pub fn refresh(&mut self, result: Result<Self, String>) {
        match result {
            Ok(fresh)
                if fresh.id != self.id
                    || fresh.observed.interface_guid != self.observed.interface_guid
                    || fresh.observed.registry_keyword != self.observed.registry_keyword =>
            {
                self.blocked = Some(
                    "Bound Ethernet InterfaceGuid or property keyword changed / تغيّر معرّف محوّل الإيثرنت أو مفتاح الخاصية"
                        .into(),
                );
            }
            Ok(mut fresh) => {
                fresh.simulate_link_loss_watchdog = self.simulate_link_loss_watchdog;
                if self.observed == fresh.observed {
                    fresh.current = self.current.clone();
                }
                *self = fresh;
            }
            Err(reason) => {
                self.blocked = Some(reason);
            }
        }
    }

    pub fn read(&self) -> AdapterRead {
        if let Err(reason) = self.check_scope() {
            return AdapterRead::Error(reason);
        }
        AdapterRead::Observed {
            value: Some(Value::Text(self.current.to_snapshot_string())),
            policy_controlled: false,
        }
    }

    pub fn apply(&mut self, desired: &Option<Value>) -> Result<(), String> {
        self.check_scope()?;
        let Some(Value::Text(raw)) = desired else {
            return Err(
                "Expected NIC property snapshot string / مطلوب لقطة نصية لخاصية الشبكة".into(),
            );
        };
        let (guid, keyword, value) =
            NicPropertySnapshot::parse_snapshot_string(raw).ok_or_else(|| {
                "Malformed NIC property snapshot / تنسيق لقطة خاصية الشبكة غير صالح".to_owned()
            })?;
        if guid != self.current.interface_guid || keyword != self.current.registry_keyword {
            return Err(
                "NIC snapshot InterfaceGuid or RegistryKeyword mismatch / عدم تطابق معرّف محوّل الشبكة في اللقطة"
                    .into(),
            );
        }
        if value.parse::<u32>().is_err() {
            return Err("Invalid NIC RegistryValue / قيمة سجل الشبكة غير صالحة".into());
        }
        let previous = self.current.clone();
        self.current.registry_value = value;
        if self.simulate_link_loss_watchdog {
            // 15-second link-up watchdog automatically reverts to previous value on link loss!
            self.current = previous;
            return Err(
                "15s NIC link-up watchdog failed; automatically reverted to previous RegistryValue / فشل مؤقت استعادة اتصال الشبكة (15 ثانية)؛ تم التراجع تلقائياً للقيمة السابقة"
                    .into(),
            );
        }
        Ok(())
    }
}

pub fn plan_nic_rehearsal(
    cat: &Catalog,
    scan: &Scan,
    selected: &Selection,
    existing: &BTreeMap<ResourceId, NicPropertyModel>,
) -> Result<Vec<(ResourceId, NicPropertyModel, Change)>, String> {
    if !only_nic_candidates(selected) || !gaming_clear(scan) {
        return Err(
            "Choose only eligible Ethernet NIC properties with a clear gaming scan / اختر خصائص إيثرنت مؤهلة فقط مع خلو بوابة الألعاب"
                .into(),
        );
    }
    let mut planned = Vec::new();
    for (id, desired_enabled) in selected {
        let def = cat
            .get(id)
            .ok_or_else(|| format!("Unknown NIC property '{id}' / خاصية شبكة غير معروفة"))?;
        let fresh = NicPropertyModel::from_scan(def, scan)?;
        let rid = ResourceId::new(id).map_err(|e| e.to_string())?;
        let model = existing.get(&rid).cloned().unwrap_or(fresh);
        model.check_scope()?;
        let next = model.desired_snapshot_for_toggle(*desired_enabled);
        if model.current() == &next {
            continue;
        }
        let change = Change {
            id: rid.clone(),
            desired: Some(Value::Text(next.to_snapshot_string())),
            requires: vec![],
        };
        planned.push((rid, model, change));
    }
    if planned.is_empty() {
        return Err("No Ethernet property changes / لا توجد تغييرات على خصائص الإيثرنت".into());
    }
    Ok(planned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::catalog;
    use crate::scan::{Observation, Reading};

    fn row(key: &str, detail: &str, enabled: Option<bool>) -> Reading {
        Reading {
            key: key.into(),
            detail: detail.into(),
            enabled,
        }
    }

    fn known(rows: Vec<Reading>) -> Observation {
        Observation {
            status: Status::Known,
            rows,
        }
    }

    fn scan_with_eth(eth_rows: Vec<Reading>, prop_val: &str) -> Scan {
        Scan::from([
            (
                "os".into(),
                known(vec![row("26300", "Microsoft Windows 11 Pro", Some(true))]),
            ),
            (
                "gaming".into(),
                known(vec![row("gate", "clear", Some(false))]),
            ),
            ("ethernet".into(), known(eth_rows)),
            (
                "adapters".into(),
                known(vec![row(
                    "Energy-Efficient Ethernet",
                    &format!("Ethernet / *EEE / {prop_val} / Enabled"),
                    None,
                )]),
            ),
        ])
    }

    #[test]
    fn binds_single_ethernet_rejects_wifi_or_multi_nic_and_enforces_watchdog_revert() {
        let cat = catalog().unwrap();
        let def = &cat["nic.energy-efficient-ethernet"];

        // Zero physical Ethernet (Wi-Fi only) rejected
        assert!(NicPropertyModel::from_scan(def, &scan_with_eth(vec![], "1")).is_err());

        // Multiple physical Ethernet adapters rejected (ambiguity guard)
        let multi = scan_with_eth(
            vec![
                row("{11111111-1111-1111-1111-111111111111}", "NIC 1", None),
                row("{22222222-2222-2222-2222-222222222222}", "NIC 2", None),
            ],
            "1",
        );
        assert!(NicPropertyModel::from_scan(def, &multi).is_err());

        // Single physical Ethernet qualifies with exact GUID + keyword + raw RegistryValue
        let guid = "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}";
        let ok_scan = scan_with_eth(vec![row(guid, "Realtek Gaming 2.5GbE", None)], "1");
        let mut model = NicPropertyModel::from_scan(def, &ok_scan).unwrap();
        assert_eq!(model.current().interface_guid, guid);
        assert_eq!(model.current().registry_keyword, "*EEE");
        assert_eq!(model.current().registry_value, "1");

        // Disable -> "0", then exact rollback -> "1"
        let orig = model.current().to_snapshot_string();
        let dis = model
            .desired_snapshot_for_toggle(false)
            .to_snapshot_string();
        model.apply(&Some(Value::Text(dis.clone()))).unwrap();
        assert_eq!(model.current().registry_value, "0");
        model.apply(&Some(Value::Text(orig))).unwrap();
        assert_eq!(model.current().registry_value, "1");

        // Simulated 15s link-loss watchdog automatically reverts to "1" and returns Err!
        model.simulate_link_loss_watchdog = true;
        assert!(model.apply(&Some(Value::Text(dis))).is_err());
        assert_eq!(model.current().registry_value, "1");
    }
}
