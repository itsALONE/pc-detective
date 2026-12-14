//! One active scheme per machine, including OEM and user-created schemes.
//! The model is seeded from the standard-user power inventory. Rehearsal writes only memory.
use crate::{
    catalog::Catalog,
    scan::{gaming_clear, supported, Scan, Status},
    Selection,
};
use pcdx_recovery::{
    engine::{AdapterRead, ResourceAdapter},
    Change, ResourceId, Value,
};
use std::collections::BTreeSet;

pub const RESOURCE: &str = "power.active-scheme";
pub const BALANCED: &str = "381b4222-f694-41f0-9685-ff5bb260df2e";
pub const PERFORMANCE: &str = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c";

pub fn power_selection(selected: &Selection) -> bool {
    !selected.is_empty()
        && selected
            .keys()
            .all(|id| matches!(id.as_str(), "power.balanced" | "power.performance"))
}

fn valid_guid(id: &str) -> bool {
    id != "00000000-0000-0000-0000-000000000000"
        && id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PowerSchemes {
    installed: BTreeSet<String>,
    active: String,
    observed_active: String,
    inventory_verified: bool,
}

impl PowerSchemes {
    pub fn from_scan(scan: &Scan) -> Result<Self, String> {
        let inventory = scan
            .get("power")
            .filter(|o| o.status == Status::Known)
            .ok_or("Power plan inventory unavailable / تعذر قراءة خطط الطاقة")?;
        let mut installed = BTreeSet::new();
        let mut active = None;
        for row in &inventory.rows {
            let id = row.key.to_ascii_lowercase();
            if !valid_guid(&id) || !installed.insert(id.clone()) {
                return Err("Invalid or duplicate power plan / معرّف خطة غير صالح أو مكرر".into());
            }
            match row.enabled {
                Some(true) if active.is_none() => active = Some(id),
                Some(false) => {}
                _ => return Err("Ambiguous power plan inventory / تعذر تحديد الخطة النشطة".into()),
            }
        }
        let active = active.ok_or("Missing active plan / لم تُرصد الخطة النشطة")?;
        Ok(Self {
            installed,
            observed_active: active.clone(),
            inventory_verified: true,
            active,
        })
    }

    pub fn active(&self) -> &str {
        &self.active
    }
    pub fn is_inventory_verified(&self) -> bool {
        self.inventory_verified
    }
    pub fn contains_scheme(&self, guid: &str) -> bool {
        let norm = guid.to_ascii_lowercase();
        valid_guid(&norm) && self.installed.contains(&norm)
    }
    pub fn refresh(&mut self, scan: &Scan) {
        let Ok(mut fresh) = Self::from_scan(scan) else {
            self.inventory_verified = false;
            return;
        };
        if fresh.observed_active == self.observed_active && fresh.installed.contains(&self.active) {
            fresh.active.clone_from(&self.active);
        }
        *self = fresh;
    }

    pub fn proposed_change(
        &self,
        cat: &Catalog,
        scan: &Scan,
        selected: &Selection,
    ) -> Result<Change, String> {
        if !self.inventory_verified {
            return Err("Power inventory unavailable / تعذر التحقق من خطط الطاقة".into());
        }
        if !power_selection(selected) || !gaming_clear(scan) {
            return Err("Power rehearsal requires an isolated selection and clear gaming scan / تتطلب المحاكاة اختيار خطط الطاقة وحدها واجتياز فحص الألعاب".into());
        }
        let mut target = None;
        for (id, enabled) in selected {
            if !cat.get(id).is_some_and(|def| supported(def, scan)) {
                return Err("Unsupported Windows build / إصدار ويندوز غير مدعوم".into());
            }
            if *enabled {
                if target.is_some() {
                    return Err("Choose one active plan / اختر خطة نشطة واحدة".into());
                }
                target = Some(if id == "power.balanced" {
                    BALANCED
                } else {
                    PERFORMANCE
                });
            }
        }
        let target = target.ok_or("Choose a destination plan / اختر الخطة المطلوبة")?;
        if !self.installed.contains(target) {
            let is_modern_standby = scan
                .get("modern-standby")
                .filter(|o| o.status == Status::Known)
                .and_then(crate::scan::Observation::toggle)
                == Some(true);
            if target == PERFORMANCE && is_modern_standby {
                return Err(
                    "High Performance power plan is hidden by Windows Modern Standby (S0 Low Power Idle) on this laptop. Use Windows Power Mode (Settings > Power & battery) or keep Balanced. / خطة الأداء العالي مخفية بسبب وضع الاستعداد الحديث (Modern Standby S0) على هذا اللابتوب. استخدم وضع الطاقة في إعدادات ويندوز أو أبقِ خطة «متوازن»."
                        .into(),
                );
            }
            return Err("Destination plan is not installed / الخطة المطلوبة غير مثبتة".into());
        }
        if self.active == target {
            return Err("Plan is already active / الخطة نشطة بالفعل".into());
        }
        Ok(Change {
            id: ResourceId::new(RESOURCE).map_err(|e| e.to_string())?,
            desired: Some(Value::Text(target.into())),
            requires: vec![],
        })
    }
}
impl ResourceAdapter for PowerSchemes {
    fn read(&self, id: &ResourceId) -> AdapterRead {
        if !self.inventory_verified {
            return AdapterRead::Error("Power inventory unavailable".into());
        }
        if id.as_str() != RESOURCE {
            return AdapterRead::Unsupported(id.as_str().into());
        }
        AdapterRead::Observed {
            value: Some(Value::Text(self.active.clone())),
            policy_controlled: false,
        }
    }
    fn apply(&mut self, id: &ResourceId, desired: &Option<Value>) -> Result<(), String> {
        let Some(Value::Text(guid)) = desired else {
            return Err("Expected an installed scheme GUID / مطلوب معرّف خطة طاقة مثبتة".into());
        };
        if !self.inventory_verified || id.as_str() != RESOURCE {
            return Err(
                "Power inventory unavailable or resource mismatch / مخزون خطط الطاقة غير متاح أو غير مطابق"
                    .into(),
            );
        }
        let norm = guid.to_ascii_lowercase();
        if !valid_guid(&norm) {
            return Err(format!(
                "Invalid power scheme GUID '{guid}' / معرّف خطة الطاقة غير صالح"
            ));
        }
        if !self.installed.contains(&norm) {
            return Err(format!(
                "Scheme {norm} is missing; restore remains pending and can be retried if it returns / خطة الطاقة الأصلية ({norm}) غير متوفرة حالياً؛ يبقى الاسترداد معلقاً ويمكن إعادة المحاولة عند عودتها"
            ));
        }
        self.active = norm;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::{Observation, Reading};

    #[test]
    fn ambiguous_inventories_do_not_seed_rollback() {
        for rows in [
            vec![],
            vec![(BALANCED, Some(false))],
            vec![(BALANCED, None)],
            vec![(BALANCED, Some(true)), (PERFORMANCE, Some(true))],
            vec![(BALANCED, Some(true)), (BALANCED, Some(false))],
            vec![("custom label", Some(true))],
            vec![("00000000-0000-0000-0000-000000000000", Some(true))],
        ] {
            let report = Observation {
                status: Status::Known,
                rows: rows
                    .into_iter()
                    .map(|(id, enabled)| Reading {
                        key: id.into(),
                        detail: String::new(),
                        enabled,
                    })
                    .collect(),
            };
            assert!(PowerSchemes::from_scan(&Scan::from([("power".into(), report)])).is_err());
        }
    }

    #[test]
    fn custom_guid_rollback_normalizes_case_and_retries_after_missing_scheme_returns() {
        let custom = "a284b342-d427-4254-9f46-3f850b1a2dc2";
        let make_scan = |rows: Vec<(&str, bool)>| {
            Scan::from([(
                "power".into(),
                Observation {
                    status: Status::Known,
                    rows: rows
                        .into_iter()
                        .map(|(id, active)| Reading {
                            key: id.into(),
                            detail: String::new(),
                            enabled: Some(active),
                        })
                        .collect(),
                },
            )])
        };
        let rid = ResourceId::new(RESOURCE).unwrap();
        let mut model =
            PowerSchemes::from_scan(&make_scan(vec![(custom, true), (BALANCED, false)])).unwrap();
        assert!(model.is_inventory_verified());
        assert!(model.contains_scheme(&custom.to_ascii_uppercase()));

        // Switch to Balanced (uppercase input accepted & normalized)
        model
            .apply(&rid, &Some(Value::Text(BALANCED.to_ascii_uppercase())))
            .unwrap();
        assert_eq!(model.active(), BALANCED);

        // Null GUID & non-Text value fail closed
        assert!(model
            .apply(
                &rid,
                &Some(Value::Text("00000000-0000-0000-0000-000000000000".into()))
            )
            .is_err());
        assert!(model.apply(&rid, &None).is_err());

        // Custom OEM scheme disappears from Windows inventory -> rollback fails pending retry
        model.refresh(&make_scan(vec![(BALANCED, true), (PERFORMANCE, false)]));
        assert!(!model.contains_scheme(custom));
        let err = model
            .apply(&rid, &Some(Value::Text(custom.into())))
            .unwrap_err();
        assert!(err.contains("retried"));

        // Transient AccessDenied scan marks inventory unverified and blocks reads/applies
        model.refresh(&Scan::from([(
            "power".into(),
            Observation::empty(Status::AccessDenied),
        )]));
        assert!(!model.is_inventory_verified());
        assert!(matches!(model.read(&rid), AdapterRead::Error(_)));
        assert!(model
            .apply(&rid, &Some(Value::Text(custom.into())))
            .is_err());

        // Custom OEM scheme returns -> retry restores exact custom GUID cleanly
        model.refresh(&make_scan(vec![(BALANCED, true), (custom, false)]));
        assert!(model.is_inventory_verified());
        assert!(model.contains_scheme(custom));
        model
            .apply(&rid, &Some(Value::Text(custom.to_ascii_uppercase())))
            .unwrap();
        assert_eq!(model.active(), custom);
    }

    #[test]
    fn modern_standby_laptop_reports_clear_s0_explanation_when_high_performance_hidden() {
        let cat = crate::catalog::catalog().unwrap();
        let mut scan = Scan::new();
        scan.insert(
            "os".into(),
            Observation {
                status: Status::Known,
                rows: vec![Reading {
                    key: "26100".into(),
                    detail: "Windows 11".into(),
                    enabled: Some(true),
                }],
            },
        );
        scan.insert(
            "gaming".into(),
            Observation {
                status: Status::Known,
                rows: vec![Reading {
                    key: "gate".into(),
                    detail: String::new(),
                    enabled: Some(false),
                }],
            },
        );
        scan.insert(
            "power".into(),
            Observation {
                status: Status::Known,
                rows: vec![Reading {
                    key: BALANCED.into(),
                    detail: "Balanced".into(),
                    enabled: Some(true),
                }],
            },
        );
        scan.insert(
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

        let model = PowerSchemes::from_scan(&scan).unwrap();
        let sel = Selection::from([("power.performance".to_owned(), true)]);
        let err = model.proposed_change(&cat, &scan, &sel).unwrap_err();
        assert!(err.contains("Modern Standby (S0"));
        assert!(err.contains("الاستعداد الحديث"));
    }
}
