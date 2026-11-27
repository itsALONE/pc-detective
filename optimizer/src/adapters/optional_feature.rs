//! In-memory simulation adapter for the optional Windows feature `features.xps`
//! (`Printing-XPSServices-Features`, Group C Wave 3).
//!
//! Safety invariants:
//! - Read-only detection & isolated in-memory simulation ONLY; zero DISM writers are linked here.
//! - Preserves exact `InstallState=1` (Enabled) vs `InstallState=2` (Disabled) snapshot.
//! - Rejects unknown/pending install states, missing/access-denied queries, unsupported builds,
//!   and active gaming safety gate.
//! - Explicitly discloses Restart Required impact.

use crate::{
    catalog::{Catalog, Definition, Scope, Source},
    scan::{gaming_clear, observe, supported, Scan, Status},
    Selection,
};
use pcdx_recovery::{engine::AdapterRead, Change, ResourceId, Value};
use std::collections::BTreeMap;

pub const XPS_ID: &str = "features.xps";

pub fn is_candidate(id: &str) -> bool {
    id == XPS_ID
}

pub fn only_optional_features(selected: &Selection) -> bool {
    !selected.is_empty() && selected.keys().all(|id| is_candidate(id))
}

#[derive(Clone, Debug)]
pub struct OptionalFeatureModel {
    id: String,
    feature_name: String,
    observed_enabled: bool,
    current_enabled: bool,
    blocked: Option<String>,
}

impl OptionalFeatureModel {
    pub fn from_scan(def: &Definition, scan: &Scan) -> Result<Self, String> {
        if !is_candidate(&def.id) || def.source != Source::Fact || def.scope != Scope::Machine {
            return Err("Optional feature is not an eligible simulation candidate / الميزة الاختيارية غير مؤهلة للمحاكاة".into());
        }
        if !supported(def, scan) || !gaming_clear(scan) {
            return Err(
                "Unsupported client or gaming gate active / إصدار غير مدعوم أو بوابة الألعاب نشطة"
                    .into(),
            );
        }
        let obs = observe(def, scan);
        if obs.status != Status::Known {
            return Err(format!(
                "Optional feature '{}' unavailable ({:?}) / الميزة الاختيارية غير متاحة",
                def.id, obs.status
            ));
        }
        let [row] = obs.rows.as_slice() else {
            return Err(
                "Ambiguous optional feature reading / قراءة غير محددة للميزة الاختيارية".into(),
            );
        };
        let enabled = match (row.detail.as_str(), row.enabled) {
            ("InstallState=1", Some(true)) => true,
            ("InstallState=2", Some(false)) => false,
            _ => {
                return Err(
                    "Unsupported or pending Windows optional feature state / حالة الميزة الاختيارية غير مدعومة أو معلّقة"
                        .into(),
                )
            }
        };
        Ok(Self {
            id: def.id.clone(),
            feature_name: row.key.clone(),
            observed_enabled: enabled,
            current_enabled: enabled,
            blocked: None,
        })
    }

    pub fn current_enabled(&self) -> bool {
        self.current_enabled
    }

    pub fn current_snapshot_string(&self) -> &'static str {
        if self.current_enabled {
            "InstallState=1"
        } else {
            "InstallState=2"
        }
    }

    pub fn check_scope(&self) -> Result<(), String> {
        self.blocked.clone().map_or(Ok(()), Err)
    }

    pub fn refresh(&mut self, result: Result<Self, String>) {
        match result {
            Ok(fresh) if fresh.id != self.id || fresh.feature_name != self.feature_name => {
                self.blocked =
                    Some("Optional feature identity mismatch / عدم تطابق هوية الميزة".into());
            }
            Ok(mut fresh) => {
                if self.observed_enabled == fresh.observed_enabled {
                    fresh.current_enabled = self.current_enabled;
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
            value: Some(Value::Text(self.current_snapshot_string().into())),
            policy_controlled: false,
        }
    }

    pub fn apply(&mut self, desired: &Option<Value>) -> Result<(), String> {
        self.check_scope()?;
        match desired {
            Some(Value::Text(s)) if s == "InstallState=1" => {
                self.current_enabled = true;
                Ok(())
            }
            Some(Value::Text(s)) if s == "InstallState=2" => {
                self.current_enabled = false;
                Ok(())
            }
            _ => Err(
                "Invalid optional feature snapshot (expected InstallState=1 or InstallState=2) / لقطة الميزة الاختيارية غير صالحة"
                    .into(),
            ),
        }
    }
}

pub fn plan_optional_feature_rehearsal(
    cat: &Catalog,
    scan: &Scan,
    selected: &Selection,
    existing: &BTreeMap<ResourceId, OptionalFeatureModel>,
) -> Result<Vec<(ResourceId, OptionalFeatureModel, Change)>, String> {
    if !only_optional_features(selected) || !gaming_clear(scan) {
        return Err(
            "Choose only eligible optional features with a clear gaming scan / اختر ميزات اختيارية مؤهلة فقط مع خلو بوابة الألعاب"
                .into(),
        );
    }
    let mut planned = Vec::new();
    for (id, desired_enabled) in selected {
        let def = cat
            .get(id)
            .ok_or_else(|| format!("Unknown optional feature '{id}' / ميزة اختيارية غير معروفة"))?;
        let fresh = OptionalFeatureModel::from_scan(def, scan)?;
        let rid = ResourceId::new(id).map_err(|e| e.to_string())?;
        let model = existing.get(&rid).cloned().unwrap_or(fresh);
        model.check_scope()?;
        if model.current_enabled() == *desired_enabled {
            continue;
        }
        let target_str = if *desired_enabled {
            "InstallState=1"
        } else {
            "InstallState=2"
        };
        planned.push((
            rid.clone(),
            model,
            Change {
                id: rid,
                desired: Some(Value::Text(target_str.into())),
                requires: vec![],
            },
        ));
    }
    if planned.is_empty() {
        return Err(
            "No optional feature state change / لا يوجد تغيير في حالة الميزة الاختيارية".into(),
        );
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

    #[test]
    fn xps_feature_preserves_install_state_and_rejects_pending_or_unknown() {
        let cat = catalog().unwrap();
        let def = &cat[XPS_ID];
        let make = |detail: &str, enabled: Option<bool>| {
            Scan::from([
                (
                    "os".into(),
                    known(vec![row("26300", "Microsoft Windows 11 Pro", Some(true))]),
                ),
                (
                    "gaming".into(),
                    known(vec![row("gate", "clear", Some(false))]),
                ),
                (
                    "xps".into(),
                    known(vec![row("Printing-XPSServices-Features", detail, enabled)]),
                ),
            ])
        };

        // Pending/unknown InstallState=3 rejected fail-closed
        assert!(OptionalFeatureModel::from_scan(def, &make("InstallState=3", None)).is_err());

        // Enabled (InstallState=1) toggles to Disabled (InstallState=2) and rolls back cleanly
        let mut model =
            OptionalFeatureModel::from_scan(def, &make("InstallState=1", Some(true))).unwrap();
        assert!(model.current_enabled());
        model
            .apply(&Some(Value::Text("InstallState=2".into())))
            .unwrap();
        assert!(!model.current_enabled());
        assert!(model
            .apply(&Some(Value::Text("InstallState=9".into())))
            .is_err());
        model
            .apply(&Some(Value::Text("InstallState=1".into())))
            .unwrap();
        assert!(model.current_enabled());
    }
}
