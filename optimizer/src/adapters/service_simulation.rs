//! In-memory simulation adapter for all 18 safe, non-core Wave 2 Windows services (Group E).
//!
//! Safety invariants:
//! - Strictly read-only detection & isolated in-memory simulation; NO SCM writer is linked here.
//! - Permanently excludes all 62 Protected Windows/security services and all dynamic `_*` templates.
//! - Preserves exact prior `StartMode` (`Auto`/`Manual`/`Disabled`) + `DelayedAutoStart` flag +
//!   `Runtime` (`Running`/`Stopped`) as a typed snapshot string so rollback restores exact state.
//! - Enforces capability safety gates: blocks `svc.spooler` when printers are detected or unverified,
//!   blocks Bluetooth services (`svc.bthserv`, `svc.btagservice`, `svc.bthavctpsvc`) when Bluetooth
//!   hardware is detected or unverified, and blocks Xbox services (`svc.xblauthmanager`,
//!   `svc.xblgamesave`, `svc.xboxgipsvc`, `svc.xboxnetapisvc`) when Xbox App is detected or unverified.
//! - Enforces parent-child dependency ordering (`svc.btagservice` / `svc.bthavctpsvc` -> `svc.bthserv`).

use crate::{
    catalog::{Catalog, Class, Definition, Scope, Source},
    scan::{gaming_clear, observe, supported, Scan, Status},
    Selection,
};
use pcdx_recovery::{engine::AdapterRead, Change, ResourceId, Value};
use std::collections::BTreeSet;

pub const CANDIDATE_IDS: &[&str] = &[
    "svc.wsearch",
    "svc.mapsbroker",
    "svc.fax",
    "svc.wmpnetworksvc",
    "svc.ssdpsrv",
    "svc.tzautoupdate",
    "svc.cscservice",
    "svc.appvclient",
    "svc.ssh-agent",
    "svc.tabletinputservice",
    "svc.spooler",
    "svc.bthserv",
    "svc.btagservice",
    "svc.bthavctpsvc",
    "svc.xblauthmanager",
    "svc.xblgamesave",
    "svc.xboxgipsvc",
    "svc.xboxnetapisvc",
];

pub fn is_candidate(id: &str) -> bool {
    CANDIDATE_IDS.contains(&id)
}

pub fn only_service_candidates(selected: &Selection) -> bool {
    !selected.is_empty() && selected.keys().all(|id| is_candidate(id))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartMode {
    Auto,
    Manual,
    Disabled,
}

impl StartMode {
    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" | "automatic" => Some(Self::Auto),
            "manual" => Some(Self::Manual),
            "disabled" => Some(Self::Disabled),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "Auto",
            Self::Manual => "Manual",
            Self::Disabled => "Disabled",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeState {
    Running,
    Stopped,
}

impl RuntimeState {
    fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "running" => Some(Self::Running),
            "stopped" => Some(Self::Stopped),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Running => "Running",
            Self::Stopped => "Stopped",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceState {
    pub start_mode: StartMode,
    pub delayed_auto: bool,
    pub runtime: RuntimeState,
}

impl ServiceState {
    pub fn parse_detail(detail: &str) -> Option<Self> {
        let mut start_mode = None;
        let mut delayed_auto = false;
        let mut runtime = None;
        for part in detail.split(';') {
            let Some((k, v)) = part.split_once('=') else {
                continue;
            };
            match k.trim().to_ascii_lowercase().as_str() {
                "startup" => start_mode = StartMode::parse(v),
                "delayed" => {
                    delayed_auto = match v.trim().to_ascii_lowercase().as_str() {
                        "true" | "1" => true,
                        "false" | "0" | "" => false,
                        _ => return None,
                    };
                }
                "runtime" => runtime = RuntimeState::parse(v),
                _ => {}
            }
        }
        Some(Self {
            start_mode: start_mode?,
            delayed_auto,
            runtime: runtime?,
        })
    }

    pub fn to_snapshot_string(self) -> String {
        format!(
            "startup={};delayed={};runtime={}",
            self.start_mode.as_str(),
            self.delayed_auto,
            self.runtime.as_str()
        )
    }

    pub fn is_enabled(self) -> bool {
        self.start_mode != StartMode::Disabled
    }
}

fn check_capability_gate(def: &Definition, scan: &Scan) -> Result<(), String> {
    let Some(cap) = def.capability.as_deref() else {
        return Ok(());
    };
    let obs = scan.get(cap).filter(|o| o.status == Status::Known);
    match (cap, obs) {
        ("printers", Some(o)) if o.rows.is_empty() => Ok(()),
        ("printers", Some(_)) => Err(
            "Printer queue detected — disabling Print Spooler is blocked / تم رصد طابعة — تعطيل خدمة الطباعة محجوب"
                .into(),
        ),
        ("printers", None) => Err(
            "Printer inventory unverified — disabling Print Spooler is blocked / تعذر التحقق من الطابعات — تعطيل خدمة الطباعة محجوب"
                .into(),
        ),
        ("bluetooth", Some(o)) if o.rows.is_empty() => Ok(()),
        ("bluetooth", Some(_)) => Err(
            "Bluetooth hardware detected — disabling Bluetooth service is blocked / تم رصد عتاد بلوتوث — تعطيل خدمة البلوتوث محجوب"
                .into(),
        ),
        ("bluetooth", None) => Err(
            "Bluetooth inventory unverified — disabling Bluetooth service is blocked / تعذر التحقق من البلوتوث — تعطيل الخدمة محجوب"
                .into(),
        ),
        ("xbox", Some(o)) if o.rows.is_empty() => Ok(()),
        ("xbox", Some(_)) => Err(
            "Xbox app detected — disabling Xbox services is blocked (breaks Xbox App, Game Pass, or controllers) / تم رصد تطبيق إكس بوكس — تعطيل خدمات إكس بوكس محجوب"
                .into(),
        ),
        ("xbox", None) => Err(
            "Xbox inventory unverified — disabling Xbox services is blocked / تعذر التحقق من تطبيق إكس بوكس — تعطيل خدمات إكس بوكس محجوب"
                .into(),
        ),
        _ => Ok(()),
    }
}

#[derive(Clone, Debug)]
pub struct ServiceModel {
    id: String,
    service_name: String,
    observed: ServiceState,
    current: ServiceState,
    blocked: Option<String>,
}

impl ServiceModel {
    pub fn from_scan(def: &Definition, scan: &Scan) -> Result<Self, String> {
        if !is_candidate(&def.id)
            || def.class == Class::Protected
            || def.source != Source::Service
            || def.scope != Scope::Machine
            || def.target.contains('*')
        {
            return Err(
                "Service is not an eligible simulation candidate / الخدمة غير مؤهلة للمحاكاة"
                    .into(),
            );
        }
        if !supported(def, scan) || !gaming_clear(scan) {
            return Err(
                "Unsupported client or gaming gate active / إصدار غير مدعوم أو بوابة الألعاب نشطة"
                    .into(),
            );
        }
        check_capability_gate(def, scan)?;
        let obs = observe(def, scan);
        if obs.status != Status::Known {
            return Err(format!(
                "Service '{}' unavailable ({:?}) / الخدمة غير متاحة",
                def.target, obs.status
            ));
        }
        let [row] = obs.rows.as_slice() else {
            return Err(format!(
                "Ambiguous service observation for '{}' / قراءة غير محددة للخدمة",
                def.target
            ));
        };
        let state = ServiceState::parse_detail(&row.detail).ok_or_else(|| {
            format!(
                "Unsupported or non-standard service start mode for '{}' / نمط بدء الخدمة غير مدعوم",
                def.target
            )
        })?;
        if row.enabled != Some(state.is_enabled()) {
            return Err(
                "Conflicting service start-mode observation / تعارض في قراءة حالة الخدمة".into(),
            );
        }
        Ok(Self {
            id: def.id.clone(),
            service_name: def.target.clone(),
            observed: state,
            current: state,
            blocked: None,
        })
    }

    pub fn current(&self) -> ServiceState {
        self.current
    }

    pub fn check_scope(&self) -> Result<(), String> {
        self.blocked.clone().map_or(Ok(()), Err)
    }

    pub fn desired_state_for_toggle(&self, desired_enabled: bool) -> ServiceState {
        if !desired_enabled {
            ServiceState {
                start_mode: StartMode::Disabled,
                delayed_auto: false,
                runtime: RuntimeState::Stopped,
            }
        } else if self.observed.is_enabled() {
            self.observed
        } else {
            ServiceState {
                start_mode: StartMode::Manual,
                delayed_auto: false,
                runtime: RuntimeState::Stopped,
            }
        }
    }

    pub fn refresh(&mut self, result: Result<Self, String>) {
        match result {
            Ok(fresh) if fresh.id != self.id || fresh.service_name != self.service_name => {
                self.blocked = Some("Service identity mismatch / عدم تطابق هوية الخدمة".into());
            }
            Ok(mut fresh) => {
                if self.observed == fresh.observed {
                    fresh.current = self.current;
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
                "Expected typed service snapshot string / مطلوب لقطة نصية صالحة لحالة الخدمة"
                    .into(),
            );
        };
        let parsed = ServiceState::parse_detail(raw).ok_or_else(|| {
            "Malformed service snapshot state / تنسيق حالة الخدمة في اللقطة غير صالح".to_owned()
        })?;
        self.current = parsed;
        Ok(())
    }
}

/// Build validated, dependency-ordered simulated changes for a batch of safe optional services.
pub fn plan_service_rehearsal(
    cat: &Catalog,
    scan: &Scan,
    selected: &Selection,
    existing: &std::collections::BTreeMap<ResourceId, ServiceModel>,
) -> Result<Vec<(ResourceId, ServiceModel, Change)>, String> {
    if !only_service_candidates(selected) || !gaming_clear(scan) {
        return Err(
            "Choose only eligible optional services with a clear gaming scan / اختر خدمات اختيارية مؤهلة فقط مع خلو بوابة الألعاب"
                .into(),
        );
    }

    // Dependency safety: if disabling `svc.bthserv`, ensure Bluetooth dependents are not left active;
    // conversely, if enabling a dependent Bluetooth service while `svc.bthserv` is disabled, require enabling `svc.bthserv`.
    if selected.get("svc.bthserv") == Some(&false) {
        for dep_id in ["svc.btagservice", "svc.bthavctpsvc"] {
            if let Some(dep_def) = cat.get(dep_id) {
                let dep_obs = observe(dep_def, scan);
                let dep_active = dep_obs.toggle() == Some(true);
                if dep_active && selected.get(dep_id) != Some(&false) {
                    return Err(format!(
                        "Disable dependent Bluetooth service '{dep_id}' alongside 'svc.bthserv' / عطّل خدمة البلوتوث التابعة ({dep_id}) مع svc.bthserv"
                    ));
                }
            }
        }
    }
    for dep_id in ["svc.btagservice", "svc.bthavctpsvc"] {
        if selected.get(dep_id) == Some(&true) && selected.get("svc.bthserv") != Some(&true) {
            let bth_enabled = ResourceId::new("svc.bthserv")
                .ok()
                .and_then(|rid| existing.get(&rid))
                .map(|m| m.current().is_enabled())
                .or_else(|| {
                    cat.get("svc.bthserv")
                        .and_then(|d| observe(d, scan).toggle())
                })
                .unwrap_or(false);
            if !bth_enabled {
                return Err(format!(
                    "Enable parent Bluetooth service 'svc.bthserv' alongside '{dep_id}' / فعّل خدمة البلوتوث الأساسية (svc.bthserv) مع {dep_id}"
                ));
            }
        }
    }

    let selected_ids: BTreeSet<&str> = selected.keys().map(String::as_str).collect();
    let mut planned = Vec::new();
    for (id, desired_enabled) in selected {
        let def = cat
            .get(id)
            .ok_or_else(|| format!("Unknown service '{id}' / خدمة غير معروفة"))?;
        let fresh = ServiceModel::from_scan(def, scan)?;
        let rid = ResourceId::new(id).map_err(|e| e.to_string())?;
        let model = existing.get(&rid).cloned().unwrap_or(fresh);
        model.check_scope()?;
        let target_state = model.desired_state_for_toggle(*desired_enabled);
        if model.current() == target_state {
            continue;
        }
        let mut requires = Vec::new();
        for req in &def.requires {
            if selected_ids.contains(req.as_str()) {
                requires.push(ResourceId::new(req).map_err(|e| e.to_string())?);
            }
        }
        let change = Change {
            id: rid.clone(),
            desired: Some(Value::Text(target_state.to_snapshot_string())),
            requires,
        };
        planned.push((rid, model, change));
    }

    let planned_ids: BTreeSet<String> = planned
        .iter()
        .map(|(rid, _, _)| rid.as_str().to_owned())
        .collect();
    for (_, _, ch) in &mut planned {
        ch.requires.retain(|req| planned_ids.contains(req.as_str()));
    }
    if planned.is_empty() {
        return Err("No service state changes / لا توجد تغييرات في حالة الخدمات".into());
    }
    // Topologically order changes so any required parent service (e.g. svc.bthserv) appears
    // before its dependents (e.g. svc.btagservice, svc.bthavctpsvc), as required by RecoveryEngine.
    let mut remaining = planned;
    let mut ordered: Vec<(ResourceId, ServiceModel, Change)> = Vec::with_capacity(remaining.len());
    let mut placed: BTreeSet<String> = BTreeSet::new();
    while !remaining.is_empty() {
        let next_idx = remaining
            .iter()
            .position(|(_, _, ch)| ch.requires.iter().all(|req| placed.contains(req.as_str())));
        let Some(idx) = next_idx else {
            return Err("Cyclic service dependency / تبعية دائرية بين الخدمات".into());
        };
        let item = remaining.remove(idx);
        placed.insert(item.0.as_str().to_owned());
        ordered.push(item);
    }
    Ok(ordered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::catalog;
    use crate::scan::{Observation, Reading};
    use std::collections::BTreeMap;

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

    fn base_scan(printers: Vec<Reading>, bluetooth: Vec<Reading>) -> Scan {
        Scan::from([
            (
                "os".into(),
                known(vec![row("26300", "Microsoft Windows 11 Pro", Some(true))]),
            ),
            (
                "gaming".into(),
                known(vec![row("gate", "clear", Some(false))]),
            ),
            ("printers".into(), known(printers)),
            ("bluetooth".into(), known(bluetooth)),
            (
                "services".into(),
                known(vec![
                    row(
                        "WSearch",
                        "startup=Auto; delayed=True; runtime=Running",
                        Some(true),
                    ),
                    row(
                        "Spooler",
                        "startup=Auto; delayed=False; runtime=Running",
                        Some(true),
                    ),
                    row(
                        "bthserv",
                        "startup=Manual; delayed=False; runtime=Stopped",
                        Some(true),
                    ),
                    row(
                        "BTAGService",
                        "startup=Manual; delayed=False; runtime=Stopped",
                        Some(true),
                    ),
                    row(
                        "WinDefend",
                        "startup=Auto; delayed=False; runtime=Running",
                        Some(true),
                    ),
                ]),
            ),
        ])
    }

    #[test]
    fn preserves_delayed_auto_and_runtime_and_enforces_capability_and_protected_gates() {
        let cat = catalog().unwrap();
        let with_hw = base_scan(
            vec![row("queue", "Microsoft Print to PDF", None)],
            vec![row("Bluetooth", "Bluetooth", Some(true))],
        );
        // Protected service permanently rejected
        assert!(ServiceModel::from_scan(&cat["svc.windefend"], &with_hw).is_err());
        // Spooler blocked when printer exists; bthserv blocked when Bluetooth exists
        assert!(ServiceModel::from_scan(&cat["svc.spooler"], &with_hw).is_err());
        assert!(ServiceModel::from_scan(&cat["svc.bthserv"], &with_hw).is_err());

        // WSearch preserves DelayedAutoStart=true + Running
        let mut wsearch = ServiceModel::from_scan(&cat["svc.wsearch"], &with_hw).unwrap();
        assert_eq!(
            wsearch.current(),
            ServiceState {
                start_mode: StartMode::Auto,
                delayed_auto: true,
                runtime: RuntimeState::Running,
            }
        );
        let orig_snap = wsearch.current().to_snapshot_string();
        let dis = wsearch.desired_state_for_toggle(false).to_snapshot_string();
        wsearch.apply(&Some(Value::Text(dis))).unwrap();
        assert!(!wsearch.current().is_enabled());
        // Exact rollback restores DelayedAuto=true + Running
        wsearch.apply(&Some(Value::Text(orig_snap))).unwrap();
        assert!(wsearch.current().delayed_auto);
        assert_eq!(wsearch.current().runtime, RuntimeState::Running);

        // Without printers/bluetooth, Spooler and Bluetooth services qualify with dependency check
        let no_hw = base_scan(vec![], vec![]);
        assert!(ServiceModel::from_scan(&cat["svc.spooler"], &no_hw).is_ok());

        // Disabling bthserv alone while BTAGService is active fails closed
        let mut bad_sel = Selection::new();
        bad_sel.insert("svc.bthserv".into(), false);
        assert!(plan_service_rehearsal(&cat, &no_hw, &bad_sel, &BTreeMap::new()).is_err());

        // Disabling both together succeeds and preserves dependency metadata
        bad_sel.insert("svc.btagservice".into(), false);
        let planned = plan_service_rehearsal(&cat, &no_hw, &bad_sel, &BTreeMap::new()).unwrap();
        assert_eq!(planned.len(), 2);
    }
}
