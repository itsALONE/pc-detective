pub mod adapters;
pub mod catalog;
pub mod detective;
pub mod diagnostics;
pub mod hardware;
pub mod host_acceptance;
pub mod profiles;
#[cfg(windows)]
pub mod recovery_report;
pub mod scan;
pub mod worker;

use adapters::has_executable_adapter;
use catalog::{Catalog, Category, Class, Copy, Definition, Impact, Source, VERSION};
use pcdx_recovery::{
    crypto::sha256_hex, restore_point::RestorePointVerification, Change, ResourceId, Value,
};
use scan::{gaming_clear, observe, supported, Observation, Scan, Status};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub type Selection = BTreeMap<String, bool>;

#[derive(Debug, Serialize)]
pub struct DefaultNote {
    pub value: &'static str,
    pub scope: &'static str,
    pub source: &'static str,
}

#[derive(Debug, Serialize)]
pub struct Card<'a> {
    pub definition: &'a Definition,
    pub observed: Observation,
    pub desired: Option<bool>,
    pub documented_default: Option<DefaultNote>,
    pub last_recorded_change: Option<u64>,
    pub history: &'static str,
    pub advanced_expanded: bool,
}

#[derive(Default)]
pub struct Filter<'a> {
    pub category: Option<Category>,
    pub class: Option<Class>,
    pub status: Option<Status>,
    pub query: &'a str,
}

pub fn cards<'a>(
    catalog: &'a Catalog,
    s: &Scan,
    selected: &Selection,
    filter: &Filter,
) -> Vec<Card<'a>> {
    let query = filter.query.trim().to_lowercase();
    let mut result = Vec::new();
    for d in catalog.values() {
        let searchable = [
            &d.id,
            &d.target,
            &d.name.en,
            &d.name.ar,
            &d.explanation.en,
            &d.explanation.ar,
        ];
        if filter
            .category
            .is_some_and(|category| category != d.category)
            || filter.class.is_some_and(|class| class != d.class)
            || !searchable.iter().any(|v| v.to_lowercase().contains(&query))
        {
            continue;
        }
        let observed = observe(d, s);
        if filter
            .status
            .is_some_and(|status| status != observed.status)
        {
            continue;
        }
        let documented_default = match d.target.as_str() {
            "BluetoothUserService_*" => Some("Manual"),
            "WpnUserService_*" => Some("Automatic"),
            _ => None,
        }
        .map(|value| DefaultNote {
            value,
            scope: "Microsoft client template reference; edition-specific effective default unverified",
            source: "https://learn.microsoft.com/windows/application-management/per-user-services-in-windows",
        });
        let default_policy = d.id == "background.policy"
            && supported(d, s)
            && s.get("edition").is_some_and(|o| {
                o.rows.iter().any(|r| {
                    matches!(
                        r.key.as_str(),
                        "Professional" | "Enterprise" | "Education" | "IoTEnterprise"
                    )
                })
            });
        result.push(Card {
            definition: d,
            observed,
            desired: selected.get(&d.id).copied(),
            documented_default: if default_policy {
                Some(DefaultNote {
                    value: "0 (user control)",
                    scope: "Device Privacy CSP default; per-app policy can override",
                    source: "https://learn.microsoft.com/windows/client-management/mdm/policy-csp-privacy#letappsruninbackground",
                })
            } else {
                documented_default
            },
            last_recorded_change: None,
            history: "Unknown origin; Phase 3 live host writes remain disabled until VM acceptance",
            advanced_expanded: false,
        });
    }
    result
}

/// Distinct multi-stage execution readiness state.
///
/// A conflict-free Dry Run plan NEVER advances beyond `DryRunValidOnly` on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecutionReadiness {
    /// Plan has blockers, unknown states, protected/conditional/non-adapted targets,
    /// active gaming, or produces zero changes.
    Blocked,
    /// Dry Run plan has zero blockers and every item is supported, eligible, and backed by an
    /// allowlisted adapter, but NO verified recovery checkpoint or execution authorization exists yet.
    DryRunValidOnly,
    /// Valid eligible plan plus a verified Windows System Restore checkpoint exist, awaiting
    /// explicit user and elevated worker UAC authorization.
    CheckpointVerifiedAwaitingAuthorization,
    /// Valid eligible plan + verified recovery checkpoint + explicit authorization satisfied.
    AuthorizedExecutable,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct PlannedItem {
    pub resource: ResourceId,
    pub desired: Value,
    pub observed: Observation,
    pub adapter: &'static str,
    pub conditional: bool,
    pub executable_adapter_available: bool,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Issue {
    pub id: String,
    pub reason: String,
    pub reason_ar: String,
}

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct DryRunPrerequisites {
    pub gaming_gate_clear: bool,
    pub restore_point_required: bool,
    pub original_snapshot_required: bool,
    /// Whether any selected tweak itself targets machine-scoped administrator settings.
    pub elevation_required: bool,
    /// Whether creating the mandatory verified Windows System Restore checkpoint requires UAC.
    pub restore_point_elevation_required: bool,
    pub reapproval_required_on_change: bool,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct Preview {
    pub version: u16,
    pub dry_run: bool,
    /// True only when Dry Run produced at least one planned item with zero blockers.
    pub dry_run_valid: bool,
    /// True only when all planned items are Eligible (non-conditional) and backed by an allowlisted adapter.
    pub all_items_eligible: bool,
    /// Always `false` during Dry Run; becomes true only after verified restore point + original snapshot capture.
    pub recovery_checkpoint_verified: bool,
    /// Always `false` during Dry Run; becomes true only after verified checkpoint AND explicit UAC/worker authorization.
    pub authorized_for_execution: bool,
    /// Explicit multi-stage readiness classification (never `AuthorizedExecutable` from Dry Run alone).
    pub readiness: ExecutionReadiness,
    /// Deterministic SHA-256 hex digest binding this plan to its catalog version, selection, items, and observed basis.
    pub plan_digest: String,
    pub selected: Selection,
    pub items: Vec<PlannedItem>,
    pub issues: Vec<Issue>,
    pub impact: Impact,
    pub prerequisites: DryRunPrerequisites,
    pub warnings: Vec<Copy>,
    pub basis: BTreeMap<String, Observation>,
}

impl Preview {
    pub fn stale(&self, c: &Catalog, s: &Scan, selected: &Selection) -> bool {
        preview(c, s, selected) != *self
    }

    /// Evaluate the exact readiness stage given an optional verified restore point checkpoint
    /// and explicit user + elevated worker authorization.
    pub fn evaluate_authorization(
        &self,
        checkpoint: Option<&RestorePointVerification>,
        explicitly_authorized: bool,
    ) -> ExecutionReadiness {
        if !self.dry_run_valid || !self.all_items_eligible {
            return ExecutionReadiness::Blocked;
        }
        let checkpoint_ok = checkpoint.is_some_and(RestorePointVerification::is_valid);
        if !checkpoint_ok {
            return ExecutionReadiness::DryRunValidOnly;
        }
        if !explicitly_authorized {
            return ExecutionReadiness::CheckpointVerifiedAwaitingAuthorization;
        }
        ExecutionReadiness::AuthorizedExecutable
    }

    /// Convert an unblocked, eligible Dry Run preview into `pcdx_recovery::Change` items
    /// ordered topologically (prerequisites before dependants). Performs zero Windows writes.
    pub fn to_recovery_changes(&self, c: &Catalog) -> Result<Vec<Change>, String> {
        if !self.issues.is_empty() {
            return Err("cannot export blocked preview to recovery changes".into());
        }
        if self.items.is_empty() {
            return Err("preview contains no planned changes".into());
        }
        if self.items.iter().any(|item| item.conditional) {
            return Err("conditional items require qualification before recovery export".into());
        }
        if !self.all_items_eligible {
            return Err("one or more planned items lack a verified executable adapter".into());
        }
        catalog::validate_graph(c)?;
        let by_id: BTreeMap<&str, &PlannedItem> = self
            .items
            .iter()
            .filter_map(|item| {
                c.get_key_value(item.resource.as_str())
                    .map(|(key, _)| (key.as_str(), item))
            })
            .collect();
        if by_id.len() != self.items.len() {
            return Err("planned item is missing from catalog".into());
        }
        fn visit<'a>(
            id: &'a str,
            c: &'a Catalog,
            by_id: &BTreeMap<&'a str, &'a PlannedItem>,
            seen: &mut BTreeSet<&'a str>,
            order: &mut Vec<&'a str>,
        ) {
            if !seen.insert(id) {
                return;
            }
            if let Some(def) = c.get(id) {
                for dep in &def.requires {
                    if by_id.contains_key(dep.as_str()) {
                        visit(dep, c, by_id, seen, order);
                    }
                }
            }
            order.push(id);
        }
        let mut seen = BTreeSet::new();
        let mut order = Vec::with_capacity(by_id.len());
        for &id in by_id.keys() {
            visit(id, c, &by_id, &mut seen, &mut order);
        }
        let mut changes = Vec::with_capacity(order.len());
        for id in order {
            let item = by_id[id];
            let def = &c[id];
            let mut requires = Vec::new();
            for dep in &def.requires {
                if by_id.contains_key(dep.as_str()) {
                    requires.push(ResourceId::new(dep).map_err(|e| e.to_string())?);
                }
            }
            changes.push(Change {
                id: item.resource.clone(),
                desired: Some(item.desired.clone()),
                requires,
            });
        }
        Ok(changes)
    }
}

fn compute_plan_digest(p: &Preview) -> String {
    let canonical = serde_json::json!({
        "version": p.version,
        "selected": &p.selected,
        "items": &p.items,
        "issues": &p.issues,
        "impact": &p.impact,
        "basis": &p.basis,
    });
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    let mut preimage = Vec::with_capacity(bytes.len() + 16);
    preimage.extend_from_slice(b"PCDX_PLAN_V1:");
    preimage.extend_from_slice(&bytes);
    sha256_hex(&preimage)
}

pub fn preview(c: &Catalog, s: &Scan, selected: &Selection) -> Preview {
    let mut p = Preview {
        version: VERSION,
        dry_run: true,
        dry_run_valid: false,
        all_items_eligible: false,
        recovery_checkpoint_verified: false,
        authorized_for_execution: false,
        readiness: ExecutionReadiness::Blocked,
        plan_digest: String::new(),
        selected: selected.clone(),
        items: vec![],
        issues: vec![],
        impact: Impact::default(),
        prerequisites: DryRunPrerequisites {
            gaming_gate_clear: gaming_clear(s),
            restore_point_required: false,
            original_snapshot_required: false,
            elevation_required: false,
            restore_point_elevation_required: false,
            reapproval_required_on_change: true,
        },
        warnings: vec![],
        basis: BTreeMap::new(),
    };
    for key in ["os", "edition", "gaming"] {
        if let Some(v) = s.get(key) {
            p.basis.insert(key.into(), v.clone());
        }
    }
    let mut issues = vec![];
    let mut block = |id: &str, reason: &str| {
        issues.push(Issue {
            id: id.into(),
            reason: reason.into(),
            reason_ar: match reason {
                "gaming active or unverified" => "اللعب نشط أو تعذّر التحقق من حالته.",
                "unknown catalog id" => "معرّف الخيار غير معروف.",
                "read-only target" => "هذا الخيار مخصص للقراءة.",
                "unverified Windows client build" => "إصدار ويندوز غير مدعوم أو تعذر التحقق منه.",
                "requires a specific instance or typed non-binary value" => {
                    "يحتاج الخيار إلى تحديد مورد بعينه أو اختيار قيمة من عدة قيم."
                }
                "capability absent or unverified" => "قدرة الجهاز المطلوبة غير متاحة أو لم تُتحقق.",
                "hardware, dependencies or policy require qualification" => {
                    "تحتاج توافقية العتاد والتبعيات والسياسة إلى تحقق إضافي."
                }
                "enabling requires an exact startup mode" => {
                    "يتطلب التفعيل تحديد نوع بدء تشغيل الخدمة."
                }
                "choose an explicit alternative power plan" => "يتطلب تعطيل الخطة تحديد خطة بديلة.",
                "no verified executable adapter available in current phase" => {
                    "لا يتوفر محوّل تنفيذ موثّق لهذا الخيار في المرحلة الحالية."
                }
                "PolicyControlled" => "تتحكم سياسة الجهاز في هذا الإعداد.",
                "AccessDenied" => "رفض ويندوز قراءة هذا الإعداد.",
                "Unavailable" => "لم يظهر المورد ضمن العناصر المتاحة للقراءة.",
                "Unsupported" => "هذا الإعداد غير مدعوم.",
                "Unknown" => "تعذرت معرفة الحالة الفعلية.",
                text if text.starts_with("requires enabled:") => {
                    "يجب أن تكون التبعية المطلوبة مفعّلة."
                }
                text if text.starts_with("conflict") => "توجد خيارات متعارضة أو تعذّر تحديد حالتها.",
                _ => "تعذّر التحقق من هوية الخيار أو تبعياته.",
            }
            .into(),
        })
    };
    if !gaming_clear(s) {
        block("*", "gaming active or unverified")
    }
    if let Err(e) = catalog::validate_graph(c) {
        block("*", &e)
    }
    for (id, on) in selected {
        let Some(d) = c.get(id) else {
            block(id, "unknown catalog id");
            continue;
        };
        let state = observe(d, s);
        p.basis.insert(id.clone(), state.clone());
        if matches!(d.class, Class::Protected | Class::Informational) {
            block(id, "read-only target");
            continue;
        }
        if !supported(d, s) {
            block(id, "unverified Windows client build");
            continue;
        }
        if state.status != Status::Known {
            block(id, &format!("{:?}", state.status));
            continue;
        }
        let Some(current) = state.toggle() else {
            block(id, "requires a specific instance or typed non-binary value");
            continue;
        };
        if current == *on {
            continue;
        }
        if let Some(cap) = &d.capability {
            let sensor = s
                .get(cap)
                .cloned()
                .unwrap_or_else(|| Observation::empty(Status::Unknown));
            if sensor.status != Status::Known || sensor.rows.is_empty() {
                block(id, "capability absent or unverified")
            }
            p.basis.insert(cap.clone(), sensor);
        }
        if d.class == Class::Conditional {
            block(id, "hardware, dependencies or policy require qualification")
        }
        if d.source == Source::Service && *on {
            block(id, "enabling requires an exact startup mode")
        }
        let disabling_without_alt = match d.id.as_str() {
            "power.balanced" if !*on => selected.get("power.performance") != Some(&true),
            "power.performance" if !*on => selected.get("power.balanced") != Some(&true),
            _ => false,
        };
        if disabling_without_alt {
            block(id, "choose an explicit alternative power plan")
        }
        let adapter_available = has_executable_adapter(id);
        if d.class == Class::Eligible && !adapter_available {
            block(
                id,
                "no verified executable adapter available in current phase",
            );
        }
        let Ok(resource) = ResourceId::new(id) else {
            block(id, "invalid recovery identity");
            continue;
        };
        p.impact.include(&d.impact);
        p.items.push(PlannedItem {
            resource,
            desired: Value::Bool(*on),
            observed: state,
            adapter: d.recovery,
            conditional: d.class == Class::Conditional,
            executable_adapter_available: adapter_available,
        });
    }
    // An enabled dependent needs an enabled prerequisite, including dependants outside the selection.
    for (id, d) in c {
        for (other, conflict) in d
            .requires
            .iter()
            .map(|s| (s, false))
            .chain(d.conflicts.iter().map(|s| (s, true)))
        {
            if !selected.contains_key(id) && !selected.contains_key(other) {
                continue;
            }
            let mut effective = |key: &str| -> Option<bool> {
                let state = observe(c.get(key)?, s);
                let actual = if state.status == Status::Unavailable {
                    Some(false)
                } else {
                    state.toggle()
                };
                p.basis.insert(key.into(), state);
                selected.get(key).copied().or(actual)
            };
            let a = effective(id);
            let b = effective(other);
            if a != Some(false)
                && if conflict {
                    b != Some(false)
                } else {
                    b != Some(true)
                }
            {
                block(
                    id,
                    &format!(
                        "{} {other}",
                        if conflict {
                            "conflict or unknown state:"
                        } else {
                            "requires enabled:"
                        }
                    ),
                )
            }
        }
    }
    p.issues = issues;
    p.dry_run_valid = p.issues.is_empty() && !p.items.is_empty();
    p.all_items_eligible = !p.items.is_empty()
        && p.items
            .iter()
            .all(|item| !item.conditional && item.executable_adapter_available);
    // Dry Run NEVER creates a recovery checkpoint and NEVER authorizes execution.
    p.recovery_checkpoint_verified = false;
    p.authorized_for_execution = false;
    p.readiness = p.evaluate_authorization(None, false);

    p.prerequisites.restore_point_required = !p.items.is_empty();
    p.prerequisites.original_snapshot_required = !p.items.is_empty();
    p.prerequisites.elevation_required = p.impact.admin;
    p.prerequisites.restore_point_elevation_required = !p.items.is_empty();
    if p.impact.admin {
        p.warnings.push(Copy::new(
            "Administrator approval (UAC) will be required when execution is enabled in a later phase.",
            "سيتطلب التنفيذ الفعلي موافقة المسؤول (UAC) عند تفعيل المحوّلات في مرحلة لاحقة.",
        ));
    }
    if p.impact.restart {
        p.warnings.push(Copy::new(
            "A Windows restart is required for one or more selected items to take full effect.",
            "يتطلب واحد أو أكثر من الخيارات المحددة إعادة تشغيل ويندوز ليصبح سارياً بالكامل.",
        ));
    }
    if p.impact.sign_out {
        p.warnings.push(Copy::new(
            "Signing out and back in is required for user-scoped changes to take effect.",
            "يتطلب تطبيق تغييرات نطاق المستخدم تسجيل الخروج ثم الدخول مجدداً.",
        ));
    }
    if p.impact.network {
        p.warnings.push(Copy::new(
            "Network connectivity may briefly disconnect while network settings are changed.",
            "قد ينقطع الاتصال بالشبكة مؤقتاً أثناء تعديل إعدادات الشبكة.",
        ));
    }
    if p.items.iter().any(|item| item.conditional) {
        p.warnings.push(Copy::new(
            "Conditional targets require hardware, dependency, and policy qualification before real execution.",
            "تتطلب العناصر المشروطة التحقق الكامل من العتاد والتبعيات والسياسة قبل أي تنفيذ فعلي.",
        ));
    }
    p.warnings.push(Copy::new(
        "Dry Run preview only: zero Windows settings were modified; no restore point or execution authorization has occurred.",
        "معاينة تجريبية فقط (Dry Run): لم يتم تعديل أي إعداد في ويندوز ولم تُنشأ نقطة استعادة أو تفويض تنفيذ بعد.",
    ));
    p.plan_digest = compute_plan_digest(&p);
    p
}
