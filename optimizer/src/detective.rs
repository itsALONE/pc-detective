use crate::{
    catalog::{Catalog, Category, Class, Copy, Definition, Scope, Source, VERSION},
    hardware::{detect, HardwareProfile},
    scan::{observe, Reading, Scan, Status},
};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum FindingKind {
    PolicyControlled,
    AccessDenied,
    UnsupportedEnvironment,
    MissingHardwareCapability,
    CustomPowerPlanActive,
    MultiInstanceTarget,
    ProtectedTargetObserved,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DetectiveFinding {
    pub id: String,
    pub category: Category,
    pub scope: Scope,
    pub class: Class,
    pub kind: FindingKind,
    pub observed_status: Status,
    pub evidence_source: String,
    pub evidence_url: &'static str,
    pub summary: Copy,
    pub observed_rows: Vec<Reading>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DetectiveReport {
    pub version: u16,
    pub zero_writes_performed: bool,
    pub hardware: HardwareProfile,
    pub total_definitions: usize,
    pub reference_definitions: usize,
    pub additional_definitions: usize,
    pub counts_by_class: BTreeMap<String, usize>,
    pub counts_by_status: BTreeMap<String, usize>,
    pub counts_by_scope: BTreeMap<String, usize>,
    pub findings: Vec<DetectiveFinding>,
}

fn evidence_source(d: &Definition) -> String {
    match d.source {
        Source::Service => format!("services:{}", d.target),
        Source::Task => format!("tasks:{}", d.target),
        Source::Adapter => format!("adapters:{}", d.target),
        Source::Registry => format!("registry:{}", d.target),
        Source::Tcp => format!("tcp:{}", d.target),
        Source::Startup => format!("startup:{}", d.target),
        Source::Fact => format!("fact:{}", d.target),
    }
}

/// Read-only Tweak Detective analysis using exclusively local scan evidence and catalog metadata.
pub fn investigate(catalog: &Catalog, scan: &Scan) -> DetectiveReport {
    let hardware = detect(scan);
    let mut counts_by_class = BTreeMap::new();
    let mut counts_by_status = BTreeMap::new();
    let mut counts_by_scope = BTreeMap::new();
    let mut findings = Vec::new();
    let mut reference_definitions = 0usize;
    let mut additional_definitions = 0usize;

    if let Some(power_obs) = scan.get("power").filter(|o| o.status == Status::Known) {
        if let Some(active) = power_obs.rows.iter().find(|r| r.enabled == Some(true)) {
            let is_standard = active
                .key
                .eq_ignore_ascii_case("381b4222-f694-41f0-9685-ff5bb260df2e")
                || active
                    .key
                    .eq_ignore_ascii_case("8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c")
                || active
                    .key
                    .eq_ignore_ascii_case("a1841308-3541-4fab-bc81-f71556f20b4a");
            if !is_standard {
                findings.push(DetectiveFinding {
                    id: "power.active-scheme".into(),
                    category: Category::Power,
                    scope: Scope::Machine,
                    class: Class::Informational,
                    kind: FindingKind::CustomPowerPlanActive,
                    observed_status: Status::Known,
                    evidence_source: "powercfg:/getactivescheme+/list".into(),
                    evidence_url: "https://learn.microsoft.com/windows-hardware/design/device-experiences/powercfg-command-line-options",
                    summary: Copy::new(
                        format!(
                            "A custom or OEM active power plan was detected ({}).",
                            active.detail
                        ),
                        format!(
                            "تم رصد خطة طاقة مخصصة أو من الشركة المصنّعة نشطة حالياً ({}).",
                            active.detail
                        ),
                    ),
                    observed_rows: vec![active.clone()],
                });
            }
        }
    }

    for d in catalog.values() {
        if d.reference {
            reference_definitions += 1;
        } else {
            additional_definitions += 1;
        }
        *counts_by_class.entry(format!("{:?}", d.class)).or_insert(0) += 1;
        *counts_by_scope.entry(format!("{:?}", d.scope)).or_insert(0) += 1;

        let obs = observe(d, scan);
        *counts_by_status
            .entry(format!("{:?}", obs.status))
            .or_insert(0) += 1;

        let src = evidence_source(d);
        match obs.status {
            Status::PolicyControlled => findings.push(DetectiveFinding {
                id: d.id.clone(),
                category: d.category,
                scope: d.scope,
                class: d.class,
                kind: FindingKind::PolicyControlled,
                observed_status: obs.status,
                evidence_source: src,
                evidence_url: d.evidence,
                summary: Copy::new(
                    format!(
                        "{} is controlled by a Windows policy and is kept read-only.",
                        d.name.en
                    ),
                    format!(
                        "الإعداد «{}» خاضع لسياسة ويندوز ويبقى للقراءة فقط.",
                        d.name.ar
                    ),
                ),
                observed_rows: obs.rows,
            }),
            Status::AccessDenied => findings.push(DetectiveFinding {
                id: d.id.clone(),
                category: d.category,
                scope: d.scope,
                class: d.class,
                kind: FindingKind::AccessDenied,
                observed_status: obs.status,
                evidence_source: src,
                evidence_url: d.evidence,
                summary: Copy::new(
                    format!(
                        "Windows denied standard-user read access for {}; no state was assumed.",
                        d.name.en
                    ),
                    format!(
                        "رفض ويندوز قراءة «{}» بصلاحية المستخدم القياسي ولم تُفترض حالته.",
                        d.name.ar
                    ),
                ),
                observed_rows: obs.rows,
            }),
            Status::Unsupported => findings.push(DetectiveFinding {
                id: d.id.clone(),
                category: d.category,
                scope: d.scope,
                class: d.class,
                kind: FindingKind::UnsupportedEnvironment,
                observed_status: obs.status,
                evidence_source: src,
                evidence_url: d.evidence,
                summary: Copy::new(
                    format!(
                        "{} is unsupported on this Windows build or missing required physical hardware.",
                        d.name.en
                    ),
                    format!(
                        "الخيار «{}» غير مدعوم على إصدار ويندوز الحالي أو يفتقد العتاد المطلوب.",
                        d.name.ar
                    ),
                ),
                observed_rows: obs.rows,
            }),
            Status::Known => {
                if let Some(cap) = &d.capability {
                    let cap_obs = scan.get(cap);
                    let cap_missing = match cap_obs {
                        Some(o) => o.status != Status::Known || o.rows.is_empty(),
                        None => false,
                    };
                    if cap_missing {
                        findings.push(DetectiveFinding {
                            id: d.id.clone(),
                            category: d.category,
                            scope: d.scope,
                            class: d.class,
                            kind: FindingKind::MissingHardwareCapability,
                            observed_status: obs.status,
                            evidence_source: format!("{src} + capability:{cap}"),
                            evidence_url: d.evidence,
                            summary: Copy::new(
                                format!(
                                    "{} exists in Windows, but required hardware or software capability '{cap}' was not detected.",
                                    d.name.en
                                ),
                                format!(
                                    "العنصر «{}» موجود في ويندوز لكن القدرة المطلوبة ({cap}) غير مرصودة على الجهاز.",
                                    d.name.ar
                                ),
                            ),
                            observed_rows: obs.rows.clone(),
                        });
                    }
                }
                if obs.rows.len() > 1 && d.source == Source::Service {
                    findings.push(DetectiveFinding {
                        id: d.id.clone(),
                        category: d.category,
                        scope: d.scope,
                        class: d.class,
                        kind: FindingKind::MultiInstanceTarget,
                        observed_status: obs.status,
                        evidence_source: src.clone(),
                        evidence_url: d.evidence,
                        summary: Copy::new(
                            format!(
                                "{} matched {} dynamic instances; an explicit target instance is required.",
                                d.name.en,
                                obs.rows.len()
                            ),
                            format!(
                                "طابق «{}» عدد {} مثيلات ديناميكية ويلزم تحديد المثيل بدقة.",
                                d.name.ar,
                                obs.rows.len()
                            ),
                        ),
                        observed_rows: obs.rows.clone(),
                    });
                }
                if d.class == Class::Protected {
                    findings.push(DetectiveFinding {
                        id: d.id.clone(),
                        category: d.category,
                        scope: d.scope,
                        class: d.class,
                        kind: FindingKind::ProtectedTargetObserved,
                        observed_status: obs.status,
                        evidence_source: src,
                        evidence_url: d.evidence,
                        summary: Copy::new(
                            format!(
                                "{} is classified as Protected and blocked from optimization plans.",
                                d.name.en
                            ),
                            format!(
                                "العنصر «{}» مصنّف كمحمي وممنوع من التعديل داخل خطط التحسين.",
                                d.name.ar
                            ),
                        ),
                        observed_rows: obs.rows,
                    });
                }
            }
            Status::Unavailable | Status::Unknown => {}
        }
    }

    DetectiveReport {
        version: VERSION,
        zero_writes_performed: true,
        hardware,
        total_definitions: catalog.len(),
        reference_definitions,
        additional_definitions,
        counts_by_class,
        counts_by_status,
        counts_by_scope,
        findings,
    }
}
