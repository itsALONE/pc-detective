use pcdx_recovery::ResourceId;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Category {
    Services,
    Tasks,
    Network,
    Power,
    CPU,
    Storage,
    Gaming,
    Privacy,
    Updates,
    Startup,
    Background,
    GPU,
    Memory,
    Features,
    Visual,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Source {
    Service,
    Task,
    Registry,
    Adapter,
    Tcp,
    Fact,
    Startup,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Scope {
    User,
    Machine,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Class {
    Eligible,
    Conditional,
    Informational,
    Protected,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Risk {
    Low,
    Moderate,
    High,
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Impact {
    pub admin: bool,
    pub restart: bool,
    pub sign_out: bool,
    pub network: bool,
}
impl Impact {
    pub fn include(&mut self, rhs: &Self) {
        self.admin |= rhs.admin;
        self.restart |= rhs.restart;
        self.sign_out |= rhs.sign_out;
        self.network |= rhs.network;
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Copy {
    pub en: String,
    pub ar: String,
}
impl Copy {
    pub fn new(en: impl Into<String>, ar: impl Into<String>) -> Self {
        Self {
            en: en.into(),
            ar: ar.into(),
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Definition {
    pub id: String,
    pub category: Category,
    pub source: Source,
    pub scope: Scope,
    pub target: String,
    pub class: Class,
    pub name: Copy,
    pub explanation: Copy,
    pub recommendation: Copy,
    pub risk: Risk,
    pub impact: Impact,
    pub capability: Option<String>,
    pub requires: Vec<String>,
    pub conflicts: Vec<String>,
    pub recovery: &'static str,
    pub evidence: &'static str,
    pub reference: bool,
    pub min_build: u32,
    pub max_build: u32,
}
pub const VERSION: u16 = 1;
pub type Catalog = BTreeMap<String, Definition>;
fn split_ids(s: &str) -> Vec<String> {
    s.split(',')
        .filter(|x| *x != "-")
        .map(String::from)
        .collect()
}
pub fn catalog() -> Result<Catalog, String> {
    let mut out = Catalog::new();
    for line in include_str!("../catalog.tsv")
        .lines()
        .filter(|l| !l.starts_with('#'))
    {
        let parts: Vec<_> = line.split('\t').collect();
        let [id, cat, source, target, class, en, ar, flags, cap, requires, conflicts] =
            parts.as_slice()
        else {
            return Err(format!("invalid catalog row: {line}"));
        };
        ResourceId::new(id).map_err(|e| e.to_string())?;
        let category = serde_json::from_value((*cat).into()).map_err(|e| e.to_string())?;
        let source = serde_json::from_value((*source).into()).map_err(|e| e.to_string())?;
        let class = match *class {
            "E" => Class::Eligible,
            "C" => Class::Conditional,
            "I" => Class::Informational,
            "P" => Class::Protected,
            _ => return Err(format!("invalid class: {id}")),
        };
        let impact = Impact {
            admin: flags.contains('A'),
            restart: flags.contains('R'),
            sign_out: flags.contains('S'),
            network: flags.contains('N'),
        };
        let reference = matches!(
            id.split('.').next(),
            Some("svc" | "task" | "nic" | "reg" | "tcp")
        );
        let (adapter,doc)=match source {
            Source::Service=>("service startup configuration","https://learn.microsoft.com/windows/win32/services/service-configuration"),
            Source::Task=>("task enabled flag","https://learn.microsoft.com/windows/win32/taskschd/registeredtask-enabled"),
            Source::Registry|Source::Tcp=>("typed registry value or absence","https://learn.microsoft.com/windows/win32/sysinfo/registry-value-types"),
            Source::Adapter=>("per-interface driver property","https://learn.microsoft.com/powershell/module/netadapter/get-netadapteradvancedproperty"),
            Source::Startup=>("user startup registration","https://learn.microsoft.com/windows/win32/setupapi/run-and-runonce-registry-keys"),
            Source::Fact=>match *target {
                "animation"=>("user animation setting","https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-systemparametersinfow"),
                "balanced"|"performance"|"cpu-limit"=>("power scheme and AC/DC values","https://learn.microsoft.com/windows-hardware/design/device-experiences/powercfg-command-line-options"),
                "rss"=>("per-adapter RSS configuration","https://learn.microsoft.com/powershell/module/netadapter/get-netadapterrss"),
                "xps"=>("feature state and payload","https://learn.microsoft.com/windows/win32/cimwin32prov/win32-optionalfeature"),
                "trim"=>("per-filesystem setting","https://learn.microsoft.com/windows-server/administration/windows-commands/fsutil-behavior"),
                "pagefile"=>("memory configuration","https://learn.microsoft.com/windows/win32/cimwin32prov/win32-computersystem"),
                _=>("GPU preference","https://support.microsoft.com/windows/optimizations-for-windowed-games-in-windows-11-3f006843-2c7e-4ed0-9a5e-f9389e535952")
            },
        };
        let scope = if source == Source::Startup
            || target.starts_with("HKCU:")
            || matches!(*target, "animation" | "gpu-prefs")
            || (source == Source::Service && target.ends_with("_*"))
        {
            Scope::User
        } else {
            Scope::Machine
        };
        let explanation = match source {
            Source::Task => Copy::new(
                format!("Schedules Windows task: {en}."),
                format!("تحدد موعد تنفيذ مهمة «{ar}»."),
            ),
            Source::Service => Copy::new(
                format!("Controls startup of the Windows service for {en}."),
                format!("يحدد بدء تشغيل الخدمة المسؤولة عن {ar}."),
            ),
            Source::Adapter => Copy::new(
                format!("Reports the driver's {en} option for each matching adapter."),
                format!("يعرض خيار {ar} كما يوفره تعريف كل محوّل."),
            ),
            _ => Copy::new(
                format!("Shows the local setting for {en}."),
                format!("يعرض الإعداد المحلي الخاص بخيار {ar}."),
            ),
        };
        let recommendation = match class {
            Class::Protected => Copy::new(
                "Keep the configuration managed by Windows or your administrator.",
                "اترك إدارة هذا الإعداد لويندوز أو لمسؤول الجهاز.",
            ),
            Class::Informational => Copy::new(
                "Use this reading to investigate a specific symptom.",
                "راجع هذه القراءة عند تشخيص مشكلة مرتبطة بها.",
            ),
            Class::Conditional => Copy::new(
                format!("Keep this available if you use {en}."),
                format!("أبقِ الخيار متاحاً إذا كنت تستخدم {ar}."),
            ),
            Class::Eligible => Copy::new(
                "Enable for motion cues or disable if you prefer less motion.",
                "فعّل الحركة لتتبّع النوافذ بصرياً أو عطّلها إذا كنت تفضل تقليل الحركة.",
            ),
        };
        let mut d = Definition {
            id: id.to_string(),
            category,
            source,
            scope,
            target: target.to_string(),
            class,
            name: Copy::new(*en, *ar),
            explanation,
            recommendation,
            risk: if pcdx_recovery::real_adapters::is_sensitive_security_tweak(id)
                || class == Class::Protected
            {
                Risk::High
            } else {
                match class {
                    Class::Protected => Risk::High,
                    Class::Eligible => Risk::Low,
                    _ => Risk::Moderate,
                }
            },
            impact,
            capability: (*cap != "-").then(|| cap.to_string()),
            requires: split_ids(requires),
            conflicts: split_ids(conflicts),
            recovery: adapter,
            evidence: match *id {
                "background.policy"=>"https://learn.microsoft.com/windows/client-management/mdm/policy-csp-privacy#letappsruninbackground",
                "reg.allowtelemetry"=>"https://learn.microsoft.com/windows/client-management/mdm/policy-csp-system#allowtelemetry",
                "reg.allowgamedvr"=>"https://learn.microsoft.com/windows/client-management/mdm/policy-csp-applicationmanagement#allowgamedvr",
                "reg.excludewudriversinqualityupdate"=>"https://learn.microsoft.com/windows/client-management/mdm/policy-csp-update#excludewudriversinqualityupdate",
                "svc.bluetoothuserservice"|"svc.wpnuserservice"=>"https://learn.microsoft.com/windows/application-management/per-user-services-in-windows",
                "nic.jumbo-packet"|"nic.interrupt-moderation"=>"https://learn.microsoft.com/windows-hardware/drivers/network/performance-in-network-adapters",
                _=>doc,
            },
            reference,
            min_build: 19045,
            max_build: 29999,
        };
        if *id == "svc.spooler" {
            d.explanation = Copy::new(
                "Manages printers and print jobs.",
                "تدير الطابعات ومهام الطباعة.",
            );
            d.recommendation = Copy::new(
                "Keep it enabled for printing, including printing to PDF.",
                "أبقِها مفعّلة إذا كنت تطبع على الورق أو إلى PDF.",
            );
        }
        if out.insert(d.id.clone(), d).is_some() {
            return Err(format!("duplicate id {id}"));
        }
    }
    for line in include_str!("../copy.tsv")
        .lines()
        .filter(|l| !l.starts_with('#'))
    {
        let fields: Vec<_> = line.split('|').collect();
        let [id, en, ar, rec_en, rec_ar] = fields.as_slice() else {
            return Err("invalid bilingual description".into());
        };
        let d = out
            .get_mut(*id)
            .ok_or_else(|| format!("unknown copy id {id}"))?;
        d.explanation = Copy::new(*en, *ar);
        d.recommendation = Copy::new(*rec_en, *rec_ar);
    }
    validate_graph(&out)?;
    Ok(out)
}
pub fn validate_graph(c: &Catalog) -> Result<(), String> {
    fn visit<'a>(
        id: &'a str,
        c: &'a Catalog,
        stack: &mut BTreeSet<&'a str>,
        done: &mut BTreeSet<&'a str>,
    ) -> Result<(), String> {
        if done.contains(id) {
            return Ok(());
        }
        if !stack.insert(id) {
            return Err(format!("dependency cycle at {id}"));
        }
        let d = c
            .get(id)
            .ok_or_else(|| format!("unknown dependency {id}"))?;
        for conflict in &d.conflicts {
            if conflict == id || !c.contains_key(conflict) {
                return Err(format!("invalid conflict {conflict}"));
            }
        }
        for dep in &d.requires {
            visit(dep, c, stack, done)?;
        }
        stack.remove(id);
        done.insert(id);
        Ok(())
    }
    let mut done = BTreeSet::new();
    for id in c.keys() {
        visit(id, c, &mut BTreeSet::new(), &mut done)?
    }
    Ok(())
}
