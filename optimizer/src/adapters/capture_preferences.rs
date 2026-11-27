//! In-memory rehearsals for two user capture preferences. Missing keys and unreadable
//! policies are never interpreted as missing values. No registry writer is linked here.
use crate::{
    catalog::{Definition, Scope, Source},
    scan::{gaming_clear, supported, Scan, Status},
};
use pcdx_recovery::{engine::AdapterRead, Value};

pub const POLICY: &str = r"HKLM:\SOFTWARE\Policies\Microsoft\Windows\GameDVR|AllowGameDVR";
pub fn target(id: &str) -> Option<&'static str> {
    match id {
        "reg.gamedvr-enabled" => Some(r"HKCU:\System\GameConfigStore|GameDVR_Enabled"),
        "reg.appcaptureenabled" => {
            Some(r"HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR|AppCaptureEnabled")
        }
        _ => None,
    }
}

pub fn candidate(id: &str) -> bool {
    target(id).is_some()
}

#[derive(Clone, Debug)]
pub struct CaptureValue {
    observed: Option<u32>,
    current: Option<u32>,
    owner: String,
    target: String,
    blocked: Option<String>,
}

impl CaptureValue {
    pub fn from_scan(def: &Definition, scan: &Scan) -> Result<Self, String> {
        if def.scope != Scope::User
            || def.source != Source::Registry
            || !target(&def.id).is_some_and(|t| t.eq_ignore_ascii_case(&def.target))
            || !supported(def, scan)
            || !gaming_clear(scan)
        {
            return Err(
                "Unsupported client or gaming gate active / إصدار غير مدعوم أو بوابة الألعاب نشطة"
                    .into(),
            );
        }
        if !scan
            .get("reg.allowgamedvr")
            .is_some_and(|p| p.status == Status::Known && matches!(p.rows.as_slice(),[r] if r.key.eq_ignore_ascii_case(POLICY) && r.detail=="Absent" && r.enabled.is_none()))
        {
            return Err(
                "Capture policy configured or unreadable / توجد سياسة تسجيل أو تعذرت قراءتها"
                    .into(),
            );
        }
        let data = scan
            .get(&def.id)
            .filter(|s| s.status == Status::Known)
            .ok_or("Capture key unavailable / تعذرت قراءة مفتاح التسجيل")?;
        let owner = scan
            .get("capture-user")
            .filter(|o| o.status == Status::Known)
            .and_then(|o| match o.rows.as_slice() {
                [r] if r.key == "HKCU"
                    && r.enabled.is_none()
                    && crate::worker::is_valid_interactive_user_sid(&r.detail) =>
                {
                    Some(r.detail.clone())
                }
                _ => None,
            })
            .ok_or("Unverified HKCU owner / هوية مستخدم السجل غير مؤكدة")?;
        let observed = match data.rows.as_slice() {
            [r] if r.key.eq_ignore_ascii_case(&def.target)
                && r.detail == "Absent"
                && r.enabled.is_none() =>
            {
                None
            }
            [r] if r.key.eq_ignore_ascii_case(&def.target) => {
                let value = r
                    .detail
                    .strip_prefix("DWord ")
                    .and_then(|v| v.parse::<i32>().ok())
                    .ok_or("Expected REG_DWORD / نوع القيمة غير مدعوم")?
                    as u32;
                let toggle = match value {
                    0 => Some(false),
                    1 => Some(true),
                    _ => None,
                };
                if r.enabled != toggle {
                    return Err("Conflicting capture observation / قراءات التسجيل متعارضة".into());
                }
                Some(value)
            }
            _ => return Err("Ambiguous capture value / تعذّر تحديد قيمة التسجيل".into()),
        };
        Ok(Self {
            observed,
            current: observed,
            owner,
            target: def.target.clone(),
            blocked: None,
        })
    }
    pub fn refresh(&mut self, result: Result<Self, String>) {
        match result {
            Ok(fresh) if fresh.owner!=self.owner || fresh.target!=self.target => self.blocked=Some("HKCU snapshot belongs to a different user or value / تغيّر نطاق مستخدم السجل أو القيمة".into()),
            Ok(mut fresh) => {
                if self.observed == fresh.observed {
                    fresh.current = self.current;
                }
                *self = fresh;
            }
            Err(reason) => self.blocked=Some(reason),
        }
    }
    pub fn owner(&self) -> &str {
        &self.owner
    }
    pub fn check_scope(&self) -> Result<(), String> {
        self.blocked.clone().map_or(Ok(()), Err)
    }
    pub fn current(&self) -> Option<u32> {
        self.current
    }
    pub fn read(&self) -> AdapterRead {
        if let Err(reason) = self.check_scope() {
            return AdapterRead::Error(reason);
        }
        AdapterRead::Observed {
            value: self.current.map(|v| Value::Integer(i64::from(v))),
            policy_controlled: false,
        }
    }
    pub fn apply(&mut self, value: &Option<Value>) -> Result<(), String> {
        self.check_scope()?;
        self.current = match value {
            None => None,
            Some(Value::Integer(v)) => Some(u32::try_from(*v).map_err(|_| "Outside DWORD range")?),
            _ => return Err("Invalid capture snapshot type".into()),
        };
        Ok(())
    }
}
