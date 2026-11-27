//! In-memory rehearsals for two user capture preferences. Missing keys and unreadable
//! policies are never interpreted as missing values. No registry writer is linked here.
use crate::{
    catalog::Definition,
    scan::{gaming_clear, supported, Scan, Status},
};
use pcdx_recovery::{engine::AdapterRead, Value};

pub fn candidate(id: &str) -> bool {
    matches!(id, "reg.gamedvr-enabled" | "reg.appcaptureenabled")
}

#[derive(Clone, Debug)]
pub struct CaptureValue {
    observed: Option<u32>,
    current: Option<u32>,
    qualified: bool,
}

impl CaptureValue {
    pub fn from_scan(def: &Definition, scan: &Scan) -> Result<Self, String> {
        if !candidate(&def.id) || !supported(def, scan) || !gaming_clear(scan) {
            return Err(
                "Unsupported client or gaming gate active / إصدار غير مدعوم أو بوابة الألعاب نشطة"
                    .into(),
            );
        }
        if !scan
            .get("reg.allowgamedvr")
            .is_some_and(|p| p.status == Status::Known && p.rows.is_empty())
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
        let observed = match data.rows.as_slice() {
            [] => None,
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
            qualified: true,
        })
    }
    pub fn refresh(&mut self, result: Result<Self, String>) {
        match result {
            Ok(mut fresh) => {
                if self.observed == fresh.observed {
                    fresh.current = self.current;
                }
                *self = fresh;
            }
            Err(_) => self.qualified = false,
        }
    }
    pub fn current(&self) -> Option<u32> {
        self.current
    }
    pub fn read(&self) -> AdapterRead {
        if !self.qualified {
            return AdapterRead::Error("Capture snapshot unavailable".into());
        }
        AdapterRead::Observed {
            value: self.current.map(|v| Value::Integer(i64::from(v))),
            policy_controlled: false,
        }
    }
    pub fn apply(&mut self, value: &Option<Value>) -> Result<(), String> {
        if !self.qualified {
            return Err("Capture snapshot unavailable".into());
        }
        self.current = match value {
            None => None,
            Some(Value::Integer(v)) => Some(u32::try_from(*v).map_err(|_| "Outside DWORD range")?),
            _ => return Err("Invalid capture snapshot type".into()),
        };
        Ok(())
    }
}
