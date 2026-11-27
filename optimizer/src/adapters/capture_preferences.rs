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
    policy_blocked: bool,
    blocked: Option<String>,
}

fn parse_dword_detail(detail: &str) -> Option<u32> {
    let raw = detail.strip_prefix("DWord ")?.trim();
    if let Ok(signed) = raw.parse::<i32>() {
        return Some(signed as u32);
    }
    raw.parse::<u32>().ok()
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
                let value = parse_dword_detail(&r.detail)
                    .ok_or("Expected REG_DWORD / نوع القيمة غير مدعوم")?;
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
            policy_blocked: false,
            blocked: None,
        })
    }
    pub fn refresh(&mut self, result: Result<Self, String>) {
        match result {
            Ok(fresh) if fresh.owner != self.owner || fresh.target != self.target => {
                self.policy_blocked = false;
                self.blocked = Some(
                    "HKCU snapshot belongs to a different user or value / تغيّر نطاق مستخدم السجل أو القيمة"
                        .into(),
                );
            }
            Ok(mut fresh) => {
                if self.observed == fresh.observed {
                    fresh.current = self.current;
                }
                *self = fresh;
            }
            Err(reason) => {
                self.policy_blocked = reason.contains("Capture policy");
                self.blocked = Some(reason);
            }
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
        if self.policy_blocked {
            return AdapterRead::Observed {
                value: self.current.map(|v| Value::Integer(i64::from(v))),
                policy_controlled: true,
            };
        }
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
            Some(Value::Integer(v)) => Some(
                u32::try_from(*v)
                    .map_err(|_| "Outside REG_DWORD range / القيمة خارج نطاق REG_DWORD")?,
            ),
            _ => {
                return Err(
                    "Invalid capture snapshot type / نوع لقطة التفضيل غير صالح (مطلوب REG_DWORD أو غائب)"
                        .into(),
                )
            }
        };
        Ok(())
    }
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

    fn base_scan(sid: &str) -> Scan {
        Scan::from([
            (
                "os".into(),
                known(vec![row("26300", "Microsoft Windows 11 Pro", Some(true))]),
            ),
            (
                "gaming".into(),
                known(vec![row("gate", "clear", Some(false))]),
            ),
            ("capture-user".into(), known(vec![row("HKCU", sid, None)])),
            (
                "reg.allowgamedvr".into(),
                known(vec![row(POLICY, "Absent", None)]),
            ),
        ])
    }

    #[test]
    fn distinguishes_absent_from_dword_zero_and_parses_signed_and_unsigned_dword() {
        let cat = catalog().unwrap();
        let def = &cat["reg.gamedvr-enabled"];
        let sid = "S-1-5-21-101-202-303-1001";

        let mut s_absent = base_scan(sid);
        s_absent.insert(
            def.id.clone(),
            known(vec![row(&def.target, "Absent", None)]),
        );
        let c_absent = CaptureValue::from_scan(def, &s_absent).unwrap();
        assert_eq!(c_absent.current(), None);

        let mut s_zero = base_scan(sid);
        s_zero.insert(
            def.id.clone(),
            known(vec![row(&def.target, "DWord 0", Some(false))]),
        );
        let c_zero = CaptureValue::from_scan(def, &s_zero).unwrap();
        assert_eq!(c_zero.current(), Some(0));
        assert_ne!(c_absent.current(), c_zero.current());

        for detail in ["DWord -1", "DWord 4294967295"] {
            let mut s_max = base_scan(sid);
            s_max.insert(def.id.clone(), known(vec![row(&def.target, detail, None)]));
            let c_max = CaptureValue::from_scan(def, &s_max).unwrap();
            assert_eq!(c_max.current(), Some(u32::MAX));
        }
    }

    #[test]
    fn rejects_invalid_types_policies_incomplete_snapshots_and_user_mismatch() {
        let cat = catalog().unwrap();
        let def = &cat["reg.appcaptureenabled"];
        let sid = "S-1-5-21-101-202-303-1001";

        for bad_row in [
            known(vec![]),
            known(vec![row(&def.target, "QWord 1", None)]),
            known(vec![row(&def.target, "String 1", None)]),
            known(vec![row(&def.target, "Binary 01", None)]),
            known(vec![row(&def.target, "DWord 4294967296", None)]),
            known(vec![row(&def.target, "DWord -2147483649", None)]),
            known(vec![row(&def.target, "DWord 0", Some(true))]),
            known(vec![row(&def.target, "DWord 1", Some(false))]),
            known(vec![row(&def.target, "Absent", Some(false))]),
            known(vec![row("HKCU:\\Wrong|Value", "DWord 0", Some(false))]),
            Observation::empty(Status::Unavailable),
            Observation::empty(Status::AccessDenied),
        ] {
            let mut s = base_scan(sid);
            s.insert(def.id.clone(), bad_row);
            assert!(CaptureValue::from_scan(def, &s).is_err());
        }

        for bad_policy in [
            known(vec![]),
            known(vec![row(POLICY, "DWord 0", Some(false))]),
            known(vec![row(POLICY, "DWord 1", Some(true))]),
            known(vec![row(POLICY, "String 0", None)]),
            Observation::empty(Status::AccessDenied),
            Observation::empty(Status::Unavailable),
        ] {
            let mut s = base_scan(sid);
            s.insert("reg.allowgamedvr".into(), bad_policy);
            s.insert(
                def.id.clone(),
                known(vec![row(&def.target, "Absent", None)]),
            );
            assert!(CaptureValue::from_scan(def, &s).is_err());
        }

        let mut s_ok = base_scan(sid);
        s_ok.insert(
            def.id.clone(),
            known(vec![row(&def.target, "Absent", None)]),
        );
        let mut val = CaptureValue::from_scan(def, &s_ok).unwrap();
        assert!(val.apply(&Some(Value::Integer(-1))).is_err());
        assert!(val.apply(&Some(Value::Integer(4_294_967_296))).is_err());
        assert!(val.apply(&Some(Value::Bool(true))).is_err());
        assert!(val.apply(&Some(Value::Integer(1))).is_ok());

        let mut s_pol = s_ok.clone();
        s_pol.insert(
            "reg.allowgamedvr".into(),
            known(vec![row(POLICY, "DWord 0", Some(false))]),
        );
        val.refresh(CaptureValue::from_scan(def, &s_pol));
        assert!(val.check_scope().is_err());
        assert_eq!(
            val.read(),
            AdapterRead::Observed {
                value: Some(Value::Integer(1)),
                policy_controlled: true,
            }
        );

        let mut s_other = base_scan("S-1-5-21-101-202-303-1002");
        s_other.insert(
            def.id.clone(),
            known(vec![row(&def.target, "Absent", None)]),
        );
        val.refresh(CaptureValue::from_scan(def, &s_other));
        assert!(matches!(val.read(), AdapterRead::Error(_)));
    }
}
