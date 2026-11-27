//! In-memory simulations for two low-risk, individually reversible HKCU user preferences:
//! - `privacy.advertising` (`HKCU:\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo|Enabled`, REG_DWORD)
//! - `startup.pcdx` (`HKCU:\Software\Microsoft\Windows\CurrentVersion\Run|PCDetectiveX`, REG_SZ, self-owned only)
//!
//! Safety invariants:
//! - Read-only detection & isolated in-memory simulation ONLY; zero registry writers are linked here.
//! - Distinguishes `Absent` from `DWORD 0` / custom DWORDs and preserves exact original `REG_SZ` paths.
//! - Bound strictly to verified interactive `capture-user` HKCU SID (rejects cross-user mismatch).
//! - Rejects configured/unreadable Group Policy (`DisabledByGroupPolicy`), unsupported builds,
//!   active gaming gate, non-matching value kinds, and unsafe command strings.

use crate::{
    catalog::{Definition, Scope, Source},
    scan::{gaming_clear, supported, Scan, Status},
};
use pcdx_recovery::{engine::AdapterRead, Value};

pub const ADVERTISING_ID: &str = "privacy.advertising";
pub const ADVERTISING_TARGET: &str =
    r"HKCU:\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo|Enabled";
pub const ADVERTISING_POLICY_SCAN_KEY: &str = "privacy.advertising.policy";
pub const ADVERTISING_POLICY: &str =
    r"HKLM:\SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo|DisabledByGroupPolicy";

pub const STARTUP_PCDX_ID: &str = "startup.pcdx";
pub const STARTUP_PCDX_DETAIL_SCAN_KEY: &str = "startup.pcdx.detail";
pub const STARTUP_PCDX_TARGET: &str =
    r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Run|PCDetectiveX";
pub const DEFAULT_SIMULATED_STARTUP_PATH: &str =
    r#""C:\Program Files\PC Detective X\pc-detective-x.exe" --minimized"#;

pub fn is_candidate(id: &str) -> bool {
    matches!(id, ADVERTISING_ID | STARTUP_PCDX_ID)
}

fn parse_dword_detail(detail: &str) -> Option<u32> {
    let raw = detail.strip_prefix("DWord ")?.trim();
    if let Ok(signed) = raw.parse::<i32>() {
        return Some(signed as u32);
    }
    raw.parse::<u32>().ok()
}

fn verified_hkcu_owner(scan: &Scan) -> Result<String, String> {
    scan.get("capture-user")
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
        .ok_or_else(|| "Unverified HKCU owner / هوية مستخدم السجل غير مؤكدة".into())
}

fn is_safe_startup_command(cmd: &str) -> bool {
    let trimmed = cmd.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return false;
    }
    // Reject shell metacharacters, control characters, path traversal, or script/LOLBin wrappers.
    if trimmed
        .chars()
        .any(|c| c.is_control() || matches!(c, '&' | '|' | ';' | '>' | '<' | '`' | '$'))
        || trimmed.contains("..")
    {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    for forbidden in [
        "cmd.exe",
        "powershell",
        "pwsh",
        "wscript",
        "cscript",
        "mshta",
        "rundll32",
        "regsvr32",
        "certutil",
    ] {
        if lower.contains(forbidden) {
            return false;
        }
    }
    lower.contains("pc-detective-x.exe")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UserPrefKind {
    AdvertisingDword {
        observed: Option<u32>,
        current: Option<u32>,
    },
    StartupString {
        observed: Option<String>,
        current: Option<String>,
    },
}

#[derive(Clone, Debug)]
pub struct UserPreferenceModel {
    id: String,
    owner: String,
    kind: UserPrefKind,
    policy_blocked: bool,
    blocked: Option<String>,
}

impl UserPreferenceModel {
    pub fn from_scan(def: &Definition, scan: &Scan) -> Result<Self, String> {
        if def.scope != Scope::User || !supported(def, scan) || !gaming_clear(scan) {
            return Err(
                "Unsupported client or gaming gate active / إصدار غير مدعوم أو بوابة الألعاب نشطة"
                    .into(),
            );
        }
        let owner = verified_hkcu_owner(scan)?;
        match def.id.as_str() {
            ADVERTISING_ID => {
                if def.source != Source::Registry
                    || !def.target.eq_ignore_ascii_case(ADVERTISING_TARGET)
                {
                    return Err("Unexpected Advertising ID definition / تعريف غير مطابق".into());
                }
                if !scan.get(ADVERTISING_POLICY_SCAN_KEY).is_some_and(|p| {
                    p.status == Status::Known
                        && matches!(
                            p.rows.as_slice(),
                            [r] if r.key.eq_ignore_ascii_case(ADVERTISING_POLICY)
                                && r.detail == "Absent"
                                && r.enabled.is_none()
                        )
                }) {
                    return Err(
                        "Advertising ID policy configured or unreadable / توجد سياسة لمعرّف الإعلانات أو تعذرت قراءتها"
                            .into(),
                    );
                }
                let data = scan
                    .get(ADVERTISING_ID)
                    .filter(|s| s.status == Status::Known)
                    .ok_or("Advertising ID key unavailable / تعذرت قراءة مفتاح معرّف الإعلانات")?;
                let observed = match data.rows.as_slice() {
                    [r] if r.key.eq_ignore_ascii_case(ADVERTISING_TARGET)
                        && r.detail == "Absent"
                        && r.enabled.is_none() =>
                    {
                        None
                    }
                    [r] if r.key.eq_ignore_ascii_case(ADVERTISING_TARGET) => {
                        let v = parse_dword_detail(&r.detail)
                            .ok_or("Expected REG_DWORD / نوع القيمة غير مدعوم")?;
                        let toggle = match v {
                            0 => Some(false),
                            1 => Some(true),
                            _ => None,
                        };
                        if r.enabled != toggle {
                            return Err(
                                "Conflicting Advertising ID observation / قراءات معرّف الإعلانات متعارضة"
                                    .into(),
                            );
                        }
                        Some(v)
                    }
                    _ => {
                        return Err(
                            "Ambiguous Advertising ID value / تعذّر تحديد قيمة معرّف الإعلانات".into(),
                        )
                    }
                };
                Ok(Self {
                    id: def.id.clone(),
                    owner,
                    kind: UserPrefKind::AdvertisingDword {
                        observed,
                        current: observed,
                    },
                    policy_blocked: false,
                    blocked: None,
                })
            }
            STARTUP_PCDX_ID => {
                if def.source != Source::Startup || def.target != "PCDetectiveX" {
                    return Err(
                        "Unexpected startup definition / تعريف بدء التشغيل غير مطابق".into(),
                    );
                }
                let detail_obs = scan
                    .get(STARTUP_PCDX_DETAIL_SCAN_KEY)
                    .filter(|s| s.status == Status::Known)
                    .ok_or(
                        "HKCU Run startup detail unavailable / تعذرت قراءة تفاصيل بدء التشغيل في السجل",
                    )?;
                let observed = match detail_obs.rows.as_slice() {
                    [r] if r.key.eq_ignore_ascii_case(STARTUP_PCDX_TARGET)
                        && r.detail == "Absent"
                        && r.enabled == Some(false) =>
                    {
                        None
                    }
                    [r] if r.key.eq_ignore_ascii_case(STARTUP_PCDX_TARGET) => {
                        let path = r.detail.strip_prefix("String ").ok_or(
                            "Expected REG_SZ startup value / مطلوب قيمة نصية REG_SZ لبدء التشغيل",
                        )?;
                        if r.enabled != Some(true) || path.trim().is_empty() {
                            return Err(
                                "Invalid or empty startup value / قيمة بدء التشغيل غير صالحة أو فارغة"
                                    .into(),
                            );
                        }
                        Some(path.to_owned())
                    }
                    _ => {
                        return Err(
                            "Ambiguous HKCU Run entry / تعذّر تحديد مدخل بدء التشغيل بدقة".into(),
                        )
                    }
                };
                Ok(Self {
                    id: def.id.clone(),
                    owner,
                    kind: UserPrefKind::StartupString {
                        observed: observed.clone(),
                        current: observed,
                    },
                    policy_blocked: false,
                    blocked: None,
                })
            }
            _ => Err("Unsupported user preference candidate / تفضيل مستخدم غير مدعوم".into()),
        }
    }

    pub fn owner(&self) -> &str {
        &self.owner
    }

    pub fn check_scope(&self) -> Result<(), String> {
        self.blocked.clone().map_or(Ok(()), Err)
    }

    pub fn current_value(&self) -> Option<Value> {
        match &self.kind {
            UserPrefKind::AdvertisingDword { current, .. } => {
                current.map(|v| Value::Integer(i64::from(v)))
            }
            UserPrefKind::StartupString { current, .. } => current.clone().map(Value::Text),
        }
    }

    pub fn desired_for_toggle(&self, desired_enabled: bool) -> Result<Option<Value>, String> {
        self.check_scope()?;
        match &self.kind {
            UserPrefKind::AdvertisingDword { .. } => {
                Ok(Some(Value::Integer(i64::from(desired_enabled))))
            }
            UserPrefKind::StartupString { observed, .. } => {
                if !desired_enabled {
                    Ok(None)
                } else {
                    let target = observed
                        .as_deref()
                        .filter(|s| is_safe_startup_command(s))
                        .unwrap_or(DEFAULT_SIMULATED_STARTUP_PATH);
                    Ok(Some(Value::Text(target.to_owned())))
                }
            }
        }
    }

    pub fn refresh(&mut self, result: Result<Self, String>) {
        match result {
            Ok(fresh) if fresh.owner != self.owner || fresh.id != self.id => {
                self.policy_blocked = false;
                self.blocked = Some(
                    "HKCU snapshot belongs to a different user or preference / تغيّر نطاق مستخدم السجل أو التفضيل"
                        .into(),
                );
            }
            Ok(mut fresh) => {
                match (&self.kind, &mut fresh.kind) {
                    (
                        UserPrefKind::AdvertisingDword {
                            observed: prev_obs,
                            current: prev_cur,
                        },
                        UserPrefKind::AdvertisingDword {
                            observed: fresh_obs,
                            current: fresh_cur,
                        },
                    ) if prev_obs == fresh_obs => {
                        *fresh_cur = *prev_cur;
                    }
                    (
                        UserPrefKind::StartupString {
                            observed: prev_obs,
                            current: prev_cur,
                        },
                        UserPrefKind::StartupString {
                            observed: fresh_obs,
                            current: fresh_cur,
                        },
                    ) if prev_obs == fresh_obs => {
                        *fresh_cur = prev_cur.clone();
                    }
                    _ => {}
                }
                *self = fresh;
            }
            Err(reason) => {
                self.policy_blocked = reason.contains("policy configured");
                self.blocked = Some(reason);
            }
        }
    }

    pub fn read(&self) -> AdapterRead {
        if self.policy_blocked {
            return AdapterRead::Observed {
                value: self.current_value(),
                policy_controlled: true,
            };
        }
        if let Err(reason) = self.check_scope() {
            return AdapterRead::Error(reason);
        }
        AdapterRead::Observed {
            value: self.current_value(),
            policy_controlled: false,
        }
    }

    pub fn apply(&mut self, desired: &Option<Value>) -> Result<(), String> {
        self.check_scope()?;
        match &mut self.kind {
            UserPrefKind::AdvertisingDword { current, .. } => {
                *current = match desired {
                    None => None,
                    Some(Value::Integer(v)) => Some(
                        u32::try_from(*v)
                            .map_err(|_| "Outside REG_DWORD range / القيمة خارج نطاق REG_DWORD")?,
                    ),
                    _ => {
                        return Err(
                            "Invalid Advertising ID snapshot type / نوع لقطة معرّف الإعلانات غير صالح"
                                .into(),
                        )
                    }
                };
                Ok(())
            }
            UserPrefKind::StartupString { current, .. } => {
                *current = match desired {
                    None => None,
                    Some(Value::Text(s)) => {
                        if !is_safe_startup_command(s) {
                            return Err(
                                "Startup value must target PC Detective X safely / يجب أن يشير مدخل بدء التشغيل بأمان إلى PC Detective X"
                                    .into(),
                            );
                        }
                        Some(s.clone())
                    }
                    _ => {
                        return Err(
                            "Invalid startup snapshot type (expected REG_SZ or Absent) / نوع لقطة بدء التشغيل غير صالح"
                                .into(),
                        )
                    }
                };
                Ok(())
            }
        }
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
                ADVERTISING_POLICY_SCAN_KEY.into(),
                known(vec![row(ADVERTISING_POLICY, "Absent", None)]),
            ),
        ])
    }

    #[test]
    fn advertising_id_preserves_absent_vs_dword_zero_and_policy_conflicts() {
        let cat = catalog().unwrap();
        let def = &cat[ADVERTISING_ID];
        let sid = "S-1-5-21-101-202-303-1001";

        let mut s_absent = base_scan(sid);
        s_absent.insert(
            ADVERTISING_ID.into(),
            known(vec![row(ADVERTISING_TARGET, "Absent", None)]),
        );
        let mut m_abs = UserPreferenceModel::from_scan(def, &s_absent).unwrap();
        assert_eq!(m_abs.current_value(), None);

        let mut s_zero = base_scan(sid);
        s_zero.insert(
            ADVERTISING_ID.into(),
            known(vec![row(ADVERTISING_TARGET, "DWord 0", Some(false))]),
        );
        let m_zero = UserPreferenceModel::from_scan(def, &s_zero).unwrap();
        assert_eq!(m_zero.current_value(), Some(Value::Integer(0)));
        assert_ne!(m_abs.current_value(), m_zero.current_value());

        // Apply DWORD 0, then refresh with configured GP -> read reports policy_controlled = true
        m_abs.apply(&Some(Value::Integer(0))).unwrap();
        assert_eq!(m_abs.current_value(), Some(Value::Integer(0)));

        let mut s_pol = s_absent.clone();
        s_pol.insert(
            ADVERTISING_POLICY_SCAN_KEY.into(),
            known(vec![row(ADVERTISING_POLICY, "DWord 1", Some(true))]),
        );
        m_abs.refresh(UserPreferenceModel::from_scan(def, &s_pol));
        assert_eq!(
            m_abs.read(),
            AdapterRead::Observed {
                value: Some(Value::Integer(0)),
                policy_controlled: true,
            }
        );

        // Reject invalid types and cross-user SID mismatch
        assert!(m_abs.apply(&Some(Value::Bool(false))).is_err());
        let mut s_other = base_scan("S-1-5-21-101-202-303-1002");
        s_other.insert(
            ADVERTISING_ID.into(),
            known(vec![row(ADVERTISING_TARGET, "Absent", None)]),
        );
        m_abs.refresh(UserPreferenceModel::from_scan(def, &s_other));
        assert!(matches!(m_abs.read(), AdapterRead::Error(_)));
    }

    #[test]
    fn startup_pcdx_preserves_absent_vs_custom_path_and_rejects_unsafe_commands() {
        let cat = catalog().unwrap();
        let def = &cat[STARTUP_PCDX_ID];
        let sid = "S-1-5-21-101-202-303-1001";

        let custom_path = r#""D:\Tools\PCDetectiveX\pc-detective-x.exe" --tray"#;
        let mut s_custom = base_scan(sid);
        s_custom.insert(
            STARTUP_PCDX_DETAIL_SCAN_KEY.into(),
            known(vec![row(
                STARTUP_PCDX_TARGET,
                &format!("String {custom_path}"),
                Some(true),
            )]),
        );
        let mut model = UserPreferenceModel::from_scan(def, &s_custom).unwrap();
        assert_eq!(model.current_value(), Some(Value::Text(custom_path.into())));

        // Disable sets None; exact rollback restores custom_path
        let disable_val = model.desired_for_toggle(false).unwrap();
        assert_eq!(disable_val, None);
        model.apply(&disable_val).unwrap();
        assert_eq!(model.current_value(), None);

        // Unsafe / unrelated executable paths are rejected fail-closed
        assert!(model
            .apply(&Some(Value::Text("cmd.exe /c whoami".into())))
            .is_err());
        assert!(model
            .apply(&Some(Value::Text(
                r"C:\Tools\pc-detective-x.exe & calc.exe".into()
            )))
            .is_err());

        // Exact original path restores cleanly
        model.apply(&Some(Value::Text(custom_path.into()))).unwrap();
        assert_eq!(model.current_value(), Some(Value::Text(custom_path.into())));

        // Absent original works cleanly too
        let mut s_absent = base_scan(sid);
        s_absent.insert(
            STARTUP_PCDX_DETAIL_SCAN_KEY.into(),
            known(vec![row(STARTUP_PCDX_TARGET, "Absent", Some(false))]),
        );
        let m_abs = UserPreferenceModel::from_scan(def, &s_absent).unwrap();
        assert_eq!(m_abs.current_value(), None);
        assert_eq!(
            m_abs.desired_for_toggle(true).unwrap(),
            Some(Value::Text(DEFAULT_SIMULATED_STARTUP_PATH.into()))
        );
    }
}
