use super::*;
use pcdx_optimizer::{
    host_acceptance::preflight_host_canary_read_only, worker::verify_recovery_binary,
};

const ADVANCED_ACTIONS: &[(&str, &str, &str)] = &[
    (
        "points",
        "List restore points (Admin)",
        "عرض نقاط الاستعادة (مسؤول)",
    ),
    ("point", "Create restore point", "إنشاء نقطة استعادة"),
    (
        "history",
        "Inspect protected journal",
        "فحص سجل الاسترداد المحمي",
    ),
    (
        "selected",
        "Restore transaction #",
        "استعادة المعاملة المحددة",
    ),
    (
        "preflight",
        "Check animation preflight",
        "فحص متطلبات اختبار الحركة",
    ),
    (
        "canary",
        "Run animation acceptance test",
        "تنفيذ اختبار استرداد الحركة",
    ),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryUiState {
    NotReady,
    Preparing,
    Ready,
    Unavailable,
    Failed,
    Restoring,
    Restored,
}

impl RecoveryUiState {
    pub fn label_logical(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::NotReady, Language::English) => "Recovery Not Ready",
            (Self::NotReady, Language::Arabic) => "الاسترداد غير جاهز",
            (Self::Preparing, Language::English) => "Preparing Recovery",
            (Self::Preparing, Language::Arabic) => "جارٍ تهيئة الاسترداد",
            (Self::Ready, Language::English) => "Recovery Ready",
            (Self::Ready, Language::Arabic) => "الاسترداد جاهز",
            (Self::Unavailable, Language::English) => "Recovery Unavailable",
            (Self::Unavailable, Language::Arabic) => "الاسترداد غير متاح",
            (Self::Failed, Language::English) => "Recovery Failed",
            (Self::Failed, Language::Arabic) => "فشل الاسترداد",
            (Self::Restoring, Language::English) => "Restoration in Progress",
            (Self::Restoring, Language::Arabic) => "جارٍ الاستعادة",
            (Self::Restored, Language::English) => "Restoration Completed",
            (Self::Restored, Language::Arabic) => "اكتملت الاستعادة",
        }
    }

    pub fn tone(self) -> SeverityTone {
        match self {
            Self::Ready | Self::Restored => SeverityTone::Ok,
            Self::NotReady | Self::Unavailable => SeverityTone::Warn,
            Self::Failed => SeverityTone::Critical,
            Self::Preparing | Self::Restoring => SeverityTone::Info,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyOutcomeSummary {
    pub ok: bool,
    pub applied_count: usize,
    pub unchanged_count: usize,
    pub blocked_count: usize,
    pub failed_count: usize,
    pub tx_id: Option<u64>,
    pub restore_point_sequence: Option<u64>,
    pub denied_ids: Vec<String>,
    pub summary_en: String,
    pub summary_ar: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VerifiedPointRow {
    sequence_number: u64,
    description: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum StructuredReportSummary {
    RestorePoints(Vec<VerifiedPointRow>),
    JournalStatus {
        total: usize,
        active: usize,
        rolled_back: usize,
    },
}

#[derive(Debug, Clone)]
pub(super) struct OperationHistoryEntry {
    pub(super) timestamp_utc: String,
    pub(super) ok: bool,
    pub(super) summary_en: String,
    pub(super) summary_ar: String,
}

struct OperationReport {
    op: String,
    summary_en: String,
    summary_ar: String,
    structured: Option<StructuredReportSummary>,
    detail: String,
    ok: bool,
    restored_production_ids: Vec<u64>,
    canary_preflight: Option<bool>,
    prepared_ok: bool,
    setup_monitoring_ok: bool,
    setup_thermal_sensor_ok: bool,
    apply_outcome: Option<ApplyOutcomeSummary>,
}

pub(super) struct Controls {
    confirm: Option<&'static str>,
    confirm_from_advanced: bool,
    job: Option<Receiver<Result<OperationReport, String>>>,
    active_op: Option<&'static str>,
    last_op: Option<String>,
    pub(super) restored_production_ids: Vec<u64>,
    summary: Option<(String, String)>,
    structured: Option<StructuredReportSummary>,
    report_detail: Option<String>,
    report_ok: Option<bool>,
    last_op_cancelled: bool,
    report_shown_at: Option<std::time::Instant>,
    last_apply_outcome: Option<ApplyOutcomeSummary>,
    setup_monitoring_just_succeeded: bool,
    setup_thermal_sensor_just_succeeded: bool,
    thermal_setup_feedback: Option<(String, String, bool)>,
    verified_recovery_ready_utc: Option<String>,
    worker_boundary: Option<Result<(), String>>,
    prepared_in_session: bool,
    pub(super) advanced_open: bool,
    canary_store: bool,
    tx: u64,
    preflight_seen: bool,
    operation_history: Vec<OperationHistoryEntry>,
    pub(super) last_applied_batch_preview: Vec<(String, String)>,
}

impl Default for Controls {
    fn default() -> Self {
        Self {
            confirm: None,
            confirm_from_advanced: false,
            job: None,
            active_op: None,
            last_op: None,
            restored_production_ids: Vec::new(),
            summary: None,
            structured: None,
            report_detail: None,
            report_ok: None,
            last_op_cancelled: false,
            report_shown_at: None,
            last_apply_outcome: None,
            setup_monitoring_just_succeeded: false,
            setup_thermal_sensor_just_succeeded: false,
            thermal_setup_feedback: None,
            verified_recovery_ready_utc: None,
            worker_boundary: None,
            prepared_in_session: false,
            advanced_open: false,
            canary_store: false,
            tx: 1,
            preflight_seen: false,
            operation_history: Vec::new(),
            last_applied_batch_preview: Vec::new(),
        }
    }
}

pub fn is_uac_cancelled_error(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.contains("was cancelled")
        || lower.contains("0x800704c7")
        || lower.contains("error_cancelled")
        || lower.contains("cancelled")
        || lower.contains("أُلغي")
        || lower.contains("تم إلغاء")
}

pub fn format_uac_launch_error(hresult_or_code: i32, _raw_detail: &str) -> String {
    const HRESULT_ERROR_CANCELLED: i32 = -2_147_023_673; // 0x800704C7
    const WIN32_ERROR_CANCELLED: i32 = 1223;
    const HRESULT_ACCESS_DENIED: i32 = -2_147_024_891; // 0x80070005
    const WIN32_ACCESS_DENIED: i32 = 5;
    if hresult_or_code == HRESULT_ERROR_CANCELLED || hresult_or_code == WIN32_ERROR_CANCELLED {
        "Administrator approval (UAC) was cancelled — zero system changes were made. / تم إلغاء تفويض المسؤول (UAC) — لم يتم إجراء أي تغيير على النظام."
            .to_string()
    } else if hresult_or_code == HRESULT_ACCESS_DENIED || hresult_or_code == WIN32_ACCESS_DENIED {
        "Administrator approval (UAC) failed: Access is denied. / فشل طلب تفويض المسؤول (UAC): تم رفض الوصول."
            .to_string()
    } else {
        "Administrator approval (UAC) could not be started. / فشل طلب تفويض المسؤول (UAC)."
            .to_string()
    }
}

pub(crate) fn looks_like_raw_technical_output(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    [
        "s-1-5-21-",
        "s-1-12-1-",
        "hresult",
        "0x800",
        "c:\\programdata\\",
        "c:\\program files\\",
        "c:\\windows\\",
        "powershell",
        "cmd.exe",
        "dpapi",
        "spp=",
        "\"store_dir\"",
        "\"tx_id\"",
        "\"availability\"",
        "\"dpapi_unseal_ok\"",
        "stack backtrace",
        "at line:",
        "categoryinfo",
        "fullyqualifiederrorid",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn extract_structured_recovery_rows(raw: &str) -> Option<Vec<serde_json::Value>> {
    let trimmed = raw.trim();
    let candidate = if trimmed.starts_with('{') || trimmed.starts_with('[') {
        trimmed
    } else if let Some(pos) = trimmed.find(['{', '[']) {
        &trimmed[pos..]
    } else {
        return None;
    };
    let parsed: serde_json::Value = serde_json::from_str(candidate).ok()?;
    if let Some(arr) = parsed.as_array() {
        return Some(arr.clone());
    }
    parsed.get("rows").and_then(|v| v.as_array()).cloned()
}

fn extract_partial_restored_ids(raw: &str) -> Vec<u64> {
    let Some(rows) = extract_structured_recovery_rows(raw) else {
        return Vec::new();
    };
    let mut ids = std::collections::BTreeSet::new();
    for row in rows {
        let Some(id) = row.get("tx_id").and_then(|v| v.as_u64()).filter(|&n| n > 0) else {
            continue;
        };
        let rolled_back = row.get("final_state").and_then(|v| v.as_str()) == Some("RolledBack");
        let no_conflict = row.get("conflict_resource").is_none_or(|v| v.is_null());
        let no_adapter_err = row
            .get("adapter_error_resource")
            .is_none_or(|v| v.is_null());
        if rolled_back && no_conflict && no_adapter_err {
            ids.insert(id);
        }
    }
    ids.into_iter().collect()
}

pub(crate) fn sanitize_user_facing_error(raw: &str) -> (String, String) {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("elevated_separate_admin") {
        return (
            "PC Detective is running under a different administrator account. Relaunch normally under your Windows account to inspect and apply optimizations safely."
                .into(),
            "يعمل PC Detective بحساب مسؤول مختلف. أعد تشغيله بشكل طبيعي بحساب ويندوز الخاص بك لفحص التحسينات وتطبيقها بأمان."
                .into(),
        );
    }
    if lower.contains("elevated_inspect_unavailable")
        || lower.contains("standard-user inspection required")
    {
        return (
            "System inspection requires standard user desktop context. Launch PC Detective normally (without Run as Administrator)."
                .into(),
            "يتطلب فحص إعدادات النظام التشغيل في سياق المستخدم القياسي. شغّل PC Detective بشكل طبيعي دون «تشغيل كمسؤول»."
                .into(),
        );
    }
    if lower.contains("same interactive windows administrator account") {
        return (
            "Use the same interactive Windows administrator account for UAC".into(),
            "استخدم نفس حساب مسؤول ويندوز التفاعلي لتفويض UAC".into(),
        );
    }
    if lower.contains("was cancelled")
        || lower.contains("0x800704c7")
        || lower.contains("cancelled")
        || lower.contains("أُلغي")
        || lower.contains("تم إلغاء")
    {
        return (
            "Administrator approval (UAC) was cancelled — zero system changes were made.".into(),
            "تم إلغاء تفويض المسؤول (UAC) — لم يتم إجراء أي تغيير على النظام.".into(),
        );
    }
    if lower.contains("game or anti-cheat")
        || lower.contains("gaming safety gate")
        || lower.contains("anti-cheat")
        || lower.contains("مكافحة غش")
    {
        return (
            "Paused while a game or anti-cheat is running. Close it and try again.".into(),
            "متوقف مؤقتاً أثناء تشغيل لعبة أو نظام مكافحة غش. أغلقه ثم أعد المحاولة.".into(),
        );
    }
    // Classify structured Restore All / Batch Undo JSON rows BEFORE loose substring checks so
    // `"conflict_resource": null` or `"TcpAckFrequency"` is NEVER misclassified!
    if let Some(rows) = extract_structured_recovery_rows(raw) {
        let has_real_conflict = rows
            .iter()
            .any(|r| r.get("conflict_resource").is_some_and(|v| !v.is_null()));
        let has_adapter_error = rows.iter().any(|r| {
            r.get("adapter_error_resource")
                .is_some_and(|v| !v.is_null())
                || r.get("adapter_error").is_some_and(|v| !v.is_null())
        });
        let restored_n = rows
            .iter()
            .filter(|r| {
                r.get("final_state").and_then(|v| v.as_str()) == Some("RolledBack")
                    && r.get("conflict_resource").is_none_or(|v| v.is_null())
                    && r.get("adapter_error_resource").is_none_or(|v| v.is_null())
            })
            .count();
        if has_real_conflict {
            return (
                if restored_n > 0 {
                    format!(
                        "Restored {restored_n} transaction(s), then stopped safely because another setting was modified outside PC Detective."
                    )
                } else {
                    "A setting was changed outside PC Detective. Restoration stopped safely to avoid overwriting your changes."
                        .into()
                },
                if restored_n > 0 {
                    format!(
                        "تمت استعادة {restored_n} معاملة، ثم توقّفت الاستعادة بأمان لأن إعداداً آخر تغيّر خارج PC Detective."
                    )
                } else {
                    "تغيّر أحد الإعدادات خارج البرنامج. توقّفت الاستعادة بأمان لتجنّب الكتابة فوق تغييراتك."
                        .into()
                },
            );
        }
        if has_adapter_error {
            return (
                if restored_n > 0 {
                    format!(
                        "Restored {restored_n} transaction(s), while Windows could not restore one or more remaining settings due to OS permissions or hardware constraints. Expand Technical Details for diagnostic info."
                    )
                } else {
                    "Windows could not restore one or more settings due to OS permissions or hardware constraints. Expand Technical Details for diagnostic info."
                        .into()
                },
                if restored_n > 0 {
                    format!(
                        "تمت استعادة {restored_n} معاملة، بينما تعذّر على ويندوز استعادة إعداد أو أكثر بسبب صلاحيات النظام أو قيود العتاد. افتح «التفاصيل التقنية» لمعلومات التشخيص."
                    )
                } else {
                    "تعذّر على ويندوز استعادة إعداد أو أكثر بسبب صلاحيات النظام أو قيود العتاد. افتح «التفاصيل التقنية» لمعلومات التشخيص."
                        .into()
                },
            );
        }
    }
    if lower.contains("1440")
        || lower.contains("cooldown")
        || lower.contains("already been created")
        || lower.contains("systemrestorepointcreationfrequency")
        || (lower.contains("restore point") && lower.contains("frequency"))
    {
        return (
            "Windows limits new restore points to once every 24 hours. Please try again later."
                .into(),
            "يقيّد ويندوز إنشاء نقاط الاستعادة بمرة واحدة كل 24 ساعة. يرجى المحاولة لاحقاً.".into(),
        );
    }
    if lower.contains("systemprotectiondisabled")
        || lower.contains("serviceunavailable")
        || lower.contains("system protection or vss is unavailable")
    {
        return (
            "Windows System Protection or VSS is unavailable on drive C:. Enable System Protection in Windows and try again."
                .into(),
            "حماية نظام ويندوز أو خدمة VSS غير متاحة على القرص C:. فعّل حماية النظام ثم أعد المحاولة."
                .into(),
        );
    }
    if lower.contains("conflict") || lower.contains("externally modified") {
        return (
            "A setting was changed outside PC Detective. Restoration stopped safely to avoid overwriting your changes."
                .into(),
            "تغيّر أحد الإعدادات خارج البرنامج. توقّفت الاستعادة بأمان لتجنّب الكتابة فوق تغييراتك."
                .into(),
        );
    }
    if lower.contains("not prepared yet")
        || lower.contains("no protected recovery journal")
        || lower.contains("no active transactions")
    {
        return (
            "Recovery is not ready or has no active changes to restore.".into(),
            "الاسترداد غير مهيّأ بعد أو لا توجد تغييرات نشطة لاستعادتها.".into(),
        );
    }
    if lower.contains("uac launch failed") || lower.contains("could not be started") {
        return (
            "Administrator approval (UAC) could not be started.".into(),
            "تعذّر بدء طلب تفويض المسؤول (UAC).".into(),
        );
    }
    if looks_like_raw_technical_output(raw) || raw.lines().count() > 3 || raw.len() > 260 {
        return (
            "The operation could not be completed. Expand Technical Details for diagnostic information."
                .into(),
            "تعذّر إكمال العملية. افتح «التفاصيل التقنية» لمعلومات التشخيص.".into(),
        );
    }
    let clean_en = localized_multiline_bilingual_text(raw, Language::English);
    let clean_ar = localized_multiline_bilingual_text(raw, Language::Arabic);
    if looks_like_raw_technical_output(&clean_en) || looks_like_raw_technical_output(&clean_ar) {
        return (
            "The operation could not be completed. Expand Technical Details for diagnostic information."
                .into(),
            "تعذّر إكمال العملية. افتح «التفاصيل التقنية» لمعلومات التشخيص.".into(),
        );
    }
    (clean_en, clean_ar)
}

pub(super) fn check_worker_install_boundary() -> Result<(), String> {
    let exe = std::env::current_exe()
        .map_err(|e| e.to_string())?
        .with_file_name("pcdx-optimizer-worker.exe");
    let pin = option_env!("PCDX_WORKER_SHA256")
        .ok_or("Release worker hash missing / بصمة العامل مفقودة")?;
    verify_recovery_binary(&exe, pin)
}

fn is_installed_in_program_files() -> bool {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.to_str().map(|s| s.to_ascii_lowercase()))
        .is_some_and(|s| s.contains(r"\program files\pc detective x\"))
}

fn parse_apply_outcome(raw: &str) -> Option<ApplyOutcomeSummary> {
    let val = serde_json::from_str::<serde_json::Value>(raw).ok()?;
    let applied = usize::try_from(val.get("applied_count")?.as_u64()?).ok()?;
    let count = |field: &str| -> Option<usize> {
        match val.get(field) {
            None => Some(0),
            Some(value) => usize::try_from(value.as_u64()?).ok(),
        }
    };
    let unchanged = count("unchanged_count")?;
    let blocked = count("blocked_count")?;
    let failed = count("failed_count")?;
    let tx_id = val.get("tx_id").and_then(|v| v.as_u64()).filter(|&n| n > 0);
    let rp_seq = val
        .get("restore_point_sequence")
        .and_then(|v| v.as_u64())
        .filter(|&n| n > 0);
    if applied > 0 && (tx_id.is_none() || rp_seq.is_none()) {
        return None;
    }
    if applied == 0 && unchanged == 0 && failed == 0 && blocked == 0 {
        return None;
    }
    let ok = failed == 0
        && (applied > 0 || unchanged > 0)
        && val.get("recovery_required").and_then(|v| v.as_bool()) != Some(true);
    let denied_ids: Vec<String> = val
        .get("access_denied_items")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.get("id").and_then(|v| v.as_str()).map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let summary_en = {
        let mut parts = Vec::new();
        if applied > 0 {
            parts.push(format!("Changes applied — {applied} setting(s) updated."));
        } else if blocked > 0 {
            parts.push(format!(
                "No settings were modified — {blocked} item(s) protected by Windows (Access Denied)."
            ));
        } else {
            parts.push(format!(
                "Changes applied successfully — {applied} setting(s) updated."
            ));
        }
        if unchanged > 0 {
            parts.push(format!("{unchanged} setting(s) were already configured."));
        }
        if applied > 0 && blocked > 0 {
            parts.push(format!(
                "{blocked} item(s) blocked: Protected by Windows — Access Denied."
            ));
        }
        if !denied_ids.is_empty() {
            parts.push(format!("Blocked: {}.", denied_ids.join(", ")));
        }
        if let Some(rp) = rp_seq {
            parts.push(format!("Restore point #{rp} verified."));
        }
        parts.join(" ")
    };
    let summary_ar = {
        let mut parts = Vec::new();
        if applied > 0 {
            parts.push(format!("تم تطبيق التغييرات — تم تحديث {applied} إعداداً."));
        } else if blocked > 0 {
            parts.push(format!(
                "لم يُعدّل أي إعداد — {blocked} عنصر محمي بواسطة ويندوز (تم رفض الوصول)."
            ));
        } else {
            parts.push(format!(
                "تم تطبيق التغييرات بنجاح — تم تحديث {applied} إعداداً."
            ));
        }
        if unchanged > 0 {
            parts.push(format!("{unchanged} إعدادات كانت مهيّأة مسبقاً."));
        }
        if applied > 0 && blocked > 0 {
            parts.push(format!(
                "تم حظر {blocked} عنصر: محمي بواسطة ويندوز — تم رفض الوصول."
            ));
        }
        if !denied_ids.is_empty() {
            parts.push(format!("المحظور: {}.", denied_ids.join("، ")));
        }
        if let Some(rp) = rp_seq {
            parts.push(format!("تم التحقق من نقطة الاستعادة #{rp}."));
        }
        parts.join(" ")
    };
    Some(ApplyOutcomeSummary {
        ok,
        applied_count: applied,
        unchanged_count: unchanged,
        blocked_count: blocked,
        failed_count: failed,
        tx_id,
        restore_point_sequence: rp_seq,
        denied_ids,
        summary_en,
        summary_ar,
    })
}

fn restored_ids(op: &str, raw: &str) -> Option<Vec<u64>> {
    let raw = raw.trim();
    if op == "all" {
        let rows = extract_structured_recovery_rows(raw)?;
        if rows.is_empty() {
            return None;
        }
        let mut ids = std::collections::BTreeSet::new();
        for row in rows {
            let id = row.get("tx_id")?.as_u64()?;
            let has_adapter_err = row
                .get("adapter_error_resource")
                .is_some_and(|v| !v.is_null());
            if id == 0
                || row.get("final_state")?.as_str()? != "RolledBack"
                || !row.get("conflict_resource")?.is_null()
                || has_adapter_err
                || !ids.insert(id)
            {
                return None;
            }
        }
        return Some(ids.into_iter().collect());
    }
    let (english, arabic) = raw.split_once(" / ")?;
    if op == "last" {
        if let (Some(en_list), Some(ar_list)) = (
            english
                .strip_prefix("Rolled back last batch (")
                .and_then(|s| s.strip_suffix(')')),
            arabic
                .strip_prefix("تم التراجع عن الدفعة الأخيرة (")
                .and_then(|s| s.strip_suffix(')')),
        ) {
            if en_list != ar_list || en_list.is_empty() {
                return None;
            }
            let mut ids = std::collections::BTreeSet::new();
            for token in en_list.split(',').map(str::trim) {
                let id: u64 = token.strip_prefix('#')?.parse().ok()?;
                if id == 0 || !ids.insert(id) {
                    return None;
                }
            }
            return (!ids.is_empty()).then(|| ids.into_iter().collect());
        }
    }
    let (number, suffix) = match op {
        "last" => (
            english.strip_prefix("Rolled back transaction #")?,
            "تم التراجع عن المعاملة #",
        ),
        "selected" => (
            english
                .strip_prefix("Transaction #")?
                .strip_suffix(" restored")?,
            "تمت استعادة المعاملة #",
        ),
        _ => return None,
    };
    let id: u64 = number.parse().ok()?;
    (id > 0 && arabic.strip_prefix(suffix) == Some(number)).then_some(vec![id])
}

fn summarize_worker_json(
    op: &str,
    raw: &str,
) -> (bool, String, String, Option<StructuredReportSummary>) {
    if matches!(op, "last" | "selected" | "all") {
        return match restored_ids(op, raw) {
            Some(ids) => (
                true,
                format!("Restored {} verified transaction(s).", ids.len()),
                format!("تم التحقق من استعادة {} معاملة.", ids.len()),
                None,
            ),
            None => (
                false,
                "Could not verify the rollback receipt.".into(),
                "تعذّر التحقق من إيصال استعادة التغييرات.".into(),
                None,
            ),
        };
    }
    if op == "apply" {
        return match parse_apply_outcome(raw) {
            Some(outcome) if outcome.ok => (true, outcome.summary_en, outcome.summary_ar, None),
            Some(outcome) if outcome.blocked_count > 0 && outcome.failed_count == 0 => {
                (false, outcome.summary_en, outcome.summary_ar, None)
            }
            _ => (
                false,
                "Applied changes could not be verified. Inspect Recovery before retrying.".into(),
                "تعذّر التحقق من تطبيق التغييرات. راجع الاسترداد قبل إعادة المحاولة.".into(),
                None,
            ),
        };
    }
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) {
        if val.get("recovery_required").and_then(|v| v.as_bool()) == Some(true) {
            return (
                false,
                "Recovery storage requires attention before continuing.".into(),
                "مخزن الاسترداد يتطلب معالجة قبل المتابعة.".into(),
                None,
            );
        }
        if op == "prepare" {
            if val.get("ready").and_then(|v| v.as_bool()) == Some(true) {
                let seq = val
                    .get("restore_point_sequence")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                if seq > 0 {
                    return (
                        true,
                        format!(
                            "Recovery is ready. Restore point #{seq} was created and verified."
                        ),
                        format!("الاسترداد جاهز الآن. تم إنشاء نقطة الاستعادة #{seq} والتحقق منها."),
                        None,
                    );
                }
                return (
                    true,
                    "Recovery preparation completed. System Protection is ready, and a fresh Windows restore point will be created automatically before Apply.".into(),
                    "اكتملت تهيئة الاسترداد. حماية النظام جاهزة، وسيتم إنشاء نقطة استعادة جديدة تلقائياً قبل التطبيق.".into(),
                    None,
                );
            }
            return (
                false,
                "Recovery preparation did not complete. Expand Technical Details for diagnostic information.".into(),
                "لم تكتمل تهيئة الاسترداد. افتح «التفاصيل التقنية» لمعلومات التشخيص.".into(),
                None,
            );
        }
        if op == "points" {
            if let Some(arr) = val.as_array() {
                if arr.len() == 2 {
                    let info = &arr[0];
                    let avail = info
                        .get("availability")
                        .and_then(|v| v.as_str())
                        .unwrap_or("Unknown");
                    let enabled =
                        info.get("protection_enabled").and_then(|v| v.as_bool()) == Some(true);
                    let rows: Vec<VerifiedPointRow> = arr[1]
                        .as_array()
                        .map(|items| {
                            items
                                .iter()
                                .filter_map(|item| {
                                    let seq = item.get("sequence_number")?.as_u64()?;
                                    let desc = item
                                        .get("description")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("Windows Restore Point")
                                        .trim()
                                        .to_owned();
                                    Some(VerifiedPointRow {
                                        sequence_number: seq,
                                        description: desc,
                                    })
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    if enabled && avail == "Available" {
                        let (en, ar) = if let Some(latest) = rows.last() {
                            (
                                format!(
                                    "Windows System Protection is enabled — {} restore point(s) verified (latest: #{}).",
                                    rows.len(),
                                    latest.sequence_number
                                ),
                                format!(
                                    "حماية نظام ويندوز مفعّلة — تم التحقق من {} نقطة استعادة (الأحدث: #{}).",
                                    rows.len(),
                                    latest.sequence_number
                                ),
                            )
                        } else {
                            (
                                "Windows System Protection is enabled. No restore points exist yet."
                                    .into(),
                                "حماية نظام ويندوز مفعّلة. لا توجد نقاط استعادة محفوظة حالياً."
                                    .into(),
                            )
                        };
                        return (
                            true,
                            en,
                            ar,
                            Some(StructuredReportSummary::RestorePoints(rows)),
                        );
                    }
                    return (
                        false,
                        "Windows System Protection is not available on drive C:.".into(),
                        "حماية نظام ويندوز غير متاحة على القرص C:.".into(),
                        None,
                    );
                }
            }
        }
        if op == "history" {
            let store_exists = val
                .get("store_exists")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let acl_ok = val
                .get("acl_restrictive_admin_only")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let integrity_ok = val
                .get("integrity_verified")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let txs = val
                .get("transactions")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let total = val
                .get("transaction_count")
                .and_then(|v| v.as_u64())
                .map(|n| n as usize)
                .unwrap_or(txs.len());
            let rolled_back = txs
                .iter()
                .filter(|t| t.get("state").and_then(|s| s.as_str()) == Some("RolledBack"))
                .count();
            let active = total.saturating_sub(rolled_back);
            if !store_exists {
                return (
                    false,
                    "Recovery storage is not initialized yet. Click Prepare Recovery first.".into(),
                    "مخزن الاسترداد غير مهيّأ بعد. اضغط «تهيئة الاسترداد» أولاً.".into(),
                    None,
                );
            }
            if acl_ok && integrity_ok {
                let (en, ar) = if total == 0 {
                    (
                        "Recovery storage verified. No optimization changes have been recorded yet."
                            .into(),
                        "تم التحقق من مخزن الاسترداد المحمي. لم تُسجَّل أي تعديلات بعد.".into(),
                    )
                } else if active == 0 {
                    (
                        format!(
                            "Recovery storage verified — {total} recorded transaction(s); all settings are currently restored."
                        ),
                        format!(
                            "تم التحقق من مخزن الاسترداد المحمي — {total} معاملة مسجلة، وجميع الإعدادات مستعادة حالياً."
                        ),
                    )
                } else {
                    (
                        format!(
                            "Recovery storage verified — {total} recorded transaction(s) ({active} active)."
                        ),
                        format!(
                            "تم التحقق من مخزن الاسترداد المحمي — {total} معاملة مسجلة (منها {active} نشطة)."
                        ),
                    )
                };
                return (
                    true,
                    en,
                    ar,
                    Some(StructuredReportSummary::JournalStatus {
                        total,
                        active,
                        rolled_back,
                    }),
                );
            }
            return (
                false,
                "Recovery storage verification failed. Expand Technical Details for diagnostic information.".into(),
                "فشل التحقق من سلامة مخزن الاسترداد. افتح «التفاصيل التقنية» لمعلومات التشخيص.".into(),
                None,
            );
        }
        if op == "preflight" {
            let ready = val
                .get("ready_for_explicit_approval")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            return if ready {
                (
                    true,
                    "Animation preflight checks passed.".into(),
                    "اجتاز فحص متطلبات اختبار الحركة بنجاح.".into(),
                    None,
                )
            } else {
                (
                    false,
                    "Animation preflight reported unmet requirements. Expand Technical Details for more information.".into(),
                    "فحص متطلبات الحركة رصد شروطاً غير مكتملة. افتح «التفاصيل التقنية» لمزيد من المعلومات.".into(),
                    None,
                )
            };
        }
        if op == "canary" {
            let passed = val.get("status").and_then(|v| v.as_str()) == Some("PASS")
                && val
                    .get("exact_original_state_restored")
                    .and_then(|v| v.as_bool())
                    == Some(true);
            return if passed {
                (
                    true,
                    "Window animation verification and exact restoration passed.".into(),
                    "نجح اختبار التحقق من حركة النوافذ واستعادة الحالة الأصلية بدقة.".into(),
                    None,
                )
            } else {
                (
                    false,
                    "Window animation verification did not pass. Expand Technical Details for diagnostic information.".into(),
                    "لم ينجح اختبار التحقق من حركة النوافذ. افتح «التفاصيل التقنية» لمعلومات التشخيص.".into(),
                    None,
                )
            };
        }
        if op == "setup-monitoring" {
            let group_ok = val
                .get("monitoring_group_verified")
                .and_then(|v| v.as_bool())
                == Some(true);
            let rec_ok = val.get("recovery_ready").and_then(|v| v.as_bool()) == Some(true);
            if !group_ok || val.get("mode").and_then(|v| v.as_str()) != Some("setup-monitoring") {
                return (
                    false,
                    "Monitoring permission setup could not be verified. Expand Technical Details for diagnostic information."
                        .into(),
                    "تعذّر التحقق من إعداد صلاحية المراقبة. افتح «التفاصيل التقنية» لمعلومات التشخيص."
                        .into(),
                    None,
                );
            }
            let active_now = crate::windows::has_etw_trace_permission();
            return match (active_now, rec_ok) {
                (true, true) => (
                    true,
                    "Setup complete — automatic game FPS recording and protected recovery are ready."
                        .into(),
                    "اكتمل الإعداد — تسجيل FPS التلقائي للألعاب والاسترداد المحمي جاهزان الآن."
                        .into(),
                    None,
                ),
                (true, false) => (
                    true,
                    "Automatic game FPS recording is ready. Open Recovery to check its readiness."
                        .into(),
                    "تسجيل FPS التلقائي جاهز الآن. افتح الاسترداد للتحقق من جاهزيته."
                        .into(),
                    None,
                ),
                (false, true) => (
                    true,
                    "Setup complete — sign out and sign back in to Windows (or restart) once to activate automatic FPS recording. Protected recovery is ready now."
                        .into(),
                    "اكتمل الإعداد — سجّل الخروج من ويندوز وأعد تسجيل الدخول (أو أعد التشغيل) مرة واحدة لتفعيل تسجيل FPS التلقائي. الاسترداد المحمي جاهز الآن."
                        .into(),
                    None,
                ),
                (false, false) => (
                    true,
                    "Monitoring permission configured — sign out and sign back in to Windows once to activate automatic FPS recording."
                        .into(),
                    "تم إعداد صلاحية المراقبة — سجّل الخروج من ويندوز وأعد تسجيل الدخول مرة واحدة لتفعيل تسجيل FPS التلقائي."
                        .into(),
                    None,
                ),
            };
        }
        if op == "setup-thermal-sensor" {
            let mode_ok = val.get("mode").and_then(|v| v.as_str()) == Some("setup-thermal-sensor");
            let pawnio_ok = val.get("pawnio_installed").and_then(|v| v.as_bool()) == Some(true);
            let broker_ok = val.get("broker_installed").and_then(|v| v.as_bool()) == Some(true);
            let reboot = val.get("reboot_required").and_then(|v| v.as_bool()) == Some(true);
            if !mode_ok || !pawnio_ok {
                return (
                    false,
                    "Native CPU temperature sensor setup could not be verified. Expand Technical Details for diagnostic information."
                        .into(),
                    "تعذّر التحقق من تفعيل مستشعر حرارة المعالج الأصلي. افتح «التفاصيل التقنية» لمعلومات التشخيص."
                        .into(),
                    None,
                );
            }
            if reboot {
                return (
                    true,
                    "Signed PawnIO driver installed — restart Windows once, then click 'Enable Native CPU Temperature Now' to finish activating live readings."
                        .into(),
                    "تم تثبيت تعريف PawnIO الموقّع — أعد تشغيل ويندوز مرة واحدة ثم اضغط «تفعيل حرارة المعالج الآن» لإكمال التفعيل."
                        .into(),
                    None,
                );
            }
            if broker_ok {
                return (
                    true,
                    "Native CPU temperature sensor is now active — live package temperature will appear in a moment."
                        .into(),
                    "تم تفعيل مستشعر حرارة المعالج الأصلي بنجاح — ستظهر درجة الحرارة المباشرة خلال لحظات."
                        .into(),
                    None,
                );
            }
            return (
                true,
                "Signed PawnIO driver is installed and ready. Probing live CPU temperature now…"
                    .into(),
                "تم تثبيت تعريف PawnIO الموقّع وهو جاهز الآن. جارٍ فحص حرارة المعالج المباشرة…".into(),
                None,
            );
        }
        if op == "point" {
            if let Some(seq) = val.get("sequence_number").and_then(|v| v.as_u64()) {
                return (
                    true,
                    format!("Windows restore point #{seq} created and verified."),
                    format!("تم إنشاء نقطة الاستعادة #{seq} والتحقق منها."),
                    None,
                );
            }
            return (
                false,
                "Restore point creation could not be verified.".into(),
                "تعذّر التحقق من إنشاء نقطة الاستعادة.".into(),
                None,
            );
        }
        // Never leak raw JSON from any other JSON response into the user-facing banner.
        return (
            true,
            "Recovery check completed. Expand Technical Details if needed.".into(),
            "اكتمل فحص الاسترداد. يمكنك فتح «التفاصيل التقنية» عند الحاجة.".into(),
            None,
        );
    }
    if matches!(
        op,
        "prepare" | "point" | "points" | "history" | "setup-monitoring" | "setup-thermal-sensor"
    ) {
        return (
            false,
            "Windows returned no verifiable operation report.".into(),
            "تعذّر التحقق من تقرير العملية الذي أعاده ويندوز.".into(),
            None,
        );
    }
    if looks_like_raw_technical_output(raw) {
        return (
            true,
            "Operation completed. Expand Technical Details for diagnostic output.".into(),
            "اكتملت العملية. افتح «التفاصيل التقنية» لعرض المخرجات التشخيصية.".into(),
            None,
        );
    }
    let clean_en = localized_multiline_bilingual_text(raw, Language::English);
    let clean_ar = localized_multiline_bilingual_text(raw, Language::Arabic);
    (true, clean_en, clean_ar, None)
}

impl Controls {
    pub(super) fn set_worker_boundary(&mut self, result: Option<Result<(), String>>) {
        self.worker_boundary = result;
    }

    pub(super) fn is_busy(&self) -> bool {
        self.job.is_some()
    }

    pub(super) fn active_op(&self) -> Option<&'static str> {
        self.active_op
    }

    pub(super) fn worker_verified(&self) -> bool {
        matches!(self.worker_boundary, Some(Ok(())))
    }

    pub(super) fn last_apply_succeeded(&self) -> bool {
        self.last_op.as_deref() == Some("apply")
            && self.last_apply_outcome.as_ref().is_some_and(|o| o.ok)
    }

    pub(super) fn last_apply_outcome(&self) -> Option<&ApplyOutcomeSummary> {
        self.last_apply_outcome.as_ref()
    }

    pub(super) fn clear_apply_outcome(&mut self) {
        self.last_apply_outcome = None;
    }

    pub(super) fn launch_setup_monitoring(&mut self) {
        if !self.is_busy() {
            self.start_with_arg("setup-monitoring", "recovery", "0".into());
        }
    }

    pub(super) fn launch_setup_thermal_sensor(&mut self) {
        if !self.is_busy() {
            self.thermal_setup_feedback = None;
            self.start_with_arg("setup-thermal-sensor", "recovery", "0".into());
        }
    }

    pub(super) fn launch_prepare_recovery(&mut self) {
        if !self.is_busy() {
            self.start_with_arg("prepare", "recovery", "0".into());
        }
    }

    pub(super) fn launch_restore_all(&mut self) {
        if !self.is_busy() && self.worker_verified() {
            self.start_with_arg("all", "recovery", "0".into());
        }
    }

    pub(super) fn take_setup_monitoring_succeeded(&mut self) -> bool {
        std::mem::take(&mut self.setup_monitoring_just_succeeded)
    }

    pub(super) fn take_setup_thermal_sensor_succeeded(&mut self) -> bool {
        std::mem::take(&mut self.setup_thermal_sensor_just_succeeded)
    }

    pub(super) fn thermal_setup_feedback(&self) -> Option<(&str, &str, bool)> {
        self.thermal_setup_feedback
            .as_ref()
            .map(|(en, ar, ok)| (en.as_str(), ar.as_str(), *ok))
    }

    pub(super) fn set_thermal_setup_feedback(&mut self, en: String, ar: String, ok: bool) {
        self.thermal_setup_feedback = Some((en, ar, ok));
    }

    pub(super) fn seed_verified_ready_from_settings(&mut self, ts_opt: Option<&str>) {
        if let Some(ts) = ts_opt.filter(|s| !s.trim().is_empty()) {
            self.verified_recovery_ready_utc = Some(ts.to_owned());
        }
    }

    pub(super) fn set_preview_recovery_state(&mut self, worker_ok: bool, ready: bool) {
        self.worker_boundary = Some(if worker_ok {
            Ok(())
        } else {
            Err("portable-preview".into())
        });
        self.prepared_in_session = worker_ok && ready;
    }

    pub(super) fn verified_recovery_ready_utc(&self) -> Option<&str> {
        self.verified_recovery_ready_utc.as_deref()
    }

    pub(super) fn is_recovery_ready(&self, host: Option<&HostRecoveryReadOnlyStatus>) -> bool {
        if !self.worker_verified() {
            return false;
        }
        if let Some(h) = host {
            let prot_explicitly_bad = matches!(
                &h.protection,
                Ok(info)
                    if matches!(
                        info.availability,
                        SystemRestoreAvailability::SystemProtectionDisabled
                            | SystemRestoreAvailability::ServiceUnavailable
                            | SystemRestoreAvailability::Unsupported
                    )
            );
            if prot_explicitly_bad {
                return false;
            }
        }
        self.prepared_in_session
    }

    /// Computes the exact user-facing recovery state + plain-language explanation.
    pub(super) fn ui_state(
        &self,
        host: Option<&HostRecoveryReadOnlyStatus>,
        lang: Language,
    ) -> (RecoveryUiState, String) {
        if let Some(op) = self.active_op {
            if op == "prepare" {
                return (
                    RecoveryUiState::Preparing,
                    tr_logical(
                        lang,
                        "Preparing Recovery (check UAC prompt)…",
                        "جارٍ تهيئة الاسترداد (تحقق من نافذة UAC)…",
                    )
                    .to_owned(),
                );
            }
            if op == "setup-monitoring" {
                return (
                    RecoveryUiState::Preparing,
                    tr_logical(
                        lang,
                        "Completing monitoring & recovery permission setup (check UAC prompt)…",
                        "جارٍ إكمال إعداد صلاحيات المراقبة والاسترداد (تحقق من نافذة UAC)…",
                    )
                    .to_owned(),
                );
            }
            if op == "setup-thermal-sensor" {
                return (
                    RecoveryUiState::Preparing,
                    tr_logical(
                        lang,
                        "Enabling native CPU temperature sensor (check Windows UAC prompt)…",
                        "جارٍ تفعيل مستشعر حرارة المعالج الأصلي (تحقق من نافذة UAC)…",
                    )
                    .to_owned(),
                );
            }
            if op == "apply" {
                return (
                    RecoveryUiState::Preparing,
                    tr_logical(
                        lang,
                        "Creating Restore Point, Applying & Verifying Changes…",
                        "جارٍ إنشاء نقطة استعادة وتطبيق التغييرات والتحقق منها…",
                    )
                    .to_owned(),
                );
            }
            if matches!(op, "last" | "all" | "selected") {
                return (
                    RecoveryUiState::Restoring,
                    tr_logical(
                        lang,
                        "Restoring Settings (check UAC prompt)…",
                        "جارٍ استعادة الإعدادات (تحقق من نافذة UAC)…",
                    )
                    .to_owned(),
                );
            }
        }

        if self.report_ok == Some(false)
            && !self.last_op_cancelled
            && matches!(
                self.last_op.as_deref(),
                Some("prepare" | "last" | "all" | "selected")
            )
        {
            let detail = self
                .summary
                .as_ref()
                .map(|(en, ar)| match lang {
                    Language::English => en.as_str(),
                    Language::Arabic => ar.as_str(),
                })
                .unwrap_or_else(|| {
                    tr_logical(
                        lang,
                        "Recovery action failed. Review Advanced Recovery or use Windows System Restore.",
                        "تعذّر إكمال عملية الاسترداد. راجع «الاسترداد المتقدم» أو استخدم استعادة نظام ويندوز.",
                    )
                });
            return (RecoveryUiState::Failed, detail.to_owned());
        }

        if self.report_ok == Some(true)
            && matches!(self.last_op.as_deref(), Some("last" | "all" | "selected"))
        {
            return (
                RecoveryUiState::Restored,
                tr_logical(
                    lang,
                    "Original Windows settings were restored and verified.",
                    "تمت استعادة إعدادات ويندوز الأصلية والتحقق منها بنجاح.",
                )
                .to_owned(),
            );
        }

        match &self.worker_boundary {
            None => (
                RecoveryUiState::NotReady,
                tr_logical(
                    lang,
                    "Checking local recovery readiness…",
                    "جارٍ فحص جاهزية الاسترداد على هذا الجهاز…",
                )
                .to_owned(),
            ),
            Some(Err(_)) if is_installed_in_program_files() => (
                RecoveryUiState::Failed,
                tr_logical(
                    lang,
                    "Protected recovery helper failed verification. Reinstall or repair PC Detective Setup before applying tweaks.",
                    "فشل التحقق الأمني لأداة الاسترداد المحمية. أعد تشغيل مثبّت PC Detective (إصلاح) قبل تطبيق التحسينات.",
                )
                .to_owned(),
            ),
            Some(Err(_)) => (
                RecoveryUiState::Unavailable,
                tr_logical(
                    lang,
                    "Running outside Program Files — install PC Detective to enable live tweaks and protected recovery.",
                    "التشغيل من خارج Program Files — ثبّت PC Detective لتفعيل الاسترداد المحمي والتطبيق الفعلي.",
                )
                .to_owned(),
            ),
            Some(Ok(())) if self.is_recovery_ready(host) => (
                RecoveryUiState::Ready,
                tr_logical(
                    lang,
                    "Protected recovery store is verified. A fresh Windows restore point is created automatically when you apply changes.",
                    "مخزن الاسترداد المحمي جاهز ومؤكّد. سيتم إنشاء نقطة استعادة جديدة في ويندوز تلقائياً عند تطبيق التغييرات.",
                )
                .to_owned(),
            ),
            Some(Ok(())) => {
                if let Some(h) = host {
                    match &h.protection {
                        Ok(info) => match info.availability {
                            SystemRestoreAvailability::SystemProtectionDisabled => {
                                return (
                                    RecoveryUiState::Unavailable,
                                    tr_logical(
                                        lang,
                                        "Windows System Protection is disabled on C:. Enable System Protection in Windows, then click Prepare Recovery.",
                                        "حماية النظام في ويندوز معطّلة على القرص C:. فعّل حماية النظام في ويندوز ثم اضغط «تهيئة الاسترداد».",
                                    )
                                    .to_owned(),
                                );
                            }
                            SystemRestoreAvailability::ServiceUnavailable => {
                                return (
                                    RecoveryUiState::Unavailable,
                                    tr_logical(
                                        lang,
                                        "Volume Shadow Copy (VSS) or System Restore service is disabled or unavailable. Re-enable VSS, then click Prepare Recovery.",
                                        "خدمة النسخ الاحتياطي للظل (VSS) أو استعادة النظام معطّلة أو غير متاحة. أعد تفعيل VSS ثم اضغط «تهيئة الاسترداد».",
                                    )
                                    .to_owned(),
                                );
                            }
                            SystemRestoreAvailability::Unsupported => {
                                return (
                                    RecoveryUiState::Unavailable,
                                    tr_logical(
                                        lang,
                                        "Windows System Protection is not supported on this Windows edition.",
                                        "حماية النظام في ويندوز غير مدعومة على هذا الإصدار من ويندوز.",
                                    )
                                    .to_owned(),
                                );
                            }
                            SystemRestoreAvailability::AccessDenied
                            | SystemRestoreAvailability::Unknown => {
                                return (
                                    RecoveryUiState::NotReady,
                                    tr_logical(
                                        lang,
                                        "Click Prepare Recovery once to verify Windows System Protection and initialize protected storage (requires UAC).",
                                        "اضغط «تهيئة الاسترداد» مرة واحدة للتحقق من حماية النظام وتهيئة المخزن المحمي (يتطلب UAC).",
                                    )
                                    .to_owned(),
                                );
                            }
                            SystemRestoreAvailability::Available => {}
                        },
                        Err(_) => {
                            return (
                                RecoveryUiState::NotReady,
                                tr_logical(
                                    lang,
                                    "Click Prepare Recovery once to initialize protected storage and verify Windows System Protection before applying changes.",
                                    "اضغط «تهيئة الاسترداد» مرة واحدة لإنشاء المخزن المحمي والتحقق من حماية النظام قبل تطبيق أي تغيير.",
                                )
                                .to_owned(),
                            );
                        }
                    }
                }
                (
                    RecoveryUiState::NotReady,
                    tr_logical(
                        lang,
                        "Prepare Recovery once before applying tweaks so exact original settings can always be restored.",
                        "هيّئ الاسترداد مرة واحدة قبل تطبيق التحسينات لضمان إمكانية استعادة القيم الأصلية بدقة في أي وقت.",
                    )
                    .to_owned(),
                )
            }
        }
    }

    /// Polls any background UAC/worker job using an `egui::Context` directly (callable before
    /// mounting bottom sticky panels so the Apply bar never lags by one frame).
    pub(super) fn poll_job_ctx(&mut self, ctx: &egui::Context, lang: Language) -> bool {
        // Auto-dismiss ordinary verified success banners after 7 seconds (keep errors/warnings & structured tables until dismissed).
        if self.report_ok == Some(true)
            && self.structured.is_none()
            && self
                .report_shown_at
                .is_some_and(|t| t.elapsed() >= std::time::Duration::from_secs(7))
        {
            self.summary = None;
            self.report_ok = None;
            self.report_shown_at = None;
        } else if self.report_ok == Some(true)
            && self.structured.is_none()
            && self.report_shown_at.is_some()
        {
            ctx.request_repaint_after(std::time::Duration::from_millis(500));
        }

        let mut should_refresh = false;
        if let Some(rx) = &self.job {
            match rx.try_recv() {
                Ok(result) => {
                    let finished_op = self.active_op.map(str::to_owned);
                    let now_utc = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
                    self.restored_production_ids.clear();
                    match result {
                        Ok(report) => {
                            self.restored_production_ids = report.restored_production_ids;
                            if !self.restored_production_ids.is_empty()
                                && matches!(report.op.as_str(), "last" | "all")
                            {
                                self.last_applied_batch_preview.clear();
                            }
                            if let Some(ready) = report.canary_preflight {
                                self.preflight_seen = ready;
                            }
                            if matches!(report.op.as_str(), "prepare" | "setup-monitoring") {
                                self.prepared_in_session = report.prepared_ok;
                            }
                            if report.prepared_ok {
                                self.verified_recovery_ready_utc = Some(now_utc.clone());
                            }
                            if report.setup_monitoring_ok {
                                self.setup_monitoring_just_succeeded = true;
                            }
                            if report.op == "setup-thermal-sensor" {
                                self.thermal_setup_feedback = Some((
                                    report.summary_en.clone(),
                                    report.summary_ar.clone(),
                                    report.ok,
                                ));
                                if report.setup_thermal_sensor_ok {
                                    self.setup_thermal_sensor_just_succeeded = true;
                                }
                            }
                            if let Some(outcome) = report.apply_outcome {
                                self.last_apply_outcome = Some(outcome);
                            }
                            should_refresh = matches!(
                                report.op.as_str(),
                                "prepare"
                                    | "setup-monitoring"
                                    | "apply"
                                    | "last"
                                    | "selected"
                                    | "all"
                                    | "point"
                            );
                            self.operation_history.push(OperationHistoryEntry {
                                timestamp_utc: now_utc,
                                ok: report.ok,
                                summary_en: report.summary_en.clone(),
                                summary_ar: report.summary_ar.clone(),
                            });
                            if self.operation_history.len() > 25 {
                                self.operation_history.remove(0);
                            }
                            self.last_op = Some(report.op);
                            self.report_ok = Some(report.ok);
                            self.last_op_cancelled = false;
                            self.report_shown_at = Some(std::time::Instant::now());
                            self.summary = Some((report.summary_en, report.summary_ar));
                            self.structured = report.structured;
                            self.report_detail = Some(report.detail);
                        }
                        Err(e) => {
                            let cancelled = is_uac_cancelled_error(&e);
                            if !cancelled && matches!(finished_op.as_deref(), Some("all" | "last"))
                            {
                                self.restored_production_ids = extract_partial_restored_ids(&e);
                            }
                            let (en, ar) = sanitize_user_facing_error(&e);
                            if finished_op.as_deref() == Some("setup-thermal-sensor") {
                                self.thermal_setup_feedback = Some((en.clone(), ar.clone(), false));
                            }
                            // Only clear verified session readiness on genuine failure — NEVER wipe
                            // an already-verified Recovery Ready state when the user simply hits
                            // "No" on a UAC prompt (zero changes were made).
                            if !cancelled
                                && matches!(
                                    finished_op.as_deref(),
                                    Some("prepare" | "setup-monitoring")
                                )
                            {
                                self.prepared_in_session = false;
                            }
                            should_refresh = !cancelled
                                && matches!(
                                    finished_op.as_deref(),
                                    Some(
                                        "prepare"
                                            | "setup-monitoring"
                                            | "apply"
                                            | "last"
                                            | "selected"
                                            | "all"
                                            | "point"
                                    )
                                );
                            if finished_op.as_deref() == Some("apply") {
                                self.last_apply_outcome = Some(ApplyOutcomeSummary {
                                    ok: false,
                                    applied_count: 0,
                                    unchanged_count: 0,
                                    blocked_count: 0,
                                    failed_count: usize::from(!cancelled),
                                    tx_id: None,
                                    restore_point_sequence: None,
                                    denied_ids: Vec::new(),
                                    summary_en: en.clone(),
                                    summary_ar: ar.clone(),
                                });
                            }
                            self.operation_history.push(OperationHistoryEntry {
                                timestamp_utc: now_utc,
                                ok: false,
                                summary_en: en.clone(),
                                summary_ar: ar.clone(),
                            });
                            if self.operation_history.len() > 25 {
                                self.operation_history.remove(0);
                            }
                            self.last_op = finished_op;
                            self.report_ok = Some(false);
                            self.last_op_cancelled = cancelled;
                            self.report_shown_at = Some(std::time::Instant::now());
                            self.summary = Some((en, ar));
                            self.structured = None;
                            self.report_detail = if cancelled {
                                None
                            } else {
                                Some(localized_multiline_bilingual_text(&e, lang))
                            };
                        }
                    }
                    self.job = None;
                    self.active_op = None;
                }
                Err(crossbeam_channel::TryRecvError::Empty) => {
                    ctx.request_repaint_after(std::time::Duration::from_millis(200))
                }
                Err(_) => {
                    if matches!(self.active_op, Some("prepare" | "setup-monitoring")) {
                        self.prepared_in_session = false;
                    }
                    self.last_op = self.active_op.map(str::to_owned);
                    self.report_ok = Some(false);
                    self.last_op_cancelled = false;
                    self.report_shown_at = Some(std::time::Instant::now());
                    self.summary = Some((
                        "Operation was interrupted before completing.".into(),
                        "انقطعت العملية قبل اكتمالها.".into(),
                    ));
                    self.structured = None;
                    self.report_detail = None;
                    self.job = None;
                    self.active_op = None;
                }
            }
        }
        should_refresh
    }

    pub(super) fn poll_job(&mut self, ui: &Ui, lang: Language) -> bool {
        self.poll_job_ctx(ui.ctx(), lang)
    }

    pub(super) fn status_banner(&self, lang: Language) -> Option<(bool, &str)> {
        let ok = self.report_ok?;
        let (en, ar) = self.summary.as_ref()?;
        Some((
            ok,
            match lang {
                Language::English => en.as_str(),
                Language::Arabic => ar.as_str(),
            },
        ))
    }

    pub(super) fn dismiss_confirm(&mut self) -> bool {
        if self.confirm.is_some() {
            self.confirm = None;
            self.confirm_from_advanced = false;
            true
        } else {
            false
        }
    }

    pub(super) fn clear_report(&mut self) {
        self.summary = None;
        self.structured = None;
        self.report_detail = None;
        self.report_ok = None;
        self.last_op_cancelled = false;
        self.last_op = None;
    }

    pub(super) fn start_apply(&mut self, spec: String) {
        self.last_apply_outcome = None;
        self.start_with_arg("apply", "recovery", spec);
    }

    /// Persistent compact Recovery panel integrated at the top of Optimizer.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn render_compact_panel(
        &mut self,
        ui: &mut Ui,
        lang: Language,
        host: Option<&HostRecoveryReadOnlyStatus>,
        pending_count: usize,
        adv_view: bool,
    ) -> bool {
        let mut request_refresh = self.poll_job(ui, lang);
        let busy = self.is_busy();
        let ready = self.is_recovery_ready(host);
        let (state_kind, explanation) = self.ui_state(host, lang);
        let highlight_prepare = pending_count > 0 && !ready && !busy;

        let is_green = ready || matches!(state_kind, RecoveryUiState::Restored);
        let is_busy_state = matches!(
            state_kind,
            RecoveryUiState::Preparing | RecoveryUiState::Restoring
        );

        let panel_stroke = if is_green {
            egui::Stroke::new(1.5, Palette::ACCENT_EMERALD)
        } else if is_busy_state {
            egui::Stroke::new(1.2, Palette::ACCENT_PURPLE_SOFT)
        } else {
            egui::Stroke::new(1.6, Palette::ACCENT_ROSE)
        };
        let panel_fill = if is_green {
            Color32::from_rgb(13, 27, 24)
        } else if is_busy_state {
            Palette::BG_CARD
        } else {
            Color32::from_rgb(33, 15, 22)
        };

        card_frame()
            .fill(panel_fill)
            .stroke(panel_stroke)
            .inner_margin(egui::Margin::symmetric(12.0, 9.0))
            .show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    // Row 1: Unmistakable Red (Not Ready) -> Green (Safety Backup Ready) header + subtle Advanced toggle
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::strong(
                            ui,
                            lang,
                            tr_logical(lang, "Safety Backup", "نسخة الأمان"),
                            Palette::TEXT_PRIMARY,
                        );
                        if is_green {
                            rtl::pill(
                                ui,
                                lang,
                                SeverityTone::Ok,
                                tr_logical(lang, "Safety Backup Ready", "نسخة الأمان جاهزة"),
                            );
                        } else if is_busy_state {
                            rtl::pill(ui, lang, state_kind.tone(), state_kind.label_logical(lang));
                        } else {
                            rtl::pill(
                                ui,
                                lang,
                                SeverityTone::Critical,
                                tr_logical(lang, "Not Ready", "غير جاهز"),
                            );
                        }

                        ui.add_enabled_ui(!busy && self.confirm.is_none(), |ui| {
                            let prepare_disabled_reason = tr_logical(
                                lang,
                                "Install PC Detective into Program Files to enable protected safety backup.",
                                "ثبّت PC Detective في Program Files لتفعيل نسخة الأمان المحمية.",
                            );
                            if !ready {
                                let prepare_tip = tr_logical(
                                    lang,
                                    "Creates an encrypted safety backup and verifies Windows System Protection so you can undo any change safely (requires UAC).",
                                    "ينشئ نسخة أمان مشفّرة ويتحقق من حماية النظام في ويندوز حتى تقدر ترجّع أي تعديل بأمان (يتطلب UAC).",
                                );
                                let prep_resp = rtl::button_styled_with_min_width(
                                    ui,
                                    lang,
                                    ButtonVariant::Destructive,
                                    tr_logical(
                                        lang,
                                        "Step 1: Prepare Safety Backup (Required First)",
                                        "الخطوة 1: تجهيز نسخة الأمان (مطلوب أولاً)",
                                    ),
                                    true,
                                    self.worker_verified(),
                                    Some(prepare_tip),
                                    Some(prepare_disabled_reason),
                                    Some(256.0),
                                );
                                if self.worker_verified() && ui.is_rect_visible(prep_resp.rect) {
                                    ui.painter().rect_stroke(
                                        prep_resp.rect.expand(1.5),
                                        egui::Rounding::same(9.0),
                                        egui::Stroke::new(
                                            1.4,
                                            Color32::from_rgba_unmultiplied(239, 68, 68, 175),
                                        ),
                                    );
                                }
                                if prep_resp.clicked() {
                                    self.start_with_arg("prepare", "recovery", "0".into());
                                }
                            } else if rtl::button_styled_with_min_width(
                                ui,
                                lang,
                                ButtonVariant::Secondary,
                                tr_logical(lang, "Restore All Settings", "استرجاع كل الإعدادات"),
                                false,
                                self.worker_verified(),
                                Some(tr_logical(
                                    lang,
                                    "Restores only the original Windows settings recorded by PC Detective (not a Windows reset).",
                                    "يعيد فقط إعدادات ويندوز الأصلية التي سجّلها PC Detective (وليس إعادة ضبط المصنع لويندوز).",
                                )),
                                Some(prepare_disabled_reason),
                                Some(154.0),
                            )
                            .clicked()
                            {
                                self.confirm = Some("all");
                                self.confirm_from_advanced = false;
                            }
                        });

                        let adv_label = if self.advanced_open {
                            tr_logical(lang, "Advanced ▲", "متقدم ▲")
                        } else {
                            tr_logical(lang, "Advanced ▼", "متقدم ▼")
                        };
                        if rtl::button_styled_with_min_width(
                            ui,
                            lang,
                            ButtonVariant::Secondary,
                            adv_label,
                            self.advanced_open,
                            true,
                            Some(tr_logical(
                                lang,
                                "Undo Last Change, Re-verify Recovery, Restore Points, Journal & Emergency Recovery.",
                                "التراجع عن آخر تغيير، إعادة التحقق، نقاط الاستعادة، السجل المحمي، والاسترداد الطارئ.",
                            )),
                            None,
                            Some(96.0),
                        )
                        .clicked()
                        {
                            self.advanced_open = !self.advanced_open;
                        }
                    });

                    // Concise 1-line plain-language status subtitle
                    ui.add_space(4.0);
                    let subtitle_text = if !ready
                        && !busy
                        && !matches!(
                            state_kind,
                            RecoveryUiState::Failed | RecoveryUiState::Unavailable
                        ) {
                        tr_logical(
                            lang,
                            "Creates a safety backup so you can undo any change safely.",
                            "ينشئ نقطة أمان عشان تقدر ترجّع أي تعديل بأمان.",
                        )
                        .to_owned()
                    } else if is_green && !adv_view {
                        tr_logical(
                            lang,
                            "All optimizations are unlocked. You can restore your original settings anytime.",
                            "كل التحسينات مفتوحة الآن. يمكنك استرجاع إعداداتك الأصلية في أي وقت.",
                        )
                        .to_owned()
                    } else {
                        explanation.clone()
                    };
                    rtl::small(
                        ui,
                        lang,
                        &subtitle_text,
                        match state_kind {
                            RecoveryUiState::Failed => Palette::ACCENT_ROSE,
                            RecoveryUiState::Ready | RecoveryUiState::Restored => {
                                Color32::from_rgb(167, 243, 208)
                            }
                            _ => Palette::TEXT_SECONDARY,
                        },
                    );

                    // Recovery-First Single Inline Warning when pending selections exist while not ready
                    if highlight_prepare {
                        ui.add_space(6.0);
                        subcard_frame(false)
                            .fill(Color32::from_rgba_unmultiplied(239, 68, 68, 22))
                            .stroke(egui::Stroke::new(
                                1.0,
                                Color32::from_rgba_unmultiplied(239, 68, 68, 150),
                            ))
                            .show(ui, |ui| {
                                rtl::card_scope(ui, lang, |ui| {
                                    let warn_msg = if lang == Language::Arabic {
                                        format!(
                                            "اضغط «الخطوة 1: تجهيز نسخة الأمان» أولاً — تم حفظ اختياراتك ({pending_count}) وسيتم فتح التعديلات فور جاهزية نسخة الأمان."
                                        )
                                    } else {
                                        format!(
                                            "Complete Step 1 (Safety Backup) first — your {pending_count} pending selection(s) are preserved and will unlock as soon as Safety Backup is ready."
                                        )
                                    };
                                    rtl::small(ui, lang, &warn_msg, Palette::ACCENT_ROSE);
                                });
                            });
                    }

                    // Centered themed in-app confirmation modal in the selected UI language ONLY
                    if let Some(op) = self.confirm {
                        let modal_title = match op {
                            "last" => tr_logical(lang, "Undo Last Change", "التراجع عن آخر تغيير"),
                            "all" => tr_logical(lang, "Restore All Settings", "استعادة جميع الإعدادات"),
                            "selected" => tr_logical(
                                lang,
                                "Restore Selected Transaction",
                                "استعادة المعاملة المحددة",
                            ),
                            "canary" => tr_logical(
                                lang,
                                "Window Animation Verification",
                                "اختبار التحقق من حركة النوافذ",
                            ),
                            _ => tr_logical(lang, "Confirm Recovery Action", "تأكيد إجراء الاسترداد"),
                        };
                        let prompt = match op {
                            "last" => tr_logical(
                                lang,
                                "Undo only the most recent PC Detective optimization transaction and restore its exact original Windows values? Administrator approval (UAC) is required.",
                                "هل تريد التراجع عن أحدث معاملة تحسين لـ PC Detective فقط واستعادة قيم ويندوز الأصلية بدقة؟ يتطلب ذلك تفويض المسؤول (UAC).",
                            ),
                            "all" => tr_logical(
                                lang,
                                "Restore all original Windows settings recorded by PC Detective? This restores only settings changed by PC Detective — it is NOT a Windows factory reset, and any external settings you changed manually are protected.",
                                "هل تريد استعادة جميع إعدادات ويندوز الأصلية التي سجّلها PC Detective؟ هذه العملية تعيد فقط التعديلات المسجلة عبر البرنامج — وليست إعادة ضبط مصنع لويندوز، مع حماية التغييرات اليدوية الخارجية.",
                            ),
                            "selected" => tr_logical(
                                lang,
                                "Restore the selected optimization transaction back to its exact original values?",
                                "هل تريد استعادة معاملة التحسين المحددة إلى قيمها الأصلية بدقة؟",
                            ),
                            "canary" => tr_logical(
                                lang,
                                "Run the reversible window-animation verification test (creates a Windows restore point)?",
                                "هل تريد تنفيذ اختبار التحقق القابل للعكس لحركة النوافذ (ينشئ نقطة استعادة)؟",
                            ),
                            _ => tr_logical(
                                lang,
                                "Continue this administrator recovery action?",
                                "هل تريد المتابعة بصلاحية مسؤول ويندوز؟",
                            ),
                        };
                        let mut confirmed = false;
                        let mut cancelled = false;
                        egui::Window::new(rtl::visual_str(lang, modal_title))
                            .id(egui::Id::new("pcdx_recovery_confirm_modal"))
                            .collapsible(false)
                            .resizable(false)
                            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                            .default_width(500.0)
                            .max_width(540.0)
                            .frame(
                                egui::Frame::window(ui.style())
                                    .fill(Palette::BG_CARD)
                                    .stroke(egui::Stroke::new(1.2, Palette::ACCENT_PURPLE))
                                    .rounding(egui::Rounding::same(12.0))
                                    .inner_margin(egui::Margin::same(16.0)),
                            )
                            .show(ui.ctx(), |ui| {
                                rtl::card_scope(ui, lang, |ui| {
                                    rtl::label_colored(ui, lang, prompt, Palette::TEXT_PRIMARY);
                                    if op == "last" {
                                        ui.add_space(8.0);
                                        subcard_frame(false).show(ui, |ui| {
                                            rtl::card_scope(ui, lang, |ui| {
                                                rtl::strong(
                                                    ui,
                                                    lang,
                                                    tr_logical(
                                                        lang,
                                                        "What Undo will restore:",
                                                        "ما الذي سيعيده التراجع:",
                                                    ),
                                                    Palette::ACCENT_CYAN,
                                                );
                                                if !self.last_applied_batch_preview.is_empty() {
                                                    if let Some(ref outcome) = self.last_apply_outcome {
                                                        if let Some(tx_id) = outcome.tx_id {
                                                            let meta = if lang == Language::Arabic {
                                                                format!(
                                                                    "أحدث دفعة مطبّقة في هذه الجلسة (المعاملة #{tx_id} • {} إعدادات):",
                                                                    self.last_applied_batch_preview.len()
                                                                )
                                                            } else {
                                                                format!(
                                                                    "Latest batch applied this session (TX #{tx_id} • {} setting(s)):",
                                                                    self.last_applied_batch_preview.len()
                                                                )
                                                            };
                                                            rtl::small(ui, lang, &meta, Palette::TEXT_SECONDARY);
                                                        }
                                                    }
                                                    for (en_lbl, ar_lbl) in self.last_applied_batch_preview.iter().take(6) {
                                                        let item = if lang == Language::Arabic { ar_lbl } else { en_lbl };
                                                        rtl::small(ui, lang, &format!("• {item}"), Palette::TEXT_PRIMARY);
                                                    }
                                                    if self.last_applied_batch_preview.len() > 6 {
                                                        let extra = self.last_applied_batch_preview.len() - 6;
                                                        let more = if lang == Language::Arabic {
                                                            format!("• +{extra} إعدادات إضافية ضمن نفس الدفعة")
                                                        } else {
                                                            format!("• +{extra} more setting(s) in the same batch")
                                                        };
                                                        rtl::small(ui, lang, &more, Palette::TEXT_MUTED);
                                                    }
                                                } else if let Some(StructuredReportSummary::JournalStatus { active, .. }) =
                                                    &self.structured
                                                {
                                                    let summary = if lang == Language::Arabic {
                                                        format!("يوجد حالياً {active} معاملة نشطة في السجل المحمي — سيعيد التراجع كامل أحدث دفعة مطبّقة.")
                                                    } else {
                                                        format!("{active} active transaction(s) recorded in protected journal — Undo will revert the entire most recent batch.")
                                                    };
                                                    rtl::small(ui, lang, &summary, Palette::TEXT_SECONDARY);
                                                } else {
                                                    rtl::small(
                                                        ui,
                                                        lang,
                                                        tr_logical(
                                                            lang,
                                                            "Reverts the entire most recent optimization batch recorded in protected Recovery storage (including split security/service steps sharing the same restore point).",
                                                            "يعيد كامل أحدث دفعة تحسينات مسجّلة في مخزن الاسترداد المحمي (بما فيها الخطوات المقسّمة المشتركة في نفس نقطة الاستعادة).",
                                                        ),
                                                        Palette::TEXT_SECONDARY,
                                                    );
                                                }
                                            });
                                        });
                                    }
                                    ui.add_space(12.0);
                                    rtl::row_wrapped(ui, lang, |ui| {
                                        if rtl::button_styled_with_min_width(
                                            ui,
                                            lang,
                                            ButtonVariant::Primary,
                                            tr_logical(lang, "Confirm & Continue", "تأكيد ومتابعة"),
                                            false,
                                            true,
                                            None,
                                            None,
                                            Some(138.0),
                                        )
                                        .clicked()
                                        {
                                            confirmed = true;
                                        }
                                        if rtl::button_styled_with_min_width(
                                            ui,
                                            lang,
                                            ButtonVariant::Secondary,
                                            tr_logical(lang, "Cancel", "إلغاء"),
                                            false,
                                            true,
                                            None,
                                            None,
                                            Some(96.0),
                                        )
                                        .clicked()
                                        {
                                            cancelled = true;
                                        }
                                    });
                                });
                            });
                        if confirmed {
                            let from_adv = self.confirm_from_advanced;
                            self.confirm = None;
                            self.confirm_from_advanced = false;
                            let store = if op == "canary" || (from_adv && self.canary_store) {
                                "canary"
                            } else {
                                "recovery"
                            };
                            self.start_with_arg(op, store, self.tx.to_string());
                        } else if cancelled {
                            self.confirm = None;
                            self.confirm_from_advanced = false;
                        }
                    }

                    // Clean dismissible operation result banner (non-apply recovery actions)
                    let mut clear_now = false;
                    if self.last_op.as_deref() != Some("apply") {
                        if let Some((ok, summary_text)) = self.status_banner(lang) {
                            let tone = if ok {
                                SeverityTone::Ok
                            } else {
                                SeverityTone::Critical
                            };
                            ui.add_space(6.0);
                            subcard_frame(ok).show(ui, |ui| {
                                rtl::card_scope(ui, lang, |ui| {
                                    rtl::row_wrapped(ui, lang, |ui| {
                                        rtl::pill(
                                            ui,
                                            lang,
                                            tone,
                                            if ok {
                                                tr_logical(lang, "Verified", "تم التحقق")
                                            } else {
                                                tr_logical(lang, "Action Needed", "يتطلب إجراءً")
                                            },
                                        );
                                        rtl::small(
                                            ui,
                                            lang,
                                            summary_text,
                                            Palette::TEXT_PRIMARY,
                                        );
                                        if rtl::button_styled_with_min_width(
                                            ui,
                                            lang,
                                            ButtonVariant::Secondary,
                                            tr_logical(lang, "Dismiss", "إخفاء"),
                                            false,
                                            true,
                                            None,
                                            None,
                                            Some(64.0),
                                        )
                                        .clicked()
                                        {
                                            clear_now = true;
                                        }
                                    });
                                    match &self.structured {
                                        Some(StructuredReportSummary::RestorePoints(rows))
                                            if !rows.is_empty() =>
                                        {
                                            ui.add_space(4.0);
                                            for row in rows.iter().rev().take(4) {
                                                rtl::small(
                                                    ui,
                                                    lang,
                                                    &format!(
                                                        "• #{}  {}",
                                                        row.sequence_number, row.description
                                                    ),
                                                    Palette::TEXT_SECONDARY,
                                                );
                                            }
                                        }
                                        Some(StructuredReportSummary::JournalStatus {
                                            total,
                                            active,
                                            rolled_back,
                                        }) => {
                                            ui.add_space(4.0);
                                            rtl::row_wrapped(ui, lang, |ui| {
                                                rtl::pill(
                                                    ui,
                                                    lang,
                                                    SeverityTone::Info,
                                                    &if lang == Language::Arabic {
                                                        format!("المعاملات المسجلة: {total}")
                                                    } else {
                                                        format!("Recorded: {total}")
                                                    },
                                                );
                                                rtl::pill(
                                                    ui,
                                                    lang,
                                                    if *active > 0 {
                                                        SeverityTone::Warn
                                                    } else {
                                                        SeverityTone::Ok
                                                    },
                                                    &if lang == Language::Arabic {
                                                        format!("النشطة حالياً: {active}")
                                                    } else {
                                                        format!("Active: {active}")
                                                    },
                                                );
                                                rtl::pill(
                                                    ui,
                                                    lang,
                                                    SeverityTone::Neutral,
                                                    &if lang == Language::Arabic {
                                                        format!("المستعادة: {rolled_back}")
                                                    } else {
                                                        format!("Restored: {rolled_back}")
                                                    },
                                                );
                                            });
                                        }
                                        _ => {}
                                    }
                                });
                            });
                        }
                    }
                    if clear_now {
                        self.clear_report();
                    }

                    // Expandable Advanced Recovery & Always-Accessible Emergency Tools Drawer
                    if self.advanced_open {
                        ui.add_space(8.0);
                        ui.separator();
                        ui.add_space(6.0);
                        request_refresh |=
                            self.render_advanced_drawer_contents(ui, lang, host, busy, adv_view);
                    }
                });
            });

        request_refresh
    }

    fn render_advanced_drawer_contents(
        &mut self,
        ui: &mut Ui,
        lang: Language,
        host: Option<&HostRecoveryReadOnlyStatus>,
        busy: bool,
        adv_view: bool,
    ) -> bool {
        let mut request_refresh = false;

        // Secondary Recovery Actions moved cleanly into Advanced drawer:
        // Undo Last Change, Re-verify Recovery, List Restore Points, Inspect Protected Journal,
        // Emergency Recovery, and Windows System Restore.
        let worker_ok = self.worker_verified();
        rtl::row_wrapped(ui, lang, |ui| {
            rtl::strong(
                ui,
                lang,
                tr_logical(
                    lang,
                    "Advanced & Emergency Recovery",
                    "الاسترداد المتقدم والطارئ",
                ),
                Palette::ACCENT_PURPLE_SOFT,
            );
            if rtl::button_styled_with_min_width(
                ui,
                lang,
                ButtonVariant::Secondary,
                tr_logical(lang, "Undo Last Change", "التراجع عن آخر تغيير"),
                false,
                !busy && worker_ok && self.confirm.is_none(),
                Some(tr_logical(
                    lang,
                    "Restores only the most recent optimization transaction back to its exact original values.",
                    "يعكس أحدث معاملة تحسين فقط ويعيد القيم الأصلية بدقة.",
                )),
                None,
                Some(132.0),
            )
            .clicked()
            {
                self.confirm = Some("last");
                self.confirm_from_advanced = false;
            }
            if rtl::button_styled_with_min_width(
                ui,
                lang,
                ButtonVariant::Secondary,
                tr_logical(lang, "Re-verify Recovery", "إعادة التحقق من الاسترداد"),
                false,
                !busy && worker_ok && self.confirm.is_none(),
                Some(tr_logical(
                    lang,
                    "Re-verifies Windows System Protection and encrypted recovery storage without consuming a restore point.",
                    "يعيد التحقق من حماية النظام ومخزن الاسترداد المشفّر دون استهلاك حصة نقاط الاستعادة.",
                )),
                None,
                Some(142.0),
            )
            .clicked()
            {
                self.start_with_arg("prepare", "recovery", "0".into());
            }
            if rtl::button_styled_with_min_width(
                ui,
                lang,
                ButtonVariant::Secondary,
                tr_logical(lang, "Open Windows System Restore", "فتح استعادة نظام ويندوز"),
                false,
                !busy,
                Some(tr_logical(
                    lang,
                    "Launches Windows System Restore (rstrui.exe) directly — always available even if recovery preparation fails.",
                    "يفتح أداة استعادة نظام ويندوز (rstrui.exe) مباشرة — متاح دائماً حتى لو فشلت التهيئة.",
                )),
                None,
                Some(168.0),
            )
            .clicked()
            {
                self.start_with_arg("windows", "recovery", "0".into());
            }
            if rtl::button_styled_with_min_width(
                ui,
                lang,
                ButtonVariant::Secondary,
                tr_logical(lang, "Refresh Recovery Status", "تحديث حالة الاسترداد"),
                false,
                true,
                None,
                None,
                Some(144.0),
            )
            .clicked()
            {
                request_refresh = true;
            }
        });

        if !self.operation_history.is_empty() {
            ui.add_space(6.0);
            egui::CollapsingHeader::new(rtl::visual_str(
                lang,
                tr_logical(lang, "Operation History", "سجل العمليات الأخيرة"),
            ))
            .id_salt("pcdx_recovery_op_history")
            .default_open(false)
            .show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    for entry in self.operation_history.iter().rev().take(8) {
                        let tone = if entry.ok {
                            SeverityTone::Ok
                        } else {
                            SeverityTone::Warn
                        };
                        let text = match lang {
                            Language::English => &entry.summary_en,
                            Language::Arabic => &entry.summary_ar,
                        };
                        rtl::row_wrapped(ui, lang, |ui| {
                            rtl::pill(ui, lang, tone, &entry.timestamp_utc);
                            rtl::small(ui, lang, text, Palette::TEXT_SECONDARY);
                        });
                    }
                });
            });
        }

        ui.add_space(4.0);
        rtl::small(
            ui,
            lang,
            tr_logical(
                lang,
                "Emergency offline recovery remains available even in Windows Safe Mode without the desktop app.",
                "يبقى الاسترداد الطارئ دون واجهة متاحاً حتى في الوضع الآمن لويندوز.",
            ),
            Palette::TEXT_MUTED,
        );

        if let Some(h) = host {
            ui.add_space(6.0);
            rtl::row_wrapped(ui, lang, |ui| {
                let (sp_tone, sp_text) = match &h.protection {
                    Ok(info) if info.availability == SystemRestoreAvailability::Available => (
                        SeverityTone::Ok,
                        tr_logical(
                            lang,
                            "Windows System Protection: Available",
                            "حماية نظام ويندوز: متاحة",
                        )
                        .to_owned(),
                    ),
                    Ok(info) => {
                        let avail_lbl = match (info.availability, lang) {
                            (SystemRestoreAvailability::Available, Language::English) => {
                                "Available"
                            }
                            (SystemRestoreAvailability::Available, Language::Arabic) => "متاحة",
                            (
                                SystemRestoreAvailability::SystemProtectionDisabled,
                                Language::English,
                            ) => "Disabled on C:",
                            (
                                SystemRestoreAvailability::SystemProtectionDisabled,
                                Language::Arabic,
                            ) => "معطّلة على القرص C:",
                            (SystemRestoreAvailability::ServiceUnavailable, Language::English) => {
                                "VSS Service Unavailable"
                            }
                            (SystemRestoreAvailability::ServiceUnavailable, Language::Arabic) => {
                                "خدمة VSS غير متاحة"
                            }
                            (SystemRestoreAvailability::AccessDenied, Language::English) => {
                                "Requires Administrator Check"
                            }
                            (SystemRestoreAvailability::AccessDenied, Language::Arabic) => {
                                "يتطلب فحصاً بصلاحية المسؤول"
                            }
                            (SystemRestoreAvailability::Unsupported, Language::English) => {
                                "Unsupported OS"
                            }
                            (SystemRestoreAvailability::Unsupported, Language::Arabic) => {
                                "نظام غير مدعوم"
                            }
                            (SystemRestoreAvailability::Unknown, Language::English) => "Unknown",
                            (SystemRestoreAvailability::Unknown, Language::Arabic) => "غير معروفة",
                        };
                        (
                            SeverityTone::Warn,
                            format!(
                                "{}: {avail_lbl}",
                                tr_logical(lang, "Windows System Protection", "حماية نظام ويندوز"),
                            ),
                        )
                    }
                    Err(e) => {
                        let (en, ar) = sanitize_user_facing_error(e);
                        let clean = match lang {
                            Language::English => en,
                            Language::Arabic => ar,
                        };
                        (
                            SeverityTone::Warn,
                            format!(
                                "{}: {clean}",
                                tr_logical(lang, "Windows System Protection", "حماية نظام ويندوز"),
                            ),
                        )
                    }
                };
                rtl::pill(ui, lang, sp_tone, &sp_text);
                let store_ok = h.key_file_exists && h.journal_file_exists && h.seal_file_exists;
                let (store_tone, store_lbl) = if store_ok {
                    (
                        SeverityTone::Ok,
                        tr_logical(
                            lang,
                            "Protected Journal: Verified",
                            "سجل الاسترداد المحمي: جاهز",
                        ),
                    )
                } else if h.programdata_dir_exists {
                    (
                        SeverityTone::Info,
                        tr_logical(
                            lang,
                            "Protected Journal: Admin-protected (UAC to verify)",
                            "سجل الاسترداد المحمي: مقفل للمسؤول (يتطلب UAC للتحقق)",
                        ),
                    )
                } else {
                    (
                        SeverityTone::Neutral,
                        tr_logical(
                            lang,
                            "Protected Journal: Not initialized",
                            "سجل الاسترداد المحمي: غير مهيّأ",
                        ),
                    )
                };
                rtl::pill(ui, lang, store_tone, store_lbl);
            });

            if let Ok(points) = &h.restore_points {
                if !points.is_empty() {
                    ui.add_space(4.0);
                    rtl::small(
                        ui,
                        lang,
                        tr_logical(lang, "Recent Restore Points:", "أحدث نقاط الاستعادة:"),
                        Palette::TEXT_SECONDARY,
                    );
                    for p in points.iter().rev().take(4) {
                        rtl::small(
                            ui,
                            lang,
                            &format!(
                                "#{}  {}  {}",
                                p.sequence_number, p.creation_time, p.description
                            ),
                            Palette::TEXT_MUTED,
                        );
                    }
                }
            }
        }

        if adv_view {
            if let Some(Err(reason)) = &self.worker_boundary {
                ui.add_space(4.0);
                let (en, ar) = sanitize_user_facing_error(reason);
                rtl::small(
                    ui,
                    lang,
                    match lang {
                        Language::English => &en,
                        Language::Arabic => &ar,
                    },
                    Palette::ACCENT_AMBER,
                );
            }
        }

        // Advanced Diagnostic Worker Controls (exposed in Advanced View)
        if adv_view {
            ui.add_space(6.0);
            ui.add_enabled_ui(!busy && self.confirm.is_none(), |ui| {
                rtl::row_wrapped(ui, lang, |ui| {
                    if rtl::selectable(
                        ui,
                        lang,
                        !self.canary_store,
                        tr_logical(lang, "Production Journal", "السجل الفعلي"),
                    )
                    .clicked()
                    {
                        self.canary_store = false;
                    }
                    if rtl::selectable(
                        ui,
                        lang,
                        self.canary_store,
                        tr_logical(lang, "Animation Test Journal", "سجل اختبار الحركة"),
                    )
                    .clicked()
                    {
                        self.canary_store = true;
                    }
                    rtl::small(
                        ui,
                        lang,
                        tr_logical(lang, "Transaction #:", "رقم المعاملة:"),
                        Palette::TEXT_MUTED,
                    );
                    ui.add(egui::DragValue::new(&mut self.tx).range(1..=u64::MAX));
                });
                ui.add_space(4.0);
                rtl::row_wrapped(ui, lang, |ui| {
                    for &(op, en, ar) in ADVANCED_ACTIONS {
                        let enabled = match op {
                            "canary" => self.worker_verified() && self.preflight_seen,
                            "preflight" => true,
                            _ => self.worker_verified(),
                        };
                        if rtl::button_styled(
                            ui,
                            lang,
                            ButtonVariant::Secondary,
                            tr_logical(lang, en, ar),
                            false,
                            enabled,
                            None,
                            None,
                        )
                        .clicked()
                        {
                            if op == "preflight" {
                                self.start_with_arg(op, "canary", "0".into());
                            } else {
                                self.confirm = Some(op);
                                self.confirm_from_advanced = true;
                            }
                        }
                    }
                });
            });
        }

        // Technical Details remain strictly collapsed by default (even in Advanced View)
        ui.add_space(6.0);
        egui::CollapsingHeader::new(rtl::rich(
            lang,
            tr_logical(lang, "Technical Details", "التفاصيل التقنية"),
        ))
        .default_open(false)
        .show(ui, |ui| {
            rtl::small(
                ui,
                lang,
                tr_logical(
                    lang,
                    "Emergency Safe Mode CLI: \"C:\\Program Files\\PC Detective X\\pcdx-emergency-recovery.exe\" restore-all-v2 \"C:\\ProgramData\\PCDetectiveX\\Recovery\" --confirm-emergency-rollback",
                    "أمر أداة الطوارئ للوضع الآمن: \"C:\\Program Files\\PC Detective X\\pcdx-emergency-recovery.exe\" restore-all-v2 \"C:\\ProgramData\\PCDetectiveX\\Recovery\" --confirm-emergency-rollback",
                ),
                Palette::TEXT_MUTED,
            );
            if let Some(h) = host {
                ui.add_space(4.0);
                rtl::small(
                    ui,
                    lang,
                    &format!(
                        "Store: C:\\ProgramData\\PCDetectiveX\\Recovery | Key: {} | Journal: {} | Seal: {} | Checked (UTC): {}",
                        h.key_file_exists,
                        h.journal_file_exists,
                        h.seal_file_exists,
                        h.checked_at_utc
                    ),
                    Palette::TEXT_MUTED,
                );
            }
            if let Some(detail) = &self.report_detail {
                ui.add_space(4.0);
                rtl::small(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Last Operation Diagnostic Output:",
                        "المخرجات التشخيصية لآخر عملية:",
                    ),
                    Palette::TEXT_SECONDARY,
                );
                render_diagnostic_detail(ui, detail);
            }
        });

        request_refresh
    }

    pub(super) fn render_simplified_for_mode(
        &mut self,
        ui: &mut Ui,
        lang: Language,
        host: Option<&HostRecoveryReadOnlyStatus>,
        adv_view: bool,
    ) -> bool {
        self.render_compact_panel(ui, lang, host, 0, adv_view)
    }

    fn start_with_arg(&mut self, op: &'static str, store: &'static str, tx_arg: String) {
        if op == "preflight" {
            self.preflight_seen = false;
        }
        let (sender, rx) = crossbeam_channel::bounded(1);
        match std::thread::Builder::new()
            .name("pcdx-recovery-action".into())
            .spawn(move || {
                let _ = sender.send(operation_report(op, store, &tx_arg));
            }) {
            Ok(_) => {
                self.job = Some(rx);
                self.active_op = Some(op);
                self.summary = None;
                self.structured = None;
                self.report_detail = None;
                self.report_ok = None;
            }
            Err(e) => {
                self.last_op = Some(op.to_owned());
                self.report_ok = Some(false);
                self.summary = Some(sanitize_user_facing_error(&e.to_string()));
                self.structured = None;
            }
        }
    }
}

fn operation_report(op: &str, store: &str, tx_arg: &str) -> Result<OperationReport, String> {
    if op == "preflight" {
        let dir = PathBuf::from(r"C:\ProgramData\PCDetectiveX\HostCanary_VisualAnimation");
        let pre = preflight_host_canary_read_only(&dir)?;
        let ready = pre.gaming_safety_gate.clear
            && pre.visual_animation_observed.is_some()
            && !pre.visual_animation_policy_controlled;
        let detail = serde_json::to_string_pretty(&pre).map_err(|e| e.to_string())?;
        let (ok, summary_en, summary_ar, structured) = summarize_worker_json(op, &detail);
        return Ok(OperationReport {
            op: op.to_owned(),
            summary_en,
            summary_ar,
            structured,
            detail,
            ok,
            restored_production_ids: Vec::new(),
            canary_preflight: Some(ready),
            prepared_ok: false,
            setup_monitoring_ok: false,
            setup_thermal_sensor_ok: false,
            apply_outcome: None,
        });
    }
    let detail = run_action(op, store, tx_arg)?;
    let (ok, summary_en, summary_ar, structured) = summarize_worker_json(op, &detail);
    let setup_monitoring_ok = op == "setup-monitoring" && ok;
    let setup_thermal_sensor_ok = op == "setup-thermal-sensor"
        && ok
        && serde_json::from_str::<serde_json::Value>(&detail)
            .ok()
            .and_then(|v| v.get("reboot_required").and_then(|r| r.as_bool()))
            != Some(true);
    let setup_recovery_ready = setup_monitoring_ok
        && serde_json::from_str::<serde_json::Value>(&detail)
            .ok()
            .and_then(|v| v.get("recovery_ready").and_then(|r| r.as_bool()))
            == Some(true);
    let prepared_ok = store == "recovery" && ((op == "prepare" && ok) || setup_recovery_ready);
    let apply_outcome = if op == "apply" {
        parse_apply_outcome(&detail)
    } else {
        None
    };
    Ok(OperationReport {
        op: op.to_owned(),
        summary_en,
        summary_ar,
        structured,
        ok,
        restored_production_ids: if store == "recovery" && ok {
            restored_ids(op, &detail).unwrap_or_default()
        } else {
            Vec::new()
        },
        detail,
        canary_preflight: None,
        prepared_ok,
        setup_monitoring_ok,
        setup_thermal_sensor_ok,
        apply_outcome,
    })
}

fn run_action(op: &str, store: &str, tx_arg: &str) -> Result<String, String> {
    if op == "windows" {
        pcdx_recovery::gaming::require_clear()?;
        use windows::{
            core::{w, PCWSTR},
            Win32::{
                System::SystemInformation::GetSystemDirectoryW,
                UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL},
            },
        };
        let mut sysdir = [0u16; 512];
        let n = unsafe { GetSystemDirectoryW(Some(&mut sysdir)) } as usize;
        if n == 0 || n >= sysdir.len() {
            return Err("Windows system directory unavailable".into());
        }
        let path: Vec<_> = sysdir[..n]
            .iter()
            .copied()
            .chain("\\rstrui.exe\0".encode_utf16())
            .collect();
        let result = unsafe {
            ShellExecuteW(
                None,
                w!("open"),
                PCWSTR(path.as_ptr()),
                None,
                None,
                SW_SHOWNORMAL,
            )
        };
        if result.0 as isize <= 32 {
            let code = result.0 as isize;
            return Err(format!(
                "Windows System Restore launch failed ({code}) / تعذّر فتح استعادة النظام في ويندوز ({code})"
            ));
        }
        return Ok("Windows System Restore opened / تم فتح استعادة النظام".into());
    }
    let exe = std::env::current_exe()
        .map_err(|e| e.to_string())?
        .with_file_name("pcdx-optimizer-worker.exe");
    verify_recovery_binary(
        &exe,
        option_env!("PCDX_WORKER_SHA256")
            .ok_or("Release worker hash missing / بصمة العامل مفقودة")?,
    )?;
    let sid = crate::windows::native_helper_ipc::query_process_user_sid_string(std::process::id())?;
    use windows::core::{w, PCWSTR};
    use windows::Win32::{
        Foundation::CloseHandle,
        System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE},
        UI::{
            Shell::{
                ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
            },
            WindowsAndMessaging::SW_HIDE,
        },
    };
    let path: Vec<_> = exe
        .to_string_lossy()
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let report = pcdx_optimizer::recovery_report::ReportBuffer::create()?;
    let args: Vec<_> = format!("recovery-ui {op} {sid} {store} {tx_arg} {}", report.token())
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: w!("runas"),
        lpFile: PCWSTR(path.as_ptr()),
        lpParameters: PCWSTR(args.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    unsafe {
        ShellExecuteExW(&mut info)
            .map_err(|e| format_uac_launch_error(e.code().0, &e.to_string()))?;
        if info.hProcess.is_invalid() {
            return Err(
                "Elevated recovery process handle unavailable — zero verified output received. / تعذّر الحصول على مقبض عملية الاسترداد المصعّدة."
                    .into(),
            );
        }
        let waited = WaitForSingleObject(info.hProcess, INFINITE);
        let mut code = 1;
        let status = GetExitCodeProcess(info.hProcess, &mut code);
        CloseHandle(info.hProcess).map_err(|e| e.to_string())?;
        status.map_err(|e| e.to_string())?;
        if code == u32::from(pcdx_optimizer::recovery_report::PROFILE_MISMATCH_EXIT) {
            return Err(pcdx_optimizer::recovery_report::PROFILE_MISMATCH.into());
        }
        if code != 0 {
            return Err(report
                .read()
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| {
                    format!(
                        "Recovery worker exited with code {code} / توقّف عامل الاسترداد برمز خروج {code}"
                    )
                }));
        }
        if waited.0 != 0 {
            return Err(format!("Recovery worker / عامل الاسترداد ({code})"));
        }
    }
    report.read()
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DiagnosticDetailLine {
    Ltr(String),
    ArabicField { key: String, value: String },
}

fn split_diagnostic_detail_lines(detail: &str) -> Vec<DiagnosticDetailLine> {
    let pretty = serde_json::from_str::<serde_json::Value>(detail.trim())
        .ok()
        .and_then(|v| serde_json::to_string_pretty(&v).ok());
    let source = pretty.as_deref().unwrap_or(detail);
    let mut lines = Vec::new();
    for line in source.lines() {
        if crate::ui::i18n::contains_arabic(line) {
            let trimmed = line.trim();
            if let Some((key_part, val_part)) = trimmed.split_once(": ") {
                let val_no_comma = val_part.trim_end_matches(',');
                if let Ok(decoded) = serde_json::from_str::<String>(val_no_comma) {
                    if crate::ui::i18n::contains_arabic(&decoded) {
                        lines.push(DiagnosticDetailLine::ArabicField {
                            key: format!("{key_part}:"),
                            value: decoded,
                        });
                        continue;
                    }
                }
            }
        }
        lines.push(DiagnosticDetailLine::Ltr(line.to_owned()));
    }
    lines
}

fn render_diagnostic_detail(ui: &mut Ui, detail: &str) {
    let entries = split_diagnostic_detail_lines(detail);
    ui.with_layout(egui::Layout::top_down(egui::Align::LEFT), |ui| {
        for entry in entries {
            match entry {
                DiagnosticDetailLine::Ltr(line) => {
                    rtl::small(ui, Language::English, &line, Palette::TEXT_MUTED);
                }
                DiagnosticDetailLine::ArabicField { key, value } => {
                    rtl::small(ui, Language::English, &key, Palette::TEXT_SECONDARY);
                    ui.with_layout(egui::Layout::top_down(egui::Align::RIGHT), |ui| {
                        rtl::small(ui, Language::Arabic, &value, Palette::TEXT_MUTED);
                    });
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rollback_receipts_require_complete_consistent_ids() {
        let good = r#"[{"tx_id":7,"final_state":"RolledBack","conflict_resource":null}]"#;
        assert_eq!(restored_ids("all", good), Some(vec![7]));
        for bad in [
            "{}",
            "[]",
            "OK",
            &good.replace("RolledBack", "Committed"),
            &good.replace("null", "\"svc\""),
        ] {
            assert!(!summarize_worker_json("all", bad).0);
        }
        assert_eq!(
            restored_ids(
                "last",
                "Rolled back transaction #8 / تم التراجع عن المعاملة #8"
            ),
            Some(vec![8])
        );
        assert!(
            !summarize_worker_json(
                "selected",
                "Transaction #8 restored / تمت استعادة المعاملة #7"
            )
            .0
        );
    }

    #[test]
    fn previous_ready_timestamp_or_visible_files_cannot_verify_journal_integrity() {
        let mut c = Controls::default();
        c.set_worker_boundary(Some(Ok(())));
        c.seed_verified_ready_from_settings(Some("2026-12-03T10:00:00Z"));
        let mut h = host_status_with_availability(SystemRestoreAvailability::Available);
        h.programdata_dir_exists = true;
        h.key_file_exists = true;
        h.seal_file_exists = true;
        h.journal_file_exists = true;
        assert!(!c.is_recovery_ready(Some(&h)));
        c.prepared_in_session = true;
        assert!(c.is_recovery_ready(Some(&h)));
        assert!(!c.is_recovery_ready(Some(&host_status_with_availability(
            SystemRestoreAvailability::SystemProtectionDisabled
        ))));
    }
    #[test]
    fn apply_requires_real_counts_and_both_transaction_and_restore_point() {
        for raw in [
            "{}",
            "done",
            r#"{"applied_count":1}"#,
            r#"{"applied_count":1,"tx_id":2}"#,
            r#"{"applied_count":0}"#,
            r#"{"applied_count":1,"tx_id":2,"restore_point_sequence":5,"failed_count":"0"}"#,
        ] {
            assert!(!summarize_worker_json("apply", raw).0, "{raw}");
        }
        assert!(!summarize_worker_json("prepare", "done").0);
    }
    #[test]
    fn monitoring_consent_requires_a_verified_setup_receipt() {
        for raw in [
            "",
            "ok",
            "{",
            "{}",
            r#"{"mode":"history","monitoring_group_verified":true}"#,
            r#"{"mode":"setup-monitoring","monitoring_group_verified":"true"}"#,
            r#"{"mode":"setup-monitoring","monitoring_group_verified":false,"recovery_ready":true}"#,
        ] {
            assert!(!summarize_worker_json("setup-monitoring", raw).0, "{raw}");
        }
        let valid = r#"{"mode":"setup-monitoring","monitoring_group_verified":true,"recovery_ready":false}"#;
        assert!(summarize_worker_json("setup-monitoring", valid).0);
    }

    #[test]
    fn summarize_prepare_without_restore_point_sequence_reports_ready_bilingually() {
        let raw = r#"{"mode":"prepare-recovery","ready":true,"system_protection_enabled":true,"restore_point_policy":"created_fresh_before_apply"}"#;
        let (ok, en, ar, _) = summarize_worker_json("prepare", raw);
        assert!(ok);
        assert!(en.contains("System Protection is ready"));
        assert!(en.contains("fresh Windows restore point"));
        assert!(ar.contains("اكتملت تهيئة الاسترداد"));
        assert!(!looks_like_raw_technical_output(&en));
        assert!(!looks_like_raw_technical_output(&ar));
    }

    #[test]
    fn summarize_prepare_with_restore_point_sequence_includes_number() {
        let raw = r#"{"mode":"prepare-recovery","ready":true,"restore_point_sequence":42}"#;
        let (ok, en, ar, _) = summarize_worker_json("prepare", raw);
        assert!(ok);
        assert!(en.contains("#42"));
        assert!(ar.contains("#42"));
        assert!(!looks_like_raw_technical_output(&en));
    }

    #[test]
    fn summarize_points_and_history_never_emit_raw_json_sids_or_paths() {
        let raw_points = r#"[{"availability":"Available","system_drive":"C:","protection_enabled":true,"detail":"SPP=PROTECTED_IN_SPP_CLIENTS; VSS=Manual/Running"},[{"sequence_number":1,"description":"PC Detective X V7 [PCDX-V7-opt-1234]","creation_time":"20261202124925.071489-000"}]]"#;
        let (ok, en, ar, structured) = summarize_worker_json("points", raw_points);
        assert!(ok);
        assert!(en.contains("1 restore point"));
        assert!(en.contains("#1"));
        assert!(ar.contains("#1"));
        assert!(!looks_like_raw_technical_output(&en));
        assert!(!looks_like_raw_technical_output(&ar));
        assert!(!en.contains("SPP="));
        assert!(!en.contains('{'));
        assert!(matches!(
            structured,
            Some(StructuredReportSummary::RestorePoints(ref v)) if v.len() == 1 && v[0].sequence_number == 1
        ));

        let raw_points_disabled = r#"[{"availability":"SystemProtectionDisabled","system_drive":"C:","protection_enabled":false,"detail":"DisableSR=1"},[]]"#;
        let (ok_dis, en_dis, _, _) = summarize_worker_json("points", raw_points_disabled);
        assert!(
            !ok_dis,
            "must never report success when System Protection is disabled"
        );
        assert!(!looks_like_raw_technical_output(&en_dis));

        let raw_history = r#"{"status":"Verified","store_dir":"C:\\ProgramData\\PCDetectiveX\\Recovery","store_exists":true,"acl_restrictive_admin_only":true,"integrity_verified":true,"recovery_required":false,"transaction_count":2,"transactions":[{"tx_id":1,"state":"RolledBack","target_user_sid":"S-1-5-21-1-2-3-1000"},{"tx_id":2,"state":"Committed","target_user_sid":"S-1-5-21-1-2-3-1000"}]}"#;
        let (ok_h, en_h, ar_h, struct_h) = summarize_worker_json("history", raw_history);
        assert!(ok_h);
        assert!(en_h.contains("Recovery storage verified"));
        assert!(en_h.contains("2 recorded transaction"));
        assert!(en_h.contains("1 active"));
        assert!(!en_h.contains("S-1-5-21-"));
        assert!(!en_h.contains("ProgramData"));
        assert!(!en_h.contains('{'));
        assert!(!looks_like_raw_technical_output(&en_h));
        assert!(!looks_like_raw_technical_output(&ar_h));
        assert_eq!(
            struct_h,
            Some(StructuredReportSummary::JournalStatus {
                total: 2,
                active: 1,
                rolled_back: 1
            })
        );

        let raw_history_bad = r#"{"status":"Corrupted","store_exists":true,"acl_restrictive_admin_only":true,"integrity_verified":false,"recovery_required":false,"transaction_count":1,"transactions":[]}"#;
        let (ok_bad, en_bad, _, _) = summarize_worker_json("history", raw_history_bad);
        assert!(
            !ok_bad,
            "must never report success when integrity_verified is false"
        );
        assert!(!looks_like_raw_technical_output(&en_bad));
    }

    #[test]
    fn sanitize_errors_and_uac_errors_never_leak_hresult_sids_or_raw_json() {
        let uac_other = format_uac_launch_error(
            -2_147_024_891,
            "Access is denied. (0x80070005) HRESULT C:\\Program Files\\PC Detective X",
        );
        assert!(!uac_other.contains("0x8007"));
        assert!(!uac_other.contains("HRESULT"));
        assert!(!uac_other.contains("Program Files"));

        let uac_cancel = format_uac_launch_error(-2_147_023_673, "0x800704C7");
        assert!(uac_cancel.contains("cancelled"));
        assert!(!uac_cancel.contains("0x8007"));

        let (en_raw, ar_raw) = sanitize_user_facing_error(
            r#"{"error":"DPAPI failure at C:\ProgramData\PCDetectiveX\Recovery for S-1-5-21-999 HRESULT 0x80070005"}"#,
        );
        assert!(!looks_like_raw_technical_output(&en_raw));
        assert!(!looks_like_raw_technical_output(&ar_raw));
        assert!(en_raw.contains("Technical Details"));

        let (en_sep, ar_sep) = sanitize_user_facing_error(
            "Use the same interactive Windows administrator account for UAC / استخدم نفس حساب مسؤول ويندوز التفاعلي لتفويض UAC",
        );
        assert_eq!(
            en_sep,
            "Use the same interactive Windows administrator account for UAC"
        );
        assert!(ar_sep.contains("نفس حساب مسؤول"));
    }

    #[test]
    fn rendered_recovery_panel_never_displays_raw_json_paths_or_sids_when_technical_details_collapsed(
    ) {
        fn collect_rendered_text(
            ctrl: &mut Controls,
            host: &HostRecoveryReadOnlyStatus,
            lang: Language,
            adv_view: bool,
        ) -> String {
            let ctx = egui::Context::default();
            let raw_input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1280.0, 900.0),
                )),
                ..Default::default()
            };
            let full = ctx.run(raw_input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ctrl.render_compact_panel(ui, lang, Some(host), 0, adv_view);
                });
            });
            fn walk(shape: &egui::Shape, out: &mut String) {
                match shape {
                    egui::Shape::Text(t) => {
                        out.push_str(t.galley.text());
                        out.push('\n');
                    }
                    egui::Shape::Vec(items) => {
                        for item in items {
                            walk(item, out);
                        }
                    }
                    _ => {}
                }
            }
            let mut out = String::new();
            for clipped in &full.shapes {
                walk(&clipped.shape, &mut out);
            }
            out
        }

        let host = host_status_with_availability(SystemRestoreAvailability::AccessDenied);
        let raw_history = r#"{"status":"Verified","store_dir":"C:\\ProgramData\\PCDetectiveX\\Recovery","store_exists":true,"acl_restrictive_admin_only":true,"integrity_verified":true,"recovery_required":false,"transaction_count":2,"transactions":[{"tx_id":1,"state":"RolledBack","target_user_sid":"S-1-5-21-1-2-3-1000"},{"tx_id":2,"state":"Committed","target_user_sid":"S-1-5-21-1-2-3-1000"}]}"#;
        let (ok, en, ar, structured) = summarize_worker_json("history", raw_history);
        assert!(ok);
        let mut ctrl = Controls::default();
        ctrl.set_worker_boundary(Some(Ok(())));
        ctrl.advanced_open = true;
        ctrl.last_op = Some("history".into());
        ctrl.report_ok = Some(ok);
        ctrl.summary = Some((en, ar));
        ctrl.structured = structured;
        ctrl.report_detail = Some(raw_history.into());

        for (lang, adv) in [
            (Language::English, false),
            (Language::English, true),
            (Language::Arabic, false),
            (Language::Arabic, true),
        ] {
            let rendered = collect_rendered_text(&mut ctrl, &host, lang, adv);
            assert!(
                !rendered.contains("C:\\ProgramData"),
                "leaked internal path (lang={lang:?}, adv={adv}): {rendered}"
            );
            assert!(
                !rendered.contains("C:\\Program Files"),
                "leaked install path (lang={lang:?}, adv={adv}): {rendered}"
            );
            assert!(
                !rendered.contains("S-1-5-21-"),
                "leaked SID (lang={lang:?}, adv={adv}): {rendered}"
            );
            assert!(
                !rendered.contains("acl_restrictive_admin_only"),
                "leaked raw JSON key (lang={lang:?}, adv={adv}): {rendered}"
            );
            assert!(
                !rendered.contains("Key: false"),
                "leaked internal boolean flags (lang={lang:?}, adv={adv}): {rendered}"
            );
            if lang == Language::English {
                assert!(
                    rendered.contains("Recovery storage verified"),
                    "missing clean summary: {rendered}"
                );
                assert!(rendered.contains("Recorded: 2"), "missing structured pill");
                assert!(rendered.contains("Active: 1"), "missing active pill");
            }
        }
    }

    #[test]
    fn recovery_ui_states_cover_all_seven_states_and_semantic_tones() {
        let mut c = Controls::default();
        assert_eq!(
            c.ui_state(None, Language::English).0,
            RecoveryUiState::NotReady
        );
        assert_eq!(RecoveryUiState::NotReady.tone(), SeverityTone::Warn);

        c.set_worker_boundary(Some(Err("portable".into())));
        assert_eq!(
            c.ui_state(None, Language::English).0,
            RecoveryUiState::Unavailable
        );

        c.set_worker_boundary(Some(Ok(())));
        assert_eq!(
            c.ui_state(None, Language::English).0,
            RecoveryUiState::NotReady
        );

        c.active_op = Some("prepare");
        assert_eq!(
            c.ui_state(None, Language::English).0,
            RecoveryUiState::Preparing
        );
        assert_eq!(RecoveryUiState::Preparing.tone(), SeverityTone::Info);

        c.active_op = None;
        c.prepared_in_session = true;
        assert_eq!(
            c.ui_state(None, Language::English).0,
            RecoveryUiState::Ready
        );
        assert_eq!(RecoveryUiState::Ready.tone(), SeverityTone::Ok);

        c.active_op = Some("all");
        assert_eq!(
            c.ui_state(None, Language::English).0,
            RecoveryUiState::Restoring
        );

        c.active_op = None;
        c.last_op = Some("all".into());
        c.report_ok = Some(true);
        assert_eq!(
            c.ui_state(None, Language::English).0,
            RecoveryUiState::Restored
        );
        assert_eq!(RecoveryUiState::Restored.tone(), SeverityTone::Ok);

        c.last_op = Some("prepare".into());
        c.report_ok = Some(false);
        c.summary = Some(("VSS disabled".into(), "خدمة VSS معطلة".into()));
        assert_eq!(
            c.ui_state(None, Language::English).0,
            RecoveryUiState::Failed
        );
        assert_eq!(RecoveryUiState::Failed.tone(), SeverityTone::Critical);
    }

    #[test]
    fn parse_apply_outcome_extracts_verified_counts() {
        let raw = r#"{"applied_count":3,"unchanged_count":1,"blocked_count":2,"failed_count":0,"tx_id":7,"restore_point_sequence":19}"#;
        let out = parse_apply_outcome(raw).expect("valid apply json");
        assert!(out.ok);
        assert_eq!(out.applied_count, 3);
        assert_eq!(out.unchanged_count, 1);
        assert_eq!(out.blocked_count, 2);
        assert_eq!(out.failed_count, 0);
        assert_eq!(out.tx_id, Some(7));
        assert_eq!(out.restore_point_sequence, Some(19));
    }

    fn host_status_with_availability(
        availability: SystemRestoreAvailability,
    ) -> HostRecoveryReadOnlyStatus {
        HostRecoveryReadOnlyStatus {
            checked_at_utc: "2026-12-01T00:00:00Z".into(),
            protection: Ok(SystemProtectionInfo {
                availability,
                system_drive: "C:".into(),
                protection_enabled: match availability {
                    SystemRestoreAvailability::Available => Some(true),
                    SystemRestoreAvailability::SystemProtectionDisabled => Some(false),
                    _ => None,
                },
                frequency_limit_minutes: None,
                detail: String::new(),
            }),
            restore_points: Err("AccessDenied".into()),
            programdata_dir_exists: false,
            key_file_exists: false,
            journal_file_exists: false,
            seal_file_exists: false,
        }
    }

    #[test]
    fn standard_user_access_denied_probe_maps_to_not_ready_not_unavailable() {
        let mut c = Controls::default();
        c.set_worker_boundary(Some(Ok(())));

        let denied = host_status_with_availability(SystemRestoreAvailability::AccessDenied);
        let (st, msg_en) = c.ui_state(Some(&denied), Language::English);
        let (st_ar, msg_ar) = c.ui_state(Some(&denied), Language::Arabic);
        assert_eq!(st, RecoveryUiState::NotReady);
        assert_eq!(st_ar, RecoveryUiState::NotReady);
        assert!(
            !msg_en.contains("disabled"),
            "must never claim System Protection/VSS is disabled on AccessDenied: {msg_en}"
        );
        assert!(msg_en.contains("UAC"));
        assert!(msg_ar.contains("UAC"));

        let unknown = host_status_with_availability(SystemRestoreAvailability::Unknown);
        assert_eq!(
            c.ui_state(Some(&unknown), Language::English).0,
            RecoveryUiState::NotReady
        );

        let disabled =
            host_status_with_availability(SystemRestoreAvailability::SystemProtectionDisabled);
        let (st_dis, msg_dis) = c.ui_state(Some(&disabled), Language::English);
        assert_eq!(st_dis, RecoveryUiState::Unavailable);
        assert!(msg_dis.contains("System Protection is disabled"));

        let vss_off = host_status_with_availability(SystemRestoreAvailability::ServiceUnavailable);
        let (st_vss, msg_vss) = c.ui_state(Some(&vss_off), Language::English);
        assert_eq!(st_vss, RecoveryUiState::Unavailable);
        assert!(msg_vss.contains("VSS"));

        let unsup = host_status_with_availability(SystemRestoreAvailability::Unsupported);
        assert_eq!(
            c.ui_state(Some(&unsup), Language::English).0,
            RecoveryUiState::Unavailable
        );
    }

    #[test]
    fn inspect_protected_journal_message_ar_renders_shaped_arabic_without_raw_base_letters() {
        let raw_json = r#"{"status":"Verified","store_exists":true,"acl_restrictive_admin_only":true,"integrity_verified":true,"transaction_count":0,"message_en":"Protected recovery directory exists with valid admin ACLs; no recovery journal has been created yet.","message_ar":"مجلد الاسترداد المحمي موجود بصلاحيات مسؤول صحيحة، ولم يُنشأ سجل استرداد بعد."}"#;
        let entries = split_diagnostic_detail_lines(raw_json);
        assert!(
            entries.iter().any(|e| matches!(e, DiagnosticDetailLine::ArabicField { key, value } if key.contains("message_ar") && value.contains("مجلد الاسترداد"))),
            "expected dedicated ArabicField entry for message_ar: {entries:?}"
        );

        let ctx = egui::Context::default();
        let raw_input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1280.0, 900.0),
            )),
            ..Default::default()
        };
        let full = ctx.run(raw_input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                render_diagnostic_detail(ui, raw_json);
            });
        });
        fn collect(shape: &egui::Shape, out: &mut String) {
            match shape {
                egui::Shape::Text(t) => {
                    out.push_str(t.galley.text());
                    out.push('\n');
                }
                egui::Shape::Vec(items) => {
                    for item in items {
                        collect(item, out);
                    }
                }
                _ => {}
            }
        }
        let mut rendered = String::new();
        for clipped in &full.shapes {
            collect(&clipped.shape, &mut rendered);
        }
        let has_presentation = rendered.chars().any(|c| {
            ('\u{FB50}'..='\u{FDFF}').contains(&c) || ('\u{FE70}'..='\u{FEFF}').contains(&c)
        });
        let has_unshaped_base = rendered
            .chars()
            .any(|c| ('\u{0621}'..='\u{064A}').contains(&c));
        assert!(
            has_presentation,
            "message_ar must be reshaped into connected Arabic presentation forms: {rendered}"
        );
        assert!(
            !has_unshaped_base,
            "message_ar must never leak unshaped disconnected Arabic base letters to egui: {rendered}"
        );
        assert!(rendered.contains("\"message_ar\":"));
        assert!(rendered.contains("\"status\": \"Verified\""));

        // Also verify general English-mode embedded Arabic shaping helper directly
        let shaped_ltr =
            rtl::visual_str(Language::English, r#""message_ar": "سجل الاسترداد المحمي""#);
        assert!(
            !shaped_ltr
                .chars()
                .any(|c| ('\u{0621}'..='\u{064A}').contains(&c)),
            "English-mode visual_str must shape embedded Arabic: {shaped_ltr}"
        );
        assert!(shaped_ltr.starts_with("\"message_ar\": "));
    }

    #[test]
    fn setup_thermal_sensor_worker_json_summary_handles_live_reboot_and_invalid() {
        let live = r#"{"mode":"setup-thermal-sensor","pawnio_installed":true,"broker_installed":true,"reboot_required":false,"activated_live":true}"#;
        let (ok, en, ar, _) = summarize_worker_json("setup-thermal-sensor", live);
        assert!(ok, "live thermal setup must report ok: {en}");
        assert!(en.contains("now active"), "{en}");
        assert!(ar.contains("تم تفعيل"), "{ar}");

        let reboot = r#"{"mode":"setup-thermal-sensor","pawnio_installed":true,"broker_installed":false,"reboot_required":true,"activated_live":false}"#;
        let (ok, en, ar, _) = summarize_worker_json("setup-thermal-sensor", reboot);
        assert!(ok, "reboot-required 3010 must report clean ok notice");
        assert!(en.contains("restart Windows"), "{en}");
        assert!(ar.contains("أعد تشغيل ويندوز"), "{ar}");

        for invalid in [
            r#"{"mode":"setup-thermal-sensor","pawnio_installed":false}"#,
            r#"{"mode":"wrong","pawnio_installed":true}"#,
            "not json",
        ] {
            assert!(
                !summarize_worker_json("setup-thermal-sensor", invalid).0,
                "invalid thermal sensor report must fail closed: {invalid}"
            );
        }
    }

    #[test]
    fn uac_cancel_preserves_ready_state_and_never_shows_recovery_failed() {
        let ctx = egui::Context::default();
        let mut controls = Controls {
            worker_boundary: Some(Ok(())),
            ..Default::default()
        };

        // Case 1: UAC cancelled on initial Prepare Safety Backup -> stays NotReady (NOT Failed),
        // zero wasteful refresh, clean banner, zero stuck busy state.
        let (tx, rx) = crossbeam_channel::bounded(1);
        controls.job = Some(rx);
        controls.active_op = Some("prepare");
        tx.send(Err(format_uac_launch_error(1223, "ERROR_CANCELLED")))
            .unwrap();
        let should_refresh = controls.poll_job_ctx(&ctx, Language::English);
        assert!(!should_refresh, "UAC cancel made zero changes; skip rescan");
        assert!(!controls.is_busy(), "spinner must never stay stuck");
        let (state1, _) = controls.ui_state(None, Language::English);
        assert_eq!(state1, RecoveryUiState::NotReady);

        // Case 2: Recovery IS already Ready; user clicks Restore All and then cancels UAC ("No")
        // -> stays Ready (NEVER downgraded to Recovery Failed!) and prepared_in_session remains true.
        controls.prepared_in_session = true;
        let (tx2, rx2) = crossbeam_channel::bounded(1);
        controls.job = Some(rx2);
        controls.active_op = Some("all");
        tx2.send(Err(format_uac_launch_error(-2_147_023_673, "0x800704C7")))
            .unwrap();
        let should_refresh2 = controls.poll_job_ctx(&ctx, Language::English);
        assert!(!should_refresh2);
        assert!(controls.prepared_in_session);
        let (state2, _) = controls.ui_state(None, Language::English);
        assert_eq!(state2, RecoveryUiState::Ready);

        // Case 3: Re-verify Prepare cancelled while already Ready -> keeps prepared_in_session = true.
        let (tx3, rx3) = crossbeam_channel::bounded(1);
        controls.job = Some(rx3);
        controls.active_op = Some("prepare");
        tx3.send(Err(format_uac_launch_error(1223, "ERROR_CANCELLED")))
            .unwrap();
        assert!(!controls.poll_job_ctx(&ctx, Language::English));
        assert!(controls.prepared_in_session);
        assert_eq!(
            controls.ui_state(None, Language::English).0,
            RecoveryUiState::Ready
        );
    }
}
