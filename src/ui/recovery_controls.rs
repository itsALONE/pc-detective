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
    pub summary_en: String,
    pub summary_ar: String,
}

struct OperationReport {
    op: String,
    summary_en: String,
    summary_ar: String,
    detail: String,
    ok: bool,
    canary_preflight: Option<bool>,
    prepared_ok: bool,
    apply_outcome: Option<ApplyOutcomeSummary>,
}

pub(super) struct Controls {
    confirm: Option<&'static str>,
    job: Option<Receiver<Result<OperationReport, String>>>,
    active_op: Option<&'static str>,
    last_op: Option<String>,
    summary: Option<(String, String)>,
    report_detail: Option<String>,
    report_ok: Option<bool>,
    last_apply_outcome: Option<ApplyOutcomeSummary>,
    worker_boundary: Option<Result<(), String>>,
    prepared_in_session: bool,
    pub(super) advanced_open: bool,
    canary_store: bool,
    tx: u64,
    preflight_seen: bool,
}

impl Default for Controls {
    fn default() -> Self {
        Self {
            confirm: None,
            job: None,
            active_op: None,
            last_op: None,
            summary: None,
            report_detail: None,
            report_ok: None,
            last_apply_outcome: None,
            worker_boundary: None,
            prepared_in_session: false,
            advanced_open: false,
            canary_store: false,
            tx: 1,
            preflight_seen: false,
        }
    }
}

pub fn format_uac_launch_error(hresult_or_code: i32, raw_detail: &str) -> String {
    const HRESULT_ERROR_CANCELLED: i32 = -2_147_023_673; // 0x800704C7
    const WIN32_ERROR_CANCELLED: i32 = 1223;
    if hresult_or_code == HRESULT_ERROR_CANCELLED || hresult_or_code == WIN32_ERROR_CANCELLED {
        "Administrator approval (UAC) was cancelled — zero system changes were made. / تم إلغاء تفويض المسؤول (UAC) — لم يتم إجراء أي تغيير على النظام."
            .to_string()
    } else {
        format!("UAC launch failed: {raw_detail} / فشل طلب تفويض المسؤول (UAC): {raw_detail}")
    }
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
    let applied = val
        .get("applied_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;
    let unchanged = val
        .get("unchanged_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;
    let blocked = val
        .get("blocked_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;
    let failed = val
        .get("failed_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;
    let tx_id = val.get("tx_id").and_then(|v| v.as_u64()).filter(|&n| n > 0);
    let rp_seq = val
        .get("restore_point_sequence")
        .and_then(|v| v.as_u64())
        .filter(|&n| n > 0);
    let ok = failed == 0 && val.get("recovery_required").and_then(|v| v.as_bool()) != Some(true);
    let summary_en = if let (Some(tx), Some(rp)) = (tx_id, rp_seq) {
        format!("Applied {applied} setting(s) cleanly (Transaction #{tx}, Restore Point #{rp}).")
    } else {
        format!("Applied {applied} setting(s) cleanly.")
    };
    let summary_ar = if let (Some(tx), Some(rp)) = (tx_id, rp_seq) {
        format!("تم تطبيق {applied} إعداد بنجاح (المعاملة #{tx}، نقطة الاستعادة #{rp}).")
    } else {
        format!("تم تطبيق {applied} إعداد بنجاح.")
    };
    Some(ApplyOutcomeSummary {
        ok,
        applied_count: applied,
        unchanged_count: unchanged,
        blocked_count: blocked,
        failed_count: failed,
        tx_id,
        restore_point_sequence: rp_seq,
        summary_en,
        summary_ar,
    })
}

fn summarize_worker_json(op: &str, raw: &str) -> (bool, String, String) {
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) {
        if val.get("recovery_required").and_then(|v| v.as_bool()) == Some(true) {
            return (
                false,
                "Recovery store requires attention before continuing.".into(),
                "مخزن الاسترداد يتطلب معالجة قبل المتابعة.".into(),
            );
        }
        if op == "prepare" && val.get("ready").and_then(|v| v.as_bool()) == Some(true) {
            let seq = val
                .get("restore_point_sequence")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            if seq > 0 {
                return (
                    true,
                    format!("Recovery is ready. Restore point #{seq} was created and verified."),
                    format!("الاسترداد جاهز الآن. تم إنشاء نقطة الاستعادة #{seq} والتحقق منها."),
                );
            }
            return (
                true,
                "Recovery store is hardened and System Protection is ready. A fresh Windows restore point will be created automatically before Apply.".into(),
                "تم تأمين مخزن الاسترداد والتحقق من جاهزية حماية النظام. سيتم إنشاء نقطة استعادة جديدة تلقائياً قبل التطبيق.".into(),
            );
        }
        if op == "apply" {
            if let Some(outcome) = parse_apply_outcome(raw) {
                return (outcome.ok, outcome.summary_en, outcome.summary_ar);
            }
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
                )
            } else {
                (
                    false,
                    "Animation preflight reported unmet requirements (see Advanced Recovery)."
                        .into(),
                    "فحص متطلبات الحركة رصد شروطاً غير مكتملة (راجع الاسترداد المتقدم).".into(),
                )
            };
        }
        if op == "point" {
            let seq = val
                .get("sequence_number")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            return (
                true,
                format!("Windows restore point #{seq} created and verified."),
                format!("تم إنشاء نقطة الاستعادة #{seq} والتحقق منها."),
            );
        }
        if op == "last" {
            return (
                true,
                "The most recent optimization was restored to its exact original values.".into(),
                "تم التراجع عن آخر تحسين واستعادة القيم الأصلية بدقة.".into(),
            );
        }
        if op == "all" {
            return (
                true,
                "All recorded PC Detective X settings have been restored.".into(),
                "تمت استعادة جميع إعدادات PC Detective X المسجلة.".into(),
            );
        }
    }
    let clean_en = localized_multiline_bilingual_text(raw, Language::English);
    let clean_ar = localized_multiline_bilingual_text(raw, Language::Arabic);
    (true, clean_en, clean_ar)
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

    pub(super) fn last_apply_outcome(&self) -> Option<&ApplyOutcomeSummary> {
        self.last_apply_outcome.as_ref()
    }

    pub(super) fn clear_apply_outcome(&mut self) {
        self.last_apply_outcome = None;
    }

    pub(super) fn is_recovery_ready(&self, host: Option<&HostRecoveryReadOnlyStatus>) -> bool {
        if !self.worker_verified() {
            return false;
        }
        if self.prepared_in_session {
            return true;
        }
        host.is_some_and(|h| {
            let prot_ok = matches!(
                &h.protection,
                Ok(info) if info.availability == SystemRestoreAvailability::Available
            );
            prot_ok && h.key_file_exists && h.journal_file_exists && h.seal_file_exists
        })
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
                        "Preparing protected recovery storage and verifying Windows System Protection (check UAC prompt)…",
                        "جارٍ تهيئة مخزن الاسترداد المحمي والتحقق من حماية النظام (تحقق من نافذة UAC)…",
                    )
                    .to_owned(),
                );
            }
            if matches!(op, "last" | "all" | "selected") {
                return (
                    RecoveryUiState::Restoring,
                    tr_logical(
                        lang,
                        "Restoring recorded original Windows settings safely (check UAC prompt)…",
                        "جارٍ استعادة إعدادات ويندوز الأصلية المسجّلة بأمان (تحقق من نافذة UAC)…",
                    )
                    .to_owned(),
                );
            }
        }

        if self.report_ok == Some(false)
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
                    "Protected recovery helper failed verification. Reinstall or repair PC Detective X Setup before applying tweaks.",
                    "فشل التحقق الأمني لأداة الاسترداد المحمية. أعد تشغيل مثبّت PC Detective X (إصلاح) قبل تطبيق التحسينات.",
                )
                .to_owned(),
            ),
            Some(Err(_)) => (
                RecoveryUiState::Unavailable,
                tr_logical(
                    lang,
                    "Running outside Program Files — install PC Detective X to enable live tweaks and protected recovery.",
                    "التشغيل من خارج Program Files — ثبّت PC Detective X لتفعيل الاسترداد المحمي والتطبيق الفعلي.",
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

    /// Polls any background UAC/worker job. Returns `true` when a mutating job completes so the
    /// parent UI can automatically refresh live system state & recovery readiness.
    pub(super) fn poll_job(&mut self, ui: &Ui, lang: Language) -> bool {
        let mut should_refresh = false;
        if let Some(rx) = &self.job {
            match rx.try_recv() {
                Ok(result) => {
                    let finished_op = self.active_op.map(str::to_owned);
                    match result {
                        Ok(report) => {
                            if let Some(ready) = report.canary_preflight {
                                self.preflight_seen = ready;
                            }
                            if report.prepared_ok {
                                self.prepared_in_session = true;
                            }
                            if let Some(outcome) = report.apply_outcome {
                                self.last_apply_outcome = Some(outcome);
                            }
                            should_refresh = matches!(
                                report.op.as_str(),
                                "prepare" | "apply" | "last" | "selected" | "all" | "point"
                            );
                            self.last_op = Some(report.op);
                            self.report_ok = Some(report.ok);
                            self.summary = Some((report.summary_en, report.summary_ar));
                            self.report_detail = Some(report.detail);
                        }
                        Err(e) => {
                            let en = localized_multiline_bilingual_text(&e, Language::English);
                            let ar = localized_multiline_bilingual_text(&e, Language::Arabic);
                            if finished_op.as_deref() == Some("apply") {
                                self.last_apply_outcome = Some(ApplyOutcomeSummary {
                                    ok: false,
                                    applied_count: 0,
                                    unchanged_count: 0,
                                    blocked_count: 0,
                                    failed_count: 1,
                                    tx_id: None,
                                    restore_point_sequence: None,
                                    summary_en: en.clone(),
                                    summary_ar: ar.clone(),
                                });
                            }
                            self.last_op = finished_op;
                            self.report_ok = Some(false);
                            self.summary = Some((en, ar));
                            self.report_detail = Some(localized_multiline_bilingual_text(&e, lang));
                        }
                    }
                    self.job = None;
                    self.active_op = None;
                }
                Err(crossbeam_channel::TryRecvError::Empty) => ui
                    .ctx()
                    .request_repaint_after(std::time::Duration::from_millis(200)),
                Err(_) => {
                    self.last_op = self.active_op.map(str::to_owned);
                    self.report_ok = Some(false);
                    self.summary = Some((
                        "Operation was interrupted before completing.".into(),
                        "انقطعت العملية قبل اكتمالها.".into(),
                    ));
                    self.report_detail = None;
                    self.job = None;
                    self.active_op = None;
                }
            }
        }
        should_refresh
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

    pub(super) fn clear_report(&mut self) {
        self.summary = None;
        self.report_detail = None;
        self.report_ok = None;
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

        let panel_stroke = match state_kind {
            RecoveryUiState::Ready | RecoveryUiState::Restored => {
                egui::Stroke::new(1.0, Color32::from_rgba_unmultiplied(16, 185, 129, 130))
            }
            RecoveryUiState::Failed => {
                egui::Stroke::new(1.2, Color32::from_rgba_unmultiplied(239, 68, 68, 170))
            }
            _ if highlight_prepare => egui::Stroke::new(1.4, Palette::ACCENT_AMBER),
            _ => egui::Stroke::new(1.0, Palette::BORDER_SUBTLE),
        };
        let panel_fill = if highlight_prepare {
            Color32::from_rgb(24, 20, 30)
        } else {
            Palette::BG_CARD
        };

        card_frame()
            .fill(panel_fill)
            .stroke(panel_stroke)
            .inner_margin(egui::Margin::symmetric(12.0, 9.0))
            .show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    // Row 1: Compact status + primary recovery actions + expandable Advanced Recovery toggle
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::strong(
                            ui,
                            lang,
                            tr_logical(lang, "Recovery", "الاسترداد"),
                            Palette::TEXT_PRIMARY,
                        );
                        rtl::pill(ui, lang, state_kind.tone(), state_kind.label_logical(lang));

                        ui.add_enabled_ui(!busy && self.confirm.is_none(), |ui| {
                            let prepare_label = if ready {
                                tr_logical(lang, "Re-verify Recovery", "إعادة التحقق")
                            } else {
                                tr_logical(lang, "Prepare Recovery", "تهيئة الاسترداد")
                            };
                            let prepare_variant = if !ready || highlight_prepare {
                                ButtonVariant::Primary
                            } else {
                                ButtonVariant::Secondary
                            };
                            let prepare_tip = tr_logical(
                                lang,
                                "Initializes encrypted recovery storage and verifies Windows System Protection (requires UAC; does not consume restore-point quota).",
                                "يهيّئ مخزن الاسترداد المشفّر ويتحقق من حماية النظام في ويندوز (يتطلب UAC دون استهلاك حصة نقاط الاستعادة).",
                            );
                            let prepare_disabled_reason = tr_logical(
                                lang,
                                "Install PC Detective X into Program Files to enable protected recovery.",
                                "ثبّت PC Detective X في Program Files لتفعيل الاسترداد المحمي.",
                            );
                            let prep_resp = rtl::button_styled_with_min_width(
                                ui,
                                lang,
                                prepare_variant,
                                prepare_label,
                                highlight_prepare,
                                self.worker_verified(),
                                Some(prepare_tip),
                                Some(prepare_disabled_reason),
                                Some(142.0),
                            );
                            if highlight_prepare
                                && self.worker_verified()
                                && ui.is_rect_visible(prep_resp.rect)
                            {
                                ui.painter().rect_stroke(
                                    prep_resp.rect.expand(1.5),
                                    egui::Rounding::same(9.5),
                                    egui::Stroke::new(1.5, Palette::ACCENT_AMBER),
                                );
                            }
                            if prep_resp.clicked() {
                                self.start_with_arg("prepare", "recovery", "0".into());
                            }

                            if rtl::button_styled_with_min_width(
                                ui,
                                lang,
                                ButtonVariant::Secondary,
                                tr_logical(lang, "Undo Last Change", "التراجع عن آخر تغيير"),
                                false,
                                self.worker_verified(),
                                Some(tr_logical(
                                    lang,
                                    "Reverses the most recent applied optimization back to its exact original values.",
                                    "يعكس أحدث تحسين تم تطبيقه ويعيد القيم الأصلية بدقة.",
                                )),
                                Some(prepare_disabled_reason),
                                Some(126.0),
                            )
                            .clicked()
                            {
                                self.confirm = Some("last");
                            }

                            if rtl::button_styled_with_min_width(
                                ui,
                                lang,
                                ButtonVariant::Secondary,
                                tr_logical(lang, "Restore All Settings", "استعادة جميع الإعدادات"),
                                false,
                                self.worker_verified(),
                                Some(tr_logical(
                                    lang,
                                    "Restores every setting changed by PC Detective X back to its original Windows state.",
                                    "يعيد جميع الإعدادات التي عدّلها PC Detective X إلى حالتها الأصلية في ويندوز.",
                                )),
                                Some(prepare_disabled_reason),
                                Some(138.0),
                            )
                            .clicked()
                            {
                                self.confirm = Some("all");
                            }
                        });

                        let adv_label = if self.advanced_open {
                            tr_logical(lang, "Advanced Recovery -", "الاسترداد المتقدم -")
                        } else {
                            tr_logical(lang, "Advanced Recovery +", "الاسترداد المتقدم +")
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
                                "Show Windows System Restore, offline Safe Mode recovery command, and diagnostics.",
                                "عرض استعادة نظام ويندوز وأداة الاسترداد الطارئ للوضع الآمن والتشخيص.",
                            )),
                            None,
                            Some(132.0),
                        )
                        .clicked()
                        {
                            self.advanced_open = !self.advanced_open;
                        }
                    });

                    // Concise 1-line plain-language status explanation
                    ui.add_space(4.0);
                    rtl::small(
                        ui,
                        lang,
                        &explanation,
                        match state_kind {
                            RecoveryUiState::Failed => Palette::ACCENT_ROSE,
                            RecoveryUiState::Ready | RecoveryUiState::Restored => {
                                Palette::TEXT_SECONDARY
                            }
                            _ => Palette::TEXT_SECONDARY,
                        },
                    );

                    // Recovery-First Single Inline Warning (never repetitive modal popups!)
                    if highlight_prepare {
                        ui.add_space(6.0);
                        subcard_frame(false)
                            .fill(Color32::from_rgba_unmultiplied(245, 158, 11, 20))
                            .stroke(egui::Stroke::new(
                                1.0,
                                Color32::from_rgba_unmultiplied(245, 158, 11, 130),
                            ))
                            .show(ui, |ui| {
                                rtl::card_scope(ui, lang, |ui| {
                                    let warn_msg = if lang == Language::Arabic {
                                        format!(
                                            "هيّئ الاسترداد قبل تطبيق التغييرات — تم حفظ اختياراتك ({pending_count}) وسيتم تفعيل زر «تطبيق التغييرات» فور جاهزية الاسترداد."
                                        )
                                    } else {
                                        format!(
                                            "Prepare Recovery before applying changes — your {pending_count} pending selection(s) are preserved, and Apply Changes will unlock as soon as recovery is ready."
                                        )
                                    };
                                    rtl::small(ui, lang, &warn_msg, Palette::ACCENT_AMBER);
                                });
                            });
                    }

                    // Inline confirmation strip for restore actions
                    if let Some(op) = self.confirm {
                        ui.add_space(6.0);
                        subcard_frame(true).show(ui, |ui| {
                            rtl::card_scope(ui, lang, |ui| {
                                let prompt = match op {
                                    "last" => tr_logical(
                                        lang,
                                        "Undo the most recent optimization using administrator approval (UAC)?",
                                        "هل تريد التراجع عن آخر تحسين باستخدام تفويض المسؤول (UAC)؟",
                                    ),
                                    "all" => tr_logical(
                                        lang,
                                        "Restore all recorded PC Detective X settings back to their exact original values?",
                                        "هل تريد استعادة جميع إعدادات PC Detective X المسجلة إلى قيمها الأصلية؟",
                                    ),
                                    "selected" => tr_logical(
                                        lang,
                                        "Restore the selected transaction number back to its original values?",
                                        "هل تريد استعادة المعاملة المحددة إلى قيمها الأصلية؟",
                                    ),
                                    "canary" => tr_logical(
                                        lang,
                                        "Run the live window-animation acceptance & rollback test (creates a restore point)?",
                                        "هل تريد تنفيذ اختبار حركة النوافذ الفعلي والتحقق من التراجع؟",
                                    ),
                                    _ => tr_logical(
                                        lang,
                                        "Continue this administrator recovery action?",
                                        "هل تريد المتابعة بصلاحية مسؤول ويندوز؟",
                                    ),
                                };
                                rtl::small(ui, lang, prompt, Palette::ACCENT_AMBER);
                                ui.add_space(4.0);
                                rtl::row_wrapped(ui, lang, |ui| {
                                    if rtl::button_styled_with_min_width(
                                        ui,
                                        lang,
                                        ButtonVariant::Primary,
                                        tr_logical(lang, "Confirm", "تأكيد"),
                                        false,
                                        true,
                                        None,
                                        None,
                                        Some(92.0),
                                    )
                                    .clicked()
                                    {
                                        self.confirm = None;
                                        let store = if self.canary_store || op == "canary" {
                                            "canary"
                                        } else {
                                            "recovery"
                                        };
                                        self.start_with_arg(op, store, self.tx.to_string());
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
                                        Some(92.0),
                                    )
                                    .clicked()
                                    {
                                        self.confirm = None;
                                    }
                                });
                            });
                        });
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

        // Emergency Recovery Controls (ALWAYS accessible even if Prepare Recovery failed!)
        rtl::row_wrapped(ui, lang, |ui| {
            rtl::strong(
                ui,
                lang,
                tr_logical(
                    lang,
                    "Emergency & System Recovery",
                    "الاسترداد الطارئ واستعادة النظام",
                ),
                Palette::ACCENT_PURPLE_SOFT,
            );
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

        ui.add_space(4.0);
        rtl::small(
            ui,
            lang,
            tr_logical(
                lang,
                "Emergency Safe Mode CLI (works without GUI or restore points): \"C:\\Program Files\\PC Detective X\\pcdx-emergency-recovery.exe\" restore-all-v2 \"C:\\ProgramData\\PCDetectiveX\\Recovery\" --confirm-emergency-rollback",
                "أداة الطوارئ للوضع الآمن (تعمل دون واجهة أو نقاط استعادة): \"C:\\Program Files\\PC Detective X\\pcdx-emergency-recovery.exe\" restore-all-v2 \"C:\\ProgramData\\PCDetectiveX\\Recovery\" --confirm-emergency-rollback",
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
                    Err(e) => (
                        SeverityTone::Warn,
                        format!(
                            "{}: {}",
                            tr_logical(lang, "Windows System Protection", "حماية نظام ويندوز"),
                            localized_bilingual_text(e, lang)
                        ),
                    ),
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

            if adv_view {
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
        }

        if adv_view {
            if let Some(Err(reason)) = &self.worker_boundary {
                ui.add_space(4.0);
                rtl::small(
                    ui,
                    lang,
                    localized_bilingual_text(reason, lang),
                    Palette::ACCENT_AMBER,
                );
            }
        }

        // Advanced Diagnostic Worker Controls (exposed in Advanced View or inside collapsible diagnostics)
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
                            }
                        }
                    }
                });
            });
        }

        if let Some(detail) = &self.report_detail {
            ui.add_space(6.0);
            egui::CollapsingHeader::new(rtl::rich(
                lang,
                tr_logical(
                    lang,
                    "Last Operation Technical Output",
                    "المخرجات التقنية لآخر عملية",
                ),
            ))
            .default_open(false)
            .show(ui, |ui| {
                rtl::small(ui, lang, detail, Palette::TEXT_MUTED);
            });
        }

        request_refresh
    }

    pub(super) fn render_simplified(
        &mut self,
        ui: &mut Ui,
        lang: Language,
        host: Option<&HostRecoveryReadOnlyStatus>,
    ) -> bool {
        self.render_compact_panel(ui, lang, host, 0, true)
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
                self.report_detail = None;
                self.report_ok = None;
            }
            Err(e) => {
                self.last_op = Some(op.to_owned());
                self.report_ok = Some(false);
                self.summary = Some((e.to_string(), e.to_string()));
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
        let (ok, summary_en, summary_ar) = summarize_worker_json(op, &detail);
        return Ok(OperationReport {
            op: op.to_owned(),
            summary_en,
            summary_ar,
            detail,
            ok,
            canary_preflight: Some(ready),
            prepared_ok: false,
            apply_outcome: None,
        });
    }
    let detail = run_action(op, store, tx_arg)?;
    let (ok, summary_en, summary_ar) = summarize_worker_json(op, &detail);
    let prepared_ok = op == "prepare" && ok;
    let apply_outcome = if op == "apply" {
        parse_apply_outcome(&detail)
    } else {
        None
    };
    Ok(OperationReport {
        op: op.to_owned(),
        summary_en,
        summary_ar,
        detail,
        ok,
        canary_preflight: None,
        prepared_ok,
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
        UI::Shell::{
            ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarize_prepare_without_restore_point_sequence_reports_ready_bilingually() {
        let raw = r#"{"mode":"prepare-recovery","ready":true,"system_protection_enabled":true,"restore_point_policy":"created_fresh_before_apply"}"#;
        let (ok, en, ar) = summarize_worker_json("prepare", raw);
        assert!(ok);
        assert!(en.contains("System Protection is ready"));
        assert!(en.contains("fresh Windows restore point"));
        assert!(ar.contains("تم تأمين مخزن الاسترداد"));
    }

    #[test]
    fn summarize_prepare_with_restore_point_sequence_includes_number() {
        let raw = r#"{"mode":"prepare-recovery","ready":true,"restore_point_sequence":42}"#;
        let (ok, en, ar) = summarize_worker_json("prepare", raw);
        assert!(ok);
        assert!(en.contains("#42"));
        assert!(ar.contains("#42"));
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
}
