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

struct OperationReport {
    op: String,
    summary_en: String,
    summary_ar: String,
    detail: String,
    ok: bool,
    canary_preflight: Option<bool>,
    prepared_ok: bool,
}

pub(super) struct Controls {
    confirm: Option<&'static str>,
    job: Option<Receiver<Result<OperationReport, String>>>,
    summary: Option<(String, String)>,
    report_detail: Option<String>,
    report_ok: Option<bool>,
    worker_boundary: Option<Result<(), String>>,
    prepared_in_session: bool,
    canary_store: bool,
    tx: u64,
    preflight_seen: bool,
}

impl Default for Controls {
    fn default() -> Self {
        Self {
            confirm: None,
            job: None,
            summary: None,
            report_detail: None,
            report_ok: None,
            worker_boundary: None,
            prepared_in_session: false,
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
            let count = val
                .get("applied_count")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let tx_id = val.get("tx_id").and_then(|v| v.as_u64()).unwrap_or(0);
            let seq = val
                .get("restore_point_sequence")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            return (
                true,
                format!(
                    "Applied {count} setting(s) cleanly (Transaction #{tx_id}, Restore Point #{seq})."
                ),
                format!(
                    "تم تطبيق {count} إعداد بنجاح (المعاملة #{tx_id}، نقطة الاستعادة #{seq})."
                ),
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
                )
            } else {
                (
                    false,
                    "Animation preflight reported unmet requirements (see Advanced Diagnostics)."
                        .into(),
                    "فحص متطلبات الحركة رصد شروطاً غير مكتملة (راجع التشخيص المتقدم).".into(),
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

    pub(super) fn worker_verified(&self) -> bool {
        matches!(self.worker_boundary, Some(Ok(())))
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

    /// Polls any background UAC/worker job. Returns `true` when a mutating job completes so the
    /// parent UI can automatically refresh live system state & recovery readiness.
    pub(super) fn poll_job(&mut self, ui: &Ui, lang: Language) -> bool {
        let mut should_refresh = false;
        if let Some(rx) = &self.job {
            match rx.try_recv() {
                Ok(result) => {
                    match result {
                        Ok(report) => {
                            if let Some(ready) = report.canary_preflight {
                                self.preflight_seen = ready;
                            }
                            if report.prepared_ok {
                                self.prepared_in_session = true;
                            }
                            should_refresh = matches!(
                                report.op.as_str(),
                                "prepare" | "apply" | "last" | "selected" | "all" | "point"
                            );
                            self.report_ok = Some(report.ok);
                            self.summary = Some((report.summary_en, report.summary_ar));
                            self.report_detail = Some(report.detail);
                        }
                        Err(e) => {
                            self.report_ok = Some(false);
                            let en = localized_multiline_bilingual_text(&e, Language::English);
                            let ar = localized_multiline_bilingual_text(&e, Language::Arabic);
                            self.summary = Some((en, ar));
                            self.report_detail = Some(localized_multiline_bilingual_text(&e, lang));
                        }
                    }
                    self.job = None;
                }
                Err(crossbeam_channel::TryRecvError::Empty) => ui
                    .ctx()
                    .request_repaint_after(std::time::Duration::from_millis(200)),
                Err(_) => {
                    self.report_ok = Some(false);
                    self.summary = Some((
                        "Operation was interrupted before completing.".into(),
                        "انقطعت العملية قبل اكتمالها.".into(),
                    ));
                    self.report_detail = None;
                    self.job = None;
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
    }

    pub(super) fn start_apply(&mut self, spec: String) {
        self.start_with_arg("apply", "recovery", spec);
    }

    pub(super) fn start_quick_action(&mut self, op: &'static str) {
        let store = if op == "canary" { "canary" } else { "recovery" };
        self.start_with_arg(op, store, self.tx.to_string());
    }

    pub(super) fn render_simplified(
        &mut self,
        ui: &mut Ui,
        lang: Language,
        host: Option<&HostRecoveryReadOnlyStatus>,
    ) -> bool {
        let mut request_refresh = self.poll_job(ui, lang);
        let busy = self.is_busy();
        let ready = self.is_recovery_ready(host);

        // 1. Clean Readiness Status Pill + Short Explanation
        let (status_tone, status_label, explanation) = match &self.worker_boundary {
            None => (
                SeverityTone::Info,
                tr_logical(lang, "Checking Recovery…", "جارٍ فحص حالة الاسترداد…"),
                tr_logical(
                    lang,
                    "Verifying protected recovery components on this PC.",
                    "جارٍ التحقق من مكونات الاسترداد المحمية على هذا الجهاز.",
                ),
            ),
            Some(Err(_)) if is_installed_in_program_files() => (
                SeverityTone::Critical,
                tr_logical(
                    lang,
                    "Worker Integrity Issue — Repair Setup Required",
                    "مشكلة تحقق في العامل المحمي — يلزم إصلاح التثبيت",
                ),
                tr_logical(
                    lang,
                    "The protected worker in Program Files failed security verification. Run PC Detective X Setup (Repair) before making system changes.",
                    "فشل التحقق الأمني للعامل المحمي داخل Program Files. شغّل مثبّت PC Detective X (إصلاح) قبل إجراء أي تغييرات.",
                ),
            ),
            Some(Err(_)) => (
                SeverityTone::Warn,
                tr_logical(
                    lang,
                    "Install Required for Live Changes",
                    "يلزم التثبيت في Program Files لتطبيق التغييرات الفعلية",
                ),
                tr_logical(
                    lang,
                    "Running from a portable or build folder. Install PC Detective X into Program Files to enable UAC recovery and live tweaks.",
                    "يتم التشغيل من مجلد محمول أو تطويري. ثبّت PC Detective X داخل Program Files لتفعيل الاسترداد والتحسينات الفعلية.",
                ),
            ),
            Some(Ok(())) if ready => (
                SeverityTone::Ok,
                tr_logical(lang, "Recovery Ready", "الاسترداد جاهز"),
                tr_logical(
                    lang,
                    "Every applied tweak creates a Windows restore point and saves exact original settings so you can undo safely at any time.",
                    "كل تحسين يتم تطبيقه ينشئ نقطة استعادة ويحفظ القيم الأصلية بدقة لتتمكن من التراجع بأمان في أي وقت.",
                ),
            ),
            Some(Ok(())) => (
                SeverityTone::Warn,
                tr_logical(lang, "Setup Needed", "يتطلب تهيئة الاسترداد"),
                tr_logical(
                    lang,
                    "Prepare Recovery once to initialize protected storage and verify Windows System Restore before applying real tweaks.",
                    "اضغط «تهيئة الاسترداد» مرة واحدة لإنشاء المخزن المحمي والتحقق من استعادة النظام قبل تطبيق التحسينات الفعلية.",
                ),
            ),
        };

        rtl::row_wrapped(ui, lang, |ui| {
            rtl::pill(ui, lang, status_tone, status_label);
            if busy {
                rtl::pill(
                    ui,
                    lang,
                    SeverityTone::Info,
                    tr_logical(
                        lang,
                        "Working… (Check UAC prompt)",
                        "جارٍ التنفيذ… (تحقق من نافذة UAC)",
                    ),
                );
            }
        });
        ui.add_space(4.0);
        rtl::label_colored(ui, lang, explanation, Palette::TEXT_SECONDARY);
        ui.add_space(10.0);

        // 2. Primary Action Button + Simple Restore Controls
        ui.add_enabled_ui(!busy && self.confirm.is_none(), |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                let prepare_label = if ready {
                    tr_logical(lang, "Re-verify Recovery", "إعادة التحقق من الاسترداد")
                } else {
                    tr_logical(lang, "Prepare Recovery", "تهيئة الاسترداد")
                };
                if rtl::button_styled_with_min_width(
                    ui,
                    lang,
                    ButtonVariant::Primary,
                    prepare_label,
                    false,
                    self.worker_verified(),
                    Some(tr_logical(
                        lang,
                        "Initializes protected recovery storage and creates a verified Windows restore point (requires UAC).",
                        "يهيّئ مخزن الاسترداد المحمي وينشئ نقطة استعادة موثّقة في ويندوز (يتطلب UAC).",
                    )), None, Some(156.0))
                .clicked()
                {
                    self.start_with_arg("prepare", "recovery", "0".into());
                }

                if rtl::button_styled(
                    ui,
                    lang,
                    ButtonVariant::Secondary,
                    tr_logical(lang, "Undo Last Change", "التراجع عن آخر تغيير"),
                    false,
                    self.worker_verified(),
                    None,
                    None,
                )
                .clicked()
                {
                    self.confirm = Some("last");
                }

                if rtl::button_styled(
                    ui,
                    lang,
                    ButtonVariant::Secondary,
                    tr_logical(lang, "Restore All Settings", "استعادة جميع الإعدادات"),
                    false,
                    self.worker_verified(),
                    None,
                    None,
                )
                .clicked()
                {
                    self.confirm = Some("all");
                }

                if rtl::button_styled(
                    ui,
                    lang,
                    ButtonVariant::Secondary,
                    tr_logical(lang, "Windows System Restore", "استعادة نظام ويندوز"),
                    false,
                    true,
                    None,
                    None,
                )
                .clicked()
                {
                    self.start_with_arg("windows", "recovery", "0".into());
                }
            });
        });

        // Inline confirmation strip for restore / destructive actions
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
                            None, None, Some(92.0))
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
                            None, None, Some(92.0))
                        .clicked()
                        {
                            self.confirm = None;
                        }
                    });
                });
            });
        }

        // 3. Clean Success or Failure Message Banner (Zero raw JSON on default view!)
        let mut clear_now = false;
        if let Some((ok, summary_text)) = self.status_banner(lang) {
            let tone = if ok {
                SeverityTone::Ok
            } else {
                SeverityTone::Critical
            };
            ui.add_space(8.0);
            subcard_frame(ok).show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::pill(
                            ui,
                            lang,
                            tone,
                            if ok {
                                tr_logical(lang, "Success", "نجحت العملية")
                            } else {
                                tr_logical(lang, "Action Needed", "تعذّر الإكمال")
                            },
                        );
                        rtl::label_colored(ui, lang, summary_text, Palette::TEXT_PRIMARY);
                        if rtl::button_styled_with_min_width(
                            ui,
                            lang,
                            ButtonVariant::Secondary,
                            tr_logical(lang, "Dismiss", "إخفاء"),
                            false,
                            true,
                            None,
                            None,
                            Some(68.0),
                        )
                        .clicked()
                        {
                            clear_now = true;
                        }
                    });
                });
            });
        }
        if clear_now {
            self.clear_report();
        }

        // 4. Optional Collapsed Advanced Diagnostics Section
        ui.add_space(10.0);
        egui::CollapsingHeader::new(rtl::rich(
            lang,
            tr_logical(lang, "Advanced Diagnostics", "تشخيص متقدم"),
        ))
        .default_open(false)
        .show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                if let Some(h) = host {
                    rtl::row_wrapped(ui, lang, |ui| {
                        let sp_text = match &h.protection {
                            Ok(info) => format!(
                                "{}: {:?} ({})",
                                tr_logical(lang, "System Protection", "حماية النظام"),
                                info.availability,
                                info.system_drive
                            ),
                            Err(e) => format!(
                                "{}: {}",
                                tr_logical(lang, "System Protection", "حماية النظام"),
                                localized_bilingual_text(e, lang)
                            ),
                        };
                        rtl::pill(ui, lang, SeverityTone::Neutral, &sp_text);
                        rtl::pill(
                            ui,
                            lang,
                            if h.key_file_exists {
                                SeverityTone::Ok
                            } else {
                                SeverityTone::Neutral
                            },
                            if h.key_file_exists {
                                tr_logical(lang, "DPAPI Key: Present", "مفتاح DPAPI: موجود")
                            } else {
                                tr_logical(lang, "DPAPI Key: Not initialized", "مفتاح DPAPI: غير مهيّأ")
                            },
                        );
                        rtl::pill(
                            ui,
                            lang,
                            if h.journal_file_exists && h.seal_file_exists {
                                SeverityTone::Ok
                            } else {
                                SeverityTone::Neutral
                            },
                            if h.journal_file_exists && h.seal_file_exists {
                                tr_logical(lang, "Journal & Seal: Present", "السجل والختم: موجود")
                            } else {
                                tr_logical(lang, "Journal & Seal: Not initialized", "السجل والختم: غير مهيّأ")
                            },
                        );
                        if rtl::button_styled(
                            ui,
                            lang,
                            ButtonVariant::Secondary,
                            tr_logical(lang, "Refresh Status", "تحديث الفحص"),
                            false,
                            true,
                            None,
                            None,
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
                        &format!(
                            "Store: C:\\ProgramData\\PCDetectiveX\\Recovery | Checked (UTC): {}",
                            h.checked_at_utc
                        ),
                        Palette::TEXT_MUTED,
                    );
                    if let Ok(points) = &h.restore_points {
                        if !points.is_empty() {
                            ui.add_space(4.0);
                            rtl::small(
                                ui,
                                lang,
                                tr_logical(lang, "Recent Restore Points:", "أحدث نقاط الاستعادة:"),
                                Palette::TEXT_SECONDARY,
                            );
                            for p in points.iter().rev().take(5) {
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

                if let Some(Err(reason)) = &self.worker_boundary {
                    ui.add_space(4.0);
                    rtl::small(
                        ui,
                        lang,
                        &format!(
                            "Worker boundary: {}",
                            localized_bilingual_text(reason, lang)
                        ),
                        Palette::ACCENT_AMBER,
                    );
                }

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

                ui.add_space(6.0);
                rtl::small(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Offline / Safe Mode CLI: \"C:\\Program Files\\PC Detective X\\pcdx-emergency-recovery.exe\" restore-all-v2 \"C:\\ProgramData\\PCDetectiveX\\Recovery\" --confirm-emergency-rollback",
                        "أداة الطوارئ (بدون واجهة / الوضع الآمن): \"C:\\Program Files\\PC Detective X\\pcdx-emergency-recovery.exe\" restore-all-v2 \"C:\\ProgramData\\PCDetectiveX\\Recovery\" --confirm-emergency-rollback",
                    ),
                    Palette::TEXT_MUTED,
                );

                if let Some(detail) = &self.report_detail {
                    ui.add_space(6.0);
                    egui::CollapsingHeader::new(rtl::rich(
                        lang,
                        tr_logical(lang, "Last Operation Technical Output", "المخرجات التقنية لآخر عملية"),
                    ))
                    .default_open(false)
                    .show(ui, |ui| {
                        rtl::small(ui, lang, detail, Palette::TEXT_MUTED);
                    });
                }
            });
        });

        request_refresh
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
                self.summary = None;
                self.report_detail = None;
                self.report_ok = None;
            }
            Err(e) => {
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
        });
    }
    let detail = run_action(op, store, tx_arg)?;
    let (ok, summary_en, summary_ar) = summarize_worker_json(op, &detail);
    let prepared_ok = op == "prepare" && ok;
    Ok(OperationReport {
        op: op.to_owned(),
        summary_en,
        summary_ar,
        detail,
        ok,
        canary_preflight: None,
        prepared_ok,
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
}
