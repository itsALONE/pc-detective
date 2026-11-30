use super::*;
use pcdx_optimizer::{
    host_acceptance::preflight_host_canary_read_only, worker::verify_recovery_binary,
};

const ACTIONS: &[(&str, &str, &str)] = &[
    (
        "windows",
        "Open Windows System Restore",
        "فتح استعادة النظام في ويندوز",
    ),
    (
        "points",
        "List points as administrator",
        "عرض نقاط الاستعادة بصلاحية المسؤول",
    ),
    (
        "point",
        "Create verified restore point",
        "إنشاء نقطة استعادة والتحقق منها",
    ),
    (
        "history",
        "Inspect protected journal",
        "عرض المعاملات في السجل المحمي",
    ),
    ("last", "Undo last optimization", "التراجع عن آخر تحسين"),
    (
        "selected",
        "Restore selected tweak",
        "استعادة التعديل المحدد",
    ),
    ("all", "Restore all PCDX tweaks", "استعادة جميع تعديلات PCDX"),
    (
        "preflight",
        "Inspect visual.animation preflight",
        "فحص متطلبات اختبار حركة النوافذ",
    ),
    (
        "canary",
        "Run visual.animation acceptance",
        "تنفيذ اختبار استرداد حركة النوافذ",
    ),
];

struct OperationReport {
    detail: String,
    canary_preflight: Option<bool>,
}

pub(super) struct Controls {
    confirm: Option<&'static str>,
    job: Option<Receiver<Result<OperationReport, String>>>,
    report: Option<String>,
    report_ok: Option<bool>,
    worker_boundary: Option<Result<(), String>>,
    canary_store: bool,
    tx: u64,
    preflight_seen: bool,
}

impl Default for Controls {
    fn default() -> Self {
        Self {
            confirm: None,
            job: None,
            report: None,
            report_ok: None,
            worker_boundary: None,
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

impl Controls {
    pub(super) fn set_worker_boundary(&mut self, result: Option<Result<(), String>>) {
        self.worker_boundary = result;
    }

    pub(super) fn render(&mut self, ui: &mut Ui, lang: Language) {
        rtl::row_wrapped(ui, lang, |ui| match &self.worker_boundary {
            None => {
                rtl::small(
                    ui,
                    lang,
                    tr_logical(lang, "Checking protected worker…", "جارٍ فحص العامل المحمي…"),
                    Palette::TEXT_MUTED,
                );
            }
            Some(Ok(())) => {
                rtl::pill(
                    ui,
                    lang,
                    SeverityTone::Ok,
                    tr_logical(
                        lang,
                        "Protected Worker Verified (UAC Ready)",
                        "العامل المحمي موثّق (جاهز لـ UAC)",
                    ),
                );
            }
            Some(Err(reason)) => {
                rtl::pill(
                    ui,
                    lang,
                    SeverityTone::Warn,
                    tr_logical(
                        lang,
                        "Portable / Dev Location — Install to Protected Program Files for UAC Actions",
                        "تشغيل محمول/تطويري — يلزم التثبيت في Program Files المحمي لأوامر UAC",
                    ),
                );
                rtl::small(
                    ui,
                    lang,
                    localized_bilingual_text(reason, lang),
                    Palette::TEXT_MUTED,
                );
            }
        });
        ui.add_space(4.0);

        if let Some(rx) = &self.job {
            match rx.try_recv() {
                Ok(result) => {
                    match result {
                        Ok(report) => {
                            if let Some(ready) = report.canary_preflight {
                                self.preflight_seen = ready;
                            }
                            self.report_ok = Some(true);
                            self.report = Some(report.detail);
                        }
                        Err(e) => {
                            self.report_ok = Some(false);
                            self.report = Some(format!(
                                "{}: {}",
                                tr_logical(lang, "Stopped", "توقفت العملية"),
                                localized_multiline_bilingual_text(&e, lang)
                            ));
                        }
                    }
                    self.job = None;
                }
                Err(crossbeam_channel::TryRecvError::Empty) => ui
                    .ctx()
                    .request_repaint_after(std::time::Duration::from_millis(200)),
                Err(_) => {
                    self.report_ok = Some(false);
                    self.report = Some("Recovery task interrupted / انقطع عمل الاسترداد".into());
                    self.job = None;
                }
            }
        }
        let busy = self.job.is_some();
        if busy {
            rtl::small(
                ui,
                lang,
                tr_logical(lang, "Operation in progress", "العملية قيد التنفيذ"),
                Palette::TEXT_MUTED,
            );
        }
        ui.add_enabled_ui(!busy && self.confirm.is_none(), |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                if rtl::selectable(
                    ui,
                    lang,
                    !self.canary_store,
                    tr_logical(lang, "PCDX recovery journal", "سجل استرداد PCDX"),
                )
                .clicked()
                {
                    self.canary_store = false;
                }
                if rtl::selectable(
                    ui,
                    lang,
                    self.canary_store,
                    tr_logical(lang, "Animation test journal", "سجل اختبار حركة النوافذ"),
                )
                .clicked()
                {
                    self.canary_store = true;
                }
                rtl::label(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Selected resource: visual.animation · Transaction #",
                        "التعديل المحدد: حركة النوافذ · رقم المعاملة",
                    ),
                );
                ui.add(egui::DragValue::new(&mut self.tx).range(1..=u64::MAX));
            });
            rtl::row_wrapped(ui, lang, |ui| {
                for &(op, en, ar) in ACTIONS {
                    let enabled = match op {
                        "canary" => self.preflight_seen,
                        "selected" => self.tx >= 1,
                        _ => true,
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
                        if matches!(op, "windows" | "preflight") {
                            self.start(op);
                        } else {
                            self.confirm = Some(op);
                        }
                    }
                }
            });
        });
        if let Some(op) = self.confirm {
            let (_, en, ar) = ACTIONS
                .iter()
                .find(|a| a.0 == op)
                .expect("fixed recovery action");
            rtl::small(
                ui,
                lang,
                &format!(
                    "{} — {}",
                    tr_logical(lang, en, ar),
                    tr_logical(
                        lang,
                        "Continue with Windows administrator approval?",
                        "هل تريد المتابعة بتفويض مسؤول ويندوز؟"
                    )
                ),
                Palette::ACCENT_AMBER,
            );
            if matches!(op, "last" | "all" | "selected" | "history") {
                let journal = if self.canary_store {
                    tr_logical(lang, "Animation test journal", "سجل اختبار حركة النوافذ")
                } else {
                    tr_logical(lang, "PCDX recovery journal", "سجل استرداد PCDX")
                };
                rtl::label(ui, lang, journal);
                if op == "selected" {
                    rtl::label(
                        ui,
                        lang,
                        &format!(
                            "{} #{} · visual.animation",
                            tr_logical(lang, "Transaction", "المعاملة"),
                            self.tx
                        ),
                    );
                }
                if op == "all" {
                    rtl::label(
                        ui,
                        lang,
                        tr_logical(
                            lang,
                            "Roll back active transactions in this journal, newest first.",
                            "سيبدأ التراجع من أحدث معاملة نشطة في هذا السجل.",
                        ),
                    );
                }
            }
            if op == "canary" {
                rtl::small(ui,lang,tr_logical(lang,"Creates a restore point, changes window animation and tests undo, conflict and independent recovery.","ينشئ نقطة استعادة ويغيّر حركة النوافذ ويختبر التراجع والتعارض والاسترداد المستقل."),Palette::ACCENT_AMBER);
            }
            if matches!(self.worker_boundary, Some(Err(_))) {
                rtl::small(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Note: Running from a portable/dev folder. Privileged UAC commands fail closed until installed in protected C:\\Program Files\\PC Detective X.",
                        "ملاحظة: يتم التشغيل من مجلد محمول/تطويري. تُحجب أوامر UAC المصعّدة تلقائياً حتى التثبيت داخل C:\\Program Files\\PC Detective X المحمي.",
                    ),
                    Palette::ACCENT_ROSE,
                );
            }
            rtl::row_wrapped(ui, lang, |ui| {
                if rtl::button(ui, lang, tr_logical(lang, "Confirm", "تأكيد")).clicked() {
                    self.confirm = None;
                    self.start(op);
                }
                if rtl::button(ui, lang, tr_logical(lang, "Cancel", "إلغاء")).clicked() {
                    self.confirm = None;
                }
            });
        }
        let mut clear_report = false;
        if let Some(report) = &self.report {
            let formatted = localized_multiline_bilingual_text(report, lang);
            let tone = match self.report_ok {
                Some(true) => SeverityTone::Ok,
                Some(false) => SeverityTone::Critical,
                None => SeverityTone::Neutral,
            };
            ui.add_space(6.0);
            subcard_frame(true).show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::pill(
                            ui,
                            lang,
                            tone,
                            match self.report_ok {
                                Some(true) => tr_logical(
                                    lang,
                                    "Operation Report — Completed",
                                    "تقرير العملية — اكتملت",
                                ),
                                Some(false) => tr_logical(
                                    lang,
                                    "Operation Report — Stopped",
                                    "تقرير العملية — توقفت",
                                ),
                                None => tr_logical(lang, "Operation Report", "تقرير العملية"),
                            },
                        );
                        if rtl::button_styled(
                            ui,
                            lang,
                            ButtonVariant::Secondary,
                            tr_logical(lang, "Clear Report", "مسح التقرير"),
                            false,
                            true,
                            None,
                            None,
                        )
                        .clicked()
                        {
                            clear_report = true;
                        }
                    });
                    egui::CollapsingHeader::new(rtl::rich(
                        lang,
                        tr_logical(lang, "Details", "التفاصيل"),
                    ))
                    .default_open(true)
                    .show(ui, |ui| {
                        rtl::label(ui, lang, &formatted);
                    });
                });
            });
        }
        if clear_report {
            self.report = None;
            self.report_ok = None;
        }
    }

    fn start(&mut self, op: &'static str) {
        if op == "preflight" {
            self.preflight_seen = false;
        }
        let (sender, rx) = crossbeam_channel::bounded(1);
        let store = if self.canary_store || op == "canary" {
            "canary"
        } else {
            "recovery"
        };
        let tx = self.tx;
        match std::thread::Builder::new()
            .name("pcdx-recovery-action".into())
            .spawn(move || {
                let _ = sender.send(operation_report(op, store, tx));
            }) {
            Ok(_) => {
                self.job = Some(rx);
                self.report = None;
                self.report_ok = None;
            }
            Err(e) => {
                self.report_ok = Some(false);
                self.report = Some(e.to_string());
            }
        }
    }
}

fn operation_report(op: &str, store: &str, tx: u64) -> Result<OperationReport, String> {
    if op == "preflight" {
        let dir = PathBuf::from(r"C:\ProgramData\PCDetectiveX\HostCanary_VisualAnimation");
        let pre = preflight_host_canary_read_only(&dir)?;
        let ready = pre.gaming_safety_gate.clear
            && pre.visual_animation_observed.is_some()
            && !pre.visual_animation_policy_controlled;
        return Ok(OperationReport {
            detail: serde_json::to_string_pretty(&pre).map_err(|e| e.to_string())?,
            canary_preflight: Some(ready),
        });
    }
    Ok(OperationReport {
        detail: run_action(op, store, tx)?,
        canary_preflight: None,
    })
}

fn run_action(op: &str, store: &str, tx: u64) -> Result<String, String> {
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
    let args: Vec<_> = format!("recovery-ui {op} {sid} {store} {tx} {}", report.token())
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
