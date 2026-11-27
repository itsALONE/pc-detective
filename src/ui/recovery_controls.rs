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
            canary_store: false,
            tx: 1,
            preflight_seen: false,
        }
    }
}

impl Controls {
    pub(super) fn render(&mut self, ui: &mut Ui, lang: Language) {
        if let Some(rx) = &self.job {
            match rx.try_recv() {
                Ok(result) => {
                    self.report = Some(match result {
                        Ok(report) => {
                            if let Some(ready) = report.canary_preflight {
                                self.preflight_seen = ready;
                            }
                            report.detail
                        }
                        Err(e) => format!(
                            "{}: {}",
                            tr_logical(lang, "Stopped", "توقفت العملية"),
                            localized_bilingual_text(&e, lang)
                        ),
                    });
                    self.job = None;
                }
                Err(crossbeam_channel::TryRecvError::Empty) => ui
                    .ctx()
                    .request_repaint_after(std::time::Duration::from_millis(200)),
                Err(_) => {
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
        if let Some(report) = &self.report {
            let formatted = localized_multiline_bilingual_text(report, lang);
            ui.collapsing(
                tr_logical(lang, "Operation report", "تقرير العملية"),
                |ui| {
                    rtl::label(ui, lang, &formatted);
                },
            );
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
            }
            Err(e) => self.report = Some(e.to_string()),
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
            return Err(format!(
                "Windows System Restore launch failed ({})",
                result.0 as isize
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
        ShellExecuteExW(&mut info).map_err(|e| format!("UAC: {e}"))?;
        let waited = WaitForSingleObject(info.hProcess, INFINITE);
        let mut code = 1;
        let status = GetExitCodeProcess(info.hProcess, &mut code);
        CloseHandle(info.hProcess).map_err(|e| e.to_string())?;
        status.map_err(|e| e.to_string())?;
        if code != 0 {
            return Err(report
                .read()
                .unwrap_or_else(|e| format!("Worker exit {code}: {e}")));
        }
        if waited.0 != 0 {
            return Err(format!("Recovery worker / عامل الاسترداد ({code})"));
        }
    }
    report.read()
}
