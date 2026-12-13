//! PC DETECTIVE X V7.0 (Phase 4C) — Bilingual Read-Only Post-Tweak Health Check GUI.
//!
//! Safety invariants:
//! - Strictly 100% READ-ONLY; NEVER applies automatic repairs or automatic rollbacks.
//! - Zero background polling: runs ONLY on explicit user click in a single-shot worker thread
//!   that exits immediately upon returning its snapshot.
//! - Compares against a saved read-only Health Baseline to distinguish pre-existing issues
//!   from newly observed regressions without claiming causation.

use crate::diagnostics::v7_health_check::{
    compare_health_snapshots, probe_live_health_read_only_with_recovery, HealthCheckSnapshot,
    HealthCheckStore, HealthDomain, HealthHistoryState, HealthSeverity, HealthStoreWarning,
};
use crate::settings::Language;
use crate::ui::i18n::tr_logical;
use crate::ui::rtl;
use crate::ui::screens_optimizer::{OptimizerHostContext, OptimizerUiState};
use crate::ui::theme::{card_frame, subcard_frame, ButtonVariant, Palette, SeverityTone};
use crossbeam_channel::Receiver;
use egui::{Color32, Ui};
use std::path::PathBuf;

pub struct OptimizerHealthUiState {
    pub store: HealthCheckStore,
    pub history_state: HealthHistoryState,
    pub store_warning: Option<HealthStoreWarning>,
    pub latest_snapshot: Option<HealthCheckSnapshot>,
    pending_rx: Option<Receiver<HealthCheckSnapshot>>,
    pub last_feedback: Option<(SeverityTone, String, String)>,
}

impl OptimizerHealthUiState {
    pub fn load_from_dir(data_dir: PathBuf) -> Self {
        let store = HealthCheckStore::new(data_dir);
        let (mut history_state, store_warning) = store.load();
        if let Some(ref mut base) = history_state.baseline {
            sanitize_legacy_health_snapshot(base);
        }
        for snap in &mut history_state.history {
            sanitize_legacy_health_snapshot(snap);
        }
        let latest_snapshot = history_state.history.last().cloned();
        Self {
            store,
            history_state,
            store_warning,
            latest_snapshot,
            pending_rx: None,
            last_feedback: None,
        }
    }

    pub fn is_checking(&self) -> bool {
        self.pending_rx.is_some()
    }

    pub fn poll_async(&mut self) -> bool {
        if let Some(ref rx) = self.pending_rx {
            match rx.try_recv() {
                Ok(snap) => {
                    self.history_state.history.push(snap.clone());
                    let max_len = crate::diagnostics::v7_health_check::MAX_SAVED_HEALTH_HISTORY;
                    if self.history_state.history.len() > max_len {
                        let drop_n = self.history_state.history.len() - max_len;
                        self.history_state.history.drain(0..drop_n);
                    }
                    self.latest_snapshot = Some(snap);
                    self.pending_rx = None;
                    let _ = self.store.save(&self.history_state);
                }
                Err(crossbeam_channel::TryRecvError::Disconnected) => {
                    self.pending_rx = None;
                }
                Err(crossbeam_channel::TryRecvError::Empty) => {}
            }
        }
        self.pending_rx.is_some()
    }

    pub fn trigger_single_shot_health_check(
        &mut self,
        state_scan: Option<pcdx_optimizer::scan::Scan>,
        catalog: pcdx_optimizer::catalog::Catalog,
        host: &OptimizerHostContext<'_>,
        recovery_verified_ready: bool,
    ) {
        if self.pending_rx.is_some() {
            return;
        }
        let net = host.latest_network.cloned();
        let ping = host.last_ping.cloned();
        let frame = host.latest_frame.cloned();
        let events = host.events.to_vec();
        let (tx, rx) = crossbeam_channel::bounded(1);
        let spawned = std::thread::Builder::new()
            .name("pcdx_health_chk".to_owned())
            .spawn(move || {
                let snap = probe_live_health_read_only_with_recovery(
                    net,
                    ping,
                    frame,
                    events,
                    state_scan,
                    Some(&catalog),
                    recovery_verified_ready,
                );
                let _ = tx.send(snap);
            });
        if spawned.is_ok() {
            self.pending_rx = Some(rx);
        }
    }

    pub fn save_current_as_baseline(&mut self) -> bool {
        let Some(snap) = self.latest_snapshot.clone() else {
            return false;
        };
        self.history_state.baseline = Some(snap);
        match self.store.save(&self.history_state) {
            Ok(()) => {
                self.last_feedback = Some((
                    SeverityTone::Ok,
                    "Saved current read-only snapshot as your Health Baseline.".into(),
                    "تم حفظ اللقطة الحالية كخط أساس لسلامة النظام.".into(),
                ));
                true
            }
            Err(e) => {
                self.last_feedback = Some((
                    SeverityTone::Critical,
                    format!("Failed to save health baseline: {e}"),
                    format!("تعذّر حفظ خط أساس السلامة: {e}"),
                ));
                false
            }
        }
    }
}

fn severity_badge(sev: HealthSeverity, lang: Language) -> (&'static str, SeverityTone) {
    match (sev, lang) {
        (HealthSeverity::Healthy, Language::English) => ("Healthy", SeverityTone::Ok),
        (HealthSeverity::Healthy, Language::Arabic) => ("سليم", SeverityTone::Ok),
        (HealthSeverity::Advisory, Language::English) => ("Advisory", SeverityTone::Info),
        (HealthSeverity::Advisory, Language::Arabic) => ("ملاحظة", SeverityTone::Info),
        (HealthSeverity::Warning, Language::English) => ("Warning", SeverityTone::Warn),
        (HealthSeverity::Warning, Language::Arabic) => ("تحذير", SeverityTone::Warn),
        (HealthSeverity::Critical, Language::English) => {
            ("Requires attention", SeverityTone::Critical)
        }
        (HealthSeverity::Critical, Language::Arabic) => ("يتطلب انتباهاً", SeverityTone::Critical),
        (HealthSeverity::PermissionRequired, Language::English) => {
            ("Permission required", SeverityTone::Info)
        }
        (HealthSeverity::PermissionRequired, Language::Arabic) => {
            ("يتطلب إذناً", SeverityTone::Info)
        }
        (HealthSeverity::Unknown, Language::English) => ("Unknown", SeverityTone::Neutral),
        (HealthSeverity::Unknown, Language::Arabic) => ("غير معروف", SeverityTone::Neutral),
        (HealthSeverity::Unavailable, Language::English) => ("Unavailable", SeverityTone::Neutral),
        (HealthSeverity::Unavailable, Language::Arabic) => ("غير متاح", SeverityTone::Neutral),
    }
}

fn domain_label(domain: HealthDomain, lang: Language) -> &'static str {
    match (domain, lang) {
        (HealthDomain::Network, Language::English) => "Network",
        (HealthDomain::Network, Language::Arabic) => "الشبكة",
        (HealthDomain::Audio, Language::English) => "Audio",
        (HealthDomain::Audio, Language::Arabic) => "الصوت",
        (HealthDomain::GpuDriver, Language::English) => "GPU & Driver",
        (HealthDomain::GpuDriver, Language::Arabic) => "البطاقة والتعريف",
        (HealthDomain::EssentialServices, Language::English) => "Essential Services",
        (HealthDomain::EssentialServices, Language::Arabic) => "الخدمات الأساسية",
        (HealthDomain::CriticalEvents, Language::English) => "Critical Events",
        (HealthDomain::CriticalEvents, Language::Arabic) => "الأحداث الحرجة",
        (HealthDomain::PendingRestart, Language::English) => "Pending Restart",
        (HealthDomain::PendingRestart, Language::Arabic) => "إعادة تشغيل معلّقة",
        (HealthDomain::OptimizerTargets, Language::English) => "Optimizer Targets",
        (HealthDomain::OptimizerTargets, Language::Arabic) => "أهداف المحسّن",
        (HealthDomain::RecoveryInfrastructure, Language::English) => "Recovery & Journal",
        (HealthDomain::RecoveryInfrastructure, Language::Arabic) => "الاسترداد والسجل",
    }
}

pub fn render_health_check_subview(
    ui: &mut Ui,
    state: &mut OptimizerUiState,
    lang: Language,
    host: &OptimizerHostContext<'_>,
) {
    let adv_view = host.view_mode.is_advanced();
    // 0. Header & Explicit Single-Shot Refresh Controls
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    tr_logical(lang, "System Health Check", "فحص سلامة النظام"),
                    Palette::ACCENT_CYAN,
                );
                rtl::pill(
                    ui,
                    lang,
                    SeverityTone::Ok,
                    tr_logical(lang, "Read-only check", "فحص للقراءة فقط"),
                );
            });
            ui.add_space(4.0);
            let intro = if adv_view {
                tr_logical(
                    lang,
                    "Inspects Network, Audio, GPU driver, essential Windows services, recent Event Log findings, pending restart state, optimizer targets, and Recovery status on explicit request only. Compares against your saved Health Baseline without automatic repairs.",
                    "يفحص الشبكة والصوت وتعريف البطاقة والخدمات الأساسية وسجلات الأحداث الحديثة وإعادة التشغيل المعلّقة وأهداف المحسّن وجاهزية الاسترداد عند الطلب فقط، ويقارن مع خط أساس السلامة دون أي تعديلات تلقائية.",
                )
            } else {
                tr_logical(
                    lang,
                    "Checks your network, audio, graphics driver, core Windows services, recent system errors, and recovery readiness — strictly read-only without changing anything.",
                    "يفحص الشبكة والصوت وتعريف البطاقة وخدمات ويندوز الأساسية والأخطاء الحديثة وجاهزية الاسترداد للقراءة فقط دون تعديل أي إعداد.",
                )
            };
            rtl::label_colored(ui, lang, intro, Palette::TEXT_SECONDARY);
            ui.add_space(8.0);
            rtl::row_wrapped(ui, lang, |ui| {
                let run_lbl = if state.health.is_checking() {
                    tr_logical(lang, "Running Read-Only Check...", "جارٍ فحص السلامة...")
                } else {
                    tr_logical(lang, "Run Read-Only Health Check", "تشغيل فحص السلامة للقراءة فقط")
                };
                if rtl::button_styled(
                    ui,
                    lang,
                    ButtonVariant::Primary,
                    run_lbl,
                    false,
                    !state.health.is_checking(),
                    None,
                    None,
                )
                .clicked()
                {
                    let scan_clone = state.scan.clone();
                    let cat_clone = state.catalog.clone();
                    let recovery_ready = state.is_live_recovery_ready();
                    state.health.trigger_single_shot_health_check(
                        scan_clone,
                        cat_clone,
                        host,
                        recovery_ready,
                    );
                }

                if rtl::button_styled(
                    ui,
                    lang,
                    ButtonVariant::Secondary,
                    tr_logical(lang, "Save Current as Health Baseline", "حفظ الحالي كخط أساس للسلامة"),
                    false,
                    state.health.latest_snapshot.is_some(),
                    None,
                    None,
                )
                .clicked()
                {
                    state.health.save_current_as_baseline();
                }

                if let Some(ref base) = state.health.history_state.baseline {
                    let b_txt = if lang == Language::Arabic {
                        format!("خط الأساس المحفوظ: {}", base.checked_at_utc)
                    } else {
                        format!("Saved Baseline: {}", base.checked_at_utc)
                    };
                    rtl::pill(ui, lang, SeverityTone::Info, &b_txt);
                }
            });
        });
    });

    if let Some(ref warn) = state.health.store_warning.clone() {
        ui.add_space(6.0);
        subcard_frame(false).show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::small(
                    ui,
                    lang,
                    if lang == Language::Arabic {
                        &warn.message_ar
                    } else {
                        &warn.message_en
                    },
                    Palette::ACCENT_ROSE,
                );
            });
        });
    }

    if let Some((tone, ref en, ref ar)) = state.health.last_feedback.clone() {
        ui.add_space(6.0);
        subcard_frame(false).show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::pill(
                        ui,
                        lang,
                        tone,
                        if lang == Language::Arabic {
                            "الحالة"
                        } else {
                            "STATUS"
                        },
                    );
                    rtl::label_colored(
                        ui,
                        lang,
                        if lang == Language::Arabic { ar } else { en },
                        Palette::TEXT_PRIMARY,
                    );
                });
            });
        });
    }

    let Some(current) = state.health.latest_snapshot.clone() else {
        ui.add_space(10.0);
        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::label_colored(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "No health check has been run yet (zero background polling). Click 'Run Read-Only Health Check' above to inspect all 8 system domains.",
                        "لم يتم تشغيل فحص سلامة بعد (لا يوجد استطلاع تلقائي في الخلفية). اضغط «تشغيل فحص السلامة للقراءة فقط» أعلاه لفحص المجالات الثمانية.",
                    ),
                    Palette::TEXT_MUTED,
                );
            });
        });
        return;
    };

    // 1. Baseline vs Current Comparison Card (when a saved Health Baseline exists)
    if let Some(ref baseline) = state.health.history_state.baseline {
        ui.add_space(10.0);
        let diff = compare_health_snapshots(baseline, &current);
        card_frame()
            .fill(Color32::from_rgb(16, 28, 42))
            .stroke(egui::Stroke::new(
                1.2,
                if diff.newly_observed_regressions.is_empty() && diff.new_critical_events.is_empty()
                {
                    Palette::ACCENT_EMERALD
                } else {
                    Palette::ACCENT_AMBER
                },
            ))
            .show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::subheading(
                            ui,
                            lang,
                            tr_logical(
                                lang,
                                "Health Baseline vs Current Check (New vs Pre-Existing)",
                                "مقارنة خط أساس السلامة مع الفحص الحالي (جديد مقابل سابق)",
                            ),
                            Palette::ACCENT_TEAL,
                        );
                        let new_reg = if lang == Language::Arabic {
                            format!("تراجعات جديدة: {}", diff.newly_observed_regressions.len())
                        } else {
                            format!("Newly Observed: {}", diff.newly_observed_regressions.len())
                        };
                        let pre_ex = if lang == Language::Arabic {
                            format!("مشاكل سابقة: {}", diff.pre_existing_issues.len())
                        } else {
                            format!("Pre-Existing: {}", diff.pre_existing_issues.len())
                        };
                        let resolved = if lang == Language::Arabic {
                            format!("تم حلها: {}", diff.resolved_issues.len())
                        } else {
                            format!("Resolved: {}", diff.resolved_issues.len())
                        };
                        let new_ev = if lang == Language::Arabic {
                            format!("أحداث حرجة جديدة: {}", diff.new_critical_events.len())
                        } else {
                            format!("New Critical Events: {}", diff.new_critical_events.len())
                        };
                        rtl::pill(
                            ui,
                            lang,
                            if diff.newly_observed_regressions.is_empty() {
                                SeverityTone::Ok
                            } else {
                                SeverityTone::Critical
                            },
                            &new_reg,
                        );
                        rtl::pill(ui, lang, SeverityTone::Warn, &pre_ex);
                        rtl::pill(ui, lang, SeverityTone::Info, &resolved);
                        rtl::pill(
                            ui,
                            lang,
                            if diff.new_critical_events.is_empty() {
                                SeverityTone::Neutral
                            } else {
                                SeverityTone::Warn
                            },
                            &new_ev,
                        );
                    });
                    ui.add_space(4.0);
                    rtl::small(
                        ui,
                        lang,
                        if lang == Language::Arabic {
                            &diff.non_causality_notice_ar
                        } else {
                            &diff.non_causality_notice_en
                        },
                        Palette::TEXT_SECONDARY,
                    );
                    for item in &diff.newly_observed_regressions {
                        let t = if lang == Language::Arabic {
                            format!("مستجد: {} — {}", item.title_ar, item.detail_ar)
                        } else {
                            format!("Newly observed: {} — {}", item.title_en, item.detail_en)
                        };
                        rtl::small(ui, lang, &t, Palette::ACCENT_ROSE);
                    }
                    for item in &diff.pre_existing_issues {
                        let t = if lang == Language::Arabic {
                            format!("موجود مسبقاً في خط الأساس: {}", item.title_ar)
                        } else {
                            format!("Pre-existing in baseline: {}", item.title_en)
                        };
                        rtl::small(ui, lang, &t, Palette::ACCENT_AMBER);
                    }
                });
            });
    }

    // 2. All 8 Inspected Health Domains (2-column equal-width grid)
    ui.add_space(10.0);
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            let (ov_lbl, ov_tone) = severity_badge(current.overall_severity, lang);
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    tr_logical(lang, "System Health Overview", "ملخص سلامة النظام"),
                    Palette::ACCENT_CYAN,
                );
                rtl::pill(ui, lang, ov_tone, ov_lbl);
                let ts = if lang == Language::Arabic {
                    format!("وقت الفحص (UTC): {}", current.checked_at_utc)
                } else {
                    format!("Checked (UTC): {}", current.checked_at_utc)
                };
                rtl::small(ui, lang, &ts, Palette::TEXT_MUTED);
            });
            ui.add_space(6.0);

            let use_two_cols = ui.available_width() >= 900.0;
            if use_two_cols {
                for pair in current.items.chunks(2) {
                    ui.columns(2, |cols| {
                        if lang == Language::Arabic {
                            render_health_item_card(&mut cols[1], &pair[0], lang);
                            if let Some(second) = pair.get(1) {
                                render_health_item_card(&mut cols[0], second, lang);
                            }
                        } else {
                            render_health_item_card(&mut cols[0], &pair[0], lang);
                            if let Some(second) = pair.get(1) {
                                render_health_item_card(&mut cols[1], second, lang);
                            }
                        }
                    });
                    ui.add_space(6.0);
                }
            } else {
                for item in &current.items {
                    render_health_item_card(ui, item, lang);
                    ui.add_space(6.0);
                }
            }
        });
    });

    // 3. Local Health Check History
    if state.health.history_state.history.len() > 1 {
        ui.add_space(10.0);
        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Local Health Check History",
                        "سجل فحوصات السلامة المحلي",
                    ),
                    Palette::ACCENT_TEAL,
                );
                ui.add_space(4.0);
                for snap in state.health.history_state.history.iter().rev().take(6) {
                    let (s_lbl, s_tone) = severity_badge(snap.overall_severity, lang);
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::pill(ui, lang, s_tone, s_lbl);
                        let line = if lang == Language::Arabic {
                            format!(
                                "{} • سليم: {} • مشاكل: {} • إعادة تشغيل معلّقة: {}",
                                snap.checked_at_utc,
                                snap.healthy_count(),
                                snap.issue_count(),
                                if snap.pending_restart_detected {
                                    "نعم"
                                } else {
                                    "لا"
                                }
                            )
                        } else {
                            format!(
                                "{} • Healthy: {} • Issues: {} • Pending Restart: {}",
                                snap.checked_at_utc,
                                snap.healthy_count(),
                                snap.issue_count(),
                                if snap.pending_restart_detected {
                                    "Yes"
                                } else {
                                    "No"
                                }
                            )
                        };
                        rtl::small(ui, lang, &line, Palette::TEXT_SECONDARY);
                    });
                }
            });
        });
    }
}

fn render_health_item_card(
    ui: &mut Ui,
    item: &crate::diagnostics::v7_health_check::HealthCheckItem,
    lang: Language,
) {
    let (sev_lbl, sev_tone) = severity_badge(item.severity, lang);
    subcard_frame(false).show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::pill(ui, lang, sev_tone, sev_lbl);
                rtl::pill(
                    ui,
                    lang,
                    SeverityTone::Neutral,
                    domain_label(item.domain, lang),
                );
                rtl::strong(
                    ui,
                    lang,
                    if lang == Language::Arabic {
                        &item.title_ar
                    } else {
                        &item.title_en
                    },
                    Palette::TEXT_PRIMARY,
                );
            });
            ui.add_space(3.0);
            rtl::small(
                ui,
                lang,
                if lang == Language::Arabic {
                    &item.detail_ar
                } else {
                    &item.detail_en
                },
                Palette::TEXT_SECONDARY,
            );
            ui.add_space(2.0);
            let rec_prefix = if lang == Language::Arabic {
                format!("التوصية: {}", item.recommendation_ar)
            } else {
                format!("Recommendation: {}", item.recommendation_en)
            };
            rtl::small(ui, lang, &rec_prefix, Palette::TEXT_MUTED);
        });
    });
}

/// Cleans legacy persisted health snapshots created by older builds (e.g., R6_4_6)
/// so stale developer copy, standard-user `AccessDenied` false warnings on SPP,
/// and normal idle `wuauserv (Stopped)` entries are normalized without deleting user history.
pub fn sanitize_legacy_health_snapshot(snap: &mut HealthCheckSnapshot) {
    let mut changed = false;
    for item in &mut snap.items {
        if item.id == "health.recovery" {
            let stale_dev = item
                .recommendation_en
                .to_ascii_lowercase()
                .contains("vm acceptance")
                || item
                    .recommendation_en
                    .to_ascii_lowercase()
                    .contains("plan to test live tweaks")
                || item.recommendation_ar.contains("الآلة الافتراضية")
                || item
                    .detail_en
                    .to_ascii_lowercase()
                    .contains("vm acceptance");
            if stale_dev {
                item.recommendation_en =
                    "Open Recovery to verify System Protection before applying changes.".into();
                item.recommendation_ar =
                    "افتح تبويب الاسترداد للتحقق من حماية النظام قبل تطبيق التغييرات.".into();
                changed = true;
            }
            let lower_detail = item.detail_en.to_ascii_lowercase();
            let access_denied_warning = item.severity == HealthSeverity::Warning
                && (lower_detail.contains("accessdenied")
                    || lower_detail.contains("access denied")
                    || lower_detail.contains("standard user")
                    || item.detail_ar.contains("AccessDenied")
                    || item.detail_ar.contains("رفض الوصول"));
            if access_denied_warning {
                item.severity = HealthSeverity::PermissionRequired;
                item.title_en =
                    "System Protection status requires administrator verification".into();
                item.title_ar = "التحقق من حماية النظام يتطلب صلاحية مسؤول".into();
                item.detail_en = "Standard-user read-only checks cannot directly query Windows System Protection; open Recovery to verify with administrator approval.".into();
                item.detail_ar = "لا يمكن للفحص القياسي للقراءة فقط الاستعلام مباشرة عن حماية النظام؛ افتح تبويب الاسترداد للتحقق بصلاحية مسؤول.".into();
                item.recommendation_en =
                    "Open Recovery and click Prepare / Verify Recovery when ready to apply changes."
                        .into();
                item.recommendation_ar =
                    "افتح تبويب الاسترداد واضغط «تهيئة / التحقق من الاسترداد» عندما تكون جاهزاً لتطبيق التغييرات.".into();
                changed = true;
            }
        } else if item.id == "health.essential_services" && item.severity == HealthSeverity::Warning
        {
            // Strip legacy false warning where `wuauserv (Stopped)` (normal Manual Trigger Start)
            // was the only flagged service.
            if let Some(flagged_en) = item.detail_en.strip_prefix("Flagged: ") {
                let remaining_en: Vec<&str> = flagged_en
                    .trim_end_matches('.')
                    .split(',')
                    .map(str::trim)
                    .filter(|entry| {
                        !entry.is_empty() && !entry.eq_ignore_ascii_case("wuauserv (Stopped)")
                    })
                    .collect();
                if remaining_en.is_empty() {
                    item.severity = HealthSeverity::Healthy;
                    item.title_en = "Essential Windows Services Healthy".into();
                    item.title_ar = "خدمات ويندوز الأساسية بحالة سليمة".into();
                    item.detail_en = "Checked essential Windows services; all readable expected services are active/enabled (wuauserv is idle Manual Trigger Start).".into();
                    item.detail_ar = "تم فحص خدمات ويندوز الأساسية؛ جميع الخدمات المقروءة المطلوبة نشطة ومفعّلة (خدمة تحديث ويندوز في وضع التشغيل عند الطلب الطبيعي).".into();
                    item.recommendation_en = "No service issues detected.".into();
                    item.recommendation_ar = "لم تُرصد مشاكل في الخدمات الأساسية.".into();
                    changed = true;
                } else if flagged_en
                    .to_ascii_lowercase()
                    .contains("wuauserv (stopped)")
                {
                    let count = remaining_en.len();
                    item.title_en = format!("{count} Essential Service(s) Disabled or Stopped");
                    item.title_ar = format!("{count} خدمة أساسية معطّلة أو متوقفة");
                    item.detail_en = format!("Flagged: {}.", remaining_en.join(", "));
                    if let Some(flagged_ar) = item.detail_ar.strip_prefix("الخدمات المرصودة: ")
                    {
                        let remaining_ar: Vec<&str> = flagged_ar
                            .trim_end_matches('.')
                            .split('،')
                            .map(str::trim)
                            .filter(|entry| {
                                !entry.is_empty() && !entry.contains("تحديث ويندوز (متوقفة)")
                            })
                            .collect();
                        if !remaining_ar.is_empty() {
                            item.detail_ar =
                                format!("الخدمات المرصودة: {}.", remaining_ar.join("، "));
                        }
                    }
                    changed = true;
                }
            }
        }
    }
    if changed {
        snap.overall_severity = snap
            .items
            .iter()
            .map(|i| i.severity)
            .filter(|s| !s.is_unverified())
            .max()
            .unwrap_or(HealthSeverity::Unknown);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnostics::v7_health_check::HealthCheckItem;

    #[test]
    fn sanitize_legacy_health_snapshot_fixes_stale_dev_copy_and_wuauserv_false_warning() {
        let mut snap = HealthCheckSnapshot {
            snapshot_id: "legacy-1".into(),
            checked_at_utc: "2026-12-01T10:00:00Z".into(),
            overall_severity: HealthSeverity::Warning,
            pending_restart_detected: false,
            critical_events: Vec::new(),
            items: vec![
                HealthCheckItem {
                    id: "health.essential_services".into(),
                    domain: HealthDomain::EssentialServices,
                    severity: HealthSeverity::Warning,
                    title_en: "1 Essential Service(s) Disabled or Stopped".into(),
                    title_ar: "1 خدمة أساسية معطّلة أو متوقفة".into(),
                    detail_en: "Flagged: wuauserv (Stopped).".into(),
                    detail_ar: "الخدمات المرصودة: تحديث ويندوز (متوقفة).".into(),
                    recommendation_en: "Inspect services.".into(),
                    recommendation_ar: "افحص الخدمات.".into(),
                },
                HealthCheckItem {
                    id: "health.recovery".into(),
                    domain: HealthDomain::RecoveryInfrastructure,
                    severity: HealthSeverity::Warning,
                    title_en: "Windows System Restore Unavailable or Disabled".into(),
                    title_ar: "استعادة النظام غير متاحة".into(),
                    detail_en: "System Restore status: AccessDenied.".into(),
                    detail_ar: "حالة استعادة النظام: AccessDenied.".into(),
                    recommendation_en: "Enable Windows System Protection if you plan to test live tweaks after VM acceptance.".into(),
                    recommendation_ar: "فعّل حماية النظام بعد اختبار الآلة الافتراضية.".into(),
                },
            ],
        };

        sanitize_legacy_health_snapshot(&mut snap);

        assert_eq!(snap.overall_severity, HealthSeverity::Healthy);
        assert_eq!(snap.items[0].severity, HealthSeverity::Healthy);
        assert_eq!(snap.items[1].severity, HealthSeverity::PermissionRequired);
        assert!(
            !snap.items[1]
                .recommendation_en
                .to_ascii_lowercase()
                .contains("vm acceptance"),
            "stale developer copy must be stripped"
        );
    }
}
