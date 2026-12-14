//! Essential Apps (Post-Format Official `winget` Installer) screen & dedicated sidebar.
//! Matches PC Detective's obsidian dark + neon purple/violet aesthetic with clean 2-line cards,
//! real embedded 48x48 PNG app icons, per-app Uninstall ("Delete") actions with confirmation,
//! and full EN (LTR) & AR (RTL) symmetry.

use crate::settings::Language;
use crate::ui::i18n::tr_logical;
use crate::ui::rtl;
use crate::ui::theme::{
    card_frame, responsive_cols, section_spacer, subcard_frame, ButtonVariant, Palette,
    SeverityTone,
};
use crate::windows::winget_apps::{
    decode_embedded_png_rgba, find_app_spec, open_microsoft_store_app_installer, AppCategory,
    AppInstallStatus, AppPreset, EssentialAppSpec, EssentialAppsState, WingetAvailability,
    ESSENTIAL_APPS,
};
use egui::{
    Align, Color32, ColorImage, Context, FontId, Id, Layout, Margin, ProgressBar, Rect, RichText,
    Rounding, Sense, Stroke, TextEdit, TextureHandle, TextureOptions, Ui,
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

type AppIconTextureCache = Arc<Mutex<HashMap<&'static str, Option<TextureHandle>>>>;

/// Lazily decodes and caches an embedded 48x48 app PNG icon as an `egui::TextureHandle`
/// scoped to the active `egui::Context`. Falls back cleanly to `None` if decoding ever fails.
fn get_or_load_app_icon_texture(
    ctx: &Context,
    app: &'static EssentialAppSpec,
) -> Option<TextureHandle> {
    let cache_id = Id::new("pcdx_essential_app_icon_tex_cache");
    let cache: AppIconTextureCache = ctx.data_mut(|d| {
        d.get_temp_mut_or_insert_with::<AppIconTextureCache>(cache_id, || {
            Arc::new(Mutex::new(HashMap::new()))
        })
        .clone()
    });
    if let Ok(guard) = cache.lock() {
        if let Some(existing) = guard.get(app.winget_id) {
            return existing.clone();
        }
    }
    let loaded = decode_embedded_png_rgba(app.icon_png).map(|(rgba, w, h)| {
        let image = ColorImage::from_rgba_unmultiplied([w, h], &rgba);
        ctx.load_texture(
            format!("pcdx_app_icon_{}", app.winget_id),
            image,
            TextureOptions::LINEAR,
        )
    });
    if let Ok(mut guard) = cache.lock() {
        guard.insert(app.winget_id, loaded.clone());
    }
    loaded
}

/// Renders the dedicated sidebar when `AppArea::EssentialApps` is active (categories + presets).
pub fn render_essential_apps_sidebar(
    ui: &mut Ui,
    state: &mut EssentialAppsState,
    lang: Language,
    compact: bool,
    btn_w: f32,
) {
    let is_ar = lang == Language::Arabic;
    let busy = state.is_busy();

    if !compact {
        ui.add_space(4.0);
        rtl::small(
            ui,
            lang,
            tr_logical(lang, "APP CATEGORIES", "تصنيفات التطبيقات"),
            Palette::TEXT_MUTED,
        );
        ui.add_space(3.0);
    }

    let all_label = if compact {
        tr_logical(lang, "All", "الكل").to_owned()
    } else if is_ar {
        format!("كل التطبيقات ({})", ESSENTIAL_APPS.len())
    } else {
        format!("All Apps ({})", ESSENTIAL_APPS.len())
    };
    if rtl::button_styled_with_min_width(
        ui,
        lang,
        ButtonVariant::Navigation,
        &all_label,
        state.category_filter.is_none(),
        true,
        Some(tr_logical(
            lang,
            "Show all curated official Winget apps",
            "عرض جميع التطبيقات الرسمية المعتمدة",
        )),
        None,
        Some(btn_w),
    )
    .clicked()
    {
        state.category_filter = None;
    }

    for (idx, cat) in AppCategory::ALL.iter().enumerate() {
        let count = ESSENTIAL_APPS.iter().filter(|a| a.category == *cat).count();
        let active = state.category_filter == Some(*cat);
        let label = if compact {
            format!("{:02}", idx + 1)
        } else {
            format!("{} ({count})", cat.label_logical(lang))
        };
        let tip = compact.then(|| cat.label_logical(lang));
        if rtl::button_styled_with_min_width(
            ui,
            lang,
            ButtonVariant::Navigation,
            &label,
            active,
            true,
            tip,
            None,
            Some(btn_w),
        )
        .clicked()
        {
            state.category_filter = Some(*cat);
        }
    }

    ui.add_space(8.0);
    ui.separator();
    ui.add_space(6.0);

    if !compact {
        rtl::small(
            ui,
            lang,
            tr_logical(lang, "QUICK PACKS", "حزم سريعة"),
            Palette::TEXT_MUTED,
        );
        ui.add_space(3.0);
    }

    for preset in [AppPreset::GamerPack, AppPreset::FreshFormat] {
        let lbl = if compact {
            match preset {
                AppPreset::GamerPack => "GP",
                AppPreset::FreshFormat => "FF",
            }
        } else {
            preset.label_logical(lang)
        };
        if rtl::button_styled_with_min_width(
            ui,
            lang,
            ButtonVariant::Secondary,
            lbl,
            false,
            !busy,
            Some(preset.label_logical(lang)),
            None,
            Some(btn_w),
        )
        .clicked()
        {
            state.apply_preset(preset);
        }
    }
}

/// Renders the full Essential Apps screen (read-only hybrid scan via `winget list` + Registry,
/// curated 65-app post-format catalog with real 48x48 PNG icons, clean 2-line cards, per-app Delete
/// buttons, presets, Gaming Safety Gate warnings, and strict post-verified install/uninstall workers).
pub fn render_essential_apps_screen(
    ui: &mut Ui,
    state: &mut EssentialAppsState,
    lang: Language,
    safe_mode: bool,
    active_games: &[String],
) {
    let is_ar = lang == Language::Arabic;
    state.safe_mode_locked = safe_mode;
    if safe_mode {
        state.pending_gaming_warning_confirm = false;
        state.pending_delete_confirm_id = None;
    }

    if !state.scan_requested_once && !state.disable_auto_scan_for_test && !safe_mode {
        state.trigger_scan();
    }

    let installed_count = state.installed_ids.len();
    let total_catalog = ESSENTIAL_APPS.len();
    let (header_tone, header_badge) = match &state.availability {
        WingetAvailability::Unchecked => (
            SeverityTone::Neutral,
            if safe_mode {
                tr_logical(lang, "Safe Mode (Read-Only)", "الوضع الآمن (قراءة فقط)").to_owned()
            } else {
                tr_logical(lang, "Ready", "جاهز").to_owned()
            },
        ),
        WingetAvailability::Checking => (
            SeverityTone::Info,
            tr_logical(lang, "Scanning winget...", "جارٍ فحص winget...").to_owned(),
        ),
        WingetAvailability::Available { version } => (
            SeverityTone::Ok,
            if is_ar {
                format!("winget {version} • {installed_count}/{total_catalog} مثبّت")
            } else {
                format!("winget {version} • {installed_count}/{total_catalog} Installed")
            },
        ),
        WingetAvailability::Missing { .. } => (
            SeverityTone::Warn,
            tr_logical(lang, "winget Not Found", "winget غير متوفر").to_owned(),
        ),
    };

    rtl::page_header_card(
        ui,
        lang,
        tr_logical(
            lang,
            "Essential Apps — Post-Format Official Installer",
            "التطبيقات الأساسية — مثبّت ما بعد الفورمات الرسمي",
        ),
        tr_logical(
            lang,
            "Install verified post-format apps directly from official Microsoft Winget & Store sources — zero hosted binaries, zero bundled adware.",
            "ثبّت تطبيقاتك الأساسية بعد الفورمات مباشرة من مصادر Microsoft Winget الرسمية — بدون ملفات مستضافة أو إعلانات.",
        ),
        header_tone,
        &header_badge,
    );
    section_spacer(ui);

    // Safe Mode notice
    if safe_mode {
        card_frame()
            .stroke(Stroke::new(1.0, Palette::ACCENT_AMBER))
            .show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::Warn,
                            tr_logical(lang, "Safe Mode", "الوضع الآمن"),
                        );
                        rtl::strong(
                            ui,
                            lang,
                            tr_logical(
                                lang,
                                "Safe Mode is active — winget scans and batch app installations are paused.",
                                "الوضع الآمن مفعّل — تم إيقاف فحص winget وتثبيت التطبيقات مؤقتاً.",
                            ),
                            Palette::TEXT_PRIMARY,
                        );
                    });
                });
            });
        section_spacer(ui);
    }

    // Missing winget fallback card (non-crashing, with Microsoft Store App Installer button)
    if let WingetAvailability::Missing {
        reason_en,
        reason_ar,
    } = state.availability.clone()
    {
        card_frame()
            .stroke(Stroke::new(1.2, Palette::ACCENT_AMBER))
            .show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::Warn,
                            tr_logical(lang, "App Installer Required", "يلزم App Installer"),
                        );
                        rtl::subheading(
                            ui,
                            lang,
                            tr_logical(
                                lang,
                                "Windows Package Manager (winget) is not available",
                                "مدير حزم ويندوز (winget) غير مثبّت حالياً",
                            ),
                            Palette::TEXT_PRIMARY,
                        );
                    });
                    ui.add_space(4.0);
                    rtl::label_colored(
                        ui,
                        lang,
                        if is_ar { &reason_ar } else { &reason_en },
                        Palette::TEXT_SECONDARY,
                    );
                    ui.add_space(6.0);
                    rtl::row_wrapped(ui, lang, |ui| {
                        if ui
                            .add_enabled_ui(!safe_mode, |ui| {
                                rtl::btn_primary(
                                    ui,
                                    lang,
                                    tr_logical(
                                        lang,
                                        "Open Microsoft Store (App Installer)",
                                        "فتح متجر Microsoft (App Installer)",
                                    ),
                                    Some(tr_logical(
                                        lang,
                                        "Opens Microsoft Store directly to the official Windows App Installer page",
                                        "يفتح متجر Microsoft مباشرة على صفحة App Installer الرسمية",
                                    )),
                                )
                            })
                            .inner
                            .clicked()
                        {
                            match open_microsoft_store_app_installer() {
                                Ok(()) => state.store_open_error = None,
                                Err(err) => {
                                    state.store_open_error = Some((
                                        err.clone(),
                                        format!("تعذّر فتح متجر Microsoft: {err}"),
                                    ));
                                }
                            }
                        }
                        let can_retry_scan = !safe_mode && !state.is_scanning();
                        if ui
                            .add_enabled_ui(can_retry_scan, |ui| {
                                rtl::btn_secondary(
                                    ui,
                                    lang,
                                    tr_logical(lang, "Retry winget Check", "إعادة فحص winget"),
                                    None,
                                )
                            })
                            .inner
                            .clicked()
                        {
                            state.trigger_scan();
                        }
                    });
                    if let Some((err_en, err_ar)) = &state.store_open_error {
                        ui.add_space(4.0);
                        rtl::small(
                            ui,
                            lang,
                            if is_ar { err_ar } else { err_en },
                            Palette::ACCENT_ROSE,
                        );
                    }
                });
            });
        section_spacer(ui);
    }

    // Gaming Safety Gate live banner when any game or anti-cheat is running
    let game_running = !active_games.is_empty();
    if game_running {
        let joined = active_games.join(", ");
        card_frame()
            .fill(Color32::from_rgba_unmultiplied(245, 158, 11, 18))
            .stroke(Stroke::new(1.2, Palette::ACCENT_AMBER))
            .show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::Warn,
                            tr_logical(lang, "Gaming Safety Gate", "بوابة أمان الألعاب"),
                        );
                        let msg = if is_ar {
                            format!(
                                "تم رصد لعبة أو نظام مكافحة غش نشط ({joined}). يُنصح بتأجيل تثبيت البرامج حتى إنهاء اللعب لتجنب التقطيع أو ضغط القرص."
                            )
                        } else {
                            format!(
                                "Active game or anti-cheat detected ({joined}). Deferring batch app installs is recommended to avoid gameplay stutters or disk I/O spikes."
                            )
                        };
                        rtl::label_colored(ui, lang, &msg, Palette::TEXT_PRIMARY);
                    });
                });
            });
        section_spacer(ui);
    }

    // Optional non-fatal scan notice
    if let Some((err_en, err_ar)) = &state.scan_error {
        card_frame()
            .stroke(Stroke::new(1.0, Palette::BORDER_SUBTLE))
            .show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::small(
                        ui,
                        lang,
                        if is_ar { err_ar } else { err_en },
                        Palette::ACCENT_AMBER,
                    );
                });
            });
        section_spacer(ui);
    }

    // Controls, Presets, Search & Category Filter Card
    let queue_running = state.is_queue_running();
    let is_deleting = state.is_deleting();
    let busy = state.is_busy();
    let winget_ready = matches!(state.availability, WingetAvailability::Available { .. });

    card_frame()
        .inner_margin(Margin::symmetric(14.0, 12.0))
        .show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                // Row 1: Search bar + Presets + Clear + Refresh
                rtl::row_wrapped(ui, lang, |ui| {
                    let search_w = (ui.available_width() * 0.34).clamp(220.0, 380.0);
                    let search_hint_logical = if is_ar {
                        format!("ابحث ضمن {total_catalog} تطبيقاً (Steam، Claude، WizTree)...")
                    } else {
                        format!("Search {total_catalog} apps (Steam, Claude, WizTree)...")
                    };
                    let hint = rtl::visual_str(lang, &search_hint_logical);
                    ui.add_sized(
                        [search_w, 30.0],
                        TextEdit::singleline(&mut state.search_query)
                            .id(Id::new("pcdx_search_essential_apps"))
                            .hint_text(hint),
                    );
                    if !state.search_query.is_empty()
                        && rtl::button_styled(
                            ui,
                            lang,
                            ButtonVariant::Secondary,
                            tr_logical(lang, "Clear", "مسح"),
                            false,
                            true,
                            None,
                            None,
                        )
                        .clicked()
                    {
                        state.search_query.clear();
                    }

                    if rtl::button_styled(
                        ui,
                        lang,
                        ButtonVariant::Secondary,
                        AppPreset::GamerPack.label_logical(lang),
                        false,
                        !busy,
                        Some(tr_logical(
                            lang,
                            "Select essential gaming apps, NVIDIA App & runtimes not yet installed",
                            "تحديد تطبيقات القيمر الأساسية وNVIDIA App وحزم التشغيل غير المثبّتة",
                        )),
                        None,
                    )
                    .clicked()
                    {
                        state.apply_preset(AppPreset::GamerPack);
                    }

                    if rtl::button_styled(
                        ui,
                        lang,
                        ButtonVariant::Secondary,
                        AppPreset::FreshFormat.label_logical(lang),
                        false,
                        !busy,
                        Some(tr_logical(
                            lang,
                            "Select everyday post-format browser, utilities, security, launchers & runtimes",
                            "تحديد البرامج الأساسية بعد الفورمات (متصفح، أدوات، حماية، منصات، وحزم تشغيل)",
                        )),
                        None,
                    )
                    .clicked()
                    {
                        state.apply_preset(AppPreset::FreshFormat);
                    }

                    if rtl::button_styled(
                        ui,
                        lang,
                        ButtonVariant::Secondary,
                        tr_logical(lang, "Clear Selection", "مسح التحديد"),
                        false,
                        !busy && !state.selected_ids.is_empty(),
                        None,
                        None,
                    )
                    .clicked()
                    {
                        state.clear_selection();
                    }

                    let scan_lbl = if state.is_scanning() {
                        tr_logical(lang, "Scanning...", "جارٍ الفحص...")
                    } else {
                        tr_logical(lang, "Refresh Installed", "تحديث المثبّت")
                    };
                    if rtl::button_styled(
                        ui,
                        lang,
                        ButtonVariant::Secondary,
                        scan_lbl,
                        false,
                        !state.is_scanning() && !busy && !safe_mode,
                        Some(tr_logical(
                            lang,
                            "Re-scan installed applications via read-only winget list",
                            "إعادة فحص البرامج المثبّتة عبر winget list للقراءة فقط",
                        )),
                        None,
                    )
                    .clicked()
                    {
                        state.trigger_scan();
                    }
                });

                ui.add_space(9.0);

                // Row 2: Category Filter Pills (All 7 categories)
                rtl::row_wrapped(ui, lang, |ui| {
                    if rtl::button_styled(
                        ui,
                        lang,
                        ButtonVariant::Tab,
                        tr_logical(lang, "All Categories", "كل التصنيفات"),
                        state.category_filter.is_none(),
                        true,
                        None,
                        None,
                    )
                    .clicked()
                    {
                        state.category_filter = None;
                    }
                    for cat in AppCategory::ALL {
                        let active = state.category_filter == Some(cat);
                        if rtl::button_styled(
                            ui,
                            lang,
                            ButtonVariant::Tab,
                            cat.label_logical(lang),
                            active,
                            true,
                            None,
                            None,
                        )
                        .clicked()
                        {
                            state.category_filter = Some(cat);
                        }
                    }
                });

                ui.add_space(10.0);
                ui.separator();
                ui.add_space(9.0);

                // Row 3: Primary Install Action Bar + Live Queue/Delete Progress / Cancel
                let selected_count = state.selected_ids.len();
                rtl::row_wrapped(ui, lang, |ui| {
                    let install_lbl = if is_ar {
                        format!("تثبيت المحدد ({selected_count})")
                    } else {
                        format!("Install Selected ({selected_count})")
                    };
                    let can_install = winget_ready && !safe_mode && !busy && selected_count > 0;
                    if rtl::button_styled_with_min_width(
                        ui,
                        lang,
                        ButtonVariant::Primary,
                        &install_lbl,
                        false,
                        can_install,
                        Some(tr_logical(
                            lang,
                            "Silently install selected apps sequentially via official winget",
                            "تثبيت التطبيقات المحددة بالتتابع وبصمت عبر winget الرسمي",
                        )),
                        None,
                        Some(175.0),
                    )
                    .clicked()
                    {
                        if game_running {
                            state.pending_gaming_warning_confirm = true;
                        } else {
                            state.start_selected_queue();
                        }
                    }

                    if queue_running {
                        let cancelling = state
                            .queue_cancel
                            .as_ref()
                            .is_some_and(|f| f.load(std::sync::atomic::Ordering::Relaxed));
                        let cancel_lbl = if cancelling {
                            tr_logical(lang, "Cancelling...", "جارٍ الإلغاء...")
                        } else {
                            tr_logical(lang, "Cancel Queue", "إلغاء")
                        };
                        if rtl::button_styled(
                            ui,
                            lang,
                            ButtonVariant::Destructive,
                            cancel_lbl,
                            false,
                            !cancelling,
                            None,
                            None,
                        )
                        .clicked()
                        {
                            state.request_cancel_queue();
                        }

                        let current_name = state
                            .current_installing_id
                            .as_deref()
                            .and_then(find_app_spec)
                            .map(|s| s.name)
                            .unwrap_or("...");
                        let progress_txt = if is_ar {
                            format!(
                                "جارٍ تثبيت {current_name} ({}/{})...",
                                state.queue_completed.min(state.queue_total),
                                state.queue_total
                            )
                        } else {
                            format!(
                                "Installing {current_name} ({}/{})...",
                                state.queue_completed.min(state.queue_total),
                                state.queue_total
                            )
                        };
                        rtl::inline(ui, lang, &progress_txt, Palette::ACCENT_PURPLE_SOFT);
                    } else if is_deleting {
                        let del_name = state
                            .current_deleting_id
                            .as_deref()
                            .and_then(find_app_spec)
                            .map(|s| s.name)
                            .unwrap_or("...");
                        let deleting_txt = if is_ar {
                            format!("جارٍ حذف {del_name} والتحقق عبر winget...")
                        } else {
                            format!("Deleting {del_name} and verifying via winget...")
                        };
                        rtl::pill(ui, lang, SeverityTone::Critical, &deleting_txt);
                    } else if let Some((sum_en, sum_ar)) = &state.last_summary {
                        let sum_tone = if sum_en.starts_with("Completed cleanly")
                            || sum_en.starts_with("Uninstalled ")
                        {
                            SeverityTone::Ok
                        } else if sum_en.starts_with("Cancelled")
                            || sum_en.contains("was cancelled")
                        {
                            SeverityTone::Warn
                        } else if sum_en.starts_with("Could not") || sum_en.contains("failed") {
                            SeverityTone::Critical
                        } else {
                            SeverityTone::Info
                        };
                        rtl::pill(
                            ui,
                            lang,
                            sum_tone,
                            if is_ar { sum_ar } else { sum_en },
                        );
                    } else {
                        let hint_txt = if is_ar {
                            format!(
                                "جاهز: {installed_count} مثبّت من أصل {total_catalog} • يتم التنزيل مباشرة من المصادر الرسمية عبر winget"
                            )
                        } else {
                            format!(
                                "Ready: {installed_count} of {total_catalog} detected as installed • Direct official winget downloads"
                            )
                        };
                        rtl::small(ui, lang, &hint_txt, Palette::TEXT_MUTED);
                    }
                });

                if queue_running && state.queue_total > 0 {
                    ui.add_space(6.0);
                    let frac =
                        (state.queue_completed as f32 / state.queue_total as f32).clamp(0.0, 1.0);
                    ui.add(
                        ProgressBar::new(frac)
                            .fill(Palette::ACCENT_PURPLE)
                            .rounding(Rounding::same(5.0))
                            .animate(true),
                    );
                } else if is_deleting {
                    ui.add_space(6.0);
                    ui.add(
                        ProgressBar::new(0.55)
                            .fill(Palette::ACCENT_ROSE)
                            .rounding(Rounding::same(5.0))
                            .animate(true),
                    );
                }

                // Explicit Gaming Safety Gate Confirmation Prompt (strictly blocked in Safe Mode)
                if state.pending_gaming_warning_confirm && !busy && !safe_mode {
                    ui.add_space(8.0);
                    subcard_frame(true)
                        .stroke(Stroke::new(1.4, Palette::ACCENT_AMBER))
                        .show(ui, |ui| {
                            rtl::card_scope(ui, lang, |ui| {
                                rtl::strong(
                                    ui,
                                    lang,
                                    tr_logical(
                                        lang,
                                        "Warning: A game is currently running. Background winget downloads and silent installers may cause FPS drops or disk spikes. Start installation anyway?",
                                        "تحذير: توجد لعبة نشطة حالياً. تنزيل وتثبيت البرامج بالخلفية عبر winget قد يسبب هبوط الفريمات أو ضغطاً على القرص. هل تريد بدء التثبيت على أي حال؟",
                                    ),
                                    Palette::ACCENT_AMBER,
                                );
                                ui.add_space(6.0);
                                rtl::row_wrapped(ui, lang, |ui| {
                                    if rtl::btn_destructive(
                                        ui,
                                        lang,
                                        tr_logical(lang, "Install Anyway", "تثبيت على أي حال"),
                                        None,
                                    )
                                    .clicked()
                                    {
                                        state.start_selected_queue();
                                    }
                                    if rtl::btn_secondary(
                                        ui,
                                        lang,
                                        tr_logical(lang, "Cancel", "إلغاء"),
                                        None,
                                    )
                                    .clicked()
                                    {
                                        state.pending_gaming_warning_confirm = false;
                                    }
                                });
                            });
                        });
                }
            });
        });

    section_spacer(ui);

    // Filtered Catalog Grouped by Category — Large Spacious Branded Cards
    let query_low = state.search_query.trim().to_ascii_lowercase();
    let mut any_rendered = false;

    for category in AppCategory::ALL {
        if let Some(filter_cat) = state.category_filter {
            if filter_cat != category {
                continue;
            }
        }

        let items: Vec<&'static EssentialAppSpec> = ESSENTIAL_APPS
            .iter()
            .filter(|app| app.category == category)
            .filter(|app| {
                if query_low.is_empty() {
                    return true;
                }
                app.name.to_ascii_lowercase().contains(&query_low)
                    || app.winget_id.to_ascii_lowercase().contains(&query_low)
                    || app.desc_en.to_ascii_lowercase().contains(&query_low)
                    || app.desc_ar.to_ascii_lowercase().contains(&query_low)
            })
            .collect();

        if items.is_empty() {
            continue;
        }
        any_rendered = true;

        card_frame()
            .inner_margin(Margin::symmetric(16.0, 14.0))
            .show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    let installed_in_cat = items
                        .iter()
                        .filter(|a| state.installed_ids.contains(a.winget_id))
                        .count();
                    rtl::row_wrapped(ui, lang, |ui| {
                        let cat_title = rtl::visual_str(lang, category.label_logical(lang));
                        ui.label(
                            RichText::new(cat_title)
                                .size(19.0)
                                .strong()
                                .color(Palette::ACCENT_PURPLE_SOFT),
                        );
                        let cat_badge = if is_ar {
                            format!("{installed_in_cat}/{} مثبّت", items.len())
                        } else {
                            format!("{installed_in_cat}/{} Installed", items.len())
                        };
                        rtl::pill(
                            ui,
                            lang,
                            if installed_in_cat == items.len() {
                                SeverityTone::Ok
                            } else {
                                SeverityTone::Neutral
                            },
                            &cat_badge,
                        );
                    });

                    ui.add_space(10.0);
                    let cols = responsive_cols(ui, 430.0, 2);
                    for chunk in items.chunks(cols) {
                        ui.columns(cols, |columns| {
                            for (idx, app) in chunk.iter().enumerate() {
                                render_app_card(
                                    &mut columns[idx],
                                    app,
                                    state,
                                    lang,
                                    busy,
                                    winget_ready,
                                    safe_mode,
                                );
                            }
                        });
                        ui.add_space(10.0);
                    }
                });
            });
        section_spacer(ui);
    }

    if !any_rendered {
        let empty_body = if is_ar {
            format!(
                "امسح نص البحث أو اختر «كل التصنيفات» لعرض جميع التطبيقات الرسمية الـ {total_catalog}."
            )
        } else {
            format!(
                "Clear the search filter or choose 'All Categories' to browse all {total_catalog} curated official apps."
            )
        };
        rtl::empty_state(
            ui,
            lang,
            SeverityTone::Neutral,
            tr_logical(lang, "No matching applications", "لا توجد تطبيقات مطابقة"),
            &empty_body,
        );
    }

    // Quick inline confirmation modal for deleting (uninstalling) an installed app
    render_delete_confirmation_modal(ui.ctx(), state, lang, active_games, busy, safe_mode);
}

/// Renders a crisp, dark-obsidian confirmation modal when the user clicks "Delete / حذف" on an
/// installed app card. Respects the Gaming Safety Gate when a game is running.
fn render_delete_confirmation_modal(
    ctx: &Context,
    state: &mut EssentialAppsState,
    lang: Language,
    active_games: &[String],
    busy: bool,
    safe_mode: bool,
) {
    let Some(target_id) = state.pending_delete_confirm_id.clone() else {
        return;
    };
    let Some(app) = find_app_spec(&target_id) else {
        state.pending_delete_confirm_id = None;
        return;
    };

    let is_ar = lang == Language::Arabic;
    let game_running = !active_games.is_empty();
    let title_logical = if is_ar {
        format!("حذف {}؟", app.name)
    } else {
        format!("Uninstall {}?", app.name)
    };
    let title_visual = rtl::visual_str(lang, &title_logical);

    egui::Window::new(title_visual)
        .id(Id::new("pcdx_essential_apps_delete_confirm_modal"))
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
        .default_width(450.0)
        .min_width(450.0)
        .max_width(450.0)
        .frame(
            egui::Frame::window(&ctx.style())
                .fill(Color32::from_rgb(20, 17, 32))
                .stroke(Stroke::new(1.6, Palette::ACCENT_ROSE))
                .rounding(Rounding::same(12.0))
                .inner_margin(Margin::same(18.0)),
        )
        .show(ctx, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                // App identity row (real icon + name + description)
                let row_layout = if is_ar {
                    Layout::right_to_left(Align::Center)
                } else {
                    Layout::left_to_right(Align::Center)
                };
                let text_w = (ui.available_width() - 48.0 - 14.0).max(200.0);
                let text_align = if is_ar { Align::Max } else { Align::Min };
                ui.with_layout(row_layout, |ui| {
                    ui.spacing_mut().item_spacing.x = 12.0;
                    paint_app_icon(ui, app, false, true, false);
                    ui.allocate_ui_with_layout(
                        egui::vec2(text_w, 50.0),
                        Layout::top_down(text_align),
                        |ui| {
                            ui.set_width(text_w);
                            rtl::card_scope(ui, lang, |ui| {
                                ui.label(
                                    RichText::new(app.name)
                                        .size(17.5)
                                        .strong()
                                        .color(Palette::TEXT_LUMINOUS),
                                );
                                rtl::small(
                                    ui,
                                    lang,
                                    if is_ar { app.desc_ar } else { app.desc_en },
                                    Palette::TEXT_SECONDARY,
                                );
                            });
                        },
                    );
                });

                ui.add_space(12.0);
                let body_msg = if is_ar {
                    format!(
                        "سيتم حذف {} بصمت عبر مدير حزم ويندوز الرسمي (winget) ثم التحقق تلقائياً من إزالته بالكامل.",
                        app.name
                    )
                } else {
                    format!(
                        "This will silently uninstall {} via official Windows Package Manager (winget) and automatically verify removal.",
                        app.name
                    )
                };
                rtl::label_colored(ui, lang, &body_msg, Palette::TEXT_PRIMARY);

                if game_running {
                    ui.add_space(10.0);
                    let joined = active_games.join(", ");
                    subcard_frame(true)
                        .fill(Color32::from_rgba_unmultiplied(245, 158, 11, 20))
                        .stroke(Stroke::new(1.2, Palette::ACCENT_AMBER))
                        .show(ui, |ui| {
                            rtl::card_scope(ui, lang, |ui| {
                                let warn_txt = if is_ar {
                                    format!(
                                        "تحذير بوابة أمان الألعاب: توجد لعبة نشطة ({joined}). قد يسبب الحذف الآن تقطيعاً أو ضغطاً مؤقتاً على القرص."
                                    )
                                } else {
                                    format!(
                                        "Gaming Safety Gate Warning: Active game detected ({joined}). Uninstalling during gameplay may cause stutters or disk I/O spikes."
                                    )
                                };
                                rtl::small(ui, lang, &warn_txt, Palette::ACCENT_AMBER);
                            });
                        });
                }

                ui.add_space(14.0);
                rtl::row_wrapped(ui, lang, |ui| {
                    let confirm_lbl = if game_running {
                        tr_logical(lang, "Delete Anyway", "حذف على أي حال")
                    } else {
                        tr_logical(lang, "Delete", "تأكيد الحذف")
                    };
                    if rtl::button_styled_with_min_width(
                        ui,
                        lang,
                        ButtonVariant::Destructive,
                        confirm_lbl,
                        false,
                        !busy && !safe_mode,
                        None,
                        None,
                        Some(130.0),
                    )
                    .clicked()
                    {
                        state.start_uninstall(&target_id);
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
                        Some(104.0),
                    )
                    .clicked()
                    {
                        state.pending_delete_confirm_id = None;
                    }
                });
            });
        });
}

/// Paints the real embedded 48x48 PNG icon inside a sleek rounded obsidian-glass tile,
/// falling back cleanly to the branded vector monogram badge only if PNG decoding ever fails.
fn paint_app_icon(
    ui: &mut Ui,
    app: &'static EssentialAppSpec,
    selected: bool,
    deleting: bool,
    interactive: bool,
) -> egui::Response {
    if let Some(tex) = get_or_load_app_icon_texture(ui.ctx(), app) {
        let size = egui::vec2(48.0, 48.0);
        let sense = if interactive {
            Sense::click()
        } else {
            Sense::hover()
        };
        let (rect, response) = ui.allocate_exact_size(size, sense);
        if ui.is_rect_visible(rect) {
            let painter = ui.painter();
            let [r, g, b] = app.brand_rgb;
            let border_col = if deleting {
                Palette::ACCENT_ROSE
            } else if selected {
                Palette::ACCENT_PURPLE_SOFT
            } else if response.hovered() && interactive {
                Color32::from_rgba_unmultiplied(167, 139, 250, 170)
            } else {
                Color32::from_rgba_unmultiplied(139, 92, 246, 52)
            };

            // Soft ambient halo on active selection or deletion
            if selected || deleting {
                let halo_col = if deleting {
                    Color32::from_rgba_unmultiplied(244, 63, 94, 42)
                } else {
                    Color32::from_rgba_unmultiplied(r, g, b, 44)
                };
                painter.rect_filled(rect.expand(1.5), Rounding::same(13.0), halo_col);
            }

            // Sleek dark obsidian-glass icon backing tile
            painter.rect(
                rect,
                Rounding::same(11.0),
                Color32::from_rgb(24, 21, 38),
                Stroke::new(if selected || deleting { 1.6 } else { 1.0 }, border_col),
            );

            // Crisp real PNG icon inset cleanly inside the tile
            let icon_rect = rect.shrink(4.0);
            painter.image(
                tex.id(),
                icon_rect,
                Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                Color32::WHITE,
            );
        }
        response
    } else {
        paint_branded_app_icon_fallback(ui, app, selected, interactive)
    }
}

/// Fallback 48x48 branded rounded-square monogram badge (used only if an icon PNG fails to decode).
fn paint_branded_app_icon_fallback(
    ui: &mut Ui,
    app: &EssentialAppSpec,
    selected: bool,
    interactive: bool,
) -> egui::Response {
    let size = egui::vec2(48.0, 48.0);
    let sense = if interactive {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(size, sense);
    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        let [r, g, b] = app.brand_rgb;
        let base_fill = Color32::from_rgb(
            (r as f32 * 0.28 + 14.0).min(255.0) as u8,
            (g as f32 * 0.28 + 12.0).min(255.0) as u8,
            (b as f32 * 0.28 + 22.0).min(255.0) as u8,
        );
        let brand_accent = Color32::from_rgb(r, g, b);
        let border_col = if selected {
            Palette::ACCENT_PURPLE_SOFT
        } else {
            Color32::from_rgba_unmultiplied(r, g, b, 190)
        };

        // Soft ambient glow behind icon
        painter.rect_filled(
            rect.expand(1.5),
            Rounding::same(12.0),
            Color32::from_rgba_unmultiplied(r, g, b, if selected { 48 } else { 22 }),
        );
        // Main rounded-square badge body
        painter.rect(
            rect,
            Rounding::same(11.0),
            base_fill,
            Stroke::new(1.6, border_col),
        );
        // Subtle top brand accent stripe inside badge
        let accent_bar = egui::Rect::from_min_max(
            egui::pos2(rect.left() + 8.0, rect.top() + 4.5),
            egui::pos2(rect.right() - 8.0, rect.top() + 7.0),
        );
        painter.rect_filled(accent_bar, Rounding::same(2.0), brand_accent);

        // Crisp high-contrast monogram centered inside icon
        let font_size = match app.icon_badge.len() {
            1 => 20.0,
            2 => 16.5,
            _ => 13.5,
        };
        painter.text(
            rect.center() + egui::vec2(0.0, 2.0),
            egui::Align2::CENTER_CENTER,
            app.icon_badge,
            FontId::proportional(font_size),
            Color32::WHITE,
        );
    }
    response
}

/// Paints a bold, high-contrast 22×22 rounded checkbox with crisp neon-purple checked state.
fn paint_bold_checkbox(ui: &mut Ui, checked: bool, enabled: bool) -> egui::Response {
    let size = egui::vec2(22.0, 22.0);
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, response) = ui.allocate_exact_size(size, sense);
    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        let (fill, stroke_col) = if checked {
            (
                Palette::ACCENT_PURPLE,
                if response.hovered() && enabled {
                    Color32::WHITE
                } else {
                    Palette::ACCENT_PURPLE_SOFT
                },
            )
        } else if response.hovered() && enabled {
            (Palette::BG_HOVER, Palette::ACCENT_PURPLE_SOFT)
        } else {
            (
                Color32::from_rgb(20, 18, 32),
                Color32::from_rgb(92, 86, 128),
            )
        };

        painter.rect(
            rect,
            Rounding::same(6.0),
            fill,
            Stroke::new(1.8, stroke_col),
        );

        if checked {
            // Crisp white checkmark polyline
            let p1 = egui::pos2(rect.left() + 5.0, rect.center().y + 0.5);
            let p2 = egui::pos2(rect.left() + 9.2, rect.bottom() - 5.5);
            let p3 = egui::pos2(rect.right() - 4.8, rect.top() + 5.5);
            painter.line_segment([p1, p2], Stroke::new(2.3, Color32::WHITE));
            painter.line_segment([p2, p3], Stroke::new(2.3, Color32::WHITE));
        }
    }
    response
}

fn render_app_card(
    ui: &mut Ui,
    app: &'static EssentialAppSpec,
    state: &mut EssentialAppsState,
    lang: Language,
    busy: bool,
    winget_ready: bool,
    safe_mode: bool,
) {
    let is_ar = lang == Language::Arabic;
    let is_installed = state.installed_ids.contains(app.winget_id);
    let live_status = state
        .statuses
        .get(app.winget_id)
        .cloned()
        .unwrap_or(AppInstallStatus::Idle);
    let is_deleting_this = matches!(live_status, AppInstallStatus::Deleting);
    let is_selected = !is_installed && state.selected_ids.contains(app.winget_id);

    let highlight = is_selected || matches!(live_status, AppInstallStatus::Installing);
    let can_toggle = !is_installed && !is_deleting_this && !busy && !safe_mode;
    let show_delete_button = is_installed || is_deleting_this;
    let can_delete = is_installed && !is_deleting_this && !busy && !safe_mode && winget_ready;

    let frame = egui::Frame::none()
        .fill(if is_deleting_this {
            Color32::from_rgba_unmultiplied(244, 63, 94, 24)
        } else if highlight {
            Color32::from_rgba_unmultiplied(139, 92, 246, 36)
        } else {
            Palette::BG_CARD_ALT
        })
        .stroke(Stroke::new(
            if highlight || is_deleting_this {
                1.8
            } else {
                1.0
            },
            if is_deleting_this {
                Palette::ACCENT_ROSE
            } else if highlight {
                Palette::ACCENT_PURPLE
            } else {
                Palette::BORDER_SUBTLE
            },
        ))
        .rounding(Rounding::same(11.0))
        .inner_margin(Margin::symmetric(15.0, 12.0));

    let mut toggled = false;
    let mut delete_clicked = false;

    frame.show(ui, |ui| {
        ui.set_min_height(78.0);
        let card_inner_w = ui.available_width().max(260.0);
        let icon_w = 48.0;
        let gap = 12.0;
        let delete_col_w = 82.0;
        let checkbox_w = 22.0;

        // Reserve explicit width for the text column so egui's right_to_left layout never
        // collapses nested vertical text stacks to 1 character per line in Arabic (RTL),
        // and so the trailing Delete button sits cleanly flush on the far right (far left in RTL).
        let text_col_w = if show_delete_button {
            (card_inner_w - icon_w - delete_col_w - gap * 2.0).max(140.0)
        } else {
            (card_inner_w - checkbox_w - icon_w - gap * 2.0).max(150.0)
        };
        let row_layout = if is_ar {
            Layout::right_to_left(Align::TOP)
        } else {
            Layout::left_to_right(Align::TOP)
        };

        ui.with_layout(row_layout, |ui| {
            ui.spacing_mut().item_spacing.x = gap;

            // Show install checkbox ONLY for apps that are not already installed
            if !show_delete_button {
                ui.allocate_ui_with_layout(
                    egui::vec2(checkbox_w, 48.0),
                    Layout::top_down(Align::Center),
                    |ui| {
                        ui.add_space(13.0);
                        if paint_bold_checkbox(ui, is_selected, can_toggle).clicked() && can_toggle
                        {
                            toggled = true;
                        }
                    },
                );
            }

            // Real embedded 48x48 PNG app icon (toggles selection when not installed)
            if paint_app_icon(ui, app, highlight, is_deleting_this, can_toggle).clicked()
                && can_toggle
            {
                toggled = true;
            }

            // Clean 2-Line Text Stack (NO raw Winget package ID line):
            //   Line 1: Bold 18px App Name + status pill
            //   Line 2: Concise 1-line consumer description
            let text_align = if is_ar { Align::Max } else { Align::Min };
            ui.allocate_ui_with_layout(
                egui::vec2(text_col_w, 64.0),
                Layout::top_down(text_align),
                |ui| {
                    ui.set_width(text_col_w);
                    rtl::card_scope(ui, lang, |ui| {
                        rtl::row_wrapped(ui, lang, |ui| {
                            let name_resp = ui.add(
                                egui::Label::new(
                                    RichText::new(app.name)
                                        .size(18.0)
                                        .strong()
                                        .color(Palette::TEXT_LUMINOUS),
                                )
                                .wrap_mode(egui::TextWrapMode::Extend)
                                .sense(if can_toggle {
                                    Sense::click()
                                } else {
                                    Sense::hover()
                                }),
                            );
                            if name_resp.clicked() && can_toggle {
                                toggled = true;
                            }

                            // Status pill(s)
                            match &live_status {
                                AppInstallStatus::Installing => {
                                    rtl::pill(
                                        ui,
                                        lang,
                                        SeverityTone::Info,
                                        tr_logical(lang, "Installing...", "جارٍ التثبيت..."),
                                    );
                                }
                                AppInstallStatus::Deleting => {
                                    rtl::pill(
                                        ui,
                                        lang,
                                        SeverityTone::Critical,
                                        tr_logical(lang, "Deleting...", "جارٍ الحذف..."),
                                    );
                                }
                                AppInstallStatus::Pending => {
                                    rtl::pill(
                                        ui,
                                        lang,
                                        SeverityTone::Warn,
                                        tr_logical(lang, "Pending", "بالانتظار"),
                                    );
                                }
                                AppInstallStatus::Installed => {
                                    rtl::pill(
                                        ui,
                                        lang,
                                        SeverityTone::Ok,
                                        tr_logical(lang, "Installed", "مثبّت"),
                                    );
                                }
                                AppInstallStatus::Uninstalled => {
                                    rtl::pill(
                                        ui,
                                        lang,
                                        SeverityTone::Neutral,
                                        tr_logical(lang, "Removed", "تم الحذف"),
                                    );
                                }
                                AppInstallStatus::Failed { .. } => {
                                    if is_installed {
                                        rtl::pill(
                                            ui,
                                            lang,
                                            SeverityTone::Ok,
                                            tr_logical(lang, "Installed", "مثبّت"),
                                        );
                                    }
                                    rtl::pill(
                                        ui,
                                        lang,
                                        SeverityTone::Critical,
                                        tr_logical(lang, "Failed", "فشل"),
                                    );
                                }
                                AppInstallStatus::Cancelled => {
                                    if is_installed {
                                        rtl::pill(
                                            ui,
                                            lang,
                                            SeverityTone::Ok,
                                            tr_logical(lang, "Installed", "مثبّت"),
                                        );
                                    }
                                    rtl::pill(
                                        ui,
                                        lang,
                                        SeverityTone::Warn,
                                        tr_logical(lang, "Cancelled", "تم الإلغاء"),
                                    );
                                }
                                AppInstallStatus::Idle => {
                                    if is_installed {
                                        rtl::pill(
                                            ui,
                                            lang,
                                            SeverityTone::Ok,
                                            tr_logical(lang, "Installed", "مثبّت"),
                                        );
                                    }
                                }
                            }
                        });

                        ui.add_space(4.0);
                        rtl::label_colored(
                            ui,
                            lang,
                            if is_ar { app.desc_ar } else { app.desc_en },
                            Palette::TEXT_SECONDARY,
                        );

                        if let AppInstallStatus::Failed {
                            reason_en,
                            reason_ar,
                        } = &live_status
                        {
                            ui.add_space(3.0);
                            rtl::small(
                                ui,
                                lang,
                                if is_ar { reason_ar } else { reason_en },
                                Palette::ACCENT_ROSE,
                            );
                        }
                    });
                },
            );

            // Trailing red "Delete / حذف" button aligned to the far right (far left in RTL)
            // for every installed app
            if show_delete_button {
                ui.allocate_ui_with_layout(
                    egui::vec2(delete_col_w, 60.0),
                    Layout::top_down(Align::Center),
                    |ui| {
                        ui.add_space(12.0);
                        let del_lbl = if is_deleting_this {
                            tr_logical(lang, "Deleting...", "جارٍ الحذف...")
                        } else {
                            tr_logical(lang, "Delete", "حذف")
                        };
                        let del_tip = if is_ar {
                            format!("حذف {} عبر winget الرسمي", app.name)
                        } else {
                            format!("Uninstall {} via official winget", app.name)
                        };
                        if rtl::button_styled_with_min_width(
                            ui,
                            lang,
                            ButtonVariant::Destructive,
                            del_lbl,
                            false,
                            can_delete,
                            Some(&del_tip),
                            None,
                            Some(74.0),
                        )
                        .clicked()
                        {
                            delete_clicked = true;
                        }
                    },
                );
            }
        });
    });

    if delete_clicked && can_delete {
        state.pending_delete_confirm_id = Some(app.winget_id.to_owned());
        state.pending_gaming_warning_confirm = false;
    } else if toggled && can_toggle {
        if is_selected {
            state.selected_ids.remove(app.winget_id);
        } else {
            state.selected_ids.insert(app.winget_id.to_owned());
        }
        state.pending_gaming_warning_confirm = false;
    }
}
