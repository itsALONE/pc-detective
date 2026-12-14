//! PC DETECTIVE X V7.0 (Phase 4B) — Bilingual Gaming Profiles & Safe Export/Import GUI.
//!
//! Safety & UX invariants:
//! - Reuses `pcdx_optimizer::profiles` and `pcdx_optimizer::preview` directly (zero duplicated logic).
//! - Supports Arabic RTL and English LTR across `1280x800` and `2560x1440`.
//! - Never claims example profiles guarantee better performance; never auto-applies any profile.
//! - Loading a profile ONLY populates `state.selections` and opens `Dry Run & Review`.
//! - Importing ALWAYS requires explicit user review and NEVER silently overwrites existing profiles.
//! - Uses `ui.columns(...)` for equal-width multi-column layouts and `rtl::visual_str` for Arabic
//!   `TextEdit::hint_text` placeholders.

use crate::settings::Language;
use crate::ui::i18n::tr_logical;
use crate::ui::rtl;
use crate::ui::screens_optimizer::{
    category_label_logical, recovery_lock_prompt_logical, render_recovery_lock_banner,
    OptimizerCategoryGroup, OptimizerSubView, OptimizerUiState,
};
use crate::ui::theme::{card_frame, subcard_frame, ButtonVariant, Palette, SeverityTone};
use crate::windows::file_dialog::{
    FileDialogOutcome, NativeWin32FileDialogProvider, ProfileFileDialogProvider,
};
use egui::{Color32, TextEdit, Ui};
use pcdx_optimizer::{
    catalog::Catalog,
    profiles::{
        analyze_compatibility, compare_profiles, export_profile_json, export_profile_to_path,
        parse_and_validate_import_file, parse_and_validate_import_json, EntryCompatibilityStatus,
        ImportReview, OptimizerProfile, ProfileCompatibilityReport, ProfileLibrary, ProfileOrigin,
        ProfileStore, StoreLoadWarning,
    },
    scan::Scan,
    ExecutionReadiness,
};
use std::path::PathBuf;

/// Stages a profile's entries into Dry Run preview safely: uses `:keep` for services (never
/// silently stopping running services), omits High-Risk entries (which require explicit High-Risk
/// confirmation), and avoids placing multi-state or un-GUIDed NIC/TCP keys into bool `selections`.
/// Returns `(staged_count, high_risk_skipped)`.
fn stage_profile_safely_for_preview(
    prof: &OptimizerProfile,
    state: &mut OptimizerUiState,
) -> (usize, usize) {
    let mut safe_toggles = pcdx_optimizer::Selection::new();
    let mut safe_typed = std::collections::BTreeMap::new();
    let mut high_risk_skipped = 0usize;
    for entry in &prof.entries {
        if pcdx_recovery::real_adapters::is_high_risk_warning_tweak(&entry.id) {
            high_risk_skipped += 1;
            continue;
        }
        if entry.id == pcdx_recovery::real_adapters::UPDATES_DELIVERY_OPT_RESOURCE {
            safe_typed.insert(
                entry.id.clone(),
                if entry.desired {
                    "absent".to_owned()
                } else {
                    "0".to_owned()
                },
            );
        } else if pcdx_recovery::real_adapters::is_any_production_service(&entry.id) {
            safe_typed.insert(
                entry.id.clone(),
                if entry.desired {
                    "manual:keep".to_owned()
                } else {
                    "disabled:keep".to_owned()
                },
            );
        } else if !crate::ui::screens_optimizer::is_multi_state_tweak(&entry.id)
            && !entry.id.starts_with("nic.")
            && !entry.id.starts_with("tcp.")
        {
            safe_toggles.insert(entry.id.clone(), entry.desired);
        }
    }
    let staged_count = safe_toggles.len() + safe_typed.len();
    state.selections = safe_toggles;
    state.typed_selections = safe_typed;
    (staged_count, high_risk_skipped)
}

/// Persistent + interactive UI state for Gaming Profiles & Safe Export/Import.
pub struct OptimizerProfilesUiState {
    simple_draft: Option<ProfileDraft>,
    simple_group_filter: OptimizerCategoryGroup,
    simple_rename_target: Option<(String, String, String)>,
    simple_confirm_delete_id: Option<String>,
    pub store: ProfileStore,
    pub library: ProfileLibrary,
    pub store_warning: Option<StoreLoadWarning>,
    pub search_query: String,
    pub selected_profile_id: Option<String>,

    // Create Custom Profile form
    pub show_create_panel: bool,
    pub new_name: String,
    pub new_description: String,

    // Rename / Edit Metadata form (synced to selected_profile_id)
    pub edit_synced_id: Option<String>,
    pub edit_name: String,
    pub edit_description: String,

    // Compare Two Profiles
    pub compare_a_id: Option<String>,
    pub compare_b_id: Option<String>,

    // Export & Import Safe Data-Only JSON
    pub export_json_preview: String,
    pub export_file_path: String,
    pub import_file_path: String,
    pub import_json_input: String,
    pub pending_import_review: Option<ImportReview>,
    pub import_chosen_name: String,
    pub import_strip_readonly: bool,

    // Bilingual status feedback
    pub last_feedback: Option<(SeverityTone, String, String)>,
}

impl OptimizerProfilesUiState {
    pub fn dismiss_active_dialog(&mut self) -> bool {
        if self.simple_confirm_delete_id.take().is_some() {
            return true;
        }
        if self.simple_rename_target.take().is_some() {
            return true;
        }
        if self.simple_draft.take().is_some() {
            return true;
        }
        if self.show_create_panel {
            self.show_create_panel = false;
            return true;
        }
        false
    }

    pub fn load_from_dir(data_dir: PathBuf, catalog: &Catalog) -> Self {
        let store = ProfileStore::new(data_dir);
        let now = now_utc_string();
        let (library, store_warning) = store.load(catalog, &now);
        let first_id = library.profiles.first().map(|p| p.id.clone());
        let second_id = library.profiles.get(1).map(|p| p.id.clone());
        Self {
            simple_draft: None,
            simple_group_filter: OptimizerCategoryGroup::All,
            simple_rename_target: None,
            simple_confirm_delete_id: None,
            store,
            library,
            store_warning,
            search_query: String::new(),
            selected_profile_id: first_id.clone(),
            show_create_panel: false,
            new_name: String::new(),
            new_description: String::new(),
            edit_synced_id: None,
            edit_name: String::new(),
            edit_description: String::new(),
            compare_a_id: first_id,
            compare_b_id: second_id,
            export_json_preview: String::new(),
            export_file_path: String::new(),
            import_file_path: String::new(),
            import_json_input: String::new(),
            pending_import_review: None,
            import_chosen_name: String::new(),
            import_strip_readonly: true,
            last_feedback: None,
        }
    }

    pub fn sync_editor_fields(&mut self) {
        if self.selected_profile_id != self.edit_synced_id {
            if let Some(p) = self
                .selected_profile_id
                .as_deref()
                .and_then(|id| self.library.get(id))
            {
                self.edit_name = p.name.clone();
                self.edit_description = p.description.clone();
            } else {
                self.edit_name.clear();
                self.edit_description.clear();
            }
            self.edit_synced_id = self.selected_profile_id.clone();
        }
    }

    pub fn persist_library(&mut self) -> bool {
        match self.store.save(&self.library) {
            Ok(()) => true,
            Err(e) => {
                let b = e.bilingual();
                self.last_feedback = Some((SeverityTone::Critical, b.en.clone(), b.ar.clone()));
                false
            }
        }
    }

    pub fn set_feedback(
        &mut self,
        tone: SeverityTone,
        en: impl Into<String>,
        ar: impl Into<String>,
    ) {
        self.last_feedback = Some((tone, en.into(), ar.into()));
    }

    /// Open a native Windows Save File dialog and atomically export a data-only JSON profile.
    pub fn export_with_dialog(
        &mut self,
        dialog: &dyn ProfileFileDialogProvider,
        profile: &OptimizerProfile,
        catalog: &Catalog,
        title: &str,
    ) -> bool {
        match dialog.save_profile_json(title, &profile.name) {
            FileDialogOutcome::Selected(dest) => {
                match export_profile_to_path(profile, catalog, &dest) {
                    Ok(json) => {
                        self.export_file_path = dest.display().to_string();
                        self.export_json_preview = json;
                        self.set_feedback(
                            SeverityTone::Ok,
                            format!(
                                "Exported data-only profile JSON atomically to '{}'.",
                                dest.display()
                            ),
                            format!("تم تصدير ملف JSON الآمن بشكل ذري إلى «{}».", dest.display()),
                        );
                        true
                    }
                    Err(e) => {
                        let b = e.bilingual();
                        self.set_feedback(SeverityTone::Critical, b.en.clone(), b.ar.clone());
                        false
                    }
                }
            }
            FileDialogOutcome::Cancelled => {
                self.set_feedback(
                    SeverityTone::Neutral,
                    "Save dialog cancelled; no file was written.",
                    "تم إلغاء نافذة الحفظ؛ لم يُكتب أي ملف.",
                );
                false
            }
            FileDialogOutcome::Error(err) => {
                self.set_feedback(
                    SeverityTone::Critical,
                    format!("Native Save dialog error: {err}"),
                    format!("تعذّر فتح نافذة الحفظ في ويندوز: {err}"),
                );
                false
            }
        }
    }

    /// Open a native Windows Open File dialog and strictly validate the selected JSON file
    /// into `pending_import_review` (NEVER auto-imports, NEVER auto-loads, NEVER executes).
    pub fn import_with_dialog(
        &mut self,
        dialog: &dyn ProfileFileDialogProvider,
        catalog: &Catalog,
        scan: Option<&Scan>,
        title: &str,
    ) -> bool {
        match dialog.open_profile_json(title) {
            FileDialogOutcome::Selected(src) => {
                self.import_file_path = src.display().to_string();
                match parse_and_validate_import_file(&src, catalog, scan, &self.library) {
                    Ok(review) => {
                        self.import_chosen_name = review.suggested_unique_name.clone();
                        self.import_strip_readonly = review.compatibility.protected_count > 0
                            || review.compatibility.informational_count > 0;
                        self.pending_import_review = Some(review);
                        self.set_feedback(
                            SeverityTone::Info,
                            format!(
                                "File '{}' passed security validation. Review compatibility details below before confirming import (never auto-applied).",
                                src.display()
                            ),
                            format!(
                                "اجتاز الملف «{}» الفحص الأمني بنجاح. راجع تفاصيل التوافق أدناه قبل تأكيد الاستيراد (دون تطبيق تلقائي).",
                                src.display()
                            ),
                        );
                        true
                    }
                    Err(e) => {
                        self.pending_import_review = None;
                        let b = e.bilingual();
                        self.set_feedback(SeverityTone::Critical, b.en.clone(), b.ar.clone());
                        false
                    }
                }
            }
            FileDialogOutcome::Cancelled => {
                self.set_feedback(
                    SeverityTone::Neutral,
                    "Open dialog cancelled; no profile was loaded or modified.",
                    "تم إلغاء نافذة فتح الملف؛ لم يتم تحميل أو تعديل أي ملف.",
                );
                false
            }
            FileDialogOutcome::Error(err) => {
                self.set_feedback(
                    SeverityTone::Critical,
                    format!("Native Open dialog error: {err}"),
                    format!("تعذّر فتح نافذة اختيار الملف في ويندوز: {err}"),
                );
                false
            }
        }
    }
}

fn now_utc_string() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn origin_badge(origin: ProfileOrigin, lang: Language) -> (&'static str, SeverityTone) {
    match (origin, lang) {
        (ProfileOrigin::ExamplePreset, Language::English) => {
            ("Example (Editable)", SeverityTone::Info)
        }
        (ProfileOrigin::ExamplePreset, Language::Arabic) => {
            ("مثال (قابل للتعديل)", SeverityTone::Info)
        }
        (ProfileOrigin::Custom, Language::English) => ("Custom Profile", SeverityTone::Ok),
        (ProfileOrigin::Custom, Language::Arabic) => ("ملف مخصص", SeverityTone::Ok),
        (ProfileOrigin::BaselineSnapshot, Language::English) => {
            ("Read-Only Baseline", SeverityTone::Warn)
        }
        (ProfileOrigin::BaselineSnapshot, Language::Arabic) => {
            ("خط أساس للقراءة فقط", SeverityTone::Warn)
        }
        (ProfileOrigin::Imported, Language::English) => ("Imported (Reviewed)", SeverityTone::Info),
        (ProfileOrigin::Imported, Language::Arabic) => {
            ("مستورد (بعد المراجعة)", SeverityTone::Info)
        }
    }
}

fn compat_status_badge(
    status: EntryCompatibilityStatus,
    lang: Language,
) -> (&'static str, SeverityTone) {
    match (status, lang) {
        (EntryCompatibilityStatus::SupportedWithWorkerChecks, Language::English) => {
            ("Supported · checks required", SeverityTone::Info)
        }
        (EntryCompatibilityStatus::SupportedWithWorkerChecks, Language::Arabic) => {
            ("مدعوم بعد التحقق", SeverityTone::Info)
        }
        (EntryCompatibilityStatus::EligibleSimulationReady, Language::English) => {
            ("Eligible (Simulation)", SeverityTone::Ok)
        }
        (EntryCompatibilityStatus::EligibleSimulationReady, Language::Arabic) => {
            ("مؤهل (محاكاة)", SeverityTone::Ok)
        }
        (EntryCompatibilityStatus::EligibleAdapterUnavailable, Language::English) => {
            ("No Adapter Yet", SeverityTone::Warn)
        }
        (EntryCompatibilityStatus::EligibleAdapterUnavailable, Language::Arabic) => {
            ("دون محوّل بعد", SeverityTone::Warn)
        }
        (EntryCompatibilityStatus::ConditionalPreviewOnly, Language::English) => {
            ("Conditional (Preview Only)", SeverityTone::Warn)
        }
        (EntryCompatibilityStatus::ConditionalPreviewOnly, Language::Arabic) => {
            ("مشروط (معاينة فقط)", SeverityTone::Warn)
        }
        (EntryCompatibilityStatus::ProtectedBlocked, Language::English) => {
            ("Protected (Blocked)", SeverityTone::Critical)
        }
        (EntryCompatibilityStatus::ProtectedBlocked, Language::Arabic) => {
            ("محمي (محجوب)", SeverityTone::Critical)
        }
        (EntryCompatibilityStatus::InformationalReadOnly, Language::English) => {
            ("Informational (Read-Only)", SeverityTone::Info)
        }
        (EntryCompatibilityStatus::InformationalReadOnly, Language::Arabic) => {
            ("معلوماتي (قراءة فقط)", SeverityTone::Info)
        }
        (EntryCompatibilityStatus::UnavailableOnDevice, Language::English) => {
            ("Unavailable", SeverityTone::Neutral)
        }
        (EntryCompatibilityStatus::UnavailableOnDevice, Language::Arabic) => {
            ("غير متاح", SeverityTone::Neutral)
        }
        (EntryCompatibilityStatus::UnsupportedOnWindowsBuild, Language::English) => {
            ("Unsupported", SeverityTone::Critical)
        }
        (EntryCompatibilityStatus::UnsupportedOnWindowsBuild, Language::Arabic) => {
            ("غير مدعوم", SeverityTone::Critical)
        }
        (EntryCompatibilityStatus::PolicyControlled, Language::English) => {
            ("Policy Controlled", SeverityTone::Warn)
        }
        (EntryCompatibilityStatus::PolicyControlled, Language::Arabic) => {
            ("خاضع لسياسة", SeverityTone::Warn)
        }
        (EntryCompatibilityStatus::AccessDenied, Language::English) => {
            ("Access Denied", SeverityTone::Critical)
        }
        (EntryCompatibilityStatus::AccessDenied, Language::Arabic) => {
            ("الوصول مرفوض", SeverityTone::Critical)
        }
        (EntryCompatibilityStatus::UnknownState, Language::English) => {
            ("Unknown State", SeverityTone::Neutral)
        }
        (EntryCompatibilityStatus::UnknownState, Language::Arabic) => {
            ("حالة غير معروفة", SeverityTone::Neutral)
        }
        (EntryCompatibilityStatus::UnknownCatalogId, Language::English) => {
            ("Unknown Catalog ID", SeverityTone::Critical)
        }
        (EntryCompatibilityStatus::UnknownCatalogId, Language::Arabic) => {
            ("معرّف غير معروف", SeverityTone::Critical)
        }
    }
}

fn localized_profile_title(profile: &OptimizerProfile, lang: Language) -> String {
    if lang == Language::Arabic {
        match profile.id.as_str() {
            "example.safe-to-turn-off" if profile.name.contains("Safe to Turn Off") => {
                "أشياء تطفيها بأمان (إضافات غير ضرورية)".to_string()
            }
            _ => profile.name.clone(),
        }
    } else {
        profile.name.clone()
    }
}

/// Clean, short, everyday 1-line profile descriptions for Simple View (EN & AR RTL),
/// stripping robotic legal boilerplate while keeping the underlying `OptimizerProfile::description`
/// intact for Advanced View and schema compatibility tests.
fn localized_simple_profile_description(profile: &OptimizerProfile, lang: Language) -> String {
    match (profile.id.as_str(), lang) {
        ("example.safe-to-turn-off", Language::English) => {
            "Turns off Windows ads, suggestions, Bing search, Widgets, Copilot button, telemetry nags, and P2P update sharing safely."
                .to_string()
        }
        ("example.safe-to-turn-off", Language::Arabic) => {
            "يوقف إعلانات ويندوز والاقتراحات وبحث Bing والأدوات المصغّرة وزر Copilot ومشاركة التحديثات (P2P) بأمان."
                .to_string()
        }
        _ => localized_profile_description(profile, lang),
    }
}

fn localized_profile_description(profile: &OptimizerProfile, lang: Language) -> String {
    if lang == Language::Arabic {
        match profile.id.as_str() {
            "example.safe-to-turn-off" if profile.description.contains("zero-regret") => {
                "ملف جاهز قابل للتعديل يوقف إعلانات ويندوز والاقتراحات وبحث Bing والأدوات المصغّرة وزر Copilot ومشاركة التحديثات (P2P) دون المساس بالألعاب أو الحماية أو تحديثات ويندوز. لا يضمن زيادة الإطارات ولا يُطبّق تلقائياً أبداً."
                    .to_string()
            }
            _ => profile.description.clone(),
        }
    } else {
        profile.description.clone()
    }
}

/// Main renderer for `OptimizerSubView::Profiles`.
#[derive(Default)]
struct ProfileDraft {
    id: Option<String>,
    name: String,
    description: String,
    entries: pcdx_optimizer::Selection,
}

impl ProfileDraft {
    fn save(
        &self,
        profiles: &mut OptimizerProfilesUiState,
        catalog: &Catalog,
    ) -> Result<OptimizerProfile, pcdx_optimizer::profiles::ProfileError> {
        let mut next = profiles.library.clone();
        let now = now_utc_string();
        let saved = if let Some(id) = &self.id {
            next.rename(id, &self.name, &self.description, &now)?;
            next.update_entries(id, &self.entries, catalog, &now)?
        } else {
            next.create_custom(&self.name, &self.description, &self.entries, catalog, &now)?
        };
        profiles.store.save(&next)?;
        profiles.library = next;
        profiles.selected_profile_id = Some(saved.id.clone());
        profiles.edit_synced_id = None;
        Ok(saved)
    }
}

pub(super) fn render_simple_profiles(ui: &mut Ui, state: &mut OptimizerUiState, lang: Language) {
    let shaped = |en, ar| rtl::visual_str(lang, tr_logical(lang, en, ar));
    let recovery_unlocked = state.can_mutate_tweaks_in_ui();
    let lock_reason = recovery_lock_prompt_logical(lang);
    let mut review = None;
    rtl::card_scope(ui, lang, |ui| {
        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::heading(
                        ui,
                        lang,
                        tr_logical(lang, "Gaming Profiles", "ملفات الألعاب"),
                    );
                });
                ui.add_space(3.0);
                rtl::small(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Use the ready-made Safe to Turn Off preset or create your own custom set of tweaks.",
                        "استخدم ملف «أشياء تطفيها بأمان» الجاهز أو أنشئ ملفك المخصص للتعديلات.",
                    ),
                    Palette::TEXT_SECONDARY,
                );
            });
        });

        if !recovery_unlocked {
            ui.add_space(8.0);
            render_recovery_lock_banner(ui, lang);
        }

        if let Some((tone, en, ar)) = &state.profiles.last_feedback {
            ui.add_space(6.0);
            subcard_frame(false).show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::pill(
                            ui,
                            lang,
                            *tone,
                            match (*tone, lang) {
                                (SeverityTone::Ok, Language::English) => "Saved",
                                (SeverityTone::Ok, Language::Arabic) => "تم الحفظ",
                                (SeverityTone::Warn, Language::English) => "Notice",
                                (SeverityTone::Warn, Language::Arabic) => "تنبيه",
                                (SeverityTone::Critical, Language::English) => "Blocked",
                                (SeverityTone::Critical, Language::Arabic) => "متعذّر",
                                (_, Language::English) => "Info",
                                (_, Language::Arabic) => "معلومة",
                            },
                        );
                        rtl::small(
                            ui,
                            lang,
                            if lang == Language::Arabic { ar } else { en },
                            Palette::TEXT_PRIMARY,
                        );
                    });
                });
            });
        }

        ui.add_space(8.0);

        if let Some(mut draft) = state.profiles.simple_draft.take() {
            // Profile Editor reusing the familiar Tweaks card layout + 3-state (Not Included / ON / OFF)
            card_frame().show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    let editor_hdr = if draft.id.is_some() {
                        tr_logical(lang, "Edit Profile", "تعديل الملف")
                    } else {
                        tr_logical(lang, "New Profile", "إنشاء ملف جديد")
                    };
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::subheading(ui, lang, editor_hdr, Palette::ACCENT_PURPLE_SOFT);
                        let inc_lbl = if lang == Language::Arabic {
                            format!("{} إعداد مشمول (البقية غير مشمولة)", draft.entries.len())
                        } else {
                            format!("{} included (all others Not Included)", draft.entries.len())
                        };
                        rtl::pill(ui, lang, SeverityTone::Info, &inc_lbl);
                    });
                    ui.add_space(6.0);
                    rtl::small(
                        ui,
                        lang,
                        tr_logical(lang, "Profile name", "اسم الملف"),
                        Palette::TEXT_SECONDARY,
                    );
                    ui.add(
                        TextEdit::singleline(&mut draft.name)
                            .desired_width(360.0)
                            .hint_text(shaped("e.g. Competitive Gaming", "مثال: ألعاب تنافسية")),
                    );
                    ui.add_space(4.0);
                    rtl::small(
                        ui,
                        lang,
                        tr_logical(lang, "Description (optional)", "الوصف (اختياري)"),
                        Palette::TEXT_SECONDARY,
                    );
                    ui.add(
                        TextEdit::singleline(&mut draft.description)
                            .desired_width(f32::INFINITY)
                            .hint_text(shaped(
                                "Short note about when you use this profile",
                                "ملاحظة مختصرة حول استخدام هذا الملف",
                            )),
                    );
                    ui.add_space(6.0);
                    rtl::row_wrapped(ui, lang, |ui| {
                        ui.add(
                            TextEdit::singleline(&mut state.profiles.search_query)
                                .id(egui::Id::new("pcdx_search_profiles"))
                                .desired_width(240.0)
                                .hint_text(shaped("Search tweaks...", "ابحث في التحسينات...")),
                        );
                        if !state.profiles.search_query.is_empty()
                            && rtl::button_styled_with_min_width(
                                ui,
                                lang,
                                ButtonVariant::Secondary,
                                "×",
                                false,
                                true,
                                Some(tr_logical(lang, "Clear search", "مسح البحث")),
                                None,
                                Some(28.0),
                            )
                            .clicked()
                        {
                            state.profiles.search_query.clear();
                        }
                        for grp in OptimizerCategoryGroup::SIMPLE_TABS {
                            if rtl::button_styled(
                                ui,
                                lang,
                                ButtonVariant::Tab,
                                grp.simple_tab_label_logical(lang),
                                state.profiles.simple_group_filter == grp,
                                true,
                                None,
                                None,
                            )
                            .clicked()
                            {
                                state.profiles.simple_group_filter = grp;
                            }
                        }
                    });
                });
            });

            ui.add_space(8.0);
            let query = state.profiles.search_query.trim().to_lowercase();
            let mut matching_defs: Vec<&pcdx_optimizer::catalog::Definition> = state
                .catalog
                .values()
                .filter(|d| {
                    let editable = pcdx_optimizer::adapters::has_production_adapter(&d.id)
                        && (!crate::ui::screens_optimizer::is_multi_state_tweak(&d.id)
                            || d.id == pcdx_recovery::real_adapters::UPDATES_DELIVERY_OPT_RESOURCE);
                    if !editable && !draft.entries.contains_key(&d.id) {
                        return false;
                    }
                    if !state.profiles.simple_group_filter.matches_definition(d) {
                        return false;
                    }
                    let title = crate::ui::screens_optimizer::plain_tweak_title(d, lang);
                    query.is_empty()
                        || title.to_lowercase().contains(&query)
                        || d.id.contains(&query)
                })
                .collect();
            matching_defs.sort_by_key(|d| crate::ui::screens_optimizer::tweak_logical_sort_key(d));

            egui::ScrollArea::vertical()
                .id_salt(("simple-profile-entries", state.profiles.simple_group_filter))
                .max_height(380.0)
                .show(ui, |ui| {
                    if matching_defs.is_empty() {
                        rtl::empty_state(
                            ui,
                            lang,
                            SeverityTone::Neutral,
                            tr_logical(
                                lang,
                                "No matching tweaks found",
                                "لا توجد تعديلات مطابقة للبحث",
                            ),
                            tr_logical(
                                lang,
                                "Try a different keyword or clear the search filter to browse all profile tweaks.",
                                "جرّب كلمة بحث أخرى أو امسح التصفية لاستعراض جميع التعديلات المتاحة للملف.",
                            ),
                        );
                        if !state.profiles.search_query.is_empty()
                            || state.profiles.simple_group_filter != OptimizerCategoryGroup::All
                        {
                            ui.add_space(6.0);
                            if rtl::btn_secondary(
                                ui,
                                lang,
                                tr_logical(lang, "Clear Filter", "مسح التصفية"),
                                None,
                            )
                            .clicked()
                            {
                                state.profiles.search_query.clear();
                                state.profiles.simple_group_filter = OptimizerCategoryGroup::All;
                            }
                        }
                    } else {
                        let cols = if ui.available_width() >= 760.0 { 2 } else { 1 };
                        for chunk in matching_defs.chunks(cols) {
                            if cols == 1 {
                                for d in chunk {
                                    render_simple_profile_tweak_card(ui, d, &mut draft, lang);
                                    ui.add_space(6.0);
                                }
                            } else {
                                ui.columns(cols, |columns| {
                                    for (idx, d) in chunk.iter().enumerate() {
                                        let col_i = if lang == Language::Arabic {
                                            cols - 1 - idx
                                        } else {
                                            idx
                                        };
                                        render_simple_profile_tweak_card(
                                            &mut columns[col_i],
                                            d,
                                            &mut draft,
                                            lang,
                                        );
                                    }
                                });
                                ui.add_space(6.0);
                            }
                        }
                    }
                });

            ui.add_space(8.0);
            card_frame().show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    let can_save = !draft.name.trim().is_empty();
                    let can_apply = can_save && !draft.entries.is_empty();
                    let (save, apply, cancel) = rtl::row_wrapped(ui, lang, |ui| {
                        let s = rtl::button_styled_with_min_width(
                            ui,
                            lang,
                            ButtonVariant::Secondary,
                            tr_logical(lang, "Save Profile", "حفظ الملف"),
                            false,
                            can_save,
                            None,
                            None,
                            Some(120.0),
                        )
                        .clicked();
                        let a = rtl::button_styled_with_min_width(
                            ui,
                            lang,
                            ButtonVariant::Primary,
                            tr_logical(lang, "Save & Apply", "حفظ وتطبيق"),
                            false,
                            can_apply && recovery_unlocked,
                            Some(tr_logical(
                                lang,
                                "Saves this profile and opens the Apply confirmation review.",
                                "يحفظ الملف ويفتح نافذة تأكيد التطبيق.",
                            )),
                            if !recovery_unlocked {
                                Some(lock_reason)
                            } else {
                                None
                            },
                            Some(138.0),
                        )
                        .clicked();
                        let c = rtl::button_styled_with_min_width(
                            ui,
                            lang,
                            ButtonVariant::Secondary,
                            tr_logical(lang, "Cancel", "إلغاء"),
                            false,
                            true,
                            None,
                            None,
                            Some(88.0),
                        )
                        .clicked();
                        (s, a, c)
                    });
                    if save || apply {
                        match draft.save(&mut state.profiles, &state.catalog) {
                            Ok(p) => {
                                state.profiles.set_feedback(
                                    SeverityTone::Ok,
                                    "Profile saved.",
                                    "تم حفظ الملف بنجاح.",
                                );
                                if apply {
                                    review = Some(p);
                                }
                            }
                            Err(e) => {
                                let msg = e.bilingual();
                                state.profiles.set_feedback(
                                    SeverityTone::Critical,
                                    msg.en.clone(),
                                    msg.ar.clone(),
                                );
                                state.profiles.simple_draft = Some(draft);
                            }
                        }
                    } else if !cancel {
                        state.profiles.simple_draft = Some(draft);
                    }
                });
            });
        } else {
            // Saved Profiles List View
            rtl::row_wrapped(ui, lang, |ui| {
                if rtl::button_styled_with_min_width(
                    ui,
                    lang,
                    ButtonVariant::Primary,
                    tr_logical(lang, "+ New Profile", "+ ملف جديد"),
                    false,
                    true,
                    None,
                    None,
                    Some(132.0),
                )
                .clicked()
                {
                    state.profiles.simple_draft = Some(ProfileDraft::default());
                    state.profiles.simple_group_filter = OptimizerCategoryGroup::All;
                    state.profiles.simple_rename_target = None;
                    state.profiles.simple_confirm_delete_id = None;
                    state.profiles.search_query.clear();
                }
            });

            // Inline Rename Panel (if triggered from card ⋮ menu)
            if let Some((ren_id, mut ren_name, mut ren_desc)) =
                state.profiles.simple_rename_target.take()
            {
                ui.add_space(8.0);
                subcard_frame(true).show(ui, |ui| {
                    rtl::card_scope(ui, lang, |ui| {
                        rtl::strong(
                            ui,
                            lang,
                            tr_logical(lang, "Rename Profile", "إعادة تسمية الملف"),
                            Palette::ACCENT_PURPLE_SOFT,
                        );
                        ui.add_space(4.0);
                        ui.add(
                            TextEdit::singleline(&mut ren_name)
                                .desired_width(340.0)
                                .hint_text(shaped("New profile name", "اسم الملف الجديد")),
                        );
                        ui.add_space(4.0);
                        ui.add(
                            TextEdit::singleline(&mut ren_desc)
                                .desired_width(f32::INFINITY)
                                .hint_text(shaped("Description (optional)", "الوصف (اختياري)")),
                        );
                        ui.add_space(6.0);
                        let mut save_ren = false;
                        let mut cancel_ren = false;
                        rtl::row_wrapped(ui, lang, |ui| {
                            if rtl::button_styled(
                                ui,
                                lang,
                                ButtonVariant::Primary,
                                tr_logical(lang, "Save Name", "حفظ الاسم"),
                                false,
                                !ren_name.trim().is_empty(),
                                None,
                                None,
                            )
                            .clicked()
                            {
                                save_ren = true;
                            }
                            if rtl::button_styled(
                                ui,
                                lang,
                                ButtonVariant::Secondary,
                                tr_logical(lang, "Cancel", "إلغاء"),
                                false,
                                true,
                                None,
                                None,
                            )
                            .clicked()
                            {
                                cancel_ren = true;
                            }
                        });
                        if save_ren {
                            let mut next = state.profiles.library.clone();
                            match next
                                .rename(&ren_id, &ren_name, &ren_desc, &now_utc_string())
                                .and_then(|p| {
                                    state.profiles.store.save(&next)?;
                                    Ok(p)
                                }) {
                                Ok(updated) => {
                                    state.profiles.library = next;
                                    state.profiles.edit_synced_id = None;
                                    state.profiles.set_feedback(
                                        SeverityTone::Ok,
                                        format!("Renamed profile to '{}'.", updated.name),
                                        format!("تمت إعادة تسمية الملف إلى «{}».", updated.name),
                                    );
                                }
                                Err(e) => {
                                    let msg = e.bilingual();
                                    state.profiles.set_feedback(
                                        SeverityTone::Critical,
                                        msg.en.clone(),
                                        msg.ar.clone(),
                                    );
                                    state.profiles.simple_rename_target =
                                        Some((ren_id, ren_name, ren_desc));
                                }
                            }
                        } else if !cancel_ren {
                            state.profiles.simple_rename_target =
                                Some((ren_id, ren_name, ren_desc));
                        }
                    });
                });
            }

            ui.add_space(8.0);
            let mut edit = None;
            let mut rename_req = None;
            let mut duplicate = None;
            let mut delete_confirm_req = None;
            let mut delete_execute = None;
            let mut delete_cancel = false;
            let pending_del = state.profiles.simple_confirm_delete_id.clone();

            for p in &state.profiles.library.profiles {
                ui.push_id(&p.id, |ui| {
                    subcard_frame(false).show(ui, |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            let (orig_lbl, orig_tone) = origin_badge(p.origin, lang);
                            rtl::row_wrapped(ui, lang, |ui| {
                                rtl::strong(
                                    ui,
                                    lang,
                                    &localized_profile_title(p, lang),
                                    Palette::TEXT_PRIMARY,
                                );
                                rtl::pill(ui, lang, orig_tone, orig_lbl);
                                let cnt_lbl = if lang == Language::Arabic {
                                    format!("{} إعدادات مشمولة", p.entry_count())
                                } else {
                                    format!("{} settings included", p.entry_count())
                                };
                                rtl::pill(ui, lang, SeverityTone::Neutral, &cnt_lbl);
                            });
                            let desc = localized_simple_profile_description(p, lang);
                            if !desc.is_empty() {
                                ui.add_space(2.0);
                                rtl::small(ui, lang, &desc, Palette::TEXT_SECONDARY);
                            }
                            ui.add_space(6.0);
                            rtl::row_wrapped(ui, lang, |ui| {
                                if rtl::button_styled_with_min_width(
                                    ui,
                                    lang,
                                    ButtonVariant::Primary,
                                    tr_logical(lang, "Apply Profile", "تطبيق الملف"),
                                    false,
                                    !p.entries.is_empty() && recovery_unlocked,
                                    Some(tr_logical(
                                        lang,
                                        "Stages this profile's tweaks and opens the Apply confirmation review.",
                                        "يجهّز تعديلات هذا الملف ويفتح نافذة تأكيد التطبيق.",
                                    )),
                                    if !recovery_unlocked {
                                        Some(lock_reason)
                                    } else {
                                        None
                                    },
                                    Some(118.0),
                                )
                                .clicked()
                                {
                                    review = Some(p.clone());
                                }
                                if !p.read_only_baseline
                                    && rtl::button_styled_with_min_width(
                                        ui,
                                        lang,
                                        ButtonVariant::Secondary,
                                        tr_logical(lang, "Edit", "تعديل"),
                                        false,
                                        true,
                                        None,
                                        None,
                                        Some(72.0),
                                    )
                                    .clicked()
                                {
                                    edit = Some(p.clone());
                                }
                                ui.menu_button(shaped("More", "المزيد"), |ui| {
                                    if ui
                                        .add_enabled(
                                            !p.read_only_baseline,
                                            egui::Button::new(shaped("Edit", "تعديل")),
                                        )
                                        .clicked()
                                    {
                                        edit = Some(p.clone());
                                        ui.close_menu();
                                    }
                                    if ui
                                        .button(shaped("Rename", "إعادة التسمية"))
                                        .clicked()
                                    {
                                        rename_req = Some((
                                            p.id.clone(),
                                            p.name.clone(),
                                            p.description.clone(),
                                        ));
                                        ui.close_menu();
                                    }
                                    if ui.button(shaped("Duplicate", "نسخ")).clicked() {
                                        duplicate = Some(p.id.clone());
                                        ui.close_menu();
                                    }
                                    if ui.button(shaped("Delete", "حذف")).clicked() {
                                        delete_confirm_req = Some(p.id.clone());
                                        ui.close_menu();
                                    }
                                });
                            });
                            if pending_del.as_deref() == Some(p.id.as_str()) {
                                ui.add_space(6.0);
                                rtl::row_wrapped(ui, lang, |ui| {
                                    rtl::small(
                                        ui,
                                        lang,
                                        tr_logical(
                                            lang,
                                            "Delete this saved profile permanently? Your Windows settings will not change.",
                                            "هل تريد حذف هذا الملف نهائياً؟ لن تتغير أي إعدادات في ويندوز.",
                                        ),
                                        Palette::ACCENT_AMBER,
                                    );
                                    if rtl::button_styled(
                                        ui,
                                        lang,
                                        ButtonVariant::Destructive,
                                        tr_logical(lang, "Confirm Delete", "تأكيد الحذف"),
                                        false,
                                        true,
                                        None,
                                        None,
                                    )
                                    .clicked()
                                    {
                                        delete_execute = Some(p.id.clone());
                                    }
                                    if rtl::button_styled(
                                        ui,
                                        lang,
                                        ButtonVariant::Secondary,
                                        tr_logical(lang, "Cancel", "إلغاء"),
                                        false,
                                        true,
                                        None,
                                        None,
                                    )
                                    .clicked()
                                    {
                                        delete_cancel = true;
                                    }
                                });
                            }
                        });
                    });
                    ui.add_space(6.0);
                });
            }
            if let Some(p) = edit {
                let entries = p.to_selection();
                state.profiles.simple_draft = Some(ProfileDraft {
                    id: Some(p.id),
                    name: p.name,
                    description: p.description,
                    entries,
                });
                state.profiles.simple_group_filter = OptimizerCategoryGroup::All;
                state.profiles.simple_rename_target = None;
                state.profiles.simple_confirm_delete_id = None;
                state.profiles.search_query.clear();
            }
            if let Some(ren) = rename_req {
                state.profiles.simple_rename_target = Some(ren);
                state.profiles.simple_confirm_delete_id = None;
            }
            if let Some(del_id) = delete_confirm_req {
                state.profiles.simple_confirm_delete_id = Some(del_id);
                state.profiles.simple_rename_target = None;
            }
            if delete_cancel {
                state.profiles.simple_confirm_delete_id = None;
            }
            if let Some(id) = delete_execute {
                state.profiles.simple_confirm_delete_id = None;
                let mut next = state.profiles.library.clone();
                match next.delete(&id).and_then(|removed| {
                    state.profiles.store.save(&next)?;
                    Ok(removed)
                }) {
                    Ok(removed) => {
                        state.profiles.library = next;
                        if state.profiles.selected_profile_id.as_deref() == Some(id.as_str()) {
                            state.profiles.selected_profile_id = state
                                .profiles
                                .library
                                .profiles
                                .first()
                                .map(|p| p.id.clone());
                            state.profiles.edit_synced_id = None;
                        }
                        state.profiles.set_feedback(
                            SeverityTone::Warn,
                            format!("Deleted profile '{}'.", removed.name),
                            format!("تم حذف الملف «{}».", removed.name),
                        );
                    }
                    Err(e) => {
                        let msg = e.bilingual();
                        state.profiles.set_feedback(
                            SeverityTone::Critical,
                            msg.en.clone(),
                            msg.ar.clone(),
                        );
                    }
                }
            }
            if let Some(id) = duplicate {
                let mut next = state.profiles.library.clone();
                match next.duplicate(&id, None, &now_utc_string()).and_then(|p| {
                    state.profiles.store.save(&next)?;
                    Ok(p)
                }) {
                    Ok(p) => {
                        state.profiles.library = next;
                        state.profiles.selected_profile_id = Some(p.id);
                        state.profiles.set_feedback(
                            SeverityTone::Ok,
                            "Profile copied.",
                            "تم نسخ الملف.",
                        );
                    }
                    Err(e) => {
                        let msg = e.bilingual();
                        state.profiles.set_feedback(
                            SeverityTone::Critical,
                            msg.en.clone(),
                            msg.ar.clone(),
                        );
                    }
                }
            }
        }
    });
    if let Some(p) = review {
        if let Err(message) = state.review_saved_profile(&p, lang) {
            state
                .profiles
                .set_feedback(SeverityTone::Warn, message.clone(), message);
        }
    }
}

fn render_simple_profile_tweak_card(
    ui: &mut Ui,
    d: &pcdx_optimizer::catalog::Definition,
    draft: &mut ProfileDraft,
    lang: Language,
) {
    let editable = pcdx_optimizer::adapters::has_production_adapter(&d.id)
        && (!crate::ui::screens_optimizer::is_multi_state_tweak(&d.id)
            || d.id == pcdx_recovery::real_adapters::UPDATES_DELIVERY_OPT_RESOURCE);
    let title = crate::ui::screens_optimizer::plain_tweak_title(d, lang);
    let included = draft.entries.contains_key(&d.id);
    crate::ui::screens_optimizer::tweak_card_frame(included).show(ui, |ui| {
        ui.push_id(&d.id, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::strong(ui, lang, title, Palette::TEXT_PRIMARY);
                let desc = crate::ui::screens_optimizer::plain_tweak_description(d, lang);
                rtl::small(ui, lang, &desc, Palette::TEXT_SECONDARY);
                ui.add_space(4.0);
                rtl::row_wrapped(ui, lang, |ui| {
                    for (v, en, ar) in [
                        (None, "Not Included", "غير مشمول"),
                        (Some(true), "ON", "تشغيل"),
                        (Some(false), "OFF", "إيقاف"),
                    ] {
                        let allowed = v.is_none()
                            || (editable
                                && !(v == Some(false)
                                    && matches!(
                                        d.id.as_str(),
                                        "power.balanced" | "power.performance"
                                    )));
                        if rtl::button_styled(
                            ui,
                            lang,
                            ButtonVariant::Tab,
                            tr_logical(lang, en, ar),
                            draft.entries.get(&d.id).copied() == v,
                            allowed,
                            None,
                            None,
                        )
                        .clicked()
                        {
                            if let Some(on) = v {
                                if d.id == "power.balanced" {
                                    draft.entries.remove("power.performance");
                                }
                                if d.id == "power.performance" {
                                    draft.entries.remove("power.balanced");
                                }
                                draft.entries.insert(d.id.clone(), on);
                            } else {
                                draft.entries.remove(&d.id);
                            }
                        }
                    }
                });
            });
        });
    });
}

pub fn render_profiles_subview(ui: &mut Ui, state: &mut OptimizerUiState, lang: Language) {
    state.profiles.sync_editor_fields();
    if !state.can_mutate_tweaks_in_ui() {
        render_recovery_lock_banner(ui, lang);
        ui.add_space(8.0);
    }

    // 0. Honest Non-Guarantee & No-Auto-Apply Header Card
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Gaming Profiles & Safe Data-Only Export/Import",
                        "ملفات الألعاب والتصدير والاستيراد الآمن",
                    ),
                    Palette::ACCENT_CYAN,
                );
                rtl::pill(
                    ui,
                    lang,
                    SeverityTone::Info,
                    tr_logical(lang, "NEVER AUTO-APPLIED", "لا يُطبّق تلقائياً أبداً"),
                );
            });
            ui.add_space(4.0);
            rtl::label_colored(
                ui,
                lang,
                tr_logical(
                    lang,
                    "Profiles are inspectable, editable collections of tweak selections. Example presets do NOT guarantee higher FPS or better performance. Loading a profile only fills your Dry Run selection for explicit review.",
                    "ملفات الإعدادات هي مجموعات قابلة للفحص والتعديل من اختيارات التحسينات. ملفات الأمثلة لا تضمن زيادة الإطارات أو تحسين الأداء. تحميل أي ملف يملأ اختيارات المعاينة الجافة فقط دون أي تطبيق تلقائي.",
                ),
                Palette::TEXT_SECONDARY,
            );
        });
    });

    // Corrupt store recovery warning (if any)
    if let Some(ref warn) = state.profiles.store_warning.clone() {
        ui.add_space(6.0);
        card_frame()
            .fill(Color32::from_rgb(44, 24, 24))
            .stroke(egui::Stroke::new(1.2, Palette::ACCENT_ROSE))
            .show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::Critical,
                            tr_logical(lang, "STORAGE RECOVERY", "استعادة التخزين"),
                        );
                        rtl::strong(
                            ui,
                            lang,
                            if lang == Language::Arabic {
                                &warn.message.ar
                            } else {
                                &warn.message.en
                            },
                            Palette::TEXT_PRIMARY,
                        );
                    });
                    if let Some(ref backup) = warn.corrupt_backup_path {
                        let path_msg = if lang == Language::Arabic {
                            format!("النسخة الاحتياطية المحفوظة: {}", backup.display())
                        } else {
                            format!("Preserved backup file: {}", backup.display())
                        };
                        rtl::small(ui, lang, &path_msg, Palette::TEXT_MUTED);
                    }
                    if rtl::button_styled(
                        ui,
                        lang,
                        ButtonVariant::Secondary,
                        tr_logical(lang, "Dismiss Notice", "إخفاء التنبيه"),
                        false,
                        true,
                        None,
                        None,
                    )
                    .clicked()
                    {
                        state.profiles.store_warning = None;
                    }
                });
            });
    }

    // Feedback toast banner
    if let Some((tone, ref en, ref ar)) = state.profiles.last_feedback.clone() {
        ui.add_space(6.0);
        subcard_frame(false).show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::pill(
                        ui,
                        lang,
                        tone,
                        match (tone, lang) {
                            (SeverityTone::Ok, Language::English) => "SAVED / OK",
                            (SeverityTone::Ok, Language::Arabic) => "تم بنجاح",
                            (SeverityTone::Warn, Language::English) => "NOTICE",
                            (SeverityTone::Warn, Language::Arabic) => "تنبيه",
                            (SeverityTone::Critical, Language::English) => "BLOCKED / ERROR",
                            (SeverityTone::Critical, Language::Arabic) => "مرفوض / خطأ",
                            (_, Language::English) => "INFO",
                            (_, Language::Arabic) => "معلومة",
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

    ui.add_space(8.0);

    // 1. Search & Top Profile Actions Bar
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                let hint_raw = tr_logical(
                    lang,
                    "Search profiles by name or ID...",
                    "ابحث في الملفات بالاسم أو المعرّف...",
                );
                let hint_vis = rtl::visual_str(lang, hint_raw);
                ui.add(
                    TextEdit::singleline(&mut state.profiles.search_query)
                        .id(egui::Id::new("pcdx_search_profiles"))
                        .desired_width(290.0)
                        .hint_text(hint_vis.as_str()),
                );
                if !state.profiles.search_query.is_empty()
                    && rtl::button_styled_with_min_width(
                        ui,
                        lang,
                        ButtonVariant::Secondary,
                        "×",
                        false,
                        true,
                        Some(tr_logical(lang, "Clear search", "مسح البحث")),
                        None,
                        Some(28.0),
                    )
                    .clicked()
                {
                    state.profiles.search_query.clear();
                }

                if rtl::button_styled(
                    ui,
                    lang,
                    ButtonVariant::Primary,
                    tr_logical(lang, "+ New Custom Profile", "+ إنشاء ملف مخصص"),
                    state.profiles.show_create_panel,
                    true,
                    Some(tr_logical(
                        lang,
                        "Create a new custom profile using your current tweak selections",
                        "إنشاء ملف مخصص جديد اعتماداً على اختيارات التحسينات الحالية",
                    )),
                    None,
                )
                .clicked()
                {
                    state.profiles.show_create_panel = !state.profiles.show_create_panel;
                }

                let has_scan = state.scan.is_some();
                if rtl::button_styled(
                    ui,
                    lang,
                    ButtonVariant::Secondary,
                    tr_logical(lang, "Capture Read-Only Baseline", "التقاط خط أساس للقراءة فقط"),
                    false,
                    has_scan,
                    Some(tr_logical(
                        lang,
                        "Capture currently observed supported settings as a read-only baseline snapshot (zero Windows writes)",
                        "حفظ الإعدادات المدعومة المرصودة حالياً كملف خط أساس للقراءة فقط (صفر تعديلات على ويندوز)",
                    )),
                    None,
                )
                .clicked()
                {
                    if let Some(ref scan) = state.scan {
                        let now = now_utc_string();
                        match state.profiles.library.capture_baseline_from_scan(
                            None,
                            None,
                            &state.catalog,
                            scan,
                            &now,
                        ) {
                            Ok(base) => {
                                let count = base.entry_count();
                                let name = base.name.clone();
                                state.profiles.selected_profile_id = Some(base.id.clone());
                                state.profiles.edit_synced_id = None;
                                if state.profiles.persist_library() {
                                    state.profiles.set_feedback(
                                        SeverityTone::Ok,
                                        format!("Captured read-only baseline '{name}' with {count} observed supported setting(s)."),
                                        format!("تم التقاط ملف خط الأساس للقراءة فقط «{name}» بعدد {count} إعداد مدعوم مرصود."),
                                    );
                                }
                            }
                            Err(e) => {
                                let b = e.bilingual();
                                state.profiles.set_feedback(SeverityTone::Critical, b.en.clone(), b.ar.clone());
                            }
                        }
                    }
                }

                let total_lbl = if lang == Language::Arabic {
                    format!("إجمالي الملفات: {}", state.profiles.library.profiles.len())
                } else {
                    format!("Total Profiles: {}", state.profiles.library.profiles.len())
                };
                rtl::pill(ui, lang, SeverityTone::Neutral, &total_lbl);
            });

            if state.profiles.show_create_panel {
                ui.add_space(8.0);
                subcard_frame(false).show(ui, |ui| {
                    rtl::card_scope(ui, lang, |ui| {
                        let sel_n = state.selections.len();
                        let hdr = if lang == Language::Arabic {
                            format!("إنشاء ملف مخصص جديد (سيحفظ {sel_n} اختياراً محدداً حالياً)")
                        } else {
                            format!("Create Custom Profile (will capture {sel_n} currently selected tweak(s))")
                        };
                        rtl::strong(ui, lang, &hdr, Palette::ACCENT_TEAL);
                        ui.add_space(4.0);

                        let name_hint = rtl::visual_str(
                            lang,
                            tr_logical(lang, "Profile name (required, max 80 chars)", "اسم الملف (مطلوب، حد 80 حرفاً)"),
                        );
                        ui.add(
                            TextEdit::singleline(&mut state.profiles.new_name)
                                .desired_width(340.0)
                                .hint_text(name_hint.as_str()),
                        );
                        ui.add_space(4.0);
                        let desc_hint = rtl::visual_str(
                            lang,
                            tr_logical(lang, "Short description (optional, max 400 chars)", "وصف مختصر (اختياري، حد 400 حرف)"),
                        );
                        ui.add(
                            TextEdit::multiline(&mut state.profiles.new_description)
                                .desired_rows(2)
                                .desired_width(f32::INFINITY)
                                .hint_text(desc_hint.as_str()),
                        );
                        ui.add_space(6.0);
                        rtl::row_wrapped(ui, lang, |ui| {
                            if rtl::button_styled(
                                ui,
                                lang,
                                ButtonVariant::Primary,
                                tr_logical(lang, "Save Custom Profile", "حفظ الملف المخصص"),
                                false,
                                !state.profiles.new_name.trim().is_empty(),
                                None,
                                None,
                            )
                            .clicked()
                            {
                                let now = now_utc_string();
                                let name = state.profiles.new_name.clone();
                                let desc = state.profiles.new_description.clone();
                                match state.profiles.library.create_custom(
                                    &name,
                                    &desc,
                                    &state.selections,
                                    &state.catalog,
                                    &now,
                                ) {
                                    Ok(created) => {
                                        let cid = created.id.clone();
                                        let cname = created.name.clone();
                                        state.profiles.selected_profile_id = Some(cid);
                                        state.profiles.edit_synced_id = None;
                                        state.profiles.new_name.clear();
                                        state.profiles.new_description.clear();
                                        state.profiles.show_create_panel = false;
                                        if state.profiles.persist_library() {
                                            state.profiles.set_feedback(
                                                SeverityTone::Ok,
                                                format!("Created and saved custom profile '{cname}'."),
                                                format!("تم إنشاء وحفظ الملف المخصص «{cname}»."),
                                            );
                                        }
                                    }
                                    Err(e) => {
                                        let b = e.bilingual();
                                        state.profiles.set_feedback(
                                            SeverityTone::Critical,
                                            b.en.clone(),
                                            b.ar.clone(),
                                        );
                                    }
                                }
                            }
                            if rtl::button_styled(
                                ui,
                                lang,
                                ButtonVariant::Secondary,
                                tr_logical(lang, "Cancel", "إلغاء"),
                                false,
                                true,
                                None,
                                None,
                            )
                            .clicked()
                            {
                                state.profiles.show_create_panel = false;
                            }
                        });
                    });
                });
            }
        });
    });

    ui.add_space(10.0);

    // 2. Main 2-Column Workspace: Profiles List + Selected Profile Inspector / Compatibility Checker
    let use_two_cols = ui.available_width() >= 900.0;
    if use_two_cols {
        ui.columns(2, |cols| {
            if lang == Language::Arabic {
                render_profile_inspector_column(&mut cols[0], state, lang);
                render_profiles_list_column(&mut cols[1], state, lang);
            } else {
                render_profiles_list_column(&mut cols[0], state, lang);
                render_profile_inspector_column(&mut cols[1], state, lang);
            }
        });
    } else {
        render_profiles_list_column(ui, state, lang);
        ui.add_space(10.0);
        render_profile_inspector_column(ui, state, lang);
    }

    ui.add_space(10.0);

    // 3. Compare Two Profiles Side-by-Side
    render_compare_profiles_card(ui, state, lang);

    ui.add_space(10.0);

    // 4. Safe Data-Only Export & Import + Mandatory Import Review Gate
    render_export_import_card(ui, state, lang);
}

fn render_profiles_list_column(ui: &mut Ui, state: &mut OptimizerUiState, lang: Language) {
    let recovery_unlocked = state.can_mutate_tweaks_in_ui();
    let lock_reason = recovery_lock_prompt_logical(lang);
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::subheading(
                ui,
                lang,
                tr_logical(lang, "Saved & Example Profiles", "الملفات المحفوظة والأمثلة"),
                Palette::ACCENT_TEAL,
            );
            ui.add_space(6.0);

            let matches: Vec<OptimizerProfile> = state
                .profiles
                .library
                .search(&state.profiles.search_query)
                .into_iter()
                .cloned()
                .collect();

            if matches.is_empty() {
                rtl::label_colored(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "No profiles match your search query.",
                        "لا توجد ملفات مطابقة لبحثك.",
                    ),
                    Palette::TEXT_MUTED,
                );
                return;
            }

            let mut action_select: Option<String> = None;
            let mut action_load_preview: Option<OptimizerProfile> = None;
            let mut action_duplicate: Option<String> = None;
            let mut action_delete: Option<String> = None;

            for profile in &matches {
                let is_selected = state.profiles.selected_profile_id.as_deref() == Some(&profile.id);
                let compat = analyze_compatibility(
                    &profile.entries,
                    &profile.compatibility,
                    &state.catalog,
                    state.scan.as_ref(),
                );
                let frame = subcard_frame(is_selected);
                frame.show(ui, |ui| {
                    rtl::card_scope(ui, lang, |ui| {
                        let title = localized_profile_title(profile, lang);
                        let (orig_lbl, orig_tone) = origin_badge(profile.origin, lang);
                        rtl::row_wrapped(ui, lang, |ui| {
                            rtl::strong(ui, lang, &title, Palette::TEXT_PRIMARY);
                            rtl::pill(ui, lang, orig_tone, orig_lbl);
                            let cnt = if lang == Language::Arabic {
                                format!("{} خيار", profile.entry_count())
                            } else {
                                format!("{} tweak(s)", profile.entry_count())
                            };
                            rtl::pill(ui, lang, SeverityTone::Neutral, &cnt);
                            if compat.has_protected_entries() {
                                rtl::pill(
                                    ui,
                                    lang,
                                    SeverityTone::Critical,
                                    tr_logical(lang, "Contains Protected", "يحتوي عناصر محمية"),
                                );
                            } else if compat.has_incompatible_or_unavailable() {
                                rtl::pill(
                                    ui,
                                    lang,
                                    SeverityTone::Warn,
                                    tr_logical(lang, "Compatibility Notes", "ملاحظات توافق"),
                                );
                            } else if compat.conditional_count > 0 {
                                rtl::pill(
                                    ui,
                                    lang,
                                    SeverityTone::Warn,
                                    tr_logical(lang, "Preview-Only Items", "عناصر للمعاينة فقط"),
                                );
                            }
                        });
                        ui.add_space(3.0);
                        let desc = localized_profile_description(profile, lang);
                        if !desc.is_empty() {
                            rtl::small(ui, lang, &desc, Palette::TEXT_SECONDARY);
                        }
                        ui.add_space(6.0);
                        rtl::row_wrapped(ui, lang, |ui| {
                            if rtl::button_styled(
                                ui,
                                lang,
                                ButtonVariant::Secondary,
                                tr_logical(lang, "Inspect / Edit", "فحص / تعديل"),
                                is_selected,
                                true,
                                None,
                                None,
                            )
                            .clicked()
                            {
                                action_select = Some(profile.id.clone());
                            }
                            if rtl::button_styled(
                                ui,
                                lang,
                                ButtonVariant::Primary,
                                tr_logical(lang, "Load into Dry Run Preview", "تحميل للمعاينة الجافة"),
                                false,
                                !profile.entries.is_empty() && recovery_unlocked,
                                Some(tr_logical(
                                    lang,
                                    "Populates Dry Run selections for explicit review without applying any Windows change",
                                    "يملأ اختيارات المعاينة الجافة للمراجعة الصريحة دون أي تطبيق على ويندوز",
                                )),
                                if !recovery_unlocked {
                                    Some(lock_reason)
                                } else {
                                    None
                                },
                            )
                            .clicked()
                            {
                                action_load_preview = Some(profile.clone());
                            }
                            if rtl::button_styled(
                                ui,
                                lang,
                                ButtonVariant::Secondary,
                                tr_logical(lang, "Duplicate", "نسخ"),
                                false,
                                true,
                                None,
                                None,
                            )
                            .clicked()
                            {
                                action_duplicate = Some(profile.id.clone());
                            }
                            if rtl::button_styled(
                                ui,
                                lang,
                                ButtonVariant::Destructive,
                                tr_logical(lang, "Delete", "حذف"),
                                false,
                                true,
                                None,
                                None,
                            )
                            .clicked()
                            {
                                action_delete = Some(profile.id.clone());
                            }
                        });
                    });
                });
                ui.add_space(6.0);
            }

            if let Some(id) = action_select {
                state.profiles.selected_profile_id = Some(id);
                state.profiles.edit_synced_id = None;
            }
            if let Some(prof) = action_load_preview {
                let name = localized_profile_title(&prof, lang);
                let (staged_count, high_risk_skipped) =
                    stage_profile_safely_for_preview(&prof, state);
                state.sim_error = None;
                state.sub_view = OptimizerSubView::Review;
                let hr_en = if high_risk_skipped > 0 {
                    format!(
                        " ({high_risk_skipped} High-Risk item(s) omitted — use Save & Apply to review High-Risk confirmations)"
                    )
                } else {
                    String::new()
                };
                let hr_ar = if high_risk_skipped > 0 {
                    format!(
                        " (تم استبعاد {high_risk_skipped} إعداد عالي الخطورة — استخدم «حفظ وتطبيق» لمراجعة التأكيدات)"
                    )
                } else {
                    String::new()
                };
                state.profiles.set_feedback(
                    SeverityTone::Info,
                    format!(
                        "Loaded '{name}' ({staged_count} setting(s) staged) into Dry Run Preview{hr_en}. Zero Windows settings were modified."
                    ),
                    format!(
                        "تم تحميل «{name}» ({staged_count} إعداداً في المعاينة الجافة){hr_ar}. لم يتم تعديل أي إعداد في ويندوز."
                    ),
                );
            }
            if let Some(id) = action_duplicate {
                let now = now_utc_string();
                match state.profiles.library.duplicate(&id, None, &now) {
                    Ok(copy) => {
                        let cname = copy.name.clone();
                        state.profiles.selected_profile_id = Some(copy.id.clone());
                        state.profiles.edit_synced_id = None;
                        if state.profiles.persist_library() {
                            state.profiles.set_feedback(
                                SeverityTone::Ok,
                                format!("Duplicated profile as '{cname}'."),
                                format!("تم نسخ الملف باسم «{cname}»."),
                            );
                        }
                    }
                    Err(e) => {
                        let b = e.bilingual();
                        state.profiles.set_feedback(SeverityTone::Critical, b.en.clone(), b.ar.clone());
                    }
                }
            }
            if let Some(id) = action_delete {
                match state.profiles.library.delete(&id) {
                    Ok(removed) => {
                        if state.profiles.selected_profile_id.as_deref() == Some(&id) {
                            state.profiles.selected_profile_id =
                                state.profiles.library.profiles.first().map(|p| p.id.clone());
                            state.profiles.edit_synced_id = None;
                        }
                        if state.profiles.persist_library() {
                            state.profiles.set_feedback(
                                SeverityTone::Warn,
                                format!("Deleted profile '{}'.", removed.name),
                                format!("تم حذف الملف «{}».", removed.name),
                            );
                        }
                    }
                    Err(e) => {
                        let b = e.bilingual();
                        state.profiles.set_feedback(SeverityTone::Critical, b.en.clone(), b.ar.clone());
                    }
                }
            }
        });
    });
}

fn render_profile_inspector_column(ui: &mut Ui, state: &mut OptimizerUiState, lang: Language) {
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::subheading(
                ui,
                lang,
                tr_logical(
                    lang,
                    "Profile Inspector & Compatibility Check",
                    "فاحص الملف والتحقق من التوافق",
                ),
                Palette::ACCENT_CYAN,
            );
            ui.add_space(6.0);

            let Some(profile) = state
                .profiles
                .selected_profile_id
                .as_deref()
                .and_then(|id| state.profiles.library.get(id))
                .cloned()
            else {
                rtl::label_colored(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Select a profile from the list to inspect its entries, compatibility report, or edit it.",
                        "اختر ملفاً من القائمة لفحص محتوياته وتقرير التوافق أو تعديله.",
                    ),
                    Palette::TEXT_MUTED,
                );
                return;
            };

            // Metadata editor (Rename + Description)
            subcard_frame(false).show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    let (orig_lbl, orig_tone) = origin_badge(profile.origin, lang);
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::pill(ui, lang, orig_tone, orig_lbl);
                        let meta_line = if lang == Language::Arabic {
                            format!(
                                "المخطط v{} • الفهرس v{} • التحديث: {}",
                                profile.schema_version, profile.catalog_version, profile.updated_at_utc
                            )
                        } else {
                            format!(
                                "Schema v{} • Catalog v{} • Updated: {}",
                                profile.schema_version, profile.catalog_version, profile.updated_at_utc
                            )
                        };
                        rtl::small(ui, lang, &meta_line, Palette::TEXT_MUTED);
                    });
                    ui.add_space(4.0);

                    let name_hint = rtl::visual_str(
                        lang,
                        tr_logical(lang, "Profile name", "اسم الملف"),
                    );
                    ui.add(
                        TextEdit::singleline(&mut state.profiles.edit_name)
                            .desired_width(f32::INFINITY)
                            .hint_text(name_hint.as_str()),
                    );
                    ui.add_space(4.0);
                    let desc_hint = rtl::visual_str(
                        lang,
                        tr_logical(lang, "Description", "الوصف"),
                    );
                    ui.add(
                        TextEdit::multiline(&mut state.profiles.edit_description)
                            .desired_rows(2)
                            .desired_width(f32::INFINITY)
                            .hint_text(desc_hint.as_str()),
                    );
                    ui.add_space(6.0);
                    rtl::row_wrapped(ui, lang, |ui| {
                        if rtl::button_styled(
                            ui,
                            lang,
                            ButtonVariant::Primary,
                            tr_logical(lang, "Save Name & Description", "حفظ الاسم والوصف"),
                            false,
                            !state.profiles.edit_name.trim().is_empty(),
                            None,
                            None,
                        )
                        .clicked()
                        {
                            let now = now_utc_string();
                            let new_n = state.profiles.edit_name.clone();
                            let new_d = state.profiles.edit_description.clone();
                            match state.profiles.library.rename(&profile.id, &new_n, &new_d, &now) {
                                Ok(updated) => {
                                    if state.profiles.persist_library() {
                                        state.profiles.set_feedback(
                                            SeverityTone::Ok,
                                            format!("Updated metadata for '{}'.", updated.name),
                                            format!("تم تحديث بيانات الملف «{}».", updated.name),
                                        );
                                    }
                                }
                                Err(e) => {
                                    let b = e.bilingual();
                                    state.profiles.set_feedback(
                                        SeverityTone::Critical,
                                        b.en.clone(),
                                        b.ar.clone(),
                                    );
                                }
                            }
                        }

                        let can_save_sel = !profile.read_only_baseline && !state.selections.is_empty();
                        if rtl::button_styled(
                            ui,
                            lang,
                            ButtonVariant::Secondary,
                            tr_logical(lang, "Save Current Tweaks Into Profile", "حفظ اختيارات التحسين الحالية هنا"),
                            false,
                            can_save_sel,
                            Some(if profile.read_only_baseline {
                                tr_logical(
                                    lang,
                                    "Observed baseline profiles are read-only. Duplicate first to edit.",
                                    "ملف خط الأساس للقراءة فقط. انسخه أولاً لإنشاء نسخة قابلة للتعديل.",
                                )
                            } else {
                                tr_logical(
                                    lang,
                                    "Replaces this profile's saved tweak states with your current Tweaks selections",
                                    "يحفظ اختياراتك الحالية من شاشة التحسينات داخل هذا الملف",
                                )
                            }),
                            None,
                        )
                        .clicked()
                        {
                            let now = now_utc_string();
                            match state.profiles.library.update_entries(
                                &profile.id,
                                &state.selections,
                                &state.catalog,
                                &now,
                            ) {
                                Ok(updated) => {
                                    if state.profiles.persist_library() {
                                        state.profiles.set_feedback(
                                            SeverityTone::Ok,
                                            format!(
                                                "Saved {} selected tweak state(s) into '{}'.",
                                                updated.entry_count(),
                                                updated.name
                                            ),
                                            format!(
                                                "تم حفظ {} اختياراً داخل الملف «{}».",
                                                updated.entry_count(),
                                                updated.name
                                            ),
                                        );
                                    }
                                }
                                Err(e) => {
                                    let b = e.bilingual();
                                    state.profiles.set_feedback(
                                        SeverityTone::Critical,
                                        b.en.clone(),
                                        b.ar.clone(),
                                    );
                                }
                            }
                        }

                        if rtl::button_styled(
                            ui,
                            lang,
                            ButtonVariant::Secondary,
                            tr_logical(lang, "Prepare Data-Only JSON Export", "تجهيز تصدير JSON الآمن"),
                            false,
                            true,
                            None,
                            None,
                        )
                        .clicked()
                        {
                            match export_profile_json(&profile, &state.catalog) {
                                Ok(json) => {
                                    state.profiles.export_json_preview = json;
                                    state.profiles.set_feedback(
                                        SeverityTone::Ok,
                                        format!(
                                            "Prepared data-only JSON export for '{}' (zero PII, zero keys, zero journals).",
                                            profile.name
                                        ),
                                        format!(
                                            "تم تجهيز ملف تصدير JSON للبيانات فقط للملف «{}» (دون أي معرّفات شخصية أو مفاتيح أو سجلات).",
                                            profile.name
                                        ),
                                    );
                                }
                                Err(e) => {
                                    let b = e.bilingual();
                                    state.profiles.set_feedback(
                                        SeverityTone::Critical,
                                        b.en.clone(),
                                        b.ar.clone(),
                                    );
                                }
                            }
                        }
                    });
                });
            });

            ui.add_space(8.0);

            // Compatibility summary + individual entries list (with inline toggle/remove for editable profiles)
            let report = analyze_compatibility(
                &profile.entries,
                &profile.compatibility,
                &state.catalog,
                state.scan.as_ref(),
            );
            render_compatibility_summary_pills(ui, &report, lang);
            ui.add_space(6.0);

            let mut updated_selection = profile.to_selection();
            let mut entries_mutated = false;

            if report.findings.is_empty() {
                rtl::label_colored(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "This profile has 0 tweak entries. Select tweaks in Tweaks and click 'Save Current Tweaks Into Profile'.",
                        "هذا الملف لا يحتوي على أي اختيارات بعد. اختر تحسينات من شاشة التحسينات ثم اضغط «حفظ اختيارات التحسين الحالية هنا».",
                    ),
                    Palette::TEXT_MUTED,
                );
            } else {
                for finding in &report.findings {
                    subcard_frame(false).show(ui, |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            let (badge, tone) = compat_status_badge(finding.status, lang);
                            let name = if lang == Language::Arabic {
                                &finding.name_ar
                            } else {
                                &finding.name_en
                            };
                            let desired_lbl = match (finding.desired, lang) {
                                (true, Language::English) => "Desired: ON",
                                (true, Language::Arabic) => "المطلوب: تفعيل",
                                (false, Language::English) => "Desired: OFF",
                                (false, Language::Arabic) => "المطلوب: تعطيل",
                            };
                            rtl::row_wrapped(ui, lang, |ui| {
                                rtl::strong(ui, lang, name, Palette::TEXT_PRIMARY);
                                rtl::pill(ui, lang, SeverityTone::Info, desired_lbl);
                                rtl::pill(ui, lang, tone, badge);
                                if let Some(cat) = finding.category {
                                    rtl::pill(
                                        ui,
                                        lang,
                                        SeverityTone::Neutral,
                                        category_label_logical(cat, lang),
                                    );
                                }
                            });
                            rtl::small(
                                ui,
                                lang,
                                if lang == Language::Arabic {
                                    &finding.explanation_ar
                                } else {
                                    &finding.explanation_en
                                },
                                Palette::TEXT_SECONDARY,
                            );

                            if !profile.read_only_baseline {
                                ui.add_space(4.0);
                                rtl::row_wrapped(ui, lang, |ui| {
                                    let toggle_lbl = if finding.desired {
                                        tr_logical(lang, "Switch to OFF", "تغيير إلى تعطيل")
                                    } else {
                                        tr_logical(lang, "Switch to ON", "تغيير إلى تفعيل")
                                    };
                                    if rtl::button_styled(
                                        ui,
                                        lang,
                                        ButtonVariant::Secondary,
                                        toggle_lbl,
                                        false,
                                        true,
                                        None,
                                        None,
                                    )
                                    .clicked()
                                    {
                                        updated_selection.insert(finding.id.clone(), !finding.desired);
                                        entries_mutated = true;
                                    }
                                    if rtl::button_styled(
                                        ui,
                                        lang,
                                        ButtonVariant::Destructive,
                                        tr_logical(lang, "Remove", "إزالة"),
                                        false,
                                        true,
                                        None,
                                        None,
                                    )
                                    .clicked()
                                    {
                                        updated_selection.remove(&finding.id);
                                        entries_mutated = true;
                                    }
                                });
                            }
                        });
                    });
                    ui.add_space(4.0);
                }
            }

            if entries_mutated {
                let now = now_utc_string();
                match state.profiles.library.update_entries(
                    &profile.id,
                    &updated_selection,
                    &state.catalog,
                    &now,
                ) {
                    Ok(_) => {
                        let _ = state.profiles.persist_library();
                    }
                    Err(e) => {
                        let b = e.bilingual();
                        state.profiles.set_feedback(SeverityTone::Critical, b.en.clone(), b.ar.clone());
                    }
                }
            }
        });
    });
}

fn render_compatibility_summary_pills(
    ui: &mut Ui,
    report: &ProfileCompatibilityReport,
    lang: Language,
) {
    rtl::row_wrapped(ui, lang, |ui| {
        let eligible_txt = if lang == Language::Arabic {
            format!("مؤهل للمحاكاة: {}", report.eligible_ready_count)
        } else {
            format!("Eligible: {}", report.eligible_ready_count)
        };
        rtl::pill(
            ui,
            lang,
            if report.eligible_ready_count > 0 {
                SeverityTone::Ok
            } else {
                SeverityTone::Neutral
            },
            &eligible_txt,
        );

        let cond_txt = if lang == Language::Arabic {
            format!("مشروط: {}", report.conditional_count)
        } else {
            format!("Conditional: {}", report.conditional_count)
        };
        rtl::pill(
            ui,
            lang,
            if report.conditional_count > 0 {
                SeverityTone::Warn
            } else {
                SeverityTone::Neutral
            },
            &cond_txt,
        );

        if report.protected_count > 0 {
            let prot_txt = if lang == Language::Arabic {
                format!("محمي (محجوب): {}", report.protected_count)
            } else {
                format!("Protected (Blocked): {}", report.protected_count)
            };
            rtl::pill(ui, lang, SeverityTone::Critical, &prot_txt);
        }

        if report.unavailable_or_unsupported_count > 0 {
            let unav_txt = if lang == Language::Arabic {
                format!(
                    "غير متاح / غير مدعوم: {}",
                    report.unavailable_or_unsupported_count
                )
            } else {
                format!(
                    "Unavailable/Unsupported: {}",
                    report.unavailable_or_unsupported_count
                )
            };
            rtl::pill(ui, lang, SeverityTone::Warn, &unav_txt);
        }

        if report.policy_or_access_count > 0 {
            let pol_txt = if lang == Language::Arabic {
                format!("سياسة / صلاحيات: {}", report.policy_or_access_count)
            } else {
                format!("Policy/Access: {}", report.policy_or_access_count)
            };
            rtl::pill(ui, lang, SeverityTone::Warn, &pol_txt);
        }

        let readiness_txt = match (report.preview_readiness, lang) {
            (ExecutionReadiness::DryRunValidOnly, Language::English) => "Dry Run: Valid Only",
            (ExecutionReadiness::DryRunValidOnly, Language::Arabic) => "المعاينة: صالحة فقط",
            (_, Language::English) => "Dry Run: Blocked / Needs Review",
            (_, Language::Arabic) => "المعاينة: محجوب / يتطلب مراجعة",
        };
        rtl::pill(
            ui,
            lang,
            if report.preview_readiness == ExecutionReadiness::DryRunValidOnly {
                SeverityTone::Info
            } else {
                SeverityTone::Warn
            },
            readiness_txt,
        );
    });

    if let Some(ref mismatch) = report.build_mismatch_warning {
        ui.add_space(4.0);
        rtl::small(
            ui,
            lang,
            if lang == Language::Arabic {
                &mismatch.ar
            } else {
                &mismatch.en
            },
            Palette::ACCENT_AMBER,
        );
    }
}

fn render_compare_profiles_card(ui: &mut Ui, state: &mut OptimizerUiState, lang: Language) {
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::subheading(
                ui,
                lang,
                tr_logical(lang, "Compare Two Profiles", "مقارنة ملفين"),
                Palette::ACCENT_TEAL,
            );
            ui.add_space(6.0);

            if state.profiles.library.profiles.len() < 2 {
                rtl::label_colored(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "At least two profiles are needed for side-by-side comparison.",
                        "يلزم وجود ملفين على الأقل لإجراء المقارنة.",
                    ),
                    Palette::TEXT_MUTED,
                );
                return;
            }

            let profiles_snapshot = state.profiles.library.profiles.clone();
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::strong(
                    ui,
                    lang,
                    tr_logical(lang, "Profile A:", "الملف أ:"),
                    Palette::TEXT_SECONDARY,
                );
                for p in &profiles_snapshot {
                    let active = state.profiles.compare_a_id.as_deref() == Some(&p.id);
                    if rtl::button_styled(
                        ui,
                        lang,
                        ButtonVariant::Tab,
                        &localized_profile_title(p, lang),
                        active,
                        true,
                        None,
                        None,
                    )
                    .clicked()
                    {
                        state.profiles.compare_a_id = Some(p.id.clone());
                    }
                }
            });
            ui.add_space(4.0);
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::strong(
                    ui,
                    lang,
                    tr_logical(lang, "Profile B:", "الملف ب:"),
                    Palette::TEXT_SECONDARY,
                );
                for p in &profiles_snapshot {
                    let active = state.profiles.compare_b_id.as_deref() == Some(&p.id);
                    if rtl::button_styled(
                        ui,
                        lang,
                        ButtonVariant::Tab,
                        &localized_profile_title(p, lang),
                        active,
                        true,
                        None,
                        None,
                    )
                    .clicked()
                    {
                        state.profiles.compare_b_id = Some(p.id.clone());
                    }
                }
            });

            let prof_a = state
                .profiles
                .compare_a_id
                .as_deref()
                .and_then(|id| state.profiles.library.get(id));
            let prof_b = state
                .profiles
                .compare_b_id
                .as_deref()
                .and_then(|id| state.profiles.library.get(id));

            if let (Some(a), Some(b)) = (prof_a, prof_b) {
                ui.add_space(6.0);
                let cmp = compare_profiles(a, b, &state.catalog);
                rtl::row_wrapped(ui, lang, |ui| {
                    let id_txt = if lang == Language::Arabic {
                        format!("متطابق: {}", cmp.identical_count)
                    } else {
                        format!("Identical: {}", cmp.identical_count)
                    };
                    let diff_txt = if lang == Language::Arabic {
                        format!("قيم مختلفة: {}", cmp.different_values.len())
                    } else {
                        format!("Different Values: {}", cmp.different_values.len())
                    };
                    let only_a_txt = if lang == Language::Arabic {
                        format!("في (أ) فقط: {}", cmp.only_in_a.len())
                    } else {
                        format!("Only in A: {}", cmp.only_in_a.len())
                    };
                    let only_b_txt = if lang == Language::Arabic {
                        format!("في (ب) فقط: {}", cmp.only_in_b.len())
                    } else {
                        format!("Only in B: {}", cmp.only_in_b.len())
                    };
                    rtl::pill(ui, lang, SeverityTone::Ok, &id_txt);
                    rtl::pill(
                        ui,
                        lang,
                        if cmp.different_values.is_empty() {
                            SeverityTone::Neutral
                        } else {
                            SeverityTone::Warn
                        },
                        &diff_txt,
                    );
                    rtl::pill(ui, lang, SeverityTone::Info, &only_a_txt);
                    rtl::pill(ui, lang, SeverityTone::Info, &only_b_txt);
                });

                if !cmp.different_values.is_empty()
                    || !cmp.only_in_a.is_empty()
                    || !cmp.only_in_b.is_empty()
                {
                    ui.add_space(6.0);
                    subcard_frame(false).show(ui, |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            for d in &cmp.different_values {
                                let name = if lang == Language::Arabic {
                                    &d.name_ar
                                } else {
                                    &d.name_en
                                };
                                let line = if lang == Language::Arabic {
                                    format!(
                                        "{name} ({}): أ = {} ← ب = {}",
                                        d.id,
                                        if d.desired_a {
                                            "تفعيل"
                                        } else {
                                            "تعطيل"
                                        },
                                        if d.desired_b {
                                            "تفعيل"
                                        } else {
                                            "تعطيل"
                                        },
                                    )
                                } else {
                                    format!(
                                        "{name} ({}): A = {} vs B = {}",
                                        d.id,
                                        if d.desired_a { "ON" } else { "OFF" },
                                        if d.desired_b { "ON" } else { "OFF" },
                                    )
                                };
                                rtl::small(ui, lang, &line, Palette::ACCENT_AMBER);
                            }
                            for item in &cmp.only_in_a {
                                let name = if lang == Language::Arabic {
                                    &item.name_ar
                                } else {
                                    &item.name_en
                                };
                                let line = if lang == Language::Arabic {
                                    format!(
                                        "في (أ) فقط • {name} ({}) = {}",
                                        item.id,
                                        if item.desired {
                                            "تفعيل"
                                        } else {
                                            "تعطيل"
                                        }
                                    )
                                } else {
                                    format!(
                                        "Only in A • {name} ({}) = {}",
                                        item.id,
                                        if item.desired { "ON" } else { "OFF" }
                                    )
                                };
                                rtl::small(ui, lang, &line, Palette::ACCENT_CYAN);
                            }
                            for item in &cmp.only_in_b {
                                let name = if lang == Language::Arabic {
                                    &item.name_ar
                                } else {
                                    &item.name_en
                                };
                                let line = if lang == Language::Arabic {
                                    format!(
                                        "في (ب) فقط • {name} ({}) = {}",
                                        item.id,
                                        if item.desired {
                                            "تفعيل"
                                        } else {
                                            "تعطيل"
                                        }
                                    )
                                } else {
                                    format!(
                                        "Only in B • {name} ({}) = {}",
                                        item.id,
                                        if item.desired { "ON" } else { "OFF" }
                                    )
                                };
                                rtl::small(ui, lang, &line, Palette::ACCENT_TEAL);
                            }
                        });
                    });
                }
            }
        });
    });
}

fn render_export_import_card(ui: &mut Ui, state: &mut OptimizerUiState, lang: Language) {
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Safe Data-Only Export & Import (Versioned JSON)",
                        "التصدير والاستيراد الآمن للبيانات فقط (JSON بإصدار محدد)",
                    ),
                    Palette::ACCENT_CYAN,
                );
                rtl::pill(
                    ui,
                    lang,
                    SeverityTone::Ok,
                    tr_logical(lang, "ZERO PII • ZERO EXECUTION", "صفر بيانات شخصية • صفر تنفيذ"),
                );
            });
            ui.add_space(4.0);
            rtl::small(
                ui,
                lang,
                tr_logical(
                    lang,
                    "Exports contain ONLY schema/catalog version, profile metadata, and allowlisted tweak IDs (never hostnames, usernames, credentials, DPAPI keys, or recovery journals). Imports strictly reject commands, scripts, executables, arbitrary registry paths, duplicates, unsupported versions, and files > 128 KiB.",
                    "يحتوي التصدير فقط على رقم الإصدار وبيانات الملف ومعرّفات التحسينات المعتمدة (ولا يتضمن أبداً اسم الجهاز أو المستخدم أو كلمات المرور أو مفاتيح DPAPI أو سجلات الاسترداد). يرفض الاستيراد بصرامة الأوامر والسكربتات والملفات التنفيذية ومسارات السجل العشوائية والتكرار والإصدارات غير المدعومة والملفات الأكبر من 128 كيلوبايت.",
                ),
                Palette::TEXT_SECONDARY,
            );
            ui.add_space(8.0);

            let use_two_cols = ui.available_width() >= 900.0;
            if use_two_cols {
                ui.columns(2, |cols| {
                    if lang == Language::Arabic {
                        render_import_panel(&mut cols[0], state, lang);
                        render_export_panel(&mut cols[1], state, lang);
                    } else {
                        render_export_panel(&mut cols[0], state, lang);
                        render_import_panel(&mut cols[1], state, lang);
                    }
                });
            } else {
                render_export_panel(ui, state, lang);
                ui.add_space(8.0);
                render_import_panel(ui, state, lang);
            }

            // Mandatory Explicit User Review Gate for Pending Import
            if let Some(review) = state.profiles.pending_import_review.clone() {
                ui.add_space(10.0);
                card_frame()
                    .fill(Color32::from_rgb(16, 32, 46))
                    .stroke(egui::Stroke::new(1.4, Palette::ACCENT_CYAN))
                    .show(ui, |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            rtl::row_wrapped(ui, lang, |ui| {
                                rtl::pill(
                                    ui,
                                    lang,
                                    SeverityTone::Info,
                                    tr_logical(lang, "IMPORT REVIEW REQUIRED", "مراجعة الاستيراد مطلوبة"),
                                );
                                rtl::strong(
                                    ui,
                                    lang,
                                    &review.document.profile_name,
                                    Palette::TEXT_PRIMARY,
                                );
                            });
                            let digest_short: String = review.content_sha256.chars().take(16).collect();
                            let meta_txt = if lang == Language::Arabic {
                                format!(
                                    "المخطط v{} • الفهرس v{} • {} خيار • SHA-256: {}...",
                                    review.document.schema_version,
                                    review.document.catalog_version,
                                    review.document.entries.len(),
                                    digest_short
                                )
                            } else {
                                format!(
                                    "Schema v{} • Catalog v{} • {} entry(s) • SHA-256: {}...",
                                    review.document.schema_version,
                                    review.document.catalog_version,
                                    review.document.entries.len(),
                                    digest_short
                                )
                            };
                            rtl::small(ui, lang, &meta_txt, Palette::TEXT_MUTED);
                            ui.add_space(4.0);

                            render_compatibility_summary_pills(ui, &review.compatibility, lang);

                            if review.name_collision {
                                ui.add_space(4.0);
                                rtl::small(
                                    ui,
                                    lang,
                                    tr_logical(
                                        lang,
                                        "Name collision detected: existing profiles are NEVER silently overwritten. Choose a unique name below.",
                                        "تم رصد تطابق في الاسم: لا يتم أبداً استبدال ملف موجود بصمت. اختر اسماً فريداً أدناه.",
                                    ),
                                    Palette::ACCENT_AMBER,
                                );
                            }

                            ui.add_space(6.0);
                            let chosen_hint = rtl::visual_str(
                                lang,
                                tr_logical(lang, "Name to save imported profile under", "الاسم الذي سيُحفظ به الملف المستورد"),
                            );
                            ui.add(
                                TextEdit::singleline(&mut state.profiles.import_chosen_name)
                                    .desired_width(340.0)
                                    .hint_text(chosen_hint.as_str()),
                            );

                            if review.compatibility.protected_count > 0
                                || review.compatibility.informational_count > 0
                            {
                                ui.add_space(4.0);
                                rtl::checkbox(
                                    ui,
                                    lang,
                                    &mut state.profiles.import_strip_readonly,
                                    tr_logical(
                                        lang,
                                        "Exclude Protected & Informational (read-only) items on import",
                                        "استبعاد العناصر المحمية والمعلوماتية (للقراءة فقط) عند الاستيراد",
                                    ),
                                );
                            }

                            ui.add_space(6.0);
                            let import_recovery_unlocked = state.can_mutate_tweaks_in_ui();
                            let import_lock_reason = recovery_lock_prompt_logical(lang);
                            rtl::row_wrapped(ui, lang, |ui| {
                                let mut commit_and_open_preview: Option<bool> = None;
                                if rtl::button_styled(
                                    ui,
                                    lang,
                                    ButtonVariant::Primary,
                                    tr_logical(
                                        lang,
                                        "Confirm Import (No Auto-Apply)",
                                        "تأكيد الاستيراد (دون تطبيق تلقائي)",
                                    ),
                                    false,
                                    !state.profiles.import_chosen_name.trim().is_empty(),
                                    None,
                                    None,
                                )
                                .clicked()
                                {
                                    commit_and_open_preview = Some(false);
                                }
                                if rtl::button_styled(
                                    ui,
                                    lang,
                                    ButtonVariant::Secondary,
                                    tr_logical(
                                        lang,
                                        "Confirm Import & Open Dry Run",
                                        "تأكيد الاستيراد وفتح المعاينة الجافة",
                                    ),
                                    false,
                                    !state.profiles.import_chosen_name.trim().is_empty()
                                        && import_recovery_unlocked,
                                    None,
                                    if !import_recovery_unlocked {
                                        Some(import_lock_reason)
                                    } else {
                                        None
                                    },
                                )
                                .clicked()
                                {
                                    commit_and_open_preview = Some(true);
                                }
                                if rtl::button_styled(
                                    ui,
                                    lang,
                                    ButtonVariant::Destructive,
                                    tr_logical(lang, "Cancel Import", "إلغاء الاستيراد"),
                                    false,
                                    true,
                                    None,
                                    None,
                                )
                                .clicked()
                                {
                                    state.profiles.pending_import_review = None;
                                }

                                if let Some(open_preview) = commit_and_open_preview {
                                    let now = now_utc_string();
                                    let chosen = state.profiles.import_chosen_name.clone();
                                    let strip = state.profiles.import_strip_readonly;
                                    match state.profiles.library.commit_reviewed_import(
                                        &review,
                                        Some(&chosen),
                                        strip,
                                        &state.catalog,
                                        &now,
                                    ) {
                                        Ok(imported) => {
                                            let iname = imported.name.clone();
                                            let iid = imported.id.clone();
                                            state.profiles.selected_profile_id = Some(iid);
                                            state.profiles.edit_synced_id = None;
                                            state.profiles.pending_import_review = None;
                                            if state.profiles.persist_library() {
                                                let mut hr_en = String::new();
                                                let mut hr_ar = String::new();
                                                if open_preview && import_recovery_unlocked {
                                                    let (staged, skipped) =
                                                        stage_profile_safely_for_preview(
                                                            &imported, state,
                                                        );
                                                    state.sim_error = None;
                                                    state.sub_view = OptimizerSubView::Review;
                                                    if skipped > 0 {
                                                        hr_en = format!(
                                                            " ({staged} staged; {skipped} High-Risk item(s) omitted from preview)"
                                                        );
                                                        hr_ar = format!(
                                                            " (تم تجهيز {staged} واستبعاد {skipped} إعداداً عالي الخطورة من المعاينة)"
                                                        );
                                                    }
                                                }
                                                state.profiles.set_feedback(
                                                    SeverityTone::Ok,
                                                    format!(
                                                        "Imported profile '{iname}' after explicit review{hr_en} (never auto-applied)."
                                                    ),
                                                    format!(
                                                        "تم استيراد الملف «{iname}» بعد المراجعة الصريحة{hr_ar} (دون أي تطبيق تلقائي)."
                                                    ),
                                                );
                                            }
                                        }
                                        Err(e) => {
                                            let b = e.bilingual();
                                            state.profiles.set_feedback(
                                                SeverityTone::Critical,
                                                b.en.clone(),
                                                b.ar.clone(),
                                            );
                                        }
                                    }
                                }
                            });
                        });
                    });
            }
        });
    });
}

fn render_export_panel(ui: &mut Ui, state: &mut OptimizerUiState, lang: Language) {
    subcard_frame(false).show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::strong(
                ui,
                lang,
                tr_logical(lang, "Export Selected Profile", "تصدير الملف المحدد"),
                Palette::ACCENT_TEAL,
            );
            ui.add_space(4.0);
            let path_hint = rtl::visual_str(
                lang,
                tr_logical(
                    lang,
                    "Optional export .json file path (e.g. C:\\Temp\\profile.json)",
                    "مسار حفظ ملف JSON اختياري (مثل C:\\Temp\\profile.json)",
                ),
            );
            ui.add(
                TextEdit::singleline(&mut state.profiles.export_file_path)
                    .desired_width(f32::INFINITY)
                    .hint_text(path_hint.as_str()),
            );
            ui.add_space(4.0);
            let selected_prof = state
                .profiles
                .selected_profile_id
                .as_deref()
                .and_then(|id| state.profiles.library.get(id))
                .cloned();
            rtl::row_wrapped(ui, lang, |ui| {
                if rtl::button_styled(
                    ui,
                    lang,
                    ButtonVariant::Secondary,
                    tr_logical(lang, "Generate JSON Preview", "توليد معاينة JSON"),
                    false,
                    selected_prof.is_some(),
                    None,
                    None,
                )
                .clicked()
                {
                    if let Some(ref p) = selected_prof {
                        match export_profile_json(p, &state.catalog) {
                            Ok(json) => state.profiles.export_json_preview = json,
                            Err(e) => {
                                let b = e.bilingual();
                                state.profiles.set_feedback(
                                    SeverityTone::Critical,
                                    b.en.clone(),
                                    b.ar.clone(),
                                );
                            }
                        }
                    }
                }
                if rtl::button_styled(
                    ui,
                    lang,
                    ButtonVariant::Primary,
                    tr_logical(
                        lang,
                        "Save As... (Windows Dialog)",
                        "حفظ باسم... (نافذة ويندوز)",
                    ),
                    false,
                    selected_prof.is_some(),
                    Some(tr_logical(
                        lang,
                        "Open native Windows Save File dialog to export data-only JSON",
                        "فتح نافذة الحفظ الأصلية في ويندوز لتصدير ملف JSON الآمن",
                    )),
                    None,
                )
                .clicked()
                {
                    if let Some(ref p) = selected_prof {
                        let dialog = NativeWin32FileDialogProvider;
                        let title = tr_logical(
                            lang,
                            "Export PC Detective X Profile (JSON)",
                            "تصدير ملف إعدادات PC Detective X (JSON)",
                        );
                        state
                            .profiles
                            .export_with_dialog(&dialog, p, &state.catalog, title);
                    }
                }
                if rtl::button_styled(
                    ui,
                    lang,
                    ButtonVariant::Secondary,
                    tr_logical(lang, "Save Export File", "حفظ ملف التصدير"),
                    false,
                    selected_prof.is_some() && !state.profiles.export_file_path.trim().is_empty(),
                    None,
                    None,
                )
                .clicked()
                {
                    if let Some(ref p) = selected_prof {
                        let dest = PathBuf::from(state.profiles.export_file_path.trim());
                        match export_profile_to_path(p, &state.catalog, &dest) {
                            Ok(json) => {
                                state.profiles.export_json_preview = json;
                                state.profiles.set_feedback(
                                    SeverityTone::Ok,
                                    format!(
                                        "Exported data-only profile JSON atomically to '{}'.",
                                        dest.display()
                                    ),
                                    format!(
                                        "تم تصدير ملف JSON الآمن بشكل ذري إلى «{}».",
                                        dest.display()
                                    ),
                                );
                            }
                            Err(e) => {
                                let b = e.bilingual();
                                state.profiles.set_feedback(
                                    SeverityTone::Critical,
                                    b.en.clone(),
                                    b.ar.clone(),
                                );
                            }
                        }
                    }
                }
            });
            ui.add_space(4.0);
            let mut preview_ro = state.profiles.export_json_preview.clone();
            ui.add(
                TextEdit::multiline(&mut preview_ro)
                    .code_editor()
                    .desired_rows(6)
                    .desired_width(f32::INFINITY)
                    .interactive(true),
            );
        });
    });
}

fn render_import_panel(ui: &mut Ui, state: &mut OptimizerUiState, lang: Language) {
    subcard_frame(false).show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::strong(
                ui,
                lang,
                tr_logical(lang, "Import & Validate JSON Profile", "استيراد وفحص ملف JSON"),
                Palette::ACCENT_CYAN,
            );
            ui.add_space(4.0);
            let path_hint = rtl::visual_str(
                lang,
                tr_logical(lang, "Path to .json profile file to validate", "مسار ملف JSON المراد فحصه واستيراده"),
            );
            ui.add(
                TextEdit::singleline(&mut state.profiles.import_file_path)
                    .desired_width(f32::INFINITY)
                    .hint_text(path_hint.as_str()),
            );
            ui.add_space(4.0);
            rtl::row_wrapped(ui, lang, |ui| {
                if rtl::button_styled(
                    ui,
                    lang,
                    ButtonVariant::Primary,
                    tr_logical(
                        lang,
                        "Browse & Validate... (Windows Dialog)",
                        "تصفّح وفحص... (نافذة ويندوز)",
                    ),
                    false,
                    true,
                    Some(tr_logical(
                        lang,
                        "Open native Windows File Picker; strictly validates JSON and requires explicit review (never auto-applies)",
                        "فتح نافذة اختيار الملف الأصلية في ويندوز؛ يفحص JSON بصرامة ويتطلب مراجعة صريحة دون أي تطبيق تلقائي",
                    )),
                    None,
                )
                .clicked()
                {
                    let dialog = NativeWin32FileDialogProvider;
                    let title = tr_logical(
                        lang,
                        "Import PC Detective X Profile (JSON)",
                        "استيراد ملف إعدادات PC Detective X (JSON)",
                    );
                    state.profiles.import_with_dialog(
                        &dialog,
                        &state.catalog,
                        state.scan.as_ref(),
                        title,
                    );
                }
                if rtl::button_styled(
                    ui,
                    lang,
                    ButtonVariant::Secondary,
                    tr_logical(lang, "Load & Validate File", "قراءة وفحص الملف"),
                    false,
                    !state.profiles.import_file_path.trim().is_empty(),
                    None,
                    None,
                )
                .clicked()
                {
                    let src = PathBuf::from(state.profiles.import_file_path.trim());
                    match parse_and_validate_import_file(
                        &src,
                        &state.catalog,
                        state.scan.as_ref(),
                        &state.profiles.library,
                    ) {
                        Ok(review) => {
                            state.profiles.import_chosen_name = review.suggested_unique_name.clone();
                            state.profiles.import_strip_readonly =
                                review.compatibility.protected_count > 0
                                    || review.compatibility.informational_count > 0;
                            state.profiles.pending_import_review = Some(review);
                            state.profiles.set_feedback(
                                SeverityTone::Info,
                                "Import file passed security validation. Review compatibility details below before confirming.",
                                "اجتاز ملف الاستيراد الفحص الأمني. راجع تفاصيل التوافق أدناه قبل التأكيد.",
                            );
                        }
                        Err(e) => {
                            state.profiles.pending_import_review = None;
                            let b = e.bilingual();
                            state.profiles.set_feedback(SeverityTone::Critical, b.en.clone(), b.ar.clone());
                        }
                    }
                }
                if rtl::button_styled(
                    ui,
                    lang,
                    ButtonVariant::Primary,
                    tr_logical(lang, "Validate Pasted JSON", "فحص JSON الملصق"),
                    false,
                    !state.profiles.import_json_input.trim().is_empty(),
                    None,
                    None,
                )
                .clicked()
                {
                    let bytes = state.profiles.import_json_input.as_bytes();
                    match parse_and_validate_import_json(
                        bytes,
                        &state.catalog,
                        state.scan.as_ref(),
                        &state.profiles.library,
                    ) {
                        Ok(review) => {
                            state.profiles.import_chosen_name = review.suggested_unique_name.clone();
                            state.profiles.import_strip_readonly =
                                review.compatibility.protected_count > 0
                                    || review.compatibility.informational_count > 0;
                            state.profiles.pending_import_review = Some(review);
                            state.profiles.set_feedback(
                                SeverityTone::Info,
                                "Pasted JSON passed security validation. Review compatibility details below before confirming.",
                                "اجتاز نص JSON الفحص الأمني. راجع تفاصيل التوافق أدناه قبل التأكيد.",
                            );
                        }
                        Err(e) => {
                            state.profiles.pending_import_review = None;
                            let b = e.bilingual();
                            state.profiles.set_feedback(SeverityTone::Critical, b.en.clone(), b.ar.clone());
                        }
                    }
                }
            });
            ui.add_space(4.0);
            let json_hint = rtl::visual_str(
                lang,
                tr_logical(lang, "Or paste a data-only profile JSON here...", "أو الصق هنا نص JSON الخاص بملف الإعدادات..."),
            );
            ui.add(
                TextEdit::multiline(&mut state.profiles.import_json_input)
                    .code_editor()
                    .desired_rows(6)
                    .desired_width(f32::INFINITY)
                    .hint_text(json_hint.as_str()),
            );
        });
    });
}

#[cfg(test)]
mod simple_profile_tests {
    use super::*;
    use pcdx_optimizer::scan::{Observation, Reading, Status};

    #[test]
    fn simple_profile_roundtrip_review_and_conflict_leave_other_drafts_intact() {
        let dir = std::env::temp_dir().join(format!(
            "pcdx-profile-roundtrip-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap()
        ));
        let mut state = OptimizerUiState::new_with_data_dir(dir.clone());
        let mut draft = ProfileDraft {
            name: "Test profile".into(),
            ..Default::default()
        };
        draft.entries.insert("visual.animation".into(), true);
        let first = draft.save(&mut state.profiles, &state.catalog).unwrap();
        draft.id = Some(first.id.clone());
        draft.entries.insert("visual.animation".into(), false);
        let saved = draft.save(&mut state.profiles, &state.catalog).unwrap();
        let reopened = OptimizerProfilesUiState::load_from_dir(dir.clone(), &state.catalog);
        assert_eq!(
            reopened.library.get(&saved.id).unwrap().to_selection(),
            draft.entries
        );
        let known = |key: &str, val: bool| Observation {
            status: Status::Known,
            rows: vec![Reading {
                key: key.into(),
                detail: String::new(),
                enabled: Some(val),
            }],
        };
        state.scan = Some(Scan::from([
            ("os".into(), known("26300", true)),
            ("gaming".into(), known("gate", false)),
            ("animation".into(), known("MinAnimate", true)),
        ]));
        // Mandatory Recovery Gate must reject profile review while Step 1 is not ready.
        assert!(state
            .review_saved_profile(&saved, Language::English)
            .is_err());
        state.set_recovery_ready_for_test(true);
        assert!(state
            .review_saved_profile(&saved, Language::English)
            .is_ok());
        assert_eq!(state.selections, draft.entries);
        assert!(state
            .review_saved_profile(&saved, Language::English)
            .is_err());
        assert_eq!(state.selections, draft.entries);
        state.selections.clear();
        let mut invalid = saved;
        invalid
            .entries
            .push(pcdx_optimizer::profiles::ProfileTweakEntry {
                id: "svc.windefend".into(),
                desired: false,
            });
        assert!(state
            .review_saved_profile(&invalid, Language::English)
            .is_err());
        assert!(state.selections.is_empty() && state.typed_selections.is_empty());
        draft.entries.remove("visual.animation");
        draft.entries.insert("gaming.mode".into(), true);
        let updated = draft.save(&mut state.profiles, &state.catalog).unwrap();
        assert!(!updated.to_selection().contains_key("visual.animation"));
        assert_eq!(updated.to_selection().get("gaming.mode"), Some(&true));

        // Duplicate -> Rename -> Delete -> Verify persistence across store reload
        let mut lib = state.profiles.library.clone();
        let copy = lib
            .duplicate(&updated.id, None, "2026-12-05T12:00:00Z")
            .unwrap();
        let renamed = lib
            .rename(
                &copy.id,
                "Competitive Low Latency",
                "My personal tweaks",
                "2026-12-05T12:01:00Z",
            )
            .unwrap();
        assert_eq!(renamed.name, "Competitive Low Latency");
        assert_eq!(renamed.description, "My personal tweaks");
        // Not Included settings remain absent after duplicate & rename (never coerced to OFF)
        assert!(!renamed.to_selection().contains_key("visual.animation"));
        state.profiles.store.save(&lib).unwrap();
        let reloaded = OptimizerProfilesUiState::load_from_dir(dir.clone(), &state.catalog);
        assert_eq!(
            reloaded.library.get(&copy.id).unwrap().name,
            "Competitive Low Latency"
        );

        let removed = lib.delete(&copy.id).unwrap();
        assert_eq!(removed.id, copy.id);
        state.profiles.store.save(&lib).unwrap();
        let after_delete = OptimizerProfilesUiState::load_from_dir(dir.clone(), &state.catalog);
        assert!(after_delete.library.get(&copy.id).is_none());
        assert!(after_delete.library.get(&updated.id).is_some());

        std::fs::remove_dir_all(dir).unwrap();
    }
}
