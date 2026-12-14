//! PC DETECTIVE X V7.0 (Phase 4C) — Bilingual Before & After Benchmark GUI.
//!
//! Reuses existing `GameSessionStore` `.pcdxs` summaries & records directly alongside
//! `crate::diagnostics::v7_benchmark` statistical comparison & A/A noise calibration.
//! Zero background polling; never fabricates benchmark results; never claims causality
//! from incomparable sessions or background process count.

use crate::collectors::TelemetryFrame;
use crate::diagnostics::v7_benchmark::{
    compare_benchmark_groups, detect_open_user_apps, evaluate_settled_idle_window,
    format_open_apps_summary, format_shareable_benchmark_summary, has_open_apps_context_mismatch,
    is_boot_strictly_later, is_lighter_idle_state, normalize_game_baseline_key,
    select_best_game_baselines, BenchmarkComparisonReport, BenchmarkLibraryState,
    BenchmarkRunSnapshot, BenchmarkStore, BenchmarkStoreWarning, BenchmarkVerdict,
    CaptureQualityTier, ConditionVerificationStatus, DetectedOpenApp, MetricOutcome,
    SavedBenchmarkComparison, SessionConditionAnnotations, ShareableBenchmarkHardware,
    ShareableBenchmarkInput, StatisticalConfidence, AUTO_IDLE_BOOT_SETTLE_SECS,
};
use crate::settings::Language;
use crate::ui::i18n::{tr, tr_logical};
use crate::ui::rtl;
use crate::ui::screens_optimizer::{
    format_utc_rfc3339_as_local, OptimizerHostContext, OptimizerUiState,
};
use crate::ui::theme::{card_frame, subcard_frame, ButtonVariant, Palette, SeverityTone};
use egui::{Color32, TextEdit, Ui};
use egui_plot::{Bar, BarChart, Plot};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BenchmarkViewTab {
    #[default]
    GameplayFps,
    SystemResources,
}

pub use crate::diagnostics::v7_benchmark::SystemResourceSnapshot;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum SeriesStage {
    Before,
    #[default]
    After,
    Rebooted,
    Restored,
}

impl SeriesStage {
    fn label(self, lang: Language) -> &'static str {
        match self {
            Self::Before => tr_logical(lang, "Before", "قبل التحسين"),
            Self::After => tr_logical(lang, "After", "بعد التحسين"),
            Self::Rebooted => tr_logical(lang, "After reboot", "بعد إعادة التشغيل"),
            Self::Restored => tr_logical(lang, "After rollback", "بعد الاستعادة"),
        }
    }

    fn existing(self, state: &BenchmarkLibraryState) -> Option<&SystemResourceSnapshot> {
        match self {
            Self::Before => state.system_before.as_ref(),
            Self::After => state.system_after.as_ref(),
            Self::Rebooted => state.system_rebooted.as_ref(),
            Self::Restored => state.system_restored.as_ref(),
        }
    }

    fn available(self, state: &BenchmarkLibraryState, boot: Option<&str>) -> bool {
        if self.existing(state).is_some() {
            return false;
        }
        match self {
            Self::Before => true,
            Self::After => state.system_before.is_some(),
            Self::Rebooted => is_boot_strictly_later(
                state
                    .system_after
                    .as_ref()
                    .and_then(|s| s.boot_utc.as_deref()),
                boot,
            ),
            Self::Restored => {
                state.system_after.is_some()
                    && !state.series_transactions.is_empty()
                    && state
                        .series_transactions
                        .is_subset(&state.restored_transactions)
            }
        }
    }
}

pub struct OptimizerBenchmarkUiState {
    stage: SeriesStage,
    workload: String,
    confirm_clear: bool,
    confirm_reset_auto: bool,
    hidden_chart_series: BTreeSet<String>,
    settling: Option<(SeriesStage, std::time::Instant)>,
    last_auto_idle_eval_ms: i64,
    pub auto_idle_paused_for_gaming: bool,
    pub(crate) baseline_selection_changed: bool,
    pub store: BenchmarkStore,
    pub library: BenchmarkLibraryState,
    pub store_warning: Option<BenchmarkStoreWarning>,
    pub active_tab: BenchmarkViewTab,
    pub selected_baseline_ids: BTreeSet<String>,
    pub selected_candidate_ids: BTreeSet<String>,
    /// Optional test-injected runs (strictly flagged `is_synthetic_fixture` when used in tests).
    pub injected_runs_for_test: Vec<BenchmarkRunSnapshot>,
    pub active_annotation_session_id: Option<String>,
    pub edit_game_version: String,
    pub edit_resolution: String,
    pub edit_graphics: String,
    pub edit_fps_cap: String,
    pub save_label_input: String,
    pub game_filter_query: String,
    pub last_feedback: Option<(SeverityTone, String, String)>,
}

impl OptimizerBenchmarkUiState {
    pub fn load_from_dir(data_dir: PathBuf) -> Self {
        let store = BenchmarkStore::new(data_dir);
        let (library, store_warning) = store.load();
        let selected_baseline_ids: BTreeSet<String> =
            library.baseline_session_ids.iter().cloned().collect();
        let initial_stage = if library.system_before.is_none() {
            SeriesStage::Before
        } else {
            SeriesStage::After
        };
        Self {
            stage: initial_stage,
            workload: library
                .system_before
                .as_ref()
                .map(|s| s.workload.clone())
                .unwrap_or_default(),
            confirm_clear: false,
            confirm_reset_auto: false,
            hidden_chart_series: BTreeSet::new(),
            settling: None,
            last_auto_idle_eval_ms: 0,
            auto_idle_paused_for_gaming: false,
            baseline_selection_changed: false,
            store,
            library,
            store_warning,
            active_tab: BenchmarkViewTab::GameplayFps,
            selected_baseline_ids,
            selected_candidate_ids: BTreeSet::new(),
            injected_runs_for_test: Vec::new(),
            active_annotation_session_id: None,
            edit_game_version: String::new(),
            edit_resolution: String::new(),
            edit_graphics: String::new(),
            edit_fps_cap: String::new(),
            save_label_input: String::new(),
            game_filter_query: String::new(),
            last_feedback: None,
        }
    }

    pub(super) fn record_transactions(&mut self, applied: Option<u64>, restored: &[u64]) {
        if (self.library.system_before.is_none() && self.library.auto_idle_before.is_none())
            || self.library.system_restored.is_some()
        {
            return;
        }
        let mut next = self.library.clone();
        let mut changed = applied.is_some_and(|id| id > 0 && next.series_transactions.insert(id));
        for id in restored {
            if next.series_transactions.contains(id) {
                changed |= next.restored_transactions.insert(*id);
            }
        }
        if changed {
            self.save_library(next);
        }
    }

    /// Evaluates lightweight read-only continuous "Best Idle State" tracking on existing telemetry
    /// frames. Strictly paused while any game/anti-cheat is active; rate-limited to <= 1 check/15s.
    #[allow(clippy::too_many_arguments)]
    pub fn observe_auto_idle_tick(
        &mut self,
        scan: Option<&pcdx_optimizer::scan::Scan>,
        scan_utc: Option<&str>,
        power_plan: Option<&str>,
        recent_frames: &[TelemetryFrame],
        game_active: bool,
        now_ms: i64,
        boot_uptime_secs: u64,
    ) -> bool {
        self.auto_idle_paused_for_gaming = game_active;
        if game_active {
            return false;
        }
        if self.last_auto_idle_eval_ms > 0
            && now_ms.saturating_sub(self.last_auto_idle_eval_ms) < 15_000
        {
            return false;
        }
        self.last_auto_idle_eval_ms = now_ms;

        let boot_settled = boot_uptime_secs >= AUTO_IDLE_BOOT_SETTLE_SECS;
        let samples: Vec<(i64, f32, f64)> = recent_frames
            .iter()
            .map(|f| {
                (
                    f.timestamp_unix_ms,
                    f.cpu_total_pct,
                    f.disk_total_read_mbps + f.disk_total_write_mbps,
                )
            })
            .collect();
        let Some((sample_count, sample_span_ms, cpu_pct, disk_io_mbps)) =
            evaluate_settled_idle_window(&samples, now_ms, boot_settled, game_active)
        else {
            return false;
        };

        let latest = recent_frames.last();
        let Ok(candidate) = build_auto_idle_snapshot(
            scan,
            scan_utc,
            power_plan,
            latest,
            sample_count,
            sample_span_ms,
            Some(cpu_pct),
            Some(disk_io_mbps),
            boot_uptime_secs,
        ) else {
            return false;
        };

        self.apply_auto_idle_candidate(candidate)
    }

    /// Captures a quick automatic pre-apply safety baseline right before the first `Apply Changes`
    /// if no Before baseline exists yet, ensuring users never lose their original idle baseline.
    pub fn capture_pre_apply_safety_baseline(
        &mut self,
        scan: Option<&pcdx_optimizer::scan::Scan>,
        scan_utc: Option<&str>,
        power_plan: Option<&str>,
        recent_frames: &[TelemetryFrame],
        boot_uptime_secs: u64,
    ) -> bool {
        if self.library.auto_idle_before.is_some() || self.library.system_before.is_some() {
            return false;
        }
        let now_ms = chrono::Utc::now().timestamp_millis();
        let (sample_count, sample_span_ms, cpu_pct, disk_io_mbps) = sample_window(
            recent_frames.iter().map(|f| {
                (
                    f.timestamp_unix_ms,
                    f.cpu_total_pct,
                    f.disk_total_read_mbps + f.disk_total_write_mbps,
                )
            }),
            now_ms,
        );
        let latest = recent_frames.last();
        let Ok(snapshot) = build_auto_idle_snapshot(
            scan,
            scan_utc,
            power_plan,
            latest,
            sample_count,
            sample_span_ms,
            cpu_pct.or_else(|| latest.map(|f| f.cpu_total_pct)),
            disk_io_mbps
                .or_else(|| latest.map(|f| f.disk_total_read_mbps + f.disk_total_write_mbps)),
            boot_uptime_secs,
        ) else {
            return false;
        };
        let mut next = self.library.clone();
        next.auto_idle_before = Some(snapshot);
        self.save_library(next);
        true
    }

    /// Applies an evaluated idle snapshot to either `auto_idle_before` (before tweaks) or
    /// `auto_idle_after_reboot` (strictly later boot after tweaks were applied) when lighter.
    pub fn apply_auto_idle_candidate(&mut self, candidate: SystemResourceSnapshot) -> bool {
        let has_active_tweaks = self
            .library
            .series_transactions
            .difference(&self.library.restored_transactions)
            .next()
            .is_some();

        if !has_active_tweaks {
            let should_update = self
                .library
                .auto_idle_before
                .as_ref()
                .is_none_or(|cur| is_lighter_idle_state(&candidate, cur));
            if should_update {
                let mut next = self.library.clone();
                next.auto_idle_before = Some(candidate);
                self.save_library(next);
                return true;
            }
            return false;
        }

        let prior_boot = self
            .library
            .system_after
            .as_ref()
            .and_then(|s| s.boot_utc.as_deref())
            .or_else(|| {
                self.library
                    .auto_idle_before
                    .as_ref()
                    .and_then(|s| s.boot_utc.as_deref())
            })
            .or_else(|| {
                self.library
                    .system_before
                    .as_ref()
                    .and_then(|s| s.boot_utc.as_deref())
            });
        // If the user explicitly reset Auto Baseline (clearing `auto_idle_before`) and no prior
        // boot baseline remains, capture a fresh settled baseline into `auto_idle_before` instead
        // of stalling Auto-Best-Idle permanently.
        if prior_boot.is_none() && self.library.auto_idle_before.is_none() {
            let mut next = self.library.clone();
            next.auto_idle_before = Some(candidate);
            self.save_library(next);
            return true;
        }
        if !is_boot_strictly_later(prior_boot, candidate.boot_utc.as_deref()) {
            return false;
        }
        let should_update = self
            .library
            .auto_idle_after_reboot
            .as_ref()
            .is_none_or(|cur| is_lighter_idle_state(&candidate, cur));
        if should_update {
            let mut next = self.library.clone();
            next.auto_idle_after_reboot = Some(candidate);
            self.save_library(next);
            return true;
        }
        false
    }

    /// Automatically selects & persists the highest-quality valid gameplay session per game as
    /// that game's baseline unless the user has manually overridden or cleared that game.
    pub fn sync_auto_best_game_baselines(&mut self, runs: &[BenchmarkRunSnapshot]) {
        let best_per_game = select_best_game_baselines(runs);
        let mut persist_needed = false;
        if self.library.auto_baseline_best_per_game != best_per_game {
            self.library.auto_baseline_best_per_game = best_per_game.clone();
            persist_needed = true;
        }
        for (game_key, best_sid) in &best_per_game {
            if self
                .library
                .manual_baseline_override_games
                .contains(game_key)
            {
                continue;
            }
            let game_already_has_selection = runs.iter().any(|r| {
                normalize_game_baseline_key(&r.conditions) == *game_key
                    && (self.selected_baseline_ids.contains(&r.session_id)
                        || self.selected_candidate_ids.contains(&r.session_id))
            });
            if !game_already_has_selection {
                self.selected_baseline_ids.insert(best_sid.clone());
                if !self.library.baseline_session_ids.contains(best_sid) {
                    self.library.baseline_session_ids.push(best_sid.clone());
                    persist_needed = true;
                }
            }
        }
        if persist_needed {
            let _ = self.store.save(&self.library);
        }
    }

    pub fn is_auto_selected_best_baseline(&self, run: &BenchmarkRunSnapshot) -> bool {
        let key = normalize_game_baseline_key(&run.conditions);
        !self.library.manual_baseline_override_games.contains(&key)
            && self.selected_baseline_ids.contains(&run.session_id)
            && self
                .library
                .auto_baseline_best_per_game
                .get(&key)
                .is_some_and(|sid| sid == &run.session_id)
    }

    fn save_library(&mut self, next: BenchmarkLibraryState) {
        match self.store.save(&next) {
            Ok(()) => self.library = next,
            Err(error) => {
                self.last_feedback = Some((
                    SeverityTone::Critical,
                    format!("Could not save the snapshots: {error}"),
                    format!("تعذّر حفظ لقطات المقارنة: {error}"),
                ))
            }
        }
    }

    pub fn persist(&mut self) -> bool {
        match self.store.save(&self.library) {
            Ok(()) => true,
            Err(e) => {
                self.last_feedback = Some((
                    SeverityTone::Critical,
                    format!("Failed to save benchmark history: {e}"),
                    format!("تعذّر حفظ سجل قياسات الأداء: {e}"),
                ));
                false
            }
        }
    }

    fn save_baseline_selection(&mut self) -> bool {
        let selected = self.selected_baseline_ids.iter().cloned().collect();
        let previous = std::mem::replace(&mut self.library.baseline_session_ids, selected);
        if self.persist() {
            self.baseline_selection_changed = true;
            true
        } else {
            self.library.baseline_session_ids = previous;
            false
        }
    }

    /// Collect available comparable runs from the live `GameSessionStore` (and any explicit test runs).
    pub fn collect_available_runs(
        &mut self,
        host: &OptimizerHostContext<'_>,
    ) -> Vec<BenchmarkRunSnapshot> {
        let mut runs = Vec::new();
        if let Some(store) = host.session_store {
            let summaries = store.list_summaries();
            for summary in summaries {
                let mut ann = self
                    .library
                    .annotations
                    .get(&summary.session_id)
                    .cloned()
                    .unwrap_or_default();
                if let Some(context) = &summary.optimizer_context {
                    ann.cpu_model = ann.cpu_model.or_else(|| context.cpu_model.clone());
                    ann.gpu_model = ann.gpu_model.or_else(|| context.gpu_model.clone());
                    ann.active_power_plan = ann.active_power_plan.or_else(|| {
                        context
                            .power_plan
                            .as_deref()
                            .and_then(crate::ui::screens_optimizer::readable_power_plan_name)
                            .map(str::to_owned)
                    });
                }
                runs.push(BenchmarkRunSnapshot::from_saved_summary(
                    summary, &ann, None, None,
                ));
            }
        }
        runs.extend(self.injected_runs_for_test.iter().cloned());
        runs
    }
}

fn verdict_badge(verdict: BenchmarkVerdict, lang: Language) -> (&'static str, SeverityTone) {
    match (verdict, lang) {
        (BenchmarkVerdict::MeasurableImprovement, Language::English) => {
            ("Measurable Improvement", SeverityTone::Ok)
        }
        (BenchmarkVerdict::MeasurableImprovement, Language::Arabic) => {
            ("تحسّن قابل للقياس", SeverityTone::Ok)
        }
        (BenchmarkVerdict::MeasurableRegression, Language::English) => {
            ("Measurable Regression", SeverityTone::Critical)
        }
        (BenchmarkVerdict::MeasurableRegression, Language::Arabic) => {
            ("تراجع قابل للقياس", SeverityTone::Critical)
        }
        (BenchmarkVerdict::NoMeaningfulDifference, Language::English) => {
            ("No Meaningful Difference", SeverityTone::Info)
        }
        (BenchmarkVerdict::NoMeaningfulDifference, Language::Arabic) => {
            ("لا يوجد فرق ذو دلالة", SeverityTone::Info)
        }
        (BenchmarkVerdict::InsufficientEvidence, Language::English) => {
            ("Insufficient Evidence", SeverityTone::Warn)
        }
        (BenchmarkVerdict::InsufficientEvidence, Language::Arabic) => {
            ("أدلة غير كافية", SeverityTone::Warn)
        }
        (BenchmarkVerdict::InvalidComparison, Language::English) => {
            ("Invalid Comparison", SeverityTone::Critical)
        }
        (BenchmarkVerdict::InvalidComparison, Language::Arabic) => {
            ("مقارنة غير صالحة", SeverityTone::Critical)
        }
    }
}

fn outcome_badge(outcome: MetricOutcome, lang: Language) -> (&'static str, SeverityTone) {
    match (outcome, lang) {
        (MetricOutcome::Improved, Language::English) => ("Improved", SeverityTone::Ok),
        (MetricOutcome::Improved, Language::Arabic) => ("تحسّن", SeverityTone::Ok),
        (MetricOutcome::Regressed, Language::English) => ("Regressed", SeverityTone::Critical),
        (MetricOutcome::Regressed, Language::Arabic) => ("تراجع", SeverityTone::Critical),
        (MetricOutcome::WithinNoise, Language::English) => ("Within Noise", SeverityTone::Neutral),
        (MetricOutcome::WithinNoise, Language::Arabic) => ("ضمن الضجيج", SeverityTone::Neutral),
        (MetricOutcome::InsufficientSamples, Language::English) => {
            ("Insufficient Samples", SeverityTone::Warn)
        }
        (MetricOutcome::InsufficientSamples, Language::Arabic) => {
            ("عينات غير كافية", SeverityTone::Warn)
        }
        (MetricOutcome::Contextual, Language::English) => ("Contextual Only", SeverityTone::Info),
        (MetricOutcome::Contextual, Language::Arabic) => ("سياقي فقط", SeverityTone::Info),
        (MetricOutcome::Unavailable, Language::English) => ("Unavailable", SeverityTone::Neutral),
        (MetricOutcome::Unavailable, Language::Arabic) => ("غير متاح", SeverityTone::Neutral),
    }
}

fn capture_quality_label(tier: CaptureQualityTier, lang: Language) -> &'static str {
    match (tier, lang) {
        (CaptureQualityTier::High, Language::English) => "High Quality",
        (CaptureQualityTier::High, Language::Arabic) => "جودة عالية",
        (CaptureQualityTier::Moderate, Language::English) => "Moderate Quality",
        (CaptureQualityTier::Moderate, Language::Arabic) => "جودة متوسطة",
        (CaptureQualityTier::Low, Language::English) => "Low Quality",
        (CaptureQualityTier::Low, Language::Arabic) => "جودة منخفضة",
        (CaptureQualityTier::Insufficient, Language::English) => "Insufficient Samples",
        (CaptureQualityTier::Insufficient, Language::Arabic) => "عينات غير كافية",
    }
}

pub fn render_benchmark_subview(
    ui: &mut Ui,
    state: &mut OptimizerUiState,
    lang: Language,
    host: &OptimizerHostContext<'_>,
) {
    let runs = state.benchmark.collect_available_runs(host);
    state.benchmark.sync_auto_best_game_baselines(&runs);
    let run_map: BTreeMap<String, BenchmarkRunSnapshot> = runs
        .iter()
        .map(|r| (r.session_id.clone(), r.clone()))
        .collect();

    // 0. Mode Switcher (Gameplay FPS via PresentMon vs System Resources) + Honesty Card
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    tr_logical(lang, "Before & After Comparison", "مقارنة الأداء قبل وبعد"),
                    Palette::ACCENT_PURPLE_SOFT,
                );
                if rtl::segmented_option(
                    ui,
                    lang,
                    tr_logical(lang, "Gameplay FPS (PresentMon)", "أداء الألعاب FPS (PresentMon)"),
                    state.benchmark.active_tab == BenchmarkViewTab::GameplayFps,
                    true,
                    Some(tr_logical(
                        lang,
                        "Compare real recorded PresentMon game sessions (Avg FPS, 1% Low, 0.1% Low, frame times).",
                        "مقارنة جلسات PresentMon الفعلية للألعاب (متوسط الإطارات، أدنى 1%، أدنى 0.1%، وزمن الإطار).",
                    )),
                    None,
                )
                .clicked()
                {
                    state.benchmark.active_tab = BenchmarkViewTab::GameplayFps;
                }
                if rtl::segmented_option(
                    ui,
                    lang,
                    tr_logical(lang, "System Resources", "موارد النظام"),
                    state.benchmark.active_tab == BenchmarkViewTab::SystemResources,
                    true,
                    Some(tr_logical(
                        lang,
                        "Compare real Windows overhead (processes, threads, handles, services, RAM, CPU, disk) — separate from gameplay FPS.",
                        "مقارنة حمل ويندوز الفعلي (العمليات، الخيوط، المقابض، الخدمات، الذاكرة، المعالج، القرص) بشكل منفصل عن FPS.",
                    )),
                    None,
                )
                .clicked()
                {
                    state.benchmark.active_tab = BenchmarkViewTab::SystemResources;
                }
                if rtl::button_styled_with_min_width(
                    ui,
                    lang,
                    ButtonVariant::Primary,
                    tr_logical(
                        lang,
                        "Copy Benchmark Summary",
                        "نسخ ملخص الأداء",
                    ),
                    false,
                    true,
                    Some(tr_logical(
                        lang,
                        "Copy a clean Markdown summary of hardware, Before vs. After system resources, and FPS metrics for GitHub, Reddit, or Discord.",
                        "نسخ ملخص منسق بصيغة Markdown لمواصفات الجهاز وموارد النظام وأداء الإطارات قبل وبعد للمشاركة على GitHub أو Reddit أو Discord.",
                    )),
                    None,
                    Some(176.0),
                )
                .clicked()
                {
                    let summary_md = build_current_shareable_summary(state, host, &run_map, lang);
                    ui.ctx().copy_text(summary_md);
                    state.benchmark.last_feedback = Some((
                        SeverityTone::Ok,
                        "Copied shareable Markdown benchmark summary to clipboard.".to_owned(),
                        "تم نسخ ملخص الأداء بصيغة Markdown إلى الحافظة بنجاح.".to_owned(),
                    ));
                }
                if rtl::button_styled_with_min_width(
                    ui,
                    lang,
                    ButtonVariant::Secondary,
                    tr_logical(
                        lang,
                        "Export Summary (.md)",
                        "تصدير الملخص (.md)",
                    ),
                    false,
                    true,
                    Some(tr_logical(
                        lang,
                        "Save the shareable Before & After Markdown summary to your local reports folder.",
                        "حفظ ملخص المقارنة بصيغة Markdown في مجلد التقارير المحلي.",
                    )),
                    None,
                    Some(152.0),
                )
                .clicked()
                {
                    let summary_md = build_current_shareable_summary(state, host, &run_map, lang);
                    let reports_dir = crate::settings::app_data_directory().join("reports");
                    let ts = chrono::Utc::now().format("%Y%m%d_%H%M%S");
                    let file_path = reports_dir.join(format!("pcdx_benchmark_summary_{ts}.md"));
                    match std::fs::create_dir_all(&reports_dir)
                        .and_then(|_| std::fs::write(&file_path, summary_md))
                    {
                        Ok(()) => {
                            let disp = file_path.display().to_string();
                            state.benchmark.last_feedback = Some((
                                SeverityTone::Ok,
                                format!("Exported benchmark summary to {disp}"),
                                format!("تم تصدير ملخص الأداء إلى {disp}"),
                            ));
                        }
                        Err(e) => {
                            state.benchmark.last_feedback = Some((
                                SeverityTone::Critical,
                                format!("Failed to export summary: {e}"),
                                format!("تعذّر تصدير الملخص: {e}"),
                            ));
                        }
                    }
                }
            });
            ui.add_space(5.0);
            let note = match state.benchmark.active_tab {
                BenchmarkViewTab::GameplayFps => tr_logical(
                    lang,
                    "Reuses your recorded PresentMon 2.6.0 game sessions and canonical FPS/frame-time math. Select 1+ Baseline (Before) runs and 1+ Candidate (After) runs. Missing conditions are disclosed honestly; reducing process count is strictly contextual and never claims FPS improvement.",
                    "يعيد استخدام جلسات PresentMon 2.6.0 المسجّلة ومعادلات الإطارات المعتمدة. اختر جلسة أساس (قبل) أو أكثر وجلسة مقارنة (بعد) أو أكثر. تُعرض البيانات الناقصة بوضوح، وعدد عمليات الخلفية مؤشر سياقي فقط لا يثبت تحسّن FPS.",
                ),
                BenchmarkViewTab::SystemResources => tr_logical(
                    lang,
                    "Measures Windows background overhead (processes, threads, handles, running services, RAM, CPU, and disk activity) before and after optimizations. System resource changes are strictly separate from gameplay FPS — never fabricated.",
                    "يقيس حمل ويندوز في الخلفية (العمليات، الخيوط، المقابض، الخدمات النشطة، الذاكرة، المعالج، ونشاط القرص) قبل وبعد التحسينات. تغييرات موارد النظام منفصلة تماماً عن إطارات اللعب FPS ولا يتم اختلاق أي أرقام.",
                ),
            };
            rtl::label_colored(ui, lang, note, Palette::TEXT_SECONDARY);
        });
    });

    if let Some(ref warn) = state.benchmark.store_warning.clone() {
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

    if let Some((tone, ref en, ref ar)) = state.benchmark.last_feedback.clone() {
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

    if state.benchmark.active_tab == BenchmarkViewTab::SystemResources {
        ui.add_space(8.0);
        render_system_resource_comparison(ui, state, lang, host);
        return;
    }

    ui.add_space(8.0);

    // 1. Session Picker & Baseline Controls
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Select Baseline (Before) & Candidate (After) Sessions",
                        "اختيار جلسات الأساس (قبل) وجلسات المقارنة (بعد)",
                    ),
                    Palette::ACCENT_TEAL,
                );
                let cnt_lbl = if lang == Language::Arabic {
                    format!("الجلسات المتاحة: {}", runs.len())
                } else {
                    format!("Available Sessions: {}", runs.len())
                };
                rtl::pill(ui, lang, SeverityTone::Neutral, &cnt_lbl);
                if !runs.is_empty() {
                    let filter_hint = rtl::visual_str(
                        lang,
                        tr_logical(lang, "Filter by game name...", "تصفية حسب اللعبة..."),
                    );
                    ui.add(
                        TextEdit::singleline(&mut state.benchmark.game_filter_query)
                            .id(egui::Id::new("pcdx_search_benchmark"))
                            .desired_width(170.0)
                            .hint_text(filter_hint.as_str()),
                    );
                    if !state.benchmark.game_filter_query.is_empty()
                        && rtl::button_styled_with_min_width(
                            ui,
                            lang,
                            ButtonVariant::Secondary,
                            "×",
                            false,
                            true,
                            Some(tr_logical(lang, "Clear filter", "مسح التصفية")),
                            None,
                            Some(28.0),
                        )
                        .clicked()
                    {
                        state.benchmark.game_filter_query.clear();
                    }
                }
                if rtl::button_styled(
                    ui,
                    lang,
                    ButtonVariant::Primary,
                    tr_logical(lang, "Save Baseline Selection", "حفظ جلسات الأساس"),
                    false,
                    !state.benchmark.selected_baseline_ids.is_empty()
                        || !state.benchmark.library.baseline_session_ids.is_empty(),
                    None,
                    None,
                )
                .clicked()
                    && state.benchmark.save_baseline_selection()
                {
                    let n = state.benchmark.selected_baseline_ids.len();
                    state.benchmark.last_feedback = Some((
                        SeverityTone::Ok,
                        format!("Saved {n} baseline session(s) to local benchmark store."),
                        format!("تم حفظ {n} جلسة أساس في سجل القياسات المحلي."),
                    ));
                }
                if rtl::button_styled(
                    ui,
                    lang,
                    ButtonVariant::Secondary,
                    tr_logical(lang, "Clear Selection", "مسح الاختيار"),
                    false,
                    !state.benchmark.selected_baseline_ids.is_empty()
                        || !state.benchmark.selected_candidate_ids.is_empty(),
                    None,
                    None,
                )
                .clicked()
                {
                    for run in &runs {
                        let gk = normalize_game_baseline_key(&run.conditions);
                        if !gk.is_empty() {
                            state.benchmark.library.manual_baseline_override_games.insert(gk);
                        }
                    }
                    state.benchmark.selected_baseline_ids.clear();
                    state.benchmark.selected_candidate_ids.clear();
                }
            });

            ui.add_space(6.0);

            if runs.is_empty() {
                subcard_frame(false).show(ui, |ui| {
                    rtl::card_scope(ui, lang, |ui| {
                        rtl::strong(
                            ui,
                            lang,
                            tr_logical(
                                lang,
                                "No recorded game sessions found yet (zero synthetic results fabricated).",
                                "لا توجد جلسات ألعاب مسجّلة بعد (لا يتم اختلاق أي نتائج اصطناعية).",
                            ),
                            Palette::ACCENT_AMBER,
                        );
                        rtl::small(
                            ui,
                            lang,
                            tr_logical(
                                lang,
                                "Record matched gameplay sessions in Detective -> Games & FPS (PresentMon 2.6.0), then return here to save a Baseline (Before) and compare subsequent sessions (After).",
                                "سجّل جلسات لعب متطابقة من المحقق ← أداء الألعاب وFPS عبر PresentMon 2.6.0، ثم عد إلى هنا لحفظ جلسة الأساس (قبل) ومقارنتها بالجلسات اللاحقة (بعد).",
                            ),
                            Palette::TEXT_SECONDARY,
                        );
                    });
                });
            } else {
                let filter_q = state.benchmark.game_filter_query.trim().to_ascii_lowercase();
                for run in &runs {
                    let friendly = crate::ui::app_names::resolve_friendly_app_name(
                        run.conditions.executable.as_deref(),
                        &run.conditions.game_name,
                    );
                    if !filter_q.is_empty()
                        && !run.conditions.game_name.to_ascii_lowercase().contains(&filter_q)
                        && !friendly.display_name.to_ascii_lowercase().contains(&filter_q)
                    {
                        continue;
                    }
                    let in_base = state.benchmark.selected_baseline_ids.contains(&run.session_id);
                    let in_cand = state
                        .benchmark
                        .selected_candidate_ids
                        .contains(&run.session_id);
                    let is_auto_best = state.benchmark.is_auto_selected_best_baseline(run);
                    subcard_frame(in_base || in_cand).show(ui, |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            rtl::row_wrapped(ui, lang, |ui| {
                                crate::ui::icons::draw_process_icon(
                                    ui,
                                    run.conditions.executable.as_deref(),
                                    &run.conditions.game_name,
                                    true,
                                    22.0,
                                );
                                crate::ui::app_names::render_friendly_name_stacked(
                                    ui,
                                    lang,
                                    &friendly,
                                    Palette::TEXT_PRIMARY,
                                );
                                if is_auto_best {
                                    rtl::pill(
                                        ui,
                                        lang,
                                        SeverityTone::Ok,
                                        tr_logical(
                                            lang,
                                            "Auto-Selected Best Baseline",
                                            "تم اختيار أفضل جلسة أساس تلقائياً",
                                        ),
                                    );
                                }
                                if run.conditions.is_synthetic_fixture {
                                    rtl::pill(
                                        ui,
                                        lang,
                                        SeverityTone::Warn,
                                        tr_logical(lang, "SYNTHETIC FIXTURE", "عينة اختبار اصطناعية"),
                                    );
                                }
                                let fps_lbl = match (run.avg_fps, run.low_1_pct_fps) {
                                    (Some(a), Some(l1)) => if lang == Language::Arabic {
                                        format!(
            "المتوسط: {} • أدنى {}: {}",
            crate::ui::i18n::isolate_ltr(&format!("{a:.1} FPS")),
            crate::ui::i18n::isolate_ltr("1%"),
            crate::ui::i18n::isolate_ltr(&format!("{l1:.1} FPS")),
        )
                                    } else {
                                        format!("Avg {a:.1} FPS • 1% Low {l1:.1}")
                                    },
                                    (Some(a), None) => if lang == Language::Arabic {
                                        format!("المتوسط {a:.1} FPS")
                                    } else {
                                        format!("Avg {a:.1} FPS")
                                    },
                                    _ => tr_logical(lang, "No FPS data", "بلا بيانات إطارات").to_string(),
                                };
                                rtl::pill(ui, lang, SeverityTone::Info, &fps_lbl);
                                if let Some(plan) = run
                                    .conditions
                                    .active_power_plan
                                    .as_deref()
                                    .and_then(crate::ui::screens_optimizer::readable_power_plan_name)
                                {
                                    rtl::pill(ui, lang, SeverityTone::Neutral, plan);
                                }
                                let quality_lbl =
                                    capture_quality_label(run.conditions.capture_quality, lang);
                                let meta = if lang == Language::Arabic {
                                    format!(
                                        "{} إطار • {:.0} ث • {}",
                                        run.conditions.sample_count,
                                        run.conditions.capture_duration_s,
                                        quality_lbl
                                    )
                                } else {
                                    format!(
                                        "{} frames • {:.0}s • {}",
                                        run.conditions.sample_count,
                                        run.conditions.capture_duration_s,
                                        quality_lbl
                                    )
                                };
                                rtl::small(ui, lang, &meta, Palette::TEXT_MUTED);
                            });
                            ui.add_space(4.0);
                            rtl::row_wrapped(ui, lang, |ui| {
                                if rtl::button_styled(
                                    ui,
                                    lang,
                                    ButtonVariant::Secondary,
                                    if in_base {
                                        tr_logical(lang, "✓ Baseline (Before)", "✓ أساس (قبل)")
                                    } else {
                                        tr_logical(lang, "Set Baseline (Before)", "تعيين كأساس (قبل)")
                                    },
                                    in_base,
                                    true,
                                    None,
                                    None,
                                )
                                .clicked()
                                {
                                    let gk = normalize_game_baseline_key(&run.conditions);
                                    if !gk.is_empty() {
                                        state
                                            .benchmark
                                            .library
                                            .manual_baseline_override_games
                                            .insert(gk);
                                    }
                                    if in_base {
                                        state.benchmark.selected_baseline_ids.remove(&run.session_id);
                                    } else {
                                        state.benchmark.selected_candidate_ids.remove(&run.session_id);
                                        state
                                            .benchmark
                                            .selected_baseline_ids
                                            .insert(run.session_id.clone());
                                    }
                                }
                                if rtl::button_styled(
                                    ui,
                                    lang,
                                    ButtonVariant::Secondary,
                                    if in_cand {
                                        tr_logical(lang, "✓ Candidate (After)", "✓ مقارنة (بعد)")
                                    } else {
                                        tr_logical(lang, "Set Candidate (After)", "تعيين للمقارنة (بعد)")
                                    },
                                    in_cand,
                                    true,
                                    None,
                                    None,
                                )
                                .clicked()
                                {
                                    if in_cand {
                                        state
                                            .benchmark
                                            .selected_candidate_ids
                                            .remove(&run.session_id);
                                    } else {
                                        state.benchmark.selected_baseline_ids.remove(&run.session_id);
                                        state
                                            .benchmark
                                            .selected_candidate_ids
                                            .insert(run.session_id.clone());
                                    }
                                }
                                if rtl::button_styled(
                                    ui,
                                    lang,
                                    ButtonVariant::Secondary,
                                    tr_logical(lang, "Annotate Conditions", "توثيق ظروف القياس"),
                                    state.benchmark.active_annotation_session_id.as_deref()
                                        == Some(&run.session_id),
                                    true,
                                    None,
                                    None,
                                )
                                .clicked()
                                {
                                    let ann = state
                                        .benchmark
                                        .library
                                        .annotations
                                        .get(&run.session_id)
                                        .cloned()
                                        .unwrap_or_default();
                                    state.benchmark.edit_game_version =
                                        ann.game_version.unwrap_or_default();
                                    state.benchmark.edit_resolution =
                                        ann.resolution.unwrap_or_default();
                                    state.benchmark.edit_graphics =
                                        ann.graphics_settings.unwrap_or_default();
                                    state.benchmark.edit_fps_cap =
                                        ann.fps_cap.map(|v| v.to_string()).unwrap_or_default();
                                    state.benchmark.active_annotation_session_id =
                                        Some(run.session_id.clone());
                                }
                            });
                        });
                    });
                    ui.add_space(4.0);
                }

                // Optional per-session metadata annotation editor
                if let Some(ref sid) = state.benchmark.active_annotation_session_id.clone() {
                    ui.add_space(4.0);
                    subcard_frame(true).show(ui, |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            let hdr = if lang == Language::Arabic {
                                format!("توثيق ظروف الجلسة ({sid}) — الحقول الفارغة تبقى غير موثّقة بصدق")
                            } else {
                                format!("Annotate Session Conditions ({sid}) — empty fields stay honestly unverified")
                            };
                            rtl::strong(ui, lang, &hdr, Palette::ACCENT_CYAN);
                            ui.add_space(4.0);
                            rtl::row_wrapped(ui, lang, |ui| {
                                let h1 = rtl::visual_str(lang, tr_logical(lang, "Resolution (e.g. 2560x1440)", "الدقة (مثل 2560x1440)"));
                                ui.add(TextEdit::singleline(&mut state.benchmark.edit_resolution).desired_width(170.0).hint_text(h1.as_str()));
                                let h2 = rtl::visual_str(lang, tr_logical(lang, "Graphics Preset (e.g. Low)", "إعدادات الرسوميات"));
                                ui.add(TextEdit::singleline(&mut state.benchmark.edit_graphics).desired_width(170.0).hint_text(h2.as_str()));
                                let h3 = rtl::visual_str(lang, tr_logical(lang, "FPS Cap (e.g. 240)", "حد الإطارات (FPS Cap)"));
                                ui.add(TextEdit::singleline(&mut state.benchmark.edit_fps_cap).desired_width(130.0).hint_text(h3.as_str()));
                                let h4 = rtl::visual_str(lang, tr_logical(lang, "Game Version", "إصدار اللعبة"));
                                ui.add(TextEdit::singleline(&mut state.benchmark.edit_game_version).desired_width(140.0).hint_text(h4.as_str()));
                            });
                            ui.add_space(4.0);
                            rtl::row_wrapped(ui, lang, |ui| {
                                if rtl::button_styled(
                                    ui,
                                    lang,
                                    ButtonVariant::Primary,
                                    tr_logical(lang, "Save Annotations", "حفظ التوثيق"),
                                    false,
                                    true,
                                    None,
                                    None,
                                )
                                .clicked()
                                {
                                    let opt_trim = |s: &str| {
                                        let t = s.trim();
                                        (!t.is_empty()).then(|| t.to_string())
                                    };
                                    let raw_cap = state.benchmark.edit_fps_cap.trim();
                                    let parsed_cap: Result<Option<u32>, ()> = if raw_cap.is_empty()
                                    {
                                        Ok(None)
                                    } else {
                                        raw_cap
                                            .parse::<u32>()
                                            .ok()
                                            .filter(|&v| (1..=2000).contains(&v))
                                            .map(Some)
                                            .ok_or(())
                                    };
                                    match parsed_cap {
                                        Ok(fps_cap) => {
                                            let ann = SessionConditionAnnotations {
                                                game_version: opt_trim(
                                                    &state.benchmark.edit_game_version,
                                                ),
                                                resolution: opt_trim(
                                                    &state.benchmark.edit_resolution,
                                                ),
                                                graphics_settings: opt_trim(
                                                    &state.benchmark.edit_graphics,
                                                ),
                                                fps_cap,
                                                ..Default::default()
                                            };
                                            state
                                                .benchmark
                                                .library
                                                .annotations
                                                .insert(sid.clone(), ann);
                                            if state.benchmark.persist() {
                                                state.benchmark.last_feedback = Some((
                                                    SeverityTone::Ok,
                                                    format!(
                                                        "Saved session condition annotations for '{sid}'."
                                                    ),
                                                    format!(
                                                        "تم حفظ توثيق ظروف الجلسة «{sid}»."
                                                    ),
                                                ));
                                            }
                                            state.benchmark.active_annotation_session_id = None;
                                        }
                                        Err(()) => {
                                            state.benchmark.last_feedback = Some((
                                                SeverityTone::Warn,
                                                "Invalid FPS Cap: enter a whole number between 1 and 2000 (or leave empty).".into(),
                                                "حد إطارات غير صالح: أدخل رقماً صحيحاً بين 1 و2000 (أو اتركه فارغاً).".into(),
                                            ));
                                        }
                                    }
                                }
                                if rtl::button_styled(
                                    ui,
                                    lang,
                                    ButtonVariant::Secondary,
                                    tr_logical(lang, "Close", "إغلاق"),
                                    false,
                                    true,
                                    None,
                                    None,
                                )
                                .clicked()
                                {
                                    state.benchmark.active_annotation_session_id = None;
                                }
                            });
                        });
                    });
                }
            }
        });
    });

    // 2. Live Comparison Result + Charts + Metric Table
    let base_runs: Vec<BenchmarkRunSnapshot> = state
        .benchmark
        .selected_baseline_ids
        .iter()
        .filter_map(|id| run_map.get(id).cloned())
        .collect();
    let cand_runs: Vec<BenchmarkRunSnapshot> = state
        .benchmark
        .selected_candidate_ids
        .iter()
        .filter_map(|id| run_map.get(id).cloned())
        .collect();

    if !base_runs.is_empty() && !cand_runs.is_empty() {
        ui.add_space(10.0);
        let report = compare_benchmark_groups(&base_runs, &cand_runs);
        render_comparison_report_cards(ui, state, lang, &report);
    }

    // 3. Saved Local Comparison History
    if !state.benchmark.library.history.is_empty() {
        ui.add_space(10.0);
        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Saved Local Comparison History",
                        "سجل المقارنات المحفوظ محلياً",
                    ),
                    Palette::ACCENT_TEAL,
                );
                ui.add_space(4.0);
                for entry in state.benchmark.library.history.iter().rev().take(8) {
                    let (v_lbl, v_tone) = verdict_badge(entry.report.verdict, lang);
                    subcard_frame(false).show(ui, |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            rtl::row_wrapped(ui, lang, |ui| {
                                rtl::strong(ui, lang, &entry.label, Palette::TEXT_PRIMARY);
                                rtl::pill(ui, lang, v_tone, v_lbl);
                                rtl::small(ui, lang, &entry.created_at_utc, Palette::TEXT_MUTED);
                            });
                            rtl::small(
                                ui,
                                lang,
                                if lang == Language::Arabic {
                                    &entry.report.verdict_explanation_ar
                                } else {
                                    &entry.report.verdict_explanation_en
                                },
                                Palette::TEXT_SECONDARY,
                            );
                        });
                    });
                    ui.add_space(4.0);
                }
            });
        });
    }
}

fn render_comparison_report_cards(
    ui: &mut Ui,
    state: &mut OptimizerUiState,
    lang: Language,
    report: &BenchmarkComparisonReport,
) {
    let (v_lbl, v_tone) = verdict_badge(report.verdict, lang);

    // Verdict + Methodology + Validity + Save History
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Comparison Verdict & Measurement Integrity",
                        "نتيجة المقارنة وسلامة القياس",
                    ),
                    Palette::ACCENT_CYAN,
                );
                rtl::pill(ui, lang, v_tone, v_lbl);
                let (conf_lbl, conf_tone) = match report.statistical_confidence {
                    StatisticalConfidence::VerifiedPairedMultiRun => (
                        tr_logical(lang, "Verified Paired A/B", "تحليل A/B مزدوج موثّق"),
                        SeverityTone::Ok,
                    ),
                    StatisticalConfidence::PreliminarySingleRunUnverified => (
                        tr_logical(lang, "Single-Run (Unverified)", "جلسة واحدة (غير موثّق)"),
                        SeverityTone::Warn,
                    ),
                    StatisticalConfidence::UnpairedMultiRunUnverified => (
                        tr_logical(lang, "Unpaired Runs", "جلسات غير مزدوجة"),
                        SeverityTone::Warn,
                    ),
                    StatisticalConfidence::UnverifiedMissingCriticalConditions => (
                        tr_logical(lang, "Missing Critical Conditions", "ظروف حرجة مفقودة"),
                        SeverityTone::Warn,
                    ),
                    StatisticalConfidence::Insufficient => (
                        tr_logical(lang, "Insufficient Samples", "عينات غير كافية"),
                        SeverityTone::Warn,
                    ),
                    StatisticalConfidence::Invalid => (
                        tr_logical(lang, "Invalid Conditions", "ظروف غير صالحة"),
                        SeverityTone::Critical,
                    ),
                };
                rtl::pill(ui, lang, conf_tone, conf_lbl);
                let (cond_lbl, cond_tone) = match report.condition_verification {
                    ConditionVerificationStatus::AllCriticalVerifiedMatching => (
                        tr_logical(lang, "Conditions Verified", "الظروف متطابقة وموثّقة"),
                        SeverityTone::Ok,
                    ),
                    ConditionVerificationStatus::MissingCriticalMetadata => (
                        tr_logical(
                            lang,
                            "Conditions Partially Unverified",
                            "بعض الظروف غير موثّقة",
                        ),
                        SeverityTone::Warn,
                    ),
                    ConditionVerificationStatus::CriticalMismatchInvalid => (
                        tr_logical(lang, "Condition Mismatch", "تعارض في الظروف"),
                        SeverityTone::Critical,
                    ),
                };
                rtl::pill(ui, lang, cond_tone, cond_lbl);
                if report.contains_synthetic_fixtures {
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Warn,
                        tr_logical(lang, "SYNTHETIC FIXTURE ONLY", "بيانات اختبار اصطناعية فقط"),
                    );
                }
            });
            ui.add_space(4.0);
            rtl::strong(
                ui,
                lang,
                if lang == Language::Arabic {
                    &report.verdict_explanation_ar
                } else {
                    &report.verdict_explanation_en
                },
                Palette::TEXT_PRIMARY,
            );
            ui.add_space(3.0);
            rtl::small(
                ui,
                lang,
                if lang == Language::Arabic {
                    &report.methodology_summary_ar
                } else {
                    &report.methodology_summary_en
                },
                Palette::TEXT_SECONDARY,
            );

            let blockers = if lang == Language::Arabic {
                &report.validity_blockers_ar
            } else {
                &report.validity_blockers_en
            };
            if !blockers.is_empty() {
                ui.add_space(6.0);
                for b in blockers {
                    rtl::small(ui, lang, b, Palette::ACCENT_ROSE);
                }
            }

            let missing = if lang == Language::Arabic {
                &report.missing_metadata_notes_ar
            } else {
                &report.missing_metadata_notes_en
            };
            if !missing.is_empty() {
                ui.add_space(4.0);
                let note = if lang == Language::Arabic {
                    format!("بيانات غير موثّقة (لم تُختلق): {}", missing.join(" • "))
                } else {
                    format!(
                        "Unverified / missing metadata (honestly omitted): {}",
                        missing.join(" • ")
                    )
                };
                rtl::small(ui, lang, &note, Palette::ACCENT_AMBER);
            }

            // Save live comparison to history (refuses mixing synthetic fixtures into live history)
            if !report.contains_synthetic_fixtures {
                ui.add_space(6.0);
                rtl::row_wrapped(ui, lang, |ui| {
                    let h = rtl::visual_str(
                        lang,
                        tr_logical(
                            lang,
                            "Comparison label (optional)",
                            "اسم المقارنة للحفظ (اختياري)",
                        ),
                    );
                    ui.add(
                        TextEdit::singleline(&mut state.benchmark.save_label_input)
                            .desired_width(240.0)
                            .hint_text(h.as_str()),
                    );
                    if rtl::button_styled(
                        ui,
                        lang,
                        ButtonVariant::Primary,
                        tr_logical(lang, "Save Comparison to History", "حفظ المقارنة في السجل"),
                        false,
                        true,
                        None,
                        None,
                    )
                    .clicked()
                    {
                        let now = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
                        let label = if state.benchmark.save_label_input.trim().is_empty() {
                            format!("Comparison {now}")
                        } else {
                            state.benchmark.save_label_input.trim().to_string()
                        };
                        state
                            .benchmark
                            .library
                            .history
                            .push(SavedBenchmarkComparison {
                                id: format!("cmp-{}", now.replace([':', '-'], "")),
                                created_at_utc: now,
                                label,
                                baseline_session_ids: state
                                    .benchmark
                                    .selected_baseline_ids
                                    .iter()
                                    .cloned()
                                    .collect(),
                                candidate_session_ids: state
                                    .benchmark
                                    .selected_candidate_ids
                                    .iter()
                                    .cloned()
                                    .collect(),
                                report: report.clone(),
                            });
                        state.benchmark.save_label_input.clear();
                        if state.benchmark.persist() {
                            state.benchmark.last_feedback = Some((
                                SeverityTone::Ok,
                                "Saved benchmark comparison to local history.".into(),
                                "تم حفظ المقارنة في السجل المحلي.".into(),
                            ));
                        }
                    }
                });
            }
        });
    });

    ui.add_space(8.0);

    // Performance Charts (FPS Bar Chart + Frame-Time Bar Chart side-by-side)
    let use_two_cols = ui.available_width() >= 900.0;
    if use_two_cols {
        ui.columns(2, |cols| {
            render_fps_chart_card(
                &mut cols[0],
                report,
                &mut state.benchmark.hidden_chart_series,
                lang,
            );
            render_frametime_chart_card(
                &mut cols[1],
                report,
                &mut state.benchmark.hidden_chart_series,
                lang,
            );
        });
    } else {
        render_fps_chart_card(ui, report, &mut state.benchmark.hidden_chart_series, lang);
        ui.add_space(8.0);
        render_frametime_chart_card(ui, report, &mut state.benchmark.hidden_chart_series, lang);
    }

    ui.add_space(8.0);

    // Complete Bilingual Metric Table
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::subheading(
                ui,
                lang,
                tr_logical(
                    lang,
                    "Detailed Before vs After Metrics (Absolute, %, and Repeatability Band)",
                    "تفاصيل مؤشرات قبل وبعد (الفرق المطلق، النسبة المئوية، ونطاق الضجيج)",
                ),
                Palette::ACCENT_TEAL,
            );
            ui.add_space(6.0);

            for m in &report.metrics {
                let (o_lbl, o_tone) = outcome_badge(m.outcome, lang);
                subcard_frame(false).show(ui, |ui| {
                    rtl::card_scope(ui, lang, |ui| {
                        let name = if lang == Language::Arabic {
                            &m.label_ar
                        } else {
                            &m.label_en
                        };
                        let fmt_val = |v: Option<f64>| match v {
                            Some(x) => format!("{x:.2} {}", m.unit),
                            None => tr_logical(lang, "N/A", "غير متاح").to_string(),
                        };
                        let delta_str = match (m.delta_abs, m.delta_pct) {
                            (Some(da), Some(dp)) => format!("{da:+.2} {} ({dp:+.2}%)", m.unit),
                            (Some(da), None) => format!("{da:+.2} {}", m.unit),
                            _ => tr_logical(lang, "—", "—").to_string(),
                        };
                        rtl::row_wrapped(ui, lang, |ui| {
                            rtl::strong(ui, lang, name, Palette::TEXT_PRIMARY);
                            rtl::pill(ui, lang, o_tone, o_lbl);
                            let line = if lang == Language::Arabic {
                                format!(
                                    "قبل: {} • بعد: {} • الفرق: {}",
                                    fmt_val(m.baseline_mean),
                                    fmt_val(m.candidate_mean),
                                    delta_str
                                )
                            } else {
                                format!(
                                    "Before: {} • After: {} • Delta: {}",
                                    fmt_val(m.baseline_mean),
                                    fmt_val(m.candidate_mean),
                                    delta_str
                                )
                            };
                            rtl::small(ui, lang, &line, Palette::TEXT_SECONDARY);
                            if let Some(t) = m.paired_t_stat {
                                rtl::small(ui, lang, &format!("t={t:+.2}"), Palette::TEXT_MUTED);
                            }
                        });
                        if let Some(note) = if lang == Language::Arabic {
                            m.note_ar.as_deref().or(m.note_en.as_deref())
                        } else {
                            m.note_en.as_deref()
                        } {
                            rtl::small(ui, lang, note, Palette::TEXT_MUTED);
                        }
                    });
                });
                ui.add_space(4.0);
            }
        });
    });
}

fn find_metric_optional(
    report: &BenchmarkComparisonReport,
    key: &str,
) -> (Option<f64>, Option<f64>) {
    report
        .metrics
        .iter()
        .find(|m| m.key == key)
        .map(|m| (m.baseline_mean, m.candidate_mean))
        .unwrap_or((None, None))
}

fn render_fps_chart_card(
    ui: &mut Ui,
    report: &BenchmarkComparisonReport,
    hidden: &mut BTreeSet<String>,
    lang: Language,
) {
    let entries = [
        (
            1.0,
            tr_logical(lang, "Avg FPS", "متوسط FPS"),
            find_metric_optional(report, "avg_fps"),
        ),
        (
            2.0,
            tr_logical(lang, "1% Low", "أدنى 1%"),
            find_metric_optional(report, "low_1_pct_fps"),
        ),
        (
            3.0,
            tr_logical(lang, "0.1% Low", "أدنى 0.1%"),
            find_metric_optional(report, "low_0_1_pct_fps"),
        ),
    ];
    let mut before_vec = Vec::new();
    let mut after_vec = Vec::new();
    let mut unavailable_names = Vec::new();
    for (x, lbl, (a, b)) in entries {
        if let Some(v) = a {
            before_vec.push(Bar::new(x - 0.18, v).width(0.32));
        }
        if let Some(v) = b {
            after_vec.push(Bar::new(x + 0.18, v).width(0.32));
        }
        if a.is_none() || b.is_none() {
            unavailable_names.push(lbl);
        }
    }

    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::strong(
                ui,
                lang,
                tr_logical(
                    lang,
                    "FPS Comparison Chart (Higher is Better: 1=Avg, 2=1% Low, 3=0.1% Low)",
                    "مخطط مقارنة الإطارات FPS (الأعلى أفضل: 1=المتوسط، 2=أدنى 1%، 3=أدنى 0.1%)",
                ),
                Palette::ACCENT_CYAN,
            );
            ui.add_space(4.0);
            if before_vec.is_empty() && after_vec.is_empty() {
                rtl::small(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "FPS metrics unavailable for the selected sessions (not plotted as 0).",
                        "قياسات الإطارات غير متاحة للجلسات المحددة (لا تُعرض كقيمة صفر).",
                    ),
                    Palette::TEXT_MUTED,
                );
            } else {
                let before_color = Color32::from_rgb(56, 189, 248);
                let after_color = Color32::from_rgb(16, 185, 129);
                let before_lbl = tr_logical(lang, "Before (Baseline)", "قبل (الأساس)");
                let after_lbl = tr_logical(lang, "After (Candidate)", "بعد (المرشّح)");
                rtl::interactive_chart_legend(
                    ui,
                    lang,
                    &[
                        ("bench_fps_before", before_lbl, before_color),
                        ("bench_fps_after", after_lbl, after_color),
                    ],
                    hidden,
                );
                ui.add_space(4.0);
                let show_before = !hidden.contains("bench_fps_before");
                let show_after = !hidden.contains("bench_fps_after");
                let before_bars = BarChart::new(before_vec)
                    .name(tr(lang, "Before (Baseline)", "قبل (الأساس)"))
                    .color(before_color);
                let after_bars = BarChart::new(after_vec)
                    .name(tr(lang, "After (Candidate)", "بعد (المرشّح)"))
                    .color(after_color);

                Plot::new("v7_bench_fps_plot")
                    .height(190.0)
                    .allow_drag(false)
                    .allow_zoom(false)
                    .allow_scroll(false)
                    .include_y(0.0)
                    .show(ui, |plot_ui| {
                        if show_before {
                            plot_ui.bar_chart(before_bars);
                        }
                        if show_after {
                            plot_ui.bar_chart(after_bars);
                        }
                    });
                if !unavailable_names.is_empty() {
                    let note = if lang == Language::Arabic {
                        format!(
                            "مؤشرات غير متاحة (مستبعدة من الرسم ولم تُعرض كصفر): {}",
                            unavailable_names.join("، ")
                        )
                    } else {
                        format!(
                            "Unavailable metrics omitted (never plotted as 0): {}",
                            unavailable_names.join(", ")
                        )
                    };
                    rtl::small(ui, lang, &note, Palette::TEXT_MUTED);
                }
            }
        });
    });
}

fn render_frametime_chart_card(
    ui: &mut Ui,
    report: &BenchmarkComparisonReport,
    hidden: &mut BTreeSet<String>,
    lang: Language,
) {
    let entries = [
        (
            1.0,
            "P50",
            find_metric_optional(report, "p50_frame_time_ms"),
        ),
        (
            2.0,
            "P95",
            find_metric_optional(report, "p95_frame_time_ms"),
        ),
        (
            3.0,
            "P99",
            find_metric_optional(report, "p99_frame_time_ms"),
        ),
    ];
    let mut before_vec = Vec::new();
    let mut after_vec = Vec::new();
    let mut unavailable_names = Vec::new();
    for (x, lbl, (a, b)) in entries {
        if let Some(v) = a {
            before_vec.push(Bar::new(x - 0.18, v).width(0.32));
        }
        if let Some(v) = b {
            after_vec.push(Bar::new(x + 0.18, v).width(0.32));
        }
        if a.is_none() || b.is_none() {
            unavailable_names.push(lbl);
        }
    }

    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::strong(
                ui,
                lang,
                tr_logical(
                    lang,
                    "Frame-Time Percentiles Chart in ms (Lower is Better: 1=P50, 2=P95, 3=P99)",
                    "مخطط زمن الإطار بالمللي ثانية (الأقل أفضل: 1=P50، 2=P95، 3=P99)",
                ),
                Palette::ACCENT_AMBER,
            );
            ui.add_space(4.0);
            if before_vec.is_empty() && after_vec.is_empty() {
                rtl::small(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Frame-time percentiles unavailable for the selected sessions (not plotted as 0).",
                        "نسب زمن الإطار غير متاحة للجلسات المحددة (لا تُعرض كقيمة صفر).",
                    ),
                    Palette::TEXT_MUTED,
                );
            } else {
                let before_color = Color32::from_rgb(245, 158, 11);
                let after_color = Color32::from_rgb(139, 92, 246);
                let before_lbl = tr_logical(lang, "Before (ms)", "قبل (ms)");
                let after_lbl = tr_logical(lang, "After (ms)", "بعد (ms)");
                rtl::interactive_chart_legend(
                    ui,
                    lang,
                    &[
                        ("bench_ft_before", before_lbl, before_color),
                        ("bench_ft_after", after_lbl, after_color),
                    ],
                    hidden,
                );
                ui.add_space(4.0);
                let show_before = !hidden.contains("bench_ft_before");
                let show_after = !hidden.contains("bench_ft_after");
                let before_bars = BarChart::new(before_vec)
                    .name(tr(lang, "Before (ms)", "قبل (ms)"))
                    .color(before_color);
                let after_bars = BarChart::new(after_vec)
                    .name(tr(lang, "After (ms)", "بعد (ms)"))
                    .color(after_color);

                Plot::new("v7_bench_ft_plot")
                    .height(190.0)
                    .allow_drag(false)
                    .allow_zoom(false)
                    .allow_scroll(false)
                    .include_y(0.0)
                    .show(ui, |plot_ui| {
                        if show_before {
                            plot_ui.bar_chart(before_bars);
                        }
                        if show_after {
                            plot_ui.bar_chart(after_bars);
                        }
                    });
                if !unavailable_names.is_empty() {
                    let note = if lang == Language::Arabic {
                        format!(
                            "نسب غير متاحة (مستبعدة من الرسم ولم تُعرض كصفر): {}",
                            unavailable_names.join("، ")
                        )
                    } else {
                        format!(
                            "Unavailable percentiles omitted (never plotted as 0): {}",
                            unavailable_names.join(", ")
                        )
                    };
                    rtl::small(ui, lang, &note, Palette::TEXT_MUTED);
                }
            }
        });
    });
}

fn boot_identity(state: &OptimizerUiState) -> Option<&str> {
    let obs = state.scan.as_ref()?.get("boot")?;
    if obs.status != pcdx_optimizer::scan::Status::Known {
        return None;
    }
    let row = obs.rows.first()?;
    (row.key == "utc" && chrono::DateTime::parse_from_rfc3339(&row.detail).is_ok())
        .then_some(row.detail.as_str())
}

// Reuse collector history. Skip duplicate, stale, future or non-finite readings.
fn sample_window(
    samples: impl Iterator<Item = (i64, f32, f64)>,
    now: i64,
) -> (usize, i64, Option<f32>, Option<f64>) {
    let (mut first, mut last) = (None, None);
    let (mut n, mut cpu, mut disk) = (0usize, 0.0f64, 0.0f64);
    for (ts, c, d) in samples {
        if !(now.saturating_sub(30_000)..=now).contains(&ts)
            || last.is_some_and(|p| ts <= p)
            || !(0.0..=100.0).contains(&c)
            || !d.is_finite()
            || d < 0.0
        {
            continue;
        }
        first.get_or_insert(ts);
        last = Some(ts);
        n += 1;
        cpu += f64::from(c);
        disk += d;
    }
    let span = last.zip(first).map_or(0, |(l, f)| l - f);
    let valid = n >= 3 && span >= 10_000 && last.is_some_and(|l| now - l <= 5_000);
    (
        n,
        span,
        valid.then(|| (cpu / n as f64) as f32),
        valid.then(|| disk / n as f64),
    )
}

fn service_host_inventory(scan: &pcdx_optimizer::scan::Scan) -> Option<BTreeMap<String, u32>> {
    let obs = scan.get("service-hosts")?;
    if obs.status != pcdx_optimizer::scan::Status::Known || obs.rows.is_empty() {
        return None;
    }
    let mut hosts = BTreeMap::new();
    for row in &obs.rows {
        let pid = row.detail.parse::<u32>().ok().filter(|p| *p > 0)?;
        if row.key.is_empty() || hosts.insert(row.key.to_ascii_lowercase(), pid).is_some() {
            return None;
        }
    }
    Some(hosts)
}

fn service_host_count(hosts: &BTreeMap<String, u32>) -> usize {
    hosts.values().collect::<BTreeSet<_>>().len()
}

fn boot_identity_from_scan(scan: Option<&pcdx_optimizer::scan::Scan>) -> Option<String> {
    let obs = scan?.get("boot")?;
    if obs.status != pcdx_optimizer::scan::Status::Known {
        return None;
    }
    let row = obs.rows.first()?;
    (row.key == "utc" && chrono::DateTime::parse_from_rfc3339(&row.detail).is_ok())
        .then(|| row.detail.clone())
}

#[allow(clippy::too_many_arguments)]
fn build_auto_idle_snapshot(
    scan: Option<&pcdx_optimizer::scan::Scan>,
    scan_utc: Option<&str>,
    power_plan: Option<&str>,
    latest_frame: Option<&TelemetryFrame>,
    sample_count: usize,
    sample_span_ms: i64,
    cpu_pct: Option<f32>,
    disk_io_mbps: Option<f64>,
    boot_uptime_secs: u64,
) -> Result<SystemResourceSnapshot, String> {
    use windows::Win32::System::ProcessStatus::{GetPerformanceInfo, PERFORMANCE_INFORMATION};
    let mut perf = PERFORMANCE_INFORMATION {
        cb: std::mem::size_of::<PERFORMANCE_INFORMATION>() as u32,
        ..Default::default()
    };
    unsafe { GetPerformanceInfo(&mut perf, perf.cb) }.map_err(|e| e.to_string())?;
    let now = chrono::Utc::now();
    let open_user_apps = latest_frame
        .map(|f| detect_open_user_apps(&f.top_processes))
        .unwrap_or_default();
    let clean_desktop = open_user_apps.is_empty();
    let workload = format_open_apps_summary(&open_user_apps, Language::English);
    let running_services = scan
        .and_then(|s| s.get("services"))
        .filter(|o| o.status == pcdx_optimizer::scan::Status::Known && !o.rows.is_empty())
        .map(|o| {
            o.rows
                .iter()
                .filter(|r| r.detail.ends_with("runtime=Running"))
                .count()
        });
    let boot_utc = boot_identity_from_scan(scan).or_else(|| {
        if boot_uptime_secs > 0 {
            let boot_dt = now - chrono::Duration::seconds(boot_uptime_secs as i64);
            Some(boot_dt.to_rfc3339())
        } else {
            None
        }
    });
    Ok(SystemResourceSnapshot {
        captured_at_utc: now.to_rfc3339(),
        service_hosts: scan.and_then(service_host_inventory),
        process_count: perf.ProcessCount,
        thread_count: perf.ThreadCount,
        handle_count: perf.HandleCount,
        sample_count,
        sample_span_ms,
        cpu_pct,
        disk_io_mbps,
        running_services,
        boot_utc,
        inventory_utc: scan_utc.map(str::to_owned),
        power_scheme: power_plan
            .and_then(crate::ui::screens_optimizer::readable_power_plan_name)
            .map(str::to_owned),
        workload,
        auto_captured: true,
        open_user_apps,
        clean_desktop,
        ram_used_mb: latest_frame.map(|f| f.memory.in_use_physical_mb),
        ram_total_mb: latest_frame.map(|f| f.memory.total_physical_mb),
    })
}

fn capture_live_system_snapshot(
    state: &OptimizerUiState,
    host: &OptimizerHostContext<'_>,
) -> Result<SystemResourceSnapshot, String> {
    use windows::Win32::System::ProcessStatus::{GetPerformanceInfo, PERFORMANCE_INFORMATION};
    let mut perf = PERFORMANCE_INFORMATION {
        cb: std::mem::size_of::<PERFORMANCE_INFORMATION>() as u32,
        ..Default::default()
    };
    unsafe { GetPerformanceInfo(&mut perf, perf.cb) }.map_err(|e| e.to_string())?;
    let now = chrono::Utc::now();
    let (sample_count, sample_span_ms, cpu_pct, disk_io_mbps) = sample_window(
        host.recent_frames.into_iter().flatten().map(|f| {
            (
                f.timestamp_unix_ms,
                f.cpu_total_pct,
                f.disk_total_read_mbps + f.disk_total_write_mbps,
            )
        }),
        now.timestamp_millis(),
    );
    let frame = host.latest_frame.filter(|f| {
        (0..=5000).contains(&now.timestamp_millis().saturating_sub(f.timestamp_unix_ms))
    });
    let open_user_apps = frame
        .map(|f| detect_open_user_apps(&f.top_processes))
        .unwrap_or_default();
    let clean_desktop = open_user_apps.is_empty();
    let manual_workload = state.benchmark.workload.trim().to_owned();
    let workload = if manual_workload.is_empty() {
        format_open_apps_summary(&open_user_apps, Language::English)
    } else {
        manual_workload
    };
    let running_services = state
        .scan
        .as_ref()
        .and_then(|s| s.get("services"))
        .filter(|o| o.status == pcdx_optimizer::scan::Status::Known && !o.rows.is_empty())
        .map(|o| {
            o.rows
                .iter()
                .filter(|r| r.detail.ends_with("runtime=Running"))
                .count()
        });
    Ok(SystemResourceSnapshot {
        captured_at_utc: now.to_rfc3339(),
        service_hosts: state.scan.as_ref().and_then(service_host_inventory),
        process_count: perf.ProcessCount,
        thread_count: perf.ThreadCount,
        handle_count: perf.HandleCount,
        sample_count,
        sample_span_ms,
        cpu_pct,
        disk_io_mbps,
        running_services,
        boot_utc: boot_identity(state).map(str::to_owned),
        inventory_utc: state.scan_timestamp_utc.clone(),
        power_scheme: state
            .hardware
            .as_ref()
            .and_then(|h| h.active_power_plan.as_deref())
            .and_then(crate::ui::screens_optimizer::readable_power_plan_name)
            .map(str::to_owned),
        workload,
        auto_captured: false,
        open_user_apps,
        clean_desktop,
        ram_used_mb: frame.map(|f| f.memory.in_use_physical_mb),
        ram_total_mb: frame.map(|f| f.memory.total_physical_mb),
    })
}

fn build_current_shareable_summary(
    state: &OptimizerUiState,
    host: &OptimizerHostContext<'_>,
    run_map: &BTreeMap<String, BenchmarkRunSnapshot>,
    lang: Language,
) -> String {
    let hw_profile = state.hardware.as_ref();
    let cpu = host
        .inventory
        .map(|inv| inv.cpu_brand.clone())
        .filter(|s| !s.trim().is_empty())
        .or_else(|| hw_profile.and_then(|h| h.cpu_summary.clone()));
    let gpu = host
        .latest_frame
        .map(|f| f.gpu.model_name.clone())
        .filter(|s| !s.trim().is_empty())
        .or_else(|| hw_profile.and_then(|h| h.gpus.first().cloned()));
    let ram_total_gb = host
        .latest_frame
        .filter(|f| f.memory.total_physical_mb > 0)
        .map(|f| (f.memory.total_physical_mb as f64) / 1024.0)
        .or_else(|| {
            hw_profile
                .and_then(|h| h.ram_bytes)
                .filter(|&b| b > 0)
                .map(|b| (b as f64) / (1024.0 * 1024.0 * 1024.0))
        });
    let os_version = host
        .inventory
        .map(|inv| inv.os_version.clone())
        .filter(|s| !s.trim().is_empty())
        .or_else(|| hw_profile.and_then(|h| h.os_caption.clone()));
    let power_plan = hw_profile
        .and_then(|h| h.active_power_plan.as_deref())
        .and_then(crate::ui::screens_optimizer::readable_power_plan_name)
        .map(str::to_owned);

    // Prefer Auto Best Idle pair; fall back to manual System Resources pair if present
    let (sys_before, sys_after, after_en, after_ar) =
        if state.benchmark.library.auto_idle_before.is_some() {
            (
                state.benchmark.library.auto_idle_before.as_ref(),
                state.benchmark.library.auto_idle_after_reboot.as_ref(),
                "After Reboot",
                "بعد إعادة التشغيل",
            )
        } else {
            let after_snap = state.benchmark.library.system_rebooted.as_ref().or(state
                .benchmark
                .library
                .system_after
                .as_ref());
            let (lbl_en, lbl_ar) = if state.benchmark.library.system_rebooted.is_some() {
                ("After Reboot", "بعد إعادة التشغيل")
            } else {
                ("After", "بعد التحسين")
            };
            (
                state.benchmark.library.system_before.as_ref(),
                after_snap,
                lbl_en,
                lbl_ar,
            )
        };

    let base_runs: Vec<BenchmarkRunSnapshot> = state
        .benchmark
        .selected_baseline_ids
        .iter()
        .filter_map(|id| run_map.get(id).cloned())
        .collect();
    let cand_runs: Vec<BenchmarkRunSnapshot> = state
        .benchmark
        .selected_candidate_ids
        .iter()
        .filter_map(|id| run_map.get(id).cloned())
        .collect();
    let fps_report = if !base_runs.is_empty() && !cand_runs.is_empty() {
        Some(compare_benchmark_groups(&base_runs, &cand_runs))
    } else {
        None
    };
    let game_friendly = base_runs.first().or(cand_runs.first()).map(|r| {
        crate::ui::app_names::resolve_friendly_app_name(
            r.conditions.executable.as_deref(),
            &r.conditions.game_name,
        )
    });

    let now_utc = chrono::Utc::now().format("%Y-%m-%d %H:%M UTC").to_string();
    let input = ShareableBenchmarkInput {
        hardware: ShareableBenchmarkHardware {
            cpu,
            gpu,
            ram_total_gb,
            os_version,
            power_plan,
        },
        system_before: sys_before,
        system_after: sys_after,
        system_after_label_en: after_en,
        system_after_label_ar: after_ar,
        game_display_name: game_friendly.as_ref().map(|f| f.display_name.as_str()),
        game_exe_name: game_friendly
            .as_ref()
            .and_then(|f| f.exe_filename.as_deref()),
        fps_report: fps_report.as_ref(),
        generated_at_utc: &now_utc,
    };
    format_shareable_benchmark_summary(&input, lang)
}

fn render_open_apps_context_strip(
    ui: &mut Ui,
    lang: Language,
    label_prefix: &str,
    apps: &[DetectedOpenApp],
) {
    egui::Frame::none()
        .fill(Palette::BG_ELEVATED)
        .stroke(egui::Stroke::new(0.8, Palette::BORDER_SUBTLE))
        .rounding(egui::Rounding::same(6.0))
        .inner_margin(egui::Margin::symmetric(10.0, 7.0))
        .show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::strong(ui, lang, label_prefix, Palette::TEXT_SECONDARY);
                    if apps.is_empty() {
                        rtl::label_colored(
                            ui,
                            lang,
                            tr_logical(
                                lang,
                                "Clean Desktop — no major user apps open",
                                "سطح مكتب نظيف — لا توجد تطبيقات مستخدم كبرى مفتوحة",
                            ),
                            Palette::ACCENT_EMERALD,
                        );
                    } else {
                        rtl::small(
                            ui,
                            lang,
                            tr_logical(
                                lang,
                                "Observed with open user apps:",
                                "مرصود مع التطبيقات المفتوحة:",
                            ),
                            Palette::TEXT_MUTED,
                        );
                    }
                });
                if !apps.is_empty() {
                    ui.add_space(5.0);
                    rtl::row_wrapped(ui, lang, |ui| {
                        for app in apps.iter().take(6) {
                            let friendly = crate::ui::app_names::resolve_friendly_app_name(
                                Some(app.exe_path.as_str()),
                                &app.name,
                            );
                            egui::Frame::none()
                                .fill(Palette::BG_CARD)
                                .stroke(egui::Stroke::new(0.8, Palette::BORDER_SUBTLE))
                                .rounding(egui::Rounding::same(5.0))
                                .inner_margin(egui::Margin::symmetric(7.0, 3.0))
                                .show(ui, |ui| {
                                    rtl::row_wrapped(ui, lang, |ui| {
                                        crate::ui::icons::draw_process_icon(
                                            ui,
                                            Some(app.exe_path.as_str()),
                                            &app.name,
                                            false,
                                            16.0,
                                        );
                                        let label = if app.working_set_mb > 0 {
                                            format!(
                                                "{} ({} MB)",
                                                friendly.display_name, app.working_set_mb
                                            )
                                        } else {
                                            friendly.display_name.clone()
                                        };
                                        rtl::small(ui, lang, &label, Palette::TEXT_PRIMARY);
                                        if friendly.should_show_exe_subtitle() {
                                            if let Some(ref exe) = friendly.exe_filename {
                                                ui.label(
                                                    egui::RichText::new(exe)
                                                        .size(10.0)
                                                        .color(Palette::TEXT_MUTED),
                                                );
                                            }
                                        }
                                    });
                                });
                        }
                    });
                }
            });
        });
    ui.add_space(4.0);
}

fn render_key_system_delta_kpis(
    ui: &mut Ui,
    lang: Language,
    before: &SystemResourceSnapshot,
    after: Option<&SystemResourceSnapshot>,
) {
    let items: [(&str, Option<f64>, Option<f64>, &str); 3] = [
        (
            tr_logical(lang, "Processes", "العمليات"),
            Some(before.process_count as f64),
            after.map(|a| a.process_count as f64),
            "",
        ),
        (
            tr_logical(lang, "RAM In Use", "الذاكرة المستخدمة"),
            before.ram_used_mb.map(|v| v as f64),
            after.and_then(|a| a.ram_used_mb.map(|v| v as f64)),
            " MB",
        ),
        (
            tr_logical(lang, "Running Services", "الخدمات النشطة"),
            before.running_services.map(|v| v as f64),
            after.and_then(|a| a.running_services.map(|v| v as f64)),
            "",
        ),
    ];

    let order: [usize; 3] = if lang == Language::Arabic {
        [2, 1, 0]
    } else {
        [0, 1, 2]
    };

    ui.columns(3, |cols| {
        for (col_idx, &item_idx) in order.iter().enumerate() {
            let (title, b_opt, a_opt, unit) = items[item_idx];
            let fmt_v = |v: Option<f64>| match v {
                Some(x) => format!("{x:.0}{unit}"),
                None => tr_logical(lang, "Unavailable", "غير متاح").to_owned(),
            };
            subcard_frame(false)
                .stroke(egui::Stroke::new(1.0, Palette::BORDER_SUBTLE))
                .show(&mut cols[col_idx], |ui| {
                    rtl::card_scope(ui, lang, |ui| {
                        rtl::small(ui, lang, title, Palette::TEXT_MUTED);
                        ui.add_space(3.0);
                        match (b_opt, a_opt) {
                            (Some(b), Some(a)) => {
                                let d = a - b;
                                let pct = if b.abs() > 0.001 {
                                    format!(" ({:+.1}%)", (d / b) * 100.0)
                                } else {
                                    String::new()
                                };
                                let tone = if a < b - 0.01 {
                                    SeverityTone::Ok
                                } else if a > b + 0.01 {
                                    SeverityTone::Warn
                                } else {
                                    SeverityTone::Neutral
                                };
                                let val_line = if lang == Language::Arabic {
                                    format!("قبل: {} • بعد: {}", fmt_v(Some(b)), fmt_v(Some(a)))
                                } else {
                                    format!("{} -> {}", fmt_v(Some(b)), fmt_v(Some(a)))
                                };
                                rtl::strong(ui, lang, &val_line, Palette::TEXT_PRIMARY);
                                ui.add_space(3.0);
                                rtl::pill(ui, lang, tone, &format!("{d:+.0}{unit}{pct}"));
                            }
                            _ => {
                                rtl::strong(ui, lang, &fmt_v(b_opt), Palette::TEXT_PRIMARY);
                                ui.add_space(3.0);
                                rtl::small(
                                    ui,
                                    lang,
                                    tr_logical(
                                        lang,
                                        "Before baseline recorded",
                                        "تم تسجيل أساس قبل التحسين",
                                    ),
                                    Palette::TEXT_MUTED,
                                );
                            }
                        }
                    });
                });
        }
    });
    ui.add_space(8.0);
}

fn render_context_mismatch_warning(ui: &mut Ui, lang: Language) {
    subcard_frame(false)
        .fill(Color32::from_rgba_unmultiplied(245, 158, 11, 22))
        .stroke(egui::Stroke::new(1.0, Palette::ACCENT_AMBER))
        .show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Warn,
                        tr_logical(lang, "Context Mismatch", "اختلاف في البرامج المفتوحة"),
                    );
                    rtl::small(
                        ui,
                        lang,
                        tr_logical(
                            lang,
                            "Before and After snapshots were recorded with different open user apps. RAM and process count deltas may reflect those apps rather than tweaks alone — close background apps and let Windows settle idle for a fair Clean Desktop comparison.",
                            "تختلف البرامج المفتوحة بين لقطة «قبل» ولقطة «بعد». قد يعود فرق الذاكرة أو العمليات لتلك البرامج وليس للتحسينات وحدها — أغلق البرامج المفتوحة واترك ويندوز مستقراً لمقارنة عادلة على «سطح مكتب نظيف».",
                        ),
                        Palette::TEXT_PRIMARY,
                    );
                });
            });
        });
    ui.add_space(6.0);
}

fn render_auto_best_idle_card(ui: &mut Ui, state: &mut OptimizerUiState, lang: Language) {
    let auto_before = state.benchmark.library.auto_idle_before.clone();
    let auto_after = state.benchmark.library.auto_idle_after_reboot.clone();
    let has_any_auto = auto_before.is_some() || auto_after.is_some();
    let (badge_tone, badge_text) = if state.benchmark.auto_idle_paused_for_gaming {
        (
            SeverityTone::Warn,
            tr_logical(lang, "Paused While Gaming", "متوقف مؤقتاً أثناء اللعب"),
        )
    } else if auto_before.is_some() && auto_after.is_some() {
        (
            SeverityTone::Ok,
            tr_logical(lang, "Auto Comparison Ready", "المقارنة التلقائية جاهزة"),
        )
    } else if auto_before.is_some() {
        (
            SeverityTone::Info,
            tr_logical(lang, "Auto Baseline Active", "الأساس التلقائي نشط"),
        )
    } else {
        (
            SeverityTone::Neutral,
            tr_logical(
                lang,
                "Observing Idle (<10% CPU / 30s)",
                "يراقب السكون (أقل من 10% معالج / 30 ث)",
            ),
        )
    };

    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Automatic Best Idle State Comparison",
                        "المقارنة التلقائية لأفضل حالة سكون للنظام",
                    ),
                    Palette::ACCENT_CYAN,
                );
                rtl::pill(ui, lang, badge_tone, badge_text);
                if has_any_auto
                    && !state.benchmark.confirm_reset_auto
                    && rtl::button_styled(
                        ui,
                        lang,
                        ButtonVariant::Secondary,
                        tr_logical(lang, "Reset Auto Baseline", "إعادة تعيين الأساس التلقائي"),
                        false,
                        true,
                        Some(tr_logical(
                            lang,
                            "Clears the saved Automatic Before & After-Reboot idle baselines so a fresh Clean Desktop baseline can be recorded.",
                            "يمسح الأساس التلقائي المحفوظ قبل وبعد إعادة التشغيل لتسجيل أساس جديد على سطح مكتب نظيف.",
                        )),
                        None,
                    )
                    .clicked()
                {
                    state.benchmark.confirm_reset_auto = true;
                }
            });
            if state.benchmark.confirm_reset_auto {
                ui.add_space(4.0);
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::small(
                        ui,
                        lang,
                        tr_logical(
                            lang,
                            "Clear saved automatic idle baseline(s) and start observing fresh?",
                            "هل تريد مسح الأساس التلقائي المحفوظ والبدء برصد أساس جديد؟",
                        ),
                        Palette::ACCENT_AMBER,
                    );
                    if rtl::button_styled(
                        ui,
                        lang,
                        ButtonVariant::Destructive,
                        tr_logical(lang, "Confirm Reset", "تأكيد إعادة التعيين"),
                        false,
                        true,
                        None,
                        None,
                    )
                    .clicked()
                    {
                        let mut next = state.benchmark.library.clone();
                        next.auto_idle_before = None;
                        next.auto_idle_after_reboot = None;
                        state.benchmark.save_library(next);
                        state.benchmark.confirm_reset_auto = false;
                        state.benchmark.last_feedback = Some((
                            SeverityTone::Info,
                            "Automatic idle baseline cleared; observing for a fresh settled Windows idle state.".into(),
                            "تم مسح الأساس التلقائي؛ سيبدأ رصد حالة سكون جديدة ومستقرة لويندوز.".into(),
                        ));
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
                        state.benchmark.confirm_reset_auto = false;
                    }
                });
            }
            ui.add_space(4.0);
            rtl::small(
                ui,
                lang,
                tr_logical(
                    lang,
                    "Continuously tracks your lightest settled Windows idle state (<10% CPU for 30s, paused while gaming) before tweaks and after reboot — zero manual typing or waiting.",
                    "يتتبّع تلقائياً أخف حالة سكون مستقرة لويندوز (أقل من 10% معالج لمدة 30 ثانية، ويتوقف فوراً أثناء اللعب) قبل التحسينات وبعد إعادة التشغيل — بدون كتابة يدوية أو انتظار.",
                ),
                Palette::TEXT_SECONDARY,
            );
            ui.add_space(8.0);

            match (auto_before.as_ref(), auto_after.as_ref()) {
                (None, _) => {
                    subcard_frame(false).show(ui, |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            rtl::label_colored(
                                ui,
                                lang,
                                tr_logical(
                                    lang,
                                    "Waiting for Windows to settle below 10% CPU for 30 seconds to record your Automatic Before Baseline. A quick safety baseline is also captured automatically right before you apply your first tweaks.",
                                    "بانتظار استقرار ويندوز تحت 10% معالج لمدة 30 ثانية لتسجيل الأساس التلقائي قبل التحسينات. كما يُحفظ أساس أمان سريع تلقائياً قبل تطبيق أول تعديلات.",
                                ),
                                Palette::TEXT_MUTED,
                            );
                        });
                    });
                }
                (Some(before), None) => {
                    subcard_frame(true).show(ui, |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            let before_ts = format_utc_rfc3339_as_local(&before.captured_at_utc);
                            let hdr = if lang == Language::Arabic {
                                format!("الأساس التلقائي قبل التحسينات ({before_ts})")
                            } else {
                                format!("Auto Baseline — Before Tweaks ({before_ts})")
                            };
                            rtl::strong(ui, lang, &hdr, Palette::ACCENT_PURPLE_SOFT);
                            ui.add_space(4.0);
                            render_open_apps_context_strip(
                                ui,
                                lang,
                                tr_logical(lang, "Before context:", "سياق قبل التحسين:"),
                                &before.open_user_apps,
                            );
                            ui.add_space(4.0);
                            render_key_system_delta_kpis(ui, lang, before, None);
                            render_system_metric_row(ui, lang, tr_logical(lang, "Processes", "العمليات"), Some(before.process_count as f64), None, "", false);
                            render_system_metric_row(ui, lang, tr_logical(lang, "Threads", "الخيوط"), Some(before.thread_count as f64), None, "", false);
                            render_system_metric_row(ui, lang, tr_logical(lang, "Handles", "المقابض"), Some(before.handle_count as f64), None, "", false);
                            render_system_metric_row(ui, lang, tr_logical(lang, "Running Services", "الخدمات النشطة"), before.running_services.map(|v| v as f64), None, "", false);
                            render_system_metric_row(ui, lang, tr_logical(lang, "RAM In Use", "الذاكرة المستخدمة"), before.ram_used_mb.map(|v| v as f64), None, " MB", false);
                            render_system_metric_row(ui, lang, tr_logical(lang, "CPU Usage", "استخدام المعالج"), before.cpu_pct.map(f64::from), None, "%", true);
                            render_system_metric_row(ui, lang, tr_logical(lang, "Disk Activity", "نشاط القرص"), before.disk_io_mbps, None, " MB/s", true);
                            ui.add_space(4.0);
                            rtl::small(
                                ui,
                                lang,
                                tr_logical(
                                    lang,
                                    "After you apply tweaks and reboot Windows, your lightest post-reboot idle state will populate automatically here.",
                                    "بعد تطبيق التحسينات وإعادة تشغيل ويندوز، ستظهر أخف حالة سكون بعد إعادة التشغيل تلقائياً هنا للمقارنة.",
                                ),
                                Palette::TEXT_MUTED,
                            );
                        });
                    });
                }
                (Some(before), Some(after)) => {
                    subcard_frame(true).show(ui, |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            let before_ts = format_utc_rfc3339_as_local(&before.captured_at_utc);
                            let after_ts = format_utc_rfc3339_as_local(&after.captured_at_utc);
                            let hdr = if lang == Language::Arabic {
                                format!(
                                    "مقارنة أفضل حالة سكون تلقائياً: قبل ({before_ts}) ← بعد إعادة التشغيل ({after_ts})"
                                )
                            } else {
                                format!(
                                    "Automatic Best Idle Comparison: Auto Baseline ({before_ts}) -> Auto After Reboot ({after_ts})"
                                )
                            };
                            rtl::strong(ui, lang, &hdr, Palette::ACCENT_EMERALD);
                            ui.add_space(4.0);
                            render_open_apps_context_strip(
                                ui,
                                lang,
                                tr_logical(lang, "Before:", "قبل:"),
                                &before.open_user_apps,
                            );
                            render_open_apps_context_strip(
                                ui,
                                lang,
                                tr_logical(lang, "After Reboot:", "بعد إعادة التشغيل:"),
                                &after.open_user_apps,
                            );
                            if has_open_apps_context_mismatch(before, after) {
                                render_context_mismatch_warning(ui, lang);
                            }
                            ui.add_space(4.0);
                            render_key_system_delta_kpis(ui, lang, before, Some(after));
                            render_system_metric_row(ui, lang, tr_logical(lang, "Processes", "العمليات"), Some(before.process_count as f64), Some(after.process_count as f64), "", false);
                            render_system_metric_row(ui, lang, tr_logical(lang, "Threads", "الخيوط"), Some(before.thread_count as f64), Some(after.thread_count as f64), "", false);
                            render_system_metric_row(ui, lang, tr_logical(lang, "Handles", "المقابض"), Some(before.handle_count as f64), Some(after.handle_count as f64), "", false);
                            render_system_metric_row(ui, lang, tr_logical(lang, "Running Services", "الخدمات النشطة"), before.running_services.map(|v| v as f64), after.running_services.map(|v| v as f64), "", false);
                            render_system_metric_row(ui, lang, tr_logical(lang, "RAM In Use", "الذاكرة المستخدمة"), before.ram_used_mb.map(|v| v as f64), after.ram_used_mb.map(|v| v as f64), " MB", false);
                            render_system_metric_row(ui, lang, tr_logical(lang, "CPU Usage", "استخدام المعالج"), before.cpu_pct.map(f64::from), after.cpu_pct.map(f64::from), "%", true);
                            render_system_metric_row(ui, lang, tr_logical(lang, "Disk Activity", "نشاط القرص"), before.disk_io_mbps, after.disk_io_mbps, " MB/s", true);
                        });
                    });
                }
            }
        });
    });
}

fn render_system_resource_comparison(
    ui: &mut Ui,
    state: &mut OptimizerUiState,
    lang: Language,
    host: &OptimizerHostContext<'_>,
) {
    // 1. Primary Automatic Best Idle State Comparison (zero clicks, zero manual typing)
    render_auto_best_idle_card(ui, state, lang);
    ui.add_space(8.0);

    // 2. Optional Manual On-Demand Snapshots (collapsed by default in Simple View, open in Advanced View)
    if host.view_mode.is_advanced() {
        render_manual_system_snapshot_card(ui, state, lang, host);
    } else {
        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::collapsing_section(
                    ui,
                    lang,
                    "r651_manual_sys_snapshots",
                    tr_logical(
                        lang,
                        "Manual On-Demand Snapshots (Prepare Capture / Save Snapshot / Clear Series)",
                        "اللقطات اليدوية عند الطلب (تهيئة القياس / حفظ اللقطة / مسح السلسلة)",
                    ),
                    false,
                    |ui| {
                        render_manual_system_snapshot_card(ui, state, lang, host);
                    },
                );
            });
        });
    }
}

fn render_manual_system_snapshot_card(
    ui: &mut Ui,
    state: &mut OptimizerUiState,
    lang: Language,
    host: &OptimizerHostContext<'_>,
) {
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            let stage = if state.benchmark.library.system_before.is_none() {
                state.benchmark.stage = SeriesStage::Before;
                SeriesStage::Before
            } else {
                state.benchmark.stage
            };
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::strong(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "On-Demand System Resource Snapshot Comparison",
                        "مقارنة لقطات موارد النظام عند الطلب",
                    ),
                    Palette::TEXT_PRIMARY,
                );
                for opt_stage in [
                    SeriesStage::Before,
                    SeriesStage::After,
                    SeriesStage::Rebooted,
                    SeriesStage::Restored,
                ] {
                    let label = opt_stage.label(lang);
                    if rtl::segmented_option(
                        ui,
                        lang,
                        label,
                        opt_stage == stage,
                        true,
                        None,
                        None,
                    )
                    .clicked()
                    {
                        state.benchmark.stage = opt_stage;
                        state.benchmark.settling = None;
                    }
                }
            });
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::small(ui, lang, tr_logical(lang,"Workload / open apps", "الحمل والبرامج المفتوحة"), Palette::TEXT_SECONDARY);
                ui.add(TextEdit::singleline(&mut state.benchmark.workload).char_limit(200));
                let can_capture = stage.available(&state.benchmark.library, boot_identity(state)) && !state.is_scanning();
                let remaining = state.benchmark.settling.filter(|(s,_)| *s == stage)
                    .map(|(_,start)| 60u64.saturating_sub(start.elapsed().as_secs()));
                let label = match remaining {
                    None => format!("{} · {}",tr_logical(lang,"Prepare capture","تهيئة القياس"), stage.label(lang)),
                    Some(0) => format!("{} · {}",tr_logical(lang,"Save snapshot","حفظ اللقطة"), stage.label(lang)),
                    Some(secs) => format!("{} {secs} s",tr_logical(lang,"Settling","استقرار النظام")),
                };
                if remaining.is_some_and(|s| s > 0) { ui.ctx().request_repaint_after(std::time::Duration::from_secs(1)); }
                let clicked = rtl::button_styled_with_min_width(ui,lang,ButtonVariant::Primary,&label,false,can_capture && remaining.is_none_or(|r| r==0),None,None,Some(125.0)).clicked();
                if clicked && remaining.is_none() {
                    state.benchmark.settling = Some((stage,std::time::Instant::now()));
                    state.trigger_async_readonly_scan();
                }
                if clicked && remaining == Some(0) {
                    state.benchmark.settling = None;
                    match capture_live_system_snapshot(state, host) {
                        Ok(snapshot) => {
                            let mut next = state.benchmark.library.clone();
                            match stage {
                                SeriesStage::Before => next.system_before = Some(snapshot),
                                SeriesStage::After => next.system_after = Some(snapshot),
                                SeriesStage::Rebooted => next.system_rebooted = Some(snapshot),
                                SeriesStage::Restored => next.system_restored = Some(snapshot),
                            }
                            state.benchmark.save_library(next);
                        }
                        Err(e) => state.benchmark.last_feedback = Some((SeverityTone::Critical,format!("Windows counters unavailable: {e}"),format!("تعذّرت قراءة عدادات ويندوز: {e}"))),
                    }
                }
                if state.benchmark.library.system_before.is_some() && rtl::button(ui,lang,tr_logical(lang,"Clear series", "مسح سلسلة القياسات")).clicked() { state.benchmark.confirm_clear = true; }
                if state.benchmark.confirm_clear {
                    if rtl::button(ui,lang,tr_logical(lang,"Confirm clear", "تأكيد المسح")).clicked() {
                        let mut next = state.benchmark.library.clone();
                        next.system_before = None;
                        next.system_after = None;
                        next.system_rebooted = None;
                        next.system_restored = None;
                        next.auto_idle_before = None;
                        next.auto_idle_after_reboot = None;
                        next.series_transactions.clear();
                        next.restored_transactions.clear();
                        state.benchmark.settling = None;
                        state.benchmark.save_library(next);
                        state.benchmark.confirm_clear = false;
                    }
                    if rtl::button(ui,lang,tr_logical(lang,"Cancel", "إلغاء")).clicked() {state.benchmark.confirm_clear=false;}
                }
            });
            if stage == SeriesStage::Rebooted || stage == SeriesStage::Restored {
                rtl::small(ui,lang,tr_logical(lang,"After reboot needs a later boot than the After capture. After rollback needs a verified recovery receipt for every tracked application transaction.", "تتطلب لقطة إعادة التشغيل إقلاعاً لاحقاً للقطة «بعد التحسين». وتتطلب لقطة الاستعادة إيصالاً يؤكد استعادة كل معاملة تتبّعها التطبيق."),Palette::TEXT_MUTED);
            }
            // Compact 4-stage progress strip showing which persistent stages are recorded
            ui.add_space(4.0);
            rtl::row_wrapped(ui, lang, |ui| {
                for st in [
                    SeriesStage::Before,
                    SeriesStage::After,
                    SeriesStage::Rebooted,
                    SeriesStage::Restored,
                ] {
                    let saved = st.existing(&state.benchmark.library).is_some();
                    let pill_txt = if saved {
                        format!("✓ {}", st.label(lang))
                    } else {
                        format!("○ {}", st.label(lang))
                    };
                    rtl::pill(
                        ui,
                        lang,
                        if saved {
                            SeverityTone::Ok
                        } else {
                            SeverityTone::Neutral
                        },
                        &pill_txt,
                    );
                }
            });
            ui.add_space(4.0);
            for snapshot in state.benchmark.library.system_before.iter().chain(stage.existing(&state.benchmark.library).filter(|_| stage != SeriesStage::Before)) {
                let clean_plan = snapshot
                    .power_scheme
                    .as_deref()
                    .and_then(crate::ui::screens_optimizer::readable_power_plan_name)
                    .unwrap_or("—");
                let local_captured = format_utc_rfc3339_as_local(&snapshot.captured_at_utc);
                let local_inv = snapshot
                    .inventory_utc
                    .as_deref()
                    .map(format_utc_rfc3339_as_local)
                    .unwrap_or_else(|| "—".to_string());
                let auto_en_summary = format_open_apps_summary(&snapshot.open_user_apps, Language::English);
                let workload_display = if snapshot.workload.trim().is_empty()
                    || snapshot.workload.trim() == auto_en_summary
                {
                    format_open_apps_summary(&snapshot.open_user_apps, lang)
                } else {
                    snapshot.workload.clone()
                };
                let info = format!(
                    "{local_captured} · {} {} / {:.1}s · {}: {clean_plan} · {}: {local_inv} · {workload_display}",
                    snapshot.sample_count,
                    tr_logical(lang, "samples", "عينة"),
                    snapshot.sample_span_ms as f64 / 1000.0,
                    tr_logical(lang, "Power plan", "خطة الطاقة"),
                    tr_logical(lang, "Service inventory", "فحص الخدمات"),
                );
                rtl::small(ui,lang,&info,Palette::TEXT_SECONDARY);
            }
            if !state.benchmark.library.series_transactions.is_empty() {
                let ids = state.benchmark.library.series_transactions.iter().map(u64::to_string).collect::<Vec<_>>().join(", ");
                rtl::small(ui,lang,&format!("{} {ids}",tr_logical(lang,"Tracked transactions","المعاملات المتتبّعة")),Palette::TEXT_SECONDARY);
            }
            ui.add_space(6.0);
            rtl::small(
                ui,
                lang,
                tr_logical(
                    lang,
                    "Tip: Keep the same apps open and let Windows settle idle for 60 seconds before each capture for fair comparisons. For gameplay FPS, switch to Gameplay FPS (PresentMon) above.",
                    "نصيحة: حافظ على نفس البرامج المفتوحة واترك ويندوز مستقراً لمدة 60 ثانية قبل كل لقطة لمقارنة عادلة. لقياس إطارات اللعب FPS، انتقل إلى «أداء الألعاب FPS (PresentMon)» أعلاه.",
                ),
                Palette::TEXT_MUTED,
            );

            ui.add_space(8.0);
            match (&state.benchmark.library.system_before, stage.existing(&state.benchmark.library).filter(|_| stage != SeriesStage::Before)) {
                (None, _) => {
                    subcard_frame(false).show(ui, |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            rtl::label_colored(
                                ui,
                                lang,
                                tr_logical(
                                    lang,
                                    "No system snapshot captured yet. Click 'Prepare capture · Before' before applying tweaks, wait for the 60-second settle window, and save your persistent baseline. Snapshots remain saved across application and Windows restarts.",
                                    "لم يتم حفظ لقطة نظام بعد. اضغط «تهيئة القياس · قبل التحسين» قبل تطبيق التغييرات، وانتظر استقرار النظام لمدة 60 ثانية ثم احفظ اللقطة. تبقى اللقطات محفوظة حتى بعد إغلاق التطبيق أو إعادة تشغيل ويندوز.",
                                ),
                                Palette::TEXT_MUTED,
                            );
                        });
                    });
                }
                (Some(before), None) => {
                    subcard_frame(true).show(ui, |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            let before_ts = format_utc_rfc3339_as_local(&before.captured_at_utc);
                            let hdr = if lang == Language::Arabic {
                                format!("لقطة قبل التحسين محفوظة ({before_ts}).")
                            } else {
                                format!("Before snapshot captured ({before_ts}).")
                            };
                            rtl::strong(ui, lang, &hdr, Palette::ACCENT_PURPLE_SOFT);
                            ui.add_space(4.0);
                            render_system_metric_row(ui, lang, tr_logical(lang, "Processes", "العمليات"), Some(before.process_count as f64), None, "", false);
                            render_system_metric_row(ui, lang, tr_logical(lang, "Threads", "الخيوط"), Some(before.thread_count as f64), None, "", false);
                            render_system_metric_row(ui, lang, tr_logical(lang, "Handles", "المقابض"), Some(before.handle_count as f64), None, "", false);
                            render_system_metric_row(ui, lang, tr_logical(lang, "Running Services", "الخدمات النشطة"), before.running_services.map(|v| v as f64), None, "", false);
                            render_system_metric_row(ui, lang, tr_logical(lang, "RAM In Use", "الذاكرة المستخدمة"), before.ram_used_mb.map(|v| v as f64), None, " MB", false);
                            render_system_metric_row(ui, lang, tr_logical(lang, "CPU Usage", "استخدام المعالج"), before.cpu_pct.map(f64::from), None, "%", true);
                            render_system_metric_row(ui, lang, tr_logical(lang, "Disk Activity", "نشاط القرص"), before.disk_io_mbps, None, " MB/s", true);
                        });
                    });
                }
                (Some(before), Some(after)) => {
                    subcard_frame(true).show(ui, |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            let before_ts = format_utc_rfc3339_as_local(&before.captured_at_utc);
                            let after_ts = format_utc_rfc3339_as_local(&after.captured_at_utc);
                            let hdr = if lang == Language::Arabic {
                                format!(
                                    "المقارنة الفعلية لموارد النظام: قبل ({before_ts}) ← {} ({after_ts})",
                                    stage.label(lang),
                                )
                            } else {
                                format!(
                                    "Measured System Comparison: Before ({before_ts}) -> {} ({after_ts})",
                                    stage.label(lang),
                                )
                            };
                            rtl::strong(ui, lang, &hdr, Palette::ACCENT_EMERALD);
                            ui.add_space(6.0);
                            if has_open_apps_context_mismatch(before, after) {
                                render_context_mismatch_warning(ui, lang);
                            }
                            if let (Some(old), Some(new)) = (&before.service_hosts,&after.service_hosts) {
                                render_system_metric_row(ui, lang, tr_logical(lang,"Distinct processes hosting running services","العمليات المستضيفة لخدمات نشطة"),Some(service_host_count(old) as f64),Some(service_host_count(new) as f64),"",false);
                                for (first, second, en, ar) in [(old,new,"No longer running","لم تعد نشطة"),(new,old,"Newly running","أصبحت نشطة")] {
                                    let names: Vec<_> = first.keys().filter(|name| !second.contains_key(*name)).cloned().collect();
                                    if !names.is_empty() {
                                        rtl::small(ui,lang,&format!("{} · {}",tr_logical(lang,en,ar),names.join(", ")),Palette::TEXT_SECONDARY);
                                    }
                                }
                            }
                            render_system_metric_row(ui, lang, tr_logical(lang, "Processes", "العمليات"), Some(before.process_count as f64), Some(after.process_count as f64), "", false);
                            render_system_metric_row(ui, lang, tr_logical(lang, "Threads", "الخيوط"), Some(before.thread_count as f64), Some(after.thread_count as f64), "", false);
                            render_system_metric_row(ui, lang, tr_logical(lang, "Handles", "المقابض"), Some(before.handle_count as f64), Some(after.handle_count as f64), "", false);
                            render_system_metric_row(ui, lang, tr_logical(lang, "Running Services", "الخدمات النشطة"), before.running_services.map(|v| v as f64), after.running_services.map(|v| v as f64), "", false);
                            render_system_metric_row(ui, lang, tr_logical(lang, "RAM In Use", "الذاكرة المستخدمة"), before.ram_used_mb.map(|v| v as f64), after.ram_used_mb.map(|v| v as f64), " MB", false);
                            render_system_metric_row(ui, lang, tr_logical(lang, "CPU Usage", "استخدام المعالج"), before.cpu_pct.map(f64::from), after.cpu_pct.map(f64::from), "%", true);
                            render_system_metric_row(ui, lang, tr_logical(lang, "Disk Activity", "نشاط القرص"), before.disk_io_mbps, after.disk_io_mbps, " MB/s", true);
                        });
                    });
                }
            }
        });
    });
}

fn render_system_metric_row(
    ui: &mut Ui,
    lang: Language,
    name: &str,
    before: Option<f64>,
    after: Option<f64>,
    unit: &str,
    decimal: bool,
) {
    let fmt = |v: Option<f64>| match v {
        Some(x) if decimal => format!("{x:.2}{unit}"),
        Some(x) => format!("{x:.0}{unit}"),
        None => tr_logical(lang, "Unavailable", "غير متاح").to_owned(),
    };
    let delta_text = match (before, after) {
        (Some(b), Some(a)) => {
            let d = a - b;
            let pct_suffix = if b.abs() > 0.001 {
                format!(" ({:+.1}%)", (d / b) * 100.0)
            } else {
                String::new()
            };
            if decimal {
                format!("{d:+.2}{unit}{pct_suffix}")
            } else {
                format!("{d:+.0}{unit}{pct_suffix}")
            }
        }
        _ => "—".to_owned(),
    };
    let delta_tone = match (before, after) {
        (Some(b), Some(a)) if a < b - 0.01 => SeverityTone::Ok,
        (Some(b), Some(a)) if a > b + 0.01 => SeverityTone::Warn,
        _ => SeverityTone::Neutral,
    };
    rtl::row_wrapped(ui, lang, |ui| {
        rtl::strong(ui, lang, name, Palette::TEXT_PRIMARY);
        let summary = if after.is_some() {
            if lang == Language::Arabic {
                format!("قبل: {} • بعد: {}", fmt(before), fmt(after))
            } else {
                format!("Before: {} • After: {}", fmt(before), fmt(after))
            }
        } else if lang == Language::Arabic {
            format!("قبل: {}", fmt(before))
        } else {
            format!("Before: {}", fmt(before))
        };
        rtl::small(ui, lang, &summary, Palette::TEXT_SECONDARY);
        if after.is_some() {
            rtl::pill(ui, lang, delta_tone, &delta_text);
        }
    });
    ui.add_space(3.0);
}

#[cfg(test)]
mod system_series_tests {
    use super::*;

    #[test]
    fn shared_service_processes_are_counted_once_and_bad_inventory_stays_unknown() {
        use pcdx_optimizer::scan::{Observation, Reading, Scan, Status};
        let mut scan = Scan::new();
        assert!(service_host_inventory(&scan).is_none());
        let rows = ["ServiceA", "ServiceB"]
            .into_iter()
            .map(|s| Reading {
                key: s.into(),
                detail: "318".into(),
                enabled: None,
            })
            .collect();
        scan.insert(
            "service-hosts".into(),
            Observation {
                status: Status::Known,
                rows,
            },
        );
        let inventory = service_host_inventory(&scan).unwrap();
        assert_eq!(inventory.len(), 2);
        assert_eq!(service_host_count(&inventory), 1);
        scan.get_mut("service-hosts").unwrap().rows[1].detail = "0".into();
        assert!(service_host_inventory(&scan).is_none());
    }
    #[test]
    fn fresh_distinct_window_and_independent_stage_receipts() {
        let samples = [
            (5000, 100., 8.),
            (10_000, 10., 2.),
            (10_000, 99., 9.),
            (15_000, 20., 4.),
            (20_000, 30., 6.),
            (21_000, 5., 1.),
        ];
        assert_eq!(
            sample_window(samples.into_iter(), 20_000),
            (4, 15_000, Some(40.), Some(5.))
        );
        assert!(sample_window(samples.into_iter(), 40_000).2.is_none());
        assert!(sample_window([(20_000, 0., 0.)].into_iter(), 20_000)
            .3
            .is_none());
        let snapshot = SystemResourceSnapshot {
            boot_utc: Some("2026-12-01T12:00:00Z".into()),
            ..Default::default()
        };
        let mut state = BenchmarkLibraryState::default();
        assert!(!SeriesStage::After.available(&state, None));
        state.system_before = Some(snapshot.clone());
        state.system_after = Some(snapshot);
        assert!(!SeriesStage::Rebooted.available(&state, Some("2026-12-01T12:00:00Z")));
        assert!(!SeriesStage::Rebooted.available(&state, None));
        assert!(SeriesStage::Rebooted.available(&state, Some("2026-12-02T12:00:00Z")));
        assert!(!SeriesStage::Rebooted.available(&state, Some("2026-12-01T11:00:00Z")));
        assert!(!SeriesStage::Rebooted.available(&state, Some("invalid")));
        state.series_transactions.extend([3, 4]);
        state.restored_transactions.extend([4, 9]);
        assert!(!SeriesStage::Restored.available(&state, None));
        state.restored_transactions.insert(3);
        assert!(SeriesStage::Restored.available(&state, None));
        state.system_restored = Some(SystemResourceSnapshot::default());
        let decoded: BenchmarkLibraryState =
            serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
        assert!(!SeriesStage::Restored.available(&decoded, None));
        assert_eq!(decoded.series_transactions, state.series_transactions);
    }

    #[test]
    fn readable_power_plan_and_optional_chart_metrics_distinguish_unavailable_from_zero() {
        use crate::ui::screens_optimizer::readable_power_plan_name;
        assert_eq!(
            readable_power_plan_name(
                "Power Scheme GUID: a284b342-d427-4254-9f46-3f850b1a2dc2  (Khorvie's PowerPlan) *"
            ),
            Some("Khorvie's PowerPlan")
        );
        assert_eq!(readable_power_plan_name("Balanced"), Some("Balanced"));
        assert_eq!(
            readable_power_plan_name("Power Scheme GUID: 381b4222-f694-41f0-9685-ff5bb260df2e"),
            None
        );

        use crate::diagnostics::v7_benchmark::{
            AaNoiseFloor, BenchmarkMetricDelta, MetricDirection,
        };
        let report = BenchmarkComparisonReport {
            verdict: BenchmarkVerdict::InsufficientEvidence,
            statistical_confidence: StatisticalConfidence::Insufficient,
            condition_verification: ConditionVerificationStatus::MissingCriticalMetadata,
            paired_analysis_used: false,
            baseline_run_count: 1,
            candidate_run_count: 1,
            contains_synthetic_fixtures: false,
            noise_floor: AaNoiseFloor {
                calibrated_from_aa: false,
                aa_run_count: 1,
                avg_fps_noise_pct: 2.0,
                low_1_pct_noise_pct: 3.5,
                low_0_1_pct_noise_pct: 5.0,
                frame_time_noise_pct: 3.0,
                stutter_rate_noise_abs: 0.5,
                explanation_en: String::new(),
                explanation_ar: String::new(),
            },
            validity_blockers_en: Vec::new(),
            validity_blockers_ar: Vec::new(),
            missing_critical_metadata_en: Vec::new(),
            missing_critical_metadata_ar: Vec::new(),
            missing_metadata_notes_en: Vec::new(),
            missing_metadata_notes_ar: Vec::new(),
            methodology_summary_en: String::new(),
            methodology_summary_ar: String::new(),
            verdict_explanation_en: String::new(),
            verdict_explanation_ar: String::new(),
            metrics: vec![
                BenchmarkMetricDelta {
                    key: "avg_fps".into(),
                    label_en: "Avg FPS".into(),
                    label_ar: "متوسط FPS".into(),
                    unit: "FPS".into(),
                    direction: MetricDirection::HigherIsBetter,
                    baseline_mean: Some(120.0),
                    candidate_mean: Some(132.0),
                    baseline_stddev: None,
                    candidate_stddev: None,
                    delta_abs: Some(12.0),
                    delta_pct: Some(10.0),
                    noise_threshold_pct: Some(2.0),
                    noise_threshold_abs: None,
                    paired_t_stat: None,
                    outcome: MetricOutcome::Improved,
                    note_en: None,
                    note_ar: None,
                },
                BenchmarkMetricDelta {
                    key: "low_0_1_pct_fps".into(),
                    label_en: "0.1% Low".into(),
                    label_ar: "أدنى 0.1%".into(),
                    unit: "FPS".into(),
                    direction: MetricDirection::HigherIsBetter,
                    baseline_mean: None,
                    candidate_mean: Some(0.0),
                    baseline_stddev: None,
                    candidate_stddev: None,
                    delta_abs: None,
                    delta_pct: None,
                    noise_threshold_pct: Some(5.0),
                    noise_threshold_abs: None,
                    paired_t_stat: None,
                    outcome: MetricOutcome::Unavailable,
                    note_en: None,
                    note_ar: None,
                },
            ],
        };
        assert_eq!(
            find_metric_optional(&report, "avg_fps"),
            (Some(120.0), Some(132.0))
        );
        // Unavailable baseline MUST stay None (never coerced to 0.0), distinct from Some(0.0)!
        assert_eq!(
            find_metric_optional(&report, "low_0_1_pct_fps"),
            (None, Some(0.0))
        );
        assert_eq!(find_metric_optional(&report, "missing_key"), (None, None));
    }
}
