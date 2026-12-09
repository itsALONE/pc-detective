pub mod app_names;
pub mod charts;
pub mod dashboard;
pub mod i18n;
pub mod icons;
pub mod locale_catalog;
pub mod rtl;
pub mod screens_essential_apps;
pub mod screens_game;
pub mod screens_game_history;
pub mod screens_optimizer;
pub mod screens_optimizer_benchmark;
pub mod screens_optimizer_health;
pub mod screens_optimizer_profiles;
pub mod spike_explorer;
pub mod theme;

pub use rtl::{
    adaptive_hardware_gauge, compute_gauge_segments, compute_semicircle_gauge_geometry,
    evaluate_gauge_metric, hardware_gauge_card, is_sample_stale, paint_luminous_galley,
    AdaptiveHardwareGauge, GaugeArcGeometry, GaugeEvaluation, GaugeMetricKind,
    GaugeSegmentGeometry, GaugeSeverity, HardwareGaugeCard, HardwareGaugeResponse, MetricState,
    EMPTY_GAUGE_METRICS,
};

use crate::settings::{Language, UiViewMode};
use crate::ui::locale_catalog::TextKey;
use crate::ui::theme::Palette;
use egui::{
    Color32, Context, FontDefinitions, FontFamily, FontId, Rounding, Stroke, TextStyle, Visuals,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum AppArea {
    #[default]
    Detective,
    Optimizer,
    EssentialApps,
    Recovery,
}

impl AppArea {
    pub const ALL: [AppArea; 4] = [
        AppArea::Detective,
        AppArea::Optimizer,
        AppArea::EssentialApps,
        AppArea::Recovery,
    ];

    pub const fn label_logical(self, lang: Language) -> &'static str {
        match (self, lang) {
            (AppArea::Detective, Language::English) => "Detective",
            (AppArea::Detective, Language::Arabic) => "المحقق",
            (AppArea::Optimizer, Language::English) => "Optimizer",
            (AppArea::Optimizer, Language::Arabic) => "المحسّن",
            (AppArea::EssentialApps, Language::English) => "Essential Apps",
            (AppArea::EssentialApps, Language::Arabic) => "التطبيقات الأساسية",
            (AppArea::Recovery, Language::English) => "Recovery",
            (AppArea::Recovery, Language::Arabic) => "الاسترداد",
        }
    }

    pub const fn tooltip_logical(self, lang: Language) -> &'static str {
        match (self, lang) {
            (AppArea::Detective, Language::English) => {
                "Hardware, crash, event, and game performance forensics (15 screens)"
            }
            (AppArea::Detective, Language::Arabic) => {
                "تشخيص العتاد والأعطال وسجل الأحداث وأداء الألعاب (15 شاشة)"
            }
            (AppArea::Optimizer, Language::English) => {
                "Safe Windows tweaks, Gaming Profiles, Before & After benchmarks, Health Check & protected rollback"
            }
            (AppArea::Optimizer, Language::Arabic) => {
                "تحسينات ويندوز الآمنة وملفات الألعاب ومقارنة الأداء قبل وبعد وفحص السلامة مع الاسترداد المحمي"
            }
            (AppArea::EssentialApps, Language::English) => {
                "Post-format official Microsoft Winget app installer (39 curated apps, zero hosted binaries)"
            }
            (AppArea::EssentialApps, Language::Arabic) => {
                "مثبّت التطبيقات الأساسية بعد الفورمات عبر Winget الرسمي (39 تطبيقاً موثقاً)"
            }
            (AppArea::Recovery, Language::English) => {
                "Protected recovery status, verified transaction rollback, and emergency recovery tools"
            }
            (AppArea::Recovery, Language::Arabic) => {
                "حالة الاسترداد المحمي والتراجع الموثّق عن المعاملات وأدوات الاسترداد الطارئ"
            }
        }
    }

    pub fn from_arg(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "detective" | "diagnostics" | "diag" => Some(AppArea::Detective),
            "optimizer" | "opt" | "tweaks" => Some(AppArea::Optimizer),
            "essential_apps" | "essential-apps" | "apps" | "winget" => Some(AppArea::EssentialApps),
            "recovery" | "rec" | "rollback" => Some(AppArea::Recovery),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScreenTab {
    CommandCenter,
    LiveHardwareMonitor,
    CpuDetective,
    GpuDetective,
    RamDetective,
    SsdStorageHealth,
    FreezeCrashDetective,
    WindowsEventAnalyzer,
    ProcessExplorer,
    BottleneckAnalyzer,
    HistoricalTimeline,
    AiAssistant,
    ReportCenter,
    SettingsAndPerformance,
    GamePerformanceDetective,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SidebarGroup {
    HomeOverview,
    HardwareMonitoring,
    GamesAndPerformance,
    CrashesAndDiagnostics,
    ReportsAndTools,
    Settings,
}

impl SidebarGroup {
    pub const ALL: [SidebarGroup; 6] = [
        SidebarGroup::HomeOverview,
        SidebarGroup::HardwareMonitoring,
        SidebarGroup::GamesAndPerformance,
        SidebarGroup::CrashesAndDiagnostics,
        SidebarGroup::ReportsAndTools,
        SidebarGroup::Settings,
    ];

    pub const fn title_logical(self, lang: Language) -> &'static str {
        match (self, lang) {
            (SidebarGroup::HomeOverview, Language::English) => "HOME & OVERVIEW",
            (SidebarGroup::HomeOverview, Language::Arabic) => "الرئيسية والنظرة العامة",
            (SidebarGroup::HardwareMonitoring, Language::English) => "HARDWARE MONITORING",
            (SidebarGroup::HardwareMonitoring, Language::Arabic) => "مراقبة العتاد",
            (SidebarGroup::GamesAndPerformance, Language::English) => "GAMES & PERFORMANCE",
            (SidebarGroup::GamesAndPerformance, Language::Arabic) => "الألعاب والأداء",
            (SidebarGroup::CrashesAndDiagnostics, Language::English) => "CRASHES & DIAGNOSTICS",
            (SidebarGroup::CrashesAndDiagnostics, Language::Arabic) => "الأعطال والتشخيص",
            (SidebarGroup::ReportsAndTools, Language::English) => "REPORTS & TOOLS",
            (SidebarGroup::ReportsAndTools, Language::Arabic) => "التقارير والأدوات",
            (SidebarGroup::Settings, Language::English) => "SETTINGS",
            (SidebarGroup::Settings, Language::Arabic) => "الإعدادات",
        }
    }

    pub const fn tabs(self) -> &'static [ScreenTab] {
        match self {
            SidebarGroup::HomeOverview => &[ScreenTab::CommandCenter],
            SidebarGroup::HardwareMonitoring => &[
                ScreenTab::LiveHardwareMonitor,
                ScreenTab::CpuDetective,
                ScreenTab::GpuDetective,
                ScreenTab::RamDetective,
                ScreenTab::SsdStorageHealth,
            ],
            SidebarGroup::GamesAndPerformance => &[
                ScreenTab::GamePerformanceDetective,
                ScreenTab::ProcessExplorer,
                ScreenTab::BottleneckAnalyzer,
            ],
            SidebarGroup::CrashesAndDiagnostics => &[
                ScreenTab::FreezeCrashDetective,
                ScreenTab::WindowsEventAnalyzer,
                ScreenTab::HistoricalTimeline,
            ],
            SidebarGroup::ReportsAndTools => &[ScreenTab::AiAssistant, ScreenTab::ReportCenter],
            SidebarGroup::Settings => &[ScreenTab::SettingsAndPerformance],
        }
    }
}

impl ScreenTab {
    pub fn all() -> &'static [ScreenTab] {
        &[
            ScreenTab::CommandCenter,
            ScreenTab::LiveHardwareMonitor,
            ScreenTab::CpuDetective,
            ScreenTab::GpuDetective,
            ScreenTab::RamDetective,
            ScreenTab::SsdStorageHealth,
            ScreenTab::FreezeCrashDetective,
            ScreenTab::WindowsEventAnalyzer,
            ScreenTab::ProcessExplorer,
            ScreenTab::BottleneckAnalyzer,
            ScreenTab::HistoricalTimeline,
            ScreenTab::AiAssistant,
            ScreenTab::ReportCenter,
            ScreenTab::SettingsAndPerformance,
            ScreenTab::GamePerformanceDetective,
        ]
    }

    pub const fn sidebar_group(&self) -> SidebarGroup {
        match self {
            ScreenTab::CommandCenter => SidebarGroup::HomeOverview,
            ScreenTab::LiveHardwareMonitor
            | ScreenTab::CpuDetective
            | ScreenTab::GpuDetective
            | ScreenTab::RamDetective
            | ScreenTab::SsdStorageHealth => SidebarGroup::HardwareMonitoring,
            ScreenTab::GamePerformanceDetective
            | ScreenTab::ProcessExplorer
            | ScreenTab::BottleneckAnalyzer => SidebarGroup::GamesAndPerformance,
            ScreenTab::FreezeCrashDetective
            | ScreenTab::WindowsEventAnalyzer
            | ScreenTab::HistoricalTimeline => SidebarGroup::CrashesAndDiagnostics,
            ScreenTab::AiAssistant | ScreenTab::ReportCenter => SidebarGroup::ReportsAndTools,
            ScreenTab::SettingsAndPerformance => SidebarGroup::Settings,
        }
    }

    pub const fn compact_badge(&self) -> &'static str {
        match self {
            ScreenTab::CommandCenter => "01",
            ScreenTab::LiveHardwareMonitor => "02",
            ScreenTab::CpuDetective => "03",
            ScreenTab::GpuDetective => "04",
            ScreenTab::RamDetective => "05",
            ScreenTab::SsdStorageHealth => "06",
            ScreenTab::FreezeCrashDetective => "07",
            ScreenTab::WindowsEventAnalyzer => "08",
            ScreenTab::ProcessExplorer => "09",
            ScreenTab::BottleneckAnalyzer => "10",
            ScreenTab::HistoricalTimeline => "11",
            ScreenTab::AiAssistant => "12",
            ScreenTab::ReportCenter => "13",
            ScreenTab::SettingsAndPerformance => "14",
            ScreenTab::GamePerformanceDetective => "15",
        }
    }

    pub const fn simple_nav_logical(&self, lang: Language) -> &'static str {
        match (self, lang) {
            (ScreenTab::CommandCenter, Language::English) => "Overview",
            (ScreenTab::CommandCenter, Language::Arabic) => "النظرة العامة",
            (ScreenTab::LiveHardwareMonitor, Language::English) => "Live Monitor",
            (ScreenTab::LiveHardwareMonitor, Language::Arabic) => "المراقبة الحية",
            (ScreenTab::CpuDetective, Language::English) => "Processor (CPU)",
            (ScreenTab::CpuDetective, Language::Arabic) => "المعالج",
            (ScreenTab::GpuDetective, Language::English) => "Graphics (GPU)",
            (ScreenTab::GpuDetective, Language::Arabic) => "كارت الشاشة",
            (ScreenTab::RamDetective, Language::English) => "Memory (RAM)",
            (ScreenTab::RamDetective, Language::Arabic) => "الذاكرة (RAM)",
            (ScreenTab::SsdStorageHealth, Language::English) => "Disks & SSD",
            (ScreenTab::SsdStorageHealth, Language::Arabic) => "الأقراص والتخزين",
            (ScreenTab::GamePerformanceDetective, Language::English) => "Games & FPS",
            (ScreenTab::GamePerformanceDetective, Language::Arabic) => "أداء الألعاب و FPS",
            (ScreenTab::ProcessExplorer, Language::English) => "Running Apps",
            (ScreenTab::ProcessExplorer, Language::Arabic) => "البرامج الجارية",
            (ScreenTab::BottleneckAnalyzer, Language::English) => "Bottlenecks",
            (ScreenTab::BottleneckAnalyzer, Language::Arabic) => "تحليل الاختناق",
            (ScreenTab::FreezeCrashDetective, Language::English) => "Crashes & Freezes",
            (ScreenTab::FreezeCrashDetective, Language::Arabic) => "الأعطال والتجمد",
            (ScreenTab::WindowsEventAnalyzer, Language::English) => "System Events",
            (ScreenTab::WindowsEventAnalyzer, Language::Arabic) => "سجل أحداث النظام",
            (ScreenTab::HistoricalTimeline, Language::English) => "System Timeline",
            (ScreenTab::HistoricalTimeline, Language::Arabic) => "الخط الزمني للنظام",
            (ScreenTab::AiAssistant, Language::English) => "Smart Assistant",
            (ScreenTab::AiAssistant, Language::Arabic) => "المساعد الذكي",
            (ScreenTab::ReportCenter, Language::English) => "Reports & Export",
            (ScreenTab::ReportCenter, Language::Arabic) => "التقارير والتصدير",
            (ScreenTab::SettingsAndPerformance, Language::English) => "Settings",
            (ScreenTab::SettingsAndPerformance, Language::Arabic) => "الإعدادات",
        }
    }

    pub fn sidebar_label_logical(
        &self,
        lang: Language,
        view_mode: UiViewMode,
        compact: bool,
    ) -> &'static str {
        if compact {
            self.compact_badge()
        } else if view_mode.is_advanced() {
            self.logical_title(lang)
        } else {
            self.simple_nav_logical(lang)
        }
    }

    pub const fn title_key(&self) -> TextKey {
        match self {
            ScreenTab::CommandCenter => TextKey::Tab01CommandCenter,
            ScreenTab::LiveHardwareMonitor => TextKey::Tab02LiveMonitor,
            ScreenTab::CpuDetective => TextKey::Tab03CpuDetective,
            ScreenTab::GpuDetective => TextKey::Tab04GpuDetective,
            ScreenTab::RamDetective => TextKey::Tab05RamDetective,
            ScreenTab::SsdStorageHealth => TextKey::Tab06StorageHealth,
            ScreenTab::FreezeCrashDetective => TextKey::Tab07FreezeDetective,
            ScreenTab::WindowsEventAnalyzer => TextKey::Tab08EventAnalyzer,
            ScreenTab::ProcessExplorer => TextKey::Tab09ProcessExplorer,
            ScreenTab::BottleneckAnalyzer => TextKey::Tab10BottleneckAnalyzer,
            ScreenTab::HistoricalTimeline => TextKey::Tab11HistoricalTimeline,
            ScreenTab::AiAssistant => TextKey::Tab12AiAssistant,
            ScreenTab::ReportCenter => TextKey::Tab13ReportCenter,
            ScreenTab::SettingsAndPerformance => TextKey::Tab14Settings,
            ScreenTab::GamePerformanceDetective => TextKey::Tab15GameDetective,
        }
    }

    pub fn logical_title(&self, lang: crate::settings::Language) -> &'static str {
        self.title_key().logical(lang)
    }

    pub fn title(&self, lang: crate::settings::Language) -> String {
        let key = self.title_key();
        i18n::tr(lang, key.en(), key.ar())
    }
}

/// Loads Windows native `Segoe UI` / `Tahoma` font fallback for Arabic glyphs and configures
/// a dark workstation theme without continuous animation overhead.
pub fn configure_workstation_theme_and_fonts(ctx: &Context) {
    let mut fonts = FontDefinitions::default();

    // Load system fonts on Windows: Segoe UI for Latin + Tahoma/Arial for full Arabic glyph coverage
    #[cfg(target_os = "windows")]
    {
        if let Ok(bytes) = std::fs::read("C:\\Windows\\Fonts\\segoeui.ttf") {
            fonts
                .font_data
                .insert("segoeui".to_owned(), egui::FontData::from_owned(bytes));
        }
        if let Ok(bytes) = std::fs::read("C:\\Windows\\Fonts\\tahoma.ttf") {
            fonts
                .font_data
                .insert("tahoma".to_owned(), egui::FontData::from_owned(bytes));
        }
        if let Ok(bytes) = std::fs::read("C:\\Windows\\Fonts\\arial.ttf") {
            fonts
                .font_data
                .insert("arial".to_owned(), egui::FontData::from_owned(bytes));
        }

        if let Some(vec) = fonts.families.get_mut(&FontFamily::Proportional) {
            // Priority: segoeui -> tahoma (Arabic glyphs) -> arial
            vec.insert(0, "segoeui".to_owned());
            vec.insert(1, "tahoma".to_owned());
            vec.insert(2, "arial".to_owned());
        }
        if let Some(vec) = fonts.families.get_mut(&FontFamily::Monospace) {
            vec.push("tahoma".to_owned());
        }
    }

    ctx.set_fonts(fonts);

    let mut style = (*ctx.style()).clone();
    style.text_styles.insert(
        TextStyle::Heading,
        FontId::new(20.5, FontFamily::Proportional),
    );
    style
        .text_styles
        .insert(TextStyle::Body, FontId::new(15.0, FontFamily::Proportional));
    style.text_styles.insert(
        TextStyle::Button,
        FontId::new(14.0, FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Small,
        FontId::new(13.0, FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Monospace,
        FontId::new(13.5, FontFamily::Monospace),
    );
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(12.0, 6.0);
    style.spacing.indent = 16.0;

    let mut visuals = Visuals::dark();
    visuals.panel_fill = Palette::BG_CANVAS;
    visuals.window_fill = Palette::BG_SIDEBAR;
    visuals.extreme_bg_color = Color32::from_rgb(6, 6, 9);
    visuals.widgets.noninteractive.bg_fill = Palette::BG_CARD;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, Palette::BORDER_SUBTLE);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, Palette::TEXT_SECONDARY);
    visuals.widgets.inactive.bg_fill = Palette::BG_ELEVATED;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, Color32::from_rgb(52, 50, 74));
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, Palette::TEXT_PRIMARY);
    visuals.widgets.hovered.bg_fill = Palette::BG_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.2, Palette::BORDER_STRONG);
    visuals.widgets.active.bg_fill = Palette::BG_SELECTED;
    visuals.widgets.active.bg_stroke = Stroke::new(1.4, Palette::ACCENT_TEAL);
    visuals.selection.bg_fill = Palette::BG_ACTIVE;
    visuals.selection.stroke = Stroke::new(1.2, Palette::ACCENT_TEAL);
    visuals.widgets.noninteractive.rounding = Rounding::same(8.0);
    visuals.widgets.inactive.rounding = Rounding::same(7.0);
    visuals.widgets.hovered.rounding = Rounding::same(7.0);
    visuals.widgets.active.rounding = Rounding::same(7.0);
    style.visuals = visuals;
    ctx.set_theme(egui::ThemePreference::Dark);
    ctx.set_style_of(egui::Theme::Dark, style.clone());
    ctx.set_style_of(egui::Theme::Light, style.clone());
    ctx.set_style(style);
}

#[cfg(test)]
mod theme_tests {
    use super::*;

    #[test]
    fn workstation_theme_stays_obsidian_dark_even_under_light_preference() {
        let ctx = egui::Context::default();
        // Simulate Windows Light Mode default before theme configuration
        ctx.set_theme(egui::ThemePreference::Light);
        configure_workstation_theme_and_fonts(&ctx);

        assert_eq!(ctx.theme(), egui::Theme::Dark);
        assert_eq!(ctx.style().visuals.panel_fill, Palette::BG_CANVAS);
        assert_eq!(ctx.style().visuals.window_fill, Palette::BG_SIDEBAR);
        assert!(ctx.style().visuals.dark_mode);

        // Even if an OS theme event toggles preference to Light, both slots stay obsidian dark.
        ctx.set_theme(egui::ThemePreference::Light);
        assert_eq!(ctx.style().visuals.panel_fill, Palette::BG_CANVAS);
        assert_eq!(ctx.style().visuals.window_fill, Palette::BG_SIDEBAR);
        assert!(ctx.style().visuals.dark_mode);
    }
}
