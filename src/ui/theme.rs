use crate::diagnostics::EvidenceStatus;
use crate::settings::Language;
use egui::{Color32, Margin, Rounding, Stroke, Ui};

/// Workstation obsidian dark & purple theme color tokens (V7)
pub struct Palette;

impl Palette {
    pub const BG_CANVAS: Color32 = Color32::from_rgb(9, 9, 13);
    pub const BG_SIDEBAR: Color32 = Color32::from_rgb(14, 14, 20);
    pub const BG_CARD: Color32 = Color32::from_rgb(19, 19, 27);
    pub const BG_CARD_ALT: Color32 = Color32::from_rgb(24, 24, 34);
    pub const BG_ELEVATED: Color32 = Color32::from_rgb(32, 32, 46);
    pub const BG_HOVER: Color32 = Color32::from_rgb(42, 40, 61);
    pub const BG_ACTIVE: Color32 = Color32::from_rgb(46, 29, 82);
    pub const BG_SELECTED: Color32 = Color32::from_rgb(91, 33, 182);
    pub const BORDER_SUBTLE: Color32 = Color32::from_rgb(38, 38, 54);
    pub const BORDER_STRONG: Color32 = Color32::from_rgb(139, 92, 246);

    pub const ACCENT_PURPLE: Color32 = Color32::from_rgb(139, 92, 246); // #8B5CF6
    pub const ACCENT_PURPLE_SOFT: Color32 = Color32::from_rgb(167, 139, 250); // #A78BFA
    pub const ACCENT_CYAN: Color32 = Color32::from_rgb(139, 92, 246);
    pub const ACCENT_TEAL: Color32 = Color32::from_rgb(167, 139, 250);
    pub const ACCENT_BLUE: Color32 = Color32::from_rgb(124, 58, 237);
    pub const ACCENT_EMERALD: Color32 = Color32::from_rgb(16, 185, 129);
    pub const ACCENT_AMBER: Color32 = Color32::from_rgb(245, 158, 11);
    pub const ACCENT_ROSE: Color32 = Color32::from_rgb(239, 68, 68);
    pub const ACCENT_VIOLET: Color32 = Color32::from_rgb(168, 85, 247);
    pub const ACCENT_SLATE: Color32 = Color32::from_rgb(148, 163, 184);

    pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(243, 244, 248);
    pub const TEXT_LUMINOUS: Color32 = Color32::WHITE; // #FFFFFF
    pub const TEXT_GLOW_WHITE: Color32 = Color32::from_rgba_premultiplied(30, 32, 34, 34);
    pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(203, 206, 220);
    pub const TEXT_MUTED: Color32 = Color32::from_rgb(144, 148, 168);

    // V6.7 Minimalist Hardware Gauge Card Tokens (harmonized with Obsidian Purple theme)
    pub const GAUGE_CARD_BG: Color32 = Color32::from_rgb(16, 16, 23);
    pub const GAUGE_CARD_BG_HOVER: Color32 = Color32::from_rgb(24, 24, 34);
    pub const GAUGE_CARD_BG_ACTIVE: Color32 = Color32::from_rgb(33, 27, 52);
    pub const GAUGE_TRACK_INACTIVE: Color32 = Color32::from_rgb(36, 36, 52);
    pub const GAUGE_TRACK_UNAVAILABLE: Color32 = Color32::from_rgb(26, 26, 38);
    pub const GAUGE_ARC_BLUE_LOW: Color32 = Color32::from_rgb(109, 40, 217);
    pub const GAUGE_ARC_BLUE_HIGH: Color32 = Color32::from_rgb(167, 139, 250);

    // V6.9 Adaptive 5-Band Semantic Gauge Tokens
    pub const GAUGE_NORMAL_LOW: Color32 = Color32::from_rgb(2, 132, 199); // #0284C7
    pub const GAUGE_NORMAL_HIGH: Color32 = Color32::from_rgb(56, 189, 248); // #38BDF8
    pub const GAUGE_MODERATE_LOW: Color32 = Color32::from_rgb(8, 145, 178); // #0891B2
    pub const GAUGE_MODERATE_HIGH: Color32 = Color32::from_rgb(45, 212, 191); // #2DD4BF
    pub const GAUGE_ELEVATED_LOW: Color32 = Color32::from_rgb(217, 119, 6); // #D97706
    pub const GAUGE_ELEVATED_HIGH: Color32 = Color32::from_rgb(251, 191, 36); // #FBBF24
    pub const GAUGE_HIGH_LOW: Color32 = Color32::from_rgb(234, 88, 12); // #EA580C
    pub const GAUGE_HIGH_HIGH: Color32 = Color32::from_rgb(251, 146, 60); // #FB923C
    pub const GAUGE_CRITICAL_LOW: Color32 = Color32::from_rgb(220, 38, 38); // #DC2626
    pub const GAUGE_CRITICAL_HIGH: Color32 = Color32::from_rgb(248, 113, 113); // #F87171
    pub const GAUGE_UNAVAILABLE: Color32 = Color32::from_rgb(51, 65, 85); // #334155 (Grey)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonVariant {
    Primary,
    Secondary,
    Destructive,
    Navigation,
    Tab,
    Icon,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeverityTone {
    Ok,
    Info,
    Warn,
    Critical,
    Neutral,
}

impl SeverityTone {
    pub fn color(self) -> Color32 {
        match self {
            SeverityTone::Ok => Palette::ACCENT_EMERALD,
            SeverityTone::Info => Palette::ACCENT_CYAN,
            SeverityTone::Warn => Palette::ACCENT_AMBER,
            SeverityTone::Critical => Palette::ACCENT_ROSE,
            SeverityTone::Neutral => Palette::ACCENT_SLATE,
        }
    }

    pub fn pill_fill(self) -> Color32 {
        match self {
            SeverityTone::Ok => Color32::from_rgb(11, 48, 39),
            _ => {
                let c = self.color();
                Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), 28)
            }
        }
    }

    pub fn pill_text_color(self) -> Color32 {
        match self {
            SeverityTone::Ok => Color32::from_rgb(134, 239, 198),
            _ => self.color(),
        }
    }

    pub fn from_evidence(status: EvidenceStatus) -> Self {
        match status {
            EvidenceStatus::VerifiedObservation => SeverityTone::Info,
            EvidenceStatus::SupportedHypothesis => SeverityTone::Warn,
            EvidenceStatus::InsufficientEvidence => SeverityTone::Neutral,
        }
    }
}

/// Computes responsive column count for grids/cards so 1200x720, 1366x768, 1920x1080,
/// and 2560x1440 (plus Windows DPI scaling) remain readable without label clipping.
pub fn responsive_cols(ui: &Ui, min_card_width: f32, max_cols: usize) -> usize {
    let w = ui.available_width().max(240.0);
    let fit = (w / min_card_width.max(160.0)).floor() as usize;
    fit.clamp(1, max_cols.max(1))
}

pub fn card_frame() -> egui::Frame {
    egui::Frame::none()
        .fill(Palette::BG_CARD)
        .stroke(Stroke::new(1.0, Palette::BORDER_SUBTLE))
        .rounding(Rounding::same(8.0))
        .inner_margin(Margin::symmetric(12.0, 10.0))
}

pub fn subcard_frame(selected: bool) -> egui::Frame {
    egui::Frame::none()
        .fill(if selected {
            Color32::from_rgba_unmultiplied(124, 58, 237, 28)
        } else {
            Palette::BG_CARD_ALT
        })
        .stroke(Stroke::new(
            1.0,
            if selected {
                Palette::BORDER_STRONG
            } else {
                Palette::BORDER_SUBTLE
            },
        ))
        .rounding(Rounding::same(6.0))
        .inner_margin(Margin::symmetric(10.0, 7.0))
}

pub fn compact_row_frame(selected: bool) -> egui::Frame {
    egui::Frame::none()
        .fill(if selected {
            Color32::from_rgba_unmultiplied(124, 58, 237, 30)
        } else {
            Palette::BG_CARD_ALT
        })
        .stroke(Stroke::new(
            1.0,
            if selected {
                Palette::BORDER_STRONG
            } else {
                Palette::BORDER_SUBTLE
            },
        ))
        .rounding(Rounding::same(6.0))
        .inner_margin(Margin::symmetric(10.0, 6.0))
}

pub fn subnav_bar_frame() -> egui::Frame {
    egui::Frame::none()
        .fill(Color32::from_rgb(16, 16, 23))
        .stroke(Stroke::new(1.0, Palette::BORDER_SUBTLE))
        .rounding(Rounding::same(8.0))
        .inner_margin(Margin::symmetric(8.0, 5.0))
}

pub fn status_strip_frame() -> egui::Frame {
    egui::Frame::none()
        .fill(Palette::BG_CARD_ALT)
        .stroke(Stroke::new(1.0, Palette::BORDER_SUBTLE))
        .rounding(Rounding::same(8.0))
        .inner_margin(Margin::symmetric(12.0, 8.0))
}

pub fn section_spacer(ui: &mut Ui) {
    ui.add_space(8.0);
}

pub fn sidebar_width(viewport_width: f32, lang: Language) -> f32 {
    sidebar_width_mode(viewport_width, lang, false)
}

pub fn sidebar_width_mode(viewport_width: f32, lang: Language, compact: bool) -> f32 {
    if compact {
        return 62.0;
    }
    let base = if lang == Language::Arabic {
        242.0
    } else {
        256.0
    };
    if viewport_width < 1320.0 {
        (viewport_width * 0.185).clamp(200.0, base)
    } else {
        base
    }
}
