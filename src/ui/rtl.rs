use crate::settings::Language;
use crate::ui::i18n::{
    contains_arabic, shape_arabic_for_egui, shape_embedded_arabic_in_ltr,
    wrap_and_shape_arabic_with_measurer,
};
use crate::ui::theme::{ButtonVariant, Palette, SeverityTone};
use egui::{
    text::LayoutJob, Align, Color32, Direction, FontId, Layout, Response, RichText, Rounding,
    Sense, Stroke, TextFormat, TextStyle, Ui,
};

pub fn text_align(lang: Language) -> Align {
    match lang {
        Language::English => Align::LEFT,
        Language::Arabic => Align::RIGHT,
    }
}

/// Renders container contents top-down with natural reading alignment (LEFT in English, RIGHT in Arabic)
/// and expands to available card width so panels stay aligned symmetrically.
pub fn card_scope<R>(ui: &mut Ui, lang: Language, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
    ui.set_min_width(ui.available_width());
    ui.with_layout(Layout::top_down(text_align(lang)), add_contents)
        .inner
}

/// Resets alignment to LTR `TopDown(Align::LEFT)` around `egui::Grid` and grid scroll areas.
/// `egui::Grid` is documented LTR-only and can propagate `f32::INFINITY` bounds inside
/// `TopDown(Align::RIGHT)` vertical `ScrollArea`s when not isolated.
pub fn ltr_grid_scope<R>(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
    ui.with_layout(Layout::top_down(Align::LEFT), add_contents)
        .inner
}

/// Renders a horizontal strip respecting reading direction (LTR for English, RTL for Arabic)
/// with clean line wrapping so labels/buttons never clip at 1200x720 or 125% DPI.
pub fn row_wrapped<R>(ui: &mut Ui, lang: Language, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
    let layout = match lang {
        Language::English => Layout::left_to_right(Align::Center).with_main_wrap(true),
        Language::Arabic => Layout::right_to_left(Align::Center).with_main_wrap(true),
    };
    let initial_size = egui::vec2(
        ui.available_size_before_wrap().x,
        ui.spacing().interact_size.y,
    );
    ui.allocate_ui_with_layout(initial_size, layout, add_contents)
        .inner
}

/// Non-wrapping directional row for tight inline pairs (`label + value`, `icon + title`).
pub fn row_inline<R>(ui: &mut Ui, lang: Language, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
    let layout = match lang {
        Language::English => Layout::left_to_right(Align::Center),
        Language::Arabic => Layout::right_to_left(Align::Center),
    };
    let initial_size = egui::vec2(
        ui.available_size_before_wrap().x,
        ui.spacing().interact_size.y,
    );
    ui.allocate_ui_with_layout(initial_size, layout, add_contents)
        .inner
}

/// Shapes a logical string once for immediate-mode widget labels (buttons, tabs, table headers).
pub fn visual_str(lang: Language, logical: &str) -> String {
    match lang {
        Language::English => {
            if contains_arabic(logical) {
                shape_embedded_arabic_in_ltr(logical)
            } else {
                logical.to_string()
            }
        }
        Language::Arabic => shape_arabic_for_egui(logical),
    }
}

/// Shapes and wraps logical paragraph text line-by-line into an `egui::LayoutJob`
/// aligned appropriately for the active UI direction (`Align::RIGHT` in Arabic).
pub fn wrapped_job(
    ui: &Ui,
    lang: Language,
    logical: &str,
    font_id: FontId,
    color: Color32,
    max_width: f32,
) -> LayoutJob {
    let mut job = LayoutJob::default();
    match lang {
        Language::English => {
            let shaped_ltr;
            let text = if contains_arabic(logical) {
                shaped_ltr = shape_embedded_arabic_in_ltr(logical);
                shaped_ltr.as_str()
            } else {
                logical
            };
            job.halign = Align::LEFT;
            job.wrap.max_width = max_width.max(40.0);
            job.append(
                text,
                0.0,
                TextFormat {
                    font_id,
                    color,
                    ..Default::default()
                },
            );
        }
        Language::Arabic => {
            let fid_measure = font_id.clone();
            let safe_max_w = (max_width * 0.92).max(40.0);
            let lines = wrap_and_shape_arabic_with_measurer(logical, safe_max_w, |c| {
                ui.fonts(|f| f.glyph_width(&fid_measure, c))
            });
            let joined = lines.join("\n");
            job.halign = Align::RIGHT;
            job.wrap.max_width = f32::INFINITY;
            job.append(
                &joined,
                0.0,
                TextFormat {
                    font_id,
                    color,
                    ..Default::default()
                },
            );
        }
    }
    job
}

fn horizontal_label_job_if_needed(
    ui: &Ui,
    lang: Language,
    logical: &str,
    font_id: FontId,
    color: Color32,
) -> Option<egui::text::LayoutJob> {
    if lang != Language::Arabic || !ui.layout().main_wrap() {
        return None;
    }
    let single_w = ui.fonts(|f| {
        logical
            .chars()
            .map(|ch| f.glyph_width(&font_id, ch))
            .sum::<f32>()
    });
    let avail = ui.available_width();
    let row_cap = ui.max_rect().width().max(avail);
    if single_w > avail.max(80.0) {
        let wrap_w = if avail < 180.0 && row_cap > avail {
            (row_cap - 16.0).max(avail.max(140.0))
        } else {
            avail.max(140.0)
        };
        Some(wrapped_job(ui, lang, logical, font_id, color, wrap_w))
    } else {
        None
    }
}

/// Builds a properly RTL-wrapped `LayoutJob` for multi-line tooltips so Arabic tooltips flow
/// top-to-bottom in natural reading order instead of wrapping a pre-reversed string upside-down.
pub fn tooltip_job(ui: &Ui, lang: Language, logical: &str) -> egui::text::LayoutJob {
    let font_id = TextStyle::Body.resolve(ui.style());
    let color = ui.visuals().text_color();
    wrapped_job(ui, lang, logical, font_id, color, 280.0)
}

pub fn heading(ui: &mut Ui, lang: Language, logical: &str) -> Response {
    heading_colored(ui, lang, logical, Palette::TEXT_PRIMARY)
}

pub fn heading_colored(ui: &mut Ui, lang: Language, logical: &str, color: Color32) -> Response {
    let font_id = TextStyle::Heading.resolve(ui.style());
    if ui.layout().is_horizontal() {
        if let Some(job) = horizontal_label_job_if_needed(ui, lang, logical, font_id, color) {
            return ui.label(job);
        }
        ui.label(
            RichText::new(visual_str(lang, logical))
                .heading()
                .color(color),
        )
    } else {
        let job = wrapped_job(ui, lang, logical, font_id, color, ui.available_width());
        ui.label(job)
    }
}

pub fn subheading(ui: &mut Ui, lang: Language, logical: &str, color: Color32) -> Response {
    let mut font_id = TextStyle::Body.resolve(ui.style());
    font_id.size = (font_id.size * 1.15).max(15.0);
    if ui.layout().is_horizontal() {
        if let Some(job) = horizontal_label_job_if_needed(ui, lang, logical, font_id.clone(), color)
        {
            return ui.label(job);
        }
        ui.label(
            RichText::new(visual_str(lang, logical))
                .size(font_id.size)
                .strong()
                .color(color),
        )
    } else {
        let job = wrapped_job(ui, lang, logical, font_id, color, ui.available_width());
        ui.label(job)
    }
}

pub fn label(ui: &mut Ui, lang: Language, logical: &str) -> Response {
    label_colored(ui, lang, logical, Palette::TEXT_PRIMARY)
}

pub fn label_colored(ui: &mut Ui, lang: Language, logical: &str, color: Color32) -> Response {
    let font_id = TextStyle::Body.resolve(ui.style());
    if ui.layout().is_horizontal() {
        if let Some(job) = horizontal_label_job_if_needed(ui, lang, logical, font_id, color) {
            return ui.label(job);
        }
        ui.label(RichText::new(visual_str(lang, logical)).color(color))
    } else {
        let job = wrapped_job(ui, lang, logical, font_id, color, ui.available_width());
        ui.label(job)
    }
}

pub fn inline(ui: &mut Ui, lang: Language, logical: &str, color: Color32) -> Response {
    ui.label(RichText::new(visual_str(lang, logical)).color(color))
}

pub fn strong(ui: &mut Ui, lang: Language, logical: &str, color: Color32) -> Response {
    let mut font_id = TextStyle::Body.resolve(ui.style());
    font_id.size += 0.5;
    if ui.layout().is_horizontal() {
        if let Some(job) = horizontal_label_job_if_needed(ui, lang, logical, font_id, color) {
            return ui.label(job);
        }
        ui.label(
            RichText::new(visual_str(lang, logical))
                .strong()
                .color(color),
        )
    } else {
        let job = wrapped_job(ui, lang, logical, font_id, color, ui.available_width());
        ui.label(job)
    }
}

pub fn strong_inline(ui: &mut Ui, lang: Language, logical: &str, color: Color32) -> Response {
    ui.label(
        RichText::new(visual_str(lang, logical))
            .strong()
            .color(color),
    )
}

pub fn small(ui: &mut Ui, lang: Language, logical: &str, color: Color32) -> Response {
    let font_id = TextStyle::Small.resolve(ui.style());
    if ui.layout().is_horizontal() {
        if let Some(job) = horizontal_label_job_if_needed(ui, lang, logical, font_id, color) {
            return ui.label(job);
        }
        ui.label(
            RichText::new(visual_str(lang, logical))
                .small()
                .color(color),
        )
    } else {
        let job = wrapped_job(ui, lang, logical, font_id, color, ui.available_width());
        ui.label(job)
    }
}

pub fn rich(lang: Language, logical: &str) -> RichText {
    RichText::new(visual_str(lang, logical))
}

#[allow(clippy::too_many_arguments)]
pub fn button_styled(
    ui: &mut Ui,
    lang: Language,
    variant: ButtonVariant,
    logical_text: &str,
    selected: bool,
    enabled: bool,
    tooltip: Option<&str>,
    disabled_reason: Option<&str>,
) -> Response {
    button_styled_with_min_width(
        ui,
        lang,
        variant,
        logical_text,
        selected,
        enabled,
        tooltip,
        disabled_reason,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn button_styled_with_min_width(
    ui: &mut Ui,
    lang: Language,
    variant: ButtonVariant,
    logical_text: &str,
    selected: bool,
    enabled: bool,
    tooltip: Option<&str>,
    disabled_reason: Option<&str>,
    min_width_override: Option<f32>,
) -> Response {
    let shaped = visual_str(lang, logical_text);
    let (default_min_w, min_h, rounding) = match variant {
        ButtonVariant::Primary => (108.0, 32.0, 8.0),
        ButtonVariant::Secondary => (84.0, 30.0, 7.0),
        ButtonVariant::Destructive => (88.0, 30.0, 7.0),
        ButtonVariant::Navigation => (160.0, 32.0, 7.0),
        ButtonVariant::Tab => (82.0, 34.0, 8.0),
        ButtonVariant::Icon => (30.0, 28.0, 6.0),
    };
    let min_w = min_width_override.unwrap_or(default_min_w);

    let (fill, stroke, text_col, strong) = if !enabled {
        if variant == ButtonVariant::Destructive && selected {
            (
                Color32::from_rgb(92, 24, 34),
                Stroke::new(1.2, Color32::from_rgb(185, 68, 82)),
                Color32::from_rgb(248, 200, 205),
                true,
            )
        } else {
            (
                Color32::from_rgb(18, 18, 25),
                Stroke::new(1.0, Color32::from_rgb(36, 36, 50)),
                Palette::TEXT_MUTED,
                false,
            )
        }
    } else {
        match (variant, selected) {
            (ButtonVariant::Primary, _) => (
                Color32::from_rgb(124, 58, 237),
                Stroke::new(1.2, Palette::ACCENT_PURPLE_SOFT),
                Color32::WHITE,
                true,
            ),
            (ButtonVariant::Secondary, true) => (
                Palette::BG_ACTIVE,
                Stroke::new(1.2, Palette::ACCENT_PURPLE_SOFT),
                Color32::WHITE,
                true,
            ),
            (ButtonVariant::Secondary, false) => (
                Palette::BG_ELEVATED,
                Stroke::new(1.0, Color32::from_rgb(54, 52, 78)),
                Palette::TEXT_PRIMARY,
                false,
            ),
            (ButtonVariant::Destructive, true) => (
                Color32::from_rgb(198, 36, 56),
                Stroke::new(1.4, Color32::from_rgb(252, 165, 165)),
                Color32::WHITE,
                true,
            ),
            (ButtonVariant::Destructive, false) => (
                Color32::from_rgb(84, 24, 36),
                Stroke::new(1.1, Palette::ACCENT_ROSE),
                Color32::from_rgb(254, 226, 226),
                true,
            ),
            (ButtonVariant::Navigation, true) => (
                Color32::from_rgb(56, 30, 108),
                Stroke::new(1.5, Palette::ACCENT_PURPLE_SOFT),
                Color32::WHITE,
                true,
            ),
            (ButtonVariant::Navigation, false) => (
                Color32::TRANSPARENT,
                Stroke::NONE,
                Palette::TEXT_SECONDARY,
                false,
            ),
            (ButtonVariant::Tab, true) => (
                Color32::from_rgb(59, 31, 114),
                Stroke::new(1.5, Palette::ACCENT_PURPLE_SOFT),
                Color32::WHITE,
                true,
            ),
            (ButtonVariant::Tab, false) => (
                Palette::BG_CARD,
                Stroke::new(1.0, Palette::BORDER_SUBTLE),
                Palette::TEXT_SECONDARY,
                false,
            ),
            (ButtonVariant::Icon, true) => (
                Palette::BG_ACTIVE,
                Stroke::new(1.2, Palette::ACCENT_PURPLE_SOFT),
                Color32::WHITE,
                true,
            ),
            (ButtonVariant::Icon, false) => (
                Palette::BG_CARD_ALT,
                Stroke::new(1.0, Palette::BORDER_SUBTLE),
                Palette::TEXT_SECONDARY,
                false,
            ),
        }
    };

    let rt = if strong {
        RichText::new(shaped).color(text_col).strong()
    } else {
        RichText::new(shaped).color(text_col)
    };

    let old_hovered = ui.visuals().widgets.hovered;
    let old_active = ui.visuals().widgets.active;
    if enabled {
        let v = &mut ui.style_mut().visuals;
        v.widgets.hovered.bg_fill = match variant {
            ButtonVariant::Primary => Color32::from_rgb(139, 92, 246),
            ButtonVariant::Destructive if selected => Color32::from_rgb(220, 38, 38),
            ButtonVariant::Destructive => Color32::from_rgb(112, 30, 46),
            ButtonVariant::Navigation | ButtonVariant::Tab if selected => {
                Color32::from_rgb(76, 40, 148)
            }
            _ => Palette::BG_HOVER,
        };
        v.widgets.hovered.bg_stroke = if variant == ButtonVariant::Destructive && selected {
            Stroke::new(1.5, Color32::from_rgb(254, 202, 202))
        } else {
            Stroke::new(1.2, Palette::ACCENT_PURPLE_SOFT)
        };
        v.widgets.active.bg_fill = Palette::BG_SELECTED;
        v.widgets.active.bg_stroke = Stroke::new(1.5, Color32::WHITE);
    }
    let btn = egui::Button::new(rt)
        .fill(fill)
        .stroke(stroke)
        .rounding(Rounding::same(rounding))
        .wrap_mode(egui::TextWrapMode::Extend)
        .min_size(egui::vec2(min_w, min_h));
    let mut resp = ui.add_enabled(enabled, btn);
    if enabled {
        let v = &mut ui.style_mut().visuals;
        v.widgets.hovered = old_hovered;
        v.widgets.active = old_active;
    }

    if enabled && resp.hovered() {
        resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    }
    if resp.has_focus() && ui.is_rect_visible(resp.rect) {
        ui.painter().rect_stroke(
            resp.rect.expand(1.5),
            Rounding::same(rounding + 1.5),
            Stroke::new(1.5, Palette::ACCENT_TEAL),
        );
    }
    if enabled {
        if let Some(tip) = tooltip {
            resp = resp.on_hover_text(tooltip_job(ui, lang, tip));
        }
    } else if let Some(reason) = disabled_reason {
        resp = resp.on_disabled_hover_text(tooltip_job(ui, lang, reason));
    }
    resp
}

pub fn btn_primary(ui: &mut Ui, lang: Language, logical: &str, tooltip: Option<&str>) -> Response {
    button_styled(
        ui,
        lang,
        ButtonVariant::Primary,
        logical,
        false,
        true,
        tooltip,
        None,
    )
}

/// Modern rounded pill toggle switch with a single dynamic ON/OFF label.
///
/// - Enabled ON: purple track (`#8B5CF6`) + white circular thumb.
/// - Enabled OFF: dark-gray track + white circular thumb.
/// - Disabled: muted track + dimmed thumb, non-interactive with optional disabled reason tooltip.
/// - Keyboard accessible (`Space` / `Enter` when focused) with visible focus ring.
/// - Zero continuous animations or background repaint requests.
#[allow(clippy::too_many_arguments)]
pub fn toggle_switch(
    ui: &mut Ui,
    lang: Language,
    checked: bool,
    enabled: bool,
    is_pending: bool,
    tooltip: Option<&str>,
    disabled_reason: Option<&str>,
) -> (bool, Response) {
    let pill_w = 44.0_f32;
    let pill_h = 24.0_f32;
    let state_text = if checked {
        match lang {
            Language::English => "ON",
            Language::Arabic => "تشغيل",
        }
    } else {
        match lang {
            Language::English => "OFF",
            Language::Arabic => "إيقاف",
        }
    };
    let label_min_w = match lang {
        Language::English => 28.0_f32,
        Language::Arabic => 38.0_f32,
    };
    let gap = 7.0_f32;
    let total_w = pill_w + gap + label_min_w;
    let desired_size = egui::vec2(total_w, pill_h.max(26.0));
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (outer_rect, mut resp) = ui.allocate_exact_size(desired_size, sense);

    let key_activated = enabled
        && resp.has_focus()
        && ui
            .ctx()
            .input(|i| i.key_pressed(egui::Key::Space) || i.key_pressed(egui::Key::Enter));
    let toggled = enabled && (resp.clicked() || key_activated);

    if enabled && resp.hovered() {
        resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    }

    if ui.is_rect_visible(outer_rect) {
        let painter = ui.painter();
        let pill_y = outer_rect.center().y - pill_h * 0.5;
        let (pill_rect, label_rect) = match lang {
            Language::English => (
                egui::Rect::from_min_size(
                    egui::pos2(outer_rect.left(), pill_y),
                    egui::vec2(pill_w, pill_h),
                ),
                egui::Rect::from_min_max(
                    egui::pos2(outer_rect.left() + pill_w + gap, outer_rect.top()),
                    outer_rect.max,
                ),
            ),
            Language::Arabic => (
                egui::Rect::from_min_size(
                    egui::pos2(outer_rect.right() - pill_w, pill_y),
                    egui::vec2(pill_w, pill_h),
                ),
                egui::Rect::from_min_max(
                    outer_rect.min,
                    egui::pos2(outer_rect.right() - pill_w - gap, outer_rect.bottom()),
                ),
            ),
        };

        let radius = pill_h * 0.5;
        let (track_fill, track_stroke, thumb_fill, label_color) = if !enabled {
            (
                Color32::from_rgb(28, 28, 39),
                Stroke::new(1.0, Color32::from_rgb(48, 48, 66)),
                Color32::from_rgb(122, 126, 148),
                Palette::TEXT_MUTED,
            )
        } else if checked {
            let fill = if resp.hovered() {
                Color32::from_rgb(155, 114, 250)
            } else {
                Palette::ACCENT_PURPLE
            };
            let stroke = if is_pending {
                Stroke::new(1.5, Palette::ACCENT_PURPLE_SOFT)
            } else {
                Stroke::new(1.0, Color32::from_rgb(167, 139, 250))
            };
            (fill, stroke, Color32::WHITE, Palette::ACCENT_PURPLE_SOFT)
        } else {
            let fill = if resp.hovered() {
                Color32::from_rgb(56, 56, 78)
            } else {
                Color32::from_rgb(44, 44, 62)
            };
            let stroke = if is_pending {
                Stroke::new(1.5, Palette::ACCENT_PURPLE_SOFT)
            } else {
                Stroke::new(1.0, Color32::from_rgb(70, 70, 96))
            };
            (fill, stroke, Color32::WHITE, Palette::TEXT_SECONDARY)
        };

        painter.rect(pill_rect, Rounding::same(radius), track_fill, track_stroke);

        let thumb_margin = 3.0_f32;
        let thumb_radius = (pill_h * 0.5) - thumb_margin;
        let thumb_x = match (lang, checked) {
            (Language::English, false) | (Language::Arabic, true) => {
                pill_rect.left() + thumb_margin + thumb_radius
            }
            (Language::English, true) | (Language::Arabic, false) => {
                pill_rect.right() - thumb_margin - thumb_radius
            }
        };
        painter.circle_filled(
            egui::pos2(thumb_x, pill_rect.center().y),
            thumb_radius,
            thumb_fill,
        );

        if resp.has_focus() {
            painter.rect_stroke(
                pill_rect.expand(2.0),
                Rounding::same(radius + 2.0),
                Stroke::new(1.8, Palette::ACCENT_PURPLE_SOFT),
            );
        }

        let shaped_lbl = visual_str(lang, state_text);
        let font_id = TextStyle::Small.resolve(ui.style());
        let (align, anchor) = match lang {
            Language::English => (
                egui::Align2::LEFT_CENTER,
                egui::pos2(label_rect.left(), label_rect.center().y),
            ),
            Language::Arabic => (
                egui::Align2::RIGHT_CENTER,
                egui::pos2(label_rect.right(), label_rect.center().y),
            ),
        };
        painter.text(anchor, align, shaped_lbl, font_id, label_color);
    }

    if enabled {
        if let Some(tip) = tooltip {
            resp = resp.on_hover_text(tooltip_job(ui, lang, tip));
        }
    } else if let Some(reason) = disabled_reason {
        resp = resp.on_disabled_hover_text(tooltip_job(ui, lang, reason));
    }

    (toggled, resp)
}

/// Compact single-selection pill option used for mutually exclusive controls (e.g., Power Plan).
pub fn segmented_option(
    ui: &mut Ui,
    lang: Language,
    logical_label: &str,
    active: bool,
    enabled: bool,
    tooltip: Option<&str>,
    disabled_reason: Option<&str>,
) -> Response {
    let shaped = visual_str(lang, logical_label);
    let (fill, stroke, text_col) = if !enabled {
        (
            Color32::from_rgb(20, 20, 29),
            Stroke::new(1.0, Color32::from_rgb(42, 42, 58)),
            Palette::TEXT_MUTED,
        )
    } else if active {
        (
            Palette::ACCENT_PURPLE,
            Stroke::new(1.2, Palette::ACCENT_PURPLE_SOFT),
            Color32::WHITE,
        )
    } else {
        (
            Color32::from_rgb(30, 30, 44),
            Stroke::new(1.0, Color32::from_rgb(56, 56, 78)),
            Palette::TEXT_SECONDARY,
        )
    };
    let rt = if active {
        RichText::new(shaped).color(text_col).strong().size(12.5)
    } else {
        RichText::new(shaped).color(text_col).size(12.5)
    };
    let btn = egui::Button::new(rt)
        .fill(fill)
        .stroke(stroke)
        .rounding(Rounding::same(14.0))
        .wrap_mode(egui::TextWrapMode::Extend)
        .min_size(egui::vec2(88.0, 28.0));
    let mut resp = ui.add_enabled(enabled, btn);
    if enabled && resp.hovered() {
        resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    }
    if enabled {
        if let Some(tip) = tooltip {
            resp = resp.on_hover_text(tooltip_job(ui, lang, tip));
        }
    } else if let Some(reason) = disabled_reason {
        resp = resp.on_disabled_hover_text(tooltip_job(ui, lang, reason));
    }
    resp
}

pub fn btn_secondary(
    ui: &mut Ui,
    lang: Language,
    logical: &str,
    tooltip: Option<&str>,
) -> Response {
    button_styled(
        ui,
        lang,
        ButtonVariant::Secondary,
        logical,
        false,
        true,
        tooltip,
        None,
    )
}

pub fn btn_destructive(
    ui: &mut Ui,
    lang: Language,
    logical: &str,
    tooltip: Option<&str>,
) -> Response {
    button_styled(
        ui,
        lang,
        ButtonVariant::Destructive,
        logical,
        false,
        true,
        tooltip,
        None,
    )
}

pub fn button(ui: &mut Ui, lang: Language, logical: &str) -> Response {
    button_styled_with_min_width(
        ui,
        lang,
        ButtonVariant::Secondary,
        logical,
        false,
        true,
        None,
        None,
        Some(64.0),
    )
}

pub fn button_enabled(ui: &mut Ui, lang: Language, enabled: bool, logical: &str) -> Response {
    button_styled_with_min_width(
        ui,
        lang,
        ButtonVariant::Secondary,
        logical,
        false,
        enabled,
        None,
        None,
        Some(64.0),
    )
}

pub fn selectable(ui: &mut Ui, lang: Language, selected: bool, logical: &str) -> Response {
    selectable_inner(ui, None, lang, selected, logical)
}

/// Renders an RTL-aware selectable chip with an explicit internal `id_salt`
/// directly inside the parent layout (without creating a child `scope` that
/// would block wrapping inside `rtl::row_wrapped`).
pub fn selectable_id(
    ui: &mut Ui,
    id_salt: impl std::hash::Hash,
    lang: Language,
    selected: bool,
    logical: &str,
) -> Response {
    selectable_inner(
        ui,
        Some(ui.make_persistent_id(id_salt)),
        lang,
        selected,
        logical,
    )
}

fn selectable_inner(
    ui: &mut Ui,
    id_override: Option<egui::Id>,
    lang: Language,
    selected: bool,
    logical: &str,
) -> Response {
    let button_padding = ui.spacing().button_padding;
    let total_extra = button_padding + button_padding;
    let available_cap = if ui.layout().is_horizontal() {
        ui.max_rect().width()
    } else {
        ui.available_width()
    };
    let max_w = if available_cap.is_finite() {
        (available_cap - total_extra.x - 4.0).max(80.0)
    } else {
        480.0
    };
    let font_id = TextStyle::Body.resolve(ui.style());
    let text_color = if selected {
        ui.style().visuals.strong_text_color()
    } else {
        ui.style().visuals.text_color()
    };
    let visual = visual_str(lang, logical);
    let single_galley = ui
        .painter()
        .layout_no_wrap(visual, font_id.clone(), text_color);
    let galley = if single_galley.size().x <= max_w
        || (ui.layout().is_horizontal() && !ui.layout().main_wrap())
    {
        single_galley
    } else {
        let job = wrapped_job(ui, lang, logical, font_id, text_color, max_w);
        ui.fonts(|f| f.layout_job(job))
    };

    let mut desired_size = total_extra + galley.size();
    desired_size.y = desired_size.y.max(ui.spacing().interact_size.y);
    let (rect, mut response) = if let Some(id) = id_override {
        let (_auto_id, rect) = ui.allocate_space(desired_size);
        let response = ui.interact(rect, id, Sense::click());
        (rect, response)
    } else {
        ui.allocate_at_least(desired_size, Sense::click())
    };
    response.widget_info(|| {
        egui::WidgetInfo::selected(
            egui::WidgetType::SelectableLabel,
            ui.is_enabled(),
            selected,
            galley.text(),
        )
    });

    if ui.is_rect_visible(response.rect) {
        let inner = rect.shrink2(button_padding);
        let base_min = ui.layout().align_size_within_rect(galley.size(), inner).min;
        let text_pos = egui::pos2(
            base_min.x - galley.rect.min.x,
            base_min.y - galley.rect.min.y,
        );
        let visuals = ui.style().interact_selectable(&response, selected);
        if selected || response.hovered() || response.highlighted() || response.has_focus() {
            let bg_rect = rect.expand(visuals.expansion);
            ui.painter().rect(
                bg_rect,
                visuals.rounding,
                visuals.weak_bg_fill,
                visuals.bg_stroke,
            );
        }
        ui.painter().galley(text_pos, galley, visuals.text_color());
    }

    if response.hovered() {
        response = response.on_hover_cursor(egui::CursorIcon::PointingHand);
    }

    response
}

pub fn checkbox(ui: &mut Ui, lang: Language, checked: &mut bool, logical: &str) -> Response {
    match lang {
        Language::English => ui.checkbox(checked, logical),
        Language::Arabic => {
            if ui.layout().main_dir() == Direction::RightToLeft {
                let mut box_resp = ui.checkbox(checked, "");
                let text_resp = ui.add(
                    egui::Label::new(
                        RichText::new(visual_str(lang, logical)).color(Palette::TEXT_PRIMARY),
                    )
                    .sense(Sense::click()),
                );
                if text_resp.clicked() {
                    *checked = !*checked;
                    box_resp.mark_changed();
                }
                box_resp
            } else {
                let initial_size = egui::vec2(
                    ui.available_size_before_wrap().x,
                    ui.spacing().interact_size.y,
                );
                ui.allocate_ui_with_layout(
                    initial_size,
                    Layout::right_to_left(Align::Center),
                    |ui| {
                        let mut box_resp = ui.checkbox(checked, "");
                        let font_id = TextStyle::Body.resolve(ui.style());
                        let max_w = ui.available_width().max(80.0);
                        let job =
                            wrapped_job(ui, lang, logical, font_id, Palette::TEXT_PRIMARY, max_w);
                        let text_resp = ui.add(egui::Label::new(job).sense(Sense::click()));
                        if text_resp.clicked() {
                            *checked = !*checked;
                            box_resp.mark_changed();
                        }
                        box_resp
                    },
                )
                .inner
            }
        }
    }
}

pub fn checkbox_enabled(
    ui: &mut Ui,
    lang: Language,
    enabled: bool,
    checked: &mut bool,
    logical: &str,
) -> Response {
    ui.add_enabled_ui(enabled, |ui| checkbox(ui, lang, checked, logical))
        .inner
}

pub fn pill(ui: &mut Ui, lang: Language, tone: SeverityTone, logical: &str) {
    let border_color = tone.color();
    let text_color = tone.pill_text_color();
    let visual = visual_str(lang, logical);
    let mut font_id = TextStyle::Small.resolve(ui.style());
    font_id.size = font_id.size.max(11.0);

    // Measure atomic single-line pill first so wrapping rows move the whole pill to a fresh
    // line rather than squeezing it into a tall narrow strip at the end of a filled line.
    let single_galley = ui.fonts(|f| f.layout_no_wrap(visual.clone(), font_id.clone(), text_color));
    let pad_x = 8.0;
    let pad_y = 2.5;
    let row_cap = ui.max_rect().width().max(120.0);
    let galley = if single_galley.size().x + pad_x * 2.0 <= row_cap {
        single_galley
    } else {
        let max_text_w = (row_cap - pad_x * 2.0).max(110.0);
        let job = wrapped_job(ui, lang, logical, font_id, text_color, max_text_w);
        ui.fonts(|f| f.layout_job(job))
    };
    let desired = galley.size() + egui::vec2(pad_x * 2.0, pad_y * 2.0);
    let (rect, _) = ui.allocate_exact_size(desired, Sense::hover());
    if ui.is_rect_visible(rect) {
        let rounding = if galley.rows.len() <= 1 {
            Rounding::same(12.0)
        } else {
            Rounding::same(9.0)
        };
        ui.painter().rect(
            rect,
            rounding,
            tone.pill_fill(),
            Stroke::new(1.0, border_color),
        );
        let text_pos = egui::pos2(rect.left() + pad_x - galley.rect.min.x, rect.top() + pad_y);
        ui.painter().galley(text_pos, galley, text_color);
    }
}

pub fn empty_state(
    ui: &mut Ui,
    lang: Language,
    tone: SeverityTone,
    title_logical: &str,
    detail_logical: &str,
) {
    crate::ui::theme::subcard_frame(false).show(ui, |ui| {
        card_scope(ui, lang, |ui| {
            strong(ui, lang, title_logical, tone.color());
            ui.add_space(4.0);
            small(ui, lang, detail_logical, Palette::TEXT_MUTED);
        });
    });
}

/// Unified screen header: Page Title + one-sentence plain-language purpose + key status badge.
pub fn page_header_card(
    ui: &mut Ui,
    lang: Language,
    title_logical: &str,
    purpose_logical: &str,
    status_tone: SeverityTone,
    status_summary_logical: &str,
) {
    crate::ui::theme::card_frame().show(ui, |ui| {
        card_scope(ui, lang, |ui| {
            row_wrapped(ui, lang, |ui| {
                heading(ui, lang, title_logical);
                pill(ui, lang, status_tone, status_summary_logical);
            });
            ui.add_space(2.0);
            small(ui, lang, purpose_logical, Palette::TEXT_SECONDARY);
        });
    });
}

/// V6.6 sleek compact summary strip for Simple View (replaces the repetitive 6-box wall on Tabs 1..14).
pub fn compact_status_action_card(
    ui: &mut Ui,
    lang: Language,
    status_tone: SeverityTone,
    headline_logical: &str,
    detail_logical: &str,
    next_step_logical: Option<&str>,
) {
    crate::ui::theme::status_strip_frame().show(ui, |ui| {
        card_scope(ui, lang, |ui| {
            row_wrapped(ui, lang, |ui| {
                pill(ui, lang, status_tone, headline_logical);
                small(ui, lang, detail_logical, Palette::TEXT_PRIMARY);
            });
            if let Some(step) = next_step_logical {
                if !step.trim().is_empty() {
                    ui.add_space(2.0);
                    small(ui, lang, step, Palette::ACCENT_EMERALD);
                }
            }
        });
    });
}

/// V6.5 Plain-Language Beginner Summary Card answering the 6 essential user questions:
/// (1) What is being monitored? (2) Performing normally? (3) Problem detected?
/// (4) When did it happen? (5) Supporting evidence? (6) Safe recommended next step?
#[allow(clippy::too_many_arguments)]
pub fn guided_six_questions_card(
    ui: &mut Ui,
    lang: Language,
    heading_logical: &str,
    monitored: &str,
    performing_normally: &str,
    problem_detected: &str,
    when_happened: &str,
    evidence_summary: &str,
    safe_next_step: &str,
    tone: SeverityTone,
) {
    crate::ui::theme::card_frame().show(ui, |ui| {
        card_scope(ui, lang, |ui| {
            row_wrapped(ui, lang, |ui| {
                subheading(ui, lang, heading_logical, Palette::ACCENT_CYAN);
                pill(
                    ui,
                    lang,
                    tone,
                    if lang == Language::Arabic {
                        "ملخص بلغة بسيطة"
                    } else {
                        "Plain-Language Summary"
                    },
                );
            });
            ui.add_space(4.0);
            let cols = crate::ui::theme::responsive_cols(ui, 310.0, 2);
            let items = if lang == Language::Arabic {
                [
                    ("١. ما الذي تتم مراقبته؟", monitored),
                    ("٢. هل الوضع طبيعي؟", performing_normally),
                    ("٣. ما الذي تم رصده؟", problem_detected),
                    ("٤. متى حدث ذلك؟", when_happened),
                    ("٥. ما الدليل الداعم؟", evidence_summary),
                    ("٦. الخطوة الآمنة التالية:", safe_next_step),
                ]
            } else {
                [
                    ("1. What is monitored?", monitored),
                    ("2. Performing normally?", performing_normally),
                    ("3. What was detected?", problem_detected),
                    ("4. When did it happen?", when_happened),
                    ("5. Supporting evidence:", evidence_summary),
                    ("6. Safe next step:", safe_next_step),
                ]
            };
            ui.columns(cols, |c| {
                for (idx, (q, ans)) in items.iter().enumerate() {
                    let target = &mut c[idx % cols];
                    crate::ui::theme::subcard_frame(false).show(target, |ui| {
                        card_scope(ui, lang, |ui| {
                            small(ui, lang, q, Palette::ACCENT_CYAN);
                            label(ui, lang, ans);
                        });
                    });
                    target.add_space(4.0);
                }
            });
        });
    });
}

/// V6.5 Safe recommended next steps card rendered in non-alarmist, read-only user language.
pub fn safe_next_steps_card(ui: &mut Ui, lang: Language, steps: &[&str]) {
    if steps.is_empty() {
        return;
    }
    crate::ui::theme::subcard_frame(false).show(ui, |ui| {
        card_scope(ui, lang, |ui| {
            strong(
                ui,
                lang,
                if lang == Language::Arabic {
                    "الخطوات الآمنة الموصى بها"
                } else {
                    "Safe Recommended Next Steps"
                },
                Palette::ACCENT_EMERALD,
            );
            for step in steps {
                small(ui, lang, &format!("• {step}"), Palette::TEXT_SECONDARY);
            }
        });
    });
}

/// Consistent KPI hero metric tile with plain-language badge/tooltip support.
#[allow(clippy::too_many_arguments)]
pub fn hero_metric_tile(
    ui: &mut Ui,
    lang: Language,
    title_logical: &str,
    value_logical: &str,
    badge_tone_and_text: Option<(SeverityTone, &str)>,
    subtitle_logical: &str,
    tooltip_logical: Option<&str>,
    value_color: Color32,
) {
    let inner = crate::ui::theme::subcard_frame(false).show(ui, |ui| {
        ui.set_min_height(106.0);
        card_scope(ui, lang, |ui| {
            let avail_w = ui.available_width().max(120.0);
            if let Some((tone, btext)) = badge_tone_and_text {
                let mut font_id = TextStyle::Small.resolve(ui.style());
                font_id.size = font_id.size.max(11.0);
                let title_w = ui
                    .painter()
                    .layout_no_wrap(
                        visual_str(lang, title_logical),
                        font_id.clone(),
                        Palette::TEXT_MUTED,
                    )
                    .size()
                    .x;
                let badge_w = ui
                    .painter()
                    .layout_no_wrap(visual_str(lang, btext), font_id, tone.color())
                    .size()
                    .x
                    + 18.0;
                if title_w + badge_w + 12.0 <= avail_w {
                    row_wrapped(ui, lang, |ui| {
                        small(ui, lang, title_logical, Palette::TEXT_MUTED);
                        pill(ui, lang, tone, btext);
                    });
                } else {
                    small(ui, lang, title_logical, Palette::TEXT_MUTED);
                    ui.add_space(3.0);
                    ui.with_layout(egui::Layout::top_down(text_align(lang)), |ui| {
                        pill(ui, lang, tone, btext);
                    });
                }
            } else {
                small(ui, lang, title_logical, Palette::TEXT_MUTED);
            }
            ui.add_space(3.0);
            heading_colored(ui, lang, value_logical, value_color);
            if !subtitle_logical.is_empty() {
                ui.add_space(1.0);
                small(ui, lang, subtitle_logical, Palette::TEXT_SECONDARY);
            }
        });
    });
    if let Some(tip) = tooltip_logical {
        inner.response.on_hover_text(tooltip_job(ui, lang, tip));
    }
}

/// Interactive clickable KPI hero metric tile with hover border/fill feedback, pointer cursor,
/// and a subtle bottom action cue (e.g. `"Click to inspect causes →"`). Returns `true` on click.
#[allow(clippy::too_many_arguments)]
pub fn hero_metric_tile_clickable(
    ui: &mut Ui,
    lang: Language,
    id_salt: impl std::hash::Hash,
    title_logical: &str,
    value_logical: &str,
    badge_tone_and_text: Option<(SeverityTone, &str)>,
    subtitle_logical: &str,
    action_cue_logical: &str,
    tooltip_logical: Option<&str>,
    value_color: Color32,
) -> bool {
    let interact_id = ui.make_persistent_id(id_salt);
    let was_hovered = ui.ctx().memory(|m| {
        m.data
            .get_temp::<bool>(interact_id.with("hovered"))
            .unwrap_or(false)
    });
    let mut frame = crate::ui::theme::subcard_frame(false);
    if was_hovered {
        frame = frame
            .stroke(egui::Stroke::new(1.5, Palette::BORDER_STRONG))
            .fill(Palette::BG_ELEVATED);
    }
    let inner = frame.show(ui, |ui| {
        ui.set_min_height(106.0);
        card_scope(ui, lang, |ui| {
            let avail_w = ui.available_width().max(120.0);
            if let Some((tone, btext)) = badge_tone_and_text {
                let mut font_id = TextStyle::Small.resolve(ui.style());
                font_id.size = font_id.size.max(11.0);
                let title_w = ui
                    .painter()
                    .layout_no_wrap(
                        visual_str(lang, title_logical),
                        font_id.clone(),
                        Palette::TEXT_MUTED,
                    )
                    .size()
                    .x;
                let badge_w = ui
                    .painter()
                    .layout_no_wrap(visual_str(lang, btext), font_id, tone.color())
                    .size()
                    .x
                    + 18.0;
                if title_w + badge_w + 12.0 <= avail_w {
                    row_wrapped(ui, lang, |ui| {
                        small(ui, lang, title_logical, Palette::TEXT_MUTED);
                        pill(ui, lang, tone, btext);
                    });
                } else {
                    small(ui, lang, title_logical, Palette::TEXT_MUTED);
                    ui.add_space(3.0);
                    ui.with_layout(egui::Layout::top_down(text_align(lang)), |ui| {
                        pill(ui, lang, tone, btext);
                    });
                }
            } else {
                small(ui, lang, title_logical, Palette::TEXT_MUTED);
            }
            ui.add_space(3.0);
            heading_colored(ui, lang, value_logical, value_color);
            if !subtitle_logical.is_empty() {
                ui.add_space(1.0);
                small(ui, lang, subtitle_logical, Palette::TEXT_SECONDARY);
            }
            if !action_cue_logical.is_empty() {
                ui.add_space(2.0);
                small(
                    ui,
                    lang,
                    action_cue_logical,
                    if was_hovered {
                        Palette::ACCENT_CYAN
                    } else {
                        Palette::ACCENT_VIOLET
                    },
                );
            }
        });
    });
    let resp = ui
        .interact(inner.response.rect, interact_id, egui::Sense::click())
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    let hovered = resp.hovered();
    ui.ctx()
        .memory_mut(|m| m.data.insert_temp(interact_id.with("hovered"), hovered));
    if hovered != was_hovered {
        ui.ctx().request_repaint();
    }
    if let Some(tip) = tooltip_logical {
        resp.clone().on_hover_text(tooltip_job(ui, lang, tip));
    }
    resp.clicked()
}

/// Unified telemetry metric classification driving V6.8 adaptive gauge thresholds,
/// colors, and non-alarmist user-facing status explanations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GaugeMetricKind {
    #[default]
    CpuUtilization,
    GpuUtilization,
    CpuTemperature,
    GpuTemperature,
    PhysicalRamUsage,
    MemoryCommitPressure,
    StorageCapacityUsed,
    VramUsage,
}

impl GaugeMetricKind {
    pub const fn scale_labels(self) -> (&'static str, &'static str) {
        match self {
            Self::CpuTemperature | Self::GpuTemperature => ("0°C", "100°C"),
            _ => ("0%", "100%"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricState {
    Healthy,
    Warning,
    Critical,
    Neutral,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GaugeSeverity {
    /// Cool Electric Blue: light/routine load, cool temps, ample space.
    Normal,
    /// Vibrant Cyan/Teal: moderate active workload or normal warm operating range.
    Moderate,
    /// Warm Amber: elevated usage/temp, filling storage volume.
    Elevated,
    /// Refined Orange: high sustained workload, warm-high temp, low free space.
    High,
    /// Vivid Red: heavy/full load, near thermal boundary, near capacity limit.
    Critical,
    /// Muted Grey: sensor unavailable, disabled by Safe Mode, or non-finite reading.
    Unavailable,
}

impl GaugeSeverity {
    pub const fn badge_color(self) -> Color32 {
        match self {
            Self::Normal => Palette::GAUGE_NORMAL_HIGH,
            Self::Moderate => Palette::GAUGE_MODERATE_HIGH,
            Self::Elevated => Palette::GAUGE_ELEVATED_HIGH,
            Self::High => Palette::GAUGE_HIGH_HIGH,
            Self::Critical => Palette::GAUGE_CRITICAL_HIGH,
            Self::Unavailable => Palette::TEXT_MUTED,
        }
    }

    pub const fn segment_gradient(self) -> (Color32, Color32) {
        match self {
            Self::Normal => (Palette::GAUGE_NORMAL_LOW, Palette::GAUGE_NORMAL_HIGH),
            Self::Moderate => (Palette::GAUGE_MODERATE_LOW, Palette::GAUGE_MODERATE_HIGH),
            Self::Elevated => (Palette::GAUGE_ELEVATED_LOW, Palette::GAUGE_ELEVATED_HIGH),
            Self::High => (Palette::GAUGE_HIGH_LOW, Palette::GAUGE_HIGH_HIGH),
            Self::Critical => (Palette::GAUGE_CRITICAL_LOW, Palette::GAUGE_CRITICAL_HIGH),
            Self::Unavailable => (Palette::GAUGE_UNAVAILABLE, Palette::GAUGE_UNAVAILABLE),
        }
    }

    pub const fn to_metric_state(self) -> MetricState {
        match self {
            Self::Normal | Self::Moderate => MetricState::Healthy,
            Self::Elevated | Self::High => MetricState::Warning,
            Self::Critical => MetricState::Critical,
            Self::Unavailable => MetricState::Neutral,
        }
    }
}

#[derive(Debug, Clone)]
pub struct GaugeEvaluation {
    pub severity: GaugeSeverity,
    pub clamped_value: Option<f32>,
    pub fraction: f32,
    pub lit_segments: usize,
    pub status_text: String,
    pub status_explanation: String,
    pub is_stale: bool,
}

/// Returns true if a telemetry timestamp is missing (`<= 0`) or older than `max_age_ms`.
pub fn is_sample_stale(frame_ts_ms: i64, now_ms: i64, max_age_ms: i64) -> bool {
    if frame_ts_ms <= 0 || max_age_ms <= 0 {
        return true;
    }
    now_ms.saturating_sub(frame_ts_ms) > max_age_ms
}

/// Maps a normalized `[0.0, 1.0]` fraction onto `0..=total_segments` discrete arc segments
/// while guarding against `NaN`/`Infinity` and reserving full lit count for `>= 99.5%`.
pub fn compute_gauge_segments(fraction: f32, total_segments: usize) -> usize {
    if total_segments == 0 || !fraction.is_finite() {
        return 0;
    }
    let f = fraction.clamp(0.0, 1.0);
    if f <= 0.0 {
        0
    } else if f >= 0.995 {
        total_segments
    } else {
        let max_partial = total_segments.saturating_sub(1).max(1);
        ((f * total_segments as f32).round() as usize).clamp(1, max_partial)
    }
}

/// Exact quad and glow geometry for one discrete segment of a 180-degree semicircle gauge.
#[derive(Debug, Clone)]
pub struct GaugeSegmentGeometry {
    pub index: usize,
    pub a_start_rad: f32,
    pub a_end_rad: f32,
    pub mid_angle_rad: f32,
    /// Four corners ordered clockwise in screen space around a single `center`.
    pub quad: [egui::Pos2; 4],
    /// Tightly segment-aligned halo quad sharing the exact same `center` and angles.
    pub glow_quad: [egui::Pos2; 4],
}

/// Unified geometry for all segments of a semicircle gauge, guaranteeing a single center point,
/// uniform arc radius, and identical track vs progress alignment in LTR and RTL.
#[derive(Debug, Clone)]
pub struct GaugeArcGeometry {
    pub center: egui::Pos2,
    pub arc_radius: f32,
    pub thickness: f32,
    pub inner_radius: f32,
    pub outer_radius: f32,
    pub segments: Vec<GaugeSegmentGeometry>,
}

/// Computes all `total_segments` quads along a single 180-degree semicircle `[0, PI]` around
/// `center` with uniform `arc_radius` and `thickness`. Active and inactive segments share the exact
/// same coordinates; both LTR and RTL emit clockwise screen-space quads.
pub fn compute_semicircle_gauge_geometry(
    center: egui::Pos2,
    arc_radius: f32,
    thickness: f32,
    total_segments: usize,
    is_rtl: bool,
) -> GaugeArcGeometry {
    let inner_radius = (arc_radius - thickness * 0.5).max(1.0);
    let outer_radius = arc_radius + thickness * 0.5;
    let glow_inner = (inner_radius - 1.8).max(1.0);
    let glow_outer = outer_radius + 1.8;

    let mut segments = Vec::with_capacity(total_segments);
    if total_segments == 0 {
        return GaugeArcGeometry {
            center,
            arc_radius,
            thickness,
            inner_radius,
            outer_radius,
            segments,
        };
    }

    let seg_step = std::f32::consts::PI / (total_segments as f32);
    let gap_rad = 0.026f32.min(seg_step * 0.35);
    let pt = |r: f32, ang: f32| -> egui::Pos2 {
        egui::pos2(center.x + r * ang.cos(), center.y - r * ang.sin())
    };

    for i in 0..total_segments {
        let f0 = i as f32;
        let f1 = (i + 1) as f32;
        let (a_start_rad, a_end_rad) = if is_rtl {
            (f0 * seg_step + gap_rad * 0.5, f1 * seg_step - gap_rad * 0.5)
        } else {
            (
                std::f32::consts::PI - f0 * seg_step - gap_rad * 0.5,
                std::f32::consts::PI - f1 * seg_step + gap_rad * 0.5,
            )
        };
        let a_high = a_start_rad.max(a_end_rad);
        let a_low = a_start_rad.min(a_end_rad);
        let quad = [
            pt(inner_radius, a_high),
            pt(outer_radius, a_high),
            pt(outer_radius, a_low),
            pt(inner_radius, a_low),
        ];
        let glow_quad = [
            pt(glow_inner, a_high),
            pt(glow_outer, a_high),
            pt(glow_outer, a_low),
            pt(glow_inner, a_low),
        ];
        segments.push(GaugeSegmentGeometry {
            index: i,
            a_start_rad,
            a_end_rad,
            mid_angle_rad: 0.5 * (a_start_rad + a_end_rad),
            quad,
            glow_quad,
        });
    }

    GaugeArcGeometry {
        center,
        arc_radius,
        thickness,
        inner_radius,
        outer_radius,
        segments,
    }
}

/// Paints high-clarity luminous white typography by layering two subtle subpixel glow passes
/// behind a crisp primary pass without animations or continuous repaints.
pub fn paint_luminous_galley(
    painter: &egui::Painter,
    pos: egui::Pos2,
    galley: std::sync::Arc<egui::Galley>,
    primary_color: Color32,
    glow_color: Color32,
) {
    let mut left_glow = egui::epaint::TextShape::new(
        pos + egui::vec2(-0.5, 0.0),
        std::sync::Arc::clone(&galley),
        glow_color,
    );
    left_glow.override_text_color = Some(glow_color);
    painter.add(left_glow);

    let mut right_glow = egui::epaint::TextShape::new(
        pos + egui::vec2(0.5, 0.0),
        std::sync::Arc::clone(&galley),
        glow_color,
    );
    right_glow.override_text_color = Some(glow_color);
    painter.add(right_glow);

    // Primary pass substitutes Color32::PLACEHOLDER sections with `primary_color` while
    // preserving any explicit section colors (such as the unit symbol tint).
    painter.galley(pos, galley, primary_color);
}

/// Classifies a raw hardware reading into its V6.8 semantic severity, color band,
/// lit segment count, and non-alarmist bilingual status label + explanation.
pub fn evaluate_gauge_metric(
    kind: GaugeMetricKind,
    raw_value: Option<f32>,
    is_stale: bool,
    lang: Language,
) -> GaugeEvaluation {
    let pick = |en: &'static str, ar: &'static str| -> String {
        match lang {
            Language::English => en.to_owned(),
            Language::Arabic => ar.to_owned(),
        }
    };
    let append_stale = |s: String| -> String {
        if is_stale {
            match lang {
                Language::English => format!("{s} (Stale Sample)"),
                Language::Arabic => format!("{s} (قراءة قديمة)"),
            }
        } else {
            s
        }
    };

    let Some(v) = raw_value.filter(|v| v.is_finite()) else {
        let (st_en, st_ar, ex_en, ex_ar) = match kind {
            GaugeMetricKind::CpuTemperature => (
                "Temperature Unavailable",
                "الحرارة غير متاحة",
                "Read-only OS sensors do not expose CPU package temperature without a kernel driver.",
                "لا تعرض مستشعرات النظام حرارة المعالج في وضع القراءة فقط دون تعريف نواة.",
            ),
            GaugeMetricKind::GpuTemperature => (
                "Temperature Unavailable",
                "الحرارة غير متاحة",
                "GPU temperature sensor is unavailable on this adapter or in Safe Mode.",
                "مستشعر حرارة الرسوميات غير متاح لهذه البطاقة أو في الوضع الآمن.",
            ),
            _ => (
                "Sensor Unavailable",
                "المستشعر غير متاح",
                "Live hardware telemetry is unavailable or disabled in the current safety mode.",
                "قراءة المستشعر المباشرة غير متاحة أو معطّلة في وضع الأمان الحالي.",
            ),
        };
        return GaugeEvaluation {
            severity: GaugeSeverity::Unavailable,
            clamped_value: None,
            fraction: 0.0,
            lit_segments: 0,
            status_text: append_stale(pick(st_en, st_ar)),
            status_explanation: pick(ex_en, ex_ar),
            is_stale,
        };
    };

    let is_temp = matches!(
        kind,
        GaugeMetricKind::CpuTemperature | GaugeMetricKind::GpuTemperature
    );
    let clamped = if is_temp {
        v.clamp(0.0, 130.0)
    } else {
        v.clamp(0.0, 100.0)
    };
    let fraction = (clamped / 100.0).clamp(0.0, 1.0);
    let lit_segments = compute_gauge_segments(fraction, 24);

    let (severity, st_en, st_ar, ex_en, ex_ar) = match kind {
        GaugeMetricKind::CpuUtilization => {
            if clamped < 40.0 {
                (
                    GaugeSeverity::Normal,
                    "Routine Load",
                    "حمل اعتيادي",
                    "CPU load is light with plenty of processing headroom available.",
                    "حمل المعالج خفيف وتتوفر سعة معالجة كبيرة.",
                )
            } else if clamped < 70.0 {
                (
                    GaugeSeverity::Moderate,
                    "Moderate Load",
                    "حمل متوسط",
                    "Active applications or gaming tasks are using moderate CPU capacity.",
                    "التطبيقات أو الألعاب النشطة تستخدم قدراً متوسطاً من المعالج.",
                )
            } else if clamped < 90.0 {
                (
                    GaugeSeverity::High,
                    "High Load",
                    "حمل مرتفع",
                    "Sustained heavy CPU workload; expected during compiling, streaming, or games.",
                    "ضغط معالجة مرتفع؛ متوقع أثناء الألعاب أو المهام الثقيلة.",
                )
            } else {
                (
                    GaugeSeverity::Critical,
                    "Heavy Load",
                    "حمل ثقيل",
                    "CPU is running near full capacity; verify background tasks if unintended.",
                    "المعالج يعمل قرب كامل طاقته؛ تحقق من الخلفية إن كان غير متوقع.",
                )
            }
        }
        GaugeMetricKind::GpuUtilization => {
            if clamped < 50.0 {
                (
                    GaugeSeverity::Normal,
                    "Light Load",
                    "حمل خفيف",
                    "Graphics processor is mostly idle or running light desktop rendering.",
                    "بطاقة الرسوميات في وضع خمول أو عرض مكتبي خفيف.",
                )
            } else if clamped < 80.0 {
                (
                    GaugeSeverity::Moderate,
                    "Moderate Load",
                    "حمل متوسط",
                    "Active 3D rendering or media decode is engaging the GPU normally.",
                    "عملية عرض ثلاثي أبعاد أو فيديو نشطة بشكل طبيعي.",
                )
            } else if clamped < 95.0 {
                (
                    GaugeSeverity::Moderate,
                    "High Load",
                    "حمل مرتفع",
                    "High graphics engine utilization; healthy active workload in demanding games.",
                    "استغلال مرتفع لبطاقة الرسوميات؛ سلوك طبيعي في الألعاب القوية.",
                )
            } else {
                (
                    GaugeSeverity::Moderate,
                    "Fully Utilized",
                    "استغلال كامل",
                    "95–100% GPU load means uncapped 3D workloads are saturating rendering normally — not a fault.",
                    "وصول الاستهلاك إلى ٩٥–١٠٠٪ في الألعاب طبيعي جداً ولا يعني وجود عطل.",
                )
            }
        }
        GaugeMetricKind::GpuTemperature => {
            if clamped < 55.0 {
                (
                    GaugeSeverity::Normal,
                    "Cool",
                    "بارد",
                    "GPU temperature is cool and well below any thermal throttle point.",
                    "حرارة البطاقة باردة وبعيدة جداً عن حدود الخفض الحراري.",
                )
            } else if clamped < 70.0 {
                (
                    GaugeSeverity::Moderate,
                    "Normal / Warm",
                    "طبيعي / دافئ",
                    "Normal active operating temperature for modern desktop/laptop GPUs.",
                    "درجة حرارة تشغيل طبيعية لبطاقات الرسوميات تحت الحمل.",
                )
            } else if clamped < 80.0 {
                (
                    GaugeSeverity::Elevated,
                    "Elevated Temp",
                    "حرارة مرتفعة نسبياً",
                    "Warm GPU temperature under sustained 3D load; still safely within spec.",
                    "حرارة دافئة نسبياً تحت الضغط الرسومي؛ لا تزال ضمن النطاق الآمن.",
                )
            } else if clamped < 88.0 {
                (
                    GaugeSeverity::High,
                    "High Temp",
                    "حرارة مرتفعة",
                    "High GPU temperature; verify fan curve and case airflow if prolonged.",
                    "حرارة مرتفعة؛ يُنصح بمراجعة مراوح التبريد وتدفق الهواء.",
                )
            } else {
                (
                    GaugeSeverity::Critical,
                    "High / Inspect",
                    "مرتفعة / للمراجعة",
                    "Near GPU thermal limit; inspect cooling, dust, and fan speeds.",
                    "قريبة من الحد الحراري للبطاقة؛ افحص التبريد وتدفق الهواء.",
                )
            }
        }
        GaugeMetricKind::CpuTemperature => {
            if clamped < 60.0 {
                (
                    GaugeSeverity::Normal,
                    "Cool",
                    "بارد",
                    "CPU package temperature is cool with ample thermal margin.",
                    "حرارة المعالج باردة مع هامش حراري واسع.",
                )
            } else if clamped < 75.0 {
                (
                    GaugeSeverity::Moderate,
                    "Warm",
                    "دافئ",
                    "Normal warm operating temperature under active boost clocks.",
                    "نطاق حرارة دافئ طبيعي أثناء الترددات النشطة.",
                )
            } else if clamped < 85.0 {
                (
                    GaugeSeverity::Elevated,
                    "Elevated Temp",
                    "حرارة مرتفعة",
                    "Elevated CPU temperature; expected only under sustained multi-core load.",
                    "حرارة معالج مرتفعة؛ متوقعة فقط تحت ضغط الأنوية المتواصل.",
                )
            } else {
                (
                    GaugeSeverity::Critical,
                    "High / Inspect",
                    "مرتفعة / للمراجعة",
                    "High processor temperature; inspect cooler seating and fan curve.",
                    "حرارة مرتفعة جداً؛ راجع المشتت وتدفق الهواء في الصندوق.",
                )
            }
        }
        GaugeMetricKind::PhysicalRamUsage => {
            if clamped < 70.0 {
                (
                    GaugeSeverity::Normal,
                    "Routine Usage",
                    "استخدام اعتيادي",
                    "Plenty of free physical RAM remains available for apps and caches.",
                    "تتوفر ذاكرة فعلية كافية للتطبيقات والألعاب دون ضغط.",
                )
            } else if clamped < 85.0 {
                (
                    GaugeSeverity::Elevated,
                    "Elevated Usage",
                    "استخدام مرتفع نسبياً",
                    "Noticeable memory footprint; active apps still fit in physical RAM.",
                    "استهلاك ذاكرة متوسط-مرتفع؛ لا تزال التطبيقات داخل الذاكرة الفعلية.",
                )
            } else if clamped < 95.0 {
                (
                    GaugeSeverity::High,
                    "High Memory Load",
                    "ضغط ذاكرة مرتفع",
                    "High physical RAM occupancy; Windows may trim standby cache or page apps.",
                    "استهلاك مرتفع للذاكرة؛ قد يضطر النظام لاستخدام ملف الصفحات.",
                )
            } else {
                (
                    GaugeSeverity::Critical,
                    "Severe Pressure Candidate",
                    "ضغط ذاكرة شديد",
                    "Physical RAM is nearly full; verify per-process trends before assuming a leak.",
                    "الذاكرة الفعلية شبه ممتلئة؛ راجع مسار العمليات قبل افتراض وجود تسريب.",
                )
            }
        }
        GaugeMetricKind::MemoryCommitPressure => {
            if clamped < 70.0 {
                (
                    GaugeSeverity::Normal,
                    "Routine Commit",
                    "التزام اعتيادي",
                    "System virtual commit charge is well below the current commit limit.",
                    "الالتزام الافتراضي بعيد عن الحد الأقصى المتاح للنظام.",
                )
            } else if clamped < 85.0 {
                (
                    GaugeSeverity::Elevated,
                    "Elevated Commit",
                    "التزام مرتفع نسبياً",
                    "Moderate virtual memory reservations across active workloads.",
                    "حجوزات ذاكرة افتراضية متوسطة من البرامج النشطة.",
                )
            } else if clamped < 95.0 {
                (
                    GaugeSeverity::High,
                    "High Commit Load",
                    "ضغط التزام مرتفع",
                    "High virtual commit charge; close unused memory-heavy apps if sluggish.",
                    "نسبة الالتزام مرتفعة؛ يُفضل إغلاق البرامج الثقيلة غير المستخدمة.",
                )
            } else {
                (
                    GaugeSeverity::Critical,
                    "Near Commit Limit",
                    "قريب من الحد",
                    "Approaching Windows virtual commit limit; risk of allocation failure.",
                    "قريب من الحد الأقصى للالتزام في ويندوز؛ قد تفشل تخصيصات جديدة.",
                )
            }
        }
        GaugeMetricKind::StorageCapacityUsed => {
            if clamped < 70.0 {
                (
                    GaugeSeverity::Normal,
                    "Ample Space",
                    "مساحة كافية",
                    "Healthy free disk capacity available (capacity used does not measure SSD wear).",
                    "المساحة الحرة جيدة (نسبة الامتلاء منفصلة عن تآكل أو صحة القرص).",
                )
            } else if clamped < 85.0 {
                (
                    GaugeSeverity::Elevated,
                    "Filling Up",
                    "بدء امتلاء المساحة",
                    "Over 70% capacity used; adequate room remains for updates and caches.",
                    "تجاوز الاستخدام ٧٠٪؛ لا تزال هناك مساحة جيدة للتحديثات والملفات.",
                )
            } else if clamped < 95.0 {
                (
                    GaugeSeverity::High,
                    "Low Free Space",
                    "مساحة حرة منخفضة",
                    "Low remaining space can reduce SSD write cache headroom; free space when convenient.",
                    "انخفاض المساحة الحرة قد يبطئ الكتابة على SSD؛ فكر بتفريغ مساحة.",
                )
            } else {
                (
                    GaugeSeverity::Critical,
                    "Nearly Full",
                    "شبه ممتلئ",
                    "Volume is nearly full (<5% free); updates and game patches may fail.",
                    "القرص شبه ممتلئ؛ قد تتعطل التحديثات أو تنخفض سرعة الكتابة.",
                )
            }
        }
        GaugeMetricKind::VramUsage => {
            if clamped < 70.0 {
                (
                    GaugeSeverity::Normal,
                    "Within Budget",
                    "ضمن السعة",
                    "Dedicated video memory usage fits comfortably inside local VRAM.",
                    "استهلاك ذاكرة الفيديو مريح وضمن السعة المخصصة.",
                )
            } else if clamped < 85.0 {
                (
                    GaugeSeverity::Moderate,
                    "Moderate VRAM",
                    "استهلاك متوسط",
                    "Textures and framebuffers are actively using dedicated VRAM normally.",
                    "يتم استخدام ذاكرة الفيديو للخامات والإطارات بشكل اعتيادي.",
                )
            } else if clamped < 95.0 {
                (
                    GaugeSeverity::Elevated,
                    "High VRAM",
                    "استهلاك مرتفع",
                    "High VRAM occupancy; ultra texture settings may approach dedicated card capacity.",
                    "استهلاك مرتفع لذاكرة الفيديو؛ قد يقترب من حدود الدقة العالية.",
                )
            } else {
                (
                    GaugeSeverity::High,
                    "Near VRAM Limit",
                    "قريب من الحد",
                    "Dedicated VRAM allocation is near full budget; texture streaming spill into system RAM is possible (not a GPU defect).",
                    "ذاكرة الفيديو قريبة من سعتها القصوى؛ قد يحدث ترحيل للخامات إلى RAM دون عطل في البطاقة.",
                )
            }
        }
    };

    GaugeEvaluation {
        severity,
        clamped_value: Some(clamped),
        fraction,
        lit_segments,
        status_text: append_stale(pick(st_en, st_ar)),
        status_explanation: pick(ex_en, ex_ar),
        is_stale,
    }
}

pub const EMPTY_GAUGE_METRICS: &[(&str, String)] = &[];

/// Specification for a V6.8 dark-charcoal hardware gauge card with prominent model hierarchy,
/// adaptive semantic coloring, and clean secondary telemetry pills.
pub struct HardwareGaugeCard<'a> {
    pub id_source: &'a str,
    pub category_icon: &'a str,
    pub title: &'a str,
    pub hardware_model: &'a str,
    pub hardware_subtitle: &'a str,
    pub metric_kind: GaugeMetricKind,
    pub value: Option<f32>,
    pub min_value: f32,
    pub max_value: f32,
    pub display_value: &'a str,
    pub unit_label: &'a str,
    pub metric_caption: &'a str,
    pub secondary_detail: &'a str,
    pub secondary_metrics: &'a [(&'a str, String)],
    pub status_badge: Option<(&'a str, Color32)>,
    pub status_explanation: &'a str,
    pub is_stale: bool,
    pub action_label: Option<&'a str>,
    pub warn_threshold: f32,
    pub crit_threshold: f32,
    pub interactive: bool,
}

pub type AdaptiveHardwareGauge<'a> = HardwareGaugeCard<'a>;

impl Default for HardwareGaugeCard<'_> {
    fn default() -> Self {
        Self {
            id_source: "hardware_gauge",
            category_icon: "[HW]",
            title: "",
            hardware_model: "",
            hardware_subtitle: "",
            metric_kind: GaugeMetricKind::CpuUtilization,
            value: None,
            min_value: 0.0,
            max_value: 100.0,
            display_value: "N/A",
            unit_label: "%",
            metric_caption: "",
            secondary_detail: "",
            secondary_metrics: EMPTY_GAUGE_METRICS,
            status_badge: None,
            status_explanation: "",
            is_stale: false,
            action_label: None,
            warn_threshold: 75.0,
            crit_threshold: 90.0,
            interactive: false,
        }
    }
}

pub struct HardwareGaugeResponse {
    pub response: Response,
    pub clicked: bool,
}

fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let mix = |ca: u8, cb: u8| -> u8 {
        ((ca as f32) + ((cb as f32) - (ca as f32)) * t)
            .round()
            .clamp(0.0, 255.0) as u8
    };
    Color32::from_rgb(mix(a.r(), b.r()), mix(a.g(), b.g()), mix(a.b(), b.b()))
}

fn layout_elided_single_line(
    ui: &Ui,
    lang: Language,
    logical: &str,
    font_id: FontId,
    color: Color32,
    max_width: f32,
) -> std::sync::Arc<egui::Galley> {
    let full_visual = visual_str(lang, logical);
    let full = ui.fonts(|f| f.layout_no_wrap(full_visual, font_id.clone(), color));
    if full.size().x <= max_width || max_width < 28.0 {
        return full;
    }
    let chars: Vec<char> = logical.chars().collect();
    if chars.len() <= 3 {
        return full;
    }
    // Binary search longest prefix of logical string that fits with "..." after RTL shaping.
    let mut lo = 1usize;
    let mut hi = chars.len() - 1;
    let mut best = 1usize;
    while lo <= hi {
        let mid = (lo + hi) / 2;
        let candidate: String = chars[..mid].iter().collect::<String>() + "…";
        let g =
            ui.fonts(|f| f.layout_no_wrap(visual_str(lang, &candidate), font_id.clone(), color));
        if g.size().x <= max_width {
            best = mid;
            lo = mid + 1;
        } else {
            if mid == 0 {
                break;
            }
            hi = mid - 1;
        }
    }
    let candidate: String = chars[..best].iter().collect::<String>() + "…";
    ui.fonts(|f| f.layout_no_wrap(visual_str(lang, &candidate), font_id, color))
}

/// Paints a V6.8 adaptive dark hardware gauge card with prominent hardware identity header,
/// large 24-segment semicircular arc with semantic coloring, non-overlapping centered numeric
/// reading + unit, explicit metric label, compact secondary pills, and click navigation.
pub fn hardware_gauge_card(
    ui: &mut Ui,
    lang: Language,
    spec: &HardwareGaugeCard<'_>,
) -> HardwareGaugeResponse {
    let eval = evaluate_gauge_metric(spec.metric_kind, spec.value, spec.is_stale, lang);
    let sev_color = eval.severity.badge_color();
    let (seg_low, seg_high) = eval.severity.segment_gradient();

    let has_action = spec.action_label.is_some();
    let has_secondary =
        !spec.secondary_metrics.is_empty() || !spec.secondary_detail.trim().is_empty();
    let has_subtitle = !spec.hardware_subtitle.trim().is_empty();

    let desired_w = ui.available_width().max(220.0);
    let desired_h = match (has_action, has_subtitle) {
        (true, true) => 252.0,
        (true, false) => 238.0,
        (false, true) => 224.0,
        (false, false) => 208.0,
    };
    let sense = if spec.interactive {
        Sense::click()
    } else {
        Sense::hover()
    };

    let (rect, response) = ui
        .push_id(spec.id_source, |ui| {
            ui.allocate_exact_size(egui::vec2(desired_w, desired_h), sense)
        })
        .inner;
    if spec.interactive && response.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }

    let explanation_text = if !spec.status_explanation.trim().is_empty() {
        spec.status_explanation
    } else {
        eval.status_explanation.as_str()
    };

    if ui.is_rect_visible(rect) {
        let painter = ui.painter_at(rect);
        let is_pressed = spec.interactive && response.is_pointer_button_down_on();
        let is_hovered = spec.interactive && response.hovered();
        let has_focus = spec.interactive && response.has_focus();

        let bg = if is_pressed {
            Palette::GAUGE_CARD_BG_ACTIVE
        } else if is_hovered {
            Palette::GAUGE_CARD_BG_HOVER
        } else {
            Palette::GAUGE_CARD_BG
        };
        let border_col = if is_pressed || has_focus {
            sev_color
        } else if is_hovered {
            lerp_color(Palette::BORDER_SUBTLE, sev_color, 0.65)
        } else if eval.severity == GaugeSeverity::Critical || eval.severity == GaugeSeverity::High {
            lerp_color(Color32::from_rgb(32, 46, 72), sev_color, 0.35)
        } else {
            Color32::from_rgb(32, 46, 72)
        };
        let border_w = if is_pressed || has_focus || is_hovered {
            1.4
        } else {
            1.0
        };

        painter.rect(
            rect,
            Rounding::same(12.0),
            bg,
            Stroke::new(border_w, border_col),
        );

        // Subtle semantic top-edge illumination
        let top_glow = Color32::from_rgba_unmultiplied(
            sev_color.r(),
            sev_color.g(),
            sev_color.b(),
            if is_hovered || is_pressed { 125 } else { 48 },
        );
        painter.line_segment(
            [
                egui::pos2(rect.left() + 14.0, rect.top() + 1.0),
                egui::pos2(rect.right() - 14.0, rect.top() + 1.0),
            ],
            Stroke::new(1.3, top_glow),
        );

        let pad_x = 16.0;
        let pad_y = 10.0;
        let inner_w = (rect.width() - pad_x * 2.0).max(80.0);
        let is_rtl = lang == Language::Arabic;

        // 1. Header Row 1: Subdued Category Icon + Title on leading edge, Level-3 Semantic Pill on trailing edge
        let (badge_txt, badge_col) = match spec.status_badge {
            Some((txt, col)) => (txt.to_owned(), col),
            None => (eval.status_text.clone(), sev_color),
        };
        let mut badge_w = 0.0f32;
        if !badge_txt.trim().is_empty() {
            let bfont = FontId::new(11.0, egui::FontFamily::Proportional);
            let bgalley =
                ui.fonts(|f| f.layout_no_wrap(visual_str(lang, &badge_txt), bfont, badge_col));
            let pill_w = bgalley.size().x + 14.0;
            let pill_h = bgalley.size().y + 5.0;
            badge_w = pill_w + 8.0;
            let pill_x = if is_rtl {
                rect.left() + pad_x
            } else {
                rect.right() - pad_x - pill_w
            };
            let pill_rect = egui::Rect::from_min_size(
                egui::pos2(pill_x, rect.top() + pad_y - 1.0),
                egui::vec2(pill_w, pill_h),
            );
            painter.rect(
                pill_rect,
                Rounding::same(10.0),
                Color32::from_rgba_unmultiplied(badge_col.r(), badge_col.g(), badge_col.b(), 26),
                Stroke::new(
                    1.0,
                    Color32::from_rgba_unmultiplied(
                        badge_col.r(),
                        badge_col.g(),
                        badge_col.b(),
                        155,
                    ),
                ),
            );
            painter.galley(
                egui::pos2(pill_rect.left() + 7.0, pill_rect.top() + 2.5),
                bgalley,
                badge_col,
            );
        }

        let cat_label = if spec.category_icon.trim().is_empty() {
            spec.title.to_owned()
        } else if is_rtl {
            format!("{} {}", spec.title, spec.category_icon)
        } else {
            format!("{} {}", spec.category_icon, spec.title)
        };
        let cat_font = FontId::new(11.0, egui::FontFamily::Proportional);
        let cat_color = Palette::TEXT_MUTED;
        let cat_max_w = (inner_w - badge_w).max(60.0);
        let cat_galley =
            layout_elided_single_line(ui, lang, &cat_label, cat_font, cat_color, cat_max_w);
        let cat_x = if is_rtl {
            rect.right() - pad_x - cat_galley.size().x
        } else {
            rect.left() + pad_x
        };
        painter.galley(
            egui::pos2(cat_x, rect.top() + pad_y + 1.0),
            cat_galley,
            cat_color,
        );

        // 2. Level-1 Prominent Luminous White Hardware Model Name
        let model_y = rect.top() + pad_y + 18.0;
        let model_font = FontId::new(16.5, egui::FontFamily::Proportional);
        let model_galley = layout_elided_single_line(
            ui,
            lang,
            spec.hardware_model,
            model_font,
            Color32::PLACEHOLDER,
            inner_w,
        );
        let model_x = if is_rtl {
            rect.right() - pad_x - model_galley.size().x
        } else {
            rect.left() + pad_x
        };
        paint_luminous_galley(
            &painter,
            egui::pos2(model_x, model_y),
            model_galley,
            Palette::TEXT_LUMINOUS,
            Palette::TEXT_GLOW_WHITE,
        );

        // 3. Optional Concise Hardware Specification Subtitle
        let header_bottom = if has_subtitle {
            let sub_y = model_y + 20.5;
            let sub_font = FontId::new(11.5, egui::FontFamily::Proportional);
            let sub_galley = layout_elided_single_line(
                ui,
                lang,
                spec.hardware_subtitle,
                sub_font,
                Palette::TEXT_SECONDARY,
                inner_w,
            );
            let sub_x = if is_rtl {
                rect.right() - pad_x - sub_galley.size().x
            } else {
                rect.left() + pad_x
            };
            painter.galley(
                egui::pos2(sub_x, sub_y),
                sub_galley,
                Palette::TEXT_SECONDARY,
            );
            sub_y + 15.5
        } else {
            model_y + 21.0
        };

        // 4. Bottom-Up Zone Allocation (omit redundant bottom explanation when secondary chips exist)
        let divider_y = if has_action {
            rect.bottom() - 28.0
        } else {
            rect.bottom() - 8.0
        };

        let show_inline_expl = !explanation_text.trim().is_empty()
            && (!has_secondary || !spec.status_explanation.trim().is_empty());
        let explanation_y = divider_y - 18.0;
        let secondary_y = if show_inline_expl {
            explanation_y - 24.0
        } else {
            divider_y - 25.0
        };
        let caption_y = if has_secondary {
            secondary_y - 18.0
        } else if show_inline_expl {
            explanation_y - 18.0
        } else {
            divider_y - 18.0
        };
        let baseline_y = caption_y - 6.0;

        // 5. Precision Segmented 180-Degree Semicircular Arc Gauge (Single Center, Uniform Radius)
        let avail_arch_h = (baseline_y - header_bottom).max(56.0);
        let radius = ((inner_w * 0.36).min(avail_arch_h * 0.86)).clamp(56.0, 84.0);
        let thickness = (radius * 0.16).clamp(9.5, 12.2);
        let center = egui::pos2(rect.center().x, baseline_y);

        const SEGMENTS: usize = 24;
        let geom = compute_semicircle_gauge_geometry(center, radius, thickness, SEGMENTS, is_rtl);

        // If custom min/max range differs from standard 0..100, normalize against min..max;
        // otherwise use the validated clamped evaluation fraction.
        let lit_segments = if (spec.max_value - 100.0).abs() > 1.0 || spec.min_value.abs() > 0.1 {
            if let Some(v) = spec.value.filter(|v| v.is_finite()) {
                let denom = (spec.max_value - spec.min_value).abs().max(1e-5);
                compute_gauge_segments((v - spec.min_value) / denom, SEGMENTS)
            } else {
                0
            }
        } else {
            eval.lit_segments
        };

        // Subtle concentric inner compass arc around the exact same center
        let guide_r = (geom.inner_radius - 5.0).max(4.0);
        let guide_pts: Vec<egui::Pos2> = (0..=36)
            .map(|step| {
                let ang = std::f32::consts::PI * (step as f32 / 36.0);
                egui::pos2(
                    geom.center.x + guide_r * ang.cos(),
                    geom.center.y - guide_r * ang.sin(),
                )
            })
            .collect();
        painter.add(egui::Shape::line(
            guide_pts,
            Stroke::new(1.0, Color32::from_rgb(30, 44, 68)),
        ));

        // Layer 1: Inactive track segments (exact shared geometry for all 24 segments)
        let track_color = if eval.clamped_value.is_none() {
            Palette::GAUGE_TRACK_UNAVAILABLE
        } else {
            Palette::GAUGE_TRACK_INACTIVE
        };
        for seg in &geom.segments {
            painter.add(egui::Shape::convex_polygon(
                seg.quad.to_vec(),
                track_color,
                Stroke::NONE,
            ));
        }

        // Layer 2 & 3: Restrained segment-aligned glow followed by crisp active progress segments
        if eval.clamped_value.is_some() && lit_segments > 0 {
            let glow_alpha = if is_hovered { 26 } else { 15 };
            let active_count = lit_segments.min(geom.segments.len());
            for seg in geom.segments.iter().take(active_count) {
                let progress = (seg.index as f32 + 0.5) / (SEGMENTS as f32);
                let boost = if is_hovered { 0.14 } else { 0.0 };
                let active_c = lerp_color(seg_low, seg_high, (progress + boost).clamp(0.0, 1.0));
                let glow_c = Color32::from_rgba_unmultiplied(
                    active_c.r(),
                    active_c.g(),
                    active_c.b(),
                    glow_alpha,
                );
                painter.add(egui::Shape::convex_polygon(
                    seg.glow_quad.to_vec(),
                    glow_c,
                    Stroke::NONE,
                ));
                painter.add(egui::Shape::convex_polygon(
                    seg.quad.to_vec(),
                    active_c,
                    Stroke::new(
                        0.6,
                        Color32::from_rgba_unmultiplied(
                            active_c.r(),
                            active_c.g(),
                            active_c.b(),
                            135,
                        ),
                    ),
                ));
            }
        }

        // Subtle arc scale endpoints (0% / 100% or 0°C / 100°C) when horizontal margin permits
        let outer_r = geom.outer_radius;
        if inner_w > outer_r * 2.0 + 70.0 {
            let (s_lbl, e_lbl) = spec.metric_kind.scale_labels();
            let (left_lbl, right_lbl) = if is_rtl {
                (e_lbl, s_lbl)
            } else {
                (s_lbl, e_lbl)
            };
            let scale_font = FontId::new(9.5, egui::FontFamily::Proportional);
            let scale_col = Color32::from_rgb(100, 116, 139);
            let lg =
                ui.fonts(|f| f.layout_no_wrap(left_lbl.to_owned(), scale_font.clone(), scale_col));
            let rg = ui.fonts(|f| f.layout_no_wrap(right_lbl.to_owned(), scale_font, scale_col));
            painter.galley(
                egui::pos2(
                    center.x - outer_r - lg.size().x - 6.0,
                    baseline_y - lg.size().y,
                ),
                lg,
                scale_col,
            );
            painter.galley(
                egui::pos2(center.x + outer_r + 6.0, baseline_y - rg.size().y),
                rg,
                scale_col,
            );
        }

        // 6. Level-2 Centered Luminous Numeric Reading + Unit inside the Semicircle
        let has_val = eval.clamped_value.is_some();
        let arch_text_max_w = (geom.inner_radius * 1.70).max(88.0);
        let unit_clean = spec.unit_label.trim();
        let disp_trimmed = spec.display_value.trim();
        let val_anchor_y = center.y - radius * 0.42;

        if has_val
            && !unit_clean.is_empty()
            && (disp_trimmed.ends_with(unit_clean) || !disp_trimmed.contains(unit_clean))
        {
            let num_part = disp_trimmed
                .strip_suffix(unit_clean)
                .unwrap_or(disp_trimmed)
                .trim();
            let mut job = LayoutJob::default();
            job.append(
                num_part,
                0.0,
                TextFormat {
                    font_id: FontId::new(31.0, egui::FontFamily::Proportional),
                    color: Color32::PLACEHOLDER,
                    valign: Align::Center,
                    ..Default::default()
                },
            );
            job.append(
                unit_clean,
                2.5,
                TextFormat {
                    font_id: FontId::new(14.5, egui::FontFamily::Proportional),
                    color: sev_color,
                    valign: Align::Center,
                    ..Default::default()
                },
            );
            let test_g = ui.fonts(|f| f.layout_job(job));
            let g = if test_g.size().x <= arch_text_max_w {
                test_g
            } else {
                let value_full = if disp_trimmed.contains(unit_clean) {
                    disp_trimmed.to_owned()
                } else {
                    format!("{disp_trimmed}{unit_clean}")
                };
                layout_elided_single_line(
                    ui,
                    lang,
                    &value_full,
                    FontId::new(23.5, egui::FontFamily::Proportional),
                    Color32::PLACEHOLDER,
                    arch_text_max_w,
                )
            };
            let pos = egui::pos2(
                center.x - g.size().x * 0.5,
                val_anchor_y - g.size().y * 0.46,
            );
            paint_luminous_galley(
                &painter,
                pos,
                g,
                Palette::TEXT_LUMINOUS,
                Palette::TEXT_GLOW_WHITE,
            );
        } else {
            let value_full =
                if unit_clean.is_empty() || disp_trimmed.contains(unit_clean) || !has_val {
                    disp_trimmed.to_owned()
                } else {
                    format!("{disp_trimmed} {unit_clean}")
                };
            let font_sz = if has_val { 29.0 } else { 15.0 };
            let primary_col = if has_val {
                Palette::TEXT_LUMINOUS
            } else {
                Palette::TEXT_MUTED
            };
            let g = layout_elided_single_line(
                ui,
                lang,
                &value_full,
                FontId::new(font_sz, egui::FontFamily::Proportional),
                if has_val {
                    Color32::PLACEHOLDER
                } else {
                    primary_col
                },
                arch_text_max_w,
            );
            let pos = egui::pos2(
                center.x - g.size().x * 0.5,
                val_anchor_y - g.size().y * 0.46,
            );
            if has_val {
                paint_luminous_galley(&painter, pos, g, primary_col, Palette::TEXT_GLOW_WHITE);
            } else {
                painter.galley(pos, g, primary_col);
            }
        }

        // 7. Explicit Metric Caption BELOW the Baseline
        if !spec.metric_caption.trim().is_empty() {
            let cap_font = FontId::new(12.0, egui::FontFamily::Proportional);
            let cap_galley = layout_elided_single_line(
                ui,
                lang,
                spec.metric_caption,
                cap_font,
                Palette::TEXT_SECONDARY,
                inner_w,
            );
            let cap_pos = egui::pos2(center.x - cap_galley.size().x * 0.5, caption_y);
            painter.galley(cap_pos, cap_galley, Palette::TEXT_SECONDARY);
        }

        // 8. Level-4 Concise Secondary Metrics Strip (muted keys, luminous values in LTR; full bidi in RTL)
        if !spec.secondary_metrics.is_empty() {
            let count = spec.secondary_metrics.len().min(3);
            let gap = 6.0f32;
            let mut chip_galleys = Vec::with_capacity(count);
            for (k, v) in spec.secondary_metrics.iter().take(count) {
                let max_chip_w =
                    (((inner_w - gap * (count.saturating_sub(1) as f32)) / (count as f32)) - 10.0)
                        .max(44.0);
                let g = if is_rtl {
                    let txt = format!("{k}: {v}");
                    layout_elided_single_line(
                        ui,
                        lang,
                        &txt,
                        FontId::new(10.8, egui::FontFamily::Proportional),
                        Palette::TEXT_PRIMARY,
                        max_chip_w,
                    )
                } else {
                    let mut job = LayoutJob::default();
                    job.append(
                        &format!("{k}: "),
                        0.0,
                        TextFormat {
                            font_id: FontId::new(10.5, egui::FontFamily::Proportional),
                            color: Palette::TEXT_MUTED,
                            ..Default::default()
                        },
                    );
                    job.append(
                        v,
                        0.0,
                        TextFormat {
                            font_id: FontId::new(11.0, egui::FontFamily::Proportional),
                            color: Palette::TEXT_LUMINOUS,
                            ..Default::default()
                        },
                    );
                    let test_g = ui.fonts(|f| f.layout_job(job));
                    if test_g.size().x <= max_chip_w {
                        test_g
                    } else {
                        let txt = format!("{k}: {v}");
                        layout_elided_single_line(
                            ui,
                            lang,
                            &txt,
                            FontId::new(10.5, egui::FontFamily::Proportional),
                            Palette::TEXT_PRIMARY,
                            max_chip_w,
                        )
                    }
                };
                chip_galleys.push(g);
            }
            let total_w: f32 = chip_galleys.iter().map(|g| g.size().x + 12.0).sum::<f32>()
                + gap * (count.saturating_sub(1) as f32);
            let mut cur_x = center.x - total_w * 0.5;
            let iter_indices: Vec<usize> = if is_rtl {
                (0..count).rev().collect()
            } else {
                (0..count).collect()
            };
            for idx in iter_indices {
                let g = &chip_galleys[idx];
                let cw = g.size().x + 12.0;
                let ch = g.size().y + 5.0;
                let chip_rect =
                    egui::Rect::from_min_size(egui::pos2(cur_x, secondary_y), egui::vec2(cw, ch));
                painter.rect(
                    chip_rect,
                    Rounding::same(6.0),
                    Color32::from_rgb(18, 26, 42),
                    Stroke::new(1.0, Color32::from_rgb(36, 51, 78)),
                );
                painter.galley(
                    egui::pos2(chip_rect.left() + 6.0, chip_rect.top() + 2.5),
                    std::sync::Arc::clone(g),
                    Palette::TEXT_PRIMARY,
                );
                cur_x += cw + gap;
            }
        } else if !spec.secondary_detail.trim().is_empty() {
            let det_font = FontId::new(11.0, egui::FontFamily::Proportional);
            let det_galley = layout_elided_single_line(
                ui,
                lang,
                spec.secondary_detail,
                det_font,
                Palette::TEXT_SECONDARY,
                inner_w,
            );
            let det_x = center.x - det_galley.size().x * 0.5;
            painter.galley(
                egui::pos2(det_x, secondary_y + 2.0),
                det_galley,
                Palette::TEXT_SECONDARY,
            );
        }

        // 9. Optional Plain-Language Status Explanation Line (when no secondary chips are present)
        if show_inline_expl {
            let expl_font = FontId::new(10.5, egui::FontFamily::Proportional);
            let expl_galley = layout_elided_single_line(
                ui,
                lang,
                explanation_text,
                expl_font,
                Palette::TEXT_MUTED,
                inner_w,
            );
            let expl_x = center.x - expl_galley.size().x * 0.5;
            painter.galley(
                egui::pos2(expl_x, explanation_y),
                expl_galley,
                Palette::TEXT_MUTED,
            );
        }

        // 10. Level-5 Footer Action Row ("View Details →" / "← عرض التفاصيل")
        if let Some(action_txt) = spec.action_label {
            painter.line_segment(
                [
                    egui::pos2(rect.left() + pad_x, divider_y),
                    egui::pos2(rect.right() - pad_x, divider_y),
                ],
                Stroke::new(1.0, Color32::from_rgb(28, 39, 58)),
            );
            let act_color = if is_hovered || is_pressed {
                Palette::ACCENT_TEAL
            } else {
                Palette::ACCENT_BLUE
            };
            let act_font = FontId::new(12.0, egui::FontFamily::Proportional);
            let act_galley =
                layout_elided_single_line(ui, lang, action_txt, act_font, act_color, inner_w);
            let act_pos = egui::pos2(
                center.x - act_galley.size().x * 0.5,
                divider_y + (rect.bottom() - divider_y - act_galley.size().y) * 0.5,
            );
            painter.galley(act_pos, act_galley, act_color);
        }
    }

    let response = if !explanation_text.trim().is_empty() {
        response.on_hover_text(tooltip_job(ui, lang, explanation_text))
    } else {
        response
    };

    let clicked = spec.interactive && response.clicked();
    HardwareGaugeResponse { response, clicked }
}

pub fn adaptive_hardware_gauge(
    ui: &mut Ui,
    lang: Language,
    spec: &AdaptiveHardwareGauge<'_>,
) -> HardwareGaugeResponse {
    hardware_gauge_card(ui, lang, spec)
}

/// RTL-aware collapsible section whose clickable header and vector chevron anchor flush-left
/// in English and flush-right in Arabic, spanning the full available width.
pub fn collapsing_section<R>(
    ui: &mut Ui,
    lang: Language,
    id_salt: impl std::hash::Hash,
    title_logical: &str,
    default_open: bool,
    add_body: impl FnOnce(&mut Ui) -> R,
) -> Option<R> {
    collapsing_section_colored(
        ui,
        lang,
        id_salt,
        title_logical,
        Palette::TEXT_PRIMARY,
        default_open,
        add_body,
    )
}

/// Colored variant of [`collapsing_section`] for semantic section headings (e.g. cyan/emerald/amber).
pub fn collapsing_section_colored<R>(
    ui: &mut Ui,
    lang: Language,
    id_salt: impl std::hash::Hash,
    title_logical: &str,
    title_color: Color32,
    default_open: bool,
    add_body: impl FnOnce(&mut Ui) -> R,
) -> Option<R> {
    let id = ui.make_persistent_id(id_salt);
    let mut is_open = ui.ctx().data_mut(|d| *d.get_temp_mut_or(id, default_open));

    let avail_w = ui.available_width().max(120.0);
    let mut font_id = TextStyle::Body.resolve(ui.style());
    font_id.size = (font_id.size * 1.04).max(15.0);
    let text_max_w = (avail_w - 34.0).max(80.0);
    let job = wrapped_job(ui, lang, title_logical, font_id, title_color, text_max_w);
    let galley = ui.fonts(|f| f.layout_job(job));
    let header_h = (galley.size().y + 10.0).max(32.0);

    let (rect, mut resp) = ui.allocate_exact_size(egui::vec2(avail_w, header_h), Sense::click());
    if resp.hovered() {
        resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    }
    if resp.clicked() {
        is_open = !is_open;
        ui.ctx().data_mut(|d| d.insert_temp(id, is_open));
    }

    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        let bg = if resp.hovered() || resp.has_focus() {
            Color32::from_rgba_unmultiplied(139, 92, 246, 26)
        } else {
            Color32::from_rgba_unmultiplied(28, 30, 44, 150)
        };
        let stroke = if resp.hovered() || resp.has_focus() {
            Stroke::new(1.0, Color32::from_rgba_unmultiplied(167, 139, 250, 120))
        } else {
            Stroke::new(1.0, Palette::BORDER_SUBTLE)
        };
        painter.rect(rect, Rounding::same(7.0), bg, stroke);

        let is_rtl = lang == Language::Arabic;
        let tri_cx = if is_rtl {
            rect.right() - 14.0
        } else {
            rect.left() + 14.0
        };
        let tri_cy = rect.center().y;
        let tri_pts = if is_open {
            vec![
                egui::pos2(tri_cx - 4.5, tri_cy - 2.5),
                egui::pos2(tri_cx + 4.5, tri_cy - 2.5),
                egui::pos2(tri_cx, tri_cy + 3.5),
            ]
        } else if is_rtl {
            vec![
                egui::pos2(tri_cx + 3.0, tri_cy - 4.5),
                egui::pos2(tri_cx + 3.0, tri_cy + 4.5),
                egui::pos2(tri_cx - 3.5, tri_cy),
            ]
        } else {
            vec![
                egui::pos2(tri_cx - 3.0, tri_cy - 4.5),
                egui::pos2(tri_cx - 3.0, tri_cy + 4.5),
                egui::pos2(tri_cx + 3.5, tri_cy),
            ]
        };
        painter.add(egui::Shape::convex_polygon(
            tri_pts,
            title_color,
            Stroke::NONE,
        ));

        let text_x = if is_rtl {
            (rect.right() - 28.0) - galley.rect.max.x
        } else {
            (rect.left() + 28.0) - galley.rect.min.x
        };
        let text_y = rect.center().y - galley.size().y * 0.5 - galley.rect.min.y;
        painter.galley(egui::pos2(text_x, text_y), galley, title_color);
    }

    if is_open {
        let indent = 12.0_f32;
        let body_w = (avail_w - indent).max(100.0);
        ui.add_space(5.0);
        let out = ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 0.0;
            if lang == Language::English {
                ui.add_space(indent);
            }
            let inner = ui
                .allocate_ui_with_layout(
                    egui::vec2(body_w, 0.0),
                    Layout::top_down(text_align(lang)),
                    |ui| {
                        ui.set_min_width(body_w);
                        add_body(ui)
                    },
                )
                .inner;
            if lang == Language::Arabic {
                ui.add_space(indent);
            }
            inner
        });
        Some(out.inner)
    } else {
        None
    }
}

/// Renders one full-width proportional-column row that flows left-to-right in English
/// and right-to-left in Arabic, eliminating empty half-screen whitespace in RTL tables.
pub fn table_row_proportional(
    ui: &mut Ui,
    lang: Language,
    col_widths: &[f32],
    fill: Color32,
    stroke: Stroke,
    mut render_cell: impl FnMut(&mut Ui, usize, f32),
) {
    let total_w: f32 = col_widths.iter().sum();
    let row_layout = match lang {
        Language::English => Layout::left_to_right(Align::Min),
        Language::Arabic => Layout::right_to_left(Align::Min),
    };
    egui::Frame::none()
        .fill(fill)
        .stroke(stroke)
        .rounding(Rounding::same(5.0))
        .inner_margin(egui::Margin::symmetric(6.0, 5.0))
        .show(ui, |ui| {
            let inner_w = (total_w - 12.0).max(80.0);
            ui.set_min_width(inner_w);
            ui.with_layout(row_layout, |ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                for (idx, &w) in col_widths.iter().enumerate() {
                    let cell_w = (w - 6.0).max(36.0);
                    ui.allocate_ui_with_layout(
                        egui::vec2(cell_w, 0.0),
                        Layout::top_down(text_align(lang)),
                        |ui| {
                            ui.set_min_width(cell_w);
                            ui.set_max_width(cell_w);
                            render_cell(ui, idx, cell_w);
                        },
                    );
                }
            });
        });
}

/// Same as `table_row_proportional` but makes the entire row interactive (hover pointer + click).
pub fn table_row_proportional_clickable(
    ui: &mut Ui,
    id_salt: impl std::hash::Hash,
    lang: Language,
    col_widths: &[f32],
    fill: Color32,
    stroke: Stroke,
    mut render_cell: impl FnMut(&mut Ui, usize, f32),
) -> bool {
    let total_w: f32 = col_widths.iter().sum();
    let row_layout = match lang {
        Language::English => Layout::left_to_right(Align::Min),
        Language::Arabic => Layout::right_to_left(Align::Min),
    };
    let inner = egui::Frame::none()
        .fill(fill)
        .stroke(stroke)
        .rounding(Rounding::same(5.0))
        .inner_margin(egui::Margin::symmetric(6.0, 5.0))
        .show(ui, |ui| {
            let inner_w = (total_w - 12.0).max(80.0);
            ui.set_min_width(inner_w);
            ui.with_layout(row_layout, |ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                for (idx, &w) in col_widths.iter().enumerate() {
                    let cell_w = (w - 6.0).max(36.0);
                    ui.allocate_ui_with_layout(
                        egui::vec2(cell_w, 0.0),
                        Layout::top_down(text_align(lang)),
                        |ui| {
                            ui.set_min_width(cell_w);
                            ui.set_max_width(cell_w);
                            render_cell(ui, idx, cell_w);
                        },
                    );
                }
            });
        });
    let resp = ui
        .interact(
            inner.response.rect,
            ui.make_persistent_id(id_salt),
            Sense::click(),
        )
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    resp.clicked()
}

/// Renders an external, RTL-aware clickable legend strip for `egui_plot` charts so users can
/// toggle individual series on/off without overlapping chart curves or triggering egui_plot's
/// LTR-only internal legend box.
///
/// Each tuple is `(series_key, logical_label, series_color)`. Any key present in `hidden` is
/// rendered as dimmed/unchecked and clicking toggles its visibility cleanly.
pub fn interactive_chart_legend(
    ui: &mut Ui,
    lang: Language,
    items: &[(&str, &str, Color32)],
    hidden: &mut std::collections::BTreeSet<String>,
) {
    row_wrapped(ui, lang, |ui| {
        for &(key, label_logical, color) in items {
            let is_hidden = hidden.contains(key);
            let fill = if is_hidden {
                Color32::from_rgba_unmultiplied(18, 24, 38, 150)
            } else {
                Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 26)
            };
            let stroke_col = if is_hidden {
                Color32::from_rgb(55, 65, 85)
            } else {
                Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 145)
            };
            let text_col = if is_hidden {
                Palette::TEXT_MUTED
            } else {
                Palette::TEXT_PRIMARY
            };
            let shaped = visual_str(lang, label_logical);
            let mut rt = RichText::new(shaped).size(11.5).color(text_col);
            if is_hidden {
                rt = rt.strikethrough();
            } else {
                rt = rt.strong();
            }
            let dot = if is_hidden { "○ " } else { "● " };
            let mut job = egui::text::LayoutJob::default();
            if lang == Language::Arabic {
                job.append(
                    rt.text(),
                    0.0,
                    TextFormat {
                        font_id: FontId::proportional(11.5),
                        color: text_col,
                        strikethrough: if is_hidden {
                            Stroke::new(1.0, Palette::TEXT_MUTED)
                        } else {
                            Stroke::NONE
                        },
                        ..Default::default()
                    },
                );
                job.append(
                    if is_hidden { " ○" } else { " ●" },
                    0.0,
                    TextFormat {
                        font_id: FontId::proportional(11.5),
                        color: if is_hidden {
                            Palette::TEXT_MUTED
                        } else {
                            color
                        },
                        ..Default::default()
                    },
                );
            } else {
                job.append(
                    dot,
                    0.0,
                    TextFormat {
                        font_id: FontId::proportional(11.5),
                        color: if is_hidden {
                            Palette::TEXT_MUTED
                        } else {
                            color
                        },
                        ..Default::default()
                    },
                );
                job.append(
                    rt.text(),
                    0.0,
                    TextFormat {
                        font_id: FontId::proportional(11.5),
                        color: text_col,
                        strikethrough: if is_hidden {
                            Stroke::new(1.0, Palette::TEXT_MUTED)
                        } else {
                            Stroke::NONE
                        },
                        ..Default::default()
                    },
                );
            }
            let btn = egui::Button::new(job)
                .fill(fill)
                .stroke(Stroke::new(1.0, stroke_col))
                .rounding(Rounding::same(12.0))
                .wrap_mode(egui::TextWrapMode::Extend)
                .min_size(egui::vec2(24.0, 22.0));
            let tip = if is_hidden {
                crate::ui::i18n::tr_logical(
                    lang,
                    "Hidden — click to show this series on the chart",
                    "مخفي — انقر لإظهار هذه السلسلة على المخطط",
                )
            } else {
                crate::ui::i18n::tr_logical(
                    lang,
                    "Click to hide this series on the chart",
                    "انقر لإخفاء هذه السلسلة مؤقتاً من المخطط",
                )
            };
            let mut resp = ui.add(btn).on_hover_text(tooltip_job(ui, lang, tip));
            if resp.hovered() {
                resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
            }
            if resp.clicked() {
                if is_hidden {
                    hidden.remove(key);
                } else {
                    hidden.insert(key.to_owned());
                }
            }
        }
    });
}

/// Stateful interactive chart legend backed by `egui` temporary context memory (`ui.data_mut`),
/// allowing any chart anywhere in the app to toggle series cleanly without extra state plumbing.
pub fn interactive_chart_legend_mem(
    ui: &mut Ui,
    lang: Language,
    id_salt: impl std::hash::Hash,
    items: &[(&str, &str, Color32)],
) -> std::collections::BTreeSet<String> {
    let id = ui.make_persistent_id(id_salt);
    let mut hidden: std::collections::BTreeSet<String> = ui
        .data_mut(|d| d.get_temp::<std::collections::BTreeSet<String>>(id))
        .unwrap_or_default();
    interactive_chart_legend(ui, lang, items, &mut hidden);
    ui.data_mut(|d| d.insert_temp(id, hidden.clone()));
    hidden
}
