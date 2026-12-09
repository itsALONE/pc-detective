//! PC DETECTIVE X V7 (R6_5_3) — Corner-Isolated Top Bar Language Switcher (EN LTR & AR RTL),
//! Arabic RTL Symbol Preservation, Everyday Optimizer Explanations (145/145 Catalog Coverage),
//! and Built-In Read-Only GitHub Update Checker & Settings UI Tests.

use egui::RawInput;
use pc_detective_x::app::PcDetectiveApp;
use pc_detective_x::diagnostics::update_checker::{
    compare_release_versions, is_newer_release, open_verified_release_url,
    parse_github_latest_release_json, validate_github_release_url, validate_github_repo_slug,
    ReleaseInfo, UpdateCheckerController, UpdateErrorKind, UpdateStatus, APP_RELEASE_VERSION,
};
use pc_detective_x::settings::{AppSettings, Language, UiViewMode};
use pc_detective_x::storage::TelemetryStore;
use pc_detective_x::ui::i18n::{
    auto_isolate_technical_tokens, wrap_and_shape_arabic_with_measurer,
};
use pc_detective_x::ui::rtl;
use pc_detective_x::ui::screens_optimizer::{
    everyday_tweak_guidance, render_optimizer_screen, service_startup_modes_guide, OptimizerUiState,
};
use pc_detective_x::ui::{configure_workstation_theme_and_fonts, ScreenTab};
use pcdx_optimizer::catalog::catalog;
use std::cmp::Ordering;
use std::sync::Arc;

fn collect_rendered_text(out: &egui::FullOutput) -> String {
    let mut buf = String::new();
    for clipped in &out.shapes {
        collect_shape_text(&clipped.shape, &mut buf);
    }
    buf
}

fn collect_shape_text(shape: &egui::epaint::Shape, buf: &mut String) {
    match shape {
        egui::epaint::Shape::Text(t) => {
            buf.push_str(t.galley.text());
            buf.push('\n');
        }
        egui::epaint::Shape::Vec(v) => {
            for s in v {
                collect_shape_text(s, buf);
            }
        }
        _ => {}
    }
}

#[test]
fn r653_top_bar_leading_nav_and_opposite_corner_language_switcher_ltr_and_rtl() {
    let work_dir =
        std::env::temp_dir().join(format!("pcdx_r653_topbar_corner_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work_dir);
    std::fs::create_dir_all(&work_dir).expect("create isolated test dir");
    let telemetry =
        Arc::new(TelemetryStore::open(&work_dir.join("telemetry.redb")).expect("temp db"));
    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);

    let update_release = ReleaseInfo {
        tag_name: "v7.1.0".into(),
        release_name: "PC Detective v7.1.0".into(),
        html_url: "https://github.com/itsALONE/pc-detective/releases/tag/v7.1.0".into(),
        published_at: Some("2026-12-07T08:00:00Z".into()),
        notes_summary: Some("Release polish".into()),
        ..Default::default()
    };

    // 1. English (LTR): Primary tabs start on LEFT, Language switcher anchored at FAR RIGHT corner
    {
        let mut app = PcDetectiveApp::new_headless_for_test(
            Arc::clone(&telemetry),
            AppSettings {
                language: Language::English,
                view_mode: UiViewMode::Simple,
                welcome_guide_completed: true,
                ..Default::default()
            },
            Vec::new(),
            Vec::new(),
            None,
            ScreenTab::CommandCenter,
        );
        app.set_update_status_for_test(UpdateStatus::UpdateAvailable(update_release.clone()));

        let mut text = String::new();
        for _ in 0..3 {
            let out = ctx.run(
                RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1920.0, 1080.0),
                    )),
                    ..Default::default()
                },
                |c| app.render_ui_frame_for_test(c),
            );
            text = collect_rendered_text(&out);
        }
        let g = app.top_bar_geometry_for_test();
        assert!(
            g.nav_detective_rect.left() < g.nav_optimizer_rect.left()
                && g.nav_optimizer_rect.left() < g.nav_essential_apps_rect.left(),
            "EN LTR primary nav must flow left-to-right (Detective -> Optimizer -> Essential Apps): det={:?} opt={:?} apps={:?}",
            g.nav_detective_rect,
            g.nav_optimizer_rect,
            g.nav_essential_apps_rect
        );
        assert!(
            g.lang_switch_rect.right() >= g.panel_rect.right() - 28.0,
            "EN LTR language switcher must sit anchored at far right corner: lang={:?}, panel={:?}",
            g.lang_switch_rect,
            g.panel_rect
        );
        assert!(
            g.nav_settings_rect.right() <= g.lang_switch_rect.left()
                && g.nav_settings_rect.left() > g.nav_essential_apps_rect.right() + 150.0,
            "EN LTR gear settings icon must sit on the right controls side next to language switcher: gear={:?}, lang={:?}, apps={:?}",
            g.nav_settings_rect,
            g.lang_switch_rect,
            g.nav_essential_apps_rect
        );
        assert!(g.update_pill_rect.is_some());
        assert!(text.contains("Update Available: v7.1.0"));
        assert!(text.contains("Update"));
    }

    // 2. Arabic (RTL): Primary tabs start on RIGHT leading side, Language switcher anchored at FAR LEFT corner
    {
        let mut app = PcDetectiveApp::new_headless_for_test(
            Arc::clone(&telemetry),
            AppSettings {
                language: Language::Arabic,
                view_mode: UiViewMode::Simple,
                welcome_guide_completed: true,
                ..Default::default()
            },
            Vec::new(),
            Vec::new(),
            None,
            ScreenTab::CommandCenter,
        );
        app.set_update_status_for_test(UpdateStatus::UpdateAvailable(update_release));

        let mut text = String::new();
        for _ in 0..3 {
            let out = ctx.run(
                RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1920.0, 1080.0),
                    )),
                    ..Default::default()
                },
                |c| app.render_ui_frame_for_test(c),
            );
            text = collect_rendered_text(&out);
        }
        let g = app.top_bar_geometry_for_test();
        assert!(
            g.nav_detective_rect.right() > g.nav_optimizer_rect.right()
                && g.nav_optimizer_rect.right() > g.nav_essential_apps_rect.right(),
            "AR RTL primary nav must start on the right leading side moving left (Detective -> Optimizer -> Essential Apps): det={:?} opt={:?} apps={:?}",
            g.nav_detective_rect,
            g.nav_optimizer_rect,
            g.nav_essential_apps_rect
        );
        assert!(
            g.lang_switch_rect.left() <= g.panel_rect.left() + 28.0,
            "AR RTL language switcher must sit anchored at far left corner: lang={:?}, panel={:?}",
            g.lang_switch_rect,
            g.panel_rect
        );
        assert!(
            g.nav_settings_rect.left() >= g.lang_switch_rect.right()
                && g.nav_essential_apps_rect.left() > g.nav_settings_rect.right() + 150.0,
            "AR RTL gear settings icon must sit on the left controls side next to language switcher: gear={:?}, lang={:?}, apps={:?}",
            g.nav_settings_rect,
            g.lang_switch_rect,
            g.nav_essential_apps_rect
        );
        let upd_rect = g
            .update_pill_rect
            .expect("AR RTL top bar update pill must be rendered");
        assert!(
            upd_rect.width() >= 145.0
                && upd_rect.left() >= g.nav_settings_rect.right()
                && upd_rect.right() < g.nav_essential_apps_rect.left(),
            "AR RTL update pill must stay full-width, unclipped, and separated from primary nav: upd={upd_rect:?} gear={:?} apps={:?}",
            g.nav_settings_rect,
            g.nav_essential_apps_rect
        );
        assert!(text.contains("English (LTR)"));
        assert!(text.contains("v7.1.0"));

        // Verify narrower 1280x800 viewport also keeps AR update pill & corner language switcher unclipped
        let mut narrow_g = g;
        for _ in 0..2 {
            let _ = ctx.run(
                RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1280.0, 800.0),
                    )),
                    ..Default::default()
                },
                |c| app.render_ui_frame_for_test(c),
            );
            narrow_g = app.top_bar_geometry_for_test();
        }
        let narrow_upd = narrow_g
            .update_pill_rect
            .expect("AR update pill must stay rendered at 1280x800");
        assert!(
            narrow_g.lang_switch_rect.left() >= narrow_g.panel_rect.left() - 2.0
                && narrow_upd.width() >= 145.0
                && narrow_upd.right() <= narrow_g.panel_rect.right() + 2.0,
            "AR top-bar corner controls must never clip at 1280x800: lang={:?} upd={narrow_upd:?} panel={:?}",
            narrow_g.lang_switch_rect,
            narrow_g.panel_rect
        );
    }

    let _ = std::fs::remove_dir_all(&work_dir);
}

#[test]
fn r653_arabic_rtl_numeric_comparisons_and_ranges_never_reverse() {
    let sample = "النظام هادئ: معالج <10% وقرص <15 MB/s خلال 2–5 ثوانٍ";
    let isolated = auto_isolate_technical_tokens(sample);
    assert!(
        isolated.contains("\u{2066}<10%\u{2069}"),
        "Comparison `<10%` must be wrapped inside an LRI..PDI isolate: {isolated:?}"
    );
    assert!(
        isolated.contains("\u{2066}2–5\u{2069}"),
        "Numeric range `2–5` must stay intact inside an LRI..PDI isolate: {isolated:?}"
    );

    let shaped = rtl::visual_str(Language::Arabic, sample);
    assert!(
        shaped.contains("<10%"),
        "Visual Arabic string must preserve `<10%` (must NOT mirror to `>10%`): {shaped:?}"
    );
    assert!(
        !shaped.contains(">10%"),
        "Visual Arabic string must NOT contain reversed `>10%`: {shaped:?}"
    );
    assert!(
        shaped.contains("2–5"),
        "Visual Arabic string must preserve `2–5` range order: {shaped:?}"
    );

    // Pure-ASCII metrics, signed deltas, fractions, and English release notes passed through
    // Arabic word-wrapping must keep strict LTR order (never "FPS 155.0", "32-", "MB 795", or leading ".").
    for ascii_case in [
        "155.0 FPS",
        "88.7 FPS",
        "795 MB",
        "-32 (-16.5%)",
        "-1610 MB (-21.7%)",
        "-0.19 MB/s (-79.2%)",
        "327 / 1861 GB",
        "Includes UI polish and RTL refinements.",
    ] {
        let lines = wrap_and_shape_arabic_with_measurer(ascii_case, 600.0, |_| 7.0);
        assert_eq!(
            lines.join(" "),
            ascii_case,
            "Pure-ASCII metric/delta must stay verbatim LTR inside Arabic wrapper"
        );
    }

    // Version line & update summary in Arabic keep exact LTR token order without reversed parens/periods
    let ver_ar = format!(
        "يتوفر إصدار جديد: {} — الإصدار الحالي: {}",
        pc_detective_x::ui::i18n::isolate_ltr("v7.1.0"),
        pc_detective_x::ui::i18n::isolate_ltr("7.0.0-rc1 / R6.5.3")
    );
    let ver_visual = rtl::visual_str(Language::Arabic, &ver_ar);
    assert!(
        ver_visual.contains("7.0.0-rc1 / R6.5.3") && ver_visual.contains("v7.1.0"),
        "Version line must keep exact LTR tokens in Arabic RTL: {ver_visual:?}"
    );
    assert!(
        !ver_visual.contains("(.") && !ver_visual.contains(".)"),
        "Arabic update summary must never have reversed parenthesis+period artifacts: {ver_visual:?}"
    );
    let cur_ver_ar = format!(
        "الإصدار الحالي: {}",
        pc_detective_x::ui::i18n::isolate_ltr("7.0.0-rc1 (R6.5.3)")
    );
    let cur_ver_visual = rtl::visual_str(Language::Arabic, &cur_ver_ar);
    assert!(
        cur_ver_visual.contains("7.0.0-rc1 (R6.5.3)"),
        "Arabic current version badge must preserve `7.0.0-rc1 (R6.5.3)` verbatim LTR: {cur_ver_visual:?}"
    );
    let frac_ar = "المساحة المتاحة: 327 / 1861 GB";
    let frac_visual = rtl::visual_str(Language::Arabic, frac_ar);
    assert!(
        frac_visual.contains("327 / 1861 GB"),
        "Storage fraction must stay LTR in Arabic RTL: {frac_visual:?}"
    );

    // Games & FPS summary pill with isolated 1% and FPS value keeps 89 FPS to the left of 1%:
    let games_summary = format!(
        "المعدل: {} | أدنى {}: {}",
        pc_detective_x::ui::i18n::isolate_ltr("154 FPS"),
        pc_detective_x::ui::i18n::isolate_ltr("1%"),
        pc_detective_x::ui::i18n::isolate_ltr("89 FPS"),
    );
    let games_visual = rtl::visual_str(Language::Arabic, &games_summary);
    let pos_89 = games_visual.find("89 FPS").expect("89 FPS present");
    let pos_1pct = games_visual.find("1%").expect("1% present");
    assert!(
        pos_89 < pos_1pct,
        "In RTL visual order `89 FPS` must appear to the left of `1%` (`أدنى 1%: 89 FPS`): {games_visual:?}"
    );
}

#[test]
fn r653_everyday_optimizer_explanations_cover_every_catalog_item_en_and_ar() {
    let cat = catalog().expect("load optimizer catalog");
    assert!(
        cat.len() >= 140,
        "Expected full optimizer catalog (found {})",
        cat.len()
    );

    for (id, def) in &cat {
        for lang in [Language::English, Language::Arabic] {
            let g = everyday_tweak_guidance(def, lang);
            assert!(
                !g.summary.trim().is_empty(),
                "{id} ({lang:?}) summary must be non-empty"
            );
            assert!(
                !g.what_it_does.trim().is_empty(),
                "{id} ({lang:?}) what_it_does must be non-empty"
            );
            assert!(
                !g.keep_enabled_if.trim().is_empty(),
                "{id} ({lang:?}) keep_enabled_if must be non-empty"
            );
            assert!(
                !g.safe_to_disable_if.trim().is_empty(),
                "{id} ({lang:?}) safe_to_disable_if must be non-empty"
            );
            assert!(
                !g.expected_impact.trim().is_empty(),
                "{id} ({lang:?}) expected_impact must be non-empty"
            );
            assert!(
                !g.restart_note.trim().is_empty(),
                "{id} ({lang:?}) restart_note must be non-empty"
            );
            // Must never fabricate artificial FPS boosts!
            assert!(
                !g.expected_impact.to_ascii_lowercase().contains("+50 fps")
                    && !g
                        .expected_impact
                        .to_ascii_lowercase()
                        .contains("doubles fps"),
                "{id} must never make fabricated FPS claims"
            );
        }
    }

    assert!(service_startup_modes_guide(Language::English).contains("Auto (Delayed)"));
    assert!(service_startup_modes_guide(Language::Arabic).contains("تلقائي (مؤجل)"));

    // Verify expanded `Details +` renders everyday Keep/Disable/Impact rows in EN & AR
    let dir = std::env::temp_dir().join(format!("pcdx_r653_opt_details_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut state = OptimizerUiState::new_with_data_dir(dir.clone());
    state.disable_auto_scan_for_test = true;
    state.expand_tweak_details_from_csv("gaming.mode,svc.appvclient");

    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);

    for lang in [Language::English, Language::Arabic] {
        let out = ctx.run(
            RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1600.0, 1000.0),
                )),
                ..Default::default()
            },
            |c| {
                egui::CentralPanel::default().show(c, |ui| {
                    render_optimizer_screen(ui, &mut state, lang);
                });
            },
        );
        let text = collect_rendered_text(&out);
        if lang == Language::English {
            assert!(text.contains("When to keep ON:"));
            assert!(text.contains("When safe to turn OFF:"));
            assert!(text.contains("Expected impact:"));
        } else {
            assert!(!text.is_empty());
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn r653_github_update_checker_semver_security_safe_mode_and_settings_ui() {
    // 1. Semver + RC comparison
    assert_eq!(
        compare_release_versions("7.0.0-rc1", "v7.0.0-rc1"),
        Some(Ordering::Equal)
    );
    assert!(is_newer_release("7.0.0-rc1", "v7.0.0-rc2"));
    assert!(is_newer_release("7.0.0-rc2", "v7.0.0-rc10"));
    assert!(is_newer_release("7.0.0-rc1", "v7.0.0"));
    assert!(is_newer_release("7.0.0-rc1", "v7.1.0"));
    assert!(!is_newer_release("7.0.0-rc1", "v7.0.0-rc1"));
    assert!(!is_newer_release("7.0.0", "v7.0.0-rc2"));
    assert!(!is_newer_release("7.1.0", "v7.0.9"));

    // 2. Repo slug & GitHub release URL strict validation
    assert_eq!(
        validate_github_repo_slug("pc-detective-x/pc-detective-x"),
        Some(("pc-detective-x".into(), "pc-detective-x".into()))
    );
    assert!(validate_github_repo_slug("../evil/repo").is_none());
    assert!(validate_github_repo_slug("onlyone").is_none());
    assert!(validate_github_release_url(
        "https://github.com/pc-detective-x/pc-detective-x/releases/tag/v7.1.0"
    )
    .is_some());
    assert!(validate_github_release_url("http://github.com/foo/bar").is_none());
    assert!(validate_github_release_url("https://evil.example.com/releases").is_none());
    assert!(validate_github_release_url("https://user:pass@github.com/foo/bar").is_none());

    // 3. JSON parser accepts valid release & rejects malicious non-GitHub html_url / drafts
    let good = serde_json::json!({
        "tag_name": "v7.1.0",
        "name": "PC Detective X v7.1.0",
        "html_url": "https://github.com/pc-detective-x/pc-detective-x/releases/tag/v7.1.0",
        "published_at": "2026-12-07T08:00:00Z",
        "draft": false,
        "body": "Improved RTL layout and explanations."
    });
    let parsed = parse_github_latest_release_json(&good, "pc-detective-x/pc-detective-x")
        .expect("parse valid release json");
    assert_eq!(parsed.tag_name, "v7.1.0");
    assert!(parsed.notes_summary.as_deref().unwrap().contains("RTL"));

    let bad_url = serde_json::json!({
        "tag_name": "v7.1.0",
        "html_url": "https://malicious.site/download.exe",
        "draft": false
    });
    assert_eq!(
        parse_github_latest_release_json(&bad_url, "pc-detective-x/pc-detective-x"),
        Err(UpdateErrorKind::InvalidResponse)
    );

    let draft_rel = serde_json::json!({
        "tag_name": "v7.2.0",
        "html_url": "https://github.com/pc-detective-x/pc-detective-x/releases/tag/v7.2.0",
        "draft": true
    });
    assert_eq!(
        parse_github_latest_release_json(&draft_rel, "pc-detective-x/pc-detective-x"),
        Err(UpdateErrorKind::NoPublishedReleaseYet)
    );

    // 4. Safe Mode & headless guards block network checks and browser launches
    let mut ctrl = UpdateCheckerController::new();
    ctrl.trigger_check("pc-detective-x/pc-detective-x", true, false);
    assert_eq!(ctrl.status, UpdateStatus::BlockedBySafeMode);
    ctrl.trigger_check("pc-detective-x/pc-detective-x", false, true);
    assert!(matches!(ctrl.status, UpdateStatus::OfflineOrError { .. }));
    assert!(open_verified_release_url(
        "https://github.com/pc-detective-x/pc-detective-x/releases/tag/v7.1.0",
        true,
        false,
        Language::English
    )
    .is_err());
    assert!(open_verified_release_url(
        "https://github.com/pc-detective-x/pc-detective-x/releases/tag/v7.1.0",
        false,
        true,
        Language::English
    )
    .is_err());

    // 5. Render Settings -> Software Updates card in EN and AR
    let work_dir =
        std::env::temp_dir().join(format!("pcdx_r653_settings_updates_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work_dir);
    std::fs::create_dir_all(&work_dir).expect("create isolated test dir");
    let telemetry =
        Arc::new(TelemetryStore::open(&work_dir.join("telemetry.redb")).expect("temp db"));
    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);

    for lang in [Language::English, Language::Arabic] {
        let mut app = PcDetectiveApp::new_headless_for_test(
            Arc::clone(&telemetry),
            AppSettings {
                language: lang,
                view_mode: UiViewMode::Simple,
                welcome_guide_completed: true,
                auto_check_updates: true,
                ..Default::default()
            },
            Vec::new(),
            Vec::new(),
            None,
            ScreenTab::SettingsAndPerformance,
        );
        app.set_update_status_for_test(UpdateStatus::UpdateAvailable(parsed.clone()));

        let mut text = String::new();
        for _ in 0..2 {
            let out = ctx.run(
                RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1920.0, 1080.0),
                    )),
                    ..Default::default()
                },
                |c| app.render_ui_frame_for_test(c),
            );
            text = collect_rendered_text(&out);
        }
        let ver_display = pc_detective_x::diagnostics::update_checker::format_app_display_version();
        if lang == Language::English {
            assert!(text.contains("Software Updates"));
            assert!(text.contains(APP_RELEASE_VERSION));
            assert!(text.contains(&ver_display));
            assert!(text.contains("Check for Updates"));
            assert!(text.contains("Open GitHub Release Page"));
            assert!(text.contains("Auto-Check Updates on Startup"));
        } else {
            assert!(text.contains(&ver_display));
            assert!(text.contains("GitHub"));
            assert!(text.contains("v7.1.0"));
        }
    }

    let _ = std::fs::remove_dir_all(&work_dir);
}
