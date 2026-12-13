use egui::{Context, RawInput, Rect, Vec2};
use pc_detective_x::{
    app::PcDetectiveApp,
    settings::{AppSettings, Language},
    storage::TelemetryStore,
    ui::{
        configure_workstation_theme_and_fonts,
        screens_optimizer::{
            render_optimizer_screen, render_optimizer_sidebar, OptimizerSubView, OptimizerUiState,
        },
        AppArea, ScreenTab,
    },
};
use pcdx_optimizer::{
    profiles::{
        export_profile_json, parse_and_validate_import_json, ProfileOrigin, PROFILE_FORMAT_ID,
        PROFILE_SCHEMA_VERSION,
    },
    scan::{Observation, Reading, Scan, Status},
    ExecutionReadiness,
};
use std::sync::Arc;

fn temp_store(tag: &str) -> (std::path::PathBuf, Arc<TelemetryStore>) {
    let dir = std::env::temp_dir().join(format!(
        "pcdx-phase4b-gui-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let store = Arc::new(TelemetryStore::open(&dir.join("telemetry.redb")).unwrap());
    (dir, store)
}

fn r(key: &str, detail: &str, enabled: Option<bool>) -> Reading {
    Reading {
        key: key.into(),
        detail: detail.into(),
        enabled,
    }
}

fn known(rows: Vec<Reading>) -> Observation {
    Observation {
        status: Status::Known,
        rows,
    }
}

fn sample_scan() -> Scan {
    Scan::from([
        (
            "os".into(),
            known(vec![r("26300", "Microsoft Windows 11 Pro", Some(true))]),
        ),
        ("edition".into(), known(vec![r("Professional", "", None)])),
        (
            "gaming".into(),
            known(vec![r("gate", "clear", Some(false))]),
        ),
        (
            "animation".into(),
            known(vec![r("window animation", "False", Some(false))]),
        ),
        (
            "balanced".into(),
            known(vec![r("Balanced", "active", Some(true))]),
        ),
        (
            "performance".into(),
            known(vec![r("High performance", "inactive", Some(false))]),
        ),
        (
            "privacy.advertising".into(),
            known(vec![r("Enabled", "1", Some(true))]),
        ),
        (
            "reg.allowgamedvr".into(),
            known(vec![r("policy", "0", Some(false))]),
        ),
        (
            "reg.gamedvr-enabled".into(),
            known(vec![r("DWORD", "1", Some(true))]),
        ),
        (
            "services".into(),
            known(vec![
                r("WinDefend", "Automatic;Running", Some(true)),
                r("Spooler", "Automatic;Running", Some(true)),
            ]),
        ),
        ("printers".into(), known(vec![r("PDF", "", None)])),
    ])
}

#[test]
fn phase4b_gui_preserves_15_diagnostic_tabs_and_wires_profiles_subview() {
    let (dir, store) = temp_store("wiring");
    let mut app = PcDetectiveApp::new_headless_for_test(
        store,
        AppSettings::default(),
        vec![],
        vec![],
        None,
        ScreenTab::CommandCenter,
    );

    // All 15 Detective diagnostic tabs remain 100% preserved.
    assert_eq!(ScreenTab::all().len(), 15);
    assert_eq!(app.active_area_for_test(), AppArea::Detective);

    // OptimizerSubView::Profiles exists with bilingual EN/AR labels and CLI arg parsing.
    assert!(OptimizerSubView::ALL.contains(&OptimizerSubView::Profiles));
    assert_eq!(
        OptimizerSubView::Profiles.label_logical(Language::English),
        "Gaming Profiles"
    );
    assert_eq!(
        OptimizerSubView::Profiles.label_logical(Language::Arabic),
        "ملفات الألعاب"
    );
    assert_eq!(
        OptimizerSubView::from_arg("profiles"),
        Some(OptimizerSubView::Profiles)
    );

    // Optimizer starts with 1 built-in preset (Safe to Turn Off — 18 settings) and zero auto-selected tweaks.
    let opt = app.optimizer_ui_mut_for_test();
    assert_eq!(opt.profiles.library.profiles.len(), 1);
    assert!(opt.selections.is_empty());

    // Capture baseline, export, validate import review, and load into Dry Run preview without auto-apply.
    opt.apply_scan_result(sample_scan(), "2026-11-26T13:30:00Z".into());
    let scan = opt.scan.clone().unwrap();
    let baseline = opt
        .profiles
        .library
        .capture_baseline_from_scan(
            Some("GUI Baseline"),
            None,
            &opt.catalog,
            &scan,
            "2026-11-26T13:31:00Z",
        )
        .unwrap();
    assert_eq!(baseline.origin, ProfileOrigin::BaselineSnapshot);
    assert!(opt.profiles.persist_library());

    // Export Safe to Turn Off preset and re-import through review gate
    let safe_preset = opt
        .profiles
        .library
        .get("example.safe-to-turn-off")
        .unwrap()
        .clone();
    let exported = export_profile_json(&safe_preset, &opt.catalog).unwrap();
    let review = parse_and_validate_import_json(
        exported.as_bytes(),
        &opt.catalog,
        opt.scan.as_ref(),
        &opt.profiles.library,
    )
    .unwrap();
    assert!(review.name_collision);

    // Load a single-eligible profile into selection -> preview stays DryRunValidOnly (never AuthorizedExecutable)
    opt.selections.clear();
    opt.selections.insert("visual.animation".into(), true);
    let plan = opt.current_preview();
    assert_eq!(plan.readiness, ExecutionReadiness::DryRunValidOnly);
    assert!(!plan.authorized_for_execution);

    drop(app);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn phase4b_headless_render_profiles_en_ar_1280x800_and_2560x1440() {
    let (dir, _store) = temp_store("render");
    let ctx = Context::default();
    configure_workstation_theme_and_fonts(&ctx);

    let mut state = OptimizerUiState::new_with_data_dir(dir.join("profiles"));
    state.disable_auto_scan_for_test = true;
    state.sub_view = OptimizerSubView::Profiles;
    state.apply_scan_result(sample_scan(), "2026-11-26T13:30:00Z".into());

    // Populate export preview + pending import review containing a Protected item & collision
    let first = state.profiles.library.profiles[0].clone();
    state.profiles.export_json_preview = export_profile_json(&first, &state.catalog).unwrap();
    let import_json = format!(
        r#"{{
            "format": "{PROFILE_FORMAT_ID}",
            "schema_version": {PROFILE_SCHEMA_VERSION},
            "catalog_version": 1,
            "profile_name": "Competitive Gaming (Example)",
            "description": "Review test with protected entry",
            "origin": "Custom",
            "entries": [
                {{"id": "visual.animation", "desired": true}},
                {{"id": "svc.windefend", "desired": false}}
            ],
            "disclaimer": "review only"
        }}"#
    );
    let review = parse_and_validate_import_json(
        import_json.as_bytes(),
        &state.catalog,
        state.scan.as_ref(),
        &state.profiles.library,
    )
    .unwrap();
    state.profiles.import_chosen_name = review.suggested_unique_name.clone();
    state.profiles.pending_import_review = Some(review);
    state.profiles.show_create_panel = true;

    for (w, h) in [(1280.0f32, 800.0f32), (2560.0f32, 1440.0f32)] {
        for lang in [Language::English, Language::Arabic] {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(egui::pos2(0.0, 0.0), Vec2::new(w, h))),
                ..Default::default()
            };
            let out = ctx.run(input, |ctx| {
                let side = if lang == Language::Arabic {
                    egui::SidePanel::right("opt_prof_side").default_width(240.0)
                } else {
                    egui::SidePanel::left("opt_prof_side").default_width(240.0)
                };
                side.show(ctx, |ui| {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        render_optimizer_sidebar(ui, &mut state, lang, false, 210.0);
                    });
                });
                egui::CentralPanel::default().show(ctx, |ui| {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        render_optimizer_screen(ui, &mut state, lang);
                    });
                });
            });
            assert!(
                !out.shapes.is_empty(),
                "expected painted shapes for Profiles {lang:?} {w}x{h}"
            );
        }
    }

    let _ = std::fs::remove_dir_all(dir);
}
