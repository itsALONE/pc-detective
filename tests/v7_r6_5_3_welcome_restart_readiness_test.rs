//! PC DETECTIVE X V7 (R6_5_3) — First-Time Welcome Guide, Clean First-Run Guarantee,
//! Post-Apply Restart Prompt & Settings Setup Readiness Checklist Tests.

use egui::RawInput;
use pc_detective_x::app::{
    evaluate_setup_readiness, should_show_first_run_welcome_guide, PcDetectiveApp,
};
use pc_detective_x::settings::{AppSettings, Language, UiViewMode};
use pc_detective_x::storage::game_sessions::{GameSessionStore, RetentionPolicy};
use pc_detective_x::storage::TelemetryStore;
use pc_detective_x::ui::screens_optimizer::{
    any_staged_spec_requires_restart, render_optimizer_apply_bar, should_prompt_post_apply_restart,
    OptimizerUiState,
};
use pc_detective_x::ui::{configure_workstation_theme_and_fonts, ScreenTab};
use pc_detective_x::windows::EtwMonitoringPermissionState;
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
fn r653_first_run_welcome_guide_visibility_reopen_and_clean_first_run_store() {
    // 1. Pure visibility & re-open rules:
    assert!(should_show_first_run_welcome_guide(false, false, false));
    assert!(!should_show_first_run_welcome_guide(true, false, false));
    assert!(should_show_first_run_welcome_guide(true, true, false));
    assert!(!should_show_first_run_welcome_guide(false, false, true));
    assert!(should_show_first_run_welcome_guide(true, true, true));

    // 2. Clean first-run store guarantee: brand-new empty directory loads ZERO leftover/sample sessions
    let fresh_dir =
        std::env::temp_dir().join(format!("pcdx_r653_fresh_first_run_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&fresh_dir);
    let store = GameSessionStore::open(
        fresh_dir.clone(),
        RetentionPolicy::default(),
        1_765_000_000_000,
    )
    .expect("open fresh session store");
    assert!(
        store.list_summaries().is_empty(),
        "Fresh first-run install must contain zero leftover test or sample sessions"
    );
    let _ = std::fs::remove_dir_all(&fresh_dir);

    // 3. Default AppSettings starts with welcome_guide_completed = false (shown once on first run)
    let default_settings = AppSettings::default();
    assert!(!default_settings.welcome_guide_completed);

    // 4. Headless EN & AR rendering of Welcome Guide modal (all 3 steps + save/download reminder)
    let work_dir =
        std::env::temp_dir().join(format!("pcdx_r653_welcome_modal_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work_dir);
    std::fs::create_dir_all(&work_dir).expect("create isolated test dir");
    let db_path = work_dir.join("telemetry.redb");
    let telemetry = Arc::new(TelemetryStore::open(&db_path).expect("temp telemetry store"));
    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);

    for lang in [Language::English, Language::Arabic] {
        let mut app = PcDetectiveApp::new_headless_for_test(
            Arc::clone(&telemetry),
            AppSettings {
                language: lang,
                view_mode: UiViewMode::Simple,
                welcome_guide_completed: false,
                ..Default::default()
            },
            Vec::new(),
            Vec::new(),
            None,
            ScreenTab::CommandCenter,
        );
        app.set_etw_permission_state_for_test(EtwMonitoringPermissionState::PendingSignOut);
        assert!(app.is_welcome_guide_visible_for_test());
        app.open_welcome_guide_for_test();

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
        if lang == Language::English {
            assert!(text.contains("Welcome to PC Detective V7"));
            assert!(text.contains("Automatic Background FPS & Idle Monitoring"));
            assert!(text.contains("Protected Recovery Setup (Prepare Recovery)"));
            assert!(text.contains("Smart Restart Guidance"));
            assert!(text.contains("Continue Using App Now"));
        } else {
            assert!(text.contains("PC Detective V7"));
        }

        app.complete_welcome_guide_for_test();
        assert!(!app.is_welcome_guide_visible_for_test());
    }
    let _ = std::fs::remove_dir_all(&work_dir);
}

#[test]
fn r653_post_apply_restart_prompt_rules_safe_mode_guard_and_rendering() {
    assert!(should_prompt_post_apply_restart(true, 1, true, false));
    assert!(!should_prompt_post_apply_restart(false, 1, true, false));
    assert!(!should_prompt_post_apply_restart(true, 0, true, false));
    assert!(!should_prompt_post_apply_restart(true, 2, false, false));
    assert!(!should_prompt_post_apply_restart(true, 2, true, true));

    let dir = std::env::temp_dir().join("pcdx_r653_post_apply_restart_test");
    let mut state = OptimizerUiState::new_with_data_dir(dir);
    state.disable_auto_scan_for_test = true;
    state.host_safe_mode = true;
    state.host_headless_test_mode = true;

    // Verify catalog helper detects reboot-requiring tweaks accurately
    let reboot_ids: Vec<String> = state
        .catalog
        .values()
        .filter(|d| d.impact.restart)
        .take(1)
        .map(|d| d.id.clone())
        .collect();
    if !reboot_ids.is_empty() {
        assert!(any_staged_spec_requires_restart(
            &state.catalog,
            &reboot_ids
        ));
    }
    assert!(!any_staged_spec_requires_restart(&state.catalog, &[]));

    // Render post-apply restart prompt card in EN and AR
    state.post_apply_restart_required = true;
    state.post_apply_restart_dismissed = false;

    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);
    for lang in [Language::English, Language::Arabic] {
        let out = ctx.run(
            RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1920.0, 1080.0),
                )),
                ..Default::default()
            },
            |c| {
                egui::CentralPanel::default().show(c, |ui| {
                    render_optimizer_apply_bar(ui, &mut state, lang, false);
                });
            },
        );
        let text = collect_rendered_text(&out);
        if lang == Language::English {
            assert!(text.contains("Restart Recommended to Complete Applied Tweaks"));
            assert!(text.contains("Restart Windows Now"));
            assert!(text.contains("Continue Without Restart"));
        } else {
            assert!(!text.is_empty());
        }
        assert!(
            !state.request_windows_restart_from_optimizer,
            "Restart must never fire automatically or while guarded in Safe Mode/tests"
        );
    }
}

#[test]
fn r653_settings_readiness_checklist_states_and_reopen_button() {
    let mut settings = AppSettings::default();
    let s_default = evaluate_setup_readiness(
        EtwMonitoringPermissionState::PendingSignOut,
        false,
        &settings,
    );
    assert!(!s_default.fps_permission_active);
    assert!(s_default.fps_restart_required);
    assert!(!s_default.recovery_ready);
    assert!(s_default.auto_monitoring_enabled);

    settings.smart_auto_capture_enabled = false;
    let s0 = evaluate_setup_readiness(
        EtwMonitoringPermissionState::PendingSignOut,
        false,
        &settings,
    );
    assert!(!s0.auto_monitoring_enabled);

    settings.enable_automatic_session_recording();
    let s1 = evaluate_setup_readiness(EtwMonitoringPermissionState::Ready, true, &settings);
    assert!(s1.fps_permission_active);
    assert!(!s1.fps_restart_required);
    assert!(s1.recovery_ready);
    assert!(s1.auto_monitoring_enabled);
    assert!(!s1.paused_by_safe_mode);

    settings.safe_mode = true;
    let s2 = evaluate_setup_readiness(EtwMonitoringPermissionState::Ready, true, &settings);
    assert!(!s2.auto_monitoring_enabled);
    assert!(s2.paused_by_safe_mode);

    // Render Settings screen in EN & AR and verify checklist + Welcome Guide re-open button appear
    let work_dir = std::env::temp_dir().join(format!(
        "pcdx_r653_settings_checklist_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&work_dir);
    std::fs::create_dir_all(&work_dir).expect("create isolated settings test dir");
    let db_path = work_dir.join("telemetry.redb");
    let telemetry = Arc::new(TelemetryStore::open(&db_path).expect("temp telemetry store"));
    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);

    let mut app = PcDetectiveApp::new_headless_for_test(
        telemetry,
        AppSettings {
            language: Language::English,
            view_mode: UiViewMode::Simple,
            welcome_guide_completed: true,
            ..Default::default()
        },
        Vec::new(),
        Vec::new(),
        None,
        ScreenTab::SettingsAndPerformance,
    );
    app.set_etw_permission_state_for_test(EtwMonitoringPermissionState::PendingSignOut);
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
    let text = collect_rendered_text(&out);
    assert!(text.contains("Setup Readiness Checklist"));
    assert!(text.contains("Open Welcome & Quick Setup Guide"));
    assert!(text.contains("FPS Permission:"));
    assert!(text.contains("Restart Required"));
    assert!(text.contains("Protected Recovery:"));
    assert!(text.contains("Automatic Background Monitoring:"));
    let _ = std::fs::remove_dir_all(&work_dir);
}
