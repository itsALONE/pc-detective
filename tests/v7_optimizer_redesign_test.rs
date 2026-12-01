//! V7 Final Optimizer & Recovery UI Redesign verification tests.
//!
//! Validates responsive 1/2/3-column sizing, single-selection power plan mutual exclusion,
//! GameDVR/AppCaptureEnabled dependency preview, default 26-tweak Simple View, no-op filtering,
//! Recovery states, and zero-panic multi-resolution headless rendering in English LTR & Arabic RTL.

use egui::RawInput;
use pc_detective_x::settings::{Language, UiViewMode};
use pc_detective_x::ui::screens_optimizer::{
    optimizer_grid_columns, render_optimizer_apply_bar, render_optimizer_screen_with_context,
    render_optimizer_sidebar, OptimizerHostContext, OptimizerSubView, OptimizerUiState,
    RecoveryUiState,
};
use pc_detective_x::ui::screens_optimizer_benchmark::{BenchmarkViewTab, SystemResourceSnapshot};
use pcdx_optimizer::adapters::power_scheme::{BALANCED, PERFORMANCE};
use pcdx_optimizer::scan::{Observation, Reading, Scan, Status};

fn known(rows: Vec<Reading>) -> Observation {
    Observation {
        status: Status::Known,
        rows,
    }
}

fn r(key: &str, detail: &str, enabled: Option<bool>) -> Reading {
    Reading {
        key: key.to_owned(),
        detail: detail.to_owned(),
        enabled,
    }
}

fn sample_scan() -> Scan {
    Scan::from([
        (
            "os".into(),
            known(vec![r("19045", "Windows 10 Pro", Some(true))]),
        ),
        (
            "gaming".into(),
            known(vec![r("gate", "clear", Some(false))]),
        ),
        (
            "capture-user".into(),
            known(vec![r("HKCU", "S-1-5-21-1000-2000-3000-1001", None)]),
        ),
        (
            "power".into(),
            known(vec![
                r(BALANCED, "Balanced", Some(true)),
                r(PERFORMANCE, "High performance", Some(false)),
            ]),
        ),
        (
            "animation".into(),
            known(vec![r("MinAnimate", "1", Some(true))]),
        ),
        (
            "gaming.mode".into(),
            known(vec![r(
                r"HKCU:\Software\Microsoft\GameBar|AutoGameModeEnabled",
                "Absent",
                None,
            )]),
        ),
        (
            "reg.gamedvr-enabled".into(),
            known(vec![r(
                r"HKCU:\System\GameConfigStore|GameDVR_Enabled",
                "DWord 1",
                Some(true),
            )]),
        ),
        (
            "reg.appcaptureenabled".into(),
            known(vec![r(
                r"HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR|AppCaptureEnabled",
                "Absent",
                None,
            )]),
        ),
        ("printers".into(), known(vec![])),
        (
            "xbox".into(),
            known(vec![r("Microsoft.GamingApp", "2401.1", None)]),
        ),
        (
            "services".into(),
            known(vec![
                r(
                    "WSearch",
                    "startup=Auto; delayed=True; runtime=Running",
                    Some(true),
                ),
                r(
                    "Spooler",
                    "startup=Auto; delayed=False; runtime=Running",
                    Some(true),
                ),
                r(
                    "XblAuthManager",
                    "startup=Manual; delayed=False; runtime=Stopped",
                    Some(true),
                ),
            ]),
        ),
    ])
}

#[test]
fn responsive_grid_columns_match_all_target_resolutions() {
    // 1024x768 (content ~780 px after sidebar) -> 1 column
    assert_eq!(optimizer_grid_columns(780.0), 1);
    // 1366x768 (content ~1120 px) & 1920x1080 (content ~1670 px) -> 2 columns
    assert_eq!(optimizer_grid_columns(1120.0), 2);
    assert_eq!(optimizer_grid_columns(1670.0), 2);
    // 2560x1440 (content ~2300 px) & 3840x2160 (content ~3580 px) -> 3 columns
    assert_eq!(optimizer_grid_columns(2300.0), 3);
    assert_eq!(optimizer_grid_columns(3580.0), 3);
}

#[test]
fn simple_view_defaults_to_implemented_tweaks_preserving_full_catalog() {
    let dir = std::env::temp_dir().join("pcdx_redesign_defaults");
    let state = OptimizerUiState::new_with_data_dir(dir);
    assert!(state.only_real_tweaks);
    assert_eq!(state.catalog.len(), 145);
    assert!(state.selections.is_empty());
}

#[test]
fn power_plan_single_selection_is_mutually_exclusive_and_skips_noop() {
    let dir = std::env::temp_dir().join("pcdx_redesign_power");
    let mut state = OptimizerUiState::new_with_data_dir(dir);
    state.disable_auto_scan_for_test = true;
    state.apply_scan_result(sample_scan(), "2026-12-01T00:00:00Z".into());

    // Selecting already-active Balanced stages nothing
    state.select_power_plan("power.balanced");
    assert!(state.selections.is_empty());
    assert!(state.effective_live_pending_changes().is_empty());

    // Selecting High Performance stages only power.performance
    state.select_power_plan("power.performance");
    assert_eq!(state.selections.get("power.performance"), Some(&true));
    assert!(!state.selections.contains_key("power.balanced"));
    assert_eq!(state.effective_live_pending_changes().len(), 1);

    // Switching back to Balanced clears power.performance (since Balanced is already active)
    state.select_power_plan("power.balanced");
    assert!(state.selections.is_empty());
    assert!(state.effective_live_pending_changes().is_empty());
}

#[test]
fn gamedvr_dependency_preview_and_noop_filtering() {
    let dir = std::env::temp_dir().join("pcdx_redesign_deps");
    let mut state = OptimizerUiState::new_with_data_dir(dir);
    state.disable_auto_scan_for_test = true;
    state.apply_scan_result(sample_scan(), "2026-12-01T00:00:00Z".into());

    // visual.animation is already true in scan -> staging true is filtered as no-op
    state.selections.insert("visual.animation".into(), true);
    assert!(state.effective_live_pending_changes().is_empty());

    // Staging false is an effective change
    state.selections.insert("visual.animation".into(), false);
    assert_eq!(state.effective_live_pending_changes().len(), 1);

    // Staging AppCaptureEnabled without GameDVR_Enabled predicts auto-included GameDVR_Enabled
    state
        .selections
        .insert("reg.appcaptureenabled".into(), false);
    let effective = state.effective_live_pending_changes();
    let deps = OptimizerUiState::dependent_auto_included_changes(&effective);
    assert_eq!(deps, vec![("reg.gamedvr-enabled".to_owned(), false)]);

    // When user explicitly selects GameDVR_Enabled too, no duplicate auto-dependency is shown
    state.selections.insert("reg.gamedvr-enabled".into(), false);
    let effective_both = state.effective_live_pending_changes();
    assert!(OptimizerUiState::dependent_auto_included_changes(&effective_both).is_empty());
}

#[test]
fn all_recovery_ui_states_have_non_empty_bilingual_labels() {
    for st in [
        RecoveryUiState::NotReady,
        RecoveryUiState::Preparing,
        RecoveryUiState::Ready,
        RecoveryUiState::Unavailable,
        RecoveryUiState::Failed,
        RecoveryUiState::Restoring,
        RecoveryUiState::Restored,
    ] {
        assert!(!st.label_logical(Language::English).is_empty());
        assert!(!st.label_logical(Language::Arabic).is_empty());
    }
}

#[test]
fn headless_multi_resolution_bilingual_redesign_render_smoke() {
    let dir = std::env::temp_dir().join("pcdx_redesign_render_smoke");
    let mut state = OptimizerUiState::new_with_data_dir(dir);
    state.disable_auto_scan_for_test = true;
    state.apply_scan_result(sample_scan(), "2026-12-01T00:00:00Z".into());
    state.selections.insert("visual.animation".into(), false);
    state
        .selections
        .insert("reg.appcaptureenabled".into(), false);
    state.expanded_details.insert("visual.animation".into());
    state.expanded_details.insert("power.plan".into());
    state.set_confirm_apply_for_preview(true);
    state.open_recovery_drawer();

    state.benchmark.system_before = Some(SystemResourceSnapshot {
        captured_at_utc: "2026-12-01 12:00:00 UTC".into(),
        process_count: 130,
        thread_count: 1580,
        handle_count: 52000,
        running_services: Some(68),
        ram_used_mb: Some(2048),
        ram_total_mb: Some(6144),
        cpu_pct: Some(2.4),
        disk_io_mbps: Some(0.12),
    });
    state.benchmark.system_after = Some(SystemResourceSnapshot {
        captured_at_utc: "2026-12-01 12:10:00 UTC".into(),
        process_count: 121,
        thread_count: 1384,
        handle_count: 47300,
        running_services: Some(60),
        ram_used_mb: Some(1920),
        ram_total_mb: Some(6144),
        cpu_pct: Some(1.9),
        disk_io_mbps: Some(0.05),
    });

    let ctx = egui::Context::default();
    for (w, h) in [
        (1024.0_f32, 768.0_f32),
        (1366.0, 768.0),
        (1920.0, 1080.0),
        (2560.0, 1440.0),
        (3840.0, 2160.0),
    ] {
        for lang in [Language::English, Language::Arabic] {
            for view_mode in [UiViewMode::Simple, UiViewMode::Advanced] {
                for sub_view in [OptimizerSubView::Tweaks, OptimizerSubView::Benchmark] {
                    state.sub_view = sub_view;
                    state.benchmark.active_tab = BenchmarkViewTab::SystemResources;
                    let raw = RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::pos2(0.0, 0.0),
                            egui::vec2(w, h),
                        )),
                        ..Default::default()
                    };
                    let out = ctx.run(raw, |ctx| {
                        egui::SidePanel::left("test_side")
                            .exact_width(210.0)
                            .show(ctx, |ui| {
                                render_optimizer_sidebar(ui, &mut state, lang, false, 194.0);
                            });
                        if sub_view == OptimizerSubView::Tweaks {
                            egui::TopBottomPanel::bottom("test_apply_bar").show(ctx, |ui| {
                                render_optimizer_apply_bar(
                                    ui,
                                    &mut state,
                                    lang,
                                    view_mode == UiViewMode::Advanced,
                                );
                            });
                        }
                        egui::CentralPanel::default().show(ctx, |ui| {
                            let host = OptimizerHostContext {
                                view_mode,
                                apply_bar_pinned_externally: true,
                                ..Default::default()
                            };
                            render_optimizer_screen_with_context(ui, &mut state, lang, &host);
                        });
                    });
                    assert!(!out.shapes.is_empty());

                    // Programmatic geometry & Simple-View zero-clutter audit
                    let mut all_text = String::new();
                    for clipped in &out.shapes {
                        assert!(
                            clipped.clip_rect.min.x.is_finite()
                                && clipped.clip_rect.min.y.is_finite()
                                && clipped.clip_rect.max.x.is_finite()
                                && clipped.clip_rect.max.y.is_finite()
                        );
                        if let egui::epaint::Shape::Text(ref t) = clipped.shape {
                            all_text.push_str(t.galley.text());
                            all_text.push('\n');
                        }
                    }

                    if sub_view == OptimizerSubView::Tweaks && lang == Language::English {
                        assert!(
                            all_text.contains("Apply Changes"),
                            "Sticky Apply Changes bar must be visible at {w}x{h}"
                        );
                        assert!(
                            all_text.contains("Prepare Recovery"),
                            "Integrated Prepare Recovery button must be visible at {w}x{h}"
                        );
                        assert!(
                            all_text.contains("Windows Power Plan"),
                            "Unified Power Plan card must be visible at {w}x{h}"
                        );
                    }
                }
            }
        }
    }

    // Strict Simple-View zero-technical-clutter verification on collapsed default Tweaks cards
    let mut clean_state = OptimizerUiState::new_with_data_dir(
        std::env::temp_dir().join("pcdx_redesign_zero_clutter"),
    );
    clean_state.disable_auto_scan_for_test = true;
    clean_state.apply_scan_result(sample_scan(), "2026-12-01T00:00:00Z".into());
    let raw = RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::pos2(0.0, 0.0),
            egui::vec2(1920.0, 1080.0),
        )),
        ..Default::default()
    };
    let out = ctx.run(raw, |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            let host = OptimizerHostContext {
                view_mode: UiViewMode::Simple,
                apply_bar_pinned_externally: false,
                ..Default::default()
            };
            render_optimizer_screen_with_context(ui, &mut clean_state, Language::English, &host);
        });
    });
    let mut simple_texts = String::new();
    for clipped in &out.shapes {
        if let egui::epaint::Shape::Text(ref t) = clipped.shape {
            simple_texts.push_str(t.galley.text());
            simple_texts.push('\n');
        }
    }
    for forbidden in [
        "DWORD",
        "AbsentKey",
        "Actual:",
        "HKCU:\\",
        "HKLM:\\",
        "SHA-256",
        "svc.wsearch",
        "reg.appcaptureenabled",
        "InstallState=",
    ] {
        assert!(
            !simple_texts.contains(forbidden),
            "Simple View default Tweaks cards must NOT expose technical clutter '{forbidden}'"
        );
    }
}
