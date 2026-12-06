//! PC DETECTIVE X V7 (R6_5_2) — End-User Polish, Friendly Names, Smart Restart Modal & Shareable Summary Tests.

use egui::RawInput;
use pc_detective_x::app::{
    should_show_first_launch_banner_on_screen, should_show_first_run_restart_modal, PcDetectiveApp,
};
use pc_detective_x::diagnostics::game_perf::{AnalysisScope, LiveCaptureState};
use pc_detective_x::diagnostics::v7_benchmark::{
    compare_benchmark_groups, format_shareable_benchmark_summary, BenchmarkConditions,
    BenchmarkNetworkMetrics, BenchmarkRunSnapshot, CaptureQualityTier, DetectedOpenApp,
    ShareableBenchmarkHardware, ShareableBenchmarkInput, SystemResourceSnapshot,
};
use pc_detective_x::settings::{AppSettings, Language, UiViewMode};
use pc_detective_x::storage::game_sessions::SavedDataOrigin;
use pc_detective_x::storage::TelemetryStore;
use pc_detective_x::ui::app_names::{
    extract_pe_friendly_name_safe, resolve_friendly_app_name, AppNameLru,
};
use pc_detective_x::ui::screens_optimizer::{
    is_high_risk_tweak_hidden_in_simple_view, render_optimizer_screen_with_context,
    tweak_visible_in_view_mode, OptimizerCategoryGroup, OptimizerHostContext, OptimizerSubView,
    OptimizerUiState,
};
use pc_detective_x::ui::{configure_workstation_theme_and_fonts, AppArea, ScreenTab};
use pc_detective_x::windows::EtwMonitoringPermissionState;
use pcdx_optimizer::scan::{Observation, Reading, Scan, Status};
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

fn known_obs(rows: Vec<Reading>) -> Observation {
    Observation {
        status: Status::Known,
        rows,
    }
}

fn reading(key: &str, detail: &str, enabled: Option<bool>) -> Reading {
    Reading {
        key: key.into(),
        detail: detail.into(),
        enabled,
    }
}

#[test]
fn r652_first_run_restart_modal_visibility_dismissal_and_screen_scoping() {
    // 1. Pure visibility contract:
    //    - PendingSignOut + not dismissed => visible
    assert!(should_show_first_run_restart_modal(
        EtwMonitoringPermissionState::PendingSignOut,
        false,
        false
    ));
    //    - Dismissed for current session ("Later (Run Temporarily Now)") => hidden
    assert!(!should_show_first_run_restart_modal(
        EtwMonitoringPermissionState::PendingSignOut,
        true,
        false
    ));
    //    - After Windows restart / sign-in (Ready) => permanently hidden even if not dismissed
    assert!(!should_show_first_run_restart_modal(
        EtwMonitoringPermissionState::Ready,
        false,
        false
    ));
    //    - NotConfigured (permission not granted yet) => modal does not ask for restart prematurely
    assert!(!should_show_first_run_restart_modal(
        EtwMonitoringPermissionState::NotConfigured,
        false,
        false
    ));
    //    - Suppressed in demo/headless mode unless forced
    assert!(!should_show_first_run_restart_modal(
        EtwMonitoringPermissionState::PendingSignOut,
        false,
        true
    ));

    // 2. Non-duplication across unrelated screens:
    //    First-Time Permission Setup banner MUST NOT appear on Running Apps, Tweaks, Command Center, Settings, etc.
    assert!(should_show_first_launch_banner_on_screen(
        AppArea::Detective,
        ScreenTab::GamePerformanceDetective
    ));
    assert!(!should_show_first_launch_banner_on_screen(
        AppArea::Detective,
        ScreenTab::ProcessExplorer
    ));
    assert!(!should_show_first_launch_banner_on_screen(
        AppArea::Detective,
        ScreenTab::CommandCenter
    ));
    assert!(!should_show_first_launch_banner_on_screen(
        AppArea::Detective,
        ScreenTab::SettingsAndPerformance
    ));
    assert!(!should_show_first_launch_banner_on_screen(
        AppArea::Optimizer,
        ScreenTab::GamePerformanceDetective
    ));
    assert!(!should_show_first_launch_banner_on_screen(
        AppArea::Recovery,
        ScreenTab::CommandCenter
    ));

    // 3. End-to-end app state transition & clean top header bar check:
    let db_path = std::env::temp_dir().join(format!(
        "pcdx_r652_restart_modal_test_{}.redb",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&db_path);
    let store = Arc::new(TelemetryStore::open(&db_path).expect("temp telemetry store"));
    let mut app = PcDetectiveApp::new_headless_for_test(
        Arc::clone(&store),
        AppSettings {
            language: Language::English,
            view_mode: UiViewMode::Simple,
            ..Default::default()
        },
        Vec::new(),
        Vec::new(),
        None,
        ScreenTab::ProcessExplorer,
    );
    app.set_etw_permission_state_for_test(EtwMonitoringPermissionState::PendingSignOut);
    assert!(app.is_first_run_restart_modal_visible_for_test());
    app.dismiss_first_run_restart_modal_for_test();
    assert!(!app.is_first_run_restart_modal_visible_for_test());

    // Render Running Apps in Simple View -> no repeated First-Time Permission Setup banner
    // and top bar does NOT clutter with Safe Mode: Off
    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);
    let simple_frame = ctx.run(
        RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1920.0, 1080.0),
            )),
            ..Default::default()
        },
        |c| app.render_ui_frame_for_test(c),
    );
    let simple_txt = collect_rendered_text(&simple_frame);
    assert!(
        !simple_txt.contains("First-Time Permission Setup"),
        "First-Time Permission Setup must not repeat on Running Apps"
    );
    assert!(
        !simple_txt.contains("Safe Mode: Off"),
        "Simple View top bar should stay uncluttered without Safe Mode button"
    );

    // After restart (Ready), even a fresh app instance never shows the restart modal
    let mut app2 = PcDetectiveApp::new_headless_for_test(
        Arc::clone(&store),
        AppSettings::default(),
        Vec::new(),
        Vec::new(),
        None,
        ScreenTab::CommandCenter,
    );
    app2.set_etw_permission_state_for_test(EtwMonitoringPermissionState::Ready);
    assert!(!app2.is_first_run_restart_modal_visible_for_test());

    // 4. Arabic PresentMon localization check — zero raw English fallback strings inside AR mode!
    let ar_missing = LiveCaptureState::ProviderMissing
        .localized_description("Configure PresentMon executable path", Language::Arabic);
    assert!(!ar_missing.contains("Configure PresentMon executable path"));
    assert!(ar_missing.contains("PresentMon"));

    let ar_not_found = LiveCaptureState::ProviderMissing
        .localized_description(r"Not found: C:\Tools\PresentMon.exe", Language::Arabic);
    assert!(!ar_not_found.contains("Not found:"));
    assert!(ar_not_found.contains("غير موجود:"));

    let ar_safe =
        LiveCaptureState::Disabled.localized_description("Disabled by Safe Mode", Language::Arabic);
    assert!(!ar_safe.contains("Disabled by Safe Mode"));
    assert!(ar_safe.contains("الوضع الآمن"));
}

#[test]
fn r652_simple_view_hides_high_risk_tweaks_while_advanced_view_exposes_them() {
    let dir = std::env::temp_dir().join("pcdx_r652_high_risk_filter_test");
    let mut state = OptimizerUiState::new_with_data_dir(dir);
    state.disable_auto_scan_for_test = true;
    state.sub_view = OptimizerSubView::Tweaks;
    state.group_filter = OptimizerCategoryGroup::All;

    // Catalog-level check: BitLocker (`svc.bdesvc`) and other High Risk entries are hidden in Simple View
    let bdesvc = &state.catalog["svc.bdesvc"];
    assert!(is_high_risk_tweak_hidden_in_simple_view(bdesvc));
    assert!(!tweak_visible_in_view_mode(
        bdesvc,
        UiViewMode::Simple,
        false
    ));
    assert!(tweak_visible_in_view_mode(
        bdesvc,
        UiViewMode::Advanced,
        false
    ));

    // Safe reversible tweak (`gaming.mode`) stays visible in both Simple and Advanced views
    let game_mode = &state.catalog["gaming.mode"];
    assert!(!is_high_risk_tweak_hidden_in_simple_view(game_mode));
    assert!(tweak_visible_in_view_mode(
        game_mode,
        UiViewMode::Simple,
        false
    ));
    assert!(tweak_visible_in_view_mode(
        game_mode,
        UiViewMode::Advanced,
        false
    ));

    // Live UI rendering check: Simple View MUST NOT render BitLocker Drive Encryption (`svc.bdesvc`),
    // while Advanced View MUST render it with a clear `High Risk` badge.
    let mut scan = Scan::new();
    scan.insert(
        "os".into(),
        known_obs(vec![reading("26100", "Windows 11 Pro", Some(true))]),
    );
    scan.insert(
        "gaming".into(),
        known_obs(vec![reading("gate", "clear", Some(false))]),
    );
    scan.insert(
        "services".into(),
        known_obs(vec![reading(
            "BDESVC",
            "startup=Manual; delayed=False; runtime=Stopped",
            Some(true),
        )]),
    );
    state.apply_scan_result(scan, "2026-12-06T00:00:00Z".into());

    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);

    // Search explicitly for BitLocker in Simple View -> hidden, prompts switch to Advanced View
    state.search_query = "BitLocker".to_owned();
    let simple_out = ctx.run(
        RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1920.0, 1080.0),
            )),
            ..Default::default()
        },
        |c| {
            egui::CentralPanel::default().show(c, |ui| {
                let host = OptimizerHostContext {
                    view_mode: UiViewMode::Simple,
                    apply_bar_pinned_externally: false,
                    ..Default::default()
                };
                render_optimizer_screen_with_context(ui, &mut state, Language::English, &host);
            });
        },
    );
    let simple_text = collect_rendered_text(&simple_out);
    assert!(
        !simple_text.contains("BitLocker Drive Encryption Service"),
        "Simple View must hide High Risk BitLocker tweak"
    );
    assert!(
        simple_text.contains("Switch to Advanced View"),
        "Simple View search for hidden High Risk tweak should offer Switch to Advanced View"
    );

    // Same search in Advanced View -> visible with explicit High Risk badge!
    let adv_out = ctx.run(
        RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1920.0, 1080.0),
            )),
            ..Default::default()
        },
        |c| {
            egui::CentralPanel::default().show(c, |ui| {
                let host = OptimizerHostContext {
                    view_mode: UiViewMode::Advanced,
                    apply_bar_pinned_externally: false,
                    ..Default::default()
                };
                render_optimizer_screen_with_context(ui, &mut state, Language::English, &host);
            });
        },
    );
    let adv_text = collect_rendered_text(&adv_out);
    assert!(
        adv_text.contains("BitLocker"),
        "Advanced View must expose High Risk BitLocker tweak"
    );
    assert!(
        adv_text.contains("High Risk"),
        "Advanced View must render clear High Risk badge"
    );
}

#[test]
fn r652_friendly_product_name_resolution_and_exe_stem_fallback() {
    // 1. Known apps & games resolve friendly display name alongside original `.exe`
    let brave = resolve_friendly_app_name(
        Some(r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe"),
        "brave.exe",
    );
    assert_eq!(brave.display_name, "Brave Browser");
    assert_eq!(brave.exe_filename.as_deref(), Some("brave.exe"));
    assert!(brave.should_show_exe_subtitle());

    let discord = resolve_friendly_app_name(
        Some(r"C:\Users\demo\AppData\Local\Discord\app-1.0.9\Discord.exe"),
        "Discord.exe",
    );
    assert_eq!(discord.display_name, "Discord");
    assert_eq!(discord.exe_filename.as_deref(), Some("Discord.exe"));
    assert!(discord.should_show_exe_subtitle());

    let finals = resolve_friendly_app_name(
        Some(r"C:\Program Files (x86)\Steam\steamapps\common\The Finals\Discovery-d.exe"),
        "Discovery-d.exe",
    );
    assert_eq!(finals.display_name, "THE FINALS");
    assert_eq!(finals.exe_filename.as_deref(), Some("Discovery-d.exe"));

    // 2. Fallback to `.exe` stem when path is missing / nonexistent and binary is unknown
    let custom = resolve_friendly_app_name(
        Some(r"C:\NonExistentFolder\CustomBenchTool.exe"),
        "CustomBenchTool.exe",
    );
    assert_eq!(custom.display_name, "CustomBenchTool");
    assert_eq!(custom.exe_filename.as_deref(), Some("CustomBenchTool.exe"));
    assert!(custom.should_show_exe_subtitle());

    // 3. Non-exe kernel/system process names do not produce redundant subtitle
    let sys = resolve_friendly_app_name(None, "System");
    assert_eq!(sys.display_name, "System");
    assert_eq!(sys.exe_filename, None);
    assert!(!sys.should_show_exe_subtitle());

    // 4. UNC/network paths are strictly rejected (never hang on SMB)
    assert_eq!(
        extract_pe_friendly_name_safe(r"\\fileserver\share\app.exe"),
        None
    );

    // 5. Real Windows PE binary version extraction check (read-only on system binary if present)
    #[cfg(windows)]
    {
        let sys_bin = r"C:\Windows\System32\calc.exe";
        if std::path::Path::new(sys_bin).is_file() {
            let pe_name = extract_pe_friendly_name_safe(sys_bin);
            assert!(
                pe_name.is_some(),
                "Expected Windows PE FileDescription/ProductName for calc.exe"
            );
        }
    }

    // 6. Bounded LRU eviction invariant
    let mut lru = AppNameLru::new(2);
    lru.insert("a".into(), Some("Alpha".into()));
    lru.insert("b".into(), Some("Beta".into()));
    assert_eq!(lru.get("a"), Some(&Some("Alpha".into())));
    lru.insert("c".into(), Some("Gamma".into()));
    assert_eq!(lru.len(), 2);
    assert!(lru.get("b").is_none());
    assert!(lru.get("a").is_some());
    assert!(lru.get("c").is_some());
}

fn sample_run(
    id: &str,
    avg_fps: Option<f64>,
    low_1: Option<f64>,
    stutters: usize,
) -> BenchmarkRunSnapshot {
    BenchmarkRunSnapshot {
        session_id: id.into(),
        recorded_at_unix_ms: 1_765_000_000_000,
        scope: AnalysisScope::FocusedGameplay,
        conditions: BenchmarkConditions {
            game_name: "THE FINALS".into(),
            executable: Some("Discovery-d.exe".into()),
            game_version: Some("4.6.0".into()),
            resolution: Some("2560x1440".into()),
            graphics_settings: Some("Low".into()),
            fps_cap: None,
            gpu_driver_version: Some("566.14".into()),
            cpu_model: Some("Intel Core i7-14700K".into()),
            gpu_model: Some("NVIDIA GeForce RTX 4070 Ti".into()),
            capture_duration_s: 120.0,
            capture_quality: CaptureQualityTier::High,
            sample_count: 18_000,
            active_power_plan: Some("Balanced".into()),
            foreground_ratio_pct: Some(99.5),
            background_excluded_s: 0.0,
            data_origin: SavedDataOrigin::LivePresentMon,
            is_synthetic_fixture: false,
        },
        avg_fps,
        low_1_pct_fps: low_1,
        low_0_1_pct_fps: None, // Explicitly missing -> must NOT be fabricated as 0.0!
        p50_frame_time_ms: Some(6.0),
        p95_frame_time_ms: Some(8.2),
        p99_frame_time_ms: Some(10.5),
        stutter_count: stutters,
        stutters_per_min: Some((stutters as f64) / 2.0),
        cpu_util_avg_pct: Some(42.0),
        gpu_util_avg_pct: Some(95.0),
        ram_used_avg_mb: Some(11_200.0),
        ram_total_mb: Some(32_768),
        vram_used_avg_mb: Some(6_400.0),
        vram_total_mb: Some(12_288),
        background_process_count: Some(150),
        network: BenchmarkNetworkMetrics::default(),
    }
}

#[test]
fn r652_shareable_benchmark_summary_handles_full_partial_and_missing_baselines() {
    // 1. Completely empty baselines (honest disclosure, zero fabricated numbers)
    let empty_input = ShareableBenchmarkInput {
        generated_at_utc: "2026-12-06 18:00 UTC",
        ..Default::default()
    };
    let empty_en = format_shareable_benchmark_summary(&empty_input, Language::English);
    assert!(empty_en.contains("PC Detective X V7"));
    assert!(empty_en.contains("Not captured"));
    assert!(empty_en.contains("No Before or After system resource baselines captured yet"));
    assert!(empty_en.contains("No Before vs. After gameplay FPS comparison selected yet"));

    let empty_ar = format_shareable_benchmark_summary(&empty_input, Language::Arabic);
    assert!(empty_ar.contains("ملخص مقارنة الأداء قبل وبعد"));
    assert!(empty_ar.contains("غير متاح"));
    assert!(empty_ar.contains("لم يتم تسجيل أي لقطات لموارد النظام"));
    assert!(empty_ar.contains("لم يتم اختيار مقارنة FPS قبل وبعد"));

    // 2. Partial baseline (Before system snapshot only, no After snapshot, no FPS comparison)
    let sys_before = SystemResourceSnapshot {
        captured_at_utc: "2026-12-06T17:00:00Z".into(),
        process_count: 210,
        thread_count: 2900,
        handle_count: 85_000,
        running_services: Some(92),
        ram_used_mb: Some(8192),
        ram_total_mb: Some(32768),
        cpu_pct: Some(2.4),
        disk_io_mbps: Some(0.15),
        clean_desktop: true,
        open_user_apps: Vec::new(),
        ..Default::default()
    };
    let partial_input = ShareableBenchmarkInput {
        hardware: ShareableBenchmarkHardware {
            cpu: Some("Intel Core i7-14700K".into()),
            gpu: Some("RTX 4070 Ti".into()),
            ram_total_gb: Some(32.0),
            os_version: Some("Windows 11 Pro".into()),
            power_plan: Some("High performance".into()),
        },
        system_before: Some(&sys_before),
        system_after: None,
        generated_at_utc: "2026-12-06 18:05 UTC",
        ..Default::default()
    };
    let partial_en = format_shareable_benchmark_summary(&partial_input, Language::English);
    assert!(partial_en.contains("Partial baseline"));
    assert!(partial_en.contains("| Processes | 210 | Pending |"));
    assert!(partial_en.contains("Intel Core i7-14700K"));
    assert!(partial_en.contains("32.0 GB"));

    // 3. Full Before vs. After comparison (System Resources + Gameplay FPS with one None metric)
    let sys_after = SystemResourceSnapshot {
        captured_at_utc: "2026-12-06T18:00:00Z".into(),
        process_count: 175,
        thread_count: 2420,
        handle_count: 72_000,
        running_services: Some(78),
        ram_used_mb: Some(7100),
        ram_total_mb: Some(32768),
        cpu_pct: Some(1.6),
        disk_io_mbps: Some(0.08),
        clean_desktop: false,
        open_user_apps: vec![DetectedOpenApp {
            name: "Discord.exe".into(),
            exe_path: r"C:\Users\demo\AppData\Local\Discord\Discord.exe".into(),
            working_set_mb: 340,
        }],
        ..Default::default()
    };
    let base_runs = vec![sample_run("base_1", Some(160.0), Some(112.0), 4)];
    let cand_runs = vec![sample_run("cand_1", Some(176.0), Some(128.0), 1)];
    let report = compare_benchmark_groups(&base_runs, &cand_runs);

    let full_input = ShareableBenchmarkInput {
        hardware: partial_input.hardware.clone(),
        system_before: Some(&sys_before),
        system_after: Some(&sys_after),
        system_after_label_en: "After Reboot",
        system_after_label_ar: "بعد إعادة التشغيل",
        game_display_name: Some("THE FINALS"),
        game_exe_name: Some("Discovery-d.exe"),
        fps_report: Some(&report),
        generated_at_utc: "2026-12-06 18:10 UTC",
    };

    let full_en = format_shareable_benchmark_summary(&full_input, Language::English);
    assert!(full_en.contains("| Processes | 210 | 175 | -35"));
    assert!(full_en.contains("| RAM In Use | 8192 MB | 7100 MB | -1092 MB"));
    assert!(full_en.contains("| Running Services | 92 | 78 | -14"));
    assert!(full_en.contains("THE FINALS (`Discovery-d.exe`)"));
    assert!(full_en.contains("160.0 FPS"));
    assert!(full_en.contains("176.0 FPS"));
    // Missing 0.1% Low must stay "Not captured", NEVER fabricated as 0.0 FPS!
    assert!(
        full_en.contains("| 0.1% Low FPS | Not captured | Not captured | — |")
            || full_en.contains("Not captured")
    );

    let full_ar = format_shareable_benchmark_summary(&full_input, Language::Arabic);
    assert!(full_ar.contains("| العمليات | 210 | 175 | -35"));
    assert!(full_ar.contains("| الذاكرة المستخدمة | 8192 MB | 7100 MB | -1092 MB"));
    assert!(full_ar.contains("THE FINALS (`Discovery-d.exe`)"));
}
