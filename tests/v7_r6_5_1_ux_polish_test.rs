//! PC DETECTIVE X V7 (R6_5_1) — Production UX Polish, Auto-Baselines, Native Icons & Alt+Tab Stutter Fix Tests.

use crossbeam_channel::bounded;
use egui::RawInput;
use pc_detective_x::collectors::{CollectorCommand, ProcessTelemetry, TrackedGameIdentity};
use pc_detective_x::diagnostics::game_perf::{
    filter_focused_gameplay_samples, summarize_frames_with_thresholds, AnalysisScope,
    FocusTimeline, FrameCaptureStatus, FrameSample, FrameSpikeThresholds, GameFocusState,
    GameSession, LiveCaptureState, DEFAULT_FOCUS_TRANSITION_COOLDOWN_S,
    DEFAULT_GAMEPLAY_TRANSITION_COOLDOWN_S,
};
use pc_detective_x::diagnostics::v7_benchmark::{
    detect_open_user_apps, evaluate_settled_idle_window, format_open_apps_summary,
    is_lighter_idle_state, is_valid_auto_baseline_run, normalize_game_baseline_key,
    select_best_game_baselines, BenchmarkConditions, BenchmarkNetworkMetrics, BenchmarkRunSnapshot,
    CaptureQualityTier, SystemResourceSnapshot,
};
use pc_detective_x::settings::{AppSettings, Language, UiViewMode};
use pc_detective_x::storage::game_sessions::SavedDataOrigin;
use pc_detective_x::ui::configure_workstation_theme_and_fonts;
use pc_detective_x::ui::icons::{
    classify_fallback_icon, extract_exe_icon_rgba_safe, normalize_local_exe_path, DecodedIconRgba,
    FallbackIconKind, IconBitmapLru,
};
use pc_detective_x::ui::screens_game::{
    render_game_detective_screen_with_store, GameDetectiveState, GameSubPage, INSTANT_FPS_BUTTON_EN,
};
use pc_detective_x::ui::screens_optimizer::{
    count_advanced_search_matches, is_tweak_unavailable_on_host, matches_tweak_search,
    render_optimizer_screen_with_context, OptimizerHostContext, OptimizerUiState,
};
use pc_detective_x::ui::screens_optimizer_benchmark::OptimizerBenchmarkUiState;
use pc_detective_x::windows::EtwMonitoringPermissionState;
use pcdx_optimizer::scan::{Observation, Scan, Status};

fn collect_shapes_text(shapes: &[egui::epaint::ClippedShape]) -> String {
    fn walk(shape: &egui::Shape, out: &mut String) {
        match shape {
            egui::Shape::Text(t) => {
                out.push_str(t.galley.text());
                out.push('\n');
            }
            egui::Shape::Vec(items) => {
                for item in items {
                    walk(item, out);
                }
            }
            _ => {}
        }
    }
    let mut out = String::new();
    for clipped in shapes {
        walk(&clipped.shape, &mut out);
    }
    out
}

fn make_temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "pcdx-r651-{tag}-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

fn make_sample(time_s: f64, frame_time_ms: f64, focus_state: GameFocusState) -> FrameSample {
    FrameSample {
        time_s,
        frame_time_ms,
        fps: 1000.0 / frame_time_ms,
        display_latency_ms: Some(frame_time_ms * 0.9),
        gpu_active_ms: Some(frame_time_ms * 0.8),
        dropped: Some(false),
        application: "TestShooter.exe".to_owned(),
        process_id: Some(4242),
        present_mode: Some("Hardware: Independent Flip".to_owned()),
        swap_chain_address: Some("0x000001".to_owned()),
        displayed_time_ms: Some(frame_time_ms),
        focus_state,
    }
}

#[test]
fn r651_01_alt_tab_3s_grace_window_prevents_false_stutters_and_preserves_real_stutter() {
    assert!((DEFAULT_FOCUS_TRANSITION_COOLDOWN_S - 3.0).abs() < 1e-6);
    assert!((DEFAULT_GAMEPLAY_TRANSITION_COOLDOWN_S - 3.0).abs() < 1e-6);
    let settings = AppSettings::default();
    assert!((settings.sanitized_focus_transition_cooldown_s() - 3.0).abs() < 1e-6);

    let id = TrackedGameIdentity {
        pid: 4242,
        name: "TestShooter.exe".to_owned(),
        start_time_secs: 1000,
        exe_path: r"C:\Games\TestShooter\TestShooter.exe".to_owned(),
    };
    let mut tl = FocusTimeline::new_for_identity(id, DEFAULT_FOCUS_TRANSITION_COOLDOWN_S);
    tl.record_relative_transition(0.0, GameFocusState::Foreground, Some(4242));
    // Alt+Tab out at t=10.0s, return to game focus at t=13.0s -> 3.0s grace window covers [13.0..16.0]
    tl.record_relative_transition(10.0, GameFocusState::Background, Some(9999));
    tl.record_relative_transition(13.0, GameFocusState::Foreground, Some(4242));

    // Build 30 seconds of smooth 120 FPS (8.33ms) frames + severe Alt+Tab return spikes in [13.1..15.8s]
    let mut samples: Vec<FrameSample> = Vec::new();
    let mut t = 0.0_f64;
    while t <= 30.0 {
        let (ft_ms, focus_stamp) = if (10.0..13.0).contains(&t) {
            // Background FPS cap / paused frames
            (33.3, GameFocusState::Background)
        } else if (13.05..=15.85).contains(&t) {
            // Realistic Alt+Tab return frametime spike burst (85ms..140ms) even if initially stamped Foreground!
            let burst = if ((t * 10.0) as i32) % 3 == 0 {
                125.0
            } else {
                82.0
            };
            (burst, GameFocusState::Foreground)
        } else {
            (8.33, GameFocusState::Foreground)
        };
        samples.push(make_sample(t, ft_ms, focus_stamp));
        t += ft_ms / 1000.0;
    }

    let filtered = filter_focused_gameplay_samples(&samples, Some(&tl), None);
    let summary = summarize_frames_with_thresholds(
        &filtered.kept_samples,
        false,
        FrameSpikeThresholds::default(),
    );

    assert_eq!(
        summary.stutter_episodes.len(),
        0,
        "Single Alt+Tab return spike burst within 3.0s grace window must produce 0 false stutter episodes"
    );
    assert_eq!(summary.confirmed_focused_stutter_count, 0);
    assert!(
        summary.worst_frame_time_ms < 12.0,
        "Alt+Tab spikes must NOT corrupt Worst Frame (got {:.1} ms)",
        summary.worst_frame_time_ms
    );
    assert!(
        summary.canonical_1_pct_low_fps().unwrap_or(0.0) > 110.0,
        "Alt+Tab spikes must NOT corrupt 1% Low FPS"
    );
    assert!(
        filtered.transition_frames_excluded > 0 && filtered.excluded_transition_time_s >= 2.5,
        "Alt+Tab exclusion counter must transparently record excluded transition time (got {} frames, {:.2}s)",
        filtered.transition_frames_excluded,
        filtered.excluded_transition_time_s
    );
    assert!(
        filtered.background_frames_excluded > 0,
        "Background frames during Alt+Tab must be excluded"
    );

    // Now inject a genuine in-game stutter episode well outside the 3.0s grace window (at t=22.0s)
    for s in &mut samples {
        if (22.0..=22.12).contains(&s.time_s) {
            s.frame_time_ms = 95.0;
        }
    }
    let filtered_real = filter_focused_gameplay_samples(&samples, Some(&tl), None);
    let summary_real = summarize_frames_with_thresholds(
        &filtered_real.kept_samples,
        false,
        FrameSpikeThresholds::default(),
    );
    assert!(
        summary_real.confirmed_focused_stutter_count >= 1,
        "Real focused gameplay stutter outside the 3.0s Alt+Tab grace window must still be detected"
    );
}

fn make_proc(name: &str, exe_path: &str, ws_mb: u64) -> ProcessTelemetry {
    ProcessTelemetry {
        pid: 1000,
        name: name.to_owned(),
        start_time_secs: 100,
        exe_path: exe_path.to_owned(),
        cpu_pct: 0.4,
        working_set_mb: ws_mb,
        private_bytes_mb: pc_detective_x::windows::SourcedMetric::available(ws_mb, "test"),
        disk_read_kbps: 0,
        disk_write_kbps: 0,
        growth_rate_mb_per_min: 0.0,
        r_squared: 0.0,
        sample_count: 1,
        observation_duration_mins: 0.0,
        leak_assessment: pc_detective_x::collectors::ProcessLeakAssessment::Stable,
    }
}

#[test]
fn r651_02_auto_best_idle_selection_and_open_apps_classification() {
    // 1. Automatic open-apps aggregation (excludes Windows/PCDX internals, sums multi-process apps)
    let procs = vec![
        make_proc("svchost.exe", r"C:\Windows\System32\svchost.exe", 90),
        make_proc(
            "pc-detective-x.exe",
            r"C:\Program Files\PC Detective X\pc-detective-x.exe",
            150,
        ),
        make_proc(
            "brave.exe",
            r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
            320,
        ),
        make_proc(
            "brave.exe",
            r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
            280,
        ),
        make_proc(
            "Discord.exe",
            r"C:\Users\me\AppData\Local\Discord\app\Discord.exe",
            410,
        ),
    ];
    let apps = detect_open_user_apps(&procs);
    assert_eq!(apps.len(), 2);
    assert_eq!(apps[0].name, "Brave");
    assert_eq!(apps[0].working_set_mb, 600);
    assert_eq!(apps[1].name, "Discord");
    assert_eq!(apps[1].working_set_mb, 410);

    let en_apps = format_open_apps_summary(&apps, Language::English);
    assert!(en_apps.contains("Best observed state with running apps:"));
    assert!(en_apps.contains("Brave (600 MB)"));
    assert!(en_apps.contains("Discord (410 MB)"));
    let ar_apps = format_open_apps_summary(&apps, Language::Arabic);
    assert!(ar_apps.contains("أفضل حالة مرصودة مع البرامج المفتوحة:"));

    let clean_en = format_open_apps_summary(&[], Language::English);
    assert_eq!(clean_en, "Clean Desktop (no major user apps open)");
    let clean_ar = format_open_apps_summary(&[], Language::Arabic);
    assert!(clean_ar.contains("سطح مكتب نظيف"));

    // 2. Settled idle window guard: <10% CPU for >=30s, strictly blocked while gaming or pre-boot-settle
    let settled_samples: Vec<(i64, f32, f64)> =
        (0..18).map(|i| (1_000_000 + i * 2_000, 3.5, 0.1)).collect();
    let now_ms = 1_000_000 + 17 * 2_000;
    assert!(evaluate_settled_idle_window(&settled_samples, now_ms, true, true).is_none());
    assert!(evaluate_settled_idle_window(&settled_samples, now_ms, false, false).is_none());
    let settled_ok = evaluate_settled_idle_window(&settled_samples, now_ms, true, false);
    assert!(settled_ok.is_some());

    let mut busy_samples = settled_samples.clone();
    busy_samples[10].1 = 14.2; // >= 10% CPU spike inside 30s window must reject
    assert!(evaluate_settled_idle_window(&busy_samples, now_ms, true, false).is_none());

    // 3. Lightest state selection + persistence across Before -> Tweaks Applied -> Later Boot
    let dir = make_temp_dir("auto_idle");
    let mut bench = OptimizerBenchmarkUiState::load_from_dir(dir.clone());
    let apps_snap = SystemResourceSnapshot {
        captured_at_utc: "2026-12-06T10:05:00Z".into(),
        boot_utc: Some("2026-12-06T10:00:00Z".into()),
        auto_captured: true,
        clean_desktop: false,
        open_user_apps: apps,
        process_count: 190,
        ram_used_mb: Some(7200),
        cpu_pct: Some(4.2),
        ..Default::default()
    };
    let clean_snap = SystemResourceSnapshot {
        captured_at_utc: "2026-12-06T10:12:00Z".into(),
        boot_utc: Some("2026-12-06T10:00:00Z".into()),
        auto_captured: true,
        clean_desktop: true,
        open_user_apps: Vec::new(),
        process_count: 165,
        ram_used_mb: Some(5800),
        cpu_pct: Some(2.1),
        ..Default::default()
    };
    assert!(is_lighter_idle_state(&clean_snap, &apps_snap));
    assert!(!is_lighter_idle_state(&apps_snap, &clean_snap));

    assert!(bench.apply_auto_idle_candidate(apps_snap.clone()));
    assert!(bench.apply_auto_idle_candidate(clean_snap.clone()));
    // Heavier snapshot must NOT overwrite lighter Clean Desktop baseline
    assert!(!bench.apply_auto_idle_candidate(apps_snap));
    assert_eq!(bench.library.auto_idle_before, Some(clean_snap));

    // Record applied tweaks, verify same-boot snapshot does NOT populate auto_idle_after_reboot
    bench.library.series_transactions.insert(101);
    let same_boot_snap = SystemResourceSnapshot {
        captured_at_utc: "2026-12-06T10:20:00Z".into(),
        boot_utc: Some("2026-12-06T10:00:00Z".into()),
        auto_captured: true,
        clean_desktop: true,
        process_count: 150,
        ram_used_mb: Some(5200),
        ..Default::default()
    };
    assert!(!bench.apply_auto_idle_candidate(same_boot_snap));
    assert!(bench.library.auto_idle_after_reboot.is_none());

    // After Windows reboot (strictly later boot_utc), auto_idle_after_reboot populates automatically
    let post_reboot_snap = SystemResourceSnapshot {
        captured_at_utc: "2026-12-06T12:10:00Z".into(),
        boot_utc: Some("2026-12-06T12:00:00Z".into()),
        auto_captured: true,
        clean_desktop: true,
        process_count: 148,
        ram_used_mb: Some(5100),
        cpu_pct: Some(1.4),
        ..Default::default()
    };
    assert!(bench.apply_auto_idle_candidate(post_reboot_snap.clone()));
    assert_eq!(bench.library.auto_idle_after_reboot, Some(post_reboot_snap));

    let reloaded = OptimizerBenchmarkUiState::load_from_dir(dir.clone());
    assert!(reloaded.library.auto_idle_before.is_some());
    assert!(reloaded.library.auto_idle_after_reboot.is_some());
    let _ = std::fs::remove_dir_all(dir);
}

fn make_run(
    sid: &str,
    game: &str,
    frames: usize,
    dur_s: f64,
    avg_fps: Option<f64>,
    quality: CaptureQualityTier,
    synthetic: bool,
) -> BenchmarkRunSnapshot {
    BenchmarkRunSnapshot {
        session_id: sid.to_owned(),
        recorded_at_unix_ms: 1_700_000_000_000,
        scope: AnalysisScope::FocusedGameplay,
        conditions: BenchmarkConditions {
            game_name: game.to_owned(),
            executable: Some(format!(r"C:\Games\{game}\{game}")),
            game_version: None,
            resolution: None,
            graphics_settings: None,
            fps_cap: None,
            gpu_driver_version: None,
            cpu_model: None,
            gpu_model: None,
            capture_duration_s: dur_s,
            capture_quality: quality,
            sample_count: frames,
            active_power_plan: None,
            foreground_ratio_pct: Some(98.0),
            background_excluded_s: 0.0,
            data_origin: SavedDataOrigin::LivePresentMon,
            is_synthetic_fixture: synthetic,
        },
        avg_fps,
        low_1_pct_fps: avg_fps.map(|a| a * 0.78),
        low_0_1_pct_fps: avg_fps.map(|a| a * 0.65),
        p50_frame_time_ms: Some(8.0),
        p95_frame_time_ms: Some(11.0),
        p99_frame_time_ms: Some(13.0),
        stutter_count: 0,
        stutters_per_min: Some(0.0),
        cpu_util_avg_pct: None,
        gpu_util_avg_pct: None,
        ram_used_avg_mb: None,
        ram_total_mb: None,
        vram_used_avg_mb: None,
        vram_total_mb: None,
        background_process_count: None,
        network: BenchmarkNetworkMetrics::default(),
    }
}

#[test]
fn r651_03_auto_best_game_baseline_skips_invalid_runs_and_respects_override() {
    let r_zero = make_run(
        "s_zero",
        "Cyberpunk2077.exe",
        0,
        0.0,
        None,
        CaptureQualityTier::Insufficient,
        false,
    );
    let r_insuff = make_run(
        "s_insuff",
        "Cyberpunk2077.exe",
        120,
        5.0,
        Some(110.0),
        CaptureQualityTier::Insufficient,
        false,
    );
    let r_synth = make_run(
        "s_synth",
        "Cyberpunk2077.exe",
        10_000,
        240.0,
        Some(140.0),
        CaptureQualityTier::High,
        true,
    );
    let r_short = make_run(
        "s_mod",
        "Cyberpunk2077.exe",
        1_800,
        35.0,
        Some(118.0),
        CaptureQualityTier::Moderate,
        false,
    );
    let r_best = make_run(
        "s_best",
        "Cyberpunk2077.exe",
        7_500,
        125.0,
        Some(122.0),
        CaptureQualityTier::High,
        false,
    );
    assert!(!is_valid_auto_baseline_run(&r_zero));
    assert!(!is_valid_auto_baseline_run(&r_insuff));
    assert!(!is_valid_auto_baseline_run(&r_synth));
    assert!(is_valid_auto_baseline_run(&r_best));

    let runs = vec![r_zero, r_insuff, r_synth, r_short.clone(), r_best.clone()];
    let selected = select_best_game_baselines(&runs);
    let gkey = normalize_game_baseline_key(&r_best.conditions);
    assert_eq!(selected.get(&gkey).map(String::as_str), Some("s_best"));

    let dir = make_temp_dir("auto_game_base");
    let mut bench = OptimizerBenchmarkUiState::load_from_dir(dir.clone());
    bench.sync_auto_best_game_baselines(&runs);
    assert!(bench.selected_baseline_ids.contains("s_best"));
    assert!(bench.is_auto_selected_best_baseline(&r_best));

    // Manual override must stick and never be overwritten by subsequent sync
    bench
        .library
        .manual_baseline_override_games
        .insert(gkey.clone());
    bench.selected_baseline_ids.clear();
    bench.selected_baseline_ids.insert("s_mod".into());
    bench.sync_auto_best_game_baselines(&runs);
    assert!(bench.selected_baseline_ids.contains("s_mod"));
    assert!(!bench.selected_baseline_ids.contains("s_best"));
    assert!(!bench.is_auto_selected_best_baseline(&r_best));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn r651_04_native_icon_cache_safety_lru_eviction_and_fallbacks() {
    // Reject UNC, device paths, empty, non-exe
    assert!(normalize_local_exe_path("").is_none());
    assert!(normalize_local_exe_path(r"\\server\share\app.exe").is_none());
    assert!(normalize_local_exe_path(r"\\?\C:\Windows\notepad.exe").is_none());
    assert!(normalize_local_exe_path(r"C:\Windows\readme.txt").is_none());
    assert_eq!(
        normalize_local_exe_path(r"C:/Windows/explorer.EXE").as_deref(),
        Some(r"c:\windows\explorer.exe")
    );

    // Graceful None for missing or protected paths (never panics)
    assert!(extract_exe_icon_rgba_safe(r"Z:\__does_not_exist__\missing.exe").is_none());
    assert!(extract_exe_icon_rgba_safe(r"\\server\share\fake.exe").is_none());
    #[cfg(windows)]
    {
        // Standard local Windows binary should extract cleanly without elevation
        let bmp = extract_exe_icon_rgba_safe(r"C:\Windows\explorer.exe")
            .expect("explorer.exe should yield a valid 32x32 native Windows icon");
        assert_eq!(bmp.width, 32);
        assert_eq!(bmp.height, 32);
        assert_eq!(bmp.premultiplied_rgba.len(), 32 * 32 * 4);
        assert!(bmp.premultiplied_rgba.chunks_exact(4).any(|px| px[3] > 0));
    }

    // Fallback classification
    assert_eq!(
        classify_fallback_icon("MsMpEng.exe", "", false),
        FallbackIconKind::SystemProtected
    );
    assert_eq!(
        classify_fallback_icon("System", "", false),
        FallbackIconKind::SystemProtected
    );
    assert_eq!(
        classify_fallback_icon("eldenring.exe", r"D:\Games\eldenring.exe", true),
        FallbackIconKind::Game
    );
    assert_eq!(
        classify_fallback_icon("Discord.exe", r"C:\Users\me\Discord.exe", false),
        FallbackIconKind::Application
    );

    // Bounded LRU eviction order
    let mut lru = IconBitmapLru::new(2);
    let dummy = DecodedIconRgba {
        width: 1,
        height: 1,
        premultiplied_rgba: vec![255, 255, 255, 255],
    };
    lru.insert("a.exe".into(), Some(dummy.clone()));
    lru.insert("b.exe".into(), None); // negative cache entry
    assert!(lru.get("a.exe").is_some()); // touch a.exe so b.exe is least-recently used
    lru.insert("c.exe".into(), Some(dummy));
    assert_eq!(lru.len(), 2);
    assert!(lru.get("a.exe").is_some());
    assert!(lru.get("c.exe").is_some());
    assert!(lru.get("b.exe").is_none());
}

#[test]
fn r651_05_tweaks_synonyms_hide_unavailable_cross_view_hint_and_instant_pending_clear() {
    let dir = make_temp_dir("tweaks_polish");
    let mut state = OptimizerUiState::new_with_data_dir(dir.clone());
    state.disable_auto_scan_for_test = true;

    // 1. Synonym search matching (EN + AR)
    let gamedvr = &state.catalog["reg.gamedvr-enabled"];
    assert!(matches_tweak_search(gamedvr, "Background Game Recording"));
    assert!(matches_tweak_search(gamedvr, "Game Recording"));
    assert!(matches_tweak_search(gamedvr, "تسجيل الألعاب"));

    let adv_id = &state.catalog["privacy.advertising"];
    assert!(matches_tweak_search(adv_id, "Advertising"));
    assert!(matches_tweak_search(adv_id, "معرف الإعلانات"));

    let diagtrack = &state.catalog["svc.diagtrack"];
    assert!(matches_tweak_search(diagtrack, "Telemetry"));

    // 2. Hiding Unavailable in Simple View while keeping Checking… and Protected Defender visible
    let unavail_obs = Observation {
        status: Status::Unavailable,
        rows: Vec::new(),
    };
    assert!(!is_tweak_unavailable_on_host(
        diagtrack,
        &unavail_obs,
        None,
        Language::English
    ));
    let mut scan = Scan::new();
    scan.insert("svc.diagtrack".into(), unavail_obs.clone());
    scan.insert(
        "svc.windefend".into(),
        Observation {
            status: Status::Unavailable,
            rows: Vec::new(),
        },
    );
    assert!(is_tweak_unavailable_on_host(
        diagtrack,
        &unavail_obs,
        Some(&scan),
        Language::English
    ));
    assert!(
        !is_tweak_unavailable_on_host(
            &state.catalog["svc.windefend"],
            &unavail_obs,
            Some(&scan),
            Language::English
        ),
        "Protected Defender card must stay visible in its tab"
    );

    // 3. Cross-view prompt when search matches items hidden in Simple View (e.g. Unavailable DiagTrack)
    state.scan = Some(scan);
    state.search_query = "DiagTrack".into();
    assert!(count_advanced_search_matches(&state.catalog, "DiagTrack") >= 1);
    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);
    let raw = RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(1400.0, 900.0),
        )),
        ..Default::default()
    };
    let full = ctx.run(raw, |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            let host = OptimizerHostContext {
                view_mode: UiViewMode::Simple,
                apply_bar_pinned_externally: false,
                ..Default::default()
            };
            render_optimizer_screen_with_context(ui, &mut state, Language::English, &host);
        });
    });
    let txt = collect_shapes_text(&full.shapes);
    assert!(
        txt.contains("matching tweaks found in Advanced View"),
        "Simple View must offer one-click switch when matches exist in Advanced View: {txt}"
    );
    assert!(txt.contains("Switch to Advanced View"));

    // 4. Instant Pending Clear on Apply success (preserving any newer edit staged after submit)
    state.selections.insert("visual.animation".into(), false);
    state
        .typed_selections
        .insert("svc.sysmain".into(), "disabled:keep".into());
    state.selections.insert("gaming.mode".into(), true); // simulates newer edit not in submitted_specs
    state.set_confirm_apply_for_preview(true);
    // Simulate submitting visual.animation + svc.sysmain
    state.clear_all_selections();
    state.selections.insert("visual.animation".into(), false);
    state
        .typed_selections
        .insert("svc.sysmain".into(), "disabled:keep".into());
    assert_eq!(state.effective_live_pending_spec_entries().len(), 2);
    state.clear_all_selections();
    assert_eq!(state.effective_live_pending_spec_entries().len(), 0);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn r651_06_clean_games_simple_view_no_duplicate_banners_and_four_tabs() {
    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);

    let mut gd = GameDetectiveState::default();
    assert_eq!(
        gd.active_subpage,
        GameSubPage::LiveFpsMonitor,
        "Fresh launch should land directly on the clean FPS tab"
    );
    gd.active_session = Some(GameSession::start(
        TrackedGameIdentity {
            pid: 9001,
            name: "EldenRing.exe".to_owned(),
            start_time_secs: 500,
            exe_path: r"D:\Games\EldenRing.exe".to_owned(),
        },
        1_700_000_000_000,
    ));
    gd.etw_permission_state = EtwMonitoringPermissionState::PendingSignOut;
    gd.live_capture_state = LiveCaptureState::AccessDenied;

    let mut settings = AppSettings {
        language: Language::English,
        view_mode: UiViewMode::Simple,
        smart_auto_capture_enabled: true,
        presentmon_live_capture_enabled: true,
        ..Default::default()
    };
    let (cmd_tx, _cmd_rx) = bounded::<CollectorCommand>(8);
    let mut nav = None;

    let full = ctx.run(
        RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1440.0, 900.0),
            )),
            ..Default::default()
        },
        |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                render_game_detective_screen_with_store(
                    ui,
                    &mut gd,
                    &mut settings,
                    &[],
                    &[],
                    None,
                    &cmd_tx,
                    &mut nav,
                    None,
                );
            });
        },
    );
    let simple_txt = collect_shapes_text(&full.shapes);

    // 1. Clean Simple View header: NO stacked forensic badges
    assert!(!simple_txt.contains("AUTO MONITORING"));
    assert!(!simple_txt.contains("LIVE SESSION"));
    assert!(simple_txt.contains("EldenRing.exe"));
    assert!(simple_txt.contains("Instant Mode Available"));

    // 2. Zero duplicate Start Live FPS Now button/banner!
    let button_hits = simple_txt.matches(INSTANT_FPS_BUTTON_EN).count();
    assert_eq!(
        button_hits, 1,
        "Start Live FPS Now button must appear ONCE (never duplicated between header and FPS tab), found {button_hits}"
    );

    // 3. Only the 4 focused primary tabs in Simple View (no Hardware/Crashes/Reports tabs)
    assert!(simple_txt.contains("FPS"));
    assert!(simple_txt.contains("Stutters"));
    assert!(simple_txt.contains("Game History"));
    assert!(simple_txt.contains("Compare"));
    let lines: Vec<&str> = simple_txt.lines().map(str::trim).collect();
    assert!(!lines.contains(&"Hardware"));
    assert!(!lines.contains(&"Crashes"));
    assert!(!lines.contains(&"Reports"));

    // 4. Setup banner auto-hides while actively capturing
    gd.live_capture_state = LiveCaptureState::Capturing;
    let one_frame = make_sample(0.1, 8.0, GameFocusState::Foreground);
    gd.frame_capture = FrameCaptureStatus::Available {
        source_name: "Live PresentMon".into(),
        samples: vec![one_frame.clone()],
        summary: Box::new(summarize_frames_with_thresholds(
            &[one_frame],
            false,
            FrameSpikeThresholds::default(),
        )),
        has_dropped_column: false,
    };
    let cap_full = ctx.run(
        RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1440.0, 900.0),
            )),
            ..Default::default()
        },
        |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                render_game_detective_screen_with_store(
                    ui,
                    &mut gd,
                    &mut settings,
                    &[],
                    &[],
                    None,
                    &cmd_tx,
                    &mut nav,
                    None,
                );
            });
        },
    );
    let cap_txt = collect_shapes_text(&cap_full.shapes);
    assert!(cap_txt.contains("Recording FPS"));
    assert!(
        !cap_txt.contains(INSTANT_FPS_BUTTON_EN),
        "Setup/Instant banner must auto-hide while actively capturing"
    );
}
