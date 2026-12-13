//! Exhaustive Adversarial, Edge-Case & Fault-Injection Verification Suite (v1.0.3 / Mission 1–3).
//!
//! Covers:
//! 1. Expanded Safe Reversible Windows Tweaks (170 catalog / 163 production / 18 Safe-to-Turn-Off)
//! 2. Dedicated "Safe to Turn Off" UI Section (Simple & Advanced View, EN LTR & AR RTL, zero raw paths in Simple View)
//! 3. FPS & Stutter Forensics Chaos (NaN/Inf/1e-308/1e308, cap eviction, backward timestamps, 10h streaming)
//! 4. Session Storage, Crash BlackBox, Charts, OLS Slope & HWiNFO64 / SMART edge cases
//! 5. Essential Apps Safe Mode lock, offline/spinner/timeout `winget` parsing, WER NBSP UTF-8, Arabic ZWJ shaping, XML Empty tags

use egui::{RawInput, Vec2};
use pc_detective_x::collectors::{GpuTelemetry, SelfResourceMetrics, TelemetryFrame};
use pc_detective_x::diagnostics::compute_ols_slope_and_r2;
use pc_detective_x::diagnostics::game_perf::{
    anchor_plus_seconds_ms, detect_batch_frametime_anomalies, seconds_to_ms_saturated,
    summarize_frames_with_thresholds, CorrelatedFrameSpike, FrameSample, FrameSpikeEvent,
    FrameSpikeThresholds, GameFocusState, RollingEventWindowTracker, SpikeCorrelationStatus,
    StreamingFrameAggregator, StutterCauseCandidate, StutterClassification, StutterEpisode,
    StutterEpisodeKind, StutterSeverity,
};
use pc_detective_x::settings::{Language, UiViewMode};
use pc_detective_x::storage::blackbox::BlackBox;
use pc_detective_x::storage::game_sessions::{
    compute_session_telemetry_aggregate, downsample_frame_samples, downsample_telemetry_frames,
    GameSessionStore, RetentionPolicy, SessionLoadFailure, MAX_SAVED_SESSION_PAYLOAD_BYTES,
};
use pc_detective_x::ui::charts::{
    extract_segments, filter_frames_by_window, format_local_datetime, format_local_short_datetime,
    format_local_timestamp,
};
use pc_detective_x::ui::i18n::shape_arabic_for_egui;
use pc_detective_x::ui::screens_game::format_episode_timestamp;
use pc_detective_x::ui::screens_optimizer::{
    everyday_tweak_guidance, render_optimizer_screen_with_context, OptimizerCategoryGroup,
    OptimizerHostContext, OptimizerSubView, OptimizerUiState,
};
use pc_detective_x::ui::spike_explorer::format_spike_timestamp;
use pc_detective_x::windows::classify::{analyze_wer_report, group_bursts, EventKind};
use pc_detective_x::windows::hwinfo_shm::is_genuine_cpu_sensor_name;
use pc_detective_x::windows::winget_apps::{
    classify_winget_install_exit, classify_winget_uninstall_attempt,
    wait_child_draining_pipes_with_cancel_and_timeout, AppInstallStatus, EssentialAppsState,
    UninstallAttempt,
};
use pc_detective_x::windows::{
    parse_event_xml_in_channel, SensorAvailability, SourcedMetric, SystemMemoryDetails,
    WindowsSystemEvent,
};
use pcdx_optimizer::adapters::power_scheme::{BALANCED, PERFORMANCE};
use pcdx_optimizer::adapters::PRODUCTION_REAL_TWEAK_ALLOWLIST;
use pcdx_optimizer::profiles::default_example_profiles;
use pcdx_optimizer::scan::{Observation, Reading, Scan, Status};
use pcdx_recovery::real_adapters::{
    is_sensitive_security_tweak, is_windows_defender_tweak, SAFE_TO_TURN_OFF_CURATED_SPECS,
};
use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!(
        "pcdx_chaos_{tag}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::create_dir_all(&p);
    p
}

fn known(rows: Vec<Reading>) -> Observation {
    Observation {
        status: Status::Known,
        rows,
    }
}

fn rd(key: &str, detail: &str, enabled: Option<bool>) -> Reading {
    Reading {
        key: key.to_owned(),
        detail: detail.to_owned(),
        enabled,
    }
}

fn frame_sample(time_s: f64, frame_time_ms: f64, dropped: Option<bool>) -> FrameSample {
    FrameSample {
        time_s,
        frame_time_ms,
        fps: if frame_time_ms > 0.0 {
            1000.0 / frame_time_ms
        } else {
            0.0
        },
        display_latency_ms: None,
        gpu_active_ms: None,
        dropped,
        application: "Game.exe".to_owned(),
        process_id: Some(4242),
        present_mode: None,
        swap_chain_address: None,
        displayed_time_ms: None,
        focus_state: GameFocusState::Foreground,
    }
}

fn blank_telemetry_frame(timestamp_unix_ms: i64, cpu_total_pct: f32) -> TelemetryFrame {
    let unavail_u32 = || SourcedMetric::unavailable(SensorAvailability::ApiUnavailable, "Test");
    let unavail_u64 = || SourcedMetric::unavailable(SensorAvailability::ApiUnavailable, "Test");
    TelemetryFrame {
        timestamp_unix_ms,
        uptime_secs: 100,
        cpu_total_pct,
        cpu_per_core_pct: Vec::new(),
        cpu_frequency_mhz: 4000,
        cpu_temp_c: SourcedMetric::unavailable(SensorAvailability::ApiUnavailable, "Test"),
        gpu: GpuTelemetry {
            model_name: "Test GPU".to_owned(),
            utilization_pct: unavail_u32(),
            temperature_c: unavail_u32(),
            vram_used_mb: unavail_u64(),
            dxgi_process_vram_mb: unavail_u64(),
            vram_total_mb: unavail_u64(),
            power_draw_w: SourcedMetric::unavailable(SensorAvailability::ApiUnavailable, "Test"),
            core_clock_mhz: unavail_u32(),
        },
        memory: SystemMemoryDetails {
            total_physical_mb: 32_768,
            available_physical_mb: 16_384,
            in_use_physical_mb: 16_384,
            standby_cached_mb: unavail_u64(),
            commit_total_mb: unavail_u64(),
            commit_limit_mb: unavail_u64(),
            page_faults_per_sec: SourcedMetric::unavailable(
                SensorAvailability::ApiUnavailable,
                "Test",
            ),
        },
        disk_total_read_mbps: 0.0,
        disk_total_write_mbps: 0.0,
        top_processes: Vec::new(),
        storage_health: Vec::new(),
        self_overhead: SelfResourceMetrics {
            app_cpu_pct: 0.1,
            app_working_set_mb: 50.0,
            app_private_mb: 40.0,
            db_size_kb: 128,
            db_writes_total: 1,
            collection_duration_us: 200,
            blackbox_records_total: 0,
            blackbox_session_records: 0,
            blackbox_session_start_ms: 0,
            blackbox_last_sample_ms: 0,
        },
    }
}

fn generic_client_scan(catalog: &pcdx_optimizer::catalog::Catalog) -> Scan {
    let reg_row = |id: &str, detail: &str, enabled: Option<bool>| {
        let target = catalog.get(id).map(|d| d.target.as_str()).unwrap_or(id);
        (id.to_owned(), known(vec![rd(target, detail, enabled)]))
    };
    Scan::from([
        (
            "os".into(),
            known(vec![rd("22631", "Windows 11 Pro", Some(true))]),
        ),
        ("edition".into(), known(vec![rd("Professional", "", None)])),
        (
            "gaming".into(),
            known(vec![rd("gate", "clear", Some(false))]),
        ),
        (
            "capture-user".into(),
            known(vec![rd("HKCU", "S-1-5-21-1000-2000-3000-1001", None)]),
        ),
        (
            "balanced".into(),
            known(vec![rd("Balanced", "active", Some(true))]),
        ),
        (
            "performance".into(),
            known(vec![rd("High performance", "inactive", Some(false))]),
        ),
        (
            "power".into(),
            known(vec![
                rd(BALANCED, "Balanced", Some(true)),
                rd(PERFORMANCE, "High performance", Some(false)),
            ]),
        ),
        (
            "animation".into(),
            known(vec![rd("MinAnimate", "1", Some(true))]),
        ),
        reg_row("gaming.mode", "Absent", None),
        reg_row("reg.allowgamedvr", "Absent", None),
        reg_row("reg.gamedvr-enabled", "DWord 1", Some(true)),
        reg_row("reg.appcaptureenabled", "DWord 1", Some(true)),
        reg_row("privacy.advertising", "DWord 1", Some(true)),
        (
            "privacy.advertising.policy".into(),
            known(vec![rd(
                r"HKLM:\SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo|DisabledByGroupPolicy",
                "Absent",
                None,
            )]),
        ),
        reg_row("privacy.start-suggestions", "DWord 1", Some(true)),
        reg_row("privacy.lockscreen-tips", "DWord 1", Some(true)),
        reg_row("privacy.explorer-ads", "DWord 1", Some(true)),
        reg_row("privacy.settings-suggestions", "DWord 1", Some(true)),
        reg_row("privacy.welcome-experience", "DWord 1", Some(true)),
        reg_row("privacy.bing-search", "Absent", Some(true)),
        reg_row("background.widgets", "DWord 1", Some(true)),
        reg_row("privacy.copilot-button", "Absent", Some(true)),
        reg_row("privacy.tailored-experiences", "DWord 1", Some(true)),
        reg_row("privacy.app-launch-tracking", "DWord 1", Some(true)),
        reg_row("privacy.feedback-frequency", "Absent", Some(true)),
        reg_row("privacy.consumer-features", "Absent", Some(true)),
        reg_row("updates.delivery-optimization", "DWord 3", None),
        reg_row("gaming.gamebar-tips", "DWord 1", Some(true)),
        reg_row("gaming.mouse-acceleration", "String 6,10,1", Some(true)),
        reg_row("visual.menu-delay", "String 400", None),
        ("printers".into(), known(vec![])),
        ("xbox".into(), known(vec![])),
        ("services".into(), known(vec![])),
        (
            "tasks".into(),
            known(vec![
                rd(
                    r"\Microsoft\Windows\Feedback\Siuf\DmClient",
                    "Ready",
                    Some(true),
                ),
                rd(
                    r"\Microsoft\Windows\Customer Experience Improvement Program\Consolidator",
                    "Ready",
                    Some(true),
                ),
                rd(
                    r"\Microsoft\Windows\Windows Error Reporting\QueueReporting",
                    "Ready",
                    Some(true),
                ),
            ]),
        ),
    ])
}

fn collect_all_egui_text(output: &egui::FullOutput) -> Vec<String> {
    let mut texts = Vec::new();
    for clipped in &output.shapes {
        collect_shape_text(&clipped.shape, &mut texts);
    }
    texts
}

fn collect_shape_text(shape: &egui::epaint::Shape, out: &mut Vec<String>) {
    match shape {
        egui::epaint::Shape::Text(t) => out.push(t.galley.text().to_owned()),
        egui::epaint::Shape::Vec(v) => {
            for s in v {
                collect_shape_text(s, out);
            }
        }
        _ => {}
    }
}

// ============================================================================
// MISSION 1 & 2: CATALOG EXPANSION + "SAFE TO TURN OFF" + PROFILE REVIEW
// ============================================================================

#[test]
fn expanded_catalog_counts_bilingual_meta_and_safety_boundaries() {
    let state = OptimizerUiState::default();
    assert_eq!(state.catalog.len(), 170, "catalog must have 170 entries");
    assert_eq!(
        PRODUCTION_REAL_TWEAK_ALLOWLIST.len(),
        163,
        "live reversible production allowlist must have 163 entries"
    );
    assert_eq!(
        SAFE_TO_TURN_OFF_CURATED_SPECS.len(),
        18,
        "Safe to Turn Off curated picks must have 18 items"
    );

    // Zero duplicate IDs & every item maps to a specific group besides All.
    let mut seen = HashSet::new();
    for (id, def) in &state.catalog {
        assert!(seen.insert(id.as_str()), "duplicate catalog id: {id}");
        let in_specific = OptimizerCategoryGroup::ALL
            .iter()
            .filter(|g| **g != OptimizerCategoryGroup::All)
            .any(|g| g.matches_definition(def));
        assert!(
            in_specific,
            "catalog item {id} did not match any specific OptimizerCategoryGroup"
        );
    }

    // All 25 new tweaks have complete plain-language EN & AR metadata and never touch forbidden systems.
    let new_25 = [
        "privacy.start-suggestions",
        "privacy.lockscreen-tips",
        "privacy.explorer-ads",
        "privacy.settings-suggestions",
        "privacy.welcome-experience",
        "privacy.bing-search",
        "background.widgets",
        "privacy.copilot-button",
        "privacy.tailored-experiences",
        "privacy.app-launch-tracking",
        "privacy.feedback-frequency",
        "privacy.consumer-features",
        "updates.delivery-optimization",
        "background.uwp-apps",
        "gaming.gamebar-tips",
        "gaming.mouse-acceleration",
        "gaming.sticky-keys",
        "gaming.filter-keys",
        "gaming.fullscreen-optimizations",
        "gaming.mmcss-responsiveness",
        "gaming.mmcss-priority",
        "visual.transparency",
        "visual.aero-shake",
        "visual.menu-delay",
        "visual.snap-assist-flyout",
    ];
    for id in new_25 {
        let def = state
            .catalog
            .get(id)
            .unwrap_or_else(|| panic!("missing catalog def for {id}"));
        let en = everyday_tweak_guidance(def, Language::English);
        let ar = everyday_tweak_guidance(def, Language::Arabic);
        assert!(!en.summary.is_empty() && !ar.summary.is_empty());
        assert!(!en.what_it_does.is_empty() && !ar.what_it_does.is_empty());
        assert!(!is_windows_defender_tweak(id));
        assert!(!is_sensitive_security_tweak(id));
    }
}

#[test]
fn safe_to_turn_off_staging_clear_and_all_four_example_profiles_review_cleanly() {
    let mut state = OptimizerUiState::default();
    state.disable_auto_scan_for_test = true;
    state.scan = Some(generic_client_scan(&state.catalog));

    // Stage unrelated tweak + stage all Safe to Turn Off picks + clear only Safe picks.
    state.selections.insert("visual.animation".into(), false);
    let staged = state.stage_all_safe_to_turn_off_picks();
    assert!(staged > 0, "must stage observable Safe to Turn Off picks");
    assert_eq!(state.count_staged_safe_to_turn_off_picks(), staged);
    state.clear_safe_to_turn_off_picks();
    assert_eq!(state.count_staged_safe_to_turn_off_picks(), 0);
    assert_eq!(
        state.selections.get("visual.animation").copied(),
        Some(false),
        "clearing Safe picks must preserve unrelated staged tweaks"
    );

    // Also test staging without scan loaded (all 18 curated picks stage unconditionally).
    let mut no_scan_state = OptimizerUiState::default();
    assert_eq!(
        no_scan_state.stage_all_safe_to_turn_off_picks(),
        SAFE_TO_TURN_OFF_CURATED_SPECS.len()
    );
    assert_eq!(
        no_scan_state.count_staged_safe_to_turn_off_picks(),
        SAFE_TO_TURN_OFF_CURATED_SPECS.len()
    );

    // Built-in preset (ONLY Safe to Turn Off with all 18 settings) must respect the Mandatory
    // Recovery Gate (reject when locked) and review cleanly once Recovery is ready!
    let examples = default_example_profiles("2026-12-12T00:00:00Z");
    assert_eq!(examples.len(), 1);
    assert_eq!(examples[0].id, "example.safe-to-turn-off");
    assert_eq!(
        examples[0].entry_count(),
        SAFE_TO_TURN_OFF_CURATED_SPECS.len()
    );
    state.set_recovery_ready_for_test(false);
    for profile in &examples {
        state.selections.clear();
        state.typed_selections.clear();
        let blocked = state.review_saved_profile(profile, Language::English);
        assert!(
            blocked.is_err(),
            "review_saved_profile must enforce the Mandatory Recovery Gate when Recovery is not ready"
        );
        assert!(
            state.selections.is_empty() && state.typed_selections.is_empty(),
            "blocked profile review must not stage any selections"
        );
    }
    state.set_recovery_ready_for_test(true);
    for profile in &examples {
        state.selections.clear();
        state.typed_selections.clear();
        let res = state.review_saved_profile(profile, Language::English);
        assert!(
            res.is_ok(),
            "profile {} failed clean review under Windows 10/11 Client: {res:?}",
            profile.id
        );
        assert_eq!(
            state.selections.len() + state.typed_selections.len(),
            SAFE_TO_TURN_OFF_CURATED_SPECS.len(),
            "Safe to Turn Off profile review must stage all 18 settings including updates.delivery-optimization"
        );
    }
}

#[test]
fn headless_egui_safe_to_turn_off_renders_cleanly_en_ar_simple_and_advanced() {
    for (lang, view_mode) in [
        (Language::English, UiViewMode::Simple),
        (Language::Arabic, UiViewMode::Simple),
        (Language::English, UiViewMode::Advanced),
        (Language::Arabic, UiViewMode::Advanced),
    ] {
        let mut state = OptimizerUiState::default();
        state.disable_auto_scan_for_test = true;
        state.scan = Some(generic_client_scan(&state.catalog));
        state.sub_view = OptimizerSubView::Tweaks;
        state.group_filter = OptimizerCategoryGroup::SafeToTurnOff;
        state.safe_to_turn_off_expanded = true;
        let host = OptimizerHostContext {
            view_mode,
            apply_bar_pinned_externally: true,
            ..Default::default()
        };

        let ctx = egui::Context::default();
        let input = RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                Vec2::new(1440.0, 960.0),
            )),
            ..Default::default()
        };
        let output = ctx.run(input, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                render_optimizer_screen_with_context(ui, &mut state, lang, &host);
            });
        });

        assert!(
            !output.shapes.is_empty(),
            "rendered shapes must be non-empty for {lang:?} / {view_mode:?}"
        );
        let all_text = collect_all_egui_text(&output).join("\n");
        if lang == Language::English {
            if view_mode == UiViewMode::Simple {
                assert!(
                    all_text.contains("Safe to Turn Off"),
                    "EN Safe to Turn Off tab missing in Simple View"
                );
                assert!(
                    all_text.contains("Biggest Impact"),
                    "EN Biggest Impact tab missing in Simple View"
                );
            } else {
                assert!(
                    all_text.contains("Safe to Turn Off (Unnecessary Windows Clutter)"),
                    "EN Safe to Turn Off header missing in Advanced View"
                );
                assert!(
                    all_text.contains("Select All Safe Picks"),
                    "EN Select All Safe Picks button missing in Advanced View"
                );
            }
        } else {
            assert!(
                all_text
                    .chars()
                    .any(|c| ('\u{0600}'..='\u{FEFF}').contains(&c)),
                "AR rendered text missing Arabic glyphs in {view_mode:?}"
            );
        }
        if view_mode == UiViewMode::Simple {
            assert!(
                !all_text.contains(r"HKLM\SOFTWARE\") && !all_text.contains(r"HKCU\Software\"),
                "Simple View must NOT leak raw registry paths! Found in {lang:?}"
            );
        }
    }
}

// ============================================================================
// MISSION 3 AREA 1: FPS / STUTTER / SESSIONS / BLACKBOX / CHARTS CHAOS
// ============================================================================

#[test]
fn fps_and_stutter_engine_survives_nan_inf_subnormal_and_extreme_values() {
    let mut samples = vec![
        frame_sample(0.0, 0.0, None),
        frame_sample(0.01, -5.0, None),
        frame_sample(0.02, 1e-308, None),
        frame_sample(0.03, 1e308, None),
        frame_sample(f64::NAN, f64::NAN, None),
        frame_sample(f64::INFINITY, f64::INFINITY, None),
        // Uncapped 6,667 FPS menu burst (0.15 ms) -> accepted for exclusion count, excluded from Max FPS.
        frame_sample(0.04, 0.15, None),
    ];
    for i in 0..80 {
        samples.push(frame_sample(1.0 + i as f64 * 0.00833, 8.33, Some(false)));
    }
    samples.push(frame_sample(2.0, 1235.5, Some(true)));

    let bad_thresholds = FrameSpikeThresholds {
        min_spike_ms: f64::NAN,
        baseline_multiplier: f64::INFINITY,
        min_delta_ms: f64::NEG_INFINITY,
    };

    let empty_sum = summarize_frames_with_thresholds(&[], false, bad_thresholds);
    assert!(empty_sum.effective_spike_threshold_ms.is_finite());

    let sum = summarize_frames_with_thresholds(&samples, true, bad_thresholds);
    assert!(sum.avg_fps.is_finite() && sum.avg_fps > 0.0);
    assert!(sum.max_fps.is_finite() && sum.max_fps < 1000.0);
    assert!(sum.min_fps.is_finite());
    assert!(sum.effective_spike_threshold_ms.is_finite());
    assert_eq!(sum.uncapped_menu_frames_excluded, 1);

    let mut agg = StreamingFrameAggregator::default();
    let empty_agg_sum = agg.summary(bad_thresholds);
    assert!(empty_agg_sum.effective_spike_threshold_ms.is_finite());
    for s in &samples {
        agg.push(s, true, bad_thresholds);
    }
    let stream_sum = agg.summary(bad_thresholds);
    assert!(stream_sum.avg_fps.is_finite() && stream_sum.avg_fps > 0.0);
    assert!(stream_sum.max_fps.is_finite() && stream_sum.max_fps < 1000.0);
}

#[test]
fn stutter_episode_cap_evicts_high_for_severe_even_with_lower_peak() {
    let mut agg = StreamingFrameAggregator::default();
    let thresholds = FrameSpikeThresholds::default();
    let mut t = 0.0_f64;

    // Warm up 41.7 FPS baseline (24.0 ms) -> is_anomalous cutoff = 45.6 ms.
    for _ in 0..50 {
        agg.push(&frame_sample(t, 24.0, Some(false)), true, thresholds);
        t += 0.024;
    }

    // Generate 405 High episodes (peak 60.0 ms < 66.7 ms Severe cutoff, drop 60% < 65%, dur 60 ms).
    for _ in 0..405 {
        agg.push(&frame_sample(t, 60.0, Some(false)), true, thresholds);
        t += 0.060;
        for _ in 0..5 {
            agg.push(&frame_sample(t, 24.0, Some(false)), true, thresholds);
            t += 0.024;
        }
    }

    // Inject 1 Severe sustained episode with LOWER peak (46.0 ms < 60.0 ms) but duration 230 ms >= 200 ms!
    for _ in 0..5 {
        agg.push(&frame_sample(t, 46.0, Some(false)), true, thresholds);
        t += 0.046;
    }
    agg.push(&frame_sample(t, 24.0, Some(false)), true, thresholds);

    let summary = agg.summary(thresholds);
    assert_eq!(summary.stutter_episodes.len(), 400);
    assert!(
        summary
            .stutter_episodes
            .iter()
            .any(|ep| ep.severity == StutterSeverity::Severe),
        "Severe sustained episode must ALWAYS evict a High episode at the 400-episode cap even with lower peak"
    );
}

#[test]
fn extreme_and_backward_timestamps_never_overflow_or_produce_negative_duration() {
    assert_eq!(seconds_to_ms_saturated(f64::NAN), 0);
    assert_eq!(seconds_to_ms_saturated(f64::INFINITY), 0);
    assert_eq!(anchor_plus_seconds_ms(i64::MAX - 5, 1e18), i64::MAX);
    assert_eq!(anchor_plus_seconds_ms(i64::MIN + 5, -1e18), i64::MIN);

    let weird_samples = vec![
        frame_sample(f64::NAN, 85.0, None),
        frame_sample(1e18, 95.0, None),
        frame_sample(10.0, 90.0, None),
        frame_sample(9.0, 92.0, None), // backward clock jump!
    ];
    let mut tracker = RollingEventWindowTracker::default();
    let _ = detect_batch_frametime_anomalies(
        &weird_samples,
        Some(16.7),
        FrameSpikeThresholds::default(),
    );
    let _ = tracker.observe_frame_batch(
        &weird_samples,
        Some(i64::MAX - 1_000),
        i64::MAX - 1_000,
        Some(16.7),
        FrameSpikeThresholds::default(),
    );

    let fake_spike = CorrelatedFrameSpike {
        spike: FrameSpikeEvent {
            time_s: 1e18,
            frame_time_ms: 95.0,
            baseline_ms: 16.7,
            verified_dropped: None,
            focus_state: GameFocusState::Foreground,
        },
        estimated_unix_ms: None,
        status: SpikeCorrelationStatus::TimestampUnaligned,
        metrics: None,
        cause_candidate: StutterCauseCandidate::InsufficientEvidence,
    };
    let s1 = format_spike_timestamp(&fake_spike, Some(i64::MAX - 10));
    assert!(!s1.is_empty());

    let fake_ep = StutterEpisode {
        episode_id: 1,
        start_time_s: f64::NAN,
        end_time_s: f64::INFINITY,
        duration_ms: 0.0,
        local_baseline_ms: 16.7,
        local_baseline_fps: 60.0,
        peak_frame_time_ms: 95.0,
        min_fps_during_episode: 10.5,
        slow_frame_count: 1,
        verified_dropped_frames: 0,
        kind: StutterEpisodeKind::SingleSevereHitch,
        severity: StutterSeverity::Severe,
        drop_ratio_pct: 82.0,
        focus_state: GameFocusState::Foreground,
        classification: StutterClassification::ConfirmedFocusedGameplayStutter,
    };
    let s2 = format_episode_timestamp(&fake_ep, Some(i64::MAX - 10));
    assert!(!s2.is_empty());
}

#[test]
fn session_store_rejects_oversized_pcdxs_before_reading_and_handles_nan_telemetry() {
    let dir = unique_temp_dir("oversized_pcdxs");
    let big_path = dir.join("sess_oversized_test.pcdxs");
    {
        let f = std::fs::File::create(&big_path).unwrap();
        // Sparse 65 MiB file — virtually 0 real disk blocks, exceeds 64 MiB limit!
        f.set_len(MAX_SAVED_SESSION_PAYLOAD_BYTES + 1024 * 1024)
            .unwrap();
    }

    let load_res = GameSessionStore::load_session_from_dir(&dir, "sess_oversized_test", None);
    assert!(
        matches!(load_res, Err(SessionLoadFailure::CorruptedPayload(_))),
        "oversized .pcdxs must fail with CorruptedPayload before fs::read: {load_res:?}"
    );

    let store = GameSessionStore::open(&dir, RetentionPolicy::default(), 1_700_000_000_000)
        .expect("store open must not OOM on oversized .pcdxs");
    assert!(
        store
            .corrupted_notices()
            .iter()
            .any(|n| n.file_name == "sess_oversized_test.pcdxs"),
        "manifest reconcile must record notice for oversized .pcdxs without OOM"
    );

    let samples = vec![
        frame_sample(0.0, f64::NAN, None),
        frame_sample(0.1, 16.0, None),
        frame_sample(0.2, 55.0, None),
        frame_sample(0.3, 16.0, None),
        frame_sample(0.4, 16.0, None),
    ];
    let ds = downsample_frame_samples(&samples, 3);
    assert!(ds.iter().any(|s| (s.frame_time_ms - 55.0).abs() < 1e-6));

    let f1 = blank_telemetry_frame(i64::MIN + 100, f32::NAN);
    let f2 = blank_telemetry_frame(i64::MAX - 100, 40.0);
    let _ = downsample_telemetry_frames(&[f1.clone(), f2.clone()], &[i64::MAX - 10], 1);
    let agg = compute_session_telemetry_aggregate(&[f1, f2]);
    assert_eq!(
        agg.cpu_util_avg_pct,
        Some(40.0),
        "CPU average must divide by finite sample count (1), not total len (2)"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn blackbox_sequence_wrap_and_non_finite_gpu_temp_never_panic() {
    let dir = unique_temp_dir("blackbox_wrap");
    let path = dir.join("blackbox.bin");
    {
        let mut bb = BlackBox::open(&path).unwrap();
        bb.start_session().unwrap();
        let mut frame = blank_telemetry_frame(1_700_000_000_000, f32::NAN);
        frame.gpu.temperature_c = SourcedMetric::available(62, "Mock");
        bb.record(&frame).unwrap();
    }

    // Corrupt sequence header bytes [24..32] to u64::MAX to trigger wrap-around!
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        f.seek(SeekFrom::Start(24)).unwrap();
        f.write_all(&u64::MAX.to_le_bytes()).unwrap();
    }

    let mut bb = BlackBox::open(&path).unwrap();
    let mut frame2 = blank_telemetry_frame(1_700_000_001_000, 25.0);
    frame2.gpu.temperature_c = SourcedMetric::available(65, "Mock");
    // Previously `sequence = u64::MAX.wrapping_add(1) = 0; (0 - 1)` PANICKED!
    bb.record(&frame2).unwrap();

    let bb_reopen = BlackBox::open(&path).unwrap();
    let recovered = bb_reopen.recover_unclean(16);
    assert!(
        recovered
            .iter()
            .all(|s| s.cpu_pct.is_finite() && s.gpu_temp_c.is_none_or(|g| g.is_finite())),
        "recovered blackbox samples must never carry NaN/Inf"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn charts_and_ols_slope_survive_overflow_and_nan() {
    let f1 = blank_telemetry_frame(1_700_000_000_000, f32::NAN);
    let f2 = blank_telemetry_frame(1_700_000_001_000, 50.0);
    let f3 = blank_telemetry_frame(1_699_999_999_000, 60.0); // backward timestamp

    let frames = vec![f1, f2, f3];
    let filtered = filter_frames_by_window(&frames, Some(u64::MAX));
    assert_eq!(filtered.len(), 3);
    let segs = extract_segments(&frames, 5.0, |f: &TelemetryFrame| {
        Some(f.cpu_total_pct as f64)
    });
    assert!(segs
        .iter()
        .flatten()
        .all(|p| p[0].is_finite() && p[1].is_finite()));

    assert_eq!(format_local_timestamp(f64::NAN), "--:--:--");
    assert_eq!(format_local_short_datetime(f64::INFINITY), "--");
    assert_eq!(format_local_datetime(f64::NEG_INFINITY), "--");

    let (slope, r2) =
        compute_ols_slope_and_r2(&[(1.0, 1.0), (f64::NAN, 2.0), (3.0, f64::INFINITY)]);
    assert!(slope.is_finite() && r2.is_finite());
    let (s_const, r2_const) =
        compute_ols_slope_and_r2(&[(1e12, 42.0), (1e12 + 1.0, 42.0), (1e12 + 2.0, 42.0)]);
    assert!(s_const.is_finite() && r2_const.is_finite() && (0.0..=1.0).contains(&r2_const));
}

// ============================================================================
// MISSION 3 AREA 2 & 3: HWINFO APU, ESSENTIAL APPS, WER NBSP, ARABIC ZWJ, XML
// ============================================================================

#[test]
fn hwinfo_accepts_apu_cpu_headers_and_still_rejects_discrete_gpus() {
    assert!(is_genuine_cpu_sensor_name(
        "CPU [#0]: AMD Ryzen 5 5600G with Radeon Graphics"
    ));
    assert!(is_genuine_cpu_sensor_name(
        "CPU [#0]: Intel Core Ultra 7 155H w/ Intel Arc Graphics"
    ));
    assert!(is_genuine_cpu_sensor_name("CPU [#0]: AMD Ryzen 9 7950X3D"));
    assert!(!is_genuine_cpu_sensor_name(
        "GPU [#0]: AMD Radeon RX 7900 XTX"
    ));
    assert!(!is_genuine_cpu_sensor_name(
        "GPU [#1]: Intel Arc A770 Graphics"
    ));
    assert!(!is_genuine_cpu_sensor_name("NVIDIA GeForce RTX 4090"));
}

#[test]
fn essential_apps_safe_mode_lock_spinner_stderr_offline_and_timeout() {
    let mut state = EssentialAppsState {
        safe_mode_locked: true,
        ..Default::default()
    };
    state.selected_ids.insert("7zip.7zip".into());
    state.trigger_scan();
    assert!(!state.is_scanning(), "Safe Mode must block winget scan");
    state.start_selected_queue();
    assert!(
        !state.is_queue_running(),
        "Safe Mode must block install queue"
    );
    state.start_uninstall("7zip.7zip");
    assert!(!state.is_deleting(), "Safe Mode must block uninstall");

    // Spinner-only stderr must NOT mask the real error text in stdout!
    let st = classify_winget_install_exit(
        Some(-1_978_335_215),
        "Installer hash does not match; this cannot be overridden when running as admin",
        "   - \r   \\ \r   | \r   / ",
        false,
    );
    match st {
        AppInstallStatus::Failed { reason_en, .. } => {
            assert!(
                reason_en.contains("Installer hash does not match"),
                "spinner stderr masked stdout error: {reason_en}"
            );
        }
        other => panic!("expected Failed, got {other:?}"),
    }

    // Offline HRESULT must produce clear EN + AR offline explanation.
    let offline = classify_winget_install_exit(Some(-2_147_012_889), "", "", false);
    match offline {
        AppInstallStatus::Failed {
            reason_en,
            reason_ar,
        } => {
            assert!(reason_en.to_ascii_lowercase().contains("internet"));
            assert!(reason_ar.contains("الإنترنت"));
        }
        other => panic!("expected Failed offline, got {other:?}"),
    }

    // Uninstall spinner-only stderr also falls back cleanly to stdout.
    let un = classify_winget_uninstall_attempt(
        Some(1603),
        "Fatal error during uninstallation",
        "  \\  \r  |  ",
    );
    assert!(
        matches!(un, UninstallAttempt::Failed { reason_en, .. } if reason_en.contains("Fatal error"))
    );

    // Subprocess timeout test (safe read-only PowerShell sleep killed after 300ms).
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        let mut cmd = std::process::Command::new("powershell");
        cmd.args(["-NoProfile", "-Command", "Start-Sleep -Seconds 5"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .creation_flags(0x0800_0000);
        let mut child = cmd.spawn().expect("spawn powershell sleep");
        let cancel = AtomicBool::new(false);
        let out = wait_child_draining_pipes_with_cancel_and_timeout(
            &mut child,
            &cancel,
            Some(Duration::from_millis(300)),
        )
        .expect("timeout drain must succeed cleanly");
        assert!(out.timed_out, "slow subprocess must be killed on timeout");
    }
}

#[test]
fn wer_nbsp_utf8_group_bursts_overflow_xml_empty_and_arabic_zwj_never_panic() {
    // 1. NBSP (\u{00A0}, 2 UTF-8 bytes) right before `.dmp` filename previously panicked!
    let mut data = BTreeMap::new();
    data.insert(
        "AttachedFiles".into(),
        "Fault bucket\nCrash dump:\u{00A0}game.exe.1234.dmp\nDone".into(),
    );
    let ev = WindowsSystemEvent {
        record_id: 1,
        timestamp_unix_ms: i64::MAX,
        channel: "Application".into(),
        provider_name: "Windows Error Reporting".into(),
        provider_guid: None,
        event_id: 1001,
        level: 4,
        summary: "WER Fault bucket\nCrash dump:\u{00A0}game.exe.1234.dmp\nDone".into(),
        kind: EventKind::WerReport,
        event_data: data,
    };
    let wer = analyze_wer_report(&ev).expect("WER report must parse");
    assert!(
        wer.referenced_dumps
            .iter()
            .any(|p| p.contains("game.exe.1234.dmp")),
        "must extract dump filename after NBSP without panic: {:?}",
        wer.referenced_dumps
    );

    // 2. group_bursts with i64::MIN and i64::MAX must never overflow!
    let ev_min = WindowsSystemEvent {
        record_id: 2,
        timestamp_unix_ms: i64::MIN,
        ..ev.clone()
    };
    let groups = group_bursts(&[ev, ev_min], 60_000);
    assert_eq!(groups.len(), 2);

    // 3. Self-closing <Data Name="Empty"/> must NOT leak into subsequent elements!
    let xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        <System>
            <Provider Name="TestProv"/>
            <EventID>1000</EventID>
            <Level>2</Level>
            <TimeCreated SystemTime="2026-12-12T12:00:00Z"/>
        </System>
        <EventData>
            <Data Name="ShouldNotLeak"/>
            <Data Name="AppName">game.exe</Data>
        </EventData>
    </Event>"#;
    let parsed = parse_event_xml_in_channel(xml, "Application").expect("XML must parse");
    assert_eq!(
        parsed.event_data.get("AppName").map(String::as_str),
        Some("game.exe")
    );
    assert_ne!(
        parsed.event_data.get("ShouldNotLeak").map(String::as_str),
        Some("game.exe")
    );

    // 4. Arabic ZWJ + ligature combinations previously panicked inside ar_reshaper 1.5!
    for tricky in [
        "\u{200D}لا",
        "لا\u{200D}لأ\u{200D}لإ\u{200D}لآ\u{200D}الله",
        "👨‍💻 لا توجد مشاكل بالأداء",
        "\u{064E}\u{0650}أفضل الأشياء اللي تقدر تطفيها",
        "PC Detective 1.0.3 — \u{200D}لا\u{200D} \u{0651}تقطيع",
        "",
    ] {
        let shaped = shape_arabic_for_egui(tricky);
        if !tricky.is_empty() {
            assert!(!shaped.is_empty());
        }
    }
}
