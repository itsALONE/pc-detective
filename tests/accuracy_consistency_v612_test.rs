mod common;

use common::IsolatedDataDirGuard;
use pc_detective_x::app::PcDetectiveApp;
use pc_detective_x::collectors::{
    GpuTelemetry, ProcessLeakAssessment, ProcessTelemetry, SelfResourceMetrics, TelemetryFrame,
    TrackedGameIdentity,
};
use pc_detective_x::diagnostics::game_perf::{
    correlate_episodes_with_telemetry, correlate_spikes_with_telemetry,
    diagnose_game_session_with_meta, filter_focused_gameplay_samples,
    filter_gameplay_segment_samples_with_duration, summarize_frames_with_thresholds, AnalysisScope,
    FocusTimeline, FrameSample, FrameSpikeThresholds, GameFocusState, GameSession,
    GameplaySegmentWindow, LiveCaptureState, StreamingFrameAggregator,
};
use pc_detective_x::reports::export_game_performance_report_scoped;
use pc_detective_x::settings::{AppSettings, Language, UiViewMode};
use pc_detective_x::storage::game_sessions::{
    build_summary_for_record, build_summary_for_record_with_mode, compare_saved_sessions,
    make_session_id, ComparisonScopeMode, GameSessionStore, RetentionPolicy, SavedDataOrigin,
    SavedGameSessionRecord, SavedSessionDetailLevel, SavedSessionStatus, SessionTriggerKind,
    CURRENT_SUMMARY_METRIC_REVISION, GAME_SESSION_SCHEMA_VERSION,
};
use pc_detective_x::storage::TelemetryStore;
use pc_detective_x::ui::i18n::shape_arabic_for_egui;
use pc_detective_x::ui::screens_game::GameSubPage;
use pc_detective_x::ui::{configure_workstation_theme_and_fonts, ScreenTab};
use pc_detective_x::windows::{SensorAvailability, SourcedMetric, SystemMemoryDetails};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let unique = format!(
            "pcdx_v612_{prefix}_{}_{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        let path = std::env::temp_dir().join(unique);
        let _ = fs::create_dir_all(&path);
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn strip_isolates(s: &str) -> String {
    s.chars()
        .filter(|&c| {
            c != '\u{2066}'
                && c != '\u{2067}'
                && c != '\u{2068}'
                && c != '\u{2069}'
                && c != '\u{200E}'
                && c != '\u{200F}'
        })
        .collect()
}

fn contains_unshaped_nominal_arabic_run(rendered: &str) -> bool {
    let mut run_len = 0usize;
    for ch in rendered.chars() {
        let code = ch as u32;
        if (0x0621..=0x064A).contains(&code) {
            run_len += 1;
            if run_len >= 2 {
                return true;
            }
        } else {
            run_len = 0;
        }
    }
    false
}

fn render_and_collect_text(app: &mut PcDetectiveApp, lang: Language, w: f32, h: f32) -> String {
    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);
    let raw_input = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(w, h),
        )),
        ..Default::default()
    };
    let out = ctx.run(raw_input, |ctx| app.render_ui_frame_for_test(ctx));
    let text = strip_isolates(
        &out.shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::epaint::Shape::Text(t) => Some(t.galley.text()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n"),
    );
    if lang == Language::Arabic {
        assert!(
            !contains_unshaped_nominal_arabic_run(&text),
            "Detected unshaped Arabic text in rendered frame on {:?}",
            app.active_tab_for_test()
        );
    }
    text
}

fn make_frame_sample(t_s: f64, ft_ms: f64, app: &str, focus: GameFocusState) -> FrameSample {
    FrameSample {
        time_s: t_s,
        frame_time_ms: ft_ms,
        fps: if ft_ms > 0.0 { 1000.0 / ft_ms } else { 0.0 },
        display_latency_ms: None,
        gpu_active_ms: None,
        dropped: Some(false),
        application: app.to_owned(),
        process_id: Some(4242),
        present_mode: Some("Hardware: Independent Flip".to_owned()),
        swap_chain_address: Some("0xABCD".to_owned()),
        displayed_time_ms: Some(ft_ms),
        focus_state: focus,
    }
}

fn make_telemetry_frame(
    identity: &TrackedGameIdentity,
    ts_ms: i64,
    cpu_pct: f32,
    gpu_util: Option<u32>,
    gpu_temp: Option<u32>,
    cpu_temp: Option<f32>,
    vram_used_mb: Option<u64>,
) -> TelemetryFrame {
    let top_processes = if identity.pid > 0 {
        vec![ProcessTelemetry {
            pid: identity.pid,
            name: identity.name.clone(),
            exe_path: identity.exe_path.clone(),
            start_time_secs: identity.start_time_secs,
            cpu_pct: 32.0,
            working_set_mb: 4_800,
            private_bytes_mb: SourcedMetric::available(5_100, "Win32"),
            disk_read_kbps: 200,
            disk_write_kbps: 20,
            growth_rate_mb_per_min: 0.0,
            r_squared: 0.0,
            sample_count: 4,
            observation_duration_mins: 0.2,
            leak_assessment: ProcessLeakAssessment::Stable,
        }]
    } else {
        Vec::new()
    };

    TelemetryFrame {
        timestamp_unix_ms: ts_ms,
        uptime_secs: (ts_ms / 1000).max(1) as u64,
        cpu_total_pct: cpu_pct,
        cpu_per_core_pct: vec![cpu_pct; 8],
        cpu_frequency_mhz: 4800,
        cpu_temp_c: match cpu_temp {
            Some(v) => SourcedMetric::available(v, "LHM"),
            None => SourcedMetric::unavailable(SensorAvailability::KernelDriverRequired, "N/A"),
        },
        memory: SystemMemoryDetails {
            total_physical_mb: 32_768,
            available_physical_mb: 12_000,
            in_use_physical_mb: 20_768,
            commit_total_mb: SourcedMetric::available(22_000, "Win32"),
            commit_limit_mb: SourcedMetric::available(36_000, "Win32"),
            standby_cached_mb: SourcedMetric::available(2_048, "Win32"),
            page_faults_per_sec: SourcedMetric::unavailable(
                SensorAvailability::UnsupportedByHardware,
                "N/A",
            ),
        },
        gpu: GpuTelemetry {
            model_name: "Test RTX GPU".to_owned(),
            utilization_pct: match gpu_util {
                Some(v) => SourcedMetric::available(v, "NVML"),
                None => {
                    SourcedMetric::unavailable(SensorAvailability::UnsupportedByHardware, "N/A")
                }
            },
            temperature_c: match gpu_temp {
                Some(v) => SourcedMetric::available(v, "NVML"),
                None => {
                    SourcedMetric::unavailable(SensorAvailability::UnsupportedByHardware, "N/A")
                }
            },
            vram_used_mb: match vram_used_mb {
                Some(v) => SourcedMetric::available(v, "DXGI"),
                None => {
                    SourcedMetric::unavailable(SensorAvailability::UnsupportedByHardware, "N/A")
                }
            },
            vram_total_mb: match vram_used_mb {
                Some(_) => SourcedMetric::available(12_288, "DXGI"),
                None => {
                    SourcedMetric::unavailable(SensorAvailability::UnsupportedByHardware, "N/A")
                }
            },
            dxgi_process_vram_mb: SourcedMetric::unavailable(
                SensorAvailability::UnsupportedByHardware,
                "N/A",
            ),
            power_draw_w: SourcedMetric::available(240.0, "NVML"),
            core_clock_mhz: SourcedMetric::available(2610, "NVML"),
        },
        disk_total_read_mbps: 1.5,
        disk_total_write_mbps: 0.4,
        top_processes,
        storage_health: Vec::new(),
        self_overhead: SelfResourceMetrics {
            app_cpu_pct: 0.2,
            app_working_set_mb: 64.0,
            app_private_mb: 50.0,
            db_size_kb: 128,
            db_writes_total: 10,
            collection_duration_us: 350,
            blackbox_records_total: 10,
            blackbox_session_records: 10,
            blackbox_session_start_ms: ts_ms - 5_000,
            blackbox_last_sample_ms: ts_ms,
        },
    }
}

/// Builds 30,000 focused frames matching the exact Overwatch bug signature:
/// - Avg FPS = 451.3
/// - P99 threshold inverse (`low_1_pct_fps`, previously shown on Saved Sessions) = 250.5
/// - Canonical slowest-1% tail mean (`tail_1_pct_avg_fps`, Open Session & unified views) = 119.6
/// - Worst Frame = 1204.5 ms
fn build_overwatch_signature_samples() -> Vec<FrameSample> {
    let n = 30_000usize;
    let ft_p99 = 1000.0 / 250.5_f64;
    let worst_ms = 1204.5_f64;
    let tail_total_target = 300.0 * 1000.0 / 119.6_f64;
    let slow_cluster_each = (tail_total_target - worst_ms - 269.0 * ft_p99) / 30.0;
    let full_total_target = (n as f64) * 1000.0 / 451.3_f64;
    let fast_each = (full_total_target - tail_total_target - ft_p99) / 29_699.0;

    let mut samples = Vec::with_capacity(n);
    let mut t_s = 0.0_f64;
    for i in 0..n {
        let ft = if i == 15_000 {
            worst_ms
        } else if (15_001..15_031).contains(&i) {
            slow_cluster_each
        } else if (15_031..15_301).contains(&i) {
            ft_p99
        } else {
            fast_each
        };
        samples.push(make_frame_sample(
            t_s,
            ft,
            "Overwatch.exe",
            GameFocusState::Foreground,
        ));
        t_s += ft / 1000.0;
    }
    samples
}

#[test]
fn v612_reproduces_overwatch_1pct_low_bug_and_unifies_all_views() {
    let _iso = IsolatedDataDirGuard::new("v612_overwatch");
    let dir = TempTestDir::new("overwatch_repro");
    let now_ms = 1_772_000_000_000_i64;
    let started_ms = now_ms - 120_000;
    let identity = TrackedGameIdentity {
        pid: 4242,
        start_time_secs: 1_771_999_800,
        name: "Overwatch.exe".to_owned(),
        exe_path: r"C:\Games\Overwatch\_retail_\Overwatch.exe".to_owned(),
    };

    let samples = build_overwatch_signature_samples();
    let thresholds = FrameSpikeThresholds::default();
    let full_sum = summarize_frames_with_thresholds(&samples, true, thresholds);
    let filtered = filter_focused_gameplay_samples(&samples, None, None);
    let focused_sum = summarize_frames_with_thresholds(&filtered.kept_samples, true, thresholds);

    assert_eq!(format!("{:.1}", focused_sum.avg_fps), "451.3");
    assert_eq!(format!("{:.1}", focused_sum.worst_frame_time_ms), "1204.5");
    assert_eq!(
        format!("{:.1}", focused_sum.p99_threshold_fps().unwrap()),
        "250.5",
        "Legacy 1000/P99 definition produced 250.5"
    );
    assert_eq!(
        format!("{:.1}", focused_sum.canonical_1_pct_low_fps().unwrap()),
        "119.6",
        "Unified canonical 1% Low (slowest 1% tail average) produces 119.6"
    );

    let mut session = GameSession::start(identity.clone(), started_ms);
    session.ended_at_unix_ms = Some(started_ms + 66_475);
    session.is_active = false;

    let frames = vec![
        make_telemetry_frame(
            &identity,
            started_ms,
            34.0,
            Some(88),
            Some(67),
            None,
            Some(4200),
        ),
        make_telemetry_frame(
            &identity,
            started_ms + 33_000,
            45.0,
            Some(92),
            Some(70),
            None,
            Some(4600),
        ),
        make_telemetry_frame(
            &identity,
            started_ms + 66_000,
            38.0,
            Some(85),
            Some(68),
            None,
            Some(4400),
        ),
    ];
    let diagnosis = diagnose_game_session_with_meta(&session, &frames, &[], None);
    let corr_eps = correlate_episodes_with_telemetry(
        &focused_sum.stutter_episodes,
        &frames,
        Some(started_ms),
        &identity,
    );
    let corr_sp =
        correlate_spikes_with_telemetry(&focused_sum.spikes, &frames, Some(started_ms), &identity);

    let session_id = make_session_id(&identity, started_ms, 1);
    let mut focus_timeline = FocusTimeline::new_for_identity(identity, 2.0);
    focus_timeline.set_capture_anchor_unix_ms(started_ms);
    focus_timeline.record_relative_transition(0.0, GameFocusState::Foreground, Some(4242));

    let summary = build_summary_for_record(
        session_id.clone(),
        &session,
        SavedSessionStatus::Completed,
        false,
        None,
        started_ms + 66_475,
        "Live PresentMon 2.6.0 (Overwatch.exe)".to_owned(),
        SavedDataOrigin::LivePresentMon,
        Some(&full_sum),
        Some(&focused_sum),
        None,
        true,
        &frames,
        &diagnosis,
        Vec::new(),
    );

    assert_eq!(
        format!("{:.1}", summary.canonical_1_pct_low_fps().unwrap()),
        "119.6"
    );
    assert_eq!(format!("{:.1}", summary.avg_fps.unwrap()), "451.3");
    assert_eq!(
        format!("{:.1}", summary.worst_frame_time_ms.unwrap()),
        "1204.5"
    );
    assert_eq!(
        format!("{:.1}", summary.p99_threshold_fps.unwrap()),
        "250.5"
    );
    assert_eq!(
        summary.summary_metric_revision,
        CURRENT_SUMMARY_METRIC_REVISION
    );

    let record = SavedGameSessionRecord {
        schema_version: GAME_SESSION_SCHEMA_VERSION,
        summary,
        session,
        focus_timeline,
        gameplay_segment: None,
        capture_anchor_unix_ms: Some(started_ms),
        full_summary: Some(full_sum),
        focused_summary: Some(focused_sum.clone()),
        gameplay_summary: None,
        plot_samples: samples[..600].to_vec(),
        correlated_episodes: corr_eps,
        correlated_spikes: corr_sp,
        telemetry_frames: frames,
        diagnosis,
        provider_info: None,
        methodology_notes: Vec::new(),
        preserved_event_windows: Vec::new(),
    };

    // Simulate pre-V6.12 legacy record (`summary_metric_revision == 0`, `low_1_pct_fps = 250.5`)
    let mut legacy_record = record.clone();
    legacy_record.summary.session_id = format!("{session_id}_legacy");
    legacy_record.summary.file_name = format!("{session_id}_legacy.pcdxs");
    legacy_record.summary.low_1_pct_fps = focused_sum.low_1_pct_fps;
    legacy_record.summary.low_0_1_pct_fps = focused_sum.low_0_1_pct_fps;
    legacy_record.summary.summary_metric_revision = 0;

    {
        let mut store =
            GameSessionStore::open(dir.path(), RetentionPolicy::default(), now_ms).unwrap();
        assert!(
            store
                .upsert_session(record, RetentionPolicy::default(), now_ms, None)
                .persisted
        );
        assert!(
            store
                .upsert_session(legacy_record, RetentionPolicy::default(), now_ms, None)
                .persisted
        );
    }

    let store2 =
        GameSessionStore::open(dir.path(), RetentionPolicy::default(), now_ms + 5_000).unwrap();
    let legacy_reconciled_sum = store2
        .list_summaries()
        .iter()
        .find(|s| s.session_id == format!("{session_id}_legacy"))
        .expect("legacy session listed");
    assert_eq!(
        format!(
            "{:.1}",
            legacy_reconciled_sum.canonical_1_pct_low_fps().unwrap()
        ),
        "119.6",
        "Legacy pre-V6.12 saved archive must reconcile to 119.6 on reopen"
    );

    let loaded = store2.load_session(&session_id).expect("load current");

    // 1. Compare Sessions uses 119.6 FPS identically
    let cmp = compare_saved_sessions(
        &loaded,
        &store2
            .load_session(&format!("{session_id}_legacy"))
            .expect("load legacy"),
        ComparisonScopeMode::Exact(AnalysisScope::FocusedGameplay),
        ComparisonScopeMode::Exact(AnalysisScope::FocusedGameplay),
    );
    assert!(cmp.scopes_compatible);
    let cmp_low1 = cmp.metrics.iter().find(|m| m.key == "low_1_pct").unwrap();
    assert_eq!(cmp_low1.value_a_display, "119.6 FPS");
    assert_eq!(cmp_low1.value_b_display, "119.6 FPS");
    let cmp_avg = cmp.metrics.iter().find(|m| m.key == "avg_fps").unwrap();
    assert_eq!(cmp_avg.value_a_display, "451.3 FPS");
    let cmp_worst = cmp.metrics.iter().find(|m| m.key == "worst_ft").unwrap();
    assert_eq!(cmp_worst.value_a_display, "1204.50 ms");

    // 2. Reports (JSON & HTML) match 451.3 / 119.6 / 1204.50 identically
    let json_p = dir.path().join("overwatch_report.json");
    let html_p = dir.path().join("overwatch_report.html");
    export_game_performance_report_scoped(
        &json_p,
        &html_p,
        Language::English,
        LiveCaptureState::Stopped,
        &loaded.summary.capture_source_label,
        Some(&loaded.session),
        loaded.full_summary.as_ref(),
        loaded.focused_summary.as_ref(),
        None,
        &loaded.correlated_spikes,
        &loaded.correlated_episodes,
        Some(&loaded.diagnosis),
        false,
    )
    .expect("export report");
    let html = fs::read_to_string(&html_p).unwrap();
    assert!(html.contains("451.3 FPS"));
    assert!(html.contains("1% Low: <strong>119.6 FPS</strong>"));
    assert!(html.contains("P99 Threshold: 250.5 FPS"));
    assert!(html.contains("Worst: 1204.50 ms"));

    // 3. Headless UI: Saved Sessions card AND Open Session show exact 451.3 FPS, 119.6 FPS, 1204.5 ms
    let db_dir = TempTestDir::new("overwatch_ui_db");
    let tstore = Arc::new(TelemetryStore::open(&db_dir.path().join("t.db")).unwrap());
    let mut app = PcDetectiveApp::new_headless_for_test(
        tstore,
        AppSettings {
            language: Language::English,
            view_mode: UiViewMode::Advanced,
            ..Default::default()
        },
        Vec::new(),
        Vec::new(),
        None,
        ScreenTab::GamePerformanceDetective,
    );
    *app.session_store_mut_for_test() =
        GameSessionStore::open(dir.path(), RetentionPolicy::default(), now_ms + 5_000).unwrap();
    app.game_detective_mut_for_test().active_subpage = GameSubPage::SessionHistory;
    let history_txt = render_and_collect_text(&mut app, Language::English, 1440.0, 960.0);
    assert!(history_txt.contains("451.3 FPS"));
    assert!(history_txt.contains("119.6 FPS"));
    assert!(history_txt.contains("1204.5 ms"));
    assert!(!history_txt.contains("250.5 FPS"));

    app.game_detective_mut_for_test()
        .open_saved_session_record(loaded);
    let open_fps_txt = render_and_collect_text(&mut app, Language::English, 1440.0, 960.0);
    assert!(open_fps_txt.contains("451.3 FPS"));
    assert!(open_fps_txt.contains("119.6 FPS"));
    assert!(open_fps_txt.contains("1204.5 ms"));

    app.game_detective_mut_for_test().active_subpage = GameSubPage::SessionSummaryAndReports;
    let open_rep_txt = render_and_collect_text(&mut app, Language::English, 1440.0, 960.0);
    assert!(open_rep_txt.contains("451.3 FPS"));
    assert!(open_rep_txt.contains("119.6"));
    assert!(open_rep_txt.contains("1204.5 ms"));
}

#[test]
fn v612_focused_vs_full_vs_manual_segment_and_streaming_parity() {
    let target = TrackedGameIdentity {
        pid: 7777,
        name: "TestShooter.exe".to_owned(),
        start_time_secs: 1_770_000_000,
        exe_path: r"C:\Games\TestShooter.exe".to_owned(),
    };
    let mut tl = FocusTimeline::new_for_identity(target, 1.5);
    tl.record_relative_transition(0.0, GameFocusState::Foreground, Some(7777));
    tl.record_relative_transition(6.0, GameFocusState::Background, Some(100));
    tl.record_relative_transition(11.0, GameFocusState::Foreground, Some(7777));

    let mut samples = Vec::new();
    let mut t = 0.0_f64;
    while t < 5.5 {
        samples.push(make_frame_sample(
            t,
            5.0,
            "TestShooter.exe",
            GameFocusState::Unknown,
        ));
        t += 0.005;
    }
    samples.push(make_frame_sample(
        6.05,
        380.0,
        "TestShooter.exe",
        GameFocusState::Unknown,
    ));
    t = 6.7;
    for i in 0..120 {
        let ft = if i == 60 { 450.0 } else { 33.33 };
        samples.push(make_frame_sample(
            t,
            ft,
            "TestShooter.exe",
            GameFocusState::Unknown,
        ));
        t += ft / 1000.0;
    }
    samples.push(make_frame_sample(
        11.1,
        210.0,
        "TestShooter.exe",
        GameFocusState::Unknown,
    ));
    t = 12.6;
    let mut injected = false;
    while t < 20.0 {
        let ft = if !injected && t >= 14.5 {
            injected = true;
            72.0
        } else {
            5.0
        };
        samples.push(make_frame_sample(
            t,
            ft,
            "TestShooter.exe",
            GameFocusState::Unknown,
        ));
        t += ft / 1000.0;
    }
    tl.annotate_samples(&mut samples);

    let full_sum =
        summarize_frames_with_thresholds(&samples, true, FrameSpikeThresholds::default());
    let foc_res = filter_focused_gameplay_samples(&samples, Some(&tl), None);
    let mut foc_sum = summarize_frames_with_thresholds(
        &foc_res.kept_samples,
        true,
        FrameSpikeThresholds::default(),
    );
    foc_sum.transition_frames_excluded = foc_res.transition_frames_excluded;
    foc_sum.excluded_transition_time_s = foc_res.excluded_transition_time_s;
    foc_sum.background_frames_excluded = foc_res.background_frames_excluded;
    foc_sum.excluded_background_time_s = foc_res.excluded_background_time_s;

    assert!(foc_res
        .kept_samples
        .iter()
        .all(|s| s.focus_state == GameFocusState::Foreground));
    assert!(foc_sum.background_frames_excluded >= 100);
    assert!(foc_sum.transition_frames_excluded >= 2);
    assert!(foc_sum.total_excluded_time_s() > 3.5);
    assert!(full_sum.worst_frame_time_ms >= 449.9);
    assert!((foc_sum.worst_frame_time_ms - 72.0).abs() < 1e-6);
    assert!(foc_sum.avg_fps > full_sum.avg_fps);

    // Manual Gameplay Segment over steady slice [15.5 .. 19.8]
    let seg = GameplaySegmentWindow {
        start_time_s: 15.5,
        end_time_s: Some(19.8),
        transition_cooldown_s: 1.5,
        active: false,
    };
    let (seg_kept, seg_tr, seg_tr_s) =
        filter_gameplay_segment_samples_with_duration(&samples, &seg);
    let mut seg_sum =
        summarize_frames_with_thresholds(&seg_kept, true, FrameSpikeThresholds::default());
    seg_sum.transition_frames_excluded = seg_tr;
    seg_sum.excluded_transition_time_s = seg_tr_s;

    assert!(seg_tr >= 250);
    assert!(seg_tr_s >= 1.4);
    assert!((seg_sum.worst_frame_time_ms - 5.0).abs() < 1e-6);
    assert!((seg_sum.avg_fps - 200.0).abs() < 0.5);
    assert_eq!(seg_sum.confirmed_focused_stutter_count, 0);

    // Zero / NaN defensive parity + Streaming vs Slice parity (>36,000 frames)
    let mut with_corrupt = samples.clone();
    with_corrupt.push(make_frame_sample(
        21.0,
        0.0,
        "TestShooter.exe",
        GameFocusState::Foreground,
    ));
    with_corrupt.push(make_frame_sample(
        21.1,
        f64::NAN,
        "TestShooter.exe",
        GameFocusState::Foreground,
    ));
    let slice_clean =
        summarize_frames_with_thresholds(&samples, true, FrameSpikeThresholds::default());
    let slice_corrupt =
        summarize_frames_with_thresholds(&with_corrupt, true, FrameSpikeThresholds::default());
    assert_eq!(slice_clean.frame_count, slice_corrupt.frame_count);
    assert!((slice_clean.avg_fps - slice_corrupt.avg_fps).abs() < 1e-9);
    assert!((slice_clean.p99_frame_time_ms - slice_corrupt.p99_frame_time_ms).abs() < 1e-9);

    let mut agg = StreamingFrameAggregator::new();
    let thresholds = FrameSpikeThresholds::default();
    let mut t_stream = 0.0;
    let mut large = Vec::with_capacity(40_000);
    for i in 0..40_000usize {
        let ft = if i == 22_000 {
            1204.5
        } else if i % 100 == 0 {
            18.5
        } else {
            4.2
        };
        let s = make_frame_sample(t_stream, ft, "Overwatch.exe", GameFocusState::Foreground);
        agg.push(&s, true, thresholds);
        large.push(s);
        t_stream += ft / 1000.0;
    }
    let stream_sum = agg.summary(thresholds);
    let exact_sum = summarize_frames_with_thresholds(&large, true, thresholds);
    assert_eq!(stream_sum.frame_count, exact_sum.frame_count);
    assert!((stream_sum.avg_fps - exact_sum.avg_fps).abs() < 0.05);
    assert!((stream_sum.worst_frame_time_ms - exact_sum.worst_frame_time_ms).abs() < 1e-6);
    assert!(
        (stream_sum.canonical_1_pct_low_fps().unwrap()
            - exact_sum.canonical_1_pct_low_fps().unwrap())
        .abs()
            < 1.0
    );
    assert!((stream_sum.p99_frame_time_ms - exact_sum.p99_frame_time_ms).abs() < 0.1);
}

#[test]
fn v612_restart_recovery_and_exit_finalization_keep_saved_and_open_identical() {
    let _iso = IsolatedDataDirGuard::new("v612_restart_finalize");
    let store_dir = TempTestDir::new("restart_finalize");
    let db_dir = TempTestDir::new("restart_finalize_db");
    let base_ms = 1_773_000_000_000_i64;
    let tstore = Arc::new(TelemetryStore::open(&db_dir.path().join("t.db")).unwrap());
    let settings = AppSettings {
        language: Language::Arabic,
        view_mode: UiViewMode::Advanced,
        presentmon_live_capture_enabled: true,
        ..Default::default()
    };

    let (mut app, frame_tx, _events_tx) = PcDetectiveApp::new_headless_with_channels_for_test(
        tstore,
        settings,
        Vec::new(),
        Vec::new(),
        None,
        ScreenTab::GamePerformanceDetective,
    );
    *app.session_store_mut_for_test() =
        GameSessionStore::open(store_dir.path(), RetentionPolicy::default(), base_ms).unwrap();

    let id = TrackedGameIdentity {
        pid: 8181,
        name: "Overwatch.exe".to_owned(),
        start_time_secs: 1_772_999_500,
        exe_path: r"C:\Games\Overwatch.exe".to_owned(),
    };
    {
        let gd = app.game_detective_mut_for_test();
        gd.active_session = Some(GameSession::start(id.clone(), base_ms));
        gd.live_capture_started_unix_ms = Some(base_ms);
        gd.focus_timeline.reset_for_identity(Some(id.clone()), 1.5);
        gd.focus_timeline.set_capture_anchor_unix_ms(base_ms);
        gd.focus_timeline
            .record_relative_transition(0.0, GameFocusState::Foreground, Some(8181));
        let thresholds = FrameSpikeThresholds::default();
        let mut t = 0.0;
        for i in 0..320 {
            let ft = if i == 250 { 195.0 } else { 4.0 };
            gd.live_frames.push_back(make_frame_sample(
                t,
                ft,
                "Overwatch.exe",
                GameFocusState::Foreground,
            ));
            t += ft / 1000.0;
        }
        gd.live_has_dropped_column = true;
        gd.recompute_live_summaries_now(thresholds, base_ms + 3_000);
        gd.needs_finalize_current = true;
    }

    frame_tx
        .send(make_telemetry_frame(
            &id,
            base_ms + 3_000,
            40.0,
            Some(90),
            Some(66),
            None,
            Some(4500),
        ))
        .unwrap();
    let _ = render_and_collect_text(&mut app, Language::Arabic, 1440.0, 900.0);

    let mut empty_id = id;
    empty_id.pid = 0;
    frame_tx
        .send(make_telemetry_frame(
            &empty_id,
            base_ms + 5_000,
            5.0,
            Some(5),
            Some(42),
            None,
            Some(600),
        ))
        .unwrap();
    frame_tx
        .send(make_telemetry_frame(
            &empty_id,
            base_ms + 6_000,
            5.0,
            Some(5),
            Some(42),
            None,
            Some(600),
        ))
        .unwrap();
    let _ = render_and_collect_text(&mut app, Language::Arabic, 1440.0, 900.0);

    let live_foc = app
        .game_detective_mut_for_test()
        .focused_summary_cache
        .clone()
        .expect("focused summary before restart");

    drop(app);
    let reopened_store = GameSessionStore::open(
        store_dir.path(),
        RetentionPolicy::default(),
        base_ms + 15_000,
    )
    .expect("reopen store");
    assert_eq!(reopened_store.list_summaries().len(), 1);
    let list_sum = &reopened_store.list_summaries()[0];
    let loaded = reopened_store
        .load_session(&list_sum.session_id)
        .expect("load session after restart");
    let open_foc = loaded.focused_summary.as_ref().unwrap();

    assert_eq!(list_sum.focused_frame_count, live_foc.frame_count);
    assert!((list_sum.avg_fps.unwrap() - live_foc.avg_fps).abs() < 1e-6);
    assert!(
        (list_sum.canonical_1_pct_low_fps().unwrap() - live_foc.canonical_1_pct_low_fps().unwrap())
            .abs()
            < 1e-6
    );
    assert!(
        (list_sum.canonical_1_pct_low_fps().unwrap() - open_foc.canonical_1_pct_low_fps().unwrap())
            .abs()
            < 1e-6
    );
    assert!((list_sum.worst_frame_time_ms.unwrap() - open_foc.worst_frame_time_ms).abs() < 1e-6);
}

#[test]
fn v612_compare_sessions_and_missing_partial_data_never_fabricates() {
    let _iso = IsolatedDataDirGuard::new("v612_partial_compare");
    let dir = TempTestDir::new("partial_and_compare");
    let now_ms = 1_774_000_000_000_i64;
    let id_a = TrackedGameIdentity {
        pid: 101,
        start_time_secs: 1000,
        name: "Overwatch.exe".to_owned(),
        exe_path: r"C:\Games\Overwatch.exe".to_owned(),
    };
    let id_b = TrackedGameIdentity {
        pid: 202,
        start_time_secs: 2000,
        name: "CyberGame.exe".to_owned(),
        exe_path: r"C:\Games\CyberGame.exe".to_owned(),
    };

    let mut sess_a = GameSession::start(id_a.clone(), now_ms - 180_000);
    sess_a.ended_at_unix_ms = Some(now_ms - 110_000);
    sess_a.is_active = false;
    let ov_samples = build_overwatch_signature_samples();
    let full_a =
        summarize_frames_with_thresholds(&ov_samples, true, FrameSpikeThresholds::default());
    let mut foc_a = full_a.clone();
    foc_a.background_frames_excluded = 120;
    foc_a.excluded_background_time_s = 4.0;
    foc_a.transition_frames_excluded = 25;
    foc_a.excluded_transition_time_s = 1.5;

    let frames_a = vec![make_telemetry_frame(
        &id_a,
        now_ms - 150_000,
        42.0,
        Some(91),
        Some(71),
        None,
        None,
    )];
    let diag_a = diagnose_game_session_with_meta(&sess_a, &frames_a, &[], None);
    let rec_a = SavedGameSessionRecord {
        schema_version: GAME_SESSION_SCHEMA_VERSION,
        summary: build_summary_for_record(
            "sess_a_1".into(),
            &sess_a,
            SavedSessionStatus::Completed,
            false,
            None,
            now_ms - 110_000,
            "PresentMon 2.6.0".into(),
            SavedDataOrigin::LivePresentMon,
            Some(&full_a),
            Some(&foc_a),
            None,
            true,
            &frames_a,
            &diag_a,
            Vec::new(),
        ),
        session: sess_a,
        focus_timeline: FocusTimeline::default(),
        gameplay_segment: None,
        capture_anchor_unix_ms: Some(now_ms - 180_000),
        full_summary: Some(full_a),
        focused_summary: Some(foc_a),
        gameplay_summary: None,
        plot_samples: Vec::new(),
        correlated_episodes: Vec::new(),
        correlated_spikes: Vec::new(),
        telemetry_frames: frames_a,
        diagnosis: diag_a,
        provider_info: None,
        methodology_notes: Vec::new(),
        preserved_event_windows: Vec::new(),
    };

    // Session B: 18 frames (<30 -> no 1% / 0.1% Low), missing GPU & CPU sensors
    let mut sess_b = GameSession::start(id_b.clone(), now_ms - 60_000);
    sess_b.ended_at_unix_ms = Some(now_ms - 59_800);
    sess_b.is_active = false;
    let short_samples: Vec<FrameSample> = (0..18)
        .map(|i| {
            make_frame_sample(
                i as f64 * 0.01,
                10.0,
                "CyberGame.exe",
                GameFocusState::Foreground,
            )
        })
        .collect();
    let full_b =
        summarize_frames_with_thresholds(&short_samples, false, FrameSpikeThresholds::default());
    assert!(full_b.canonical_1_pct_low_fps().is_none());
    assert!(full_b.canonical_0_1_pct_low_fps().is_none());

    let frames_b = vec![make_telemetry_frame(
        &id_b,
        now_ms - 60_000,
        28.0,
        None,
        None,
        None,
        None,
    )];
    let diag_b = diagnose_game_session_with_meta(&sess_b, &frames_b, &[], None);
    let mut sum_b = build_summary_for_record_with_mode(
        "sess_b_short".into(),
        &sess_b,
        SavedSessionStatus::Completed,
        false,
        None,
        now_ms - 59_800,
        "PresentMon 2.6.0".into(),
        SavedDataOrigin::LivePresentMon,
        Some(&full_b),
        Some(&full_b),
        None,
        false,
        &frames_b,
        None,
        &diag_b,
        Vec::new(),
        SavedSessionDetailLevel::LightweightSummary,
        SessionTriggerKind::SmartAutoNormal,
    );
    sum_b.pinned = false;

    let rec_b = SavedGameSessionRecord {
        schema_version: GAME_SESSION_SCHEMA_VERSION,
        summary: sum_b,
        session: sess_b,
        focus_timeline: FocusTimeline::default(),
        gameplay_segment: None,
        capture_anchor_unix_ms: Some(now_ms - 60_000),
        full_summary: Some(full_b.clone()),
        focused_summary: Some(full_b),
        gameplay_summary: None,
        plot_samples: Vec::new(),
        correlated_episodes: Vec::new(),
        correlated_spikes: Vec::new(),
        telemetry_frames: frames_b,
        diagnosis: diag_b,
        provider_info: None,
        methodology_notes: Vec::new(),
        preserved_event_windows: Vec::new(),
    };

    // Session C: Hardware-only session (0 FPS frames)
    let mut sess_c = GameSession::start(id_b, now_ms - 30_000);
    sess_c.ended_at_unix_ms = Some(now_ms - 10_000);
    sess_c.is_active = false;
    let diag_c = diagnose_game_session_with_meta(&sess_c, &rec_b.telemetry_frames, &[], None);
    let rec_c = SavedGameSessionRecord {
        schema_version: GAME_SESSION_SCHEMA_VERSION,
        summary: build_summary_for_record(
            "sess_c_hw".into(),
            &sess_c,
            SavedSessionStatus::Completed,
            false,
            None,
            now_ms - 10_000,
            "Hardware Telemetry Only".into(),
            SavedDataOrigin::HardwareTelemetryOnly,
            None,
            None,
            None,
            false,
            &rec_b.telemetry_frames,
            &diag_c,
            vec!["No FPS capture".into()],
        ),
        session: sess_c,
        focus_timeline: FocusTimeline::default(),
        gameplay_segment: None,
        capture_anchor_unix_ms: Some(now_ms - 30_000),
        full_summary: None,
        focused_summary: None,
        gameplay_summary: None,
        plot_samples: Vec::new(),
        correlated_episodes: Vec::new(),
        correlated_spikes: Vec::new(),
        telemetry_frames: rec_b.telemetry_frames.clone(),
        diagnosis: diag_c,
        provider_info: None,
        methodology_notes: Vec::new(),
        preserved_event_windows: Vec::new(),
    };

    let cmp_ab = compare_saved_sessions(
        &rec_a,
        &rec_b,
        ComparisonScopeMode::Exact(AnalysisScope::FocusedGameplay),
        ComparisonScopeMode::Exact(AnalysisScope::FocusedGameplay),
    );
    assert!(cmp_ab.scopes_compatible);
    assert!(!cmp_ab.fps_metrics_comparable);
    let low1_ab = cmp_ab
        .metrics
        .iter()
        .find(|m| m.key == "low_1_pct")
        .unwrap();
    assert_eq!(low1_ab.value_a_display, "119.6 FPS");
    assert_eq!(low1_ab.value_b_display, "N/A");
    assert!(!low1_ab.comparable);
    assert!(low1_ab.pct_delta.is_none());
    assert!(cmp_ab.metrics.iter().any(|m| m.key == "active_dur_s"));
    assert!(cmp_ab.metrics.iter().any(|m| m.key == "excluded_time_s"));

    let cmp_scope_diff = compare_saved_sessions(
        &rec_a,
        &rec_a,
        ComparisonScopeMode::Exact(AnalysisScope::FullSession),
        ComparisonScopeMode::Exact(AnalysisScope::FocusedGameplay),
    );
    assert!(!cmp_scope_diff.scopes_compatible);
    assert!(!cmp_scope_diff.fps_metrics_comparable);
    assert!(!cmp_scope_diff.warnings.is_empty());

    let cmp_ac = compare_saved_sessions(
        &rec_a,
        &rec_c,
        ComparisonScopeMode::AutoMatchBest,
        ComparisonScopeMode::AutoMatchBest,
    );
    assert!(!cmp_ac.scopes_compatible);
    assert!(cmp_ac
        .metrics
        .iter()
        .find(|m| m.key == "avg_fps")
        .is_some_and(|r| r.value_b_display == "N/A" && !r.comparable));

    {
        let mut store =
            GameSessionStore::open(dir.path(), RetentionPolicy::default(), now_ms).unwrap();
        assert!(
            store
                .upsert_session(rec_a, RetentionPolicy::default(), now_ms, None)
                .persisted
        );
        assert!(
            store
                .upsert_session(rec_b.clone(), RetentionPolicy::default(), now_ms, None)
                .persisted
        );
        assert!(
            store
                .upsert_session(rec_c.clone(), RetentionPolicy::default(), now_ms, None)
                .persisted
        );
        assert_eq!(store.list_summaries().len(), 3);
    }

    let db_dir = TempTestDir::new("partial_ui_db");
    let tstore = Arc::new(TelemetryStore::open(&db_dir.path().join("t.db")).unwrap());
    let mut app = PcDetectiveApp::new_headless_for_test(
        tstore,
        AppSettings {
            language: Language::Arabic,
            view_mode: UiViewMode::Simple,
            ..Default::default()
        },
        Vec::new(),
        Vec::new(),
        None,
        ScreenTab::GamePerformanceDetective,
    );
    *app.session_store_mut_for_test() =
        GameSessionStore::open(dir.path(), RetentionPolicy::default(), now_ms).unwrap();

    app.game_detective_mut_for_test().active_subpage = GameSubPage::SessionHistory;
    let ar_hist = render_and_collect_text(&mut app, Language::Arabic, 1440.0, 1200.0);
    assert!(ar_hist.contains("Overwatch.exe"));
    let shaped_focus_ar = strip_isolates(&shape_arabic_for_egui(
        AnalysisScope::FocusedGameplay.label(Language::Arabic),
    ));
    assert!(
        ar_hist.contains(&shaped_focus_ar)
            || ar_hist.contains(&strip_isolates(&shape_arabic_for_egui("اللعب النشط"))),
        "Arabic Saved Sessions card must show explicit scope badge"
    );

    app.game_detective_mut_for_test()
        .open_saved_session_record(rec_c);
    let _ = render_and_collect_text(&mut app, Language::Arabic, 1440.0, 900.0);

    app.game_detective_mut_for_test()
        .open_saved_session_record(rec_b);
    let _ = render_and_collect_text(&mut app, Language::Arabic, 1440.0, 900.0);
}
