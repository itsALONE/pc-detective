mod common;

use common::IsolatedDataDirGuard;
use egui::Color32;
use pc_detective_x::app::PcDetectiveApp;
use pc_detective_x::collectors::{
    GpuTelemetry, ProcessLeakAssessment, ProcessTelemetry, SelfResourceMetrics, TelemetryFrame,
    TrackedGameIdentity,
};
use pc_detective_x::diagnostics::game_perf::{
    build_plain_game_diagnosis, build_plain_system_health_diagnosis,
    correlate_episodes_with_telemetry, correlate_spikes_with_telemetry,
    diagnose_game_session_with_meta, filter_focused_gameplay_samples,
    summarize_frames_with_thresholds, AnalysisScope, FocusTimeline, FrameSample,
    FrameSpikeThresholds, FrameStatsSummary, GameDiagnosticInput, GameFocusState, GameSession,
    GameTelemetryAggregates, PlainDiagnosticVerdict,
};
use pc_detective_x::diagnostics::EvidenceStatus;
use pc_detective_x::settings::{AppSettings, Language, UiViewMode};
use pc_detective_x::storage::game_sessions::{
    build_summary_for_record, compare_saved_sessions, make_session_id, ComparisonDeltaTone,
    ComparisonScopeMode, GameSessionStore, RetentionPolicy, SavedDataOrigin,
    SavedGameSessionRecord, SavedSessionStatus, GAME_SESSION_SCHEMA_VERSION,
};
use pc_detective_x::storage::TelemetryStore;
use pc_detective_x::ui::i18n::shape_arabic_for_egui;
use pc_detective_x::ui::screens_game::GameSubPage;
use pc_detective_x::ui::theme::Palette;
use pc_detective_x::ui::{
    configure_workstation_theme_and_fonts, evaluate_gauge_metric, GaugeMetricKind, GaugeSeverity,
    MetricState, ScreenTab,
};
use pc_detective_x::windows::{
    HardwareInventory, SensorAvailability, SourcedMetric, SystemMemoryDetails,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let unique = format!(
            "pcdx_v613_{prefix}_{}_{}",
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
            !matches!(
                c,
                '\u{2066}' | '\u{2067}' | '\u{2068}' | '\u{2069}' | '\u{200E}' | '\u{200F}'
            )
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

#[allow(clippy::too_many_arguments)]
fn make_frame(
    ts_ms: i64,
    cpu_pct: f32,
    per_core: Vec<f32>,
    cpu_temp: Option<f32>,
    gpu_util: Option<u32>,
    gpu_temp: Option<u32>,
    ram_used_mb: u64,
    vram_used_mb: Option<u64>,
) -> TelemetryFrame {
    TelemetryFrame {
        timestamp_unix_ms: ts_ms,
        uptime_secs: 6400,
        cpu_total_pct: cpu_pct,
        cpu_per_core_pct: per_core,
        cpu_frequency_mhz: 5100,
        cpu_temp_c: match cpu_temp {
            Some(t) => SourcedMetric::available(t, "LHM"),
            None => {
                SourcedMetric::unavailable(SensorAvailability::KernelDriverRequired, "Unavailable")
            }
        },
        gpu: GpuTelemetry {
            model_name: "NVIDIA GeForce RTX 4080".to_owned(),
            utilization_pct: match gpu_util {
                Some(u) => SourcedMetric::available(u, "NVML"),
                None => SourcedMetric::unavailable(SensorAvailability::ApiUnavailable, "N/A"),
            },
            temperature_c: match gpu_temp {
                Some(t) => SourcedMetric::available(t, "NVML"),
                None => SourcedMetric::unavailable(SensorAvailability::ApiUnavailable, "N/A"),
            },
            vram_used_mb: match vram_used_mb {
                Some(v) => SourcedMetric::available(v, "DXGI"),
                None => SourcedMetric::unavailable(SensorAvailability::ApiUnavailable, "N/A"),
            },
            dxgi_process_vram_mb: SourcedMetric::unavailable(
                SensorAvailability::UnsupportedByHardware,
                "N/A",
            ),
            vram_total_mb: SourcedMetric::available(16384, "DXGI"),
            power_draw_w: SourcedMetric::available(240.0, "NVML"),
            core_clock_mhz: SourcedMetric::available(2715, "NVML"),
        },
        memory: SystemMemoryDetails {
            total_physical_mb: 32768,
            available_physical_mb: 32768_u64.saturating_sub(ram_used_mb),
            in_use_physical_mb: ram_used_mb,
            commit_total_mb: SourcedMetric::available(ram_used_mb + 1024, "Win32"),
            commit_limit_mb: SourcedMetric::available(40960, "Win32"),
            standby_cached_mb: SourcedMetric::available(2048, "Win32"),
            page_faults_per_sec: SourcedMetric::unavailable(
                SensorAvailability::UnsupportedByHardware,
                "N/A",
            ),
        },
        disk_total_read_mbps: 14.0,
        disk_total_write_mbps: 2.0,
        top_processes: vec![ProcessTelemetry {
            pid: 9001,
            name: "Overwatch.exe".to_owned(),
            start_time_secs: 1_760_000_000,
            exe_path: r"C:\Games\Overwatch\Overwatch.exe".to_owned(),
            cpu_pct: cpu_pct * 0.7,
            working_set_mb: 6800,
            private_bytes_mb: SourcedMetric::available(7400, "Win32"),
            disk_read_kbps: 1500,
            disk_write_kbps: 50,
            growth_rate_mb_per_min: 0.0,
            r_squared: 0.05,
            sample_count: 15,
            observation_duration_mins: 1.0,
            leak_assessment: ProcessLeakAssessment::Stable,
        }],
        storage_health: Vec::new(),
        self_overhead: SelfResourceMetrics {
            app_cpu_pct: 0.2,
            app_working_set_mb: 64.0,
            app_private_mb: 52.0,
            db_size_kb: 128,
            db_writes_total: 10,
            collection_duration_us: 320,
            blackbox_records_total: 10,
            blackbox_session_records: 10,
            blackbox_session_start_ms: ts_ms - 10_000,
            blackbox_last_sample_ms: ts_ms,
        },
    }
}

fn make_sample_frames(
    count: usize,
    base_ft_ms: f64,
    with_stutter: bool,
    with_background_drop: bool,
) -> Vec<FrameSample> {
    let mut out = Vec::with_capacity(count);
    let mut t_s = 0.0_f64;
    for i in 0..count {
        let is_bg = with_background_drop && i >= count / 2 && i < count / 2 + 24;
        let is_stut = with_stutter
            && !is_bg
            && ((80..84).contains(&i) || (160..164).contains(&i) || (240..244).contains(&i));
        let ft = if is_bg {
            42.0
        } else if is_stut {
            118.0
        } else {
            base_ft_ms + ((i % 4) as f64 - 1.5) * 0.2
        };
        out.push(FrameSample {
            time_s: t_s,
            frame_time_ms: ft,
            fps: 1000.0 / ft.max(0.1),
            display_latency_ms: None,
            gpu_active_ms: None,
            dropped: Some(is_stut),
            application: "Overwatch.exe".to_owned(),
            process_id: Some(9001),
            present_mode: None,
            swap_chain_address: Some("0x200".to_owned()),
            displayed_time_ms: Some(ft),
            focus_state: if is_bg {
                GameFocusState::Background
            } else {
                GameFocusState::Foreground
            },
        });
        t_s += ft / 1000.0;
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn make_synthetic_session(
    seq: u32,
    started_ms: i64,
    duration_s: f64,
    avg_fps: f64,
    low_1_pct_fps: f64,
    low_0_1_pct_fps: f64,
    confirmed_stutters: usize,
    gpu_util: u32,
    gpu_temp: u32,
    cpu_util: f32,
    ram_used_mb: u64,
    vram_used_mb: u64,
) -> SavedGameSessionRecord {
    let identity = TrackedGameIdentity {
        pid: 9001 + seq,
        start_time_secs: (started_ms / 1000).max(1) as u64,
        name: "Overwatch.exe".to_owned(),
        exe_path: r"C:\Games\Overwatch\Overwatch.exe".to_owned(),
    };
    let dur_ms = (duration_s * 1000.0).round() as i64;
    let end_ms = started_ms + dur_ms;
    let mut session = GameSession::start(identity.clone(), started_ms);
    session.ended_at_unix_ms = Some(end_ms);
    session.is_active = false;

    let samples = make_sample_frames(400, 1000.0 / avg_fps, confirmed_stutters > 0, false);
    let thresholds = FrameSpikeThresholds::default();
    let mut summary_stats = summarize_frames_with_thresholds(&samples, true, thresholds);
    summary_stats.duration_s = duration_s;
    summary_stats.frame_count = ((avg_fps * duration_s).round() as usize).max(300);
    summary_stats.avg_fps = avg_fps;
    summary_stats.avg_frame_time_ms = 1000.0 / avg_fps;
    summary_stats.low_1_pct_fps = Some(low_1_pct_fps);
    summary_stats.tail_1_pct_avg_fps = Some(low_1_pct_fps);
    summary_stats.low_0_1_pct_fps = Some(low_0_1_pct_fps);
    summary_stats.tail_0_1_pct_avg_fps = Some(low_0_1_pct_fps);
    summary_stats.p99_frame_time_ms = 1000.0 / low_1_pct_fps;
    summary_stats.confirmed_focused_stutter_count = confirmed_stutters;
    summary_stats.stutter_episode_count = confirmed_stutters;
    summary_stats.worst_frame_time_ms = if confirmed_stutters > 0 { 120.5 } else { 22.8 };

    let frames: Vec<TelemetryFrame> = (0..12)
        .map(|i| {
            make_frame(
                started_ms + (i as i64) * 1000,
                cpu_util,
                vec![cpu_util; 8],
                None,
                Some(gpu_util),
                Some(gpu_temp),
                ram_used_mb,
                Some(vram_used_mb),
            )
        })
        .collect();

    let diagnosis = diagnose_game_session_with_meta(&session, &frames, &[], None);
    let correlated_episodes = correlate_episodes_with_telemetry(
        &summary_stats.stutter_episodes,
        &frames,
        Some(started_ms),
        &identity,
    );
    let correlated_spikes = correlate_spikes_with_telemetry(
        &summary_stats.spikes,
        &frames,
        Some(started_ms),
        &identity,
    );
    let mut focus_timeline = FocusTimeline::new_for_identity(identity.clone(), 2.0);
    focus_timeline.set_capture_anchor_unix_ms(started_ms);
    focus_timeline.record_relative_transition(0.0, GameFocusState::Foreground, Some(identity.pid));

    let session_id = make_session_id(&identity, started_ms, seq);
    let mut rec_sum = build_summary_for_record(
        session_id,
        &session,
        SavedSessionStatus::Completed,
        false,
        None,
        end_ms,
        "PresentMon 2.6.0 — Overwatch.exe".to_owned(),
        SavedDataOrigin::LivePresentMon,
        Some(&summary_stats),
        Some(&summary_stats),
        None,
        true,
        &frames,
        &diagnosis,
        Vec::new(),
    );
    rec_sum.duration_ms = dur_ms;

    SavedGameSessionRecord {
        schema_version: GAME_SESSION_SCHEMA_VERSION,
        summary: rec_sum,
        session,
        focus_timeline,
        gameplay_segment: None,
        capture_anchor_unix_ms: Some(started_ms),
        full_summary: Some(summary_stats.clone()),
        focused_summary: Some(summary_stats),
        gameplay_summary: None,
        plot_samples: samples,
        correlated_episodes,
        correlated_spikes,
        telemetry_frames: frames,
        diagnosis,
        provider_info: None,
        methodology_notes: vec!["V6.13 synthetic test".into()],
        preserved_event_windows: Vec::new(),
    }
}

#[test]
fn v613_phase1_plain_language_diagnostic_summaries() {
    // 1. Healthy smooth session at 98% GPU saturation (64°C) + Alt+Tab exclusion
    let frames_healthy = vec![make_frame(
        1_763_000_000_000,
        38.0,
        vec![42.0, 40.0, 38.0, 35.0, 37.0, 36.0, 38.0, 37.0],
        Some(64.0),
        Some(98),
        Some(64),
        14_200,
        Some(8_200),
    )];
    let samples = make_sample_frames(420, 4.5, false, true);
    let focused_filter = filter_focused_gameplay_samples(&samples, None, None);
    let mut fs = summarize_frames_with_thresholds(
        &focused_filter.kept_samples,
        true,
        FrameSpikeThresholds::default(),
    );
    fs.confirmed_focused_stutter_count = 0;
    fs.background_frames_excluded = focused_filter.background_frames_excluded.max(24);
    fs.excluded_background_time_s = focused_filter.excluded_background_time_s.max(1.8);
    let hw_healthy = GameTelemetryAggregates::from_telemetry_frames(&frames_healthy);
    let diag_healthy = build_plain_game_diagnosis(&GameDiagnosticInput {
        game_name: "Overwatch.exe",
        is_archived: false,
        frame_sum: Some(&fs),
        focused_sum: Some(&fs),
        scope_used: AnalysisScope::FocusedGameplay,
        hw: &hw_healthy,
        crash_diagnosis: None,
    });
    assert_eq!(diag_healthy.verdict, PlainDiagnosticVerdict::Healthy);
    assert!(diag_healthy.what_happening_en.contains("98%"));
    assert!(diag_healthy.what_happening_en.contains("normal 3D"));
    assert!(diag_healthy
        .evidence
        .iter()
        .any(|e| e.label_en.contains("Healthy GPU saturation") && !e.is_red && !e.is_amber));
    assert!(diag_healthy
        .evidence
        .iter()
        .any(|e| e.label_en.contains("Alt+Tab & background filtering")));
    assert!(!diag_healthy.badge_ar.is_empty());

    // 2. Single-thread CPU saturation + stutters + near VRAM + missing CPU temp -> Caution (Amber, NOT Red failure)
    let frames_contention = vec![make_frame(
        1_763_000_001_000,
        34.0,
        vec![95.5, 28.0, 26.0, 24.0, 22.0, 20.0, 19.0, 18.0],
        None,
        Some(58),
        Some(62),
        19_000,
        Some(15_600), // 95.2% VRAM
    )];
    let samples_stut = make_sample_frames(360, 7.5, true, false);
    let mut fs_stut =
        summarize_frames_with_thresholds(&samples_stut, true, FrameSpikeThresholds::default());
    fs_stut.confirmed_focused_stutter_count = 4;
    fs_stut.low_1_pct_fps = Some(39.0);
    fs_stut.tail_1_pct_avg_fps = Some(39.0);
    let hw_stut = GameTelemetryAggregates::from_telemetry_frames(&frames_contention);
    let diag_caution = build_plain_game_diagnosis(&GameDiagnosticInput {
        game_name: "Cyberpunk2077.exe",
        is_archived: true,
        frame_sum: Some(&fs_stut),
        focused_sum: Some(&fs_stut),
        scope_used: AnalysisScope::FocusedGameplay,
        hw: &hw_stut,
        crash_diagnosis: None,
    });
    assert_eq!(diag_caution.verdict, PlainDiagnosticVerdict::Caution);
    assert!(diag_caution.what_happening_en.contains("Recorded session"));
    assert!(diag_caution.evidence.iter().any(|e| {
        e.kind == EvidenceStatus::SupportedHypothesis
            && e.label_en.contains("Single-thread CPU saturation")
    }));
    assert!(diag_caution.evidence.iter().any(|e| {
        e.kind == EvidenceStatus::InsufficientEvidence
            && e.label_en.contains("CPU temperature sensor unavailable")
    }));
    assert!(diag_caution
        .evidence
        .iter()
        .any(|e| e.label_en.contains("VRAM allocation") && !e.is_red));

    // 3. Thermal limit emergency -> Critical (Red)
    let frames_hot = vec![make_frame(
        1_763_000_002_000,
        55.0,
        vec![55.0; 8],
        Some(65.0),
        Some(99),
        Some(92), // 92°C GPU thermal limit
        12_000,
        Some(8_000),
    )];
    let hw_hot = GameTelemetryAggregates::from_telemetry_frames(&frames_hot);
    let diag_hot = build_plain_game_diagnosis(&GameDiagnosticInput {
        game_name: "Overwatch.exe",
        is_archived: false,
        frame_sum: Some(&fs),
        focused_sum: Some(&fs),
        scope_used: AnalysisScope::FocusedGameplay,
        hw: &hw_hot,
        crash_diagnosis: None,
    });
    assert_eq!(diag_hot.verdict, PlainDiagnosticVerdict::Critical);

    // 4. Insufficient frame samples -> Insufficient
    let diag_short = build_plain_game_diagnosis(&GameDiagnosticInput {
        game_name: "Overwatch.exe",
        is_archived: false,
        frame_sum: None,
        focused_sum: None,
        scope_used: AnalysisScope::FocusedGameplay,
        hw: &hw_healthy,
        crash_diagnosis: None,
    });
    assert_eq!(diag_short.verdict, PlainDiagnosticVerdict::Insufficient);

    // 5. System Overview plain-language summary never alarms on 99% cool GPU
    let sys_diag = build_plain_system_health_diagnosis(Some(&frames_healthy[0]), 0, 0);
    assert_eq!(sys_diag.verdict, PlainDiagnosticVerdict::Healthy);
    assert!(sys_diag
        .evidence
        .iter()
        .any(|e| e.label_en.contains("fully utilized") && !e.is_red && !e.is_amber));
}

#[test]
fn v613_phase2_semantic_color_and_delta_audit() {
    // GPU 95–100% MUST be Healthy / Teal (Moderate), NEVER Critical Red or Warning Amber
    for u in [88.0f32, 95.0, 98.0, 99.0, 100.0] {
        let ev = evaluate_gauge_metric(
            GaugeMetricKind::GpuUtilization,
            Some(u),
            false,
            Language::English,
        );
        assert_eq!(
            ev.severity,
            GaugeSeverity::Moderate,
            "GPU utilization {u}% must use Moderate Teal healthy severity, got {:?}",
            ev.severity
        );
        assert_eq!(ev.severity.to_metric_state(), MetricState::Healthy);
        let badge_col = ev.severity.badge_color();
        assert_ne!(badge_col, Palette::ACCENT_ROSE);
        assert_ne!(badge_col, Palette::GAUGE_CRITICAL_HIGH);
    }

    // VRAM 96% allocation pressure warns Amber/Orange, not Red defect
    let vram_high = evaluate_gauge_metric(
        GaugeMetricKind::VramUsage,
        Some(96.0),
        false,
        Language::English,
    );
    assert_eq!(vram_high.severity, GaugeSeverity::High);
    assert_eq!(vram_high.severity.to_metric_state(), MetricState::Warning);

    // GPU Temp 91°C genuinely reaches Critical Red thermal zone
    let gpu_hot = evaluate_gauge_metric(
        GaugeMetricKind::GpuTemperature,
        Some(91.0),
        false,
        Language::English,
    );
    assert_eq!(gpu_hot.severity, GaugeSeverity::Critical);
    assert_eq!(gpu_hot.severity.to_metric_state(), MetricState::Critical);

    // Session comparison: GPU 46°C -> 47°C MUST be Neutral, NOT red regression!
    let base_ms = 1_763_100_000_000;
    let sess_a = make_synthetic_session(
        1,
        base_ms - 600_000,
        180.0,
        200.0,
        115.0,
        85.0,
        0,
        97,
        46,
        45.0,
        18_000,
        8_000,
    );
    let sess_b = make_synthetic_session(
        2,
        base_ms - 100_000,
        182.0,
        201.0,
        116.0,
        86.0,
        0,
        99,
        47,
        46.0,
        18_120,
        8_100,
    );
    let cmp_mild = compare_saved_sessions(
        &sess_a,
        &sess_b,
        ComparisonScopeMode::AutoMatchBest,
        ComparisonScopeMode::AutoMatchBest,
    );
    let gpu_temp_row = cmp_mild
        .metrics
        .iter()
        .find(|r| r.key == "gpu_temp")
        .unwrap();
    assert!((gpu_temp_row.abs_delta.unwrap() - 1.0).abs() < 0.01);
    assert_eq!(gpu_temp_row.delta_tone, ComparisonDeltaTone::Neutral);
    let gpu_util_row = cmp_mild
        .metrics
        .iter()
        .find(|r| r.key == "gpu_util")
        .unwrap();
    assert_eq!(gpu_util_row.delta_tone, ComparisonDeltaTone::Neutral);
    let ram_row = cmp_mild
        .metrics
        .iter()
        .find(|r| r.key == "ram_peak")
        .unwrap();
    assert_eq!(ram_row.delta_tone, ComparisonDeltaTone::Neutral);

    // Real thermal limit escalation (78°C -> 92°C GPU) turns CriticalRegression
    let sess_thermal_bad = make_synthetic_session(
        3,
        base_ms - 50_000,
        180.0,
        175.0,
        92.0,
        70.0,
        2,
        98,
        92,
        48.0,
        18_000,
        8_000,
    );
    let cmp_hot = compare_saved_sessions(
        &sess_a,
        &sess_thermal_bad,
        ComparisonScopeMode::AutoMatchBest,
        ComparisonScopeMode::AutoMatchBest,
    );
    let hot_row = cmp_hot
        .metrics
        .iter()
        .find(|r| r.key == "gpu_temp")
        .unwrap();
    assert_eq!(hot_row.delta_tone, ComparisonDeltaTone::CriticalRegression);
}

#[test]
fn v613_phase3_reference_session_comparison_intelligence() {
    // Exact V6.13 Reference Scenario:
    // Session A: Avg 191.3 FPS, 1% Low 63.2 FPS, Confirmed Stutters 0, Focused Duration 59.5s, GPU 46°C
    // Session B: Avg 200.6 FPS, 1% Low 45.1 FPS, Confirmed Stutters 9, Focused Duration 221.2s, GPU 47°C
    let base_ms = 1_763_200_000_000;
    let sess_a = make_synthetic_session(
        10,
        base_ms - 900_000,
        59.5,
        191.3,
        63.2,
        48.0,
        0,
        96,
        46,
        42.0,
        17_400,
        7_600,
    );
    let sess_b = make_synthetic_session(
        11,
        base_ms - 200_000,
        221.2,
        200.6,
        45.1,
        29.4,
        9,
        98,
        47,
        46.0,
        17_550,
        7_700,
    );

    let res = compare_saved_sessions(
        &sess_a,
        &sess_b,
        ComparisonScopeMode::AutoMatchBest,
        ComparisonScopeMode::AutoMatchBest,
    );
    assert!(res.scopes_compatible);
    assert!(res.durations_differ_markedly);
    assert_eq!(res.overall_tone, ComparisonDeltaTone::AmberWarning);

    // Verifies all 5 required structured explanations (EN & AR):
    assert!(
        res.avg_fps_summary_en.contains("Session B") && res.avg_fps_summary_en.contains("200.6")
    );
    assert!(res.low_1_summary_en.contains("Session A") && res.low_1_summary_en.contains("63.2"));
    assert!(
        res.stutter_summary_en.contains("Session B")
            && res.stutter_summary_en.contains("9 vs 0")
            && res.stutter_summary_en.contains("2.44 vs 0.00/min")
    );
    assert!(
        res.duration_limit_summary_en.contains("59.5s")
            && res.duration_limit_summary_en.contains("221.2s")
    );
    assert!(res
        .regression_verdict_en
        .to_ascii_lowercase()
        .contains("does not establish a hardware regression"));
    assert!(res
        .conclusion_en
        .to_ascii_lowercase()
        .contains("does not establish a hardware regression"));

    assert!(res.avg_fps_summary_ar.contains("الجلسة ب"));
    assert!(res.low_1_summary_ar.contains("الجلسة أ"));
    assert!(res.regression_verdict_ar.contains("لا يثبت"));
    assert!(res.conclusion_ar.contains("لا يثبت"));

    // GPU 46°C -> 47°C stays Neutral!
    let gpu_temp = res.metrics.iter().find(|r| r.key == "gpu_temp").unwrap();
    assert_eq!(gpu_temp.delta_tone, ComparisonDeltaTone::Neutral);

    // 1% Low FPS & stutters with 3.7x duration mismatch are AmberWarning (cautious), not Critical Red regression!
    let low1_row = res.metrics.iter().find(|r| r.key == "low_1_pct").unwrap();
    assert_eq!(low1_row.delta_tone, ComparisonDeltaTone::AmberWarning);

    // Conversely, matched duration serious drop MUST support CriticalRegression
    let matched_bad = make_synthetic_session(
        12,
        base_ms - 50_000,
        62.0,
        118.0,
        41.0,
        24.0,
        8,
        96,
        74,
        52.0,
        18_000,
        7_800,
    );
    let cmp_reg = compare_saved_sessions(
        &sess_a,
        &matched_bad,
        ComparisonScopeMode::AutoMatchBest,
        ComparisonScopeMode::AutoMatchBest,
    );
    assert!(!cmp_reg.durations_differ_markedly);
    assert_eq!(
        cmp_reg.overall_tone,
        ComparisonDeltaTone::CriticalRegression
    );
}

#[test]
fn v613_phase4_5_archived_vs_live_terminology_and_ui_matrix() {
    let _iso = IsolatedDataDirGuard::new("v613_ui_matrix");
    // Subpage label mode separation
    assert_eq!(
        GameSubPage::LiveFpsMonitor.label_logical_for_mode(Language::English, false, false),
        "2. Live FPS Monitor"
    );
    assert_eq!(
        GameSubPage::LiveFpsMonitor.label_logical_for_mode(Language::English, false, true),
        "2. Recorded FPS History"
    );
    assert_eq!(
        GameSubPage::LiveFpsMonitor.label_logical_for_mode(Language::Arabic, false, true),
        "٢. سجل الإطارات المسجلة"
    );

    let base_ms = 1_763_300_000_000;
    let sess_a = make_synthetic_session(
        20,
        base_ms - 600_000,
        59.5,
        191.3,
        63.2,
        48.0,
        0,
        98,
        46,
        44.0,
        18_000,
        7_800,
    );
    let sess_b = make_synthetic_session(
        21,
        base_ms - 120_000,
        221.2,
        200.6,
        45.1,
        29.4,
        9,
        99,
        47,
        46.0,
        18_100,
        7_900,
    );

    let inv = HardwareInventory {
        hostname: "V613-VERIFY".into(),
        os_version: "Windows 11 Pro".into(),
        cpu_brand: "AMD Ryzen 7 9800X3D".into(),
        physical_cores: 8,
        logical_cores: 16,
        motherboard_vendor: "ASUS".into(),
        motherboard_product: "ROG STRIX".into(),
        bios_version: "2104".into(),
        bios_release_date: "2026-01-15".into(),
        is_elevated_admin: false,
    };

    for (lang, view_mode, width, height, ppp) in [
        (
            Language::English,
            UiViewMode::Simple,
            1280.0f32,
            720.0f32,
            1.0f32,
        ),
        (
            Language::English,
            UiViewMode::Advanced,
            1920.0,
            1080.0,
            1.25,
        ),
        (Language::Arabic, UiViewMode::Simple, 1440.0, 900.0, 1.0),
        (Language::Arabic, UiViewMode::Advanced, 1600.0, 900.0, 1.5),
    ] {
        let dir = TempTestDir::new("ui");
        let store = Arc::new(TelemetryStore::open(&dir.path().join("t.db")).unwrap());
        let settings = AppSettings {
            language: lang,
            view_mode,
            ..Default::default()
        };
        let frame_high_gpu = make_frame(
            base_ms,
            44.0,
            vec![44.0; 8],
            None,
            Some(99), // 99% GPU saturation!
            Some(66),
            18_200,
            Some(8_200),
        );
        let mut app = PcDetectiveApp::new_headless_for_test(
            store,
            settings,
            vec![frame_high_gpu],
            Vec::new(),
            Some(inv.clone()),
            ScreenTab::CommandCenter,
        );

        let run_frame = |app: &mut PcDetectiveApp| -> (String, Vec<Color32>) {
            let ctx = egui::Context::default();
            ctx.set_pixels_per_point(ppp);
            configure_workstation_theme_and_fonts(&ctx);
            let raw = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(width, height),
                )),
                ..Default::default()
            };
            let out = ctx.run(raw, |ctx| app.render_ui_frame_for_test(ctx));
            let mut texts = Vec::new();
            let mut red_texts = Vec::new();
            for clipped in &out.shapes {
                if let egui::epaint::Shape::Text(t) = &clipped.shape {
                    texts.push(t.galley.text().to_owned());
                    if t.override_text_color == Some(Palette::ACCENT_ROSE)
                        || t.override_text_color == Some(Palette::GAUGE_CRITICAL_HIGH)
                    {
                        red_texts.push(t.override_text_color.unwrap());
                    }
                    for sec in &t.galley.job.sections {
                        if sec.format.color == Palette::ACCENT_ROSE
                            || sec.format.color == Palette::GAUGE_CRITICAL_HIGH
                        {
                            red_texts.push(sec.format.color);
                        }
                    }
                }
            }
            let joined = strip_isolates(&texts.join("\n"));
            assert!(
                !contains_unshaped_nominal_arabic_run(&joined),
                "Unshaped Arabic detected on tab={:?}, lang={lang:?}",
                app.active_tab_for_test()
            );
            (joined, red_texts)
        };

        // 1) Overview at 99% GPU util: must show "Fully Utilized" + System Health Interpretation + zero red critical text
        app.set_active_tab_for_test(ScreenTab::CommandCenter);
        let (ov_txt, ov_reds) = run_frame(&mut app);
        if lang == Language::English {
            assert!(ov_txt.contains("Fully Utilized"));
            assert!(ov_txt.contains("System Health Interpretation"));
        } else {
            let shaped_full = strip_isolates(&shape_arabic_for_egui("استغلال كامل"));
            assert!(ov_txt.contains(&shaped_full));
        }
        assert!(
            ov_reds.is_empty(),
            "Healthy 99% GPU system must have zero red critical warnings on Overview: {ov_reds:?}"
        );

        // 2) Live FPS Monitor preserves "Current Measured FPS" & "Live FPS Monitor"
        app.set_active_tab_for_test(ScreenTab::GamePerformanceDetective);
        app.apply_tab15_demo_mode(lang);
        app.game_detective_mut_for_test().active_subpage = GameSubPage::LiveFpsMonitor;
        let (live_txt, _) = run_frame(&mut app);
        if lang == Language::English {
            assert!(live_txt.contains("Current Measured FPS"));
            assert!(live_txt.contains("Diagnostic Interpretation"));
            assert!(!live_txt.contains("Last Recorded FPS"));
        }

        // 3) Archived Saved Session FPS uses "Last Recorded FPS" & "Recorded FPS History" & NEVER live labels
        app.game_detective_mut_for_test()
            .open_saved_session_record(sess_b.clone());
        app.game_detective_mut_for_test().active_subpage = GameSubPage::LiveFpsMonitor;
        let (arch_txt, _) = run_frame(&mut app);
        if lang == Language::English {
            assert!(arch_txt.contains("Last Recorded FPS"));
            assert!(arch_txt.contains("Recorded Archive"));
            assert!(
                arch_txt.contains("2. Recorded FPS History") || arch_txt.contains("Recorded FPS")
            );
            assert!(arch_txt.contains("Recorded Session Interpretation"));
            assert!(!arch_txt.contains("Current Measured FPS"));
            assert!(!arch_txt.contains("Focus state unverified"));
        } else {
            let shaped_last = strip_isolates(&shape_arabic_for_egui("آخر معدل إطارات مسجل"));
            assert!(arch_txt.contains(&shaped_last));
        }

        // 4) Compare Sessions renders Session Comparison Verdict & neutral GPU 46->47°C delta
        {
            let policy = RetentionPolicy::default();
            let sstore = app.session_store_mut_for_test();
            assert!(
                sstore
                    .upsert_session(sess_a.clone(), policy, base_ms, None)
                    .persisted
            );
            assert!(
                sstore
                    .upsert_session(sess_b.clone(), policy, base_ms, None)
                    .persisted
            );
            let gd = app.game_detective_mut_for_test();
            gd.compare_session_a_id = Some(sess_a.summary.session_id.clone());
            gd.compare_session_b_id = Some(sess_b.summary.session_id.clone());
            gd.compare_loaded_a = Some(std::sync::Arc::new(sess_a.clone()));
            gd.compare_loaded_b = Some(std::sync::Arc::new(sess_b.clone()));
            gd.active_subpage = GameSubPage::CompareSessions;
        }
        let (cmp_txt, cmp_reds) = run_frame(&mut app);
        if lang == Language::English {
            assert!(cmp_txt.contains("Session Comparison Verdict"));
            assert!(cmp_txt.contains("does not establish a hardware regression"));
        } else {
            let shaped_cmp = strip_isolates(&shape_arabic_for_egui("النتيجة التشخيصية للمقارنة"));
            assert!(cmp_txt.contains(&shaped_cmp));
        }
        // Notice: with AmberWarning on 1% Low / Stutters / Duration caveated, ZERO Critical Red regression banners/deltas should appear!
        assert!(
            cmp_reds.is_empty(),
            "Duration-mismatched mixed comparison + 46->47°C GPU delta must NOT show red error text: {cmp_reds:?}"
        );
    }
}

#[test]
fn v613_phase6_compatibility_and_safe_mode() {
    let def_settings = AppSettings::default();
    assert!(def_settings.smart_auto_capture_enabled);
    assert!(def_settings.presentmon_live_capture_enabled);
    assert_eq!(def_settings.game_session_retention_hours, 72);
    assert_eq!(def_settings.game_session_max_count, 20);
    assert_eq!(def_settings.game_session_max_storage_mib, 500);

    let dir = TempTestDir::new("compat");
    let now_ms = 1_763_350_000_000;
    let rec = make_synthetic_session(
        31,
        now_ms - 120_000,
        90.0,
        185.0,
        92.0,
        70.0,
        1,
        95,
        68,
        40.0,
        16_000,
        7_000,
    );
    let sid = rec.summary.session_id.clone();

    {
        let mut store =
            GameSessionStore::open(dir.path(), RetentionPolicy::default(), now_ms).unwrap();
        let outcome = store.upsert_session(rec, RetentionPolicy::default(), now_ms, None);
        assert!(outcome.persisted);
    }

    let reopened =
        GameSessionStore::open(dir.path(), RetentionPolicy::default(), now_ms + 1000).unwrap();
    let loaded = reopened.load_session(&sid).unwrap();
    let fs: &FrameStatsSummary = loaded.focused_summary.as_ref().unwrap();
    assert!((fs.avg_fps - 185.0).abs() < 0.01);
    assert_eq!(fs.canonical_1_pct_low_fps(), Some(92.0));
}
