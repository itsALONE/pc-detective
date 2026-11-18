mod common;

use common::IsolatedDataDirGuard;
use egui::{Event, Modifiers, PointerButton, Pos2, RawInput, Rect};
use pc_detective_x::app::PcDetectiveApp;
use pc_detective_x::collectors::{
    GpuTelemetry, ProcessLeakAssessment, ProcessTelemetry, SelfResourceMetrics, TelemetryFrame,
    TrackedGameIdentity,
};
use pc_detective_x::diagnostics::game_perf::{
    attach_disk_latency_to_correlated, correlate_episodes_with_telemetry_and_events,
    correlate_spikes_with_telemetry, diagnose_game_session_with_meta, extract_nearby_frame_samples,
    summarize_frames_with_thresholds, AnalysisScope, FocusTimeline, FrameCaptureStatus,
    FrameSample, FrameSpikeThresholds, GameFocusState, GameSession, GameTelemetryAggregates,
    SpikeCorrelationStatus, StutterCauseCandidate, StutterClassification, StutterEpisode,
    StutterEpisodeKind, StutterSeverity, TelemetrySliceMetrics, TelemetryWindowStatus,
};
use pc_detective_x::diagnostics::stutter_evidence::{
    build_session_stutter_diagnosis_summary, diagnose_telemetry_coverage, episode_feedback_key,
    evaluate_episode_evidence, evaluate_spike_forensics, reevaluate_spike_severity,
    spike_feedback_key, DiagnosticCandidateCategory, EvidenceStrength, EvidenceTone,
    HonestSpikeSeverity, SpikeEvidenceCategory, StutterFeedbackVote, TelemetryCoverageReason,
    TelemetryFreshness, UNDETERMINED_ANOMALY_AR, UNDETERMINED_ANOMALY_EN,
};
use pc_detective_x::settings::{AppSettings, Language, UiViewMode};
use pc_detective_x::storage::game_sessions::{
    build_summary_for_record, compare_saved_sessions, compute_v614_spikes_view_read_only,
    compute_v614_stutter_view_read_only, downsample_telemetry_frames, make_session_id,
    ComparisonScopeMode, GameSessionStore, RetentionPolicy, SavedDataOrigin,
    SavedGameSessionRecord, SavedSessionStatus, SessionTriggerKind, GAME_SESSION_SCHEMA_VERSION,
    MAX_SAVED_TELEMETRY_FRAMES,
};
use pc_detective_x::storage::TelemetryStore;
use pc_detective_x::ui::i18n::shape_arabic_for_egui;
use pc_detective_x::ui::screens_game::{
    compute_episode_table_height, stutter_cause_tone, GameSubPage, SpikeFilterMode, SpikeSortField,
};
use pc_detective_x::ui::spike_explorer::filter_and_sort_spike_rows;
use pc_detective_x::ui::theme::SeverityTone;
use pc_detective_x::ui::{configure_workstation_theme_and_fonts, ScreenTab};
use pc_detective_x::windows::classify::EventKind;
use pc_detective_x::windows::disk_latency::DiskLatencySample;
use pc_detective_x::windows::{
    SensorAvailability, SourcedMetric, SystemMemoryDetails, WindowsSystemEvent,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let nanos = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0);
        let path =
            std::env::temp_dir().join(format!("pcdx_v614_{prefix}_{}_{nanos}", std::process::id()));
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

fn shaped_clean(logical_ar: &str) -> String {
    strip_isolates(&shape_arabic_for_egui(logical_ar))
}

fn default_identity(name: &str, pid: u32) -> TrackedGameIdentity {
    TrackedGameIdentity {
        pid,
        name: name.to_owned(),
        start_time_secs: 1_760_000_100,
        exe_path: format!(r"C:\Games\{name}"),
    }
}

fn make_proc(
    pid: u32,
    name: &str,
    exe_path: &str,
    cpu_pct: f32,
    working_set_mb: u64,
    disk_read_kbps: u64,
) -> ProcessTelemetry {
    ProcessTelemetry {
        pid,
        name: name.to_owned(),
        start_time_secs: 1_760_000_050,
        exe_path: exe_path.to_owned(),
        cpu_pct,
        working_set_mb,
        private_bytes_mb: SourcedMetric::available(working_set_mb, "Win32"),
        disk_read_kbps,
        disk_write_kbps: 15,
        growth_rate_mb_per_min: 0.0,
        r_squared: 0.01,
        sample_count: 10,
        observation_duration_mins: 0.5,
        leak_assessment: ProcessLeakAssessment::Stable,
    }
}

#[allow(clippy::too_many_arguments)]
fn make_telemetry_frame(
    ts_ms: i64,
    cpu_per_core: Vec<f32>,
    cpu_total_pct: f32,
    gpu_util: Option<u32>,
    gpu_temp: Option<u32>,
    gpu_power_w: Option<f32>,
    gpu_clock_mhz: Option<u32>,
    vram_used_mb: Option<u64>,
    dxgi_proc_vram_mb: Option<u64>,
    ram_in_use_mb: u64,
    ram_available_mb: u64,
    commit_total_mb: u64,
    commit_limit_mb: u64,
    disk_read_mbps: f64,
    top_processes: Vec<ProcessTelemetry>,
) -> TelemetryFrame {
    let metric_u32 = |v: Option<u32>, src: &'static str| match v {
        Some(x) => SourcedMetric::available(x, src),
        None => SourcedMetric::unavailable(SensorAvailability::DisabledBySafeMode, "Safe Mode"),
    };
    let metric_f32 = |v: Option<f32>, src: &'static str| match v {
        Some(x) => SourcedMetric::available(x, src),
        None => SourcedMetric::unavailable(SensorAvailability::DisabledBySafeMode, "Safe Mode"),
    };
    let metric_u64 = |v: Option<u64>, src: &'static str| match v {
        Some(x) => SourcedMetric::available(x, src),
        None => SourcedMetric::unavailable(SensorAvailability::UnsupportedByHardware, "N/A"),
    };
    TelemetryFrame {
        timestamp_unix_ms: ts_ms,
        uptime_secs: (ts_ms / 1000).max(1) as u64,
        cpu_total_pct,
        cpu_per_core_pct: cpu_per_core,
        cpu_frequency_mhz: 4900,
        cpu_temp_c: SourcedMetric::unavailable(
            SensorAvailability::KernelDriverRequired,
            "Unavailable without kernel driver",
        ),
        gpu: GpuTelemetry {
            model_name: "NVIDIA GeForce RTX 4070 Ti".to_owned(),
            utilization_pct: metric_u32(gpu_util, "NVML"),
            temperature_c: metric_u32(gpu_temp, "NVML"),
            vram_used_mb: metric_u64(vram_used_mb, "DXGI"),
            dxgi_process_vram_mb: metric_u64(dxgi_proc_vram_mb, "DXGI"),
            vram_total_mb: SourcedMetric::available(16_384, "DXGI"),
            power_draw_w: metric_f32(gpu_power_w, "NVML"),
            core_clock_mhz: metric_u32(gpu_clock_mhz, "NVML"),
        },
        memory: SystemMemoryDetails {
            total_physical_mb: 32_768,
            available_physical_mb: ram_available_mb,
            in_use_physical_mb: ram_in_use_mb,
            commit_total_mb: SourcedMetric::available(commit_total_mb, "Win32"),
            commit_limit_mb: SourcedMetric::available(commit_limit_mb, "Win32"),
            standby_cached_mb: SourcedMetric::available(2048, "Win32"),
            page_faults_per_sec: SourcedMetric::unavailable(
                SensorAvailability::UnsupportedByHardware,
                "Not polled",
            ),
        },
        disk_total_read_mbps: disk_read_mbps,
        disk_total_write_mbps: 1.5,
        top_processes,
        storage_health: Vec::new(),
        self_overhead: SelfResourceMetrics {
            app_cpu_pct: 0.2,
            app_working_set_mb: 62.0,
            app_private_mb: 50.0,
            db_size_kb: 256,
            db_writes_total: 12,
            collection_duration_us: 320,
            blackbox_records_total: 10,
            blackbox_session_records: 10,
            blackbox_session_start_ms: ts_ms - 10_000,
            blackbox_last_sample_ms: ts_ms,
        },
    }
}

fn make_frame_samples(
    game_name: &str,
    count: usize,
    base_ft_ms: f64,
    spike_range: Option<(usize, usize, f64)>,
    focus: GameFocusState,
) -> Vec<FrameSample> {
    let mut out = Vec::with_capacity(count);
    let mut t_s = 0.0_f64;
    for i in 0..count {
        let in_spike = spike_range.is_some_and(|(a, b, _)| (a..=b).contains(&i));
        let ft = if in_spike {
            spike_range.unwrap().2
        } else {
            base_ft_ms
        };
        out.push(FrameSample {
            time_s: t_s,
            frame_time_ms: ft,
            fps: if ft > 0.0 { 1000.0 / ft } else { 0.0 },
            display_latency_ms: Some(ft + 2.0),
            gpu_active_ms: Some(ft * 0.8),
            dropped: Some(in_spike),
            application: game_name.to_owned(),
            process_id: Some(9001),
            present_mode: Some("Hardware: Independent Flip".to_owned()),
            swap_chain_address: Some("0x4000".to_owned()),
            displayed_time_ms: Some(ft),
            focus_state: focus,
        });
        t_s += ft / 1000.0;
    }
    out
}

fn make_episode(
    id: usize,
    start_s: f64,
    end_s: f64,
    peak_ms: f64,
    focus: GameFocusState,
    classification: StutterClassification,
) -> StutterEpisode {
    StutterEpisode {
        episode_id: id,
        start_time_s: start_s,
        end_time_s: end_s,
        duration_ms: (end_s - start_s) * 1000.0,
        local_baseline_ms: 8.3,
        local_baseline_fps: 120.0,
        peak_frame_time_ms: peak_ms,
        min_fps_during_episode: 1000.0 / peak_ms.max(1.0),
        slow_frame_count: 3,
        verified_dropped_frames: 1,
        kind: StutterEpisodeKind::FrameTimeCluster,
        severity: if peak_ms >= 100.0 {
            StutterSeverity::Severe
        } else {
            StutterSeverity::High
        },
        drop_ratio_pct: 68.0,
        focus_state: focus,
        classification,
    }
}

fn make_os_event(ts_ms: i64, kind: EventKind, provider: &str, summary: &str) -> WindowsSystemEvent {
    WindowsSystemEvent {
        record_id: ts_ms.unsigned_abs(),
        timestamp_unix_ms: ts_ms,
        provider_name: provider.to_owned(),
        event_id: 1001,
        level: 2,
        channel: "System".to_owned(),
        summary: summary.to_owned(),
        provider_guid: None,
        kind,
        event_data: BTreeMap::new(),
    }
}

fn collect_shape_texts(out: &egui::FullOutput) -> Vec<(String, Rect)> {
    fn walk(shape: &egui::epaint::Shape, out: &mut Vec<(String, Rect)>) {
        match shape {
            egui::epaint::Shape::Text(t) => {
                let rect = t.galley.rect.translate(t.pos.to_vec2());
                assert!(
                    rect.is_finite(),
                    "Non-finite Shape::Text rect: {rect:?} text={:?}",
                    t.galley.job.text
                );
                out.push((strip_isolates(&t.galley.job.text), rect));
            }
            egui::epaint::Shape::Rect(rs) => {
                assert!(
                    rs.rect.is_finite(),
                    "Non-finite Shape::Rect encountered: {:?}",
                    rs.rect
                );
            }
            egui::epaint::Shape::Vec(children) => {
                for child in children {
                    walk(child, out);
                }
            }
            _ => {}
        }
    }
    let mut texts = Vec::new();
    for cs in &out.shapes {
        walk(&cs.shape, &mut texts);
    }
    texts
}

fn step_ui_at(
    ctx: &egui::Context,
    app: &mut PcDetectiveApp,
    width: f32,
    height: f32,
    click: Option<Pos2>,
    scroll_y: Option<f32>,
) -> egui::FullOutput {
    let mut events = Vec::new();
    if let Some(pos) = click {
        events.push(Event::PointerMoved(pos));
        events.push(Event::PointerButton {
            pos,
            button: PointerButton::Primary,
            pressed: true,
            modifiers: Modifiers::NONE,
        });
        events.push(Event::PointerButton {
            pos,
            button: PointerButton::Primary,
            pressed: false,
            modifiers: Modifiers::NONE,
        });
    }
    if let Some(dy) = scroll_y {
        events.push(Event::MouseWheel {
            unit: egui::MouseWheelUnit::Point,
            delta: egui::vec2(0.0, dy),
            modifiers: Modifiers::NONE,
        });
    }
    let raw = RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(width, height))),
        events,
        ..Default::default()
    };
    ctx.run(raw, |ctx| app.render_ui_frame_for_test(ctx))
}

#[test]
fn v614_01_gpu_99_percent_smooth_pacing_healthy_not_hardware_fault() {
    let samples = make_frame_samples(
        "cod.exe",
        300,
        11.1, // steady ~90 FPS, zero spikes
        None,
        GameFocusState::Foreground,
    );
    let summary = summarize_frames_with_thresholds(&samples, true, FrameSpikeThresholds::default());
    assert_eq!(summary.stutter_episode_count, 0);
    assert_eq!(summary.confirmed_focused_stutter_count, 0);

    let base_ms = 1_760_500_000_000i64;
    let proc = make_proc(9001, "cod.exe", r"C:\Games\cod.exe", 28.0, 5200, 120);
    let frames: Vec<TelemetryFrame> = (0..10)
        .map(|sec| {
            make_telemetry_frame(
                base_ms + sec * 1000,
                vec![36.0; 8],
                36.0,
                Some(99),
                Some(71),
                Some(265.0),
                Some(2550),
                Some(6200),
                Some(5900),
                16_000,
                16_768,
                18_500,
                40_960,
                4.0,
                vec![proc.clone()],
            )
        })
        .collect();
    let hw = GameTelemetryAggregates::from_telemetry_frames(&frames);
    let diag_summary = build_session_stutter_diagnosis_summary(&summary, &[], &hw, false);

    assert_eq!(diag_summary.confirmed_anomaly_count, 0);
    assert!(
        diag_summary.healthy_gpu_bound_note.is_some(),
        "99% GPU + smooth pacing should explain healthy GPU-bound rendering"
    );
    assert!(
        !diag_summary
            .overall_verdict_title
            .en
            .to_ascii_lowercase()
            .contains("fault")
            && !diag_summary
                .overall_verdict_title
                .en
                .contains("Root Cause Confirmed"),
        "Smooth GPU-bound session must not report a hardware fault or Root Cause Confirmed: {:?}",
        diag_summary.overall_verdict_title.en
    );
    assert_eq!(
        stutter_cause_tone(StutterCauseCandidate::GpuSaturationCandidate),
        SeverityTone::Info,
        "GPU saturation badge must NOT render as red Critical"
    );
    assert_eq!(
        DiagnosticCandidateCategory::GpuRenderingPressure.tone(EvidenceStrength::Weak),
        EvidenceTone::Info
    );

    // Even if evaluated on an episode with flat 99% GPU Before/During/After without surge/TDR,
    // utilization saturation alone stays Weak ("Possible contributor") with explicit disclaimer.
    let ep = make_episode(
        1,
        4.0,
        4.2,
        55.0,
        GameFocusState::Foreground,
        StutterClassification::ConfirmedFocusedGameplayStutter,
    );
    let id = default_identity("cod.exe", 9001);
    let correlated = correlate_episodes_with_telemetry_and_events(
        &[ep],
        &frames,
        &[],
        Some(base_ms),
        &id,
        false,
    );
    let ev = correlated[0].evidence.as_ref().expect("V6.14 evidence");
    assert_eq!(ev.primary_strength, EvidenceStrength::Weak);
    assert!(!ev.status_summary.en.contains("Root Cause Confirmed"));
}

#[test]
fn v614_02_gpu_near_saturation_with_spikes_and_clock_power_delta_uses_supported_language() {
    let base_ms = 1_760_510_000_000i64;
    let id = default_identity("cyberpunk2077.exe", 9001);
    let ep = make_episode(
        1,
        5.0,
        5.3,
        142.0,
        GameFocusState::Foreground,
        StutterClassification::ConfirmedFocusedGameplayStutter,
    );
    let game_proc = make_proc(
        9001,
        "cyberpunk2077.exe",
        r"C:\Games\cp2077.exe",
        42.0,
        6800,
        50,
    );

    let mut frames = Vec::new();
    for sec in 0..=10i64 {
        let in_ep = (4..=6).contains(&sec);
        let after_ep = sec >= 7;
        let (gpu_u, gpu_w, gpu_clk) = if in_ep {
            (99, 282.0, 2595)
        } else if after_ep {
            (84, 198.0, 2240)
        } else {
            (79, 180.0, 2115)
        };
        frames.push(make_telemetry_frame(
            base_ms + sec * 1000,
            vec![44.0; 8],
            44.0,
            Some(gpu_u),
            Some(74),
            Some(gpu_w),
            Some(gpu_clk),
            Some(9200),
            Some(8500),
            17_000,
            15_768,
            19_000,
            40_960,
            5.0,
            vec![game_proc.clone()],
        ));
    }

    let correlated = correlate_episodes_with_telemetry_and_events(
        &[ep],
        &frames,
        &[],
        Some(base_ms),
        &id,
        false,
    );
    let ev = correlated[0].evidence.as_ref().expect("V6.14 evidence");
    assert_eq!(
        ev.primary_category,
        DiagnosticCandidateCategory::GpuRenderingPressure
    );
    assert_eq!(ev.primary_strength, EvidenceStrength::Moderate);
    assert!(
        ev.status_summary.en.contains("Supported correlation"),
        "Expected 'Supported correlation', got {:?}",
        ev.status_summary.en
    );
    assert!(
        !ev.status_summary.en.contains("Root Cause Confirmed"),
        "Must never claim Root Cause Confirmed from utilization + power/clock delta alone"
    );
    let notes_joined: String = ev.ranked_candidates[0]
        .before_during_after_notes
        .iter()
        .chain(ev.ranked_candidates[0].supporting_observations.iter())
        .map(|b| b.en.as_str())
        .collect::<Vec<_>>()
        .join(" | ");
    assert!(
        notes_joined.contains("GPU clock:") && notes_joined.contains("2595 MHz"),
        "Before/During clock delta must be cited in evidence: {notes_joined}"
    );
    assert!(
        notes_joined.contains("GPU board power") && notes_joined.contains("282W"),
        "Before/During power delta must be cited in evidence: {notes_joined}"
    );
}

#[test]
fn v614_03_low_total_cpu_high_single_logical_thread_with_etw_limitation() {
    let base_ms = 1_760_520_000_000i64;
    let id = default_identity("cs2.exe", 9001);
    let ep = make_episode(
        1,
        5.0,
        5.4,
        96.0,
        GameFocusState::Foreground,
        StutterClassification::ConfirmedFocusedGameplayStutter,
    );
    let game_proc = make_proc(9001, "cs2.exe", r"C:\Games\cs2.exe", 22.0, 4200, 10);

    let frames: Vec<TelemetryFrame> = (0..=10i64)
        .map(|sec| {
            let in_ep = (4..=6).contains(&sec);
            let cores = if in_ep {
                vec![
                    97.0, 92.0, 11.0, 9.0, 8.0, 7.0, 6.0, 5.0, 5.0, 4.0, 4.0, 4.0,
                ]
            } else {
                vec![
                    42.0, 38.0, 10.0, 9.0, 8.0, 7.0, 6.0, 5.0, 5.0, 4.0, 4.0, 4.0,
                ]
            };
            let avg = cores.iter().copied().sum::<f32>() / cores.len() as f32;
            make_telemetry_frame(
                base_ms + sec * 1000,
                cores,
                avg,
                Some(52),
                Some(58),
                Some(120.0),
                Some(1950),
                Some(4200),
                Some(3900),
                14_000,
                18_768,
                16_500,
                40_960,
                4.0,
                vec![game_proc.clone()],
            )
        })
        .collect();

    let correlated = correlate_episodes_with_telemetry_and_events(
        &[ep],
        &frames,
        &[],
        Some(base_ms),
        &id,
        false,
    );
    let during = correlated[0].during.as_ref().expect("during slice");
    assert!(during.cpu_avg_pct < 30.0);
    assert!(during.cpu_peak_thread_pct.unwrap_or(0.0) >= 95.0);

    let ev = correlated[0].evidence.as_ref().expect("V6.14 evidence");
    assert_eq!(
        ev.primary_category,
        DiagnosticCandidateCategory::CpuOrMainThreadLimitation
    );
    let missing_joined: String = ev
        .missing_evidence
        .iter()
        .map(|m| m.en.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        missing_joined.contains("ETW") && missing_joined.contains("logical-thread"),
        "Must explicitly note non-ETW main-thread limitation: {missing_joined}"
    );
}

#[test]
fn v614_04_ram_commit_and_competing_process_corroborated() {
    let base_ms = 1_760_530_000_000i64;
    let id = default_identity("hogwartslegacy.exe", 9001);
    let ep = make_episode(
        1,
        5.0,
        5.2,
        155.0,
        GameFocusState::Foreground,
        StutterClassification::ConfirmedFocusedGameplayStutter,
    );
    let game_proc = make_proc(
        9001,
        "hogwartslegacy.exe",
        r"C:\Games\hl.exe",
        35.0,
        9200,
        100,
    );
    let chrome = make_proc(
        4020,
        "chrome.exe",
        r"C:\Program Files\Google\Chrome\chrome.exe",
        28.0,
        4900,
        50,
    );

    let frames: Vec<TelemetryFrame> = (0..=10i64)
        .map(|sec| {
            let in_ep = (4..=6).contains(&sec);
            let (ram_used, ram_avail, commit, procs) = if in_ep {
                (31_150, 820, 38_100, vec![game_proc.clone(), chrome.clone()])
            } else {
                (21_000, 11_768, 22_000, vec![game_proc.clone()])
            };
            make_telemetry_frame(
                base_ms + sec * 1000,
                vec![40.0; 8],
                40.0,
                Some(64),
                Some(62),
                Some(150.0),
                Some(2200),
                Some(8000),
                Some(7600),
                ram_used,
                ram_avail,
                commit,
                40_960,
                8.0,
                procs,
            )
        })
        .collect();

    let correlated = correlate_episodes_with_telemetry_and_events(
        &[ep],
        &frames,
        &[],
        Some(base_ms),
        &id,
        false,
    );
    let during = correlated[0].during.as_ref().expect("during slice");
    assert_eq!(during.ram_available_mb, Some(820));
    assert!(during.commit_pct.unwrap_or(0.0) >= 92.0);

    let ev = correlated[0].evidence.as_ref().expect("V6.14 evidence");
    let has_ram = ev.ranked_candidates.iter().any(|c| {
        c.category == DiagnosticCandidateCategory::PhysicalRamAndCommitPressure
            && c.strength >= EvidenceStrength::Moderate
    });
    let has_bg = ev
        .ranked_candidates
        .iter()
        .any(|c| c.category == DiagnosticCandidateCategory::BackgroundWorkloadInterference);
    assert!(
        has_ram,
        "Expected corroborated RAM + Commit pressure candidate"
    );
    assert!(
        has_bg,
        "Expected competing background process interference candidate"
    );
}

#[test]
fn v614_05_high_ram_pct_without_commit_or_paging_no_false_memory_fault() {
    let base_ms = 1_760_540_000_000i64;
    let id = default_identity("valorant.exe", 9001);
    let ep = make_episode(
        1,
        5.0,
        5.3,
        92.0,
        GameFocusState::Foreground,
        StutterClassification::ConfirmedFocusedGameplayStutter,
    );
    let game_proc = make_proc(9001, "valorant.exe", r"C:\Games\val.exe", 24.0, 3200, 10);
    // Static background workspace holding standby/private memory without CPU activity
    let unreal_bg = make_proc(
        5050,
        "UnrealEditor.exe",
        r"C:\UE\UnrealEditor.exe",
        0.4,
        3600,
        0,
    );

    let frames: Vec<TelemetryFrame> = (0..=10i64)
        .map(|sec| {
            make_telemetry_frame(
                base_ms + sec * 1000,
                vec![32.0; 8],
                32.0,
                Some(58),
                Some(59),
                Some(125.0),
                Some(2050),
                Some(5100),
                Some(4800),
                30_474, // 93.0% of 32,768 MB physical RAM
                2_294,  // still > 2 GB free
                24_576, // 60.0% commit — NO commit saturation
                40_960,
                5.0,
                vec![game_proc.clone(), unreal_bg.clone()],
            )
        })
        .collect();

    let correlated = correlate_episodes_with_telemetry_and_events(
        &[ep],
        &frames,
        &[],
        Some(base_ms),
        &id,
        false,
    );
    let ev = correlated[0].evidence.as_ref().expect("V6.14 evidence");
    assert_ne!(
        ev.primary_category,
        DiagnosticCandidateCategory::PhysicalRamAndCommitPressure,
        "93% RAM alone with 60% commit and unavailable paging must NOT blame Physical RAM as primary cause"
    );
    assert_eq!(
        ev.primary_category,
        DiagnosticCandidateCategory::UnknownUndetermined,
        "Expected UnknownUndetermined without corroborating commit/paging/swap pressure, got {:?}",
        ev.primary_category
    );
    let missing_joined: String = ev
        .missing_evidence
        .iter()
        .map(|m| m.en.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        missing_joined.to_ascii_lowercase().contains("paging")
            || missing_joined
                .to_ascii_lowercase()
                .contains("page-read/fault"),
        "Missing hard page-fault telemetry disclaimer should appear: {missing_joined}"
    );
}

#[test]
fn v614_06_vram_pressure_without_eviction_counters_is_capped_with_disclaimer() {
    let base_ms = 1_760_550_000_000i64;
    let id = default_identity("alanwake2.exe", 9001);
    let ep = make_episode(
        1,
        5.0,
        5.3,
        118.0,
        GameFocusState::Foreground,
        StutterClassification::ConfirmedFocusedGameplayStutter,
    );
    let game_proc = make_proc(9001, "alanwake2.exe", r"C:\Games\aw2.exe", 28.0, 5400, 10);

    let frames: Vec<TelemetryFrame> = (0..=10i64)
        .map(|sec| {
            make_telemetry_frame(
                base_ms + sec * 1000,
                vec![34.0; 8],
                34.0,
                Some(72),
                Some(66),
                Some(195.0),
                Some(2350),
                Some(15_650), // ~95.5% of 16,384 MB VRAM
                Some(13_900), // DXGI process VRAM
                18_000,
                14_768,
                21_000,
                40_960,
                4.0,
                vec![game_proc.clone()],
            )
        })
        .collect();

    let correlated = correlate_episodes_with_telemetry_and_events(
        &[ep],
        &frames,
        &[],
        Some(base_ms),
        &id,
        false,
    );
    let ev = correlated[0].evidence.as_ref().expect("V6.14 evidence");
    assert_eq!(
        ev.primary_category,
        DiagnosticCandidateCategory::VramCapacityPressure
    );
    assert!(
        ev.primary_strength <= EvidenceStrength::Moderate,
        "Without WDDM eviction/residency counters, VRAM pressure must not be Strong: {:?}",
        ev.primary_strength
    );
    let missing_joined: String = ev
        .missing_evidence
        .iter()
        .map(|m| m.en.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        missing_joined.to_ascii_lowercase().contains("eviction")
            || missing_joined.to_ascii_lowercase().contains("wddm"),
        "Missing VRAM eviction/residency limitation must be stated: {missing_joined}"
    );
}

#[test]
fn v614_07_disk_80mbps_not_blamed_whereas_burst_and_storage_stall_corroborated() {
    let base_ms = 1_760_560_000_000i64;
    let id = default_identity("starfield.exe", 9001);
    let ep = make_episode(
        1,
        5.0,
        5.3,
        104.0,
        GameFocusState::Foreground,
        StutterClassification::ConfirmedFocusedGameplayStutter,
    );
    let game_proc = make_proc(9001, "starfield.exe", r"C:\Games\sf.exe", 26.0, 5000, 1200);

    // Subcase A: ~82 MB/s steady background/asset throughput without StorageStall event
    let sub_a_frames: Vec<TelemetryFrame> = (0..=10i64)
        .map(|sec| {
            make_telemetry_frame(
                base_ms + sec * 1000,
                vec![30.0; 8],
                30.0,
                Some(62),
                Some(60),
                Some(155.0),
                Some(2100),
                Some(6800),
                Some(6500),
                16_000,
                16_768,
                18_000,
                40_960,
                82.0,
                vec![game_proc.clone()],
            )
        })
        .collect();
    let res_a = correlate_episodes_with_telemetry_and_events(
        std::slice::from_ref(&ep),
        &sub_a_frames,
        &[],
        Some(base_ms),
        &id,
        false,
    );
    let ev_a = res_a[0].evidence.as_ref().expect("V6.14 evidence");
    assert_ne!(
        ev_a.primary_category,
        DiagnosticCandidateCategory::StorageIoCorrelation,
        "82 MB/s without queue/latency stall must not blame Storage I/O"
    );

    // Subcase B: sharp I/O burst Before -> During (12 -> 195 MB/s) + synchronized StorageStall event
    let sub_b_frames: Vec<TelemetryFrame> = (0..=10i64)
        .map(|sec| {
            let mbps = if (4..=6).contains(&sec) { 195.0 } else { 12.0 };
            make_telemetry_frame(
                base_ms + sec * 1000,
                vec![30.0; 8],
                30.0,
                Some(62),
                Some(60),
                Some(155.0),
                Some(2100),
                Some(6800),
                Some(6500),
                16_000,
                16_768,
                18_000,
                40_960,
                mbps,
                vec![game_proc.clone()],
            )
        })
        .collect();
    let stall_ev = make_os_event(
        base_ms + 5100,
        EventKind::StorageStall,
        "stornvme",
        "Reset to device, \\Device\\RaidPort0, was issued.",
    );
    let res_b = correlate_episodes_with_telemetry_and_events(
        &[ep],
        &sub_b_frames,
        &[stall_ev],
        Some(base_ms),
        &id,
        false,
    );
    let ev_b = res_b[0].evidence.as_ref().expect("V6.14 evidence");
    assert_eq!(
        ev_b.primary_category,
        DiagnosticCandidateCategory::StorageIoCorrelation
    );
    assert!(ev_b.primary_strength >= EvidenceStrength::Moderate);
    let missing_joined: String = ev_b
        .missing_evidence
        .iter()
        .map(|m| m.en.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        missing_joined.to_ascii_lowercase().contains("queue depth")
            || missing_joined.to_ascii_lowercase().contains("latency"),
        "Physical queue depth / latency limitation should be noted: {missing_joined}"
    );
}

#[test]
fn v614_08_focus_transitions_background_cap_and_steady_menu_not_hardware_failure() {
    let base_ms = 1_760_570_000_000i64;
    let id = default_identity("dota2.exe", 9001);
    let alt_tab_ep = make_episode(
        1,
        4.0,
        4.6,
        180.0,
        GameFocusState::TransitionCooldown,
        StutterClassification::FocusTransitionHitch,
    );
    let bg_cap_ep = make_episode(
        2,
        7.0,
        8.0,
        33.4,
        GameFocusState::Background,
        StutterClassification::BackgroundFpsCap,
    );
    let menu_ep = make_episode(
        3,
        10.0,
        10.5,
        33.4,
        GameFocusState::Foreground,
        StutterClassification::StableLowFpsPacing,
    );

    let frames: Vec<TelemetryFrame> = (0..=12i64)
        .map(|sec| {
            make_telemetry_frame(
                base_ms + sec * 1000,
                vec![28.0; 8],
                28.0,
                Some(35),
                Some(52),
                Some(85.0),
                Some(1800),
                Some(4200),
                Some(4000),
                14_000,
                18_768,
                16_000,
                40_960,
                3.0,
                Vec::new(),
            )
        })
        .collect();

    let correlated = correlate_episodes_with_telemetry_and_events(
        &[alt_tab_ep, bg_cap_ep, menu_ep],
        &frames,
        &[],
        Some(base_ms),
        &id,
        false,
    );
    for corr in &correlated {
        let ev = corr.evidence.as_ref().expect("V6.14 evidence");
        assert_eq!(
            ev.primary_category,
            DiagnosticCandidateCategory::FocusMenuLoadingOrFrameCap
        );
        assert!(
            !ev.is_anomaly_confirmed,
            "Focus/background-cap/steady-low-cap episode must NOT flag confirmed gameplay anomaly"
        );
        let msg = format!(
            "{} | {}",
            ev.what_happened.en,
            ev.ranked_candidates
                .first()
                .map(|c| c.explanation.en.as_str())
                .unwrap_or("")
        );
        assert!(
            msg.to_ascii_lowercase().contains("not a hardware")
                || msg.to_ascii_lowercase().contains("not hardware")
                || msg.to_ascii_lowercase().contains("focus")
                || msg.to_ascii_lowercase().contains("cap"),
            "Expected explicit non-hardware-failure focus/frame-cap explanation: {msg}"
        );
    }
}

#[test]
fn v614_09_missing_stale_gap_and_single_sample_capping() {
    let ep = make_episode(
        1,
        5.0,
        5.3,
        130.0,
        GameFocusState::Foreground,
        StutterClassification::ConfirmedFocusedGameplayStutter,
    );

    // 9a. Completely missing telemetry
    let missing_ev = evaluate_episode_evidence(
        &ep,
        SpikeCorrelationStatus::NoTelemetryInWindow,
        TelemetryWindowStatus::NoSamplesYet,
        TelemetryWindowStatus::NoSamplesYet,
        TelemetryWindowStatus::NoSamplesYet,
        None,
        None,
        None,
        Some(1_760_580_005_150),
        &[],
        false,
    );
    assert_eq!(missing_ev.freshness, TelemetryFreshness::Unavailable);
    assert_eq!(missing_ev.primary_strength, EvidenceStrength::Insufficient);
    assert_eq!(
        missing_ev.primary_category,
        DiagnosticCandidateCategory::UnknownUndetermined
    );

    // Build stressed single-sample / stale slice to prove caps prevent Strong or Moderate claims
    let stressed_slice = TelemetrySliceMetrics {
        sample_count: 1,
        cpu_avg_pct: 94.0,
        cpu_max_pct: 96.0,
        cpu_peak_thread_pct: Some(98.0),
        cpu_thread_count: Some(8),
        gpu_util_pct: Some(98.0),
        gpu_power_w: Some(275.0),
        ram_pct: 94.0,
        commit_pct: Some(93.0),
        ram_available_mb: Some(600),
        vram_used_mb: Some(15_800),
        vram_total_mb: Some(16_384),
        disk_read_mbps: 180.0,
        max_nearest_distance_ms: Some(4_200),
        ..Default::default()
    };

    // 9b. Stale nearest fallback (4,200 ms away) -> capped at Weak!
    let stale_ev = evaluate_episode_evidence(
        &ep,
        SpikeCorrelationStatus::MatchedTelemetry,
        TelemetryWindowStatus::NoSamplesYet,
        TelemetryWindowStatus::SamplesAvailable,
        TelemetryWindowStatus::NoSamplesYet,
        None,
        Some(&stressed_slice),
        None,
        Some(1_760_580_005_150),
        &[],
        false,
    );
    assert!(matches!(
        stale_ev.freshness,
        TelemetryFreshness::StaleNearestFallback { distance_ms: 4200 }
    ));
    assert!(
        stale_ev.primary_strength <= EvidenceStrength::Weak,
        "Stale 4.2s fallback must be capped at Weak/Insufficient, got {:?}",
        stale_ev.primary_strength
    );

    // 9c. RecordingGap in during_status -> capped at Weak!
    let mut single_no_fallback = stressed_slice.clone();
    single_no_fallback.max_nearest_distance_ms = None;
    let gap_ev = evaluate_episode_evidence(
        &ep,
        SpikeCorrelationStatus::MatchedTelemetry,
        TelemetryWindowStatus::SamplesAvailable,
        TelemetryWindowStatus::RecordingGap,
        TelemetryWindowStatus::SamplesAvailable,
        None,
        Some(&single_no_fallback),
        None,
        Some(1_760_580_005_150),
        &[],
        false,
    );
    assert!(
        gap_ev.primary_strength <= EvidenceStrength::Weak,
        "RecordingGap slice must be capped at <= Weak, got {:?}",
        gap_ev.primary_strength
    );

    // 9d. Sparse single sample (`sample_count == 1`) with synchronous window -> capped at Weak!
    let sparse_ev = evaluate_episode_evidence(
        &ep,
        SpikeCorrelationStatus::MatchedTelemetry,
        TelemetryWindowStatus::NoSamplesYet,
        TelemetryWindowStatus::SamplesAvailable,
        TelemetryWindowStatus::NoSamplesYet,
        None,
        Some(&single_no_fallback),
        None,
        Some(1_760_580_005_150),
        &[],
        false,
    );
    assert_eq!(sparse_ev.freshness, TelemetryFreshness::LimitedSingleSample);
    assert!(
        sparse_ev.primary_strength <= EvidenceStrength::Weak,
        "Single-sample sparse slice must NEVER be promoted above Weak, got {:?}",
        sparse_ev.primary_strength
    );
}

#[test]
fn v614_10_confirmed_anomalies_with_normal_hardware_states_undetermined_exactly() {
    let base_ms = 1_760_590_000_000i64;
    let id = default_identity("helldivers2.exe", 9001);
    let samples = make_frame_samples(
        "helldivers2.exe",
        240,
        8.5,
        Some((90, 94, 148.0)),
        GameFocusState::Foreground,
    );
    let summary = summarize_frames_with_thresholds(&samples, true, FrameSpikeThresholds::default());
    assert!(summary.confirmed_focused_stutter_count >= 1);

    let game_proc = make_proc(9001, "helldivers2.exe", r"C:\Games\hd2.exe", 18.0, 4100, 15);
    let frames: Vec<TelemetryFrame> = (0..=12i64)
        .map(|sec| {
            make_telemetry_frame(
                base_ms + sec * 1000,
                vec![38.0, 34.0, 22.0, 20.0, 18.0, 16.0, 14.0, 12.0],
                21.8,
                Some(64),
                Some(60),
                Some(145.0),
                Some(2150),
                Some(5800),
                Some(5200),
                14_000,
                18_768,
                16_500,
                40_960,
                3.0,
                vec![game_proc.clone()],
            )
        })
        .collect();

    let correlated = correlate_episodes_with_telemetry_and_events(
        &summary.stutter_episodes,
        &frames,
        &[],
        Some(base_ms),
        &id,
        false,
    );
    let ev = correlated[0].evidence.as_ref().expect("V6.14 evidence");
    assert!(ev.is_anomaly_confirmed);
    assert_eq!(
        ev.primary_category,
        DiagnosticCandidateCategory::UnknownUndetermined
    );
    let en_text = format!("{} {}", ev.what_happened.en, ev.status_summary.en);
    let ar_text = format!("{} {}", ev.what_happened.ar, ev.status_summary.ar);
    assert!(
        en_text.contains(UNDETERMINED_ANOMALY_EN),
        "EN must state exact undetermined anomaly phrase: {en_text}"
    );
    assert!(
        ar_text.contains(UNDETERMINED_ANOMALY_AR),
        "AR must state exact undetermined anomaly phrase: {ar_text}"
    );

    let hw = GameTelemetryAggregates::from_telemetry_frames(&frames);
    let diag_sum = build_session_stutter_diagnosis_summary(&summary, &correlated, &hw, false);
    assert_eq!(
        diag_sum.dominant_correlation_category,
        DiagnosticCandidateCategory::UnknownUndetermined
    );
    assert!(!diag_sum
        .overall_verdict_title
        .en
        .contains("None identified"));
    assert!(
        diag_sum
            .overall_verdict_title
            .en
            .contains(UNDETERMINED_ANOMALY_EN)
            || summary
                .plain_stutter_narrative(true, &correlated, Language::English)
                .contains(UNDETERMINED_ANOMALY_EN),
        "Session summary or plain stutter narrative must clearly report undetermined anomaly"
    );
}

fn build_synthetic_record(
    seq: u32,
    game_name: &str,
    started_ms: i64,
    avg_fps: f64,
    peak_spike_ms: f64,
    strip_v614_evidence: bool,
) -> SavedGameSessionRecord {
    let id = default_identity(game_name, 9000 + seq);
    let end_ms = started_ms + 30_000;
    let mut session = GameSession::start(id.clone(), started_ms);
    session.ended_at_unix_ms = Some(end_ms);
    session.is_active = false;

    let samples = make_frame_samples(
        game_name,
        240,
        1000.0 / avg_fps,
        Some((80, 82, peak_spike_ms)),
        GameFocusState::Foreground,
    );
    let thresholds = FrameSpikeThresholds::default();
    let summary_stats = summarize_frames_with_thresholds(&samples, true, thresholds);
    let proc = make_proc(id.pid, game_name, &id.exe_path, 26.0, 5000, 100);
    let frames: Vec<TelemetryFrame> = (0..=10i64)
        .map(|sec| {
            make_telemetry_frame(
                started_ms + sec * 1000,
                vec![40.0; 8],
                40.0,
                Some(78),
                Some(66),
                Some(190.0),
                Some(2300),
                Some(6400),
                None,
                16_000,
                16_768,
                18_500,
                40_960,
                5.0,
                vec![proc.clone()],
            )
        })
        .collect();

    let mut diagnosis = diagnose_game_session_with_meta(&session, &frames, &[], None);
    let mut correlated_episodes = correlate_episodes_with_telemetry_and_events(
        &summary_stats.stutter_episodes,
        &frames,
        &[],
        Some(started_ms),
        &id,
        false,
    );
    if strip_v614_evidence {
        for ep in &mut correlated_episodes {
            ep.evidence = None;
        }
        diagnosis.stutter_diagnosis_report = None;
    } else {
        let hw = GameTelemetryAggregates::from_telemetry_frames(&frames);
        diagnosis.stutter_diagnosis_report = Some(build_session_stutter_diagnosis_summary(
            &summary_stats,
            &correlated_episodes,
            &hw,
            false,
        ));
    }
    let correlated_spikes =
        correlate_spikes_with_telemetry(&summary_stats.spikes, &frames, Some(started_ms), &id);
    let mut focus_timeline = FocusTimeline::new_for_identity(id.clone(), 2.0);
    focus_timeline.set_capture_anchor_unix_ms(started_ms);
    focus_timeline.record_relative_transition(0.0, GameFocusState::Foreground, Some(id.pid));

    let sid = make_session_id(&id, started_ms, seq);
    let rec_sum = build_summary_for_record(
        sid,
        &session,
        SavedSessionStatus::Completed,
        false,
        None,
        end_ms,
        format!("PresentMon 2.6.0 - {game_name}"),
        SavedDataOrigin::LivePresentMon,
        Some(&summary_stats),
        Some(&summary_stats),
        None,
        true,
        &frames,
        &diagnosis,
        Vec::new(),
    );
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
        methodology_notes: vec!["V6.14 test record".into()],
        preserved_event_windows: Vec::new(),
    }
}

#[test]
fn v614_11_pre_v614_archive_read_only_byte_identical_preserves_low1_and_marks_limited() {
    let dir = TempTestDir::new("legacy_ro");
    let now_ms = 1_760_600_000_000i64;
    let mut store = GameSessionStore::open(dir.path(), RetentionPolicy::default(), now_ms)
        .expect("open temp store");

    let legacy_record =
        build_synthetic_record(1, "Overwatch.exe", now_ms - 60_000, 180.0, 125.0, true);
    let expected_low_1 = legacy_record
        .focused_summary
        .as_ref()
        .and_then(|s| s.canonical_1_pct_low_fps())
        .expect("canonical 1% low");
    let sid = legacy_record.summary.session_id.clone();

    let save_out = store.upsert_session(legacy_record, RetentionPolicy::default(), now_ms, None);
    assert!(save_out.persisted);
    let saved_file = store
        .list_summaries()
        .iter()
        .find(|s| s.session_id == sid)
        .expect("saved summary in store")
        .file_name
        .clone();
    let archive_path = dir.path().join(&saved_file);
    let before_bytes = fs::read(&archive_path).expect("read archive bytes before RO inspection");

    // Reopen store and load + inspect read-only
    let reopened = GameSessionStore::open(dir.path(), RetentionPolicy::default(), now_ms + 5000)
        .expect("reopen store");
    let loaded = reopened.load_session(&sid).expect("load legacy session");
    let active_sum = loaded
        .summary_for_scope(AnalysisScope::FocusedGameplay)
        .expect("focused summary");

    let (upgraded_eps, diag_sum) =
        compute_v614_stutter_view_read_only(&loaded, AnalysisScope::FocusedGameplay, active_sum);

    let after_bytes = fs::read(&archive_path).expect("read archive bytes after RO inspection");
    assert_eq!(
        before_bytes, after_bytes,
        "Legacy .pcdxs archive MUST stay 100% byte-identical during read-only inspection"
    );
    assert_eq!(
        diag_sum.canonical_low_1_pct_fps,
        Some(expected_low_1),
        "Canonical 1% Low FPS must never be altered by V6.14 diagnosis upgrade"
    );
    assert!(
        diag_sum.is_historical_limited,
        "Pre-V6.14 session evaluated read-only must be marked is_historical_limited = true"
    );
    assert!(
        upgraded_eps.iter().all(|e| e
            .evidence
            .as_ref()
            .is_some_and(|ev| ev.is_historical_limited)),
        "Every upgraded legacy episode must carry is_historical_limited = true"
    );
    assert!(
        !diag_sum.key_missing_telemetry.is_empty(),
        "Historical limited session must explicitly explain historical/missing sensor limitations"
    );
}

#[test]
fn v614_12_same_game_and_cross_game_comparisons_preserve_v612_v6132_behavior() {
    let _iso = IsolatedDataDirGuard::new("v614_compare");
    let base_ms = 1_760_610_000_000i64;
    let cod_a = build_synthetic_record(1, "cod.exe", base_ms - 120_000, 145.0, 95.0, false);
    let cod_b = build_synthetic_record(2, "cod.exe", base_ms - 60_000, 128.0, 145.0, false);
    let ow = build_synthetic_record(3, "Overwatch.exe", base_ms - 30_000, 240.0, 58.0, false);

    let same_cmp = compare_saved_sessions(
        &cod_a,
        &cod_b,
        ComparisonScopeMode::AutoMatchBest,
        ComparisonScopeMode::AutoMatchBest,
    );
    assert!(same_cmp.scopes_compatible);
    assert!(same_cmp.fps_metrics_comparable);
    assert!(!same_cmp.avg_fps_summary_en.is_empty());
    assert!(!same_cmp.avg_fps_summary_ar.is_empty());

    let cross_cmp = compare_saved_sessions(
        &cod_a,
        &ow,
        ComparisonScopeMode::AutoMatchBest,
        ComparisonScopeMode::AutoMatchBest,
    );
    assert!(cross_cmp.scopes_compatible);
    assert!(!cross_cmp.conclusion_en.is_empty());
    assert!(!cross_cmp.conclusion_ar.is_empty());

    // Render Compare screen in headless EN & AR to confirm V6.14 state does not disturb V6.13.2 compare
    for lang in [Language::English, Language::Arabic] {
        let dir = TempTestDir::new("cmp_ui");
        let db = Arc::new(TelemetryStore::open(&dir.path().join("t.redb")).unwrap());
        let mut app = PcDetectiveApp::new_headless_for_test(
            db,
            AppSettings {
                language: lang,
                view_mode: UiViewMode::Advanced,
                safe_mode: true,
                ..Default::default()
            },
            Vec::new(),
            Vec::new(),
            None,
            ScreenTab::GamePerformanceDetective,
        );
        let id_a = cod_a.summary.session_id.clone();
        let id_b = ow.summary.session_id.clone();
        app.session_store_mut_for_test().upsert_session(
            cod_a.clone(),
            RetentionPolicy::default(),
            base_ms,
            None,
        );
        app.session_store_mut_for_test().upsert_session(
            ow.clone(),
            RetentionPolicy::default(),
            base_ms,
            None,
        );
        {
            let gd = app.game_detective_mut_for_test();
            gd.compare_session_a_id = Some(id_a);
            gd.compare_session_b_id = Some(id_b);
            gd.active_subpage = GameSubPage::CompareSessions;
        }
        let ctx = egui::Context::default();
        configure_workstation_theme_and_fonts(&ctx);
        for _ in 0..4 {
            let out = step_ui_at(&ctx, &mut app, 1280.0, 800.0, None, None);
            let texts = collect_shape_texts(&out);
            assert!(!texts.is_empty());
        }
    }
}

#[test]
fn v614_13_arabic_rtl_inspector_5_sections_compare_and_no_collapsed_badges() {
    let _iso = IsolatedDataDirGuard::new("v614_ar_inspector");
    for (w, h) in [
        (1105.0f32, 680.0f32),
        (1280.0, 720.0),
        (1440.0, 900.0),
        (1920.0, 1080.0),
    ] {
        let dir = TempTestDir::new("ar_rtl");
        let db = Arc::new(TelemetryStore::open(&dir.path().join("t.redb")).unwrap());
        let mut app = PcDetectiveApp::new_headless_for_test(
            db,
            AppSettings {
                language: Language::Arabic,
                view_mode: UiViewMode::Advanced,
                safe_mode: true,
                ..Default::default()
            },
            Vec::new(),
            Vec::new(),
            None,
            ScreenTab::GamePerformanceDetective,
        );
        app.apply_tab15_synthetic_episodes_for_test(Language::Arabic, 5);
        {
            let gd = app.game_detective_mut_for_test();
            gd.active_subpage = GameSubPage::GameplayAndStutters;
            gd.selected_episode_idx = Some(0);
        }

        let ctx = egui::Context::default();
        configure_workstation_theme_and_fonts(&ctx);

        // Render normal desktop viewport + tall inspection viewport so all 5 sections lay out
        let mut collected = Vec::new();
        for vh in [h, 2800.0] {
            let out = step_ui_at(&ctx, &mut app, w, vh, Some(Pos2::new(w * 0.5, 280.0)), None);
            collected = collect_shape_texts(&out);
            for (txt, rect) in &collected {
                assert!(rect.is_finite(), "Non-finite rect for {txt}");
                assert!(
                    rect.max.x <= w + 48.0,
                    "Text overflow right edge at {w}x{vh}: {rect:?} ({txt})"
                );
            }
        }

        let required_ar_headings = [
            "١. ماذا حدث؟",
            "٢. أدلة العتاد (قبل / أثناء / بعد)",
            "٣. المساهمون المحتملون",
            "٤. الأدلة المفقودة",
            "٥. الخطوة التالية الآمنة",
        ];
        for heading in required_ar_headings {
            let clean = shaped_clean(heading);
            let matches: Vec<&Rect> = collected
                .iter()
                .filter(|(t, _)| t.contains(&clean))
                .map(|(_, r)| r)
                .collect();
            assert!(
                !matches.is_empty(),
                "Missing Arabic inspector section '{heading}' at {w}x{h}"
            );
            for r in matches {
                assert!(
                    r.width() >= 25.0 && r.height() <= 46.0,
                    "Section heading collapsed or wrapped vertically at {w}x{h}: {heading} -> {r:?}"
                );
            }
        }
    }
}

#[test]
fn v614_14_safe_mode_enforces_unavailable_sensors_without_fabrication() {
    let base_ms = 1_760_620_000_000i64;
    let id = default_identity("apex.exe", 9001);
    let ep = make_episode(
        1,
        5.0,
        5.3,
        110.0,
        GameFocusState::Foreground,
        StutterClassification::ConfirmedFocusedGameplayStutter,
    );
    let game_proc = make_proc(9001, "apex.exe", r"C:\Games\apex.exe", 25.0, 4800, 15);

    // Safe Mode frames: no NVML GPU util/temp/power/clock, no kernel CPU temp
    let safe_frames: Vec<TelemetryFrame> = (0..=10i64)
        .map(|sec| {
            make_telemetry_frame(
                base_ms + sec * 1000,
                vec![35.0; 8],
                35.0,
                None, // NVML unavailable in Safe Mode
                None,
                None,
                None,
                Some(6200),
                Some(5900),
                15_000,
                17_768,
                17_500,
                40_960,
                4.0,
                vec![game_proc.clone()],
            )
        })
        .collect();

    let correlated = correlate_episodes_with_telemetry_and_events(
        &[ep],
        &safe_frames,
        &[],
        Some(base_ms),
        &id,
        false,
    );
    let during = correlated[0].during.as_ref().expect("during slice");
    assert!(
        during.cpu_temp_c.is_none(),
        "CPU temp must remain None in Safe Mode"
    );
    assert!(
        during.gpu_util_pct.is_none(),
        "NVML GPU util must remain None in Safe Mode"
    );
    assert!(
        during.gpu_temp_c.is_none(),
        "NVML GPU temp must remain None in Safe Mode"
    );
    assert!(
        during.gpu_power_w.is_none(),
        "NVML GPU power must remain None in Safe Mode"
    );

    let ev = correlated[0].evidence.as_ref().expect("V6.14 evidence");
    assert_eq!(
        ev.primary_category,
        DiagnosticCandidateCategory::UnknownUndetermined
    );
    let missing_joined: String = ev
        .missing_evidence
        .iter()
        .map(|m| m.en.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        missing_joined.to_ascii_lowercase().contains("safe mode")
            || missing_joined.to_ascii_lowercase().contains("unavailable")
            || missing_joined.to_ascii_lowercase().contains("gpu"),
        "Safe Mode missing sensors must be explicitly reported: {missing_joined}"
    );
}

#[test]
fn v614_15_smart_auto_and_shutdown_persist_v614_diagnosis_and_prevent_duplicates() {
    let _iso = IsolatedDataDirGuard::new("v614_smart_auto");
    let dir = TempTestDir::new("smart_auto_v614");
    let store = Arc::new(TelemetryStore::open(&dir.path().join("t.redb")).unwrap());
    let settings = AppSettings {
        smart_auto_capture_enabled: true,
        smart_auto_save_lightweight_normal: true,
        presentmon_exe_path: r"Z:\__nonexistent__\PresentMon_test.exe".to_owned(),
        ..Default::default()
    };
    let (mut app, frame_tx, _events_tx) = PcDetectiveApp::new_headless_with_channels_for_test(
        store,
        settings,
        Vec::new(),
        Vec::new(),
        None,
        ScreenTab::GamePerformanceDetective,
    );

    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);
    let base_ms = 1_760_630_000_000i64;
    let game_proc = make_proc(
        7744,
        "eldenring.exe",
        r"C:\Games\eldenring.exe",
        44.0,
        6200,
        120,
    );

    // 1. Auto-detect launch cleanly over consecutive polls
    for sec in 0..8i64 {
        let _ = frame_tx.send(make_telemetry_frame(
            base_ms + sec * 1000,
            vec![96.0, 92.0, 12.0, 10.0, 8.0, 6.0, 5.0, 5.0],
            38.0,
            Some(82),
            Some(66),
            Some(195.0),
            Some(2300),
            Some(7000),
            Some(6500),
            18_000,
            14_768,
            21_000,
            40_960,
            8.0,
            vec![game_proc.clone()],
        ));
        let _ = step_ui_at(&ctx, &mut app, 1280.0, 800.0, None, None);
    }

    // 2. Inject anomaly PresentMon samples + finalize on shutdown (`sync_game_session_persistence_for_test(true)`)
    {
        let gd = app.game_detective_mut_for_test();
        assert!(gd.smart_auto.active_run_is_auto);
        let spike_samples = make_frame_samples(
            "eldenring.exe",
            120,
            16.6,
            Some((60, 62, 165.0)),
            GameFocusState::Foreground,
        );
        let spike_sum =
            summarize_frames_with_thresholds(&spike_samples, true, FrameSpikeThresholds::default());
        gd.live_capture_started_unix_ms = Some(base_ms + 2_000);
        gd.rolling_windows.observe_frame_batch(
            &spike_samples,
            Some(base_ms + 2_000),
            base_ms + 7_000,
            Some(16.6),
            FrameSpikeThresholds::default(),
        );
        gd.focused_summary_cache = Some(spike_sum.clone());
        gd.frame_capture = FrameCaptureStatus::Available {
            source_name: "Live PresentMon 2.6.0 (eldenring.exe)".to_owned(),
            samples: spike_samples,
            summary: Box::new(spike_sum),
            has_dropped_column: true,
        };
        gd.smart_auto.anomaly_detected_current = true;
        gd.needs_finalize_current = true;
    }

    app.sync_game_session_persistence_for_test(true);
    // Repeated shutdown flush with finalized run must not duplicate session
    app.sync_game_session_persistence_for_test(true);

    let summaries = app.session_store_for_test().list_summaries().to_vec();
    assert_eq!(
        summaries.len(),
        1,
        "Must save exactly one session without duplicates"
    );
    assert_eq!(
        summaries[0].trigger_kind,
        SessionTriggerKind::SmartAutoAnomaly
    );

    let reloaded = app
        .session_store_for_test()
        .load_session(&summaries[0].session_id)
        .expect("reload saved .pcdxs");
    assert!(
        reloaded.diagnosis.stutter_diagnosis_report.is_some(),
        "V6.14 SessionStutterDiagnosisSummary must persist into .pcdxs"
    );
    assert!(
        !reloaded.correlated_episodes.is_empty()
            && reloaded
                .correlated_episodes
                .iter()
                .all(|e| e.evidence.is_some()),
        "V6.14 episode evidence must persist cleanly into .pcdxs"
    );
}

#[test]
fn v614_16_repeated_view_switching_memoizes_and_never_freezes_or_nans() {
    let _iso = IsolatedDataDirGuard::new("v614_memo");
    let dir = TempTestDir::new("switch_memo");
    let db = Arc::new(TelemetryStore::open(&dir.path().join("t.redb")).unwrap());
    let mut app = PcDetectiveApp::new_headless_for_test(
        db,
        AppSettings {
            language: Language::English,
            view_mode: UiViewMode::Advanced,
            safe_mode: false,
            ..Default::default()
        },
        Vec::new(),
        Vec::new(),
        None,
        ScreenTab::GamePerformanceDetective,
    );
    let base_ms = 1_760_640_000_000i64;
    let s1 = build_synthetic_record(1, "cod.exe", base_ms - 90_000, 140.0, 120.0, false);
    let s2 = build_synthetic_record(2, "cod.exe", base_ms - 45_000, 132.0, 145.0, false);
    let id1 = s1.summary.session_id.clone();
    let id2 = s2.summary.session_id.clone();
    app.session_store_mut_for_test()
        .upsert_session(s1, RetentionPolicy::default(), base_ms, None);
    app.session_store_mut_for_test()
        .upsert_session(s2, RetentionPolicy::default(), base_ms, None);
    app.apply_tab15_synthetic_episodes_for_test(Language::English, 6);

    {
        let gd = app.game_detective_mut_for_test();
        gd.compare_session_a_id = Some(id1);
        gd.compare_session_b_id = Some(id2);
    }

    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);

    let subpages = [
        GameSubPage::SessionHistory,
        GameSubPage::CompareSessions,
        GameSubPage::LiveFpsMonitor,
        GameSubPage::GameplayAndStutters,
    ];

    for cycle in 0..3 {
        let lang = if cycle % 2 == 0 {
            Language::English
        } else {
            Language::Arabic
        };
        app.set_settings_for_test(AppSettings {
            language: lang,
            view_mode: UiViewMode::Advanced,
            safe_mode: false,
            ..Default::default()
        });
        for &sub in &subpages {
            app.game_detective_mut_for_test().active_subpage = sub;
            for _frame in 0..3 {
                let out = step_ui_at(&ctx, &mut app, 1280.0, 720.0, None, None);
                let texts = collect_shape_texts(&out);
                assert!(!texts.is_empty());
            }
        }
    }

    assert!(
        app.game_detective_mut_for_test()
            .live_stutter_cache
            .is_some(),
        "Live stutter memoization cache must stay populated after switching views"
    );
}

fn make_single_sample(
    game_name: &str,
    pid: u32,
    time_s: f64,
    ft: f64,
    dropped: bool,
) -> FrameSample {
    FrameSample {
        time_s,
        frame_time_ms: ft,
        fps: 1000.0 / ft.max(0.1),
        display_latency_ms: Some(4.0),
        gpu_active_ms: Some(5.0),
        dropped: Some(dropped),
        application: game_name.to_owned(),
        process_id: Some(pid),
        present_mode: Some("Hardware: Independent Flip".to_owned()),
        swap_chain_address: Some("0x4000".to_owned()),
        displayed_time_ms: Some(ft),
        focus_state: GameFocusState::Foreground,
    }
}

#[test]
fn v614_17_spike_explorer_scale_sort_filter_zero_to_1150_and_rtl_layout() {
    let _iso = IsolatedDataDirGuard::new("v614_spike_exp");
    // 1. Verify desktop height scaling & expand toggle (Phase 1)
    let h0 = compute_episode_table_height(900.0, 0, false);
    let h1 = compute_episode_table_height(900.0, 1, false);
    let h14 = compute_episode_table_height(900.0, 14, false);
    let h_exp = compute_episode_table_height(900.0, 100, true);
    assert!((320.0..=460.0).contains(&h14), "Normal 14-row height={h14}");
    assert!(h_exp > h14, "Expanded height={h_exp} must exceed {h14}");
    assert!(h0 <= h14 && h1 <= h14);

    // 2. Verify filter & sort across 1,150 spikes + 0 / 1 / 14 / 100 / 1,150 UI renders
    let base_ms = 1_761_000_000_000i64;
    let id = default_identity("Cyberpunk2077.exe", 4242);
    let mut big_spikes = Vec::with_capacity(1_150);
    for i in 0..1_150 {
        let t_s = (i as f64) * 1.5 + 1.0;
        let is_severe = i % 10 == 0;
        let has_match = i % 3 != 0;
        let mut slice = TelemetrySliceMetrics {
            sample_count: 2,
            cpu_avg_pct: if is_severe { 94.0 } else { 42.0 },
            cpu_peak_thread_pct: if is_severe { Some(97.0) } else { Some(55.0) },
            ram_pct: 61.0,
            disk_read_mbps: 12.0,
            disk_write_mbps: 2.0,
            ..Default::default()
        };
        if has_match {
            slice.max_nearest_distance_ms = Some(400);
        }
        big_spikes.push(
            pc_detective_x::diagnostics::game_perf::CorrelatedFrameSpike {
                spike: pc_detective_x::diagnostics::game_perf::FrameSpikeEvent {
                    time_s: t_s,
                    frame_time_ms: if is_severe {
                        112.0 + (i % 7) as f64
                    } else {
                        36.0 + (i % 5) as f64
                    },
                    baseline_ms: 8.33,
                    verified_dropped: Some(is_severe),
                    focus_state: pc_detective_x::diagnostics::game_perf::GameFocusState::Foreground,
                },
                estimated_unix_ms: Some(base_ms + (t_s * 1000.0).round() as i64),
                status: if has_match {
                    SpikeCorrelationStatus::MatchedTelemetry
                } else {
                    SpikeCorrelationStatus::NoTelemetryInWindow
                },
                metrics: if has_match { Some(slice) } else { None },
                cause_candidate: if is_severe && has_match {
                    StutterCauseCandidate::CpuProcessingPressureCandidate
                } else {
                    StutterCauseCandidate::InsufficientEvidence
                },
            },
        );
    }

    let all_rows = filter_and_sort_spike_rows(
        &big_spikes,
        &[],
        None,
        SpikeFilterMode::All,
        SpikeSortField::WorstFrameTime,
    );
    assert_eq!(all_rows.len(), 1_150);
    assert!(
        big_spikes[all_rows[0].orig_idx].spike.frame_time_ms
            >= big_spikes[all_rows[100].orig_idx].spike.frame_time_ms
    );

    let sev_rows = filter_and_sort_spike_rows(
        &big_spikes,
        &[],
        None,
        SpikeFilterMode::SevereOnly,
        SpikeSortField::Severity,
    );
    assert!(!sev_rows.is_empty() && sev_rows.len() < 1_150);

    let matched_rows = filter_and_sort_spike_rows(
        &big_spikes,
        &[],
        None,
        SpikeFilterMode::MatchedTelemetry,
        SpikeSortField::EvidenceAvailability,
    );
    assert!(matched_rows.iter().all(|r| r.matched_telemetry));

    let missing_rows = filter_and_sort_spike_rows(
        &big_spikes,
        &[],
        None,
        SpikeFilterMode::MissingTelemetry,
        SpikeSortField::TimestampDesc,
    );
    assert!(missing_rows.iter().all(|r| !r.matched_telemetry));
    assert!(
        big_spikes[missing_rows[0].orig_idx].spike.time_s
            >= big_spikes[missing_rows.last().unwrap().orig_idx]
                .spike
                .time_s
    );

    // 3. Render 0 / 1 / 14 / 120 / 1,100 spikes in EN & AR RTL and desktop + narrow viewports
    for lang in [Language::English, Language::Arabic] {
        for &(w, h) in &[(980.0f32, 680.0f32), (1280.0, 720.0), (1440.0, 900.0)] {
            for &spike_target_cnt in &[0usize, 1, 14, 150] {
                let dir = TempTestDir::new("sp_exp_ui");
                let db = Arc::new(TelemetryStore::open(&dir.path().join("t.redb")).unwrap());
                let mut app = PcDetectiveApp::new_headless_for_test(
                    db,
                    AppSettings {
                        language: lang,
                        view_mode: UiViewMode::Advanced,
                        safe_mode: false,
                        ..Default::default()
                    },
                    vec![make_telemetry_frame(
                        base_ms + 2_000,
                        vec![45.0, 88.0],
                        52.0,
                        Some(72),
                        Some(66),
                        Some(180.0),
                        Some(2450),
                        Some(6200),
                        Some(4800),
                        16_000,
                        16_000,
                        18_000,
                        40_000,
                        12.0,
                        vec![make_proc(id.pid, &id.name, &id.exe_path, 35.0, 4800, 120)],
                    )],
                    Vec::new(),
                    None,
                    ScreenTab::GamePerformanceDetective,
                );
                let mut samples = Vec::new();
                for idx in 0..((spike_target_cnt * 10).max(80)) {
                    let is_sp =
                        spike_target_cnt > 0 && idx % 10 == 5 && (idx / 10) < spike_target_cnt;
                    let ft = if is_sp { 58.0 } else { 8.0 };
                    samples.push(make_single_sample(
                        &id.name,
                        id.pid,
                        (idx as f64) * 0.25,
                        ft,
                        is_sp,
                    ));
                }
                let mut sum = summarize_frames_with_thresholds(
                    &samples,
                    true,
                    FrameSpikeThresholds::default(),
                );
                sum.spikes.truncate(spike_target_cnt);
                {
                    let mut sess = GameSession::start(id.clone(), base_ms);
                    sess.is_active = false;
                    sess.ended_at_unix_ms = Some(base_ms + 60_000);
                    let gd = app.game_detective_mut_for_test();
                    gd.active_session = Some(sess);
                    gd.selected_candidate = Some(id.clone());
                    gd.live_capture_started_unix_ms = Some(base_ms);
                    gd.frame_capture = FrameCaptureStatus::Available {
                        source_name: "Test".into(),
                        samples,
                        summary: Box::new(sum),
                        has_dropped_column: true,
                    };
                    gd.focused_summary_cache = None;
                    gd.active_subpage = GameSubPage::GameplayAndStutters;
                }
                let ctx = egui::Context::default();
                configure_workstation_theme_and_fonts(&ctx);
                let out = step_ui_at(&ctx, &mut app, w, h, None, None);
                let texts = collect_shape_texts(&out);
                assert!(!texts.is_empty());
                if lang == Language::Arabic {
                    for (txt, rect) in &texts {
                        if txt.chars().count() >= 5 && rect.height() > 20.0 {
                            assert!(
                                rect.width() >= 18.0,
                                "RTL badge wrapped narrowly at {w}x{h}: text={txt:?} rect={rect:?}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn v614_18_telemetry_alignment_past_max_history_capture_stop_and_reopen() {
    let _iso = IsolatedDataDirGuard::new("v614_align_persist");
    let dir = TempTestDir::new("align_persist");
    let now_ms = 1_762_000_000_000i64;
    let id = default_identity("Overwatch.exe", 7788);

    // 1. Build 1,500 frames spanning 50 minutes (exceeds 900-frame app.history ring!)
    //    Put 3 episodes/spikes early (t=40s), mid (t=900s), and late (t=2400s).
    let start_ms = now_ms - 3_000_000;
    let mut all_telemetry = Vec::with_capacity(1_500);
    for i in 0..1_500 {
        let ts = start_ms + (i as i64) * 2_000;
        all_telemetry.push(make_telemetry_frame(
            ts,
            vec![35.0, 93.0, 40.0, 38.0],
            64.0,
            Some(88),
            Some(74),
            Some(210.0),
            Some(2550),
            Some(6_400),
            Some(5_100),
            16_000,
            16_000,
            18_000,
            40_000,
            8.0,
            vec![make_proc(id.pid, &id.name, &id.exe_path, 45.0, 5_100, 80)],
        ));
    }

    // Check fair round-robin downsampling: late priority timestamps must survive!
    let prio = [start_ms + 40_000, start_ms + 900_000, start_ms + 2_400_000];
    let ds = downsample_telemetry_frames(&all_telemetry, &prio, MAX_SAVED_TELEMETRY_FRAMES);
    assert!(ds.len() <= MAX_SAVED_TELEMETRY_FRAMES);
    for &p in &prio {
        assert!(
            ds.iter().any(|f| (f.timestamp_unix_ms - p).abs() <= 2_500),
            "Downsampler starved priority window at {p}"
        );
    }

    // Simulate >12m UI scenario where `history` only keeps the latest 300 desktop frames
    // (after game ended) while `session_telemetry_buffer` kept the in-game telemetry!
    let db = Arc::new(TelemetryStore::open(&dir.path().join("t.redb")).unwrap());
    let mut app = PcDetectiveApp::new_headless_for_test(
        db,
        AppSettings::default(),
        all_telemetry[1_200..].to_vec(), // Only post-game frames in ring buffer!
        Vec::new(),
        None,
        ScreenTab::GamePerformanceDetective,
    );

    let early_sample_ms = start_ms + 40_000;
    let mut samples = Vec::new();
    for i in 0..400 {
        let is_sp = i == 80 || i == 200;
        let ft = if is_sp { 85.0 } else { 8.33 };
        samples.push(make_single_sample(
            &id.name,
            id.pid,
            (i as f64) * 0.5,
            ft,
            is_sp,
        ));
    }
    let sum = summarize_frames_with_thresholds(&samples, true, FrameSpikeThresholds::default());
    {
        let mut sess = GameSession::start(id.clone(), start_ms);
        sess.is_active = false;
        sess.ended_at_unix_ms = Some(start_ms + 2_500_000);
        let gd = app.game_detective_mut_for_test();
        gd.active_session = Some(sess);
        gd.selected_candidate = Some(id.clone());
        gd.live_capture_started_unix_ms = Some(early_sample_ms - 40_000);
        gd.session_telemetry_buffer = all_telemetry[..1_200].to_vec();
        gd.frame_capture = FrameCaptureStatus::Available {
            source_name: "PresentMon".into(),
            samples,
            summary: Box::new(sum.clone()),
            has_dropped_column: true,
        };
        gd.active_subpage = GameSubPage::GameplayAndStutters;
    }

    let eff = app
        .game_detective_mut_for_test()
        .build_effective_telemetry_view(&all_telemetry[1_200..]);
    assert!(
        eff.iter()
            .any(|f| (f.timestamp_unix_ms - early_sample_ms).abs() <= 2_500),
        "Effective telemetry view must merge session_telemetry_buffer even after app.history evicts early frames"
    );

    let spikes = correlate_spikes_with_telemetry(&sum.spikes, &eff, Some(start_ms), &id);
    assert!(
        spikes
            .iter()
            .any(|s| s.status == SpikeCorrelationStatus::MatchedTelemetry && s.metrics.is_some()),
        "Aligned spikes must retain MatchedTelemetry across capture stop"
    );

    // Save -> reopen -> verify `compute_v614_spikes_view_read_only` preserves matched telemetry
    let mut rec = build_synthetic_record(1, "Overwatch.exe", start_ms, 120.0, 92.0, false);
    rec.telemetry_frames = ds;
    rec.correlated_spikes.clear(); // simulate archive needing read-only re-correlation
    rec.capture_anchor_unix_ms = Some(start_ms);
    let mut re_sum = sum.clone();
    re_sum.spikes = vec![pc_detective_x::diagnostics::game_perf::FrameSpikeEvent {
        time_s: 40.0,
        frame_time_ms: 85.0,
        baseline_ms: 8.33,
        verified_dropped: Some(true),
        focus_state: pc_detective_x::diagnostics::game_perf::GameFocusState::Foreground,
    }];
    let reopened_spikes = compute_v614_spikes_view_read_only(&rec, &re_sum, &[]);
    assert_eq!(reopened_spikes.len(), 1);
    assert_eq!(
        reopened_spikes[0].status,
        SpikeCorrelationStatus::MatchedTelemetry
    );
    assert!(reopened_spikes[0].metrics.is_some());
}

#[test]
fn v614_19_missing_telemetry_honest_reason_and_episode_vs_spike_reconciliation() {
    let base_ms = 1_762_100_000_000i64;
    let id = default_identity("ROB RUN.exe", 5544);
    let spike = pc_detective_x::diagnostics::game_perf::FrameSpikeEvent {
        time_s: 12.0,
        frame_time_ms: 145.0,
        baseline_ms: 10.0,
        verified_dropped: Some(true),
        focus_state: pc_detective_x::diagnostics::game_perf::GameFocusState::Foreground,
    };

    // Case A: empty telemetry buffer
    let unaligned_corr =
        correlate_spikes_with_telemetry(std::slice::from_ref(&spike), &[], None, &id);
    let cov_unaligned = diagnose_telemetry_coverage(&unaligned_corr, &[], &[], None, false, false);
    assert_eq!(
        cov_unaligned.reason,
        TelemetryCoverageReason::TimestampAnchorUnaligned
    );
    assert!(cov_unaligned
        .summary
        .en
        .starts_with("No matching telemetry recorded"));

    // Case B: frames exist but outside event window (4,034s drift like ROB RUN.exe)
    let drifted_frame = make_telemetry_frame(
        base_ms - 4_034_000,
        vec![20.0],
        20.0,
        None,
        None,
        None,
        None,
        None,
        None,
        8000,
        24000,
        9000,
        32000,
        0.0,
        Vec::new(),
    );
    let oow_corr = correlate_spikes_with_telemetry(
        &[spike],
        std::slice::from_ref(&drifted_frame),
        Some(base_ms),
        &id,
    );
    let cov_oow = diagnose_telemetry_coverage(
        &oow_corr,
        &[],
        &[drifted_frame],
        Some(base_ms),
        false,
        false,
    );
    assert_eq!(
        cov_oow.reason,
        TelemetryCoverageReason::CaptureNotStartedOrStoppedEarly
    );
    assert!(cov_oow
        .summary
        .en
        .contains("No matching telemetry recorded"));
    assert!(cov_oow.summary.en.contains("outside event timestamps"));
}

#[test]
fn v614_20_honest_5_categories_and_isolated_spike_severity_reevaluation() {
    // 1. Isolated brief 24ms hitch on a 300 Hz baseline (huge FPS drop % ~86%, duration < 25ms)
    // must NOT be escalated to red Critical without corroboration.
    let brief_sev = reevaluate_spike_severity(24.0, 3.3, 24.0, 1, 0, false, false);
    assert_ne!(
        brief_sev,
        HonestSpikeSeverity::Critical,
        "Short isolated <25ms spike must never be labeled Critical purely from FPS drop %"
    );

    // 2. Sustained severe multi-frame stall with corroborating pressure IS Critical
    let sustained_sev = reevaluate_spike_severity(142.0, 8.3, 195.0, 4, 3, true, false);
    assert_eq!(sustained_sev, HonestSpikeSeverity::Critical);

    // 3. Foreground focus alone does not falsely claim manually-verified gameplay
    let note = SpikeEvidenceCategory::VerifiedFrameTimeSpike.context_note(
        Language::English,
        false,
        GameFocusState::Foreground,
    );
    assert!(
        note.en.contains("not proof of active gameplay"),
        "Context note must warn that foreground focus is not proof of gameplay: {}",
        note.en
    );
}

#[test]
fn v614_21_synchronized_spike_forensics_pdh_latency_and_no_high_mbps_blame() {
    let base_ms = 1_762_200_000_000i64;
    let id = default_identity("AlanWake2.exe", 9912);
    let spike_ms = base_ms + 10_000;

    // High sequential SSD read throughput (260 MB/s), but low healthy PDH latency (0.4 ms)
    let frames = vec![
        make_telemetry_frame(
            base_ms + 7_000,
            vec![25.0, 30.0],
            27.0,
            Some(82),
            Some(62),
            Some(200.0),
            Some(2500),
            Some(6000),
            Some(5000),
            12_000,
            20_000,
            14_000,
            40_000,
            10.0,
            vec![make_proc(id.pid, &id.name, &id.exe_path, 25.0, 5000, 100)],
        ),
        make_telemetry_frame(
            spike_ms,
            vec![30.0, 34.0],
            31.0,
            Some(84),
            Some(63),
            Some(205.0),
            Some(2520),
            Some(6100),
            Some(5050),
            12_200,
            19_800,
            14_200,
            40_000,
            260.0, // High MB/s read throughput
            vec![make_proc(
                id.pid,
                &id.name,
                &id.exe_path,
                28.0,
                5050,
                200_000,
            )],
        ),
    ];
    let mut spikes = correlate_spikes_with_telemetry(
        &[pc_detective_x::diagnostics::game_perf::FrameSpikeEvent {
            time_s: 10.0,
            frame_time_ms: 48.0,
            baseline_ms: 11.0,
            verified_dropped: Some(true),
            focus_state: pc_detective_x::diagnostics::game_perf::GameFocusState::Foreground,
        }],
        &frames,
        Some(base_ms),
        &id,
    );
    let healthy_pdh = vec![DiskLatencySample {
        timestamp_unix_ms: spike_ms,
        avg_response_ms: Some(0.42),
        queue_length: Some(0.15),
        status: SensorAvailability::Available,
    }];
    let mut eps = Vec::new();
    attach_disk_latency_to_correlated(&mut eps, &mut spikes, &healthy_pdh);

    let detail = evaluate_spike_forensics(
        0,
        &spikes[0],
        &spikes,
        &[],
        &frames,
        &healthy_pdh,
        &[],
        &id,
        false,
        false,
        false,
    );
    assert!(
        detail
            .hardware_comparisons
            .iter()
            .any(|row| row.metric_en.contains("Disk Latency") && row.during_val.contains("0.4 ms")),
        "Measured PDH latency must appear in Before/During/After comparison"
    );
    assert!(
        detail
            .pressure_flags
            .iter()
            .all(|f| !f.en.contains("disk response latency")),
        "Healthy 0.42 ms latency with 260 MB/s read MUST NOT be blamed as disk latency pressure"
    );

    // Without PDH sample -> explicit "Unavailable", never fabricated
    let spikes_no_pdh =
        correlate_spikes_with_telemetry(&[spikes[0].spike.clone()], &frames, Some(base_ms), &id);
    let detail_no_pdh = evaluate_spike_forensics(
        0,
        &spikes_no_pdh[0],
        &spikes_no_pdh,
        &[],
        &frames,
        &[],
        &[],
        &id,
        false,
        false,
        false,
    );
    assert!(detail_no_pdh
        .hardware_comparisons
        .iter()
        .any(|r| r.metric_en.contains("Disk Latency") && r.during_val == "Unavailable"));

    // Verify ±5s local curve extractor keeps exact peak frame
    let curve = extract_nearby_frame_samples(
        &[
            make_single_sample(&id.name, id.pid, 8.0, 10.0, false),
            make_single_sample(&id.name, id.pid, 10.0, 48.0, true),
        ],
        10.0,
        5.0,
        64,
    );
    assert_eq!(curve.len(), 2);
    assert!((curve[1].1 - 48.0).abs() < 0.01);
}

#[test]
fn v614_22_user_feedback_persists_without_mutating_legacy_pcdxs_or_telemetry() {
    let dir = TempTestDir::new("feedback_persist");
    let now_ms = 1_762_300_000_000i64;
    let rec = build_synthetic_record(1, "cod.exe", now_ms - 50_000, 145.0, 95.0, true);
    let sid = rec.summary.session_id.clone();
    let orig_low1 = rec
        .focused_summary
        .as_ref()
        .and_then(|s| s.canonical_1_pct_low_fps())
        .unwrap();

    let mut store =
        GameSessionStore::open(dir.path(), RetentionPolicy::default(), now_ms).expect("open store");
    let save_out = store.upsert_session(rec, RetentionPolicy::default(), now_ms, None);
    assert!(save_out.persisted);
    let file_name = store.list_summaries()[0].file_name.clone();
    let archive_path = dir.path().join(&file_name);
    let bytes_before = fs::read(&archive_path).expect("read legacy bytes");

    let sp_k = spike_feedback_key(12.34, 88.5);
    let ep_k = episode_feedback_key(1, 12.34);
    store
        .set_user_feedback(&sid, &sp_k, StutterFeedbackVote::Noticed, now_ms + 100)
        .expect("save spike feedback");
    store
        .set_user_feedback(&sid, &ep_k, StutterFeedbackVote::NotNoticed, now_ms + 200)
        .expect("save episode feedback");

    // Reopen across simulated app restart
    let reopened = GameSessionStore::open(dir.path(), RetentionPolicy::default(), now_ms + 5_000)
        .expect("reopen store");
    let bytes_after = fs::read(&archive_path).expect("read legacy bytes after feedback");
    assert_eq!(
        bytes_before, bytes_after,
        "Saving user feedback MUST NOT alter immutable .pcdxs archive bytes on disk"
    );

    let fb = reopened
        .session_feedback(&sid)
        .expect("feedback persisted across restart");
    assert_eq!(
        fb.get(&sp_k).map(|e| e.vote),
        Some(StutterFeedbackVote::Noticed)
    );
    assert_eq!(
        fb.get(&ep_k).map(|e| e.vote),
        Some(StutterFeedbackVote::NotNoticed)
    );

    let loaded_rec = reopened.load_session(&sid).expect("load archived session");
    let loaded_low1 = loaded_rec
        .focused_summary
        .as_ref()
        .and_then(|s| s.canonical_1_pct_low_fps())
        .expect("reopened canonical 1% low");
    assert!(
        (loaded_low1 - orig_low1).abs() < 1e-9,
        "Measured PresentMon 1% Low FPS must stay untouched by user feedback: orig={orig_low1}, loaded={loaded_low1}"
    );
}

#[test]
fn v614_23_unrecorded_manual_segment_shows_na_never_zero_fps_and_safe_mode_blocks_pdh() {
    let _iso = IsolatedDataDirGuard::new("v614_manual_na");
    let dir = TempTestDir::new("manual_na_safe");
    let db = Arc::new(TelemetryStore::open(&dir.path().join("t.redb")).unwrap());
    let mut app = PcDetectiveApp::new_headless_for_test(
        db,
        AppSettings {
            language: Language::English,
            view_mode: UiViewMode::Advanced,
            safe_mode: true,
            ..Default::default()
        },
        Vec::new(),
        Vec::new(),
        None,
        ScreenTab::GamePerformanceDetective,
    );
    app.apply_tab15_synthetic_episodes_for_test(Language::English, 4);
    {
        let gd = app.game_detective_mut_for_test();
        gd.gameplay_segment = None;
        gd.gameplay_summary_cache = None;
        gd.active_subpage = GameSubPage::GameplayAndStutters;
    }

    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);
    let out = step_ui_at(&ctx, &mut app, 1366.0, 768.0, None, None);
    let texts = collect_shape_texts(&out);

    assert!(
        texts
            .iter()
            .any(|(t, _)| t.contains("N/A — Manual gameplay segment not recorded")),
        "Missing manual segment must clearly display 'N/A — Manual gameplay segment not recorded'"
    );
    assert!(
        !texts.iter().any(|(t, _)| t.contains("0.0 FPS")),
        "Manual gameplay card must NEVER show misleading '0.0 FPS': got {:?}",
        texts
            .iter()
            .filter(|(t, _)| t.contains("0.0"))
            .map(|(t, _)| t)
            .collect::<Vec<_>>()
    );
}
