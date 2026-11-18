mod common;

use common::IsolatedDataDirGuard;
use egui::{Pos2, RawInput, Rect};
use pc_detective_x::app::PcDetectiveApp;
use pc_detective_x::collectors::{
    GpuTelemetry, ProcessLeakAssessment, ProcessTelemetry, SelfResourceMetrics, TelemetryFrame,
    TrackedGameIdentity,
};
use pc_detective_x::diagnostics::game_perf::{
    correlate_episodes_with_telemetry, correlate_spikes_with_telemetry,
    diagnose_game_session_with_meta, summarize_frames_with_thresholds, FocusTimeline, FrameSample,
    FrameSpikeThresholds, GameFocusState, GameSession,
};
use pc_detective_x::settings::{AppSettings, Language, UiViewMode};
use pc_detective_x::storage::game_sessions::{
    build_summary_for_record, compare_saved_sessions, make_session_id, ComparisonDeltaTone,
    ComparisonScopeMode, GameSessionStore, RetentionPolicy, SavedDataOrigin,
    SavedGameSessionRecord, SavedSessionStatus, GAME_SESSION_MAGIC, GAME_SESSION_SCHEMA_VERSION,
};
use pc_detective_x::storage::TelemetryStore;
use pc_detective_x::ui::i18n::shape_arabic_for_egui;
use pc_detective_x::ui::screens_game::GameSubPage;
use pc_detective_x::ui::{configure_workstation_theme_and_fonts, ScreenTab};
use pc_detective_x::windows::{SensorAvailability, SourcedMetric, SystemMemoryDetails};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(prefix: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "pcdx_v6131_{prefix}_{}_{nanos}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&path);
        Self { path }
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn fnv1a_64_for_test(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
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

fn make_frame(ts_ms: i64, cpu_pct: f32, gpu_util: u32, gpu_temp: u32) -> TelemetryFrame {
    TelemetryFrame {
        timestamp_unix_ms: ts_ms,
        uptime_secs: 6400,
        cpu_total_pct: cpu_pct,
        cpu_per_core_pct: vec![cpu_pct; 8],
        cpu_frequency_mhz: 5100,
        cpu_temp_c: SourcedMetric::unavailable(
            SensorAvailability::KernelDriverRequired,
            "Unavailable",
        ),
        gpu: GpuTelemetry {
            model_name: "NVIDIA GeForce RTX 4070 Ti SUPER".to_owned(),
            utilization_pct: SourcedMetric::available(gpu_util, "NVML"),
            temperature_c: SourcedMetric::available(gpu_temp, "NVML"),
            vram_used_mb: SourcedMetric::available(5200, "DXGI"),
            dxgi_process_vram_mb: SourcedMetric::unavailable(
                SensorAvailability::UnsupportedByHardware,
                "N/A",
            ),
            vram_total_mb: SourcedMetric::available(16384, "DXGI"),
            power_draw_w: SourcedMetric::available(210.0, "NVML"),
            core_clock_mhz: SourcedMetric::available(2610, "NVML"),
        },
        memory: SystemMemoryDetails {
            total_physical_mb: 32768,
            available_physical_mb: 16384,
            in_use_physical_mb: 16384,
            commit_total_mb: SourcedMetric::available(18000, "Win32"),
            commit_limit_mb: SourcedMetric::available(40960, "Win32"),
            standby_cached_mb: SourcedMetric::available(2048, "Win32"),
            page_faults_per_sec: SourcedMetric::unavailable(
                SensorAvailability::UnsupportedByHardware,
                "N/A",
            ),
        },
        disk_total_read_mbps: 10.0,
        disk_total_write_mbps: 1.5,
        top_processes: vec![ProcessTelemetry {
            pid: 9001,
            name: "cod.exe".to_owned(),
            start_time_secs: 1_760_000_000,
            exe_path: r"C:\Games\COD\cod.exe".to_owned(),
            cpu_pct: cpu_pct * 0.6,
            working_set_mb: 6400,
            private_bytes_mb: SourcedMetric::available(6800, "Win32"),
            disk_read_kbps: 1000,
            disk_write_kbps: 20,
            growth_rate_mb_per_min: 0.0,
            r_squared: 0.02,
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
            collection_duration_us: 300,
            blackbox_records_total: 10,
            blackbox_session_records: 10,
            blackbox_session_start_ms: ts_ms - 10_000,
            blackbox_last_sample_ms: ts_ms,
        },
    }
}

fn make_sample_frames(
    game_name: &str,
    count: usize,
    base_ft_ms: f64,
    with_stutter: bool,
) -> Vec<FrameSample> {
    let mut out = Vec::with_capacity(count);
    let mut t_s = 0.0_f64;
    for i in 0..count {
        let is_stut = with_stutter && ((80..83).contains(&i) || (160..163).contains(&i));
        let ft = if is_stut { 95.0 } else { base_ft_ms };
        out.push(FrameSample {
            time_s: t_s,
            frame_time_ms: ft,
            fps: 1000.0 / ft.max(0.1),
            display_latency_ms: None,
            gpu_active_ms: None,
            dropped: Some(is_stut),
            application: game_name.to_owned(),
            process_id: Some(9001),
            present_mode: None,
            swap_chain_address: Some("0x200".to_owned()),
            displayed_time_ms: Some(ft),
            focus_state: GameFocusState::Foreground,
        });
        t_s += ft / 1000.0;
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn make_synthetic_record(
    seq: u32,
    game_name: &str,
    started_ms: i64,
    duration_s: f64,
    avg_fps: f64,
    low_1_pct_fps: f64,
    low_0_1_pct_fps: f64,
    confirmed_stutters: usize,
    plot_points: usize,
    telem_frames: usize,
) -> SavedGameSessionRecord {
    let identity = TrackedGameIdentity {
        pid: 9001 + seq,
        start_time_secs: (started_ms / 1000).max(1) as u64,
        name: game_name.to_owned(),
        exe_path: format!(r"C:\Games\{game_name}"),
    };
    let dur_ms = (duration_s * 1000.0).round() as i64;
    let end_ms = started_ms + dur_ms;
    let mut session = GameSession::start(identity.clone(), started_ms);
    session.ended_at_unix_ms = Some(end_ms);
    session.is_active = false;

    let samples = make_sample_frames(
        game_name,
        plot_points,
        1000.0 / avg_fps,
        confirmed_stutters > 0,
    );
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

    let frames: Vec<TelemetryFrame> = (0..telem_frames)
        .map(|i| make_frame(started_ms + (i as i64) * 1000, 38.0, 95, 62))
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
        format!("PresentMon 2.6.0 — {game_name}"),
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
        methodology_notes: vec!["V6.13.1 regression test".into()],
        preserved_event_windows: Vec::new(),
    }
}

fn build_isolated_app(
    dir: &TempTestDir,
    lang: Language,
    view_mode: UiViewMode,
    safe_mode: bool,
) -> PcDetectiveApp {
    let db_path = dir.path.join("telemetry.redb");
    let db = Arc::new(TelemetryStore::open(&db_path).expect("open isolated telemetry db"));
    let settings = AppSettings {
        language: lang,
        view_mode,
        safe_mode,
        ..Default::default()
    };
    PcDetectiveApp::new_headless_for_test(
        db,
        settings,
        Vec::new(),
        Vec::new(),
        None,
        ScreenTab::GamePerformanceDetective,
    )
}

fn collect_rendered_text_metrics(
    app: &mut PcDetectiveApp,
    width: f32,
    height: f32,
    ppp: f32,
) -> (Vec<(String, Rect, usize)>, f64) {
    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);
    ctx.set_pixels_per_point(ppp);
    let raw = RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(width, height))),
        ..Default::default()
    };
    let t0 = Instant::now();
    let out = ctx.run(raw, |ctx| app.render_ui_frame_for_test(ctx));
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let mut out_items = Vec::new();
    for cs in &out.shapes {
        collect_shape_text(&cs.shape, &mut out_items);
    }
    (out_items, elapsed_ms)
}

fn collect_shape_text(shape: &egui::epaint::Shape, out: &mut Vec<(String, Rect, usize)>) {
    match shape {
        egui::epaint::Shape::Text(t) => {
            let txt = t.galley.job.text.clone();
            let rect = t.galley.rect.translate(t.pos.to_vec2());
            let rows = t.galley.rows.len();
            out.push((txt, rect, rows));
        }
        egui::epaint::Shape::Vec(v) => {
            for s in v {
                collect_shape_text(s, out);
            }
        }
        _ => {}
    }
}

fn pump_frames_until_ready(
    app: &mut PcDetectiveApp,
    width: f32,
    height: f32,
    max_frames: usize,
) -> Vec<(String, Rect, usize)> {
    let mut last = Vec::new();
    for _ in 0..max_frames {
        let (items, _) = collect_rendered_text_metrics(app, width, height, 1.0);
        last = items;
        if !app
            .game_detective_mut_for_test()
            .session_async_loader
            .is_loading_any()
        {
            let (items2, _) = collect_rendered_text_metrics(app, width, height, 1.0);
            last = items2;
            break;
        }
        std::thread::sleep(Duration::from_millis(12));
    }
    last
}

#[test]
fn v6131_cod_same_game_and_cross_game_compare_verdicts_are_truthful_and_fast() {
    let _iso = IsolatedDataDirGuard::new("v6131_cod_compare");
    let now_ms = 1_794_770_099_880_i64;
    let rec_cod_a = make_synthetic_record(
        1,
        "cod.exe",
        now_ms - 3_600_000,
        59.5,
        191.3,
        63.2,
        48.0,
        0,
        600,
        120,
    );
    let rec_cod_b = make_synthetic_record(
        2,
        "cod.exe",
        now_ms - 7_200_000,
        221.2,
        200.6,
        45.1,
        28.5,
        9,
        600,
        250,
    );
    let rec_ow = make_synthetic_record(
        3,
        "Overwatch.exe",
        now_ms - 600_000,
        2_223.1,
        451.3,
        119.6,
        85.0,
        64,
        1_200,
        260,
    );

    // 1. Cross-game comparison: cod.exe (63.2 1% Low) vs Overwatch.exe (119.6 1% Low)
    let cross = compare_saved_sessions(
        &rec_cod_a,
        &rec_ow,
        ComparisonScopeMode::AutoMatchBest,
        ComparisonScopeMode::AutoMatchBest,
    );
    assert_eq!(cross.overall_tone, ComparisonDeltaTone::Info);
    assert!(
        !cross
            .conclusion_en
            .contains("worse low-percentile performance"),
        "False 1% Low claim in EN cross-game verdict: {}",
        cross.conclusion_en
    );
    assert!(
        !cross.conclusion_ar.contains("أداء أضعف"),
        "False 1% Low claim in AR cross-game verdict: {}",
        cross.conclusion_ar
    );
    assert!(
        cross.conclusion_en.contains("higher 1% Low FPS"),
        "Expected accurate higher 1% Low wording: {}",
        cross.conclusion_en
    );
    assert!(cross.regression_verdict_en.contains("Cross-game"));
    assert!(cross.regression_verdict_ar.contains("لعبتين مختلفتين"));

    // 2. Same-game comparison: cod.exe vs cod.exe (200.6 vs 191.3 avg, 45.1 vs 63.2 1% Low)
    let same = compare_saved_sessions(
        &rec_cod_a,
        &rec_cod_b,
        ComparisonScopeMode::AutoMatchBest,
        ComparisonScopeMode::AutoMatchBest,
    );
    assert!(same.conclusion_en.contains("lower 1% Low FPS"));
    assert!(same
        .conclusion_en
        .contains("does not establish a hardware regression"));

    // 3. Same-game comparison where Avg & 1% Low are BOTH higher, with more stutters
    let rec_cod_higher_all = make_synthetic_record(
        4,
        "cod.exe",
        now_ms - 1_200_000,
        240.0,
        215.0,
        75.0,
        55.0,
        5,
        600,
        120,
    );
    let same_mixed_stut = compare_saved_sessions(
        &rec_cod_a,
        &rec_cod_higher_all,
        ComparisonScopeMode::AutoMatchBest,
        ComparisonScopeMode::AutoMatchBest,
    );
    assert!(!same_mixed_stut.conclusion_en.contains("lower 1% Low"));
    assert!(!same_mixed_stut
        .conclusion_en
        .contains("worse low-percentile"));
    assert!(same_mixed_stut.conclusion_en.contains("higher 1% Low FPS"));
    assert!(same_mixed_stut
        .conclusion_en
        .contains("more stutter events"));

    // 4. Non-blocking async Compare lifecycle across EN/AR, Simple/Advanced, Safe Mode ON/OFF
    for (lang, view, safe_mode) in [
        (Language::Arabic, UiViewMode::Simple, false),
        (Language::Arabic, UiViewMode::Advanced, true),
        (Language::English, UiViewMode::Simple, false),
        (Language::English, UiViewMode::Advanced, true),
    ] {
        let dir = TempTestDir::new("lifecycle");
        let mut app = build_isolated_app(&dir, lang, view, safe_mode);
        let policy = RetentionPolicy::default();
        assert!(
            app.session_store_mut_for_test()
                .upsert_session(rec_cod_a.clone(), policy, now_ms, None)
                .persisted
        );
        assert!(
            app.session_store_mut_for_test()
                .upsert_session(rec_cod_b.clone(), policy, now_ms, None)
                .persisted
        );
        assert!(
            app.session_store_mut_for_test()
                .upsert_session(rec_ow.clone(), policy, now_ms, None)
                .persisted
        );

        {
            let gd = app.game_detective_mut_for_test();
            gd.compare_session_a_id = Some(rec_cod_a.summary.session_id.clone());
            gd.compare_session_b_id = Some(rec_ow.summary.session_id.clone());
            gd.compare_loaded_a = None;
            gd.compare_loaded_b = None;
            gd.active_subpage = GameSubPage::CompareSessions;
        }
        let items = pump_frames_until_ready(&mut app, 1280.0, 720.0, 60);
        let joined: String = items
            .iter()
            .map(|(t, _, _)| t.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(joined.contains("Overwatch.exe"));
        assert!(joined.contains("cod.exe"));

        // Verify steady-state cached compare result stays identical across frames (`Arc::ptr_eq`)
        let ptr_before = app
            .game_detective_mut_for_test()
            .compare_result_cache
            .as_ref()
            .map(|c| Arc::as_ptr(&c.result) as usize);
        let _ = collect_rendered_text_metrics(&mut app, 1280.0, 720.0, 1.0);
        let ptr_after = app
            .game_detective_mut_for_test()
            .compare_result_cache
            .as_ref()
            .map(|c| Arc::as_ptr(&c.result) as usize);
        assert!(ptr_before.is_some());
        assert_eq!(
            ptr_before, ptr_after,
            "Compare result should be memoized across idle frames"
        );

        // Open archive AND compare: zero multi-MB per-frame deep cloning
        app.game_detective_mut_for_test()
            .open_saved_session_record(rec_ow.clone());
        app.game_detective_mut_for_test().active_subpage = GameSubPage::LiveFpsMonitor;
        let (_, dt_archive) = collect_rendered_text_metrics(&mut app, 1280.0, 720.0, 1.0);
        assert!(
            dt_archive < 200.0,
            "Opened archive frame took unexpectedly long ({dt_archive:.1}ms)"
        );

        // Swap A / B cleanly without blocking
        {
            let gd = app.game_detective_mut_for_test();
            gd.active_subpage = GameSubPage::CompareSessions;
            std::mem::swap(&mut gd.compare_session_a_id, &mut gd.compare_session_b_id);
            std::mem::swap(&mut gd.compare_loaded_a, &mut gd.compare_loaded_b);
            gd.compare_result_cache = None;
        }
        let items_swapped = pump_frames_until_ready(&mut app, 1440.0, 1000.0, 30);
        let joined_swapped: String = items_swapped
            .iter()
            .map(|(t, _, _)| t.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            joined_swapped.contains("451.3 FPS"),
            "Missing swapped Session A 451.3 FPS in Compare output: {joined_swapped}"
        );
    }
}

#[test]
fn v6131_missing_corrupt_truncated_schema_mismatch_never_freezes_or_spins() {
    let _iso = IsolatedDataDirGuard::new("v6131_corrupt_cmp");
    let dir = TempTestDir::new("corrupt_compare");
    let now_ms = 1_794_770_099_880_i64;
    let rec_a = make_synthetic_record(
        1,
        "cod.exe",
        now_ms - 500_000,
        60.0,
        180.0,
        72.0,
        55.0,
        0,
        200,
        30,
    );
    let rec_b = make_synthetic_record(
        2,
        "cod.exe",
        now_ms - 250_000,
        60.0,
        175.0,
        68.0,
        50.0,
        1,
        200,
        30,
    );

    let mut app = build_isolated_app(&dir, Language::English, UiViewMode::Simple, false);
    let policy = RetentionPolicy::default();
    assert!(
        app.session_store_mut_for_test()
            .upsert_session(rec_a.clone(), policy, now_ms, None)
            .persisted
    );
    assert!(
        app.session_store_mut_for_test()
            .upsert_session(rec_b.clone(), policy, now_ms, None)
            .persisted
    );

    let file_b = app
        .session_store_mut_for_test()
        .root_dir()
        .join(&rec_b.summary.file_name);

    // 1) Deleted `.pcdxs` file after index load
    fs::remove_file(&file_b).expect("delete session b file");
    {
        let gd = app.game_detective_mut_for_test();
        gd.compare_session_a_id = Some(rec_a.summary.session_id.clone());
        gd.compare_session_b_id = Some(rec_b.summary.session_id.clone());
        gd.compare_loaded_a = None;
        gd.compare_loaded_b = None;
        gd.active_subpage = GameSubPage::CompareSessions;
    }
    let items = pump_frames_until_ready(&mut app, 1280.0, 720.0, 50);
    let txt: String = items
        .iter()
        .map(|(t, _, _)| t.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        txt.contains("Failed Loading Session B") && txt.contains("Retry Load"),
        "Missing file must render clear recoverable error card: {txt}"
    );
    let t_spin = Instant::now();
    for _ in 0..15 {
        let _ = collect_rendered_text_metrics(&mut app, 1280.0, 720.0, 1.0);
        assert!(
            !app.game_detective_mut_for_test()
                .session_async_loader
                .is_loading_any(),
            "Compare MUST NOT re-attempt failed load at 60Hz"
        );
    }
    assert!(t_spin.elapsed() < Duration::from_secs(2));

    // 2) Truncated / Invalid Magic / Checksum mismatch / Incompatible Schema Version
    let variants: [(&str, Vec<u8>); 4] = [
        ("short_truncated", b"PCDXGS01\x02\x00\x00".to_vec()),
        ("bad_magic", vec![b'X'; 64]),
        ("checksum_mismatch", {
            let payload = br#"{"corrupt":true}"#;
            let mut out = Vec::new();
            out.extend_from_slice(&GAME_SESSION_MAGIC);
            out.extend_from_slice(&2u32.to_le_bytes());
            out.extend_from_slice(&0xDEADBEEF_u64.to_le_bytes());
            out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
            out.extend_from_slice(payload);
            out
        }),
        ("future_schema_v99", {
            let payload = br#"{}"#;
            let mut out = Vec::new();
            out.extend_from_slice(&GAME_SESSION_MAGIC);
            out.extend_from_slice(&99u32.to_le_bytes());
            out.extend_from_slice(&fnv1a_64_for_test(payload).to_le_bytes());
            out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
            out.extend_from_slice(payload);
            out
        }),
    ];

    for (label, bytes) in variants {
        fs::write(&file_b, &bytes).expect("write corrupt variant");
        {
            let gd = app.game_detective_mut_for_test();
            gd.compare_loaded_b = None;
            gd.session_async_loader
                .clear_failure(&rec_b.summary.session_id);
        }
        let items_v = pump_frames_until_ready(&mut app, 1280.0, 720.0, 50);
        let txt_v: String = items_v
            .iter()
            .map(|(t, _, _)| t.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            txt_v.contains("Failed Loading Session B"),
            "Corrupt variant {label} did not render failure card cleanly: {txt_v}"
        );
    }

    // 3) Valid pre-V6.12 (schema_version = 1) `.pcdxs` container loads & compares cleanly!
    let mut legacy = rec_b.clone();
    legacy.schema_version = 1;
    legacy.summary.schema_version = 1;
    let payload_v1 = serde_json::to_vec(&legacy).expect("serialize v1");
    let mut v1_bytes = Vec::new();
    v1_bytes.extend_from_slice(&GAME_SESSION_MAGIC);
    v1_bytes.extend_from_slice(&1u32.to_le_bytes());
    v1_bytes.extend_from_slice(&fnv1a_64_for_test(&payload_v1).to_le_bytes());
    v1_bytes.extend_from_slice(&(payload_v1.len() as u64).to_le_bytes());
    v1_bytes.extend_from_slice(&payload_v1);
    fs::write(&file_b, &v1_bytes).expect("write v1 archive");
    {
        let gd = app.game_detective_mut_for_test();
        gd.compare_loaded_b = None;
        gd.session_async_loader
            .clear_failure(&rec_b.summary.session_id);
    }
    let items_v1 = pump_frames_until_ready(&mut app, 1280.0, 720.0, 50);
    let txt_v1: String = items_v1
        .iter()
        .map(|(t, _, _)| t.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        txt_v1.contains("Session Comparison Verdict") || txt_v1.contains("Side-by-Side"),
        "Pre-V6.12 v1 archive should compare cleanly: {txt_v1}"
    );
}

#[test]
fn v6131_real_repro_store_if_present_handles_open_and_compare_cleanly() {
    let repro_gs = std::env::temp_dir()
        .join("pcdx_v6131_repro")
        .join("game_sessions");
    if !repro_gs.exists() {
        return;
    }
    let now_ms = chrono::Utc::now().timestamp_millis();
    let store = GameSessionStore::open(&repro_gs, RetentionPolicy::default(), now_ms)
        .expect("open repro store");
    let summaries = store.list_summaries().to_vec();
    if summaries.len() < 2 {
        return;
    }
    let mut records = Vec::new();
    for s in &summaries {
        let rec = GameSessionStore::load_session_from_dir(
            store.root_dir(),
            &s.session_id,
            Some((s.pinned, s.pinned_at_unix_ms)),
        )
        .expect("load real session cleanly");
        records.push(Arc::new(rec));
    }
    if let Some(id_ow) = records
        .iter()
        .position(|r| r.summary.game_name == "Overwatch.exe")
    {
        // sanity assert
        let _ = id_ow;
    }
    for i in 0..records.len() {
        for j in 0..records.len() {
            if i == j {
                continue;
            }
            let cmp = compare_saved_sessions(
                &records[i],
                &records[j],
                ComparisonScopeMode::AutoMatchBest,
                ComparisonScopeMode::AutoMatchBest,
            );
            assert!(!cmp.conclusion_en.is_empty());
            assert!(!cmp.conclusion_ar.is_empty());
            if !records[i]
                .summary
                .game_name
                .eq_ignore_ascii_case(&records[j].summary.game_name)
            {
                assert_eq!(cmp.overall_tone, ComparisonDeltaTone::Info);
                let low1_a = records[i].summary.low_1_pct_fps.unwrap_or(0.0);
                let low1_b = records[j].summary.low_1_pct_fps.unwrap_or(0.0);
                if low1_b >= low1_a {
                    assert!(
                        !cmp.conclusion_en
                            .contains("worse low-percentile performance")
                            && !cmp.conclusion_en.contains("lower 1% Low FPS"),
                        "False lower 1% Low EN claim when {low1_b} >= {low1_a}: {}",
                        cmp.conclusion_en
                    );
                    assert!(
                        !cmp.conclusion_ar.contains("أداء أضعف"),
                        "False lower 1% Low AR claim when {low1_b} >= {low1_a}: {}",
                        cmp.conclusion_ar
                    );
                }
            }
        }
    }
}

#[test]
fn v6131_arabic_rtl_badges_and_kpi_cards_never_wrap_into_vertical_columns() {
    let _iso = IsolatedDataDirGuard::new("v6131_ar_rtl");
    let dir = TempTestDir::new("ar_rtl_layout");
    let now_ms = 1_794_770_099_880_i64;
    let rec_a = make_synthetic_record(
        1,
        "cod.exe",
        now_ms - 400_000,
        120.0,
        144.2,
        88.4,
        62.1,
        3,
        250,
        20,
    );
    let rec_b = make_synthetic_record(
        2,
        "Overwatch.exe",
        now_ms - 100_000,
        240.0,
        320.5,
        152.0,
        110.2,
        12,
        250,
        20,
    );

    let key_badge_logicals = [
        "اللعب النشط (في المقدمة) فقط",
        "تقطيع مؤكد",
        "أرشيف مسجل",
        "مقارنة محدودة / تباين",
    ];
    let shaped_needles: Vec<String> = key_badge_logicals
        .iter()
        .map(|s| strip_isolates(&shape_arabic_for_egui(s)))
        .collect();

    for view in [UiViewMode::Simple, UiViewMode::Advanced] {
        let mut app = build_isolated_app(&dir, Language::Arabic, view, false);
        let policy = RetentionPolicy::default();
        app.session_store_mut_for_test()
            .upsert_session(rec_a.clone(), policy, now_ms, None);
        app.session_store_mut_for_test()
            .upsert_session(rec_b.clone(), policy, now_ms, None);

        for (w, h, ppp) in [
            (1105.0, 680.0, 1.0),
            (1280.0, 720.0, 1.0),
            (1280.0, 720.0, 1.25),
            (1440.0, 900.0, 1.0),
            (1600.0, 900.0, 1.0),
            (1920.0, 1080.0, 1.5),
        ] {
            // 1) Recorded FPS Archive screen (home of Average FPS KPI badge!)
            app.game_detective_mut_for_test()
                .open_saved_session_record(rec_a.clone());
            app.game_detective_mut_for_test().active_subpage = GameSubPage::LiveFpsMonitor;
            let (items, _) = collect_rendered_text_metrics(&mut app, w, h, ppp);

            for (txt, rect, rows) in &items {
                let norm = strip_isolates(txt);
                for needle in &shaped_needles {
                    if norm.contains(needle) {
                        assert!(
                            *rows <= 2 && rect.height() <= 42.0 && rect.width() > rect.height() * 2.0,
                            "Arabic badge wrapped vertically! view={view:?} {w}x{h}@{ppp} rows={rows} rect={rect:?} text={norm:?}"
                        );
                    }
                }
            }

            // 2) Live FPS Monitor (active live demo stream)
            {
                let gd = app.game_detective_mut_for_test();
                gd.viewed_saved_session = None;
            }
            app.apply_tab15_demo_mode(Language::Arabic);
            app.game_detective_mut_for_test().active_subpage = GameSubPage::LiveFpsMonitor;
            let (live_items, _) = collect_rendered_text_metrics(&mut app, w, h, ppp);
            for (txt, rect, rows) in &live_items {
                let norm = strip_isolates(txt);
                for needle in &shaped_needles {
                    if norm.contains(needle) {
                        assert!(
                            *rows <= 2 && rect.height() <= 42.0 && rect.width() > rect.height() * 2.0,
                            "Live Arabic badge wrapped vertically! view={view:?} {w}x{h}@{ppp} rows={rows} rect={rect:?}"
                        );
                    }
                }
            }

            // 3) Compare Sessions
            {
                let gd = app.game_detective_mut_for_test();
                gd.active_session = None;
                gd.compare_session_a_id = Some(rec_a.summary.session_id.clone());
                gd.compare_session_b_id = Some(rec_b.summary.session_id.clone());
                gd.compare_loaded_a = Some(Arc::new(rec_a.clone()));
                gd.compare_loaded_b = Some(Arc::new(rec_b.clone()));
                gd.active_subpage = GameSubPage::CompareSessions;
            }
            let (cmp_items, _) = collect_rendered_text_metrics(&mut app, w, h, ppp);
            for (txt, rect, rows) in &cmp_items {
                let norm = strip_isolates(txt);
                for needle in &shaped_needles {
                    if norm.contains(needle) {
                        assert!(
                            *rows <= 2 && rect.height() <= 42.0 && rect.width() > rect.height() * 2.0,
                            "Compare Arabic badge wrapped vertically! view={view:?} {w}x{h}@{ppp} rows={rows} rect={rect:?}"
                        );
                    }
                }
            }
        }
    }
}
