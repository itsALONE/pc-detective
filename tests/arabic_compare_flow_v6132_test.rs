mod common;

use common::IsolatedDataDirGuard;
use egui::{Event, Modifiers, PointerButton, Pos2, RawInput, Rect};
use pc_detective_x::app::PcDetectiveApp;
use pc_detective_x::collectors::{
    GpuTelemetry, ProcessLeakAssessment, ProcessTelemetry, SelfResourceMetrics, TelemetryFrame,
    TrackedGameIdentity,
};
use pc_detective_x::diagnostics::crash_log::{
    current_crash_breadcrumbs, update_crash_breadcrumbs, write_crash_report_to_dir,
    CrashBreadcrumbs,
};
use pc_detective_x::diagnostics::game_perf::{
    correlate_episodes_with_telemetry, correlate_spikes_with_telemetry,
    diagnose_game_session_with_meta, summarize_frames_with_thresholds, FocusTimeline, FrameSample,
    FrameSpikeThresholds, GameFocusState, GameSession,
};
use pc_detective_x::settings::{AppSettings, Language, UiViewMode};
use pc_detective_x::storage::game_sessions::{
    build_summary_for_record, make_session_id, RetentionPolicy, SavedDataOrigin,
    SavedGameSessionRecord, SavedSessionStatus, GAME_SESSION_SCHEMA_VERSION,
};
use pc_detective_x::storage::TelemetryStore;
use pc_detective_x::ui::i18n::shape_arabic_for_egui;
use pc_detective_x::ui::screens_game::GameSubPage;
use pc_detective_x::ui::{configure_workstation_theme_and_fonts, ScreenTab};
use pc_detective_x::windows::{SensorAvailability, SourcedMetric, SystemMemoryDetails};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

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
            "pcdx_v6132_{prefix}_{}_{nanos}",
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
        methodology_notes: vec!["V6.13.2 regression test".into()],
        preserved_event_windows: Vec::new(),
    }
}

fn build_isolated_ar_app(dir: &TempTestDir, view_mode: UiViewMode) -> PcDetectiveApp {
    let db_path = dir.path.join("telemetry.redb");
    let db = Arc::new(TelemetryStore::open(&db_path).expect("open isolated telemetry db"));
    let settings = AppSettings {
        language: Language::Arabic,
        view_mode,
        safe_mode: true,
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

fn run_step(
    ctx: &egui::Context,
    app: &mut PcDetectiveApp,
    width: f32,
    height: f32,
    click: Option<Pos2>,
    hover: Option<Pos2>,
) -> egui::FullOutput {
    let mut events = Vec::new();
    if let Some(pos) = hover {
        events.push(Event::PointerMoved(pos));
    }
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
    let raw = RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, egui::vec2(width, height))),
        events,
        ..Default::default()
    };
    ctx.run(raw, |ctx| app.render_ui_frame_for_test(ctx))
}

fn collect_shape_texts(out: &egui::FullOutput) -> Vec<(String, Rect)> {
    fn walk(shape: &egui::epaint::Shape, out: &mut Vec<(String, Rect)>, vp_w: f32) {
        match shape {
            egui::epaint::Shape::Text(t) => {
                let rect = t.galley.rect.translate(t.pos.to_vec2());
                assert!(
                    rect.is_finite(),
                    "Non-finite text shape rect: {rect:?} text={:?}",
                    t.galley.job.text
                );
                let _ = vp_w;
                out.push((strip_isolates(&t.galley.job.text), rect));
            }
            egui::epaint::Shape::Rect(rs) => {
                assert!(
                    rs.rect.is_finite(),
                    "Non-finite Shape::Rect encountered (can panic egui hit_test): {:?}",
                    rs.rect
                );
            }
            egui::epaint::Shape::Vec(v) => {
                for child in v {
                    walk(child, out, vp_w);
                }
            }
            _ => {}
        }
    }
    let mut texts = Vec::new();
    for cs in &out.shapes {
        walk(&cs.shape, &mut texts, cs.clip_rect.max.x);
    }
    texts
}

fn find_rects(texts: &[(String, Rect)], needle_logical_ar: &str) -> Vec<Rect> {
    let clean = shaped_clean(needle_logical_ar);
    texts
        .iter()
        .filter(|(t, _)| t.contains(&clean))
        .map(|(_, r)| *r)
        .collect()
}

fn pump_async_compare(
    ctx: &egui::Context,
    app: &mut PcDetectiveApp,
    width: f32,
    height: f32,
) -> egui::FullOutput {
    let mut out = run_step(ctx, app, width, height, None, None);
    for _ in 0..60 {
        let _ = collect_shape_texts(&out);
        if !app
            .game_detective_mut_for_test()
            .session_async_loader
            .is_loading_any()
        {
            out = run_step(ctx, app, width, height, None, None);
            let _ = collect_shape_texts(&out);
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
        out = run_step(ctx, app, width, height, None, None);
    }
    out
}

fn populate_three_sessions(app: &mut PcDetectiveApp, now_ms: i64) -> [String; 3] {
    let policy = RetentionPolicy::default();
    let r_ow = make_synthetic_record(
        1,
        "Overwatch.exe",
        now_ms - 600_000,
        2_223.1,
        451.3,
        119.6,
        85.0,
        64,
        1_000,
        120,
    );
    let r_cod1 = make_synthetic_record(
        2,
        "cod.exe",
        now_ms - 1_200_000,
        176.0,
        191.3,
        63.2,
        44.0,
        0,
        500,
        60,
    );
    let r_cod2 = make_synthetic_record(
        3,
        "cod.exe",
        now_ms - 1_800_000,
        494.0,
        200.6,
        45.1,
        30.0,
        9,
        600,
        80,
    );
    let ids = [
        r_ow.summary.session_id.clone(),
        r_cod1.summary.session_id.clone(),
        r_cod2.summary.session_id.clone(),
    ];
    for rec in [r_ow, r_cod1, r_cod2] {
        assert!(
            app.session_store_mut_for_test()
                .upsert_session(rec, policy, now_ms, None)
                .persisted
        );
    }
    ids
}

#[test]
fn v6132_arabic_saved_sessions_compare_click_flow_no_crash_all_viewports() {
    let _iso = IsolatedDataDirGuard::new("v6132_cmp_flow");
    for &(w, h, mode) in &[
        (1105.0_f32, 680.0_f32, UiViewMode::Simple),
        (1280.0, 720.0, UiViewMode::Simple),
        (1440.0, 900.0, UiViewMode::Advanced),
    ] {
        let dir = TempTestDir::new("ar_cmp_flow");
        let now_ms = chrono::Utc::now().timestamp_millis();
        let mut app = build_isolated_ar_app(&dir, mode);
        let ids = populate_three_sessions(&mut app, now_ms);
        app.game_detective_mut_for_test().active_subpage = GameSubPage::SessionHistory;

        let ctx = egui::Context::default();
        configure_workstation_theme_and_fonts(&ctx);
        ctx.options_mut(|o| o.warn_on_id_clash = true);

        let out0 = run_step(&ctx, &mut app, w, h, None, None);
        let texts0 = collect_shape_texts(&out0);
        let rects_a = find_rects(&texts0, "مقارنة أ");
        let rects_b = find_rects(&texts0, "مقارنة ب");
        assert!(rects_a.len() >= 2 && rects_b.len() >= 2);

        // 1) Click Compare A on newest row (`Overwatch.exe`)
        let out_a = run_step(&ctx, &mut app, w, h, Some(rects_a[0].center()), None);
        let _ = collect_shape_texts(&out_a);
        assert_eq!(
            app.game_detective_mut_for_test().compare_session_a_id,
            Some(ids[0].clone())
        );
        assert_eq!(
            app.game_detective_mut_for_test().active_subpage,
            GameSubPage::SessionHistory
        );

        // 2) Re-scan & click Compare B on second row (`cod.exe`)
        let out_mid = run_step(&ctx, &mut app, w, h, None, None);
        let t_mid = collect_shape_texts(&out_mid);
        let rects_b_mid = find_rects(&t_mid, "مقارنة ب");
        let _ = run_step(&ctx, &mut app, w, h, Some(rects_b_mid[1].center()), None);
        assert_eq!(
            app.game_detective_mut_for_test().compare_session_b_id,
            Some(ids[1].clone())
        );
        assert_eq!(
            app.game_detective_mut_for_test().active_subpage,
            GameSubPage::SessionHistory
        );

        // 3) Click "عرض المقارنة" (Show Compare) -> enters CompareSessions cleanly
        let out_ready_btn = run_step(&ctx, &mut app, w, h, None, None);
        let t_ready_btn = collect_shape_texts(&out_ready_btn);
        let go_rects = find_rects(&t_ready_btn, "عرض المقارنة");
        assert!(!go_rects.is_empty(), "Show Compare button must be rendered");
        let go_click_pos = go_rects[0].center();
        let _ = run_step(&ctx, &mut app, w, h, Some(go_click_pos), None);
        assert_eq!(
            app.game_detective_mut_for_test().active_subpage,
            GameSubPage::CompareSessions
        );

        // 4) Wait for async decoding to populate Compare + interact with active pointer!
        let out_cmp = pump_async_compare(&ctx, &mut app, w, h);
        let cmp_texts = collect_shape_texts(&out_cmp);

        // Scope chips must stay single-line and inside [0..w] (no vertical crush at 1105x680)
        for chip in [
            "تطابق تلقائي",
            "اللعب النشط (في المقدمة) فقط",
            "مقطع اللعب المحدد يدويا",
            "الجلسة الكاملة",
        ] {
            let rects = find_rects(&cmp_texts, chip);
            assert!(
                !rects.is_empty(),
                "Expected scope chip {chip:?} at {w}x{h} {mode:?}"
            );
            for r in rects {
                assert!(
                    r.height() <= 28.0 && r.min.x >= 0.0 && r.max.x <= w,
                    "Scope chip {chip:?} clipped/collapsed at {w}x{h} {mode:?}: {r:?}"
                );
            }
        }

        // Hover and click across compare grid and previous button position (repro site for egui hit_test panic)
        let out_click = run_step(&ctx, &mut app, w, h, Some(go_click_pos), None);
        let _ = collect_shape_texts(&out_click);
        let out_hover = run_step(
            &ctx,
            &mut app,
            w,
            h,
            Some(Pos2::new(w * 0.45, h * 0.72)),
            None,
        );
        let _ = collect_shape_texts(&out_hover);

        // 5) Swap A/B works cleanly and preserves Compare view
        let swap_rects = find_rects(&cmp_texts, "تبديل أ / ب");
        assert!(!swap_rects.is_empty());
        let out_swap = run_step(&ctx, &mut app, w, h, Some(swap_rects[0].center()), None);
        let _ = collect_shape_texts(&out_swap);
        assert_eq!(
            app.game_detective_mut_for_test().compare_session_a_id,
            Some(ids[1].clone())
        );
        assert_eq!(
            app.game_detective_mut_for_test().compare_session_b_id,
            Some(ids[0].clone())
        );

        // 6) Return cleanly to Saved Sessions
        let back_rects = find_rects(&cmp_texts, "العودة لقائمة الجلسات");
        assert!(!back_rects.is_empty());
        let out_back = run_step(&ctx, &mut app, w, h, Some(back_rects[0].center()), None);
        let _ = collect_shape_texts(&out_back);
        assert_eq!(
            app.game_detective_mut_for_test().active_subpage,
            GameSubPage::SessionHistory
        );
    }
}

#[test]
fn v6132_arabic_direct_compare_open_from_row_handles_empty_partial_and_singleton() {
    let _iso = IsolatedDataDirGuard::new("v6132_direct_cmp");
    // Empty A/B initially: direct row click on row 2 opens Compare paired cleanly with another session
    let dir = TempTestDir::new("ar_direct_empty");
    let now_ms = chrono::Utc::now().timestamp_millis();
    let mut app = build_isolated_ar_app(&dir, UiViewMode::Simple);
    let ids = populate_three_sessions(&mut app, now_ms);
    app.game_detective_mut_for_test().active_subpage = GameSubPage::SessionHistory;

    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);
    let out0 = run_step(&ctx, &mut app, 1280.0, 720.0, None, None);
    let texts0 = collect_shape_texts(&out0);
    let go_rects = find_rects(&texts0, "عرض المقارنة");
    assert!(go_rects.len() >= 2);
    let _ = run_step(
        &ctx,
        &mut app,
        1280.0,
        720.0,
        Some(go_rects[1].center()),
        None,
    );
    {
        let gd = app.game_detective_mut_for_test();
        assert_eq!(gd.active_subpage, GameSubPage::CompareSessions);
        assert!(gd.compare_session_a_id.is_some());
        assert!(gd.compare_session_b_id.is_some());
        assert_ne!(gd.compare_session_a_id, gd.compare_session_b_id);
        assert!(
            gd.compare_session_a_id.as_deref() == Some(ids[1].as_str())
                || gd.compare_session_b_id.as_deref() == Some(ids[1].as_str())
        );
    }
    let out_cmp = pump_async_compare(&ctx, &mut app, 1280.0, 720.0);
    let _ = collect_shape_texts(&out_cmp);

    // Partial selection (only Compare A clicked; B unset): clicking header "فتح مقارنة الجلسات"
    // must auto-populate B safely and enter Compare without broken partial state.
    let dir_part = TempTestDir::new("ar_partial");
    let mut app_part = build_isolated_ar_app(&dir_part, UiViewMode::Simple);
    let p_ids = populate_three_sessions(&mut app_part, now_ms);
    app_part.game_detective_mut_for_test().active_subpage = GameSubPage::SessionHistory;
    let ctx_p = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx_p);
    let out_p0 = run_step(&ctx_p, &mut app_part, 1105.0, 680.0, None, None);
    let ts_p0 = collect_shape_texts(&out_p0);
    let p_cmp_a = find_rects(&ts_p0, "مقارنة أ");
    let _ = run_step(
        &ctx_p,
        &mut app_part,
        1105.0,
        680.0,
        Some(p_cmp_a[0].center()),
        None,
    );
    let out_p1 = run_step(&ctx_p, &mut app_part, 1105.0, 680.0, None, None);
    let ts_p1 = collect_shape_texts(&out_p1);
    assert_eq!(
        app_part.game_detective_mut_for_test().compare_session_a_id,
        Some(p_ids[0].clone())
    );
    assert_eq!(
        app_part.game_detective_mut_for_test().compare_session_b_id,
        None
    );
    let hdr_cmp = find_rects(&ts_p1, "فتح مقارنة الجلسات");
    assert!(!hdr_cmp.is_empty());
    let _ = run_step(
        &ctx_p,
        &mut app_part,
        1105.0,
        680.0,
        Some(hdr_cmp[0].center()),
        None,
    );
    let out_p2 = pump_async_compare(&ctx_p, &mut app_part, 1105.0, 680.0);
    let _ = collect_shape_texts(&out_p2);
    {
        let gd = app_part.game_detective_mut_for_test();
        assert_eq!(gd.active_subpage, GameSubPage::CompareSessions);
        assert_eq!(gd.compare_session_a_id, Some(p_ids[0].clone()));
        assert!(gd.compare_session_b_id.is_some());
        assert_ne!(gd.compare_session_a_id, gd.compare_session_b_id);
    }

    // Singleton store (only 1 session available): row "عرض المقارنة" stays safely disabled,
    // and switching to the Compare subtab renders paired status cards without crash/freeze.
    let dir_single = TempTestDir::new("ar_singleton");
    let mut app_single = build_isolated_ar_app(&dir_single, UiViewMode::Simple);
    let rec = make_synthetic_record(
        1,
        "Overwatch.exe",
        now_ms - 300_000,
        120.0,
        240.0,
        95.0,
        70.0,
        1,
        400,
        30,
    );
    assert!(
        app_single
            .session_store_mut_for_test()
            .upsert_session(rec, RetentionPolicy::default(), now_ms, None)
            .persisted
    );
    app_single.game_detective_mut_for_test().active_subpage = GameSubPage::SessionHistory;

    let ctx_s = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx_s);
    let out_s0 = run_step(&ctx_s, &mut app_single, 1105.0, 680.0, None, None);
    let ts_s0 = collect_shape_texts(&out_s0);
    let go_s = find_rects(&ts_s0, "عرض المقارنة");
    assert_eq!(go_s.len(), 1);
    // Disabled with only 1 session: clicking must not panic or enter a broken state
    let _ = run_step(
        &ctx_s,
        &mut app_single,
        1105.0,
        680.0,
        Some(go_s[0].center()),
        None,
    );
    assert_eq!(
        app_single.game_detective_mut_for_test().active_subpage,
        GameSubPage::SessionHistory
    );
    // Clicking the Compare subtab ("المقارنة") directly opens Compare safely with paired status cards
    let subtab_cmp = find_rects(&ts_s0, "المقارنة");
    assert!(!subtab_cmp.is_empty());
    let _ = run_step(
        &ctx_s,
        &mut app_single,
        1105.0,
        680.0,
        Some(subtab_cmp[0].center()),
        None,
    );
    let out_s1 = pump_async_compare(&ctx_s, &mut app_single, 1105.0, 680.0);
    let ts_s1 = collect_shape_texts(&out_s1);
    assert_eq!(
        app_single.game_detective_mut_for_test().active_subpage,
        GameSubPage::CompareSessions
    );
    let joined: String = ts_s1
        .iter()
        .map(|(t, _)| t.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        joined.contains(&shaped_clean("حالة الجلسة أ"))
            || joined.contains(&shaped_clean("تحديد جلستين"))
            || joined.contains(&shaped_clean("جلستين")),
        "Singleton Compare must render Arabic incomplete/guidance state cleanly:\n{joined}"
    );
}

#[test]
fn v6132_arabic_same_game_and_corrupt_missing_slot_resilience() {
    let _iso = IsolatedDataDirGuard::new("v6132_corrupt_cmp");
    let dir = TempTestDir::new("ar_same_and_corrupt");
    let now_ms = chrono::Utc::now().timestamp_millis();
    let mut app = build_isolated_ar_app(&dir, UiViewMode::Simple);
    let ids = populate_three_sessions(&mut app, now_ms);

    // 1) Same-game comparison (cod.exe vs cod.exe) in Arabic at 1105x680
    {
        let gd = app.game_detective_mut_for_test();
        gd.compare_session_a_id = Some(ids[1].clone());
        gd.compare_session_b_id = Some(ids[2].clone());
        gd.active_subpage = GameSubPage::CompareSessions;
    }
    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);
    let out_same = pump_async_compare(&ctx, &mut app, 1105.0, 680.0);
    let texts_same = collect_shape_texts(&out_same);
    let joined: String = texts_same
        .iter()
        .map(|(t, _)| t.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        joined.contains(&shaped_clean("النتيجة التشخيصية للمقارنة")),
        "Same-game Arabic Compare must render verdict"
    );

    // 2) Corrupt session B archive on disk in a fresh app instance (bypassing prior decoded LRU cache)
    //    -> renders Arabic error card without freeze/60Hz spin
    let dir_corrupt = TempTestDir::new("ar_corrupt");
    let mut app_corrupt = build_isolated_ar_app(&dir_corrupt, UiViewMode::Simple);
    let c_ids = populate_three_sessions(&mut app_corrupt, now_ms);
    let b_file = {
        let store = app_corrupt.session_store_mut_for_test();
        let file_name = store
            .list_summaries()
            .iter()
            .find(|s| s.session_id == c_ids[1])
            .expect("summary B exists")
            .file_name
            .clone();
        store.root_dir().join(file_name)
    };
    fs::write(&b_file, b"CORRUPT_ARCHIVE_BYTES").expect("corrupt archive b");
    {
        let gd = app_corrupt.game_detective_mut_for_test();
        gd.compare_session_a_id = Some(c_ids[0].clone());
        gd.compare_session_b_id = Some(c_ids[1].clone());
        gd.compare_loaded_b = None;
        gd.session_async_loader.clear_failure(&c_ids[1]);
        gd.active_subpage = GameSubPage::CompareSessions;
    }
    let ctx_corrupt = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx_corrupt);
    let out_err = pump_async_compare(&ctx_corrupt, &mut app_corrupt, 1105.0, 680.0);
    let err_texts = collect_shape_texts(&out_err);
    let err_joined: String = err_texts
        .iter()
        .map(|(t, _)| t.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        err_joined.contains(&shaped_clean("تعذر تحميل الجلسة ب"))
            && err_joined.contains(&shaped_clean("إعادة المحاولة")),
        "Corrupted archive must display Arabic recoverable error card: {err_joined}"
    );
    for _ in 0..8 {
        let out_idle = run_step(
            &ctx_corrupt,
            &mut app_corrupt,
            1105.0,
            680.0,
            None,
            Some(Pos2::new(500.0, 400.0)),
        );
        let _ = collect_shape_texts(&out_idle);
        assert!(
            !app_corrupt
                .game_detective_mut_for_test()
                .session_async_loader
                .is_loading_any(),
            "Corrupt Compare slot must not re-spin at 60Hz"
        );
    }
}

#[test]
fn v6132_arabic_history_action_rows_alignment_no_overlap_or_clip() {
    let _iso = IsolatedDataDirGuard::new("v6132_hist_rows");
    for &(w, h, mode) in &[
        (1105.0_f32, 680.0_f32, UiViewMode::Simple),
        (1280.0, 720.0, UiViewMode::Simple),
        (1440.0, 900.0, UiViewMode::Advanced),
    ] {
        let dir = TempTestDir::new("ar_hist_layout");
        let now_ms = chrono::Utc::now().timestamp_millis();
        let mut app = build_isolated_ar_app(&dir, mode);
        let _ = populate_three_sessions(&mut app, now_ms);
        app.game_detective_mut_for_test().active_subpage = GameSubPage::SessionHistory;

        let ctx = egui::Context::default();
        configure_workstation_theme_and_fonts(&ctx);
        let out = run_step(&ctx, &mut app, w, h, None, None);
        let texts = collect_shape_texts(&out);

        let open_r = find_rects(&texts, "فتح الجلسة");
        let pin_r = find_rects(&texts, "تثبيت");
        let exp_r = find_rects(&texts, "تصدير");
        let del_r = find_rects(&texts, "حذف");
        let cmp_a_r = find_rects(&texts, "مقارنة أ");
        let cmp_b_r = find_rects(&texts, "مقارنة ب");
        let cmp_go_r = find_rects(&texts, "عرض المقارنة");

        assert!(
            !open_r.is_empty()
                && !pin_r.is_empty()
                && !exp_r.is_empty()
                && !del_r.is_empty()
                && !cmp_a_r.is_empty()
                && !cmp_b_r.is_empty()
                && !cmp_go_r.is_empty(),
            "All Saved Sessions action labels missing at {w}x{h} {mode:?}"
        );

        // Verify RTL right-to-left horizontal order & clean non-overlapping rows on visible first card
        assert!(
            open_r[0].min.x > pin_r[0].max.x
                && pin_r[0].min.x > exp_r[0].max.x
                && exp_r[0].min.x > del_r[0].max.x,
            "Primary row RTL ordering broken at {w}x{h}: open={:?} pin={:?} exp={:?} del={:?}",
            open_r[0],
            pin_r[0],
            exp_r[0],
            del_r[0]
        );
        assert!(
            cmp_a_r[0].min.x > cmp_b_r[0].max.x && cmp_b_r[0].min.x > cmp_go_r[0].max.x,
            "Compare row RTL ordering broken at {w}x{h}: a={:?} b={:?} go={:?}",
            cmp_a_r[0],
            cmp_b_r[0],
            cmp_go_r[0]
        );
        // Primary row must sit cleanly ABOVE Compare row without vertical overlap
        assert!(
            open_r[0].max.y < cmp_a_r[0].min.y,
            "Primary and Compare action rows overlapped vertically at {w}x{h}"
        );
        for r in open_r
            .iter()
            .chain(pin_r.iter())
            .chain(exp_r.iter())
            .chain(del_r.iter())
            .chain(cmp_a_r.iter())
            .chain(cmp_b_r.iter())
            .chain(cmp_go_r.iter())
        {
            assert!(
                r.height() <= 26.0 && r.min.x >= 0.0 && r.max.x <= w,
                "Button rect out of bounds or vertically crushed at {w}x{h}: {r:?}"
            );
        }

        // Test Delete -> Confirm/Cancel flow cleanly at 1105x680
        if (w - 1105.0).abs() < 1.0 {
            let _ = run_step(&ctx, &mut app, w, h, Some(del_r[0].center()), None);
            let out_del = run_step(&ctx, &mut app, w, h, None, None);
            let del_texts = collect_shape_texts(&out_del);
            let confirm_r = find_rects(&del_texts, "تأكيد الحذف");
            let cancel_r = find_rects(&del_texts, "إلغاء");
            assert!(!confirm_r.is_empty() && !cancel_r.is_empty());
            assert!(confirm_r[0].min.x > cancel_r[0].max.x && confirm_r[0].min.x >= 0.0);
            let _ = run_step(&ctx, &mut app, w, h, Some(cancel_r[0].center()), None);
        }
    }
}

#[test]
fn v6132_crash_log_writer_and_breadcrumbs_persist_locally() {
    let dir = TempTestDir::new("crash_log");
    update_crash_breadcrumbs(CrashBreadcrumbs {
        active_tab: "GamePerformanceDetective".to_owned(),
        active_subpage: "CompareSessions".to_owned(),
        language: "Arabic".to_owned(),
        view_mode: "Simple".to_owned(),
        safe_mode: true,
        compare_session_a_id: Some("sess_overwatch_a".to_owned()),
        compare_session_b_id: Some("sess_cod_b".to_owned()),
        viewed_saved_session_id: Some("sess_overwatch_a".to_owned()),
    });
    let snap = current_crash_breadcrumbs();
    assert_eq!(snap.active_subpage, "CompareSessions");
    assert_eq!(snap.language, "Arabic");

    let report_path = write_crash_report_to_dir(
        &dir.path,
        "test panic in egui::hit_test",
        Some("egui/src/hit_test.rs:269"),
        "stack frame 0: compare_grid",
    )
    .expect("write crash report");
    assert_eq!(report_path, dir.path.join("logs").join("last_panic.log"));
    let content = fs::read_to_string(&report_path).expect("read last_panic.log");
    assert!(content.contains("test panic in egui::hit_test"));
    assert!(content.contains("egui/src/hit_test.rs:269"));
    assert!(content.contains("stack frame 0: compare_grid"));
    assert!(content.contains("GamePerformanceDetective"));
    assert!(content.contains("CompareSessions"));
    assert!(content.contains("Arabic"));
    assert!(content.contains("Simple"));
    assert!(content.contains("sess_overwatch_a"));
    assert!(content.contains("sess_cod_b"));
}
