//! PC Detective v1.0.4 regression suite:
//! 1. Mandatory Recovery Gate (Red Not Ready + hard UI lock -> Green Safety Backup Ready + unlocked)
//! 2. Optimizer Simple View clean 3-tab bar (`Biggest Impact` + `Safe to Turn Off` + `All Safe Tweaks`)
//!    with 2-button action row, zero 16-pill technical category wall, and clean 1-line `Gaming Profiles`
//! 3. Whole-App Detective & Games/Stutters Simple View clarity pass (EN & AR RTL, zero dev jargon).

mod common;

use common::IsolatedDataDirGuard;
use egui::{RawInput, Rect, Vec2};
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
    build_summary_for_record, make_session_id, SavedDataOrigin, SavedGameSessionRecord,
    SavedSessionStatus, GAME_SESSION_SCHEMA_VERSION,
};
use pc_detective_x::storage::TelemetryStore;
use pc_detective_x::ui::i18n::shape_arabic_for_egui;
use pc_detective_x::ui::screens_game::GameSubPage;
use pc_detective_x::ui::screens_optimizer::{
    is_high_risk_tweak_hidden_in_simple_view, render_optimizer_screen_with_context,
    OptimizerCategoryGroup, OptimizerHostContext, OptimizerSubView, OptimizerUiState,
    SimpleCategoryFilter, TweakSafetyTier, BIGGEST_IMPACT_TWEAK_SPECS,
};
use pc_detective_x::ui::{configure_workstation_theme_and_fonts, ScreenTab};
use pc_detective_x::windows::{SensorAvailability, SourcedMetric, SystemMemoryDetails};
use pcdx_optimizer::adapters::PRODUCTION_REAL_TWEAK_ALLOWLIST;
use pcdx_optimizer::catalog::Class;
use pcdx_optimizer::scan::{Observation, Reading, Scan, Status};
use pcdx_recovery::real_adapters::{is_sensitive_security_tweak, is_windows_defender_tweak};
use std::path::PathBuf;
use std::sync::Arc;

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "pcdx_v104_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::create_dir_all(&dir);
        Self(dir)
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn contains_unshaped_nominal_arabic_run(text: &str) -> bool {
    let mut run = 0usize;
    for ch in text.chars() {
        if ('\u{0621}'..='\u{064A}').contains(&ch) {
            run += 1;
            if run >= 2 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

fn strip_isolates(s: &str) -> String {
    s.chars()
        .filter(|c| !matches!(c, '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}'))
        .collect()
}

fn collect_text(out: &egui::FullOutput) -> String {
    fn walk(shape: &egui::Shape, buf: &mut String) {
        match shape {
            egui::Shape::Text(t) => {
                buf.push_str(t.galley.text());
                buf.push('\n');
            }
            egui::Shape::Vec(v) => {
                for s in v {
                    walk(s, buf);
                }
            }
            _ => {}
        }
    }
    let mut buf = String::new();
    for clipped in &out.shapes {
        walk(&clipped.shape, &mut buf);
    }
    buf
}

fn render_app_text(app: &mut PcDetectiveApp, w: f32, h: f32) -> String {
    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);
    let out = ctx.run(
        RawInput {
            screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, Vec2::new(w, h))),
            ..Default::default()
        },
        |c| app.render_ui_frame_for_test(c),
    );
    collect_text(&out)
}

fn sample_scan() -> Scan {
    let mut scan = Scan::new();
    scan.insert(
        "os".into(),
        Observation {
            status: Status::Known,
            rows: vec![Reading {
                key: "26100".into(),
                detail: "Windows 11".into(),
                enabled: Some(true),
            }],
        },
    );
    scan.insert(
        "gaming".into(),
        Observation {
            status: Status::Known,
            rows: vec![Reading {
                key: "gate".into(),
                detail: "clear".into(),
                enabled: Some(false),
            }],
        },
    );
    scan.insert(
        "power".into(),
        Observation {
            status: Status::Known,
            rows: vec![
                Reading {
                    key: "381b4222-f694-41f0-9685-ff5bb260df2e".into(),
                    detail: "Power Scheme GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  (Balanced) *"
                        .into(),
                    enabled: Some(true),
                },
                Reading {
                    key: "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c".into(),
                    detail:
                        "Power Scheme GUID: 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c  (High performance)"
                            .into(),
                    enabled: Some(false),
                },
            ],
        },
    );
    scan.insert(
        "game_mode".into(),
        Observation {
            status: Status::Known,
            rows: vec![Reading {
                key: "AutoGameModeEnabled".into(),
                detail: "1".into(),
                enabled: Some(true),
            }],
        },
    );
    scan.insert(
        "animation".into(),
        Observation {
            status: Status::Known,
            rows: vec![Reading {
                key: "MinAnimate".into(),
                detail: "1".into(),
                enabled: Some(true),
            }],
        },
    );
    scan
}

fn make_telemetry_frame(identity: &TrackedGameIdentity, start_ms: i64, i: usize) -> TelemetryFrame {
    let ts = start_ms + (i as i64) * 1000;
    TelemetryFrame {
        timestamp_unix_ms: ts,
        uptime_secs: 5000 + i as u64,
        cpu_total_pct: 42.0,
        cpu_per_core_pct: vec![34.0, 48.0, 39.0, 45.0, 30.0, 41.0, 36.0, 40.0],
        cpu_frequency_mhz: 4800,
        cpu_temp_c: SourcedMetric::available(58.0, "Native Intel DTS (read-only MSR)"),
        gpu: GpuTelemetry {
            model_name: "NVIDIA GeForce RTX 4070 Ti".to_owned(),
            utilization_pct: SourcedMetric::available(72, "NVML"),
            temperature_c: SourcedMetric::available(64, "NVML"),
            vram_used_mb: SourcedMetric::available(5200, "DXGI"),
            dxgi_process_vram_mb: SourcedMetric::available(120, "DXGI"),
            vram_total_mb: SourcedMetric::available(12288, "DXGI"),
            power_draw_w: SourcedMetric::available(185.0, "NVML"),
            core_clock_mhz: SourcedMetric::available(2580, "NVML"),
        },
        memory: SystemMemoryDetails {
            total_physical_mb: 32768,
            available_physical_mb: 16384,
            in_use_physical_mb: 16384,
            commit_total_mb: SourcedMetric::available(18432, "Win32"),
            commit_limit_mb: SourcedMetric::available(40960, "Win32"),
            standby_cached_mb: SourcedMetric::available(2048, "Win32"),
            page_faults_per_sec: SourcedMetric::unavailable(
                SensorAvailability::UnsupportedByHardware,
                "N/A",
            ),
        },
        disk_total_read_mbps: 18.0,
        disk_total_write_mbps: 3.0,
        top_processes: vec![
            ProcessTelemetry {
                pid: identity.pid,
                name: identity.name.clone(),
                start_time_secs: identity.start_time_secs,
                exe_path: identity.exe_path.clone(),
                cpu_pct: 28.0,
                working_set_mb: 6400,
                private_bytes_mb: SourcedMetric::available(7000, "Win32"),
                disk_read_kbps: 1200,
                disk_write_kbps: 100,
                growth_rate_mb_per_min: 0.1,
                r_squared: 0.1,
                sample_count: 10,
                observation_duration_mins: 0.5,
                leak_assessment: ProcessLeakAssessment::Stable,
            },
            ProcessTelemetry {
                pid: 4242,
                name: "steamwebhelper.exe".into(),
                start_time_secs: 100,
                exe_path: r"C:\Program Files (x86)\Steam\bin\cef\steamwebhelper.exe".into(),
                cpu_pct: 4.5,
                working_set_mb: 680,
                private_bytes_mb: SourcedMetric::available(720, "Win32"),
                disk_read_kbps: 16_300,
                disk_write_kbps: 2_200,
                growth_rate_mb_per_min: 0.0,
                r_squared: 0.0,
                sample_count: 10,
                observation_duration_mins: 0.5,
                leak_assessment: ProcessLeakAssessment::Stable,
            },
        ],
        storage_health: Vec::new(),
        self_overhead: SelfResourceMetrics {
            app_cpu_pct: 0.2,
            app_working_set_mb: 68.0,
            app_private_mb: 55.0,
            db_size_kb: 512,
            db_writes_total: 42,
            collection_duration_us: 400,
            blackbox_records_total: 480,
            blackbox_session_records: 120,
            blackbox_session_start_ms: start_ms,
            blackbox_last_sample_ms: ts,
        },
    }
}

fn build_archived_stutter_record(base_ms: i64) -> SavedGameSessionRecord {
    let identity = TrackedGameIdentity {
        pid: 9999,
        start_time_secs: (base_ms / 1000) as u64,
        name: "ROB RUN.exe".to_owned(),
        exe_path: r"C:\Games\ROB RUN.exe".to_owned(),
    };
    let mut session = GameSession::start(identity.clone(), base_ms);
    let duration_ms = 1_200_000_i64;
    let end_ms = base_ms + duration_ms;
    session.ended_at_unix_ms = Some(end_ms);
    session.is_active = false;

    let mut samples = Vec::with_capacity(260);
    let mut t_s = 0.0_f64;
    for i in 0..260 {
        let is_stutter = (100..104).contains(&i) || (160..164).contains(&i);
        let ft = if is_stutter { 220.0 } else { 7.5 };
        samples.push(FrameSample {
            time_s: t_s,
            frame_time_ms: ft,
            fps: 1000.0 / ft,
            display_latency_ms: None,
            gpu_active_ms: None,
            dropped: Some(is_stutter),
            application: identity.name.clone(),
            process_id: Some(identity.pid),
            present_mode: None,
            swap_chain_address: Some("0x100".to_owned()),
            displayed_time_ms: Some(ft),
            focus_state: GameFocusState::Foreground,
        });
        t_s += ft / 1000.0;
    }

    let full_sum =
        summarize_frames_with_thresholds(&samples, true, FrameSpikeThresholds::default());
    let focused_sum = Some(full_sum.clone());
    let frames: Vec<TelemetryFrame> = (0..15)
        .map(|i| make_telemetry_frame(&identity, base_ms, i))
        .collect();
    let diagnosis = diagnose_game_session_with_meta(&session, &frames, &[], None);
    let correlated_episodes = correlate_episodes_with_telemetry(
        &full_sum.stutter_episodes,
        &frames,
        Some(base_ms),
        &identity,
    );
    let correlated_spikes =
        correlate_spikes_with_telemetry(&full_sum.spikes, &frames, Some(base_ms), &identity);

    let session_id = make_session_id(&identity, base_ms, 1);
    let mut focus_timeline = FocusTimeline::new_for_identity(identity.clone(), 2.0);
    focus_timeline.set_capture_anchor_unix_ms(base_ms);
    focus_timeline.record_relative_transition(0.0, GameFocusState::Foreground, Some(identity.pid));

    let mut summary = build_summary_for_record(
        session_id,
        &session,
        SavedSessionStatus::Completed,
        false,
        None,
        end_ms,
        "PresentMon 2.6.0 — ROB RUN.exe".to_owned(),
        SavedDataOrigin::LivePresentMon,
        Some(&full_sum),
        focused_sum.as_ref(),
        None,
        true,
        &frames,
        &diagnosis,
        Vec::new(),
    );
    summary.duration_ms = duration_ms;

    SavedGameSessionRecord {
        schema_version: GAME_SESSION_SCHEMA_VERSION,
        summary,
        session,
        focus_timeline,
        gameplay_segment: None,
        capture_anchor_unix_ms: Some(base_ms),
        full_summary: Some(full_sum),
        focused_summary: focused_sum,
        gameplay_summary: None,
        plot_samples: samples,
        correlated_episodes,
        correlated_spikes,
        telemetry_frames: frames,
        diagnosis,
        provider_info: None,
        methodology_notes: vec!["Canonical 1% Low FPS computed from focused tail.".to_owned()],
        preserved_event_windows: Vec::new(),
    }
}

#[test]
fn v104_biggest_impact_curated_list_is_100_percent_safe_reversible_production_tweaks() {
    let tmp = TempDirGuard::new("biggest_impact_catalog");
    let state = OptimizerUiState::new_with_data_dir(tmp.0.clone());
    assert!(
        BIGGEST_IMPACT_TWEAK_SPECS.len() >= 10,
        "Biggest Impact must curate a meaningful set of top tweaks"
    );
    for &(id, _spec) in BIGGEST_IMPACT_TWEAK_SPECS {
        assert!(
            PRODUCTION_REAL_TWEAK_ALLOWLIST.contains(&id),
            "Biggest Impact item {id} must be a real reversible production tweak"
        );
        let def = state
            .catalog
            .get(id)
            .unwrap_or_else(|| panic!("Biggest Impact item {id} missing from catalog"));
        assert_ne!(
            def.class,
            Class::Protected,
            "Biggest Impact must never include Protected items: {id}"
        );
        assert!(
            !is_windows_defender_tweak(id)
                && !is_sensitive_security_tweak(id)
                && !is_high_risk_tweak_hidden_in_simple_view(def),
            "Biggest Impact item {id} must be safe for Simple View"
        );
    }
}

#[test]
fn v104_mandatory_recovery_gate_locks_when_not_ready_and_unlocks_when_ready_en_and_ar() {
    let tmp = TempDirGuard::new("recovery_gate");
    let mut state = OptimizerUiState::new_with_data_dir(tmp.0.clone());
    state.disable_auto_scan_for_test = true;
    state.apply_scan_result(sample_scan(), "2026-12-13T00:00:00Z".into());

    // 1. LOCKED state (Step 1 not completed yet)
    state.set_recovery_ready_for_test(false);
    assert!(!state.can_mutate_tweaks_in_ui());

    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);
    let host = OptimizerHostContext {
        view_mode: UiViewMode::Simple,
        apply_bar_pinned_externally: false,
        ..Default::default()
    };

    for lang in [Language::English, Language::Arabic] {
        let out = ctx.run(
            RawInput {
                screen_rect: Some(Rect::from_min_size(
                    egui::Pos2::ZERO,
                    Vec2::new(1440.0, 960.0),
                )),
                ..Default::default()
            },
            |c| {
                egui::CentralPanel::default().show(c, |ui| {
                    render_optimizer_screen_with_context(ui, &mut state, lang, &host);
                });
            },
        );
        let text = collect_text(&out);
        if lang == Language::English {
            assert!(text.contains("Not Ready"), "Missing Red Not Ready badge");
            assert!(
                text.contains("Step 1: Prepare Safety Backup (Required First)"),
                "Missing Red Step 1 CTA button"
            );
            assert!(
                text.contains("Creates a safety backup so you can undo any change safely."),
                "Missing 1-line Safety Backup subtitle"
            );
            assert!(
                text.contains(
                    "Complete Step 1 (Safety Backup) above first to unlock optimizations."
                ),
                "Missing inline lock prompt pointing to Step 1"
            );
            // Advanced drawer must remain strictly collapsed by default!
            assert!(
                !text.contains("Inspect protected journal"),
                "Advanced Recovery drawer must be collapsed by default"
            );
            assert!(
                !text.contains("Undo Last Change"),
                "Advanced Recovery Undo Last Change must be hidden when collapsed"
            );
        } else {
            assert!(
                !contains_unshaped_nominal_arabic_run(&text),
                "Unshaped Arabic found in locked Optimizer Simple View"
            );
            let stripped = strip_isolates(&text);
            let expected_step1 = strip_isolates(&shape_arabic_for_egui(
                "الخطوة 1: تجهيز نسخة الأمان (مطلوب أولاً)",
            ));
            let expected_lock = strip_isolates(&shape_arabic_for_egui(
                "اضغط على «تجهيز نسخة الأمان» بالأعلى أولاً لفتح التعديلات.",
            ));
            assert!(
                stripped.contains(&expected_step1),
                "Missing Arabic Step 1 button"
            );
            assert!(
                stripped.contains(&expected_lock),
                "Missing Arabic inline lock prompt"
            );
        }
    }

    // 2. UNLOCKED state (Step 1 ready -> Green)
    state.set_recovery_ready_for_test(true);
    assert!(state.can_mutate_tweaks_in_ui());

    for lang in [Language::English, Language::Arabic] {
        let out = ctx.run(
            RawInput {
                screen_rect: Some(Rect::from_min_size(
                    egui::Pos2::ZERO,
                    Vec2::new(1440.0, 960.0),
                )),
                ..Default::default()
            },
            |c| {
                egui::CentralPanel::default().show(c, |ui| {
                    render_optimizer_screen_with_context(ui, &mut state, lang, &host);
                });
            },
        );
        let text = collect_text(&out);
        if lang == Language::English {
            assert!(
                text.contains("Safety Backup Ready"),
                "Missing Green Safety Backup Ready badge"
            );
            assert!(
                text.contains("Restore All Settings"),
                "Missing Restore All Settings button once ready"
            );
            assert!(
                !text.contains(
                    "Complete Step 1 (Safety Backup) above first to unlock optimizations."
                ),
                "Lock prompt must disappear once Recovery is ready"
            );
        } else {
            assert!(
                !contains_unshaped_nominal_arabic_run(&text),
                "Unshaped Arabic found in unlocked Optimizer Simple View"
            );
            let stripped = strip_isolates(&text);
            let expected_ready = strip_isolates(&shape_arabic_for_egui("نسخة الأمان جاهزة"));
            assert!(
                stripped.contains(&expected_ready),
                "Missing Arabic Safety Backup Ready badge"
            );
        }
    }
}

#[test]
fn v104_optimizer_simple_view_tabs_and_profiles_are_clean_and_uncluttered() {
    let tmp = TempDirGuard::new("simple_tabs");
    let mut state = OptimizerUiState::new_with_data_dir(tmp.0.clone());
    state.disable_auto_scan_for_test = true;
    state.apply_scan_result(sample_scan(), "2026-12-13T00:00:00Z".into());
    state.set_recovery_ready_for_test(true);

    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);
    let host = OptimizerHostContext {
        view_mode: UiViewMode::Simple,
        apply_bar_pinned_externally: false,
        ..Default::default()
    };

    // Default tab in Simple View is All Tweaks (`All`) FIRST, followed by Safe to Turn Off, then Biggest Impact!
    assert_eq!(state.group_filter, OptimizerCategoryGroup::All);
    assert_eq!(state.simple_category_filter, SimpleCategoryFilter::All);
    assert_eq!(
        OptimizerCategoryGroup::SIMPLE_TABS,
        [
            OptimizerCategoryGroup::All,
            OptimizerCategoryGroup::SafeToTurnOff,
            OptimizerCategoryGroup::BiggestImpact,
        ]
    );

    // Every live production tweak must belong to at least one dedicated hardware/system category
    for &id in PRODUCTION_REAL_TWEAK_ALLOWLIST {
        let def = state
            .catalog
            .get(id)
            .unwrap_or_else(|| panic!("production tweak {id} missing from catalog"));
        let covered = SimpleCategoryFilter::ALL
            .iter()
            .skip(1)
            .any(|cat| cat.matches_definition(def));
        assert!(
            covered,
            "Production tweak {id} must be reachable via SimpleCategoryFilter"
        );
    }

    // Verify safety tier classification (Safe / Caution / Advanced)
    assert_eq!(
        TweakSafetyTier::for_definition(&state.catalog["gaming.mode"]),
        TweakSafetyTier::Safe
    );
    assert_eq!(
        TweakSafetyTier::for_definition(&state.catalog["reg.win32priorityseparation"]),
        TweakSafetyTier::Caution
    );
    assert_eq!(
        TweakSafetyTier::for_definition(&state.catalog["svc.bdesvc"]),
        TweakSafetyTier::Advanced
    );

    // 1. Default All Tweaks tab: shows All Tweaks FIRST + tidy Category bar + logical card ordering
    let out_all = ctx.run(
        RawInput {
            screen_rect: Some(Rect::from_min_size(
                egui::Pos2::ZERO,
                Vec2::new(1440.0, 1200.0),
            )),
            ..Default::default()
        },
        |c| {
            egui::CentralPanel::default().show(c, |ui| {
                render_optimizer_screen_with_context(ui, &mut state, Language::English, &host);
            });
        },
    );
    let all_txt = collect_text(&out_all);
    let pos_all_tab = all_txt.find("All Tweaks").expect("Missing All Tweaks tab");
    let pos_safe_tab = all_txt
        .find("Safe to Turn Off")
        .expect("Missing Safe to Turn Off tab");
    let pos_impact_tab = all_txt
        .find("Biggest Impact")
        .expect("Missing Biggest Impact tab");
    assert!(
        pos_all_tab < pos_safe_tab && pos_safe_tab < pos_impact_tab,
        "Tab order must be All Tweaks -> Safe to Turn Off -> Biggest Impact"
    );
    assert!(
        !all_txt.contains("All Safe Tweaks"),
        "Old 'All Safe Tweaks' label must be replaced by 'All Tweaks'"
    );
    // Clean Category bar with CPU & Power and GPU & NVIDIA reachable in 1 click
    for cat_lbl in [
        "Category:",
        "All Categories",
        "Gaming",
        "CPU & Power",
        "GPU & NVIDIA",
        "Memory & Storage",
        "Network",
        "Privacy & Clutter",
        "Windows & Background",
        "Services & System",
    ] {
        assert!(
            all_txt.contains(cat_lbl),
            "Missing Simple View category option '{cat_lbl}'"
        );
    }
    // Zero 16-pill legacy technical wall or giant nested 4-button box in Simple View!
    for forbidden in [
        "Scheduled Tasks",
        "Remote Access",
        "Bluetooth",
        "Windows Features",
        "Windows Defender",
        "Security & Protection",
        "Inspect All 18",
        "Filter Safe Picks Only",
    ] {
        assert!(
            !all_txt.contains(forbidden),
            "Technical clutter '{forbidden}' must NOT appear in Simple View Optimizer"
        );
    }

    // Verify logical ordering inside Biggest Impact: Power Plan -> Power Throttling -> MMCSS BEFORE Filter Keys!
    state.group_filter = OptimizerCategoryGroup::BiggestImpact;
    let out_impact = ctx.run(
        RawInput {
            screen_rect: Some(Rect::from_min_size(
                egui::Pos2::ZERO,
                Vec2::new(1440.0, 2200.0),
            )),
            ..Default::default()
        },
        |c| {
            egui::CentralPanel::default().show(c, |ui| {
                render_optimizer_screen_with_context(ui, &mut state, Language::English, &host);
            });
        },
    );
    let impact_txt = collect_text(&out_impact);
    assert!(impact_txt.contains("Select All (14)"));
    assert!(impact_txt.contains("Restore All"));
    let idx_power = BIGGEST_IMPACT_TWEAK_SPECS
        .iter()
        .position(|&(id, _)| id == "power.performance")
        .unwrap();
    let idx_mmcss = BIGGEST_IMPACT_TWEAK_SPECS
        .iter()
        .position(|&(id, _)| id == "gaming.mmcss-priority")
        .unwrap();
    let idx_mouse = BIGGEST_IMPACT_TWEAK_SPECS
        .iter()
        .position(|&(id, _)| id == "gaming.mouse-acceleration")
        .unwrap();
    let idx_sticky = BIGGEST_IMPACT_TWEAK_SPECS
        .iter()
        .position(|&(id, _)| id == "gaming.sticky-keys")
        .unwrap();
    let idx_filter = BIGGEST_IMPACT_TWEAK_SPECS
        .iter()
        .position(|&(id, _)| id == "gaming.filter-keys")
        .unwrap();
    assert!(
        idx_power < idx_mmcss && idx_mmcss < idx_mouse,
        "Power & MMCSS must precede input tweaks"
    );
    assert_eq!(
        idx_sticky,
        idx_mouse + 1,
        "Sticky Keys must sit next to Mouse Acceleration"
    );
    assert_eq!(
        idx_filter,
        idx_sticky + 1,
        "Filter Keys must sit next to Sticky Keys"
    );

    // Switch to Safe to Turn Off tab -> clean 2-button bar (Turn Off All (18) + Restore All)
    state.group_filter = OptimizerCategoryGroup::SafeToTurnOff;
    let out_safe = ctx.run(
        RawInput {
            screen_rect: Some(Rect::from_min_size(
                egui::Pos2::ZERO,
                Vec2::new(1440.0, 960.0),
            )),
            ..Default::default()
        },
        |c| {
            egui::CentralPanel::default().show(c, |ui| {
                render_optimizer_screen_with_context(ui, &mut state, Language::English, &host);
            });
        },
    );
    let safe_txt = collect_text(&out_safe);
    assert!(safe_txt.contains("Turn Off All (18)"));
    assert!(safe_txt.contains("Restore All"));
    assert!(!safe_txt.contains("Inspect All 18"));
    assert!(!safe_txt.contains("Filter Safe Picks Only"));

    // Gaming Profiles Simple View: ONLY `Safe to Turn Off` (18 settings) + `+ New Profile`, ZERO legacy examples!
    state.sub_view = OptimizerSubView::Profiles;
    assert_eq!(state.profiles.library.profiles.len(), 1);
    assert_eq!(
        state.profiles.library.profiles[0].id,
        "example.safe-to-turn-off"
    );
    assert_eq!(state.profiles.library.profiles[0].entry_count(), 18);
    for lang in [Language::English, Language::Arabic] {
        let out_prof = ctx.run(
            RawInput {
                screen_rect: Some(Rect::from_min_size(
                    egui::Pos2::ZERO,
                    Vec2::new(1440.0, 960.0),
                )),
                ..Default::default()
            },
            |c| {
                egui::CentralPanel::default().show(c, |ui| {
                    render_optimizer_screen_with_context(ui, &mut state, lang, &host);
                });
            },
        );
        let ptxt = collect_text(&out_prof);
        if lang == Language::English {
            assert!(ptxt.contains("Gaming Profiles"));
            assert!(ptxt.contains("+ New Profile"));
            assert!(ptxt.contains("Safe to Turn Off"));
            assert!(ptxt.contains("18 settings included"));
            assert!(!ptxt.contains("17 settings included"));
            assert!(!ptxt.contains("Competitive Gaming (Example)"));
            assert!(!ptxt.contains("Streaming & Gaming (Example)"));
            assert!(!ptxt.contains("Daily Use (Example)"));
            assert!(!ptxt.contains("Does not guarantee"));
            assert!(!ptxt.contains("never auto-applied"));
            assert!(!ptxt.contains("Optional editable example profile"));
        } else {
            assert!(!contains_unshaped_nominal_arabic_run(&ptxt));
        }
    }
}

#[test]
fn v104_detective_and_stutters_simple_view_has_zero_dev_jargon_en_and_ar() {
    let _iso = IsolatedDataDirGuard::new("v104_detective_simple");
    let base_ms = 1_765_000_000_000_i64;
    let rec = build_archived_stutter_record(base_ms);

    for lang in [Language::English, Language::Arabic] {
        let tmp = TempDirGuard::new("detective_simple");
        let db_path = tmp.0.join("telemetry.redb");
        let store = Arc::new(TelemetryStore::open(&db_path).expect("open temp telemetry store"));
        let settings = AppSettings {
            view_mode: UiViewMode::Simple,
            language: lang,
            ..Default::default()
        };
        let frames = vec![make_telemetry_frame(&rec.session.identity, base_ms, 0)];
        let mut app = PcDetectiveApp::new_headless_for_test(
            store,
            settings,
            frames,
            Vec::new(),
            None,
            ScreenTab::GamePerformanceDetective,
        );

        app.game_detective_mut_for_test()
            .open_saved_session_record(rec.clone());
        app.game_detective_mut_for_test().active_subpage = GameSubPage::GameplayAndStutters;

        let txt = render_app_text(&mut app, 1440.0, 1200.0);
        if lang == Language::English {
            assert!(
                txt.contains("Recorded Game:"),
                "Expected clean Recorded Game header"
            );
            assert!(
                txt.contains("Back to Live"),
                "Expected clean Back to Live button"
            );
            assert!(
                txt.contains("Stutter Summary"),
                "Expected clean Stutter Summary card"
            );
            assert!(
                txt.contains("Stutter Moments"),
                "Expected clean Stutter Moments heading"
            );
            assert!(
                txt.contains("1% Low FPS"),
                "Expected plain 1% Low FPS label"
            );
            assert!(
                txt.contains("Stutters Found"),
                "Expected plain Stutters Found label"
            );
            assert!(
                txt.contains("Worst Freeze"),
                "Expected plain Worst Freeze label"
            );
            assert!(
                txt.contains("Alt+Tab Ignored"),
                "Expected plain Alt+Tab Ignored label"
            );
            assert!(
                txt.contains("Likely Causes During Your Game"),
                "Expected plain Likely Causes During Your Game section"
            );
            for forbidden in [
                "Canonical 1% Low FPS",
                "Confirmed frame-time abnormality",
                "Weak / Limited evidence",
                "Alt+Tab / Bg Cap Excluded",
                "Read-Only Attribution",
                "Correlated Stutter Episodes (Before / During / After Hardware State)",
                "SAVED SESSION (READ-ONLY ARCHIVE)",
                "Diagnostic note: Available telemetry shows timing correlation only",
            ] {
                assert!(
                    !txt.contains(forbidden),
                    "Dev jargon '{forbidden}' leaked into Simple View Stutters!"
                );
            }
        } else {
            assert!(
                !contains_unshaped_nominal_arabic_run(&txt),
                "Unshaped Arabic found in Simple View Archived Stutters"
            );
        }

        // Verify Overview, GPU, RAM, Crashes, Bottlenecks, Timeline in Simple View
        for tab in [
            ScreenTab::CommandCenter,
            ScreenTab::GpuDetective,
            ScreenTab::RamDetective,
            ScreenTab::FreezeCrashDetective,
            ScreenTab::BottleneckAnalyzer,
            ScreenTab::HistoricalTimeline,
        ] {
            app.set_active_tab_for_test(tab);
            let ttxt = render_app_text(&mut app, 1440.0, 1000.0);
            if lang == Language::English {
                for forbidden in [
                    "Non-Paged Pool",
                    "R² >= 0.85",
                    "(redb)",
                    "commits (tx)",
                    "DXGI Process VRAM",
                    "read-only MSR",
                    "Signed IntelMSR.bin",
                    "Startup Self-Check",
                ] {
                    assert!(
                        !ttxt.contains(forbidden),
                        "Internal jargon '{forbidden}' leaked into Simple View tab {tab:?}!"
                    );
                }
            } else {
                assert!(
                    !contains_unshaped_nominal_arabic_run(&ttxt),
                    "Unshaped Arabic found in Simple View tab {tab:?}"
                );
            }
        }
    }
}

#[test]
fn v104_audit_regression_tray_banner_html_pii_redaction_and_import_recovery_gate() {
    use pc_detective_x::app::StatusBanner;
    use pc_detective_x::diagnostics::game_perf::{
        EventSearchScope, GameCrashCategory, GameCrashDiagnosis,
    };
    use pc_detective_x::diagnostics::{DiagnosticFinding, EvidenceStatus};
    use pc_detective_x::reports::export_html_report_localized;
    use pc_detective_x::ui::theme::SeverityTone;
    use pc_detective_x::windows::HardwareInventory;

    // 1. Tray hidden notice banner detection vs custom banners
    let tray_banner = StatusBanner::tray_hidden_notice();
    assert!(tray_banner.is_tray_hidden_notice());
    assert!(!tray_banner.is_default);
    assert!(tray_banner.text(Language::English).contains("system tray"));
    assert!(tray_banner.text(Language::Arabic).contains("شريط النظام"));

    let ready_banner = StatusBanner::default_ready();
    assert!(!ready_banner.is_tray_hidden_notice());
    let custom_err = StatusBanner::custom(SeverityTone::Critical, "Export failed", "فشل التصدير");
    assert!(!custom_err.is_tray_hidden_notice());

    // 2. HTML report export must redact Windows user profile paths in BOTH game cause and findings
    let tmp = TempDirGuard::new("html_pii_redact");
    let html_path = tmp.0.join("report_redacted.html");
    let inv = HardwareInventory {
        hostname: "DESKTOP-TEST".into(),
        os_version: "Windows 11".into(),
        cpu_brand: "Test CPU".into(),
        physical_cores: 8,
        logical_cores: 16,
        motherboard_vendor: "TestVendor".into(),
        motherboard_product: "TestBoard".into(),
        bios_version: "1.0".into(),
        bios_release_date: "2026-01-01".into(),
        is_elevated_admin: false,
    };
    let finding = DiagnosticFinding {
        id: "finding.test".into(),
        title_en: "App crash".into(),
        title_ar: "تعطل تطبيق".into(),
        status: EvidenceStatus::VerifiedObservation,
        facts_observed_en: vec![r"Path: C:\Users\SecretPlayer\Documents\save.dat".into()],
        facts_observed_ar: vec![r"المسار: C:\Users\SecretPlayer\Documents\save.dat".into()],
        root_cause_explanation_en:
            r"Crashed under C:\Users\SecretPlayer\AppData\Local\Game\crash.dmp".into(),
        root_cause_explanation_ar:
            r"تعطل في المسار C:\Users\SecretPlayer\AppData\Local\Game\crash.dmp".into(),
        remediation_steps_en: Vec::new(),
        remediation_steps_ar: Vec::new(),
        incident_timestamp_ms: None,
        source: "test".into(),
        missing_evidence_en: Vec::new(),
        missing_evidence_ar: Vec::new(),
    };
    let game_diag = GameCrashDiagnosis {
        category: GameCrashCategory::GameApplicationCrash,
        evidence_status: EvidenceStatus::VerifiedObservation,
        incident_timestamp_ms: None,
        wer_submission_timestamp_ms: None,
        excluded_historical_wer_count: 0,
        has_confirmed_incident: true,
        observed_en: vec![r"Observed C:\Users\SecretPlayer\Logs\app.log".into()],
        observed_ar: vec![r"رُصد C:\Users\SecretPlayer\Logs\app.log".into()],
        cause_en: r"Crash binary at C:\Users\SecretPlayer\Games\Game.exe".into(),
        cause_ar: r"ملف العطل في C:\Users\SecretPlayer\Games\Game.exe".into(),
        evidence_events: Vec::new(),
        suspected_events: Vec::new(),
        missing_evidence_en: Vec::new(),
        missing_evidence_ar: Vec::new(),
        inspector: None,
        event_search_scope: EventSearchScope::default(),
        timeline: Vec::new(),
        next_steps_en: Vec::new(),
        next_steps_ar: Vec::new(),
        stutter_diagnosis_report: None,
    };
    export_html_report_localized(
        &html_path,
        &inv,
        &[finding],
        &[],
        true,
        Language::English,
        Some(&game_diag),
    )
    .expect("export localized HTML report");
    let html = std::fs::read_to_string(&html_path).expect("read exported HTML");
    assert!(
        !html.contains("SecretPlayer"),
        "HTML export with redact_pii=true leaked Windows username in cause/finding!"
    );
    assert!(
        html.contains(r"C:\Users\[REDACTED]\"),
        "HTML export must replace Windows user profile paths with [REDACTED] marker"
    );

    // 3. Advanced View Profile Import button must stay locked behind Mandatory Recovery Gate
    let tmp_opt = TempDirGuard::new("import_gate");
    let mut opt = OptimizerUiState::new_with_data_dir(tmp_opt.0.clone());
    opt.disable_auto_scan_for_test = true;
    opt.apply_scan_result(sample_scan(), "2026-12-13T00:00:00Z".into());
    opt.set_recovery_ready_for_test(false);
    opt.sub_view = OptimizerSubView::Profiles;
    assert!(
        !opt.can_mutate_tweaks_in_ui(),
        "Recovery Gate must report locked when Recovery is not ready"
    );
    let profile = opt.profiles.library.profiles[0].clone();
    assert!(
        opt.review_saved_profile(&profile, Language::English)
            .is_err(),
        "review_saved_profile must reject staging while Recovery Gate is locked"
    );
}
