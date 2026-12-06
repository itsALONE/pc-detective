//! PC DETECTIVE X V7 (R6_5_0) — Hybrid Instant Live FPS Capture (No-Restart Fallback) Regression Suite.
//!
//! Covers:
//! 1. Accurate 3-state `Performance Log Users` (`S-1-5-32-559`) permission classification
//!    (`Ready` Zero-UAC vs `PendingSignOut` Instant Mode Available vs `NotConfigured` Setup Needed).
//! 2. Instant elevated fallback state transitions, `Safe Mode: On` strict blocking,
//!    graceful UAC cancellation (clean non-error notice, zero raw Win32/HRESULT/PowerShell text),
//!    live frame ingestion -> clean teardown -> persistent `SavedDataOrigin::LivePresentMon` record.
//! 3. Headless EN LTR & AR RTL UI verification for `Games & FPS` top banner and `FPS` tab
//!    (`Start Live FPS Now (No Restart)` / `بدء قياس الفريمات الآن (بدون إعادة تشغيل)`),
//!    `One-Time Permission Setup`, UAC Cancelled notice, and `Safe Mode: On` hiding.
//! 4. Installer script static regression checks for the default-checked, user-uncheckable,
//!    non-fatal `perflogusers` task, SID `S-1-5-32-559` resolution, and zero permanent Windows
//!    service / kernel driver guarantee.

use crossbeam_channel::bounded;
use egui::RawInput;
use pc_detective_x::collectors::{CollectorCommand, TrackedGameIdentity};
use pc_detective_x::diagnostics::game_perf::{
    classify_uac_launch_error_kind, uac_cancelled_notice, FrameCaptureStatus, FrameSample,
    GameFocusState, GameSession, LiveCaptureEvent, LiveCaptureState, LivePresentMonCaptureHandle,
    UacLaunchErrorKind,
};
use pc_detective_x::settings::{AppSettings, Language, UiViewMode};
use pc_detective_x::storage::game_sessions::{SavedDataOrigin, SavedSessionStatus};
use pc_detective_x::ui::configure_workstation_theme_and_fonts;
use pc_detective_x::ui::screens_game::{
    render_game_detective_screen_with_store, GameDetectiveState, GameSubPage,
    INSTANT_FPS_BUTTON_AR, INSTANT_FPS_BUTTON_EN,
};
use pc_detective_x::windows::{classify_etw_monitoring_permission, EtwMonitoringPermissionState};
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicBool, AtomicU64},
    Arc,
};

fn test_game_identity() -> TrackedGameIdentity {
    TrackedGameIdentity {
        pid: 4242,
        name: "TestGame.exe".to_owned(),
        start_time_secs: 1_795_090_000,
        exe_path: r"C:\Games\TestGame\TestGame.exe".to_owned(),
    }
}

fn make_sample(time_s: f64, frame_time_ms: f64) -> FrameSample {
    FrameSample {
        time_s,
        frame_time_ms,
        fps: 1000.0 / frame_time_ms,
        display_latency_ms: Some(frame_time_ms * 0.9),
        gpu_active_ms: Some(frame_time_ms * 0.8),
        dropped: Some(false),
        application: "TestGame.exe".to_owned(),
        process_id: Some(4242),
        present_mode: Some("Hardware: Independent Flip".to_owned()),
        swap_chain_address: Some("0x000001".to_owned()),
        displayed_time_ms: Some(frame_time_ms),
        focus_state: GameFocusState::Foreground,
    }
}

fn strip_isolates(s: &str) -> String {
    s.chars()
        .filter(|c| !matches!(c, '\u{2066}' | '\u{2067}' | '\u{2068}' | '\u{2069}'))
        .collect()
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

fn collect_rendered_text(out: &egui::FullOutput) -> String {
    fn walk<'a>(shape: &'a egui::epaint::Shape, buf: &mut Vec<&'a str>) {
        match shape {
            egui::epaint::Shape::Text(t) => buf.push(t.galley.text()),
            egui::epaint::Shape::Vec(children) => {
                for c in children {
                    walk(c, buf);
                }
            }
            _ => {}
        }
    }
    let mut parts = Vec::new();
    for clipped in &out.shapes {
        walk(&clipped.shape, &mut parts);
    }
    parts.join("\n")
}

fn render_games_headless(state: &mut GameDetectiveState, settings: &mut AppSettings) -> String {
    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);
    let (cmd_tx, _cmd_rx) = bounded::<CollectorCommand>(16);
    let input = RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(1400.0, 960.0),
        )),
        ..Default::default()
    };
    let out = ctx.run(input, |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            let mut nav = None;
            render_game_detective_screen_with_store(
                ui,
                state,
                settings,
                &[],
                &[],
                None,
                &cmd_tx,
                &mut nav,
                None,
            );
        });
    });
    collect_rendered_text(&out)
}

#[test]
fn hybrid_01_three_state_etw_permission_classification_and_labels() {
    let ready_elevated = classify_etw_monitoring_permission(true, false);
    assert_eq!(ready_elevated, EtwMonitoringPermissionState::Ready);
    assert!(ready_elevated.is_zero_uac_ready());
    assert!(!ready_elevated.is_instant_fallback_available());
    assert!(!ready_elevated.needs_setup());
    assert_eq!(
        ready_elevated.label_logical(Language::English),
        "Ready (Zero-UAC)"
    );
    assert_eq!(
        ready_elevated.label_logical(Language::Arabic),
        "جاهز (بدون UAC)"
    );

    let ready_both = classify_etw_monitoring_permission(true, true);
    assert_eq!(ready_both, EtwMonitoringPermissionState::Ready);

    let pending = classify_etw_monitoring_permission(false, true);
    assert_eq!(pending, EtwMonitoringPermissionState::PendingSignOut);
    assert!(!pending.is_zero_uac_ready());
    assert!(pending.is_instant_fallback_available());
    assert!(!pending.needs_setup());
    assert_eq!(
        pending.label_logical(Language::English),
        "Sign-Out Pending — Instant Mode Available"
    );
    assert_eq!(
        pending.label_logical(Language::Arabic),
        "بانتظار إعادة الدخول — الوضع الفوري متاح"
    );

    let setup_needed = classify_etw_monitoring_permission(false, false);
    assert_eq!(setup_needed, EtwMonitoringPermissionState::NotConfigured);
    assert!(!setup_needed.is_zero_uac_ready());
    assert!(!setup_needed.is_instant_fallback_available());
    assert!(setup_needed.needs_setup());
    assert_eq!(
        setup_needed.label_logical(Language::English),
        "Setup Needed"
    );
    assert_eq!(setup_needed.label_logical(Language::Arabic), "يلزم الإعداد");
}

#[test]
fn hybrid_02_instant_capture_transitions_uac_cancel_teardown_and_safe_mode_blocking() {
    // 1. UAC Win32/HRESULT error classification
    assert_eq!(
        classify_uac_launch_error_kind(-2_147_023_673),
        UacLaunchErrorKind::Cancelled
    );
    assert_eq!(
        classify_uac_launch_error_kind(1223),
        UacLaunchErrorKind::Cancelled
    );
    assert_eq!(
        classify_uac_launch_error_kind(-2_147_024_891),
        UacLaunchErrorKind::AccessDenied
    );
    assert_eq!(
        classify_uac_launch_error_kind(5),
        UacLaunchErrorKind::AccessDenied
    );
    assert_eq!(
        classify_uac_launch_error_kind(2),
        UacLaunchErrorKind::Failed
    );

    // 2. Safe Mode strictly blocks instant fallback visibility & launch
    let mut settings = AppSettings {
        presentmon_live_capture_enabled: true,
        safe_mode: true,
        ..AppSettings::default()
    };

    let target = test_game_identity();
    let mut gd = GameDetectiveState {
        active_session: Some(GameSession::start(target.clone(), 1_795_092_000_000)),
        etw_permission_state: EtwMonitoringPermissionState::PendingSignOut,
        live_capture_state: LiveCaptureState::AccessDenied,
        ..GameDetectiveState::default()
    };

    assert!(
        !gd.should_offer_instant_fps_fallback(&settings),
        "Safe Mode: On must hide the instant live FPS fallback"
    );
    gd.start_live_capture_elevated_instant(&settings, 1_795_092_001_000);
    assert_eq!(gd.live_capture_state, LiveCaptureState::Disabled);
    assert!(!gd.live_capture_is_elevated);
    assert!(gd.live_capture_handle.is_none());

    // 3. UAC Cancelled transitions cleanly to Stopped + friendly non-error notice (never Error / raw Win32)
    settings.safe_mode = false;
    gd.etw_permission_state = EtwMonitoringPermissionState::PendingSignOut;
    gd.live_capture_state = LiveCaptureState::Starting;
    gd.live_capture_is_elevated = true;
    let (tx_cancel, rx_cancel) = bounded::<LiveCaptureEvent>(8);
    let _ = tx_cancel.send(LiveCaptureEvent::UacCancelled);
    gd.live_capture_handle = Some(LivePresentMonCaptureHandle::from_parts_for_test(
        target.clone(),
        1_795_092_001_000,
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
        None,
        None,
        rx_cancel,
    ));
    gd.drain_live_capture(&settings, 1_795_092_002_000);
    assert!(gd.live_capture_handle.is_none());
    assert!(!gd.live_capture_is_elevated);
    assert_eq!(gd.live_capture_state, LiveCaptureState::Stopped);
    let (n_en, n_ar) = gd
        .live_capture_notice
        .as_ref()
        .expect("UAC cancellation must populate a clean non-error notice");
    assert_eq!(n_en, uac_cancelled_notice(Language::English));
    assert_eq!(n_ar, uac_cancelled_notice(Language::Arabic));
    assert!(!n_en.contains("0x800704C7") && !n_en.contains("PowerShell"));
    assert!(!n_ar.contains("0x800704C7") && !n_ar.contains("PowerShell"));

    // 4. Elevated live stream feeds directly into identical FPS summary, clean stop teardown & persistent record
    let (tx_live, rx_live) = bounded::<LiveCaptureEvent>(16);
    let stop_flag = Arc::new(AtomicBool::new(false));
    let _ = tx_live.send(LiveCaptureEvent::CapturingStarted);
    let samples: Vec<FrameSample> = (0..60)
        .map(|i| make_sample(i as f64 * 0.00833, 8.333))
        .collect();
    let _ = tx_live.send(LiveCaptureEvent::FramesBatch {
        samples,
        has_dropped_column: true,
        distinct_swap_chains: 1,
        secondary_swapchain_filtered: 0,
        batch_received_unix_ms: 1_795_092_005_000,
    });
    let mut handle = LivePresentMonCaptureHandle::from_parts_for_test(
        target.clone(),
        1_795_092_004_000,
        Arc::clone(&stop_flag),
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
        None,
        None,
        rx_live,
    );
    handle.is_elevated_fallback = true;
    gd.live_capture_handle = Some(handle);
    gd.live_capture_is_elevated = true;
    gd.live_capture_started_unix_ms = Some(1_795_092_004_000);
    gd.drain_live_capture(&settings, 1_795_092_006_000);

    assert_eq!(gd.live_capture_state, LiveCaptureState::Capturing);
    assert!(gd.live_capture_notice.is_none());
    assert!(
        matches!(gd.frame_capture, FrameCaptureStatus::Available { .. }),
        "Elevated capture stream must populate standard FrameCaptureStatus::Available"
    );

    // Stop cleanly and verify persistence produces SavedDataOrigin::LivePresentMon with real FPS
    gd.stop_live_capture_manual();
    assert!(stop_flag.load(std::sync::atomic::Ordering::Acquire));
    assert!(gd.live_capture_handle.is_none());
    assert!(!gd.live_capture_is_elevated);
    assert_eq!(gd.live_capture_state, LiveCaptureState::Stopped);
    assert!(gd.needs_finalize_current);

    let record = gd
        .build_persist_record(
            SavedSessionStatus::Completed,
            1_795_092_010_000,
            &[],
            &[],
            None,
            false,
            None,
        )
        .expect("Stopped instant live session must build a persistent GameSessionStore record");
    assert_eq!(record.summary.data_origin, SavedDataOrigin::LivePresentMon);
    let full = record
        .full_summary
        .as_ref()
        .expect("Persistent record must retain real FPS metrics");
    assert_eq!(full.frame_count, 60);
    assert!(
        (full.avg_fps - 120.0).abs() < 2.0,
        "avg_fps={}",
        full.avg_fps
    );
    assert!(full.canonical_1_pct_low_fps().is_some());

    // 5. Toggling Safe Mode ON while an elevated handle is active immediately stops it
    let (_tx_safe, rx_safe) = bounded::<LiveCaptureEvent>(8);
    let safe_stop = Arc::new(AtomicBool::new(false));
    let mut safe_handle = LivePresentMonCaptureHandle::from_parts_for_test(
        target,
        1_795_092_011_000,
        Arc::clone(&safe_stop),
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
        None,
        None,
        rx_safe,
    );
    safe_handle.is_elevated_fallback = true;
    gd.live_capture_handle = Some(safe_handle);
    gd.live_capture_is_elevated = true;
    gd.live_capture_state = LiveCaptureState::Capturing;
    settings.safe_mode = true;
    gd.drain_live_capture(&settings, 1_795_092_012_000);
    assert!(safe_stop.load(std::sync::atomic::Ordering::Acquire));
    assert!(gd.live_capture_handle.is_none());
    assert!(!gd.live_capture_is_elevated);
    assert_eq!(gd.live_capture_state, LiveCaptureState::Disabled);
}

#[test]
fn hybrid_03_bilingual_en_and_ar_rtl_instant_fallback_ui_and_safe_mode_hiding() {
    let target = test_game_identity();

    // English LTR — PendingSignOut shows Start Live FPS Now (No Restart) on BOTH banner & FPS tab, never CAPTURE BLOCKED
    let mut settings_en = AppSettings {
        language: Language::English,
        view_mode: UiViewMode::Simple,
        smart_auto_capture_enabled: true,
        presentmon_live_capture_enabled: true,
        ..AppSettings::default()
    };

    let mut gd_en = GameDetectiveState {
        active_subpage: GameSubPage::LiveFpsMonitor,
        active_session: Some(GameSession::start(target.clone(), 1_795_092_000_000)),
        etw_permission_state: EtwMonitoringPermissionState::PendingSignOut,
        live_capture_state: LiveCaptureState::AccessDenied,
        ..GameDetectiveState::default()
    };

    let txt_en = render_games_headless(&mut gd_en, &mut settings_en);
    let btn_count_en = txt_en.matches(INSTANT_FPS_BUTTON_EN).count();
    assert_eq!(
        btn_count_en, 1,
        "Expected '{}' exactly once on FPS tab without duplicate banner (found {btn_count_en}):\n{txt_en}",
        INSTANT_FPS_BUTTON_EN
    );
    assert!(txt_en.contains("Sign-Out Pending — Instant Mode Available"));
    assert!(txt_en
        .contains("no restart, no game interruption, no game injection, no permanent service"));
    assert!(
        !txt_en.contains("CAPTURE BLOCKED"),
        "PendingSignOut must not dead-end at CAPTURE BLOCKED"
    );

    // Switching to another sub-tab still surfaces the single unified Instant Mode callout in the header
    gd_en.active_subpage = GameSubPage::GameplayAndStutters;
    let txt_stutters_en = render_games_headless(&mut gd_en, &mut settings_en);
    assert_eq!(
        txt_stutters_en.matches(INSTANT_FPS_BUTTON_EN).count(),
        1,
        "Other sub-tabs should show the single unified header callout once"
    );
    gd_en.active_subpage = GameSubPage::LiveFpsMonitor;

    // NotConfigured + AccessDenied also surfaces One-Time Permission Setup alongside Instant Mode
    gd_en.etw_permission_state = EtwMonitoringPermissionState::NotConfigured;
    let txt_setup_en = render_games_headless(&mut gd_en, &mut settings_en);
    assert!(txt_setup_en.contains(INSTANT_FPS_BUTTON_EN));
    assert!(txt_setup_en.contains("One-Time Permission Setup"));

    // Arabic RTL — PendingSignOut renders shaped Arabic button & explanation with zero unshaped nominal Arabic runs
    let mut settings_ar = AppSettings {
        language: Language::Arabic,
        ..settings_en.clone()
    };
    let mut gd_ar = GameDetectiveState {
        active_subpage: GameSubPage::LiveFpsMonitor,
        active_session: Some(GameSession::start(target, 1_795_092_000_000)),
        etw_permission_state: EtwMonitoringPermissionState::PendingSignOut,
        live_capture_state: LiveCaptureState::AccessDenied,
        live_capture_notice: Some((
            uac_cancelled_notice(Language::English).to_owned(),
            uac_cancelled_notice(Language::Arabic).to_owned(),
        )),
        ..GameDetectiveState::default()
    };

    let txt_ar = strip_isolates(&render_games_headless(&mut gd_ar, &mut settings_ar));
    assert!(
        !contains_unshaped_nominal_arabic_run(&txt_ar),
        "Arabic instant fallback UI must shape all Arabic text:\n{txt_ar}"
    );
    assert!(
        !txt_ar.contains(INSTANT_FPS_BUTTON_EN),
        "Arabic UI must not leak untranslated English instant button label"
    );
    assert!(
        !INSTANT_FPS_BUTTON_AR.is_empty() && txt_ar.contains("UAC"),
        "Arabic UI should display localized instant UAC guidance"
    );

    // Safe Mode: On strictly hides Start Live FPS Now (No Restart)
    settings_en.safe_mode = true;
    gd_en.etw_permission_state = EtwMonitoringPermissionState::PendingSignOut;
    let txt_safe = render_games_headless(&mut gd_en, &mut settings_en);
    assert!(
        !txt_safe.contains(INSTANT_FPS_BUTTON_EN),
        "Safe Mode: On must hide Start Live FPS Now (No Restart)"
    );
}

#[test]
fn hybrid_04_installer_opt_in_perf_log_users_task_and_zero_service_guard() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let iss = std::fs::read_to_string(root.join("installer/PCDetectiveX_V7.iss"))
        .expect("read installer/PCDetectiveX_V7.iss");
    let harden = std::fs::read_to_string(root.join("scripts/v7_harden_install_acl.ps1"))
        .expect("read scripts/v7_harden_install_acl.ps1");

    assert!(iss.contains(
        "english.PerfLogUsersTask=Enable automatic game FPS recording permission (adds your user account to Windows Performance Log Users — no driver or background service)"
    ));
    assert!(iss.contains("arabic.PerfLogUsersTask="));
    let perf_task_line = iss
        .lines()
        .find(|line| line.trim_start().starts_with(r#"Name: "perflogusers""#))
        .expect("installer/PCDetectiveX_V7.iss must declare the perflogusers [Tasks] entry");
    assert!(
        perf_task_line.contains(r#"Description: "{cm:PerfLogUsersTask}""#)
            && perf_task_line.contains(r#"GroupDescription: "{cm:PermissionsGroup}""#),
        "perflogusers task must keep localized description and PermissionsGroup: {perf_task_line}"
    );
    let perf_task_lower = perf_task_line.to_ascii_lowercase();
    assert!(
        !perf_task_lower.contains("unchecked"),
        "perflogusers task must be checked by default in Select Additional Tasks: {perf_task_line}"
    );
    assert!(
        !perf_task_lower.contains("fixed"),
        "perflogusers task must remain user-uncheckable: {perf_task_line}"
    );
    assert!(iss.contains("procedure GrantOptionalPerfLogUsersPermission"));
    assert!(iss.contains("WizardIsTaskSelected('perflogusers')"));
    assert!(iss.contains("-Mode GrantPerfLogUsers"));
    let helper_start = iss
        .find("procedure GrantOptionalPerfLogUsersPermission")
        .expect("GrantOptionalPerfLogUsersPermission definition");
    let helper_end = iss[helper_start..]
        .find("procedure CurStepChanged")
        .map(|offset| helper_start + offset)
        .expect("CurStepChanged after GrantOptionalPerfLogUsersPermission");
    let helper_body = &iss[helper_start..helper_end];
    assert!(
        !helper_body.contains("PostInstallFailed := True")
            && !helper_body.contains("PostInstallVerified := False"),
        "GrantOptionalPerfLogUsersPermission must remain strictly non-fatal"
    );
    assert!(!iss.contains("sc.exe create") && !iss.contains("New-Service"));

    assert!(harden.contains("'GrantPerfLogUsers'"));
    assert!(harden.contains("S-1-5-32-559"));
    assert!(harden.contains("NetLocalGroupAddMembers"));
    assert!(harden.contains("GetShellWindow"));
    assert!(
        !harden.contains("Add-LocalGroupMember -Group \"Performance Log Users\"")
            && !harden.contains("Add-LocalGroupMember -Group 'Performance Log Users'"),
        "Helper must resolve localized group name via SID S-1-5-32-559, never hardcode English name"
    );
}
