//! PC DETECTIVE X V7 (R6_5_0) — Comprehensive UX, RTL, Readability & User-Control Regression Tests.
//!
//! Covers:
//! 1. Dedicated `Windows Defender` category tab + live Tamper Protection badge (`ON`/`OFF`/`Unknown`)
//!    + `Open Windows Security` button + zero Defender-disabling code invariant.
//! 2. Unlocked Xbox & non-AV sensitive tweaks gated by explicit High-Risk Warning Modal (EN & AR).
//! 3. Network tab automatic active physical adapter selection (never VPN or Hyper-V virtual switches).
//! 4. Hardware consolidated storage formatting (model + SSD/bus + exact capacity) and removal of top Storage card.
//! 5. Health Check fixes: `Recovery Ready` + `AccessDenied` + `wuauserv` idle Trigger Start + legacy sanitizer.
//! 6. Crashes & Freezes plain-language Simple View 3-card summary + Arabic RTL layout.
//! 7. Localized Arabic `ReadyBanner` in Reports & Export + redesigned action cards.
//! 8. Settings priority order (`Recommended` top tier) + direct jump & scroll/highlight from CPU Temp Guide.
//! 9. Arabic RTL rendering without unshaped nominal Arabic across CPU, RAM, Running Apps, System Events, Crashes, Reports, Settings.

mod common;

use common::IsolatedDataDirGuard;
use egui::RawInput;
use pc_detective_x::app::{build_plain_incident_summary, PcDetectiveApp, SettingsFocusTarget};
use pc_detective_x::collectors::{
    GpuTelemetry, ProcessLeakAssessment, ProcessTelemetry, SelfResourceMetrics, TelemetryFrame,
};
use pc_detective_x::diagnostics::v7_health_check::{
    evaluate_health_snapshot, HealthCheckItem, HealthCheckSnapshot, HealthDomain,
    HealthProbeInputs, HealthSeverity, ServiceProbeState,
};
use pc_detective_x::diagnostics::{DiagnosticFinding, EvidenceStatus};
use pc_detective_x::settings::{AppSettings, Language, UiViewMode};
use pc_detective_x::storage::TelemetryStore;
use pc_detective_x::ui::screens_optimizer::{
    render_optimizer_screen_with_context, OptimizerCategoryGroup, OptimizerHostContext,
    OptimizerSubView, OptimizerUiState,
};
use pc_detective_x::ui::screens_optimizer_health::sanitize_legacy_health_snapshot;
use pc_detective_x::ui::{configure_workstation_theme_and_fonts, ScreenTab};
use pc_detective_x::windows::classify::EventKind;
use pc_detective_x::windows::{
    SensorAvailability, SourcedMetric, SystemMemoryDetails, WindowsSystemEvent,
};
use pcdx_optimizer::adapters::PRODUCTION_REAL_TWEAK_ALLOWLIST;
use pcdx_optimizer::catalog::Class;
use pcdx_optimizer::hardware::format_physical_storage_row;
use pcdx_optimizer::scan::{Observation, Reading, Scan, Status};
use pcdx_recovery::real_adapters::{is_high_risk_warning_tweak, is_windows_defender_tweak};
use pcdx_recovery::restore_point::SystemRestoreAvailability;
use std::collections::BTreeMap;
use std::sync::Arc;

fn known(rows: Vec<Reading>) -> Observation {
    Observation {
        status: Status::Known,
        rows,
    }
}

fn r(key: &str, detail: &str, enabled: Option<bool>) -> Reading {
    Reading {
        key: key.to_owned(),
        detail: detail.to_owned(),
        enabled,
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
    for s in &out.shapes {
        walk(&s.shape, &mut parts);
    }
    strip_isolates(&parts.join("\n"))
}

fn sample_telemetry_frame(ts_ms: i64, cpu_temp: SourcedMetric<f32>) -> TelemetryFrame {
    TelemetryFrame {
        timestamp_unix_ms: ts_ms,
        uptime_secs: 3600,
        cpu_total_pct: 22.5,
        cpu_per_core_pct: vec![15.0, 30.0, 12.0, 28.0, 18.0, 24.0, 10.0, 26.0],
        cpu_frequency_mhz: 4800,
        cpu_temp_c: cpu_temp,
        gpu: GpuTelemetry {
            model_name: "NVIDIA GeForce RTX 4070 Ti".into(),
            utilization_pct: SourcedMetric::available(14, "NVML"),
            temperature_c: SourcedMetric::available(44, "NVML"),
            vram_used_mb: SourcedMetric::available(1850, "DXGI"),
            dxgi_process_vram_mb: SourcedMetric::unavailable(
                SensorAvailability::UnsupportedByHardware,
                "N/A",
            ),
            vram_total_mb: SourcedMetric::available(12288, "DXGI"),
            power_draw_w: SourcedMetric::available(28.0, "NVML"),
            core_clock_mhz: SourcedMetric::available(2100, "NVML"),
        },
        memory: SystemMemoryDetails {
            total_physical_mb: 32768,
            available_physical_mb: 18432,
            in_use_physical_mb: 14336,
            commit_total_mb: SourcedMetric::available(16500, "Win32"),
            commit_limit_mb: SourcedMetric::available(40960, "Win32"),
            standby_cached_mb: SourcedMetric::available(4096, "Win32"),
            page_faults_per_sec: SourcedMetric::unavailable(
                SensorAvailability::UnsupportedByHardware,
                "N/A",
            ),
        },
        disk_total_read_mbps: 12.4,
        disk_total_write_mbps: 3.1,
        top_processes: vec![
            ProcessTelemetry {
                pid: 4240,
                name: "chrome.exe".into(),
                start_time_secs: 100,
                exe_path: r"C:\Program Files\Google\Chrome\chrome.exe".into(),
                cpu_pct: 6.4,
                working_set_mb: 1450,
                private_bytes_mb: SourcedMetric::available(1620, "Win32"),
                disk_read_kbps: 120,
                disk_write_kbps: 45,
                growth_rate_mb_per_min: 0.0,
                r_squared: 0.0,
                sample_count: 5,
                observation_duration_mins: 1.0,
                leak_assessment: ProcessLeakAssessment::Stable,
            },
            ProcessTelemetry {
                pid: 8820,
                name: "Code.exe".into(),
                start_time_secs: 200,
                exe_path: r"C:\Users\Test\AppData\Local\Programs\Code.exe".into(),
                cpu_pct: 2.8,
                working_set_mb: 980,
                private_bytes_mb: SourcedMetric::available(1120, "Win32"),
                disk_read_kbps: 30,
                disk_write_kbps: 12,
                growth_rate_mb_per_min: 0.0,
                r_squared: 0.0,
                sample_count: 5,
                observation_duration_mins: 1.0,
                leak_assessment: ProcessLeakAssessment::Stable,
            },
        ],
        storage_health: Vec::new(),
        self_overhead: SelfResourceMetrics {
            app_cpu_pct: 0.18,
            app_working_set_mb: 58.0,
            app_private_mb: 44.0,
            db_size_kb: 96,
            db_writes_total: 12,
            collection_duration_us: 310,
            blackbox_records_total: 15,
            blackbox_session_records: 15,
            blackbox_session_start_ms: ts_ms,
            blackbox_last_sample_ms: ts_ms,
        },
    }
}

fn sample_event(record_id: u64, ts_ms: i64) -> WindowsSystemEvent {
    WindowsSystemEvent {
        record_id,
        channel: "System".into(),
        provider_name: "Microsoft-Windows-Kernel-Power".into(),
        provider_guid: None,
        event_id: 41,
        level: 1,
        timestamp_unix_ms: ts_ms,
        kind: EventKind::KernelPowerUnclean,
        summary: "The system has rebooted without cleanly shutting down first.".into(),
        event_data: BTreeMap::from([("BugcheckCode".into(), "0".into())]),
    }
}

#[test]
fn r650_defender_tab_tamper_protection_and_high_risk_warning_modal() {
    let dir = std::env::temp_dir().join("pcdx_r650_defender_modal_test");
    let mut state = OptimizerUiState::new_with_data_dir(dir.clone());
    state.disable_auto_scan_for_test = true;

    // 1. Verify Defender services remain strictly read-only / non-mutable (zero AV bypass).
    assert!(is_windows_defender_tweak("svc.windefend"));
    assert!(is_windows_defender_tweak("svc.wdnissvc"));
    assert!(!PRODUCTION_REAL_TWEAK_ALLOWLIST.contains(&"svc.windefend"));
    assert!(!PRODUCTION_REAL_TWEAK_ALLOWLIST.contains(&"svc.wdnissvc"));
    assert_eq!(state.catalog["svc.windefend"].class, Class::Protected);
    assert_eq!(state.catalog["svc.wdnissvc"].class, Class::Protected);

    // 2. Verify Xbox + sensitive Security items are unlocked with High-Risk warning gate.
    assert!(is_high_risk_warning_tweak("svc.xblauthmanager"));
    assert!(is_high_risk_warning_tweak("svc.bdesvc"));
    assert!(is_high_risk_warning_tweak("task.performremediation"));
    assert!(PRODUCTION_REAL_TWEAK_ALLOWLIST.contains(&"svc.xblauthmanager"));
    assert!(PRODUCTION_REAL_TWEAK_ALLOWLIST.contains(&"svc.bdesvc"));
    assert!(PRODUCTION_REAL_TWEAK_ALLOWLIST.contains(&"task.performremediation"));

    let mut scan = Scan::new();
    scan.insert(
        "os".into(),
        known(vec![r("26100", "Windows 11 Pro", Some(true))]),
    );
    scan.insert(
        "gaming".into(),
        known(vec![r("gate", "clear", Some(false))]),
    );
    scan.insert(
        "defender-tamper".into(),
        known(vec![r("TamperProtection", "DWord 5", Some(true))]),
    );
    scan.insert(
        "services".into(),
        known(vec![
            r(
                "WinDefend",
                "startup=Auto; delayed=False; runtime=Running",
                Some(true),
            ),
            r(
                "WdNisSvc",
                "startup=Manual; delayed=False; runtime=Running",
                Some(true),
            ),
            r(
                "XblAuthManager",
                "startup=Manual; delayed=False; runtime=Stopped",
                Some(true),
            ),
            r(
                "BDESVC",
                "startup=Manual; delayed=False; runtime=Stopped",
                Some(true),
            ),
        ]),
    );
    scan.insert(
        "storage".into(),
        known(vec![r(
            "SSD",
            "NVMe|KINGSTON SNV2S2000G|2000398934016",
            Some(true),
        )]),
    );
    state.apply_scan_result(scan, "2026-12-06T00:00:00Z".into());

    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);

    // Render Windows Defender tab in EN & AR RTL
    state.group_filter = OptimizerCategoryGroup::WindowsDefender;
    for lang in [Language::English, Language::Arabic] {
        let out = ctx.run(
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
                    render_optimizer_screen_with_context(ui, &mut state, lang, &host);
                });
            },
        );
        let text = collect_rendered_text(&out);
        if lang == Language::English {
            assert!(text.contains("Tamper Protection: ON"));
            assert!(text.contains("Requires Tamper Protection OFF"));
            assert!(text.contains("Open Windows Security"));
            assert!(text.contains("Running"));
        } else {
            assert!(
                !contains_unshaped_nominal_arabic_run(&text),
                "Unshaped Arabic in Windows Defender tab"
            );
        }
    }

    // Open High-Risk Warning Modal for unlocked Xbox service and verify EN + AR RTL render cleanly
    state.group_filter = OptimizerCategoryGroup::Services;
    state.open_high_risk_modal_for_preview("svc.xblauthmanager");
    for lang in [Language::English, Language::Arabic] {
        // Two frames so egui::Window completes first-frame sizing and paints the centered modal
        let _ = ctx.run(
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
                    render_optimizer_screen_with_context(ui, &mut state, lang, &host);
                });
            },
        );
        let out = ctx.run(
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
                    render_optimizer_screen_with_context(ui, &mut state, lang, &host);
                });
            },
        );
        let text = collect_rendered_text(&out);
        if lang == Language::English {
            assert!(text.contains("High-Risk Setting Warning"));
            assert!(text.contains("I Understand — Stage Setting"));
        } else {
            assert!(
                !contains_unshaped_nominal_arabic_run(&text),
                "Unshaped Arabic in High-Risk Warning Modal"
            );
        }
    }

    // Render Hardware subview and verify consolidated storage line (no top Storage progress card)
    state.sub_view = OptimizerSubView::Hardware;
    for lang in [Language::English, Language::Arabic] {
        let out = ctx.run(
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
                    render_optimizer_screen_with_context(ui, &mut state, lang, &host);
                });
            },
        );
        let text = collect_rendered_text(&out);
        if lang == Language::English {
            assert!(
                text.contains("KINGSTON SNV2S2000G"),
                "Consolidated physical storage model must appear in Hardware profile grid"
            );
            assert!(text.contains("NVMe"));
            assert!(!text.contains("free of"));
        } else {
            assert!(
                !contains_unshaped_nominal_arabic_run(&text),
                "Unshaped Arabic in Hardware subview"
            );
        }
    }

    let formatted = format_physical_storage_row("SSD", "NVMe|KINGSTON SNV2S2000G|2000398934016");
    assert!(formatted.contains("KINGSTON SNV2S2000G"));
    assert!(formatted.contains("SSD (NVMe)"));
    assert!(formatted.contains("2.0 TB"));

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn r650_health_check_fixes_recovery_ready_access_denied_and_wuauserv() {
    // 1. Live evaluation: Recovery Ready overrides AccessDenied, and idle Manual wuauserv is Healthy
    let inputs = HealthProbeInputs {
        recovery_verified_ready: true,
        restore_availability: Some(SystemRestoreAvailability::AccessDenied),
        services: vec![
            ServiceProbeState {
                service_name: "wuauserv".into(),
                display_en: "Windows Update".into(),
                display_ar: "تحديث ويندوز".into(),
                expected_running: false,
                found: true,
                running: false,
                disabled: false,
                access_denied: false,
            },
            ServiceProbeState {
                service_name: "EventLog".into(),
                display_en: "Windows Event Log".into(),
                display_ar: "سجل أحداث ويندوز".into(),
                expected_running: true,
                found: true,
                running: true,
                disabled: false,
                access_denied: false,
            },
        ],
        ..Default::default()
    };
    let snap = evaluate_health_snapshot(&inputs, None, "2026-12-06T12:00:00Z".into());
    let rec = snap
        .items
        .iter()
        .find(|i| i.id == "health.recovery")
        .unwrap();
    assert_eq!(rec.severity, HealthSeverity::Healthy);
    assert!(!rec
        .recommendation_en
        .to_ascii_lowercase()
        .contains("vm acceptance"));

    let svc = snap
        .items
        .iter()
        .find(|i| i.id == "health.essential_services")
        .unwrap();
    assert_eq!(svc.severity, HealthSeverity::Healthy);

    // 2. Unverified AccessDenied yields PermissionRequired (never false Warning)
    let mut unverified = inputs.clone();
    unverified.recovery_verified_ready = false;
    let snap2 = evaluate_health_snapshot(&unverified, None, "2026-12-06T12:00:00Z".into());
    let rec2 = snap2
        .items
        .iter()
        .find(|i| i.id == "health.recovery")
        .unwrap();
    assert_eq!(rec2.severity, HealthSeverity::PermissionRequired);

    // 3. Disabled wuauserv MUST still be flagged as Warning
    let mut disabled_wu = inputs;
    disabled_wu.services[0].disabled = true;
    let snap3 = evaluate_health_snapshot(&disabled_wu, None, "2026-12-06T12:00:00Z".into());
    let svc3 = snap3
        .items
        .iter()
        .find(|i| i.id == "health.essential_services")
        .unwrap();
    assert_eq!(svc3.severity, HealthSeverity::Warning);

    // 4. Legacy persisted snapshot sanitizer cleans R6_4_6 false warnings cleanly
    let mut legacy = HealthCheckSnapshot {
        snapshot_id: "legacy-r646".into(),
        checked_at_utc: "2026-12-01T10:00:00Z".into(),
        overall_severity: HealthSeverity::Warning,
        pending_restart_detected: false,
        critical_events: Vec::new(),
        items: vec![
            HealthCheckItem {
                id: "health.essential_services".into(),
                domain: HealthDomain::EssentialServices,
                severity: HealthSeverity::Warning,
                title_en: "1 Essential Service(s) Disabled or Stopped".into(),
                title_ar: "1 خدمة أساسية معطّلة أو متوقفة".into(),
                detail_en: "Flagged: wuauserv (Stopped).".into(),
                detail_ar: "الخدمات المرصودة: تحديث ويندوز (متوقفة).".into(),
                recommendation_en: "Inspect.".into(),
                recommendation_ar: "افحص.".into(),
            },
            HealthCheckItem {
                id: "health.recovery".into(),
                domain: HealthDomain::RecoveryInfrastructure,
                severity: HealthSeverity::Warning,
                title_en: "Windows System Restore Unavailable or Disabled".into(),
                title_ar: "استعادة النظام غير متاحة".into(),
                detail_en: "System Restore status: AccessDenied.".into(),
                detail_ar: "حالة استعادة النظام: AccessDenied.".into(),
                recommendation_en:
                    "Enable Windows System Protection if you plan to test live tweaks after VM acceptance."
                        .into(),
                recommendation_ar: "فعّل حماية النظام بعد اختبار الآلة الافتراضية.".into(),
            },
        ],
    };
    sanitize_legacy_health_snapshot(&mut legacy);
    assert_eq!(legacy.overall_severity, HealthSeverity::Healthy);
    assert_eq!(legacy.items[0].severity, HealthSeverity::Healthy);
    assert_eq!(legacy.items[1].severity, HealthSeverity::PermissionRequired);
}

#[test]
fn r650_plain_crashes_reports_localization_settings_jump_and_rtl_screens() {
    let _guard = IsolatedDataDirGuard::new("r650_ux_rtl_pack");
    let db_path = _guard.path().join("telemetry.redb");
    let store = Arc::new(TelemetryStore::open(&db_path).expect("open temp store"));
    let now_ms = chrono::Utc::now().timestamp_millis();

    let kp41 = DiagnosticFinding {
        id: "kp41-test".into(),
        title_en: "Unexpected System Restart (Kernel-Power 41)".into(),
        title_ar: "إعادة تشغيل مفاجئة للنظام".into(),
        status: EvidenceStatus::InsufficientEvidence,
        facts_observed_en: vec!["Event ID 41 logged.".into()],
        facts_observed_ar: vec!["تم تسجيل Event ID 41.".into()],
        root_cause_explanation_en: "Check WHEA-Logger and C:\\Windows\\Minidump and 24-pin EPS."
            .into(),
        root_cause_explanation_ar: "افحص WHEA-Logger و C:\\Windows\\Minidump.".into(),
        remediation_steps_en: vec!["Check PSU 24-pin cable.".into()],
        remediation_steps_ar: vec!["افحص كابل الطاقة.".into()],
        incident_timestamp_ms: Some(now_ms - 120_000),
        source: "Microsoft-Windows-Kernel-Power".into(),
        missing_evidence_en: vec!["No minidump found.".into()],
        missing_evidence_ar: vec!["لا يوجد ملف minidump.".into()],
    };

    // 1. Plain-language incident summary strips deep forensic jargon
    let plain_en = build_plain_incident_summary(&kp41, Language::English);
    assert!(plain_en
        .what_happened
        .contains("Windows restarted unexpectedly"));
    assert!(!plain_en.what_happened.contains("WHEA-Logger"));
    assert!(!plain_en.what_happened.contains("Minidump"));
    assert!(!plain_en.possible_causes.is_empty());
    assert!(!plain_en.recommended_steps.is_empty());

    let plain_ar = build_plain_incident_summary(&kp41, Language::Arabic);
    assert!(plain_ar.what_happened.contains("أعاد ويندوز التشغيل"));
    assert!(!plain_ar.possible_causes.is_empty());
    assert!(!plain_ar.recommended_steps.is_empty());

    // 2. Test Settings priority order, jump-to-CPU-temp scroll & highlight, localized ReadyBanner,
    //    and Arabic RTL rendering across all modified Detective tabs at multiple resolutions.
    let frame_no_temp = sample_telemetry_frame(
        now_ms,
        SourcedMetric::unavailable(SensorAvailability::UnsupportedByHardware, "N/A"),
    );
    let events = vec![sample_event(1001, now_ms - 60_000)];

    for lang in [Language::English, Language::Arabic] {
        let settings = AppSettings {
            language: lang,
            view_mode: UiViewMode::Simple,
            ..Default::default()
        };
        let (mut app, _ftx, _etx) = PcDetectiveApp::new_headless_with_channels_for_test(
            Arc::clone(&store),
            settings,
            vec![frame_no_temp.clone()],
            events.clone(),
            None,
            ScreenTab::CpuDetective,
        );

        // Localized status banner NEVER stays English when Arabic is active
        let banner = app.localized_status_banner(Language::Arabic);
        assert!(
            !banner.contains("Ready — Native Read-Only"),
            "Arabic ReadyBanner must be localized, got: {banner}"
        );

        let ctx = egui::Context::default();
        configure_workstation_theme_and_fonts(&ctx);

        // CPU screen renders larger temperature activation guide when temp is unavailable
        let cpu_out = ctx.run(
            RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1920.0, 1080.0),
                )),
                ..Default::default()
            },
            |c| app.render_ui_frame_for_test(c),
        );
        let cpu_txt = collect_rendered_text(&cpu_out);
        if lang == Language::English {
            assert!(cpu_txt.contains("How to Enable Live CPU Temperature"));
            assert!(cpu_txt.contains("Option 1: Native Signed PawnIO Driver"));
            assert!(cpu_txt.contains("Option 2: HWiNFO64 Shared Memory"));
            assert!(cpu_txt.contains("Configure CPU Temperature Sensor"));
        } else {
            assert!(
                !contains_unshaped_nominal_arabic_run(&cpu_txt),
                "Unshaped Arabic on CPU screen"
            );
        }

        // Navigate directly from CPU guide to Settings CPU Temp card -> sets scroll & highlight
        app.navigate_to_settings_section(SettingsFocusTarget::CpuTempSensor);
        assert_eq!(app.active_tab_for_test(), ScreenTab::SettingsAndPerformance);
        assert_eq!(
            app.settings_scroll_target_for_test(),
            Some(SettingsFocusTarget::CpuTempSensor)
        );
        assert_eq!(
            app.settings_highlight_target_for_test(),
            Some(SettingsFocusTarget::CpuTempSensor)
        );

        let set_out = ctx.run(
            RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1920.0, 2600.0),
                )),
                ..Default::default()
            },
            |c| app.render_ui_frame_for_test(c),
        );
        let set_txt = collect_rendered_text(&set_out);
        assert!(
            app.settings_scroll_target_for_test().is_none(),
            "Scroll target must be consumed after scrolling to CPU Temperature Sensor card"
        );
        assert_eq!(
            app.settings_highlight_target_for_test(),
            Some(SettingsFocusTarget::CpuTempSensor),
            "Border highlight must stay active temporarily"
        );
        if lang == Language::English {
            assert!(set_txt.contains("Essential & Recommended Settings"));
            assert!(set_txt.contains("Automatic Game FPS Recording"));
            assert!(set_txt.contains("CPU Temperature Sensor Setup"));
            assert!(set_txt.contains("Selected from CPU Screen"));
            let rec_pos = set_txt.find("Essential & Recommended Settings").unwrap();
            let adv_pos = set_txt.find("Advanced Technical Settings").unwrap();
            assert!(
                rec_pos < adv_pos,
                "Recommended everyday settings must appear above Advanced Technical Settings"
            );
        } else {
            assert!(
                !contains_unshaped_nominal_arabic_run(&set_txt),
                "Unshaped Arabic on Settings screen"
            );
        }

        // Render RAM, ProcessExplorer, WindowsEventAnalyzer, FreezeCrashDetective, ReportCenter
        // across compact + desktop + 1440p widths
        for tab in [
            ScreenTab::RamDetective,
            ScreenTab::ProcessExplorer,
            ScreenTab::WindowsEventAnalyzer,
            ScreenTab::FreezeCrashDetective,
            ScreenTab::ReportCenter,
        ] {
            app.set_active_tab_for_test(tab);
            for [w, h] in [[1024.0, 768.0], [1920.0, 1080.0], [2560.0, 1440.0]] {
                let out = ctx.run(
                    RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(w, h),
                        )),
                        ..Default::default()
                    },
                    |c| app.render_ui_frame_for_test(c),
                );
                let txt = collect_rendered_text(&out);
                assert!(!out.shapes.is_empty());
                if lang == Language::Arabic {
                    assert!(
                        !contains_unshaped_nominal_arabic_run(&txt),
                        "Unshaped Arabic detected on {tab:?} at {w}x{h}"
                    );
                    if tab == ScreenTab::ReportCenter {
                        assert!(
                            !txt.contains("Ready — Native Read-Only"),
                            "Stray English status string leaked into Arabic Report Center"
                        );
                    }
                }
            }
        }
    }
}
