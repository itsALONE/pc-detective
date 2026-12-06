mod common;

use common::IsolatedDataDirGuard;
use pc_detective_x::diagnostics::{analyze_system_state, DiagnosticFinding, EvidenceStatus};
use pc_detective_x::reports::export_html_report_localized;
use pc_detective_x::settings::Language;
use pc_detective_x::ui::i18n::{
    auto_isolate_technical_tokens, is_already_visually_shaped, mirror_bidi_char,
    shape_arabic_for_egui, shape_arabic_logical, wrap_and_shape_arabic_with_measurer,
};
use pc_detective_x::windows::HardwareInventory;
use std::path::PathBuf;

fn is_presentation_form(c: char) -> bool {
    matches!(c, '\u{FB50}'..='\u{FDFF}' | '\u{FE70}'..='\u{FEFF}')
}

fn is_logical_arabic(c: char) -> bool {
    ('\u{0621}'..='\u{064A}').contains(&c)
}

#[test]
fn multiline_wrap_preserves_logical_top_to_bottom_reading_order() {
    let paragraph = "FIRST111 تحليل يوضح الحالة الأولية في بداية السطر ثم يستمر الشرح التقني عبر كلمات متعددة حتى يصل إلى النهاية LAST999";
    let lines = wrap_and_shape_arabic_with_measurer(paragraph, 160.0, |_| 8.0);
    assert!(
        lines.len() >= 3,
        "expected paragraph to wrap into at least 3 lines, got {:?}",
        lines
    );
    assert!(
        lines[0].contains("FIRST111"),
        "top wrapped line must hold logical start token FIRST111; got lines: {:?}",
        lines
    );
    assert!(
        lines.last().unwrap().contains("LAST999"),
        "bottom wrapped line must hold logical end token LAST999; got lines: {:?}",
        lines
    );
}

#[test]
fn shape_arabic_for_egui_is_idempotent_no_double_reversal() {
    let logical = "تم رصد ارتفاع في استهلاك الذاكرة للعملية UnrealEditor.exe بمقدار 18.7 GB";
    let once = shape_arabic_for_egui(logical);
    assert!(is_already_visually_shaped(&once));
    let twice = shape_arabic_for_egui(&once);
    assert_eq!(
        once, twice,
        "applying shape_arabic_for_egui twice must never double-reverse Arabic text"
    );
    assert!(once.contains("UnrealEditor.exe"));
    assert!(once.contains("18.7 GB"));
}

#[test]
fn technical_tokens_stay_ltr_and_brackets_mirror_in_rtl() {
    assert_eq!(mirror_bidi_char('('), ')');
    assert_eq!(mirror_bidi_char(')'), '(');
    assert_eq!(mirror_bidi_char('['), ']');

    let mixed = r"تحقق من بطاقة RTX 4090 ومسار C:\Windows\Minidump عند حدث Event ID 1001 بنسبة 12.5% بدقة 1920x1080";
    let isolated = auto_isolate_technical_tokens(mixed);
    assert!(isolated.contains('\u{2066}') && isolated.contains('\u{2069}'));

    let visual = shape_arabic_for_egui(mixed);
    for token in [
        "RTX 4090",
        r"C:\Windows\Minidump",
        "1001",
        "12.5%",
        "1920x1080",
    ] {
        assert!(
            visual.contains(token),
            "technical LTR token '{token}' was corrupted in visual output: '{visual}'"
        );
    }

    let bracketed = shape_arabic_for_egui("حالة النظام (مستقر)");
    assert!(!bracketed.is_empty());
    // Logical shaper keeps logical order while converting letters.
    let shaped_logical = shape_arabic_logical("تشخيص النظام");
    assert!(shaped_logical.chars().any(is_presentation_form));
}

#[test]
fn arabic_html_export_uses_rtl_attribute_and_logical_utf8_never_presentation_forms() {
    let inv = HardwareInventory {
        hostname: "WS-01".into(),
        os_version: "Windows 11 Pro".into(),
        cpu_brand: "Test CPU".into(),
        physical_cores: 8,
        logical_cores: 16,
        motherboard_vendor: "TestVendor".into(),
        motherboard_product: "TestBoard".into(),
        bios_version: "1.0".into(),
        bios_release_date: "2026-01-01".into(),
        is_elevated_admin: false,
    };
    let mut f_vec = analyze_system_state(&[], &[]);
    if f_vec.is_empty() {
        f_vec.push(DiagnosticFinding {
            id: "test_1".into(),
            status: EvidenceStatus::VerifiedObservation,
            title_en: "Test English".into(),
            title_ar: "اختبار عربي سليم الاتجاه مع RTX 4090".into(),
            facts_observed_en: vec!["Fact 1".into()],
            facts_observed_ar: vec!["حقيقة أولى".into()],
            root_cause_explanation_en: "Explanation".into(),
            root_cause_explanation_ar: "ملخص منطقي باللغة العربية".into(),
            remediation_steps_en: vec!["Step 1".into()],
            remediation_steps_ar: vec!["خطوة أولى".into()],
            incident_timestamp_ms: None,
            source: "Unit Test".into(),
            missing_evidence_en: Vec::new(),
            missing_evidence_ar: Vec::new(),
        });
    }

    let out_dir: PathBuf = std::env::temp_dir().join("pcdx_v6_bidi_export_test");
    let _ = std::fs::create_dir_all(&out_dir);
    let out_file = out_dir.join("arabic_report.html");
    export_html_report_localized(&out_file, &inv, &f_vec, &[], true, Language::Arabic, None)
        .expect("Arabic HTML report export must succeed");

    let html = std::fs::read_to_string(&out_file).expect("exported HTML must be readable");
    assert!(
        html.contains("dir=\"rtl\"") || html.contains("dir='rtl'"),
        "Arabic HTML report must declare dir=rtl"
    );
    assert!(
        html.chars().any(is_logical_arabic),
        "HTML export must contain logical UTF-8 Arabic characters"
    );
    assert!(
        !html.chars().any(is_presentation_form),
        "HTML export must NEVER write visually shaped Arabic Presentation Forms"
    );

    let _ = std::fs::remove_dir_all(&out_dir);
}

#[test]
fn rtl_card_scope_row_wrapped_pill_and_checkbox_keep_compact_bounds() {
    let _iso = IsolatedDataDirGuard::new("bidi_scope_row");
    use pc_detective_x::collectors::{
        GpuTelemetry, ProcessLeakAssessment, ProcessTelemetry, SelfResourceMetrics, TelemetryFrame,
    };
    use pc_detective_x::settings::AppSettings;
    use pc_detective_x::ui::{
        configure_workstation_theme_and_fonts,
        locale_catalog::TextKey,
        rtl,
        screens_game::{render_game_detective_screen, GameDetectiveState},
        theme::card_frame,
    };
    use pc_detective_x::windows::{SensorAvailability, SourcedMetric, SystemMemoryDetails};

    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);
    let mut raw_input = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(1480.0, 900.0),
        )),
        ..Default::default()
    };

    fn missing<T>() -> SourcedMetric<T> {
        SourcedMetric::unavailable(SensorAvailability::UnsupportedByHardware, "test")
    }
    let frame = TelemetryFrame {
        timestamp_unix_ms: 1_700_000_000_000,
        uptime_secs: 2000,
        cpu_total_pct: 12.0,
        cpu_per_core_pct: vec![12.0; 8],
        cpu_frequency_mhz: 4500,
        cpu_temp_c: missing(),
        gpu: GpuTelemetry {
            model_name: "Test GPU".into(),
            utilization_pct: SourcedMetric::available(20, "NVML"),
            temperature_c: SourcedMetric::available(50, "NVML"),
            vram_used_mb: SourcedMetric::available(4000, "DXGI"),
            dxgi_process_vram_mb: SourcedMetric::available(1000, "DXGI"),
            vram_total_mb: SourcedMetric::available(16384, "DXGI"),
            power_draw_w: SourcedMetric::available(120.0, "NVML"),
            core_clock_mhz: SourcedMetric::available(2100, "NVML"),
        },
        memory: SystemMemoryDetails {
            total_physical_mb: 32768,
            available_physical_mb: 16000,
            in_use_physical_mb: 16768,
            commit_total_mb: SourcedMetric::available(20000, "test"),
            commit_limit_mb: SourcedMetric::available(40960, "test"),
            standby_cached_mb: SourcedMetric::available(2000, "test"),
            page_faults_per_sec: missing(),
        },
        disk_total_read_mbps: 1.0,
        disk_total_write_mbps: 1.0,
        top_processes: (0..4)
            .map(|i| ProcessTelemetry {
                pid: 1000 + i,
                name: format!("app_{i}.exe"),
                start_time_secs: 1_794_554_424 + i as u64,
                exe_path: format!(r"C:\Apps\app_{i}.exe"),
                cpu_pct: 1.0,
                working_set_mb: 500,
                private_bytes_mb: SourcedMetric::available(400, "test"),
                disk_read_kbps: 0,
                disk_write_kbps: 0,
                growth_rate_mb_per_min: 0.0,
                r_squared: 0.0,
                sample_count: 5,
                observation_duration_mins: 1.0,
                leak_assessment: ProcessLeakAssessment::Stable,
            })
            .collect(),
        storage_health: Vec::new(),
        self_overhead: SelfResourceMetrics {
            app_cpu_pct: 0.1,
            app_working_set_mb: 100.0,
            app_private_mb: 80.0,
            db_size_kb: 128,
            db_writes_total: 0,
            collection_duration_us: 500,
            blackbox_records_total: 2,
            blackbox_session_records: 2,
            blackbox_session_start_ms: 1_700_000_000_000,
            blackbox_last_sample_ms: 1_700_000_000_000,
        },
    };

    let (cmd_tx, _cmd_rx) = crossbeam_channel::unbounded();
    let settings = AppSettings {
        language: Language::Arabic,
        view_mode: pc_detective_x::settings::UiViewMode::Advanced,
        ..Default::default()
    };
    let mut state = GameDetectiveState::default();
    let mut total_game_h = 0.0f32;
    let mut after_game_max_x = 0.0f32;
    let mut after_game_min_max_x = 0.0f32;
    let mut cb_rect = egui::Rect::NOTHING;
    let mut last_out: Option<egui::FullOutput> = None;

    for _ in 0..2 {
        let mut checked = false;
        let full = ctx.run(raw_input.clone(), |ctx| {
            egui::SidePanel::right("test_nav")
                .exact_width(240.0)
                .show(ctx, |ui| {
                    ui.label("nav");
                });
            egui::CentralPanel::default().show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    let start_y = ui.cursor().top();
                    let mut nav = None;
                    let history = [frame.clone()];
                    render_game_detective_screen(
                        ui,
                        &mut state,
                        &settings,
                        &history,
                        &[],
                        &cmd_tx,
                        &mut nav,
                    );
                    after_game_max_x = ui.max_rect().max.x;
                    after_game_min_max_x = ui.min_rect().max.x;
                    total_game_h = ui.cursor().top() - start_y;

                    card_frame().show(ui, |ui| {
                        rtl::card_scope(ui, Language::Arabic, |ui| {
                            cb_rect = rtl::checkbox(
                                ui,
                                Language::Arabic,
                                &mut checked,
                                TextKey::SettingsSafeModeToggle.logical(Language::Arabic),
                            )
                            .rect;
                        });
                    });
                });
            });
        });
        last_out = Some(full);
        raw_input.time = Some(0.1);
    }

    let full = last_out.expect("frame output");
    let mut text_count = 0usize;
    for s in &full.shapes {
        if let egui::epaint::Shape::Text(t) = &s.shape {
            assert!(
                t.pos.x.is_finite() && t.pos.y.is_finite(),
                "RTL text shape pos must be finite: {:?} ({:?})",
                t.pos,
                t.galley.text()
            );
            if t.galley.text().is_empty() {
                continue;
            }
            text_count += 1;
            let b = t.visual_bounding_rect();
            assert!(
                b.max.x.is_finite() && b.max.x < 1500.0,
                "RTL text shape escaped viewport bounds: {b:?} ({:?})",
                t.galley.text()
            );
            assert!(
                !(b.width() < 40.0 && b.height() > 60.0),
                "Collapsed vertical wrapped Arabic badge/label detected: {b:?} ({:?})",
                t.galley.text()
            );
        }
    }
    assert!(
        text_count >= 15,
        "Expected all Game Detective RTL cards/headings to render visibly, got {text_count} text shapes"
    );
    assert!(
        after_game_max_x.is_finite() && after_game_max_x < 1500.0,
        "ScrollArea after Game Detective must keep finite viewport max.x, got {after_game_max_x}"
    );
    assert!(
        after_game_min_max_x.is_finite() && after_game_min_max_x < 1500.0,
        "ScrollArea min_rect.max.x must remain finite, got {after_game_min_max_x}"
    );
    assert!(
        cb_rect.left().is_finite() && cb_rect.right().is_finite(),
        "RTL checkbox X bounds must remain finite, got {cb_rect:?}"
    );
    assert!(
        total_game_h < 750.0,
        "Game Detective initial empty view must fit cleanly (<750px), got {total_game_h}"
    );
    assert!(
        cb_rect.height() < 80.0,
        "RTL checkbox must not expand to fill vertical panel height, got {cb_rect:?}"
    );
}

#[test]
fn rtl_selectable_arabic_multiline_stays_inside_subcard_bounds() {
    use pc_detective_x::{
        settings::Language,
        ui::{configure_workstation_theme_and_fonts, rtl, theme::subcard_frame},
    };

    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);
    let raw_input = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::pos2(0.0, 0.0),
            egui::vec2(1200.0, 720.0),
        )),
        ..Default::default()
    };

    let mut sel_rect = egui::Rect::NOTHING;
    let mut card_rect = egui::Rect::NOTHING;
    let title = "تم رصد إعادة تشغيل غير متوقعة (Kernel-Power 41 — السبب غير مؤكد)";

    let full = ctx.run(raw_input, |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.allocate_ui_with_layout(
                egui::vec2(360.0, 420.0),
                egui::Layout::top_down(egui::Align::RIGHT),
                |ui| {
                    card_rect = subcard_frame(true)
                        .show(ui, |ui| {
                            rtl::card_scope(ui, Language::Arabic, |ui| {
                                sel_rect = rtl::selectable(ui, Language::Arabic, true, title).rect;
                            });
                        })
                        .response
                        .rect;
                },
            );
        });
    });

    assert!(
        sel_rect.left() >= card_rect.left() - 1.0 && sel_rect.right() <= card_rect.right() + 1.0,
        "Selectable widget rect must fit inside subcard bounds: sel={sel_rect:?} card={card_rect:?}"
    );

    let mut rendered_texts = 0usize;
    for s in &full.shapes {
        if let egui::epaint::Shape::Text(t) = &s.shape {
            if t.galley.text().is_empty() {
                continue;
            }
            rendered_texts += 1;
            let b = t.visual_bounding_rect();
            assert!(
                b.min.x >= card_rect.left() - 2.0 && b.max.x <= card_rect.right() + 2.0,
                "RTL multiline selectable text escaped card bounds: text_rect={b:?} sel_rect={sel_rect:?} card_rect={card_rect:?} text={:?}",
                t.galley.text()
            );
        }
    }
    assert!(
        rendered_texts >= 1,
        "Expected selectable label text shape to render"
    );
}

#[test]
fn all_15_screens_render_cleanly_in_english_arabic_and_ui_scales() {
    let _iso = IsolatedDataDirGuard::new("bidi_15_screens");
    use pc_detective_x::app::PcDetectiveApp;
    use pc_detective_x::collectors::{
        GpuTelemetry, ProcessLeakAssessment, ProcessTelemetry, SelfResourceMetrics, TelemetryFrame,
    };
    use pc_detective_x::diagnostics::deep_scan::{DeepScanReport, DeepScanStage};
    use pc_detective_x::settings::AppSettings;
    use pc_detective_x::storage::TelemetryStore;
    use pc_detective_x::ui::{configure_workstation_theme_and_fonts, ScreenTab};
    use pc_detective_x::windows::{
        parse_event_xml_in_channel, SensorAvailability, SourcedMetric, SystemMemoryDetails,
    };

    let tmp_dir = std::env::temp_dir().join(format!(
        "pcdx_v61_all_tabs_{}_{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let db_path = tmp_dir.join("test_telemetry.redb");
    let store = std::sync::Arc::new(TelemetryStore::open(&db_path).expect("open temp store"));

    let t0 = 1_760_000_000_000_i64;
    let frames: Vec<TelemetryFrame> = (0..5)
        .map(|i| TelemetryFrame {
            timestamp_unix_ms: t0 + i * 2_000,
            uptime_secs: 3600 + i as u64 * 2,
            cpu_total_pct: 42.0 + i as f32 * 3.0,
            cpu_per_core_pct: vec![40.0; 8],
            cpu_frequency_mhz: 4600,
            cpu_temp_c: SourcedMetric::unavailable(
                SensorAvailability::KernelDriverRequired,
                "no driver",
            ),
            gpu: GpuTelemetry {
                model_name: "RTX 4080 Test".into(),
                utilization_pct: SourcedMetric::available(78 + i as u32, "NVML"),
                temperature_c: SourcedMetric::available(68 + i as u32, "NVML"),
                vram_used_mb: SourcedMetric::available(8200, "DXGI"),
                dxgi_process_vram_mb: SourcedMetric::available(4100, "DXGI"),
                vram_total_mb: SourcedMetric::available(16384, "DXGI"),
                power_draw_w: SourcedMetric::available(220.0, "NVML"),
                core_clock_mhz: SourcedMetric::available(2520, "NVML"),
            },
            memory: SystemMemoryDetails {
                total_physical_mb: 32768,
                available_physical_mb: 12000,
                in_use_physical_mb: 20768,
                commit_total_mb: SourcedMetric::available(24000, "GlobalMemoryStatusEx"),
                commit_limit_mb: SourcedMetric::available(40960, "GlobalMemoryStatusEx"),
                standby_cached_mb: SourcedMetric::available(4096, "test"),
                page_faults_per_sec: SourcedMetric::unavailable(
                    SensorAvailability::UnsupportedByHardware,
                    "n/a",
                ),
            },
            disk_total_read_mbps: 24.5,
            disk_total_write_mbps: 11.2,
            top_processes: vec![ProcessTelemetry {
                pid: 4444,
                name: "CyberGame.exe".into(),
                start_time_secs: 1_700_000_000,
                exe_path: r"D:\Games\CyberGame.exe".into(),
                cpu_pct: 31.5,
                working_set_mb: 4800,
                private_bytes_mb: SourcedMetric::available(5400, "Win32"),
                disk_read_kbps: 500,
                disk_write_kbps: 50,
                growth_rate_mb_per_min: 1.2,
                r_squared: 0.42,
                sample_count: 25,
                observation_duration_mins: 6.0,
                leak_assessment: ProcessLeakAssessment::Stable,
            }],
            storage_health: Vec::new(),
            self_overhead: SelfResourceMetrics {
                app_cpu_pct: 0.4,
                app_working_set_mb: 68.0,
                app_private_mb: 52.0,
                db_size_kb: 256,
                db_writes_total: 12,
                collection_duration_us: 900,
                blackbox_records_total: 40,
                blackbox_session_records: 15,
                blackbox_session_start_ms: t0,
                blackbox_last_sample_ms: t0 + i * 2_000,
            },
        })
        .collect();

    let events = vec![parse_event_xml_in_channel(
        "<Event><System><Provider Name='nvlddmkm'/><EventID>4101</EventID><Level>3</Level><TimeCreated SystemTime='2026-11-11T18:36:50.000Z'/><EventRecordID>9001</EventRecordID></System><EventData><Data>Display driver nvlddmkm stopped responding and has successfully recovered.</Data></EventData></Event>",
        "System",
    )
    .expect("valid test event XML")];

    let inventory = HardwareInventory {
        hostname: "WORKSTATION-V61".into(),
        os_version: "Windows 11 Pro".into(),
        cpu_brand: "Test Ryzen 9 7950X".into(),
        physical_cores: 16,
        logical_cores: 32,
        motherboard_vendor: "ASUS".into(),
        motherboard_product: "ROG X670E".into(),
        bios_version: "2204".into(),
        bios_release_date: "2025-02-01".into(),
        is_elevated_admin: false,
    };

    let mut settings = AppSettings::default();
    let mut app = PcDetectiveApp::new_headless_for_test(
        store,
        settings.clone(),
        frames,
        events,
        Some(inventory),
        ScreenTab::CommandCenter,
    );
    app.set_deep_scan_for_test(Some(DeepScanReport {
        generated_at_ms: t0 + 5_000,
        stages: vec![DeepScanStage {
            name: "GPU Driver Timeout Inspection".into(),
            name_ar: "فحص مهلة تعريف البطاقة الرسومية".into(),
            observations: vec!["Event 4101 observed".into()],
            observations_ar: vec!["تم رصد الحدث 4101".into()],
            limitations: vec!["Read-only diagnostic".into()],
            limitations_ar: vec!["تشخيص للقراءة فقط".into()],
        }],
    }));

    assert_eq!(ScreenTab::all().len(), 15);

    for scale in [0.85_f32, 1.0, 1.15, 1.25] {
        for lang in [Language::English, Language::Arabic] {
            settings.language = lang;
            settings.ui_scale = scale;
            app.set_settings_for_test(settings.clone());

            let ctx = egui::Context::default();
            configure_workstation_theme_and_fonts(&ctx);
            for tab in ScreenTab::all() {
                app.set_active_tab_for_test(*tab);
                let raw_input = egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::pos2(0.0, 0.0),
                        egui::vec2(1440.0 / scale, 900.0 / scale),
                    )),
                    ..Default::default()
                };
                let full = ctx.run(raw_input, |ctx| {
                    app.render_ui_frame_for_test(ctx);
                });

                let mut text_count = 0usize;
                for s in &full.shapes {
                    if let egui::epaint::Shape::Text(t) = &s.shape {
                        let txt = t.galley.text();
                        if txt.trim().is_empty() {
                            continue;
                        }
                        text_count += 1;
                        let r = t.visual_bounding_rect();
                        assert!(
                            r.min.x.is_finite()
                                && r.max.x.is_finite()
                                && r.min.y.is_finite()
                                && r.max.y.is_finite(),
                            "Non-finite text bounds on tab={tab:?} lang={lang:?} scale={scale}: {r:?} text={txt:?}"
                        );
                        if lang == Language::Arabic && txt.chars().count() >= 4 {
                            // Verify no collapsed 1-glyph-per-line vertical Arabic label bug
                            assert!(
                                !(r.width() < 12.0 && r.height() > 120.0),
                                "Collapsed vertical Arabic label detected on tab={tab:?} scale={scale}: rect={r:?} text={txt:?}"
                            );
                        }
                    }
                }
                assert!(
                    text_count >= 10,
                    "Expected rendered UI text on tab={tab:?} lang={lang:?} scale={scale}, got {text_count}"
                );
            }
        }
    }

    drop(app);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn tab15_active_session_separates_manual_snapshot_from_incident_en_ar() {
    let _iso = IsolatedDataDirGuard::new("bidi_tab15_active");
    use pc_detective_x::app::PcDetectiveApp;
    use pc_detective_x::collectors::{
        GpuTelemetry, ProcessLeakAssessment, ProcessTelemetry, SelfResourceMetrics, TelemetryFrame,
        TrackedGameIdentity,
    };
    use pc_detective_x::diagnostics::game_perf::GameSession;
    use pc_detective_x::settings::{AppSettings, Language};
    use pc_detective_x::storage::TelemetryStore;
    use pc_detective_x::ui::{
        configure_workstation_theme_and_fonts, locale_catalog::TextKey, ScreenTab,
    };
    use pc_detective_x::windows::{
        parse_event_xml_in_channel, SensorAvailability, SourcedMetric, SystemMemoryDetails,
    };

    let tmp_dir = std::env::temp_dir().join(format!(
        "pcdx_tab15_forensic_{}_{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let db_path = tmp_dir.join("test_tab15.redb");
    let store = std::sync::Arc::new(TelemetryStore::open(&db_path).expect("open temp store"));

    let t0 = chrono::DateTime::parse_from_rfc3339("2026-11-11T18:35:00Z")
        .unwrap()
        .timestamp_millis();
    let frames: Vec<TelemetryFrame> = (0..6)
        .map(|i| TelemetryFrame {
            timestamp_unix_ms: t0 + i * 2_000,
            uptime_secs: 4000 + i as u64 * 2,
            cpu_total_pct: 44.0,
            cpu_per_core_pct: vec![44.0; 8],
            cpu_frequency_mhz: 4500,
            cpu_temp_c: SourcedMetric::unavailable(
                SensorAvailability::KernelDriverRequired,
                "no driver",
            ),
            gpu: GpuTelemetry {
                model_name: "RTX 4080 Test".into(),
                utilization_pct: SourcedMetric::available(82, "NVML"),
                temperature_c: SourcedMetric::available(70, "NVML"),
                vram_used_mb: SourcedMetric::available(8400, "DXGI"),
                dxgi_process_vram_mb: SourcedMetric::available(4100, "DXGI"),
                vram_total_mb: SourcedMetric::available(16384, "DXGI"),
                power_draw_w: SourcedMetric::available(230.0, "NVML"),
                core_clock_mhz: SourcedMetric::available(2520, "NVML"),
            },
            memory: SystemMemoryDetails {
                total_physical_mb: 32768,
                available_physical_mb: 12000,
                in_use_physical_mb: 20768,
                commit_total_mb: SourcedMetric::available(24000, "GlobalMemoryStatusEx"),
                commit_limit_mb: SourcedMetric::available(40960, "GlobalMemoryStatusEx"),
                standby_cached_mb: SourcedMetric::available(4096, "test"),
                page_faults_per_sec: SourcedMetric::unavailable(
                    SensorAvailability::UnsupportedByHardware,
                    "n/a",
                ),
            },
            disk_total_read_mbps: 10.0,
            disk_total_write_mbps: 2.0,
            top_processes: vec![ProcessTelemetry {
                pid: 4444,
                name: "CyberGame.exe".into(),
                start_time_secs: 1_700_000_000,
                exe_path: r"D:\Games\CyberGame.exe".into(),
                cpu_pct: 33.0,
                working_set_mb: 4800,
                private_bytes_mb: SourcedMetric::available(5400, "Win32"),
                disk_read_kbps: 500,
                disk_write_kbps: 50,
                growth_rate_mb_per_min: 0.2,
                r_squared: 0.1,
                sample_count: 15,
                observation_duration_mins: 4.0,
                leak_assessment: ProcessLeakAssessment::Stable,
            }],
            storage_health: Vec::new(),
            self_overhead: SelfResourceMetrics {
                app_cpu_pct: 0.3,
                app_working_set_mb: 68.0,
                app_private_mb: 52.0,
                db_size_kb: 256,
                db_writes_total: 12,
                collection_duration_us: 900,
                blackbox_records_total: 40,
                blackbox_session_records: 15,
                blackbox_session_start_ms: t0,
                blackbox_last_sample_ms: t0 + i * 2_000,
            },
        })
        .collect();

    let id = TrackedGameIdentity {
        pid: 4444,
        name: "CyberGame.exe".into(),
        start_time_secs: 1_700_000_000,
        exe_path: r"D:\Games\CyberGame.exe".into(),
    };

    // 1. Live session without crash events:
    //    - Default GameSelection subpage isolates selector content from Crash/Summary panels.
    //    - CrashAndFreezeAnalysis subpage renders Manual Snapshot + No Confirmed Incident in EN & AR.
    //    - SessionSummaryAndReports subpage renders Session Forensic Summary in EN & AR.
    for lang in [Language::English, Language::Arabic] {
        use pc_detective_x::ui::screens_game::GameSubPage;

        let settings = AppSettings {
            language: lang,
            ..Default::default()
        };
        let mut app = PcDetectiveApp::new_headless_for_test(
            store.clone(),
            settings,
            frames.clone(),
            Vec::new(),
            None,
            ScreenTab::GamePerformanceDetective,
        );
        let mut live_sess = GameSession::start(id.clone(), t0);
        live_sess.last_seen_unix_ms = t0 + 10_000;
        app.game_detective_mut_for_test().active_session = Some(live_sess);

        let render_subpage_text = |app: &mut PcDetectiveApp, subpage: GameSubPage| -> String {
            app.game_detective_mut_for_test().active_subpage = subpage;
            let ctx = egui::Context::default();
            configure_workstation_theme_and_fonts(&ctx);
            let raw_input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::pos2(0.0, 0.0),
                    egui::vec2(1440.0, 2400.0),
                )),
                ..Default::default()
            };
            let full = ctx.run(raw_input, |ctx| {
                app.render_ui_frame_for_test(ctx);
            });
            full.shapes
                .iter()
                .filter_map(|s| match &s.shape {
                    egui::epaint::Shape::Text(t) => Some(t.galley.text()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("\n")
        };

        let strip_isolates = |s: &str| -> String {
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
        };
        let expected_visual = |logical: &str| -> String {
            match lang {
                Language::English => strip_isolates(logical),
                Language::Arabic => {
                    strip_isolates(&pc_detective_x::ui::i18n::shape_arabic_for_egui(logical))
                }
            }
        };

        // 1a. Default GameSelection subpage must NOT render Crash or Summary sections
        let sel_clean = strip_isolates(&render_subpage_text(&mut app, GameSubPage::GameSelection));
        assert!(
            sel_clean.contains(&expected_visual(
                TextKey::GameSessionSelectorTitle.logical(lang)
            )),
            "Expected Game Selector on GameSelection subpage in {lang:?}"
        );
        assert!(
            !sel_clean.contains(&expected_visual(
                TextKey::GameManualSnapshotTitle.logical(lang)
            )) && !sel_clean.contains(&expected_visual(
                TextKey::GameSessionSummaryTitle.logical(lang)
            )),
            "GameSelection must isolate Crash/Summary subpage content in {lang:?}"
        );

        // 1b. CrashAndFreezeAnalysis subpage renders Manual Snapshot + No Incident + No Samples Yet
        let crash_clean = strip_isolates(&render_subpage_text(
            &mut app,
            GameSubPage::CrashAndFreezeAnalysis,
        ));
        assert!(
            crash_clean.contains(&expected_visual(
                TextKey::GameManualSnapshotTitle.logical(lang)
            )),
            "Expected Manual Snapshot title in {lang:?}"
        );
        assert!(
            crash_clean.contains(&expected_visual(
                TextKey::GameNoIncidentDetected.logical(lang)
            )),
            "Expected No Incident Detected label in {lang:?}"
        );
        assert!(
            crash_clean.contains(&expected_visual(TextKey::GameNoSamplesYet.logical(lang))),
            "Expected No Samples Yet distinction for live future column in {lang:?}"
        );
        assert!(
            !crash_clean.contains(&expected_visual(
                TextKey::GameConfirmedIncidentTitle.logical(lang)
            )),
            "Must NOT display Confirmed Incident Inspector for live session without faults"
        );

        // 1c. SessionSummaryAndReports subpage renders Session Forensic Summary
        let summary_clean = strip_isolates(&render_subpage_text(
            &mut app,
            GameSubPage::SessionSummaryAndReports,
        ));
        assert!(
            summary_clean.contains(&expected_visual(
                TextKey::GameSessionSummaryTitle.logical(lang)
            )),
            "Expected Session Forensic Summary in {lang:?}"
        );
    }

    // 2. Exited session WITH corroborated Application Error 1000: displays Confirmed Incident Inspector
    let crash_ev = parse_event_xml_in_channel(
        "<Event><System><Provider Name='Application Error'/><EventID>1000</EventID><Level>2</Level><TimeCreated SystemTime='2026-11-11T18:35:08.000Z'/><EventRecordID>101</EventRecordID></System><EventData><Data Name='AppName'>CyberGame.exe</Data><Data Name='ProcessId'>4444</Data></EventData></Event>",
        "Application",
    )
    .expect("valid crash xml");
    let settings = AppSettings {
        language: Language::English,
        ..Default::default()
    };
    let mut app_crash = PcDetectiveApp::new_headless_for_test(
        store,
        settings,
        frames,
        vec![crash_ev],
        None,
        ScreenTab::GamePerformanceDetective,
    );
    let mut crashed_sess = GameSession::start(id, t0);
    crashed_sess.last_seen_unix_ms = t0 + 8_000;
    crashed_sess.ended_at_unix_ms = Some(t0 + 10_000);
    crashed_sess.is_active = false;
    crashed_sess.observed_process_exit = true;
    app_crash.game_detective_mut_for_test().active_session = Some(crashed_sess);
    app_crash.game_detective_mut_for_test().active_subpage =
        pc_detective_x::ui::screens_game::GameSubPage::CrashAndFreezeAnalysis;

    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);
    let full = ctx.run(
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::pos2(0.0, 0.0),
                egui::vec2(1440.0, 2400.0),
            )),
            ..Default::default()
        },
        |ctx| app_crash.render_ui_frame_for_test(ctx),
    );
    let joined: String = full
        .shapes
        .iter()
        .filter_map(|s| match &s.shape {
            egui::epaint::Shape::Text(t) => Some(t.galley.text()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        joined.contains(TextKey::GameConfirmedIncidentTitle.en()),
        "Expected Confirmed Incident Inspector when corroborated crash exists"
    );
    assert!(
        !joined.contains(TextKey::GameManualSnapshotTitle.en()),
        "Confirmed incident should default to Incident Inspector instead of Manual Snapshot"
    );

    drop(app_crash);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
