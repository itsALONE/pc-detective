use egui::{Context, RawInput, Rect, Vec2};
use pc_detective_x::{
    app::PcDetectiveApp,
    settings::{AppSettings, Language},
    storage::TelemetryStore,
    ui::{
        screens_optimizer::{
            category_label_logical, class_label_logical, execution_support_badge,
            format_recovery_value, is_simulation_rehearsal_supported, localized_bilingual_text,
            status_label_logical, transaction_state_label, HostRecoveryReadOnlyStatus,
            OptimizerSubView, ALL_CATEGORIES,
        },
        theme::SeverityTone,
        AppArea, ScreenTab,
    },
};
use pcdx_optimizer::{
    catalog::{Category, Class},
    scan::{Observation, Reading, Scan, Status},
    ExecutionReadiness,
};
use pcdx_recovery::{
    restore_point::{SystemProtectionInfo, SystemRestoreAvailability},
    TransactionState,
};
use std::sync::Arc;

fn temp_store(tag: &str) -> (std::path::PathBuf, Arc<TelemetryStore>) {
    let dir = std::env::temp_dir().join(format!(
        "pcdx-phase4a-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let store = Arc::new(TelemetryStore::open(&dir.join("telemetry.redb")).unwrap());
    (dir, store)
}

fn r(key: &str, detail: &str, enabled: Option<bool>) -> Reading {
    Reading {
        key: key.into(),
        detail: detail.into(),
        enabled,
    }
}

fn known(rows: Vec<Reading>) -> Observation {
    Observation {
        status: Status::Known,
        rows,
    }
}

fn sample_scan() -> Scan {
    Scan::from([
        (
            "os".into(),
            known(vec![r("26300", "Microsoft Windows 11 Pro", Some(true))]),
        ),
        ("edition".into(), known(vec![r("Professional", "", None)])),
        (
            "cpu".into(),
            known(vec![r(
                "GenuineIntel",
                "Intel Core i9-14900KF (24C/32T)",
                None,
            )]),
        ),
        (
            "gpu".into(),
            known(vec![r("NVIDIA", "NVIDIA GeForce RTX 4070 Ti SUPER", None)]),
        ),
        ("ram".into(), known(vec![r("ram", "34103963648", None)])),
        ("storage".into(), known(vec![r("SSD", "NVMe", None)])),
        ("chassis".into(), known(vec![r("SMBIOS", "3", None)])),
        ("battery".into(), known(vec![])),
        ("ethernet".into(), known(vec![r("Intel I225-V", "", None)])),
        ("wifi".into(), known(vec![])),
        ("bluetooth".into(), known(vec![])),
        (
            "printers".into(),
            known(vec![r("Microsoft Print to PDF", "", None)]),
        ),
        ("xbox".into(), known(vec![r("Xbox", "", None)])),
        ("brave".into(), known(vec![])),
        (
            "gaming".into(),
            known(vec![r(
                "gate",
                "Known name and active driver check",
                Some(false),
            )]),
        ),
        (
            "power".into(),
            known(vec![r(
                "a284b342-d427-4254-9f46-3f850b1a2dc2",
                "Power Scheme GUID: a284b342 (Custom Gaming Plan) *",
                Some(true),
            )]),
        ),
        (
            "animation".into(),
            known(vec![r("window animation", "False", Some(false))]),
        ),
        (
            "services".into(),
            known(vec![
                r(
                    "WinDefend",
                    "startup=Automatic; runtime=Running",
                    Some(true),
                ),
                r("Spooler", "startup=Automatic; runtime=Running", Some(true)),
                r(
                    "BluetoothUserService_a1",
                    "startup=Manual; runtime=Stopped",
                    Some(true),
                ),
            ]),
        ),
        (
            "reg.allowgamedvr".into(),
            known(vec![r("policy", "0", Some(false))]),
        ),
        (
            "reg.gamedvr-enabled".into(),
            known(vec![r("DWORD", "1", Some(true))]),
        ),
        ("tasks".into(), Observation::empty(Status::AccessDenied)),
    ])
}

#[test]
fn power_rehearsal_restores_custom_scheme_and_preserves_live_gate() {
    use pc_detective_x::ui::screens_optimizer::OptimizerUiState;
    use pcdx_optimizer::adapters::power_scheme::{BALANCED, PERFORMANCE, RESOURCE};
    use pcdx_recovery::Value;
    let (dir, store) = temp_store("power");
    let mut ui = OptimizerUiState::new_with_data_dir(dir.clone());
    let mut scan = sample_scan();
    let original = scan["power"].rows[0].key.clone();
    scan.get_mut("power").unwrap().rows.extend([
        r(BALANCED, "", Some(false)),
        r(PERFORMANCE, "", Some(false)),
    ]);
    ui.apply_scan_result(scan, "now".into());
    ui.selections.insert("power.balanced".into(), true);
    assert!(!ui.current_preview().authorized_for_execution);
    let first = ui.run_isolated_simulation().unwrap();
    ui.selections.clear();
    ui.selections.insert("power.performance".into(), true);
    let second = ui.run_isolated_simulation().unwrap();
    let sb = ui.sim_sandbox.as_mut().unwrap();
    assert_eq!(
        sb.history[0].changes[0],
        (
            RESOURCE.into(),
            Some(Value::Text(original)),
            Some(Value::Text(BALANCED.into()))
        )
    );
    assert_eq!(
        sb.history[1].changes[0].1,
        Some(Value::Text(BALANCED.into()))
    );
    sb.selected_restore_resources
        .entry(first)
        .or_default()
        .insert(RESOURCE.into());
    assert!(sb.restore_selected(first).is_err());
    assert_eq!(sb.undo_last().unwrap(), second);
    sb.restore_selected(first).unwrap();
    assert_eq!(sb.history[0].state, TransactionState::RolledBack);
    ui.selections.clear();
    ui.selections.insert("power.balanced".into(), true);
    let third = ui.run_isolated_simulation().unwrap();
    let history = &ui.sim_sandbox.as_ref().unwrap().history;
    assert_eq!(history[2].tx_id, third);
    assert_eq!(history[2].changes, history[0].changes);
    drop(ui);
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn power_rollback_respects_fresh_inventory_and_can_retry_after_original_returns() {
    use pc_detective_x::ui::screens_optimizer::OptimizerUiState;
    use pcdx_optimizer::adapters::power_scheme::{BALANCED, PERFORMANCE};
    let (dir, store) = temp_store("power-rollback-retry");
    let mut ui = OptimizerUiState::new_with_data_dir(dir.clone());
    let mut scan = sample_scan();
    let original = scan["power"].rows[0].key.clone();
    scan.get_mut("power").unwrap().rows.extend([
        r(BALANCED, "", Some(false)),
        r(PERFORMANCE, "", Some(false)),
    ]);
    ui.apply_scan_result(scan.clone(), "first".into());
    ui.selections.insert("power.balanced".into(), true);
    let tx = ui.run_isolated_simulation().unwrap();
    let mut failed = scan.clone();
    failed.insert("power".into(), Observation::empty(Status::AccessDenied));
    ui.apply_scan_result(failed, "denied".into());
    assert!(ui.sim_sandbox.as_mut().unwrap().undo_last().is_err());
    // A rescan sees another program select Performance. Undo must preserve it.
    scan.get_mut("power").unwrap().rows =
        vec![r(PERFORMANCE, "", Some(true)), r(BALANCED, "", Some(false))];
    ui.apply_scan_result(scan.clone(), "external".into());
    assert!(ui.sim_sandbox.as_mut().unwrap().undo_last().is_err());
    // Expected current state restored, but the OEM destination is no longer installed.
    scan.get_mut("power").unwrap().rows =
        vec![r(PERFORMANCE, "", Some(false)), r(BALANCED, "", Some(true))];
    ui.apply_scan_result(scan.clone(), "missing-original".into());
    assert!(ui.sim_sandbox.as_mut().unwrap().undo_last().is_err());
    assert_eq!(
        ui.sim_sandbox.as_ref().unwrap().history[0].state,
        TransactionState::RollingBack
    );
    scan.get_mut("power")
        .unwrap()
        .rows
        .push(r(&original, "", Some(false)));
    ui.apply_scan_result(scan, "original-returned".into());
    let sb = ui.sim_sandbox.as_mut().unwrap();
    assert_eq!(sb.undo_last().unwrap(), tx);
    assert!(sb.review_all().is_err());
    assert!(sb.restore_all_emergency().is_err());
    sb.verify_journal().unwrap();
    drop(ui);
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn feedback_tasks_require_exact_idle_registrations_and_support_selective_restore() {
    use pc_detective_x::ui::screens_optimizer::OptimizerUiState;
    let (dir, store) = temp_store("feedback-recovery");
    let mut ui = OptimizerUiState::new_with_data_dir(dir.clone());
    let mut scan = sample_scan();
    let ids = ["task.dmclient", "task.dmclientonscenariodownload"];
    for id in ids {
        scan.insert(
            id.into(),
            known(vec![r(&ui.catalog[id].target, "TaskState=3", Some(true))]),
        );
        ui.selections.insert(id.into(), false);
    }
    for (path, state, enabled) in [
        ("wrong", "TaskState=3", Some(true)),
        (
            ui.catalog[ids[0]].target.as_str(),
            "TaskState=2",
            Some(true),
        ),
        (
            ui.catalog[ids[0]].target.as_str(),
            "TaskState=4",
            Some(true),
        ),
        (ui.catalog[ids[0]].target.as_str(), "TaskState=3", None),
    ] {
        let mut bad = scan.clone();
        bad.insert(ids[0].into(), known(vec![r(path, state, enabled)]));
        assert!(pcdx_optimizer::adapters::feedback_tasks::rehearsal(
            &ui.catalog,
            &bad,
            &ui.selections
        )
        .is_err());
    }
    for status in [Status::Unknown, Status::Unavailable, Status::AccessDenied] {
        let mut bad = scan.clone();
        bad.insert(ids[0].into(), Observation::empty(status));
        assert!(pcdx_optimizer::adapters::feedback_tasks::rehearsal(
            &ui.catalog,
            &bad,
            &ui.selections
        )
        .is_err());
    }
    let mut busy = scan.clone();
    busy.get_mut("gaming").unwrap().rows[0].enabled = Some(true);
    ui.apply_scan_result(busy, "busy".into());
    assert!(ui.run_isolated_simulation().is_err());
    assert!(ui.sim_sandbox.is_none());
    ui.apply_scan_result(scan, "clear".into());
    assert!(!ui.current_preview().authorized_for_execution);
    let tx = ui.run_isolated_simulation().unwrap();
    assert!(ui.run_isolated_simulation().is_err());
    let sb = ui.sim_sandbox.as_mut().unwrap();
    sb.selected_restore_resources
        .entry(tx)
        .or_default()
        .insert(ids[0].into());
    sb.restore_selected(tx).unwrap();
    assert_ne!(sb.history[0].state, TransactionState::RolledBack);
    sb.undo_last().unwrap();
    assert_eq!(sb.history[0].state, TransactionState::RolledBack);
    drop(ui);
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn capture_rehearsal_preserves_absence_custom_dword_and_external_changes() {
    use pc_detective_x::ui::screens_optimizer::OptimizerUiState;
    use pcdx_recovery::Value;
    let (dir, store) = temp_store("capture-dword");
    let mut ui = OptimizerUiState::new_with_data_dir(dir.clone());
    let mut scan = sample_scan();
    let a = "reg.appcaptureenabled";
    let b = "reg.gamedvr-enabled";
    let target = ui.catalog[b].target.clone();
    let sid = "S-1-5-21-101-202-303-1001";
    scan.insert("capture-user".into(), known(vec![r("HKCU", sid, None)]));
    scan.insert(
        a.into(),
        known(vec![r(&ui.catalog[a].target, "Absent", None)]),
    );
    scan.insert(b.into(), known(vec![r(&target, "DWord -1", None)]));
    ui.selections.insert(a.into(), true);
    ui.selections.insert(b.into(), false);
    ui.apply_scan_result(scan.clone(), "policy".into());
    assert!(ui.run_isolated_simulation().is_err());
    assert!(ui.sim_sandbox.is_none());
    scan.insert(
        "reg.allowgamedvr".into(),
        known(vec![r(
            pcdx_optimizer::adapters::capture_preferences::POLICY,
            "Absent",
            None,
        )]),
    );
    for bad in [
        Observation::empty(Status::Unavailable),
        Observation::empty(Status::AccessDenied),
        known(vec![]),
        known(vec![r("HKLM", "Absent", None)]),
        known(vec![r(&target, "String 1", None)]),
        known(vec![r(&target, "DWord 1", Some(false))]),
    ] {
        let mut fixture = scan.clone();
        fixture.insert(b.into(), bad);
        ui.apply_scan_result(fixture, "unqualified".into());
        assert!(ui.run_isolated_simulation().is_err());
        assert!(ui.sim_sandbox.is_none());
    }
    ui.apply_scan_result(scan.clone(), "qualified".into());
    assert!(!ui.current_preview().authorized_for_execution);
    let tx = ui.run_isolated_simulation().unwrap();
    assert!(ui.run_isolated_simulation().is_err());
    let sb = ui.sim_sandbox.as_mut().unwrap();
    let expected = vec![
        (a.to_string(), None, Some(Value::Integer(1))),
        (
            b.to_string(),
            Some(Value::Integer(4294967295)),
            Some(Value::Integer(0)),
        ),
    ];
    assert_eq!(sb.history[0].changes, expected);
    sb.selected_restore_resources
        .entry(tx)
        .or_default()
        .insert(a.into());
    sb.restore_selected(tx).unwrap();
    let mut other = scan.clone();
    other.insert(
        "capture-user".into(),
        known(vec![r("HKCU", "S-1-5-21-101-202-303-1002", None)]),
    );
    ui.apply_scan_result(other, "different user".into());
    assert!(ui.run_isolated_simulation().is_err());
    assert!(ui.sim_sandbox.as_mut().unwrap().undo_last().is_err());
    let mut managed = scan.clone();
    managed.insert(
        "reg.allowgamedvr".into(),
        known(vec![r(
            pcdx_optimizer::adapters::capture_preferences::POLICY,
            "DWord 0",
            Some(false),
        )]),
    );
    ui.apply_scan_result(managed, "new policy".into());
    assert!(ui.sim_sandbox.as_mut().unwrap().undo_last().is_err());
    scan.insert(b.into(), known(vec![r(&target, "DWord 17", None)]));
    ui.apply_scan_result(scan.clone(), "external".into());
    assert!(ui.sim_sandbox.as_mut().unwrap().undo_last().is_err());
    scan.insert(b.into(), known(vec![r(&target, "DWord 0", Some(false))]));
    ui.apply_scan_result(scan, "retry".into());
    assert_eq!(ui.sim_sandbox.as_mut().unwrap().undo_last().unwrap(), tx);
    let next = ui.run_isolated_simulation().unwrap();
    let sb = ui.sim_sandbox.as_mut().unwrap();
    assert_eq!(sb.history[1].changes, expected);
    assert_eq!(sb.undo_last().unwrap(), next);
    assert!(sb.review_all().is_err());
    assert!(sb.restore_all_emergency().is_err());
    drop(ui);
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

fn sample_host_recovery() -> HostRecoveryReadOnlyStatus {
    HostRecoveryReadOnlyStatus {
        checked_at_utc: "2026-11-26T12:50:00Z".into(),
        restore_points: Ok(vec![]),
        protection: Ok(SystemProtectionInfo {
            availability: SystemRestoreAvailability::Available,
            system_drive: "C:".into(),
            protection_enabled: Some(true),
            frequency_limit_minutes: Some(1440),
            detail: "DisableSR=0; RPSessionInterval=1; VSS=Stopped".into(),
        }),
        programdata_dir_exists: false,
        key_file_exists: false,
        journal_file_exists: false,
        seal_file_exists: false,
    }
}

#[test]
fn phase4a_bilingual_labels_catalog_coverage_and_zero_auto_selection() {
    let (dir, store) = temp_store("labels");
    let app = PcDetectiveApp::new_headless_for_test(
        store,
        AppSettings::default(),
        vec![],
        vec![],
        None,
        ScreenTab::CommandCenter,
    );

    // 1. All 15 existing Detective tabs preserved and default area is Detective.
    assert_eq!(ScreenTab::all().len(), 15);
    assert_eq!(app.active_area_for_test(), AppArea::Detective);
    assert_eq!(app.active_tab_for_test(), ScreenTab::CommandCenter);

    // 2. All 145 definitions and 15 categories preserved with zero auto-selection!
    let opt = app.optimizer_ui_for_test();
    assert_eq!(opt.catalog.len(), 145);
    assert!(opt.selections.is_empty());
    assert!(!opt.is_scanning());
    assert!(!opt.is_probing_recovery());

    // 3. Every AppArea, OptimizerSubView, Category, Class, and Status has bilingual EN & AR labels.
    for area in AppArea::ALL {
        assert!(!area.label_logical(Language::English).is_empty());
        assert!(!area.label_logical(Language::Arabic).is_empty());
        assert!(!area.tooltip_logical(Language::English).is_empty());
        assert!(!area.tooltip_logical(Language::Arabic).is_empty());
    }
    for sv in OptimizerSubView::ALL {
        assert!(!sv.label_logical(Language::English).is_empty());
        assert!(!sv.label_logical(Language::Arabic).is_empty());
    }
    assert_eq!(ALL_CATEGORIES.len(), 15);
    for cat in ALL_CATEGORIES {
        assert!(!category_label_logical(cat, Language::English).is_empty());
        assert!(!category_label_logical(cat, Language::Arabic).is_empty());
        assert!(opt.catalog.values().any(|d| d.category == cat));
    }
    for cls in [
        Class::Eligible,
        Class::Conditional,
        Class::Informational,
        Class::Protected,
    ] {
        assert!(!class_label_logical(cls, Language::English).is_empty());
        assert!(!class_label_logical(cls, Language::Arabic).is_empty());
    }
    for st in [
        Status::Known,
        Status::Unavailable,
        Status::Unsupported,
        Status::PolicyControlled,
        Status::AccessDenied,
        Status::Unknown,
    ] {
        assert!(!status_label_logical(st, Language::English).is_empty());
        assert!(!status_label_logical(st, Language::Arabic).is_empty());
    }

    drop(app);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn bluetooth_inventory_distinguishes_absence_from_probe_failure() {
    let mut scan = sample_scan();
    assert_eq!(
        pcdx_optimizer::hardware::detect(&scan).has_bluetooth,
        Some(false)
    );
    for status in [Status::Unavailable, Status::Unknown, Status::AccessDenied] {
        scan.insert("bluetooth".into(), Observation::empty(status));
        let hw = pcdx_optimizer::hardware::detect(&scan);
        assert_eq!(hw.has_bluetooth, None);
        assert_eq!(hw.degraded_probes.get("bluetooth"), Some(&status));
    }
}

#[test]
fn phase4a_search_filters_selection_persistence_protected_blocking_and_simulation_recovery() {
    let (dir, store) = temp_store("logic");
    let mut app = PcDetectiveApp::new_headless_for_test(
        store,
        AppSettings::default(),
        vec![],
        vec![],
        None,
        ScreenTab::CommandCenter,
    );

    let opt = app.optimizer_ui_mut_for_test();
    opt.apply_scan_result(sample_scan(), "2026-11-26T12:50:00Z".into());
    opt.host_recovery_status = Some(sample_host_recovery());

    // 1. HardwareProfile & DetectiveReport computed directly from pcdx_optimizer.
    let hw = opt.hardware.as_ref().unwrap();
    assert!(hw.windows_supported);
    assert_eq!(hw.os_build, Some(26300));
    assert_eq!(hw.gaming_active, Some(false));
    assert_eq!(hw.has_bluetooth, Some(false));
    assert!(hw
        .active_power_plan
        .as_deref()
        .is_some_and(|p| p.contains("Custom Gaming Plan")));

    let det = opt.detective.as_ref().unwrap();
    assert!(det.zero_writes_performed);
    assert_eq!(det.total_definitions, 145);

    // 2. Arabic & English search via pcdx_optimizer::cards.
    let scan = opt.scan.as_ref().unwrap();
    let ar_hits = pcdx_optimizer::cards(
        &opt.catalog,
        scan,
        &opt.selections,
        &pcdx_optimizer::Filter {
            query: "الطباعة",
            ..Default::default()
        },
    );
    assert!(ar_hits.iter().any(|c| c.definition.id == "svc.spooler"));

    let en_hits = pcdx_optimizer::cards(
        &opt.catalog,
        scan,
        &opt.selections,
        &pcdx_optimizer::Filter {
            category: Some(Category::Visual),
            class: Some(Class::Eligible),
            query: "animation",
            ..Default::default()
        },
    );
    assert_eq!(en_hits.len(), 1);
    assert_eq!(en_hits[0].definition.id, "visual.animation");

    // 3. Protected target fails closed in Dry Run & simulation.
    opt.selections.insert("svc.windefend".into(), false);
    let p_prot = opt.current_preview();
    assert_eq!(p_prot.readiness, ExecutionReadiness::Blocked);
    assert!(!p_prot.authorized_for_execution);
    assert!(opt.run_isolated_simulation().is_err());

    // 4. Conditional target previews honestly without enabling real or simulated execution.
    opt.selections.clear();
    opt.selections.insert("svc.spooler".into(), false);
    let p_cond = opt.current_preview();
    assert_eq!(p_cond.readiness, ExecutionReadiness::Blocked);
    assert!(!p_cond.all_items_eligible);
    assert!(!p_cond.authorized_for_execution);
    assert!(opt.run_isolated_simulation().is_err());

    // 5. Eligible visual.animation -> DryRunValidOnly (never AuthorizedExecutable from Dry Run),
    //    selection persists across area switching, and isolated simulation + rollback work cleanly!
    opt.selections.clear();
    opt.selections.insert("visual.animation".into(), true);
    let p_elig = opt.current_preview();
    assert!(p_elig.dry_run_valid);
    assert!(p_elig.all_items_eligible);
    assert!(!p_elig.recovery_checkpoint_verified);
    assert!(!p_elig.authorized_for_execution);
    assert_eq!(p_elig.readiness, ExecutionReadiness::DryRunValidOnly);

    // Switching areas releases transient details cache while preserving user selections.
    opt.expanded_details.insert("visual.animation".into());
    opt.release_transient_caches();
    assert!(opt.expanded_details.is_empty());
    assert_eq!(opt.selections.get("visual.animation"), Some(&true));

    // Run isolated simulation -> Undo Last -> re-run -> Selective Restore -> re-run -> Restore All!
    let tx1 = opt.run_isolated_simulation().unwrap();
    assert_eq!(tx1, 1);
    let sb = opt.sim_sandbox.as_mut().unwrap();
    sb.verify_journal().unwrap();
    assert_eq!(sb.history[0].state, TransactionState::Committed);
    assert!(sb.restore_selected(tx1).is_err());
    assert_eq!(sb.history[0].state, TransactionState::Committed);
    assert_eq!(sb.undo_last().unwrap(), 1);
    assert_eq!(sb.history[0].state, TransactionState::RolledBack);

    let tx2 = opt.run_isolated_simulation().unwrap();
    assert_eq!(tx2, 2);
    let sb = opt.sim_sandbox.as_mut().unwrap();
    sb.selected_restore_resources
        .entry(tx2)
        .or_default()
        .insert("visual.animation".into());
    sb.restore_selected(tx2).unwrap();
    assert_eq!(sb.history[1].state, TransactionState::RolledBack);

    let tx3 = opt.run_isolated_simulation().unwrap();
    assert_eq!(tx3, 3);
    let sb = opt.sim_sandbox.as_mut().unwrap();
    assert!(sb.restore_all_emergency().is_err());
    sb.selected_restore_resources
        .entry(tx3)
        .or_default()
        .insert("visual.animation".into());
    assert!(sb.review_all().is_err());
    sb.selected_restore_resources.clear();
    sb.review_all().unwrap();
    assert_eq!(sb.restore_all_emergency().unwrap(), 1);
    assert_eq!(sb.history[2].state, TransactionState::RolledBack);

    drop(app);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn phase4a_headless_render_matrix_1280x800_and_2560x1440_en_and_ar() {
    use pc_detective_x::ui::{
        configure_workstation_theme_and_fonts,
        screens_optimizer::{
            render_optimizer_screen, render_optimizer_sidebar, render_recovery_screen,
            render_recovery_sidebar, OptimizerUiState,
        },
    };

    let ctx = Context::default();
    configure_workstation_theme_and_fonts(&ctx);

    let (dir, _store) = temp_store("render_matrix");
    let mut state = OptimizerUiState::new_with_data_dir(dir.join("profiles"));
    state.disable_auto_scan_for_test = true;
    state.apply_scan_result(sample_scan(), "2026-11-26T12:50:00Z".into());
    state.host_recovery_status = Some(sample_host_recovery());
    state.selections.insert("visual.animation".into(), true);
    let _ = state.run_isolated_simulation().unwrap();

    for (w, h) in [(1280.0f32, 800.0f32), (2560.0f32, 1440.0f32)] {
        for lang in [Language::English, Language::Arabic] {
            for view in OptimizerSubView::ALL {
                state.sub_view = view;
                let input = RawInput {
                    screen_rect: Some(Rect::from_min_size(egui::pos2(0.0, 0.0), Vec2::new(w, h))),
                    ..Default::default()
                };
                let out = ctx.run(input, |ctx| {
                    let side = if lang == Language::Arabic {
                        egui::SidePanel::right("opt_side_test").default_width(240.0)
                    } else {
                        egui::SidePanel::left("opt_side_test").default_width(240.0)
                    };
                    side.show(ctx, |ui| {
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            render_optimizer_sidebar(ui, &mut state, lang, false, 210.0);
                        });
                    });
                    egui::CentralPanel::default().show(ctx, |ui| {
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            render_optimizer_screen(ui, &mut state, lang);
                        });
                    });
                });
                assert!(
                    !out.shapes.is_empty(),
                    "expected painted shapes for {view:?} {lang:?} {w}x{h}"
                );
            }

            // Recovery area render check
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(egui::pos2(0.0, 0.0), Vec2::new(w, h))),
                ..Default::default()
            };
            let out = ctx.run(input, |ctx| {
                let side = if lang == Language::Arabic {
                    egui::SidePanel::right("rec_side_test").default_width(240.0)
                } else {
                    egui::SidePanel::left("rec_side_test").default_width(240.0)
                };
                side.show(ctx, |ui| {
                    render_recovery_sidebar(ui, &mut state, lang, false, 210.0);
                });
                egui::CentralPanel::default().show(ctx, |ui| {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        render_recovery_screen(ui, &mut state, lang);
                    });
                });
            });
            assert!(
                !out.shapes.is_empty(),
                "expected painted shapes for Recovery {lang:?} {w}x{h}"
            );
        }
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn phase5b_support_badges_value_formatting_and_recovery_selection_guards() {
    use pc_detective_x::ui::screens_optimizer::OptimizerUiState;
    use pcdx_recovery::Value;

    // 1. Execution support badges clearly distinguish real-write canary, simulation rehearsal,
    //    read-only inspection, and protected targets in both EN and AR.
    for lang in [Language::English, Language::Arabic] {
        let (vis_lbl, vis_tone) =
            execution_support_badge("visual.animation", Class::Eligible, lang);
        assert_eq!(vis_tone, SeverityTone::Ok);
        assert!(!vis_lbl.is_empty());
        assert!(is_simulation_rehearsal_supported("visual.animation"));

        for sim_id in [
            "power.balanced",
            "power.performance",
            "reg.gamedvr-enabled",
            "reg.appcaptureenabled",
            "task.dmclient",
            "task.dmclientonscenariodownload",
        ] {
            let (lbl, tone) = execution_support_badge(sim_id, Class::Conditional, lang);
            assert_eq!(tone, SeverityTone::Info, "expected Info badge for {sim_id}");
            assert!(!lbl.is_empty());
            assert!(is_simulation_rehearsal_supported(sim_id));
        }

        let (ro_lbl, ro_tone) = execution_support_badge("svc.sysmain", Class::Conditional, lang);
        assert_eq!(ro_tone, SeverityTone::Neutral);
        assert!(!ro_lbl.is_empty());
        assert!(!is_simulation_rehearsal_supported("svc.sysmain"));
        assert_eq!(
            execution_support_badge("svc.spooler", Class::Conditional, lang).1,
            SeverityTone::Info
        );

        let (prot_lbl, prot_tone) =
            execution_support_badge("svc.windefend", Class::Protected, lang);
        assert_eq!(prot_tone, SeverityTone::Critical);
        assert!(!prot_lbl.is_empty());

        // 2. Recovery value formatting distinguishes Absent from DWORD 0 and unsigned max DWORD.
        let absent = format_recovery_value(&None, lang);
        let zero = format_recovery_value(&Some(Value::Integer(0)), lang);
        let max_dword = format_recovery_value(&Some(Value::Integer(4_294_967_295)), lang);
        assert_ne!(absent, zero);
        assert_eq!(zero, "DWORD 0");
        assert_eq!(max_dword, "DWORD 4294967295");
        assert_ne!(
            format_recovery_value(&Some(Value::Bool(true)), lang),
            format_recovery_value(&Some(Value::Bool(false)), lang)
        );
        assert_eq!(
            format_recovery_value(&Some(Value::Text("custom-guid".into())), lang),
            "custom-guid"
        );

        // 3. All TransactionState variants have non-empty bilingual labels, with RollingBack highlighted.
        for state in [
            TransactionState::Prepared,
            TransactionState::Applying,
            TransactionState::Committed,
            TransactionState::RollingBack,
            TransactionState::RolledBack,
        ] {
            let (lbl, tone) = transaction_state_label(state, lang);
            assert!(!lbl.is_empty());
            if state == TransactionState::RollingBack {
                assert_eq!(tone, SeverityTone::Warn);
            }
        }
    }

    // 3b. Bilingual error splitter prevents unshaped Arabic in English mode and mixed English in Arabic mode.
    let mixed =
        "Administrator privileges are required. / تتطلب قراءة قائمة نقاط الاستعادة صلاحيات المسؤول.";
    assert_eq!(
        localized_bilingual_text(mixed, Language::English),
        "Administrator privileges are required."
    );
    assert_eq!(
        localized_bilingual_text(mixed, Language::Arabic),
        "تتطلب قراءة قائمة نقاط الاستعادة صلاحيات المسؤول."
    );
    assert_eq!(
        localized_bilingual_text("Plain ASCII / path", Language::English),
        "Plain ASCII / path"
    );

    // 4. Recovery GUI selection semantics: empty/unknown/mismatched selections NEVER trigger Restore All,
    //    and pending Restore All confirmation is invalidated on undo, selective restore, or new simulation.
    let (dir, store) = temp_store("phase5b-recovery-guards");
    let mut ui = OptimizerUiState::new_with_data_dir(dir.clone());
    ui.apply_scan_result(sample_scan(), "2026-11-27T17:00:00Z".into());
    ui.selections.insert("visual.animation".into(), true);
    let tx1 = ui.run_isolated_simulation().unwrap();

    {
        let sb = ui.sim_sandbox.as_mut().unwrap();
        // Empty selection fails closed without restoring anything
        assert!(sb.restore_selected(tx1).is_err());
        assert_eq!(sb.history[0].state, TransactionState::Committed);

        // Unknown transaction IDs (0 and 999) fail closed
        assert!(sb.restore_selected(0).is_err());
        assert!(sb.restore_selected(999).is_err());

        // Mismatched resource ID not belonging to tx1 fails closed
        sb.selected_restore_resources
            .entry(tx1)
            .or_default()
            .insert("power.active-scheme".into());
        assert!(sb.restore_selected(tx1).is_err());
        assert_eq!(sb.history[0].state, TransactionState::Committed);
        sb.selected_restore_resources.clear();

        // Reviewing Restore All sets pending_all, which is invalidated if undo_last runs
        sb.review_all().unwrap();
        assert!(sb.has_pending_restore_all());
        assert_eq!(sb.undo_last().unwrap(), tx1);
        assert!(!sb.has_pending_restore_all());
        assert!(sb.restore_all_emergency().is_err());

        // Attempting restore_selected on already RolledBack tx fails closed
        sb.selected_restore_resources
            .entry(tx1)
            .or_default()
            .insert("visual.animation".into());
        assert!(sb.restore_selected(tx1).is_err());
        sb.selected_restore_resources.clear();
    }

    // Recording a new simulation invalidates any pending Restore All scope
    let tx2 = ui.run_isolated_simulation().unwrap();
    {
        let sb = ui.sim_sandbox.as_mut().unwrap();
        sb.review_all().unwrap();
        assert!(sb.has_pending_restore_all());
        sb.selected_restore_resources
            .entry(tx2)
            .or_default()
            .insert("visual.animation".into());
        sb.restore_selected(tx2).unwrap();
        assert!(!sb.has_pending_restore_all());
        assert_eq!(sb.history[1].state, TransactionState::RolledBack);
    }

    drop(ui);
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn phase5b_headless_render_matrix_1366_1920_2560_recovery_states_en_and_ar() {
    use pc_detective_x::ui::{
        configure_workstation_theme_and_fonts,
        screens_optimizer::{
            render_optimizer_screen, render_optimizer_sidebar, render_recovery_screen,
            render_recovery_sidebar, OptimizerUiState,
        },
    };
    use pcdx_optimizer::adapters::power_scheme::{BALANCED, PERFORMANCE};

    let ctx = Context::default();
    configure_workstation_theme_and_fonts(&ctx);

    let (dir, _store) = temp_store("phase5b-render-matrix");
    let mut state = OptimizerUiState::new_with_data_dir(dir.join("profiles"));
    state.disable_auto_scan_for_test = true;
    state.host_recovery_status = Some(sample_host_recovery());

    // Pass A: Force a real TransactionState::RollingBack pending-recovery state via missing OEM scheme
    let mut scan = sample_scan();
    let original = scan["power"].rows[0].key.clone();
    scan.get_mut("power").unwrap().rows.extend([
        r(BALANCED, "", Some(false)),
        r(PERFORMANCE, "", Some(false)),
    ]);
    state.apply_scan_result(scan.clone(), "2026-11-27T17:00:00Z".into());
    state.selections.insert("power.balanced".into(), true);
    let _tx = state.run_isolated_simulation().unwrap();

    let mut missing_oem = scan.clone();
    missing_oem.get_mut("power").unwrap().rows =
        vec![r(PERFORMANCE, "", Some(false)), r(BALANCED, "", Some(true))];
    state.apply_scan_result(missing_oem, "2026-11-27T17:01:00Z".into());
    let _ = state.sim_sandbox.as_mut().unwrap().undo_last();
    assert_eq!(
        state.sim_sandbox.as_ref().unwrap().history[0].state,
        TransactionState::RollingBack
    );

    let viewports = [
        (1366.0f32, 768.0f32),
        (1920.0f32, 1080.0f32),
        (2560.0f32, 1440.0f32),
    ];
    for (w, h) in viewports {
        for lang in [Language::English, Language::Arabic] {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(egui::pos2(0.0, 0.0), Vec2::new(w, h))),
                ..Default::default()
            };
            let out = ctx.run(input, |ctx| {
                let side = if lang == Language::Arabic {
                    egui::SidePanel::right("rec_p5b_rb").default_width(240.0)
                } else {
                    egui::SidePanel::left("rec_p5b_rb").default_width(240.0)
                };
                side.show(ctx, |ui| {
                    render_recovery_sidebar(ui, &mut state, lang, false, 210.0);
                });
                egui::CentralPanel::default().show(ctx, |ui| {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        render_recovery_screen(ui, &mut state, lang);
                    });
                });
            });
            assert!(
                !out.shapes.is_empty(),
                "expected painted shapes for RollingBack Recovery {lang:?} {w}x{h}"
            );
        }
    }

    // Pass B: Restore OEM scheme, complete retry, run visual.animation simulation, open pending_all dialog
    let mut oem_back = scan;
    oem_back.get_mut("power").unwrap().rows = vec![
        r(PERFORMANCE, "", Some(false)),
        r(BALANCED, "", Some(true)),
        r(&original, "", Some(false)),
    ];
    state.apply_scan_result(oem_back, "2026-11-27T17:02:00Z".into());
    state.sim_sandbox.as_mut().unwrap().undo_last().unwrap();
    state.selections.clear();
    state.selections.insert("visual.animation".into(), true);
    let _tx2 = state.run_isolated_simulation().unwrap();
    state.sim_sandbox.as_mut().unwrap().review_all().unwrap();
    assert!(state
        .sim_sandbox
        .as_ref()
        .unwrap()
        .has_pending_restore_all());

    for (w, h) in viewports {
        for lang in [Language::English, Language::Arabic] {
            for view in [OptimizerSubView::Tweaks, OptimizerSubView::Review] {
                state.sub_view = view;
                let input = RawInput {
                    screen_rect: Some(Rect::from_min_size(egui::pos2(0.0, 0.0), Vec2::new(w, h))),
                    ..Default::default()
                };
                let out = ctx.run(input, |ctx| {
                    let side = if lang == Language::Arabic {
                        egui::SidePanel::right("opt_p5b_test").default_width(240.0)
                    } else {
                        egui::SidePanel::left("opt_p5b_test").default_width(240.0)
                    };
                    side.show(ctx, |ui| {
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            render_optimizer_sidebar(ui, &mut state, lang, false, 210.0);
                        });
                    });
                    egui::CentralPanel::default().show(ctx, |ui| {
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            render_optimizer_screen(ui, &mut state, lang);
                        });
                    });
                });
                assert!(
                    !out.shapes.is_empty(),
                    "expected painted shapes for {view:?} {lang:?} {w}x{h}"
                );
            }

            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(egui::pos2(0.0, 0.0), Vec2::new(w, h))),
                ..Default::default()
            };
            let out = ctx.run(input, |ctx| {
                let side = if lang == Language::Arabic {
                    egui::SidePanel::right("rec_p5b_all").default_width(240.0)
                } else {
                    egui::SidePanel::left("rec_p5b_all").default_width(240.0)
                };
                side.show(ctx, |ui| {
                    render_recovery_sidebar(ui, &mut state, lang, false, 210.0);
                });
                egui::CentralPanel::default().show(ctx, |ui| {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        render_recovery_screen(ui, &mut state, lang);
                    });
                });
            });
            assert!(
                !out.shapes.is_empty(),
                "expected painted shapes for pending_all Recovery {lang:?} {w}x{h}"
            );
        }
    }

    let _ = std::fs::remove_dir_all(dir);
}
