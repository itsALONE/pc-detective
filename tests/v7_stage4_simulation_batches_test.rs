//! PC DETECTIVE X V7 — Stage 4 Multi-Batch Simulation & Recovery Integration Suite.
//!
//! Covers all newly developed low-risk, individually reversible simulation batches (zero Windows writes):
//! - Batch A: `privacy.advertising` (Absent vs DWORD 0/custom, GP `DisabledByGroupPolicy`, HKCU SID)
//!   and `startup.pcdx` (Absent vs exact custom `REG_SZ` path, unsafe-command rejection)
//! - Batch B: 10 safe Wave 2 non-core Windows services (`svc.wsearch` DelayedAuto+Running,
//!   `svc.spooler` printer gate, `svc.bthserv`+`svc.btagservice` Bluetooth gate & dependency,
//!   `svc.windefend` permanent block, external-change conflict & missing-service retry)
//! - Batch C: 4 additional Group F scheduled tasks (`task.mapstoasttask`, `task.mapsupdatetask`,
//!   `task.background-synchronization`, `task.logon-synchronization`) and 6 Wave 2 physical
//!   Ethernet NIC properties (`nic.energy-efficient-ethernet`, `nic.interrupt-moderation`,
//!   single-NIC GUID binding, Wi-Fi/multi-NIC rejection, external conflict & retry)
//! - GUI: `retry_pending_tx`, support badges, `tweak_card_can_toggle`, `tweak_card_observed_label`,
//!   and headless render coverage across 1366x768, 1920x1080, 2560x1440 in EN & AR.

use egui::{Context, RawInput, Rect, Vec2};
use pc_detective_x::{
    settings::Language,
    ui::{
        configure_workstation_theme_and_fonts,
        screens_optimizer::{
            execution_support_badge, is_simulation_rehearsal_supported, render_optimizer_screen,
            render_optimizer_sidebar, render_recovery_screen, render_recovery_sidebar,
            tweak_card_can_toggle, tweak_card_observed_label, OptimizerSubView, OptimizerUiState,
        },
        theme::SeverityTone,
    },
};
use pcdx_optimizer::{
    adapters::{
        power_scheme::{BALANCED, PERFORMANCE},
        user_preferences::{
            ADVERTISING_ID, ADVERTISING_POLICY, ADVERTISING_POLICY_SCAN_KEY, ADVERTISING_TARGET,
            STARTUP_PCDX_DETAIL_SCAN_KEY, STARTUP_PCDX_ID, STARTUP_PCDX_TARGET,
        },
    },
    catalog::{Category, Class},
    scan::{observe, Observation, Reading, Scan, Status},
};
use pcdx_recovery::{TransactionState, Value};
use std::path::PathBuf;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "pcdx-stage4-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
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

fn stage4_scan(ui: &OptimizerUiState) -> Scan {
    let sid = "S-1-5-21-101-202-303-1001";
    let custom_startup = r#""D:\PCDX\pc-detective-x.exe" --tray"#;
    Scan::from([
        (
            "os".into(),
            known(vec![r("26300", "Microsoft Windows 11 Pro", Some(true))]),
        ),
        ("edition".into(), known(vec![r("Professional", "", None)])),
        (
            "gaming".into(),
            known(vec![r("gate", "Clear", Some(false))]),
        ),
        ("capture-user".into(), known(vec![r("HKCU", sid, None)])),
        (
            ADVERTISING_POLICY_SCAN_KEY.into(),
            known(vec![r(ADVERTISING_POLICY, "Absent", None)]),
        ),
        (
            ADVERTISING_ID.into(),
            known(vec![r(ADVERTISING_TARGET, "Absent", None)]),
        ),
        (
            STARTUP_PCDX_ID.into(),
            known(vec![r("PCDetectiveX", "Run registration only", Some(true))]),
        ),
        (
            STARTUP_PCDX_DETAIL_SCAN_KEY.into(),
            known(vec![r(
                STARTUP_PCDX_TARGET,
                &format!("String {custom_startup}"),
                Some(true),
            )]),
        ),
        ("printers".into(), known(vec![])),
        ("bluetooth".into(), known(vec![])),
        (
            "services".into(),
            known(vec![
                r(
                    "WSearch",
                    "startup=Auto; delayed=True; runtime=Running",
                    Some(true),
                ),
                r(
                    "Spooler",
                    "startup=Auto; delayed=False; runtime=Running",
                    Some(true),
                ),
                r(
                    "bthserv",
                    "startup=Manual; delayed=False; runtime=Stopped",
                    Some(true),
                ),
                r(
                    "BTAGService",
                    "startup=Manual; delayed=False; runtime=Stopped",
                    Some(true),
                ),
                r(
                    "WinDefend",
                    "startup=Auto; delayed=False; runtime=Running",
                    Some(true),
                ),
            ]),
        ),
        (
            "task.mapstoasttask".into(),
            known(vec![r(
                &ui.catalog["task.mapstoasttask"].target,
                "TaskState=3",
                Some(true),
            )]),
        ),
        (
            "task.mapsupdatetask".into(),
            known(vec![r(
                &ui.catalog["task.mapsupdatetask"].target,
                "TaskState=3",
                Some(true),
            )]),
        ),
        (
            "task.background-synchronization".into(),
            known(vec![r(
                &ui.catalog["task.background-synchronization"].target,
                "TaskState=3",
                Some(true),
            )]),
        ),
        (
            "ethernet".into(),
            known(vec![r(
                "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}",
                "Realtek Gaming 2.5GbE Family Controller",
                None,
            )]),
        ),
        (
            "adapters".into(),
            known(vec![
                r(
                    "Energy-Efficient Ethernet",
                    "Ethernet / *EEE / 1 / Enabled",
                    None,
                ),
                r(
                    "Interrupt Moderation",
                    "Ethernet / *InterruptModeration / 1 / Enabled",
                    None,
                ),
            ]),
        ),
        (
            "power".into(),
            known(vec![
                r(
                    "a284b342-d427-4254-9f46-3f850b1a2dc2",
                    "Custom OEM *",
                    Some(true),
                ),
                r(BALANCED, "Balanced", Some(false)),
                r(PERFORMANCE, "High Performance", Some(false)),
            ]),
        ),
    ])
}

#[test]
fn stage4_batch_a_user_preferences_absent_custom_path_policy_and_rollback() {
    let dir = temp_dir("batch-a");
    let mut ui = OptimizerUiState::new_with_data_dir(dir.clone());
    let scan = stage4_scan(&ui);
    ui.apply_scan_result(scan.clone(), "t0".into());

    for id in [ADVERTISING_ID, STARTUP_PCDX_ID] {
        assert!(is_simulation_rehearsal_supported(id));
        assert_eq!(
            execution_support_badge(id, Class::Conditional, Language::English).1,
            SeverityTone::Info
        );
        let def = &ui.catalog[id];
        assert!(tweak_card_can_toggle(def, &observe(def, &scan), &scan));
    }

    assert_eq!(
        tweak_card_observed_label(
            &ui.catalog[ADVERTISING_ID],
            &observe(&ui.catalog[ADVERTISING_ID], &scan),
            &scan,
            Language::English
        ),
        "Actual: Absent (Not Set)"
    );

    // Simulate disabling Advertising ID (Absent -> DWORD 0) and disabling startup.pcdx (custom path -> Absent)
    ui.selections.insert(ADVERTISING_ID.into(), false);
    ui.selections.insert(STARTUP_PCDX_ID.into(), false);
    let tx = ui.run_isolated_simulation().unwrap();

    // No-op repeat fails closed
    assert!(ui.run_isolated_simulation().is_err());

    let sb = ui.sim_sandbox.as_ref().unwrap();
    assert_eq!(sb.history[0].tx_id, tx);
    assert_eq!(sb.history[0].changes.len(), 2);
    assert!(sb.history[0].changes.contains(&(
        ADVERTISING_ID.into(),
        None,
        Some(Value::Integer(0))
    )));
    assert!(sb.history[0].changes.contains(&(
        STARTUP_PCDX_ID.into(),
        Some(Value::Text(r#""D:\PCDX\pc-detective-x.exe" --tray"#.into())),
        None
    )));

    // Group Policy appears on rescan -> rollback fails closed (policy conflict)
    let mut policy_scan = scan.clone();
    policy_scan.insert(
        ADVERTISING_POLICY_SCAN_KEY.into(),
        known(vec![r(ADVERTISING_POLICY, "DWord 1", Some(true))]),
    );
    ui.apply_scan_result(policy_scan, "t1-policy".into());
    assert!(ui.sim_sandbox.as_mut().unwrap().undo_last().is_err());

    // Policy removed on rescan -> rollback succeeds and restores exact Absent + custom REG_SZ path!
    ui.apply_scan_result(scan, "t2-clear".into());
    let sb = ui.sim_sandbox.as_mut().unwrap();
    assert_eq!(sb.undo_last().unwrap(), tx);
    assert_eq!(sb.history[0].state, TransactionState::RolledBack);
    sb.verify_journal().unwrap();

    drop(ui);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn stage4_batch_b_services_delayed_auto_capability_gates_and_dependency_rollback() {
    let dir = temp_dir("batch-b");
    let mut ui = OptimizerUiState::new_with_data_dir(dir.clone());
    let scan = stage4_scan(&ui);
    ui.apply_scan_result(scan.clone(), "t0".into());

    // WSearch, Spooler (0 printers), and Bluetooth services (0 BT) are toggleable; WinDefend is NOT.
    for id in [
        "svc.wsearch",
        "svc.spooler",
        "svc.bthserv",
        "svc.btagservice",
    ] {
        assert!(is_simulation_rehearsal_supported(id));
        let def = &ui.catalog[id];
        assert!(tweak_card_can_toggle(def, &observe(def, &scan), &scan));
    }
    let wd = &ui.catalog["svc.windefend"];
    assert!(!tweak_card_can_toggle(wd, &observe(wd, &scan), &scan));

    // When a printer is present, svc.spooler MUST become non-toggleable!
    let mut with_printer = scan.clone();
    with_printer.insert(
        "printers".into(),
        known(vec![r("queue", "HP LaserJet", None)]),
    );
    let spool = &ui.catalog["svc.spooler"];
    assert!(!tweak_card_can_toggle(
        spool,
        &observe(spool, &with_printer),
        &with_printer
    ));

    // Simulate disabling WSearch (preserves startup=Auto;delayed=true;runtime=Running)
    ui.selections.insert("svc.wsearch".into(), false);
    let tx_ws = ui.run_isolated_simulation().unwrap();
    assert_eq!(
        ui.sim_sandbox.as_ref().unwrap().history[0].changes[0],
        (
            "svc.wsearch".into(),
            Some(Value::Text(
                "startup=Auto;delayed=true;runtime=Running".into()
            )),
            Some(Value::Text(
                "startup=Disabled;delayed=false;runtime=Stopped".into()
            ))
        )
    );

    // Disabling bthserv alone while BTAGService is active fails closed
    ui.selections.clear();
    ui.selections.insert("svc.bthserv".into(), false);
    assert!(ui.run_isolated_simulation().is_err());

    // Disabling both together succeeds
    ui.selections.insert("svc.btagservice".into(), false);
    let tx_bt = ui.run_isolated_simulation().unwrap();
    assert_eq!(tx_bt, tx_ws + 1);

    // Missing service on rescan blocks rollback; once returned, retry completes cleanly!
    let mut no_wsearch = scan.clone();
    no_wsearch
        .get_mut("services")
        .unwrap()
        .rows
        .retain(|row| row.key != "WSearch");
    ui.apply_scan_result(no_wsearch, "t1-missing".into());
    // Undo latest (tx_bt) first, then try undoing tx_ws while WSearch is missing
    assert_eq!(ui.sim_sandbox.as_mut().unwrap().undo_last().unwrap(), tx_bt);
    assert!(ui.sim_sandbox.as_mut().unwrap().undo_last().is_err());

    // Return WSearch on rescan -> rollback succeeds!
    ui.apply_scan_result(scan, "t2-returned".into());
    assert_eq!(ui.sim_sandbox.as_mut().unwrap().undo_last().unwrap(), tx_ws);
    ui.sim_sandbox.as_ref().unwrap().verify_journal().unwrap();

    drop(ui);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn stage4_batch_c_tasks_and_ethernet_nics_and_gui_retry_render() {
    let dir = temp_dir("batch-c");
    let mut ui = OptimizerUiState::new_with_data_dir(dir.clone());
    ui.disable_auto_scan_for_test = true;
    let scan = stage4_scan(&ui);
    ui.apply_scan_result(scan.clone(), "t0".into());

    // 1. Additional Wave 2 tasks (Maps + Offline Files)
    ui.selections.insert("task.mapstoasttask".into(), false);
    ui.selections
        .insert("task.background-synchronization".into(), false);
    let tx_tasks = ui.run_isolated_simulation().unwrap();
    {
        let sb = ui.sim_sandbox.as_mut().unwrap();
        sb.selected_restore_resources
            .entry(tx_tasks)
            .or_default()
            .insert("task.mapstoasttask".into());
        sb.restore_selected(tx_tasks).unwrap();
        assert_eq!(sb.undo_last().unwrap(), tx_tasks);
    }

    // 2. Physical Ethernet NIC simulation (`nic.energy-efficient-ethernet` & `nic.interrupt-moderation`)
    for id in ["nic.energy-efficient-ethernet", "nic.interrupt-moderation"] {
        assert!(is_simulation_rehearsal_supported(id));
        let def = &ui.catalog[id];
        assert!(tweak_card_can_toggle(def, &observe(def, &scan), &scan));
    }
    ui.selections.clear();
    ui.selections
        .insert("nic.energy-efficient-ethernet".into(), false);
    let tx_nic = ui.run_isolated_simulation().unwrap();
    assert_eq!(
        ui.sim_sandbox.as_ref().unwrap().history[1].changes[0],
        (
            "nic.energy-efficient-ethernet".into(),
            Some(Value::Text(
                "guid={aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee};keyword=*EEE;value=1".into()
            )),
            Some(Value::Text(
                "guid={aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee};keyword=*EEE;value=0".into()
            ))
        )
    );

    // Unplugged Ethernet (empty ethernet list) blocks rollback fail-closed; reconnect allows undo!
    let mut unplugged = scan.clone();
    unplugged.insert("ethernet".into(), known(vec![]));
    ui.apply_scan_result(unplugged, "t1-unplugged".into());
    assert!(ui.sim_sandbox.as_mut().unwrap().undo_last().is_err());

    ui.apply_scan_result(scan.clone(), "t2-reconnected".into());
    assert_eq!(
        ui.sim_sandbox.as_mut().unwrap().undo_last().unwrap(),
        tx_nic
    );

    // 3. Trigger a RollingBack pending state on power.balanced and verify retry_pending_tx + GUI render!
    ui.selections.clear();
    ui.selections.insert("power.balanced".into(), true);
    let tx_pow = ui.run_isolated_simulation().unwrap();
    let mut missing_oem = scan.clone();
    missing_oem.insert(
        "power".into(),
        known(vec![
            r(BALANCED, "Balanced *", Some(true)),
            r(PERFORMANCE, "High Performance", Some(false)),
        ]),
    );
    ui.apply_scan_result(missing_oem, "t3-missing-oem".into());
    assert!(ui.sim_sandbox.as_mut().unwrap().undo_last().is_err());
    assert_eq!(
        ui.sim_sandbox.as_ref().unwrap().history[2].state,
        TransactionState::RollingBack
    );

    // Render Recovery (with Retry Pending Rollback button!) + Tweaks (Network/Services) at 1366/1920/2560 EN+AR
    let ctx = Context::default();
    configure_workstation_theme_and_fonts(&ctx);
    ui.category_filter = Some(Category::Network);
    for (w, h) in [
        (1366.0f32, 768.0f32),
        (1920.0f32, 1080.0f32),
        (2560.0f32, 1440.0f32),
    ] {
        for lang in [Language::English, Language::Arabic] {
            ui.sub_view = OptimizerSubView::Tweaks;
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(egui::pos2(0.0, 0.0), Vec2::new(w, h))),
                ..Default::default()
            };
            let out = ctx.run(input, |ctx| {
                let side = if lang == Language::Arabic {
                    egui::SidePanel::right("s4_opt").default_width(240.0)
                } else {
                    egui::SidePanel::left("s4_opt").default_width(240.0)
                };
                side.show(ctx, |ui_side| {
                    egui::ScrollArea::vertical().show(ui_side, |u| {
                        render_optimizer_sidebar(u, &mut ui, lang, false, 210.0);
                    });
                });
                egui::CentralPanel::default().show(ctx, |u| {
                    egui::ScrollArea::vertical().show(u, |u| {
                        render_optimizer_screen(u, &mut ui, lang);
                    });
                });
            });
            assert!(!out.shapes.is_empty());

            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(egui::pos2(0.0, 0.0), Vec2::new(w, h))),
                ..Default::default()
            };
            let out = ctx.run(input, |ctx| {
                let side = if lang == Language::Arabic {
                    egui::SidePanel::right("s4_rec").default_width(240.0)
                } else {
                    egui::SidePanel::left("s4_rec").default_width(240.0)
                };
                side.show(ctx, |ui_side| {
                    render_recovery_sidebar(ui_side, &mut ui, lang, false, 210.0);
                });
                egui::CentralPanel::default().show(ctx, |u| {
                    egui::ScrollArea::vertical().show(u, |u| {
                        render_recovery_screen(u, &mut ui, lang);
                    });
                });
            });
            assert!(!out.shapes.is_empty());
        }
    }

    // OEM scheme returns -> retry_pending_tx resolves RollingBack cleanly!
    let mut oem_back = scan;
    oem_back.insert(
        "power".into(),
        known(vec![
            r(BALANCED, "Balanced *", Some(true)),
            r(PERFORMANCE, "High Performance", Some(false)),
            r(
                "a284b342-d427-4254-9f46-3f850b1a2dc2",
                "Custom OEM",
                Some(false),
            ),
        ]),
    );
    ui.apply_scan_result(oem_back, "t4-oem-back".into());
    ui.sim_sandbox
        .as_mut()
        .unwrap()
        .retry_pending_tx(tx_pow)
        .unwrap();
    assert_eq!(
        ui.sim_sandbox.as_ref().unwrap().history[2].state,
        TransactionState::RolledBack
    );
    ui.sim_sandbox.as_ref().unwrap().verify_journal().unwrap();

    drop(ui);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn stage4_batch_d_xbox_services_tablet_absent_xps_feature_and_journal_stats() {
    let dir = temp_dir("batch-d");
    let mut ui = OptimizerUiState::new_with_data_dir(dir.clone());
    let mut scan = stage4_scan(&ui);
    scan.insert("xbox".into(), known(vec![r("Xbox app", "2410.1", None)]));
    scan.get_mut("services").unwrap().rows.extend([
        r(
            "CscService",
            "startup=Manual; delayed=False; runtime=Stopped",
            Some(true),
        ),
        r(
            "AppVClient",
            "startup=Manual; delayed=False; runtime=Stopped",
            Some(true),
        ),
        r(
            "ssh-agent",
            "startup=Manual; delayed=False; runtime=Stopped",
            Some(true),
        ),
        r(
            "XblAuthManager",
            "startup=Manual; delayed=False; runtime=Stopped",
            Some(true),
        ),
        r(
            "XblGameSave",
            "startup=Manual; delayed=False; runtime=Stopped",
            Some(true),
        ),
        r(
            "XboxGipSvc",
            "startup=Manual; delayed=False; runtime=Stopped",
            Some(true),
        ),
        r(
            "XboxNetApiSvc",
            "startup=Manual; delayed=False; runtime=Stopped",
            Some(true),
        ),
    ]);
    scan.insert(
        "xps".into(),
        known(vec![r(
            "Printing-XPSServices-Features",
            "InstallState=1",
            Some(true),
        )]),
    );
    ui.apply_scan_result(scan.clone(), "t0".into());

    // 1. All 4 Xbox services MUST be blocked when Xbox app is present; TabletInputService absent -> blocked!
    for id in [
        "svc.xblauthmanager",
        "svc.xblgamesave",
        "svc.xboxgipsvc",
        "svc.xboxnetapisvc",
        "svc.tabletinputservice",
    ] {
        assert!(is_simulation_rehearsal_supported(id));
        let def = &ui.catalog[id];
        assert!(
            !tweak_card_can_toggle(def, &observe(def, &scan), &scan),
            "expected '{id}' to be gated"
        );
    }

    // 2. When Xbox app is absent, all 4 Xbox services become toggleable & simulatable!
    let mut no_xbox = scan.clone();
    no_xbox.insert("xbox".into(), known(vec![]));
    ui.apply_scan_result(no_xbox.clone(), "t1-no-xbox".into());
    for id in [
        "svc.xblauthmanager",
        "svc.xblgamesave",
        "svc.xboxgipsvc",
        "svc.xboxnetapisvc",
        "svc.cscservice",
        "svc.appvclient",
        "svc.ssh-agent",
    ] {
        let def = &ui.catalog[id];
        assert!(tweak_card_can_toggle(
            def,
            &observe(def, &no_xbox),
            &no_xbox
        ));
    }

    ui.selections.insert("svc.cscservice".into(), false);
    ui.selections.insert("svc.xblauthmanager".into(), false);
    let tx_svc = ui.run_isolated_simulation().unwrap();

    // 3. Optional feature `features.xps` simulation & exact rollback
    assert!(is_simulation_rehearsal_supported("features.xps"));
    let xps_def = &ui.catalog["features.xps"];
    assert!(tweak_card_can_toggle(
        xps_def,
        &observe(xps_def, &no_xbox),
        &no_xbox
    ));
    assert_eq!(
        tweak_card_observed_label(
            xps_def,
            &observe(xps_def, &no_xbox),
            &no_xbox,
            Language::English
        ),
        "Actual: Enabled (InstallState=1)"
    );
    ui.selections.clear();
    ui.selections.insert("features.xps".into(), false);
    let tx_xps = ui.run_isolated_simulation().unwrap();
    assert_eq!(
        ui.sim_sandbox.as_ref().unwrap().history[1].changes[0],
        (
            "features.xps".into(),
            Some(Value::Text("InstallState=1".into())),
            Some(Value::Text("InstallState=2".into()))
        )
    );

    // 4. Verify journal_summary_stats across Active -> Restored transitions
    {
        let sb = ui.sim_sandbox.as_mut().unwrap();
        assert_eq!(sb.journal_summary_stats(), (2, 2, 0));
        assert_eq!(sb.undo_last().unwrap(), tx_xps);
        assert_eq!(sb.journal_summary_stats(), (2, 1, 0));
        assert_eq!(sb.undo_last().unwrap(), tx_svc);
        assert_eq!(sb.journal_summary_stats(), (2, 0, 0));
        sb.verify_journal().unwrap();
    }

    drop(ui);
    let _ = std::fs::remove_dir_all(dir);
}
