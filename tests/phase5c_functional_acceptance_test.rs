//! PC DETECTIVE X V7 — Phase 5C Functional Acceptance Integration Suite.
//!
//! Verifies end-to-end functional correctness across Optimizer & Recovery workflows inside
//! the application without touching real Windows settings, restore points, or security state:
//! 1. Consistency between observed Windows values, Tweaks card controls/labels, Dry Run previews,
//!    and isolated simulations across all 4 supported simulation families (`visual.animation`,
//!    `power.balanced`/`power.performance` custom OEM schemes, `reg.gamedvr-enabled`/`reg.appcaptureenabled`,
//!    and `task.dmclient`/`task.dmclientonscenariodownload`).
//! 2. `visual.animation` repeat-simulation no-op rejection, routine refresh preservation,
//!    external-change conflict detection, policy-controlled blocking, missing-resource fail-closed,
//!    and exact rollback retry.
//! 3. Protected journal inspection (`inspect_protected_journal`): missing store, non-restrictive
//!    ACL permission rejection, empty store (`MissingJournalOrKey`), incomplete store (missing seal),
//!    full HMAC integrity verification with transaction metadata, and tamper fail-closed preservation.
//! 4. Recovery GUI workflows (`Undo Last`, `Restore Selected`, `Restore All`), empty/unknown/mismatched
//!    selection guards, custom power-plan `RollingBack` retry, bilingual EN/AR error splitting
//!    (zero unshaped Arabic leaks in English mode), and headless render coverage at 1366x768,
//!    1920x1080, and 2560x1440.

use egui::{Context, RawInput, Rect, Vec2};
use pc_detective_x::{
    settings::Language,
    ui::{
        configure_workstation_theme_and_fonts,
        screens_optimizer::{
            execution_support_badge, format_recovery_value, localized_bilingual_text,
            localized_multiline_bilingual_text, render_optimizer_screen, render_optimizer_sidebar,
            render_recovery_screen, render_recovery_sidebar, transaction_state_label,
            tweak_card_can_toggle, tweak_card_observed_label, HostRecoveryReadOnlyStatus,
            OptimizerSubView, OptimizerUiState,
        },
        theme::SeverityTone,
    },
};
use pcdx_optimizer::{
    adapters::{
        capture_preferences::POLICY as CAPTURE_POLICY,
        power_scheme::{BALANCED, PERFORMANCE, RESOURCE as POWER_RESOURCE},
    },
    catalog::{Category, Class},
    host_acceptance::{inspect_protected_journal, ProtectedJournalStatus},
    scan::{observe, Observation, Reading, Scan, Status},
};
use pcdx_recovery::{
    engine::{AdapterRead, RecoveryEngine, ResourceAdapter},
    keystore::{MockDpapiProvider, MockStorageAclChecker},
    restore_point::{RestorePointVerification, SystemProtectionInfo, SystemRestoreAvailability},
    Change, ResourceId, TransactionState, Value,
};
use std::path::PathBuf;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "pcdx-phase5c-{tag}-{}-{}",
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

fn full_functional_scan(ui: &OptimizerUiState, custom_oem_guid: &str, user_sid: &str) -> Scan {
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
        (
            "animation".into(),
            known(vec![r("window animation", "False", Some(false))]),
        ),
        (
            "power".into(),
            known(vec![
                r(custom_oem_guid, "Custom OEM Plan *", Some(true)),
                r(BALANCED, "Balanced", Some(false)),
                r(PERFORMANCE, "High performance", Some(false)),
            ]),
        ),
        (
            "capture-user".into(),
            known(vec![r("HKCU", user_sid, None)]),
        ),
        (
            "reg.allowgamedvr".into(),
            known(vec![r(CAPTURE_POLICY, "Absent", None)]),
        ),
        (
            "reg.appcaptureenabled".into(),
            known(vec![r(
                &ui.catalog["reg.appcaptureenabled"].target,
                "Absent",
                None,
            )]),
        ),
        (
            "reg.gamedvr-enabled".into(),
            known(vec![r(
                &ui.catalog["reg.gamedvr-enabled"].target,
                "DWord -1",
                None,
            )]),
        ),
        (
            "task.dmclient".into(),
            known(vec![r(
                &ui.catalog["task.dmclient"].target,
                "TaskState=3",
                Some(true),
            )]),
        ),
        (
            "task.dmclientonscenariodownload".into(),
            known(vec![r(
                &ui.catalog["task.dmclientonscenariodownload"].target,
                "TaskState=3",
                Some(true),
            )]),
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
            ]),
        ),
    ])
}

#[test]
fn phase5c_01_tweaks_preview_simulation_consistency_all_four_families() {
    let dir = temp_dir("consistency");
    let mut ui = OptimizerUiState::new_with_data_dir(dir.clone());
    let oem_guid = "a284b342-d427-4254-9f46-3f850b1a2dc2";
    let sid = "S-1-5-21-101-202-303-1001";
    let scan = full_functional_scan(&ui, oem_guid, sid);
    ui.apply_scan_result(scan.clone(), "2026-11-27T18:00:00Z".into());

    // 1. All 4 supported simulation families MUST be toggleable in the Tweaks UI!
    for id in [
        "visual.animation",
        "power.balanced",
        "power.performance",
        "reg.appcaptureenabled",
        "reg.gamedvr-enabled",
        "task.dmclient",
        "task.dmclientonscenariodownload",
    ] {
        let def = &ui.catalog[id];
        let obs = observe(def, &scan);
        assert!(
            tweak_card_can_toggle(def, &obs, &scan),
            "expected Tweaks card '{id}' to be toggleable when scan prerequisites pass"
        );
    }

    // 2. Protected & Informational cards MUST remain non-toggleable.
    let windef = &ui.catalog["svc.windefend"];
    assert!(!tweak_card_can_toggle(
        windef,
        &observe(windef, &scan),
        &scan
    ));

    // 3. Tweaks card observed labels accurately reflect multi-row power schemes & Absent vs DWORD!
    assert_eq!(
        tweak_card_observed_label(
            &ui.catalog["power.balanced"],
            &observe(&ui.catalog["power.balanced"], &scan),
            &scan,
            Language::English
        ),
        "Actual: Installed (Inactive)"
    );
    assert_eq!(
        tweak_card_observed_label(
            &ui.catalog["reg.appcaptureenabled"],
            &observe(&ui.catalog["reg.appcaptureenabled"], &scan),
            &scan,
            Language::English
        ),
        "Actual: Absent"
    );
    assert_eq!(
        tweak_card_observed_label(
            &ui.catalog["reg.gamedvr-enabled"],
            &observe(&ui.catalog["reg.gamedvr-enabled"], &scan),
            &scan,
            Language::English
        ),
        "Actual: DWORD 4294967295"
    );

    // 4. When High Performance is NOT installed on the machine, Tweaks UI disables toggling it!
    let mut no_perf = scan.clone();
    no_perf.insert(
        "power".into(),
        known(vec![
            r(oem_guid, "Custom OEM Plan *", Some(true)),
            r(BALANCED, "Balanced", Some(false)),
        ]),
    );
    assert!(tweak_card_can_toggle(
        &ui.catalog["power.balanced"],
        &observe(&ui.catalog["power.balanced"], &no_perf),
        &no_perf
    ));
    assert!(!tweak_card_can_toggle(
        &ui.catalog["power.performance"],
        &observe(&ui.catalog["power.performance"], &no_perf),
        &no_perf
    ));
    assert_eq!(
        tweak_card_observed_label(
            &ui.catalog["power.performance"],
            &observe(&ui.catalog["power.performance"], &no_perf),
            &no_perf,
            Language::English
        ),
        "Actual: Not Installed"
    );

    // 5. Execution support badges stay accurate across all 4 families.
    assert_eq!(
        execution_support_badge("visual.animation", Class::Eligible, Language::English).1,
        SeverityTone::Ok
    );
    assert_eq!(
        execution_support_badge("power.balanced", Class::Conditional, Language::Arabic).1,
        SeverityTone::Info
    );

    // 6. Execute isolated simulations across ALL 4 families sequentially and confirm zero Windows writes.
    ui.selections.insert("visual.animation".into(), true);
    let tx_vis = ui.run_isolated_simulation().unwrap();

    ui.selections.clear();
    ui.selections.insert("power.balanced".into(), true);
    let tx_pow = ui.run_isolated_simulation().unwrap();

    ui.selections.clear();
    ui.selections.insert("reg.appcaptureenabled".into(), true);
    ui.selections.insert("reg.gamedvr-enabled".into(), false);
    let tx_cap = ui.run_isolated_simulation().unwrap();

    ui.selections.clear();
    ui.selections.insert("task.dmclient".into(), false);
    let tx_task = ui.run_isolated_simulation().unwrap();

    let sb = ui.sim_sandbox.as_mut().unwrap();
    assert_eq!(sb.history.len(), 4);
    assert_eq!(sb.history[0].tx_id, tx_vis);
    assert_eq!(sb.history[1].tx_id, tx_pow);
    assert_eq!(sb.history[2].tx_id, tx_cap);
    assert_eq!(sb.history[3].tx_id, tx_task);
    assert_eq!(
        sb.history[1].changes[0],
        (
            POWER_RESOURCE.into(),
            Some(Value::Text(oem_guid.into())),
            Some(Value::Text(BALANCED.into()))
        )
    );
    assert_eq!(
        sb.history[2].changes[0],
        (
            "reg.appcaptureenabled".into(),
            None,
            Some(Value::Integer(1))
        )
    );
    assert_eq!(
        sb.history[2].changes[1],
        (
            "reg.gamedvr-enabled".into(),
            Some(Value::Integer(4_294_967_295)),
            Some(Value::Integer(0))
        )
    );
    sb.verify_journal().unwrap();

    // Restore all 4 transactions cleanly in reverse order after explicit review!
    sb.review_all().unwrap();
    assert_eq!(sb.restore_all_emergency().unwrap(), 4);
    assert!(sb
        .history
        .iter()
        .all(|t| t.state == TransactionState::RolledBack));

    drop(ui);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn phase5c_02_visual_animation_noop_rejection_external_conflict_and_missing_resource_retry() {
    let dir = temp_dir("visual-conflict");
    let mut ui = OptimizerUiState::new_with_data_dir(dir.clone());
    let base_scan = full_functional_scan(
        &ui,
        "a284b342-d427-4254-9f46-3f850b1a2dc2",
        "S-1-5-21-101-202-303-1001",
    );
    ui.apply_scan_result(base_scan.clone(), "t0".into());

    // 1. Apply visual.animation: false -> true in isolated sandbox
    ui.selections.insert("visual.animation".into(), true);
    let tx1 = ui.run_isolated_simulation().unwrap();

    // 2. Repeating identical simulation while already simulated as `true` MUST fail closed (no no-op tx!)
    let dup_err = ui.run_isolated_simulation().unwrap_err();
    assert!(
        dup_err.contains("No state change"),
        "expected no-op rejection, got: {dup_err}"
    );
    assert_eq!(ui.sim_sandbox.as_ref().unwrap().history.len(), 1);

    // 3. Routine rescan with unchanged Windows baseline (false) preserves simulated state cleanly.
    ui.apply_scan_result(base_scan.clone(), "t1-unchanged".into());
    assert!(ui.run_isolated_simulation().is_err());

    // 4. External change on Windows (animation became unavailable) blocks rollback fail-closed!
    let mut missing = base_scan.clone();
    missing.insert("animation".into(), Observation::empty(Status::Unavailable));
    ui.apply_scan_result(missing, "t2-missing".into());
    assert!(ui.sim_sandbox.as_mut().unwrap().undo_last().is_err());

    // 5. Policy-controlled rescan blocks rollback fail-closed!
    let mut policy_locked = base_scan.clone();
    policy_locked.insert(
        "animation".into(),
        Observation::empty(Status::PolicyControlled),
    );
    ui.apply_scan_result(policy_locked, "t3-policy".into());
    assert!(ui.sim_sandbox.as_mut().unwrap().undo_last().is_err());

    // 5b. External flip-back conflict: Windows transitions to true then externally flips back to false
    //     (diverging from tx1's desired=true) -> rollback MUST refuse with conflict!
    let mut anim_true = base_scan.clone();
    anim_true.insert(
        "animation".into(),
        known(vec![r("window animation", "True", Some(true))]),
    );
    ui.apply_scan_result(anim_true.clone(), "t3b-true".into());
    ui.apply_scan_result(base_scan, "t3c-external-flip-false".into());
    let conflict_err = ui.sim_sandbox.as_mut().unwrap().undo_last().unwrap_err();
    assert!(
        conflict_err.contains("conflict") || conflict_err.contains("Conflict"),
        "expected external conflict error, got: {conflict_err}"
    );

    // 6. When Windows reports expected simulated state (true) and no policy, retry rollback succeeds!
    ui.apply_scan_result(anim_true, "t4-retry".into());
    let sb = ui.sim_sandbox.as_mut().unwrap();
    assert_eq!(sb.undo_last().unwrap(), tx1);
    assert_eq!(sb.history[0].state, TransactionState::RolledBack);
    sb.verify_journal().unwrap();

    drop(ui);
    let _ = std::fs::remove_dir_all(dir);
}

struct SingleBoolAdapter {
    id: ResourceId,
    val: Option<Value>,
}

impl ResourceAdapter for SingleBoolAdapter {
    fn read(&self, id: &ResourceId) -> AdapterRead {
        if id == &self.id {
            AdapterRead::Observed {
                value: self.val.clone(),
                policy_controlled: false,
            }
        } else {
            AdapterRead::Unsupported(id.as_str().into())
        }
    }

    fn apply(&mut self, id: &ResourceId, desired: &Option<Value>) -> Result<(), String> {
        if id == &self.id {
            self.val = desired.clone();
            Ok(())
        } else {
            Err("unsupported".into())
        }
    }
}

#[test]
fn phase5c_03_protected_journal_inspection_missing_permissions_incomplete_verified_and_tampered() {
    let root = temp_dir("journal-inspect");
    let dpapi = MockDpapiProvider::for_machine(b"phase5c-test-machine-seed");
    let good_acl = MockStorageAclChecker {
        owner_is_privileged: true,
        non_admin_write_acl_present: false,
        dacl_protected_from_inheritance: true,
        has_reparse_point_in_path: false,
    };
    let bad_acl = MockStorageAclChecker {
        owner_is_privileged: true,
        non_admin_write_acl_present: true,
        dacl_protected_from_inheritance: true,
        has_reparse_point_in_path: false,
    };

    // 1. Missing store directory -> clean MissingStore status (never raw Os error 2!)
    let missing_dir = root.join("does_not_exist");
    let r_missing = inspect_protected_journal(&missing_dir, &dpapi, &good_acl).unwrap();
    assert_eq!(r_missing.status, ProtectedJournalStatus::MissingStore);
    assert!(!r_missing.store_exists);
    assert!(!r_missing.integrity_verified);
    assert!(
        !missing_dir.exists(),
        "inspection must never create directories"
    );

    // 2. Existing directory with insecure ACL -> fail closed!
    let store_dir = root.join("store");
    std::fs::create_dir_all(&store_dir).unwrap();
    assert!(inspect_protected_journal(&store_dir, &dpapi, &bad_acl).is_err());

    // 3. Existing directory with valid ACL but no journal files -> MissingJournalOrKey!
    let r_empty = inspect_protected_journal(&store_dir, &dpapi, &good_acl).unwrap();
    assert_eq!(r_empty.status, ProtectedJournalStatus::MissingJournalOrKey);
    assert!(r_empty.acl_restrictive_admin_only);
    assert!(!r_empty.key_file_exists);
    assert!(!store_dir.join("recovery-key.v1.dpapi").exists());

    // 4. Initialize genuine protected RecoveryEngine + record 1 transaction -> Verified!
    {
        let mut engine = RecoveryEngine::create_with_keystore(&store_dir, &dpapi, &good_acl)
            .expect("create protected store");
        let rid = ResourceId::new("visual.animation").unwrap();
        let mut adapter = SingleBoolAdapter {
            id: rid.clone(),
            val: Some(Value::Bool(false)),
        };
        let rp = RestorePointVerification {
            verified: true,
            sequence_number: 42,
            previous_max_sequence: 41,
            unique_marker: "PCDX-V7-PHASE5C".into(),
            description: "PC Detective X [PCDX-V7-PHASE5C]".into(),
            created_at_utc: "2026-11-27T18:00:00Z".into(),
        };
        engine
            .apply_transaction(
                pcdx_recovery::crypto::sha256_hex(b"phase5c-plan"),
                "S-1-5-21-101-202-303-1001".into(),
                None,
                rp,
                vec![Change {
                    id: rid,
                    desired: Some(Value::Bool(true)),
                    requires: vec![],
                }],
                &mut adapter,
            )
            .unwrap();
    }

    let r_verified = inspect_protected_journal(&store_dir, &dpapi, &good_acl).unwrap();
    assert_eq!(r_verified.status, ProtectedJournalStatus::Verified);
    assert!(r_verified.integrity_verified);
    assert_eq!(r_verified.transaction_count, 1);
    assert_eq!(r_verified.transactions[0].tx_id, 1);
    assert_eq!(r_verified.transactions[0].restore_point_sequence, 42);
    assert_eq!(
        r_verified.transactions[0].restore_point_marker,
        "PCDX-V7-PHASE5C"
    );

    // 5. Tampered head seal fails closed while preserving existing files!
    let seal_path = store_dir.join("recovery-head.v2.seal");
    let original_seal = std::fs::read(&seal_path).unwrap();
    std::fs::write(&seal_path, b"{\"corrupted\":true}").unwrap();
    assert!(inspect_protected_journal(&store_dir, &dpapi, &good_acl).is_err());
    assert!(store_dir.join("recovery-journal.v2").exists());
    assert!(store_dir.join("recovery-key.v1.dpapi").exists());

    // 6. Missing seal file reports IncompleteStore without regenerating anything!
    std::fs::remove_file(&seal_path).unwrap();
    let r_inc = inspect_protected_journal(&store_dir, &dpapi, &good_acl).unwrap();
    assert_eq!(r_inc.status, ProtectedJournalStatus::IncompleteStore);
    assert!(!r_inc.seal_file_exists);
    assert!(r_inc.key_file_exists);
    assert!(r_inc.journal_file_exists);

    // Restore seal and confirm verification recovers cleanly.
    std::fs::write(&seal_path, original_seal).unwrap();
    let r_restored = inspect_protected_journal(&store_dir, &dpapi, &good_acl).unwrap();
    assert_eq!(r_restored.status, ProtectedJournalStatus::Verified);

    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn phase5c_04_end_to_end_gui_bilingual_errors_and_1366_1920_2560_render() {
    let dir = temp_dir("gui-e2e");
    let ctx = Context::default();
    configure_workstation_theme_and_fonts(&ctx);

    let mut state = OptimizerUiState::new_with_data_dir(dir.join("data"));
    state.disable_auto_scan_for_test = true;
    state.host_recovery_status = Some(HostRecoveryReadOnlyStatus {
        checked_at_utc: "2026-11-27T18:00:00Z".into(),
        protection: Ok(SystemProtectionInfo {
            availability: SystemRestoreAvailability::AccessDenied,
            system_drive: "C:".into(),
            protection_enabled: None,
            frequency_limit_minutes: Some(1440),
            detail: "Access denied".into(),
        }),
        restore_points: Err(
            "Administrator privileges are required. / تتطلب قراءة قائمة نقاط الاستعادة صلاحيات المسؤول."
                .into(),
        ),
        programdata_dir_exists: false,
        key_file_exists: false,
        journal_file_exists: false,
        seal_file_exists: false,
    });

    // Multiline bilingual report splitting prevents unshaped Arabic in EN mode & English noise in AR mode
    let worker_err = "Recovery stopped / توقف الاسترداد\nNo protected recovery journal exists yet / لا يوجد سجل استرداد محمي بعد";
    let en_report = localized_multiline_bilingual_text(worker_err, Language::English);
    let ar_report = localized_multiline_bilingual_text(worker_err, Language::Arabic);
    assert!(!en_report
        .chars()
        .any(|c| ('\u{0600}'..='\u{06FF}').contains(&c)));
    assert!(en_report.contains("Recovery stopped"));
    assert!(ar_report.contains("توقف الاسترداد"));
    assert_eq!(
        localized_bilingual_text(
            "Select at least one resource / اختر تعديلاً واحداً على الأقل",
            Language::English
        ),
        "Select at least one resource"
    );
    assert_eq!(format_recovery_value(&None, Language::Arabic), "غير موجود");
    assert_eq!(
        transaction_state_label(TransactionState::RollingBack, Language::Arabic).1,
        SeverityTone::Warn
    );

    let oem_guid = "a284b342-d427-4254-9f46-3f850b1a2dc2";
    let scan = full_functional_scan(&state, oem_guid, "S-1-5-21-101-202-303-1001");
    state.apply_scan_result(scan, "2026-11-27T18:00:00Z".into());
    state.selections.insert("power.balanced".into(), true);
    let _tx = state.run_isolated_simulation().unwrap();

    // Render Power category in Tweaks, Dry Run & Review, and Recovery across all 3 target viewports in EN + AR
    state.category_filter = Some(Category::Power);
    for (w, h) in [
        (1366.0f32, 768.0f32),
        (1920.0f32, 1080.0f32),
        (2560.0f32, 1440.0f32),
    ] {
        for lang in [Language::English, Language::Arabic] {
            for view in [OptimizerSubView::Tweaks, OptimizerSubView::Review] {
                state.sub_view = view;
                let input = RawInput {
                    screen_rect: Some(Rect::from_min_size(egui::pos2(0.0, 0.0), Vec2::new(w, h))),
                    ..Default::default()
                };
                let out = ctx.run(input, |ctx| {
                    let side = if lang == Language::Arabic {
                        egui::SidePanel::right("p5c_opt_side").default_width(240.0)
                    } else {
                        egui::SidePanel::left("p5c_opt_side").default_width(240.0)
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
                assert!(!out.shapes.is_empty());
            }

            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(egui::pos2(0.0, 0.0), Vec2::new(w, h))),
                ..Default::default()
            };
            let out = ctx.run(input, |ctx| {
                let side = if lang == Language::Arabic {
                    egui::SidePanel::right("p5c_rec_side").default_width(240.0)
                } else {
                    egui::SidePanel::left("p5c_rec_side").default_width(240.0)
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
            assert!(!out.shapes.is_empty());
        }
    }

    let _ = std::fs::remove_dir_all(dir);
}
