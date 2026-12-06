use pcdx_optimizer::{
    cards,
    catalog::{catalog, validate_graph, Class, Source},
    preview,
    scan::{observe, Observation, Reading, Scan, Status},
    Filter, Selection,
};
use std::collections::BTreeSet;
fn r(key: &str, enabled: Option<bool>) -> Reading {
    Reading {
        key: key.into(),
        detail: String::new(),
        enabled,
    }
}
fn known(rows: Vec<Reading>) -> Observation {
    Observation {
        status: Status::Known,
        rows,
    }
}
fn fixture() -> Scan {
    Scan::from([
        ("os".into(), known(vec![r("26300", Some(true))])),
        ("gaming".into(), known(vec![r("gate", Some(false))])),
        ("animation".into(), known(vec![r("user", Some(true))])),
    ])
}
fn pick(id: &str, on: bool) -> Selection {
    Selection::from([(id.into(), on)])
}
#[test]
fn inventory_covers_each_supplied_identity_once() {
    let c = catalog().unwrap();
    let expected: BTreeSet<_> = include_str!("reference.txt")
        .lines()
        .map(|line| {
            let f: Vec<_> = line.split('\t').collect();
            let target = match f[..] {
                ["Task", "Brave updates", name] => format!("\\BraveSoftwareUpdateTask{name}"),
                ["Task", group, name] => {
                    format!("\\Microsoft\\Windows\\{}\\{name}", group.replace('/', "\\"))
                }
                ["Service", name] => name.replace("_37f77", "_*"),
                [_, name] => name.to_owned(),
                _ => panic!("invalid manifest"),
            };
            (f[0].to_string(), target)
        })
        .collect();
    let actual: BTreeSet<_> = c
        .values()
        .filter(|d| d.reference)
        .map(|d| {
            (
                format!("{:?}", d.source),
                d.target.split('|').next_back().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(expected.len(), 132);
    assert_eq!(actual, expected);
    assert_eq!(c.values().filter(|d| d.reference).count(), 132);
    for (src, count) in [
        (Source::Service, 58),
        (Source::Task, 56),
        (Source::Registry, 9),
        (Source::Adapter, 7),
        (Source::Tcp, 2),
    ] {
        assert_eq!(
            c.values()
                .filter(|d| d.reference && d.source == src)
                .count(),
            count
        )
    }
    assert_eq!(c.len(), 145);
}
#[test]
fn translations_and_hidden_details_search() {
    let c = catalog().unwrap();
    for d in c.values() {
        for pair in [&d.name, &d.explanation, &d.recommendation] {
            assert!(pair.en.chars().any(|x| x.is_ascii_alphabetic()));
            assert!(pair
                .ar
                .chars()
                .any(|x| ('\u{0621}'..='\u{064a}').contains(&x)));
        }
        assert!(d.evidence.starts_with("https://"));
        assert!(!d.recovery.is_empty());
    }
    let sel = pick("svc.spooler", false);
    let s = fixture();
    let found = cards(
        &c,
        &s,
        &sel,
        &Filter {
            query: "الطباعة",
            class: Some(Class::Conditional),
            ..Filter::default()
        },
    );
    let print = found
        .iter()
        .find(|x| x.definition.id == "svc.spooler")
        .unwrap();
    assert_eq!(print.desired, Some(false));
    assert!(!print.advanced_expanded);
    assert_eq!(print.last_recorded_change, None);
}
#[test]
fn per_user_instances_are_dynamic_and_service_runtime_is_separate() {
    let c = catalog().unwrap();
    let d = &c["svc.bluetoothuserservice"];
    let mut s = fixture();
    let mut row = r("BluetoothUserService_E1", Some(true));
    row.detail = "startup=Manual; runtime=Stopped".into();
    s.insert(
        "services".into(),
        known(vec![
            row.clone(),
            r("BluetoothUserService", None),
            r("BluetoothUserService_wrong", None),
        ]),
    );
    assert_eq!(observe(d, &s).rows, [row]);
    assert_eq!(observe(d, &s).toggle(), Some(true));
    s.get_mut("services")
        .unwrap()
        .rows
        .push(r("BluetoothUserService_23ab", Some(false)));
    assert_eq!(observe(d, &s).toggle(), None);
    assert_eq!(observe(&c["svc.spooler"], &s).status, Status::Unavailable)
}
#[test]
fn full_task_paths_and_denied_inventory() {
    let c = catalog().unwrap();
    let d = &c["task.policyconverter"];
    let mut s = fixture();
    s.insert(
        "tasks".into(),
        known(vec![r("\\Other\\PolicyConverter", Some(true))]),
    );
    assert_eq!(observe(d, &s).status, Status::Unavailable);
    s.get_mut("tasks")
        .unwrap()
        .rows
        .push(r(&d.target.to_lowercase(), Some(false)));
    assert_eq!(observe(d, &s).toggle(), Some(false));
    s.insert("tasks".into(), Observation::empty(Status::AccessDenied));
    assert_eq!(observe(d, &s).status, Status::AccessDenied);
}
#[test]
fn fail_closed_on_unknown_evidence_build_or_gaming() {
    let c = catalog().unwrap();
    let sel = pick("visual.animation", false);
    let mut s = fixture();
    let p = preview(&c, &s, &sel);
    assert!(p.issues.is_empty());
    assert_eq!(p.items.len(), 1);
    assert!(!p.impact.admin);
    for status in [
        Status::Unknown,
        Status::Unavailable,
        Status::AccessDenied,
        Status::Unsupported,
        Status::PolicyControlled,
    ] {
        s.insert("animation".into(), Observation::empty(status));
        let x = preview(&c, &s, &sel);
        assert!(!x.issues.is_empty());
        assert!(x.items.is_empty());
        assert!(p.stale(&c, &s, &sel))
    }
    s = fixture();
    s.insert("os".into(), known(vec![r("19041", Some(true))]));
    assert_eq!(
        observe(&c["visual.animation"], &s).status,
        Status::Unsupported
    );
    for gate in [
        known(vec![r("gate", Some(true))]),
        Observation::empty(Status::Unknown),
    ] {
        s = fixture();
        s.insert("gaming".into(), gate);
        assert!(!preview(&c, &s, &sel).issues.is_empty());
    }
}
#[test]
fn protected_targets_cannot_be_planned() {
    let c = catalog().unwrap();
    for d in c.values().filter(|d| d.class == Class::Protected) {
        let p = preview(&c, &fixture(), &pick(&d.id, false));
        assert!(p.items.is_empty());
        assert!(p.issues.iter().any(|i| i.reason == "read-only target"));
    }
    // Windows Defender core services remain strictly read-only / Protected (zero bypass/disabling code).
    for id in ["svc.windefend", "svc.wdnissvc"] {
        assert_eq!(c[id].class, Class::Protected);
    }
    // Non-AV sensitive items are unlocked behind explicit High-Risk warning confirmation + Recovery.
    for id in [
        "svc.codexsandboxservice-openai-codex",
        "task.license-validation",
        "task.performremediation",
    ] {
        let def = &c[id];
        assert_eq!(def.class, Class::Conditional);
        assert_eq!(def.risk, pcdx_optimizer::catalog::Risk::High);
    }
}
#[test]
fn selecting_does_not_change_observations_and_plan_expires() {
    let c = catalog().unwrap();
    let mut s = fixture();
    let selected = pick("visual.animation", false);
    let before = s.clone();
    let p = preview(&c, &s, &selected);
    assert_eq!(s, before);
    assert!(!p.stale(&c, &s, &selected));
    assert!(p.stale(&c, &s, &pick("visual.animation", true)));
    s.get_mut("animation").unwrap().rows[0].enabled = Some(false);
    assert!(p.stale(&c, &s, &selected));
}
#[test]
fn validates_cycles_and_conflicting_power_choices() {
    let mut c = catalog().unwrap();
    let mut s = fixture();
    for key in ["performance", "balanced"] {
        s.insert(key.into(), known(vec![r(key, Some(false))]));
    }
    let mut sel = pick("power.balanced", true);
    sel.insert("power.performance".into(), true);
    assert!(preview(&c, &s, &sel)
        .issues
        .iter()
        .any(|i| i.reason.contains("conflict")));
    c.get_mut("svc.bthserv")
        .unwrap()
        .requires
        .push("svc.btagservice".into());
    assert!(validate_graph(&c).is_err());
}
#[test]
fn policy_and_requirements_are_distinct_from_desired_state() {
    let c = catalog().unwrap();
    let mut s = fixture();
    s.insert(
        "reg.gamedvr-enabled".into(),
        known(vec![r("DWORD", Some(true))]),
    );
    s.insert(
        "reg.allowgamedvr".into(),
        known(vec![r("policy", Some(false))]),
    );
    assert_eq!(
        observe(&c["reg.gamedvr-enabled"], &s).status,
        Status::PolicyControlled
    );
    s.insert("xps".into(), known(vec![r("xps", Some(false))]));
    let p = preview(&c, &s, &pick("features.xps", true));
    assert!(p.impact.admin && p.impact.restart);
    assert!(!p.impact.network);
    assert!(c["nic.jumbo-packet"].impact.network);
    s.insert(
        "services".into(),
        known(vec![r("WpnUserService_e2", Some(true))]),
    );
    assert!(
        preview(&c, &s, &pick("svc.wpnuserservice", false))
            .impact
            .sign_out
    );
}
#[test]
fn absent_hardware_is_a_compatibility_blocker() {
    let c = catalog().unwrap();
    let mut s = fixture();
    s.insert("services".into(), known(vec![r("bthserv", Some(true))]));
    s.insert("bluetooth".into(), known(vec![]));
    assert!(preview(&c, &s, &pick("svc.bthserv", false))
        .issues
        .iter()
        .any(|i| i.reason.contains("capability")));
}

#[test]
fn scoped_defaults_do_not_replace_missing_observations() {
    let c = catalog().unwrap();
    let mut s = fixture();
    s.insert("edition".into(), known(vec![r("Professional", None)]));
    let sel = Selection::new();
    let f = Filter {
        query: "background.policy",
        ..Filter::default()
    };
    let row = cards(&c, &s, &sel, &f).pop().unwrap();
    assert!(row.documented_default.is_some());
    assert_eq!(row.observed.status, Status::Unknown);
    s.insert("edition".into(), known(vec![r("Core", None)]));
    assert!(cards(&c, &s, &sel, &f)[0].documented_default.is_none());
}
#[test]
fn rc3_baseline_uses_only_dated_hardware_fields() {
    let report=br#"{"hostname":"private","generated_at_utc":"2026-11-26T10:00:00Z","inventory":{"cpu_brand":"test CPU","os_version":"Windows","physical_cores":4,"logical_cores":8,"hostname":"private"},"recent_events":[{"message":"private"}]}"#;
    let baseline = pcdx_optimizer::diagnostics::baseline(&report[..]).unwrap();
    assert_eq!(baseline.inventory.logical_cores, 8);
    assert!(!serde_json::to_string(&baseline)
        .unwrap()
        .contains("private"));
}
#[test]
fn brave_task_variant_requires_exact_root_and_guid() {
    let c = catalog().unwrap();
    let d = &c["task.machinecore"];
    let mut s = fixture();
    for (suffix, ok) in [
        ("{01234567-89ab-cdef-0123-456789abcdef}", true),
        ("Backup", false),
        ("{wrong}", false),
    ] {
        s.insert(
            "tasks".into(),
            known(vec![r(&format!("{}{suffix}", d.target), Some(true))]),
        );
        assert_eq!(observe(d, &s).toggle() == Some(true), ok)
    }
}

#[test]
fn catalog_scopes_categories_and_unique_ids() {
    use pcdx_optimizer::catalog::{Category, Scope};
    let c = catalog().unwrap();
    assert_eq!(c["visual.animation"].scope, Scope::User);
    assert_eq!(c["startup.pcdx"].scope, Scope::User);
    assert_eq!(c["privacy.advertising"].scope, Scope::User);
    assert_eq!(c["reg.gamedvr-enabled"].scope, Scope::User);
    assert_eq!(c["svc.bluetoothuserservice"].scope, Scope::User);
    assert_eq!(c["svc.wpnuserservice"].scope, Scope::User);
    assert_eq!(c["svc.spooler"].scope, Scope::Machine);
    assert_eq!(c["power.balanced"].scope, Scope::Machine);
    assert_eq!(c["reg.allowtelemetry"].scope, Scope::Machine);
    assert_eq!(c["nic.jumbo-packet"].scope, Scope::Machine);

    let categories: BTreeSet<String> = c.values().map(|d| format!("{:?}", d.category)).collect();
    for required in [
        Category::Services,
        Category::Tasks,
        Category::Network,
        Category::Power,
        Category::CPU,
        Category::Storage,
        Category::Gaming,
        Category::Privacy,
        Category::Updates,
        Category::Startup,
        Category::Background,
        Category::GPU,
        Category::Memory,
        Category::Features,
        Category::Visual,
    ] {
        assert!(categories.contains(&format!("{required:?}")));
    }
    // Preserve proper nouns in generated English explanations
    assert!(c["svc.nvdisplay-containerlocalsystem"]
        .explanation
        .en
        .contains("NVIDIA"));
    assert!(c["svc.ssh-agent"].explanation.en.contains("SSH"));
}

#[test]
fn dependency_prereq_and_power_plan_switching_rules() {
    let c = catalog().unwrap();
    let mut s = fixture();
    s.insert("bluetooth".into(), known(vec![r("Bluetooth", Some(true))]));
    s.insert(
        "services".into(),
        known(vec![
            r("bthserv", Some(true)),
            r("BTAGService", Some(true)),
            r("BthAvctpSvc", Some(false)),
        ]),
    );
    // Disabling prerequisite while unselected dependant BTAGService is still enabled must block
    let blocked = preview(&c, &s, &pick("svc.bthserv", false));
    assert!(blocked
        .issues
        .iter()
        .any(|i| i.id == "svc.btagservice" && i.reason.contains("requires enabled: svc.bthserv")));

    // Disabling both prerequisite and active dependant clears the dependency blocker
    let mut both_off = pick("svc.bthserv", false);
    both_off.insert("svc.btagservice".into(), false);
    let cleared = preview(&c, &s, &both_off);
    assert!(!cleared
        .issues
        .iter()
        .any(|i| i.reason.contains("requires enabled")));

    // If dependant is genuinely absent (Unavailable), disabling prerequisite is not falsely blocked
    s.insert("services".into(), known(vec![r("bthserv", Some(true))]));
    let absent_dep = preview(&c, &s, &pick("svc.bthserv", false));
    assert!(!absent_dep
        .issues
        .iter()
        .any(|i| i.reason.contains("requires enabled")));

    // Power plan switching: disabling active Balanced alone must request an explicit alternative
    s.insert(
        "balanced".into(),
        known(vec![r("381b4222-f694-41f0-9685-ff5bb260df2e", Some(true))]),
    );
    s.insert(
        "performance".into(),
        known(vec![r("8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c", Some(false))]),
    );
    let solo_off = preview(&c, &s, &pick("power.balanced", false));
    assert!(solo_off
        .issues
        .iter()
        .any(|i| i.reason == "choose an explicit alternative power plan"));

    // Explicit switch Balanced=off + Performance=on must NOT raise conflict or missing-alternative
    let mut switch = pick("power.balanced", false);
    switch.insert("power.performance".into(), true);
    let switched = preview(&c, &s, &switch);
    assert!(!switched
        .issues
        .iter()
        .any(|i| i.reason.contains("conflict") || i.reason.contains("alternative")));
}

#[test]
fn missing_ethernet_marks_adapter_tweaks_unsupported() {
    let c = catalog().unwrap();
    let mut s = fixture();
    s.insert("ethernet".into(), known(vec![]));
    s.insert(
        "adapters".into(),
        known(vec![r("Interrupt Moderation", None)]),
    );
    let obs = observe(&c["nic.interrupt-moderation"], &s);
    assert_eq!(obs.status, Status::Unsupported);
    let p = preview(&c, &s, &pick("nic.interrupt-moderation", false));
    assert!(p.items.is_empty());
    assert!(p.issues.iter().any(|i| i.reason == "Unsupported"));
}

#[test]
fn dry_run_warnings_and_phase1_recovery_store_integration() {
    use pcdx_optimizer::ExecutionReadiness;
    use pcdx_recovery::{ResourceId, Store, TransactionState, Value};
    let c = catalog().unwrap();
    let s = fixture();
    let sel = pick("visual.animation", false);
    let p = preview(&c, &s, &sel);
    assert!(p.dry_run);
    assert!(p.dry_run_valid);
    assert!(p.all_items_eligible);
    assert!(!p.recovery_checkpoint_verified);
    assert!(!p.authorized_for_execution);
    assert_eq!(p.readiness, ExecutionReadiness::DryRunValidOnly);
    assert_eq!(p.plan_digest.len(), 64);
    assert!(p.prerequisites.gaming_gate_clear);
    assert!(p.prerequisites.restore_point_required);
    assert!(p.prerequisites.original_snapshot_required);
    assert!(!p.prerequisites.elevation_required);
    assert!(p.prerequisites.restore_point_elevation_required);
    assert!(p.prerequisites.reapproval_required_on_change);
    assert!(p.warnings.iter().any(|w| w.en.contains("Dry Run")));

    let changes = p.to_recovery_changes(&c).unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].id, ResourceId::new("visual.animation").unwrap());
    assert_eq!(changes[0].desired, Some(Value::Bool(false)));

    // Execute exported Phase 2 changes against an isolated Phase 1 simulator store
    let dir = std::env::temp_dir().join(format!(
        "pcdx-phase2-recovery-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let mut store = Store::create(&dir).unwrap();
    let rid = ResourceId::new("visual.animation").unwrap();
    store
        .simulate_write(rid.clone(), Some(Value::Bool(true)))
        .unwrap();
    let tx = store.apply(changes).unwrap();
    assert_eq!(store.state(tx).unwrap(), TransactionState::Committed);
    assert_eq!(store.value(&rid), Some(Value::Bool(false)));
    store.rollback(tx, &[]).unwrap();
    assert_eq!(store.state(tx).unwrap(), TransactionState::RolledBack);
    assert_eq!(store.value(&rid), Some(Value::Bool(true)));
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();

    // Blocked or conditional previews must fail closed on recovery export
    let mut s_xps = fixture();
    s_xps.insert("xps".into(), known(vec![r("xps", Some(false))]));
    let p_cond = preview(&c, &s_xps, &pick("features.xps", true));
    assert!(!p_cond.dry_run_valid);
    assert!(!p_cond.authorized_for_execution);
    assert_eq!(p_cond.readiness, ExecutionReadiness::Blocked);
    assert!(p_cond.prerequisites.elevation_required);
    assert!(p_cond
        .warnings
        .iter()
        .any(|w| w.en.contains("Administrator")));
    assert!(p_cond.warnings.iter().any(|w| w.en.contains("restart")));
    assert!(p_cond.to_recovery_changes(&c).is_err());
}

#[test]
fn smart_hardware_detection_classifies_desktop_laptop_and_degraded_probes() {
    use pcdx_optimizer::hardware::detect;
    let mut s = fixture();
    s.insert("edition".into(), known(vec![r("Professional", None)]));
    s.insert(
        "cpu".into(),
        known(vec![Reading {
            key: "GenuineIntel".into(),
            detail: "Intel i9; cores=24; logical=32".into(),
            enabled: None,
        }]),
    );
    s.insert(
        "chassis".into(),
        known(vec![Reading {
            key: "SMBIOS".into(),
            detail: "3".into(),
            enabled: None,
        }]),
    );
    s.insert("battery".into(), known(vec![]));
    s.insert(
        "power".into(),
        known(vec![Reading {
            key: "a284b342-d427-4254-9f46-3f850b1a2dc2".into(),
            detail: "Power Scheme GUID: a284b342 (Custom) *".into(),
            enabled: Some(true),
        }]),
    );
    s.insert("bluetooth".into(), Observation::empty(Status::AccessDenied));

    let desktop = detect(&s);
    assert!(desktop.windows_supported);
    assert_eq!(desktop.os_build, Some(26300));
    assert_eq!(desktop.is_portable, Some(false));
    assert_eq!(desktop.has_battery, Some(false));
    assert_eq!(desktop.has_bluetooth, None);
    assert_eq!(
        desktop.degraded_probes.get("bluetooth"),
        Some(&Status::AccessDenied)
    );
    assert!(desktop
        .active_power_plan
        .as_deref()
        .is_some_and(|p| p.contains("Custom")));

    // Laptop chassis + battery detected as portable
    s.insert(
        "chassis".into(),
        known(vec![Reading {
            key: "SMBIOS".into(),
            detail: "10".into(),
            enabled: None,
        }]),
    );
    s.insert("battery".into(), known(vec![r("battery", None)]));
    let laptop = detect(&s);
    assert_eq!(laptop.is_portable, Some(true));
    assert_eq!(laptop.has_battery, Some(true));
}

#[test]
fn tweak_detective_preserves_evidence_sources_and_local_findings() {
    use pcdx_optimizer::detective::{investigate, FindingKind};
    let c = catalog().unwrap();
    let mut s = fixture();
    s.insert(
        "power".into(),
        known(vec![Reading {
            key: "a284b342-d427-4254-9f46-3f850b1a2dc2".into(),
            detail: "Power Scheme GUID: a284b342 (CustomPlan) *".into(),
            enabled: Some(true),
        }]),
    );
    s.insert(
        "reg.allowgamedvr".into(),
        known(vec![r("policy", Some(false))]),
    );
    s.insert(
        "reg.gamedvr-enabled".into(),
        known(vec![r("DWORD", Some(true))]),
    );
    s.insert("tasks".into(), Observation::empty(Status::AccessDenied));
    s.insert("bluetooth".into(), known(vec![]));
    s.insert(
        "services".into(),
        known(vec![
            r("WinDefend", Some(true)),
            r("bthserv", Some(true)),
            r("BluetoothUserService_a1", Some(true)),
            r("BluetoothUserService_b2", Some(false)),
        ]),
    );

    let report = investigate(&c, &s);
    assert!(report.zero_writes_performed);
    assert_eq!(report.total_definitions, 145);
    assert_eq!(report.reference_definitions, 132);
    assert_eq!(report.additional_definitions, 13);
    assert!(report
        .findings
        .iter()
        .any(|f| f.kind == FindingKind::CustomPowerPlanActive
            && f.evidence_source.contains("powercfg")));
    assert!(report
        .findings
        .iter()
        .any(|f| f.id == "reg.gamedvr-enabled" && f.kind == FindingKind::PolicyControlled));
    assert!(report
        .findings
        .iter()
        .any(|f| f.kind == FindingKind::AccessDenied && f.evidence_source.starts_with("tasks:")));
    assert!(report
        .findings
        .iter()
        .any(|f| f.id == "svc.bthserv" && f.kind == FindingKind::MissingHardwareCapability));
    assert!(report
        .findings
        .iter()
        .any(|f| f.id == "svc.bluetoothuserservice" && f.kind == FindingKind::MultiInstanceTarget));
    assert!(report
        .findings
        .iter()
        .any(|f| f.id == "svc.windefend" && f.kind == FindingKind::ProtectedTargetObserved));
    for f in &report.findings {
        assert!(!f.evidence_source.is_empty());
        assert!(f.summary.en.chars().any(|ch| ch.is_ascii_alphabetic()));
        assert!(f
            .summary
            .ar
            .chars()
            .any(|ch| ('\u{0621}'..='\u{064a}').contains(&ch)));
    }
}

#[test]
fn stale_plan_detects_gaming_os_and_capability_drift() {
    let c = catalog().unwrap();
    let mut s = fixture();
    let sel = pick("visual.animation", false);
    let baseline = preview(&c, &s, &sel);
    assert!(!baseline.stale(&c, &s, &sel));

    // Gaming starts -> plan immediately expires
    s.insert("gaming".into(), known(vec![r("gate", Some(true))]));
    assert!(baseline.stale(&c, &s, &sel));

    // Capability changes -> plan expires
    let mut s2 = fixture();
    s2.insert("bluetooth".into(), known(vec![r("Bluetooth", Some(true))]));
    s2.insert("services".into(), known(vec![r("bthserv", Some(true))]));
    let bth_sel = pick("svc.bthserv", false);
    let bth_plan = preview(&c, &s2, &bth_sel);
    s2.insert("bluetooth".into(), known(vec![]));
    assert!(bth_plan.stale(&c, &s2, &bth_sel));
}

#[test]
fn optimizer_cli_help_catalog_baseline_and_error_handling() {
    use std::process::Command;
    let cli = env!("CARGO_BIN_EXE_pcdx-optimizer");

    let help = Command::new(cli).arg("help").output().unwrap();
    assert!(help.status.success());
    let help_txt = String::from_utf8_lossy(&help.stdout);
    assert!(help_txt.contains("hardware") && help_txt.contains("detective"));

    let cat = Command::new(cli)
        .args(["catalog", "الطباعة"])
        .output()
        .unwrap();
    assert!(cat.status.success());
    let cat_json: serde_json::Value = serde_json::from_slice(&cat.stdout).unwrap();
    assert!(cat_json
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["definition"]["id"] == "svc.spooler"));

    let bad = Command::new(cli).arg("unknown-cmd").output().unwrap();
    assert!(!bad.status.success());
}
