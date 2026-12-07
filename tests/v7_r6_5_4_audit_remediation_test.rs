//! PC Detective V7 (R6.5.3 / Audit Remediation P1-P4) Regression & Verification Suite.
//! Covers P1 (services rollback, per-user templates, multi-state Simple View visibility,
//! power+CPU batching, Entra ID SID, adapter vs conflict classification), P2 (Auto-Best-Idle
//! jittered 30s window, boot_utc tolerance, GitHub /releases pre-release & itsALONE/pc-detective,
//! settings recovery of all 6 V7 fields), P3 (Arabic BiDi μs/tatweel/C:/operators, single top-bar
//! update badge, Safe Mode sync), and P4 (In-App Self-Update validation, launcher script,
//! Event channel localization, and everyday search).

use egui::RawInput;
use pc_detective_x::{
    app::{localized_event_channel, PcDetectiveApp},
    diagnostics::{
        update_checker::{
            build_self_update_launcher_script, is_newer_release, parse_github_releases_list_json,
            parse_sha256_for_asset, validate_github_asset_download_url, ReleaseInfo,
            SelfUpdateStatus, UpdateCheckerController, UpdateStatus, DEFAULT_GITHUB_UPDATES_REPO,
        },
        v7_benchmark::{evaluate_settled_idle_window, is_boot_strictly_later},
    },
    settings::{AppSettings, Language, UiViewMode},
    storage::TelemetryStore,
    ui::{
        configure_workstation_theme_and_fonts,
        i18n::shape_arabic_for_egui,
        screens_optimizer::{
            any_staged_spec_requires_restart, is_tweak_unavailable_on_host, matches_tweak_search,
            tweak_card_can_toggle,
        },
        ScreenTab,
    },
};
use pcdx_optimizer::{
    catalog::catalog,
    scan::{Observation, Reading, Scan, Status},
    worker::is_valid_interactive_user_sid,
};
use pcdx_recovery::{
    crypto::SecretKey32,
    engine::{AdapterRead, RecoveryEngine, ResourceAdapter},
    real_adapters::{
        RealTweakBackend, ServiceRuntimeState, ServiceSnapshot, ServiceStartMode,
        WindowsRealTweaksAdapter, CPU_AC_MAXIMUM_RESOURCE, POWER_ACTIVE_SCHEME_RESOURCE,
        POWER_BALANCED_GUID, POWER_PERFORMANCE_GUID,
    },
    restore_point::RestorePointVerification,
    Change, Error, ResourceId, Value,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

fn collect_rendered_text(out: &egui::FullOutput) -> String {
    let mut text = String::new();
    for clipped in &out.shapes {
        collect_shape_text(&clipped.shape, &mut text);
    }
    text
}

fn collect_shape_text(shape: &egui::Shape, out: &mut String) {
    match shape {
        egui::Shape::Text(t) => {
            out.push_str(t.galley.text());
            out.push('\n');
        }
        egui::Shape::Vec(v) => {
            for s in v {
                collect_shape_text(s, out);
            }
        }
        _ => {}
    }
}

struct AuditMockBackend {
    active_power: String,
    installed_powers: BTreeSet<String>,
    cpu_ac_max_by_scheme: BTreeMap<String, u32>,
    services: BTreeMap<String, ServiceSnapshot>,
}

impl AuditMockBackend {
    fn new() -> Self {
        let mut installed_powers = BTreeSet::new();
        installed_powers.insert(POWER_BALANCED_GUID.to_owned());
        installed_powers.insert(POWER_PERFORMANCE_GUID.to_owned());
        let mut cpu_ac_max_by_scheme = BTreeMap::new();
        cpu_ac_max_by_scheme.insert(POWER_BALANCED_GUID.to_owned(), 100);
        cpu_ac_max_by_scheme.insert(POWER_PERFORMANCE_GUID.to_owned(), 95);
        let mut services = BTreeMap::new();
        services.insert(
            "WSearch".to_owned(),
            ServiceSnapshot {
                start_mode: ServiceStartMode::Auto,
                delayed_auto: true,
                runtime: ServiceRuntimeState::Running,
            },
        );
        services.insert(
            "WlanSvc".to_owned(),
            ServiceSnapshot {
                start_mode: ServiceStartMode::Manual,
                delayed_auto: false,
                runtime: ServiceRuntimeState::Stopped,
            },
        );
        services.insert(
            "BluetoothUserService".to_owned(),
            ServiceSnapshot {
                start_mode: ServiceStartMode::Manual,
                delayed_auto: false,
                runtime: ServiceRuntimeState::Stopped,
            },
        );
        services.insert(
            "BluetoothUserService_9a8b7c".to_owned(),
            ServiceSnapshot {
                start_mode: ServiceStartMode::Manual,
                delayed_auto: false,
                runtime: ServiceRuntimeState::Running,
            },
        );
        Self {
            active_power: POWER_BALANCED_GUID.to_owned(),
            installed_powers,
            cpu_ac_max_by_scheme,
            services,
        }
    }
}

impl RealTweakBackend for AuditMockBackend {
    fn read_animation(&self) -> Result<(bool, bool), String> {
        Ok((true, false))
    }
    fn write_animation(&mut self, _enabled: bool) -> Result<(), String> {
        Ok(())
    }
    fn read_hkcu_dword(
        &self,
        _subkey: &str,
        _value_name: &str,
        _policy: Option<(&str, &str)>,
    ) -> Result<(pcdx_recovery::real_adapters::HkcuDwordState, bool), String> {
        Ok((
            pcdx_recovery::real_adapters::HkcuDwordState::AbsentValue,
            false,
        ))
    }
    fn write_hkcu_dword(
        &mut self,
        _subkey: &str,
        _value_name: &str,
        _value: pcdx_recovery::real_adapters::HkcuDwordState,
    ) -> Result<(), String> {
        Ok(())
    }
    fn hkcu_subkey_has_entries(&self, _subkey: &str) -> Result<bool, String> {
        Ok(false)
    }
    fn read_hkcu_string(&self, _subkey: &str, _value_name: &str) -> Result<Option<String>, String> {
        Ok(None)
    }
    fn write_hkcu_string(
        &mut self,
        _subkey: &str,
        _value_name: &str,
        _value: Option<&str>,
    ) -> Result<(), String> {
        Ok(())
    }
    fn read_cpu_ac_max_percent(&self) -> Result<u32, String> {
        self.read_cpu_ac_max_percent_for_scheme(None)
    }
    fn read_cpu_ac_max_percent_for_scheme(&self, scheme_guid: Option<&str>) -> Result<u32, String> {
        let key = scheme_guid
            .unwrap_or(&self.active_power)
            .to_ascii_lowercase();
        Ok(*self.cpu_ac_max_by_scheme.get(&key).unwrap_or(&100))
    }
    fn write_cpu_ac_max_percent(&mut self, percent: u32) -> Result<(), String> {
        self.cpu_ac_max_by_scheme
            .insert(self.active_power.to_ascii_lowercase(), percent);
        Ok(())
    }
    fn read_active_power_scheme(&self) -> Result<String, String> {
        Ok(self.active_power.clone())
    }
    fn power_scheme_installed(&self, guid: &str) -> Result<bool, String> {
        Ok(self.installed_powers.contains(&guid.to_ascii_lowercase()))
    }
    fn set_active_power_scheme(&mut self, guid: &str) -> Result<(), String> {
        self.active_power = guid.to_ascii_lowercase();
        Ok(())
    }
    fn read_service(&self, service_name: &str) -> Result<ServiceSnapshot, String> {
        self.services
            .get(service_name)
            .copied()
            .ok_or_else(|| format!("missing service {service_name}"))
    }
    fn write_service(&mut self, service_name: &str, target: ServiceSnapshot) -> Result<(), String> {
        self.services.insert(service_name.to_owned(), target);
        if let Some(tmpl) = pcdx_recovery::real_adapters::per_user_template_name(service_name) {
            self.services.insert(
                tmpl.to_owned(),
                ServiceSnapshot {
                    start_mode: target.start_mode,
                    delayed_auto: target.delayed_auto,
                    runtime: ServiceRuntimeState::Stopped,
                },
            );
        }
        Ok(())
    }
    fn resolve_dynamic_service(&self, prefix: &str) -> Result<String, String> {
        let mut hits: Vec<String> = self
            .services
            .keys()
            .filter(|k| pcdx_recovery::real_adapters::is_valid_dynamic_service_instance(prefix, k))
            .cloned()
            .collect();
        hits.sort();
        match hits.len() {
            0 => Err(format!(
                "No active per-user service instance matching '{prefix}*'"
            )),
            1 => Ok(hits.remove(0)),
            _ => Err(format!(
                "Multiple per-user service instances found for '{prefix}*'"
            )),
        }
    }
    fn read_scheduled_task(&self, _task_path: &str) -> Result<bool, String> {
        Ok(true)
    }
    fn write_scheduled_task(&mut self, _task_path: &str, _enabled: bool) -> Result<(), String> {
        Ok(())
    }
}

fn verified_rp() -> RestorePointVerification {
    RestorePointVerification {
        verified: true,
        sequence_number: 42,
        previous_max_sequence: 41,
        unique_marker: "opt-0123456789abcdef".to_owned(),
        description: "PC Detective V7 (opt-0123456789abcdef)".to_owned(),
        created_at_utc: "2026-12-07T12:00:00Z".to_owned(),
    }
}

#[test]
fn p1_keep_service_and_manual_service_rollback_after_reboot_without_false_conflict() {
    let dir = std::env::temp_dir().join(format!("pcdx_p1_keep_rb_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut engine = RecoveryEngine::create(&dir, &SecretKey32::from_bytes([7u8; 32])).unwrap();
    let mut adapter = WindowsRealTweaksAdapter::writable(AuditMockBackend::new());

    // Apply Startup-Only (:keep) disable on running WSearch (runtime kept Running in desired)
    let wsearch_id = ResourceId::new("svc.wsearch").unwrap();
    let keep_disabled = ServiceSnapshot {
        start_mode: ServiceStartMode::Disabled,
        delayed_auto: false,
        runtime: ServiceRuntimeState::Running,
    };
    let tx_id = engine
        .apply_transaction(
            "a".repeat(64),
            "S-1-5-21-1-2-3-1001".into(),
            None,
            verified_rp(),
            vec![Change {
                id: wsearch_id.clone(),
                desired: Some(Value::Text(keep_disabled.to_snapshot_string())),
                requires: vec![],
            }],
            &mut adapter,
        )
        .expect("apply :keep disabled service");

    // Simulate reboot: WSearch is now Disabled + Stopped instead of Disabled + Running!
    adapter.backend_mut().services.insert(
        "WSearch".into(),
        ServiceSnapshot {
            start_mode: ServiceStartMode::Disabled,
            delayed_auto: false,
            runtime: ServiceRuntimeState::Stopped,
        },
    );

    // Rollback MUST succeed (no false Error::Conflict) and restore Auto (Delayed) + Running!
    engine
        .rollback_transaction(tx_id, &[], &mut adapter)
        .expect("rollback :keep service after reboot must succeed");
    assert_eq!(
        adapter.backend().services["WSearch"],
        ServiceSnapshot {
            start_mode: ServiceStartMode::Auto,
            delayed_auto: true,
            runtime: ServiceRuntimeState::Running,
        }
    );

    // External StartType drift (Disabled -> Manual) MUST still fail closed with Error::Conflict!
    let tx2 = engine
        .apply_transaction(
            "b".repeat(64),
            "S-1-5-21-1-2-3-1001".into(),
            None,
            verified_rp(),
            vec![Change {
                id: wsearch_id.clone(),
                desired: Some(Value::Text(keep_disabled.to_snapshot_string())),
                requires: vec![],
            }],
            &mut adapter,
        )
        .unwrap();
    adapter.backend_mut().services.insert(
        "WSearch".into(),
        ServiceSnapshot {
            start_mode: ServiceStartMode::Manual,
            delayed_auto: false,
            runtime: ServiceRuntimeState::Stopped,
        },
    );
    let err = engine
        .rollback_transaction(tx2, &[], &mut adapter)
        .unwrap_err();
    assert!(
        matches!(err, Error::Conflict(_)),
        "expected Conflict, got {err:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn p1_per_user_service_survives_disable_reboot_template_fallback_and_luid_rotation() {
    let dir = std::env::temp_dir().join(format!("pcdx_p1_peruser_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut engine = RecoveryEngine::create(&dir, &SecretKey32::from_bytes([8u8; 32])).unwrap();
    let mut adapter = WindowsRealTweaksAdapter::writable(AuditMockBackend::new());

    let bth_id = ResourceId::new("svc.bluetoothuserservice").unwrap();
    let tx = engine
        .apply_transaction(
            "c".repeat(64),
            "S-1-5-21-1-2-3-1001".into(),
            None,
            verified_rp(),
            vec![Change {
                id: bth_id.clone(),
                desired: Some(Value::Text(
                    ServiceSnapshot {
                        start_mode: ServiceStartMode::Disabled,
                        delayed_auto: false,
                        runtime: ServiceRuntimeState::Running,
                    }
                    .with_instance("BluetoothUserService_9a8b7c"),
                )),
                requires: vec![],
            }],
            &mut adapter,
        )
        .expect("disable per-user Bluetooth service");

    // Simulate sign-out/reboot: Windows stops spawning BluetoothUserService_<hex> completely!
    adapter
        .backend_mut()
        .services
        .remove("BluetoothUserService_9a8b7c");
    assert!(matches!(
        adapter.read(&bth_id),
        AdapterRead::Observed { .. }
    ));

    // Rollback MUST restore template StartType back to Manual cleanly without failing!
    engine
        .rollback_transaction(tx, &[], &mut adapter)
        .expect("rollback disabled per-user service after reboot must succeed via template");
    assert_eq!(
        adapter.backend().services["BluetoothUserService"].start_mode,
        ServiceStartMode::Manual
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn p1_power_scheme_and_cpu_ac_max_batch_snapshots_target_scheme_and_rolls_back_cleanly() {
    let dir = std::env::temp_dir().join(format!("pcdx_p1_pwrcpu_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut engine = RecoveryEngine::create(&dir, &SecretKey32::from_bytes([9u8; 32])).unwrap();
    let mut adapter = WindowsRealTweaksAdapter::writable(AuditMockBackend::new());

    // Balanced = 100%, High Performance = 95%. Switching to High Performance + setting 99%:
    let pwr_id = ResourceId::new(POWER_ACTIVE_SCHEME_RESOURCE).unwrap();
    let cpu_id = ResourceId::new(CPU_AC_MAXIMUM_RESOURCE).unwrap();
    let tx = engine
        .apply_transaction(
            "d".repeat(64),
            "S-1-5-21-1-2-3-1001".into(),
            None,
            verified_rp(),
            vec![
                Change {
                    id: pwr_id.clone(),
                    desired: Some(Value::Text(POWER_PERFORMANCE_GUID.to_owned())),
                    requires: vec![],
                },
                Change {
                    id: cpu_id.clone(),
                    desired: Some(Value::Integer(99)),
                    requires: vec![pwr_id.clone()],
                },
            ],
            &mut adapter,
        )
        .expect("combined power scheme + cpu.ac-maximum must apply without Error::Conflict");

    assert_eq!(adapter.backend().active_power, POWER_PERFORMANCE_GUID);
    assert_eq!(
        adapter.backend().cpu_ac_max_by_scheme[POWER_PERFORMANCE_GUID],
        99
    );
    assert_eq!(
        adapter.backend().cpu_ac_max_by_scheme[POWER_BALANCED_GUID],
        100
    );

    // Rollback restores High Performance back to 95% (its true original!) and Balanced as active.
    engine
        .rollback_transaction(tx, &[], &mut adapter)
        .expect("combined rollback must restore target scheme value and original scheme");
    assert_eq!(adapter.backend().active_power, POWER_BALANCED_GUID);
    assert_eq!(
        adapter.backend().cpu_ac_max_by_scheme[POWER_PERFORMANCE_GUID],
        95
    );
    assert_eq!(
        adapter.backend().cpu_ac_max_by_scheme[POWER_BALANCED_GUID],
        100
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn p1_multistate_tweaks_stay_visible_after_scan_and_entra_id_sid_accepted() {
    let catalog = catalog().expect("embedded catalog");
    let mut scan = Scan::new();
    for id in [
        "reg.networkthrottlingindex",
        "reg.powerthrottlingoff",
        "reg.win32priorityseparation",
    ] {
        let def = &catalog[id];
        scan.insert(
            id.to_owned(),
            Observation {
                status: Status::Known,
                rows: vec![Reading {
                    key: def.target.clone(),
                    detail: "DWord 10".to_owned(),
                    enabled: None,
                }],
            },
        );
    }
    scan.insert(
        "cpu-limit".to_owned(),
        Observation {
            status: Status::Known,
            rows: vec![Reading {
                key: "AC percent".to_owned(),
                detail: "100".to_owned(),
                enabled: None,
            }],
        },
    );
    for id in [
        "reg.networkthrottlingindex",
        "reg.powerthrottlingoff",
        "reg.win32priorityseparation",
        "cpu.ac-maximum",
    ] {
        let def = &catalog[id];
        let obs = pcdx_optimizer::scan::observe(def, &scan);
        assert!(
            tweak_card_can_toggle(def, &obs, &scan),
            "multi-state tweak {id} must remain toggleable after scan"
        );
        assert!(
            !is_tweak_unavailable_on_host(def, &obs, Some(&scan), Language::English),
            "multi-state tweak {id} must NOT be hidden by hide_unavailable after scan"
        );
    }

    // Per-adapter TCP specs (compact 32-hex GUID format produced by make_tcp_interface_resource_id)
    // must trigger restart detection cleanly
    assert!(any_staged_spec_requires_restart(
        &catalog,
        &["tcp.tcpnodelay.11111111222233334444555555555555".to_owned()]
    ));

    // Entra ID (Azure AD) SID support alongside Local/AD SIDs
    assert!(is_valid_interactive_user_sid("S-1-5-21-100-200-300-1001"));
    assert!(is_valid_interactive_user_sid(
        "S-1-12-1-2492184930-1129481029-3918293812-401928374"
    ));
    assert!(!is_valid_interactive_user_sid("S-1-5-18"));
    assert!(!is_valid_interactive_user_sid("S-1-5-21-100-200-300-501"));
    assert!(!is_valid_interactive_user_sid("S-1-12-1-bad-sid"));
}

#[test]
fn p2_auto_idle_jittered_cadence_boot_tolerance_github_releases_and_settings_recovery() {
    // 1. Real Windows jittered ~2014 ms polling cadence over 30s must qualify cleanly!
    let now_ms = 1_760_000_000_000_i64;
    let start_ms = now_ms - 34_238;
    let jittered: Vec<(i64, f32, f64)> =
        (0..=16).map(|i| (start_ms + i * 2014, 3.2, 0.05)).collect();
    let ok = evaluate_settled_idle_window(&jittered, now_ms, true, false);
    assert!(
        ok.is_some(),
        "real 2014ms jittered 30s idle window must pass"
    );

    // 2. Same-boot sub-second / 5s jitter must NOT falsely trigger After Reboot
    assert!(!is_boot_strictly_later(
        Some("2026-12-07T08:00:00Z"),
        Some("2026-12-07T08:00:04Z")
    ));
    assert!(is_boot_strictly_later(
        Some("2026-12-07T08:00:00Z"),
        Some("2026-12-07T08:05:00Z")
    ));

    // 3. Default repository & /releases pre-release parsing + asset extraction
    assert_eq!(DEFAULT_GITHUB_UPDATES_REPO, "itsALONE/pc-detective");
    let sha_sample = "d453e39fdcc8d977444db1f5e1730ba0d96181294f8ba6e3b28b3875b97a40e3";
    let releases_json = serde_json::json!([
        {
            "tag_name": "v7.0.0-rc2",
            "name": "PC Detective v7.0.0-rc2",
            "draft": false,
            "prerelease": true,
            "html_url": "https://github.com/itsALONE/pc-detective/releases/tag/v7.0.0-rc2",
            "body": format!("SHA-256: `{sha_sample}` PCDetectiveX-7.0.0-rc2-Setup.exe"),
            "assets": [
                {
                    "name": "PCDetectiveX-7.0.0-rc2-Setup.exe",
                    "browser_download_url": "https://github.com/itsALONE/pc-detective/releases/download/v7.0.0-rc2/PCDetectiveX-7.0.0-rc2-Setup.exe"
                },
                {
                    "name": "PCDetectiveX-7.0.0-rc2-Setup.exe.sha256",
                    "browser_download_url": "https://github.com/itsALONE/pc-detective/releases/download/v7.0.0-rc2/PCDetectiveX-7.0.0-rc2-Setup.exe.sha256"
                }
            ]
        },
        {
            "tag_name": "v6.4.6",
            "name": "Old Stable",
            "draft": false,
            "prerelease": false,
            "html_url": "https://github.com/itsALONE/pc-detective/releases/tag/v6.4.6"
        }
    ]);
    let best = parse_github_releases_list_json(&releases_json, DEFAULT_GITHUB_UPDATES_REPO)
        .expect("parse releases list including pre-release");
    assert_eq!(best.tag_name, "v7.0.0-rc2");
    assert!(best.prerelease);
    assert!(best.can_self_update());
    assert!(is_newer_release("7.0.0-rc1", &best.tag_name));
    assert_eq!(best.expected_sha256.as_deref(), Some(sha_sample));

    // 4. Settings partial & malformed recovery preserves all 6 V7 fields + migrates old repo slug
    let partial_bad = r#"{
        "language": "Arabic",
        "ui_scale": "bad_type",
        "first_launch_setup_dismissed": true,
        "welcome_guide_completed": true,
        "monitoring_setup_completed": true,
        "last_verified_recovery_ready_utc": "2026-12-07T09:00:00Z",
        "auto_check_updates": false,
        "github_updates_repo": "pc-detective-x/pc-detective-x"
    }"#;
    let rep = AppSettings::from_json_str_with_report(partial_bad);
    assert!(rep.settings.first_launch_setup_dismissed);
    assert!(rep.settings.welcome_guide_completed);
    assert!(rep.settings.monitoring_setup_completed);
    assert_eq!(
        rep.settings.last_verified_recovery_ready_utc.as_deref(),
        Some("2026-12-07T09:00:00Z")
    );
    assert!(!rep.settings.auto_check_updates);
    assert_eq!(rep.settings.github_updates_repo, "itsALONE/pc-detective");

    let truncated = r#"{"welcome_guide_completed": true, "auto_check_updates": false, "monitoring_setup_completed": true, "github_updates_repo": "itsALONE/pc-detective", "broken"#;
    let rep2 = AppSettings::from_json_str_with_report(truncated);
    assert!(rep2.settings.welcome_guide_completed);
    assert!(!rep2.settings.auto_check_updates);
    assert!(rep2.settings.monitoring_setup_completed);
    assert_eq!(rep2.settings.github_updates_repo, "itsALONE/pc-detective");
}

#[test]
fn p3_and_p4_bidi_units_tatweel_single_update_pill_self_update_guards_and_localization() {
    // 1. Arabic BiDi keeps `4419 μs` intact (never reversed to `4419 sμ`), preserves `C:` & operators,
    //    and stays strictly idempotent with Tatweel U+0640.
    let oh_vis = shape_arabic_for_egui("الاستهلاك: 0.00% | 153 MB | 1552 KB (4419 μs)");
    assert!(
        oh_vis.contains("4419 μs"),
        "expected intact '4419 μs', got: {oh_vis}"
    );
    assert!(
        !oh_vis.contains("sμ"),
        "unit must never reverse to sμ: {oh_vis}"
    );

    let op_vis = shape_arabic_for_egui("القرص C: بمعامل >= 0.85 و < 10%");
    assert!(
        op_vis.contains("C:"),
        "drive letter C: must stay intact: {op_vis}"
    );
    assert!(
        op_vis.contains(">= 0.85"),
        ">= 0.85 must stay intact: {op_vis}"
    );

    let tatweel_once = shape_arabic_for_egui("تـشـخـيـص الـنـظـام");
    let tatweel_twice = shape_arabic_for_egui(&tatweel_once);
    assert_eq!(
        tatweel_once, tatweel_twice,
        "tatweel must preserve shaping idempotence"
    );

    // 2. Event channel localization & everyday search coverage
    assert_eq!(
        localized_event_channel("System", Language::Arabic),
        "النظام"
    );
    assert_eq!(
        localized_event_channel("Application", Language::Arabic),
        "التطبيقات"
    );
    assert_eq!(
        localized_event_channel("System", Language::English),
        "System"
    );
    let catalog = catalog().expect("embedded catalog");
    assert!(matches_tweak_search(&catalog["svc.wsearch"], "فهرسة"));

    // 3. In-app self-update URL validation, checksum parsing, launcher script & safety blocks
    assert!(validate_github_asset_download_url(
        "https://github.com/itsALONE/pc-detective/releases/download/v7.1.0/PCDetectiveX-7.1.0-Setup.exe",
        DEFAULT_GITHUB_UPDATES_REPO
    )
    .is_some());
    assert!(validate_github_asset_download_url(
        "https://evil.example/itsALONE/pc-detective/releases/download/v7.1.0/PCDetectiveX-7.1.0-Setup.exe",
        DEFAULT_GITHUB_UPDATES_REPO
    )
    .is_none());
    assert!(validate_github_asset_download_url(
        "https://github.com/other/repo/releases/download/v7.1.0/PCDetectiveX-7.1.0-Setup.exe",
        DEFAULT_GITHUB_UPDATES_REPO
    )
    .is_none());

    let sums = "D453E39FDCC8D977444DB1F5E1730BA0D96181294F8BA6E3B28B3875B97A40E3  PCDetectiveX-7.1.0-Setup.exe\n";
    assert_eq!(
        parse_sha256_for_asset(sums, "PCDetectiveX-7.1.0-Setup.exe").as_deref(),
        Some("d453e39fdcc8d977444db1f5e1730ba0d96181294f8ba6e3b28b3875b97a40e3")
    );
    let script = build_self_update_launcher_script(
        4242,
        Path::new(r"C:\Temp\PCDetectiveX-7.1.0-Setup.exe"),
        Path::new(r"C:\Program Files\PC Detective X\pc-detective-x.exe"),
        Path::new(r"C:\Temp\pcdx-upd"),
    );
    assert!(script.contains("$targetPid = 4242"));
    assert!(script.contains("PCDetectiveX-7.1.0-Setup.exe"));
    assert!(script.contains("pc-detective-x.exe"));

    let mut ctrl = UpdateCheckerController::new();
    ctrl.set_status_for_test(UpdateStatus::UpdateAvailable(ReleaseInfo {
        tag_name: "v7.1.0".into(),
        release_name: "PC Detective v7.1.0".into(),
        html_url: "https://github.com/itsALONE/pc-detective/releases/tag/v7.1.0".into(),
        installer_asset_name: Some("PCDetectiveX-7.1.0-Setup.exe".into()),
        installer_download_url: Some(
            "https://github.com/itsALONE/pc-detective/releases/download/v7.1.0/PCDetectiveX-7.1.0-Setup.exe"
                .into(),
        ),
        checksum_asset_url: Some(
            "https://github.com/itsALONE/pc-detective/releases/download/v7.1.0/PCDetectiveX-7.1.0-Setup.exe.sha256"
                .into(),
        ),
        ..Default::default()
    }));
    // Safe Mode & active game MUST block self-update
    ctrl.start_self_update(DEFAULT_GITHUB_UPDATES_REPO, true, false, false);
    assert!(matches!(ctrl.self_update, SelfUpdateStatus::Failed { .. }));
    ctrl.start_self_update(DEFAULT_GITHUB_UPDATES_REPO, false, false, true);
    assert!(matches!(ctrl.self_update, SelfUpdateStatus::Failed { .. }));
    // Runtime Safe Mode sync clears UpdateAvailable immediately
    ctrl.sync_safe_mode(true);
    assert_eq!(ctrl.status, UpdateStatus::BlockedBySafeMode);
    assert!(!ctrl.has_update());

    // 4. Headless UI check: Settings shows repo `itsALONE/pc-detective` + `Update` button,
    //    and Top Bar shows single Update Available badge (zero duplicate pills).
    let work_dir = std::env::temp_dir().join(format!("pcdx_p4_ui_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work_dir);
    std::fs::create_dir_all(&work_dir).unwrap();
    let telemetry = Arc::new(TelemetryStore::open(&work_dir.join("telemetry.redb")).unwrap());
    let ctx = egui::Context::default();
    configure_workstation_theme_and_fonts(&ctx);
    let mut app = PcDetectiveApp::new_headless_for_test(
        Arc::clone(&telemetry),
        AppSettings {
            language: Language::English,
            view_mode: UiViewMode::Simple,
            welcome_guide_completed: true,
            ..Default::default()
        },
        Vec::new(),
        Vec::new(),
        None,
        ScreenTab::SettingsAndPerformance,
    );
    app.set_update_status_for_test(UpdateStatus::UpdateAvailable(ReleaseInfo {
        tag_name: "v7.1.0".into(),
        release_name: "PC Detective v7.1.0".into(),
        html_url: "https://github.com/itsALONE/pc-detective/releases/tag/v7.1.0".into(),
        installer_asset_name: Some("PCDetectiveX-7.1.0-Setup.exe".into()),
        installer_download_url: Some(
            "https://github.com/itsALONE/pc-detective/releases/download/v7.1.0/PCDetectiveX-7.1.0-Setup.exe"
                .into(),
        ),
        checksum_asset_url: Some(
            "https://github.com/itsALONE/pc-detective/releases/download/v7.1.0/PCDetectiveX-7.1.0-Setup.exe.sha256"
                .into(),
        ),
        ..Default::default()
    }));
    let mut rendered = String::new();
    for _ in 0..3 {
        let out = ctx.run(
            RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1920.0, 1080.0),
                )),
                ..Default::default()
            },
            |c| app.render_ui_frame_for_test(c),
        );
        rendered = collect_rendered_text(&out);
    }
    assert!(rendered.contains("github.com/itsALONE/pc-detective"));
    assert!(rendered.contains("Available: v7.1.0"));
    assert!(rendered.contains("Update Available: v7.1.0"));
    assert!(rendered.lines().any(|l| l.trim() == "Update"));
    let _ = std::fs::remove_dir_all(&work_dir);
}
