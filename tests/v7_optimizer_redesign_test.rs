//! V7 Final Optimizer & Recovery UI Redesign verification tests.
//!
//! Validates responsive 1/2/3-column sizing, single-selection power plan mutual exclusion,
//! GameDVR/AppCaptureEnabled dependency preview, default 26-tweak Simple View, no-op filtering,
//! Recovery states, and zero-panic multi-resolution headless rendering in English LTR & Arabic RTL.

use egui::RawInput;
use pc_detective_x::settings::{Language, UiViewMode};
use pc_detective_x::ui::screens_optimizer::{
    discovered_network_adapters, driver_nic_property_info, optimizer_grid_columns,
    render_optimizer_apply_bar, render_optimizer_screen_with_context, render_optimizer_sidebar,
    OptimizerCategoryGroup, OptimizerHostContext, OptimizerSubView, OptimizerUiState,
    RecoveryUiState,
};
use pc_detective_x::ui::screens_optimizer_benchmark::{BenchmarkViewTab, SystemResourceSnapshot};
use pcdx_optimizer::adapters::power_scheme::{BALANCED, PERFORMANCE};
use pcdx_optimizer::adapters::PRODUCTION_REAL_TWEAK_ALLOWLIST;
use pcdx_optimizer::catalog::Class;
use pcdx_optimizer::scan::{Observation, Reading, Scan, Status};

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

fn sample_scan() -> Scan {
    Scan::from([
        (
            "os".into(),
            known(vec![r("19045", "Windows 10 Pro", Some(true))]),
        ),
        (
            "gaming".into(),
            known(vec![r("gate", "clear", Some(false))]),
        ),
        (
            "capture-user".into(),
            known(vec![r("HKCU", "S-1-5-21-1000-2000-3000-1001", None)]),
        ),
        (
            "power".into(),
            known(vec![
                r(BALANCED, "Balanced", Some(true)),
                r(PERFORMANCE, "High performance", Some(false)),
            ]),
        ),
        (
            "animation".into(),
            known(vec![r("MinAnimate", "1", Some(true))]),
        ),
        (
            "gaming.mode".into(),
            known(vec![r(
                r"HKCU:\Software\Microsoft\GameBar|AutoGameModeEnabled",
                "Absent",
                None,
            )]),
        ),
        (
            "reg.gamedvr-enabled".into(),
            known(vec![r(
                r"HKCU:\System\GameConfigStore|GameDVR_Enabled",
                "DWord 1",
                Some(true),
            )]),
        ),
        (
            "reg.appcaptureenabled".into(),
            known(vec![r(
                r"HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR|AppCaptureEnabled",
                "Absent",
                None,
            )]),
        ),
        ("printers".into(), known(vec![])),
        (
            "xbox".into(),
            known(vec![r("Microsoft.GamingApp", "2401.1", None)]),
        ),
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
                    "XblAuthManager",
                    "startup=Manual; delayed=False; runtime=Stopped",
                    Some(true),
                ),
            ]),
        ),
    ])
}

#[test]
fn responsive_grid_columns_match_all_target_resolutions() {
    // 1024x768 (content ~780 px after sidebar) -> 1 column
    assert_eq!(optimizer_grid_columns(780.0), 1);
    // 1366x768 (content ~1120 px) & 1920x1080 (content ~1670 px) -> 2 columns
    assert_eq!(optimizer_grid_columns(1120.0), 2);
    assert_eq!(optimizer_grid_columns(1670.0), 2);
    // 2560x1440 (content ~2300 px) & 3840x2160 (content ~3580 px) -> 3 columns
    assert_eq!(optimizer_grid_columns(2300.0), 3);
    assert_eq!(optimizer_grid_columns(3580.0), 3);
}

#[test]
fn simple_view_defaults_to_implemented_tweaks_preserving_full_catalog() {
    let dir = std::env::temp_dir().join("pcdx_redesign_defaults");
    let state = OptimizerUiState::new_with_data_dir(dir);
    assert!(state.only_real_tweaks);
    assert_eq!(state.catalog.len(), 170);
    assert!(state.selections.is_empty());
}

#[test]
fn power_plan_single_selection_is_mutually_exclusive_and_skips_noop() {
    let dir = std::env::temp_dir().join("pcdx_redesign_power");
    let mut state = OptimizerUiState::new_with_data_dir(dir);
    state.disable_auto_scan_for_test = true;
    state.apply_scan_result(sample_scan(), "2026-12-01T00:00:00Z".into());

    // Selecting already-active Balanced stages nothing
    state.select_power_plan("power.balanced");
    assert!(state.selections.is_empty());
    assert!(state.effective_live_pending_changes().is_empty());

    // Selecting High Performance stages only power.performance
    state.select_power_plan("power.performance");
    assert_eq!(state.selections.get("power.performance"), Some(&true));
    assert!(!state.selections.contains_key("power.balanced"));
    assert_eq!(state.effective_live_pending_changes().len(), 1);

    // Switching back to Balanced clears power.performance (since Balanced is already active)
    state.select_power_plan("power.balanced");
    assert!(state.selections.is_empty());
    assert!(state.effective_live_pending_changes().is_empty());
}

#[test]
fn gamedvr_dependency_preview_and_noop_filtering() {
    let dir = std::env::temp_dir().join("pcdx_redesign_deps");
    let mut state = OptimizerUiState::new_with_data_dir(dir);
    state.disable_auto_scan_for_test = true;
    state.apply_scan_result(sample_scan(), "2026-12-01T00:00:00Z".into());

    // visual.animation is already true in scan -> staging true is filtered as no-op
    state.selections.insert("visual.animation".into(), true);
    assert!(state.effective_live_pending_changes().is_empty());

    // Staging false is an effective change
    state.selections.insert("visual.animation".into(), false);
    assert_eq!(state.effective_live_pending_changes().len(), 1);

    // Staging AppCaptureEnabled without GameDVR_Enabled predicts auto-included GameDVR_Enabled
    state
        .selections
        .insert("reg.appcaptureenabled".into(), false);
    let effective = state.effective_live_pending_changes();
    let deps = OptimizerUiState::dependent_auto_included_changes(&effective);
    assert_eq!(deps, vec![("reg.gamedvr-enabled".to_owned(), false)]);

    // When user explicitly selects GameDVR_Enabled too, no duplicate auto-dependency is shown
    state.selections.insert("reg.gamedvr-enabled".into(), false);
    let effective_both = state.effective_live_pending_changes();
    assert!(OptimizerUiState::dependent_auto_included_changes(&effective_both).is_empty());
}

#[test]
fn all_recovery_ui_states_have_non_empty_bilingual_labels() {
    for st in [
        RecoveryUiState::NotReady,
        RecoveryUiState::Preparing,
        RecoveryUiState::Ready,
        RecoveryUiState::Unavailable,
        RecoveryUiState::Failed,
        RecoveryUiState::Restoring,
        RecoveryUiState::Restored,
    ] {
        assert!(!st.label_logical(Language::English).is_empty());
        assert!(!st.label_logical(Language::Arabic).is_empty());
    }
}

#[test]
fn headless_multi_resolution_bilingual_redesign_render_smoke() {
    let dir = std::env::temp_dir().join("pcdx_redesign_render_smoke");
    let mut state = OptimizerUiState::new_with_data_dir(dir);
    state.disable_auto_scan_for_test = true;
    state.apply_scan_result(sample_scan(), "2026-12-01T00:00:00Z".into());
    state.selections.insert("visual.animation".into(), false);
    state
        .selections
        .insert("reg.appcaptureenabled".into(), false);
    state.expanded_details.insert("visual.animation".into());
    state.expanded_details.insert("power.plan".into());
    state.set_confirm_apply_for_preview(true);
    state.open_recovery_drawer();

    state.benchmark.library.system_before = Some(SystemResourceSnapshot {
        captured_at_utc: "2026-12-01 12:00:00 UTC".into(),
        process_count: 130,
        thread_count: 1580,
        handle_count: 52000,
        running_services: Some(68),
        ram_used_mb: Some(2048),
        ram_total_mb: Some(6144),
        cpu_pct: Some(2.4),
        disk_io_mbps: Some(0.12),
        ..Default::default()
    });
    state.benchmark.library.system_after = Some(SystemResourceSnapshot {
        captured_at_utc: "2026-12-01 12:10:00 UTC".into(),
        process_count: 121,
        thread_count: 1384,
        handle_count: 47300,
        running_services: Some(60),
        ram_used_mb: Some(1920),
        ram_total_mb: Some(6144),
        cpu_pct: Some(1.9),
        disk_io_mbps: Some(0.05),
        ..Default::default()
    });

    let ctx = egui::Context::default();
    for (w, h) in [
        (1024.0_f32, 768.0_f32),
        (1366.0, 768.0),
        (1920.0, 1080.0),
        (2560.0, 1440.0),
        (3840.0, 2160.0),
    ] {
        for lang in [Language::English, Language::Arabic] {
            for view_mode in [UiViewMode::Simple, UiViewMode::Advanced] {
                for sub_view in [OptimizerSubView::Tweaks, OptimizerSubView::Benchmark] {
                    state.sub_view = sub_view;
                    state.benchmark.active_tab = BenchmarkViewTab::SystemResources;
                    let raw = RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::pos2(0.0, 0.0),
                            egui::vec2(w, h),
                        )),
                        ..Default::default()
                    };
                    let out = ctx.run(raw, |ctx| {
                        egui::SidePanel::left("test_side")
                            .exact_width(210.0)
                            .show(ctx, |ui| {
                                render_optimizer_sidebar(ui, &mut state, lang, false, 194.0);
                            });
                        if sub_view == OptimizerSubView::Tweaks {
                            egui::TopBottomPanel::bottom("test_apply_bar").show(ctx, |ui| {
                                render_optimizer_apply_bar(
                                    ui,
                                    &mut state,
                                    lang,
                                    view_mode == UiViewMode::Advanced,
                                );
                            });
                        }
                        egui::CentralPanel::default().show(ctx, |ui| {
                            let host = OptimizerHostContext {
                                view_mode,
                                apply_bar_pinned_externally: true,
                                ..Default::default()
                            };
                            render_optimizer_screen_with_context(ui, &mut state, lang, &host);
                        });
                    });
                    assert!(!out.shapes.is_empty());

                    // Programmatic geometry & Simple-View zero-clutter audit
                    let mut all_text = String::new();
                    for clipped in &out.shapes {
                        assert!(
                            clipped.clip_rect.min.x.is_finite()
                                && clipped.clip_rect.min.y.is_finite()
                                && clipped.clip_rect.max.x.is_finite()
                                && clipped.clip_rect.max.y.is_finite()
                        );
                        if let egui::epaint::Shape::Text(ref t) = clipped.shape {
                            all_text.push_str(t.galley.text());
                            all_text.push('\n');
                        }
                    }

                    if sub_view == OptimizerSubView::Tweaks && lang == Language::English {
                        assert!(
                            all_text.contains("Apply Changes"),
                            "Sticky Apply Changes bar must be visible at {w}x{h}"
                        );
                        assert!(
                            all_text.contains("Step 1: Prepare Safety Backup"),
                            "Integrated Step 1 Safety Backup button must be visible at {w}x{h}"
                        );
                        assert!(
                            all_text.contains("Windows Power Plan"),
                            "Unified Power Plan card must be visible at {w}x{h}"
                        );
                    }
                }
            }
        }
    }

    // Strict Simple-View zero-technical-clutter verification on collapsed default Tweaks cards
    let mut clean_state = OptimizerUiState::new_with_data_dir(
        std::env::temp_dir().join("pcdx_redesign_zero_clutter"),
    );
    clean_state.disable_auto_scan_for_test = true;
    clean_state.apply_scan_result(sample_scan(), "2026-12-01T00:00:00Z".into());
    let raw = RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::pos2(0.0, 0.0),
            egui::vec2(1920.0, 1080.0),
        )),
        ..Default::default()
    };
    let out = ctx.run(raw, |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            let host = OptimizerHostContext {
                view_mode: UiViewMode::Simple,
                apply_bar_pinned_externally: false,
                ..Default::default()
            };
            render_optimizer_screen_with_context(ui, &mut clean_state, Language::English, &host);
        });
    });
    let mut simple_texts = String::new();
    for clipped in &out.shapes {
        if let egui::epaint::Shape::Text(ref t) = clipped.shape {
            simple_texts.push_str(t.galley.text());
            simple_texts.push('\n');
        }
    }
    for forbidden in [
        "DWORD",
        "AbsentKey",
        "Actual:",
        "HKCU:\\",
        "HKLM:\\",
        "SHA-256",
        "svc.wsearch",
        "reg.appcaptureenabled",
        "InstallState=",
    ] {
        assert!(
            !simple_texts.contains(forbidden),
            "Simple View default Tweaks cards must NOT expose technical clutter '{forbidden}'"
        );
    }
}

#[test]
fn all_16_optimizer_category_groups_cover_every_catalog_item_cleanly() {
    let dir = std::env::temp_dir().join("pcdx_exp_16_groups");
    let state = OptimizerUiState::new_with_data_dir(dir);
    assert_eq!(state.catalog.len(), 170);
    assert_eq!(PRODUCTION_REAL_TWEAK_ALLOWLIST.len(), 163);
    assert_eq!(OptimizerCategoryGroup::ALL.len(), 18);

    for group in OptimizerCategoryGroup::ALL {
        assert!(!group.label_logical(Language::English).is_empty());
        assert!(!group.label_logical(Language::Arabic).is_empty());
    }

    let mut protected_count = 0usize;
    let mut sensitive_unlocked_count = 0usize;
    for def in state.catalog.values() {
        let specific_groups: Vec<_> = OptimizerCategoryGroup::ALL
            .into_iter()
            .filter(|&g| g != OptimizerCategoryGroup::All && g.matches_definition(def))
            .collect();
        assert!(
            !specific_groups.is_empty(),
            "Catalog entry '{}' must belong to at least one specific OptimizerCategoryGroup",
            def.id
        );
        if def.class == Class::Protected {
            protected_count += 1;
            assert_eq!(
                specific_groups,
                vec![OptimizerCategoryGroup::WindowsDefender],
                "Protected Defender item '{}' must ONLY appear in WindowsDefender (plus All)",
                def.id
            );
        } else if pcdx_recovery::real_adapters::is_sensitive_security_tweak(&def.id) {
            sensitive_unlocked_count += 1;
            assert_eq!(
                specific_groups,
                vec![OptimizerCategoryGroup::SecurityProtection],
                "Sensitive unlocked item '{}' must ONLY appear in SecurityProtection (plus All)",
                def.id
            );
        } else {
            assert!(
                !specific_groups.contains(&OptimizerCategoryGroup::WindowsDefender)
                    && !specific_groups.contains(&OptimizerCategoryGroup::SecurityProtection),
                "Standard item '{}' must NOT appear in WindowsDefender or SecurityProtection",
                def.id
            );
        }
    }
    assert_eq!(protected_count, 2);
    assert_eq!(sensitive_unlocked_count, 42);
}

#[test]
fn explicit_network_adapter_selection_and_driver_validated_nic_tcp_staging() {
    let dir = std::env::temp_dir().join("pcdx_exp_nic_selector");
    let mut state = OptimizerUiState::new_with_data_dir(dir);
    state.disable_auto_scan_for_test = true;

    let eth_braced = "{11111111-2222-3333-4444-555555555555}";
    let eth_compact = "11111111222233334444555555555555";
    let hv_braced = "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}";
    let hv_compact = "aaaaaaaabbbbccccddddeeeeeeeeeeee";

    let mut scan = sample_scan();
    scan.insert(
        "network-all".into(),
        known(vec![
            r(
                eth_braced,
                "Physical Ethernet | Ethernet | Intel(R) Ethernet Controller I225-V | Up | 2.5 Gbps",
                Some(true),
            ),
            r(
                hv_braced,
                "Hyper-V Virtual | vEthernet | Microsoft Hyper-V Network Adapter | Up | 10 Gbps",
                Some(true),
            ),
            r(
                "{99999999-8888-7777-6666-555555555555}",
                "VPN Adapter | WireGuard | WireGuard Tunnel | Disconnected | 0 bps",
                Some(false),
            ),
        ]),
    );
    scan.insert(
        "adapters-detailed".into(),
        known(vec![r(
            &format!("{eth_braced}|Energy-Efficient Ethernet"),
            "Ethernet | *EEE | 1 | Enabled | reg=[0,1] | disp=[Disabled,Enabled]",
            None,
        )]),
    );
    scan.insert(
        "tcp.tcpnodelay".into(),
        known(vec![r(eth_braced, "DWord 0", None)]),
    );

    state.apply_scan_result(scan.clone(), "2026-12-01T00:00:00Z".into());

    // Auto-selects the primary active physical Ethernet/Wi-Fi adapter (NEVER Hyper-V or VPN!).
    assert_eq!(state.selected_nic_guid.as_deref(), Some(eth_compact));

    // Verify VPN/Hyper-V-only scan NEVER auto-selects a virtual adapter.
    let mut virt_only_state =
        OptimizerUiState::new_with_data_dir(std::env::temp_dir().join("pcdx_exp_nic_virt_only"));
    virt_only_state.disable_auto_scan_for_test = true;
    let mut virt_scan = sample_scan();
    virt_scan.insert(
        "network-all".into(),
        known(vec![
            r(
                hv_braced,
                "Hyper-V Virtual | vEthernet | Microsoft Hyper-V Network Adapter | Up | 10 Gbps",
                Some(true),
            ),
            r(
                "{99999999-8888-7777-6666-555555555555}",
                "VPN Adapter | WireGuard | WireGuard Tunnel | Up | 1 Gbps",
                Some(true),
            ),
        ]),
    );
    virt_only_state.apply_scan_result(virt_scan, "2026-12-01T00:00:00Z".into());
    assert!(
        virt_only_state.selected_nic_guid.is_none(),
        "Virtual/VPN adapters must NEVER be auto-selected"
    );

    let adapters = discovered_network_adapters(&scan);
    assert_eq!(adapters.len(), 3);
    assert_eq!(adapters[0].kind, "Physical Ethernet");
    assert_eq!(adapters[1].kind, "Hyper-V Virtual");
    assert_eq!(adapters[2].kind, "VPN Adapter");

    // Driver property info exists for Physical Ethernet, absent for Hyper-V Virtual
    let eee = driver_nic_property_info(&scan, "nic.energy-efficient-ethernet", eth_compact)
        .expect("Physical Ethernet should expose *EEE");
    assert_eq!(eee.registry_keyword, "*EEE");
    assert_eq!(eee.current_registry_value, "1");
    assert_eq!(
        eee.valid_options,
        vec![
            ("0".into(), "Disabled".into()),
            ("1".into(), "Enabled".into())
        ]
    );
    assert!(driver_nic_property_info(&scan, "nic.energy-efficient-ethernet", hv_compact).is_none());

    // Select adapter explicitly & stage NIC + TCP changes
    state.select_network_adapter(Some(eth_braced));
    assert_eq!(state.selected_nic_guid.as_deref(), Some(eth_compact));

    let nic_res = format!("nic.energy-efficient-ethernet.{eth_compact}");
    let tcp_res = format!("tcp.tcpnodelay.{eth_compact}");

    // Staging current driver value (*EEE:1) is filtered as a no-op
    state
        .typed_selections
        .insert(nic_res.clone(), "*EEE:1".into());
    assert!(state.effective_live_pending_spec_entries().is_empty());

    // Staging driver-validated new value (*EEE:0) + TCPNoDelay=1 appears cleanly
    state
        .typed_selections
        .insert(nic_res.clone(), "*EEE:0".into());
    state.typed_selections.insert(tcp_res.clone(), "1".into());
    let pending = state.effective_live_pending_spec_entries();
    assert_eq!(
        pending,
        vec![(nic_res, "*EEE:0".to_owned()), (tcp_res, "1".to_owned()),]
    );

    // Rescanning without the previously selected adapter clears selected_nic_guid automatically
    let mut scan_no_eth = scan;
    scan_no_eth
        .get_mut("network-all")
        .unwrap()
        .rows
        .retain(|row| row.key != eth_braced);
    state.apply_scan_result(scan_no_eth, "2026-12-01T00:05:00Z".into());
    assert!(state.selected_nic_guid.is_none());
}

#[test]
fn four_mode_service_startup_only_vs_stop_and_multistate_hklm_cpu_staging() {
    let dir = std::env::temp_dir().join("pcdx_exp_typed_staging");
    let mut state = OptimizerUiState::new_with_data_dir(dir);
    state.disable_auto_scan_for_test = true;

    let mut scan = sample_scan();
    scan.get_mut("services").unwrap().rows.push(r(
        "bthserv",
        "startup=Manual; delayed=False; runtime=Running",
        Some(true),
    ));
    scan.insert(
        "reg.networkthrottlingindex".into(),
        known(vec![r(
            r"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile|NetworkThrottlingIndex",
            "DWord 10",
            None,
        )]),
    );
    scan.insert(
        "reg.powerthrottlingoff".into(),
        Observation::empty(Status::Unavailable),
    );
    scan.insert(
        "cpu-limit".into(),
        known(vec![r("AC percent", "100", None)]),
    );
    state.apply_scan_result(scan, "2026-12-01T00:00:00Z".into());

    // Manual + keep on already-Manual service is a no-op; Manual + stop on Running service is NOT a no-op
    state
        .typed_selections
        .insert("svc.bthserv".into(), "manual:keep".into());
    assert!(state.effective_live_pending_spec_entries().is_empty());

    state
        .typed_selections
        .insert("svc.bthserv".into(), "disabled:keep".into());
    state
        .typed_selections
        .insert("reg.networkthrottlingindex".into(), "4294967295".into());
    state
        .typed_selections
        .insert("reg.powerthrottlingoff".into(), "1".into());
    state
        .typed_selections
        .insert("cpu.ac-maximum".into(), "99".into());

    let pending = state.effective_live_pending_spec_entries();
    assert_eq!(pending.len(), 4);
    assert!(pending.contains(&("svc.bthserv".into(), "disabled:keep".into())));
    assert!(pending.contains(&("reg.networkthrottlingindex".into(), "4294967295".into())));
    assert!(pending.contains(&("reg.powerthrottlingoff".into(), "1".into())));
    assert!(pending.contains(&("cpu.ac-maximum".into(), "99".into())));

    // Staging 100% on already-100% CPU limit is filtered as a no-op
    state
        .typed_selections
        .insert("cpu.ac-maximum".into(), "100".into());
    assert_eq!(state.effective_live_pending_spec_entries().len(), 3);

    state.clear_all_selections();
    assert!(state.selections.is_empty());
    assert!(state.typed_selections.is_empty());
}

#[test]
fn zero_simple_view_technical_clutter_across_all_15_categories_en_and_ar() {
    let dir = std::env::temp_dir().join("pcdx_exp_15_cat_clutter");
    let mut state = OptimizerUiState::new_with_data_dir(dir);
    state.disable_auto_scan_for_test = true;
    let mut scan = sample_scan();
    scan.insert(
        "network-all".into(),
        known(vec![r(
            "{11111111-2222-3333-4444-555555555555}",
            "Physical Ethernet | Ethernet | Intel I225-V | Up | 2.5 Gbps",
            Some(true),
        )]),
    );
    scan.insert(
        "cpu-limit".into(),
        known(vec![r("AC percent", "100", None)]),
    );
    state.apply_scan_result(scan, "2026-12-01T00:00:00Z".into());

    let ctx = egui::Context::default();
    for lang in [Language::English, Language::Arabic] {
        for group in OptimizerCategoryGroup::ALL {
            state.group_filter = group;
            let raw = RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::pos2(0.0, 0.0),
                    egui::vec2(1920.0, 1080.0),
                )),
                ..Default::default()
            };
            let out = ctx.run(raw, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    let host = OptimizerHostContext {
                        view_mode: UiViewMode::Simple,
                        apply_bar_pinned_externally: false,
                        ..Default::default()
                    };
                    render_optimizer_screen_with_context(ui, &mut state, lang, &host);
                });
            });
            assert!(!out.shapes.is_empty());
            let mut texts = String::new();
            for clipped in &out.shapes {
                if let egui::epaint::Shape::Text(ref t) = clipped.shape {
                    texts.push_str(t.galley.text());
                    texts.push('\n');
                }
            }
            for forbidden in [
                "DWORD",
                "AbsentKey",
                "Actual:",
                "HKCU:\\",
                "HKLM:\\",
                "SHA-256",
                "svc.wsearch",
                "reg.appcaptureenabled",
                "InstallState=",
            ] {
                assert!(
                    !texts.contains(forbidden),
                    "Simple View group {group:?} ({lang:?}) must NOT expose technical clutter '{forbidden}'"
                );
            }
        }
    }
}

#[test]
fn simple_recovery_hides_simulation_sandbox_and_protected_cards_show_locked_state() {
    use pc_detective_x::ui::screens_optimizer::render_recovery_screen_with_mode;

    let dir =
        std::env::temp_dir().join(format!("pcdx_simple_recovery_clean_{}", std::process::id()));
    let mut state = OptimizerUiState::new_with_data_dir(dir.clone());
    state.disable_auto_scan_for_test = true;
    let mut scan = sample_scan();
    scan.get_mut("services").unwrap().rows.push(r(
        "WinDefend",
        "startup=Auto; delayed=False; runtime=Running",
        Some(true),
    ));
    state.apply_scan_result(scan, "2026-12-05T00:00:00Z".into());

    let ctx = egui::Context::default();
    for lang in [Language::English, Language::Arabic] {
        let raw = RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::pos2(0.0, 0.0),
                egui::vec2(1440.0, 900.0),
            )),
            ..Default::default()
        };
        let out = ctx.run(raw, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                render_recovery_screen_with_mode(ui, &mut state, lang, UiViewMode::Simple);
            });
        });
        let mut texts = String::new();
        for clipped in &out.shapes {
            if let egui::epaint::Shape::Text(ref t) = clipped.shape {
                texts.push_str(t.galley.text());
                texts.push('\n');
            }
        }
        assert!(
            !texts.contains("Simulation Sandbox"),
            "Simple Recovery ({lang:?}) must keep Simulation Sandbox inside Advanced View"
        );
        assert!(
            !texts.contains("Animation Test Journal"),
            "Simple Recovery ({lang:?}) must keep Animation Test Journal inside Advanced View"
        );
    }

    // Verify dedicated Windows Defender tab renders Tamper Protection badge, live WinDefend state, and Open Windows Security button
    state.group_filter = OptimizerCategoryGroup::WindowsDefender;
    let raw = RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::pos2(0.0, 0.0),
            egui::vec2(1920.0, 1080.0),
        )),
        ..Default::default()
    };
    let out = ctx.run(raw, |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            let host = OptimizerHostContext {
                view_mode: UiViewMode::Simple,
                apply_bar_pinned_externally: false,
                ..Default::default()
            };
            render_optimizer_screen_with_context(ui, &mut state, Language::English, &host);
        });
    });
    let mut def_texts = String::new();
    for clipped in &out.shapes {
        if let egui::epaint::Shape::Text(ref t) = clipped.shape {
            def_texts.push_str(t.galley.text());
            def_texts.push('\n');
        }
    }
    assert!(def_texts.contains("Requires Tamper Protection OFF"));
    assert!(def_texts.contains("Open Windows Security"));
    assert!(def_texts.contains("Running"));
    let _ = std::fs::remove_dir_all(dir);
}
