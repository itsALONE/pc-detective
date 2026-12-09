//! Integration & headless UI regression tests for PC Detective 1.0.1 Essential Apps
//! (Post-Format Official `winget` Installer), top-bar AppArea::EssentialApps navigation,
//! expanded 65-app curated catalog with real embedded 48x48 PNG icons, per-app Delete button,
//! strict UAC-cancel/0x800401F5/post-action verification, and clean 1.0.1 version bump.
//! Strictly read-only / dry-run: never invokes `winget install` or mutates host OS state.

use crossbeam_channel::bounded;
use egui::{CentralPanel, Context, RawInput, Rect};
use pc_detective_x::diagnostics::update_checker::{
    format_app_display_version, APP_BUILD_LABEL, APP_RELEASE_VERSION,
};
use pc_detective_x::settings::Language;
use pc_detective_x::ui::screens_essential_apps::{
    render_essential_apps_screen, render_essential_apps_sidebar,
};
use pc_detective_x::ui::{configure_workstation_theme_and_fonts, AppArea, ScreenTab};
use pc_detective_x::windows::winget_apps::{
    build_winget_install_args, build_winget_uninstall_args, build_winget_uninstall_by_name_args,
    classify_winget_install_exit, classify_winget_uninstall_attempt,
    combine_winget_and_registry_detection, decode_embedded_png_rgba,
    execute_install_queue_with_runner, execute_uninstall_smart_with_runners,
    execute_uninstall_with_runner, parse_winget_list_output, AppCategory, AppInstallStatus,
    AppPreset, EssentialAppsState, HybridDetectionResult, QueueWorkerMessage,
    RegistryUninstallEntry, UninstallAttempt, UninstallWorkerMessage, WingetAvailability,
    ESSENTIAL_APPS, HRESULT_CO_E_APPNOTFOUND,
};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};

#[test]
fn version_1_0_1_is_consistent_across_crate_and_updater() {
    assert_eq!(env!("CARGO_PKG_VERSION"), "1.0.1");
    assert_eq!(APP_RELEASE_VERSION, "1.0.1");
    assert_eq!(APP_BUILD_LABEL, "1.0.1");
    assert_eq!(format_app_display_version(), "1.0.1");
}

#[test]
fn essential_apps_is_top_level_app_area_with_bilingual_labels() {
    assert!(AppArea::ALL.contains(&AppArea::EssentialApps));
    assert_eq!(ScreenTab::all().len(), 15);
    assert_eq!(
        AppArea::EssentialApps.label_logical(Language::English),
        "Essential Apps"
    );
    assert_eq!(
        AppArea::EssentialApps.label_logical(Language::Arabic),
        "التطبيقات الأساسية"
    );
    assert_eq!(
        AppArea::from_arg("essential_apps"),
        Some(AppArea::EssentialApps)
    );
    assert_eq!(AppArea::from_arg("apps"), Some(AppArea::EssentialApps));
}

#[test]
fn essential_apps_catalog_contains_all_65_verified_official_apps_with_real_png_icons() {
    let required_ids = [
        // Browsers (3)
        "Brave.Brave",
        "Google.Chrome",
        "Mozilla.Firefox",
        // Gaming Launchers (7)
        "Valve.Steam",
        "EpicGames.EpicGamesLauncher",
        "ElectronicArts.EADesktop",
        "Ubisoft.Connect",
        "Blizzard.BattleNet",
        "GOG.Galaxy",
        "Playnite.Playnite",
        // AI & Dev (12)
        "Anthropic.Claude",
        "OpenAI.Codex",
        "Google.Antigravity",
        "Microsoft.VisualStudioCode",
        "Git.Git",
        "Notion.Notion",
        "Anysphere.Cursor",
        "Python.Python.3.13",
        "OpenJS.NodeJS.LTS",
        "Microsoft.WindowsTerminal",
        "Microsoft.PowerShell",
        "Obsidian.Obsidian",
        // Security & Drivers (8 — HitmanPro omitted: not published on Winget)
        "Malwarebytes.Malwarebytes",
        "Cloudflare.Warp",
        "Bitwarden.Bitwarden",
        "XP8CLZL93F5Z4P", // NVIDIA App (official msstore)
        "Logitech.GHUB",
        "Rem0o.FanControl",
        "SteelSeries.GG",
        "RazerInc.RazerInstaller.Synapse4",
        // Comms & Media (11)
        "Discord.Discord",
        "OBSProject.OBSStudio",
        "Spotify.Spotify",
        "Stremio.Stremio",
        "Telegram.TelegramDesktop",
        "9NKSQGP7F2NH", // WhatsApp (official msstore)
        "Audacity.Audacity",
        "HandBrake.HandBrake",
        "Daum.PotPlayer",
        "MedalB.V.Medal",
        "Streamlabs.Streamlabs",
        // Essential Utilities (21)
        "7zip.7zip",
        "RARLab.WinRAR",
        "RevoUninstaller.RevoUninstaller",
        "voidtools.Everything",
        "AntibodySoftware.WizTree",
        "CrystalDewWorld.CrystalDiskInfo",
        "Rufus.Rufus",
        "File-New-Project.EarTrumpet",
        "ShareX.ShareX",
        "qBittorrent.qBittorrent",
        "VideoLAN.VLC",
        "Notepad++.Notepad++",
        "REALiX.HWiNFO",
        "Guru3D.Afterburner",
        "CPUID.CPU-Z",
        "TechPowerUp.GPU-Z",
        "Microsoft.PowerToys",
        "LocalSend.LocalSend",
        "DuongDieuPhap.ImageGlass",
        "SumatraPDF.SumatraPDF",
        "BleachBit.BleachBit",
        // Gaming Runtimes (3)
        "Microsoft.VCRedist.2015+.x64",
        "Microsoft.VCRedist.2015+.x86",
        "Microsoft.DirectX",
    ];
    assert_eq!(ESSENTIAL_APPS.len(), required_ids.len());
    for id in required_ids {
        let spec = ESSENTIAL_APPS
            .iter()
            .find(|a| a.winget_id == id)
            .unwrap_or_else(|| panic!("missing required catalog app {id}"));
        assert!(build_winget_install_args(id).is_some());
        assert!(build_winget_uninstall_args(id).is_some());
        let decoded = decode_embedded_png_rgba(spec.icon_png)
            .unwrap_or_else(|| panic!("failed to decode embedded PNG icon for {id}"));
        assert_eq!(decoded.1, 48, "icon width mismatch for {id}");
        assert_eq!(decoded.2, 48, "icon height mismatch for {id}");
    }
    assert_eq!(AppCategory::ALL.len(), 7);
    let expected_cat_counts = [
        (AppCategory::Browsers, 3usize),
        (AppCategory::GamingLaunchers, 7),
        (AppCategory::AiAndDev, 12),
        (AppCategory::SecurityAndDrivers, 8),
        (AppCategory::CommsAndMedia, 11),
        (AppCategory::EssentialUtilities, 21),
        (AppCategory::GamingRuntimes, 3),
    ];
    for (cat, expected_count) in expected_cat_counts {
        let actual = ESSENTIAL_APPS.iter().filter(|a| a.category == cat).count();
        assert_eq!(
            actual, expected_count,
            "category count mismatch for {cat:?}"
        );
    }
}

#[test]
fn essential_apps_screen_and_sidebar_render_cleanly_in_en_and_ar_across_all_states() {
    let ctx = Context::default();
    configure_workstation_theme_and_fonts(&ctx);

    let scenarios: Vec<(WingetAvailability, bool, Vec<String>, bool)> = vec![
        (
            WingetAvailability::Available {
                version: "v1.29.380".to_owned(),
            },
            false,
            vec![],
            false,
        ),
        (
            WingetAvailability::Missing {
                reason_en: "winget missing".to_owned(),
                reason_ar: "winget غير متوفر".to_owned(),
            },
            false,
            vec![],
            false,
        ),
        (
            WingetAvailability::Available {
                version: "v1.29.380".to_owned(),
            },
            false,
            vec!["Call of Duty".to_owned()],
            true,
        ),
        (WingetAvailability::Unchecked, true, vec![], false),
    ];

    for (avail, safe_mode, active_games, confirm_gaming) in scenarios {
        for lang in [Language::English, Language::Arabic] {
            let mut state = EssentialAppsState {
                availability: avail.clone(),
                disable_auto_scan_for_test: true,
                scan_requested_once: true,
                pending_gaming_warning_confirm: confirm_gaming,
                ..Default::default()
            };
            state.installed_ids.insert("Valve.Steam".to_owned());
            state.installed_ids.insert("Brave.Brave".to_owned());
            state.installed_ids.insert("Google.Antigravity".to_owned());
            state.apply_preset(AppPreset::GamerPack);
            state
                .statuses
                .insert("Discord.Discord".to_owned(), AppInstallStatus::Installing);
            state
                .statuses
                .insert("OBSProject.OBSStudio".to_owned(), AppInstallStatus::Pending);
            state
                .statuses
                .insert("Brave.Brave".to_owned(), AppInstallStatus::Deleting);
            state
                .statuses
                .insert("Rufus.Rufus".to_owned(), AppInstallStatus::Cancelled);
            state.statuses.insert(
                "Bitwarden.Bitwarden".to_owned(),
                AppInstallStatus::Uninstalled,
            );
            state.statuses.insert(
                "Microsoft.DirectX".to_owned(),
                AppInstallStatus::Failed {
                    reason_en: "Network timeout".to_owned(),
                    reason_ar: "انتهت مهلة الاتصال".to_owned(),
                },
            );
            if confirm_gaming {
                state.pending_delete_confirm_id = Some("Valve.Steam".to_owned());
            }

            let raw = RawInput {
                screen_rect: Some(Rect::from_min_size(
                    egui::pos2(0.0, 0.0),
                    egui::vec2(1600.0, 900.0),
                )),
                ..Default::default()
            };
            let out = ctx.run(raw, |ctx| {
                CentralPanel::default().show(ctx, |ui| {
                    render_essential_apps_sidebar(ui, &mut state, lang, false, 220.0);
                    render_essential_apps_screen(ui, &mut state, lang, safe_mode, &active_games);
                });
            });
            assert!(!out.shapes.is_empty());
        }
    }
}

#[test]
fn dry_run_queue_updates_state_machine_and_parser_detects_installed_badges() {
    let mut state = EssentialAppsState {
        disable_auto_scan_for_test: true,
        ..Default::default()
    };
    let parsed = parse_winget_list_output(
        "Name           Id                  Version\n\
         ------------------------------------------\n\
         Steam          Valve.Steam         2.10\n\
         Antigravity    Google.Antigravity  2.38.0\n\
         Discord        Discord.Discord     1.0.9\n",
    );
    state.installed_ids = parsed;
    assert!(state.installed_ids.contains("Valve.Steam"));
    assert!(state.installed_ids.contains("Google.Antigravity"));
    assert!(state.installed_ids.contains("Discord.Discord"));

    state.apply_preset(AppPreset::FreshFormat);
    assert!(!state.selected_ids.contains("Valve.Steam"));
    assert!(state.selected_ids.contains("7zip.7zip"));
    assert!(state.selected_ids.contains("voidtools.Everything"));

    let (tx, rx) = bounded(16);
    let cancel = AtomicBool::new(false);
    execute_install_queue_with_runner(
        &["7zip.7zip".to_owned(), "XP8CLZL93F5Z4P".to_owned()],
        &cancel,
        &tx,
        |_, _| AppInstallStatus::Installed,
        || {
            Some(HashSet::from([
                "7zip.7zip".to_owned(),
                "XP8CLZL93F5Z4P".to_owned(),
            ]))
        },
    );
    let msgs: Vec<QueueWorkerMessage> = rx.try_iter().collect();
    assert!(msgs.iter().any(|m| matches!(
        m,
        QueueWorkerMessage::Finished {
            installed_count: 2,
            failed_count: 0,
            cancelled_count: 0,
            cancelled: false
        }
    )));
    assert!(!cancel.load(Ordering::Relaxed));
}

#[test]
fn uac_cancelled_or_nonzero_winget_exit_never_marks_app_installed_or_completed_cleanly() {
    let mut state = EssentialAppsState {
        disable_auto_scan_for_test: true,
        ..Default::default()
    };
    let (tx, rx) = bounded(16);
    let cancel = AtomicBool::new(false);

    // Simulate UAC cancel (0x800704C7 / ERROR_CANCELLED = 1223) and winget cancel (0x8A15000F)
    execute_install_queue_with_runner(
        &["7zip.7zip".to_owned(), "Rufus.Rufus".to_owned()],
        &cancel,
        &tx,
        |id, _| {
            if id == "7zip.7zip" {
                classify_winget_install_exit(
                    Some(1223),
                    "",
                    "The operation was canceled by the user.",
                    false,
                )
            } else {
                classify_winget_install_exit(Some(-1978335217), "Cancelled", "", false)
            }
        },
        || Some(HashSet::new()),
    );
    state.queue_rx = Some(rx);
    state.queue_total = 2;
    assert!(state.poll_background());
    assert!(!state.installed_ids.contains("7zip.7zip"));
    assert!(!state.installed_ids.contains("Rufus.Rufus"));
    assert_eq!(
        state.statuses.get("7zip.7zip"),
        Some(&AppInstallStatus::Cancelled)
    );
    assert_eq!(
        state.statuses.get("Rufus.Rufus"),
        Some(&AppInstallStatus::Cancelled)
    );
    let (sum_en, _) = state
        .last_summary
        .as_ref()
        .expect("summary must be populated");
    assert!(
        !sum_en.contains("Completed cleanly"),
        "UAC cancellation must never report Completed cleanly: {sum_en}"
    );
    assert!(sum_en.contains("0 installed"));

    // Verify uninstall post-check confirms removal only when absent from winget list
    let uninstall_ok = execute_uninstall_with_runner(
        "AntibodySoftware.WizTree",
        |_| AppInstallStatus::Uninstalled,
        || Some(HashSet::new()),
    );
    assert!(matches!(
        uninstall_ok,
        UninstallWorkerMessage::Completed {
            status: AppInstallStatus::Uninstalled,
            ..
        }
    ));
}

#[test]
fn hybrid_registry_and_winget_detects_nvidia_stremio_and_handles_0x800401f5_cleanly() {
    // 1. Validate safe exact-name uninstall args (accepts matching DisplayName, rejects mismatch)
    let nv_args = build_winget_uninstall_by_name_args("XP8CLZL93F5Z4P", "NVIDIA App 11.0.9.585")
        .expect("verified NVIDIA App display name should build fallback args");
    assert_eq!(
        nv_args,
        vec![
            "uninstall",
            "--name",
            "NVIDIA App 11.0.9.585",
            "-e",
            "--silent",
            "--accept-source-agreements",
            "--disable-interactivity",
        ]
    );
    assert!(
        build_winget_uninstall_by_name_args("XP8CLZL93F5Z4P", "NVIDIA Control Panel").is_none()
    );
    assert!(
        build_winget_uninstall_by_name_args("Stremio.Stremio", "Stremio version 5.0.29").is_some()
    );
    assert!(build_winget_uninstall_by_name_args("Stremio.Stremio", "Some Other App").is_none());

    // 2. Hybrid detection finds official NVIDIA App + Stremio and drops ghost Firefox
    let reg = vec![
        RegistryUninstallEntry {
            subkey_name: "{B2FE1952}_Display.NvApp".to_owned(),
            display_name: "NVIDIA App 11.0.9.585".to_owned(),
            publisher: "NVIDIA Corporation".to_owned(),
            install_location: r"C:\Program Files\NVIDIA Corporation\Installer2\Display.NvApp.1"
                .to_owned(),
            uninstall_string: r#""C:\WINDOWS\SysWOW64\RunDll32.EXE" NVI2.DLL"#.to_owned(),
            ..Default::default()
        },
        RegistryUninstallEntry {
            subkey_name: "{DD3870DA}_is1".to_owned(),
            display_name: "Stremio version 5.0.29".to_owned(),
            publisher: "Smart Code OOD".to_owned(),
            install_location: r"C:\Users\demo\AppData\Local\Programs\Stremio".to_owned(),
            uninstall_string: r#""C:\Users\demo\AppData\Local\Programs\Stremio\unins000.exe""#
                .to_owned(),
            ..Default::default()
        },
        RegistryUninstallEntry {
            subkey_name: "Mozilla Firefox 161.0.1 (x64 en-US)".to_owned(),
            display_name: "Mozilla Firefox (x64 en-US)".to_owned(),
            publisher: "Mozilla".to_owned(),
            install_location: r"C:\Program Files\Mozilla Firefox".to_owned(),
            uninstall_string: r#""C:\Program Files\Mozilla Firefox\uninstall\helper.exe""#
                .to_owned(),
            ..Default::default()
        },
    ];
    let winget_out = "\
Name                        Id                  Version\n\
-------------------------------------------------------\n\
Mozilla Firefox (x64 en-US) Mozilla.Firefox     161.0.1\n";

    let hybrid = combine_winget_and_registry_detection(Some(winget_out), &reg, |p| {
        p.contains("NVIDIA Corporation") || p.contains("Stremio")
    });
    assert!(hybrid.installed_ids.contains("XP8CLZL93F5Z4P"));
    assert!(hybrid.installed_ids.contains("Stremio.Stremio"));
    assert!(!hybrid.installed_ids.contains("Mozilla.Firefox"));

    // 3. 0x800401F5 on Stremio standalone install falls back to `--name "Stremio version 5.0.29"`
    let mut tried_name = String::new();
    let mut scans = 0usize;
    let res = execute_uninstall_smart_with_runners(
        "Stremio.Stremio",
        Some("Stremio version 5.0.29"),
        |_| {
            classify_winget_uninstall_attempt(
                Some(HRESULT_CO_E_APPNOTFOUND),
                "",
                "Application not found",
            )
        },
        |_, name| {
            tried_name = name.to_owned();
            UninstallAttempt::Uninstalled
        },
        || {
            scans += 1;
            if scans == 1 {
                Some(HybridDetectionResult {
                    installed_ids: HashSet::from(["Stremio.Stremio".to_owned()]),
                    display_names: HashMap::from([(
                        "Stremio.Stremio".to_owned(),
                        "Stremio version 5.0.29".to_owned(),
                    )]),
                })
            } else {
                Some(HybridDetectionResult::default())
            }
        },
    );
    assert_eq!(tried_name, "Stremio version 5.0.29");
    assert!(matches!(
        res,
        UninstallWorkerMessage::Completed {
            status: AppInstallStatus::Uninstalled,
            stale_cleared: false,
            ..
        }
    ));
}

#[test]
fn search_filter_presets_and_gaming_gate_render_cleanly_across_65_apps() {
    let ctx = Context::default();
    configure_workstation_theme_and_fonts(&ctx);

    let mut state = EssentialAppsState {
        availability: WingetAvailability::Available {
            version: "v1.29.380".to_owned(),
        },
        disable_auto_scan_for_test: true,
        scan_requested_once: true,
        ..Default::default()
    };
    state.installed_ids.insert("Valve.Steam".to_owned());
    state.installed_ids.insert("Python.Python.3.13".to_owned());

    // Presets skip already-installed apps cleanly
    state.apply_preset(AppPreset::GamerPack);
    assert!(!state.selected_ids.contains("Valve.Steam"));
    assert!(state.selected_ids.contains("Rem0o.FanControl"));
    assert!(state.selected_ids.contains("XP8CLZL93F5Z4P"));

    state.apply_preset(AppPreset::FreshFormat);
    assert!(state.selected_ids.contains("LocalSend.LocalSend"));
    assert!(state.selected_ids.contains("SumatraPDF.SumatraPDF"));
    assert!(!state.selected_ids.contains("Valve.Steam"));

    // Search filter (matching & non-matching empty state) in both EN & AR
    for query in ["LocalSend", "FanControl", "NoSuchAppXYZ_12345"] {
        state.search_query = query.to_owned();
        for lang in [Language::English, Language::Arabic] {
            let raw = RawInput {
                screen_rect: Some(Rect::from_min_size(
                    egui::pos2(0.0, 0.0),
                    egui::vec2(1600.0, 900.0),
                )),
                ..Default::default()
            };
            let out = ctx.run(raw, |ctx| {
                CentralPanel::default().show(ctx, |ui| {
                    render_essential_apps_screen(
                        ui,
                        &mut state,
                        lang,
                        false,
                        &["Counter-Strike 2".to_owned()],
                    );
                });
            });
            assert!(!out.shapes.is_empty());
        }
    }
}
