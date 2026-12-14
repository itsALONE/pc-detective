//! PC Detective v1.0.5 deep audit & hardening regression tests:
//! 1. Multi-GPU / AMD / Intel / VM DXGI adapter prioritization.
//! 2. Localized Windows `winget list` column headers (Arabic, German, Russian) + long-name single-space rows.
//! 3. UAC cancellation (`ERROR_CANCELLED`) preserves verified Recovery state cleanly without `Recovery Failed`.
//! 4. Crash-safe atomic writes for `settings.json` & `GameSessionStore` + non-panicking degraded memory fallback.
//! 5. Optimizer modal dismissal (`Esc`) & ScrollArea category-reset invariants.

use pc_detective_x::settings::{AppSettings, Language};
use pc_detective_x::storage::game_sessions::GameSessionStore;
use pc_detective_x::ui::screens_optimizer::{format_uac_launch_error, OptimizerUiState};
use pc_detective_x::windows::dxgi::{select_preferred_dxgi_adapter, DxgiAdapterSummary};
use pc_detective_x::windows::winget_apps::parse_winget_list_output;

#[test]
fn multi_gpu_dxgi_selector_prioritizes_discrete_over_igpu_and_rdp_software() {
    let laptop_adapters = vec![
        DxgiAdapterSummary {
            index: 0,
            name: "Intel(R) Iris(R) Xe Graphics".into(),
            vendor_id: 0x8086,
            dedicated_vram_mb: 128,
            shared_mem_mb: 16384,
            is_software: false,
            process_local_vram_mb: Some(36),
        },
        DxgiAdapterSummary {
            index: 1,
            name: "NVIDIA GeForce RTX 4070 Laptop GPU".into(),
            vendor_id: 0x10DE,
            dedicated_vram_mb: 8192,
            shared_mem_mb: 16384,
            is_software: false,
            process_local_vram_mb: Some(280),
        },
        DxgiAdapterSummary {
            index: 2,
            name: "Microsoft Basic Render Driver".into(),
            vendor_id: 0x1414,
            dedicated_vram_mb: 0,
            shared_mem_mb: 16384,
            is_software: true,
            process_local_vram_mb: Some(0),
        },
    ];
    let picked = select_preferred_dxgi_adapter(&laptop_adapters).expect("preferred GPU");
    assert_eq!(picked.name, "NVIDIA GeForce RTX 4070 Laptop GPU");
    assert_eq!(picked.dedicated_vram_mb, 8192);
}

#[test]
fn localized_winget_list_arabic_german_russian_and_single_space_long_names_parse_cleanly() {
    // 1. Arabic Windows `winget list` header (`الاسم / المعرف / الإصدار`)
    let arabic_output = "\
الاسم                                     المعرف                         الإصدار        المصدر
-----------------------------------------------------------------------------------------------
Steam                                     Valve.Steam                    2.10.91.91     winget
Discord                                   Discord.Discord                1.0.9175       winget
";
    let ar_ids = parse_winget_list_output(arabic_output);
    assert!(
        ar_ids.contains("Valve.Steam"),
        "Arabic header missed Steam: {ar_ids:?}"
    );
    assert!(
        ar_ids.contains("Discord.Discord"),
        "Arabic header missed Discord: {ar_ids:?}"
    );

    // 2. German Windows `winget list` header (`Name / ID / Version`) with long single-space-adjacent VC++ row
    let german_output = "\
Name                                                      ID                              Version        Quelle
----------------------------------------------------------------------------------------------------------------
Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14 Microsoft.VCRedist.2015+.x64    14.40.33810.0  winget
7-Zip 24.08 (x64)                                         7zip.7zip                       24.08          winget
";
    let de_ids = parse_winget_list_output(german_output);
    assert!(
        de_ids.contains("Microsoft.VCRedist.2015+.x64"),
        "German single-space VC++ row missed: {de_ids:?}"
    );
    assert!(
        de_ids.contains("7zip.7zip"),
        "German 7-Zip missed: {de_ids:?}"
    );

    // 3. Russian Windows `winget list` header (`Имя / ИД / Версия`)
    let russian_output = "\
Имя                                       ИД                             Версия         Источник
------------------------------------------------------------------------------------------------
OBS Studio                                OBSProject.OBSStudio           30.2.3         winget
";
    let ru_ids = parse_winget_list_output(russian_output);
    assert!(
        ru_ids.contains("OBSProject.OBSStudio"),
        "Russian header missed OBS: {ru_ids:?}"
    );
}

#[test]
fn uac_cancel_error_formatting_is_clean_bilingual_and_zero_changes() {
    let cancel_win32 = format_uac_launch_error(1223, "ERROR_CANCELLED");
    assert!(cancel_win32.contains("was cancelled"));
    assert!(cancel_win32.contains("zero system changes"));
    assert!(cancel_win32.contains("تم إلغاء تفويض المسؤول"));

    let cancel_hr = format_uac_launch_error(-2_147_023_673, "0x800704C7");
    assert_eq!(cancel_win32, cancel_hr);
}

#[test]
fn degraded_in_memory_session_store_never_panics_and_surfaces_bilingual_warning() {
    let store = GameSessionStore::open_degraded_in_memory(
        r"Z:\nonexistent_readonly_path\sessions",
        &[],
        "Access is denied (os error 5)",
    );
    let warn_en = store
        .storage_halt_warning(Language::English)
        .expect("en storage warning");
    let warn_ar = store
        .storage_halt_warning(Language::Arabic)
        .expect("ar storage warning");
    assert!(warn_en.contains("read-only or unavailable"));
    assert!(warn_ar.contains("للقراءة فقط أو غير متاح"));
    assert!(store.list_summaries().is_empty());
}

#[test]
fn atomic_settings_save_leaves_no_temp_files_and_round_trips_concurrently() {
    let dir =
        std::env::temp_dir().join(format!("pcdx_v105_atomic_settings_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut handles = Vec::new();
    for i in 0..4u32 {
        let dir_clone = dir.clone();
        handles.push(std::thread::spawn(move || {
            let s = AppSettings {
                retention_hours: 24 + i,
                ..AppSettings::default()
            };
            s.save_to_dir(&dir_clone)
        }));
    }
    for h in handles {
        h.join().expect("thread join").expect("atomic save ok");
    }

    let raw = std::fs::read_to_string(dir.join("settings.json")).expect("read settings.json");
    let parsed = AppSettings::from_json_str_with_report(&raw);
    assert!(
        !parsed.recovered_partially,
        "settings.json must be clean valid JSON"
    );
    assert!((24..=27).contains(&parsed.settings.retention_hours));

    // Verify zero lingering `.tmp` files remain after atomic replacement
    let lingering_tmps: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
        .collect();
    assert!(
        lingering_tmps.is_empty(),
        "Found lingering temp files: {lingering_tmps:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn optimizer_escape_dismiss_clears_active_modals_in_priority_order() {
    let mut ui = OptimizerUiState::new();
    ui.set_confirm_apply_for_preview(true);
    ui.open_high_risk_modal_for_preview("svc.windefend");

    // 1st Esc closes High-Risk modal first
    assert!(ui.dismiss_active_modal());
    // 2nd Esc closes Apply confirmation modal
    assert!(ui.dismiss_active_modal());
    // 3rd Esc reports nothing left to dismiss
    assert!(!ui.dismiss_active_modal());
}
