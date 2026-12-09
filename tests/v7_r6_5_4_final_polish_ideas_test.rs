//! R6.5.4 Audit Remediation & Improvement Ideas (1–6) Regression Tests.
//!
//! Verifies:
//! - Idea 1: Self-update trust root (`itsALONE/pc-detective`), BOM-aware checksum decoding,
//!   exact filename token matching, non-SemVer tag skipping, strict URL validation,
//!   UTF-16LE Base64 `-EncodedCommand` encoding, and TOCTOU-checked launcher script (`/LANG=arabic`,
//!   no `/CLOSEAPPLICATIONS`, `--update-notice=cancelled|failed|hash_mismatch`).
//! - Idea 2: Context-Mismatch Guard (`has_open_apps_context_mismatch`) & local time formatting
//!   (`format_utc_rfc3339_as_local`).
//! - Idea 3: Native Rust Win32 `powrprof.dll` CPU AC max percent readback (zero `Add-Type`/`csc`).
//! - Idea 5: Structured bilingual `StatusBanner` (tone immune to path keywords + instant EN/AR switch).
//! - Rollback reliability: `values_equivalent_for_restore_complete` distinguishes stop-mode vs
//!   startup-only `:keep` service rollbacks cleanly.
//! - RTL BiDi & localization: `120 -> 45 FPS`, `انتقال -> 60 FPS`, `< -5%`, NBSP `\u{00A0}` bridging,
//!   and Arabic stutter count plurals (`نوبة واحدة مؤكدة`, isolated `+{n}`).

use pc_detective_x::app::StatusBanner;
use pc_detective_x::diagnostics::game_perf::{AnalysisScope, FrameStatsSummary};
use pc_detective_x::diagnostics::update_checker::{
    build_self_update_launcher_script_v2, decode_checksum_bytes, encode_powershell_utf16le_base64,
    format_app_display_version, parse_github_releases_list_json, parse_sha256_for_asset,
    validate_github_release_url, APP_RELEASE_VERSION, DEFAULT_GITHUB_UPDATES_REPO,
};
use pc_detective_x::diagnostics::v7_benchmark::{
    has_open_apps_context_mismatch, DetectedOpenApp, SystemResourceSnapshot,
};
use pc_detective_x::settings::Language;
use pc_detective_x::ui::i18n::auto_isolate_technical_tokens;
use pc_detective_x::ui::screens_optimizer::format_utc_rfc3339_as_local;
use pc_detective_x::ui::theme::SeverityTone;
use pcdx_recovery::real_adapters::{
    read_windows_cpu_ac_max_percent, win32::Win32RealTweakBackend, WindowsRealTweaksAdapter,
};
use pcdx_recovery::{engine::ResourceAdapter, ResourceId, Value};

const LRI: char = '\u{2066}';
const PDI: char = '\u{2069}';
use serde_json::json;
use std::path::Path;

#[test]
fn self_update_build_label_and_official_repo_pinned() {
    assert_eq!(APP_RELEASE_VERSION, "1.0.1");
    assert_eq!(format_app_display_version(), "1.0.1");
    assert_eq!(DEFAULT_GITHUB_UPDATES_REPO, "itsALONE/pc-detective");
}

#[test]
fn checksum_decoder_strips_utf8_and_utf16_boms_and_matches_exact_asset() {
    let sha_setup = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let sha_other = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    // UTF-8 with BOM
    let mut utf8_bom = vec![0xEF, 0xBB, 0xBF];
    utf8_bom.extend_from_slice(
        format!("{sha_other}  PCDetectiveX-7.0.0-rc1-Setup.exe.extra\n{sha_setup}  *PCDetectiveX-7.0.0-rc1-Setup.exe\n").as_bytes(),
    );
    let decoded_utf8 = decode_checksum_bytes(&utf8_bom);
    assert!(!decoded_utf8.starts_with('\u{FEFF}'));
    assert_eq!(
        parse_sha256_for_asset(&decoded_utf8, "PCDetectiveX-7.0.0-rc1-Setup.exe").as_deref(),
        Some(sha_setup)
    );

    // UTF-16 LE with BOM (as produced by PowerShell `>` redirection)
    let raw = format!("{sha_setup}  PCDetectiveX-7.0.0-rc1-Setup.exe\r\n");
    let mut utf16_le = vec![0xFF, 0xFE];
    for u in raw.encode_utf16() {
        utf16_le.extend_from_slice(&u.to_le_bytes());
    }
    let decoded_le = decode_checksum_bytes(&utf16_le);
    assert_eq!(
        parse_sha256_for_asset(&decoded_le, "PCDetectiveX-7.0.0-rc1-Setup.exe").as_deref(),
        Some(sha_setup)
    );

    // UTF-16 BE with BOM
    let mut utf16_be = vec![0xFE, 0xFF];
    for u in raw.encode_utf16() {
        utf16_be.extend_from_slice(&u.to_be_bytes());
    }
    let decoded_be = decode_checksum_bytes(&utf16_be);
    assert_eq!(
        parse_sha256_for_asset(&decoded_be, "PCDetectiveX-7.0.0-rc1-Setup.exe").as_deref(),
        Some(sha_setup)
    );
}

#[test]
fn release_parser_skips_non_semver_tags_and_prefers_setup_exe_and_exact_sha256() {
    let payload = json!([
        {
            "tag_name": "R6.5.4-nightly",
            "name": "Nightly",
            "draft": false,
            "prerelease": false,
            "html_url": "https://github.com/itsALONE/pc-detective/releases/tag/R6.5.4-nightly",
            "assets": []
        },
        {
            "tag_name": "v7.1.0",
            "name": "PC Detective v7.1.0",
            "draft": false,
            "prerelease": false,
            "html_url": "https://github.com/itsALONE/pc-detective/releases/tag/v7.1.0",
            "assets": [
                {
                    "name": "pcdetective-helper.exe",
                    "browser_download_url": "https://github.com/itsALONE/pc-detective/releases/download/v7.1.0/pcdetective-helper.exe"
                },
                {
                    "name": "pcdetective-helper.exe.sha256",
                    "browser_download_url": "https://github.com/itsALONE/pc-detective/releases/download/v7.1.0/pcdetective-helper.exe.sha256"
                },
                {
                    "name": "PCDetectiveX-7.1.0-Setup.exe",
                    "browser_download_url": "https://github.com/itsALONE/pc-detective/releases/download/v7.1.0/PCDetectiveX-7.1.0-Setup.exe"
                },
                {
                    "name": "PCDetectiveX-7.1.0-Setup.exe.sha256",
                    "browser_download_url": "https://github.com/itsALONE/pc-detective/releases/download/v7.1.0/PCDetectiveX-7.1.0-Setup.exe.sha256"
                }
            ]
        }
    ]);
    let info = parse_github_releases_list_json(&payload, DEFAULT_GITHUB_UPDATES_REPO)
        .expect("parse valid release");
    assert_eq!(info.tag_name, "v7.1.0");
    assert_eq!(
        info.installer_asset_name.as_deref(),
        Some("PCDetectiveX-7.1.0-Setup.exe")
    );
    assert_eq!(
        info.checksum_asset_url.as_deref(),
        Some("https://github.com/itsALONE/pc-detective/releases/download/v7.1.0/PCDetectiveX-7.1.0-Setup.exe.sha256")
    );
    assert!(info.can_self_update());
}

#[test]
fn url_validator_blocks_explicit_ports_and_percent_encoded_traversal() {
    assert!(validate_github_release_url(
        "https://github.com/itsALONE/pc-detective/releases/tag/v7.1.0"
    )
    .is_some());
    assert!(validate_github_release_url(
        "https://github.com:8443/itsALONE/pc-detective/releases/tag/v7.1.0"
    )
    .is_none());
    assert!(
        validate_github_release_url("https://github.com/itsALONE/pc-detective/%2e%2e/evil")
            .is_none()
    );
    assert!(validate_github_release_url(
        "https://github.com/itsALONE/pc-detective/releases%5cevil"
    )
    .is_none());
}

#[test]
fn self_update_launcher_v2_and_encoded_command_enforce_toctou_lang_and_recovery_relaunch() {
    let sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let script_ar = build_self_update_launcher_script_v2(
        12345,
        Path::new(r"C:\Temp\pcdx\PCDetectiveX-7.1.0-Setup.exe"),
        sha,
        Path::new(r"C:\Program Files\PC Detective X\pc-detective-x.exe"),
        Path::new(r"C:\Temp\pcdx"),
        Language::Arabic,
    );
    assert!(script_ar.contains("Get-FileHash"));
    assert!(script_ar.contains("/LANG=arabic"));
    assert!(!script_ar.contains("/CLOSEAPPLICATIONS"));
    assert!(script_ar.contains("--update-notice="));
    assert!(script_ar.contains("hash_mismatch"));
    assert!(script_ar.contains("cancelled"));
    assert!(script_ar.contains("PSModulePath"));

    let script_en = build_self_update_launcher_script_v2(
        12345,
        Path::new(r"C:\Temp\pcdx\PCDetectiveX-7.1.0-Setup.exe"),
        sha,
        Path::new(r"C:\Program Files\PC Detective X\pc-detective-x.exe"),
        Path::new(r"C:\Temp\pcdx"),
        Language::English,
    );
    assert!(script_en.contains("/LANG=english"));

    let b64 = encode_powershell_utf16le_base64("Write-Output 'ok'");
    assert!(!b64.is_empty());
    assert_eq!(b64.len() % 4, 0);
}

#[test]
fn service_restore_complete_restarts_stopped_services_but_allows_keep_runtime_drift() {
    let adapter = WindowsRealTweaksAdapter::read_only(Win32RealTweakBackend::read_only());
    let id_diag = ResourceId::new("svc.diagtrack").expect("valid resource id");
    let id_spooler = ResourceId::new("svc.spooler").expect("valid resource id");
    let val = |s: &str| Some(Value::Text(s.to_owned()));

    // Stop-mode rollback (was Auto|Running, currently Auto|Stopped after disabling+stopping): NOT complete yet!
    assert!(!adapter.values_equivalent_for_restore_complete(
        &id_diag,
        &val("startup=Auto;delayed=false;runtime=Stopped"),
        &val("startup=Auto;delayed=false;runtime=Running"),
        &val("startup=Disabled;delayed=false;runtime=Stopped"),
    ));
    // Stop-mode rollback where service was restarted cleanly (both startup & runtime match): complete!
    assert!(adapter.values_equivalent_for_restore_complete(
        &id_diag,
        &val("startup=Auto;delayed=false;runtime=Running"),
        &val("startup=Auto;delayed=false;runtime=Running"),
        &val("startup=Disabled;delayed=false;runtime=Stopped"),
    ));
    // Startup-only `:keep` rollback where startup matches and only runtime drifted naturally: complete!
    assert!(adapter.values_equivalent_for_restore_complete(
        &id_spooler,
        &val("startup=Auto;delayed=false;runtime=Stopped"),
        &val("startup=Auto;delayed=false;runtime=Running"),
        &val("startup=Manual;delayed=false;runtime=Running"),
    ));
    assert!(adapter.values_equivalent_for_restore_complete(
        &id_spooler,
        &val("startup=Auto;delayed=false;runtime=Stopped"),
        &val("startup=Auto;delayed=false;runtime=Running"),
        &val("manual:keep"),
    ));
}

#[test]
fn native_win32_cpu_ac_max_percent_reads_valid_percentage() {
    let pct = read_windows_cpu_ac_max_percent().expect("powrprof.dll native CPU AC max read");
    assert!(pct <= 100, "unexpected CPU max percent: {pct}");
}

#[test]
fn context_mismatch_guard_and_local_time_formatter_work() {
    let make_snap = |clean: bool, apps: &[&str]| SystemResourceSnapshot {
        captured_at_utc: "2026-12-07T12:00:00Z".into(),
        service_hosts: None,
        process_count: 100,
        thread_count: 1000,
        handle_count: 40000,
        sample_count: 10,
        sample_span_ms: 30_000,
        cpu_pct: Some(2.0),
        disk_io_mbps: Some(0.1),
        running_services: Some(60),
        boot_utc: None,
        inventory_utc: None,
        power_scheme: None,
        workload: String::new(),
        auto_captured: true,
        open_user_apps: apps
            .iter()
            .map(|n| DetectedOpenApp {
                name: (*n).into(),
                exe_path: String::new(),
                working_set_mb: 100,
            })
            .collect(),
        clean_desktop: clean,
        ram_used_mb: Some(6000),
        ram_total_mb: Some(32000),
    };

    let clean_a = make_snap(true, &[]);
    let clean_b = make_snap(true, &[]);
    let chrome = make_snap(false, &["chrome.exe"]);
    let chrome_case = make_snap(false, &["Chrome.exe"]);
    let discord = make_snap(false, &["discord.exe"]);

    assert!(!has_open_apps_context_mismatch(&clean_a, &clean_b));
    assert!(has_open_apps_context_mismatch(&clean_a, &chrome));
    assert!(has_open_apps_context_mismatch(&chrome, &discord));
    assert!(!has_open_apps_context_mismatch(&chrome, &chrome_case));

    let local = format_utc_rfc3339_as_local("2026-12-07T12:34:56Z");
    assert_eq!(local.len(), 19, "expected YYYY-MM-DD HH:MM:SS, got {local}");
    assert!(!local.contains('T') && !local.ends_with('Z'));
    assert_eq!(format_utc_rfc3339_as_local("   "), "—");
    assert_eq!(format_utc_rfc3339_as_local("not-a-ts"), "not-a-ts");
}

#[test]
fn rtl_bidi_isolates_arrows_negative_comparisons_nbsp_and_arabic_stutter_plurals() {
    // 1. Numeric arrow transition stays inside a single LTR isolate
    let arrow_num = auto_isolate_technical_tokens("هبوط من 120 -> 45 FPS بسبب المعالج");
    assert!(
        arrow_num.contains(&format!("{LRI}120 -> 45 FPS{PDI}")),
        "arrow transition split unexpectedly: {arrow_num:?}"
    );

    // 2. Arabic word before `->` does not turn `>` into `> 60`
    let arrow_word = auto_isolate_technical_tokens("انتقال -> 60 FPS");
    assert!(
        !arrow_word.contains(&format!("{LRI}> 60")),
        "arrow '>' falsely pulled into isolate: {arrow_word:?}"
    );
    assert!(
        arrow_word.contains(&format!("{LRI}60 FPS{PDI}")),
        "expected isolated 60 FPS: {arrow_word:?}"
    );

    // 3. Comparison operator with negative value stays intact
    let neg_cmp = auto_isolate_technical_tokens("الفرق < -5% مقارنة بالأساس");
    assert!(
        neg_cmp.contains(&format!("{LRI}< -5%{PDI}")),
        "negative comparison broken: {neg_cmp:?}"
    );

    // 4. NBSP bridges technical value + unit
    let nbsp = auto_isolate_technical_tokens("الحرارة 45.5\u{00A0}°C عند 120\u{00A0}FPS");
    assert!(
        nbsp.contains(&format!("{LRI}45.5\u{00A0}°C{PDI}")),
        "NBSP unit split: {nbsp:?}"
    );
    assert!(
        nbsp.contains(&format!("{LRI}120\u{00A0}FPS{PDI}")),
        "NBSP FPS split: {nbsp:?}"
    );

    // 5. Arabic stutter singular pluralization & isolated +N
    let mut sum = FrameStatsSummary {
        confirmed_focused_stutter_count: 1,
        stutter_episode_count: 1,
        ..Default::default()
    };
    assert_eq!(
        sum.format_stutter_count_label(AnalysisScope::FocusedGameplay, Language::Arabic),
        "نوبة واحدة مؤكدة"
    );
    sum.stutter_episode_count = 3;
    let with_extra = sum.format_stutter_count_label(AnalysisScope::FullSession, Language::Arabic);
    assert!(
        with_extra.contains(&format!("{LRI}+2{PDI}")),
        "expected isolated +2 in Arabic stutter label: {with_extra:?}"
    );
}

#[test]
fn structured_status_banner_preserves_tone_and_switches_languages() {
    let b = StatusBanner::custom(
        SeverityTone::Ok,
        "Saved JSON report: C:\\Users\\error_user\\pc_detective_x_report.json",
        "تم حفظ تقرير JSON: C:\\Users\\error_user\\pc_detective_x_report.json",
    );
    assert_eq!(b.tone, SeverityTone::Ok);
    assert!(!b.is_default);
    assert!(b.text(Language::English).starts_with("Saved JSON report:"));
    assert!(b.text(Language::Arabic).starts_with("تم حفظ تقرير JSON:"));
}
