//! Production Win32 Resource Adapters for PC Detective X V7.
//!
//! Shared between the elevated interactive worker (`pcdx-optimizer-worker.exe`) and the
//! standalone offline Emergency Recovery CLI (`pcdx-emergency-recovery.exe`) so every
//! real tweak applied through `RecoveryEngine` is 100% verifiable and reversible both
//! inside the GUI and offline / in Windows Safe Mode.
//!
//! Security invariants:
//! - Strictly allowlisted to 163 documented, safe, reversible Windows tweaks
//!   (plus 2 permanently read-only Windows Defender protection entries).
//! - Permanently refuses all Protected OS / Windows Defender Antivirus tampering.
//! - Every write verifies the gaming/anti-cheat safety gate (`gaming::require_clear()`) and
//!   refuses policy-controlled resources.
//! - Every original value is captured faithfully (including `AbsentKey` / `AbsentValue` for
//!   originally absent HKCU/HKLM registry values, exact `StartType` + `DelayedAutoStart` +
//!   `Running`/`Stopped` for SCM services, exact `(t1, t2, accel)` for Win32 mouse settings,
//!   and exact prior active power plan GUID including OEM/custom plans).

use crate::{
    engine::{AdapterRead, ResourceAdapter},
    ResourceId, Value,
};

pub const VISUAL_ANIMATION_RESOURCE: &str = "visual.animation";
pub const GAMING_MODE_RESOURCE: &str = "gaming.mode";
pub const GAMEDVR_ENABLED_RESOURCE: &str = "reg.gamedvr-enabled";
pub const APPCAPTURE_ENABLED_RESOURCE: &str = "reg.appcaptureenabled";
pub const PRIVACY_ADVERTISING_RESOURCE: &str = "privacy.advertising";
pub const STARTUP_PCDX_RESOURCE: &str = "startup.pcdx";
pub const POWER_ACTIVE_SCHEME_RESOURCE: &str = "power.active-scheme";
pub const POWER_BALANCED_ID: &str = "power.balanced";
pub const POWER_PERFORMANCE_ID: &str = "power.performance";
pub const POWER_BALANCED_GUID: &str = "381b4222-f694-41f0-9685-ff5bb260df2e";
pub const POWER_PERFORMANCE_GUID: &str = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c";
pub const REG_NETWORK_THROTTLING_RESOURCE: &str = "reg.networkthrottlingindex";
pub const REG_POWER_THROTTLING_OFF_RESOURCE: &str = "reg.powerthrottlingoff";
pub const REG_WIN32_PRIORITY_RESOURCE: &str = "reg.win32priorityseparation";
pub const REG_ENABLE_PREFETCHER_RESOURCE: &str = "reg.enableprefetcher";
pub const REG_ALLOW_GAMEDVR_RESOURCE: &str = "reg.allowgamedvr";
pub const REG_ALLOW_TELEMETRY_RESOURCE: &str = "reg.allowtelemetry";
pub const REG_EXCLUDE_WU_DRIVERS_RESOURCE: &str = "reg.excludewudriversinqualityupdate";
pub const BACKGROUND_POLICY_RESOURCE: &str = "background.policy";
pub const CPU_AC_MAXIMUM_RESOURCE: &str = "cpu.ac-maximum";
pub const TCP_NODELAY_RESOURCE: &str = "tcp.tcpnodelay";
pub const TCP_ACK_FREQUENCY_RESOURCE: &str = "tcp.tcpackfrequency";
pub const NIC_EEE_RESOURCE: &str = "nic.energy-efficient-ethernet";
pub const NIC_ADVANCED_EEE_RESOURCE: &str = "nic.advanced-eee";
pub const NIC_GREEN_ETHERNET_RESOURCE: &str = "nic.green-ethernet";
pub const NIC_INTERRUPT_MOD_RESOURCE: &str = "nic.interrupt-moderation";
pub const NIC_JUMBO_PACKET_RESOURCE: &str = "nic.jumbo-packet";
pub const NIC_POWER_SAVING_RESOURCE: &str = "nic.power-saving-mode";
pub const NIC_GIGABIT_LITE_RESOURCE: &str = "nic.gigabit-lite";
// --- 25 Expanded Safe & Reversible Windows Tweaks (v1.0.3+) ---
pub const PRIVACY_START_SUGGESTIONS_RESOURCE: &str = "privacy.start-suggestions";
pub const PRIVACY_LOCKSCREEN_TIPS_RESOURCE: &str = "privacy.lockscreen-tips";
pub const PRIVACY_EXPLORER_ADS_RESOURCE: &str = "privacy.explorer-ads";
pub const PRIVACY_SETTINGS_SUGGESTIONS_RESOURCE: &str = "privacy.settings-suggestions";
pub const PRIVACY_WELCOME_EXPERIENCE_RESOURCE: &str = "privacy.welcome-experience";
pub const PRIVACY_BING_SEARCH_RESOURCE: &str = "privacy.bing-search";
pub const BACKGROUND_WIDGETS_RESOURCE: &str = "background.widgets";
pub const PRIVACY_COPILOT_BUTTON_RESOURCE: &str = "privacy.copilot-button";
pub const PRIVACY_TAILORED_EXPERIENCES_RESOURCE: &str = "privacy.tailored-experiences";
pub const PRIVACY_APP_LAUNCH_TRACKING_RESOURCE: &str = "privacy.app-launch-tracking";
pub const PRIVACY_FEEDBACK_FREQUENCY_RESOURCE: &str = "privacy.feedback-frequency";
pub const PRIVACY_CONSUMER_FEATURES_RESOURCE: &str = "privacy.consumer-features";
pub const UPDATES_DELIVERY_OPT_RESOURCE: &str = "updates.delivery-optimization";
pub const BACKGROUND_UWP_APPS_RESOURCE: &str = "background.uwp-apps";
pub const GAMING_GAMEBAR_TIPS_RESOURCE: &str = "gaming.gamebar-tips";
pub const GAMING_MOUSE_ACCEL_RESOURCE: &str = "gaming.mouse-acceleration";
pub const GAMING_STICKY_KEYS_RESOURCE: &str = "gaming.sticky-keys";
pub const GAMING_FILTER_KEYS_RESOURCE: &str = "gaming.filter-keys";
pub const GAMING_FULLSCREEN_OPT_RESOURCE: &str = "gaming.fullscreen-optimizations";
pub const GAMING_MMCSS_RESPONSIVENESS_RESOURCE: &str = "gaming.mmcss-responsiveness";
pub const GAMING_MMCSS_PRIORITY_RESOURCE: &str = "gaming.mmcss-priority";
pub const VISUAL_TRANSPARENCY_RESOURCE: &str = "visual.transparency";
pub const VISUAL_AERO_SHAKE_RESOURCE: &str = "visual.aero-shake";
pub const VISUAL_MENU_DELAY_RESOURCE: &str = "visual.menu-delay";
pub const VISUAL_SNAP_ASSIST_RESOURCE: &str = "visual.snap-assist-flyout";

/// Curated 18 zero-regret "Safe to Turn Off (Unnecessary Windows Clutter)" picks.
/// Each entry pairs a catalog ID with its safe target spec (`"0"` = turn off / HTTP-only for P2P).
/// Guaranteed NEVER to touch Windows Defender, Windows Update security patches, Xbox/Store login,
/// Anti-Cheat, Audio, Wi-Fi/Ethernet, Bluetooth, or Printing.
pub const SAFE_TO_TURN_OFF_CURATED_SPECS: &[(&str, &str)] = &[
    (PRIVACY_ADVERTISING_RESOURCE, "0"),
    (PRIVACY_START_SUGGESTIONS_RESOURCE, "0"),
    (PRIVACY_LOCKSCREEN_TIPS_RESOURCE, "0"),
    (PRIVACY_EXPLORER_ADS_RESOURCE, "0"),
    (PRIVACY_SETTINGS_SUGGESTIONS_RESOURCE, "0"),
    (PRIVACY_WELCOME_EXPERIENCE_RESOURCE, "0"),
    (PRIVACY_BING_SEARCH_RESOURCE, "0"),
    (BACKGROUND_WIDGETS_RESOURCE, "0"),
    (PRIVACY_COPILOT_BUTTON_RESOURCE, "0"),
    (PRIVACY_TAILORED_EXPERIENCES_RESOURCE, "0"),
    (PRIVACY_APP_LAUNCH_TRACKING_RESOURCE, "0"),
    (PRIVACY_FEEDBACK_FREQUENCY_RESOURCE, "0"),
    (PRIVACY_CONSUMER_FEATURES_RESOURCE, "0"),
    (UPDATES_DELIVERY_OPT_RESOURCE, "0"),
    (GAMING_GAMEBAR_TIPS_RESOURCE, "0"),
    ("task.dmclient", "0"),
    ("task.consolidator", "0"),
    ("task.queuereporting", "0"),
];

/// Sentinel stored in recovery snapshots when an HKCU DWORD's parent registry key
/// did not exist at all prior to optimization (`AbsentKey`), distinct from `None`
/// (`AbsentValue`, where the parent key already existed without the named value).
pub const ABSENT_KEY_SENTINEL: &str = "absent:key";

/// Exact pre-write state of an HKCU REG_DWORD resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HkcuDwordState {
    /// Parent registry subkey did not exist at all.
    AbsentKey,
    /// Parent registry subkey existed, but the named value was absent.
    AbsentValue,
    /// Named REG_DWORD value was present with the exact `u32` value.
    Present(u32),
}

/// All catalog tweak IDs backed by a real, reversible production execution path.
pub const PRODUCTION_REAL_TWEAK_IDS: &[&str] = &[
    VISUAL_ANIMATION_RESOURCE,
    GAMING_MODE_RESOURCE,
    GAMEDVR_ENABLED_RESOURCE,
    APPCAPTURE_ENABLED_RESOURCE,
    PRIVACY_ADVERTISING_RESOURCE,
    STARTUP_PCDX_RESOURCE,
    POWER_BALANCED_ID,
    POWER_PERFORMANCE_ID,
    REG_NETWORK_THROTTLING_RESOURCE,
    REG_POWER_THROTTLING_OFF_RESOURCE,
    REG_WIN32_PRIORITY_RESOURCE,
    REG_ENABLE_PREFETCHER_RESOURCE,
    CPU_AC_MAXIMUM_RESOURCE,
    TCP_NODELAY_RESOURCE,
    TCP_ACK_FREQUENCY_RESOURCE,
    // --- 7 Network Adapter Advanced Properties (explicit adapter selection; hardware validation required) ---
    NIC_EEE_RESOURCE,
    NIC_ADVANCED_EEE_RESOURCE,
    NIC_GREEN_ETHERNET_RESOURCE,
    NIC_INTERRUPT_MOD_RESOURCE,
    NIC_JUMBO_PACKET_RESOURCE,
    NIC_POWER_SAVING_RESOURCE,
    NIC_GIGABIT_LITE_RESOURCE,
    // --- 50 Production Windows Services (48 fixed + 2 dynamically resolved per-user templates) ---
    "svc.ajrouter",
    "svc.appvclient",
    "svc.bluetoothuserservice",
    "svc.btagservice",
    "svc.bthavctpsvc",
    "svc.bthserv",
    "svc.cscservice",
    "svc.diagtrack",
    "svc.dialogblockingservice",
    "svc.dmwappushservice",
    "svc.dps",
    "svc.dusmsvc",
    "svc.fax",
    "svc.jhi-service",
    "svc.lanmanserver",
    "svc.mapsbroker",
    "svc.nettcpportsharing",
    "svc.nvdisplay-containerlocalsystem",
    "svc.pcasvc",
    "svc.rasman",
    "svc.remoteaccess",
    "svc.remoteregistry",
    "svc.retaildemo",
    "svc.sessionenv",
    "svc.shpamsvc",
    "svc.spooler",
    "svc.ssdpsrv",
    "svc.ssh-agent",
    "svc.sysmain",
    "svc.tabletinputservice",
    "svc.tapisrv",
    "svc.termservice",
    "svc.trkwks",
    "svc.tzautoupdate",
    "svc.uevagentservice",
    "svc.umrdpservice",
    "svc.wdiservicehost",
    "svc.wdisystemhost",
    "svc.wersvc",
    "svc.wisvc",
    "svc.wlansvc",
    "svc.wmiregistrationservice",
    "svc.wmpnetworksvc",
    "svc.wpnuserservice",
    "svc.wsearch",
    "svc.wwansvc",
    "svc.xblauthmanager",
    "svc.xblgamesave",
    "svc.xboxgipsvc",
    "svc.xboxnetapisvc",
    // --- 24 Production Scheduled Tasks (22 fixed + 2 dynamic Brave GUID tasks) ---
    "task.machinecore",
    "task.machineua",
    "task.marebackup",
    "task.microsoft-compatibility-appraiser",
    "task.programdataupdater",
    "task.startupapptask",
    "task.pre-staged-app-cleanup",
    "task.consolidator",
    "task.usbceip",
    "task.dmclient",
    "task.dmclientonscenariodownload",
    "task.property-definition-sync",
    "task.uninstallation",
    "task.winsat",
    "task.mapstoasttask",
    "task.mapsupdatetask",
    "task.background-synchronization",
    "task.logon-synchronization",
    "task.sqm-tasks",
    "task.analyzesystem",
    "task.hybriddrivecacheprepopulate",
    "task.hybriddrivecacherebalance",
    "task.hiveuploadtask",
    "task.queuereporting",
    // --- 42 Unlocked Non-AV Sensitive Security & Protection Tweaks (explicit High-Risk Warning Modal + full Recovery rollback) ---
    "svc.bdesvc",
    "svc.codexsandboxservice-openai-codex",
    "svc.intel-r-platform-license-manager-service",
    "svc.mskeyboardfilter",
    "svc.netlogon",
    "svc.uhssvc",
    "task.ad-rms-rights-policy-template-management-automated",
    "task.policyconverter",
    "task.verifiedpublishercertstorecheck",
    "task.proxy",
    "task.license-validation",
    "task.licenseimdsintegration",
    "task.integritycheck",
    "task.microsoft-windows-diskdiagnosticdatacollector",
    "task.microsoft-windows-diskdiagnosticresolver",
    "task.wakeupandcontinueupdates",
    "task.wakeupandscanforupdates",
    "task.detecthardwarechange",
    "task.remediatehardwarechange",
    "task.retry",
    "task.runonreboot",
    "task.runfullmemorydiagnostic",
    "task.account-cleanup",
    "task.familysafetymonitor",
    "task.svcrestarttasklogon",
    "task.svcrestarttasknetwork",
    "task.storage-tiers-optimization",
    "task.licenseacquisition",
    "task.runupdatenotificationmgr",
    "task.reboot-ac",
    "task.reboot-battery",
    "task.schedule-maintenance-work",
    "task.schedule-wake-to-work",
    "task.schedule-work",
    "task.performremediation",
    "task.automatic-device-join",
    "task.device-sync",
    "task.recovery-check",
    REG_ALLOW_GAMEDVR_RESOURCE,
    REG_ALLOW_TELEMETRY_RESOURCE,
    REG_EXCLUDE_WU_DRIVERS_RESOURCE,
    BACKGROUND_POLICY_RESOURCE,
    // --- 25 Safe & Reversible Ads/Clutter, Gaming Input, Background & Visual Tweaks ---
    PRIVACY_START_SUGGESTIONS_RESOURCE,
    PRIVACY_LOCKSCREEN_TIPS_RESOURCE,
    PRIVACY_EXPLORER_ADS_RESOURCE,
    PRIVACY_SETTINGS_SUGGESTIONS_RESOURCE,
    PRIVACY_WELCOME_EXPERIENCE_RESOURCE,
    PRIVACY_BING_SEARCH_RESOURCE,
    BACKGROUND_WIDGETS_RESOURCE,
    PRIVACY_COPILOT_BUTTON_RESOURCE,
    PRIVACY_TAILORED_EXPERIENCES_RESOURCE,
    PRIVACY_APP_LAUNCH_TRACKING_RESOURCE,
    PRIVACY_FEEDBACK_FREQUENCY_RESOURCE,
    PRIVACY_CONSUMER_FEATURES_RESOURCE,
    UPDATES_DELIVERY_OPT_RESOURCE,
    BACKGROUND_UWP_APPS_RESOURCE,
    GAMING_GAMEBAR_TIPS_RESOURCE,
    GAMING_MOUSE_ACCEL_RESOURCE,
    GAMING_STICKY_KEYS_RESOURCE,
    GAMING_FILTER_KEYS_RESOURCE,
    GAMING_FULLSCREEN_OPT_RESOURCE,
    GAMING_MMCSS_RESPONSIVENESS_RESOURCE,
    GAMING_MMCSS_PRIORITY_RESOURCE,
    VISUAL_TRANSPARENCY_RESOURCE,
    VISUAL_AERO_SHAKE_RESOURCE,
    VISUAL_MENU_DELAY_RESOURCE,
    VISUAL_SNAP_ASSIST_RESOURCE,
];

/// Windows Defender protection items — permanently read-only (ZERO Defender-disabling code shipped).
pub const WINDOWS_DEFENDER_TWEAK_IDS: &[&str] = &["svc.windefend", "svc.wdnissvc"];

/// Xbox services unlocked with explicit High-Risk Warning Modal before staging.
pub const XBOX_SERVICE_TWEAK_IDS: &[&str] = &[
    "svc.xblauthmanager",
    "svc.xblgamesave",
    "svc.xboxgipsvc",
    "svc.xboxnetapisvc",
];

/// Non-AV sensitive Security & Protection items unlocked behind an explicit High-Risk Warning Modal
/// with full pre-change snapshot and encrypted Recovery rollback (and clean per-item AccessDenied reporting).
pub const SENSITIVE_SECURITY_TWEAK_IDS: &[&str] = &[
    "svc.bdesvc",
    "svc.codexsandboxservice-openai-codex",
    "svc.intel-r-platform-license-manager-service",
    "svc.mskeyboardfilter",
    "svc.netlogon",
    "svc.uhssvc",
    "task.ad-rms-rights-policy-template-management-automated",
    "task.policyconverter",
    "task.verifiedpublishercertstorecheck",
    "task.proxy",
    "task.license-validation",
    "task.licenseimdsintegration",
    "task.integritycheck",
    "task.microsoft-windows-diskdiagnosticdatacollector",
    "task.microsoft-windows-diskdiagnosticresolver",
    "task.wakeupandcontinueupdates",
    "task.wakeupandscanforupdates",
    "task.detecthardwarechange",
    "task.remediatehardwarechange",
    "task.retry",
    "task.runonreboot",
    "task.runfullmemorydiagnostic",
    "task.account-cleanup",
    "task.familysafetymonitor",
    "task.svcrestarttasklogon",
    "task.svcrestarttasknetwork",
    "task.storage-tiers-optimization",
    "task.licenseacquisition",
    "task.runupdatenotificationmgr",
    "task.reboot-ac",
    "task.reboot-battery",
    "task.schedule-maintenance-work",
    "task.schedule-wake-to-work",
    "task.schedule-work",
    "task.performremediation",
    "task.automatic-device-join",
    "task.device-sync",
    "task.recovery-check",
    REG_ALLOW_GAMEDVR_RESOURCE,
    REG_ALLOW_TELEMETRY_RESOURCE,
    REG_EXCLUDE_WU_DRIVERS_RESOURCE,
    BACKGROUND_POLICY_RESOURCE,
];

pub fn is_windows_defender_tweak(id: &str) -> bool {
    WINDOWS_DEFENDER_TWEAK_IDS.contains(&id)
}

pub fn is_xbox_service_tweak(id: &str) -> bool {
    XBOX_SERVICE_TWEAK_IDS.contains(&id)
}

pub fn is_sensitive_security_tweak(id: &str) -> bool {
    SENSITIVE_SECURITY_TWEAK_IDS.contains(&id)
}

pub fn is_high_risk_warning_tweak(id: &str) -> bool {
    is_sensitive_security_tweak(id) || is_xbox_service_tweak(id)
}

pub fn is_access_denied_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("access_denied")
        || lower.contains("access is denied")
        || lower.contains("access denied")
        || lower.contains("os error 5")
        || lower.contains("0x80070005")
        || lower.contains("failed: 5")
        || lower.contains("trustedinstaller")
}

pub fn is_production_real_tweak(id: &str) -> bool {
    PRODUCTION_REAL_TWEAK_IDS.contains(&id)
}

pub fn is_user_scoped_resource(id: &str) -> bool {
    matches!(
        id,
        VISUAL_ANIMATION_RESOURCE
            | GAMING_MODE_RESOURCE
            | GAMEDVR_ENABLED_RESOURCE
            | APPCAPTURE_ENABLED_RESOURCE
            | PRIVACY_ADVERTISING_RESOURCE
            | STARTUP_PCDX_RESOURCE
            | PRIVACY_START_SUGGESTIONS_RESOURCE
            | PRIVACY_LOCKSCREEN_TIPS_RESOURCE
            | PRIVACY_EXPLORER_ADS_RESOURCE
            | PRIVACY_SETTINGS_SUGGESTIONS_RESOURCE
            | PRIVACY_WELCOME_EXPERIENCE_RESOURCE
            | PRIVACY_BING_SEARCH_RESOURCE
            | BACKGROUND_WIDGETS_RESOURCE
            | PRIVACY_COPILOT_BUTTON_RESOURCE
            | PRIVACY_TAILORED_EXPERIENCES_RESOURCE
            | PRIVACY_APP_LAUNCH_TRACKING_RESOURCE
            | PRIVACY_FEEDBACK_FREQUENCY_RESOURCE
            | BACKGROUND_UWP_APPS_RESOURCE
            | GAMING_GAMEBAR_TIPS_RESOURCE
            | GAMING_MOUSE_ACCEL_RESOURCE
            | GAMING_STICKY_KEYS_RESOURCE
            | GAMING_FILTER_KEYS_RESOURCE
            | GAMING_FULLSCREEN_OPT_RESOURCE
            | VISUAL_TRANSPARENCY_RESOURCE
            | VISUAL_AERO_SHAKE_RESOURCE
            | VISUAL_MENU_DELAY_RESOURCE
            | VISUAL_SNAP_ASSIST_RESOURCE
            | "svc.bluetoothuserservice"
            | "svc.wpnuserservice"
    )
}

/// Returns `true` for binary registry tweaks whose Windows DWORD polarity is inverted
/// (`0` or `Absent` = feature ON / enabled; `1` = feature OFF / disabled).
pub fn is_inverted_bool_registry_tweak(id: &str) -> bool {
    matches!(
        id,
        PRIVACY_BING_SEARCH_RESOURCE
            | PRIVACY_COPILOT_BUTTON_RESOURCE
            | BACKGROUND_UWP_APPS_RESOURCE
            | VISUAL_AERO_SHAKE_RESOURCE
            | PRIVACY_CONSUMER_FEATURES_RESOURCE
    )
}

/// Returns `true` for binary registry tweaks (HKCU or HKLM) whose Windows default when the
/// registry value is `Absent` is Enabled (`true`), and whose boolean toggle maps to DWORD `0`/`1`.
pub fn is_binary_registry_tweak(id: &str) -> bool {
    matches!(
        id,
        GAMING_MODE_RESOURCE
            | GAMEDVR_ENABLED_RESOURCE
            | APPCAPTURE_ENABLED_RESOURCE
            | PRIVACY_ADVERTISING_RESOURCE
            | PRIVACY_START_SUGGESTIONS_RESOURCE
            | PRIVACY_LOCKSCREEN_TIPS_RESOURCE
            | PRIVACY_EXPLORER_ADS_RESOURCE
            | PRIVACY_SETTINGS_SUGGESTIONS_RESOURCE
            | PRIVACY_WELCOME_EXPERIENCE_RESOURCE
            | PRIVACY_BING_SEARCH_RESOURCE
            | BACKGROUND_WIDGETS_RESOURCE
            | PRIVACY_COPILOT_BUTTON_RESOURCE
            | PRIVACY_TAILORED_EXPERIENCES_RESOURCE
            | PRIVACY_APP_LAUNCH_TRACKING_RESOURCE
            | PRIVACY_FEEDBACK_FREQUENCY_RESOURCE
            | PRIVACY_CONSUMER_FEATURES_RESOURCE
            | BACKGROUND_UWP_APPS_RESOURCE
            | GAMING_GAMEBAR_TIPS_RESOURCE
            | VISUAL_TRANSPARENCY_RESOURCE
            | VISUAL_AERO_SHAKE_RESOURCE
            | VISUAL_SNAP_ASSIST_RESOURCE
    )
}

/// Returns `true` when an `Absent` registry value on Windows means the feature is ON by default.
pub fn absent_registry_defaults_to_on(id: &str) -> bool {
    matches!(
        id,
        GAMING_MODE_RESOURCE
            | PRIVACY_START_SUGGESTIONS_RESOURCE
            | PRIVACY_LOCKSCREEN_TIPS_RESOURCE
            | PRIVACY_EXPLORER_ADS_RESOURCE
            | PRIVACY_SETTINGS_SUGGESTIONS_RESOURCE
            | PRIVACY_WELCOME_EXPERIENCE_RESOURCE
            | PRIVACY_BING_SEARCH_RESOURCE
            | BACKGROUND_WIDGETS_RESOURCE
            | PRIVACY_COPILOT_BUTTON_RESOURCE
            | PRIVACY_TAILORED_EXPERIENCES_RESOURCE
            | PRIVACY_APP_LAUNCH_TRACKING_RESOURCE
            | PRIVACY_FEEDBACK_FREQUENCY_RESOURCE
            | PRIVACY_CONSUMER_FEATURES_RESOURCE
            | BACKGROUND_UWP_APPS_RESOURCE
            | GAMING_GAMEBAR_TIPS_RESOURCE
            | VISUAL_TRANSPARENCY_RESOURCE
            | VISUAL_AERO_SHAKE_RESOURCE
            | VISUAL_SNAP_ASSIST_RESOURCE
    )
}

pub fn is_safe_to_turn_off_curated(id: &str) -> bool {
    SAFE_TO_TURN_OFF_CURATED_SPECS
        .iter()
        .any(|(cur_id, _)| *cur_id == id)
}

/// Fixed Windows service names (54 services: 48 standard + 6 high-risk sensitive services).
/// Permanently excludes Windows Defender protection services (`WinDefend`, `WdNisSvc`).
pub fn service_name_for_resource(id: &str) -> Option<&'static str> {
    match id {
        "svc.ajrouter" => Some("AJRouter"),
        "svc.appvclient" => Some("AppVClient"),
        "svc.bdesvc" => Some("BDESVC"),
        "svc.btagservice" => Some("BTAGService"),
        "svc.bthavctpsvc" => Some("BthAvctpSvc"),
        "svc.bthserv" => Some("bthserv"),
        "svc.codexsandboxservice-openai-codex" => Some("CodexSandboxService.OpenAI.Codex"),
        "svc.cscservice" => Some("CscService"),
        "svc.diagtrack" => Some("DiagTrack"),
        "svc.dialogblockingservice" => Some("DialogBlockingService"),
        "svc.dmwappushservice" => Some("dmwappushservice"),
        "svc.dps" => Some("DPS"),
        "svc.dusmsvc" => Some("DusmSvc"),
        "svc.fax" => Some("Fax"),
        "svc.intel-r-platform-license-manager-service" => {
            Some("Intel(R) Platform License Manager Service")
        }
        "svc.jhi-service" => Some("jhi_service"),
        "svc.lanmanserver" => Some("LanmanServer"),
        "svc.mapsbroker" => Some("MapsBroker"),
        "svc.mskeyboardfilter" => Some("MsKeyboardFilter"),
        "svc.netlogon" => Some("Netlogon"),
        "svc.nettcpportsharing" => Some("NetTcpPortSharing"),
        "svc.nvdisplay-containerlocalsystem" => Some("NVDisplay.ContainerLocalSystem"),
        "svc.pcasvc" => Some("PcaSvc"),
        "svc.rasman" => Some("RasMan"),
        "svc.remoteaccess" => Some("RemoteAccess"),
        "svc.remoteregistry" => Some("RemoteRegistry"),
        "svc.retaildemo" => Some("RetailDemo"),
        "svc.sessionenv" => Some("SessionEnv"),
        "svc.shpamsvc" => Some("shpamsvc"),
        "svc.spooler" => Some("Spooler"),
        "svc.ssdpsrv" => Some("SSDPSRV"),
        "svc.ssh-agent" => Some("ssh-agent"),
        "svc.sysmain" => Some("SysMain"),
        "svc.tabletinputservice" => Some("TabletInputService"),
        "svc.tapisrv" => Some("TapiSrv"),
        "svc.termservice" => Some("TermService"),
        "svc.trkwks" => Some("TrkWks"),
        "svc.tzautoupdate" => Some("tzautoupdate"),
        "svc.uevagentservice" => Some("UevAgentService"),
        "svc.uhssvc" => Some("uhssvc"),
        "svc.umrdpservice" => Some("UmRdpService"),
        "svc.wdiservicehost" => Some("WdiServiceHost"),
        "svc.wdisystemhost" => Some("WdiSystemHost"),
        "svc.wersvc" => Some("WerSvc"),
        "svc.wisvc" => Some("wisvc"),
        "svc.wlansvc" => Some("WlanSvc"),
        "svc.wmiregistrationservice" => Some("WMIRegistrationService"),
        "svc.wmpnetworksvc" => Some("WMPNetworkSvc"),
        "svc.wsearch" => Some("WSearch"),
        "svc.wwansvc" => Some("WwanSvc"),
        "svc.xblauthmanager" => Some("XblAuthManager"),
        "svc.xblgamesave" => Some("XblGameSave"),
        "svc.xboxgipsvc" => Some("XboxGipSvc"),
        "svc.xboxnetapisvc" => Some("XboxNetApiSvc"),
        _ => None,
    }
}

/// Dynamic per-user Windows service prefixes (discovered dynamically via SCM — never hardcoded).
pub fn dynamic_service_prefix_for_resource(id: &str) -> Option<&'static str> {
    match id {
        "svc.bluetoothuserservice" => Some("BluetoothUserService_"),
        "svc.wpnuserservice" => Some("WpnUserService_"),
        _ => None,
    }
}

pub fn is_any_production_service(id: &str) -> bool {
    service_name_for_resource(id).is_some() || dynamic_service_prefix_for_resource(id).is_some()
}

/// Maps a dynamic per-user service prefix (`BluetoothUserService_`, `WpnUserService_`) to its
/// persistent SCM template service name (`BluetoothUserService`, `WpnUserService`).
pub fn dynamic_service_template_for_prefix(prefix: &str) -> Option<&'static str> {
    match prefix {
        "BluetoothUserService_" => Some("BluetoothUserService"),
        "WpnUserService_" => Some("WpnUserService"),
        _ => None,
    }
}

/// Returns `true` when `service_name` is one of the allowlisted per-user SCM template services
/// (without an ephemeral `_<hex>` session LUID suffix).
pub fn is_per_user_template_service(service_name: &str) -> bool {
    service_name.eq_ignore_ascii_case("BluetoothUserService")
        || service_name.eq_ignore_ascii_case("WpnUserService")
}

/// Maps a dynamically discovered per-user service instance (`BluetoothUserService_<hex>` or
/// `WpnUserService_<hex>`) to its Microsoft SCM template service (`BluetoothUserService` /
/// `WpnUserService`). Windows SCM forbids `ChangeServiceConfigW` on per-user instances
/// (`ERROR_INVALID_PARAMETER = 87`) and requires startup-mode changes to target the template,
/// while runtime start/stop targets the active per-user instance.
pub fn per_user_template_name(service_name: &str) -> Option<&'static str> {
    if is_valid_dynamic_service_instance("BluetoothUserService_", service_name) {
        return Some("BluetoothUserService");
    }
    if is_valid_dynamic_service_instance("WpnUserService_", service_name) {
        return Some("WpnUserService");
    }
    None
}

/// Validates a dynamically resolved Windows per-user service instance name (`<prefix><hex_luid>`).
pub fn is_valid_dynamic_service_instance(prefix: &str, candidate: &str) -> bool {
    if candidate.len() <= prefix.len() || candidate.len() > prefix.len() + 16 {
        return false;
    }
    let (Some(head), Some(tail)) = (candidate.get(..prefix.len()), candidate.get(prefix.len()..))
    else {
        return false;
    };
    head.eq_ignore_ascii_case(prefix)
        && !tail.is_empty()
        && tail.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Returns true for Remote Desktop services that must never be disabled/stopped inside an active RDP session.
pub fn is_rdp_session_service(id: &str) -> bool {
    matches!(
        id,
        "svc.termservice" | "svc.sessionenv" | "svc.umrdpservice"
    )
}

pub fn task_path_for_resource(id: &str) -> Option<&'static str> {
    match id {
        "task.marebackup" => Some(r"\Microsoft\Windows\Application Experience\MareBackup"),
        "task.microsoft-compatibility-appraiser" => {
            Some(r"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser")
        }
        "task.programdataupdater" => {
            Some(r"\Microsoft\Windows\Application Experience\ProgramDataUpdater")
        }
        "task.startupapptask" => Some(r"\Microsoft\Windows\Application Experience\StartupAppTask"),
        "task.pre-staged-app-cleanup" => {
            Some(r"\Microsoft\Windows\AppxDeploymentClient\Pre-staged app cleanup")
        }
        "task.consolidator" => {
            Some(r"\Microsoft\Windows\Customer Experience Improvement Program\Consolidator")
        }
        "task.usbceip" => {
            Some(r"\Microsoft\Windows\Customer Experience Improvement Program\UsbCeip")
        }
        "task.dmclient" => Some(r"\Microsoft\Windows\Feedback\Siuf\DmClient"),
        "task.dmclientonscenariodownload" => {
            Some(r"\Microsoft\Windows\Feedback\Siuf\DmClientOnScenarioDownload")
        }
        "task.property-definition-sync" => {
            Some(r"\Microsoft\Windows\File Classification Infrastructure\Property Definition Sync")
        }
        "task.uninstallation" => {
            Some(r"\Microsoft\Windows\LanguageComponentsInstaller\Uninstallation")
        }
        "task.winsat" => Some(r"\Microsoft\Windows\Maintenance\WinSAT"),
        "task.mapstoasttask" => Some(r"\Microsoft\Windows\Maps\MapsToastTask"),
        "task.mapsupdatetask" => Some(r"\Microsoft\Windows\Maps\MapsUpdateTask"),
        "task.background-synchronization" => {
            Some(r"\Microsoft\Windows\Offline Files\Background Synchronization")
        }
        "task.logon-synchronization" => {
            Some(r"\Microsoft\Windows\Offline Files\Logon Synchronization")
        }
        "task.sqm-tasks" => Some(r"\Microsoft\Windows\PI\Sqm-Tasks"),
        "task.analyzesystem" => {
            Some(r"\Microsoft\Windows\Power Efficiency Diagnostics\AnalyzeSystem")
        }
        "task.hybriddrivecacheprepopulate" => {
            Some(r"\Microsoft\Windows\Sysmain\HybridDriveCachePrepopulate")
        }
        "task.hybriddrivecacherebalance" => {
            Some(r"\Microsoft\Windows\Sysmain\HybridDriveCacheRebalance")
        }
        "task.hiveuploadtask" => Some(r"\Microsoft\Windows\User Profile Service\HiveUploadTask"),
        "task.queuereporting" => Some(r"\Microsoft\Windows\Windows Error Reporting\QueueReporting"),
        // --- 32 Unlocked Non-AV Sensitive Scheduled Tasks ---
        "task.ad-rms-rights-policy-template-management-automated" => Some(
            r"\Microsoft\Windows\Active Directory Rights Management Services Client\AD RMS Rights Policy Template Management (Automated)",
        ),
        "task.policyconverter" => Some(r"\Microsoft\Windows\AppID\PolicyConverter"),
        "task.verifiedpublishercertstorecheck" => {
            Some(r"\Microsoft\Windows\AppID\VerifiedPublisherCertStoreCheck")
        }
        "task.proxy" => Some(r"\Microsoft\Windows\Autochk\Proxy"),
        "task.license-validation" => Some(r"\Microsoft\Windows\Clip\License Validation"),
        "task.licenseimdsintegration" => Some(r"\Microsoft\Windows\Clip\LicenseImdsIntegration"),
        "task.integritycheck" => Some(r"\Microsoft\Windows\DeviceDirectoryClient\IntegrityCheck"),
        "task.microsoft-windows-diskdiagnosticdatacollector" => {
            Some(r"\Microsoft\Windows\DiskDiagnostic\Microsoft-Windows-DiskDiagnosticDataCollector")
        }
        "task.microsoft-windows-diskdiagnosticresolver" => {
            Some(r"\Microsoft\Windows\DiskDiagnostic\Microsoft-Windows-DiskDiagnosticResolver")
        }
        "task.wakeupandcontinueupdates" => {
            Some(r"\Microsoft\Windows\InstallService\WakeUpAndContinueUpdates")
        }
        "task.wakeupandscanforupdates" => {
            Some(r"\Microsoft\Windows\InstallService\WakeUpAndScanForUpdates")
        }
        "task.detecthardwarechange" => {
            Some(r"\Microsoft\Windows\Management\Autopilot\DetectHardwareChange")
        }
        "task.remediatehardwarechange" => {
            Some(r"\Microsoft\Windows\Management\Autopilot\RemediateHardwareChange")
        }
        "task.retry" => Some(r"\Microsoft\Windows\Management\Provisioning\Retry"),
        "task.runonreboot" => Some(r"\Microsoft\Windows\Management\Provisioning\RunOnReboot"),
        "task.runfullmemorydiagnostic" => {
            Some(r"\Microsoft\Windows\MemoryDiagnostic\RunFullMemoryDiagnostic")
        }
        "task.account-cleanup" => Some(r"\Microsoft\Windows\SharedPC\Account Cleanup"),
        "task.familysafetymonitor" => Some(r"\Microsoft\Windows\Shell\FamilySafetyMonitor"),
        "task.svcrestarttasklogon" => {
            Some(r"\Microsoft\Windows\SoftwareProtectionPlatform\SvcRestartTaskLogon")
        }
        "task.svcrestarttasknetwork" => {
            Some(r"\Microsoft\Windows\SoftwareProtectionPlatform\SvcRestartTaskNetwork")
        }
        "task.storage-tiers-optimization" => {
            Some(r"\Microsoft\Windows\Storage Tiers Management\Storage Tiers Optimization")
        }
        "task.licenseacquisition" => Some(r"\Microsoft\Windows\Subscription\LicenseAcquisition"),
        "task.runupdatenotificationmgr" => Some(r"\Microsoft\Windows\UNP\RunUpdateNotificationMgr"),
        "task.reboot-ac" => Some(r"\Microsoft\Windows\UpdateOrchestrator\Reboot_AC"),
        "task.reboot-battery" => Some(r"\Microsoft\Windows\UpdateOrchestrator\Reboot_Battery"),
        "task.schedule-maintenance-work" => {
            Some(r"\Microsoft\Windows\UpdateOrchestrator\Schedule Maintenance Work")
        }
        "task.schedule-wake-to-work" => {
            Some(r"\Microsoft\Windows\UpdateOrchestrator\Schedule Wake To Work")
        }
        "task.schedule-work" => Some(r"\Microsoft\Windows\UpdateOrchestrator\Schedule Work"),
        "task.performremediation" => Some(r"\Microsoft\Windows\WaaSMedic\PerformRemediation"),
        "task.automatic-device-join" => {
            Some(r"\Microsoft\Windows\Workplace Join\Automatic-Device-Join")
        }
        "task.device-sync" => Some(r"\Microsoft\Windows\Workplace Join\Device-Sync"),
        "task.recovery-check" => Some(r"\Microsoft\Windows\Workplace Join\Recovery-Check"),
        _ => None,
    }
}

/// Dynamic root-folder GUID task prefixes (e.g. Brave auto-update tasks — never hardcoded GUIDs).
pub fn dynamic_task_prefix_for_resource(id: &str) -> Option<&'static str> {
    match id {
        "task.machinecore" => Some(r"\BraveSoftwareUpdateTaskMachineCore"),
        "task.machineua" => Some(r"\BraveSoftwareUpdateTaskMachineUA"),
        _ => None,
    }
}

pub fn is_any_production_task(id: &str) -> bool {
    task_path_for_resource(id).is_some() || dynamic_task_prefix_for_resource(id).is_some()
}

/// Validates a dynamically resolved root task matching `<prefix>{<36-char-guid>}` with zero wildcards.
pub fn is_valid_dynamic_task_path(prefix: &str, candidate: &str) -> bool {
    if candidate.len() != prefix.len() + 38 {
        return false;
    }
    let (Some(head), Some(tail)) = (candidate.get(..prefix.len()), candidate.get(prefix.len()..))
    else {
        return false;
    };
    if !head.eq_ignore_ascii_case(prefix) {
        return false;
    }
    if !tail.starts_with('{') || !tail.ends_with('}') {
        return false;
    }
    let guid = &tail[1..tail.len() - 1];
    is_valid_power_guid(guid)
}

pub fn format_dynamic_task_snapshot(path: &str, enabled: bool) -> String {
    format!("path={};enabled={}", path.trim(), enabled)
}

pub fn parse_dynamic_task_snapshot(raw: &str) -> Option<(String, bool)> {
    let mut path = None;
    let mut enabled = None;
    for part in raw.split(';') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        match k.trim().to_ascii_lowercase().as_str() {
            "path" => {
                let p = v.trim();
                if !p.is_empty() {
                    path = Some(p.to_owned());
                }
            }
            "enabled" => {
                enabled = match v.trim().to_ascii_lowercase().as_str() {
                    "true" | "1" => Some(true),
                    "false" | "0" => Some(false),
                    _ => return None,
                };
            }
            _ => {}
        }
    }
    Some((path?, enabled?))
}

struct HkcuDwordSpec {
    subkey: &'static str,
    value_name: &'static str,
    policy: Option<(&'static str, &'static str)>,
}

fn hkcu_dword_spec(id: &str) -> Option<HkcuDwordSpec> {
    match id {
        GAMING_MODE_RESOURCE => Some(HkcuDwordSpec {
            subkey: r"Software\Microsoft\GameBar",
            value_name: "AutoGameModeEnabled",
            policy: None,
        }),
        GAMEDVR_ENABLED_RESOURCE => Some(HkcuDwordSpec {
            subkey: r"System\GameConfigStore",
            value_name: "GameDVR_Enabled",
            policy: Some((
                r"SOFTWARE\Policies\Microsoft\Windows\GameDVR",
                "AllowGameDVR",
            )),
        }),
        APPCAPTURE_ENABLED_RESOURCE => Some(HkcuDwordSpec {
            subkey: r"Software\Microsoft\Windows\CurrentVersion\GameDVR",
            value_name: "AppCaptureEnabled",
            policy: Some((
                r"SOFTWARE\Policies\Microsoft\Windows\GameDVR",
                "AllowGameDVR",
            )),
        }),
        PRIVACY_ADVERTISING_RESOURCE => Some(HkcuDwordSpec {
            subkey: r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
            value_name: "Enabled",
            policy: Some((
                r"SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo",
                "DisabledByGroupPolicy",
            )),
        }),
        PRIVACY_START_SUGGESTIONS_RESOURCE => Some(HkcuDwordSpec {
            subkey: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
            value_name: "SubscribedContent-338388Enabled",
            policy: None,
        }),
        PRIVACY_LOCKSCREEN_TIPS_RESOURCE => Some(HkcuDwordSpec {
            subkey: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
            value_name: "RotatingLockScreenOverlayEnabled",
            policy: None,
        }),
        PRIVACY_EXPLORER_ADS_RESOURCE => Some(HkcuDwordSpec {
            subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
            value_name: "ShowSyncProviderNotifications",
            policy: None,
        }),
        PRIVACY_SETTINGS_SUGGESTIONS_RESOURCE => Some(HkcuDwordSpec {
            subkey: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
            value_name: "SubscribedContent-338393Enabled",
            policy: None,
        }),
        PRIVACY_WELCOME_EXPERIENCE_RESOURCE => Some(HkcuDwordSpec {
            subkey: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
            value_name: "SubscribedContent-310093Enabled",
            policy: None,
        }),
        PRIVACY_BING_SEARCH_RESOURCE => Some(HkcuDwordSpec {
            subkey: r"Software\Policies\Microsoft\Windows\Explorer",
            value_name: "DisableSearchBoxSuggestions",
            policy: None,
        }),
        BACKGROUND_WIDGETS_RESOURCE => Some(HkcuDwordSpec {
            subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
            value_name: "TaskbarDa",
            policy: None,
        }),
        PRIVACY_COPILOT_BUTTON_RESOURCE => Some(HkcuDwordSpec {
            subkey: r"Software\Policies\Microsoft\Windows\WindowsCopilot",
            value_name: "TurnOffWindowsCopilot",
            policy: None,
        }),
        PRIVACY_TAILORED_EXPERIENCES_RESOURCE => Some(HkcuDwordSpec {
            subkey: r"Software\Microsoft\Windows\CurrentVersion\Privacy",
            value_name: "TailoredExperiencesWithDiagnosticDataEnabled",
            policy: None,
        }),
        PRIVACY_APP_LAUNCH_TRACKING_RESOURCE => Some(HkcuDwordSpec {
            subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
            value_name: "Start_TrackProgs",
            policy: None,
        }),
        PRIVACY_FEEDBACK_FREQUENCY_RESOURCE => Some(HkcuDwordSpec {
            subkey: r"Software\Microsoft\Siuf\Rules",
            value_name: "NumberOfSIUFInPeriod",
            policy: None,
        }),
        BACKGROUND_UWP_APPS_RESOURCE => Some(HkcuDwordSpec {
            subkey: r"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications",
            value_name: "GlobalUserDisabled",
            policy: None,
        }),
        GAMING_GAMEBAR_TIPS_RESOURCE => Some(HkcuDwordSpec {
            subkey: r"Software\Microsoft\GameBar",
            value_name: "ShowStartupPanel",
            policy: None,
        }),
        GAMING_FULLSCREEN_OPT_RESOURCE => Some(HkcuDwordSpec {
            subkey: r"System\GameConfigStore",
            value_name: "GameDVR_FSEBehaviorMode",
            policy: None,
        }),
        VISUAL_TRANSPARENCY_RESOURCE => Some(HkcuDwordSpec {
            subkey: r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            value_name: "EnableTransparency",
            policy: None,
        }),
        VISUAL_AERO_SHAKE_RESOURCE => Some(HkcuDwordSpec {
            subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
            value_name: "DisallowShaking",
            policy: None,
        }),
        VISUAL_SNAP_ASSIST_RESOURCE => Some(HkcuDwordSpec {
            subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
            value_name: "SnapAssist",
            policy: None,
        }),
        _ => None,
    }
}

/// Safe HKCU REG_SZ string tweaks with exact original string preservation and rollback.
pub fn hkcu_string_spec(id: &str) -> Option<(&'static str, &'static str)> {
    match id {
        GAMING_STICKY_KEYS_RESOURCE => Some((r"Control Panel\Accessibility\StickyKeys", "Flags")),
        GAMING_FILTER_KEYS_RESOURCE => {
            Some((r"Control Panel\Accessibility\Keyboard Response", "Flags"))
        }
        VISUAL_MENU_DELAY_RESOURCE => Some((r"Control Panel\Desktop", "MenuShowDelay")),
        _ => None,
    }
}

pub fn format_mouse_accel_snapshot(t1: i32, t2: i32, accel: i32) -> String {
    format!("t1={t1};t2={t2};accel={accel}")
}

pub fn parse_mouse_accel_snapshot(raw: &str) -> Option<(i32, i32, i32)> {
    let mut t1 = None;
    let mut t2 = None;
    let mut accel = None;
    for part in raw.split(';') {
        let (k, v) = part.split_once('=')?;
        let num = v.trim().parse::<i32>().ok()?;
        match k.trim() {
            "t1" => t1 = Some(num),
            "t2" => t2 = Some(num),
            "accel" => accel = Some(num),
            _ => return None,
        }
    }
    let (a, b, c) = (t1?, t2?, accel?);
    if !(0..=100).contains(&a) || !(0..=100).contains(&b) || !(0..=2).contains(&c) {
        return None;
    }
    Some((a, b, c))
}

struct HklmDwordSpec {
    subkey: &'static str,
    value_name: &'static str,
}

fn hklm_dword_spec(id: &str) -> Option<HklmDwordSpec> {
    match id {
        REG_NETWORK_THROTTLING_RESOURCE => Some(HklmDwordSpec {
            subkey: r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile",
            value_name: "NetworkThrottlingIndex",
        }),
        REG_POWER_THROTTLING_OFF_RESOURCE => Some(HklmDwordSpec {
            subkey: r"SYSTEM\CurrentControlSet\Control\Power\PowerThrottling",
            value_name: "PowerThrottlingOff",
        }),
        REG_WIN32_PRIORITY_RESOURCE => Some(HklmDwordSpec {
            subkey: r"SYSTEM\CurrentControlSet\Control\PriorityControl",
            value_name: "Win32PrioritySeparation",
        }),
        REG_ENABLE_PREFETCHER_RESOURCE => Some(HklmDwordSpec {
            subkey: r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters",
            value_name: "EnablePrefetcher",
        }),
        REG_ALLOW_GAMEDVR_RESOURCE => Some(HklmDwordSpec {
            subkey: r"SOFTWARE\Policies\Microsoft\Windows\GameDVR",
            value_name: "AllowGameDVR",
        }),
        REG_ALLOW_TELEMETRY_RESOURCE => Some(HklmDwordSpec {
            subkey: r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
            value_name: "AllowTelemetry",
        }),
        REG_EXCLUDE_WU_DRIVERS_RESOURCE => Some(HklmDwordSpec {
            subkey: r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate",
            value_name: "ExcludeWUDriversInQualityUpdate",
        }),
        BACKGROUND_POLICY_RESOURCE => Some(HklmDwordSpec {
            subkey: r"SOFTWARE\Policies\Microsoft\Windows\AppPrivacy",
            value_name: "LetAppsRunInBackground",
        }),
        PRIVACY_CONSUMER_FEATURES_RESOURCE => Some(HklmDwordSpec {
            subkey: r"SOFTWARE\Policies\Microsoft\Windows\CloudContent",
            value_name: "DisableWindowsConsumerFeatures",
        }),
        UPDATES_DELIVERY_OPT_RESOURCE => Some(HklmDwordSpec {
            subkey: r"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization",
            value_name: "DODownloadMode",
        }),
        GAMING_MMCSS_RESPONSIVENESS_RESOURCE => Some(HklmDwordSpec {
            subkey: r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile",
            value_name: "SystemResponsiveness",
        }),
        GAMING_MMCSS_PRIORITY_RESOURCE => Some(HklmDwordSpec {
            subkey: r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games",
            value_name: "Priority",
        }),
        _ => None,
    }
}

/// Normalizes a Windows interface GUID (`{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}` or 32 hex chars)
/// into a canonical lowercase 32-hex compact string (rejecting all-zero or malformed GUIDs).
pub fn normalize_guid_compact(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches('{').trim_end_matches('}');
    let compact: String = trimmed
        .bytes()
        .filter(|&b| b != b'-')
        .map(|b| (b as char).to_ascii_lowercase())
        .collect();
    if compact.len() != 32
        || !compact.bytes().all(|b| b.is_ascii_hexdigit())
        || compact.bytes().all(|b| b == b'0')
    {
        return None;
    }
    Some(compact)
}

/// Formats a compact 32-hex GUID into `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}` uppercase Windows form.
pub fn format_guid_braced(compact32: &str) -> Option<String> {
    let norm = normalize_guid_compact(compact32)?;
    let up = norm.to_ascii_uppercase();
    Some(format!(
        "{{{}-{}-{}-{}-{}}}",
        &up[0..8],
        &up[8..12],
        &up[12..16],
        &up[16..20],
        &up[20..32]
    ))
}

/// Parses a per-interface TCP resource ID (`tcp.tcpnodelay.<32hex>` or `tcp.tcpackfrequency.<32hex>`).
/// Returns `(base_catalog_id, value_name, braced_windows_guid)`.
pub fn parse_tcp_interface_resource(id: &str) -> Option<(&'static str, &'static str, String)> {
    let (base, value_name, suffix) = if let Some(rest) = id.strip_prefix("tcp.tcpnodelay.") {
        (TCP_NODELAY_RESOURCE, "TCPNoDelay", rest)
    } else if let Some(rest) = id.strip_prefix("tcp.tcpackfrequency.") {
        (TCP_ACK_FREQUENCY_RESOURCE, "TcpAckFrequency", rest)
    } else {
        return None;
    };
    if suffix.len() != 32 {
        return None;
    }
    let braced = format_guid_braced(suffix)?;
    Some((base, value_name, braced))
}

/// Builds a strictly bounded (`<= 52` chars) per-interface TCP `ResourceId` string.
pub fn make_tcp_interface_resource_id(base_id: &str, interface_guid: &str) -> Option<String> {
    if !matches!(base_id, TCP_NODELAY_RESOURCE | TCP_ACK_FREQUENCY_RESOURCE) {
        return None;
    }
    let compact = normalize_guid_compact(interface_guid)?;
    Some(format!("{base_id}.{compact}"))
}

/// Known driver `DisplayName` + vendor `RegistryKeyword` aliases (Intel, Realtek, Killer, etc.)
/// for the 7 allowlisted NIC advanced properties.
pub fn nic_property_spec(base_id: &str) -> Option<(&'static str, &'static [&'static str])> {
    match base_id {
        NIC_EEE_RESOURCE => Some((
            "Energy-Efficient Ethernet",
            &["*EEE", "EEELinkAdvertisement", "EEE"],
        )),
        NIC_ADVANCED_EEE_RESOURCE => Some(("Advanced EEE", &["AdvancedEEE"])),
        NIC_GREEN_ETHERNET_RESOURCE => Some(("Green Ethernet", &["EnableGreenEthernet"])),
        NIC_INTERRUPT_MOD_RESOURCE => Some(("Interrupt Moderation", &["*InterruptModeration"])),
        NIC_JUMBO_PACKET_RESOURCE => Some(("Jumbo Packet", &["*JumboPacket"])),
        NIC_POWER_SAVING_RESOURCE => Some(("Power Saving Mode", &["PowerSavingMode"])),
        NIC_GIGABIT_LITE_RESOURCE => Some(("Gigabit Lite", &["GigaLite"])),
        _ => None,
    }
}

pub fn is_hardware_validation_required(id: &str) -> bool {
    matches!(
        id,
        TCP_NODELAY_RESOURCE
            | TCP_ACK_FREQUENCY_RESOURCE
            | NIC_EEE_RESOURCE
            | NIC_ADVANCED_EEE_RESOURCE
            | NIC_GREEN_ETHERNET_RESOURCE
            | NIC_INTERRUPT_MOD_RESOURCE
            | NIC_JUMBO_PACKET_RESOURCE
            | NIC_POWER_SAVING_RESOURCE
            | NIC_GIGABIT_LITE_RESOURCE
    )
}

/// Parses a per-adapter NIC property resource ID (`nic.<prop>.<32hex>`).
/// Returns `(base_id, display_name, known_keywords, braced_windows_guid)`.
pub fn parse_nic_property_resource(
    id: &str,
) -> Option<(&'static str, &'static str, &'static [&'static str], String)> {
    for base in [
        NIC_EEE_RESOURCE,
        NIC_ADVANCED_EEE_RESOURCE,
        NIC_GREEN_ETHERNET_RESOURCE,
        NIC_INTERRUPT_MOD_RESOURCE,
        NIC_JUMBO_PACKET_RESOURCE,
        NIC_POWER_SAVING_RESOURCE,
        NIC_GIGABIT_LITE_RESOURCE,
    ] {
        let prefix = format!("{base}.");
        if let Some(rest) = id.strip_prefix(&prefix) {
            if rest.len() == 32 {
                let braced = format_guid_braced(rest)?;
                let (disp, kws) = nic_property_spec(base)?;
                return Some((base, disp, kws, braced));
            }
        }
    }
    None
}

/// Builds a strictly bounded (`<= 62` chars) per-adapter NIC property `ResourceId`.
pub fn make_nic_property_resource_id(base_id: &str, interface_guid: &str) -> Option<String> {
    nic_property_spec(base_id)?;
    let compact = normalize_guid_compact(interface_guid)?;
    Some(format!("{base_id}.{compact}"))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NicPropertyObservation {
    pub registry_keyword: String,
    pub registry_value: String,
    pub display_value: String,
    pub valid_registry_values: Vec<String>,
}

pub fn format_nic_property_snapshot(keyword: &str, registry_value: &str) -> String {
    format!("keyword={};value={}", keyword.trim(), registry_value.trim())
}

pub fn parse_nic_property_snapshot(raw: &str) -> Option<(String, String)> {
    let mut keyword = None;
    let mut value = None;
    for part in raw.split(';') {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        match k.trim().to_ascii_lowercase().as_str() {
            "keyword" => {
                let kw = v.trim();
                if !kw.is_empty()
                    && kw.len() <= 64
                    && kw
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"*_-".contains(&b))
                {
                    keyword = Some(kw.to_owned());
                }
            }
            "value" => {
                let val = v.trim();
                if !val.is_empty()
                    && val.len() <= 64
                    && val
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                {
                    value = Some(val.to_owned());
                }
            }
            _ => {}
        }
    }
    Some((keyword?, value?))
}

pub fn is_adapter_resource_id(id: &str) -> bool {
    id == VISUAL_ANIMATION_RESOURCE
        || id == GAMING_MOUSE_ACCEL_RESOURCE
        || id == STARTUP_PCDX_RESOURCE
        || id == POWER_ACTIVE_SCHEME_RESOURCE
        || id == CPU_AC_MAXIMUM_RESOURCE
        || hkcu_dword_spec(id).is_some()
        || hkcu_string_spec(id).is_some()
        || hklm_dword_spec(id).is_some()
        || parse_tcp_interface_resource(id).is_some()
        || parse_nic_property_resource(id).is_some()
        || is_any_production_service(id)
        || is_any_production_task(id)
}

pub fn is_valid_power_guid(id: &str) -> bool {
    id != "00000000-0000-0000-0000-000000000000"
        && id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

pub fn is_safe_startup_command(cmd: &str) -> bool {
    let trimmed = cmd.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return false;
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || matches!(c, '&' | '|' | ';' | '>' | '<' | '`' | '$'))
        || trimmed.contains("..")
    {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    for forbidden in [
        "cmd.exe",
        "powershell",
        "pwsh",
        "wscript",
        "cscript",
        "mshta",
        "rundll32",
        "regsvr32",
        "certutil",
    ] {
        if lower.contains(forbidden) {
            return false;
        }
    }
    lower.contains("pc-detective-x.exe")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceStartMode {
    Auto,
    Manual,
    Disabled,
}

impl ServiceStartMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" | "automatic" => Some(Self::Auto),
            "manual" => Some(Self::Manual),
            "disabled" => Some(Self::Disabled),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "Auto",
            Self::Manual => "Manual",
            Self::Disabled => "Disabled",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceRuntimeState {
    Running,
    Stopped,
}

impl ServiceRuntimeState {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "running" => Some(Self::Running),
            "stopped" => Some(Self::Stopped),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Running => "Running",
            Self::Stopped => "Stopped",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceSnapshot {
    pub start_mode: ServiceStartMode,
    pub delayed_auto: bool,
    pub runtime: ServiceRuntimeState,
}

impl ServiceSnapshot {
    pub const DISABLED_STOPPED: Self = Self {
        start_mode: ServiceStartMode::Disabled,
        delayed_auto: false,
        runtime: ServiceRuntimeState::Stopped,
    };

    pub const MANUAL_STOPPED: Self = Self {
        start_mode: ServiceStartMode::Manual,
        delayed_auto: false,
        runtime: ServiceRuntimeState::Stopped,
    };

    pub fn parse(raw: &str) -> Option<Self> {
        let mut start_mode = None;
        let mut delayed_auto = false;
        let mut runtime = None;
        for part in raw.split(';') {
            let Some((k, v)) = part.split_once('=') else {
                continue;
            };
            match k.trim().to_ascii_lowercase().as_str() {
                "startup" => start_mode = ServiceStartMode::parse(v),
                "delayed" => {
                    delayed_auto = match v.trim().to_ascii_lowercase().as_str() {
                        "true" | "1" => true,
                        "false" | "0" | "" => false,
                        _ => return None,
                    };
                }
                "runtime" => runtime = ServiceRuntimeState::parse(v),
                _ => {}
            }
        }
        Some(Self {
            start_mode: start_mode?,
            delayed_auto,
            runtime: runtime?,
        })
    }

    pub fn to_snapshot_string(self) -> String {
        format!(
            "startup={};delayed={};runtime={}",
            self.start_mode.as_str(),
            self.delayed_auto,
            self.runtime.as_str()
        )
    }

    pub fn with_instance(self, instance: &str) -> String {
        format!(
            "instance={};startup={};delayed={};runtime={}",
            instance.trim(),
            self.start_mode.as_str(),
            self.delayed_auto,
            self.runtime.as_str()
        )
    }

    pub fn parse_with_instance(raw: &str) -> Option<(String, Self)> {
        let mut instance = None;
        for part in raw.split(';') {
            if let Some((k, v)) = part.split_once('=') {
                if k.trim().eq_ignore_ascii_case("instance") {
                    let trimmed = v.trim();
                    if !trimmed.is_empty() {
                        instance = Some(trimmed.to_owned());
                    }
                }
            }
        }
        Some((instance?, Self::parse(raw)?))
    }
}

/// Abstract OS backend for all canonical real Windows resources so every tweak is
/// deterministically unit-testable with a mock backend and backed by direct Win32 calls in production.
pub trait RealTweakBackend {
    fn read_animation(&self) -> Result<(bool, bool), String>;
    fn write_animation(&mut self, enabled: bool) -> Result<(), String>;

    /// Reads Win32 `SPI_GETMOUSE` `(threshold1, threshold2, enhance_accel)`.
    fn read_mouse_accel(&self) -> Result<(i32, i32, i32), String> {
        Err("Mouse acceleration inspection unavailable".into())
    }
    /// Writes Win32 `SPI_SETMOUSE` `(threshold1, threshold2, enhance_accel)` with immediate effect.
    fn write_mouse_accel(&mut self, t1: i32, t2: i32, accel: i32) -> Result<(), String> {
        let _ = (t1, t2, accel);
        Err("Mouse acceleration write unavailable".into())
    }

    fn read_hkcu_dword(
        &self,
        subkey: &str,
        value_name: &str,
        policy: Option<(&str, &str)>,
    ) -> Result<(HkcuDwordState, bool), String>;
    fn write_hkcu_dword(
        &mut self,
        subkey: &str,
        value_name: &str,
        value: HkcuDwordState,
    ) -> Result<(), String>;
    /// Returns true if the HKCU subkey exists and contains at least one value or child subkey.
    fn hkcu_subkey_has_entries(&self, subkey: &str) -> Result<bool, String> {
        let _ = subkey;
        Ok(false)
    }

    fn read_hkcu_string(&self, subkey: &str, value_name: &str) -> Result<Option<String>, String>;
    fn write_hkcu_string(
        &mut self,
        subkey: &str,
        value_name: &str,
        value: Option<&str>,
    ) -> Result<(), String>;

    fn read_hklm_dword(&self, subkey: &str, value_name: &str) -> Result<HkcuDwordState, String> {
        let _ = (subkey, value_name);
        Err("HKLM registry backend unavailable".into())
    }
    fn write_hklm_dword(
        &mut self,
        subkey: &str,
        value_name: &str,
        value: HkcuDwordState,
    ) -> Result<(), String> {
        let _ = (subkey, value_name, value);
        Err("HKLM registry write unavailable".into())
    }
    fn hklm_subkey_has_entries(&self, subkey: &str) -> Result<bool, String> {
        let _ = subkey;
        Ok(false)
    }

    fn read_cpu_ac_max_percent(&self) -> Result<u32, String> {
        Err("CPU AC maximum processor state unavailable".into())
    }
    /// Reads `PROCTHROTTLEMAX` AC percentage for a specific power scheme GUID (`None` = active scheme).
    fn read_cpu_ac_max_percent_for_scheme(&self, scheme_guid: Option<&str>) -> Result<u32, String> {
        let _ = scheme_guid;
        self.read_cpu_ac_max_percent()
    }
    fn write_cpu_ac_max_percent(&mut self, percent: u32) -> Result<(), String> {
        let _ = percent;
        Err("CPU AC maximum processor state write unavailable".into())
    }

    fn read_active_power_scheme(&self) -> Result<String, String>;
    fn power_scheme_installed(&self, guid: &str) -> Result<bool, String>;
    fn set_active_power_scheme(&mut self, guid: &str) -> Result<(), String>;

    fn read_service(&self, service_name: &str) -> Result<ServiceSnapshot, String>;
    fn write_service(&mut self, service_name: &str, target: ServiceSnapshot) -> Result<(), String>;
    /// Dynamically resolves a per-user Windows service (`BluetoothUserService_<hex>`, `WpnUserService_<hex>`).
    fn resolve_dynamic_service(&self, prefix: &str) -> Result<String, String> {
        Err(format!(
            "No active per-user service instance found matching '{prefix}*'"
        ))
    }
    /// Lists currently RUNNING services that depend on `service_name` (used to refuse unsafe stops).
    fn list_active_dependent_services(&self, _service_name: &str) -> Result<Vec<String>, String> {
        Ok(Vec::new())
    }
    /// Returns true when the current interactive session is a Remote Desktop (RDP) session.
    fn is_current_session_rdp(&self) -> bool {
        false
    }

    fn read_scheduled_task(&self, task_path: &str) -> Result<bool, String>;
    fn write_scheduled_task(&mut self, task_path: &str, enabled: bool) -> Result<(), String>;
    /// Dynamically discovers a root-folder GUID task (e.g. `\BraveSoftwareUpdateTaskMachineCore{...}`).
    fn resolve_dynamic_task(&self, prefix: &str) -> Result<String, String> {
        Err(format!(
            "No scheduled task found matching '{prefix}{{GUID}}'"
        ))
    }

    fn read_nic_advanced_property(
        &self,
        interface_guid: &str,
        display_name: &str,
        known_keywords: &[&str],
    ) -> Result<NicPropertyObservation, String> {
        let _ = (interface_guid, display_name, known_keywords);
        Err("Network adapter property inspection unavailable".into())
    }

    fn write_nic_advanced_property(
        &mut self,
        interface_guid: &str,
        registry_keyword: &str,
        registry_value: &str,
    ) -> Result<(), String> {
        let _ = (interface_guid, registry_keyword, registry_value);
        Err("Network adapter property write unavailable".into())
    }
}

/// Unified `ResourceAdapter` covering all 25 canonical production resources.
pub struct WindowsRealTweaksAdapter<B: RealTweakBackend> {
    backend: B,
    allow_write: bool,
}

impl<B: RealTweakBackend> WindowsRealTweaksAdapter<B> {
    pub fn read_only(backend: B) -> Self {
        Self {
            backend,
            allow_write: false,
        }
    }

    pub fn writable(backend: B) -> Self {
        Self {
            backend,
            allow_write: true,
        }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }
}

impl<B: RealTweakBackend> ResourceAdapter for WindowsRealTweaksAdapter<B> {
    fn read(&self, id: &ResourceId) -> AdapterRead {
        let key = id.as_str();
        if key == VISUAL_ANIMATION_RESOURCE {
            return match self.backend.read_animation() {
                Ok((enabled, policy_controlled)) => AdapterRead::Observed {
                    value: Some(Value::Bool(enabled)),
                    policy_controlled,
                },
                Err(e) => AdapterRead::Error(e),
            };
        }
        if key == GAMING_MOUSE_ACCEL_RESOURCE {
            return match self.backend.read_mouse_accel() {
                Ok((t1, t2, accel)) => AdapterRead::Observed {
                    value: Some(Value::Text(format_mouse_accel_snapshot(t1, t2, accel))),
                    policy_controlled: false,
                },
                Err(e) => AdapterRead::Error(e),
            };
        }
        if let Some((subkey, value_name)) = hkcu_string_spec(key) {
            return match self.backend.read_hkcu_string(subkey, value_name) {
                Ok(val) => AdapterRead::Observed {
                    value: val.map(Value::Text),
                    policy_controlled: false,
                },
                Err(e) => AdapterRead::Error(e),
            };
        }
        if let Some(spec) = hkcu_dword_spec(key) {
            return match self
                .backend
                .read_hkcu_dword(spec.subkey, spec.value_name, spec.policy)
            {
                Ok((state, policy_controlled)) => {
                    let value = match state {
                        HkcuDwordState::AbsentKey => Some(Value::Text(ABSENT_KEY_SENTINEL.into())),
                        HkcuDwordState::AbsentValue => None,
                        HkcuDwordState::Present(v) => Some(Value::Integer(i64::from(v))),
                    };
                    AdapterRead::Observed {
                        value,
                        policy_controlled,
                    }
                }
                Err(e) => AdapterRead::Error(e),
            };
        }
        if let Some(spec) = hklm_dword_spec(key) {
            return match self.backend.read_hklm_dword(spec.subkey, spec.value_name) {
                Ok(state) => {
                    let value = match state {
                        HkcuDwordState::AbsentKey => Some(Value::Text(ABSENT_KEY_SENTINEL.into())),
                        HkcuDwordState::AbsentValue => None,
                        HkcuDwordState::Present(v) => Some(Value::Integer(i64::from(v))),
                    };
                    AdapterRead::Observed {
                        value,
                        policy_controlled: false,
                    }
                }
                Err(e) if is_access_denied_error(&e) => AdapterRead::AccessDenied(e),
                Err(e) => AdapterRead::Error(e),
            };
        }
        if key == CPU_AC_MAXIMUM_RESOURCE {
            return match self.backend.read_cpu_ac_max_percent() {
                Ok(pct) => AdapterRead::Observed {
                    value: Some(Value::Integer(i64::from(pct))),
                    policy_controlled: false,
                },
                Err(e) => AdapterRead::Error(e),
            };
        }
        if let Some((_, val_name, guid_braced)) = parse_tcp_interface_resource(key) {
            let subkey = format!(
                r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{guid_braced}"
            );
            return match self.backend.read_hklm_dword(&subkey, val_name) {
                Ok(HkcuDwordState::AbsentKey) => AdapterRead::Unsupported(format!(
                    "Network interface '{guid_braced}' does not exist in Windows TCPIP registry"
                )),
                Ok(HkcuDwordState::AbsentValue) => AdapterRead::Observed {
                    value: None,
                    policy_controlled: false,
                },
                Ok(HkcuDwordState::Present(v)) => AdapterRead::Observed {
                    value: Some(Value::Integer(i64::from(v))),
                    policy_controlled: false,
                },
                Err(e) => AdapterRead::Error(e),
            };
        }
        if key == STARTUP_PCDX_RESOURCE {
            return match self.backend.read_hkcu_string(
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                "PCDetectiveX",
            ) {
                Ok(val) => AdapterRead::Observed {
                    value: val.map(Value::Text),
                    policy_controlled: false,
                },
                Err(e) => AdapterRead::Error(e),
            };
        }
        if key == POWER_ACTIVE_SCHEME_RESOURCE {
            return match self.backend.read_active_power_scheme() {
                Ok(guid) => AdapterRead::Observed {
                    value: Some(Value::Text(guid.to_ascii_lowercase())),
                    policy_controlled: false,
                },
                Err(e) => AdapterRead::Error(e),
            };
        }
        if let Some(svc) = service_name_for_resource(key) {
            return match self.backend.read_service(svc) {
                Ok(snap) => AdapterRead::Observed {
                    value: Some(Value::Text(snap.to_snapshot_string())),
                    policy_controlled: false,
                },
                Err(e) if is_access_denied_error(&e) => AdapterRead::AccessDenied(e),
                Err(e) => AdapterRead::Error(e),
            };
        }
        if let Some(prefix) = dynamic_service_prefix_for_resource(key) {
            let target_name = match self.backend.resolve_dynamic_service(prefix) {
                Ok(inst) if is_valid_dynamic_service_instance(prefix, &inst) => inst,
                Ok(bad) => {
                    return AdapterRead::Error(format!(
                        "Resolved service '{bad}' failed strict dynamic instance validation for '{prefix}'"
                    ));
                }
                Err(resolve_err) => {
                    // When a per-user service is disabled and the user signs out/reboots, Windows
                    // stops spawning `<Base>_<LUID>` instances — and on multi-session PCs multiple
                    // `_<LUID>` instances exist simultaneously. Falling back to the SCM template
                    // (`BluetoothUserService` / `WpnUserService`) preserves authoritative startup
                    // configuration across sessions and reboots without locking out rollback.
                    if let Some(template) = dynamic_service_template_for_prefix(prefix) {
                        template.to_owned()
                    } else {
                        return AdapterRead::Error(resolve_err);
                    }
                }
            };
            return match self.backend.read_service(&target_name) {
                Ok(snap) => AdapterRead::Observed {
                    value: Some(Value::Text(snap.with_instance(&target_name))),
                    policy_controlled: false,
                },
                Err(e) if is_access_denied_error(&e) => AdapterRead::AccessDenied(e),
                Err(e) => AdapterRead::Error(e),
            };
        }
        if let Some(task_path) = task_path_for_resource(key) {
            return match self.backend.read_scheduled_task(task_path) {
                Ok(enabled) => AdapterRead::Observed {
                    value: Some(Value::Bool(enabled)),
                    policy_controlled: false,
                },
                Err(e) if is_access_denied_error(&e) => AdapterRead::AccessDenied(e),
                Err(e) => AdapterRead::Error(e),
            };
        }
        if let Some(prefix) = dynamic_task_prefix_for_resource(key) {
            let path = match self.backend.resolve_dynamic_task(prefix) {
                Ok(p) if is_valid_dynamic_task_path(prefix, &p) => p,
                Ok(bad) => {
                    return AdapterRead::Error(format!(
                        "Resolved task path '{bad}' failed strict GUID validation for '{prefix}'"
                    ));
                }
                Err(e) => return AdapterRead::Error(e),
            };
            return match self.backend.read_scheduled_task(&path) {
                Ok(enabled) => AdapterRead::Observed {
                    value: Some(Value::Text(format_dynamic_task_snapshot(&path, enabled))),
                    policy_controlled: false,
                },
                Err(e) => AdapterRead::Error(e),
            };
        }
        if let Some((_, disp_name, known_kws, guid_braced)) = parse_nic_property_resource(key) {
            return match self
                .backend
                .read_nic_advanced_property(&guid_braced, disp_name, known_kws)
            {
                Ok(obs) => AdapterRead::Observed {
                    value: Some(Value::Text(format_nic_property_snapshot(
                        &obs.registry_keyword,
                        &obs.registry_value,
                    ))),
                    policy_controlled: false,
                },
                Err(e) => AdapterRead::Unsupported(e),
            };
        }
        AdapterRead::Unsupported(format!(
            "Resource '{key}' is not in the verified production allowlist"
        ))
    }

    fn apply(&mut self, id: &ResourceId, desired: &Option<Value>) -> Result<(), String> {
        if !self.allow_write {
            return Err("Adapter is in read-only mode / المحوّل في وضع القراءة فقط".into());
        }
        let key = id.as_str();
        if key == VISUAL_ANIMATION_RESOURCE {
            let (_, policy) = self.backend.read_animation()?;
            if policy {
                return Err(
                    "Window animation is policy-controlled / حركة النوافذ خاضعة لسياسة النظام"
                        .into(),
                );
            }
            let Some(Value::Bool(enabled)) = desired else {
                return Err("visual.animation requires a boolean value".into());
            };
            return self.backend.write_animation(*enabled);
        }
        if key == GAMING_MOUSE_ACCEL_RESOURCE {
            let (t1, t2, accel) = match desired {
                Some(Value::Text(raw)) => parse_mouse_accel_snapshot(raw)
                    .ok_or_else(|| format!("Invalid mouse acceleration snapshot '{raw}'"))?,
                Some(Value::Bool(true)) => (6, 10, 1),
                Some(Value::Bool(false)) => (0, 0, 0),
                _ => {
                    return Err(
                        "gaming.mouse-acceleration requires a boolean or structured snapshot"
                            .into(),
                    );
                }
            };
            return self.backend.write_mouse_accel(t1, t2, accel);
        }
        if let Some((subkey, value_name)) = hkcu_string_spec(key) {
            let target = match desired {
                None => None,
                Some(Value::Text(s)) => {
                    let trimmed = s.trim();
                    if key == VISUAL_MENU_DELAY_RESOURCE {
                        let ms = trimmed.parse::<u32>().map_err(|_| {
                            format!("Invalid MenuShowDelay '{trimmed}' (expected 0..=1000)")
                        })?;
                        if ms > 1000 {
                            return Err(format!(
                                "MenuShowDelay '{ms}' outside safe range (0..=1000 ms)"
                            ));
                        }
                    } else {
                        let flags = trimmed.parse::<u32>().map_err(|_| {
                            format!("Invalid accessibility Flags '{trimmed}' for '{key}'")
                        })?;
                        if flags > 0xFFFF {
                            return Err(format!("Accessibility Flags '{flags}' out of range"));
                        }
                    }
                    Some(trimmed)
                }
                _ => {
                    return Err(format!(
                        "Expected validated numeric string or Absent for '{key}'"
                    ));
                }
            };
            return self.backend.write_hkcu_string(subkey, value_name, target);
        }
        if let Some(spec) = hkcu_dword_spec(key) {
            let (_, policy) =
                self.backend
                    .read_hkcu_dword(spec.subkey, spec.value_name, spec.policy)?;
            if policy {
                return Err(format!(
                    "Resource '{key}' is controlled by Group Policy / الإعداد محكوم بسياسة المجموعة"
                ));
            }
            let target = match desired {
                None => HkcuDwordState::AbsentValue,
                Some(Value::Text(s)) if s == ABSENT_KEY_SENTINEL => HkcuDwordState::AbsentKey,
                Some(Value::Integer(n)) => {
                    let v = u32::try_from(*n)
                        .map_err(|_| format!("Invalid DWORD value {n} for '{key}'"))?;
                    if key == UPDATES_DELIVERY_OPT_RESOURCE
                        && !matches!(v, 0 | 1 | 2 | 3 | 99 | 100)
                    {
                        return Err(format!(
                            "Invalid DODownloadMode value {v} for '{key}' (allowed: 0,1,2,3,99,100)"
                        ));
                    }
                    HkcuDwordState::Present(v)
                }
                Some(Value::Bool(b)) => HkcuDwordState::Present(u32::from(*b)),
                _ => return Err(format!("Expected DWORD or Absent value for '{key}'")),
            };
            return self
                .backend
                .write_hkcu_dword(spec.subkey, spec.value_name, target);
        }
        if let Some(spec) = hklm_dword_spec(key) {
            let target = match desired {
                None => HkcuDwordState::AbsentValue,
                Some(Value::Text(s)) if s == ABSENT_KEY_SENTINEL => HkcuDwordState::AbsentKey,
                Some(Value::Integer(n)) => {
                    let v = u32::try_from(*n)
                        .map_err(|_| format!("Invalid DWORD value {n} for '{key}'"))?;
                    if key == UPDATES_DELIVERY_OPT_RESOURCE
                        && !matches!(v, 0 | 1 | 2 | 3 | 99 | 100)
                    {
                        return Err(format!(
                            "Invalid DODownloadMode value {v} for '{key}' (allowed: 0,1,2,3,99,100)"
                        ));
                    }
                    HkcuDwordState::Present(v)
                }
                Some(Value::Bool(b)) => HkcuDwordState::Present(u32::from(*b)),
                _ => return Err(format!("Expected DWORD or Absent value for '{key}'")),
            };
            return self
                .backend
                .write_hklm_dword(spec.subkey, spec.value_name, target);
        }
        if key == CPU_AC_MAXIMUM_RESOURCE {
            let Some(Value::Integer(n)) = desired else {
                return Err("cpu.ac-maximum requires an integer percentage (50..=100)".into());
            };
            let pct = u32::try_from(*n).map_err(|_| format!("Invalid CPU percentage {n}"))?;
            if !(50..=100).contains(&pct) {
                return Err(format!(
                    "Refusing unsafe CPU maximum state {pct}% (valid range: 50..=100%)"
                ));
            }
            return self.backend.write_cpu_ac_max_percent(pct);
        }
        if let Some((_, val_name, guid_braced)) = parse_tcp_interface_resource(key) {
            let subkey = format!(
                r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{guid_braced}"
            );
            // SAFETY INVARIANT: Never synthesize a non-existent network interface subkey!
            if matches!(
                self.backend.read_hklm_dword(&subkey, val_name)?,
                HkcuDwordState::AbsentKey
            ) {
                return Err(format!(
                    "Network interface '{guid_braced}' does not exist; refusing TCP registry write"
                ));
            }
            let target = match desired {
                None => HkcuDwordState::AbsentValue,
                Some(Value::Integer(n)) => {
                    let v = u32::try_from(*n)
                        .map_err(|_| format!("Invalid TCP DWORD value {n} for '{key}'"))?;
                    if val_name == "TCPNoDelay" && v > 1 {
                        return Err(format!("TCPNoDelay must be 0 or 1, got {v}"));
                    }
                    if val_name == "TcpAckFrequency" && !(1..=255).contains(&v) {
                        return Err(format!("TcpAckFrequency must be 1..=255, got {v}"));
                    }
                    HkcuDwordState::Present(v)
                }
                _ => return Err(format!("Expected DWORD or Absent value for '{key}'")),
            };
            return self.backend.write_hklm_dword(&subkey, val_name, target);
        }
        if key == STARTUP_PCDX_RESOURCE {
            let target = match desired {
                None => None,
                Some(Value::Text(cmd)) => {
                    if !is_safe_startup_command(cmd) {
                        return Err(
                            "Startup command rejected by safety validator / تم رفض مسار بدء التشغيل غير الآمن"
                                .into(),
                        );
                    }
                    Some(cmd.as_str())
                }
                _ => return Err("startup.pcdx requires a validated string path or Absent".into()),
            };
            return self.backend.write_hkcu_string(
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                "PCDetectiveX",
                target,
            );
        }
        if key == POWER_ACTIVE_SCHEME_RESOURCE {
            let Some(Value::Text(guid)) = desired else {
                return Err("power.active-scheme requires a power plan GUID".into());
            };
            let norm = guid.trim().to_ascii_lowercase();
            if !is_valid_power_guid(&norm) {
                return Err(format!("Invalid power plan GUID '{guid}'"));
            }
            if !self.backend.power_scheme_installed(&norm)? {
                return Err(format!(
                    "Power plan '{norm}' is not installed on this Windows system / خطة الطاقة غير مثبّتة على هذا الجهاز"
                ));
            }
            return self.backend.set_active_power_scheme(&norm);
        }
        if let Some(svc) = service_name_for_resource(key) {
            let Some(Value::Text(raw)) = desired else {
                return Err(format!(
                    "Service '{key}' requires a structured ServiceSnapshot"
                ));
            };
            let snap = ServiceSnapshot::parse(raw)
                .ok_or_else(|| format!("Invalid service snapshot '{raw}' for '{key}'"))?;
            if is_rdp_session_service(key)
                && self.backend.is_current_session_rdp()
                && (snap.start_mode == ServiceStartMode::Disabled
                    || snap.runtime == ServiceRuntimeState::Stopped)
            {
                return Err(format!(
                    "Refusing to disable or stop '{svc}' during an active Remote Desktop session / تم رفض تعطيل أو إيقاف '{svc}' أثناء جلسة سطح مكتب بعيد نشطة"
                ));
            }
            if snap.runtime == ServiceRuntimeState::Stopped {
                let current = self.backend.read_service(svc)?;
                if current.runtime == ServiceRuntimeState::Running {
                    let active_deps = self.backend.list_active_dependent_services(svc)?;
                    if !active_deps.is_empty() {
                        return Err(format!(
                            "Cannot stop '{svc}' while dependent service(s) are running ({}); stop dependent services first or choose Startup-Only mode / لا يمكن إيقاف '{svc}' أثناء تشغيل الخدمات المعتمدة عليها ({})",
                            active_deps.join(", "),
                            active_deps.join(", ")
                        ));
                    }
                }
            }
            return self.backend.write_service(svc, snap);
        }
        if let Some(prefix) = dynamic_service_prefix_for_resource(key) {
            let Some(Value::Text(raw)) = desired else {
                return Err(format!(
                    "Dynamic service '{key}' requires a structured snapshot"
                ));
            };
            let template = dynamic_service_template_for_prefix(prefix);
            let (stored_instance, snap) =
                if let Some(parsed) = ServiceSnapshot::parse_with_instance(raw) {
                    parsed
                } else {
                    let resolved = self
                        .backend
                        .resolve_dynamic_service(prefix)
                        .or_else(|e| template.map(str::to_owned).ok_or(e))?;
                    let parsed = ServiceSnapshot::parse(raw)
                        .ok_or_else(|| format!("Invalid service snapshot '{raw}' for '{key}'"))?;
                    (resolved, parsed)
                };
            let valid_stored = is_valid_dynamic_service_instance(prefix, &stored_instance)
                || template.is_some_and(|t| stored_instance.eq_ignore_ascii_case(t));
            if !valid_stored {
                return Err(format!(
                    "Refusing invalid dynamic service instance '{stored_instance}' for '{prefix}' / تم رفض اسم الخدمة الديناميكية غير الصالح"
                ));
            }
            // Always re-resolve the live per-user instance at apply/restore time because Windows
            // rotates the `_<LUID>` suffix across sign-outs and stops spawning instances while
            // disabled. If no single live instance exists (disabled after reboot or multi-session),
            // apply/restore startup config safely on the persistent SCM template service.
            let target_service = match self.backend.resolve_dynamic_service(prefix) {
                Ok(live_inst) if is_valid_dynamic_service_instance(prefix, &live_inst) => live_inst,
                Ok(bad) => {
                    return Err(format!(
                        "Refusing invalid live dynamic service instance '{bad}' for '{prefix}'"
                    ));
                }
                Err(resolve_err) => {
                    if let Some(tmpl) = template {
                        // When no single live per-user instance exists (disabled across reboot or
                        // multi-session PC), fall back safely to the persistent SCM template service
                        // (which updates ONLY StartType/DelayedAutoStart without stopping another
                        // logged-in user's running instance).
                        tmpl.to_owned()
                    } else {
                        return Err(resolve_err);
                    }
                }
            };
            if !is_per_user_template_service(&target_service)
                && snap.runtime == ServiceRuntimeState::Stopped
            {
                let current = self.backend.read_service(&target_service)?;
                if current.runtime == ServiceRuntimeState::Running {
                    let active_deps = self
                        .backend
                        .list_active_dependent_services(&target_service)?;
                    if !active_deps.is_empty() {
                        return Err(format!(
                            "Cannot stop '{target_service}' while dependent service(s) are running ({}) / لا يمكن إيقاف '{target_service}' أثناء تشغيل خدمات تعتمد عليها",
                            active_deps.join(", ")
                        ));
                    }
                }
            }
            return self.backend.write_service(&target_service, snap);
        }
        if let Some(task_path) = task_path_for_resource(key) {
            let Some(Value::Bool(enabled)) = desired else {
                return Err(format!(
                    "Scheduled task '{key}' requires a boolean Enabled flag"
                ));
            };
            return self.backend.write_scheduled_task(task_path, *enabled);
        }
        if let Some(prefix) = dynamic_task_prefix_for_resource(key) {
            let (path, enabled) = match desired {
                Some(Value::Text(raw)) => parse_dynamic_task_snapshot(raw)
                    .ok_or_else(|| format!("Invalid dynamic task snapshot '{raw}' for '{key}'"))?,
                Some(Value::Bool(en)) => (self.backend.resolve_dynamic_task(prefix)?, *en),
                _ => {
                    return Err(format!(
                        "Dynamic scheduled task '{key}' requires a boolean or structured task snapshot"
                    ));
                }
            };
            if !is_valid_dynamic_task_path(prefix, &path) {
                return Err(format!(
                    "Refusing invalid dynamic scheduled task path '{path}' for '{prefix}'"
                ));
            }
            return self.backend.write_scheduled_task(&path, enabled);
        }
        if let Some((_, disp_name, known_kws, guid_braced)) = parse_nic_property_resource(key) {
            let Some(Value::Text(raw)) = desired else {
                return Err(format!(
                    "Network adapter property '{key}' requires a structured snapshot"
                ));
            };
            let (req_kw, req_val) = parse_nic_property_snapshot(raw)
                .ok_or_else(|| format!("Invalid NIC property snapshot '{raw}' for '{key}'"))?;
            // Dynamically verify the selected adapter ACTUALLY exposes this property AND allows `req_val`!
            let live =
                self.backend
                    .read_nic_advanced_property(&guid_braced, disp_name, known_kws)?;
            if !live.registry_keyword.eq_ignore_ascii_case(&req_kw) {
                return Err(format!(
                    "NIC property keyword mismatch for '{guid_braced}': expected '{}', got '{req_kw}'",
                    live.registry_keyword
                ));
            }
            if !live.valid_registry_values.is_empty()
                && !live
                    .valid_registry_values
                    .iter()
                    .any(|v| v.eq_ignore_ascii_case(&req_val))
            {
                return Err(format!(
                    "Value '{req_val}' is not supported by driver for '{disp_name}' on '{guid_braced}' (allowed: {}) / القيمة غير مدعومة من تعريف محوّل الشبكة",
                    live.valid_registry_values.join(", ")
                ));
            }
            return self.backend.write_nic_advanced_property(
                &guid_braced,
                &live.registry_keyword,
                &req_val,
            );
        }
        Err(format!(
            "Refusing write to non-allowlisted resource '{key}'"
        ))
    }

    fn verify(&self, id: &ResourceId, expected: &Option<Value>) -> Result<bool, String> {
        let key = id.as_str();
        if let Some(spec) = hkcu_dword_spec(key) {
            if matches!(expected, Some(Value::Text(s)) if s == ABSENT_KEY_SENTINEL) {
                let (state, policy) =
                    self.backend
                        .read_hkcu_dword(spec.subkey, spec.value_name, spec.policy)?;
                if policy {
                    return Ok(false);
                }
                return match state {
                    HkcuDwordState::AbsentKey => Ok(true),
                    // If an unrelated sibling value or child subkey was added externally inside
                    // the parent key, we intentionally preserved the key while deleting our value.
                    HkcuDwordState::AbsentValue => {
                        self.backend.hkcu_subkey_has_entries(spec.subkey)
                    }
                    HkcuDwordState::Present(_) => Ok(false),
                };
            }
        }
        if let Some(spec) = hklm_dword_spec(key) {
            if matches!(expected, Some(Value::Text(s)) if s == ABSENT_KEY_SENTINEL) {
                return match self.backend.read_hklm_dword(spec.subkey, spec.value_name)? {
                    HkcuDwordState::AbsentKey => Ok(true),
                    HkcuDwordState::AbsentValue => {
                        self.backend.hklm_subkey_has_entries(spec.subkey)
                    }
                    HkcuDwordState::Present(_) => Ok(false),
                };
            }
        }
        if dynamic_service_prefix_for_resource(key).is_some() {
            return match self.read(id) {
                AdapterRead::Observed {
                    value: Some(Value::Text(obs_raw)),
                    policy_controlled: false,
                } => {
                    let Some(Value::Text(exp_raw)) = expected else {
                        return Ok(false);
                    };
                    let Some((obs_inst, obs_snap)) = ServiceSnapshot::parse_with_instance(&obs_raw)
                    else {
                        return Ok(false);
                    };
                    let Some(exp_snap) = ServiceSnapshot::parse(exp_raw) else {
                        return Ok(false);
                    };
                    let startup_ok = obs_snap.start_mode == exp_snap.start_mode
                        && (obs_snap.start_mode != ServiceStartMode::Auto
                            || obs_snap.delayed_auto == exp_snap.delayed_auto);
                    if !startup_ok {
                        return Ok(false);
                    }
                    // Template services cannot be directly started/stopped; Windows applies runtime
                    // spawning on logon from the restored template StartType.
                    if is_per_user_template_service(&obs_inst) {
                        return Ok(true);
                    }
                    Ok(obs_snap.runtime == exp_snap.runtime)
                }
                AdapterRead::Observed {
                    policy_controlled: true,
                    ..
                } => Ok(false),
                AdapterRead::Observed { .. } => Ok(false),
                AdapterRead::Unsupported(m)
                | AdapterRead::AccessDenied(m)
                | AdapterRead::Error(m) => Err(m),
            };
        }
        match self.read(id) {
            AdapterRead::Observed {
                value,
                policy_controlled: false,
            } => Ok(&value == expected),
            AdapterRead::Observed {
                policy_controlled: true,
                ..
            } => Ok(false),
            AdapterRead::Unsupported(m) | AdapterRead::AccessDenied(m) | AdapterRead::Error(m) => {
                Err(m)
            }
        }
    }

    fn read_for_transaction_snapshot(
        &self,
        id: &ResourceId,
        transaction_changes: &[crate::Change],
    ) -> AdapterRead {
        if id.as_str() == CPU_AC_MAXIMUM_RESOURCE {
            if let Some(target_guid) = transaction_changes
                .iter()
                .find(|c| c.id.as_str() == POWER_ACTIVE_SCHEME_RESOURCE)
                .and_then(|c| match &c.desired {
                    Some(Value::Text(g)) => Some(g.as_str()),
                    _ => None,
                })
            {
                return match self
                    .backend
                    .read_cpu_ac_max_percent_for_scheme(Some(target_guid))
                {
                    Ok(pct) => AdapterRead::Observed {
                        value: Some(Value::Integer(i64::from(pct))),
                        policy_controlled: false,
                    },
                    Err(e) => AdapterRead::Error(e),
                };
            }
        }
        self.read(id)
    }

    fn values_equivalent_for_rollback(
        &self,
        id: &ResourceId,
        observed: &Option<Value>,
        recorded: &Option<Value>,
        original: &Option<Value>,
    ) -> bool {
        if observed == recorded {
            return true;
        }
        let key = id.as_str();
        if service_name_for_resource(key).is_some() {
            let (Some(Value::Text(obs_raw)), Some(Value::Text(rec_raw))) = (observed, recorded)
            else {
                return false;
            };
            let (Some(obs), Some(rec)) = (
                ServiceSnapshot::parse(obs_raw),
                ServiceSnapshot::parse(rec_raw),
            ) else {
                return false;
            };
            if obs.start_mode != rec.start_mode {
                return false;
            }
            if obs.start_mode == ServiceStartMode::Auto && obs.delayed_auto != rec.delayed_auto {
                return false;
            }
            if obs.runtime == rec.runtime {
                return true;
            }
            // Allow OS-managed runtime transitions (e.g. after reboot or on-demand start/stop)
            // for `Manual` services and for Startup-Only (`:keep`) changes where runtime was
            // intentionally left untouched while startup mode changed.
            if rec.start_mode == ServiceStartMode::Manual {
                return true;
            }
            if rec.start_mode == ServiceStartMode::Disabled
                && rec.runtime == ServiceRuntimeState::Running
                && obs.runtime == ServiceRuntimeState::Stopped
            {
                return true;
            }
            let orig_runtime_kept = match original {
                Some(Value::Text(orig_raw)) => {
                    ServiceSnapshot::parse(orig_raw).is_some_and(|o| o.runtime == rec.runtime)
                }
                _ => false,
            };
            return orig_runtime_kept;
        }
        if dynamic_service_prefix_for_resource(key).is_some() {
            let (Some(Value::Text(obs_raw)), Some(Value::Text(rec_raw))) = (observed, recorded)
            else {
                return false;
            };
            let (Some(obs), Some(rec)) = (
                ServiceSnapshot::parse(obs_raw),
                ServiceSnapshot::parse(rec_raw),
            ) else {
                return false;
            };
            return obs.start_mode == rec.start_mode
                && (obs.start_mode != ServiceStartMode::Auto
                    || obs.delayed_auto == rec.delayed_auto);
        }
        false
    }

    fn values_equivalent_for_restore_complete(
        &self,
        id: &ResourceId,
        observed: &Option<Value>,
        original: &Option<Value>,
        desired: &Option<Value>,
    ) -> bool {
        if observed == original {
            return true;
        }
        let key = id.as_str();
        if service_name_for_resource(key).is_some() {
            let (Some(Value::Text(obs_raw)), Some(Value::Text(orig_raw))) = (observed, original)
            else {
                return false;
            };
            let (Some(obs), Some(orig)) = (
                ServiceSnapshot::parse(obs_raw),
                ServiceSnapshot::parse(orig_raw),
            ) else {
                return false;
            };
            if obs.start_mode != orig.start_mode {
                return false;
            }
            if obs.start_mode == ServiceStartMode::Auto && obs.delayed_auto != orig.delayed_auto {
                return false;
            }
            // If the apply step explicitly changed runtime state (e.g. `auto:stop` / `manual:stop`
            // stopped a running service), rollback MUST restore runtime back to `orig.runtime`.
            let desired_changed_runtime = match desired {
                Some(Value::Text(des_raw)) => {
                    let lower = des_raw.trim().to_ascii_lowercase();
                    if lower.ends_with(":keep") || lower.contains("runtime=keep") {
                        false
                    } else {
                        ServiceSnapshot::parse(des_raw).is_some_and(|d| d.runtime != orig.runtime)
                    }
                }
                _ => true,
            };
            if desired_changed_runtime {
                return obs.runtime == orig.runtime;
            }
            return true;
        }
        if dynamic_service_prefix_for_resource(key).is_some() {
            let (Some(Value::Text(obs_raw)), Some(Value::Text(orig_raw))) = (observed, original)
            else {
                return false;
            };
            let (Some((obs_inst, obs)), Some(orig)) = (
                ServiceSnapshot::parse_with_instance(obs_raw),
                ServiceSnapshot::parse(orig_raw),
            ) else {
                return false;
            };
            let startup_ok = obs.start_mode == orig.start_mode
                && (obs.start_mode != ServiceStartMode::Auto
                    || obs.delayed_auto == orig.delayed_auto);
            if !startup_ok {
                return false;
            }
            if is_per_user_template_service(&obs_inst) {
                return true;
            }
            let desired_changed_runtime = match desired {
                Some(Value::Text(des_raw)) => {
                    let lower = des_raw.trim().to_ascii_lowercase();
                    if lower.ends_with(":keep") || lower.contains("runtime=keep") {
                        false
                    } else {
                        ServiceSnapshot::parse(des_raw).is_some_and(|d| d.runtime != orig.runtime)
                    }
                }
                _ => true,
            };
            if desired_changed_runtime {
                return obs.runtime == orig.runtime;
            }
            return true;
        }
        false
    }

    fn is_coupled_rollback_peer(&self, restored: &ResourceId, target: &ResourceId) -> bool {
        matches!(
            (restored.as_str(), target.as_str()),
            (APPCAPTURE_ENABLED_RESOURCE, GAMEDVR_ENABLED_RESOURCE)
                | (GAMEDVR_ENABLED_RESOURCE, APPCAPTURE_ENABLED_RESOURCE)
        )
    }

    fn is_shared_container_apply_peer(
        &self,
        earlier: &ResourceId,
        target: &ResourceId,
        original: &Option<Value>,
        current: &Option<Value>,
    ) -> bool {
        if current.is_some()
            || !matches!(original, Some(Value::Text(s)) if s == ABSENT_KEY_SENTINEL)
        {
            return false;
        }
        let reg_container = |id: &str| -> Option<(u8, &'static str)> {
            if let Some(s) = hkcu_dword_spec(id) {
                return Some((1, s.subkey));
            }
            if let Some(s) = hklm_dword_spec(id) {
                return Some((2, s.subkey));
            }
            if let Some((subkey, _)) = hkcu_string_spec(id) {
                return Some((1, subkey));
            }
            None
        };
        match (
            reg_container(earlier.as_str()),
            reg_container(target.as_str()),
        ) {
            (Some((h1, k1)), Some((h2, k2))) => h1 == h2 && k1.eq_ignore_ascii_case(k2),
            _ => false,
        }
    }
}

/// Reads only Task/Settings/Enabled. The schema default applies after the
/// entire task document has been successfully consumed.
pub fn parse_scheduled_task_xml_enabled(xml: &str) -> Result<bool, String> {
    parse_task_xml_bytes(xml.as_bytes())
}

fn parse_task_xml_bytes(bytes: &[u8]) -> Result<bool, String> {
    use xml::reader::{ParserConfig, XmlEvent};

    const TASK_NS: &str = "http://schemas.microsoft.com/windows/2004/02/mit/task";
    let mut config = ParserConfig::new().allow_multiple_root_elements(false);
    // schtasks may emit narrow console bytes with a UTF-16 declaration.
    // Actual wide output is decoded by the XML reader using the BOM.
    if std::str::from_utf8(bytes).is_ok() && !bytes.contains(&0) {
        config = config
            .override_encoding(Some(xml::Encoding::Utf8))
            .ignore_invalid_encoding_declarations(true);
    }
    let mut reader = config.create_reader(bytes);
    let mut depth = 0;
    let mut namespace = None;
    let mut in_settings = false;
    let mut saw_settings = false;
    let mut value: Option<String> = None;
    let mut enabled = None;
    loop {
        let event = reader
            .next()
            .map_err(|e| format!("Invalid Task Scheduler XML: {e}"))?;
        if reader.doctype().is_some() {
            return Err("Unexpected Task Scheduler document type".into());
        }
        match event {
            XmlEvent::StartElement { name, .. } => {
                depth += 1;
                if depth == 1 {
                    if name.local_name != "Task"
                        || !matches!(name.namespace.as_deref(), None | Some(TASK_NS))
                    {
                        return Err("Unexpected Task Scheduler root".into());
                    }
                    namespace = name.namespace;
                } else if depth == 2 && name.local_name == "Settings" {
                    if name.namespace != namespace || saw_settings {
                        return Err("Ambiguous Task Scheduler Settings".into());
                    }
                    in_settings = true;
                    saw_settings = true;
                } else if depth == 3 && in_settings && name.local_name == "Enabled" {
                    if name.namespace != namespace || enabled.is_some() {
                        return Err("Ambiguous Task Scheduler Enabled".into());
                    }
                    value = Some(String::new());
                } else if value.is_some() {
                    return Err("Nested Task Scheduler Enabled value".into());
                }
            }
            XmlEvent::Characters(text) | XmlEvent::CData(text) | XmlEvent::Whitespace(text) => {
                if let Some(value) = &mut value {
                    value.push_str(&text);
                }
            }
            XmlEvent::EndElement { .. } => {
                if let Some(text) = value.take() {
                    enabled = Some(match text.trim() {
                        "true" | "1" => true,
                        "false" | "0" => false,
                        _ => return Err("Invalid Task Scheduler Enabled value".into()),
                    });
                }
                if depth == 2 {
                    in_settings = false;
                }
                depth -= 1;
            }
            XmlEvent::EndDocument => return Ok(enabled.unwrap_or(true)),
            _ => {}
        }
    }
}

/// Parses `Current AC Power Setting Index: 0x00000064` from `powercfg /query`.
pub fn parse_powercfg_ac_index_hex(text: &str) -> Option<u32> {
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("ac") && lower.contains("0x") {
            if let Some(pos) = lower.rfind("0x") {
                let hex_part: String = lower[pos + 2..]
                    .chars()
                    .take_while(|c| c.is_ascii_hexdigit())
                    .collect();
                if !hex_part.is_empty() {
                    if let Ok(v) = u32::from_str_radix(&hex_part, 16) {
                        return Some(v);
                    }
                }
            }
        }
    }
    None
}

/// Extracts the first 36-character GUID from `powercfg.exe` output.
pub fn extract_first_guid(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    if bytes.len() < 36 {
        return None;
    }
    for i in 0..=bytes.len() - 36 {
        if let Ok(candidate) = std::str::from_utf8(&bytes[i..i + 36]) {
            let norm = candidate.to_ascii_lowercase();
            if is_valid_power_guid(&norm) {
                return Some(norm);
            }
        }
    }
    None
}

/// Reads the active Windows power scheme's AC Maximum Processor State (`PROCTHROTTLEMAX`)
/// directly via Win32 `powrprof.dll` (`PowerGetActiveScheme` + `PowerReadACValueIndex`),
/// completely locale-independent and without spawning PowerShell or `csc.exe`.
#[cfg(windows)]
pub fn read_windows_cpu_ac_max_percent() -> Result<u32, String> {
    win32::read_cpu_ac_max_percent_native(None)
}

#[cfg(windows)]
pub mod win32 {
    use super::*;
    use std::{
        ffi::c_void,
        os::windows::process::CommandExt,
        process::Command,
        time::{Duration, Instant},
    };

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
    const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
    const KEY_READ: u32 = 0x0002_0019;
    const KEY_SET_VALUE: u32 = 0x0002;
    const REG_SZ: u32 = 1;
    const REG_DWORD: u32 = 4;
    const ERROR_SUCCESS: i32 = 0;
    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const ERROR_PATH_NOT_FOUND: i32 = 3;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;
    const ERROR_SERVICE_ALREADY_RUNNING: u32 = 1056;

    const SPI_GETMOUSE: u32 = 0x0003;
    const SPI_SETMOUSE: u32 = 0x0004;
    const SPI_GETANIMATION: u32 = 0x0048;
    const SPI_SETANIMATION: u32 = 0x0049;
    const SPIF_UPDATEINIFILE: u32 = 0x0001;
    const SPIF_SENDCHANGE: u32 = 0x0002;

    const SC_MANAGER_CONNECT: u32 = 0x0001;
    const SC_MANAGER_ENUMERATE_SERVICE: u32 = 0x0004;
    const SERVICE_QUERY_CONFIG: u32 = 0x0001;
    const SERVICE_CHANGE_CONFIG: u32 = 0x0002;
    const SERVICE_QUERY_STATUS: u32 = 0x0004;
    const SERVICE_ENUMERATE_DEPENDENTS: u32 = 0x0008;
    const SERVICE_START: u32 = 0x0010;
    const SERVICE_STOP: u32 = 0x0020;
    const SERVICE_NO_CHANGE: u32 = 0xFFFF_FFFF;
    const SERVICE_AUTO_START: u32 = 2;
    const SERVICE_DEMAND_START: u32 = 3;
    const SERVICE_DISABLED: u32 = 4;
    const SERVICE_CONFIG_DELAYED_AUTO_START_INFO: u32 = 3;
    const SC_STATUS_PROCESS_INFO: u32 = 0;
    const SC_ENUM_PROCESS_INFO: u32 = 0;
    const SERVICE_CONTROL_STOP: u32 = 1;
    const SERVICE_STOPPED: u32 = 1;
    const SERVICE_RUNNING: u32 = 4;
    const SERVICE_ACTIVE: u32 = 1;
    const SERVICE_STATE_ALL: u32 = 3;
    const SERVICE_WIN32: u32 = 0x0030;
    const ERROR_MORE_DATA: u32 = 234;
    const SM_REMOTESESSION: i32 = 0x1000;

    #[repr(C)]
    struct AnimationInfo {
        cb_size: u32,
        i_min_animate: i32,
    }

    #[repr(C)]
    struct QueryServiceConfigWData {
        dw_service_type: u32,
        dw_start_type: u32,
        dw_error_control: u32,
        lp_binary_path_name: *mut u16,
        lp_load_order_group: *mut u16,
        dw_tag_id: u32,
        lp_dependencies: *mut u16,
        lp_service_start_name: *mut u16,
        lp_display_name: *mut u16,
    }

    #[repr(C)]
    struct ServiceDelayedAutoStartInfo {
        f_delayed_autostart: i32,
    }

    #[repr(C)]
    struct ServiceStatusProcess {
        dw_service_type: u32,
        dw_current_state: u32,
        dw_controls_accepted: u32,
        dw_win32_exit_code: u32,
        dw_service_specific_exit_code: u32,
        dw_check_point: u32,
        dw_wait_hint: u32,
        dw_process_id: u32,
        dw_service_flags: u32,
    }

    #[repr(C)]
    struct ServiceStatus {
        dw_service_type: u32,
        dw_current_state: u32,
        dw_controls_accepted: u32,
        dw_win32_exit_code: u32,
        dw_service_specific_exit_code: u32,
        dw_check_point: u32,
        dw_wait_hint: u32,
    }

    #[repr(C)]
    struct EnumServiceStatusW {
        lp_service_name: *mut u16,
        lp_display_name: *mut u16,
        service_status: ServiceStatus,
    }

    #[repr(C)]
    struct EnumServiceStatusProcessW {
        lp_service_name: *mut u16,
        lp_display_name: *mut u16,
        service_status_process: ServiceStatusProcess,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct WinGuid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    const GUID_PROCESSOR_SETTINGS_SUBGROUP: WinGuid = WinGuid {
        data1: 0x5453_3251,
        data2: 0x82be,
        data3: 0x4824,
        data4: [0x96, 0xc1, 0x47, 0xb6, 0x0b, 0x74, 0x0d, 0x00],
    };

    const GUID_PROCESSOR_THROTTLE_MAXIMUM: WinGuid = WinGuid {
        data1: 0xbc50_38f7,
        data2: 0x23e0,
        data3: 0x4960,
        data4: [0x96, 0xda, 0x33, 0xab, 0xaf, 0x59, 0x35, 0xec],
    };

    fn parse_win_guid(guid: &str) -> Option<WinGuid> {
        let trimmed = guid.trim().trim_start_matches('{').trim_end_matches('}');
        if !trimmed.is_ascii() {
            return None;
        }
        let parts: Vec<&str> = trimmed.split('-').collect();
        if parts.len() != 5
            || parts[0].len() != 8
            || parts[1].len() != 4
            || parts[2].len() != 4
            || parts[3].len() != 4
            || parts[4].len() != 12
        {
            return None;
        }
        let data1 = u32::from_str_radix(parts[0], 16).ok()?;
        let data2 = u16::from_str_radix(parts[1], 16).ok()?;
        let data3 = u16::from_str_radix(parts[2], 16).ok()?;
        let tail = format!("{}{}", parts[3], parts[4]);
        let mut data4 = [0u8; 8];
        for (i, slot) in data4.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&tail[i * 2..i * 2 + 2], 16).ok()?;
        }
        Some(WinGuid {
            data1,
            data2,
            data3,
            data4,
        })
    }

    pub(super) fn read_cpu_ac_max_percent_native(scheme_guid: Option<&str>) -> Result<u32, String> {
        let target_guid = if let Some(raw) = scheme_guid {
            parse_win_guid(raw).ok_or_else(|| format!("Invalid power scheme GUID '{raw}'"))?
        } else {
            let mut active_ptr: *mut WinGuid = std::ptr::null_mut();
            let rc = unsafe { PowerGetActiveScheme(0, &mut active_ptr) };
            if rc != 0 || active_ptr.is_null() {
                return Err(format!("PowerGetActiveScheme failed: {rc}"));
            }
            let guid = unsafe { *active_ptr };
            unsafe {
                LocalFree(active_ptr.cast::<c_void>());
            }
            guid
        };
        let mut ac_value: u32 = 0;
        let rc = unsafe {
            PowerReadACValueIndex(
                0,
                &target_guid,
                &GUID_PROCESSOR_SETTINGS_SUBGROUP,
                &GUID_PROCESSOR_THROTTLE_MAXIMUM,
                &mut ac_value,
            )
        };
        if rc != 0 {
            return Err(format!(
                "PowerReadACValueIndex(PROCTHROTTLEMAX) failed: {rc}"
            ));
        }
        Ok(ac_value)
    }

    fn query_service_startup_config(
        cfg_svc: isize,
        config_name: &str,
    ) -> Result<(ServiceStartMode, bool), String> {
        let mut needed: u32 = 0;
        let _ = unsafe { QueryServiceConfigW(cfg_svc, std::ptr::null_mut(), 0, &mut needed) };
        let err_code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
        if err_code != ERROR_INSUFFICIENT_BUFFER || needed == 0 || needed > 65_536 {
            return Err(format!(
                "QueryServiceConfigW size probe failed for '{config_name}': {err_code}"
            ));
        }
        let mut buf = vec![0u8; needed as usize];
        let ok = unsafe {
            QueryServiceConfigW(
                cfg_svc,
                buf.as_mut_ptr().cast::<c_void>(),
                buf.len() as u32,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(format!(
                "QueryServiceConfigW failed for '{config_name}': {}",
                std::io::Error::last_os_error()
            ));
        }
        let cfg = unsafe { &*(buf.as_ptr().cast::<QueryServiceConfigWData>()) };
        let start_mode = match cfg.dw_start_type {
            SERVICE_AUTO_START => ServiceStartMode::Auto,
            SERVICE_DEMAND_START => ServiceStartMode::Manual,
            SERVICE_DISABLED => ServiceStartMode::Disabled,
            other => {
                return Err(format!(
                    "Refusing unsupported boot/system service StartType={other} for '{config_name}'"
                ));
            }
        };

        let mut delayed_info = ServiceDelayedAutoStartInfo {
            f_delayed_autostart: 0,
        };
        let mut delayed_needed: u32 = 0;
        let delayed_ok = unsafe {
            QueryServiceConfig2W(
                cfg_svc,
                SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
                (&mut delayed_info as *mut ServiceDelayedAutoStartInfo).cast::<u8>(),
                std::mem::size_of::<ServiceDelayedAutoStartInfo>() as u32,
                &mut delayed_needed,
            )
        };
        let delayed_auto = start_mode == ServiceStartMode::Auto
            && delayed_ok != 0
            && delayed_info.f_delayed_autostart != 0;
        Ok((start_mode, delayed_auto))
    }

    #[link(name = "powrprof")]
    extern "system" {
        fn PowerGetActiveScheme(
            user_root_power_key: isize,
            active_policy_guid: *mut *mut WinGuid,
        ) -> u32;
        fn PowerReadACValueIndex(
            root_power_key: isize,
            scheme_guid: *const WinGuid,
            sub_group_of_power_settings_guid: *const WinGuid,
            power_setting_guid: *const WinGuid,
            ac_value_index: *mut u32,
        ) -> u32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(hmem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "user32")]
    extern "system" {
        fn SystemParametersInfoW(
            ui_action: u32,
            ui_param: u32,
            pv_param: *mut c_void,
            f_win_ini: u32,
        ) -> i32;
        fn GetSystemMetrics(n_index: i32) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hkey: isize,
            sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut isize,
        ) -> i32;
        fn RegCreateKeyExW(
            hkey: isize,
            sub_key: *const u16,
            reserved: u32,
            lp_class: *const u16,
            dw_options: u32,
            sam_desired: u32,
            lp_security_attributes: *const c_void,
            phk_result: *mut isize,
            lpdw_disposition: *mut u32,
        ) -> i32;
        fn RegQueryValueExW(
            hkey: isize,
            value_name: *const u16,
            reserved: *mut u32,
            value_type: *mut u32,
            data: *mut u8,
            data_len: *mut u32,
        ) -> i32;
        fn RegSetValueExW(
            hkey: isize,
            value_name: *const u16,
            reserved: u32,
            dw_type: u32,
            lp_data: *const u8,
            cb_data: u32,
        ) -> i32;
        fn RegDeleteValueW(hkey: isize, value_name: *const u16) -> i32;
        fn RegOpenKeyTransactedW(
            root: isize,
            subkey: *const u16,
            options: u32,
            access: u32,
            key: *mut isize,
            transaction: *mut c_void,
            reserved: *mut c_void,
        ) -> i32;
        fn RegDeleteKeyTransactedW(
            root: isize,
            subkey: *const u16,
            view: u32,
            reserved: u32,
            transaction: *mut c_void,
            extended: *mut c_void,
        ) -> i32;
        fn RegQueryInfoKeyW(
            hkey: isize,
            lp_class: *mut u16,
            lpcch_class: *mut u32,
            lp_reserved: *mut u32,
            lpc_sub_keys: *mut u32,
            lpcb_max_sub_key_len: *mut u32,
            lpcb_max_class_len: *mut u32,
            lpc_values: *mut u32,
            lpcb_max_value_name_len: *mut u32,
            lpcb_max_value_len: *mut u32,
            lpcb_security_descriptor: *mut u32,
            lpft_last_write_time: *mut c_void,
        ) -> i32;
        fn RegCloseKey(hkey: isize) -> i32;

        fn OpenSCManagerW(
            machine_name: *const u16,
            database_name: *const u16,
            desired_access: u32,
        ) -> isize;
        fn OpenServiceW(sc_manager: isize, service_name: *const u16, desired_access: u32) -> isize;
        fn CloseServiceHandle(sc_object: isize) -> i32;
        fn QueryServiceConfigW(
            service: isize,
            service_config: *mut c_void,
            buf_size: u32,
            bytes_needed: *mut u32,
        ) -> i32;
        fn QueryServiceConfig2W(
            service: isize,
            info_level: u32,
            buffer: *mut u8,
            buf_size: u32,
            bytes_needed: *mut u32,
        ) -> i32;
        fn QueryServiceStatusEx(
            service: isize,
            info_level: u32,
            buffer: *mut u8,
            buf_size: u32,
            bytes_needed: *mut u32,
        ) -> i32;
        fn ChangeServiceConfigW(
            service: isize,
            service_type: u32,
            start_type: u32,
            error_control: u32,
            binary_path: *const u16,
            load_order_group: *const u16,
            tag_id: *mut u32,
            dependencies: *const u16,
            service_start_name: *const u16,
            password: *const u16,
            display_name: *const u16,
        ) -> i32;
        fn ChangeServiceConfig2W(service: isize, info_level: u32, info: *const c_void) -> i32;
        fn ControlService(service: isize, control: u32, service_status: *mut ServiceStatus) -> i32;
        fn StartServiceW(
            service: isize,
            num_service_args: u32,
            service_arg_vectors: *const *const u16,
        ) -> i32;
        fn EnumDependentServicesW(
            service: isize,
            service_state: u32,
            services: *mut c_void,
            buf_size: u32,
            bytes_needed: *mut u32,
            services_returned: *mut u32,
        ) -> i32;
        fn EnumServicesStatusExW(
            sc_manager: isize,
            info_level: u32,
            service_type: u32,
            service_state: u32,
            services: *mut u8,
            buf_size: u32,
            bytes_needed: *mut u32,
            services_returned: *mut u32,
            resume_handle: *mut u32,
            group_name: *const u16,
        ) -> i32;
    }

    fn wide_z(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        while len < 512 && *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }

    struct ScHandle(isize);
    impl Drop for ScHandle {
        fn drop(&mut self) {
            if self.0 != 0 {
                unsafe {
                    CloseServiceHandle(self.0);
                }
            }
        }
    }

    struct RegKeyHandle(isize);
    impl Drop for RegKeyHandle {
        fn drop(&mut self) {
            if self.0 != 0 {
                unsafe {
                    RegCloseKey(self.0);
                }
            }
        }
    }

    fn system32_exe(name: &str) -> Result<std::path::PathBuf, String> {
        let root = std::env::var_os("SystemRoot")
            .or_else(|| std::env::var_os("WINDIR"))
            .unwrap_or_else(|| r"C:\Windows".into());
        let p = std::path::PathBuf::from(root).join("System32").join(name);
        if !p.is_file() {
            return Err(format!("System executable missing: {}", p.display()));
        }
        Ok(p)
    }

    fn read_reg_dword_state(
        root: isize,
        subkey: &str,
        name: &str,
    ) -> Result<HkcuDwordState, String> {
        let sub_w = wide_z(subkey);
        let name_w = wide_z(name);
        let mut hkey: isize = 0;
        let rc = unsafe { RegOpenKeyExW(root, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) };
        if rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND {
            return Ok(HkcuDwordState::AbsentKey);
        }
        if rc != ERROR_SUCCESS || hkey == 0 {
            return Err(format!("Registry open failed ({subkey}): {rc}"));
        }
        let _guard = RegKeyHandle(hkey);
        let mut val_type: u32 = 0;
        let mut buf = [0u8; 4];
        let mut len: u32 = 4;
        let qrc = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                std::ptr::null_mut(),
                &mut val_type,
                buf.as_mut_ptr(),
                &mut len,
            )
        };
        if qrc == ERROR_FILE_NOT_FOUND {
            return Ok(HkcuDwordState::AbsentValue);
        }
        if qrc != ERROR_SUCCESS {
            return Err(format!("Registry query failed ({subkey}|{name}): {qrc}"));
        }
        if val_type != REG_DWORD || len != 4 {
            return Err(format!(
                "Unexpected registry value type {val_type} for {subkey}|{name}"
            ));
        }
        Ok(HkcuDwordState::Present(u32::from_le_bytes(buf)))
    }

    #[link(name = "KtmW32")]
    extern "system" {
        fn CreateTransaction(
            attributes: *mut c_void,
            unit: *mut c_void,
            options: u32,
            isolation: u32,
            flags: u32,
            timeout_ms: u32,
            description: *mut u16,
        ) -> *mut c_void;
        fn CommitTransaction(transaction: *mut c_void) -> i32;
    }

    fn restore_absent_registry_data(
        root: isize,
        subkey: &[u16],
        name: &[u16],
        original_key_absent: bool,
    ) -> Result<(), String> {
        use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
        use std::ptr::null_mut;

        // A plain count followed by RegDeleteKey can delete a value added by a
        // concurrent writer. Enlist the read, value removal and container removal
        // together. Closing an uncommitted KTM transaction rolls it back.
        let transaction = if original_key_absent {
            let raw =
                unsafe { CreateTransaction(null_mut(), null_mut(), 0, 0, 0, 5_000, null_mut()) };
            if raw as isize == -1 {
                return Err(format!(
                    "CreateTransaction: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Some(unsafe { OwnedHandle::from_raw_handle(raw) })
        } else {
            None
        };
        let mut key = 0;
        let rc = match &transaction {
            Some(tx) => unsafe {
                RegOpenKeyTransactedW(
                    root,
                    subkey.as_ptr(),
                    0,
                    KEY_READ | KEY_SET_VALUE,
                    &mut key,
                    tx.as_raw_handle(),
                    null_mut(),
                )
            },
            None => unsafe { RegOpenKeyExW(root, subkey.as_ptr(), 0, KEY_SET_VALUE, &mut key) },
        };
        if matches!(rc, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) {
            return Ok(());
        }
        if rc != ERROR_SUCCESS || key == 0 {
            return Err(format!("Open rollback registry key: {rc}"));
        }
        let key = RegKeyHandle(key);
        let rc = unsafe { RegDeleteValueW(key.0, name.as_ptr()) };
        if !matches!(rc, ERROR_SUCCESS | ERROR_FILE_NOT_FOUND) {
            return Err(format!("RegDeleteValueW: {rc}"));
        }
        if let Some(tx) = &transaction {
            if query_reg_key_counts(key.0)? == (0, 0) {
                let rc = unsafe {
                    RegDeleteKeyTransactedW(
                        root,
                        subkey.as_ptr(),
                        0,
                        0,
                        tx.as_raw_handle(),
                        null_mut(),
                    )
                };
                if rc != ERROR_SUCCESS {
                    return Err(format!("RegDeleteKeyTransactedW: {rc}"));
                }
            }
            drop(key);
            if unsafe { CommitTransaction(tx.as_raw_handle()) } == 0 {
                return Err(format!(
                    "Registry rollback commit: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
        Ok(())
    }

    fn query_reg_key_counts(hkey: isize) -> Result<(u32, u32), String> {
        let mut sub_keys: u32 = 0;
        let mut values: u32 = 0;
        let rc = unsafe {
            RegQueryInfoKeyW(
                hkey,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut sub_keys,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut values,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(format!("RegQueryInfoKeyW failed: {rc}"));
        }
        Ok((sub_keys, values))
    }

    fn read_reg_dword(root: isize, subkey: &str, name: &str) -> Result<Option<u32>, String> {
        match read_reg_dword_state(root, subkey, name)? {
            HkcuDwordState::Present(v) => Ok(Some(v)),
            HkcuDwordState::AbsentKey | HkcuDwordState::AbsentValue => Ok(None),
        }
    }

    fn query_service_runtime(svc_handle: isize) -> Result<u32, String> {
        let mut ssp = ServiceStatusProcess {
            dw_service_type: 0,
            dw_current_state: 0,
            dw_controls_accepted: 0,
            dw_win32_exit_code: 0,
            dw_service_specific_exit_code: 0,
            dw_check_point: 0,
            dw_wait_hint: 0,
            dw_process_id: 0,
            dw_service_flags: 0,
        };
        let mut needed: u32 = 0;
        let ok = unsafe {
            QueryServiceStatusEx(
                svc_handle,
                SC_STATUS_PROCESS_INFO,
                (&mut ssp as *mut ServiceStatusProcess).cast::<u8>(),
                std::mem::size_of::<ServiceStatusProcess>() as u32,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(format!(
                "QueryServiceStatusEx failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(ssp.dw_current_state)
    }

    /// Production Win32 backend implementing `RealTweakBackend` with strict gaming-gate checks.
    pub struct Win32RealTweakBackend {
        allow_write: bool,
    }

    impl Win32RealTweakBackend {
        pub fn read_only() -> Self {
            Self { allow_write: false }
        }

        pub fn for_authorized_production_write() -> Self {
            Self { allow_write: true }
        }

        fn ensure_write_permitted(&self) -> Result<(), String> {
            if !self.allow_write {
                return Err("Win32 backend is read-only".into());
            }
            crate::gaming::require_clear()
        }
    }

    impl RealTweakBackend for Win32RealTweakBackend {
        fn read_animation(&self) -> Result<(bool, bool), String> {
            let mut info = AnimationInfo {
                cb_size: std::mem::size_of::<AnimationInfo>() as u32,
                i_min_animate: 0,
            };
            let ok = unsafe {
                SystemParametersInfoW(
                    SPI_GETANIMATION,
                    info.cb_size,
                    (&mut info as *mut AnimationInfo).cast::<c_void>(),
                    0,
                )
            };
            if ok == 0 {
                return Err("SystemParametersInfoW(SPI_GETANIMATION) failed".into());
            }
            let policy = crate::animation_policy::animation_policy_controlled()?;
            Ok((info.i_min_animate != 0, policy))
        }

        fn write_animation(&mut self, enabled: bool) -> Result<(), String> {
            self.ensure_write_permitted()?;
            let mut info = AnimationInfo {
                cb_size: std::mem::size_of::<AnimationInfo>() as u32,
                i_min_animate: i32::from(enabled),
            };
            let ok = unsafe {
                SystemParametersInfoW(
                    SPI_SETANIMATION,
                    info.cb_size,
                    (&mut info as *mut AnimationInfo).cast::<c_void>(),
                    SPIF_UPDATEINIFILE | SPIF_SENDCHANGE,
                )
            };
            if ok == 0 {
                return Err("SystemParametersInfoW(SPI_SETANIMATION) failed".into());
            }
            Ok(())
        }

        fn read_mouse_accel(&self) -> Result<(i32, i32, i32), String> {
            let mut params = [0i32; 3];
            let ok = unsafe {
                SystemParametersInfoW(SPI_GETMOUSE, 0, params.as_mut_ptr().cast::<c_void>(), 0)
            };
            if ok == 0 {
                return Err("SystemParametersInfoW(SPI_GETMOUSE) failed".into());
            }
            Ok((params[0], params[1], params[2]))
        }

        fn write_mouse_accel(&mut self, t1: i32, t2: i32, accel: i32) -> Result<(), String> {
            self.ensure_write_permitted()?;
            let mut params = [t1, t2, accel];
            let ok = unsafe {
                SystemParametersInfoW(
                    SPI_SETMOUSE,
                    0,
                    params.as_mut_ptr().cast::<c_void>(),
                    SPIF_UPDATEINIFILE | SPIF_SENDCHANGE,
                )
            };
            if ok == 0 {
                return Err("SystemParametersInfoW(SPI_SETMOUSE) failed".into());
            }
            Ok(())
        }

        fn read_hkcu_dword(
            &self,
            subkey: &str,
            value_name: &str,
            policy: Option<(&str, &str)>,
        ) -> Result<(HkcuDwordState, bool), String> {
            let policy_controlled = match policy {
                Some((p_sub, p_val)) => read_reg_dword(HKEY_LOCAL_MACHINE, p_sub, p_val)?.is_some(),
                None => false,
            };
            let state = read_reg_dword_state(HKEY_CURRENT_USER, subkey, value_name)?;
            Ok((state, policy_controlled))
        }

        fn hkcu_subkey_has_entries(&self, subkey: &str) -> Result<bool, String> {
            let sub_w = wide_z(subkey);
            let mut hkey: isize = 0;
            let rc =
                unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) };
            if rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND {
                return Ok(false);
            }
            if rc != ERROR_SUCCESS || hkey == 0 {
                return Err(format!("RegOpenKeyExW(query) failed: {rc}"));
            }
            let _guard = RegKeyHandle(hkey);
            let (sub_keys, values) = query_reg_key_counts(hkey)?;
            Ok(sub_keys > 0 || values > 0)
        }

        fn write_hkcu_dword(
            &mut self,
            subkey: &str,
            value_name: &str,
            value: HkcuDwordState,
        ) -> Result<(), String> {
            self.ensure_write_permitted()?;
            let sub_w = wide_z(subkey);
            let name_w = wide_z(value_name);
            match value {
                HkcuDwordState::AbsentValue | HkcuDwordState::AbsentKey => {
                    restore_absent_registry_data(
                        HKEY_CURRENT_USER,
                        &sub_w,
                        &name_w,
                        matches!(value, HkcuDwordState::AbsentKey),
                    )
                }
                HkcuDwordState::Present(v) => {
                    let mut hkey: isize = 0;
                    let mut disp: u32 = 0;
                    let rc = unsafe {
                        RegCreateKeyExW(
                            HKEY_CURRENT_USER,
                            sub_w.as_ptr(),
                            0,
                            std::ptr::null(),
                            0,
                            KEY_SET_VALUE,
                            std::ptr::null(),
                            &mut hkey,
                            &mut disp,
                        )
                    };
                    if rc != ERROR_SUCCESS || hkey == 0 {
                        return Err(format!("RegCreateKeyExW failed: {rc}"));
                    }
                    let _guard = RegKeyHandle(hkey);
                    let bytes = v.to_le_bytes();
                    let src = unsafe {
                        RegSetValueExW(
                            hkey,
                            name_w.as_ptr(),
                            0,
                            REG_DWORD,
                            bytes.as_ptr(),
                            bytes.len() as u32,
                        )
                    };
                    if src != ERROR_SUCCESS {
                        return Err(format!("RegSetValueExW(DWORD) failed: {src}"));
                    }
                    Ok(())
                }
            }
        }

        fn read_hkcu_string(
            &self,
            subkey: &str,
            value_name: &str,
        ) -> Result<Option<String>, String> {
            let sub_w = wide_z(subkey);
            let name_w = wide_z(value_name);
            let mut hkey: isize = 0;
            let rc =
                unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) };
            if rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND {
                return Ok(None);
            }
            if rc != ERROR_SUCCESS || hkey == 0 {
                return Err(format!("Registry open failed ({subkey}): {rc}"));
            }
            let _guard = RegKeyHandle(hkey);
            let mut val_type: u32 = 0;
            let mut byte_len: u32 = 0;
            let q1 = unsafe {
                RegQueryValueExW(
                    hkey,
                    name_w.as_ptr(),
                    std::ptr::null_mut(),
                    &mut val_type,
                    std::ptr::null_mut(),
                    &mut byte_len,
                )
            };
            if q1 == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            if q1 != ERROR_SUCCESS {
                return Err(format!("RegQueryValueExW(size) failed: {q1}"));
            }
            if val_type != REG_SZ {
                return Err(format!("Expected REG_SZ, got type {val_type}"));
            }
            if byte_len > 4096 {
                return Err("Registry string exceeds safety limit".into());
            }
            let mut buf = vec![0u8; byte_len as usize];
            let q2 = unsafe {
                RegQueryValueExW(
                    hkey,
                    name_w.as_ptr(),
                    std::ptr::null_mut(),
                    &mut val_type,
                    buf.as_mut_ptr(),
                    &mut byte_len,
                )
            };
            if q2 != ERROR_SUCCESS {
                return Err(format!("RegQueryValueExW(data) failed: {q2}"));
            }
            let wide: Vec<u16> = buf
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&ch| ch != 0)
                .collect();
            Ok(Some(String::from_utf16_lossy(&wide)))
        }

        fn write_hkcu_string(
            &mut self,
            subkey: &str,
            value_name: &str,
            value: Option<&str>,
        ) -> Result<(), String> {
            self.ensure_write_permitted()?;
            let sub_w = wide_z(subkey);
            let name_w = wide_z(value_name);
            match value {
                None => {
                    let mut hkey: isize = 0;
                    let rc = unsafe {
                        RegOpenKeyExW(
                            HKEY_CURRENT_USER,
                            sub_w.as_ptr(),
                            0,
                            KEY_SET_VALUE,
                            &mut hkey,
                        )
                    };
                    if rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND {
                        return Ok(());
                    }
                    if rc != ERROR_SUCCESS || hkey == 0 {
                        return Err(format!("RegOpenKeyExW(delete str) failed: {rc}"));
                    }
                    let _guard = RegKeyHandle(hkey);
                    let drc = unsafe { RegDeleteValueW(hkey, name_w.as_ptr()) };
                    if drc != ERROR_SUCCESS && drc != ERROR_FILE_NOT_FOUND {
                        return Err(format!("RegDeleteValueW(str) failed: {drc}"));
                    }
                    Ok(())
                }
                Some(s) => {
                    let mut hkey: isize = 0;
                    let mut disp: u32 = 0;
                    let rc = unsafe {
                        RegCreateKeyExW(
                            HKEY_CURRENT_USER,
                            sub_w.as_ptr(),
                            0,
                            std::ptr::null(),
                            0,
                            KEY_SET_VALUE,
                            std::ptr::null(),
                            &mut hkey,
                            &mut disp,
                        )
                    };
                    if rc != ERROR_SUCCESS || hkey == 0 {
                        return Err(format!("RegCreateKeyExW(str) failed: {rc}"));
                    }
                    let _guard = RegKeyHandle(hkey);
                    let wide = wide_z(s);
                    let bytes: Vec<u8> = wide.iter().flat_map(|w| w.to_le_bytes()).collect();
                    let src = unsafe {
                        RegSetValueExW(
                            hkey,
                            name_w.as_ptr(),
                            0,
                            REG_SZ,
                            bytes.as_ptr(),
                            bytes.len() as u32,
                        )
                    };
                    if src != ERROR_SUCCESS {
                        return Err(format!("RegSetValueExW(REG_SZ) failed: {src}"));
                    }
                    Ok(())
                }
            }
        }

        fn read_hklm_dword(
            &self,
            subkey: &str,
            value_name: &str,
        ) -> Result<HkcuDwordState, String> {
            read_reg_dword_state(HKEY_LOCAL_MACHINE, subkey, value_name)
        }

        fn hklm_subkey_has_entries(&self, subkey: &str) -> Result<bool, String> {
            let sub_w = wide_z(subkey);
            let mut hkey: isize = 0;
            let rc = unsafe {
                RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub_w.as_ptr(), 0, KEY_READ, &mut hkey)
            };
            if rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND {
                return Ok(false);
            }
            if rc != ERROR_SUCCESS || hkey == 0 {
                return Err(format!("RegOpenKeyExW(HKLM query) failed: {rc}"));
            }
            let _guard = RegKeyHandle(hkey);
            let (sub_keys, values) = query_reg_key_counts(hkey)?;
            Ok(sub_keys > 0 || values > 0)
        }

        fn write_hklm_dword(
            &mut self,
            subkey: &str,
            value_name: &str,
            value: HkcuDwordState,
        ) -> Result<(), String> {
            self.ensure_write_permitted()?;
            let sub_w = wide_z(subkey);
            let name_w = wide_z(value_name);
            match value {
                HkcuDwordState::AbsentValue | HkcuDwordState::AbsentKey => {
                    restore_absent_registry_data(
                        HKEY_LOCAL_MACHINE,
                        &sub_w,
                        &name_w,
                        matches!(value, HkcuDwordState::AbsentKey),
                    )
                }
                HkcuDwordState::Present(v) => {
                    let mut hkey: isize = 0;
                    let mut disp: u32 = 0;
                    let rc = unsafe {
                        RegCreateKeyExW(
                            HKEY_LOCAL_MACHINE,
                            sub_w.as_ptr(),
                            0,
                            std::ptr::null(),
                            0,
                            KEY_SET_VALUE,
                            std::ptr::null(),
                            &mut hkey,
                            &mut disp,
                        )
                    };
                    if rc != ERROR_SUCCESS || hkey == 0 {
                        let prefix = if rc == 5 { "ACCESS_DENIED: " } else { "" };
                        return Err(format!("{prefix}RegCreateKeyExW(HKLM) failed: {rc}"));
                    }
                    let _guard = RegKeyHandle(hkey);
                    let bytes = v.to_le_bytes();
                    let src = unsafe {
                        RegSetValueExW(
                            hkey,
                            name_w.as_ptr(),
                            0,
                            REG_DWORD,
                            bytes.as_ptr(),
                            bytes.len() as u32,
                        )
                    };
                    if src != ERROR_SUCCESS {
                        let prefix = if src == 5 { "ACCESS_DENIED: " } else { "" };
                        return Err(format!("{prefix}RegSetValueExW(HKLM DWORD) failed: {src}"));
                    }
                    Ok(())
                }
            }
        }

        fn read_cpu_ac_max_percent(&self) -> Result<u32, String> {
            self.read_cpu_ac_max_percent_for_scheme(None)
        }

        fn read_cpu_ac_max_percent_for_scheme(
            &self,
            scheme_guid: Option<&str>,
        ) -> Result<u32, String> {
            read_cpu_ac_max_percent_native(scheme_guid)
        }

        fn write_cpu_ac_max_percent(&mut self, percent: u32) -> Result<(), String> {
            self.ensure_write_permitted()?;
            if !(50..=100).contains(&percent) {
                return Err(format!("Invalid CPU AC max percentage {percent}%"));
            }
            let exe = system32_exe("powercfg.exe")?;
            let val = percent.to_string();
            let out1 = Command::new(&exe)
                .args([
                    "/setacvalueindex",
                    "SCHEME_CURRENT",
                    "SUB_PROCESSOR",
                    "PROCTHROTTLEMAX",
                    &val,
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("powercfg /setacvalueindex failed: {e}"))?;
            if !out1.status.success() {
                return Err(format!(
                    "powercfg /setacvalueindex failed: {}",
                    String::from_utf8_lossy(&out1.stderr).trim()
                ));
            }
            let out2 = Command::new(&exe)
                .args(["/setactive", "SCHEME_CURRENT"])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("powercfg /setactive SCHEME_CURRENT failed: {e}"))?;
            if !out2.status.success() {
                return Err(format!(
                    "powercfg /setactive SCHEME_CURRENT failed: {}",
                    String::from_utf8_lossy(&out2.stderr).trim()
                ));
            }
            Ok(())
        }

        fn read_active_power_scheme(&self) -> Result<String, String> {
            let exe = system32_exe("powercfg.exe")?;
            let out = Command::new(exe)
                .args(["/getactivescheme"])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("powercfg /getactivescheme failed: {e}"))?;
            if !out.status.success() {
                return Err("powercfg /getactivescheme returned non-zero status".into());
            }
            let stdout = String::from_utf8_lossy(&out.stdout);
            extract_first_guid(&stdout)
                .ok_or_else(|| "Unable to parse active power plan GUID".into())
        }

        fn power_scheme_installed(&self, guid: &str) -> Result<bool, String> {
            let norm = guid.trim().to_ascii_lowercase();
            let exe = system32_exe("powercfg.exe")?;
            let out = Command::new(exe)
                .args(["/list"])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("powercfg /list failed: {e}"))?;
            if !out.status.success() {
                return Err("powercfg /list returned non-zero status".into());
            }
            let stdout = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
            Ok(stdout.contains(&norm))
        }

        fn set_active_power_scheme(&mut self, guid: &str) -> Result<(), String> {
            self.ensure_write_permitted()?;
            let norm = guid.trim().to_ascii_lowercase();
            if !is_valid_power_guid(&norm) {
                return Err("Invalid power plan GUID".into());
            }
            let exe = system32_exe("powercfg.exe")?;
            let out = Command::new(exe)
                .args(["/setactive", &norm])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("powercfg /setactive failed: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "powercfg /setactive failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            Ok(())
        }

        fn read_service(&self, service_name: &str) -> Result<ServiceSnapshot, String> {
            let scm =
                unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
            if scm == 0 {
                return Err(format!(
                    "OpenSCManagerW failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let _scm_guard = ScHandle(scm);

            // For per-user services (`BluetoothUserService_<hex>`, `WpnUserService_<hex>`),
            // authoritative startup config lives on the base template, while runtime state lives
            // on the active per-user instance.
            let config_name = per_user_template_name(service_name).unwrap_or(service_name);
            let cfg_name_w = wide_z(config_name);
            let cfg_svc = unsafe { OpenServiceW(scm, cfg_name_w.as_ptr(), SERVICE_QUERY_CONFIG) };
            if cfg_svc == 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(5) {
                    return Err(format!(
                        "ACCESS_DENIED: Service '{config_name}' config query denied: {err}"
                    ));
                }
                return Err(format!("Service '{config_name}' unavailable: {err}"));
            }
            let _cfg_guard = ScHandle(cfg_svc);
            let (start_mode, delayed_auto) = query_service_startup_config(cfg_svc, config_name)?;

            if is_per_user_template_service(service_name) {
                return Ok(ServiceSnapshot {
                    start_mode,
                    delayed_auto,
                    runtime: ServiceRuntimeState::Stopped,
                });
            }

            let runtime_name_w = wide_z(service_name);
            let runtime_svc =
                unsafe { OpenServiceW(scm, runtime_name_w.as_ptr(), SERVICE_QUERY_STATUS) };
            if runtime_svc == 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(5) {
                    return Err(format!(
                        "ACCESS_DENIED: Service '{service_name}' status query denied: {err}"
                    ));
                }
                return Err(format!(
                    "Service '{service_name}' status unavailable: {err}"
                ));
            }
            let _runtime_guard = ScHandle(runtime_svc);

            let state = query_service_runtime(runtime_svc)?;
            let runtime = match state {
                SERVICE_RUNNING => ServiceRuntimeState::Running,
                SERVICE_STOPPED => ServiceRuntimeState::Stopped,
                other => {
                    return Err(format!(
                        "Service '{service_name}' is in transient state ({other}); retry when settled"
                    ));
                }
            };

            Ok(ServiceSnapshot {
                start_mode,
                delayed_auto,
                runtime,
            })
        }

        fn write_service(
            &mut self,
            service_name: &str,
            target: ServiceSnapshot,
        ) -> Result<(), String> {
            self.ensure_write_permitted()?;
            let scm =
                unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
            if scm == 0 {
                return Err(format!(
                    "OpenSCManagerW failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let _scm_guard = ScHandle(scm);

            let template_only = is_per_user_template_service(service_name);
            let runtime_name_w = wide_z(service_name);
            let (need_stop, need_start) = if template_only {
                (false, false)
            } else {
                // Least-privilege handle acquisition:
                // 1. Inspect runtime state on the target/instance handle first so if a live stop is
                //    requested on a service whose ACL forbids Administrators from stopping or
                //    restarting it (e.g., WdiServiceHost/WdiSystemHost lack SERVICE_START for BA),
                //    we fail closed BEFORE mutating startup config so rollback is always guaranteed!
                let status_svc =
                    unsafe { OpenServiceW(scm, runtime_name_w.as_ptr(), SERVICE_QUERY_STATUS) };
                if status_svc == 0 {
                    return Err(format!(
                        "OpenServiceW('{service_name}', status) failed: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                let _status_guard = ScHandle(status_svc);
                let cur_state = query_service_runtime(status_svc)?;
                (
                    target.runtime == ServiceRuntimeState::Stopped && cur_state != SERVICE_STOPPED,
                    target.runtime == ServiceRuntimeState::Running && cur_state != SERVICE_RUNNING,
                )
            };

            if need_stop {
                // Verify we have BOTH SERVICE_STOP and SERVICE_START permission before touching
                // startup config so we never leave a service half-mutated or un-restartable.
                let stop_probe = unsafe {
                    OpenServiceW(
                        scm,
                        runtime_name_w.as_ptr(),
                        SERVICE_STOP | SERVICE_QUERY_STATUS,
                    )
                };
                if stop_probe == 0 {
                    let err = std::io::Error::last_os_error();
                    let prefix = if err.raw_os_error() == Some(5) {
                        "ACCESS_DENIED: "
                    } else {
                        ""
                    };
                    return Err(format!(
                        "{prefix}OpenServiceW('{service_name}', stop_probe) failed: {err}"
                    ));
                }
                let _stop_probe_guard = ScHandle(stop_probe);
                let start_probe =
                    unsafe { OpenServiceW(scm, runtime_name_w.as_ptr(), SERVICE_START) };
                if start_probe == 0 {
                    return Err(format!(
                        "Windows restricts Administrators from restarting '{service_name}' after stopping it; use Startup-Only mode instead / يقيد ويندوز إعادة تشغيل الخدمة '{service_name}' بعد إيقافها؛ استخدم وضع بدء التشغيل فقط"
                    ));
                }
                let _probe_guard = ScHandle(start_probe);
            }

            // 2. Apply startup mode using least-privilege SERVICE_CHANGE_CONFIG on the template
            //    (for per-user services) or the service itself (for fixed services).
            let config_name = per_user_template_name(service_name).unwrap_or(service_name);
            let cfg_name_w = wide_z(config_name);
            let cfg_svc = unsafe {
                OpenServiceW(
                    scm,
                    cfg_name_w.as_ptr(),
                    SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG,
                )
            };
            if cfg_svc == 0 {
                let err = std::io::Error::last_os_error();
                let prefix = if err.raw_os_error() == Some(5) {
                    "ACCESS_DENIED: "
                } else {
                    ""
                };
                return Err(format!(
                    "{prefix}OpenServiceW('{config_name}', change_config) failed: {err}"
                ));
            }
            let _cfg_guard = ScHandle(cfg_svc);

            // Capture previous startup config directly on the already-open cfg_svc handle (fail-closed)
            // so any subsequent failure (DelayedAutoStart, stop, start, or timeout) cleanly reverts
            // StartType instead of leaving a half-applied state, even if runtime state was transient.
            let (prev_start_mode, prev_delayed_auto) =
                query_service_startup_config(cfg_svc, config_name)?;
            let prev_cfg = Some(ServiceSnapshot {
                start_mode: prev_start_mode,
                delayed_auto: prev_delayed_auto,
                runtime: ServiceRuntimeState::Stopped,
            });
            let revert_startup = |cfg_handle: isize, prev: Option<ServiceSnapshot>| {
                if let Some(old) = prev {
                    let old_start = match old.start_mode {
                        ServiceStartMode::Auto => SERVICE_AUTO_START,
                        ServiceStartMode::Manual => SERVICE_DEMAND_START,
                        ServiceStartMode::Disabled => SERVICE_DISABLED,
                    };
                    let _ = unsafe {
                        ChangeServiceConfigW(
                            cfg_handle,
                            SERVICE_NO_CHANGE,
                            old_start,
                            SERVICE_NO_CHANGE,
                            std::ptr::null(),
                            std::ptr::null(),
                            std::ptr::null_mut(),
                            std::ptr::null(),
                            std::ptr::null(),
                            std::ptr::null(),
                            std::ptr::null(),
                        )
                    };
                    if old.start_mode == ServiceStartMode::Auto {
                        let old_info = ServiceDelayedAutoStartInfo {
                            f_delayed_autostart: i32::from(old.delayed_auto),
                        };
                        let _ = unsafe {
                            ChangeServiceConfig2W(
                                cfg_handle,
                                SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
                                (&old_info as *const ServiceDelayedAutoStartInfo).cast::<c_void>(),
                            )
                        };
                    }
                }
            };

            let desired_start = match target.start_mode {
                ServiceStartMode::Auto => SERVICE_AUTO_START,
                ServiceStartMode::Manual => SERVICE_DEMAND_START,
                ServiceStartMode::Disabled => SERVICE_DISABLED,
            };
            let changed = unsafe {
                ChangeServiceConfigW(
                    cfg_svc,
                    SERVICE_NO_CHANGE,
                    desired_start,
                    SERVICE_NO_CHANGE,
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                )
            };
            if changed == 0 {
                let err = std::io::Error::last_os_error();
                let prefix = if err.raw_os_error() == Some(5) {
                    "ACCESS_DENIED: "
                } else {
                    ""
                };
                return Err(format!(
                    "{prefix}ChangeServiceConfigW('{config_name}') failed: {err}"
                ));
            }

            if target.start_mode == ServiceStartMode::Auto {
                let info = ServiceDelayedAutoStartInfo {
                    f_delayed_autostart: i32::from(target.delayed_auto),
                };
                let ok2 = unsafe {
                    ChangeServiceConfig2W(
                        cfg_svc,
                        SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
                        (&info as *const ServiceDelayedAutoStartInfo).cast::<c_void>(),
                    )
                };
                if ok2 == 0 {
                    let err = std::io::Error::last_os_error();
                    revert_startup(cfg_svc, prev_cfg);
                    return Err(format!(
                        "ChangeServiceConfig2W('{config_name}', delayed_auto={}) failed: {err}",
                        target.delayed_auto
                    ));
                }
            }

            // 3. Apply runtime transition ONLY when needed, requesting only SERVICE_STOP or SERVICE_START.
            if need_stop {
                let stop_svc = unsafe {
                    OpenServiceW(
                        scm,
                        runtime_name_w.as_ptr(),
                        SERVICE_STOP | SERVICE_QUERY_STATUS,
                    )
                };
                if stop_svc == 0 {
                    let err = std::io::Error::last_os_error();
                    revert_startup(cfg_svc, prev_cfg);
                    return Err(format!(
                        "OpenServiceW('{service_name}', stop) failed: {err}"
                    ));
                }
                let _stop_guard = ScHandle(stop_svc);
                let mut st = ServiceStatus {
                    dw_service_type: 0,
                    dw_current_state: 0,
                    dw_controls_accepted: 0,
                    dw_win32_exit_code: 0,
                    dw_service_specific_exit_code: 0,
                    dw_check_point: 0,
                    dw_wait_hint: 0,
                };
                let ok = unsafe { ControlService(stop_svc, SERVICE_CONTROL_STOP, &mut st) };
                if ok == 0 {
                    let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
                    if code != ERROR_SERVICE_NOT_ACTIVE {
                        revert_startup(cfg_svc, prev_cfg);
                        return Err(format!(
                            "ControlService(STOP, '{service_name}') failed: {code}"
                        ));
                    }
                }
                let deadline = Instant::now() + Duration::from_secs(10);
                while Instant::now() < deadline {
                    match query_service_runtime(stop_svc) {
                        Ok(SERVICE_STOPPED) => break,
                        Ok(_) => std::thread::sleep(Duration::from_millis(150)),
                        Err(e) => {
                            revert_startup(cfg_svc, prev_cfg);
                            return Err(e);
                        }
                    }
                }
                match query_service_runtime(stop_svc) {
                    Ok(SERVICE_STOPPED) => {}
                    Ok(_) => {
                        revert_startup(cfg_svc, prev_cfg);
                        return Err(format!(
                            "Timed out waiting for service '{service_name}' to stop"
                        ));
                    }
                    Err(e) => {
                        revert_startup(cfg_svc, prev_cfg);
                        return Err(e);
                    }
                }
            } else if need_start {
                let start_svc = unsafe {
                    OpenServiceW(
                        scm,
                        runtime_name_w.as_ptr(),
                        SERVICE_START | SERVICE_QUERY_STATUS,
                    )
                };
                if start_svc == 0 {
                    let err = std::io::Error::last_os_error();
                    revert_startup(cfg_svc, prev_cfg);
                    return Err(format!(
                        "OpenServiceW('{service_name}', start) failed: {err}"
                    ));
                }
                let _start_guard = ScHandle(start_svc);
                let ok = unsafe { StartServiceW(start_svc, 0, std::ptr::null()) };
                if ok == 0 {
                    let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
                    if code != ERROR_SERVICE_ALREADY_RUNNING {
                        revert_startup(cfg_svc, prev_cfg);
                        return Err(format!("StartServiceW('{service_name}') failed: {code}"));
                    }
                }
                let deadline = Instant::now() + Duration::from_secs(10);
                while Instant::now() < deadline {
                    match query_service_runtime(start_svc) {
                        Ok(SERVICE_RUNNING) => break,
                        Ok(_) => std::thread::sleep(Duration::from_millis(150)),
                        Err(e) => {
                            revert_startup(cfg_svc, prev_cfg);
                            return Err(e);
                        }
                    }
                }
                match query_service_runtime(start_svc) {
                    Ok(SERVICE_RUNNING) => {}
                    Ok(_) => {
                        revert_startup(cfg_svc, prev_cfg);
                        return Err(format!(
                            "Timed out waiting for service '{service_name}' to start"
                        ));
                    }
                    Err(e) => {
                        revert_startup(cfg_svc, prev_cfg);
                        return Err(e);
                    }
                }
            }
            Ok(())
        }

        fn resolve_dynamic_service(&self, prefix: &str) -> Result<String, String> {
            let scm = unsafe {
                OpenSCManagerW(
                    std::ptr::null(),
                    std::ptr::null(),
                    SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE,
                )
            };
            if scm == 0 {
                return Err(format!(
                    "OpenSCManagerW(enumerate) failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let _scm_guard = ScHandle(scm);
            let mut needed: u32 = 0;
            let mut returned: u32 = 0;
            let mut resume: u32 = 0;
            let _ = unsafe {
                EnumServicesStatusExW(
                    scm,
                    SC_ENUM_PROCESS_INFO,
                    SERVICE_WIN32,
                    SERVICE_STATE_ALL,
                    std::ptr::null_mut(),
                    0,
                    &mut needed,
                    &mut returned,
                    &mut resume,
                    std::ptr::null(),
                )
            };
            if needed == 0 || needed > 4 * 1024 * 1024 {
                return Err(format!(
                    "Unable to enumerate services for dynamic prefix '{prefix}'"
                ));
            }
            let mut buf = vec![0u8; needed as usize];
            resume = 0;
            let ok = unsafe {
                EnumServicesStatusExW(
                    scm,
                    SC_ENUM_PROCESS_INFO,
                    SERVICE_WIN32,
                    SERVICE_STATE_ALL,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &mut needed,
                    &mut returned,
                    &mut resume,
                    std::ptr::null(),
                )
            };
            if ok == 0 {
                let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
                if code != ERROR_MORE_DATA {
                    return Err(format!("EnumServicesStatusExW failed: {code}"));
                }
            }
            let entries = unsafe {
                std::slice::from_raw_parts(
                    buf.as_ptr().cast::<EnumServiceStatusProcessW>(),
                    returned as usize,
                )
            };
            let mut matches: Vec<String> = entries
                .iter()
                .map(|e| unsafe { wide_ptr_to_string(e.lp_service_name) })
                .filter(|name| is_valid_dynamic_service_instance(prefix, name))
                .collect();
            matches.sort();
            matches.dedup();
            match matches.len() {
                0 => Err(format!(
                    "No active per-user service instance found matching '{prefix}*'"
                )),
                1 => Ok(matches.remove(0)),
                _ => Err(format!(
                    "Multiple per-user service instances found for '{prefix}*' ({}); refusing ambiguous write",
                    matches.join(", ")
                )),
            }
        }

        fn list_active_dependent_services(
            &self,
            service_name: &str,
        ) -> Result<Vec<String>, String> {
            let scm =
                unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
            if scm == 0 {
                return Err(format!(
                    "OpenSCManagerW failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let _scm_guard = ScHandle(scm);
            let name_w = wide_z(service_name);
            let svc = unsafe {
                OpenServiceW(
                    scm,
                    name_w.as_ptr(),
                    SERVICE_ENUMERATE_DEPENDENTS | SERVICE_QUERY_STATUS,
                )
            };
            if svc == 0 {
                return Err(format!(
                    "OpenServiceW('{service_name}', dependents) failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let _svc_guard = ScHandle(svc);
            let mut needed: u32 = 0;
            let mut returned: u32 = 0;
            let ok0 = unsafe {
                EnumDependentServicesW(
                    svc,
                    SERVICE_ACTIVE,
                    std::ptr::null_mut(),
                    0,
                    &mut needed,
                    &mut returned,
                )
            };
            if ok0 != 0 || needed == 0 {
                return Ok(Vec::new());
            }
            let err_code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
            if err_code != ERROR_MORE_DATA || needed > 262_144 {
                return Err(format!(
                    "EnumDependentServicesW size probe failed for '{service_name}': {err_code}"
                ));
            }
            let mut buf = vec![0u8; needed as usize];
            let ok = unsafe {
                EnumDependentServicesW(
                    svc,
                    SERVICE_ACTIVE,
                    buf.as_mut_ptr().cast::<c_void>(),
                    buf.len() as u32,
                    &mut needed,
                    &mut returned,
                )
            };
            if ok == 0 {
                return Err(format!(
                    "EnumDependentServicesW failed for '{service_name}': {}",
                    std::io::Error::last_os_error()
                ));
            }
            let entries = unsafe {
                std::slice::from_raw_parts(
                    buf.as_ptr().cast::<EnumServiceStatusW>(),
                    returned as usize,
                )
            };
            Ok(entries
                .iter()
                .map(|e| unsafe { wide_ptr_to_string(e.lp_service_name) })
                .filter(|s| !s.is_empty())
                .collect())
        }

        fn is_current_session_rdp(&self) -> bool {
            unsafe { GetSystemMetrics(SM_REMOTESESSION) != 0 }
        }

        fn read_scheduled_task(&self, task_path: &str) -> Result<bool, String> {
            let exe = system32_exe("schtasks.exe")?;
            let out = Command::new(exe)
                .args(["/Query", "/TN", task_path, "/XML"])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("schtasks /Query failed for '{task_path}': {e}"))?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
                if is_access_denied_error(&stderr) {
                    return Err(format!(
                        "ACCESS_DENIED: Scheduled task '{task_path}' query denied: {stderr}"
                    ));
                }
                return Err(format!(
                    "Scheduled task '{task_path}' unavailable: {stderr}"
                ));
            }
            parse_task_xml_bytes(&out.stdout)
        }

        fn write_scheduled_task(&mut self, task_path: &str, enabled: bool) -> Result<(), String> {
            self.ensure_write_permitted()?;
            let exe = system32_exe("schtasks.exe")?;
            let flag = if enabled { "/ENABLE" } else { "/DISABLE" };
            let out = Command::new(exe)
                .args(["/Change", "/TN", task_path, flag])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("schtasks /Change failed for '{task_path}': {e}"))?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
                let prefix = if is_access_denied_error(&stderr) {
                    "ACCESS_DENIED: "
                } else {
                    ""
                };
                return Err(format!(
                    "{prefix}schtasks /Change failed for '{task_path}': {stderr}"
                ));
            }
            Ok(())
        }

        fn resolve_dynamic_task(&self, prefix: &str) -> Result<String, String> {
            let exe = system32_exe("schtasks.exe")?;
            let out = Command::new(exe)
                .args(["/Query", "/FO", "CSV", "/NH"])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("schtasks /Query failed: {e}"))?;
            if !out.status.success() {
                return Err("schtasks /Query returned non-zero status".into());
            }
            let stdout = String::from_utf8_lossy(&out.stdout);
            let mut hits: Vec<String> = stdout
                .lines()
                .filter_map(|line| {
                    let trimmed = line.trim();
                    let first = trimmed.strip_prefix('"')?.split('"').next()?;
                    is_valid_dynamic_task_path(prefix, first).then(|| first.to_owned())
                })
                .collect();
            hits.sort();
            hits.dedup();
            match hits.len() {
                0 => Err(format!(
                    "No scheduled task installed matching '{prefix}{{GUID}}'"
                )),
                1 => Ok(hits.remove(0)),
                _ => Err(format!(
                    "Multiple scheduled tasks matched '{prefix}{{GUID}}'; refusing ambiguous write"
                )),
            }
        }

        fn read_nic_advanced_property(
            &self,
            interface_guid: &str,
            display_name: &str,
            known_keywords: &[&str],
        ) -> Result<NicPropertyObservation, String> {
            let norm = format_guid_braced(interface_guid)
                .ok_or_else(|| format!("Invalid network adapter GUID '{interface_guid}'"))?;
            let script = r#"
$ErrorActionPreference = 'Stop'
$env:PSModulePath = [IO.Path]::Combine($PSHOME,'Modules')
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$guid = $env:PCDX_NIC_GUID
$disp = $env:PCDX_NIC_DISPLAY
$kws = @($env:PCDX_NIC_KEYWORDS -split ',' | Where-Object { $_ })
$nic = Get-NetAdapter -IncludeHidden:$false | Where-Object { $_.InterfaceGuid -ieq $guid } | Select-Object -First 1
if (-not $nic) { throw "Adapter not found: $guid" }
$all = @(Get-NetAdapterAdvancedProperty -Name $nic.Name -AllProperties -ErrorAction Stop)
$prop = $all | Where-Object { $kws -contains $_.RegistryKeyword } | Select-Object -First 1
if (-not $prop) {
    $prop = $all | Where-Object { $_.DisplayName -ieq $disp } | Select-Object -First 1
}
if (-not $prop) { throw "Property '$disp' not supported by adapter '$($nic.Name)'" }
$valid = @()
if ($prop.ValidRegistryValues) {
    $valid = @($prop.ValidRegistryValues | ForEach-Object { [string]$_ })
}
[ordered]@{
    registry_keyword = [string]$prop.RegistryKeyword
    registry_value = [string]($prop.RegistryValue -join ',')
    display_value = [string]$prop.DisplayValue
    valid_registry_values = $valid
} | ConvertTo-Json -Compress
"#;
            let out = crate::gaming::background_powershell()?
                .env("PCDX_NIC_GUID", &norm)
                .env("PCDX_NIC_DISPLAY", display_name)
                .env("PCDX_NIC_KEYWORDS", known_keywords.join(","))
                .args(["-NoProfile", "-NonInteractive", "-Command", script])
                .output()
                .map_err(|e| format!("NIC property probe failed: {e}"))?;
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
                return Err(if err.is_empty() {
                    format!("Property '{display_name}' unavailable on adapter '{norm}'")
                } else {
                    err
                });
            }
            let raw = String::from_utf8_lossy(&out.stdout);
            let val: serde_json::Value = serde_json::from_str(raw.trim())
                .map_err(|e| format!("Invalid NIC property JSON: {e}"))?;
            let registry_keyword = val
                .get("registry_keyword")
                .and_then(|v| v.as_str())
                .ok_or("Missing registry_keyword")?
                .to_owned();
            let registry_value = val
                .get("registry_value")
                .and_then(|v| v.as_str())
                .ok_or("Missing registry_value")?
                .to_owned();
            let display_value = val
                .get("display_value")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned();
            let valid_registry_values = val
                .get("valid_registry_values")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            Ok(NicPropertyObservation {
                registry_keyword,
                registry_value,
                display_value,
                valid_registry_values,
            })
        }

        fn write_nic_advanced_property(
            &mut self,
            interface_guid: &str,
            registry_keyword: &str,
            registry_value: &str,
        ) -> Result<(), String> {
            self.ensure_write_permitted()?;
            let norm = format_guid_braced(interface_guid)
                .ok_or_else(|| format!("Invalid network adapter GUID '{interface_guid}'"))?;
            let script = r#"
$ErrorActionPreference = 'Stop'
$env:PSModulePath = [IO.Path]::Combine($PSHOME,'Modules')
$guid = $env:PCDX_NIC_GUID
$kw = $env:PCDX_NIC_KEYWORD
$val = $env:PCDX_NIC_VALUE
$nic = Get-NetAdapter -IncludeHidden:$false | Where-Object { $_.InterfaceGuid -ieq $guid } | Select-Object -First 1
if (-not $nic) { throw "Adapter not found: $guid" }
Set-NetAdapterAdvancedProperty -Name $nic.Name -RegistryKeyword $kw -RegistryValue $val -ErrorAction Stop | Out-Null
"#;
            let out = crate::gaming::background_powershell()?
                .env("PCDX_NIC_GUID", &norm)
                .env("PCDX_NIC_KEYWORD", registry_keyword)
                .env("PCDX_NIC_VALUE", registry_value)
                .args(["-NoProfile", "-NonInteractive", "-Command", script])
                .output()
                .map_err(|e| format!("Set-NetAdapterAdvancedProperty failed: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "Set-NetAdapterAdvancedProperty failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        crypto::SecretKey32, engine::RecoveryEngine, restore_point::RestorePointVerification,
        Change, TransactionState,
    };
    use std::collections::{BTreeMap, BTreeSet};

    struct MockRealTweakBackend {
        animation: bool,
        animation_policy: bool,
        mouse_accel: (i32, i32, i32),
        existing_keys: BTreeSet<String>,
        sibling_entries: BTreeMap<String, BTreeSet<String>>,
        dwords: BTreeMap<(String, String), Option<u32>>,
        hklm_keys: BTreeSet<String>,
        hklm_dwords: BTreeMap<(String, String), Option<u32>>,
        cpu_ac_max: u32,
        cpu_ac_max_by_scheme: BTreeMap<String, u32>,
        policies: BTreeSet<(String, String)>,
        strings: BTreeMap<(String, String), Option<String>>,
        active_power: String,
        installed_powers: BTreeSet<String>,
        services: BTreeMap<String, ServiceSnapshot>,
        active_dependents: BTreeMap<String, Vec<String>>,
        rdp_session: bool,
        tasks: BTreeMap<String, bool>,
        nic_props: BTreeMap<(String, String), NicPropertyObservation>,
    }

    impl MockRealTweakBackend {
        fn seeded() -> Self {
            let mut installed_powers = BTreeSet::new();
            installed_powers.insert(POWER_BALANCED_GUID.into());
            installed_powers.insert(POWER_PERFORMANCE_GUID.into());
            installed_powers.insert("11111111-2222-3333-4444-555555555555".into());

            let mut existing_keys = BTreeSet::new();
            existing_keys.insert(r"Software\Microsoft\GameBar".into());
            existing_keys.insert(r"System\GameConfigStore".into());
            existing_keys.insert(r"Software\Microsoft\Windows\CurrentVersion\GameDVR".into());

            let mut services = BTreeMap::new();
            services.insert(
                "WSearch".into(),
                ServiceSnapshot {
                    start_mode: ServiceStartMode::Auto,
                    delayed_auto: true,
                    runtime: ServiceRuntimeState::Running,
                },
            );
            services.insert(
                "SysMain".into(),
                ServiceSnapshot {
                    start_mode: ServiceStartMode::Auto,
                    delayed_auto: false,
                    runtime: ServiceRuntimeState::Running,
                },
            );
            services.insert(
                "DiagTrack".into(),
                ServiceSnapshot {
                    start_mode: ServiceStartMode::Auto,
                    delayed_auto: false,
                    runtime: ServiceRuntimeState::Running,
                },
            );

            let mut tasks = BTreeMap::new();
            tasks.insert(r"\Microsoft\Windows\Feedback\Siuf\DmClient".into(), true);
            tasks.insert(r"\Microsoft\Windows\Maps\MapsToastTask".into(), true);

            Self {
                animation: true,
                animation_policy: false,
                mouse_accel: (6, 10, 1),
                existing_keys,
                sibling_entries: BTreeMap::new(),
                dwords: BTreeMap::new(),
                hklm_keys: BTreeSet::new(),
                hklm_dwords: BTreeMap::new(),
                cpu_ac_max: 100,
                cpu_ac_max_by_scheme: BTreeMap::new(),
                policies: BTreeSet::new(),
                strings: BTreeMap::new(),
                active_power: "11111111-2222-3333-4444-555555555555".into(),
                installed_powers,
                services,
                active_dependents: BTreeMap::new(),
                rdp_session: false,
                tasks,
                nic_props: BTreeMap::new(),
            }
        }
    }

    impl RealTweakBackend for MockRealTweakBackend {
        fn read_animation(&self) -> Result<(bool, bool), String> {
            Ok((self.animation, self.animation_policy))
        }
        fn write_animation(&mut self, enabled: bool) -> Result<(), String> {
            self.animation = enabled;
            Ok(())
        }
        fn read_mouse_accel(&self) -> Result<(i32, i32, i32), String> {
            Ok(self.mouse_accel)
        }
        fn write_mouse_accel(&mut self, t1: i32, t2: i32, accel: i32) -> Result<(), String> {
            self.mouse_accel = (t1, t2, accel);
            Ok(())
        }
        fn read_hkcu_dword(
            &self,
            subkey: &str,
            value_name: &str,
            policy: Option<(&str, &str)>,
        ) -> Result<(HkcuDwordState, bool), String> {
            let p = policy.is_some_and(|(s, v)| self.policies.contains(&(s.into(), v.into())));
            if !self.existing_keys.contains(subkey) {
                return Ok((HkcuDwordState::AbsentKey, p));
            }
            let val = self
                .dwords
                .get(&(subkey.into(), value_name.into()))
                .copied()
                .flatten();
            let state = match val {
                Some(v) => HkcuDwordState::Present(v),
                None => HkcuDwordState::AbsentValue,
            };
            Ok((state, p))
        }
        fn hkcu_subkey_has_entries(&self, subkey: &str) -> Result<bool, String> {
            if !self.existing_keys.contains(subkey) {
                return Ok(false);
            }
            let has_dwords = self.dwords.keys().any(|(k, _)| k == subkey);
            let has_siblings = self
                .sibling_entries
                .get(subkey)
                .is_some_and(|s| !s.is_empty());
            Ok(has_dwords || has_siblings)
        }
        fn write_hkcu_dword(
            &mut self,
            subkey: &str,
            value_name: &str,
            value: HkcuDwordState,
        ) -> Result<(), String> {
            match value {
                HkcuDwordState::AbsentValue => {
                    self.dwords.remove(&(subkey.into(), value_name.into()));
                }
                HkcuDwordState::AbsentKey => {
                    self.dwords.remove(&(subkey.into(), value_name.into()));
                    if !self.hkcu_subkey_has_entries(subkey)? {
                        self.existing_keys.remove(subkey);
                    }
                }
                HkcuDwordState::Present(v) => {
                    self.existing_keys.insert(subkey.into());
                    self.dwords
                        .insert((subkey.into(), value_name.into()), Some(v));
                }
            }
            Ok(())
        }
        fn read_hkcu_string(
            &self,
            subkey: &str,
            value_name: &str,
        ) -> Result<Option<String>, String> {
            Ok(self
                .strings
                .get(&(subkey.into(), value_name.into()))
                .cloned()
                .flatten())
        }
        fn write_hkcu_string(
            &mut self,
            subkey: &str,
            value_name: &str,
            value: Option<&str>,
        ) -> Result<(), String> {
            match value {
                None => {
                    self.strings.remove(&(subkey.into(), value_name.into()));
                }
                Some(s) => {
                    self.strings
                        .insert((subkey.into(), value_name.into()), Some(s.into()));
                }
            }
            Ok(())
        }
        fn read_hklm_dword(
            &self,
            subkey: &str,
            value_name: &str,
        ) -> Result<HkcuDwordState, String> {
            if !self.hklm_keys.contains(subkey) {
                return Ok(HkcuDwordState::AbsentKey);
            }
            match self
                .hklm_dwords
                .get(&(subkey.into(), value_name.into()))
                .copied()
                .flatten()
            {
                Some(v) => Ok(HkcuDwordState::Present(v)),
                None => Ok(HkcuDwordState::AbsentValue),
            }
        }
        fn hklm_subkey_has_entries(&self, subkey: &str) -> Result<bool, String> {
            Ok(
                self.hklm_keys.contains(subkey)
                    && self.hklm_dwords.keys().any(|(k, _)| k == subkey),
            )
        }
        fn write_hklm_dword(
            &mut self,
            subkey: &str,
            value_name: &str,
            value: HkcuDwordState,
        ) -> Result<(), String> {
            match value {
                HkcuDwordState::AbsentValue => {
                    self.hklm_dwords.remove(&(subkey.into(), value_name.into()));
                }
                HkcuDwordState::AbsentKey => {
                    self.hklm_dwords.remove(&(subkey.into(), value_name.into()));
                    if !self.hklm_subkey_has_entries(subkey)? {
                        self.hklm_keys.remove(subkey);
                    }
                }
                HkcuDwordState::Present(v) => {
                    self.hklm_keys.insert(subkey.into());
                    self.hklm_dwords
                        .insert((subkey.into(), value_name.into()), Some(v));
                }
            }
            Ok(())
        }
        fn read_cpu_ac_max_percent(&self) -> Result<u32, String> {
            self.read_cpu_ac_max_percent_for_scheme(None)
        }
        fn read_cpu_ac_max_percent_for_scheme(
            &self,
            scheme_guid: Option<&str>,
        ) -> Result<u32, String> {
            let key = scheme_guid
                .unwrap_or(&self.active_power)
                .to_ascii_lowercase();
            Ok(*self
                .cpu_ac_max_by_scheme
                .get(&key)
                .unwrap_or(&self.cpu_ac_max))
        }
        fn write_cpu_ac_max_percent(&mut self, percent: u32) -> Result<(), String> {
            self.cpu_ac_max = percent;
            self.cpu_ac_max_by_scheme
                .insert(self.active_power.to_ascii_lowercase(), percent);
            Ok(())
        }
        fn read_active_power_scheme(&self) -> Result<String, String> {
            Ok(self.active_power.clone())
        }
        fn power_scheme_installed(&self, guid: &str) -> Result<bool, String> {
            Ok(self.installed_powers.contains(guid))
        }
        fn set_active_power_scheme(&mut self, guid: &str) -> Result<(), String> {
            self.active_power = guid.into();
            Ok(())
        }
        fn read_service(&self, service_name: &str) -> Result<ServiceSnapshot, String> {
            self.services
                .get(service_name)
                .copied()
                .ok_or_else(|| format!("missing service {service_name}"))
        }
        fn write_service(
            &mut self,
            service_name: &str,
            target: ServiceSnapshot,
        ) -> Result<(), String> {
            self.services.insert(service_name.into(), target);
            Ok(())
        }
        fn resolve_dynamic_service(&self, prefix: &str) -> Result<String, String> {
            let mut hits: Vec<String> = self
                .services
                .keys()
                .filter(|k| is_valid_dynamic_service_instance(prefix, k))
                .cloned()
                .collect();
            hits.sort();
            match hits.len() {
                0 => Err(format!("No dynamic service matching '{prefix}*'")),
                1 => Ok(hits.remove(0)),
                _ => Err(format!("Ambiguous dynamic services for '{prefix}*'")),
            }
        }
        fn list_active_dependent_services(
            &self,
            service_name: &str,
        ) -> Result<Vec<String>, String> {
            Ok(self
                .active_dependents
                .get(service_name)
                .cloned()
                .unwrap_or_default())
        }
        fn is_current_session_rdp(&self) -> bool {
            self.rdp_session
        }
        fn read_scheduled_task(&self, task_path: &str) -> Result<bool, String> {
            self.tasks
                .get(task_path)
                .copied()
                .ok_or_else(|| format!("missing task {task_path}"))
        }
        fn write_scheduled_task(&mut self, task_path: &str, enabled: bool) -> Result<(), String> {
            self.tasks.insert(task_path.into(), enabled);
            Ok(())
        }
        fn resolve_dynamic_task(&self, prefix: &str) -> Result<String, String> {
            let mut hits: Vec<String> = self
                .tasks
                .keys()
                .filter(|k| is_valid_dynamic_task_path(prefix, k))
                .cloned()
                .collect();
            hits.sort();
            match hits.len() {
                0 => Err(format!("No dynamic task for '{prefix}'")),
                1 => Ok(hits.remove(0)),
                _ => Err(format!("Ambiguous dynamic tasks for '{prefix}'")),
            }
        }
        fn read_nic_advanced_property(
            &self,
            interface_guid: &str,
            display_name: &str,
            known_keywords: &[&str],
        ) -> Result<NicPropertyObservation, String> {
            for kw in known_keywords {
                if let Some(obs) = self
                    .nic_props
                    .get(&(interface_guid.to_ascii_uppercase(), (*kw).into()))
                {
                    return Ok(obs.clone());
                }
            }
            if let Some(obs) = self
                .nic_props
                .get(&(interface_guid.to_ascii_uppercase(), display_name.into()))
            {
                return Ok(obs.clone());
            }
            Err(format!(
                "Property '{display_name}' not supported on adapter '{interface_guid}'"
            ))
        }
        fn write_nic_advanced_property(
            &mut self,
            interface_guid: &str,
            registry_keyword: &str,
            registry_value: &str,
        ) -> Result<(), String> {
            let key = (
                interface_guid.to_ascii_uppercase(),
                registry_keyword.to_owned(),
            );
            let entry = self
                .nic_props
                .get_mut(&key)
                .ok_or_else(|| format!("Missing NIC property {key:?}"))?;
            entry.registry_value = registry_value.to_owned();
            Ok(())
        }
    }

    #[test]
    fn full_apply_verify_and_exact_rollback_across_all_real_tweak_families() {
        let dir = std::env::temp_dir().join(format!(
            "pcdx-real-adapters-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let key = SecretKey32::from_bytes([0x42; 32]);
        let mut engine = RecoveryEngine::create(&dir, &key).unwrap();
        let mut adapter = WindowsRealTweaksAdapter::writable(MockRealTweakBackend::seeded());

        let changes = vec![
            Change {
                id: ResourceId::new(VISUAL_ANIMATION_RESOURCE).unwrap(),
                desired: Some(Value::Bool(false)),
                requires: vec![],
            },
            Change {
                id: ResourceId::new(GAMING_MODE_RESOURCE).unwrap(),
                desired: Some(Value::Integer(1)),
                requires: vec![],
            },
            Change {
                id: ResourceId::new(GAMEDVR_ENABLED_RESOURCE).unwrap(),
                desired: Some(Value::Integer(0)),
                requires: vec![],
            },
            Change {
                id: ResourceId::new(PRIVACY_ADVERTISING_RESOURCE).unwrap(),
                desired: Some(Value::Integer(0)),
                requires: vec![],
            },
            Change {
                id: ResourceId::new(STARTUP_PCDX_RESOURCE).unwrap(),
                desired: Some(Value::Text(
                    r#""C:\Program Files\PC Detective X\pc-detective-x.exe" --minimized"#.into(),
                )),
                requires: vec![],
            },
            Change {
                id: ResourceId::new(POWER_ACTIVE_SCHEME_RESOURCE).unwrap(),
                desired: Some(Value::Text(POWER_PERFORMANCE_GUID.into())),
                requires: vec![],
            },
            Change {
                id: ResourceId::new("svc.wsearch").unwrap(),
                desired: Some(Value::Text(
                    ServiceSnapshot::DISABLED_STOPPED.to_snapshot_string(),
                )),
                requires: vec![],
            },
            Change {
                id: ResourceId::new("task.dmclient").unwrap(),
                desired: Some(Value::Bool(false)),
                requires: vec![],
            },
        ];

        let rp = RestorePointVerification {
            verified: true,
            sequence_number: 1,
            previous_max_sequence: 0,
            unique_marker: "tx-test-marker".into(),
            description: "PCDX-TEST-RP [tx-test-marker]".into(),
            created_at_utc: "2026-12-01T10:00:00Z".into(),
        };
        let tx = engine
            .apply_transaction(
                "a".repeat(64),
                "S-1-5-21-1000-2000-3000-1001".into(),
                None,
                rp,
                changes,
                &mut adapter,
            )
            .unwrap();
        assert_eq!(engine.state(tx).unwrap(), TransactionState::Committed);

        // Verify live post-apply state across all 6 tweak families
        assert!(!adapter.backend().animation);
        assert_eq!(
            adapter.backend().dwords.get(&(
                r"Software\Microsoft\GameBar".into(),
                "AutoGameModeEnabled".into()
            )),
            Some(&Some(1))
        );
        assert_eq!(adapter.backend().active_power, POWER_PERFORMANCE_GUID);
        assert_eq!(
            adapter.backend().services["WSearch"],
            ServiceSnapshot::DISABLED_STOPPED
        );
        assert!(!adapter.backend().tasks[r"\Microsoft\Windows\Feedback\Siuf\DmClient"]);

        // Rollback must restore exact original values, including deleting originally Absent keys,
        // restoring custom OEM power scheme GUID, and restoring DelayedAuto+Running service!
        engine.rollback_transaction(tx, &[], &mut adapter).unwrap();
        assert_eq!(engine.state(tx).unwrap(), TransactionState::RolledBack);
        assert!(adapter.backend().animation);
        assert!(!adapter.backend().dwords.contains_key(&(
            r"Software\Microsoft\GameBar".into(),
            "AutoGameModeEnabled".into()
        )));
        assert!(!adapter.backend().strings.contains_key(&(
            r"Software\Microsoft\Windows\CurrentVersion\Run".into(),
            "PCDetectiveX".into()
        )));
        assert_eq!(
            adapter.backend().active_power,
            "11111111-2222-3333-4444-555555555555"
        );
        assert_eq!(
            adapter.backend().services["WSearch"],
            ServiceSnapshot {
                start_mode: ServiceStartMode::Auto,
                delayed_auto: true,
                runtime: ServiceRuntimeState::Running,
            }
        );
        assert!(adapter.backend().tasks[r"\Microsoft\Windows\Feedback\Siuf\DmClient"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn refuses_protected_resources_group_policy_and_unsafe_startup_commands() {
        let mut backend = MockRealTweakBackend::seeded();
        backend.policies.insert((
            r"SOFTWARE\Policies\Microsoft\Windows\GameDVR".into(),
            "AllowGameDVR".into(),
        ));
        let mut adapter = WindowsRealTweaksAdapter::writable(backend);

        // Protected Defender service is strictly rejected
        let defender = ResourceId::new("svc.windefend").unwrap();
        assert!(matches!(
            adapter.read(&defender),
            AdapterRead::Unsupported(_)
        ));
        assert!(adapter
            .apply(
                &defender,
                &Some(Value::Text(
                    "startup=Disabled;delayed=false;runtime=Stopped".into()
                ))
            )
            .is_err());

        // Group Policy controlled GameDVR is strictly rejected
        let gdvr = ResourceId::new(GAMEDVR_ENABLED_RESOURCE).unwrap();
        assert!(matches!(
            adapter.read(&gdvr),
            AdapterRead::Observed {
                policy_controlled: true,
                ..
            }
        ));
        assert!(adapter.apply(&gdvr, &Some(Value::Integer(0))).is_err());

        // LOLBin startup command is strictly rejected
        let startup = ResourceId::new(STARTUP_PCDX_RESOURCE).unwrap();
        assert!(adapter
            .apply(
                &startup,
                &Some(Value::Text("cmd.exe /c pc-detective-x.exe".into()))
            )
            .is_err());
    }

    #[test]
    fn task_xml_parser_is_locale_independent() {
        assert_eq!(
            parse_scheduled_task_xml_enabled(
                "<Task><Settings><Enabled>false</Enabled></Settings></Task>"
            ),
            Ok(false)
        );
        assert_eq!(
            parse_scheduled_task_xml_enabled(
                "<Task><Settings><Enabled>true</Enabled></Settings></Task>"
            ),
            Ok(true)
        );
        assert_eq!(
            parse_scheduled_task_xml_enabled(
                "<Task><Settings><Hidden>true</Hidden></Settings></Task>"
            ),
            Ok(true)
        );
    }

    #[test]
    fn task_xml_rejects_incomplete_ambiguous_or_invalid_settings() {
        for xml in [
            "",
            "<Task/> <Task/>",
            "<Task><Settings><Enabled>false",
            "<TaskX/>",
            "<Task><Settings/><Settings/></Task>",
            "<Task><Settings><Enabled>off</Enabled></Settings></Task>",
            "<Task><Settings><Enabled>1</Enabled><Enabled>0</Enabled></Settings></Task>",
            "<Task><Settings><Enabled><Value/></Enabled></Settings></Task>",
            "<Task><Settings xmlns='urn:other'/></Task>",
            "<!DOCTYPE Task><Task/>",
        ] {
            assert!(parse_scheduled_task_xml_enabled(xml).is_err(), "{xml}");
        }
    }

    #[test]
    fn task_xml_matches_direct_namespaced_setting_in_narrow_and_wide_output() {
        let xml = concat!(
            "<?xml version='1.0' encoding='UTF-16'?>",
            "<t:Task xmlns:t='http://schemas.microsoft.com/windows/2004/02/mit/task'>",
            "<t:Triggers><t:Enabled>true</t:Enabled></t:Triggers>",
            "<t:Settings id='S'><!-- <Enabled>true</Enabled> -->",
            "<t:Enabled> 0 </t:Enabled></t:Settings></t:Task>"
        );
        let wide: Vec<u8> = std::iter::once(0xfeffu16)
            .chain(xml.encode_utf16())
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(parse_task_xml_bytes(&wide), Ok(false));
        assert_eq!(parse_scheduled_task_xml_enabled(xml), Ok(false));
        assert_eq!(
            parse_scheduled_task_xml_enabled(
                "<Task><Triggers><Enabled>false</Enabled></Triggers></Task>"
            ),
            Ok(true)
        );
    }

    #[test]
    fn privacy_advertising_absent_key_restores_cleanly_without_deleting_unrelated_values() {
        let dir = std::env::temp_dir().join(format!(
            "pcdx_absent_key_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let key = SecretKey32::from_bytes([0x5Au8; 32]);
        let mut engine = RecoveryEngine::create(&dir, &key).unwrap();
        let adv_subkey = r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo";
        let adv_id = ResourceId::new(PRIVACY_ADVERTISING_RESOURCE).unwrap();

        // Case 1: AdvertisingInfo key did NOT exist (AbsentKey) -> apply creates key+Enabled=0 -> rollback removes empty key!
        let backend = MockRealTweakBackend::seeded();
        assert!(!backend.existing_keys.contains(adv_subkey));
        let mut adapter = WindowsRealTweaksAdapter::writable(backend);
        let make_rp = |seq: u32| RestorePointVerification {
            previous_max_sequence: seq - 1,
            sequence_number: seq,
            description: format!("PC Detective X V7 [PCDX-V7-AK{seq}]"),
            unique_marker: format!("PCDX-V7-AK{seq}"),
            created_at_utc: "2026-12-01T00:00:00Z".into(),
            verified: true,
        };
        let tx1 = engine
            .apply_transaction(
                "1".repeat(64),
                "S-1-5-21-1-2-3-1001".into(),
                None,
                make_rp(1),
                vec![Change {
                    id: adv_id.clone(),
                    desired: Some(Value::Integer(0)),
                    requires: vec![],
                }],
                &mut adapter,
            )
            .unwrap();
        assert!(adapter.backend().existing_keys.contains(adv_subkey));
        engine.rollback_transaction(tx1, &[], &mut adapter).unwrap();
        assert!(
            !adapter.backend().existing_keys.contains(adv_subkey),
            "Empty AdvertisingInfo key created by apply must be removed on AbsentKey rollback"
        );

        // Case 2: AdvertisingInfo was AbsentKey, apply creates it, then an UNRELATED sibling value is added ->
        // rollback MUST delete ONLY Enabled and preserve the key + unrelated sibling value!
        let tx2 = engine
            .apply_transaction(
                "2".repeat(64),
                "S-1-5-21-1-2-3-1001".into(),
                None,
                make_rp(2),
                vec![Change {
                    id: adv_id.clone(),
                    desired: Some(Value::Integer(0)),
                    requires: vec![],
                }],
                &mut adapter,
            )
            .unwrap();
        adapter
            .backend_mut()
            .sibling_entries
            .entry(adv_subkey.into())
            .or_default()
            .insert("UnrelatedId".into());
        engine.rollback_transaction(tx2, &[], &mut adapter).unwrap();
        assert!(
            adapter.backend().existing_keys.contains(adv_subkey),
            "Key with unrelated sibling value MUST NOT be deleted!"
        );
        assert!(adapter.backend().sibling_entries[adv_subkey].contains("UnrelatedId"));
        assert!(!adapter
            .backend()
            .dwords
            .contains_key(&(adv_subkey.into(), "Enabled".into())));

        // Case 3: Pre-existing empty AdvertisingInfo key (AbsentValue) -> rollback MUST preserve the pre-existing key!
        adapter.backend_mut().sibling_entries.clear();
        assert!(adapter.backend().existing_keys.contains(adv_subkey));
        let tx3 = engine
            .apply_transaction(
                "3".repeat(64),
                "S-1-5-21-1-2-3-1001".into(),
                None,
                make_rp(3),
                vec![Change {
                    id: adv_id,
                    desired: Some(Value::Integer(0)),
                    requires: vec![],
                }],
                &mut adapter,
            )
            .unwrap();
        engine.rollback_transaction(tx3, &[], &mut adapter).unwrap();
        assert!(
            adapter.backend().existing_keys.contains(adv_subkey),
            "Pre-existing empty AdvertisingInfo key (AbsentValue) must be preserved on rollback"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn expanded_services_dynamic_discovery_startup_only_dependents_rdp_and_protected_guards() {
        let dir = std::env::temp_dir().join(format!(
            "pcdx_batch2_svc_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let key = SecretKey32::from_bytes([0x6Bu8; 32]);
        let mut engine = RecoveryEngine::create(&dir, &key).unwrap();
        let mut backend = MockRealTweakBackend::seeded();
        backend.services.insert(
            "BluetoothUserService_9a8b7c".into(),
            ServiceSnapshot {
                start_mode: ServiceStartMode::Manual,
                delayed_auto: false,
                runtime: ServiceRuntimeState::Running,
            },
        );
        backend.services.insert(
            "NVDisplay.ContainerLocalSystem".into(),
            ServiceSnapshot {
                start_mode: ServiceStartMode::Auto,
                delayed_auto: false,
                runtime: ServiceRuntimeState::Running,
            },
        );
        backend.services.insert(
            "bthserv".into(),
            ServiceSnapshot {
                start_mode: ServiceStartMode::Manual,
                delayed_auto: false,
                runtime: ServiceRuntimeState::Running,
            },
        );
        backend.services.insert(
            "TermService".into(),
            ServiceSnapshot {
                start_mode: ServiceStartMode::Manual,
                delayed_auto: false,
                runtime: ServiceRuntimeState::Running,
            },
        );
        backend
            .active_dependents
            .insert("bthserv".into(), vec!["BTAGService".into()]);
        backend.rdp_session = true;

        let mut adapter = WindowsRealTweaksAdapter::writable(backend);

        // 1. Windows Defender protection services remain strictly refused (zero Defender bypass code)
        for protected in ["svc.windefend", "svc.wdnissvc"] {
            assert!(!is_production_real_tweak(protected));
            assert!(is_windows_defender_tweak(protected));
            assert!(matches!(
                adapter.read(&ResourceId::new(protected).unwrap()),
                AdapterRead::Unsupported(_)
            ));
        }
        // Non-AV sensitive services are unlocked as high-risk reversible tweaks with explicit warning gate
        for sensitive in [
            "svc.bdesvc",
            "svc.uhssvc",
            "svc.netlogon",
            "svc.mskeyboardfilter",
            "svc.intel-r-platform-license-manager-service",
            "svc.codexsandboxservice-openai-codex",
        ] {
            assert!(is_production_real_tweak(sensitive));
            assert!(is_sensitive_security_tweak(sensitive));
            assert!(is_high_risk_warning_tweak(sensitive));
        }

        // 2. Active RDP session refuses disabling or stopping TermService
        assert!(adapter
            .apply(
                &ResourceId::new("svc.termservice").unwrap(),
                &Some(Value::Text(
                    ServiceSnapshot::DISABLED_STOPPED.to_snapshot_string()
                ))
            )
            .is_err());

        // 3. Stopping bthserv while BTAGService is running MUST fail closed without force-stopping!
        assert!(adapter
            .apply(
                &ResourceId::new("svc.bthserv").unwrap(),
                &Some(Value::Text(
                    ServiceSnapshot::DISABLED_STOPPED.to_snapshot_string()
                ))
            )
            .is_err());

        // 4. Startup-Only mode on bthserv (keeps runtime=Running!) SUCCEEDS even with active dependent,
        //    and dynamic BluetoothUserService_9a8b7c resolves without hardcoding _37f77 & rolls back cleanly!
        let startup_only_bth = ServiceSnapshot {
            start_mode: ServiceStartMode::Disabled,
            delayed_auto: false,
            runtime: ServiceRuntimeState::Running,
        };
        let dyn_disabled =
            ServiceSnapshot::DISABLED_STOPPED.with_instance("BluetoothUserService_9a8b7c");
        let rp = RestorePointVerification {
            previous_max_sequence: 0,
            sequence_number: 1,
            description: "PC Detective X V7 [PCDX-V7-B2]".into(),
            unique_marker: "PCDX-V7-B2".into(),
            created_at_utc: "2026-12-01T23:00:00Z".into(),
            verified: true,
        };
        let tx = engine
            .apply_transaction(
                "b".repeat(64),
                "S-1-5-21-1-2-3-1001".into(),
                None,
                rp,
                vec![
                    Change {
                        id: ResourceId::new("svc.bthserv").unwrap(),
                        desired: Some(Value::Text(startup_only_bth.to_snapshot_string())),
                        requires: vec![],
                    },
                    Change {
                        id: ResourceId::new("svc.bluetoothuserservice").unwrap(),
                        desired: Some(Value::Text(dyn_disabled)),
                        requires: vec![],
                    },
                    Change {
                        id: ResourceId::new("svc.nvdisplay-containerlocalsystem").unwrap(),
                        desired: Some(Value::Text(
                            ServiceSnapshot {
                                start_mode: ServiceStartMode::Manual,
                                delayed_auto: false,
                                runtime: ServiceRuntimeState::Running,
                            }
                            .to_snapshot_string(),
                        )),
                        requires: vec![],
                    },
                ],
                &mut adapter,
            )
            .unwrap();
        assert_eq!(
            adapter.backend().services["bthserv"].start_mode,
            ServiceStartMode::Disabled
        );
        assert_eq!(
            adapter.backend().services["bthserv"].runtime,
            ServiceRuntimeState::Running
        );
        assert_eq!(
            adapter.backend().services["BluetoothUserService_9a8b7c"],
            ServiceSnapshot::DISABLED_STOPPED
        );

        // Exact rollback restores every startup type, delayed flag, and running state!
        engine.rollback_transaction(tx, &[], &mut adapter).unwrap();
        assert_eq!(
            adapter.backend().services["bthserv"].start_mode,
            ServiceStartMode::Manual
        );
        assert_eq!(
            adapter.backend().services["BluetoothUserService_9a8b7c"].runtime,
            ServiceRuntimeState::Running
        );
        assert_eq!(
            adapter.backend().services["NVDisplay.ContainerLocalSystem"].start_mode,
            ServiceStartMode::Auto
        );

        // 5. Invalid/injected dynamic instance names are strictly rejected
        assert!(!is_valid_dynamic_service_instance(
            "BluetoothUserService_",
            "BluetoothUserService_37f77;calc"
        ));
        assert!(!is_valid_dynamic_service_instance(
            "BluetoothUserService_",
            "WinDefend"
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn expanded_scheduled_tasks_dynamic_brave_guid_exact_rollback_and_protected_refusal() {
        let dir = std::env::temp_dir().join(format!(
            "pcdx_batch3_task_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let key = SecretKey32::from_bytes([0x7Cu8; 32]);
        let mut engine = RecoveryEngine::create(&dir, &key).unwrap();
        let mut backend = MockRealTweakBackend::seeded();
        let brave_path =
            r"\BraveSoftwareUpdateTaskMachineCore{11112222-3333-4444-5555-666677778888}";
        let appraiser =
            r"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser";
        let winsat = r"\Microsoft\Windows\Maintenance\WinSAT";
        backend.tasks.insert(brave_path.into(), true);
        backend.tasks.insert(appraiser.into(), true);
        backend.tasks.insert(winsat.into(), false); // originally disabled -> verify exact false preserved!
        let mut adapter = WindowsRealTweaksAdapter::writable(backend);

        // Non-AV sensitive tasks are allowlisted under high-risk warning gate (full rollback coverage)
        for sensitive_task in [
            "task.license-validation",
            "task.performremediation",
            "task.policyconverter",
            "task.verifiedpublishercertstorecheck",
            "task.schedule-work",
            "task.runfullmemorydiagnostic",
        ] {
            assert!(is_production_real_tweak(sensitive_task));
            assert!(is_sensitive_security_tweak(sensitive_task));
            assert!(is_high_risk_warning_tweak(sensitive_task));
        }

        // Strict GUID validation rejects wildcards and non-GUID suffixes
        assert!(is_valid_dynamic_task_path(
            r"\BraveSoftwareUpdateTaskMachineCore",
            brave_path
        ));
        assert!(!is_valid_dynamic_task_path(
            r"\BraveSoftwareUpdateTaskMachineCore",
            r"\BraveSoftwareUpdateTaskMachineCore*"
        ));
        assert!(!is_valid_dynamic_task_path(
            r"\BraveSoftwareUpdateTaskMachineCore",
            r"\BraveSoftwareUpdateTaskMachineCore{not-a-guid}"
        ));

        let rp = RestorePointVerification {
            previous_max_sequence: 0,
            sequence_number: 1,
            description: "PC Detective X V7 [PCDX-V7-B3]".into(),
            unique_marker: "PCDX-V7-B3".into(),
            created_at_utc: "2026-12-01T23:05:00Z".into(),
            verified: true,
        };
        let tx = engine
            .apply_transaction(
                "c".repeat(64),
                "S-1-5-21-1-2-3-1001".into(),
                None,
                rp,
                vec![
                    Change {
                        id: ResourceId::new("task.machinecore").unwrap(),
                        desired: Some(Value::Text(format_dynamic_task_snapshot(brave_path, false))),
                        requires: vec![],
                    },
                    Change {
                        id: ResourceId::new("task.microsoft-compatibility-appraiser").unwrap(),
                        desired: Some(Value::Bool(false)),
                        requires: vec![],
                    },
                    Change {
                        id: ResourceId::new("task.winsat").unwrap(),
                        desired: Some(Value::Bool(true)),
                        requires: vec![],
                    },
                ],
                &mut adapter,
            )
            .unwrap();

        assert!(!adapter.backend().tasks[brave_path]);
        assert!(!adapter.backend().tasks[appraiser]);
        assert!(adapter.backend().tasks[winsat]);

        engine.rollback_transaction(tx, &[], &mut adapter).unwrap();
        assert!(adapter.backend().tasks[brave_path]);
        assert!(adapter.backend().tasks[appraiser]);
        assert!(
            !adapter.backend().tasks[winsat],
            "Originally disabled WinSAT task must be restored to disabled (false), NOT blindly enabled!"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hklm_registry_cpu_max_and_explicit_per_nic_tcp_apply_and_exact_rollback() {
        let dir = std::env::temp_dir().join(format!(
            "pcdx_batch4_reg_tcp_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let key = SecretKey32::from_bytes([0x8Du8; 32]);
        let mut engine = RecoveryEngine::create(&dir, &key).unwrap();
        let mut backend = MockRealTweakBackend::seeded();

        let sysprof = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile";
        let prio = r"SYSTEM\CurrentControlSet\Control\PriorityControl";
        let pref = r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters";
        let pt_key = r"SYSTEM\CurrentControlSet\Control\Power\PowerThrottling";
        let nic_guid = "{AABBCCDD-1122-3344-5566-778899AABBCC}";
        let nic_subkey =
            format!(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{nic_guid}");

        backend.hklm_keys.insert(sysprof.into());
        backend
            .hklm_dwords
            .insert((sysprof.into(), "NetworkThrottlingIndex".into()), Some(10));
        backend.hklm_keys.insert(prio.into());
        backend
            .hklm_dwords
            .insert((prio.into(), "Win32PrioritySeparation".into()), Some(2));
        backend.hklm_keys.insert(pref.into());
        backend
            .hklm_dwords
            .insert((pref.into(), "EnablePrefetcher".into()), Some(3));
        // PowerThrottling key intentionally absent (AbsentKey) -> must be removed on rollback!
        backend.hklm_keys.insert(nic_subkey.clone());

        let mut adapter = WindowsRealTweaksAdapter::writable(backend);

        // Unlocked HKLM policy keys are allowlisted under high-risk warning gate (full rollback)
        for pol in [
            "reg.allowgamedvr",
            "reg.allowtelemetry",
            "reg.excludewudriversinqualityupdate",
            "background.policy",
        ] {
            assert!(is_production_real_tweak(pol));
            assert!(is_sensitive_security_tweak(pol));
            assert!(is_high_risk_warning_tweak(pol));
        }

        // Non-existent interface GUID is rejected fail-closed (never creates bogus interface keys!)
        let missing_tcp = make_tcp_interface_resource_id(
            TCP_NODELAY_RESOURCE,
            "{99999999-9999-9999-9999-999999999999}",
        )
        .unwrap();
        assert!(matches!(
            adapter.read(&ResourceId::new(&missing_tcp).unwrap()),
            AdapterRead::Unsupported(_)
        ));
        assert!(adapter
            .apply(
                &ResourceId::new(&missing_tcp).unwrap(),
                &Some(Value::Integer(1))
            )
            .is_err());

        // Unsafe CPU cap (<50%) rejected fail-closed
        assert!(adapter
            .apply(
                &ResourceId::new(CPU_AC_MAXIMUM_RESOURCE).unwrap(),
                &Some(Value::Integer(10))
            )
            .is_err());

        let tcp_nodelay_id =
            make_tcp_interface_resource_id(TCP_NODELAY_RESOURCE, nic_guid).unwrap();
        let tcp_ack_id =
            make_tcp_interface_resource_id(TCP_ACK_FREQUENCY_RESOURCE, nic_guid).unwrap();

        let rp = RestorePointVerification {
            previous_max_sequence: 0,
            sequence_number: 1,
            description: "PC Detective X V7 [PCDX-V7-B4]".into(),
            unique_marker: "PCDX-V7-B4".into(),
            created_at_utc: "2026-12-01T23:10:00Z".into(),
            verified: true,
        };
        let tx = engine
            .apply_transaction(
                "d".repeat(64),
                "S-1-5-21-1-2-3-1001".into(),
                None,
                rp,
                vec![
                    Change {
                        id: ResourceId::new(REG_NETWORK_THROTTLING_RESOURCE).unwrap(),
                        desired: Some(Value::Integer(i64::from(u32::MAX))),
                        requires: vec![],
                    },
                    Change {
                        id: ResourceId::new(REG_POWER_THROTTLING_OFF_RESOURCE).unwrap(),
                        desired: Some(Value::Integer(1)),
                        requires: vec![],
                    },
                    Change {
                        id: ResourceId::new(REG_WIN32_PRIORITY_RESOURCE).unwrap(),
                        desired: Some(Value::Integer(38)),
                        requires: vec![],
                    },
                    Change {
                        id: ResourceId::new(REG_ENABLE_PREFETCHER_RESOURCE).unwrap(),
                        desired: Some(Value::Integer(0)),
                        requires: vec![],
                    },
                    Change {
                        id: ResourceId::new(CPU_AC_MAXIMUM_RESOURCE).unwrap(),
                        desired: Some(Value::Integer(99)),
                        requires: vec![],
                    },
                    Change {
                        id: ResourceId::new(&tcp_nodelay_id).unwrap(),
                        desired: Some(Value::Integer(1)),
                        requires: vec![],
                    },
                    Change {
                        id: ResourceId::new(&tcp_ack_id).unwrap(),
                        desired: Some(Value::Integer(1)),
                        requires: vec![],
                    },
                ],
                &mut adapter,
            )
            .unwrap();

        assert_eq!(
            adapter
                .backend()
                .hklm_dwords
                .get(&(sysprof.into(), "NetworkThrottlingIndex".into())),
            Some(&Some(u32::MAX))
        );
        assert!(adapter.backend().hklm_keys.contains(pt_key));
        assert_eq!(adapter.backend().cpu_ac_max, 99);
        assert_eq!(
            adapter
                .backend()
                .hklm_dwords
                .get(&(nic_subkey.clone(), "TCPNoDelay".into())),
            Some(&Some(1))
        );

        engine.rollback_transaction(tx, &[], &mut adapter).unwrap();
        assert_eq!(
            adapter
                .backend()
                .hklm_dwords
                .get(&(sysprof.into(), "NetworkThrottlingIndex".into())),
            Some(&Some(10))
        );
        assert!(
            !adapter.backend().hklm_keys.contains(pt_key),
            "Originally AbsentKey PowerThrottling must be cleanly removed on rollback"
        );
        assert_eq!(
            adapter
                .backend()
                .hklm_dwords
                .get(&(prio.into(), "Win32PrioritySeparation".into())),
            Some(&Some(2))
        );
        assert_eq!(
            adapter
                .backend()
                .hklm_dwords
                .get(&(pref.into(), "EnablePrefetcher".into())),
            Some(&Some(3))
        );
        assert_eq!(adapter.backend().cpu_ac_max, 100);
        assert!(!adapter
            .backend()
            .hklm_dwords
            .contains_key(&(nic_subkey.clone(), "TCPNoDelay".into())));
        assert!(!adapter
            .backend()
            .hklm_dwords
            .contains_key(&(nic_subkey, "TcpAckFrequency".into())));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn nic_advanced_properties_support_intel_realtek_validate_driver_values_and_rollback() {
        let dir = std::env::temp_dir().join(format!(
            "pcdx_batch5_nic_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let key = SecretKey32::from_bytes([0x9Eu8; 32]);
        let mut engine = RecoveryEngine::create(&dir, &key).unwrap();
        let mut backend = MockRealTweakBackend::seeded();

        let intel_guid = "{11111111-AAAA-BBBB-CCCC-222222222222}";
        let realtek_guid = "{33333333-DDDD-EEEE-FFFF-444444444444}";
        let hyperv_guid = "{55555555-6666-7777-8888-999999999999}";

        backend.nic_props.insert(
            (intel_guid.into(), "*EEE".into()),
            NicPropertyObservation {
                registry_keyword: "*EEE".into(),
                registry_value: "1".into(),
                display_value: "Enabled".into(),
                valid_registry_values: vec!["0".into(), "1".into()],
            },
        );
        backend.nic_props.insert(
            (intel_guid.into(), "*JumboPacket".into()),
            NicPropertyObservation {
                registry_keyword: "*JumboPacket".into(),
                registry_value: "1514".into(),
                display_value: "Disabled".into(),
                valid_registry_values: vec!["1514".into(), "4088".into(), "9014".into()],
            },
        );
        backend.nic_props.insert(
            (realtek_guid.into(), "EnableGreenEthernet".into()),
            NicPropertyObservation {
                registry_keyword: "EnableGreenEthernet".into(),
                registry_value: "1".into(),
                display_value: "Enabled".into(),
                valid_registry_values: vec!["0".into(), "1".into()],
            },
        );
        let mut adapter = WindowsRealTweaksAdapter::writable(backend);

        // Total verified production allowlist count is 163 (121 standard + 42 unlocked sensitive)!
        assert_eq!(PRODUCTION_REAL_TWEAK_IDS.len(), 163);
        assert_eq!(SENSITIVE_SECURITY_TWEAK_IDS.len(), 42);
        assert_eq!(WINDOWS_DEFENDER_TWEAK_IDS.len(), 2);
        assert_eq!(SAFE_TO_TURN_OFF_CURATED_SPECS.len(), 18);
        assert!(is_access_denied_error("ACCESS_DENIED: OpenServiceW failed"));
        assert!(is_access_denied_error("ERROR: Access is denied."));
        assert!(is_access_denied_error(
            "RegSetValueExW(HKLM DWORD) failed: 5"
        ));

        // Hyper-V synthetic NIC without Green Ethernet -> rejected cleanly
        let hv_green =
            make_nic_property_resource_id(NIC_GREEN_ETHERNET_RESOURCE, hyperv_guid).unwrap();
        assert!(matches!(
            adapter.read(&ResourceId::new(&hv_green).unwrap()),
            AdapterRead::Unsupported(_)
        ));

        // Invented Jumbo Packet value (65535 not in driver's ValidRegistryValues!) -> rejected fail-closed!
        let intel_jumbo =
            make_nic_property_resource_id(NIC_JUMBO_PACKET_RESOURCE, intel_guid).unwrap();
        assert!(adapter
            .apply(
                &ResourceId::new(&intel_jumbo).unwrap(),
                &Some(Value::Text(format_nic_property_snapshot(
                    "*JumboPacket",
                    "65535"
                )))
            )
            .is_err());

        // Apply valid Intel EEE + Jumbo Packet + Realtek Green Ethernet in ONE transaction, then rollback!
        let intel_eee = make_nic_property_resource_id(NIC_EEE_RESOURCE, intel_guid).unwrap();
        let rtk_green =
            make_nic_property_resource_id(NIC_GREEN_ETHERNET_RESOURCE, realtek_guid).unwrap();
        let rp = RestorePointVerification {
            previous_max_sequence: 0,
            sequence_number: 1,
            description: "PC Detective X V7 [PCDX-V7-B5]".into(),
            unique_marker: "PCDX-V7-B5".into(),
            created_at_utc: "2026-12-01T23:15:00Z".into(),
            verified: true,
        };
        let tx = engine
            .apply_transaction(
                "e".repeat(64),
                "S-1-5-21-1-2-3-1001".into(),
                None,
                rp,
                vec![
                    Change {
                        id: ResourceId::new(&intel_eee).unwrap(),
                        desired: Some(Value::Text(format_nic_property_snapshot("*EEE", "0"))),
                        requires: vec![],
                    },
                    Change {
                        id: ResourceId::new(&intel_jumbo).unwrap(),
                        desired: Some(Value::Text(format_nic_property_snapshot(
                            "*JumboPacket",
                            "4088",
                        ))),
                        requires: vec![],
                    },
                    Change {
                        id: ResourceId::new(&rtk_green).unwrap(),
                        desired: Some(Value::Text(format_nic_property_snapshot(
                            "EnableGreenEthernet",
                            "0",
                        ))),
                        requires: vec![],
                    },
                ],
                &mut adapter,
            )
            .unwrap();

        assert_eq!(
            adapter.backend().nic_props[&(intel_guid.into(), "*EEE".into())].registry_value,
            "0"
        );
        assert_eq!(
            adapter.backend().nic_props[&(intel_guid.into(), "*JumboPacket".into())].registry_value,
            "4088"
        );
        assert_eq!(
            adapter.backend().nic_props[&(realtek_guid.into(), "EnableGreenEthernet".into())]
                .registry_value,
            "0"
        );

        engine.rollback_transaction(tx, &[], &mut adapter).unwrap();
        assert_eq!(
            adapter.backend().nic_props[&(intel_guid.into(), "*EEE".into())].registry_value,
            "1"
        );
        assert_eq!(
            adapter.backend().nic_props[&(intel_guid.into(), "*JumboPacket".into())].registry_value,
            "1514"
        );
        assert_eq!(
            per_user_template_name("BluetoothUserService_3eec7"),
            Some("BluetoothUserService")
        );
        assert_eq!(
            per_user_template_name("WpnUserService_3eec7"),
            Some("WpnUserService")
        );
        assert_eq!(per_user_template_name("WdiServiceHost"), None);
        assert_eq!(per_user_template_name("BluetoothUserService_nothex!"), None);
        assert_eq!(
            adapter.backend().nic_props[&(realtek_guid.into(), "EnableGreenEthernet".into())]
                .registry_value,
            "1"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn all_25_new_safe_tweaks_round_trip_and_rollback_cleanly() {
        let dir = std::env::temp_dir().join(format!(
            "pcdx-new25-rt-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let key = SecretKey32::from_bytes([0x42u8; 32]);
        let mut engine = RecoveryEngine::create(&dir, &key).unwrap();
        let mut backend = MockRealTweakBackend::seeded();
        // Seed realistic initial desktop defaults for string / mouse accel / HKLM / HKCU keys.
        backend.mouse_accel = (6, 10, 1);
        backend
            .existing_keys
            .insert(r"Control Panel\Accessibility\StickyKeys".into());
        backend.strings.insert(
            (
                r"Control Panel\Accessibility\StickyKeys".into(),
                "Flags".into(),
            ),
            Some("510".into()),
        );
        backend
            .existing_keys
            .insert(r"Control Panel\Accessibility\Keyboard Response".into());
        backend.strings.insert(
            (
                r"Control Panel\Accessibility\Keyboard Response".into(),
                "Flags".into(),
            ),
            Some("126".into()),
        );
        backend
            .existing_keys
            .insert(r"Control Panel\Desktop".into());
        backend.strings.insert(
            (r"Control Panel\Desktop".into(), "MenuShowDelay".into()),
            Some("400".into()),
        );
        backend.hklm_keys.insert(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile".into(),
        );
        backend.hklm_dwords.insert(
            (
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile".into(),
                "SystemResponsiveness".into(),
            ),
            Some(20),
        );
        backend.hklm_keys.insert(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games"
                .into(),
        );
        backend.hklm_dwords.insert(
            (
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games"
                    .into(),
                "Priority".into(),
            ),
            Some(2),
        );

        let mut adapter = WindowsRealTweaksAdapter::writable(backend);

        let new_25_changes: Vec<(&str, Value)> = vec![
            (PRIVACY_START_SUGGESTIONS_RESOURCE, Value::Integer(0)),
            (PRIVACY_LOCKSCREEN_TIPS_RESOURCE, Value::Integer(0)),
            (PRIVACY_EXPLORER_ADS_RESOURCE, Value::Integer(0)),
            (PRIVACY_SETTINGS_SUGGESTIONS_RESOURCE, Value::Integer(0)),
            (PRIVACY_WELCOME_EXPERIENCE_RESOURCE, Value::Integer(0)),
            // Inverted boolean policy keys write 1 to disable clutter:
            (PRIVACY_BING_SEARCH_RESOURCE, Value::Integer(1)),
            (BACKGROUND_WIDGETS_RESOURCE, Value::Integer(0)),
            (PRIVACY_COPILOT_BUTTON_RESOURCE, Value::Integer(1)),
            (PRIVACY_TAILORED_EXPERIENCES_RESOURCE, Value::Integer(0)),
            (PRIVACY_APP_LAUNCH_TRACKING_RESOURCE, Value::Integer(0)),
            (PRIVACY_FEEDBACK_FREQUENCY_RESOURCE, Value::Integer(0)),
            (PRIVACY_CONSUMER_FEATURES_RESOURCE, Value::Integer(1)),
            (UPDATES_DELIVERY_OPT_RESOURCE, Value::Integer(0)),
            (BACKGROUND_UWP_APPS_RESOURCE, Value::Integer(1)),
            (GAMING_GAMEBAR_TIPS_RESOURCE, Value::Integer(0)),
            (
                GAMING_MOUSE_ACCEL_RESOURCE,
                Value::Text(format_mouse_accel_snapshot(0, 0, 0)),
            ),
            (GAMING_STICKY_KEYS_RESOURCE, Value::Text("506".into())),
            (GAMING_FILTER_KEYS_RESOURCE, Value::Text("122".into())),
            (GAMING_FULLSCREEN_OPT_RESOURCE, Value::Integer(2)),
            (GAMING_MMCSS_RESPONSIVENESS_RESOURCE, Value::Integer(10)),
            (GAMING_MMCSS_PRIORITY_RESOURCE, Value::Integer(6)),
            (VISUAL_TRANSPARENCY_RESOURCE, Value::Integer(0)),
            (VISUAL_AERO_SHAKE_RESOURCE, Value::Integer(1)),
            (VISUAL_MENU_DELAY_RESOURCE, Value::Text("20".into())),
            (VISUAL_SNAP_ASSIST_RESOURCE, Value::Integer(0)),
        ];
        assert_eq!(new_25_changes.len(), 25);

        let mut before_map = BTreeMap::new();
        for (id, _) in &new_25_changes {
            assert!(
                is_production_real_tweak(id),
                "{id} must be in PRODUCTION_REAL_TWEAK_IDS"
            );
            assert!(
                !is_sensitive_security_tweak(id),
                "{id} must NOT be marked sensitive security"
            );
            assert!(
                !is_windows_defender_tweak(id),
                "{id} must NOT touch Windows Defender"
            );
            let rid = ResourceId::new(id).unwrap();
            let observed = match adapter.read(&rid) {
                AdapterRead::Observed { value, .. } => value,
                other => panic!("expected Observed for {id}, got {other:?}"),
            };
            before_map.insert(*id, observed);
        }

        let rp = RestorePointVerification {
            previous_max_sequence: 0,
            sequence_number: 1,
            description: "PC Detective X [PCDX-NEW25]".into(),
            unique_marker: "PCDX-NEW25".into(),
            created_at_utc: "2026-12-12T00:00:00Z".into(),
            verified: true,
        };
        let changes: Vec<Change> = new_25_changes
            .iter()
            .map(|(id, desired)| Change {
                id: ResourceId::new(id).unwrap(),
                desired: Some(desired.clone()),
                requires: vec![],
            })
            .collect();

        let tx = engine
            .apply_transaction(
                "a".repeat(64),
                "S-1-5-21-1-2-3-1001".into(),
                None,
                rp,
                changes,
                &mut adapter,
            )
            .expect("all 25 new safe tweaks must apply in one transaction");

        // Verify inverted keys wrote `1` to disable, mouse accel became (0,0,0), and strings updated.
        assert_eq!(adapter.backend().mouse_accel, (0, 0, 0));
        assert_eq!(
            adapter.backend().dwords.get(&(
                r"Software\Policies\Microsoft\Windows\Explorer".into(),
                "DisableSearchBoxSuggestions".into(),
            )),
            Some(&Some(1)),
            "privacy.bing-search=false must write inverted DWORD 1"
        );
        assert_eq!(
            adapter.backend().dwords.get(&(
                r"Software\Policies\Microsoft\Windows\WindowsCopilot".into(),
                "TurnOffWindowsCopilot".into(),
            )),
            Some(&Some(1)),
            "privacy.copilot-button=false must write inverted DWORD 1"
        );
        assert_eq!(
            adapter.backend().hklm_dwords.get(&(
                r"SOFTWARE\Policies\Microsoft\Windows\CloudContent".into(),
                "DisableWindowsConsumerFeatures".into(),
            )),
            Some(&Some(1)),
            "privacy.consumer-features=false must write inverted HKLM DWORD 1"
        );
        assert_eq!(
            adapter
                .backend()
                .strings
                .get(&(r"Control Panel\Desktop".into(), "MenuShowDelay".into())),
            Some(&Some("20".into()))
        );

        // Full rollback must restore EVERY single one of the 25 resources byte-for-byte!
        engine
            .rollback_transaction(tx, &[], &mut adapter)
            .expect("rollback of all 25 new tweaks must succeed cleanly");

        assert_eq!(
            adapter.backend().mouse_accel,
            (6, 10, 1),
            "mouse acceleration thresholds (6,10,1) must be restored exactly"
        );
        for (id, expected_before) in &before_map {
            let rid = ResourceId::new(id).unwrap();
            let after_rollback = match adapter.read(&rid) {
                AdapterRead::Observed { value, .. } => value,
                other => panic!("expected Observed after rollback for {id}, got {other:?}"),
            };
            assert_eq!(
                &after_rollback, expected_before,
                "rollback mismatch for {id}: expected {expected_before:?}, got {after_rollback:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn safe_to_turn_off_curated_specs_invariants_hold() {
        assert_eq!(SAFE_TO_TURN_OFF_CURATED_SPECS.len(), 18);
        let mut seen = BTreeSet::new();
        for &(id, target) in SAFE_TO_TURN_OFF_CURATED_SPECS {
            assert!(
                seen.insert(id),
                "duplicate curated Safe-to-Turn-Off id: {id}"
            );
            assert!(
                is_production_real_tweak(id),
                "curated Safe-to-Turn-Off id {id} must be production-supported"
            );
            assert!(
                !is_sensitive_security_tweak(id),
                "curated Safe-to-Turn-Off id {id} must NOT be sensitive security"
            );
            assert!(
                !is_windows_defender_tweak(id),
                "curated Safe-to-Turn-Off id {id} must NOT be Windows Defender"
            );
            assert!(
                !target.is_empty(),
                "curated target for {id} must be non-empty"
            );
            assert!(is_safe_to_turn_off_curated(id));
        }
    }

    #[test]
    fn fault_injection_unicode_dynamic_ids_and_invalid_snapshots_never_panic() {
        // Multi-byte UTF-8 inputs must never panic on byte-boundary slicing!
        for bad_svc in [
            "",
            "عربي_1234",
            "BluetoothUserService_عربي",
            "🔥_abcd",
            "BluetoothUserService_",
            "BluetoothUserService_xyz!",
        ] {
            assert!(
                !is_valid_dynamic_service_instance("BluetoothUserService_", bad_svc),
                "invalid service ID must fail closed: {bad_svc}"
            );
        }
        for bad_task in [
            "",
            "عربي",
            "\\Microsoft\\Windows\\البيانات\\123",
            "\\Microsoft\\Windows\\🔥",
        ] {
            assert!(
                !is_valid_dynamic_task_path(
                    r"\Microsoft\Windows\Application Experience\",
                    bad_task
                ),
                "invalid task ID must fail closed: {bad_task}"
            );
        }

        // Invalid mouse acceleration & registry snapshots must fail closed.
        assert!(parse_mouse_accel_snapshot("").is_none());
        assert!(parse_mouse_accel_snapshot("6,10").is_none());
        assert!(parse_mouse_accel_snapshot("t1=6;t2=10;accel=99").is_none());
        assert!(parse_mouse_accel_snapshot("t1=NaN;t2=10;accel=1").is_none());
        assert_eq!(
            parse_mouse_accel_snapshot("t1=6;t2=10;accel=1"),
            Some((6, 10, 1))
        );

        let mut adapter = WindowsRealTweaksAdapter::writable(MockRealTweakBackend::seeded());
        assert!(adapter
            .apply(
                &ResourceId::new(GAMING_MOUSE_ACCEL_RESOURCE).unwrap(),
                &Some(Value::Text("garbage".into())),
            )
            .is_err());
        assert!(adapter
            .apply(
                &ResourceId::new(VISUAL_MENU_DELAY_RESOURCE).unwrap(),
                &Some(Value::Text("notanumber".into())),
            )
            .is_err());
        assert!(adapter
            .apply(
                &ResourceId::new(UPDATES_DELIVERY_OPT_RESOURCE).unwrap(),
                &Some(Value::Integer(999)),
            )
            .is_err());
    }
}
