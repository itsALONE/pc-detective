//! PC DETECTIVE X V7.0 (Phase 4A) — Bilingual Optimizer, Tweak Detective, Dry Run & Recovery GUI.
//!
//! Safety & architecture invariants:
//! - Reuses `pcdx_optimizer` and `pcdx_recovery` directly (zero duplicated business logic).
//! - Real Windows modifications, UAC elevations, restore point creation, and privileged worker
//!   execution remain STRICTLY DISABLED on the host until disposable Windows 10/11 VM acceptance
//!   (`VM-01..VM-14`) is completed.
//! - Zero permanent background threads and zero continuous polling when Optimizer/Recovery is closed;
//!   read-only scans run on demand in a single-shot worker thread that exits immediately on completion.
//! - Supports Arabic RTL and English LTR across 1280x800 and 2560x1440 viewports.

use crate::collectors::TelemetryFrame;
use crate::settings::{Language, UiViewMode};
use crate::storage::game_sessions::GameSessionStore;
use crate::ui::i18n::tr_logical;
use crate::ui::rtl;
use crate::ui::screens_optimizer_benchmark::{render_benchmark_subview, OptimizerBenchmarkUiState};
use crate::ui::screens_optimizer_health::{render_health_check_subview, OptimizerHealthUiState};
use crate::ui::screens_optimizer_profiles::{render_profiles_subview, OptimizerProfilesUiState};
use crate::ui::theme::{
    card_frame, responsive_cols, subcard_frame, ButtonVariant, Palette, SeverityTone,
};
use crate::windows::{
    network::{NetworkTelemetrySample, PingTestResult},
    HardwareInventory, WindowsSystemEvent,
};
use crossbeam_channel::Receiver;
use egui::{Color32, TextEdit, Ui};
use pcdx_optimizer::adapters::power_scheme::{self, PowerSchemes};
use pcdx_optimizer::adapters::{
    capture_preferences::{self, CaptureValue},
    feedback_tasks, has_executable_adapter, has_production_adapter,
    nic_simulation::{self, NicPropertyModel},
    optional_feature::{self, OptionalFeatureModel},
    service_simulation::{self, ServiceModel},
    user_preferences::{self, UserPreferenceModel},
    PRODUCTION_REAL_TWEAK_ALLOWLIST,
};
use pcdx_optimizer::{
    cards,
    catalog::{catalog, Catalog, Category, Class, Definition},
    detective::{investigate, DetectiveReport, FindingKind},
    hardware::{detect, HardwareProfile},
    preview,
    scan::{inspect, Observation, Scan, Status},
    ExecutionReadiness, Filter, Preview, Selection,
};
use pcdx_recovery::{
    crypto::SecretKey32,
    engine::{AdapterRead, RecoveryEngine, ResourceAdapter},
    real_adapters::{
        absent_registry_defaults_to_on, format_guid_braced, is_any_production_service,
        is_binary_registry_tweak, is_hardware_validation_required, is_high_risk_warning_tweak,
        is_safe_to_turn_off_curated, is_sensitive_security_tweak, is_windows_defender_tweak,
        is_xbox_service_tweak, make_nic_property_resource_id, make_tcp_interface_resource_id,
        nic_property_spec, normalize_guid_compact, parse_nic_property_resource,
        parse_tcp_interface_resource, BACKGROUND_POLICY_RESOURCE, CPU_AC_MAXIMUM_RESOURCE,
        GAMING_FILTER_KEYS_RESOURCE, GAMING_FULLSCREEN_OPT_RESOURCE,
        GAMING_MMCSS_PRIORITY_RESOURCE, GAMING_MMCSS_RESPONSIVENESS_RESOURCE,
        GAMING_MOUSE_ACCEL_RESOURCE, GAMING_STICKY_KEYS_RESOURCE, REG_ALLOW_GAMEDVR_RESOURCE,
        REG_ALLOW_TELEMETRY_RESOURCE, REG_ENABLE_PREFETCHER_RESOURCE,
        REG_EXCLUDE_WU_DRIVERS_RESOURCE, REG_NETWORK_THROTTLING_RESOURCE,
        REG_POWER_THROTTLING_OFF_RESOURCE, REG_WIN32_PRIORITY_RESOURCE,
        SAFE_TO_TURN_OFF_CURATED_SPECS, TCP_ACK_FREQUENCY_RESOURCE, TCP_NODELAY_RESOURCE,
        UPDATES_DELIVERY_OPT_RESOURCE, VISUAL_MENU_DELAY_RESOURCE,
    },
    restore_point::{
        RestorePointBackend, RestorePointVerification, SystemProtectionInfo,
        SystemRestoreAvailability, WindowsRestorePointBackend,
    },
    ResourceId, TransactionState, Value,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

#[path = "optimizer_tweak_meta.rs"]
mod optimizer_tweak_meta;
pub use optimizer_tweak_meta::{
    everyday_tweak_guidance, service_startup_modes_guide, EverydayTweakGuidance,
};
#[path = "recovery_controls.rs"]
mod recovery_controls;
pub use recovery_controls::{format_uac_launch_error, ApplyOutcomeSummary, RecoveryUiState};

/// Read-only live diagnostic references passed from `PcDetectiveApp` to Optimizer sub-views
/// (zero per-frame cloning, zero writes).
#[derive(Default)]
pub struct OptimizerHostContext<'a> {
    pub session_store: Option<&'a GameSessionStore>,
    pub latest_frame: Option<&'a TelemetryFrame>,
    pub recent_frames: Option<&'a std::collections::VecDeque<TelemetryFrame>>,
    pub events: &'a [WindowsSystemEvent],
    pub inventory: Option<&'a HardwareInventory>,
    pub latest_network: Option<&'a NetworkTelemetrySample>,
    pub last_ping: Option<&'a PingTestResult>,
    pub view_mode: UiViewMode,
    /// When `true`, `PcDetectiveApp` pins `render_optimizer_apply_bar` in `TopBottomPanel::bottom`.
    pub apply_bar_pinned_externally: bool,
}

/// Computes responsive multi-column tweak card count from actual `ui.available_width()`.
/// - Narrow (`< 880 px`, e.g. `1024x768` with sidebar) -> 1 column
/// - Desktop (`880..1760 px`, e.g. `1366x768` and `1920x1080`) -> 2 columns
/// - Wide (`>= 1760 px`, e.g. `2560x1440` and `3840x2160`) -> 3 columns
pub fn optimizer_grid_columns(available_width: f32) -> usize {
    if available_width >= 1760.0 {
        3
    } else if available_width >= 880.0 {
        2
    } else {
        1
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum OptimizerSubView {
    #[default]
    Tweaks,
    Profiles,
    Benchmark,
    HealthCheck,
    Hardware,
    Detective,
    Review,
}

impl OptimizerSubView {
    pub const ALL: [OptimizerSubView; 7] = [
        OptimizerSubView::Tweaks,
        OptimizerSubView::Profiles,
        OptimizerSubView::Benchmark,
        OptimizerSubView::HealthCheck,
        OptimizerSubView::Hardware,
        OptimizerSubView::Detective,
        OptimizerSubView::Review,
    ];

    pub const PRIMARY: [OptimizerSubView; 4] = [
        OptimizerSubView::Tweaks,
        OptimizerSubView::Profiles,
        OptimizerSubView::Benchmark,
        OptimizerSubView::HealthCheck,
    ];

    pub const ADVANCED_TOOLS: [OptimizerSubView; 3] = [
        OptimizerSubView::Hardware,
        OptimizerSubView::Detective,
        OptimizerSubView::Review,
    ];

    pub fn visible_in(self, mode: UiViewMode) -> bool {
        mode.is_advanced() || !matches!(self, Self::Detective | Self::Review)
    }

    pub const fn label_logical(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::Tweaks, Language::English) => "Tweaks",
            (Self::Tweaks, Language::Arabic) => "التحسينات",
            (Self::Profiles, Language::English) => "Gaming Profiles",
            (Self::Profiles, Language::Arabic) => "ملفات الألعاب",
            (Self::Benchmark, Language::English) => "Before & After",
            (Self::Benchmark, Language::Arabic) => "قبل وبعد الأداء",
            (Self::HealthCheck, Language::English) => "Health Check",
            (Self::HealthCheck, Language::Arabic) => "فحص السلامة",
            (Self::Hardware, Language::English) => "Hardware",
            (Self::Hardware, Language::Arabic) => "العتاد",
            (Self::Detective, Language::English) => "System Configuration Audit",
            (Self::Detective, Language::Arabic) => "تدقيق إعدادات النظام",
            (Self::Review, Language::English) => "Dry Run & Review",
            (Self::Review, Language::Arabic) => "المعاينة والمراجعة",
        }
    }

    pub fn from_arg(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "tweaks" | "catalog" | "all" => Some(Self::Tweaks),
            "profiles" | "profile" | "gaming-profiles" | "export-import" => Some(Self::Profiles),
            "benchmark" | "bench" | "before-after" | "compare" => Some(Self::Benchmark),
            "health" | "health-check" | "healthcheck" => Some(Self::HealthCheck),
            "hardware" | "hw" => Some(Self::Hardware),
            "detective" | "tweak-detective" | "configuration-audit" => Some(Self::Detective),
            "review" | "dryrun" | "dry-run" | "preview" => Some(Self::Review),
            _ => None,
        }
    }
}

pub const ALL_CATEGORIES: [Category; 15] = [
    Category::Visual,
    Category::Gaming,
    Category::Power,
    Category::Services,
    Category::Tasks,
    Category::Network,
    Category::CPU,
    Category::GPU,
    Category::Memory,
    Category::Storage,
    Category::Startup,
    Category::Background,
    Category::Privacy,
    Category::Updates,
    Category::Features,
];

pub fn category_label_logical(cat: Category, lang: Language) -> &'static str {
    match (cat, lang) {
        (Category::Services, Language::English) => "Services",
        (Category::Services, Language::Arabic) => "الخدمات",
        (Category::Tasks, Language::English) => "Scheduled Tasks",
        (Category::Tasks, Language::Arabic) => "المهام المجدولة",
        (Category::Network, Language::English) => "Network",
        (Category::Network, Language::Arabic) => "الشبكة",
        (Category::Power, Language::English) => "Power",
        (Category::Power, Language::Arabic) => "الطاقة",
        (Category::CPU, Language::English) => "CPU",
        (Category::CPU, Language::Arabic) => "المعالج",
        (Category::Storage, Language::English) => "Storage",
        (Category::Storage, Language::Arabic) => "التخزين",
        (Category::Gaming, Language::English) => "Gaming",
        (Category::Gaming, Language::Arabic) => "الألعاب",
        (Category::Privacy, Language::English) => "Privacy",
        (Category::Privacy, Language::Arabic) => "الخصوصية",
        (Category::Updates, Language::English) => "Updates",
        (Category::Updates, Language::Arabic) => "التحديثات",
        (Category::Startup, Language::English) => "Startup",
        (Category::Startup, Language::Arabic) => "بدء التشغيل",
        (Category::Background, Language::English) => "Background",
        (Category::Background, Language::Arabic) => "الخلفية",
        (Category::GPU, Language::English) => "GPU",
        (Category::GPU, Language::Arabic) => "الرسوميات",
        (Category::Memory, Language::English) => "Memory",
        (Category::Memory, Language::Arabic) => "الذاكرة",
        (Category::Features, Language::English) => "Windows Features",
        (Category::Features, Language::Arabic) => "ميزات ويندوز",
        (Category::Visual, Language::English) => "Visual",
        (Category::Visual, Language::Arabic) => "المؤثرات البصرية",
    }
}

/// Curated top high-impact, 100% safe & reversible tweaks for Simple View's `Biggest Impact` tab.
/// Ordered logically in adjacent pairs so related cards sit side-by-side (Power/CPU → MMCSS →
/// Core Gaming & Capture → Background → Mouse & Keyboard Input → Visual Snappiness).
/// Never includes High-Risk security/policy tweaks or Defender settings.
pub const BIGGEST_IMPACT_TWEAK_SPECS: &[(&str, &str)] = &[
    // Power & CPU scheduling
    ("power.performance", "1"),
    ("reg.powerthrottlingoff", "1"),
    ("gaming.mmcss-priority", "6"),
    ("gaming.mmcss-responsiveness", "10"),
    // Core gaming & capture
    ("gaming.mode", "1"),
    ("reg.gamedvr-enabled", "0"),
    ("reg.appcaptureenabled", "0"),
    ("background.uwp-apps", "0"),
    // Gaming input (Mouse + Sticky/Filter Keys together)
    ("gaming.mouse-acceleration", "0"),
    ("gaming.sticky-keys", "0"),
    ("gaming.filter-keys", "0"),
    // Visual snappiness
    ("visual.animation", "0"),
    ("visual.transparency", "0"),
    ("visual.menu-delay", "20"),
];

pub fn is_biggest_impact_curated(id: &str) -> bool {
    BIGGEST_IMPACT_TWEAK_SPECS.iter().any(|&(k, _)| k == id)
}

/// Clean, consumer-friendly safety tier badge rendered on every tweak card in Simple View
/// (`Safe` green / `Caution` amber / `Advanced` red) so users see all tweaks transparently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TweakSafetyTier {
    Safe,
    Caution,
    Advanced,
}

impl TweakSafetyTier {
    pub fn for_definition(def: &Definition) -> Self {
        let id = def.id.as_str();
        if is_high_risk_tweak_hidden_in_simple_view(def) {
            Self::Advanced
        } else if is_higher_impact_service(id)
            || is_hardware_validation_required(id)
            || is_any_production_service(id)
            || matches!(
                id,
                REG_WIN32_PRIORITY_RESOURCE
                    | REG_NETWORK_THROTTLING_RESOURCE
                    | REG_ENABLE_PREFETCHER_RESOURCE
                    | CPU_AC_MAXIMUM_RESOURCE
                    | "features.xps"
            )
            || (def.category == Category::Tasks && !is_safe_to_turn_off_curated(id))
        {
            Self::Caution
        } else {
            Self::Safe
        }
    }

    pub const fn badge_logical(self, lang: Language) -> (&'static str, SeverityTone) {
        match (self, lang) {
            (Self::Safe, Language::English) => ("Safe", SeverityTone::Ok),
            (Self::Safe, Language::Arabic) => ("آمن", SeverityTone::Ok),
            (Self::Caution, Language::English) => ("Caution", SeverityTone::Warn),
            (Self::Caution, Language::Arabic) => ("حذر", SeverityTone::Warn),
            (Self::Advanced, Language::English) => ("Advanced", SeverityTone::Critical),
            (Self::Advanced, Language::Arabic) => ("متقدم", SeverityTone::Critical),
        }
    }
}

/// Clean, grouped hardware & system categories shown in a dedicated tidy bar in Simple View
/// so CPU, GPU, Gaming, Memory/Storage, Network, Privacy, Windows, and Services are 1 click away.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SimpleCategoryFilter {
    #[default]
    All,
    Gaming,
    CpuPower,
    GpuNvidia,
    MemoryStorage,
    Network,
    PrivacyClutter,
    WindowsBackground,
    ServicesSystem,
}

impl SimpleCategoryFilter {
    pub const ALL: [Self; 9] = [
        Self::All,
        Self::Gaming,
        Self::CpuPower,
        Self::GpuNvidia,
        Self::MemoryStorage,
        Self::Network,
        Self::PrivacyClutter,
        Self::WindowsBackground,
        Self::ServicesSystem,
    ];

    pub const fn label_logical(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::All, Language::English) => "All Categories",
            (Self::All, Language::Arabic) => "كل الفئات",
            (Self::Gaming, Language::English) => "Gaming",
            (Self::Gaming, Language::Arabic) => "الألعاب",
            (Self::CpuPower, Language::English) => "CPU & Power",
            (Self::CpuPower, Language::Arabic) => "المعالج والطاقة",
            (Self::GpuNvidia, Language::English) => "GPU & NVIDIA",
            (Self::GpuNvidia, Language::Arabic) => "كرت الشاشة و NVIDIA",
            (Self::MemoryStorage, Language::English) => "Memory & Storage",
            (Self::MemoryStorage, Language::Arabic) => "الذاكرة والتخزين",
            (Self::Network, Language::English) => "Network",
            (Self::Network, Language::Arabic) => "الشبكة",
            (Self::PrivacyClutter, Language::English) => "Privacy & Clutter",
            (Self::PrivacyClutter, Language::Arabic) => "الخصوصية والإعلانات",
            (Self::WindowsBackground, Language::English) => "Windows & Background",
            (Self::WindowsBackground, Language::Arabic) => "ويندوز والخلفية",
            (Self::ServicesSystem, Language::English) => "Services & System",
            (Self::ServicesSystem, Language::Arabic) => "الخدمات والنظام",
        }
    }

    pub fn from_arg(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "all" | "all-categories" => Some(Self::All),
            "gaming" => Some(Self::Gaming),
            "cpu" | "power" | "cpu-power" => Some(Self::CpuPower),
            "gpu" | "nvidia" | "gpu-nvidia" => Some(Self::GpuNvidia),
            "memory" | "storage" | "memory-storage" => Some(Self::MemoryStorage),
            "network" => Some(Self::Network),
            "privacy" | "clutter" | "privacy-clutter" => Some(Self::PrivacyClutter),
            "windows" | "background" | "windows-background" => Some(Self::WindowsBackground),
            "services" | "system" | "services-system" => Some(Self::ServicesSystem),
            _ => None,
        }
    }

    pub fn matches_definition(self, def: &Definition) -> bool {
        let id = def.id.as_str();
        match self {
            Self::All => true,
            Self::Gaming => {
                def.category == Category::Gaming
                    || matches!(
                        id,
                        "svc.xblauthmanager"
                            | "svc.xblgamesave"
                            | "svc.xboxgipsvc"
                            | "svc.xboxnetapisvc"
                    )
            }
            Self::CpuPower => {
                matches!(def.category, Category::CPU | Category::Power)
                    || matches!(
                        id,
                        GAMING_MMCSS_PRIORITY_RESOURCE
                            | GAMING_MMCSS_RESPONSIVENESS_RESOURCE
                            | "task.analyzesystem"
                    )
            }
            Self::GpuNvidia => {
                def.category == Category::GPU
                    || matches!(
                        id,
                        "svc.nvdisplay-containerlocalsystem"
                            | GAMING_FULLSCREEN_OPT_RESOURCE
                            | REG_EXCLUDE_WU_DRIVERS_RESOURCE
                            | "visual.transparency"
                            | "visual.animation"
                    )
            }
            Self::MemoryStorage => {
                matches!(def.category, Category::Memory | Category::Storage)
                    || matches!(
                        id,
                        "svc.sysmain"
                            | "svc.pcasvc"
                            | "svc.wsearch"
                            | "svc.cscservice"
                            | "svc.trkwks"
                            | "svc.bdesvc"
                            | "task.hybriddrivecacheprepopulate"
                            | "task.hybriddrivecacherebalance"
                            | "task.background-synchronization"
                            | "task.logon-synchronization"
                            | "task.storage-tiers-optimization"
                            | "task.runfullmemorydiagnostic"
                            | "task.proxy"
                            | "task.microsoft-windows-diskdiagnosticdatacollector"
                            | "task.microsoft-windows-diskdiagnosticresolver"
                    )
            }
            Self::Network => {
                def.category == Category::Network
                    || id == UPDATES_DELIVERY_OPT_RESOURCE
                    || matches!(
                        id,
                        "svc.wlansvc"
                            | "svc.wwansvc"
                            | "svc.dusmsvc"
                            | "svc.ssdpsrv"
                            | "svc.nettcpportsharing"
                            | "svc.lanmanserver"
                            | "svc.rasman"
                            | "svc.remoteaccess"
                            | "svc.tapisrv"
                    )
            }
            Self::PrivacyClutter => {
                def.category == Category::Privacy
                    || is_safe_to_turn_off_curated(id)
                    || matches!(
                        id,
                        "svc.diagtrack"
                            | "svc.dmwappushservice"
                            | "svc.wersvc"
                            | "task.dmclient"
                            | "task.dmclientonscenariodownload"
                            | "task.consolidator"
                            | "task.usbceip"
                            | "task.sqm-tasks"
                            | "task.queuereporting"
                            | "task.microsoft-compatibility-appraiser"
                            | "task.marebackup"
                            | "task.programdataupdater"
                    )
            }
            Self::WindowsBackground => {
                matches!(
                    def.category,
                    Category::Visual
                        | Category::Background
                        | Category::Startup
                        | Category::Updates
                        | Category::Features
                ) || matches!(
                    id,
                    "svc.wpnuserservice"
                        | "svc.mapsbroker"
                        | "svc.wmpnetworksvc"
                        | "svc.retaildemo"
                        | "svc.uhssvc"
                        | "task.startupapptask"
                        | "task.pre-staged-app-cleanup"
                        | "task.uninstallation"
                        | "task.machinecore"
                        | "task.machineua"
                        | "task.mapstoasttask"
                        | "task.mapsupdatetask"
                        | "task.hiveuploadtask"
                        | "task.property-definition-sync"
                        | "task.winsat"
                        | "task.wakeupandcontinueupdates"
                        | "task.wakeupandscanforupdates"
                        | "task.runupdatenotificationmgr"
                        | "task.reboot-ac"
                        | "task.reboot-battery"
                        | "task.schedule-maintenance-work"
                        | "task.schedule-wake-to-work"
                        | "task.schedule-work"
                        | "task.performremediation"
                )
            }
            Self::ServicesSystem => {
                matches!(def.category, Category::Services | Category::Tasks)
            }
        }
    }
}

/// Deterministic logical sort key so related tweaks always stay grouped side-by-side
/// (Power/CPU + MMCSS → Core Gaming & Capture → GPU & Display/Visual → Mouse/Sticky/Filter Keys
/// → Privacy & Ads → Background & Updates → Memory & Storage → Network → Services → Tasks)
/// instead of being scrambled alphabetically by raw internal ID.
pub(crate) fn tweak_logical_sort_key(def: &Definition) -> (u8, u16, &str) {
    let id = def.id.as_str();
    let tier = if has_production_adapter(id) {
        0u8
    } else if is_simulation_rehearsal_supported(id) {
        1u8
    } else if def.class == Class::Informational {
        2u8
    } else {
        3u8
    };

    let rank: u16 = match id {
        // 1. Power & CPU scheduling (immediately beside Unified Power Plan)
        "power.performance" => 10,
        "power.balanced" => 11,
        REG_POWER_THROTTLING_OFF_RESOURCE => 12,
        CPU_AC_MAXIMUM_RESOURCE => 13,
        REG_WIN32_PRIORITY_RESOURCE => 14,
        GAMING_MMCSS_PRIORITY_RESOURCE => 15,
        GAMING_MMCSS_RESPONSIVENESS_RESOURCE => 16,
        "task.analyzesystem" => 17,

        // 2. Core Gaming & Capture
        "gaming.mode" => 20,
        "reg.gamedvr-enabled" => 21,
        "reg.appcaptureenabled" => 22,
        "gaming.gamebar-tips" => 23,
        REG_ALLOW_GAMEDVR_RESOURCE => 24,

        // 3. GPU, Display & Visual Snappiness
        "svc.nvdisplay-containerlocalsystem" => 30,
        GAMING_FULLSCREEN_OPT_RESOURCE => 31,
        REG_EXCLUDE_WU_DRIVERS_RESOURCE => 32,
        "visual.animation" => 33,
        "visual.transparency" => 34,
        VISUAL_MENU_DELAY_RESOURCE => 35,
        "visual.aero-shake" => 36,
        "visual.snap-assist-flyout" => 37,
        "gpu.preference" => 38,

        // 4. Gaming Input (Mouse Acceleration + Sticky Keys + Filter Keys together!)
        GAMING_MOUSE_ACCEL_RESOURCE => 40,
        GAMING_STICKY_KEYS_RESOURCE => 41,
        GAMING_FILTER_KEYS_RESOURCE => 42,

        // 5. Privacy, Ads & Windows Clutter (grouped cleanly together)
        "privacy.advertising" => 50,
        "privacy.start-suggestions" => 51,
        "privacy.lockscreen-tips" => 52,
        "privacy.explorer-ads" => 53,
        "privacy.settings-suggestions" => 54,
        "privacy.welcome-experience" => 55,
        "privacy.bing-search" => 56,
        "background.widgets" => 57,
        "privacy.copilot-button" => 58,
        "privacy.consumer-features" => 59,
        "privacy.tailored-experiences" => 60,
        "privacy.app-launch-tracking" => 61,
        "privacy.feedback-frequency" => 62,
        REG_ALLOW_TELEMETRY_RESOURCE => 63,

        // 6. Background Apps, Updates & Startup
        "background.uwp-apps" => 70,
        BACKGROUND_POLICY_RESOURCE => 71,
        UPDATES_DELIVERY_OPT_RESOURCE => 72,
        "startup.pcdx" => 73,

        // 7. Memory & Storage
        REG_ENABLE_PREFETCHER_RESOURCE => 80,
        "svc.sysmain" => 81,
        "svc.wsearch" => 82,
        "svc.pcasvc" => 83,
        "svc.cscservice" => 84,
        "svc.trkwks" => 85,
        "memory.pagefile" => 86,
        "storage.trim" => 87,

        // 8. Network & Latency (TCP + NIC driver properties grouped cleanly together)
        REG_NETWORK_THROTTLING_RESOURCE => 90,
        TCP_NODELAY_RESOURCE => 91,
        TCP_ACK_FREQUENCY_RESOURCE => 92,
        _ if id.starts_with("nic.") => 93,
        "network.rss" => 94,

        // 9. Windows Features
        "features.xps" => 100,

        // 10. Windows Services grouped by role (Telemetry -> Xbox -> Bluetooth -> Network/Remote -> Misc -> Sensitive)
        "svc.diagtrack" | "svc.dmwappushservice" | "svc.wersvc" => 110,
        "svc.xblauthmanager" | "svc.xblgamesave" | "svc.xboxgipsvc" | "svc.xboxnetapisvc" => 115,
        "svc.bthserv" | "svc.btagservice" | "svc.bthavctpsvc" | "svc.bluetoothuserservice" => 120,
        "svc.wlansvc"
        | "svc.wwansvc"
        | "svc.dusmsvc"
        | "svc.ssdpsrv"
        | "svc.nettcpportsharing"
        | "svc.lanmanserver"
        | "svc.rasman"
        | "svc.remoteaccess"
        | "svc.tapisrv" => 125,
        "svc.termservice" | "svc.sessionenv" | "svc.umrdpservice" | "svc.remoteregistry"
        | "svc.ssh-agent" => 130,
        _ if def.category == Category::Services && !is_sensitive_security_tweak(id) => 140,
        _ if def.category == Category::Services => 150,

        // 11. Scheduled Tasks (curated safe telemetry tasks first, then general, then sensitive)
        "task.dmclient" | "task.consolidator" | "task.queuereporting" => 160,
        "task.dmclientonscenariodownload"
        | "task.usbceip"
        | "task.sqm-tasks"
        | "task.microsoft-compatibility-appraiser"
        | "task.marebackup"
        | "task.programdataupdater" => 165,
        _ if def.category == Category::Tasks && !is_sensitive_security_tweak(id) => 170,
        _ if def.category == Category::Tasks => 180,
        _ => 190,
    };

    (tier, rank, id)
}

/// Plain-language inline prompt shown whenever optimizations are locked pending Step 1 Safety Backup.
pub(crate) fn recovery_lock_prompt_logical(lang: Language) -> &'static str {
    tr_logical(
        lang,
        "Complete Step 1 (Safety Backup) above first to unlock optimizations.",
        "اضغط على «تجهيز نسخة الأمان» بالأعلى أولاً لفتح التعديلات.",
    )
}

/// Compact crimson banner pointing straight up to the red Step 1 Safety Backup button.
pub(crate) fn render_recovery_lock_banner(ui: &mut Ui, lang: Language) {
    subcard_frame(false)
        .fill(Color32::from_rgb(36, 16, 23))
        .stroke(egui::Stroke::new(
            1.2,
            Color32::from_rgba_unmultiplied(239, 68, 68, 170),
        ))
        .inner_margin(egui::Margin::symmetric(12.0, 8.0))
        .show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Critical,
                        tr_logical(lang, "Locked", "مقفل"),
                    );
                    rtl::strong(
                        ui,
                        lang,
                        recovery_lock_prompt_logical(lang),
                        Color32::from_rgb(254, 202, 202),
                    );
                });
            });
        });
}

/// Complete 18-category organization for the comprehensive V7 Optimizer UI (including the curated
/// `BiggestImpact` and `SafeToTurnOff` categories). Every catalog item is cleanly reachable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum OptimizerCategoryGroup {
    #[default]
    All,
    BiggestImpact,
    SafeToTurnOff,
    Gaming,
    Services,
    ScheduledTasks,
    Network,
    CpuPower,
    GpuNvidia,
    Memory,
    Storage,
    Bluetooth,
    RemoteAccess,
    BackgroundStartup,
    Privacy,
    WindowsFeatures,
    WindowsDefender,
    SecurityProtection,
}

impl OptimizerCategoryGroup {
    pub const ALL: [Self; 18] = [
        Self::All,
        Self::BiggestImpact,
        Self::SafeToTurnOff,
        Self::Gaming,
        Self::Services,
        Self::ScheduledTasks,
        Self::Network,
        Self::CpuPower,
        Self::GpuNvidia,
        Self::Memory,
        Self::Storage,
        Self::Bluetooth,
        Self::RemoteAccess,
        Self::BackgroundStartup,
        Self::Privacy,
        Self::WindowsFeatures,
        Self::WindowsDefender,
        Self::SecurityProtection,
    ];

    /// Clean 3-tab Simple View navigation: `All Tweaks` FIRST (default), then `Safe to Turn Off`, then `Biggest Impact`.
    pub const SIMPLE_TABS: [Self; 3] = [Self::All, Self::SafeToTurnOff, Self::BiggestImpact];

    pub const fn simple_tab_label_logical(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::All, Language::English) => "All Tweaks",
            (Self::All, Language::Arabic) => "كل التعديلات",
            (Self::SafeToTurnOff, Language::English) => "Safe to Turn Off",
            (Self::SafeToTurnOff, Language::Arabic) => "أشياء تطفيها بأمان",
            (Self::BiggestImpact, Language::English) => "Biggest Impact",
            (Self::BiggestImpact, Language::Arabic) => "أكبر فرق بالأداء",
            _ => self.label_logical(lang),
        }
    }

    pub const fn label_logical(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::All, Language::English) => "All Tweaks",
            (Self::All, Language::Arabic) => "كل التحسينات",
            (Self::BiggestImpact, Language::English) => "Biggest Impact",
            (Self::BiggestImpact, Language::Arabic) => "أكبر فرق بالأداء",
            (Self::SafeToTurnOff, Language::English) => "Safe to Turn Off",
            (Self::SafeToTurnOff, Language::Arabic) => "أشياء تطفيها بأمان",
            (Self::Gaming, Language::English) => "Gaming",
            (Self::Gaming, Language::Arabic) => "الألعاب",
            (Self::Services, Language::English) => "Services",
            (Self::Services, Language::Arabic) => "الخدمات",
            (Self::ScheduledTasks, Language::English) => "Scheduled Tasks",
            (Self::ScheduledTasks, Language::Arabic) => "المهام المجدولة",
            (Self::Network, Language::English) => "Network",
            (Self::Network, Language::Arabic) => "الشبكة",
            (Self::CpuPower, Language::English) => "CPU & Power",
            (Self::CpuPower, Language::Arabic) => "المعالج والطاقة",
            (Self::GpuNvidia, Language::English) => "GPU & NVIDIA",
            (Self::GpuNvidia, Language::Arabic) => "الرسوميات و NVIDIA",
            (Self::Memory, Language::English) => "Memory",
            (Self::Memory, Language::Arabic) => "الذاكرة",
            (Self::Storage, Language::English) => "Storage",
            (Self::Storage, Language::Arabic) => "التخزين",
            (Self::Bluetooth, Language::English) => "Bluetooth",
            (Self::Bluetooth, Language::Arabic) => "البلوتوث",
            (Self::RemoteAccess, Language::English) => "Remote Access",
            (Self::RemoteAccess, Language::Arabic) => "الوصول البعيد",
            (Self::BackgroundStartup, Language::English) => "Background & Startup",
            (Self::BackgroundStartup, Language::Arabic) => "الخلفية وبدء التشغيل",
            (Self::Privacy, Language::English) => "Privacy",
            (Self::Privacy, Language::Arabic) => "الخصوصية",
            (Self::WindowsFeatures, Language::English) => "Windows Features",
            (Self::WindowsFeatures, Language::Arabic) => "ميزات ويندوز",
            (Self::WindowsDefender, Language::English) => "Windows Defender",
            (Self::WindowsDefender, Language::Arabic) => "حماية ويندوز (Defender)",
            (Self::SecurityProtection, Language::English) => "Security & Protection",
            (Self::SecurityProtection, Language::Arabic) => "الأمان وحماية النظام",
        }
    }

    pub fn from_arg(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "all" | "all-tweaks" => Some(Self::All),
            "biggest-impact" | "biggest" | "impact" | "top" | "recommended" => {
                Some(Self::BiggestImpact)
            }
            "safe" | "safe-to-turn-off" | "safe-picks" | "clutter" | "turn-off" => {
                Some(Self::SafeToTurnOff)
            }
            "gaming" => Some(Self::Gaming),
            "services" => Some(Self::Services),
            "tasks" | "scheduled-tasks" => Some(Self::ScheduledTasks),
            "network" => Some(Self::Network),
            "cpu" | "power" | "cpu-power" => Some(Self::CpuPower),
            "gpu" | "nvidia" | "gpu-nvidia" => Some(Self::GpuNvidia),
            "memory" => Some(Self::Memory),
            "storage" => Some(Self::Storage),
            "bluetooth" => Some(Self::Bluetooth),
            "remote" | "remote-access" => Some(Self::RemoteAccess),
            "background" | "startup" | "background-startup" => Some(Self::BackgroundStartup),
            "privacy" => Some(Self::Privacy),
            "features" | "windows-features" => Some(Self::WindowsFeatures),
            "defender" | "windows-defender" | "windows_defender" => Some(Self::WindowsDefender),
            "security" | "protected" | "security-protection" => Some(Self::SecurityProtection),
            _ => None,
        }
    }

    /// Returns true if a catalog definition belongs to this UI category group.
    pub fn matches_definition(self, def: &Definition) -> bool {
        let id = def.id.as_str();
        if self == Self::All {
            return true;
        }
        if self == Self::BiggestImpact {
            return is_biggest_impact_curated(id);
        }
        if self == Self::SafeToTurnOff {
            return is_safe_to_turn_off_curated(id);
        }
        if self == Self::WindowsDefender {
            return is_windows_defender_tweak(id) || def.class == Class::Protected;
        }
        if is_windows_defender_tweak(id) || def.class == Class::Protected {
            return false;
        }
        if self == Self::SecurityProtection {
            return is_sensitive_security_tweak(id);
        }
        if is_sensitive_security_tweak(id) {
            return false;
        }
        match self {
            Self::All
            | Self::BiggestImpact
            | Self::SafeToTurnOff
            | Self::WindowsDefender
            | Self::SecurityProtection => {
                unreachable!()
            }
            Self::Gaming => {
                def.category == Category::Gaming
                    || matches!(
                        id,
                        "svc.xblauthmanager"
                            | "svc.xblgamesave"
                            | "svc.xboxgipsvc"
                            | "svc.xboxnetapisvc"
                            | "visual.animation"
                    )
            }
            Self::Services => def.category == Category::Services,
            Self::ScheduledTasks => def.category == Category::Tasks,
            Self::Network => {
                def.category == Category::Network
                    || def.category == Category::Updates
                    || matches!(
                        id,
                        "svc.wlansvc"
                            | "svc.wwansvc"
                            | "svc.dusmsvc"
                            | "svc.ssdpsrv"
                            | "svc.nettcpportsharing"
                    )
            }
            Self::CpuPower => {
                matches!(def.category, Category::CPU | Category::Power)
                    || id == "task.analyzesystem"
            }
            Self::GpuNvidia => {
                def.category == Category::GPU || id == "svc.nvdisplay-containerlocalsystem"
            }
            Self::Memory => {
                def.category == Category::Memory || matches!(id, "svc.sysmain" | "svc.pcasvc")
            }
            Self::Storage => {
                def.category == Category::Storage
                    || matches!(
                        id,
                        "svc.wsearch"
                            | "svc.cscservice"
                            | "svc.trkwks"
                            | "task.hybriddrivecacheprepopulate"
                            | "task.hybriddrivecacherebalance"
                            | "task.background-synchronization"
                            | "task.logon-synchronization"
                    )
            }
            Self::Bluetooth => matches!(
                id,
                "svc.bthserv" | "svc.btagservice" | "svc.bthavctpsvc" | "svc.bluetoothuserservice"
            ),
            Self::RemoteAccess => matches!(
                id,
                "svc.termservice"
                    | "svc.sessionenv"
                    | "svc.umrdpservice"
                    | "svc.rasman"
                    | "svc.remoteaccess"
                    | "svc.remoteregistry"
                    | "svc.lanmanserver"
                    | "svc.ssh-agent"
                    | "svc.tapisrv"
            ),
            Self::BackgroundStartup => {
                matches!(def.category, Category::Startup | Category::Background)
                    || matches!(
                        id,
                        "svc.wpnuserservice"
                            | "svc.mapsbroker"
                            | "svc.wmpnetworksvc"
                            | "svc.retaildemo"
                            | "task.startupapptask"
                            | "task.pre-staged-app-cleanup"
                            | "task.uninstallation"
                            | "task.machinecore"
                            | "task.machineua"
                            | "task.mapstoasttask"
                            | "task.mapsupdatetask"
                            | "task.hiveuploadtask"
                            | "task.property-definition-sync"
                            | "task.winsat"
                    )
            }
            Self::Privacy => {
                def.category == Category::Privacy
                    || matches!(
                        id,
                        "svc.diagtrack"
                            | "svc.dmwappushservice"
                            | "svc.wersvc"
                            | "task.dmclient"
                            | "task.dmclientonscenariodownload"
                            | "task.consolidator"
                            | "task.usbceip"
                            | "task.sqm-tasks"
                            | "task.queuereporting"
                            | "task.microsoft-compatibility-appraiser"
                            | "task.marebackup"
                            | "task.programdataupdater"
                    )
            }
            Self::WindowsFeatures => {
                matches!(def.category, Category::Features | Category::Visual)
                    || matches!(
                        id,
                        "svc.spooler"
                            | "svc.fax"
                            | "svc.tabletinputservice"
                            | "svc.ajrouter"
                            | "svc.appvclient"
                            | "svc.dialogblockingservice"
                            | "svc.jhi-service"
                            | "svc.shpamsvc"
                            | "svc.tzautoupdate"
                            | "svc.uevagentservice"
                            | "svc.wisvc"
                            | "svc.wmiregistrationservice"
                            | "svc.dps"
                            | "svc.wdiservicehost"
                            | "svc.wdisystemhost"
                    )
            }
        }
    }
}

/// Discovered Windows network adapter parsed from the `network-all` (or `network`) scan probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredNetworkAdapter {
    pub guid_braced: String,
    pub guid_compact: String,
    pub kind: String,
    pub name: String,
    pub description: String,
    pub status: String,
    pub link_speed: String,
}

impl DiscoveredNetworkAdapter {
    pub fn kind_label(&self, lang: Language) -> &str {
        match (self.kind.as_str(), lang) {
            ("Physical Ethernet", Language::Arabic) => "إيثرنت فعلي",
            ("Physical Wi-Fi", Language::Arabic) => "واي فاي فعلي",
            ("Hyper-V Virtual", Language::Arabic) => "محوّل Hyper-V افتراضي",
            ("VPN Adapter", Language::Arabic) => "محوّل VPN",
            ("Other Virtual", Language::Arabic) => "محوّل افتراضي آخر",
            (other, _) => other,
        }
    }

    pub fn kind_tone(&self) -> SeverityTone {
        match self.kind.as_str() {
            "Physical Ethernet" | "Physical Wi-Fi" => SeverityTone::Ok,
            "Hyper-V Virtual" | "VPN Adapter" => SeverityTone::Warn,
            _ => SeverityTone::Neutral,
        }
    }
}

/// Driver-enumerated advanced property info for one selected network adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverNicPropertyInfo {
    pub adapter_name: String,
    pub display_name: String,
    pub registry_keyword: String,
    pub current_registry_value: String,
    pub current_display_value: String,
    pub valid_options: Vec<(String, String)>,
}

/// Parses discovered adapters from `network-all` (with fallback to `network`) in a read-only `Scan`.
pub fn discovered_network_adapters(scan: &Scan) -> Vec<DiscoveredNetworkAdapter> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    if let Some(obs) = scan
        .get("network-all")
        .filter(|o| o.status == Status::Known)
    {
        for row in &obs.rows {
            let Some(compact) = normalize_guid_compact(&row.key) else {
                continue;
            };
            if !seen.insert(compact.clone()) {
                continue;
            }
            let braced = format_guid_braced(&compact).unwrap_or_else(|| row.key.clone());
            let parts: Vec<&str> = row.detail.split(" | ").map(str::trim).collect();
            let kind = parts.first().copied().unwrap_or("Other Virtual").to_owned();
            let name = parts.get(1).copied().unwrap_or("Adapter").to_owned();
            let description = parts.get(2).copied().unwrap_or("").to_owned();
            let status = parts.get(3).copied().unwrap_or("").to_owned();
            let link_speed = parts.get(4).copied().unwrap_or("").to_owned();
            out.push(DiscoveredNetworkAdapter {
                guid_braced: braced,
                guid_compact: compact,
                kind,
                name,
                description,
                status,
                link_speed,
            });
        }
    }
    if out.is_empty() {
        if let Some(obs) = scan.get("network").filter(|o| o.status == Status::Known) {
            for row in &obs.rows {
                let Some(compact) = normalize_guid_compact(&row.key) else {
                    continue;
                };
                if !seen.insert(compact.clone()) {
                    continue;
                }
                let braced = format_guid_braced(&compact).unwrap_or_else(|| row.key.clone());
                let parts: Vec<&str> = row.detail.split(" / ").map(str::trim).collect();
                let media = parts.first().copied().unwrap_or("");
                let desc = parts.get(1).copied().unwrap_or("").to_owned();
                let status = parts.get(2).copied().unwrap_or("").to_owned();
                let kind = if media.contains("802.3") {
                    "Physical Ethernet"
                } else if media.contains("802.11") {
                    "Physical Wi-Fi"
                } else {
                    "Other Virtual"
                }
                .to_owned();
                out.push(DiscoveredNetworkAdapter {
                    guid_braced: braced,
                    guid_compact: compact,
                    kind,
                    name: if desc.is_empty() {
                        "Adapter".to_owned()
                    } else {
                        desc.clone()
                    },
                    description: desc,
                    status,
                    link_speed: String::new(),
                });
            }
        }
    }
    out
}

/// Automatically selects the primary active (`Up`) physical Ethernet or Wi-Fi adapter GUID
/// (preferring Physical Ethernet over Physical Wi-Fi, and NEVER selecting VPN, Hyper-V Virtual,
/// Other Virtual, or Disconnected adapters).
pub fn preferred_active_physical_adapter(scan: &Scan) -> Option<String> {
    let adapters = discovered_network_adapters(scan);
    let is_up = |a: &&DiscoveredNetworkAdapter| a.status.eq_ignore_ascii_case("Up");
    adapters
        .iter()
        .find(|a| is_up(a) && a.kind.eq_ignore_ascii_case("Physical Ethernet"))
        .or_else(|| {
            adapters
                .iter()
                .find(|a| is_up(a) && a.kind.eq_ignore_ascii_case("Physical Wi-Fi"))
        })
        .map(|a| a.guid_compact.clone())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TamperProtectionStatus {
    On,
    Off,
    Unknown,
}

impl TamperProtectionStatus {
    pub const fn badge_logical(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::On, Language::English) => "Tamper Protection: ON",
            (Self::On, Language::Arabic) => "حماية العبث: مفعّلة",
            (Self::Off, Language::English) => "Tamper Protection: OFF",
            (Self::Off, Language::Arabic) => "حماية العبث: متوقفة",
            (Self::Unknown, Language::English) => "Tamper Protection: Unknown",
            (Self::Unknown, Language::Arabic) => "حماية العبث: غير معروف",
        }
    }

    pub const fn tone(self) -> SeverityTone {
        match self {
            Self::On => SeverityTone::Warn,
            Self::Off => SeverityTone::Info,
            Self::Unknown => SeverityTone::Neutral,
        }
    }
}

/// Strictly read-only Tamper Protection status reader from `defender-status` (WMI) or
/// `defender-tamper` (HKLM registry). Never fabricates ON/OFF when unreadable.
pub fn read_tamper_protection_status(scan: Option<&Scan>) -> TamperProtectionStatus {
    let Some(scan) = scan else {
        return TamperProtectionStatus::Unknown;
    };
    if let Some(obs) = scan
        .get("defender-status")
        .filter(|o| o.status == Status::Known)
    {
        if let Some(val) = obs.rows.first().and_then(|r| r.enabled) {
            return if val {
                TamperProtectionStatus::On
            } else {
                TamperProtectionStatus::Off
            };
        }
    }
    if let Some(obs) = scan
        .get("defender-tamper")
        .filter(|o| o.status == Status::Known)
    {
        if let Some(row) = obs.rows.first() {
            match DwordReading::from_rows(std::iter::once(row.detail.as_str())) {
                DwordReading::Value(5) | DwordReading::Value(1) => {
                    return TamperProtectionStatus::On;
                }
                DwordReading::Value(4) | DwordReading::Value(0) => {
                    return TamperProtectionStatus::Off;
                }
                _ => match row.detail.trim() {
                    "5" | "1" => return TamperProtectionStatus::On,
                    "4" | "0" => return TamperProtectionStatus::Off,
                    _ => {}
                },
            }
        }
    }
    TamperProtectionStatus::Unknown
}

fn bitlocker_actively_converting(scan: &Scan) -> bool {
    scan.get("bitlocker-active")
        .filter(|o| o.status == Status::Known)
        .is_some_and(|o| o.rows.iter().any(|r| r.enabled == Some(true)))
}

fn open_windows_security_slot(err_slot: &mut Option<String>) {
    use windows::{
        core::w,
        Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL},
    };
    let result = unsafe {
        ShellExecuteW(
            None,
            w!("open"),
            w!("ms-settings:windowsdefender"),
            None,
            None,
            SW_SHOWNORMAL,
        )
    };
    let code = result.0 as isize;
    *err_slot = (code <= 32).then(|| code.to_string());
}

fn open_windows_security_page(state: &mut OptimizerUiState) {
    open_windows_security_slot(&mut state.security_page_error);
}

fn open_windows_update_slot(err_slot: &mut Option<String>) {
    use windows::{
        core::w,
        Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL},
    };
    let result = unsafe {
        ShellExecuteW(
            None,
            w!("open"),
            w!("ms-settings:windowsupdate"),
            None,
            None,
            SW_SHOWNORMAL,
        )
    };
    let code = result.0 as isize;
    *err_slot = (code <= 32).then(|| code.to_string());
}

fn parse_bracket_csv(raw: &str, prefix: &str) -> Vec<String> {
    let Some(rest) = raw.trim().strip_prefix(prefix) else {
        return Vec::new();
    };
    let inner = rest
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or("");
    if inner.trim().is_empty() {
        return Vec::new();
    }
    inner
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

/// Looks up driver-enumerated NIC property details for `(base_id, selected_guid_compact)`.
pub fn driver_nic_property_info(
    scan: &Scan,
    base_id: &str,
    selected_guid_compact: &str,
) -> Option<DriverNicPropertyInfo> {
    let (expected_display, known_keywords) = nic_property_spec(base_id)?;
    let obs = scan
        .get("adapters-detailed")
        .filter(|o| o.status == Status::Known)?;
    for row in &obs.rows {
        let Some((row_guid, row_disp)) = row.key.split_once('|') else {
            continue;
        };
        let Some(row_compact) = normalize_guid_compact(row_guid) else {
            continue;
        };
        if row_compact != selected_guid_compact {
            continue;
        }
        let parts: Vec<&str> = row.detail.split(" | ").map(str::trim).collect();
        if parts.len() < 4 {
            continue;
        }
        let adapter_name = parts[0];
        let keyword = parts[1];
        let reg_val = parts[2];
        let disp_val = parts[3];
        let disp_match = row_disp.trim().eq_ignore_ascii_case(expected_display);
        let kw_match = known_keywords
            .iter()
            .any(|k| k.eq_ignore_ascii_case(keyword));
        if !disp_match && !kw_match {
            continue;
        }
        let valid_reg = parts
            .get(4)
            .map(|p| parse_bracket_csv(p, "reg="))
            .unwrap_or_default();
        let valid_disp = parts
            .get(5)
            .map(|p| parse_bracket_csv(p, "disp="))
            .unwrap_or_default();
        let mut valid_options = Vec::new();
        for (i, rv) in valid_reg.iter().enumerate() {
            let dv = valid_disp.get(i).cloned().unwrap_or_else(|| rv.clone());
            valid_options.push((rv.clone(), dv));
        }
        if valid_options.is_empty() && !reg_val.is_empty() {
            valid_options.push((
                reg_val.to_owned(),
                if disp_val.is_empty() {
                    reg_val.to_owned()
                } else {
                    disp_val.to_owned()
                },
            ));
        }
        return Some(DriverNicPropertyInfo {
            adapter_name: adapter_name.to_owned(),
            display_name: row_disp.trim().to_owned(),
            registry_keyword: keyword.to_owned(),
            current_registry_value: reg_val.to_owned(),
            current_display_value: disp_val.to_owned(),
            valid_options,
        });
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum DwordReading {
    Absent,
    Value(u32),
    Unknown,
}

impl DwordReading {
    fn from_rows<'a>(mut details: impl Iterator<Item = &'a str>) -> Self {
        let Some(detail) = details.next() else {
            return Self::Unknown;
        };
        if details.next().is_some() {
            return Self::Unknown;
        }
        if detail == "Absent" {
            return Self::Absent;
        }
        let Some((kind, raw)) = detail.split_once(' ') else {
            return Self::Unknown;
        };
        if !kind.eq_ignore_ascii_case("DWord") {
            return Self::Unknown;
        }
        raw.parse::<u32>()
            .or_else(|_| raw.parse::<i32>().map(|v| v as u32))
            .map_or(Self::Unknown, Self::Value)
    }

    fn matches(self, spec: &str) -> bool {
        match self {
            Self::Absent => spec == "absent",
            Self::Value(n) => spec.parse::<u32>() == Ok(n),
            Self::Unknown => false,
        }
    }

    fn value(self) -> Option<u32> {
        if let Self::Value(n) = self {
            Some(n)
        } else {
            None
        }
    }
}

fn dword_reading(obs: &Observation, target: &str) -> DwordReading {
    if obs.status != Status::Known
        || obs.rows.len() != 1
        || !obs.rows[0].key.eq_ignore_ascii_case(target)
    {
        return DwordReading::Unknown;
    }
    DwordReading::from_rows(obs.rows.iter().map(|r| r.detail.as_str()))
}

fn string_reading(obs: &Observation, target: &str) -> Option<Option<String>> {
    if obs.status != Status::Known
        || obs.rows.len() != 1
        || !obs.rows[0].key.eq_ignore_ascii_case(target)
    {
        return None;
    }
    let detail = obs.rows[0].detail.trim();
    if detail == "Absent" {
        return Some(None);
    }
    let (kind, raw) = detail.split_once(' ')?;
    if !kind.eq_ignore_ascii_case("String") {
        return None;
    }
    Some(Some(raw.trim().to_owned()))
}

fn tcp_reading(scan: &Scan, base_id: &str, guid_compact: &str) -> DwordReading {
    let Some(obs) = scan.get(base_id).filter(|o| o.status == Status::Known) else {
        return DwordReading::Unknown;
    };
    DwordReading::from_rows(
        obs.rows
            .iter()
            .filter(|r| normalize_guid_compact(&r.key).as_deref() == Some(guid_compact))
            .map(|r| r.detail.as_str()),
    )
}

fn parse_cpu_ac_max_from_obs(obs: &Observation) -> Option<u32> {
    if obs.status != Status::Known {
        return None;
    }
    obs.rows.first()?.detail.trim().parse::<u32>().ok()
}

#[cfg(test)]
mod readback_tests {
    use super::*;
    use pcdx_optimizer::scan::Reading;

    fn observed(status: Status, key: &str, details: &[&str]) -> Observation {
        Observation {
            status,
            rows: details
                .iter()
                .map(|s| Reading {
                    key: key.into(),
                    detail: (*s).into(),
                    enabled: None,
                })
                .collect(),
        }
    }

    #[test]
    fn unconfirmed_readback_retries_once_and_preserves_newer_edits() {
        let dir = std::env::temp_dir().join(format!(
            "pcdx-readback-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_micros()
        ));
        let mut ui = OptimizerUiState::new_with_data_dir(dir.clone());
        let id = REG_NETWORK_THROTTLING_RESOURCE;
        let key = ui.catalog[id].target.clone();
        ui.typed_selections.insert(id.into(), "20".into());
        ui.submitted_specs = ui.typed_selections.clone();
        ui.reconcile_on_readback = true;
        ui.retry_readback_once = true;
        ui.scan = Some(Scan::from([(
            id.into(),
            observed(Status::Known, &key, &["DWord 10"]),
        )]));
        ui.reconcile_submitted_specs();
        assert!(ui.rescan_queued && ui.reconcile_on_readback && !ui.retry_readback_once);
        ui.rescan_queued = false;
        ui.reconcile_submitted_specs();
        assert!(!ui.rescan_queued && ui.readback_unconfirmed.contains(id));
        assert_eq!(ui.typed_selections[id], "20");
        ui.scan = Some(Scan::from([(
            id.into(),
            observed(Status::Known, &key, &["DWord 20"]),
        )]));
        ui.submitted_specs = ui.typed_selections.clone();
        ui.reconcile_on_readback = true;
        ui.typed_selections.insert(id.into(), "10".into());
        ui.reconcile_submitted_specs();
        assert_eq!(ui.typed_selections[id], "10");
        ui.submitted_specs.insert(id.into(), "20".into());
        ui.typed_selections.insert(id.into(), "20".into());
        ui.reconcile_on_readback = true;
        ui.reconcile_submitted_specs();
        assert!(ui.typed_selections.is_empty());
        if dir.exists() {
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn clear_submitted_selections_immediately_resets_pending_to_zero_and_keeps_newer_edit() {
        let dir = std::env::temp_dir().join(format!(
            "pcdx-instant-clear-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_micros()
        ));
        let mut ui = OptimizerUiState::new_with_data_dir(dir.clone());
        ui.selections.insert("visual.animation".into(), false);
        ui.typed_selections
            .insert("svc.sysmain".into(), "disabled:keep".into());
        ui.selections.insert("gaming.mode".into(), true);
        ui.submitted_specs
            .insert("visual.animation".into(), "0".into());
        ui.submitted_specs
            .insert("svc.sysmain".into(), "disabled:keep".into());
        // Simulate newer edit: user changed gaming.mode after submit, not in submitted_specs
        assert_eq!(ui.effective_live_pending_spec_entries().len(), 3);
        ui.clear_submitted_selections_immediately();
        assert!(!ui.selections.contains_key("visual.animation"));
        assert!(!ui.typed_selections.contains_key("svc.sysmain"));
        assert_eq!(ui.selections.get("gaming.mode"), Some(&true));
        assert_eq!(ui.effective_live_pending_spec_entries().len(), 1);
        // When all staged changes were submitted, counter resets immediately to 0
        ui.submitted_specs.insert("gaming.mode".into(), "1".into());
        ui.clear_submitted_selections_immediately();
        assert_eq!(ui.effective_live_pending_spec_entries().len(), 0);
        if dir.exists() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn reenable_requires_a_supported_single_disabled_optional_service() {
        let cat = catalog().unwrap();
        let svc = &cat["svc.xblgamesave"];
        let mut scan = Scan::new();
        let mut os = observed(Status::Known, "22631", &["Windows 11"]);
        os.rows[0].enabled = Some(true);
        scan.insert("os".into(), os);
        let disabled = "startup=Disabled; delayed=False; runtime=Stopped";
        let obs = observed(Status::Known, &svc.target, &[disabled]);
        assert!(can_reenable_guarded_service(svc, &scan, &obs));
        assert!(!can_reenable_guarded_service(
            svc,
            &scan,
            &observed(Status::Known, &svc.target, &[disabled, disabled])
        ));
        assert!(!can_reenable_guarded_service(
            svc,
            &scan,
            &observed(Status::AccessDenied, &svc.target, &[disabled])
        ));
        assert!(!can_reenable_guarded_service(
            &cat["svc.windefend"],
            &scan,
            &obs
        ));
    }

    #[test]
    fn protected_policy_distinguishes_absent_zero_unknown_and_denied() {
        let cat = catalog().unwrap();
        let def = &cat["reg.allowgamedvr"];
        for (detail, label) in [
            ("Absent", "Policy not configured"),
            ("DWord 0", "Configured policy value 0"),
            ("String 0", "Policy value unavailable"),
        ] {
            assert_eq!(
                protected_observation_label(
                    def,
                    &observed(Status::PolicyControlled, &def.target, &[detail]),
                    Language::English
                ),
                label
            );
        }
        assert_ne!(
            protected_observation_label(
                def,
                &observed(Status::AccessDenied, &def.target, &["DWord 0"]),
                Language::English
            ),
            "Configured policy value 0"
        );
    }

    #[test]
    fn dword_matches_only_explicit_typed_or_absent_evidence_for_the_target() {
        for (status, key, details, spec, matches) in [
            (Status::Known, "scope", vec!["Absent"], "absent", true),
            (Status::Known, "scope", vec!["DWord 0"], "absent", false),
            (Status::Known, "scope", vec!["DWord 0"], "0", true),
            (Status::Known, "scope", vec!["DWORD -1"], "4294967295", true),
            (Status::Known, "scope", vec!["String 0"], "0", false),
            (Status::Known, "scope", vec![], "absent", false),
            (Status::Known, "other", vec!["Absent"], "absent", false),
            (
                Status::Known,
                "scope",
                vec!["Absent", "DWord 1"],
                "absent",
                false,
            ),
            (
                Status::AccessDenied,
                "scope",
                vec!["Absent"],
                "absent",
                false,
            ),
            (
                Status::PolicyControlled,
                "scope",
                vec!["DWord 1"],
                "1",
                false,
            ),
        ] {
            assert_eq!(
                dword_reading(&observed(status, key, &details), "scope").matches(spec),
                matches
            );
        }
    }

    #[test]
    fn tcp_absence_requires_the_specific_interface_in_a_verified_scan() {
        let key = "{12345678-1234-1234-1234-123456789abc}";
        let guid = normalize_guid_compact(key).unwrap();
        let mut scan = Scan::new();
        for (status, details, expected) in [
            (Status::Known, vec![], DwordReading::Unknown),
            (Status::Unknown, vec!["Absent"], DwordReading::Unknown),
            (Status::Known, vec!["Absent"], DwordReading::Absent),
            (Status::Known, vec!["DWord 0"], DwordReading::Value(0)),
        ] {
            scan.insert("tcp".into(), observed(status, key, &details));
            assert_eq!(tcp_reading(&scan, "tcp", &guid), expected);
            assert_eq!(tcp_reading(&scan, "tcp", "other"), DwordReading::Unknown);
        }
    }

    #[test]
    fn advanced_audit_and_dry_run_are_hidden_in_simple_navigation() {
        for v in OptimizerSubView::ALL {
            assert!(v.visible_in(UiViewMode::Advanced));
            assert_eq!(
                v.visible_in(UiViewMode::Simple),
                !matches!(v, OptimizerSubView::Review | OptimizerSubView::Detective)
            );
        }
    }
}

/// Higher-impact optional services that default to Startup-Only mode when toggled OFF
/// and show a clear amber warning badge.
pub fn is_higher_impact_service(id: &str) -> bool {
    matches!(
        id,
        "svc.bthserv"
            | "svc.btagservice"
            | "svc.bthavctpsvc"
            | "svc.bluetoothuserservice"
            | "svc.nvdisplay-containerlocalsystem"
            | "svc.termservice"
            | "svc.sessionenv"
            | "svc.umrdpservice"
            | "svc.rasman"
            | "svc.remoteaccess"
            | "svc.lanmanserver"
            | "svc.wlansvc"
            | "svc.wwansvc"
            | "svc.dps"
            | "svc.wdiservicehost"
            | "svc.wdisystemhost"
            | "svc.spooler"
            | "svc.xblauthmanager"
            | "svc.xblgamesave"
            | "svc.xboxgipsvc"
            | "svc.xboxnetapisvc"
            | "svc.wpnuserservice"
            | "svc.sysmain"
            | "svc.wsearch"
            | "svc.bdesvc"
            | "svc.codexsandboxservice-openai-codex"
            | "svc.intel-r-platform-license-manager-service"
            | "svc.mskeyboardfilter"
            | "svc.netlogon"
            | "svc.uhssvc"
    )
}

/// Returns true for multi-state HKLM/HKCU registry, CPU, TCP, or NIC tweaks that render
/// segmented multi-option selectors instead of a single binary switch.
pub fn is_multi_state_tweak(id: &str) -> bool {
    matches!(
        id,
        REG_NETWORK_THROTTLING_RESOURCE
            | REG_POWER_THROTTLING_OFF_RESOURCE
            | REG_WIN32_PRIORITY_RESOURCE
            | REG_ENABLE_PREFETCHER_RESOURCE
            | REG_ALLOW_GAMEDVR_RESOURCE
            | REG_ALLOW_TELEMETRY_RESOURCE
            | REG_EXCLUDE_WU_DRIVERS_RESOURCE
            | BACKGROUND_POLICY_RESOURCE
            | CPU_AC_MAXIMUM_RESOURCE
            | TCP_NODELAY_RESOURCE
            | TCP_ACK_FREQUENCY_RESOURCE
            | GAMING_FULLSCREEN_OPT_RESOURCE
            | UPDATES_DELIVERY_OPT_RESOURCE
            | GAMING_MMCSS_RESPONSIVENESS_RESOURCE
            | GAMING_MMCSS_PRIORITY_RESOURCE
            | VISUAL_MENU_DELAY_RESOURCE
    ) || nic_property_spec(id).is_some()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UiServiceSnapshot {
    start_mode: &'static str, // "auto", "auto-delayed", "manual", "disabled"
    running: bool,
}

impl UiServiceSnapshot {
    fn from_obs(obs: &Observation) -> Option<Self> {
        if obs.status != Status::Known {
            return None;
        }
        let row = obs.rows.first()?;
        let parsed = service_simulation::ServiceState::parse_detail(&row.detail)?;
        let start_mode = match (parsed.start_mode, parsed.delayed_auto) {
            (service_simulation::StartMode::Auto, true) => "auto-delayed",
            (service_simulation::StartMode::Auto, false) => "auto",
            (service_simulation::StartMode::Manual, _) => "manual",
            (service_simulation::StartMode::Disabled, _) => "disabled",
        };
        Some(Self {
            start_mode,
            running: parsed.runtime == service_simulation::RuntimeState::Running,
        })
    }

    fn is_enabled(self) -> bool {
        self.start_mode != "disabled"
    }

    fn plain_label(self, lang: Language) -> String {
        let mode_lbl = service_mode_label(self.start_mode, lang);
        let run_lbl = if self.running {
            tr_logical(lang, "Running", "قيد التشغيل")
        } else {
            tr_logical(lang, "Stopped", "متوقف")
        };
        if lang == Language::Arabic {
            format!("البدء: {mode_lbl} • الحالة: {run_lbl}")
        } else {
            format!("Startup: {mode_lbl} • {run_lbl}")
        }
    }
}

fn service_mode_label(mode: &str, lang: Language) -> &'static str {
    match mode {
        "auto" => tr_logical(lang, "Automatic", "تلقائي"),
        "auto-delayed" => tr_logical(lang, "Auto (Delayed)", "تلقائي (مؤجل)"),
        "manual" => tr_logical(lang, "Manual", "يدوي"),
        "disabled" => tr_logical(lang, "Disabled", "معطّل"),
        _ => tr_logical(lang, "Custom", "مخصص"),
    }
}

fn parse_service_spec_parts(spec: &str) -> (&str, bool) {
    let (m, act) = spec.split_once(':').unwrap_or((spec, "keep"));
    (m, act == "stop")
}

fn format_service_spec_label(spec: &str, lang: Language) -> String {
    let (mode, stop_now) = parse_service_spec_parts(spec);
    let m_lbl = service_mode_label(mode, lang);
    if stop_now {
        if lang == Language::Arabic {
            format!("{m_lbl} + إيقاف فوري")
        } else {
            format!("{m_lbl} + Stop running service")
        }
    } else if lang == Language::Arabic {
        format!("{m_lbl} (بدء التشغيل فقط)")
    } else {
        format!("{m_lbl} (Startup-only)")
    }
}

fn format_typed_target_label(id: &str, val: &str, lang: Language) -> String {
    if is_any_production_service(id) {
        return format_service_spec_label(val, lang);
    }
    if id == REG_NETWORK_THROTTLING_RESOURCE {
        return match val {
            "10" => tr_logical(lang, "Windows Default (10)", "افتراضي ويندوز (10)").to_owned(),
            "20" => tr_logical(lang, "Relaxed (20)", "مخفّف (20)").to_owned(),
            "4294967295" => tr_logical(lang, "Disabled", "معطّل").to_owned(),
            "absent" => tr_logical(lang, "Restore Default (Unset)", "استعادة الافتراضي").to_owned(),
            _ => val.to_owned(),
        };
    }
    if id == REG_POWER_THROTTLING_OFF_RESOURCE {
        return match val {
            "0" => tr_logical(
                lang,
                "Power Throttling ON (Default)",
                "تفعيل خفض الطاقة (افتراضي)",
            )
            .to_owned(),
            "1" => {
                tr_logical(lang, "Disable Power Throttling", "تعطيل خفض الطاقة العام").to_owned()
            }
            "absent" => tr_logical(lang, "Windows Default (Unset)", "افتراضي ويندوز").to_owned(),
            _ => val.to_owned(),
        };
    }
    if id == REG_WIN32_PRIORITY_RESOURCE {
        return match val {
            "2" => tr_logical(lang, "Windows Default (2)", "افتراضي ويندوز (2)").to_owned(),
            "22" => tr_logical(lang, "Long Variable (22)", "شريحة طويلة متغيرة (22)").to_owned(),
            "24" => tr_logical(lang, "Balanced (24)", "متوازن (24)").to_owned(),
            "38" => tr_logical(lang, "Short Variable (38)", "شريحة قصيرة متغيرة (38)").to_owned(),
            "40" => tr_logical(lang, "Short Fixed (40)", "شريحة قصيرة ثابتة (40)").to_owned(),
            _ => val.to_owned(),
        };
    }
    if id == REG_ENABLE_PREFETCHER_RESOURCE {
        return match val {
            "0" => tr_logical(lang, "Disabled (0)", "معطّل (0)").to_owned(),
            "1" => tr_logical(lang, "Apps Only (1)", "التطبيقات فقط (1)").to_owned(),
            "2" => tr_logical(lang, "Boot Only (2)", "الإقلاع فقط (2)").to_owned(),
            "3" => tr_logical(lang, "Apps & Boot (3)", "الإقلاع والتطبيقات (3)").to_owned(),
            _ => val.to_owned(),
        };
    }
    if id == REG_ALLOW_GAMEDVR_RESOURCE || id == REG_EXCLUDE_WU_DRIVERS_RESOURCE {
        return match val {
            "absent" => tr_logical(
                lang,
                "Windows Default (Unset)",
                "افتراضي ويندوز (غير مضبوط)",
            )
            .to_owned(),
            "0" => tr_logical(lang, "Disabled (0)", "معطّل (0)").to_owned(),
            "1" => tr_logical(lang, "Enabled (1)", "مفعّل (1)").to_owned(),
            _ => val.to_owned(),
        };
    }
    if id == REG_ALLOW_TELEMETRY_RESOURCE {
        return match val {
            "absent" => tr_logical(
                lang,
                "Windows Default (Unset)",
                "افتراضي ويندوز (غير مضبوط)",
            )
            .to_owned(),
            "0" => tr_logical(lang, "Security (0)", "الأمان فقط (0)").to_owned(),
            "1" => tr_logical(lang, "Basic (1)", "أساسي (1)").to_owned(),
            "2" => tr_logical(lang, "Enhanced (2)", "محسّن (2)").to_owned(),
            "3" => tr_logical(lang, "Full (3)", "كامل (3)").to_owned(),
            _ => val.to_owned(),
        };
    }
    if id == BACKGROUND_POLICY_RESOURCE {
        return match val {
            "absent" => tr_logical(
                lang,
                "Windows Default (Unset)",
                "افتراضي ويندوز (غير مضبوط)",
            )
            .to_owned(),
            "0" => tr_logical(lang, "User Controlled (0)", "تحكم المستخدم (0)").to_owned(),
            "1" => tr_logical(lang, "Force Allow (1)", "سماح إجباري (1)").to_owned(),
            "2" => tr_logical(lang, "Force Deny (2)", "منع إجباري (2)").to_owned(),
            _ => val.to_owned(),
        };
    }
    if id == CPU_AC_MAXIMUM_RESOURCE {
        return format!("{val}%");
    }
    if id == GAMING_FULLSCREEN_OPT_RESOURCE {
        return match val {
            "absent" => {
                tr_logical(lang, "Windows Default (Enabled)", "افتراضي ويندوز (مفعّل)").to_owned()
            }
            "0" => tr_logical(lang, "Enabled (0)", "مفعّل (0)").to_owned(),
            "2" => tr_logical(lang, "Disabled (2)", "معطّل (2)").to_owned(),
            _ => val.to_owned(),
        };
    }
    if id == UPDATES_DELIVERY_OPT_RESOURCE {
        return match val {
            "absent" => tr_logical(lang, "Windows Default (Unset)", "افتراضي ويندوز").to_owned(),
            "0" => tr_logical(
                lang,
                "HTTP Only — No P2P Upload (0)",
                "HTTP فقط — بدون رفع P2P (0)",
            )
            .to_owned(),
            "1" => tr_logical(
                lang,
                "Local Network Peers Only (1)",
                "الشبكة المحلية فقط (1)",
            )
            .to_owned(),
            _ => val.to_owned(),
        };
    }
    if id == GAMING_MMCSS_RESPONSIVENESS_RESOURCE {
        return match val {
            "absent" => {
                tr_logical(lang, "Windows Default (20%)", "افتراضي ويندوز (20%)").to_owned()
            }
            "20" => tr_logical(lang, "Windows Default (20%)", "افتراضي ويندوز (20%)").to_owned(),
            "10" => tr_logical(lang, "Gaming Priority (10%)", "أولوية الألعاب (10%)").to_owned(),
            _ => format!("{val}%"),
        };
    }
    if id == GAMING_MMCSS_PRIORITY_RESOURCE {
        return match val {
            "absent" => tr_logical(lang, "Windows Default (2)", "افتراضي ويندوز (2)").to_owned(),
            "2" => tr_logical(lang, "Windows Default (2)", "افتراضي ويندوز (2)").to_owned(),
            "6" => tr_logical(lang, "High Game Priority (6)", "أولوية ألعاب عالية (6)").to_owned(),
            _ => val.to_owned(),
        };
    }
    if id == VISUAL_MENU_DELAY_RESOURCE {
        return match val {
            "absent" => {
                tr_logical(lang, "Windows Default (400 ms)", "افتراضي ويندوز (400 ms)").to_owned()
            }
            "400" => {
                tr_logical(lang, "Windows Default (400 ms)", "افتراضي ويندوز (400 ms)").to_owned()
            }
            "20" => tr_logical(lang, "Snappy (20 ms)", "سريع (20 ms)").to_owned(),
            "0" => tr_logical(lang, "Instant (0 ms)", "فوري (0 ms)").to_owned(),
            _ => format!("{val} ms"),
        };
    }
    if parse_tcp_interface_resource(id).is_some() {
        return match val {
            "absent" => tr_logical(lang, "Windows Default (Unset)", "افتراضي ويندوز").to_owned(),
            "0" => tr_logical(lang, "Default Buffering (0)", "تجميع افتراضي (0)").to_owned(),
            "1" => tr_logical(lang, "Immediate / NoDelay (1)", "فوري / بلا تأخير (1)").to_owned(),
            "2" => tr_logical(lang, "Standard Delayed ACK (2)", "تأكيد قياسي (2)").to_owned(),
            _ => val.to_owned(),
        };
    }
    if parse_nic_property_resource(id).is_some() {
        if let Some((_, rv)) = val.split_once(':') {
            return format!("{}: {rv}", tr_logical(lang, "Driver Value", "قيمة التعريف"));
        }
    }
    val.to_owned()
}

pub fn class_label_logical(class: Class, lang: Language) -> &'static str {
    match (class, lang) {
        (Class::Eligible, Language::English) => "Eligible (Simulation)",
        (Class::Eligible, Language::Arabic) => "مؤهل (محاكاة)",
        (Class::Conditional, Language::English) => "Conditional (Preview Only)",
        (Class::Conditional, Language::Arabic) => "مشروط (معاينة فقط)",
        (Class::Informational, Language::English) => "Informational (Read-Only)",
        (Class::Informational, Language::Arabic) => "معلوماتي (قراءة فقط)",
        (Class::Protected, Language::English) => "Protected (Locked)",
        (Class::Protected, Language::Arabic) => "محمي (مقفل)",
    }
}

pub fn class_tone(class: Class) -> SeverityTone {
    match class {
        Class::Eligible => SeverityTone::Ok,
        Class::Conditional => SeverityTone::Warn,
        Class::Informational => SeverityTone::Info,
        Class::Protected => SeverityTone::Critical,
    }
}

pub fn status_label_logical(status: Status, lang: Language) -> &'static str {
    match (status, lang) {
        (Status::Known, Language::English) => "Known",
        (Status::Known, Language::Arabic) => "مرصود",
        (Status::Unavailable, Language::English) => "Unavailable",
        (Status::Unavailable, Language::Arabic) => "غير متاح",
        (Status::Unsupported, Language::English) => "Unsupported",
        (Status::Unsupported, Language::Arabic) => "غير مدعوم",
        (Status::PolicyControlled, Language::English) => "Policy Controlled",
        (Status::PolicyControlled, Language::Arabic) => "خاضع لسياسة",
        (Status::AccessDenied, Language::English) => "Access Denied",
        (Status::AccessDenied, Language::Arabic) => "الوصول مرفوض",
        (Status::Unknown, Language::English) => "Unknown",
        (Status::Unknown, Language::Arabic) => "غير معروف",
    }
}

pub fn status_tone(status: Status) -> SeverityTone {
    match status {
        Status::Known => SeverityTone::Ok,
        Status::Unavailable => SeverityTone::Neutral,
        Status::Unsupported => SeverityTone::Warn,
        Status::PolicyControlled => SeverityTone::Warn,
        Status::AccessDenied => SeverityTone::Critical,
        Status::Unknown => SeverityTone::Neutral,
    }
}

/// Returns true when a catalog item has an isolated simulation/rehearsal model in V7.
pub fn is_simulation_rehearsal_supported(id: &str) -> bool {
    has_executable_adapter(id)
        || matches!(id, "power.balanced" | "power.performance")
        || capture_preferences::candidate(id)
        || feedback_tasks::is_candidate(id)
        || user_preferences::is_candidate(id)
        || service_simulation::is_candidate(id)
        || nic_simulation::is_candidate(id)
        || optional_feature::is_candidate(id)
}

/// Bilingual execution-support tier badge shown across Tweaks and Dry Run & Review.
pub fn execution_support_badge(
    id: &str,
    class: Class,
    lang: Language,
) -> (&'static str, SeverityTone) {
    if class == Class::Protected {
        return (
            tr_logical(lang, "Protected (Locked)", "محمي (مقفل)"),
            SeverityTone::Critical,
        );
    }
    if has_executable_adapter(id) {
        return (
            tr_logical(
                lang,
                "Real-Write Canary + Simulation",
                "كتابة فعلية محدودة + محاكاة",
            ),
            SeverityTone::Ok,
        );
    }
    if is_simulation_rehearsal_supported(id) {
        return (
            tr_logical(
                lang,
                "Simulation Rehearsal Only",
                "محاكاة معزولة فقط (بلا كتابة فعلية)",
            ),
            SeverityTone::Info,
        );
    }
    (
        tr_logical(lang, "Read-Only Inspection", "فحص للقراءة فقط"),
        SeverityTone::Neutral,
    )
}

/// Compact badge for the V7 vertical Optimizer list distinguishing the 26 real reversible
/// production tweaks from simulation-only, read-only, and protected items.
pub fn production_support_badge(
    id: &str,
    class: Class,
    lang: Language,
) -> (&'static str, SeverityTone) {
    if class == Class::Protected {
        return (tr_logical(lang, "Locked", "مقفل"), SeverityTone::Critical);
    }
    if has_production_adapter(id) {
        return (tr_logical(lang, "Live", "فعلي"), SeverityTone::Ok);
    }
    if is_simulation_rehearsal_supported(id) {
        return (tr_logical(lang, "Sim", "محاكاة"), SeverityTone::Info);
    }
    (
        tr_logical(lang, "Read-Only", "قراءة"),
        SeverityTone::Neutral,
    )
}

/// Bilingual label and tone for a Recovery transaction state.
pub fn transaction_state_label(
    state: TransactionState,
    lang: Language,
) -> (&'static str, SeverityTone) {
    match state {
        TransactionState::Prepared => (tr_logical(lang, "Prepared", "مُجهّز"), SeverityTone::Neutral),
        TransactionState::Applying => (
            tr_logical(lang, "Applying", "قيد التطبيق"),
            SeverityTone::Warn,
        ),
        TransactionState::Committed => (
            tr_logical(lang, "Simulated (Active)", "محاكى (نشط في الصندوق)"),
            SeverityTone::Info,
        ),
        TransactionState::RollingBack => (
            tr_logical(
                lang,
                "Pending Recovery — Retry Available",
                "استرداد معلّق — يمكن إعادة المحاولة",
            ),
            SeverityTone::Warn,
        ),
        TransactionState::RolledBack => (
            tr_logical(lang, "Restored (Rolled Back)", "تمت الاستعادة"),
            SeverityTone::Ok,
        ),
    }
}

/// Extracts the language-appropriate half from backend bilingual errors formatted as `"EN / AR"`.
/// Prevents unshaped Arabic text from appearing in English mode and redundant English in Arabic mode.
pub fn localized_bilingual_text(raw: &str, lang: Language) -> &str {
    if let Some((en, ar)) = raw.split_once(" / ") {
        if ar.chars().any(|c| ('\u{0600}'..='\u{06FF}').contains(&c)) {
            return match lang {
                Language::English => en.trim(),
                Language::Arabic => ar.trim(),
            };
        }
    }
    raw
}

/// Applies `localized_bilingual_text` line-by-line for multi-line worker/recovery reports.
pub fn localized_multiline_bilingual_text(raw: &str, lang: Language) -> String {
    raw.lines()
        .map(|line| localized_bilingual_text(line, lang))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Determines whether a Tweaks card can currently be toggled by the user in the GUI,
/// keeping Tweaks controls 100% consistent with simulation rehearsal eligibility.
pub fn tweak_card_can_toggle(def: &Definition, observed: &Observation, scan: &Scan) -> bool {
    if matches!(def.class, Class::Protected | Class::Informational) {
        return false;
    }
    if capture_preferences::candidate(&def.id) {
        return CaptureValue::from_scan(def, scan).is_ok();
    }
    if user_preferences::is_candidate(&def.id) {
        return UserPreferenceModel::from_scan(def, scan).is_ok();
    }
    if service_simulation::is_candidate(&def.id) {
        return ServiceModel::from_scan(def, scan).is_ok();
    }
    if nic_property_spec(&def.id).is_some() {
        let driver_supported = discovered_network_adapters(scan)
            .iter()
            .any(|a| driver_nic_property_info(scan, &def.id, &a.guid_compact).is_some());
        return driver_supported
            || (nic_simulation::is_candidate(&def.id)
                && NicPropertyModel::from_scan(def, scan).is_ok());
    }
    if nic_simulation::is_candidate(&def.id) {
        return NicPropertyModel::from_scan(def, scan).is_ok();
    }
    if is_multi_state_tweak(&def.id) {
        if def.id == CPU_AC_MAXIMUM_RESOURCE {
            return observed.status == Status::Known
                && parse_cpu_ac_max_from_obs(observed).is_some();
        }
        return observed.status == Status::Known && !observed.rows.is_empty();
    }
    if optional_feature::is_candidate(&def.id) {
        return OptionalFeatureModel::from_scan(def, scan).is_ok();
    }
    if matches!(def.id.as_str(), "power.balanced" | "power.performance") {
        let target_guid = if def.id == "power.balanced" {
            power_scheme::BALANCED
        } else {
            power_scheme::PERFORMANCE
        };
        return PowerSchemes::from_scan(scan).is_ok_and(|p| p.contains_scheme(target_guid));
    }
    if is_binary_registry_tweak(&def.id)
        || matches!(
            def.id.as_str(),
            GAMING_MOUSE_ACCEL_RESOURCE | GAMING_STICKY_KEYS_RESOURCE | GAMING_FILTER_KEYS_RESOURCE
        )
    {
        return observed.status == Status::Known && !observed.rows.is_empty();
    }
    observed.status == Status::Known && observed.toggle().is_some()
}

/// Renders an accurate bilingual observed-state summary for Tweaks cards, including
/// multi-row power schemes, Absent vs DWORD 0 preferences, services, and Ethernet properties.
pub fn tweak_card_observed_label(
    def: &Definition,
    observed: &Observation,
    scan: &Scan,
    lang: Language,
) -> String {
    if matches!(def.id.as_str(), "power.balanced" | "power.performance") {
        if let Ok(schemes) = PowerSchemes::from_scan(scan) {
            let target_guid = if def.id == "power.balanced" {
                power_scheme::BALANCED
            } else {
                power_scheme::PERFORMANCE
            };
            if schemes.active().eq_ignore_ascii_case(target_guid) {
                return tr_logical(lang, "Actual: Active Plan", "الفعلي: الخطة النشطة").to_owned();
            }
            if schemes.contains_scheme(target_guid) {
                return tr_logical(
                    lang,
                    "Actual: Installed (Inactive)",
                    "الفعلي: مثبتة (غير نشطة)",
                )
                .to_owned();
            }
            return tr_logical(lang, "Actual: Not Installed", "الفعلي: غير مثبتة").to_owned();
        }
    }
    if def.id == "gaming.mode" && observed.status == Status::Known {
        if let Some(row) = observed.rows.first() {
            if row.detail == "Absent" {
                return tr_logical(
                    lang,
                    "Actual: Default (Absent)",
                    "الفعلي: افتراضي (غير مضبوط)",
                )
                .to_owned();
            }
        }
    }
    if capture_preferences::candidate(&def.id) {
        if let Ok(cap) = CaptureValue::from_scan(def, scan) {
            return match cap.current() {
                None => tr_logical(lang, "Actual: Absent", "الفعلي: غير موجود").to_owned(),
                Some(v) => format!("{}: DWORD {v}", tr_logical(lang, "Actual", "الفعلي")),
            };
        }
    }
    if user_preferences::is_candidate(&def.id) {
        if let Ok(pref) = UserPreferenceModel::from_scan(def, scan) {
            return format!(
                "{}: {}",
                tr_logical(lang, "Actual", "الفعلي"),
                format_recovery_value(&pref.current_value(), lang)
            );
        }
    }
    if service_simulation::is_candidate(&def.id) {
        if let Ok(svc) = ServiceModel::from_scan(def, scan) {
            let cur = svc.current();
            let delayed_lbl = if cur.delayed_auto { " (Delayed)" } else { "" };
            return format!(
                "{}: {:?}{delayed_lbl} / {:?}",
                tr_logical(lang, "Actual", "الفعلي"),
                cur.start_mode,
                cur.runtime
            );
        }
    }
    if nic_simulation::is_candidate(&def.id) {
        if let Ok(nic) = NicPropertyModel::from_scan(def, scan) {
            let cur = nic.current();
            return format!(
                "{}: {}={}",
                tr_logical(lang, "Actual", "الفعلي"),
                cur.registry_keyword,
                cur.registry_value
            );
        }
    }
    if optional_feature::is_candidate(&def.id) {
        if let Ok(feat) = OptionalFeatureModel::from_scan(def, scan) {
            let state_lbl = if feat.current_enabled() {
                tr_logical(lang, "Enabled (InstallState=1)", "مفعّل (InstallState=1)")
            } else {
                tr_logical(lang, "Disabled (InstallState=2)", "معطّل (InstallState=2)")
            };
            return format!("{}: {state_lbl}", tr_logical(lang, "Actual", "الفعلي"));
        }
    }
    observed_summary_label(observed, lang)
}

/// Human-readable bilingual formatting for Recovery journal values (clearly distinguishes Absent vs DWORD 0).
pub fn format_recovery_value(val: &Option<Value>, lang: Language) -> String {
    match val {
        None => tr_logical(lang, "Absent (Not Set)", "غير موجود").to_owned(),
        Some(Value::Bool(true)) => tr_logical(lang, "ON", "مفعّل").to_owned(),
        Some(Value::Bool(false)) => tr_logical(lang, "OFF", "معطّل").to_owned(),
        Some(Value::Integer(n)) => format!("DWORD {n}"),
        Some(Value::Text(s)) => s.clone(),
        Some(Value::Bytes(b)) => format!("Bytes({})", b.len()),
    }
}

fn readiness_label_and_tone(r: ExecutionReadiness, lang: Language) -> (&'static str, SeverityTone) {
    match (r, lang) {
        (ExecutionReadiness::Blocked, Language::English) => (
            "Blocked — Resolve issues before simulation or execution",
            SeverityTone::Critical,
        ),
        (ExecutionReadiness::Blocked, Language::Arabic) => (
            "محجوب — عالج العوائق قبل أي محاكاة أو تنفيذ",
            SeverityTone::Critical,
        ),
        (ExecutionReadiness::DryRunValidOnly, Language::English) => (
            "Dry Run Valid Only — No recovery checkpoint or real execution authorization",
            SeverityTone::Info,
        ),
        (ExecutionReadiness::DryRunValidOnly, Language::Arabic) => (
            "معاينة جافة صالحة فقط — لا توجد نقطة استعادة موثّقة أو تفويض تنفيذ فعلي",
            SeverityTone::Info,
        ),
        (ExecutionReadiness::CheckpointVerifiedAwaitingAuthorization, Language::English) => (
            "Checkpoint Verified — Awaiting explicit authorization",
            SeverityTone::Warn,
        ),
        (ExecutionReadiness::CheckpointVerifiedAwaitingAuthorization, Language::Arabic) => (
            "تم التحقق من نقطة الاستعادة — بانتظار التفويض الصريح",
            SeverityTone::Warn,
        ),
        (ExecutionReadiness::AuthorizedExecutable, Language::English) => (
            "Authorized Executable (VM / Production Gate Only)",
            SeverityTone::Ok,
        ),
        (ExecutionReadiness::AuthorizedExecutable, Language::Arabic) => {
            ("مخوّل للتنفيذ (بوابة الجهاز الافتراضي فقط)", SeverityTone::Ok)
        }
    }
}

fn finding_kind_label(kind: FindingKind, lang: Language) -> (&'static str, SeverityTone) {
    match (kind, lang) {
        (FindingKind::CustomPowerPlanActive, Language::English) => {
            ("Custom Power Plan", SeverityTone::Info)
        }
        (FindingKind::CustomPowerPlanActive, Language::Arabic) => {
            ("خطة طاقة مخصصة", SeverityTone::Info)
        }
        (FindingKind::PolicyControlled, Language::English) => {
            ("Policy Controlled", SeverityTone::Warn)
        }
        (FindingKind::PolicyControlled, Language::Arabic) => {
            ("خاضع لسياسة الجهاز", SeverityTone::Warn)
        }
        (FindingKind::AccessDenied, Language::English) => ("Access Denied", SeverityTone::Critical),
        (FindingKind::AccessDenied, Language::Arabic) => ("وصول مرفوض", SeverityTone::Critical),
        (FindingKind::UnsupportedEnvironment, Language::English) => {
            ("Unsupported Environment", SeverityTone::Warn)
        }
        (FindingKind::UnsupportedEnvironment, Language::Arabic) => {
            ("بيئة غير مدعومة", SeverityTone::Warn)
        }
        (FindingKind::MissingHardwareCapability, Language::English) => {
            ("Missing Capability", SeverityTone::Neutral)
        }
        (FindingKind::MissingHardwareCapability, Language::Arabic) => {
            ("قدرة عتاد غائبة", SeverityTone::Neutral)
        }
        (FindingKind::MultiInstanceTarget, Language::English) => {
            ("Multi-Instance", SeverityTone::Info)
        }
        (FindingKind::MultiInstanceTarget, Language::Arabic) => ("متعدد النسخ", SeverityTone::Info),
        (FindingKind::ProtectedTargetObserved, Language::English) => {
            ("Protected Target", SeverityTone::Neutral)
        }
        (FindingKind::ProtectedTargetObserved, Language::Arabic) => {
            ("هدف محمي", SeverityTone::Neutral)
        }
    }
}

struct RecoveryProbeResult {
    status: HostRecoveryReadOnlyStatus,
    worker_boundary: Result<(), String>,
}

/// Read-only snapshot of real Windows recovery readiness (never writes to Windows).
#[derive(Debug, Clone)]
pub struct HostRecoveryReadOnlyStatus {
    pub checked_at_utc: String,
    pub protection: Result<SystemProtectionInfo, String>,
    pub restore_points: Result<Vec<pcdx_recovery::restore_point::RestorePointRecord>, String>,
    pub programdata_dir_exists: bool,
    pub key_file_exists: bool,
    pub journal_file_exists: bool,
    pub seal_file_exists: bool,
}

impl HostRecoveryReadOnlyStatus {
    pub fn probe_read_only() -> Self {
        let backend = WindowsRestorePointBackend::read_only();
        let protection = backend.probe_protection().map_err(|e| e.to_string());
        let dir = PathBuf::from(r"C:\ProgramData\PCDetectiveX\Recovery");
        Self {
            checked_at_utc: chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            protection,
            restore_points: backend.list_restore_points().map_err(|e| e.to_string()),
            programdata_dir_exists: dir.exists(),
            key_file_exists: dir.join("recovery-key.v1.dpapi").exists(),
            journal_file_exists: dir.join("recovery-journal.v2").exists(),
            seal_file_exists: dir.join("recovery-head.v2.seal").exists(),
        }
    }
}

/// Strictly isolated in-memory + temp-dir simulated recovery store used ONLY for GUI simulation
/// previews. Never touches Windows settings, registry, services, or `%ProgramData%`.
#[derive(Default)]
struct InMemorySimAdapter {
    values: BTreeMap<ResourceId, Option<Value>>,
    baseline_values: BTreeMap<ResourceId, Option<Value>>,
    policy_controlled_values: BTreeSet<ResourceId>,
    power: Option<PowerSchemes>,
    capture: BTreeMap<ResourceId, CaptureValue>,
    user_prefs: BTreeMap<ResourceId, UserPreferenceModel>,
    services: BTreeMap<ResourceId, ServiceModel>,
    nics: BTreeMap<ResourceId, NicPropertyModel>,
    optional_features: BTreeMap<ResourceId, OptionalFeatureModel>,
}

impl ResourceAdapter for InMemorySimAdapter {
    fn read(&self, id: &ResourceId) -> AdapterRead {
        if id.as_str() == power_scheme::RESOURCE {
            return self
                .power
                .as_ref()
                .map(|p| p.read(id))
                .unwrap_or_else(|| AdapterRead::Unsupported("Power inventory unavailable".into()));
        }
        if capture_preferences::candidate(id.as_str()) {
            return self
                .capture
                .get(id)
                .map(CaptureValue::read)
                .unwrap_or_else(|| AdapterRead::Unsupported(id.as_str().into()));
        }
        if user_preferences::is_candidate(id.as_str()) {
            return self
                .user_prefs
                .get(id)
                .map(UserPreferenceModel::read)
                .unwrap_or_else(|| AdapterRead::Unsupported(id.as_str().into()));
        }
        if service_simulation::is_candidate(id.as_str()) {
            return self
                .services
                .get(id)
                .map(ServiceModel::read)
                .unwrap_or_else(|| AdapterRead::Unsupported(id.as_str().into()));
        }
        if nic_simulation::is_candidate(id.as_str()) {
            return self
                .nics
                .get(id)
                .map(NicPropertyModel::read)
                .unwrap_or_else(|| AdapterRead::Unsupported(id.as_str().into()));
        }
        if optional_feature::is_candidate(id.as_str()) {
            return self
                .optional_features
                .get(id)
                .map(OptionalFeatureModel::read)
                .unwrap_or_else(|| AdapterRead::Unsupported(id.as_str().into()));
        }
        match self.values.get(id) {
            Some(value) => AdapterRead::Observed {
                value: value.clone(),
                policy_controlled: self.policy_controlled_values.contains(id),
            },
            None => AdapterRead::Unsupported(id.as_str().into()),
        }
    }

    fn apply(&mut self, id: &ResourceId, desired: &Option<Value>) -> Result<(), String> {
        if id.as_str() == power_scheme::RESOURCE {
            return self
                .power
                .as_mut()
                .ok_or("Power inventory unavailable")?
                .apply(id, desired);
        }
        if capture_preferences::candidate(id.as_str()) {
            return self
                .capture
                .get_mut(id)
                .ok_or("Missing simulated capture preference")?
                .apply(desired);
        }
        if user_preferences::is_candidate(id.as_str()) {
            return self
                .user_prefs
                .get_mut(id)
                .ok_or("Missing simulated user preference")?
                .apply(desired);
        }
        if service_simulation::is_candidate(id.as_str()) {
            return self
                .services
                .get_mut(id)
                .ok_or("Missing simulated service model")?
                .apply(desired);
        }
        if nic_simulation::is_candidate(id.as_str()) {
            return self
                .nics
                .get_mut(id)
                .ok_or("Missing simulated Ethernet NIC model")?
                .apply(desired);
        }
        if optional_feature::is_candidate(id.as_str()) {
            return self
                .optional_features
                .get_mut(id)
                .ok_or("Missing simulated optional feature model")?
                .apply(desired);
        }
        if self.policy_controlled_values.contains(id) {
            return Err(
                "Resource is controlled by Windows policy / المورد خاضع لسياسة ويندوز".into(),
            );
        }
        if !self.values.contains_key(id) {
            return Err(format!(
                "Simulated resource '{}' is unavailable / المورد المحاكى غير متاح",
                id.as_str()
            ));
        }
        self.values.insert(id.clone(), desired.clone());
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct SimulatedTxSummary {
    pub tx_id: u64,
    pub state: TransactionState,
    pub created_at_utc: String,
    pub plan_digest: String,
    pub restore_point_marker: String,
    pub changes: Vec<(String, Option<Value>, Option<Value>)>, // (resource_id, original, desired)
}

pub struct SimulatedRecoverySandbox {
    engine: RecoveryEngine,
    // Rust drops fields in declaration order; release the engine file lock before cleanup.
    _directory: SimulationDirectory,
    last_integrity_check: Option<Result<(), String>>,
    pending_all: Option<pcdx_recovery::engine::RestoreAllScope>,
    recovery_errors: BTreeMap<u64, String>,
    adapter: InMemorySimAdapter,
    next_rp_seq: u32,
    pub history: Vec<SimulatedTxSummary>,
    pub selected_restore_resources: BTreeMap<u64, BTreeSet<String>>,
    pub last_message: Option<(SeverityTone, String, String)>,
}

struct SimulationDirectory(PathBuf);
impl Drop for SimulationDirectory {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.0) {
            tracing::warn!("Simulation directory cleanup failed: {e}");
        }
    }
}

impl SimulatedRecoverySandbox {
    fn create_isolated() -> Result<Self, String> {
        let mut nonce = [0u8; 16];
        pcdx_recovery::crypto::fill_random(&mut nonce).map_err(|e| e.to_string())?;
        let dir = std::env::temp_dir().join(format!(
            "pcdx-v7-gui-sim-{}",
            pcdx_recovery::crypto::sha256_hex(&nonce)
        ));
        let key = SecretKey32::generate().map_err(|e| e.to_string())?;
        let engine = RecoveryEngine::create(&dir, &key).map_err(|e| e.to_string())?;
        Ok(Self {
            _directory: SimulationDirectory(dir),
            last_integrity_check: None,
            pending_all: None,
            recovery_errors: BTreeMap::new(),
            engine,
            adapter: InMemorySimAdapter::default(),
            next_rp_seq: 100,
            history: Vec::new(),
            selected_restore_resources: BTreeMap::new(),
            last_message: None,
        })
    }

    fn sync_states(&mut self) {
        for tx in &mut self.history {
            if let Ok(st) = self.engine.state(tx.tx_id) {
                tx.state = st;
                if st == TransactionState::RolledBack {
                    self.recovery_errors.remove(&tx.tx_id);
                }
            }
        }
    }

    pub fn apply_simulated_preview(
        &mut self,
        catalog: &Catalog,
        preview_plan: &Preview,
    ) -> Result<u64, String> {
        let changes = preview_plan.to_recovery_changes(catalog)?;
        for item in &preview_plan.items {
            let observed_val = item.observed.toggle().map(Value::Bool);
            self.adapter
                .baseline_values
                .entry(item.resource.clone())
                .or_insert_with(|| observed_val.clone());
            self.adapter
                .values
                .entry(item.resource.clone())
                .or_insert(observed_val);
        }
        let has_effective_change = changes.iter().any(|change| {
            self.adapter
                .values
                .get(&change.id)
                .is_none_or(|cur| cur != &change.desired)
        });
        if !has_effective_change {
            return Err(
                "No state change in simulation (already at desired simulated state) / لا يوجد تغيير في حالة المحاكاة (القيمة المحاكاة مطابقة للمطلوب بالفعل)"
                    .into(),
            );
        }
        self.record_simulation(changes, preview_plan.plan_digest.clone())
    }

    fn record_simulation(
        &mut self,
        changes: Vec<pcdx_recovery::Change>,
        digest: String,
    ) -> Result<u64, String> {
        self.last_integrity_check = None;
        self.pending_all = None;
        let mut capture_owner = None;
        let mut summary_rows = Vec::with_capacity(changes.len());
        for change in &changes {
            if let Some(model) = self.adapter.capture.get(&change.id) {
                if capture_owner.is_some_and(|owner| owner != model.owner()) {
                    return Err("Mixed HKCU owners".into());
                }
                capture_owner = Some(model.owner());
            }
            if let Some(model) = self.adapter.user_prefs.get(&change.id) {
                if capture_owner.is_some_and(|owner| owner != model.owner()) {
                    return Err("Mixed HKCU owners".into());
                }
                capture_owner = Some(model.owner());
            }
            let AdapterRead::Observed {
                value,
                policy_controlled: false,
            } = self.adapter.read(&change.id)
            else {
                return Err("Missing simulation snapshot".into());
            };
            summary_rows.push((change.id.as_str().to_owned(), value, change.desired.clone()));
        }
        let prev_seq = self.next_rp_seq;
        self.next_rp_seq += 1;
        let seq = self.next_rp_seq;
        let now_utc = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let marker = format!("PCDX-V7-SIM{seq}");
        let rp = RestorePointVerification {
            verified: true,
            sequence_number: seq,
            previous_max_sequence: prev_seq,
            unique_marker: marker.clone(),
            description: format!("SIMULATED ONLY [{marker}]"),
            created_at_utc: now_utc.clone(),
        };
        let tx_id = self
            .engine
            .apply_transaction(
                digest.clone(),
                capture_owner.unwrap_or("S-1-5-21-0-0-0-1000").into(),
                None,
                rp,
                changes,
                &mut self.adapter,
            )
            .map_err(|e| e.to_string())?;
        let state = self.engine.state(tx_id).map_err(|e| e.to_string())?;
        self.history.push(SimulatedTxSummary {
            tx_id,
            state,
            created_at_utc: now_utc,
            plan_digest: digest,
            restore_point_marker: marker,
            changes: summary_rows,
        });
        self.last_message = Some((
            SeverityTone::Info,
            format!("Simulated transaction #{tx_id} recorded in isolated temp sandbox (zero Windows writes)."),
            format!("تم تسجيل المعاملة المحاكاة #{tx_id} في صندوق محاكاة معزول (صفر تعديلات على ويندوز)."),
        ));
        Ok(tx_id)
    }

    pub fn undo_last(&mut self) -> Result<u64, String> {
        self.last_integrity_check = None;
        self.pending_all = None;
        let latest = self
            .history
            .iter()
            .rev()
            .find(|t| t.state != TransactionState::RolledBack)
            .map(|t| t.tx_id);
        let result = self.engine.undo_last_optimization(&mut self.adapter);
        if let (Some(tx), Err(e)) = (latest, &result) {
            self.recovery_errors.insert(tx, e.to_string());
        }
        self.sync_states();
        let tx_id = result.map_err(|e| e.to_string())?;
        self.last_message = Some((
            SeverityTone::Ok,
            format!("Simulated Undo Last completed for transaction #{tx_id} (no restore point required)."),
            format!("اكتمل التراجع المحاكى عن آخر تحسين للمعاملة #{tx_id} (دون الحاجة لنقطة استعادة)."),
        ));
        Ok(tx_id)
    }

    pub fn restore_selected(&mut self, tx_id: u64) -> Result<(), String> {
        self.last_integrity_check = None;
        self.pending_all = None;
        let tx = self
            .history
            .iter()
            .find(|t| t.tx_id == tx_id)
            .ok_or_else(|| {
                format!("Transaction #{tx_id} not found / المعاملة #{tx_id} غير موجودة")
            })?;
        if tx.state == TransactionState::RolledBack {
            return Err(format!(
                "Transaction #{tx_id} is already restored / المعاملة #{tx_id} مستعادة بالفعل"
            ));
        }
        let names = self
            .selected_restore_resources
            .get(&tx_id)
            .cloned()
            .unwrap_or_default();
        if names.is_empty() {
            return Err("Select at least one resource / اختر تعديلاً واحداً على الأقل".into());
        }
        for name in &names {
            if !tx.changes.iter().any(|(res_id, _, _)| res_id == name) {
                return Err(format!(
                    "Selected resource '{name}' does not belong to transaction #{tx_id} / المورد المحدد «{name}» لا ينتمي إلى المعاملة #{tx_id}"
                ));
            }
        }
        let rids: Vec<ResourceId> = names
            .iter()
            .map(|n| ResourceId::new(n).map_err(|e| e.to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        let result = self
            .engine
            .rollback_transaction(tx_id, &rids, &mut self.adapter);
        self.sync_states();
        result.map_err(|e| {
            let reason = e.to_string();
            self.recovery_errors.insert(tx_id, reason.clone());
            reason
        })?;
        self.selected_restore_resources.remove(&tx_id);
        self.last_message = Some((
            SeverityTone::Ok,
            format!("Simulated selective restore completed for transaction #{tx_id}."),
            format!("اكتملت الاستعادة الانتقائية المحاكاة للمعاملة #{tx_id}."),
        ));
        Ok(())
    }

    pub fn has_pending_restore_all(&self) -> bool {
        self.pending_all.is_some()
    }

    /// Returns `(total_tx, active_tx, pending_rollback_tx)` for Recovery status reporting.
    pub fn journal_summary_stats(&self) -> (usize, usize, usize) {
        let total = self.history.len();
        let active = self
            .history
            .iter()
            .filter(|t| t.state != TransactionState::RolledBack)
            .count();
        let pending = self
            .history
            .iter()
            .filter(|t| t.state == TransactionState::RollingBack)
            .count();
        (total, active, pending)
    }

    pub fn retry_pending_tx(&mut self, tx_id: u64) -> Result<(), String> {
        self.last_integrity_check = None;
        self.pending_all = None;
        let tx = self
            .history
            .iter()
            .find(|t| t.tx_id == tx_id)
            .ok_or_else(|| {
                format!("Transaction #{tx_id} not found / المعاملة #{tx_id} غير موجودة")
            })?;
        if tx.state != TransactionState::RollingBack {
            return Err(format!(
                "Transaction #{tx_id} is not pending rollback / المعاملة #{tx_id} ليست في حالة استرداد معلق"
            ));
        }
        let rids: Vec<ResourceId> = tx
            .changes
            .iter()
            .map(|(res_id, _, _)| ResourceId::new(res_id).map_err(|e| e.to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        let result = self
            .engine
            .rollback_transaction(tx_id, &rids, &mut self.adapter);
        self.sync_states();
        result.map_err(|e| {
            let reason = e.to_string();
            self.recovery_errors.insert(tx_id, reason.clone());
            reason
        })?;
        self.selected_restore_resources.remove(&tx_id);
        self.last_message = Some((
            SeverityTone::Ok,
            format!("Pending rollback retry completed for transaction #{tx_id}."),
            format!("اكتملت إعادة محاولة الاسترداد المعلّق للمعاملة #{tx_id}."),
        ));
        Ok(())
    }

    pub fn review_all(&mut self) -> Result<(), String> {
        self.pending_all = None;
        if self
            .selected_restore_resources
            .values()
            .any(|s| !s.is_empty())
        {
            return Err("Clear selected resources before restoring the whole journal / ألغِ تحديد الموارد قبل استعادة السجل بالكامل".into());
        }
        self.pending_all = Some(
            self.engine
                .restore_all_scope()
                .ok_or("No active transactions / لا توجد معاملات نشطة")?,
        );
        Ok(())
    }

    pub fn restore_all_emergency(&mut self) -> Result<usize, String> {
        self.last_integrity_check = None;
        let scope = self
            .pending_all
            .take()
            .ok_or("Review the nonempty restore scope first / راجع نطاق الاستعادة أولاً")?;
        if self
            .selected_restore_resources
            .values()
            .any(|s| !s.is_empty())
        {
            return Err("Resource selections changed / تغيّر تحديد الموارد".into());
        }
        let result = self
            .engine
            .restore_reviewed_scope(&scope, &mut self.adapter);
        self.sync_states();
        let outcomes = result.map_err(|e| e.to_string())?;
        for o in &outcomes {
            if let Some(id) = &o.conflict_resource {
                self.recovery_errors
                    .insert(o.tx_id, format!("Conflict / تعارض: {}", id.as_str()));
            } else if let Some(id) = &o.adapter_error_resource {
                let detail = o.adapter_error.as_deref().unwrap_or("adapter error");
                self.recovery_errors.insert(
                    o.tx_id,
                    format!("Adapter / محول ({detail}): {}", id.as_str()),
                );
            }
        }
        if let Some(conflict) = outcomes.iter().find(|o| o.conflict_resource.is_some()) {
            let res = conflict
                .conflict_resource
                .as_ref()
                .map(ResourceId::as_str)
                .unwrap_or("unknown");
            return Err(format!(
                "Transaction #{}: recovery conflict / تعارض في الاسترداد: {res}",
                conflict.tx_id
            ));
        }
        if let Some(failed) = outcomes.iter().find(|o| o.adapter_error_resource.is_some()) {
            let res = failed
                .adapter_error_resource
                .as_ref()
                .map(ResourceId::as_str)
                .unwrap_or("unknown");
            let detail = failed.adapter_error.as_deref().unwrap_or("adapter error");
            return Err(format!(
                "Transaction #{}: adapter restore error ({detail}) / تعذر الاستعادة: {res}",
                failed.tx_id
            ));
        }
        self.selected_restore_resources.clear();
        let count = outcomes.len();
        self.last_message = Some((
            SeverityTone::Ok,
            format!("Simulated Emergency Restore All processed {count} transaction(s) without requiring a restore point."),
            format!("أكمل الاسترداد الطارئ المحاكى معالجة {count} معاملة دون الحاجة لنقطة استعادة."),
        ));
        Ok(count)
    }

    pub fn verify_journal(&self) -> Result<(), String> {
        self.engine.verify_journal().map_err(|e| e.to_string())
    }
}

#[derive(Debug, Clone)]
pub enum PendingHighRiskKind {
    Bool(bool),
    Typed(String),
}

#[derive(Debug, Clone)]
pub struct PendingHighRiskPrompt {
    pub id: String,
    pub action: PendingHighRiskKind,
}

/// Complete state for the Optimizer & Recovery GUI areas inside `PcDetectiveApp`.
pub struct OptimizerUiState {
    pub catalog: Catalog,
    pub sub_view: OptimizerSubView,
    pub group_filter: OptimizerCategoryGroup,
    /// Clean hardware/system category filter used in Simple View below the 3 main tabs.
    pub simple_category_filter: SimpleCategoryFilter,
    pub category_filter: Option<Category>,
    pub class_filter: Option<Class>,
    pub status_filter: Option<Status>,
    pub detective_kind_filter: Option<FindingKind>,
    pub search_query: String,
    pub only_real_tweaks: bool,
    /// When `false` (default), tweaks marked `Unavailable` on this PC are hidden to reduce clutter.
    /// In `Advanced View`, users can toggle `Show Unavailable` to inspect them.
    pub show_unavailable: bool,
    /// One-shot UI intent set when the user clicks "Switch to Advanced View" from a Simple View search hint.
    pub request_switch_to_advanced_view: bool,
    /// One-shot intent set right when the user confirms `Apply Changes` so `app.rs` saves a quick
    /// automatic Before idle safety baseline if none exists yet.
    pub request_pre_apply_safety_baseline: bool,
    /// Tracks whether the currently running live Apply batch included any tweak requiring a reboot.
    submitted_requires_restart: bool,
    /// True after a successful Apply Changes batch that included one or more reboot-requiring tweaks.
    pub post_apply_restart_required: bool,
    /// True once the user clicks "Continue Without Restart" on the post-apply restart prompt.
    pub post_apply_restart_dismissed: bool,
    /// Two-step confirmation guard before invoking Windows restart after Apply Changes.
    post_apply_restart_confirm_armed: bool,
    /// One-shot intent handled safely in `app.rs` (blocked in Safe Mode / headless tests).
    pub request_windows_restart_from_optimizer: bool,
    /// Localized status feedback for post-apply restart attempts.
    pub post_apply_restart_feedback: Option<(String, bool)>,
    /// Synced from host `AppSettings::effective_safe_mode()` so post-apply restart is strictly blocked in Safe Mode.
    pub host_safe_mode: bool,
    /// Synced from host `headless_test_mode` so tests never trigger a host Windows restart.
    pub host_headless_test_mode: bool,
    confirm_apply_live: bool,
    pub pending_high_risk: Option<PendingHighRiskPrompt>,
    pending_high_risk_queue: Vec<PendingHighRiskPrompt>,
    open_confirm_after_high_risk: bool,
    pub selections: Selection,
    /// Typed non-boolean & explicit-mode selections (4-mode services with Startup-Only vs Stop,
    /// multi-state HKLM/CPU settings, and explicit per-adapter `tcp.*.<32hex>` / `nic.*.<32hex>`).
    pub typed_selections: BTreeMap<String, String>,
    /// Selected network adapter compact 32-hex GUID (auto-selects active physical Ethernet/Wi-Fi
    /// when a scan completes, never VPN or Hyper-V virtual switches).
    pub selected_nic_guid: Option<String>,
    nic_explicitly_cleared: bool,
    pub expanded_details: BTreeSet<String>,
    /// Expands the inline curated item list inside the featured "Safe to Turn Off" preset card.
    pub safe_to_turn_off_expanded: bool,

    pub scan: Option<Scan>,
    pub scan_timestamp_utc: Option<String>,
    pub scan_error: Option<String>,
    security_page_error: Option<String>,
    pub hardware: Option<HardwareProfile>,
    pub detective: Option<DetectiveReport>,
    pending_scan_rx: Option<Receiver<Result<(Scan, String), String>>>,
    rescan_queued: bool,
    submitted_specs: BTreeMap<String, String>,
    reconcile_on_readback: bool,
    retry_readback_once: bool,
    readback_unconfirmed: BTreeSet<String>,
    pub scan_requested_once: bool,

    live_recovery: recovery_controls::Controls,
    pub host_recovery_status: Option<HostRecoveryReadOnlyStatus>,
    pending_recovery_rx: Option<Receiver<RecoveryProbeResult>>,
    pub recovery_probe_requested_once: bool,

    pub sim_sandbox: Option<SimulatedRecoverySandbox>,
    pub sim_error: Option<String>,
    /// Integrated Gaming Profiles & Safe Export/Import UI state (versioned atomic store).
    pub profiles: OptimizerProfilesUiState,
    /// Integrated Before & After Benchmark comparison UI state (versioned atomic store).
    pub benchmark: OptimizerBenchmarkUiState,
    /// Integrated Read-Only Post-Tweak Health Check UI state (versioned atomic store).
    pub health: OptimizerHealthUiState,
    /// Prevents auto-spawning host PowerShell scans inside deterministic headless unit tests.
    pub disable_auto_scan_for_test: bool,
}

impl Default for OptimizerUiState {
    fn default() -> Self {
        Self::new()
    }
}

impl OptimizerUiState {
    pub fn new() -> Self {
        Self::new_with_data_dir(crate::settings::app_data_directory())
    }

    pub fn new_with_data_dir(data_dir: PathBuf) -> Self {
        let cat = catalog().expect("compiled optimizer catalog must be valid");
        let profiles = OptimizerProfilesUiState::load_from_dir(data_dir.clone(), &cat);
        let benchmark = OptimizerBenchmarkUiState::load_from_dir(data_dir.clone());
        let health = OptimizerHealthUiState::load_from_dir(data_dir);
        Self {
            catalog: cat,
            sub_view: OptimizerSubView::Tweaks,
            group_filter: OptimizerCategoryGroup::All,
            simple_category_filter: SimpleCategoryFilter::All,
            category_filter: None,
            class_filter: None,
            status_filter: None,
            detective_kind_filter: None,
            search_query: String::new(),
            only_real_tweaks: true,
            show_unavailable: false,
            request_switch_to_advanced_view: false,
            request_pre_apply_safety_baseline: false,
            submitted_requires_restart: false,
            post_apply_restart_required: false,
            post_apply_restart_dismissed: false,
            post_apply_restart_confirm_armed: false,
            request_windows_restart_from_optimizer: false,
            post_apply_restart_feedback: None,
            host_safe_mode: false,
            host_headless_test_mode: false,
            confirm_apply_live: false,
            pending_high_risk: None,
            pending_high_risk_queue: Vec::new(),
            open_confirm_after_high_risk: false,
            selections: Selection::new(),
            typed_selections: BTreeMap::new(),
            selected_nic_guid: None,
            nic_explicitly_cleared: false,
            expanded_details: BTreeSet::new(),
            safe_to_turn_off_expanded: false,
            scan: None,
            scan_timestamp_utc: None,
            scan_error: None,
            security_page_error: None,
            hardware: None,
            detective: None,
            pending_scan_rx: None,
            rescan_queued: false,
            submitted_specs: BTreeMap::new(),
            reconcile_on_readback: false,
            retry_readback_once: false,
            readback_unconfirmed: BTreeSet::new(),
            scan_requested_once: false,
            live_recovery: Default::default(),
            host_recovery_status: None,
            pending_recovery_rx: None,
            recovery_probe_requested_once: false,
            sim_sandbox: None,
            sim_error: None,
            profiles,
            benchmark,
            health,
            disable_auto_scan_for_test: false,
        }
    }

    pub fn open_recovery_drawer(&mut self) {
        self.live_recovery.advanced_open = true;
    }

    pub fn expand_tweak_details_from_csv(&mut self, ids_csv: &str) {
        for id in ids_csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            self.expanded_details.insert(id.to_owned());
        }
    }

    pub fn is_live_recovery_ready(&self) -> bool {
        self.live_recovery
            .is_recovery_ready(self.host_recovery_status.as_ref())
    }

    /// Hard Mandatory Recovery Gate: UI tweak toggles, preset batch buttons, profile apply,
    /// and `Apply Changes` stay strictly locked until Step 1 (Safety Backup) is ready (Green).
    pub fn can_mutate_tweaks_in_ui(&self) -> bool {
        self.is_live_recovery_ready()
    }

    pub fn set_recovery_ready_for_test(&mut self, ready: bool) {
        self.live_recovery.set_preview_recovery_state(true, ready);
    }

    pub fn set_preview_recovery_state(&mut self, worker_ok: bool, ready: bool) {
        self.live_recovery
            .set_preview_recovery_state(worker_ok, ready);
        if std::env::var("PCDX_SCREENSHOT_BMP")
            .ok()
            .is_some_and(|v| !v.trim().is_empty())
        {
            self.recovery_probe_requested_once = true;
        }
    }

    pub fn seed_verified_ready_from_settings(&mut self, ts_opt: Option<&str>) {
        self.live_recovery.seed_verified_ready_from_settings(ts_opt);
    }

    pub fn verified_recovery_ready_utc(&self) -> Option<&str> {
        self.live_recovery.verified_recovery_ready_utc()
    }

    pub fn launch_setup_monitoring(&mut self) {
        self.live_recovery.launch_setup_monitoring();
    }

    pub fn launch_setup_thermal_sensor(&mut self) {
        self.live_recovery.launch_setup_thermal_sensor();
    }

    pub fn launch_prepare_recovery(&mut self) {
        self.live_recovery.launch_prepare_recovery();
    }

    pub fn is_recovery_busy(&self) -> bool {
        self.live_recovery.is_busy()
    }

    pub fn active_recovery_op(&self) -> Option<&'static str> {
        self.live_recovery.active_op()
    }

    pub fn is_worker_verified(&self) -> bool {
        self.live_recovery.worker_verified()
    }

    pub fn take_setup_monitoring_succeeded(&mut self) -> bool {
        self.live_recovery.take_setup_monitoring_succeeded()
    }

    pub fn take_setup_thermal_sensor_succeeded(&mut self) -> bool {
        self.live_recovery.take_setup_thermal_sensor_succeeded()
    }

    pub fn thermal_setup_feedback(&self) -> Option<(&str, &str, bool)> {
        self.live_recovery.thermal_setup_feedback()
    }

    pub fn set_thermal_setup_feedback(&mut self, en: String, ar: String, ok: bool) {
        self.live_recovery.set_thermal_setup_feedback(en, ar, ok);
    }

    /// Polls live recovery jobs BEFORE mounting sticky bottom panels so Apply button state,
    /// recovery readiness, and post-apply refresh triggers never lag by a frame.
    pub fn poll_live_recovery_early(&mut self, ctx: &egui::Context, lang: Language) -> bool {
        let completed = self.live_recovery.poll_job_ctx(ctx, lang);
        if completed {
            self.refresh_after_worker();
        }
        completed
    }

    /// Immediately clears all submitted pending selections as soon as `Apply Changes` returns
    /// success so card `Pending` badges and the bottom `X pending changes` counter reset to `0`
    /// instantly instead of lingering while the background `Checking…` refresh finishes.
    /// Any *newer* user edits staged after submit are strictly preserved.
    pub fn clear_submitted_selections_immediately(&mut self) {
        self.confirm_apply_live = false;
        self.readback_unconfirmed.clear();
        for (id, submitted) in &self.submitted_specs {
            if self.typed_selections.get(id) == Some(submitted) {
                self.typed_selections.remove(id);
            }
            if !self.typed_selections.contains_key(id)
                && self
                    .selections
                    .get(id)
                    .is_some_and(|v| (if *v { "1" } else { "0" }) == submitted)
            {
                self.selections.remove(id);
            }
            // Power plans are always staged as boolean `true` when selected.
            if matches!(id.as_str(), "power.balanced" | "power.performance")
                && submitted == "1"
                && self.selections.get(id) == Some(&true)
            {
                self.selections.remove(id);
            }
        }
    }

    fn refresh_after_worker(&mut self) {
        let apply_ok = self.live_recovery.last_apply_succeeded();
        let applied_count = self
            .live_recovery
            .last_apply_outcome()
            .map(|o| o.applied_count)
            .unwrap_or(0);
        let applied = self
            .live_recovery
            .last_apply_outcome()
            .filter(|o| apply_ok && o.applied_count > 0)
            .and_then(|o| o.tx_id);
        self.benchmark
            .record_transactions(applied, &self.live_recovery.restored_production_ids);
        let submitted_needed_restart = std::mem::take(&mut self.submitted_requires_restart);
        if should_prompt_post_apply_restart(
            apply_ok,
            applied_count,
            submitted_needed_restart,
            false,
        ) {
            self.post_apply_restart_required = true;
            self.post_apply_restart_dismissed = false;
            self.post_apply_restart_confirm_armed = false;
            self.post_apply_restart_feedback = None;
        }
        let denied_set: BTreeSet<String> = self
            .live_recovery
            .last_apply_outcome()
            .map(|o| o.denied_ids.iter().cloned().collect())
            .unwrap_or_default();
        if apply_ok && !self.submitted_specs.is_empty() {
            let preview_items: Vec<(String, String)> = self
                .submitted_specs
                .keys()
                .filter(|id| !denied_set.contains(*id))
                .map(|id| {
                    let base = parse_tcp_interface_resource(id)
                        .map(|(b, _, _)| b)
                        .or_else(|| parse_nic_property_resource(id).map(|(b, _, _, _)| b))
                        .unwrap_or(id.as_str());
                    if id == "power.balanced" {
                        (
                            "Windows Power Plan -> Balanced".to_owned(),
                            "خطة طاقة ويندوز ← متوازن".to_owned(),
                        )
                    } else if id == "power.performance" {
                        (
                            "Windows Power Plan -> High Performance".to_owned(),
                            "خطة طاقة ويندوز ← أداء عالٍ".to_owned(),
                        )
                    } else if let Some(def) = self.catalog.get(base) {
                        (
                            plain_tweak_title(def, Language::English).to_owned(),
                            plain_tweak_title(def, Language::Arabic).to_owned(),
                        )
                    } else {
                        (id.clone(), id.clone())
                    }
                })
                .collect();
            if !preview_items.is_empty() {
                self.live_recovery.last_applied_batch_preview = preview_items;
            }
            self.clear_submitted_selections_immediately();
            for denied_id in &denied_set {
                self.submitted_specs.remove(denied_id);
            }
        }
        if self.disable_auto_scan_for_test {
            return;
        }
        self.reconcile_on_readback = apply_ok && !self.submitted_specs.is_empty();
        self.retry_readback_once = self.reconcile_on_readback;
        self.trigger_async_readonly_scan();
        self.trigger_async_recovery_probe();
    }

    fn is_submitted_spec_verified_by_scan(&self, id: &str, submitted: &str) -> bool {
        let Some(scan) = self.scan.as_ref() else {
            return false;
        };
        if self.is_typed_selection_noop(id, submitted) {
            return true;
        }
        if matches!(id, "power.balanced" | "power.performance") && submitted == "1" {
            let target_guid = if id == "power.balanced" {
                power_scheme::BALANCED
            } else {
                power_scheme::PERFORMANCE
            };
            return PowerSchemes::from_scan(scan)
                .is_ok_and(|p| p.active().eq_ignore_ascii_case(target_guid));
        }
        if matches!(submitted, "0" | "1") {
            let want_on = submitted == "1";
            if let Some(def) = self.catalog.get(id) {
                let obs = pcdx_optimizer::scan::observe(def, scan);
                if let Some(cur) = verified_explicit_bool(def, &obs, scan) {
                    return cur == want_on;
                }
            }
        }
        false
    }

    fn reconcile_submitted_specs(&mut self) {
        if !std::mem::take(&mut self.reconcile_on_readback) {
            return;
        }
        let can_retry = std::mem::take(&mut self.retry_readback_once);
        self.readback_unconfirmed.clear();
        for (id, submitted) in std::mem::take(&mut self.submitted_specs) {
            let has_staged_typed = self.typed_selections.contains_key(&id);
            let has_staged_bool = self.selections.contains_key(&id);
            let typed_match = self.typed_selections.get(&id) == Some(&submitted);
            let bool_match = !has_staged_typed
                && self
                    .selections
                    .get(&id)
                    .is_some_and(|v| (if *v { "1" } else { "0" }) == submitted);
            // Preserve newer user edits staged after the previous Apply submit.
            if (has_staged_typed || has_staged_bool) && !typed_match && !bool_match {
                continue;
            }
            if !self.is_submitted_spec_verified_by_scan(&id, &submitted) {
                if can_retry {
                    self.submitted_specs.insert(id, submitted);
                } else {
                    self.readback_unconfirmed.insert(id);
                }
            } else if typed_match {
                self.typed_selections.remove(&id);
            } else if bool_match {
                self.selections.remove(&id);
            }
        }
        if !self.submitted_specs.is_empty() {
            self.reconcile_on_readback = true;
            self.rescan_queued = true;
        }
    }

    /// Prepare the complete saved selection before showing the existing Apply confirmation.
    pub fn review_saved_profile(
        &mut self,
        profile: &pcdx_optimizer::profiles::OptimizerProfile,
        lang: Language,
    ) -> Result<(), String> {
        if !self.can_mutate_tweaks_in_ui() {
            return Err(recovery_lock_prompt_logical(lang).into());
        }
        if !self.selections.is_empty()
            || !self.typed_selections.is_empty()
            || self.live_recovery.is_busy()
        {
            return Err(tr_logical(
                lang,
                "Finish the current staged changes first.",
                "أكمل مراجعة التغييرات المعلّقة أولاً.",
            )
            .into());
        }
        let scan = self
            .scan
            .as_ref()
            .filter(|_| !self.is_scanning() && self.scan_error.is_none())
            .ok_or_else(|| {
                tr_logical(lang, "Refresh system state first.", "حدّث حالة النظام أولاً.").to_owned()
            })?;
        if !pcdx_optimizer::scan::gaming_clear(scan) {
            return Err(tr_logical(
                lang,
                "Gaming safety verification is required.",
                "يلزم التحقق من بوابة أمان اللعب.",
            )
            .into());
        }
        let build = scan
            .get("os")
            .filter(|o| o.toggle() == Some(true))
            .and_then(|o| o.rows[0].key.parse::<u32>().ok());
        let meta = &profile.compatibility;
        let is_generic_client_edition = meta.target_edition.as_deref().is_some_and(|e| {
            let low = e.trim().to_ascii_lowercase();
            low == "windows 10/11 client" || low == "windows client"
        });
        if !build.is_some_and(|b| {
            meta.min_windows_build.is_none_or(|min| b >= min)
                && meta.max_windows_build.is_none_or(|max| b <= max)
        }) || (!is_generic_client_edition
            && !meta.target_edition.as_deref().is_none_or(|e| {
                scan.get("edition").is_some_and(|o| {
                    o.status == Status::Known
                        && matches!(o.rows.as_slice(), [r] if r.key.eq_ignore_ascii_case(e))
                })
            }))
        {
            return Err(tr_logical(
                lang,
                "Windows does not match the profile requirements.",
                "لم يتم التحقق من توافق ويندوز مع متطلبات الملف.",
            )
            .into());
        }
        let mut toggles = Selection::new();
        let mut typed = BTreeMap::new();
        let mut power_selected = false;
        let has_other_enabled_power = |cur_id: &str| -> bool {
            let other = if cur_id == "power.balanced" {
                "power.performance"
            } else {
                "power.balanced"
            };
            profile.entries.iter().any(|e| e.id == other && e.desired)
        };
        for entry in &profile.entries {
            let id = &entry.id;
            let unavailable = || {
                format!(
                    "{} · {}",
                    id,
                    tr_logical(
                        lang,
                        "Cannot stage this setting on this device.",
                        "تعذّر تجهيز هذا الإعداد على هذا الجهاز."
                    )
                )
            };
            let def = self.catalog.get(id).ok_or_else(unavailable)?;
            if id == UPDATES_DELIVERY_OPT_RESOURCE {
                if !has_production_adapter(id) || !pcdx_optimizer::scan::supported(def, scan) {
                    return Err(unavailable());
                }
                let obs = pcdx_optimizer::scan::observe(def, scan);
                if obs.status != Status::Known {
                    return Err(unavailable());
                }
                typed.insert(
                    id.clone(),
                    if entry.desired {
                        "absent".into()
                    } else {
                        "0".into()
                    },
                );
                continue;
            }
            if !has_production_adapter(id)
                || is_multi_state_tweak(id)
                || !pcdx_optimizer::scan::supported(def, scan)
            {
                return Err(unavailable());
            }
            if matches!(id.as_str(), "power.balanced" | "power.performance") {
                if !entry.desired && has_other_enabled_power(id) {
                    // Mutually exclusive partner plan is enabled in the same profile; skip the redundant OFF entry.
                    continue;
                }
                let schemes = PowerSchemes::from_scan(scan).map_err(|_| unavailable())?;
                let guid = if id == "power.balanced" {
                    power_scheme::BALANCED
                } else {
                    power_scheme::PERFORMANCE
                };
                if !entry.desired || power_selected || !schemes.contains_scheme(guid) {
                    return Err(unavailable());
                }
                power_selected = true;
                toggles.insert(id.clone(), true);
                continue;
            }
            let obs = pcdx_optimizer::scan::observe(def, scan);
            let (status, _) = plain_state_for_tweak(def, &obs, Some(scan), false, lang);
            let display_on = match status {
                PlainToggleState::Ready { display_on, .. } => display_on,
                PlainToggleState::Unavailable(_)
                    if entry.desired && can_reenable_guarded_service(def, scan, &obs) =>
                {
                    false
                }
                _ => return Err(unavailable()),
            };
            if is_any_production_service(id) {
                if display_on != entry.desired {
                    typed.insert(
                        id.clone(),
                        if entry.desired {
                            "manual:keep"
                        } else {
                            "disabled:keep"
                        }
                        .into(),
                    );
                }
            } else {
                toggles.insert(id.clone(), entry.desired);
            }
        }
        let mut high_risk_prompts: Vec<PendingHighRiskPrompt> = Vec::new();
        let mut safe_toggles = Selection::new();
        let mut safe_typed = BTreeMap::new();
        for (id, desired) in toggles {
            if is_high_risk_warning_tweak(&id) {
                high_risk_prompts.push(PendingHighRiskPrompt {
                    id,
                    action: PendingHighRiskKind::Bool(desired),
                });
            } else {
                safe_toggles.insert(id, desired);
            }
        }
        for (id, spec) in typed {
            if is_high_risk_warning_tweak(&id) {
                high_risk_prompts.push(PendingHighRiskPrompt {
                    id,
                    action: PendingHighRiskKind::Typed(spec),
                });
            } else {
                safe_typed.insert(id, spec);
            }
        }
        self.selections = safe_toggles;
        self.typed_selections = safe_typed;
        self.pending_high_risk = None;
        self.pending_high_risk_queue.clear();
        self.open_confirm_after_high_risk = false;
        if let Some(first_hr) = high_risk_prompts.first().cloned() {
            self.pending_high_risk = Some(first_hr);
            self.pending_high_risk_queue = high_risk_prompts.into_iter().skip(1).collect();
            self.open_confirm_after_high_risk = true;
            self.confirm_apply_live = false;
        } else {
            self.confirm_apply_live = !self.effective_live_pending_spec_entries().is_empty();
        }
        self.sub_view = OptimizerSubView::Tweaks;
        Ok(())
    }

    pub fn set_confirm_apply_for_preview(&mut self, open: bool) {
        self.confirm_apply_live = open;
    }

    /// Cleanly dismisses any open Optimizer / Profiles / Recovery confirmation modal on `Esc`.
    /// Returns `true` when a modal was closed.
    pub fn dismiss_active_modal(&mut self) -> bool {
        if self.pending_high_risk.is_some() || !self.pending_high_risk_queue.is_empty() {
            self.pending_high_risk = None;
            self.pending_high_risk_queue.clear();
            return true;
        }
        if self.confirm_apply_live {
            self.confirm_apply_live = false;
            return true;
        }
        if self.live_recovery.dismiss_confirm() {
            return true;
        }
        if self.profiles.dismiss_active_dialog() {
            return true;
        }
        false
    }

    /// Returns the actual live production tweaks staged by the user that would change
    /// Windows from its currently verified state (eliminating no-op unchanged entries when
    /// a verified scan is present).
    pub fn effective_live_pending_changes(&self) -> Vec<(String, bool)> {
        let mut out = Vec::new();
        for (id, &desired) in &self.selections {
            if !has_production_adapter(id) {
                continue;
            }
            if let (Some(scan), Some(def)) = (self.scan.as_ref(), self.catalog.get(id)) {
                if matches!(id.as_str(), "power.balanced" | "power.performance") {
                    if !desired {
                        continue;
                    }
                    if let Ok(schemes) = PowerSchemes::from_scan(scan) {
                        let target_guid = if id == "power.balanced" {
                            power_scheme::BALANCED
                        } else {
                            power_scheme::PERFORMANCE
                        };
                        if schemes.active().eq_ignore_ascii_case(target_guid) {
                            continue;
                        }
                    }
                } else {
                    let obs = pcdx_optimizer::scan::observe(def, scan);
                    if let Some(cur) = verified_explicit_bool(def, &obs, scan) {
                        if cur == desired {
                            continue;
                        }
                    }
                }
            }
            out.push((id.clone(), desired));
        }
        out
    }

    /// Returns the full unified list of pending worker spec entries `(resource_id, value_spec)`,
    /// merging boolean `selections` with typed `typed_selections` (4-mode services, multi-state
    /// HKLM/CPU settings, and explicit per-adapter NIC/TCP targets) and filtering verified no-ops.
    pub fn effective_live_pending_spec_entries(&self) -> Vec<(String, String)> {
        let mut merged: BTreeMap<String, String> = BTreeMap::new();
        for (id, desired) in self.effective_live_pending_changes() {
            if self.typed_selections.contains_key(&id) {
                continue;
            }
            merged.insert(id, if desired { "1".into() } else { "0".into() });
        }
        for (id, spec_val) in &self.typed_selections {
            let valid_target = has_production_adapter(id)
                || parse_tcp_interface_resource(id).is_some()
                || parse_nic_property_resource(id).is_some();
            if !valid_target {
                continue;
            }
            if self.is_typed_selection_noop(id, spec_val) {
                continue;
            }
            merged.insert(id.clone(), spec_val.clone());
        }
        merged.into_iter().collect()
    }

    fn is_typed_selection_noop(&self, id: &str, spec_val: &str) -> bool {
        let Some(scan) = self.scan.as_ref() else {
            return false;
        };
        if is_any_production_service(id) {
            if let Some(def) = self.catalog.get(id) {
                let obs = pcdx_optimizer::scan::observe(def, scan);
                if let Some(cur) = UiServiceSnapshot::from_obs(&obs) {
                    let (want_mode, stop_now) = parse_service_spec_parts(spec_val);
                    return cur.start_mode == want_mode && (!stop_now || !cur.running);
                }
            }
            return false;
        }
        if matches!(
            id,
            REG_NETWORK_THROTTLING_RESOURCE
                | REG_POWER_THROTTLING_OFF_RESOURCE
                | REG_WIN32_PRIORITY_RESOURCE
                | REG_ENABLE_PREFETCHER_RESOURCE
                | REG_ALLOW_GAMEDVR_RESOURCE
                | REG_ALLOW_TELEMETRY_RESOURCE
                | REG_EXCLUDE_WU_DRIVERS_RESOURCE
                | BACKGROUND_POLICY_RESOURCE
                | GAMING_FULLSCREEN_OPT_RESOURCE
                | UPDATES_DELIVERY_OPT_RESOURCE
                | GAMING_MMCSS_RESPONSIVENESS_RESOURCE
                | GAMING_MMCSS_PRIORITY_RESOURCE
        ) {
            if let Some(def) = self.catalog.get(id) {
                let obs = pcdx_optimizer::scan::observe(def, scan);
                return dword_reading(&obs, &def.target).matches(spec_val);
            }
            return false;
        }
        if id == VISUAL_MENU_DELAY_RESOURCE {
            if let Some(def) = self.catalog.get(id) {
                let obs = pcdx_optimizer::scan::observe(def, scan);
                if let Some(cur_opt) = string_reading(&obs, &def.target) {
                    return match cur_opt {
                        None => spec_val.eq_ignore_ascii_case("absent"),
                        Some(s) => s.eq_ignore_ascii_case(spec_val),
                    };
                }
            }
            return false;
        }
        if id == CPU_AC_MAXIMUM_RESOURCE {
            if let Some(def) = self.catalog.get(id) {
                let obs = pcdx_optimizer::scan::observe(def, scan);
                if let (Some(cur), Ok(want)) =
                    (parse_cpu_ac_max_from_obs(&obs), spec_val.parse::<u32>())
                {
                    return cur == want;
                }
            }
            return false;
        }
        if let Some((base_id, _, braced_guid)) = parse_tcp_interface_resource(id) {
            if let Some(compact) = normalize_guid_compact(&braced_guid) {
                return tcp_reading(scan, base_id, &compact).matches(spec_val);
            }
            return false;
        }
        if let Some((base_id, _, _, braced_guid)) = parse_nic_property_resource(id) {
            if let (Some(compact), Some((_, want_val))) = (
                normalize_guid_compact(&braced_guid),
                spec_val.split_once(':'),
            ) {
                if let Some(info) = driver_nic_property_info(scan, base_id, &compact) {
                    return info
                        .current_registry_value
                        .eq_ignore_ascii_case(want_val.trim());
                }
            }
        }
        false
    }

    /// Selects or clears the target network adapter GUID, pruning stale per-adapter staged
    /// TCP/NIC changes that belonged to a previously selected adapter.
    pub fn select_network_adapter(&mut self, guid_opt: Option<&str>) {
        self.confirm_apply_live = false;
        let next_guid = guid_opt.and_then(normalize_guid_compact);
        if self.selected_nic_guid != next_guid {
            self.typed_selections.retain(|id, _| {
                if let Some((_, _, braced)) = parse_tcp_interface_resource(id) {
                    return next_guid.as_deref() == normalize_guid_compact(&braced).as_deref();
                }
                if let Some((_, _, _, braced)) = parse_nic_property_resource(id) {
                    return next_guid.as_deref() == normalize_guid_compact(&braced).as_deref();
                }
                true
            });
        }
        self.selected_nic_guid = next_guid;
        self.nic_explicitly_cleared = self.selected_nic_guid.is_none();
    }

    pub fn open_high_risk_modal_for_preview(&mut self, id: &str) {
        let trimmed = id.trim();
        if self.catalog.contains_key(trimmed) {
            let action = if is_any_production_service(trimmed) {
                PendingHighRiskKind::Typed("disabled:keep".into())
            } else if is_multi_state_tweak(trimmed) {
                PendingHighRiskKind::Typed("0".into())
            } else {
                PendingHighRiskKind::Bool(false)
            };
            self.pending_high_risk = Some(PendingHighRiskPrompt {
                id: trimmed.to_owned(),
                action,
            });
        }
    }

    pub fn clear_all_selections(&mut self) {
        self.selections.clear();
        self.typed_selections.clear();
        self.confirm_apply_live = false;
        self.sim_error = None;
    }

    /// Stages all applicable items from the curated "Safe to Turn Off (Unnecessary Windows Clutter)"
    /// list into `selections` / `typed_selections` for Dry Run & Review without modifying Windows.
    /// Automatically skips items that are already OFF, policy-locked, or unavailable on this PC.
    /// Returns the count of safe picks currently staged.
    pub fn stage_all_safe_to_turn_off_picks(&mut self) -> usize {
        self.confirm_apply_live = false;
        let scan_opt = self.scan.as_ref();
        let mut staged = 0usize;
        for &(id, spec) in SAFE_TO_TURN_OFF_CURATED_SPECS {
            let Some(def) = self.catalog.get(id) else {
                continue;
            };
            if is_multi_state_tweak(id) {
                if let Some(scan) = scan_opt {
                    let obs = pcdx_optimizer::scan::observe(def, scan);
                    if obs.status != Status::Known
                        || dword_reading(&obs, &def.target) == DwordReading::Unknown
                    {
                        continue;
                    }
                    if dword_reading(&obs, &def.target).matches(spec) {
                        self.typed_selections.remove(id);
                        continue;
                    }
                }
                self.selections.remove(id);
                self.typed_selections.insert(id.to_owned(), spec.to_owned());
                staged += 1;
            } else {
                if let Some(scan) = scan_opt {
                    let obs = pcdx_optimizer::scan::observe(def, scan);
                    if !tweak_card_can_toggle(def, &obs, scan) {
                        continue;
                    }
                    if verified_explicit_bool(def, &obs, scan) == Some(false) {
                        self.selections.remove(id);
                        continue;
                    }
                }
                self.typed_selections.remove(id);
                self.selections.insert(id.to_owned(), false);
                staged += 1;
            }
        }
        staged
    }

    pub fn clear_safe_to_turn_off_picks(&mut self) {
        self.confirm_apply_live = false;
        for &(id, _) in SAFE_TO_TURN_OFF_CURATED_SPECS {
            self.selections.remove(id);
            self.typed_selections.remove(id);
        }
    }

    pub fn count_staged_safe_to_turn_off_picks(&self) -> usize {
        SAFE_TO_TURN_OFF_CURATED_SPECS
            .iter()
            .filter(|&&(id, spec)| {
                if is_multi_state_tweak(id) {
                    self.typed_selections.get(id).map(String::as_str) == Some(spec)
                        && !self.is_typed_selection_noop(id, spec)
                } else {
                    self.selections.get(id) == Some(&false)
                }
            })
            .count()
    }

    /// Stages all applicable items from the curated `Biggest Impact` list into `selections` /
    /// `typed_selections` without modifying Windows until the user clicks `Apply Changes`.
    pub fn stage_all_biggest_impact_picks(&mut self) -> usize {
        self.confirm_apply_live = false;
        let mut staged = 0usize;
        for &(id, spec) in BIGGEST_IMPACT_TWEAK_SPECS {
            if id == "power.performance" {
                let can_stage_perf = self.scan.as_ref().is_none_or(|scan| {
                    PowerSchemes::from_scan(scan).is_ok_and(|p| {
                        p.contains_scheme(power_scheme::PERFORMANCE)
                            && !p.active().eq_ignore_ascii_case(power_scheme::PERFORMANCE)
                    })
                });
                if can_stage_perf {
                    self.select_power_plan("power.performance");
                    staged += 1;
                }
                continue;
            }
            if is_multi_state_tweak(id) {
                let skip_or_noop = if let Some(scan) = self.scan.as_ref() {
                    if self.is_typed_selection_noop(id, spec) {
                        Some(true)
                    } else if let Some(def) = self.catalog.get(id) {
                        let obs = pcdx_optimizer::scan::observe(def, scan);
                        (obs.status != Status::Known).then_some(false)
                    } else {
                        Some(false)
                    }
                } else if !self.catalog.contains_key(id) {
                    Some(false)
                } else {
                    None
                };
                match skip_or_noop {
                    Some(true) => {
                        self.typed_selections.remove(id);
                        continue;
                    }
                    Some(false) => continue,
                    None => {}
                }
                self.selections.remove(id);
                self.typed_selections.insert(id.to_owned(), spec.to_owned());
                staged += 1;
            } else {
                let want = spec == "1";
                let skip_or_already = if let Some(def) = self.catalog.get(id) {
                    if let Some(scan) = self.scan.as_ref() {
                        let obs = pcdx_optimizer::scan::observe(def, scan);
                        if !tweak_card_can_toggle(def, &obs, scan) {
                            Some(false)
                        } else if verified_explicit_bool(def, &obs, scan) == Some(want) {
                            Some(true)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    Some(false)
                };
                match skip_or_already {
                    Some(true) => {
                        self.selections.remove(id);
                        continue;
                    }
                    Some(false) => continue,
                    None => {}
                }
                self.typed_selections.remove(id);
                self.selections.insert(id.to_owned(), want);
                staged += 1;
            }
        }
        staged
    }

    pub fn clear_biggest_impact_picks(&mut self) {
        self.confirm_apply_live = false;
        for &(id, _) in BIGGEST_IMPACT_TWEAK_SPECS {
            self.selections.remove(id);
            self.typed_selections.remove(id);
        }
    }

    pub fn count_staged_biggest_impact_picks(&self) -> usize {
        BIGGEST_IMPACT_TWEAK_SPECS
            .iter()
            .filter(|&&(id, spec)| {
                if id == "power.performance" {
                    self.selections.get(id) == Some(&true)
                } else if is_multi_state_tweak(id) {
                    self.typed_selections.get(id).map(String::as_str) == Some(spec)
                        && !self.is_typed_selection_noop(id, spec)
                } else {
                    self.selections.get(id) == Some(&(spec == "1"))
                }
            })
            .count()
    }

    /// Computes linked OS settings that the worker will auto-include so the confirmation dialog
    /// discloses them transparently before UAC (matches `plan_apply_changes` in `interactive.rs`).
    pub fn dependent_auto_included_changes(staged: &[(String, bool)]) -> Vec<(String, bool)> {
        let mut auto = Vec::new();
        let appcap = staged
            .iter()
            .find(|(id, _)| id == "reg.appcaptureenabled")
            .map(|(_, v)| *v);
        let has_gamedvr = staged.iter().any(|(id, _)| id == "reg.gamedvr-enabled");
        if let Some(target) = appcap {
            if !has_gamedvr {
                auto.push(("reg.gamedvr-enabled".to_owned(), target));
            }
        }
        auto
    }

    /// Stages or unstages a single mutually exclusive Windows power plan (`power.balanced` or
    /// `power.performance`). Selecting the currently active Windows plan clears any pending change.
    pub fn select_power_plan(&mut self, target_id: &str) {
        self.confirm_apply_live = false;
        self.selections.remove("power.balanced");
        self.selections.remove("power.performance");
        let target_guid = if target_id == "power.balanced" {
            power_scheme::BALANCED
        } else {
            power_scheme::PERFORMANCE
        };
        let already_active = self.scan.as_ref().is_some_and(|scan| {
            PowerSchemes::from_scan(scan)
                .is_ok_and(|p| p.active().eq_ignore_ascii_case(target_guid))
        });
        if !already_active {
            self.selections.insert(target_id.to_owned(), true);
        }
    }

    pub fn is_scanning(&self) -> bool {
        self.pending_scan_rx.is_some()
    }

    pub fn is_probing_recovery(&self) -> bool {
        self.pending_recovery_rx.is_some()
    }

    /// Trigger a single-shot asynchronous read-only Windows scan (exits immediately when done).
    pub fn trigger_async_readonly_scan(&mut self) {
        if self.pending_scan_rx.is_some() {
            self.rescan_queued = true;
            return;
        }
        self.scan_requested_once = true;
        self.scan_error = None;
        let (tx, rx) = crossbeam_channel::bounded(1);
        let spawned = std::thread::Builder::new()
            .name("pcdx_opt_scan".to_owned())
            .spawn(move || {
                let res = inspect().map(|s| {
                    let ts = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
                    (s, ts)
                });
                let _ = tx.send(res);
            });
        match spawned {
            Ok(_) => self.pending_scan_rx = Some(rx),
            Err(e) => self.scan_error = Some(format!("Failed to start read-only scan thread: {e}")),
        }
    }

    /// Trigger a single-shot read-only host recovery status probe (never creates restore points).
    /// Preserves the last verified worker boundary while the refresh probe is in flight so
    /// Recovery status and tweak controls never momentarily flicker back to Red/Locked.
    pub fn trigger_async_recovery_probe(&mut self) {
        if self.pending_recovery_rx.is_some() {
            return;
        }
        self.recovery_probe_requested_once = true;
        let (tx, rx) = crossbeam_channel::bounded(1);
        let spawned = std::thread::Builder::new()
            .name("pcdx_rec_probe".to_owned())
            .spawn(move || {
                let status = HostRecoveryReadOnlyStatus::probe_read_only();
                let worker_boundary = recovery_controls::check_worker_install_boundary();
                let _ = tx.send(RecoveryProbeResult {
                    status,
                    worker_boundary,
                });
            });
        match spawned {
            Ok(_) => self.pending_recovery_rx = Some(rx),
            Err(error) => self
                .live_recovery
                .set_worker_boundary(Some(Err(error.to_string()))),
        }
    }

    /// Poll completed single-shot scans (returns `true` while an on-demand scan is still in flight).
    pub fn poll_async_jobs(&mut self) -> bool {
        if let Some(rx) = &self.pending_scan_rx {
            match rx.try_recv() {
                Ok(Ok((scan, ts))) => {
                    if !self.rescan_queued {
                        self.apply_scan_result(scan, ts);
                    }
                    self.pending_scan_rx = None;
                }
                Ok(Err(err)) => {
                    self.scan_error = Some(err);
                    self.pending_scan_rx = None;
                }
                Err(crossbeam_channel::TryRecvError::Disconnected) => {
                    self.scan_error =
                        Some("Read-only scan stopped before returning a result".into());
                    self.pending_scan_rx = None;
                }
                Err(crossbeam_channel::TryRecvError::Empty) => {}
            }
        }
        if self.pending_scan_rx.is_none() && std::mem::take(&mut self.rescan_queued) {
            self.trigger_async_readonly_scan();
        }
        if let Some(rx) = &self.pending_recovery_rx {
            match rx.try_recv() {
                Ok(status) => {
                    self.live_recovery
                        .set_worker_boundary(Some(status.worker_boundary));
                    self.host_recovery_status = Some(status.status);
                    self.pending_recovery_rx = None;
                }
                Err(crossbeam_channel::TryRecvError::Disconnected) => {
                    self.live_recovery.set_worker_boundary(Some(Err(
                        "Recovery probe disconnected / انقطع فحص الاسترداد".into(),
                    )));
                    self.pending_recovery_rx = None;
                }
                Err(crossbeam_channel::TryRecvError::Empty) => {}
            }
        }
        let health_busy = self.health.poll_async();
        self.pending_scan_rx.is_some() || self.pending_recovery_rx.is_some() || health_busy
    }

    /// Apply a completed or test-injected read-only `Scan` without touching Windows.
    pub fn apply_scan_result(&mut self, scan: Scan, timestamp_utc: String) {
        if let Some(model) = self
            .sim_sandbox
            .as_mut()
            .and_then(|s| s.adapter.power.as_mut())
        {
            model.refresh(&scan);
        }
        if let Some(sandbox) = self.sim_sandbox.as_mut() {
            for (id, value) in &mut sandbox.adapter.capture {
                let fresh = self
                    .catalog
                    .get(id.as_str())
                    .ok_or_else(|| "Unknown capture preference".to_string())
                    .and_then(|def| CaptureValue::from_scan(def, &scan));
                value.refresh(fresh);
            }
            for (id, pref) in &mut sandbox.adapter.user_prefs {
                let fresh = self
                    .catalog
                    .get(id.as_str())
                    .ok_or_else(|| "Unknown user preference".to_string())
                    .and_then(|def| UserPreferenceModel::from_scan(def, &scan));
                pref.refresh(fresh);
            }
            for (id, svc) in &mut sandbox.adapter.services {
                let fresh = self
                    .catalog
                    .get(id.as_str())
                    .ok_or_else(|| "Unknown service".to_string())
                    .and_then(|def| ServiceModel::from_scan(def, &scan));
                svc.refresh(fresh);
            }
            for (id, nic) in &mut sandbox.adapter.nics {
                let fresh = self
                    .catalog
                    .get(id.as_str())
                    .ok_or_else(|| "Unknown Ethernet NIC property".to_string())
                    .and_then(|def| NicPropertyModel::from_scan(def, &scan));
                nic.refresh(fresh);
            }
            for (id, feat) in &mut sandbox.adapter.optional_features {
                let fresh = self
                    .catalog
                    .get(id.as_str())
                    .ok_or_else(|| "Unknown optional feature".to_string())
                    .and_then(|def| OptionalFeatureModel::from_scan(def, &scan));
                feat.refresh(fresh);
            }
            let tracked_ids: Vec<ResourceId> =
                sandbox.adapter.baseline_values.keys().cloned().collect();
            for id in tracked_ids {
                let Some(def) = self.catalog.get(id.as_str()) else {
                    sandbox.adapter.values.remove(&id);
                    continue;
                };
                let obs = pcdx_optimizer::scan::observe(def, &scan);
                match obs.status {
                    Status::Known => {
                        sandbox.adapter.policy_controlled_values.remove(&id);
                        if let Some(fresh_bool) = obs.toggle() {
                            let fresh_val = Some(Value::Bool(fresh_bool));
                            let prev_baseline = sandbox.adapter.baseline_values.get(&id).cloned();
                            if prev_baseline.as_ref() != Some(&fresh_val) {
                                // External change observed on Windows: reflect it so rollback detects conflict.
                                sandbox
                                    .adapter
                                    .baseline_values
                                    .insert(id.clone(), fresh_val.clone());
                                sandbox.adapter.values.insert(id, fresh_val);
                            } else {
                                // Resource returned after being unavailable.
                                sandbox.adapter.values.entry(id).or_insert(fresh_val);
                            }
                        } else {
                            sandbox.adapter.values.remove(&id);
                        }
                    }
                    Status::PolicyControlled => {
                        sandbox.adapter.policy_controlled_values.insert(id);
                    }
                    Status::Unavailable
                    | Status::AccessDenied
                    | Status::Unsupported
                    | Status::Unknown => {
                        sandbox.adapter.policy_controlled_values.remove(&id);
                        sandbox.adapter.values.remove(&id);
                    }
                }
            }
        }
        if let Some(ref selected_guid) = self.selected_nic_guid.clone() {
            let adapters = discovered_network_adapters(&scan);
            if !adapters.iter().any(|a| &a.guid_compact == selected_guid) {
                self.select_network_adapter(None);
                self.nic_explicitly_cleared = false;
            }
        }
        if self.selected_nic_guid.is_none() && !self.nic_explicitly_cleared {
            self.selected_nic_guid = preferred_active_physical_adapter(&scan);
        }
        self.hardware = Some(detect(&scan));
        self.detective = Some(investigate(&self.catalog, &scan));
        self.scan = Some(scan);
        self.reconcile_submitted_specs();
        self.scan_timestamp_utc = Some(timestamp_utc);
        self.scan_error = None;
    }

    /// Release temporary UI expansion caches when navigating away to Detective.
    /// Preserves user selections and the last scan snapshot while stopping any unnecessary work.
    pub fn release_transient_caches(&mut self) {
        self.expanded_details.clear();
        self.sim_error = None;
    }

    pub fn current_preview(&self) -> Preview {
        let empty = Scan::new();
        let scan_ref = self.scan.as_ref().unwrap_or(&empty);
        preview(&self.catalog, scan_ref, &self.selections)
    }

    fn power_rehearsal(&self) -> Result<(PowerSchemes, pcdx_recovery::Change), String> {
        let scan = self
            .scan
            .as_ref()
            .ok_or("Inspect Windows first / افحص ويندوز أولاً")?;
        let model = match self
            .sim_sandbox
            .as_ref()
            .and_then(|s| s.adapter.power.as_ref())
        {
            Some(existing) => existing.clone(),
            None => PowerSchemes::from_scan(scan)?,
        };
        let change = model.proposed_change(&self.catalog, scan, &self.selections)?;
        Ok((model, change))
    }

    fn only_capture_preferences(&self) -> bool {
        !self.selections.is_empty()
            && self
                .selections
                .keys()
                .all(|id| capture_preferences::candidate(id))
    }

    fn only_user_preferences(&self) -> bool {
        !self.selections.is_empty()
            && self
                .selections
                .keys()
                .all(|id| user_preferences::is_candidate(id))
    }

    fn user_pref_rehearsal(
        &self,
    ) -> Result<Vec<(ResourceId, UserPreferenceModel, Option<Value>)>, String> {
        let scan = self
            .scan
            .as_ref()
            .ok_or("Inspect Windows first / افحص ويندوز أولاً")?;
        let mut steps = Vec::new();
        for (id, desired_enabled) in &self.selections {
            let def = self.catalog.get(id).ok_or("Unknown preference")?;
            let raw = UserPreferenceModel::from_scan(def, scan)?;
            let resource = ResourceId::new(id).map_err(|e| e.to_string())?;
            let model = self
                .sim_sandbox
                .as_ref()
                .and_then(|s| s.adapter.user_prefs.get(&resource))
                .cloned()
                .unwrap_or(raw);
            model.check_scope()?;
            let target_val = model.desired_for_toggle(*desired_enabled)?;
            if model.current_value() != target_val {
                steps.push((resource, model, target_val));
            }
        }
        if steps.is_empty() {
            return Err("No user preference changes / لا توجد تغييرات على تفضيلات المستخدم".into());
        }
        Ok(steps)
    }

    fn service_rehearsal(
        &self,
    ) -> Result<Vec<(ResourceId, ServiceModel, pcdx_recovery::Change)>, String> {
        let scan = self
            .scan
            .as_ref()
            .ok_or("Inspect Windows first / افحص ويندوز أولاً")?;
        let empty = BTreeMap::new();
        let existing = self
            .sim_sandbox
            .as_ref()
            .map(|s| &s.adapter.services)
            .unwrap_or(&empty);
        service_simulation::plan_service_rehearsal(&self.catalog, scan, &self.selections, existing)
    }

    fn nic_rehearsal(
        &self,
    ) -> Result<Vec<(ResourceId, NicPropertyModel, pcdx_recovery::Change)>, String> {
        let scan = self
            .scan
            .as_ref()
            .ok_or("Inspect Windows first / افحص ويندوز أولاً")?;
        let empty = BTreeMap::new();
        let existing = self
            .sim_sandbox
            .as_ref()
            .map(|s| &s.adapter.nics)
            .unwrap_or(&empty);
        nic_simulation::plan_nic_rehearsal(&self.catalog, scan, &self.selections, existing)
    }

    fn optional_feature_rehearsal(
        &self,
    ) -> Result<Vec<(ResourceId, OptionalFeatureModel, pcdx_recovery::Change)>, String> {
        let scan = self
            .scan
            .as_ref()
            .ok_or("Inspect Windows first / افحص ويندوز أولاً")?;
        let empty = BTreeMap::new();
        let existing = self
            .sim_sandbox
            .as_ref()
            .map(|s| &s.adapter.optional_features)
            .unwrap_or(&empty);
        optional_feature::plan_optional_feature_rehearsal(
            &self.catalog,
            scan,
            &self.selections,
            existing,
        )
    }

    fn capture_rehearsal(&self) -> Result<Vec<(ResourceId, CaptureValue, bool)>, String> {
        let scan = self
            .scan
            .as_ref()
            .ok_or("Inspect Windows first / افحص ويندوز أولاً")?;
        let mut steps = Vec::new();
        for (id, desired) in &self.selections {
            let def = self.catalog.get(id).ok_or("Unknown preference")?;
            let raw = CaptureValue::from_scan(def, scan)?;
            let resource = ResourceId::new(id).map_err(|e| e.to_string())?;
            let model = self
                .sim_sandbox
                .as_ref()
                .and_then(|s| s.adapter.capture.get(&resource))
                .cloned()
                .unwrap_or(raw);
            model.check_scope()?;
            if model.current() != Some(u32::from(*desired)) {
                steps.push((resource, model, *desired));
            }
        }
        if steps.is_empty() {
            return Err("No capture preference changes / لا توجد تغييرات على تفضيلات التسجيل".into());
        }
        Ok(steps)
    }

    fn feedback_rehearsal(&self) -> Result<Vec<feedback_tasks::TaskToggle>, String> {
        let scan = self
            .scan
            .as_ref()
            .ok_or("Inspect Windows first / افحص ويندوز أولاً")?;
        let mut toggles = feedback_tasks::rehearsal(&self.catalog, scan, &self.selections)?;
        for t in &mut toggles {
            if let Some(Some(Value::Bool(current))) = self
                .sim_sandbox
                .as_ref()
                .and_then(|s| s.adapter.values.get(&t.id))
            {
                t.observed = *current;
            }
        }
        toggles.retain(|t| t.observed != t.desired);
        if toggles.is_empty() {
            return Err("No task state change / لا يوجد تغيير في حالة المهام".into());
        }
        Ok(toggles)
    }

    pub fn run_isolated_simulation(&mut self) -> Result<u64, String> {
        if self.only_user_preferences() {
            let steps = self.user_pref_rehearsal()?;
            if self.sim_sandbox.is_none() {
                self.sim_sandbox = Some(SimulatedRecoverySandbox::create_isolated()?);
            }
            let sandbox = self
                .sim_sandbox
                .as_mut()
                .ok_or("Missing simulation store")?;
            let mut changes = Vec::with_capacity(steps.len());
            for (id, model, desired) in steps {
                sandbox.adapter.user_prefs.insert(id.clone(), model);
                changes.push(pcdx_recovery::Change {
                    id,
                    desired,
                    requires: vec![],
                });
            }
            let digest = pcdx_recovery::crypto::sha256_hex(
                &serde_json::to_vec(&changes).map_err(|e| e.to_string())?,
            );
            return sandbox.record_simulation(changes, digest);
        }
        if service_simulation::only_service_candidates(&self.selections) {
            let steps = self.service_rehearsal()?;
            if self.sim_sandbox.is_none() {
                self.sim_sandbox = Some(SimulatedRecoverySandbox::create_isolated()?);
            }
            let sandbox = self
                .sim_sandbox
                .as_mut()
                .ok_or("Missing simulation store")?;
            let mut changes = Vec::with_capacity(steps.len());
            for (id, model, change) in steps {
                sandbox.adapter.services.insert(id, model);
                changes.push(change);
            }
            let digest = pcdx_recovery::crypto::sha256_hex(
                &serde_json::to_vec(&changes).map_err(|e| e.to_string())?,
            );
            return sandbox.record_simulation(changes, digest);
        }
        if nic_simulation::only_nic_candidates(&self.selections) {
            let steps = self.nic_rehearsal()?;
            if self.sim_sandbox.is_none() {
                self.sim_sandbox = Some(SimulatedRecoverySandbox::create_isolated()?);
            }
            let sandbox = self
                .sim_sandbox
                .as_mut()
                .ok_or("Missing simulation store")?;
            let mut changes = Vec::with_capacity(steps.len());
            for (id, model, change) in steps {
                sandbox.adapter.nics.insert(id, model);
                changes.push(change);
            }
            let digest = pcdx_recovery::crypto::sha256_hex(
                &serde_json::to_vec(&changes).map_err(|e| e.to_string())?,
            );
            return sandbox.record_simulation(changes, digest);
        }
        if optional_feature::only_optional_features(&self.selections) {
            let steps = self.optional_feature_rehearsal()?;
            if self.sim_sandbox.is_none() {
                self.sim_sandbox = Some(SimulatedRecoverySandbox::create_isolated()?);
            }
            let sandbox = self
                .sim_sandbox
                .as_mut()
                .ok_or("Missing simulation store")?;
            let mut changes = Vec::with_capacity(steps.len());
            for (id, model, change) in steps {
                sandbox.adapter.optional_features.insert(id, model);
                changes.push(change);
            }
            let digest = pcdx_recovery::crypto::sha256_hex(
                &serde_json::to_vec(&changes).map_err(|e| e.to_string())?,
            );
            return sandbox.record_simulation(changes, digest);
        }
        if self.only_capture_preferences() {
            let steps = self.capture_rehearsal()?;
            if self.sim_sandbox.is_none() {
                self.sim_sandbox = Some(SimulatedRecoverySandbox::create_isolated()?);
            }
            let sandbox = self
                .sim_sandbox
                .as_mut()
                .ok_or("Missing simulation store")?;
            let mut changes = Vec::with_capacity(steps.len());
            for (id, model, desired) in steps {
                sandbox.adapter.capture.insert(id.clone(), model);
                changes.push(pcdx_recovery::Change {
                    id,
                    desired: Some(Value::Integer(i64::from(desired))),
                    requires: vec![],
                });
            }
            let digest = pcdx_recovery::crypto::sha256_hex(
                &serde_json::to_vec(&changes).map_err(|e| e.to_string())?,
            );
            return sandbox.record_simulation(changes, digest);
        }
        if feedback_tasks::only_feedback_tasks(&self.selections) {
            let toggles = self.feedback_rehearsal()?;
            if self.sim_sandbox.is_none() {
                self.sim_sandbox = Some(SimulatedRecoverySandbox::create_isolated()?);
            }
            let sandbox = self
                .sim_sandbox
                .as_mut()
                .ok_or("Missing simulation store")?;
            let mut changes = Vec::with_capacity(toggles.len());
            for task in toggles {
                sandbox
                    .adapter
                    .baseline_values
                    .entry(task.id.clone())
                    .or_insert(Some(Value::Bool(task.observed)));
                sandbox
                    .adapter
                    .values
                    .entry(task.id.clone())
                    .or_insert(Some(Value::Bool(task.observed)));
                changes.push(pcdx_recovery::Change {
                    id: task.id,
                    desired: Some(Value::Bool(task.desired)),
                    requires: vec![],
                });
            }
            let digest = pcdx_recovery::crypto::sha256_hex(
                &serde_json::to_vec(&changes).map_err(|e| e.to_string())?,
            );
            return sandbox.record_simulation(changes, digest);
        }
        if power_scheme::power_selection(&self.selections) {
            let (model, change) = self.power_rehearsal()?;
            let payload =
                serde_json::to_vec(&(power_scheme::RESOURCE, model.active(), &change.desired))
                    .map_err(|e| e.to_string())?;
            let digest = pcdx_recovery::crypto::sha256_hex(&payload);
            if self.sim_sandbox.is_none() {
                self.sim_sandbox = Some(SimulatedRecoverySandbox::create_isolated()?);
            }
            let sandbox = self
                .sim_sandbox
                .as_mut()
                .ok_or("Missing simulation store")?;
            sandbox.adapter.power = Some(model);
            return sandbox.record_simulation(vec![change], digest);
        }
        let plan = self.current_preview();
        if !plan.dry_run_valid || !plan.all_items_eligible {
            let msg = "Simulation requires a valid Dry Run plan with eligible, adapter-backed items only.".to_string();
            self.sim_error = Some(msg.clone());
            return Err(msg);
        }
        if self.sim_sandbox.is_none() {
            self.sim_sandbox = Some(SimulatedRecoverySandbox::create_isolated()?);
        }
        let sandbox = self
            .sim_sandbox
            .as_mut()
            .ok_or_else(|| "sandbox missing".to_string())?;
        let res = sandbox.apply_simulated_preview(&self.catalog, &plan);
        if let Err(ref e) = res {
            self.sim_error = Some(e.clone());
        } else {
            self.sim_error = None;
        }
        res
    }
}

/// Render the simplified Optimizer sidebar: primary workspaces + grouped Advanced Tools
/// (zero duplicated categories — categories live once cleanly in the Tweaks filter bar).
pub fn render_optimizer_sidebar(
    ui: &mut Ui,
    state: &mut OptimizerUiState,
    lang: Language,
    compact: bool,
    btn_w: f32,
) {
    render_optimizer_sidebar_for_view(ui, state, lang, compact, btn_w, UiViewMode::Advanced);
}

pub fn render_optimizer_sidebar_for_view(
    ui: &mut Ui,
    state: &mut OptimizerUiState,
    lang: Language,
    compact: bool,
    btn_w: f32,
    mode: UiViewMode,
) {
    let icon_code = |view: OptimizerSubView| match view {
        OptimizerSubView::Tweaks => "TW",
        OptimizerSubView::Profiles => "PR",
        OptimizerSubView::Benchmark => "BA",
        OptimizerSubView::HealthCheck => "HC",
        OptimizerSubView::Hardware => "HW",
        OptimizerSubView::Detective => "TD",
        OptimizerSubView::Review => "DR",
    };

    rtl::card_scope(ui, lang, |ui| {
        if !compact {
            rtl::small(
                ui,
                lang,
                tr_logical(lang, "OPTIMIZER", "المحسّن"),
                Palette::ACCENT_PURPLE_SOFT,
            );
            ui.add_space(4.0);
        }

        for view in OptimizerSubView::PRIMARY {
            let active = state.sub_view == view;
            let label = if compact {
                icon_code(view)
            } else {
                view.label_logical(lang)
            };
            let tip = compact.then(|| view.label_logical(lang));
            if rtl::button_styled_with_min_width(
                ui,
                lang,
                ButtonVariant::Navigation,
                label,
                active,
                true,
                tip,
                None,
                Some(btn_w),
            )
            .clicked()
            {
                state.sub_view = view;
            }
        }

        ui.add_space(8.0);
        ui.separator();
        ui.add_space(4.0);
        if !compact {
            rtl::small(
                ui,
                lang,
                if mode.is_advanced() {
                    tr_logical(lang, "ADVANCED TOOLS", "الأدوات المتقدمة")
                } else {
                    tr_logical(lang, "SYSTEM", "النظام")
                },
                Palette::TEXT_MUTED,
            );
            ui.add_space(2.0);
        }

        for view in OptimizerSubView::ADVANCED_TOOLS {
            if !view.visible_in(mode) {
                continue;
            }
            let active = state.sub_view == view;
            let label = if compact {
                icon_code(view)
            } else {
                view.label_logical(lang)
            };
            let tip = compact.then(|| view.label_logical(lang));
            if rtl::button_styled_with_min_width(
                ui,
                lang,
                ButtonVariant::Navigation,
                label,
                active,
                true,
                tip,
                None,
                Some(btn_w),
            )
            .clicked()
            {
                state.sub_view = view;
            }
        }
    });

    ui.add_space(10.0);
    ui.separator();
    ui.add_space(6.0);

    let refresh_lbl = if compact {
        "RF"
    } else if state.is_scanning() {
        tr_logical(lang, "Checking…", "جارٍ الفحص…")
    } else {
        tr_logical(lang, "Refresh System State", "تحديث حالة النظام")
    };
    if rtl::button_styled_with_min_width(
        ui,
        lang,
        ButtonVariant::Secondary,
        refresh_lbl,
        false,
        !state.is_scanning(),
        Some(tr_logical(
            lang,
            "Re-reads current Windows settings safely without changing anything (F5)",
            "يعيد قراءة إعدادات ويندوز الحالية بأمان دون أي تعديل (F5)",
        )),
        None,
        Some(btn_w),
    )
    .clicked()
    {
        state.trigger_async_readonly_scan();
        state.trigger_async_recovery_probe();
    }

    if !compact {
        if let Some(ref ts) = state.scan_timestamp_utc {
            ui.add_space(4.0);
            let local_ts = format_utc_rfc3339_as_local(ts);
            let msg = if lang == Language::Arabic {
                format!("آخر فحص: {local_ts}")
            } else {
                format!("Checked: {local_ts}")
            };
            rtl::small(ui, lang, &msg, Palette::TEXT_MUTED);
        }
        let pending_n = state.effective_live_pending_spec_entries().len();
        if pending_n > 0 {
            ui.add_space(4.0);
            let badge = if lang == Language::Arabic {
                format!("تغييرات معلّقة: {pending_n}")
            } else {
                format!("Pending changes: {pending_n}")
            };
            rtl::pill(ui, lang, SeverityTone::Info, &badge);
        }
    }
}

/// Formats an RFC-3339 UTC timestamp in the user's local timezone (`YYYY-MM-DD HH:MM:SS`),
/// falling back safely to the raw trimmed string if parsing fails.
pub fn format_utc_rfc3339_as_local(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "—".to_string();
    }
    chrono::DateTime::parse_from_rfc3339(trimmed)
        .map(|dt| {
            dt.with_timezone(&chrono::Local)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
        })
        .unwrap_or_else(|_| trimmed.to_string())
}

/// Render the legacy Recovery sidebar (kept for `--area recovery` and headless test compatibility).
pub fn render_recovery_sidebar(
    ui: &mut Ui,
    state: &mut OptimizerUiState,
    lang: Language,
    compact: bool,
    btn_w: f32,
) {
    render_optimizer_sidebar(ui, state, lang, compact, btn_w);
}

/// Main entry point for the Optimizer workspace (`AppArea::Optimizer`) without live host context
/// (preserved for backwards-compatible headless unit tests).
pub fn render_optimizer_screen(ui: &mut Ui, state: &mut OptimizerUiState, lang: Language) {
    render_optimizer_screen_with_context(ui, state, lang, &OptimizerHostContext::default());
}

/// Full entry point passing read-only host diagnostic references (`GameSessionStore`, telemetry, events).
pub fn render_optimizer_screen_with_context(
    ui: &mut Ui,
    state: &mut OptimizerUiState,
    lang: Language,
    host: &OptimizerHostContext<'_>,
) {
    if !state.scan_requested_once && state.scan.is_none() && !state.disable_auto_scan_for_test {
        state.trigger_async_readonly_scan();
    }
    if !state.recovery_probe_requested_once
        && state.host_recovery_status.is_none()
        && !state.disable_auto_scan_for_test
    {
        state.trigger_async_recovery_probe();
    }

    // Keyboard navigation & accessibility (only when no text field owns focus):
    // Alt+1..Alt+7 switches Optimizer sub-views; F5 triggers read-only system refresh.
    if !ui.ctx().wants_keyboard_input() {
        let (tab_idx, refresh_pressed) = ui.ctx().input(|i| {
            let alt = i.modifiers.alt && !i.modifiers.ctrl && !i.modifiers.shift;
            let idx = if alt {
                if i.key_pressed(egui::Key::Num1) {
                    Some(0)
                } else if i.key_pressed(egui::Key::Num2) {
                    Some(1)
                } else if i.key_pressed(egui::Key::Num3) {
                    Some(2)
                } else if i.key_pressed(egui::Key::Num4) {
                    Some(3)
                } else if i.key_pressed(egui::Key::Num5) {
                    Some(4)
                } else if i.key_pressed(egui::Key::Num6) {
                    Some(5)
                } else if i.key_pressed(egui::Key::Num7) {
                    Some(6)
                } else {
                    None
                }
            } else {
                None
            };
            let refresh = i.key_pressed(egui::Key::F5) && !i.modifiers.any();
            (idx, refresh)
        });
        if let Some(idx) = tab_idx {
            if let Some(&view) = OptimizerSubView::ALL
                .get(idx)
                .filter(|v| v.visible_in(host.view_mode))
            {
                state.sub_view = view;
            }
        }
        if refresh_pressed && !state.is_scanning() && !state.disable_auto_scan_for_test {
            state.trigger_async_readonly_scan();
            state.trigger_async_recovery_probe();
        }
    }

    let adv_view = host.view_mode == UiViewMode::Advanced;
    let pending_count = state.effective_live_pending_spec_entries().len();

    // 1. Persistent Compact Integrated Recovery Panel (always at top of Optimizer!)
    let recovery_completed = state.live_recovery.render_compact_panel(
        ui,
        lang,
        state.host_recovery_status.as_ref(),
        pending_count,
        adv_view,
    );
    if recovery_completed {
        state.refresh_after_worker();
    }

    if let Some(ref err) = state.scan_error {
        let (clean_en, clean_ar) = recovery_controls::sanitize_user_facing_error(err);
        let clean_msg = match lang {
            Language::English => clean_en,
            Language::Arabic => clean_ar,
        };
        ui.add_space(6.0);
        subcard_frame(false).show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Warn,
                        tr_logical(lang, "Inspection Notice", "ملاحظة فحص"),
                    );
                    rtl::small(ui, lang, &clean_msg, Palette::TEXT_PRIMARY);
                });
                ui.add_space(4.0);
                egui::CollapsingHeader::new(rtl::rich(
                    lang,
                    tr_logical(lang, "Technical Details", "التفاصيل التقنية"),
                ))
                .id_salt("pcdx_scan_error_tech_details")
                .default_open(false)
                .show(ui, |ui| {
                    rtl::small(ui, lang, err, Palette::TEXT_MUTED);
                });
            });
        });
    }

    ui.add_space(8.0);

    // 2. Active Optimizer Workspace View
    match state.sub_view {
        OptimizerSubView::Tweaks => render_tweaks_subview(ui, state, lang, host),
        OptimizerSubView::Profiles if host.view_mode.is_advanced() => {
            render_profiles_subview(ui, state, lang)
        }
        OptimizerSubView::Profiles => {
            crate::ui::screens_optimizer_profiles::render_simple_profiles(ui, state, lang)
        }
        OptimizerSubView::Benchmark => render_benchmark_subview(ui, state, lang, host),
        OptimizerSubView::HealthCheck => render_health_check_subview(ui, state, lang, host),
        OptimizerSubView::Hardware => render_hardware_subview(ui, state, lang, host),
        OptimizerSubView::Detective => render_detective_subview(ui, state, lang),
        OptimizerSubView::Review => render_review_subview(ui, state, lang),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PlainToggleState {
    Checking,
    Unavailable(String),
    Ready {
        display_on: bool,
        explicit_bool: Option<bool>,
        is_default_absent: bool,
    },
}

fn verified_explicit_bool(def: &Definition, obs: &Observation, scan: &Scan) -> Option<bool> {
    if capture_preferences::candidate(&def.id) {
        return match CaptureValue::from_scan(def, scan).ok()?.current() {
            Some(0) => Some(false),
            Some(1) => Some(true),
            _ => None,
        };
    }
    if user_preferences::is_candidate(&def.id) {
        return match UserPreferenceModel::from_scan(def, scan)
            .ok()?
            .current_value()
        {
            Some(Value::Bool(b)) => Some(b),
            Some(Value::Integer(0)) => Some(false),
            Some(Value::Integer(1)) => Some(true),
            _ => None,
        };
    }
    if service_simulation::is_candidate(&def.id) {
        let svc = ServiceModel::from_scan(def, scan).ok()?;
        return Some(svc.current().start_mode != service_simulation::StartMode::Disabled);
    }
    if is_binary_registry_tweak(&def.id)
        || matches!(
            def.id.as_str(),
            GAMING_MOUSE_ACCEL_RESOURCE | GAMING_STICKY_KEYS_RESOURCE | GAMING_FILTER_KEYS_RESOURCE
        )
    {
        if obs.status == Status::Known && obs.rows.first().is_some_and(|r| r.detail == "Absent") {
            return None;
        }
        return obs.toggle();
    }
    obs.toggle()
}

/// Extracts a clean human-readable Windows power plan name from either a raw `powercfg /list`
/// line (`Power Scheme GUID: <guid>  (Khorvie's PowerPlan) *`) or an already-clean plan name.
/// Never leaks raw `Power Scheme GUID:` prefixes or bare GUID strings into consumer views.
pub(crate) fn readable_power_plan_name(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((_, after_open)) = trimmed.split_once('(') {
        if let Some((inside, _)) = after_open.rsplit_once(')') {
            let name = inside.trim();
            if !name.is_empty() {
                return Some(name);
            }
        }
    }
    if trimmed
        .to_ascii_lowercase()
        .starts_with("power scheme guid:")
    {
        return None;
    }
    Some(trimmed)
}

pub(super) fn plain_tweak_description(def: &Definition, lang: Language) -> String {
    optimizer_tweak_meta::everyday_tweak_guidance(def, lang).summary
}

pub(super) fn tweak_card_frame(pending: bool) -> egui::Frame {
    card_frame()
        .fill(if pending {
            Color32::from_rgb(24, 20, 38)
        } else {
            Palette::BG_CARD
        })
        .stroke(egui::Stroke::new(
            if pending { 1.3 } else { 1.0 },
            if pending {
                Palette::BORDER_STRONG
            } else {
                Palette::BORDER_SUBTLE
            },
        ))
        .inner_margin(egui::Margin::symmetric(12.0, 10.0))
}

pub(super) fn plain_tweak_title(def: &Definition, lang: Language) -> &str {
    if let Some(meta) = optimizer_tweak_meta::plain_meta_for(&def.id) {
        return meta.title(lang);
    }
    match lang {
        Language::English => def.name.en.as_str(),
        Language::Arabic => def.name.ar.as_str(),
    }
}

/// View-aware card title: strips developer acronyms (`EcoQoS`, `MMCSS`) in Simple View so
/// non-technical users immediately understand each card while preserving exact technical titles
/// in Advanced View.
pub(super) fn plain_tweak_title_for_view(def: &Definition, lang: Language, adv_view: bool) -> &str {
    if !adv_view {
        match (def.id.as_str(), lang) {
            (REG_POWER_THROTTLING_OFF_RESOURCE, Language::English) => {
                return "Background Power Throttling";
            }
            (REG_POWER_THROTTLING_OFF_RESOURCE, Language::Arabic) => {
                return "تقييد طاقة المعالج للخلفية";
            }
            (GAMING_MMCSS_PRIORITY_RESOURCE, Language::English) => {
                return "Game CPU Scheduling Priority";
            }
            (GAMING_MMCSS_PRIORITY_RESOURCE, Language::Arabic) => {
                return "أولوية المعالج للألعاب";
            }
            (GAMING_MMCSS_RESPONSIVENESS_RESOURCE, Language::English) => {
                return "Background CPU Reserve for Games";
            }
            (GAMING_MMCSS_RESPONSIVENESS_RESOURCE, Language::Arabic) => {
                return "حصة المعالج المحجوزة للخلفية";
            }
            _ => {}
        }
    }
    plain_tweak_title(def, lang)
}

/// View-aware 1-line summary: replaces internal scheduler/graphics jargon (`Windows thread
/// quantum length`, `DXGI`, `Acrylic/Mica`, `Multi-state selector`, `Hardware validation required`)
/// in Simple View while preserving exact technical summaries in Advanced View.
fn plain_tweak_summary_for_view<'a>(
    def: &Definition,
    guidance: &'a EverydayTweakGuidance,
    lang: Language,
    adv_view: bool,
) -> &'a str {
    if !adv_view {
        match (def.id.as_str(), lang) {
            (REG_WIN32_PRIORITY_RESOURCE, Language::English) => {
                return "Controls how much CPU focus Windows gives to your active game or window.";
            }
            (REG_WIN32_PRIORITY_RESOURCE, Language::Arabic) => {
                return "يتحكم في مقدار أولوية المعالج التي يمنحها ويندوز للعبة أو النافذة المفتوحة أمامك.";
            }
            (GAMING_MMCSS_PRIORITY_RESOURCE, Language::English) => {
                return "Gives running games higher CPU priority over background apps (Default vs High).";
            }
            (GAMING_MMCSS_PRIORITY_RESOURCE, Language::Arabic) => {
                return "يمنح الألعاب أولوية أعلى في المعالج مقارنة ببرامج الخلفية (افتراضي مقابل عالٍ).";
            }
            (GAMING_MMCSS_RESPONSIVENESS_RESOURCE, Language::English) => {
                return "Reduces CPU time Windows reserves for low-priority background tasks while gaming (20% vs 10%).";
            }
            (GAMING_MMCSS_RESPONSIVENESS_RESOURCE, Language::Arabic) => {
                return "يقلل نسبة وقت المعالج المحجوزة لمهام الخلفية أثناء اللعب (20% افتراضي مقابل 10% للألعاب).";
            }
            (GAMING_FULLSCREEN_OPT_RESOURCE, Language::English) => {
                return "Controls Windows fullscreen mode for games (modern DX12 games work best on Default).";
            }
            (GAMING_FULLSCREEN_OPT_RESOURCE, Language::Arabic) => {
                return "يتحكم في وضع ملء الشاشة للألعاب (الألعاب الحديثة تعمل بأفضل أداء على الافتراضي).";
            }
            ("visual.transparency", Language::English) => {
                return "Turns off glass blur effects on the taskbar and windows to save minor GPU work.";
            }
            ("visual.transparency", Language::Arabic) => {
                return "يوقف تأثيرات الضبابية الزجاجية على شريط المهام والنوافذ لتخفيف عبء الواجهة.";
            }
            (REG_ENABLE_PREFETCHER_RESOURCE, Language::English) => {
                return "Controls whether Windows preloads common apps and boot files in the background.";
            }
            (REG_ENABLE_PREFETCHER_RESOURCE, Language::Arabic) => {
                return "يتحكم في التحميل المسبق للتطبيقات الشائعة وملفات الإقلاع في الخلفية.";
            }
            (TCP_NODELAY_RESOURCE, Language::English) => {
                return "Sends small network packets immediately without waiting to bundle them (for one chosen adapter).";
            }
            (TCP_NODELAY_RESOURCE, Language::Arabic) => {
                return "يرسل حزم الشبكة الصغيرة فوراً بدون تأخير التجميع على محوّل الشبكة المحدد.";
            }
            (TCP_ACK_FREQUENCY_RESOURCE, Language::English) => {
                return "Controls how quickly your chosen network adapter sends packet acknowledgements.";
            }
            (TCP_ACK_FREQUENCY_RESOURCE, Language::Arabic) => {
                return "يتحكم في سرعة إرسال تأكيدات استلام الحزم على محوّل الشبكة المحدد.";
            }
            _ => {}
        }
    }
    &guidance.summary
}

fn protected_observation_label(def: &Definition, obs: &Observation, lang: Language) -> String {
    use pcdx_optimizer::catalog::Source;
    if !matches!(obs.status, Status::Known | Status::PolicyControlled) {
        return status_label_logical(obs.status, lang).into();
    }
    let [row] = obs.rows.as_slice() else {
        return tr_logical(lang, "No single verified value", "لا توجد قيمة واحدة مؤكدة").into();
    };
    match def.source {
        Source::Service => UiServiceSnapshot::from_obs(obs)
            .map(|svc| svc.plain_label(lang))
            .unwrap_or_else(|| {
                tr_logical(
                    lang,
                    "Service status unavailable",
                    "تعذّرت قراءة حالة الخدمة",
                )
                .into()
            }),
        Source::Registry => match DwordReading::from_rows(std::iter::once(row.detail.as_str())) {
            DwordReading::Absent => {
                tr_logical(lang, "Policy not configured", "لم تُضبط السياسة").into()
            }
            DwordReading::Value(n) => format!(
                "{} {n}",
                tr_logical(lang, "Configured policy value", "قيمة السياسة المضبوطة")
            ),
            DwordReading::Unknown => {
                tr_logical(lang, "Policy value unavailable", "قيمة السياسة غير متاحة").into()
            }
        },
        _ => match row.enabled {
            Some(true) => tr_logical(lang, "Enabled", "مفعّل"),
            Some(false) => tr_logical(lang, "Disabled", "معطّل"),
            None => tr_logical(lang, "State unknown", "الحالة غير معروفة"),
        }
        .into(),
    }
}

fn can_reenable_guarded_service(def: &Definition, scan: &Scan, obs: &Observation) -> bool {
    matches!(
        def.id.as_str(),
        "svc.spooler"
            | "svc.xblauthmanager"
            | "svc.xblgamesave"
            | "svc.xboxgipsvc"
            | "svc.xboxnetapisvc"
    ) && pcdx_optimizer::scan::supported(def, scan)
        && matches!(obs.rows.as_slice(), [_])
        && UiServiceSnapshot::from_obs(obs).is_some_and(|s| !s.is_enabled())
}

fn protected_lock_reason(def: &Definition, lang: Language) -> &'static str {
    let id = def.id.as_str();
    if id.contains("windefend") || id.contains("wdnis") {
        tr_logical(
            lang,
            "Locked for antivirus protection — manage only through Windows Security.",
            "مقفل لحماية مكافحة الفيروسات — يُدار فقط من إعدادات أمن ويندوز.",
        )
    } else if id.contains("bdesvc") {
        tr_logical(
            lang,
            "Locked for BitLocker drive encryption safety — manage only in Windows Control Panel.",
            "مقفل لحماية تشفير BitLocker — يُدار فقط من لوحة تحكم ويندوز.",
        )
    } else if id.contains("update")
        || id.contains("uhssvc")
        || id.contains("reboot")
        || id.contains("remediation")
    {
        tr_logical(
            lang,
            "Locked for Windows security updates and servicing — manage in Windows Update settings.",
            "مقفل لتحديثات أمان وصيانة ويندوز — يُدار من إعدادات تحديث ويندوز.",
        )
    } else if id.starts_with("reg.allow")
        || id.starts_with("reg.exclude")
        || id == "background.policy"
    {
        tr_logical(
            lang,
            "Locked Group Policy setting — PC Detective never overrides Windows Group Policy.",
            "إعداد سياسة مجموعة مقفل — لا يتجاوز PC Detective سياسات مجموعة ويندوز أبداً.",
        )
    } else if id.contains("license") || id.contains("svcrestart") {
        tr_logical(
            lang,
            "Locked for Windows activation and licensing integrity.",
            "مقفل للحفاظ على سلامة التنشيط والتراخيص في ويندوز.",
        )
    } else if id.contains("codexsandbox")
        || id.contains("keyboardfilter")
        || id.contains("netlogon")
    {
        tr_logical(
            lang,
            "Locked security isolation or domain sign-in service.",
            "خدمة مقفلة لعزل الأمان أو تسجيل الدخول على النطاق.",
        )
    } else {
        tr_logical(
            lang,
            "Protected Windows system setting — shown read-only so critical protection is never weakened.",
            "إعداد نظام محمي في ويندوز — يُعرض للقراءة فقط حتى لا تضعف الحماية الأساسية.",
        )
    }
}

fn protected_observation_tone(def: &Definition, obs: &Observation) -> SeverityTone {
    use pcdx_optimizer::catalog::Source;
    match obs.status {
        Status::AccessDenied => SeverityTone::Info,
        Status::Unavailable | Status::Unsupported | Status::Unknown => SeverityTone::Neutral,
        Status::PolicyControlled => SeverityTone::Info,
        Status::Known => match def.source {
            Source::Service => match UiServiceSnapshot::from_obs(obs) {
                Some(svc) if svc.running || svc.is_enabled() => SeverityTone::Ok,
                Some(_) => SeverityTone::Warn,
                None => SeverityTone::Neutral,
            },
            Source::Registry => match obs
                .rows
                .first()
                .map(|r| DwordReading::from_rows(std::iter::once(r.detail.as_str())))
            {
                Some(DwordReading::Value(_)) => SeverityTone::Info,
                _ => SeverityTone::Neutral,
            },
            _ => match obs.rows.first().and_then(|r| r.enabled) {
                Some(true) => SeverityTone::Ok,
                Some(false) => SeverityTone::Warn,
                None => SeverityTone::Neutral,
            },
        },
    }
}

fn plain_state_for_tweak(
    def: &Definition,
    obs: &Observation,
    scan_opt: Option<&Scan>,
    is_scanning: bool,
    lang: Language,
) -> (PlainToggleState, String) {
    if is_scanning && scan_opt.is_none() {
        return (
            PlainToggleState::Checking,
            tr_logical(lang, "Checking…", "جارٍ الفحص…").to_owned(),
        );
    }
    let Some(scan) = scan_opt else {
        return (
            PlainToggleState::Unavailable(
                tr_logical(
                    lang,
                    "System state has not been verified yet. Click Refresh System State.",
                    "لم يتم التحقق من حالة النظام بعد. اضغط «تحديث حالة النظام».",
                )
                .to_owned(),
            ),
            tr_logical(lang, "Not checked yet", "لم يُفحص بعد").to_owned(),
        );
    };
    if def.class == Class::Protected {
        return (
            PlainToggleState::Unavailable(protected_lock_reason(def, lang).into()),
            protected_observation_label(def, obs, lang),
        );
    }
    if def.class == Class::Informational {
        let reason = tr_logical(
            lang,
            "Read-only system observation — informational only.",
            "قراءة لحالة النظام فقط — غير قابل للتعديل.",
        )
        .to_owned();
        return (
            PlainToggleState::Unavailable(reason),
            tr_logical(lang, "Read-only", "للقراءة فقط").to_owned(),
        );
    }

    // Production Windows Services (all 50 — enforces live capability gates for Spooler & Xbox)
    if is_any_production_service(&def.id) {
        if def.id == "svc.spooler" {
            let blocked_reason = match scan.get("printers").filter(|o| o.status == Status::Known) {
                Some(o) if o.rows.is_empty() => None,
                Some(_) => Some(tr_logical(
                    lang,
                    "Physical printer detected — disabling Print Spooler is blocked.",
                    "تم رصد طابعة فعلية — تم حجب تعطيل خدمة الطباعة.",
                )),
                None => Some(tr_logical(
                    lang,
                    "Printer inventory unverified — disabling Print Spooler is blocked.",
                    "تعذّر التحقق من الطابعات — تم حجب تعطيل خدمة الطباعة.",
                )),
            };
            if let Some(reason) = blocked_reason {
                return (
                    PlainToggleState::Unavailable(reason.to_owned()),
                    tr_logical(lang, "Unavailable", "غير متاح").to_owned(),
                );
            }
        }
        if def.id == "svc.bdesvc" && bitlocker_actively_converting(scan) {
            return (
                PlainToggleState::Unavailable(
                    tr_logical(
                        lang,
                        "BitLocker drive encryption/decryption is actively running — changing BDESVC is blocked until conversion completes.",
                        "تشفير أو فك تشفير BitLocker قيد التنفيذ حالياً — يُمنع تعديل الخدمة حتى انتهاء العملية.",
                    )
                    .to_owned(),
                ),
                tr_logical(lang, "Blocked (Encrypting)", "محجوب (قيد التشفير)").to_owned(),
            );
        }
        if let Some(svc) = UiServiceSnapshot::from_obs(obs) {
            return (
                PlainToggleState::Ready {
                    display_on: svc.is_enabled(),
                    explicit_bool: Some(svc.is_enabled()),
                    is_default_absent: false,
                },
                svc.plain_label(lang),
            );
        }
        let reason = match obs.status {
            Status::Unavailable => tr_logical(
                lang,
                "This Windows service is not installed on this PC.",
                "هذه الخدمة غير مثبتة على هذا الجهاز.",
            ),
            Status::AccessDenied => tr_logical(
                lang,
                "Windows restricted reading this service under the current user.",
                "قيّد ويندوز قراءة هذه الخدمة بحساب المستخدم الحالي.",
            ),
            Status::Unsupported => tr_logical(
                lang,
                "Not supported on this Windows edition or version.",
                "غير مدعوم على إصدار ويندوز الحالي.",
            ),
            _ => tr_logical(
                lang,
                "Service state could not be verified — click Refresh System State.",
                "تعذّر التحقق من حالة الخدمة — اضغط «تحديث حالة النظام».",
            ),
        };
        return (
            PlainToggleState::Unavailable(reason.to_owned()),
            tr_logical(lang, "Unavailable", "غير متاح").to_owned(),
        );
    }
    if capture_preferences::candidate(&def.id) {
        if let Err(reason) = CaptureValue::from_scan(def, scan) {
            let clean = localized_bilingual_text(&reason, lang).to_owned();
            return (
                PlainToggleState::Unavailable(clean),
                tr_logical(lang, "Unavailable", "غير متاح").to_owned(),
            );
        }
    }
    if user_preferences::is_candidate(&def.id) {
        if let Err(reason) = UserPreferenceModel::from_scan(def, scan) {
            let clean = localized_bilingual_text(&reason, lang).to_owned();
            return (
                PlainToggleState::Unavailable(clean),
                tr_logical(lang, "Unavailable", "غير متاح").to_owned(),
            );
        }
    }

    if !tweak_card_can_toggle(def, obs, scan) {
        let reason = match obs.status {
            Status::PolicyControlled => tr_logical(
                lang,
                "Managed by Windows Group Policy on this PC.",
                "خاضع لسياسة المجموعة في ويندوز على هذا الجهاز.",
            ),
            Status::Unsupported => tr_logical(
                lang,
                "Not supported on this Windows version or hardware.",
                "غير مدعوم على إصدار ويندوز أو العتاد الحالي.",
            ),
            Status::AccessDenied => tr_logical(
                lang,
                "Windows restricted reading this setting under the current user.",
                "قيّد ويندوز قراءة هذا الإعداد بحساب المستخدم الحالي.",
            ),
            Status::Unavailable => tr_logical(
                lang,
                "This Windows component is not installed on this PC.",
                "هذا المكوّن غير مثبت على هذا الجهاز.",
            ),
            Status::Unknown => tr_logical(
                lang,
                "Current Windows state could not be verified — click Refresh System State.",
                "تعذّر التحقق من الحالة الحالية — اضغط «تحديث حالة النظام».",
            ),
            Status::Known => tr_logical(
                lang,
                "This setting requires specialized configuration and cannot be toggled directly.",
                "يتطلب هذا الإعداد تهيئة متخصصة ولا يمكن تبديله مباشرة.",
            ),
        };
        return (
            PlainToggleState::Unavailable(reason.to_owned()),
            tr_logical(lang, "Unavailable", "غير متاح").to_owned(),
        );
    }

    let explicit = verified_explicit_bool(def, obs, scan);
    match explicit {
        Some(true) => (
            PlainToggleState::Ready {
                display_on: true,
                explicit_bool: Some(true),
                is_default_absent: false,
            },
            tr_logical(lang, "Enabled", "مفعّل").to_owned(),
        ),
        Some(false) => (
            PlainToggleState::Ready {
                display_on: false,
                explicit_bool: Some(false),
                is_default_absent: false,
            },
            tr_logical(lang, "Disabled", "معطّل").to_owned(),
        ),
        None => {
            // Documented absent registry values: never pretend an absent value is confirmed OFF
            let default_on = absent_registry_defaults_to_on(&def.id)
                || matches!(
                    def.id.as_str(),
                    GAMING_MOUSE_ACCEL_RESOURCE
                        | GAMING_STICKY_KEYS_RESOURCE
                        | GAMING_FILTER_KEYS_RESOURCE
                );
            let lbl = if default_on {
                tr_logical(lang, "Default (Enabled)", "افتراضي (مفعّل)")
            } else {
                tr_logical(lang, "Default (Not configured)", "افتراضي (غير مضبوط)")
            };
            (
                PlainToggleState::Ready {
                    display_on: default_on,
                    explicit_bool: None,
                    is_default_absent: true,
                },
                lbl.to_owned(),
            )
        }
    }
}

/// Curated bilingual synonyms/aliases for smarter tweak discovery in both EN and AR.
pub fn tweak_search_aliases(id: &str) -> &'static str {
    match id {
        "reg.gamedvr-enabled" | "reg.appcaptureenabled" | "reg.allowgamedvr" => {
            "background game recording game recording game dvr xbox game bar capture clip record تسجيل الألعاب التسجيل في الخلفية شريط الألعاب"
        }
        "privacy.advertising" => {
            "advertising ads ad id windows advertising id personalized ads إعلانات معرف الإعلانات الإعلانات المخصصة"
        }
        "svc.diagtrack" | "reg.allowtelemetry" => {
            "telemetry diagtrack diagnostics diagnostic data connected user experiences tracking التتبع التشخيص القياس عن بعد بيانات التشخيص"
        }
        "power.balanced" | "power.performance" => {
            "power plan power scheme balanced high performance battery cpu boost خطة الطاقة متوازن أداء عال البطارية"
        }
        "svc.sysmain" | "reg.enableprefetcher" => {
            "superfetch sysmain prefetch prefetcher preloading memory cache سوبرفيتش التحميل المسبق"
        }
        "svc.wsearch" => {
            "windows search indexing indexer search index بحث ويندوز الفهرسة فهرسة البحث"
        }
        "svc.spooler" => "print printer print spooler الطابعة الطباعة",
        "reg.networkthrottlingindex" => {
            "network throttling ping latency internet packet multimedia الشبكة البنق زمن الاستجابة"
        }
        "reg.powerthrottlingoff" => {
            "power throttling cpu throttling background throttling خفض الطاقة المعالج"
        }
        "svc.windefend" | "svc.wdnissvc" => {
            "windows defender microsoft defender antivirus virus security tamper protection حماية ويندوز ديفندر مكافح الفيروسات"
        }
        "svc.xblauthmanager" | "svc.xblgamesave" | "svc.xboxgipsvc" | "svc.xboxnetapisvc" => {
            "xbox xbox live game pass controller cloud saves إكس بوكس"
        }
        "gaming.mode" => "game mode gaming mode وضع اللعب وضع الألعاب",
        "visual.animation" => "animations window animation visual effects تأثيرات بصرية حركة النوافذ",
        "privacy.start-suggestions" | "privacy.lockscreen-tips" | "privacy.explorer-ads"
        | "privacy.settings-suggestions" | "privacy.welcome-experience" | "privacy.consumer-features" => {
            "ads bloat suggestions recommendations spotlight lockscreen welcome tips safe to turn off إعلانات اقتراحات تلميحات إضافات ويندوز"
        }
        "privacy.bing-search" => "bing web search start menu search box بحث بنج قائمة ابدأ",
        "background.widgets" => "widgets news interests taskbar weather webview2 أدوات مصغرة أخبار شريط المهام",
        "privacy.copilot-button" => "copilot ai sidebar assistant كوبايلوت مساعد ذكاء",
        "privacy.tailored-experiences" | "privacy.app-launch-tracking" | "privacy.feedback-frequency" => {
            "telemetry tracking privacy tailored feedback survey تتبع خصوصية ملاحظات استطلاع"
        }
        "updates.delivery-optimization" => "delivery optimization p2p upload bandwidth windows update مشاركة تحديثات رفع",
        "background.uwp-apps" => "background apps uwp store apps تطبيقات الخلفية المتجر",
        "gaming.gamebar-tips" => "game bar tips banner overlay xbox شريط الألعاب تلميحات",
        "gaming.mouse-acceleration" => "mouse acceleration enhance pointer precision raw aim input تسارع الفأرة دقة المؤشر تصويب",
        "gaming.sticky-keys" | "gaming.filter-keys" => "sticky keys filter keys shift popup shortcut accessibility المفاتيح الثابتة مفاتيح التصفية",
        "gaming.fullscreen-optimizations" => "fullscreen optimizations fse dxgi flip model ملء الشاشة تحسينات",
        "gaming.mmcss-responsiveness" | "gaming.mmcss-priority" => "mmcss gpu scheduling priority systemresponsiveness gaming اولوية المعالج جدولة الألعاب",
        "visual.transparency" | "visual.aero-shake" | "visual.menu-delay" | "visual.snap-assist-flyout" => {
            "transparency acrylic mica blur aero shake menu delay snap assist snappiness شفافية قوائم تأخير تقسيم"
        }
        _ => "",
    }
}

/// Smarter multi-token search matching across catalog ID, target, EN/AR catalog names &
/// explanations, localized plain-language titles/descriptions, and common synonyms/aliases.
pub fn matches_tweak_search(def: &Definition, raw_query: &str) -> bool {
    let q = raw_query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return true;
    }
    let meta = optimizer_tweak_meta::plain_meta_for(&def.id);
    let mut haystack = String::with_capacity(256);
    haystack.push_str(&def.id);
    haystack.push(' ');
    haystack.push_str(&def.target);
    haystack.push(' ');
    haystack.push_str(&def.name.en);
    haystack.push(' ');
    haystack.push_str(&def.name.ar);
    haystack.push(' ');
    haystack.push_str(&def.explanation.en);
    haystack.push(' ');
    haystack.push_str(&def.explanation.ar);
    if let Some(m) = meta {
        haystack.push(' ');
        haystack.push_str(m.title_en);
        haystack.push(' ');
        haystack.push_str(m.title_ar);
        haystack.push(' ');
        haystack.push_str(m.short_en);
        haystack.push(' ');
        haystack.push_str(m.short_ar);
    }
    let aliases = tweak_search_aliases(&def.id);
    if !aliases.is_empty() {
        haystack.push(' ');
        haystack.push_str(aliases);
    }
    let guide_en = optimizer_tweak_meta::everyday_tweak_guidance(def, Language::English);
    let guide_ar = optimizer_tweak_meta::everyday_tweak_guidance(def, Language::Arabic);
    haystack.push(' ');
    haystack.push_str(&guide_en.what_it_does);
    haystack.push(' ');
    haystack.push_str(&guide_en.expected_impact);
    haystack.push(' ');
    haystack.push_str(&guide_ar.what_it_does);
    haystack.push(' ');
    haystack.push_str(&guide_ar.expected_impact);
    let hay_lower = haystack.to_lowercase();
    q.split_whitespace().all(|tok| hay_lower.contains(tok))
}

fn query_matches_power_plan(q_lower: &str) -> bool {
    let hay = "power plan power scheme balanced high performance battery cpu خطة الطاقة متوازن أداء عال البطارية";
    q_lower.split_whitespace().all(|tok| hay.contains(tok))
}

/// Returns `true` when a tweak is confirmed unavailable ("not installed on this PC") in a completed
/// read-only scan, so Simple View hides it cleanly by default while preserving Checking… and
/// Protected Defender cards.
pub fn is_tweak_unavailable_on_host(
    def: &Definition,
    obs: &Observation,
    scan: Option<&Scan>,
    lang: Language,
) -> bool {
    let Some(s) = scan else {
        return false;
    };
    if def.class == Class::Protected {
        return false;
    }
    if obs.status == Status::Unavailable {
        return true;
    }
    if matches!(obs.status, Status::AccessDenied | Status::PolicyControlled) {
        return false;
    }
    if can_reenable_guarded_service(def, s, obs) {
        return false;
    }
    matches!(
        plain_state_for_tweak(def, obs, Some(s), false, lang).0,
        PlainToggleState::Unavailable(_)
    )
}

/// Returns `true` when the Optimizer Apply Bar should prompt the user to restart Windows
/// after a successful Apply Changes batch that modified one or more reboot-requiring tweaks.
pub fn should_prompt_post_apply_restart(
    apply_ok: bool,
    applied_count: usize,
    any_applied_requires_restart: bool,
    dismissed: bool,
) -> bool {
    apply_ok && applied_count > 0 && any_applied_requires_restart && !dismissed
}

/// Returns `true` if any staged catalog ID (including per-adapter `tcp.*.<guid>` and
/// `nic.*.<guid>` specs) requires a Windows restart (`def.impact.restart`).
pub fn any_staged_spec_requires_restart(catalog: &Catalog, staged_ids: &[String]) -> bool {
    staged_ids.iter().any(|id| {
        let base_id = if let Some((base, _, _)) = parse_tcp_interface_resource(id) {
            base
        } else if let Some((base, _, _, _)) = parse_nic_property_resource(id) {
            base
        } else {
            id.as_str()
        };
        catalog.get(base_id).is_some_and(|def| def.impact.restart)
    })
}

/// Returns `true` for tweaks marked `High Risk` (BitLocker/disk encryption, sensitive security/update/policy
/// controls, Xbox system services requiring high-risk confirmation, or `Risk::High` catalog entries) that
/// should be hidden automatically in `Simple View` so everyday users only see safe, reversible tweaks.
pub fn is_high_risk_tweak_hidden_in_simple_view(def: &pcdx_optimizer::catalog::Definition) -> bool {
    def.risk == pcdx_optimizer::catalog::Risk::High
        || is_sensitive_security_tweak(&def.id)
        || is_high_risk_warning_tweak(&def.id)
}

/// Returns whether a tweak definition should be visible in the given `UiViewMode`.
/// In `Simple View`, all `High Risk` tweaks are hidden (except read-only Windows Defender status
/// entries when the user explicitly opens the dedicated `Windows Defender` tab); in `Advanced View`,
/// all tweaks remain accessible with explicit `High Risk` badges.
pub fn tweak_visible_in_view_mode(
    def: &pcdx_optimizer::catalog::Definition,
    view_mode: UiViewMode,
    viewing_defender_group: bool,
) -> bool {
    if view_mode.is_advanced() || viewing_defender_group {
        true
    } else {
        !is_high_risk_tweak_hidden_in_simple_view(def)
    }
}

/// Counts total matches across the full Advanced View catalog (all categories + full catalog)
/// when a Simple View search produces 0 visible cards.
pub fn count_advanced_search_matches(catalog: &Catalog, raw_query: &str) -> usize {
    let q = raw_query.trim();
    if q.is_empty() {
        return 0;
    }
    catalog
        .values()
        .filter(|def| matches_tweak_search(def, q))
        .count()
}

enum DisplayCard<'a> {
    UnifiedPowerPlan,
    SingleTweak(&'a pcdx_optimizer::Card<'a>),
}

/// Prominent curated preset card in BOTH Simple View and Advanced View:
/// EN: "Safe to Turn Off (Unnecessary Windows Clutter)"
/// AR: "أفضل الأشياء اللي تقدر تطفيها (إضافات ويندوز غير الضرورية)"
/// Stages zero-regret clutter/ads/telemetry/P2P items into Dry Run & Review cleanly
/// without ever touching Windows Defender, Windows Updates, Xbox, or Anti-Cheat.
fn render_safe_to_turn_off_section(
    ui: &mut Ui,
    state: &mut OptimizerUiState,
    lang: Language,
    adv_view: bool,
) {
    let total_picks = SAFE_TO_TURN_OFF_CURATED_SPECS.len();
    let staged_picks = state.count_staged_safe_to_turn_off_picks();
    let recovery_unlocked = state.can_mutate_tweaks_in_ui();
    let lock_reason = recovery_lock_prompt_logical(lang);
    let gaming_active = state
        .hardware
        .as_ref()
        .and_then(|h| h.gaming_active)
        .unwrap_or(false);
    let can_live_revert = state.is_live_recovery_ready()
        && !state.live_recovery.is_busy()
        && !gaming_active
        && !state.host_safe_mode;

    let mut select_all_clicked = false;
    let mut clear_safe_clicked = false;
    let mut review_clicked = false;
    let mut revert_all_clicked = false;
    let mut toggle_list_clicked = false;
    let mut focus_chip_clicked = false;
    let mut item_stage_toggle: Option<(String, bool, bool, String)> = None; // (id, is_multi, currently_staged, spec)

    card_frame()
        .fill(Color32::from_rgb(19, 25, 36))
        .stroke(egui::Stroke::new(1.2, Palette::ACCENT_EMERALD))
        .inner_margin(egui::Margin::symmetric(12.0, 9.0))
        .show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                // Header: Title + dynamic counts + reversibility guarantee
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::subheading(
                        ui,
                        lang,
                        tr_logical(
                            lang,
                            "Safe to Turn Off (Unnecessary Windows Clutter)",
                            "أفضل الأشياء اللي تقدر تطفيها (إضافات ويندوز غير الضرورية)",
                        ),
                        Palette::TEXT_PRIMARY,
                    );
                    let count_pill = if lang == Language::Arabic {
                        format!("{total_picks} خياراً آمناً")
                    } else {
                        format!("{total_picks} Safe Picks")
                    };
                    rtl::pill(ui, lang, SeverityTone::Ok, &count_pill);
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Info,
                        tr_logical(lang, "100% Reversible", "قابل للاسترجاع 100%"),
                    );
                    if staged_picks > 0 {
                        let staged_pill = if lang == Language::Arabic {
                            format!("محدّد للمراجعة: {staged_picks}")
                        } else {
                            format!("Staged: {staged_picks}")
                        };
                        rtl::pill(ui, lang, SeverityTone::Warn, &staged_pill);
                    }
                });

                ui.add_space(4.0);
                rtl::small(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Curated zero-regret cleanup for ads, Start/Lock tips, Bing web search, Widgets, Copilot clutter, telemetry nags, and P2P update uploads. Safe to disable — won't break games, Defender, Xbox, or Windows Updates.",
                        "قائمة آمنة ومنتقاة لإيقاف الإعلانات، تلميحات شاشة القفل وقائمة ابدأ، بحث Bing، الأدوات المصغّرة، إضافات Copilot، تنبيهات التتبع ومشاركة رفع التحديثات. آمنة للتعطيل — لا تؤثر على الألعاب أو الحماية أو تحديثات ويندوز.",
                    ),
                    Palette::TEXT_SECONDARY,
                );

                ui.add_space(8.0);

                // Primary Action Row: Select All Safe Picks | Review | Show List | Clear | Revert All
                rtl::row_wrapped(ui, lang, |ui| {
                    let select_lbl = if lang == Language::Arabic {
                        format!("تحديد الكل ({total_picks})")
                    } else {
                        format!("Select All Safe Picks ({total_picks})")
                    };
                    if rtl::button_styled_with_min_width(
                        ui,
                        lang,
                        ButtonVariant::Primary,
                        &select_lbl,
                        false,
                        recovery_unlocked,
                        Some(tr_logical(
                            lang,
                            "Stages all safe clutter items for Dry Run & Review — nothing is changed until you confirm and click Apply Changes.",
                            "يحدّد جميع العناصر الآمنة للمعاينة والمراجعة — لا يتم تعديل أي شيء في ويندوز حتى تراجع وتضغط «تطبيق التغييرات».",
                        )),
                        Some(lock_reason),
                        Some(170.0),
                    )
                    .clicked()
                    {
                        select_all_clicked = true;
                    }

                    if staged_picks > 0 {
                        let rev_lbl = if adv_view {
                            tr_logical(lang, "Dry Run & Review", "المعاينة والمراجعة")
                        } else {
                            tr_logical(lang, "Review Changes", "مراجعة التغييرات")
                        };
                        if rtl::button_styled_with_min_width(
                            ui,
                            lang,
                            ButtonVariant::Secondary,
                            rev_lbl,
                            true,
                            true,
                            None,
                            None,
                            Some(132.0),
                        )
                        .clicked()
                        {
                            review_clicked = true;
                        }

                        if rtl::button_styled_with_min_width(
                            ui,
                            lang,
                            ButtonVariant::Secondary,
                            tr_logical(lang, "Clear", "مسح التحديد"),
                            false,
                            true,
                            None,
                            None,
                            Some(86.0),
                        )
                        .clicked()
                        {
                            clear_safe_clicked = true;
                        }
                    }

                    let list_lbl = if state.safe_to_turn_off_expanded {
                        tr_logical(lang, "Hide Safe List", "إخفاء القائمة").to_owned()
                    } else if lang == Language::Arabic {
                        format!("عرض القائمة ({total_picks})")
                    } else {
                        format!("Inspect All {total_picks}")
                    };
                    if rtl::button_styled_with_min_width(
                        ui,
                        lang,
                        ButtonVariant::Secondary,
                        &list_lbl,
                        state.safe_to_turn_off_expanded,
                        true,
                        None,
                        None,
                        Some(120.0),
                    )
                    .clicked()
                    {
                        toggle_list_clicked = true;
                    }

                    if state.group_filter != OptimizerCategoryGroup::SafeToTurnOff
                        && rtl::button_styled_with_min_width(
                            ui,
                            lang,
                            ButtonVariant::Secondary,
                            tr_logical(lang, "Filter Safe Picks Only", "تصفية هذه القائمة فقط"),
                            false,
                            true,
                            None,
                            None,
                            Some(148.0),
                        )
                        .clicked()
                    {
                        focus_chip_clicked = true;
                    }

                    if rtl::button_styled_with_min_width(
                        ui,
                        lang,
                        ButtonVariant::Secondary,
                        tr_logical(lang, "Revert All", "استرجاع الكل"),
                        false,
                        !state.live_recovery.is_busy() && !gaming_active && !state.host_safe_mode,
                        Some(tr_logical(
                            lang,
                            "Restores every recorded PC Detective change back to your original Windows settings via Recovery.",
                            "يستعيد جميع التغييرات المسجّلة إلى إعدادات ويندوز الأصلية بالكامل عبر الاسترداد.",
                        )),
                        Some(tr_logical(
                            lang,
                            "Unavailable while a game is active, Safe Mode is enabled, or recovery is busy.",
                            "غير متاح أثناء تشغيل لعبة أو في الوضع الآمن أو أثناء انشغال الاسترداد.",
                        )),
                        Some(104.0),
                    )
                    .clicked()
                    {
                        revert_all_clicked = true;
                    }
                });

                // Inline curated checklist when expanded (clean plain language, zero raw registry paths in Simple View!)
                if state.safe_to_turn_off_expanded {
                    ui.add_space(8.0);
                    ui.separator();
                    ui.add_space(6.0);
                    let cols = if ui.available_width() >= 960.0 { 2 } else { 1 };
                    let mut buckets: Vec<Vec<usize>> = (0..cols).map(|_| Vec::new()).collect();
                    for idx in 0..SAFE_TO_TURN_OFF_CURATED_SPECS.len() {
                        let lcol = idx % cols;
                        let vcol = if lang == Language::Arabic {
                            cols - 1 - lcol
                        } else {
                            lcol
                        };
                        buckets[vcol].push(idx);
                    }

                    let render_pick_row =
                        |row_ui: &mut Ui,
                         idx: usize,
                         action_out: &mut Option<(String, bool, bool, String)>| {
                            let (id, spec) = SAFE_TO_TURN_OFF_CURATED_SPECS[idx];
                            let Some(def) = state.catalog.get(id) else {
                                return;
                            };
                            let is_multi = is_multi_state_tweak(id);
                            let is_staged = if is_multi {
                                state.typed_selections.get(id).map(String::as_str) == Some(spec)
                            } else {
                                state.selections.get(id) == Some(&false)
                            };
                            let already_off = state.scan.as_ref().is_some_and(|scan| {
                                let obs = pcdx_optimizer::scan::observe(def, scan);
                                if is_multi {
                                    dword_reading(&obs, &def.target).matches(spec)
                                } else {
                                    verified_explicit_bool(def, &obs, scan) == Some(false)
                                }
                            });
                            let title = plain_tweak_title(def, lang);
                            let summary = plain_tweak_description(def, lang);
                            subcard_frame(is_staged)
                                .inner_margin(egui::Margin::symmetric(10.0, 7.0))
                                .show(row_ui, |ui| {
                                    rtl::card_scope(ui, lang, |ui| {
                                        rtl::row_wrapped(ui, lang, |ui| {
                                            rtl::strong(ui, lang, title, Palette::TEXT_PRIMARY);
                                            if is_staged {
                                                rtl::pill(
                                                    ui,
                                                    lang,
                                                    SeverityTone::Info,
                                                    tr_logical(lang, "Staged OFF", "محدّد للإيقاف"),
                                                );
                                            } else if already_off {
                                                rtl::pill(
                                                    ui,
                                                    lang,
                                                    SeverityTone::Ok,
                                                    tr_logical(lang, "Already Off", "موقَف بالفعل"),
                                                );
                                            } else {
                                                rtl::pill(
                                                    ui,
                                                    lang,
                                                    SeverityTone::Neutral,
                                                    tr_logical(lang, "Safe to Turn Off", "آمن للإيقاف"),
                                                );
                                            }
                                            if !already_off {
                                                let btn_lbl = if is_staged {
                                                    tr_logical(lang, "Unstage", "إلغاء التحديد")
                                                } else {
                                                    tr_logical(lang, "Turn Off", "إيقاف")
                                                };
                                                if rtl::button_styled_with_min_width(
                                                    ui,
                                                    lang,
                                                    if is_staged {
                                                        ButtonVariant::Secondary
                                                    } else {
                                                        ButtonVariant::Primary
                                                    },
                                                    btn_lbl,
                                                    is_staged,
                                                    recovery_unlocked,
                                                    None,
                                                    Some(lock_reason),
                                                    Some(74.0),
                                                )
                                                .clicked()
                                                {
                                                    *action_out = Some((
                                                        id.to_owned(),
                                                        is_multi,
                                                        is_staged,
                                                        spec.to_owned(),
                                                    ));
                                                }
                                            }
                                        });
                                        ui.add_space(2.0);
                                        rtl::small(ui, lang, &summary, Palette::TEXT_MUTED);
                                        rtl::small(
                                            ui,
                                            lang,
                                            tr_logical(
                                                lang,
                                                "Safe to disable — won't break games or updates",
                                                "آمن للتعطيل — لا يؤثر على الألعاب أو التحديثات",
                                            ),
                                            Palette::ACCENT_EMERALD,
                                        );
                                    });
                                });
                            row_ui.add_space(5.0);
                        };

                    if cols == 1 {
                        for &idx in &buckets[0] {
                            render_pick_row(ui, idx, &mut item_stage_toggle);
                        }
                    } else {
                        ui.columns(cols, |columns| {
                            for (c_idx, col_ui) in columns.iter_mut().enumerate() {
                                for &idx in &buckets[c_idx] {
                                    render_pick_row(col_ui, idx, &mut item_stage_toggle);
                                }
                            }
                        });
                    }
                }
            });
        });

    if select_all_clicked {
        state.stage_all_safe_to_turn_off_picks();
        state.safe_to_turn_off_expanded = true;
    }
    if clear_safe_clicked {
        state.clear_safe_to_turn_off_picks();
    }
    if toggle_list_clicked {
        state.safe_to_turn_off_expanded = !state.safe_to_turn_off_expanded;
    }
    if focus_chip_clicked {
        state.group_filter = OptimizerCategoryGroup::SafeToTurnOff;
        state.category_filter = None;
    }
    if review_clicked {
        if adv_view {
            state.sub_view = OptimizerSubView::Review;
        } else if !state.effective_live_pending_spec_entries().is_empty() {
            state.confirm_apply_live = true;
        }
    }
    if revert_all_clicked {
        state.clear_safe_to_turn_off_picks();
        if can_live_revert {
            state.live_recovery.launch_restore_all();
        } else {
            state.open_recovery_drawer();
        }
    }
    if let Some((id, is_multi, was_staged, spec)) = item_stage_toggle {
        state.confirm_apply_live = false;
        if was_staged {
            state.selections.remove(&id);
            state.typed_selections.remove(&id);
        } else if is_multi {
            state.selections.remove(&id);
            state.typed_selections.insert(id, spec);
        } else {
            state.typed_selections.remove(&id);
            state.selections.insert(id, false);
        }
    }
}

/// Single sleek 2-button action row for Simple View (`Biggest Impact` & `Safe to Turn Off`)
/// directly above the 2-column tweak cards — zero giant nested box or 4-button clutter.
fn render_simple_curated_action_bar(
    ui: &mut Ui,
    state: &mut OptimizerUiState,
    lang: Language,
    group: OptimizerCategoryGroup,
) {
    let recovery_unlocked = state.can_mutate_tweaks_in_ui();
    let lock_reason = recovery_lock_prompt_logical(lang);
    let gaming_active = state
        .hardware
        .as_ref()
        .and_then(|h| h.gaming_active)
        .unwrap_or(false);
    let can_live_revert = recovery_unlocked
        && !state.live_recovery.is_busy()
        && !gaming_active
        && !state.host_safe_mode;

    let is_safe_tab = group == OptimizerCategoryGroup::SafeToTurnOff;
    let total_picks = if is_safe_tab {
        SAFE_TO_TURN_OFF_CURATED_SPECS.len()
    } else {
        BIGGEST_IMPACT_TWEAK_SPECS.len()
    };
    let staged_picks = if is_safe_tab {
        state.count_staged_safe_to_turn_off_picks()
    } else {
        state.count_staged_biggest_impact_picks()
    };

    let mut primary_clicked = false;
    let mut restore_clicked = false;

    subcard_frame(false)
        .inner_margin(egui::Margin::symmetric(12.0, 8.0))
        .show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::row_wrapped(ui, lang, |ui| {
                    let primary_lbl = if is_safe_tab {
                        if lang == Language::Arabic {
                            format!("تحديد الكل ({total_picks})")
                        } else {
                            format!("Turn Off All ({total_picks})")
                        }
                    } else if lang == Language::Arabic {
                        format!("تحديد الكل ({total_picks})")
                    } else {
                        format!("Select All ({total_picks})")
                    };
                    if rtl::button_styled_with_min_width(
                        ui,
                        lang,
                        ButtonVariant::Primary,
                        &primary_lbl,
                        false,
                        recovery_unlocked,
                        Some(tr_logical(
                            lang,
                            "Stages all recommended items below — nothing changes until you click Apply Changes.",
                            "يحدّد جميع الخيارات الموصى بها أدناه — لا يتغيّر شيء حتى تضغط «تطبيق التغييرات».",
                        )),
                        Some(lock_reason),
                        Some(152.0),
                    )
                    .clicked()
                    {
                        primary_clicked = true;
                    }

                    if rtl::button_styled_with_min_width(
                        ui,
                        lang,
                        ButtonVariant::Secondary,
                        tr_logical(lang, "Restore All", "استرجاع الكل"),
                        false,
                        can_live_revert,
                        Some(tr_logical(
                            lang,
                            "Restores all PC Detective changes back to your original Windows settings.",
                            "يسترجع جميع التعديلات إلى إعدادات ويندوز الأصلية.",
                        )),
                        Some(if !recovery_unlocked {
                            lock_reason
                        } else {
                            tr_logical(
                                lang,
                                "Unavailable while a game is active or recovery is busy.",
                                "غير متاح أثناء تشغيل لعبة أو انشغال الاسترداد.",
                            )
                        }),
                        Some(114.0),
                    )
                    .clicked()
                    {
                        restore_clicked = true;
                    }

                    if staged_picks > 0 {
                        let staged_lbl = if lang == Language::Arabic {
                            format!("محدّد: {staged_picks}")
                        } else {
                            format!("Selected: {staged_picks}")
                        };
                        rtl::pill(ui, lang, SeverityTone::Info, &staged_lbl);
                    }

                    let hint = if is_safe_tab {
                        tr_logical(
                            lang,
                            "Ads, suggestions, Bing search, Widgets, Copilot button & P2P sharing — safe to turn off.",
                            "إعلانات، اقتراحات، بحث Bing، الأدوات المصغّرة، زر Copilot ومشاركة التحديثات — آمنة للإيقاف.",
                        )
                    } else {
                        tr_logical(
                            lang,
                            "Top safe tweaks for gaming responsiveness, smoother FPS pacing, and faster UI.",
                            "أهم التحسينات الآمنة لاستجابة الألعاب وثبات الفريمات وسرعة الواجهة.",
                        )
                    };
                    rtl::small(ui, lang, hint, Palette::TEXT_MUTED);
                });
            });
        });

    if primary_clicked {
        if is_safe_tab {
            state.stage_all_safe_to_turn_off_picks();
        } else {
            state.stage_all_biggest_impact_picks();
        }
    }
    if restore_clicked {
        if is_safe_tab {
            state.clear_safe_to_turn_off_picks();
        } else {
            state.clear_biggest_impact_picks();
        }
        state.live_recovery.launch_restore_all();
    }
}

fn render_tweaks_subview(
    ui: &mut Ui,
    state: &mut OptimizerUiState,
    lang: Language,
    host: &OptimizerHostContext<'_>,
) {
    let adv_view = host.view_mode == UiViewMode::Advanced;
    let recovery_unlocked = state.can_mutate_tweaks_in_ui();
    // Simple View shows curated safe reversible tweaks; Advanced View adds all categories + Full Catalog.
    let show_real_only = !adv_view || state.only_real_tweaks;
    let prod_count = PRODUCTION_REAL_TWEAK_ALLOWLIST.len();

    // Ensure Simple View never flickers the Advanced-only Security & Protection banner/filter
    if !adv_view && state.group_filter == OptimizerCategoryGroup::SecurityProtection {
        state.group_filter = OptimizerCategoryGroup::All;
    }

    // 1. Clean Search Bar + Tabs (3 crisp tabs + tidy hardware Category bar in Simple View; full 18-category wall in Advanced View)
    card_frame()
        .inner_margin(egui::Margin::symmetric(12.0, 9.0))
        .show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::row_wrapped(ui, lang, |ui| {
                    let hint = rtl::visual_str(
                        lang,
                        if adv_view {
                            tr_logical(
                                lang,
                                "Search tweaks, services, or IDs…",
                                "ابحث بالاسم أو الخدمة أو المعرّف…",
                            )
                        } else {
                            tr_logical(lang, "Search tweaks…", "ابحث في التعديلات…")
                        },
                    );
                    let search_w = ui.available_width().clamp(220.0, 290.0);
                    ui.add_sized(
                        [search_w, 28.0],
                        TextEdit::singleline(&mut state.search_query)
                            .id(egui::Id::new("pcdx_search_optimizer"))
                            .hint_text(hint),
                    );
                    if !state.search_query.is_empty()
                        && rtl::button_styled_with_min_width(
                            ui,
                            lang,
                            ButtonVariant::Secondary,
                            tr_logical(lang, "Clear", "مسح"),
                            false,
                            true,
                            None,
                            None,
                            Some(56.0),
                        )
                        .clicked()
                    {
                        state.search_query.clear();
                    }

                    if !adv_view {
                        // Simple View: 3 clean primary tabs in logical order (`All Tweaks` FIRST!)
                        for group in OptimizerCategoryGroup::SIMPLE_TABS {
                            let active =
                                state.category_filter.is_none() && state.group_filter == group;
                            if rtl::button_styled_with_min_width(
                                ui,
                                lang,
                                ButtonVariant::Tab,
                                group.simple_tab_label_logical(lang),
                                active,
                                true,
                                None,
                                None,
                                Some(124.0),
                            )
                            .clicked()
                            {
                                state.group_filter = group;
                                state.simple_category_filter = SimpleCategoryFilter::All;
                                state.category_filter = None;
                            }
                        }
                    } else {
                        ui.separator();
                        let impl_lbl = if lang == Language::Arabic {
                            format!("المنفّذة فعلياً ({prod_count})")
                        } else {
                            format!("Implemented ({prod_count})")
                        };
                        if rtl::button_styled_with_min_width(
                            ui,
                            lang,
                            ButtonVariant::Tab,
                            &impl_lbl,
                            state.only_real_tweaks,
                            true,
                            None,
                            None,
                            Some(128.0),
                        )
                        .clicked()
                        {
                            state.only_real_tweaks = true;
                            state.class_filter = None;
                        }
                        let full_lbl = if lang == Language::Arabic {
                            format!("الفهرس الكامل ({})", state.catalog.len())
                        } else {
                            format!("Full Catalog ({})", state.catalog.len())
                        };
                        if rtl::button_styled_with_min_width(
                            ui,
                            lang,
                            ButtonVariant::Tab,
                            &full_lbl,
                            !state.only_real_tweaks,
                            true,
                            None,
                            None,
                            Some(132.0),
                        )
                        .clicked()
                        {
                            state.only_real_tweaks = false;
                            state.class_filter = None;
                        }
                        if rtl::button_styled_with_min_width(
                            ui,
                            lang,
                            ButtonVariant::Secondary,
                            tr_logical(lang, "Show Unavailable", "إظهار غير المتاح"),
                            state.show_unavailable,
                            true,
                            Some(tr_logical(
                                lang,
                                "Show or hide Windows components that are not installed on this PC",
                                "إظهار أو إخفاء مكونات ويندوز غير المثبّتة على هذا الجهاز",
                            )),
                            None,
                            Some(124.0),
                        )
                        .clicked()
                        {
                            state.show_unavailable = !state.show_unavailable;
                        }
                    }
                });

                if !adv_view {
                    ui.add_space(6.0);
                    ui.separator();
                    ui.add_space(5.0);
                    // Dedicated tidy Category bar cleanly separated below main tabs
                    // (1-click access to Gaming, CPU & Power, GPU & NVIDIA, Memory & Storage, Network, etc.)
                    ui.scope(|ui| {
                        ui.spacing_mut().button_padding.x = 6.5;
                        ui.spacing_mut().item_spacing.x = 5.0;
                        rtl::row_wrapped(ui, lang, |ui| {
                            rtl::small(
                                ui,
                                lang,
                                tr_logical(lang, "Category:", "الفئة:"),
                                Palette::TEXT_MUTED,
                            );
                            for cat in SimpleCategoryFilter::ALL {
                                let active = state.category_filter.is_none()
                                    && state.group_filter == OptimizerCategoryGroup::All
                                    && state.simple_category_filter == cat;
                                if rtl::button_styled_with_min_width(
                                    ui,
                                    lang,
                                    ButtonVariant::Secondary,
                                    cat.label_logical(lang),
                                    active,
                                    true,
                                    None,
                                    None,
                                    None,
                                )
                                .clicked()
                                {
                                    state.group_filter = OptimizerCategoryGroup::All;
                                    state.simple_category_filter = cat;
                                    state.category_filter = None;
                                }
                            }
                        });
                    });
                } else {
                    ui.add_space(6.0);
                    // Full 18-category technical chip wall (Advanced View ONLY!)
                    rtl::row_wrapped(ui, lang, |ui| {
                        for group in OptimizerCategoryGroup::ALL {
                            let active =
                                state.category_filter.is_none() && state.group_filter == group;
                            if rtl::button_styled_with_min_width(
                                ui,
                                lang,
                                ButtonVariant::Secondary,
                                group.label_logical(lang),
                                active,
                                true,
                                None,
                                None,
                                Some(64.0),
                            )
                            .clicked()
                            {
                                state.group_filter = group;
                                state.category_filter = None;
                            }
                        }
                    });
                }
            });
        });

    ui.add_space(8.0);

    // Mandatory Recovery Gate inline lock banner whenever Step 1 Safety Backup is not ready
    if !recovery_unlocked {
        render_recovery_lock_banner(ui, lang);
        ui.add_space(8.0);
    }

    // Simple View: Single clean 2-button action row for Biggest Impact & Safe to Turn Off (no giant nested green box!)
    // Advanced View: Full curated Safe to Turn Off section.
    if state.search_query.trim().is_empty() && state.category_filter.is_none() {
        if !adv_view {
            if matches!(
                state.group_filter,
                OptimizerCategoryGroup::BiggestImpact | OptimizerCategoryGroup::SafeToTurnOff
            ) {
                render_simple_curated_action_bar(ui, state, lang, state.group_filter);
                ui.add_space(8.0);
            }
        } else if state.group_filter == OptimizerCategoryGroup::SafeToTurnOff {
            render_safe_to_turn_off_section(ui, state, lang, adv_view);
            ui.add_space(8.0);
        }
    }

    // Explicit Network Adapter Selector (shown whenever viewing Network category in Simple or Advanced View)
    let viewing_network_cat = state.group_filter == OptimizerCategoryGroup::Network
        || (!adv_view
            && state.group_filter == OptimizerCategoryGroup::All
            && state.simple_category_filter == SimpleCategoryFilter::Network);
    if viewing_network_cat {
        render_network_adapter_selector_card(ui, state, lang);
        ui.add_space(8.0);
    }

    // Dedicated Windows Defender protection banner (live Tamper Protection + Windows Security link)
    if state.group_filter == OptimizerCategoryGroup::WindowsDefender {
        let tamper = read_tamper_protection_status(state.scan.as_ref());
        let mut open_sec_clicked = false;
        subcard_frame(false)
            .stroke(egui::Stroke::new(1.2, Palette::ACCENT_AMBER))
            .show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::strong(
                            ui,
                            lang,
                            tr_logical(
                                lang,
                                "Windows Defender Protection Controls",
                                "إعدادات حماية ويندوز (Windows Defender)",
                            ),
                            Palette::TEXT_PRIMARY,
                        );
                        rtl::pill(ui, lang, tamper.tone(), tamper.badge_logical(lang));
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::Critical,
                            tr_logical(
                                lang,
                                "Requires Tamper Protection OFF",
                                "يتطلب إيقاف حماية العبث",
                            ),
                        );
                    });
                    ui.add_space(4.0);
                    rtl::small(
                        ui,
                        lang,
                        tr_logical(
                            lang,
                            "These services control Microsoft Defender Antivirus protection. Windows protects them with Tamper Protection — to change them, turn off Tamper Protection in Windows Security first. PC Detective never bypasses Tamper Protection.",
                            "تتحكم هذه الخدمات بحماية Microsoft Defender لمكافحة الفيروسات. يحميها ويندوز عبر «حماية العبث» — لتعديلها يلزم إيقاف حماية العبث أولاً من إعدادات أمن ويندوز. لا يقوم PC Detective أبداً بتجاوز حماية العبث.",
                        ),
                        Palette::TEXT_SECONDARY,
                    );
                    ui.add_space(6.0);
                    rtl::row_wrapped(ui, lang, |ui| {
                        if rtl::button_styled_with_min_width(
                            ui,
                            lang,
                            ButtonVariant::Primary,
                            tr_logical(lang, "Open Windows Security", "فتح أمن ويندوز"),
                            false,
                            true,
                            None,
                            None,
                            Some(164.0),
                        )
                        .clicked()
                        {
                            open_sec_clicked = true;
                        }
                    });
                });
            });
        if open_sec_clicked {
            open_windows_security_page(state);
        }
        ui.add_space(8.0);
    }

    // Security & Protection high-risk unlocked user-control banner
    if state.group_filter == OptimizerCategoryGroup::SecurityProtection {
        subcard_frame(false)
            .stroke(egui::Stroke::new(1.0, Palette::ACCENT_AMBER))
            .show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::small(
                        ui,
                        lang,
                        tr_logical(
                            lang,
                            "Advanced security, BitLocker, Windows Update, licensing, and Group Policy controls. Every change requires explicit High-Risk confirmation and saves an encrypted Recovery rollback snapshot. OS-hardened items owned by TrustedInstaller report 'Protected by Windows — Access Denied' if blocked.",
                            "عناصر أمان متقدمة تشمل BitLocker وتحديثات ويندوز والتراخيص وسياسات المجموعة. يتطلب كل تعديل تأكيداً صريحاً للتحذير عالي الخطورة مع حفظ نسخة استرداد مشفّرة. العناصر المحصّنة بواسطة TrustedInstaller ستظهر «محمي بواسطة ويندوز — تم رفض الوصول» إذا منعها النظام.",
                        ),
                        Palette::ACCENT_AMBER,
                    );
                });
            });
        ui.add_space(8.0);
    }

    // 2. Build filtered display items (merging power.balanced + power.performance into ONE Power Plan card!)
    let empty_scan = Scan::new();
    let scan_ref = state.scan.as_ref().unwrap_or(&empty_scan);
    let filter = Filter {
        category: state.category_filter,
        class: state.class_filter,
        status: state.status_filter,
        query: "",
    };
    let mut rows = cards(&state.catalog, scan_ref, &state.selections, &filter);

    let viewing_defender_group = state.group_filter == OptimizerCategoryGroup::WindowsDefender;
    let viewing_security_group = state.group_filter == OptimizerCategoryGroup::SecurityProtection;
    let simple_search_all = !adv_view && !state.search_query.trim().is_empty();
    if state.category_filter.is_none() && !simple_search_all {
        rows.retain(|c| state.group_filter.matches_definition(c.definition));
        if !adv_view
            && state.group_filter == OptimizerCategoryGroup::All
            && state.simple_category_filter != SimpleCategoryFilter::All
        {
            rows.retain(|c| {
                state
                    .simple_category_filter
                    .matches_definition(c.definition)
            });
        }
    }
    if !adv_view && state.group_filter == OptimizerCategoryGroup::SecurityProtection {
        state.group_filter = OptimizerCategoryGroup::All;
    }
    if show_real_only && !viewing_defender_group {
        rows.retain(|c| has_production_adapter(&c.definition.id));
    }
    // Simple View shows ALL tweaks transparently (with Safe/Caution/Advanced badges & High-Risk confirmation modal)
    // instead of hiding older/sensitive tweaks.
    if !state.search_query.trim().is_empty() {
        rows.retain(|c| matches_tweak_search(c.definition, &state.search_query));
    }

    // Hide `Unavailable` ("component not installed on this PC") cards once a completed host scan
    // exists (never during the very first cold-start scan when `state.scan.is_none()`), and KEEP
    // filtering consistently during subsequent background refreshes so the visible tweak count
    // never jumps (e.g. 141 -> 162 -> 141) after Prepare Recovery or Apply Changes!
    let hide_unavailable =
        state.scan.is_some() && !viewing_defender_group && (!adv_view || !state.show_unavailable);
    if hide_unavailable {
        rows.retain(|c| {
            !is_tweak_unavailable_on_host(c.definition, &c.observed, state.scan.as_ref(), lang)
        });
    }

    // Check if the unified Power Plan card should be included
    let q_lower = state.search_query.trim().to_ascii_lowercase();
    let power_matches_group = if let Some(cat) = state.category_filter {
        cat == Category::Power
    } else if simple_search_all {
        true
    } else if !adv_view && state.group_filter == OptimizerCategoryGroup::All {
        matches!(
            state.simple_category_filter,
            SimpleCategoryFilter::All | SimpleCategoryFilter::CpuPower
        )
    } else {
        matches!(
            state.group_filter,
            OptimizerCategoryGroup::All
                | OptimizerCategoryGroup::BiggestImpact
                | OptimizerCategoryGroup::CpuPower
        )
    };
    let power_matches_query = q_lower.is_empty()
        || query_matches_power_plan(&q_lower)
        || rows.iter().any(|c| {
            matches!(
                c.definition.id.as_str(),
                "power.balanced" | "power.performance"
            )
        });
    let power_available = state.scan.is_none()
        || state
            .scan
            .as_ref()
            .and_then(|s| PowerSchemes::from_scan(s).ok())
            .is_some();
    let include_unified_power =
        power_matches_group && power_matches_query && (!hide_unavailable || power_available);

    // Remove separate power.balanced / power.performance entries so Power Plan is NEVER two independent switches
    rows.retain(|c| {
        !matches!(
            c.definition.id.as_str(),
            "power.balanced" | "power.performance"
        )
    });

    if state.group_filter == OptimizerCategoryGroup::BiggestImpact && !simple_search_all {
        rows.sort_by_key(|c| {
            let pos = BIGGEST_IMPACT_TWEAK_SPECS
                .iter()
                .position(|&(id, _)| id == c.definition.id)
                .unwrap_or(usize::MAX);
            (pos, c.definition.id.as_str())
        });
    } else if state.group_filter == OptimizerCategoryGroup::SafeToTurnOff && !simple_search_all {
        rows.sort_by_key(|c| {
            let pos = SAFE_TO_TURN_OFF_CURATED_SPECS
                .iter()
                .position(|&(id, _)| id == c.definition.id)
                .unwrap_or(usize::MAX);
            (pos, c.definition.id.as_str())
        });
    } else {
        rows.sort_by_key(|c| tweak_logical_sort_key(c.definition));
    }

    let mut display_cards: Vec<DisplayCard<'_>> = Vec::with_capacity(rows.len() + 1);
    if include_unified_power {
        display_cards.push(DisplayCard::UnifiedPowerPlan);
    }
    for card in &rows {
        display_cards.push(DisplayCard::SingleTweak(card));
    }

    // Subtle header count line
    let implemented_count = if include_unified_power {
        rows.len() + 2
    } else {
        rows.len()
    };
    let count_line = if viewing_defender_group {
        if lang == Language::Arabic {
            format!(
                "عناصر حماية Windows Defender: {} عنصر (تتطلب إيقاف حماية العبث من أمن ويندوز)",
                display_cards.len()
            )
        } else {
            format!(
                "Windows Defender protection entries: {} items (requires Tamper Protection OFF in Windows Security)",
                display_cards.len()
            )
        }
    } else if viewing_security_group {
        if lang == Language::Arabic {
            format!(
                "عناصر الأمان المتقدمة القابلة للتخصيص: {} عنصر (تتطلب تأكيداً عالي الخطورة + نسخة استرداد)",
                display_cards.len()
            )
        } else {
            format!(
                "Unlocked high-risk security & system entries: {} items (explicit warning confirmation + Recovery rollback)",
                display_cards.len()
            )
        }
    } else if show_real_only {
        if !adv_view {
            if state.group_filter == OptimizerCategoryGroup::SafeToTurnOff {
                if lang == Language::Arabic {
                    format!("{} تعديل آمن للإيقاف", display_cards.len())
                } else {
                    format!("{} safe tweaks to turn off", display_cards.len())
                }
            } else if state.group_filter == OptimizerCategoryGroup::BiggestImpact {
                if lang == Language::Arabic {
                    format!("{} تعديل بأكبر أثر على الأداء", display_cards.len())
                } else {
                    format!("{} high-impact tweaks", display_cards.len())
                }
            } else if state.simple_category_filter != SimpleCategoryFilter::All
                && !simple_search_all
            {
                let cat_lbl = state.simple_category_filter.label_logical(lang);
                if lang == Language::Arabic {
                    format!("{} تعديل في فئة {cat_lbl}", display_cards.len())
                } else {
                    format!("{} tweaks in {cat_lbl}", display_cards.len())
                }
            } else if lang == Language::Arabic {
                format!("{} تعديل متاح", display_cards.len())
            } else {
                format!("{} tweaks", display_cards.len())
            }
        } else if lang == Language::Arabic {
            format!(
                "التحسينات المتاحة: {} بطاقة ({} إعداد ويندوز قابل للاسترداد)",
                display_cards.len(),
                implemented_count
            )
        } else {
            format!(
                "Showing {} optimization cards ({} reversible Windows settings)",
                display_cards.len(),
                implemented_count
            )
        }
    } else if lang == Language::Arabic {
        format!(
            "المعروض: {} من أصل {} عنصر في الفهرس الكامل",
            display_cards.len(),
            state.catalog.len()
        )
    } else {
        format!(
            "Showing {} of {} catalog items (Advanced Full Catalog)",
            display_cards.len(),
            state.catalog.len()
        )
    };
    egui::Frame::none()
        .inner_margin(egui::Margin::symmetric(6.0, 0.0))
        .show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::small(ui, lang, &count_line, Palette::TEXT_MUTED);
                if viewing_security_group {
                    let mut open_sec = false;
                    let mut open_wu = false;
                    rtl::row_wrapped(ui, lang, |ui| {
                        if rtl::button(
                            ui,
                            lang,
                            tr_logical(
                                lang,
                                "Open Windows Security settings",
                                "فتح إعدادات أمن ويندوز",
                            ),
                        )
                        .clicked()
                        {
                            open_sec = true;
                        }
                        if rtl::button(
                            ui,
                            lang,
                            tr_logical(
                                lang,
                                "Open Windows Update settings",
                                "فتح إعدادات تحديث ويندوز",
                            ),
                        )
                        .clicked()
                        {
                            open_wu = true;
                        }
                    });
                    if open_sec {
                        open_windows_security_slot(&mut state.security_page_error);
                    }
                    if open_wu {
                        open_windows_update_slot(&mut state.security_page_error);
                    }
                    if let Some(code) = &state.security_page_error {
                        rtl::small(
                            ui,
                            lang,
                            &format!(
                                "{} ({code})",
                                tr_logical(
                                    lang,
                                    "Windows could not open Settings",
                                    "تعذّر فتح إعدادات ويندوز"
                                )
                            ),
                            Palette::ACCENT_AMBER,
                        );
                    }
                } else if viewing_defender_group {
                    if let Some(code) = &state.security_page_error {
                        rtl::small(
                            ui,
                            lang,
                            &format!(
                                "{} ({code})",
                                tr_logical(
                                    lang,
                                    "Windows could not open Settings",
                                    "تعذّر فتح إعدادات ويندوز"
                                )
                            ),
                            Palette::ACCENT_AMBER,
                        );
                    }
                }
            });
        });
    ui.add_space(6.0);

    if display_cards.is_empty() {
        let adv_match_count = if !adv_view && !q_lower.is_empty() {
            count_advanced_search_matches(&state.catalog, &state.search_query)
        } else {
            0
        };
        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                if adv_match_count > 0 {
                    let hint_msg = if lang == Language::Arabic {
                        format!(
                            "تم العثور على {adv_match_count} تحسين مطابق في العرض المتقدم — الانتقال إلى العرض المتقدم"
                        )
                    } else {
                        format!(
                            "{adv_match_count} matching tweaks found in Advanced View — Switch to Advanced View"
                        )
                    };
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::label_colored(ui, lang, &hint_msg, Palette::ACCENT_CYAN);
                        if rtl::button_styled_with_min_width(
                            ui,
                            lang,
                            ButtonVariant::Primary,
                            tr_logical(
                                lang,
                                "Switch to Advanced View",
                                "الانتقال إلى العرض المتقدم",
                            ),
                            false,
                            true,
                            None,
                            None,
                            Some(180.0),
                        )
                        .clicked()
                        {
                            state.request_switch_to_advanced_view = true;
                            state.only_real_tweaks = false;
                            state.show_unavailable = true;
                            state.group_filter = OptimizerCategoryGroup::All;
                            state.category_filter = None;
                        }
                    });
                } else if !adv_view && viewing_security_group {
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::label_colored(
                            ui,
                            lang,
                            tr_logical(
                                lang,
                                "High-Risk security and system tweaks are hidden in Simple View to keep everyday tuning safe.",
                                "التعديلات الأمنية والنظامية عالية الخطورة مخفية في العرض المبسط للحفاظ على أمان الاستخدام اليومي.",
                            ),
                            Palette::ACCENT_CYAN,
                        );
                        if rtl::button_styled_with_min_width(
                            ui,
                            lang,
                            ButtonVariant::Primary,
                            tr_logical(
                                lang,
                                "Switch to Advanced View",
                                "الانتقال إلى العرض المتقدم",
                            ),
                            false,
                            true,
                            None,
                            None,
                            Some(180.0),
                        )
                        .clicked()
                        {
                            state.request_switch_to_advanced_view = true;
                        }
                    });
                } else {
                    rtl::label_colored(
                        ui,
                        lang,
                        tr_logical(
                            lang,
                            "No optimizations match your search or selected category.",
                            "لا توجد تحسينات تطابق البحث أو الفئة المختارة.",
                        ),
                        Palette::TEXT_MUTED,
                    );
                }
            });
        });
    } else {
        // 3. Responsive 1 / 2 / 3 Column Card Layout with independent vertical columns (zero overlap on expand!)
        let cols = optimizer_grid_columns(ui.available_width());
        let mut toggle_action: Option<(String, Option<bool>)> = None;
        let mut typed_action: Option<(String, Option<String>)> = None;
        let mut power_plan_action: Option<&'static str> = None;
        let mut expand_toggle: Option<String> = None;
        let mut jump_to_network = false;

        let mut buckets: Vec<Vec<usize>> = (0..cols).map(|_| Vec::new()).collect();
        for idx in 0..display_cards.len() {
            let logical_col = idx % cols;
            let visual_col = if lang == Language::Arabic {
                cols - 1 - logical_col
            } else {
                logical_col
            };
            buckets[visual_col].push(idx);
        }

        if cols == 1 {
            for &idx in &buckets[0] {
                match &display_cards[idx] {
                    DisplayCard::UnifiedPowerPlan => {
                        render_unified_power_plan_card(
                            ui,
                            state,
                            lang,
                            adv_view,
                            recovery_unlocked,
                            &mut power_plan_action,
                            &mut expand_toggle,
                        );
                    }
                    DisplayCard::SingleTweak(card) => {
                        if is_multi_state_tweak(&card.definition.id) {
                            render_multi_state_tweak_card(
                                ui,
                                card,
                                state,
                                lang,
                                adv_view,
                                recovery_unlocked,
                                &mut typed_action,
                                &mut expand_toggle,
                                &mut jump_to_network,
                            );
                        } else {
                            render_single_tweak_card(
                                ui,
                                card,
                                state.scan.as_ref(),
                                state.is_scanning(),
                                state.expanded_details.contains(&card.definition.id),
                                state
                                    .typed_selections
                                    .get(&card.definition.id)
                                    .map(String::as_str),
                                lang,
                                adv_view,
                                recovery_unlocked,
                                &mut toggle_action,
                                &mut typed_action,
                                &mut expand_toggle,
                            );
                        }
                    }
                }
                ui.add_space(8.0);
            }
        } else {
            ui.columns(cols, |columns| {
                for (col_idx, col_ui) in columns.iter_mut().enumerate() {
                    for &idx in &buckets[col_idx] {
                        match &display_cards[idx] {
                            DisplayCard::UnifiedPowerPlan => {
                                render_unified_power_plan_card(
                                    col_ui,
                                    state,
                                    lang,
                                    adv_view,
                                    recovery_unlocked,
                                    &mut power_plan_action,
                                    &mut expand_toggle,
                                );
                            }
                            DisplayCard::SingleTweak(card) => {
                                if is_multi_state_tweak(&card.definition.id) {
                                    render_multi_state_tweak_card(
                                        col_ui,
                                        card,
                                        state,
                                        lang,
                                        adv_view,
                                        recovery_unlocked,
                                        &mut typed_action,
                                        &mut expand_toggle,
                                        &mut jump_to_network,
                                    );
                                } else {
                                    render_single_tweak_card(
                                        col_ui,
                                        card,
                                        state.scan.as_ref(),
                                        state.is_scanning(),
                                        state.expanded_details.contains(&card.definition.id),
                                        state
                                            .typed_selections
                                            .get(&card.definition.id)
                                            .map(String::as_str),
                                        lang,
                                        adv_view,
                                        recovery_unlocked,
                                        &mut toggle_action,
                                        &mut typed_action,
                                        &mut expand_toggle,
                                    );
                                }
                            }
                        }
                        col_ui.add_space(8.0);
                    }
                }
            });
        }

        let mut open_security_from_card = false;
        if let Some(plan_id) = power_plan_action {
            state.select_power_plan(plan_id);
        }
        if let Some((id, desired)) = toggle_action {
            state.confirm_apply_live = false;
            match desired {
                Some(v) if is_high_risk_warning_tweak(&id) => {
                    state.pending_high_risk = Some(PendingHighRiskPrompt {
                        id,
                        action: PendingHighRiskKind::Bool(v),
                    });
                }
                Some(v) => {
                    state.typed_selections.remove(&id);
                    state.selections.insert(id, v);
                }
                None => {
                    state.typed_selections.remove(&id);
                    state.selections.remove(&id);
                }
            }
        }
        if let Some((id, spec_opt)) = typed_action {
            state.confirm_apply_live = false;
            match spec_opt {
                Some(v) if is_high_risk_warning_tweak(&id) => {
                    state.pending_high_risk = Some(PendingHighRiskPrompt {
                        id,
                        action: PendingHighRiskKind::Typed(v),
                    });
                }
                Some(v) => {
                    state.selections.remove(&id);
                    state.typed_selections.insert(id, v);
                }
                None => {
                    state.selections.remove(&id);
                    state.typed_selections.remove(&id);
                }
            }
        }
        if let Some(id) = expand_toggle {
            if id == "__open_windows_security__" {
                open_security_from_card = true;
            } else if !state.expanded_details.remove(&id) {
                state.expanded_details.insert(id);
            }
        }
        if open_security_from_card {
            open_windows_security_page(state);
        }
        if jump_to_network {
            if adv_view {
                state.group_filter = OptimizerCategoryGroup::Network;
            } else {
                state.group_filter = OptimizerCategoryGroup::All;
                state.simple_category_filter = SimpleCategoryFilter::Network;
            }
            state.category_filter = None;
        }
    }

    // Centered High-Risk Warning Modal for Xbox services & unlocked Security & Protection tweaks
    render_high_risk_warning_modal(ui.ctx(), state, lang);

    // 4. Inline Apply Changes bar fallback for headless tests that don't mount the pinned bottom panel
    if !host.apply_bar_pinned_externally {
        ui.add_space(8.0);
        render_optimizer_apply_bar(ui, state, lang, adv_view);
    }
}

fn render_unified_power_plan_card(
    ui: &mut Ui,
    state: &OptimizerUiState,
    lang: Language,
    adv_view: bool,
    recovery_unlocked: bool,
    power_plan_action: &mut Option<&'static str>,
    expand_toggle: &mut Option<String>,
) {
    const POWER_DETAILS_KEY: &str = "power.plan";
    let meta = optimizer_tweak_meta::power_plan_meta();
    let expanded = state.expanded_details.contains(POWER_DETAILS_KEY);

    let schemes = state
        .scan
        .as_ref()
        .and_then(|s| PowerSchemes::from_scan(s).ok());
    let has_balanced = schemes
        .as_ref()
        .is_some_and(|p| p.contains_scheme(power_scheme::BALANCED));
    let has_perf = schemes
        .as_ref()
        .is_some_and(|p| p.contains_scheme(power_scheme::PERFORMANCE));
    let active_is_balanced = schemes
        .as_ref()
        .is_some_and(|p| p.active().eq_ignore_ascii_case(power_scheme::BALANCED));
    let active_is_perf = schemes
        .as_ref()
        .is_some_and(|p| p.active().eq_ignore_ascii_case(power_scheme::PERFORMANCE));

    let staged_balanced = state.selections.get("power.balanced") == Some(&true);
    let staged_perf = state.selections.get("power.performance") == Some(&true);
    let is_pending = (staged_balanced && !active_is_balanced) || (staged_perf && !active_is_perf);

    let effective_balanced = if staged_balanced {
        true
    } else if staged_perf {
        false
    } else {
        active_is_balanced
    };
    let effective_perf = if staged_perf {
        true
    } else if staged_balanced {
        false
    } else {
        active_is_perf
    };

    let current_plan_label = if state.is_scanning() && state.scan.is_none() {
        tr_logical(lang, "Checking…", "جارٍ الفحص…").to_owned()
    } else if schemes.is_none() {
        tr_logical(lang, "Unavailable", "غير متاح").to_owned()
    } else if active_is_balanced {
        tr_logical(lang, "Balanced", "متوازن").to_owned()
    } else if active_is_perf {
        tr_logical(lang, "High Performance", "أداء عالٍ").to_owned()
    } else if let Some(custom_name) = state
        .hardware
        .as_ref()
        .and_then(|h| h.active_power_plan.as_deref())
        .and_then(readable_power_plan_name)
    {
        custom_name.to_owned()
    } else {
        tr_logical(lang, "Custom Windows Plan", "خطة طاقة مخصصة").to_owned()
    };

    let card_stroke = if is_pending {
        egui::Stroke::new(1.3, Palette::BORDER_STRONG)
    } else {
        egui::Stroke::new(1.0, Palette::BORDER_SUBTLE)
    };
    let card_fill = if is_pending {
        Color32::from_rgb(24, 20, 38)
    } else {
        Palette::BG_CARD
    };

    card_frame()
        .fill(card_fill)
        .stroke(card_stroke)
        .inner_margin(egui::Margin::symmetric(12.0, 10.0))
        .show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::strong(ui, lang, meta.title(lang), Palette::TEXT_PRIMARY);
                    if is_pending {
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::Info,
                            tr_logical(lang, "Pending", "معلّق"),
                        );
                    } else if schemes.is_none() && !state.is_scanning() {
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::Warn,
                            tr_logical(lang, "Unavailable", "غير متاح"),
                        );
                    } else if schemes.is_some() && !active_is_balanced && !active_is_perf {
                        if !adv_view {
                            let (lbl, tone) = TweakSafetyTier::Safe.badge_logical(lang);
                            rtl::pill(ui, lang, tone, lbl);
                        }
                        let custom_pill = if lang == Language::Arabic {
                            format!("النشط: {current_plan_label}")
                        } else {
                            format!("Active: {current_plan_label}")
                        };
                        rtl::pill(ui, lang, SeverityTone::Info, &custom_pill);
                    } else if !adv_view {
                        let (lbl, tone) = TweakSafetyTier::Safe.badge_logical(lang);
                        rtl::pill(ui, lang, tone, lbl);
                    }
                });
                ui.add_space(3.0);
                rtl::small(ui, lang, meta.short(lang), Palette::TEXT_MUTED);
                ui.add_space(8.0);

                rtl::row_wrapped(ui, lang, |ui| {
                    if state.is_scanning() && state.scan.is_none() {
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::Neutral,
                            tr_logical(lang, "Checking…", "جارٍ الفحص…"),
                        );
                    } else {
                        let bal_disabled = if !recovery_unlocked {
                            recovery_lock_prompt_logical(lang)
                        } else {
                            tr_logical(
                                lang,
                                "Balanced power plan is not installed on this PC.",
                                "خطة الطاقة «متوازن» غير مثبتة على هذا الجهاز.",
                            )
                        };
                        let perf_disabled = if !recovery_unlocked {
                            recovery_lock_prompt_logical(lang)
                        } else {
                            tr_logical(
                                lang,
                                "High Performance power plan is not installed on this PC.",
                                "خطة «أداء عالٍ» غير مثبتة على هذا الجهاز.",
                            )
                        };
                        if rtl::segmented_option(
                            ui,
                            lang,
                            tr_logical(lang, "Balanced", "متوازن"),
                            effective_balanced,
                            has_balanced && recovery_unlocked,
                            Some(tr_logical(
                                lang,
                                "Stage Balanced Windows power plan (does not apply until Apply Changes).",
                                "تجهيز خطة الطاقة «متوازن» (لا تُطبّق إلا عند الضغط على تطبيق التغييرات).",
                            )),
                            Some(bal_disabled),
                        )
                        .clicked()
                        {
                            *power_plan_action = Some("power.balanced");
                        }
                        if rtl::segmented_option(
                            ui,
                            lang,
                            tr_logical(lang, "High Performance", "أداء عالٍ"),
                            effective_perf,
                            has_perf && recovery_unlocked,
                            Some(tr_logical(
                                lang,
                                "Stage High Performance Windows power plan (does not apply until Apply Changes).",
                                "تجهيز خطة الطاقة «أداء عالٍ» (لا تُطبّق إلا عند الضغط على تطبيق التغييرات).",
                            )),
                            Some(perf_disabled),
                        )
                        .clicked()
                        {
                            *power_plan_action = Some("power.performance");
                        }
                    }

                    let det_lbl = if expanded {
                        tr_logical(lang, "Details -", "التفاصيل -")
                    } else {
                        tr_logical(lang, "Details +", "التفاصيل +")
                    };
                    if rtl::button_styled_with_min_width(
                        ui,
                        lang,
                        ButtonVariant::Secondary,
                        det_lbl,
                        expanded,
                        true,
                        None,
                        None,
                        Some(76.0),
                    )
                    .clicked()
                    {
                        *expand_toggle = Some(POWER_DETAILS_KEY.to_owned());
                    }
                });

                if expanded {
                    ui.add_space(8.0);
                    ui.separator();
                    ui.add_space(6.0);
                    let pending_str = if is_pending {
                        Some(if staged_perf {
                            tr_logical(lang, "Will switch to High Performance", "سيتم التبديل إلى أداء عالٍ")
                                .to_owned()
                        } else {
                            tr_logical(lang, "Will switch to Balanced", "سيتم التبديل إلى متوازن")
                                .to_owned()
                        })
                    } else {
                        None
                    };
                    render_plain_meta_details(
                        ui,
                        lang,
                        &meta,
                        None,
                        &current_plan_label,
                        pending_str.as_deref(),
                        None,
                    );
                    if adv_view {
                        ui.add_space(5.0);
                        let active_guid = schemes
                            .as_ref()
                            .map(|p| p.active().to_owned())
                            .unwrap_or_else(|| "unknown".into());
                        let tech_line = if lang == Language::Arabic {
                            format!(
                                "تفاصيل تقنية • المورد: power.active-scheme | الخطة النشطة: {active_guid} | متوازن: {} | أداء عالٍ: {}",
                                power_scheme::BALANCED,
                                power_scheme::PERFORMANCE
                            )
                        } else {
                            format!(
                                "Technical: power.active-scheme | Active GUID: {active_guid} | Balanced: {} | High Performance: {}",
                                power_scheme::BALANCED,
                                power_scheme::PERFORMANCE
                            )
                        };
                        rtl::small(ui, lang, &tech_line, Palette::TEXT_MUTED);
                    }
                }
            });
        });
}

fn render_network_adapter_selector_card(ui: &mut Ui, state: &mut OptimizerUiState, lang: Language) {
    let recovery_unlocked = state.can_mutate_tweaks_in_ui();
    let lock_reason = recovery_lock_prompt_logical(lang);
    let adapters = state
        .scan
        .as_ref()
        .map(discovered_network_adapters)
        .unwrap_or_default();

    card_frame()
        .stroke(egui::Stroke::new(
            1.1,
            if state.selected_nic_guid.is_some() {
                Palette::BORDER_STRONG
            } else {
                Palette::ACCENT_AMBER
            },
        ))
        .inner_margin(egui::Margin::symmetric(12.0, 10.0))
        .show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::strong(
                        ui,
                        lang,
                        tr_logical(
                            lang,
                            "Target Network Adapter (Explicit Selection Required)",
                            "محوّل الشبكة المستهدف (يتطلب اختياراً صريحاً)",
                        ),
                        Palette::TEXT_PRIMARY,
                    );
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Warn,
                        tr_logical(
                            lang,
                            "Hardware Validation Required",
                            "يتطلب تحققاً على العتاد",
                        ),
                    );
                    if state.selected_nic_guid.is_some()
                        && rtl::button_styled_with_min_width(
                            ui,
                            lang,
                            ButtonVariant::Secondary,
                            tr_logical(lang, "Clear Adapter", "إلغاء اختيار المحوّل"),
                            false,
                            recovery_unlocked,
                            None,
                            Some(lock_reason),
                            Some(104.0),
                        )
                        .clicked()
                    {
                        state.select_network_adapter(None);
                    }
                });
                ui.add_space(4.0);
                let net_desc = if state.selected_nic_guid.is_some() {
                    tr_logical(
                        lang,
                        "Primary active physical adapter auto-selected (never VPN or Hyper-V). You can switch adapters below anytime — NIC and TCP changes apply only when you click Apply Changes (NIC changes briefly drop the link for 2–5 seconds).",
                        "تم تحديد محوّل الشبكة الفيزيائي النشط تلقائياً (دون VPN أو Hyper-V). يمكنك تغييره أدناه في أي وقت — لا تُطبّق أي تعديلات إلا عند الضغط على «تطبيق التغييرات» (تعديل خصائص المحوّل يقطع الاتصال 2–5 ثوانٍ).",
                    )
                } else {
                    tr_logical(
                        lang,
                        "Select one specific physical adapter below before staging NIC advanced properties or per-adapter TCP settings (TCP settings apply to TCP traffic only; NIC changes briefly drop the link for 2–5 seconds).",
                        "اختر محوّل شبكة فيزيائياً محدداً أدناه قبل تجهيز خصائص محوّل الشبكة أو إعدادات TCP (إعدادات TCP تخص حركة TCP فقط، وتغيير خصائص المحوّل يقطع الاتصال 2–5 ثوانٍ).",
                    )
                };
                rtl::small(ui, lang, net_desc, Palette::TEXT_MUTED);
                ui.add_space(6.0);

                if state.scan.is_none() {
                    rtl::small(
                        ui,
                        lang,
                        tr_logical(
                            lang,
                            "Waiting for system state scan to discover network adapters…",
                            "بانتظار اكتمال فحص النظام لاكتشاف محوّلات الشبكة…",
                        ),
                        Palette::TEXT_MUTED,
                    );
                } else if adapters.is_empty() {
                    rtl::small(
                        ui,
                        lang,
                        tr_logical(
                            lang,
                            "No configurable Windows network adapters were reported by this scan.",
                            "لم يرصد هذا الفحص أي محوّلات شبكة قابلة للتهيئة في ويندوز.",
                        ),
                        Palette::ACCENT_AMBER,
                    );
                } else {
                    let mut chosen: Option<String> = None;
                    for adapter in &adapters {
                        let is_selected = state
                            .selected_nic_guid
                            .as_deref()
                            .is_some_and(|g| g == adapter.guid_compact);
                        subcard_frame(is_selected).show(ui, |ui| {
                            rtl::card_scope(ui, lang, |ui| {
                                rtl::row_wrapped(ui, lang, |ui| {
                                    rtl::pill(
                                        ui,
                                        lang,
                                        adapter.kind_tone(),
                                        adapter.kind_label(lang),
                                    );
                                    rtl::strong(ui, lang, &adapter.name, Palette::TEXT_PRIMARY);
                                    if !adapter.description.is_empty()
                                        && adapter.description != adapter.name
                                    {
                                        rtl::small(
                                            ui,
                                            lang,
                                            &adapter.description,
                                            Palette::TEXT_SECONDARY,
                                        );
                                    }
                                    if !adapter.status.is_empty() {
                                        let st = if adapter.link_speed.is_empty() {
                                            adapter.status.clone()
                                        } else {
                                            format!("{} • {}", adapter.status, adapter.link_speed)
                                        };
                                        rtl::small(ui, lang, &st, Palette::TEXT_MUTED);
                                    }
                                    let btn_lbl = if is_selected {
                                        tr_logical(lang, "Selected", "محدّد")
                                    } else {
                                        tr_logical(lang, "Select Adapter", "اختيار المحوّل")
                                    };
                                    if rtl::button_styled_with_min_width(
                                        ui,
                                        lang,
                                        if is_selected {
                                            ButtonVariant::Primary
                                        } else {
                                            ButtonVariant::Secondary
                                        },
                                        btn_lbl,
                                        is_selected,
                                        recovery_unlocked,
                                        None,
                                        Some(lock_reason),
                                        Some(96.0),
                                    )
                                    .clicked()
                                    {
                                        chosen = Some(adapter.guid_compact.clone());
                                    }
                                });
                            });
                        });
                        ui.add_space(4.0);
                    }
                    if let Some(g) = chosen {
                        state.select_network_adapter(Some(&g));
                    }
                }
            });
        });
}

#[allow(clippy::too_many_arguments)]
fn render_multi_state_tweak_card(
    ui: &mut Ui,
    card: &pcdx_optimizer::Card<'_>,
    state: &OptimizerUiState,
    lang: Language,
    adv_view: bool,
    recovery_unlocked: bool,
    typed_action: &mut Option<(String, Option<String>)>,
    expand_toggle: &mut Option<String>,
    jump_to_network: &mut bool,
) {
    let def = card.definition;
    let id = def.id.as_str();
    let plain_meta = optimizer_tweak_meta::plain_meta_for(id);
    let title = plain_tweak_title_for_view(def, lang, adv_view);
    let expanded = state.expanded_details.contains(id);
    let is_hw_val = is_hardware_validation_required(id);
    let is_tcp = matches!(id, TCP_NODELAY_RESOURCE | TCP_ACK_FREQUENCY_RESOURCE);
    let is_nic = nic_property_spec(id).is_some();

    let scan_opt = state.scan.as_ref();
    let selected_guid = state.selected_nic_guid.as_deref();

    // Determine effective resource key (bare ID for HKLM/CPU; `<base>.<32hex>` for NIC/TCP)
    let resource_key: Option<String> = if is_tcp {
        selected_guid.and_then(|g| make_tcp_interface_resource_id(id, g))
    } else if is_nic {
        selected_guid.and_then(|g| make_nic_property_resource_id(id, g))
    } else {
        Some(id.to_owned())
    };

    let staged_val = resource_key
        .as_deref()
        .and_then(|rk| state.typed_selections.get(rk))
        .map(String::as_str);

    // Build `(spec_value, display_label)` options and determine current verified state
    let mut options: Vec<(String, String)> = Vec::new();
    let mut current_spec: Option<String> = None;
    let current_label: String;
    let mut unavailable_reason: Option<String> = None;

    if state.is_scanning() && scan_opt.is_none() {
        current_label = tr_logical(lang, "Checking…", "جارٍ الفحص…").to_owned();
        unavailable_reason = Some(
            tr_logical(
                lang,
                "Waiting for system state check to finish…",
                "بانتظار اكتمال فحص حالة النظام…",
            )
            .to_owned(),
        );
    } else if let Some(scan) = scan_opt {
        if is_tcp {
            if let Some(guid) = selected_guid {
                let reading = tcp_reading(scan, id, guid);
                current_spec = match reading {
                    DwordReading::Value(n) => Some(n.to_string()),
                    DwordReading::Absent => Some("absent".into()),
                    DwordReading::Unknown => None,
                };
                current_label = match reading {
                    DwordReading::Unknown => {
                        let reason = tr_logical(
                            lang,
                            "Adapter value could not be verified.",
                            "تعذّر التحقق من قيمة محوّل الشبكة.",
                        )
                        .to_owned();
                        unavailable_reason = Some(reason.clone());
                        reason
                    }
                    DwordReading::Absent => tr_logical(
                        lang,
                        "Windows Default (Unset)",
                        "افتراضي ويندوز (غير مضبوط)",
                    )
                    .to_owned(),
                    DwordReading::Value(v) => format!(
                        "{}: {v}",
                        tr_logical(lang, "Configured value", "القيمة الحالية")
                    ),
                };
                if id == TCP_NODELAY_RESOURCE {
                    options = vec![
                        (
                            "absent".into(),
                            tr_logical(lang, "Default (Unset)", "افتراضي").to_owned(),
                        ),
                        (
                            "0".into(),
                            tr_logical(lang, "Off (0)", "إيقاف (0)").to_owned(),
                        ),
                        (
                            "1".into(),
                            tr_logical(lang, "NoDelay (1)", "بلا تأخير (1)").to_owned(),
                        ),
                    ];
                } else {
                    options = vec![
                        (
                            "absent".into(),
                            tr_logical(lang, "Default (Unset)", "افتراضي").to_owned(),
                        ),
                        (
                            "1".into(),
                            tr_logical(lang, "Immediate (1)", "فوري (1)").to_owned(),
                        ),
                        (
                            "2".into(),
                            tr_logical(lang, "Standard (2)", "قياسي (2)").to_owned(),
                        ),
                    ];
                }
            } else {
                current_label =
                    tr_logical(lang, "No adapter selected", "لم يُحدّد محوّل شبكة").to_owned();
                unavailable_reason = Some(
                    tr_logical(
                        lang,
                        "Select a specific network adapter above first.",
                        "اختر محوّل شبكة محدداً من الأعلى أولاً.",
                    )
                    .to_owned(),
                );
            }
        } else if is_nic {
            if let Some(guid) = selected_guid {
                if let Some(info) = driver_nic_property_info(scan, id, guid) {
                    let kw = info.registry_keyword.clone();
                    current_spec = Some(format!("{kw}:{}", info.current_registry_value));
                    current_label = if info.current_display_value.is_empty() {
                        info.current_registry_value.clone()
                    } else {
                        info.current_display_value.clone()
                    };
                    for (rv, dv) in info.valid_options {
                        options.push((format!("{kw}:{rv}"), dv));
                    }
                } else {
                    current_label =
                        tr_logical(lang, "Not supported by driver", "غير مدعوم بالتعريف")
                            .to_owned();
                    unavailable_reason = Some(
                        tr_logical(
                            lang,
                            "Not exposed by the selected adapter's driver.",
                            "غير متوفر في تعريف محوّل الشبكة المحدد.",
                        )
                        .to_owned(),
                    );
                }
            } else {
                current_label =
                    tr_logical(lang, "No adapter selected", "لم يُحدّد محوّل شبكة").to_owned();
                unavailable_reason = Some(
                    tr_logical(
                        lang,
                        "Select a specific network adapter above first.",
                        "اختر محوّل شبكة محدداً من الأعلى أولاً.",
                    )
                    .to_owned(),
                );
            }
        } else if id == CPU_AC_MAXIMUM_RESOURCE {
            if let Some(pct) = parse_cpu_ac_max_from_obs(&card.observed) {
                current_spec = Some(pct.to_string());
                current_label = format!("{pct}%");
                options = vec![
                    (
                        "100".into(),
                        tr_logical(lang, "100% (Turbo)", "100% (توربو)").to_owned(),
                    ),
                    (
                        "99".into(),
                        tr_logical(lang, "99% (No Turbo)", "99% (بلا توربو)").to_owned(),
                    ),
                    ("95".into(), "95%".to_owned()),
                    ("90".into(), "90%".to_owned()),
                ];
            } else {
                current_label = tr_logical(lang, "Unavailable", "غير متاح").to_owned();
                unavailable_reason = Some(
                    tr_logical(
                        lang,
                        "Current processor power limit could not be verified.",
                        "تعذّر التحقق من حد أداء المعالج الحالي.",
                    )
                    .to_owned(),
                );
            }
        } else if id == VISUAL_MENU_DELAY_RESOURCE {
            if let Some(cur_opt) = string_reading(&card.observed, &def.target) {
                current_spec = Some(cur_opt.clone().unwrap_or_else(|| "absent".into()));
                current_label = match cur_opt.as_deref() {
                    None => tr_logical(lang, "Windows Default (400 ms)", "افتراضي ويندوز (400 ms)")
                        .to_owned(),
                    Some(v) => format_typed_target_label(id, v, lang),
                };
                options = vec![
                    (
                        "400".into(),
                        tr_logical(lang, "Default (400 ms)", "افتراضي (400 ms)").to_owned(),
                    ),
                    (
                        "20".into(),
                        tr_logical(lang, "Snappy (20 ms)", "سريع (20 ms)").to_owned(),
                    ),
                    (
                        "0".into(),
                        tr_logical(lang, "Instant (0 ms)", "فوري (0 ms)").to_owned(),
                    ),
                ];
            } else {
                current_label = tr_logical(lang, "Unavailable", "غير متاح").to_owned();
                unavailable_reason = Some(
                    tr_logical(
                        lang,
                        "The current menu delay value could not be verified.",
                        "تعذّر التحقق من قيمة تأخير القوائم الحالية.",
                    )
                    .to_owned(),
                );
            }
        } else {
            let reading = dword_reading(&card.observed, &def.target);
            if reading == DwordReading::Unknown {
                current_label = tr_logical(lang, "Unavailable", "غير متاح").to_owned();
                unavailable_reason = Some(
                    tr_logical(
                        lang,
                        "The current registry value could not be verified.",
                        "تعذّر التحقق من القيمة الحالية في سجل ويندوز.",
                    )
                    .to_owned(),
                );
            } else {
                let cur = reading.value();
                current_spec = Some(
                    cur.map(|n| n.to_string())
                        .unwrap_or_else(|| "absent".into()),
                );
                current_label = match (id, cur) {
                    (REG_NETWORK_THROTTLING_RESOURCE, None) => {
                        tr_logical(lang, "Windows Default (Unset / 10)", "افتراضي ويندوز (10)")
                            .to_owned()
                    }
                    (REG_NETWORK_THROTTLING_RESOURCE, Some(10)) => {
                        tr_logical(lang, "Windows Default (10)", "افتراضي ويندوز (10)").to_owned()
                    }
                    (REG_NETWORK_THROTTLING_RESOURCE, Some(20)) => {
                        tr_logical(lang, "Relaxed (20)", "مخفّف (20)").to_owned()
                    }
                    (REG_NETWORK_THROTTLING_RESOURCE, Some(u32::MAX)) => {
                        tr_logical(lang, "Disabled", "معطّل").to_owned()
                    }
                    (REG_POWER_THROTTLING_OFF_RESOURCE, None) => {
                        tr_logical(lang, "Windows Default (Active)", "افتراضي ويندوز (مفعّل)")
                            .to_owned()
                    }
                    (REG_POWER_THROTTLING_OFF_RESOURCE, Some(0)) => {
                        tr_logical(lang, "Power Throttling ON", "خفض الطاقة مفعّل").to_owned()
                    }
                    (REG_POWER_THROTTLING_OFF_RESOURCE, Some(1)) => {
                        tr_logical(lang, "Power Throttling Disabled", "خفض الطاقة معطّل").to_owned()
                    }
                    (REG_WIN32_PRIORITY_RESOURCE, Some(v)) => {
                        if adv_view {
                            format_typed_target_label(id, &v.to_string(), lang)
                        } else {
                            match v {
                                2 => tr_logical(lang, "Default", "افتراضي").to_owned(),
                                22 => tr_logical(lang, "Smooth Background (22)", "خلفية سلسة (22)")
                                    .to_owned(),
                                24 => tr_logical(lang, "Balanced (24)", "متوازن (24)").to_owned(),
                                38 => tr_logical(lang, "Responsive (38)", "استجابة سريعة (38)")
                                    .to_owned(),
                                40 => tr_logical(lang, "Steady Games (40)", "ثبات للألعاب (40)")
                                    .to_owned(),
                                _ => format!("{v}"),
                            }
                        }
                    }
                    (REG_ENABLE_PREFETCHER_RESOURCE, Some(v)) => {
                        format_typed_target_label(id, &v.to_string(), lang)
                    }
                    (
                        REG_ALLOW_GAMEDVR_RESOURCE
                        | REG_ALLOW_TELEMETRY_RESOURCE
                        | REG_EXCLUDE_WU_DRIVERS_RESOURCE
                        | BACKGROUND_POLICY_RESOURCE
                        | GAMING_FULLSCREEN_OPT_RESOURCE
                        | UPDATES_DELIVERY_OPT_RESOURCE
                        | GAMING_MMCSS_RESPONSIVENESS_RESOURCE
                        | GAMING_MMCSS_PRIORITY_RESOURCE,
                        Some(v),
                    ) => format_typed_target_label(id, &v.to_string(), lang),
                    (GAMING_FULLSCREEN_OPT_RESOURCE, None) => {
                        tr_logical(lang, "Windows Default (Enabled)", "افتراضي ويندوز (مفعّل)")
                            .to_owned()
                    }
                    (UPDATES_DELIVERY_OPT_RESOURCE, None) => {
                        tr_logical(lang, "Windows Default (P2P Enabled)", "افتراضي ويندوز")
                            .to_owned()
                    }
                    (GAMING_MMCSS_RESPONSIVENESS_RESOURCE, None) => {
                        tr_logical(lang, "Windows Default (20%)", "افتراضي ويندوز (20%)").to_owned()
                    }
                    (GAMING_MMCSS_PRIORITY_RESOURCE, None) => {
                        tr_logical(lang, "Windows Default (2)", "افتراضي ويندوز (2)").to_owned()
                    }
                    (_, Some(v)) => format!("{v}"),
                    (_, None) => {
                        tr_logical(lang, "Windows Default (Unset)", "افتراضي ويندوز").to_owned()
                    }
                };
                options = match id {
                    REG_NETWORK_THROTTLING_RESOURCE => vec![
                        (
                            "10".into(),
                            tr_logical(lang, "Default (10)", "افتراضي (10)").to_owned(),
                        ),
                        (
                            "20".into(),
                            tr_logical(lang, "Relaxed (20)", "مخفّف (20)").to_owned(),
                        ),
                        (
                            "4294967295".into(),
                            tr_logical(lang, "Disabled", "معطّل").to_owned(),
                        ),
                    ],
                    REG_POWER_THROTTLING_OFF_RESOURCE => {
                        let def_spec = if cur.is_none() { "absent" } else { "0" };
                        vec![
                            (
                                def_spec.into(),
                                tr_logical(lang, "Windows Default", "افتراضي ويندوز").to_owned(),
                            ),
                            (
                                "1".into(),
                                tr_logical(lang, "Disable Throttling", "تعطيل خفض الطاقة")
                                    .to_owned(),
                            ),
                        ]
                    }
                    REG_WIN32_PRIORITY_RESOURCE => {
                        if adv_view {
                            vec![
                                (
                                    "2".into(),
                                    tr_logical(lang, "Default (2)", "افتراضي (2)").to_owned(),
                                ),
                                (
                                    "38".into(),
                                    tr_logical(lang, "Short Var (38)", "قصير متغير (38)")
                                        .to_owned(),
                                ),
                                (
                                    "40".into(),
                                    tr_logical(lang, "Short Fix (40)", "قصير ثابت (40)").to_owned(),
                                ),
                                (
                                    "22".into(),
                                    tr_logical(lang, "Long Var (22)", "طويل متغير (22)").to_owned(),
                                ),
                                (
                                    "24".into(),
                                    tr_logical(lang, "Balanced (24)", "متوازن (24)").to_owned(),
                                ),
                            ]
                        } else {
                            vec![
                                (
                                    "2".into(),
                                    tr_logical(lang, "Default", "افتراضي").to_owned(),
                                ),
                                (
                                    "38".into(),
                                    tr_logical(lang, "Responsive (38)", "استجابة سريعة (38)")
                                        .to_owned(),
                                ),
                                (
                                    "40".into(),
                                    tr_logical(lang, "Steady Games (40)", "ثبات للألعاب (40)")
                                        .to_owned(),
                                ),
                                (
                                    "22".into(),
                                    tr_logical(lang, "Smooth Background (22)", "خلفية سلسة (22)")
                                        .to_owned(),
                                ),
                                (
                                    "24".into(),
                                    tr_logical(lang, "Balanced (24)", "متوازن (24)").to_owned(),
                                ),
                            ]
                        }
                    }
                    REG_ENABLE_PREFETCHER_RESOURCE => vec![
                        (
                            "0".into(),
                            tr_logical(lang, "Off (0)", "معطّل (0)").to_owned(),
                        ),
                        (
                            "1".into(),
                            tr_logical(lang, "Apps (1)", "التطبيقات (1)").to_owned(),
                        ),
                        (
                            "2".into(),
                            tr_logical(lang, "Boot (2)", "الإقلاع (2)").to_owned(),
                        ),
                        (
                            "3".into(),
                            tr_logical(lang, "Both (3)", "الاثنان (3)").to_owned(),
                        ),
                    ],
                    REG_ALLOW_GAMEDVR_RESOURCE | REG_EXCLUDE_WU_DRIVERS_RESOURCE => vec![
                        (
                            "absent".into(),
                            tr_logical(lang, "Default (Unset)", "افتراضي (غير مضبوط)").to_owned(),
                        ),
                        (
                            "0".into(),
                            tr_logical(lang, "Disabled (0)", "معطّل (0)").to_owned(),
                        ),
                        (
                            "1".into(),
                            tr_logical(lang, "Enabled (1)", "مفعّل (1)").to_owned(),
                        ),
                    ],
                    REG_ALLOW_TELEMETRY_RESOURCE => vec![
                        (
                            "absent".into(),
                            tr_logical(lang, "Default", "افتراضي").to_owned(),
                        ),
                        (
                            "0".into(),
                            tr_logical(lang, "Security (0)", "الأمان (0)").to_owned(),
                        ),
                        (
                            "1".into(),
                            tr_logical(lang, "Basic (1)", "أساسي (1)").to_owned(),
                        ),
                        (
                            "2".into(),
                            tr_logical(lang, "Enhanced (2)", "محسّن (2)").to_owned(),
                        ),
                        (
                            "3".into(),
                            tr_logical(lang, "Full (3)", "كامل (3)").to_owned(),
                        ),
                    ],
                    BACKGROUND_POLICY_RESOURCE => vec![
                        (
                            "absent".into(),
                            tr_logical(lang, "Default", "افتراضي").to_owned(),
                        ),
                        (
                            "0".into(),
                            tr_logical(lang, "User (0)", "المستخدم (0)").to_owned(),
                        ),
                        (
                            "1".into(),
                            tr_logical(lang, "Allow (1)", "سماح (1)").to_owned(),
                        ),
                        (
                            "2".into(),
                            tr_logical(lang, "Deny (2)", "منع (2)").to_owned(),
                        ),
                    ],
                    GAMING_FULLSCREEN_OPT_RESOURCE => vec![
                        (
                            "absent".into(),
                            tr_logical(lang, "Default (On)", "افتراضي (مفعّل)").to_owned(),
                        ),
                        (
                            "0".into(),
                            tr_logical(lang, "Enabled (0)", "مفعّل (0)").to_owned(),
                        ),
                        (
                            "2".into(),
                            tr_logical(lang, "Disabled (2)", "معطّل (2)").to_owned(),
                        ),
                    ],
                    UPDATES_DELIVERY_OPT_RESOURCE => vec![
                        (
                            "absent".into(),
                            tr_logical(lang, "Default", "افتراضي").to_owned(),
                        ),
                        (
                            "0".into(),
                            tr_logical(lang, "HTTP Only (0)", "HTTP فقط (0)").to_owned(),
                        ),
                        (
                            "1".into(),
                            tr_logical(lang, "LAN Only (1)", "محلي فقط (1)").to_owned(),
                        ),
                    ],
                    GAMING_MMCSS_RESPONSIVENESS_RESOURCE => vec![
                        (
                            "20".into(),
                            tr_logical(lang, "Default (20%)", "افتراضي (20%)").to_owned(),
                        ),
                        (
                            "10".into(),
                            tr_logical(lang, "Gaming (10%)", "ألعاب (10%)").to_owned(),
                        ),
                    ],
                    GAMING_MMCSS_PRIORITY_RESOURCE => vec![
                        (
                            "2".into(),
                            tr_logical(lang, "Default (2)", "افتراضي (2)").to_owned(),
                        ),
                        (
                            "6".into(),
                            tr_logical(lang, "High Game (6)", "ألعاب عالٍ (6)").to_owned(),
                        ),
                    ],
                    _ => Vec::new(),
                };
            }
        }
    } else if state.is_scanning() {
        current_label = tr_logical(lang, "Checking…", "جارٍ الفحص…").to_owned();
        unavailable_reason = None;
    } else {
        current_label = tr_logical(lang, "Not checked yet", "لم يُفحص بعد").to_owned();
        unavailable_reason = Some(
            tr_logical(
                lang,
                "System state has not been verified yet. Click Refresh System State.",
                "لم يتم التحقق من حالة النظام بعد. اضغط «تحديث حالة النظام».",
            )
            .to_owned(),
        );
    }

    let is_pending = staged_val.is_some_and(|sv| current_spec.as_deref() != Some(sv));
    let active_spec = staged_val.or(current_spec.as_deref());

    let card_stroke = if is_pending {
        egui::Stroke::new(1.3, Palette::BORDER_STRONG)
    } else {
        egui::Stroke::new(1.0, Palette::BORDER_SUBTLE)
    };
    let card_fill = if is_pending {
        Color32::from_rgb(24, 20, 38)
    } else {
        Palette::BG_CARD
    };

    card_frame()
        .fill(card_fill)
        .stroke(card_stroke)
        .inner_margin(egui::Margin::symmetric(12.0, 10.0))
        .show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::strong(ui, lang, title, Palette::TEXT_PRIMARY);
                    if is_pending {
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::Info,
                            tr_logical(lang, "Pending", "معلّق"),
                        );
                    } else if !adv_view {
                        if unavailable_reason.is_none() || state.is_scanning() {
                            let (lbl, tone) =
                                TweakSafetyTier::for_definition(def).badge_logical(lang);
                            rtl::pill(ui, lang, tone, lbl);
                        }
                    } else if is_sensitive_security_tweak(id)
                        || def.risk == pcdx_optimizer::catalog::Risk::High
                    {
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::Critical,
                            tr_logical(lang, "High Risk", "خطورة عالية"),
                        );
                    } else if is_hw_val {
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::Warn,
                            tr_logical(lang, "Hardware Validation", "تحقق على العتاد"),
                        );
                    }
                    if unavailable_reason.is_some() && !(state.is_scanning() && scan_opt.is_none())
                    {
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::Warn,
                            tr_logical(lang, "Unavailable", "غير متاح"),
                        );
                    }
                });

                let guidance = optimizer_tweak_meta::everyday_tweak_guidance(def, lang);
                let summary_txt = plain_tweak_summary_for_view(def, &guidance, lang, adv_view);
                ui.add_space(3.0);
                rtl::small(ui, lang, summary_txt, Palette::TEXT_MUTED);

                ui.add_space(2.0);
                let cur_line = if lang == Language::Arabic {
                    format!("الحالة الحالية: {current_label}")
                } else {
                    format!("Current: {current_label}")
                };
                rtl::small(
                    ui,
                    lang,
                    &cur_line,
                    if unavailable_reason.is_some() {
                        Palette::ACCENT_AMBER
                    } else {
                        Palette::TEXT_SECONDARY
                    },
                );
                if let Some(ref reason) = unavailable_reason {
                    rtl::small(ui, lang, reason, Palette::ACCENT_AMBER);
                }

                ui.add_space(8.0);
                rtl::row_wrapped(ui, lang, |ui| {
                    if state.scan.is_none() && state.is_scanning() {
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::Neutral,
                            tr_logical(lang, "Checking…", "جارٍ الفحص…"),
                        );
                    } else if !options.is_empty() && unavailable_reason.is_none() {
                        if let Some(ref rk) = resource_key {
                            for (opt_spec, opt_label) in &options {
                                let selected = active_spec
                                    .is_some_and(|a| a.eq_ignore_ascii_case(opt_spec));
                                if rtl::segmented_option(
                                    ui,
                                    lang,
                                    opt_label,
                                    selected,
                                    recovery_unlocked,
                                    Some(tr_logical(
                                        lang,
                                        "Stages this setting only — Windows is not modified until you click Apply Changes.",
                                        "يجهّز هذا الإعداد فقط — لا يُعدّل ويندوز إلا عند الضغط على «تطبيق التغييرات».",
                                    )),
                                    Some(recovery_lock_prompt_logical(lang)),
                                )
                                .clicked()
                                {
                                    let next = if current_spec
                                        .as_deref()
                                        .is_some_and(|c| c.eq_ignore_ascii_case(opt_spec))
                                    {
                                        None
                                    } else {
                                        Some(opt_spec.clone())
                                    };
                                    *typed_action = Some((rk.clone(), next));
                                }
                            }
                        }
                    } else if (is_tcp || is_nic)
                        && selected_guid.is_none()
                        && !(state.group_filter == OptimizerCategoryGroup::Network
                            || (!adv_view
                                && state.group_filter == OptimizerCategoryGroup::All
                                && state.simple_category_filter == SimpleCategoryFilter::Network))
                        && rtl::button_styled_with_min_width(
                            ui,
                            lang,
                            ButtonVariant::Secondary,
                            tr_logical(lang, "Choose Adapter", "اختيار المحوّل"),
                            false,
                            recovery_unlocked,
                            None,
                            Some(recovery_lock_prompt_logical(lang)),
                            Some(112.0),
                        )
                        .clicked()
                    {
                        *jump_to_network = true;
                    }

                    let det_lbl = if expanded {
                        tr_logical(lang, "Details -", "التفاصيل -")
                    } else {
                        tr_logical(lang, "Details +", "التفاصيل +")
                    };
                    if rtl::button_styled_with_min_width(
                        ui,
                        lang,
                        ButtonVariant::Secondary,
                        det_lbl,
                        expanded,
                        true,
                        None,
                        None,
                        Some(76.0),
                    )
                    .clicked()
                    {
                        *expand_toggle = Some(def.id.clone());
                    }
                });

                if expanded {
                    ui.add_space(8.0);
                    ui.separator();
                    ui.add_space(6.0);
                    let pending_text = if is_pending {
                        staged_val.map(|sv| {
                            let rk_ref = resource_key.as_deref().unwrap_or(id);
                            format_typed_target_label(rk_ref, sv, lang)
                        })
                    } else {
                        None
                    };
                    if let Some(m) = plain_meta {
                        render_plain_meta_details(
                            ui,
                            lang,
                            &m,
                            Some(&guidance),
                            &current_label,
                            pending_text.as_deref(),
                            unavailable_reason.as_deref(),
                        );
                    } else {
                        render_everyday_guidance_details(
                            ui,
                            lang,
                            &guidance,
                            &current_label,
                            pending_text.as_deref(),
                            unavailable_reason.as_deref(),
                        );
                    }
                    if adv_view {
                        ui.add_space(6.0);
                        ui.separator();
                        ui.add_space(4.0);
                        let rk_dbg = resource_key.as_deref().unwrap_or(id);
                        let tech_line = if lang == Language::Arabic {
                            format!(
                                "تفاصيل تقنية • المعرّف: {} | المورد: {} | الهدف: {} | الاسترداد: {}",
                                def.id, rk_dbg, def.target, def.recovery
                            )
                        } else {
                            format!(
                                "Technical • ID: {} | Resource: {} | Target: {} | Recovery: {}",
                                def.id, rk_dbg, def.target, def.recovery
                            )
                        };
                        rtl::small(ui, lang, &tech_line, Palette::TEXT_MUTED);
                    }
                }
            });
        });
}

#[allow(clippy::too_many_arguments)]
fn render_single_tweak_card(
    ui: &mut Ui,
    card: &pcdx_optimizer::Card<'_>,
    scan_opt: Option<&Scan>,
    is_scanning: bool,
    expanded: bool,
    staged_typed: Option<&str>,
    lang: Language,
    adv_view: bool,
    recovery_unlocked: bool,
    toggle_action: &mut Option<(String, Option<bool>)>,
    typed_action: &mut Option<(String, Option<String>)>,
    expand_toggle: &mut Option<String>,
) {
    let def = card.definition;
    let is_prod_svc = is_any_production_service(&def.id);
    let svc_snapshot = if is_prod_svc {
        UiServiceSnapshot::from_obs(&card.observed)
    } else {
        None
    };
    let higher_impact = is_prod_svc && is_higher_impact_service(&def.id);
    let plain_meta = optimizer_tweak_meta::plain_meta_for(&def.id);
    let title = plain_tweak_title_for_view(def, lang, adv_view);
    let (plain_state, current_state_label) =
        plain_state_for_tweak(def, &card.observed, scan_opt, is_scanning, lang);

    let (toggle_enabled, checked, explicit_bool, is_default_absent, unavailable_reason) =
        match &plain_state {
            PlainToggleState::Ready {
                display_on,
                explicit_bool,
                is_default_absent,
            } => {
                let shown = if let Some(ts) = staged_typed {
                    let (mode, _) = parse_service_spec_parts(ts);
                    mode != "disabled"
                } else {
                    card.desired.unwrap_or(*display_on)
                };
                (true, shown, *explicit_bool, *is_default_absent, None)
            }
            PlainToggleState::Checking => (
                false,
                false,
                None,
                false,
                Some(
                    tr_logical(
                        lang,
                        "Waiting for system state check to finish…",
                        "بانتظار اكتمال فحص حالة النظام…",
                    )
                    .to_owned(),
                ),
            ),
            PlainToggleState::Unavailable(reason) => {
                (false, false, None, false, Some(reason.clone()))
            }
        };

    let is_pending = if let Some(ts) = staged_typed {
        if let Some(cur) = svc_snapshot {
            let (want_mode, stop_now) = parse_service_spec_parts(ts);
            cur.start_mode != want_mode || (stop_now && cur.running)
        } else {
            true
        }
    } else {
        card.desired.is_some_and(|want| explicit_bool != Some(want))
    };

    tweak_card_frame(is_pending)
        .show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                // Header row: Name + crisp status/safety badge (`Safe` / `Caution` / `Advanced` in Simple View)
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::strong(ui, lang, title, Palette::TEXT_PRIMARY);
                    if is_pending {
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::Info,
                            tr_logical(lang, "Pending", "معلّق"),
                        );
                    } else if matches!(plain_state, PlainToggleState::Unavailable(_)) {
                        rtl::pill(
                            ui,
                            lang,
                            if def.class == Class::Protected {
                                SeverityTone::Critical
                            } else {
                                SeverityTone::Warn
                            },
                            if is_windows_defender_tweak(&def.id) {
                                tr_logical(
                                    lang,
                                    "Requires Tamper Protection OFF",
                                    "يتطلب إيقاف حماية العبث",
                                )
                            } else if def.class == Class::Protected {
                                tr_logical(lang, "Protected · Locked", "محمي · مقفل")
                            } else if def.class == Class::Informational {
                                tr_logical(lang, "Read-only", "للقراءة فقط")
                            } else {
                                tr_logical(lang, "Unavailable", "غير متاح")
                            },
                        );
                    } else if !adv_view && toggle_enabled {
                        let (lbl, tone) = TweakSafetyTier::for_definition(def).badge_logical(lang);
                        rtl::pill(ui, lang, tone, lbl);
                    } else if is_safe_to_turn_off_curated(&def.id) && toggle_enabled {
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::Ok,
                            tr_logical(lang, "Safe to Turn Off", "آمن للإيقاف"),
                        );
                    } else if (is_sensitive_security_tweak(&def.id)
                        || def.risk == pcdx_optimizer::catalog::Risk::High)
                        && toggle_enabled
                    {
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::Critical,
                            tr_logical(lang, "High Risk", "خطورة عالية"),
                        );
                    } else if higher_impact && toggle_enabled {
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::Warn,
                            tr_logical(lang, "Higher Impact", "تأثير مرتفع"),
                        );
                    }
                });

                // Concise 1-line everyday description (plain language across all items!)
                let guidance = optimizer_tweak_meta::everyday_tweak_guidance(def, lang);
                let summary_txt = plain_tweak_summary_for_view(def, &guidance, lang, adv_view);
                ui.add_space(3.0);
                rtl::small(ui, lang, summary_txt, Palette::TEXT_MUTED);

                // Service startup + live running status line, or unavailable reason
                if let Some(ref reason) = unavailable_reason {
                    if matches!(plain_state, PlainToggleState::Unavailable(_)) {
                        ui.add_space(3.0);
                        rtl::small(ui, lang, reason, Palette::ACCENT_AMBER);
                    }
                } else if is_prod_svc {
                    ui.add_space(2.0);
                    rtl::small(ui, lang, &current_state_label, Palette::TEXT_SECONDARY);
                } else if is_default_absent && !is_pending {
                    ui.add_space(2.0);
                    rtl::small(ui, lang, &current_state_label, Palette::TEXT_MUTED);
                }

                ui.add_space(8.0);

                // Controls row: Single Modern Pill Toggle Switch + Details button
                rtl::row_wrapped(ui, lang, |ui| {
                    let toggle_tip = tr_logical(
                        lang,
                        "Stages this change only — Windows is not modified until you click Apply Changes.",
                        "يجهّز هذا التغيير فقط — لا يُعدّل ويندوز إلا عند الضغط على «تطبيق التغييرات».",
                    );
                    let toggled = if toggle_enabled {
                        rtl::toggle_switch(
                            ui,
                            lang,
                            checked,
                            recovery_unlocked,
                            is_pending,
                            Some(toggle_tip),
                            if !recovery_unlocked {
                                Some(recovery_lock_prompt_logical(lang))
                            } else {
                                unavailable_reason.as_deref()
                            },
                        )
                        .0
                    } else if matches!(plain_state, PlainToggleState::Checking) {
                        rtl::pill(ui, lang, SeverityTone::Neutral, &current_state_label);
                        false
                    } else if def.class == Class::Protected {
                        let obs_tone = protected_observation_tone(def, &card.observed);
                        rtl::pill(ui, lang, obs_tone, &current_state_label);
                        if is_windows_defender_tweak(&def.id)
                            && rtl::button_styled_with_min_width(
                                ui,
                                lang,
                                ButtonVariant::Primary,
                                tr_logical(lang, "Open Windows Security", "فتح أمن ويندوز"),
                                false,
                                true,
                                None,
                                None,
                                Some(148.0),
                            )
                            .clicked()
                        {
                            *expand_toggle = Some("__open_windows_security__".to_owned());
                        }
                        false
                    } else {
                        rtl::small(ui, lang, &current_state_label, Palette::TEXT_SECONDARY);
                        false
                    };
                    if toggled {
                        let next_val = !checked;
                        if is_prod_svc {
                            if explicit_bool == Some(next_val) {
                                *typed_action = Some((def.id.clone(), None));
                            } else if !next_val {
                                // Higher-impact services default to Startup-Only (:keep) for safety!
                                let spec = if higher_impact {
                                    "disabled:keep"
                                } else {
                                    "disabled:stop"
                                };
                                *typed_action = Some((def.id.clone(), Some(spec.to_owned())));
                            } else {
                                *typed_action =
                                    Some((def.id.clone(), Some("manual:keep".to_owned())));
                            }
                        } else {
                            let next_selection = if explicit_bool == Some(next_val) {
                                None
                            } else {
                                Some(next_val)
                            };
                            *toggle_action = Some((def.id.clone(), next_selection));
                        }
                    }

                    if !toggle_enabled && !is_scanning && scan_opt.is_some_and(|scan| can_reenable_guarded_service(def, scan, &card.observed)) {
                        let pending = staged_typed == Some("manual:keep");
                        let label = if pending { tr_logical(lang,"Undo selection","إلغاء الاختيار") } else { tr_logical(lang,"Allow manual startup","السماح بالبدء اليدوي") };
                        if rtl::button_styled(
                            ui,
                            lang,
                            ButtonVariant::Secondary,
                            label,
                            pending,
                            recovery_unlocked,
                            None,
                            Some(recovery_lock_prompt_logical(lang)),
                        )
                        .clicked()
                        {
                            *typed_action = Some((def.id.clone(), (!pending).then(|| "manual:keep".to_owned())));
                        }
                    }
                    let det_lbl = if expanded {
                        tr_logical(lang, "Details -", "التفاصيل -")
                    } else {
                        tr_logical(lang, "Details +", "التفاصيل +")
                    };
                    if rtl::button_styled_with_min_width(
                        ui,
                        lang,
                        ButtonVariant::Secondary,
                        det_lbl,
                        expanded,
                        true,
                        None,
                        None,
                        Some(76.0),
                    )
                    .clicked()
                    {
                        *expand_toggle = Some(def.id.clone());
                    }
                });

                // Collapsible Plain-Language Details Drawer (+ 4-mode Service controls + Technical block in Advanced View)
                if expanded {
                    ui.add_space(8.0);
                    ui.separator();
                    ui.add_space(6.0);

                    // 4-Mode Service Startup Selector + Startup-Only vs Stop Running toggle
                    if is_prod_svc && toggle_enabled {
                        if let Some(cur_svc) = svc_snapshot {
                            let (active_mode, active_stop) = staged_typed
                                .map(parse_service_spec_parts)
                                .unwrap_or((cur_svc.start_mode, false));
                            rtl::small(
                                ui,
                                lang,
                                tr_logical(
                                    lang,
                                    "Startup Mode (4 modes):",
                                    "نمط بدء التشغيل (4 أوضاع):",
                                ),
                                Palette::TEXT_MUTED,
                            );
                            ui.add_space(3.0);
                            rtl::row_wrapped(ui, lang, |ui| {
                                for mode_key in ["auto", "auto-delayed", "manual", "disabled"] {
                                    let is_cur_btn = active_mode == mode_key;
                                    if rtl::segmented_option(
                                        ui,
                                        lang,
                                        service_mode_label(mode_key, lang),
                                        is_cur_btn,
                                        recovery_unlocked,
                                        None,
                                        Some(recovery_lock_prompt_logical(lang)),
                                    )
                                    .clicked()
                                    {
                                        let keep_stop =
                                            mode_key == "disabled" && active_stop;
                                        let next_spec = if cur_svc.start_mode == mode_key
                                            && (!keep_stop || !cur_svc.running)
                                        {
                                            None
                                        } else {
                                            Some(format!(
                                                "{mode_key}:{}",
                                                if keep_stop { "stop" } else { "keep" }
                                            ))
                                        };
                                        *typed_action = Some((def.id.clone(), next_spec));
                                    }
                                }
                            });
                            if cur_svc.running {
                                ui.add_space(4.0);
                                rtl::row_wrapped(ui, lang, |ui| {
                                    if rtl::segmented_option(
                                        ui,
                                        lang,
                                        tr_logical(
                                            lang,
                                            "Startup only (safer)",
                                            "بدء التشغيل فقط (أكثر أماناً)",
                                        ),
                                        !active_stop,
                                        recovery_unlocked,
                                        None,
                                        Some(recovery_lock_prompt_logical(lang)),
                                    )
                                    .clicked()
                                    {
                                        let next_spec = if cur_svc.start_mode == active_mode {
                                            None
                                        } else {
                                            Some(format!("{active_mode}:keep"))
                                        };
                                        *typed_action = Some((def.id.clone(), next_spec));
                                    }
                                    if rtl::segmented_option(
                                        ui,
                                        lang,
                                        tr_logical(
                                            lang,
                                            "Also stop running service",
                                            "إيقاف الخدمة فوراً أيضاً",
                                        ),
                                        active_stop,
                                        recovery_unlocked,
                                        None,
                                        Some(recovery_lock_prompt_logical(lang)),
                                    )
                                    .clicked()
                                    {
                                        *typed_action = Some((
                                            def.id.clone(),
                                            Some(format!("{active_mode}:stop")),
                                        ));
                                    }
                                });
                            }
                            ui.add_space(4.0);
                            rtl::small(
                                ui,
                                lang,
                                optimizer_tweak_meta::service_startup_modes_guide(lang),
                                Palette::TEXT_MUTED,
                            );
                            ui.add_space(6.0);
                        }
                    }

                    let pending_text = if is_pending {
                        if let Some(ts) = staged_typed {
                            Some(format_typed_target_label(&def.id, ts, lang))
                        } else {
                            card.desired.map(|want| {
                                if want {
                                    tr_logical(
                                        lang,
                                        "Will change to Enabled (ON)",
                                        "سيتغيّر إلى مفعّل (تشغيل)",
                                    )
                                    .to_owned()
                                } else {
                                    tr_logical(
                                        lang,
                                        "Will change to Disabled (OFF)",
                                        "سيتغيّر إلى معطّل (إيقاف)",
                                    )
                                    .to_owned()
                                }
                            })
                        }
                    } else {
                        None
                    };

                    if let Some(m) = plain_meta {
                        render_plain_meta_details(
                            ui,
                            lang,
                            &m,
                            Some(&guidance),
                            &current_state_label,
                            pending_text.as_deref(),
                            unavailable_reason.as_deref(),
                        );
                    } else {
                        render_everyday_guidance_details(
                            ui,
                            lang,
                            &guidance,
                            &current_state_label,
                            pending_text.as_deref(),
                            unavailable_reason.as_deref(),
                        );
                    }

                    if adv_view {
                        ui.add_space(6.0);
                        ui.separator();
                        ui.add_space(4.0);
                        let empty = Scan::new();
                        let s_ref = scan_opt.unwrap_or(&empty);
                        let raw_obs = tweak_card_observed_label(def, &card.observed, s_ref, lang);
                        let (sup_lbl, _) = execution_support_badge(&def.id, def.class, lang);
                        let tech_line = if lang == Language::Arabic {
                            format!(
                                "تفاصيل تقنية • المعرّف: {} | الدعم: {sup_lbl} | الهدف: {} | المرصود: {} | الاسترداد: {}",
                                def.id, def.target, raw_obs, def.recovery
                            )
                        } else {
                            format!(
                                "Technical • ID: {} | Support: {sup_lbl} | Target: {} | Observed: {} | Recovery: {}",
                                def.id, def.target, raw_obs, def.recovery
                            )
                        };
                        rtl::small(ui, lang, &tech_line, Palette::TEXT_MUTED);
                        if let Some(ref note) = card.documented_default {
                            let def_line = if lang == Language::Arabic {
                                format!(
                                    "القيمة الافتراضية الموثّقة: {} ({}) — {}",
                                    note.value, note.scope, note.source
                                )
                            } else {
                                format!(
                                    "Documented Default: {} ({}) — {}",
                                    note.value, note.scope, note.source
                                )
                            };
                            rtl::small(ui, lang, &def_line, Palette::TEXT_MUTED);
                        }
                    }
                }
            });
        });
}

fn render_detail_row(ui: &mut Ui, lang: Language, label: &str, value: &str, value_color: Color32) {
    let line = format!("{label}: {value}");
    rtl::small(ui, lang, &line, value_color);
    ui.add_space(2.0);
}

fn render_everyday_guidance_details(
    ui: &mut Ui,
    lang: Language,
    guidance: &optimizer_tweak_meta::EverydayTweakGuidance,
    current_state: &str,
    pending_state: Option<&str>,
    unavailable_reason: Option<&str>,
) {
    render_detail_row(
        ui,
        lang,
        tr_logical(lang, "What it does", "وظيفة الإعداد ببساطة"),
        &guidance.what_it_does,
        Palette::TEXT_SECONDARY,
    );
    render_detail_row(
        ui,
        lang,
        tr_logical(lang, "When to keep ON", "متى تُبقيه مفعّلاً"),
        &guidance.keep_enabled_if,
        Palette::ACCENT_CYAN,
    );
    render_detail_row(
        ui,
        lang,
        tr_logical(lang, "When safe to turn OFF", "متى يكون إيقافه آمناً"),
        &guidance.safe_to_disable_if,
        Palette::ACCENT_EMERALD,
    );
    render_detail_row(
        ui,
        lang,
        tr_logical(
            lang,
            "Expected impact",
            "التأثير المتوقع على الألعاب والنظام",
        ),
        &guidance.expected_impact,
        Palette::TEXT_SECONDARY,
    );
    render_detail_row(
        ui,
        lang,
        tr_logical(lang, "Current state", "الحالة الحالية"),
        current_state,
        Palette::TEXT_PRIMARY,
    );
    if let Some(pending) = pending_state {
        render_detail_row(
            ui,
            lang,
            tr_logical(lang, "Pending change", "التغيير المعلّق"),
            pending,
            Palette::ACCENT_PURPLE_SOFT,
        );
    }
    render_detail_row(
        ui,
        lang,
        tr_logical(lang, "Restart / sign-out", "إعادة التشغيل / تسجيل الخروج"),
        &guidance.restart_note,
        Palette::TEXT_MUTED,
    );
    if let Some(why) = unavailable_reason {
        render_detail_row(
            ui,
            lang,
            tr_logical(lang, "Availability", "التوفر"),
            why,
            Palette::ACCENT_AMBER,
        );
    }
}

fn render_plain_meta_details(
    ui: &mut Ui,
    lang: Language,
    meta: &optimizer_tweak_meta::TweakPlainMeta,
    guidance_opt: Option<&optimizer_tweak_meta::EverydayTweakGuidance>,
    current_state: &str,
    pending_state: Option<&str>,
    unavailable_reason: Option<&str>,
) {
    render_detail_row(
        ui,
        lang,
        tr_logical(lang, "What it does", "وظيفة الإعداد ببساطة"),
        guidance_opt
            .map(|g| g.what_it_does.as_str())
            .unwrap_or_else(|| meta.what(lang)),
        Palette::TEXT_SECONDARY,
    );
    if let Some(g) = guidance_opt {
        render_detail_row(
            ui,
            lang,
            tr_logical(lang, "When to keep ON", "متى تُبقيه مفعّلاً"),
            &g.keep_enabled_if,
            Palette::ACCENT_CYAN,
        );
        render_detail_row(
            ui,
            lang,
            tr_logical(lang, "When safe to turn OFF", "متى يكون إيقافه آمناً"),
            &g.safe_to_disable_if,
            Palette::ACCENT_EMERALD,
        );
        render_detail_row(
            ui,
            lang,
            tr_logical(
                lang,
                "Expected impact",
                "التأثير المتوقع على الألعاب والنظام",
            ),
            &g.expected_impact,
            Palette::TEXT_SECONDARY,
        );
    } else {
        render_detail_row(
            ui,
            lang,
            tr_logical(
                lang,
                "Expected impact",
                "التأثير المتوقع على الألعاب والنظام",
            ),
            meta.benefit(lang),
            Palette::ACCENT_EMERALD,
        );
        render_detail_row(
            ui,
            lang,
            tr_logical(lang, "Trade-offs", "السلبيات المحتملة"),
            meta.disadvantage(lang),
            Palette::TEXT_SECONDARY,
        );
    }
    render_detail_row(
        ui,
        lang,
        tr_logical(lang, "Current state", "الحالة الحالية"),
        current_state,
        Palette::TEXT_PRIMARY,
    );
    if let Some(pending) = pending_state {
        render_detail_row(
            ui,
            lang,
            tr_logical(lang, "Pending change", "التغيير المعلّق"),
            pending,
            Palette::ACCENT_PURPLE_SOFT,
        );
    }
    render_detail_row(
        ui,
        lang,
        tr_logical(lang, "Features affected", "الميزات التي قد تتأثر"),
        meta.stops_working(lang),
        Palette::TEXT_SECONDARY,
    );
    render_detail_row(
        ui,
        lang,
        tr_logical(lang, "Restart / sign-out", "إعادة التشغيل / تسجيل الخروج"),
        meta.restart(lang),
        Palette::TEXT_MUTED,
    );
    render_detail_row(
        ui,
        lang,
        tr_logical(lang, "Compatibility", "التوافق"),
        meta.compat(lang),
        Palette::TEXT_MUTED,
    );
    render_detail_row(
        ui,
        lang,
        tr_logical(lang, "Dependencies", "الاعتماديات"),
        meta.deps(lang),
        Palette::TEXT_MUTED,
    );
    if let Some(why) = unavailable_reason {
        render_detail_row(
            ui,
            lang,
            tr_logical(lang, "Blocked reason", "سبب عدم التوفر"),
            why,
            Palette::ACCENT_AMBER,
        );
    }
}

/// Persistent sticky bottom `Apply Changes` bar for the Optimizer Tweaks workspace.
///
/// Displays pending count, `Reset Selections`, prominent purple `Apply Changes` button
/// (disabled with explicit visible reason whenever blocked), rich Pre-Apply confirmation
/// (including auto-included linked Windows dependencies like `GameDVR_Enabled`, service
/// stop disclosures, network reset notices, and restart notes), and verified Post-Apply summary.
pub fn render_optimizer_apply_bar(
    ui: &mut Ui,
    state: &mut OptimizerUiState,
    lang: Language,
    _adv_view: bool,
) {
    let live_staged_specs = state.effective_live_pending_spec_entries();
    let live_staged_bools = state.effective_live_pending_changes();
    let auto_deps = OptimizerUiState::dependent_auto_included_changes(&live_staged_bools);
    let total_staged = state.selections.len() + state.typed_selections.len();
    let busy = state.live_recovery.is_busy();
    let worker_ok = state.live_recovery.worker_verified();
    let recovery_ready = state.is_live_recovery_ready();
    let gaming = state.hardware.as_ref().and_then(|h| h.gaming_active);
    let state_unknown = state.scan.is_none()
        || state.is_scanning()
        || state.scan_error.is_some()
        || state.reconcile_on_readback;

    let disabled_reason: Option<&str> = if busy {
        Some(tr_logical(
            lang,
            "Another recovery or apply operation is currently in progress.",
            "هناك عملية تطبيق أو استرداد قيد التنفيذ حالياً.",
        ))
    } else if state_unknown {
        Some(tr_logical(
            lang,
            "Waiting for system state check to complete before applying changes.",
            "بانتظار اكتمال فحص حالة النظام قبل السماح بالتطبيق.",
        ))
    } else if gaming.is_none() {
        Some(tr_logical(
            lang,
            "Gaming safety could not be verified. Refresh system state.",
            "تعذّر التحقق من أمان اللعب. حدّث حالة النظام.",
        ))
    } else if gaming == Some(true) {
        Some(tr_logical(
            lang,
            "Blocked by Gaming Safety Gate — close active games or anti-cheat before applying.",
            "محجوب بواسطة بوابة أمان الألعاب — أغلق الألعاب أو برامج الحماية قبل التطبيق.",
        ))
    } else if !worker_ok {
        Some(tr_logical(
            lang,
            "Install PC Detective in Program Files to enable UAC live changes.",
            "ثبّت PC Detective في Program Files لتفعيل التغييرات الفعلية عبر UAC.",
        ))
    } else if !recovery_ready {
        Some(recovery_lock_prompt_logical(lang))
    } else if live_staged_specs.is_empty() {
        Some(tr_logical(
            lang,
            "Toggle any optimization above to stage pending changes.",
            "بدّل أي خيار أعلاه لتجهيز تغييرات معلّقة.",
        ))
    } else {
        None
    };

    let can_apply = disabled_reason.is_none();

    rtl::card_scope(ui, lang, |ui| {
        let missed = state.readback_unconfirmed.len();
        if missed > 0 {
            let explanation = tr_logical(lang,"Windows readback could not confirm these selections. Click Refresh System State to re-verify.","تعذّر تأكيد هذه الاختيارات بقراءة ويندوز. اضغط «تحديث حالة النظام» لإعادة التحقق.");
            rtl::small(
                ui,
                lang,
                &format!("{explanation} ({missed})"),
                Palette::ACCENT_AMBER,
            );
        }
        // Post-Apply verified outcome summary (if an apply just finished)
        let mut dismiss_outcome = false;
        if let Some(outcome) = state.live_recovery.last_apply_outcome() {
            subcard_frame(outcome.ok).show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::row_wrapped(ui, lang, |ui| {
                        rtl::pill(
                            ui,
                            lang,
                            if outcome.ok {
                                SeverityTone::Ok
                            } else {
                                SeverityTone::Critical
                            },
                            if outcome.ok {
                                tr_logical(lang, "Changes Applied", "تم تطبيق التغييرات")
                            } else {
                                tr_logical(lang, "Apply Stopped", "توقّف التطبيق")
                            },
                        );
                        if outcome.applied_count > 0 {
                            let lbl = if lang == Language::Arabic {
                                format!("تم التعديل: {}", outcome.applied_count)
                            } else {
                                format!("Succeeded: {}", outcome.applied_count)
                            };
                            rtl::pill(ui, lang, SeverityTone::Ok, &lbl);
                        }
                        if outcome.unchanged_count > 0 {
                            let lbl = if lang == Language::Arabic {
                                format!("دون تغيير: {}", outcome.unchanged_count)
                            } else {
                                format!("Unchanged: {}", outcome.unchanged_count)
                            };
                            rtl::pill(ui, lang, SeverityTone::Neutral, &lbl);
                        }
                        if outcome.blocked_count > 0 {
                            let lbl = if lang == Language::Arabic {
                                format!("محجوب: {}", outcome.blocked_count)
                            } else {
                                format!("Blocked: {}", outcome.blocked_count)
                            };
                            rtl::pill(ui, lang, SeverityTone::Warn, &lbl);
                        }
                        if outcome.failed_count > 0 {
                            let lbl = if lang == Language::Arabic {
                                format!("فشل: {}", outcome.failed_count)
                            } else {
                                format!("Failed: {}", outcome.failed_count)
                            };
                            rtl::pill(ui, lang, SeverityTone::Critical, &lbl);
                        }
                        if let Some(rp) = outcome.restore_point_sequence {
                            let lbl = if lang == Language::Arabic {
                                format!("نقطة استعادة #{rp}")
                            } else {
                                format!("Restore Point #{rp}")
                            };
                            rtl::pill(ui, lang, SeverityTone::Info, &lbl);
                        }
                        let msg = match lang {
                            Language::English => outcome.summary_en.as_str(),
                            Language::Arabic => outcome.summary_ar.as_str(),
                        };
                        rtl::small(ui, lang, msg, Palette::TEXT_PRIMARY);
                        if rtl::button_styled_with_min_width(
                            ui,
                            lang,
                            ButtonVariant::Secondary,
                            tr_logical(lang, "Dismiss", "إخفاء"),
                            false,
                            true,
                            None,
                            None,
                            Some(64.0),
                        )
                        .clicked()
                        {
                            dismiss_outcome = true;
                        }
                    });
                });
            });
            ui.add_space(6.0);
        }
        if dismiss_outcome {
            state.live_recovery.clear_apply_outcome();
        }

        // Post-Apply Restart Prompt when applied tweaks require a Windows restart
        if should_prompt_post_apply_restart(
            true,
            1,
            state.post_apply_restart_required,
            state.post_apply_restart_dismissed,
        ) {
            let restart_blocked = state.host_safe_mode || state.host_headless_test_mode;
            let blocked_tip = if state.host_safe_mode {
                tr_logical(
                    lang,
                    "Restart action is blocked while Safe Mode is enabled.",
                    "إجراء إعادة التشغيل محظور أثناء تفعيل الوضع الآمن.",
                )
            } else {
                tr_logical(
                    lang,
                    "Restart action is disabled in test mode.",
                    "إجراء إعادة التشغيل معطّل في وضع الاختبار.",
                )
            };
            subcard_frame(false)
                .stroke(egui::Stroke::new(1.2, Palette::ACCENT_AMBER))
                .show(ui, |ui| {
                    rtl::card_scope(ui, lang, |ui| {
                        rtl::row_wrapped(ui, lang, |ui| {
                            rtl::pill(
                                ui,
                                lang,
                                SeverityTone::Warn,
                                tr_logical(lang, "Restart Required", "يتطلب إعادة التشغيل"),
                            );
                            rtl::strong(
                                ui,
                                lang,
                                tr_logical(
                                    lang,
                                    "Restart Recommended to Complete Applied Tweaks",
                                    "يُوصى بإعادة التشغيل لإكمال تطبيق التعديلات",
                                ),
                                Palette::TEXT_PRIMARY,
                            );
                        });
                        ui.add_space(4.0);
                        rtl::small(
                            ui,
                            lang,
                            tr_logical(
                                lang,
                                "One or more applied Windows settings take full effect after restarting Windows. Save open work and wait for active downloads to finish before restarting.",
                                "بعض إعدادات ويندوز المطبّقة يتطلب إعادة تشغيل الجهاز ليسري مفعولها بالكامل. احفظ أعمالك المفتوحة وانتظر اكتمال التحميلات النشطة قبل إعادة التشغيل.",
                            ),
                            Palette::ACCENT_AMBER,
                        );
                        if let Some((ref fb, ok)) = state.post_apply_restart_feedback {
                            ui.add_space(4.0);
                            rtl::small(
                                ui,
                                lang,
                                fb,
                                if ok {
                                    Palette::ACCENT_EMERALD
                                } else {
                                    Palette::ACCENT_ROSE
                                },
                            );
                        }
                        ui.add_space(6.0);
                        rtl::row_wrapped(ui, lang, |ui| {
                            if !state.post_apply_restart_confirm_armed {
                                if rtl::button_styled_with_min_width(
                                    ui,
                                    lang,
                                    ButtonVariant::Primary,
                                    tr_logical(
                                        lang,
                                        "Restart Windows Now",
                                        "إعادة تشغيل ويندوز الآن",
                                    ),
                                    false,
                                    !restart_blocked,
                                    Some(tr_logical(
                                        lang,
                                        "Save open work and wait for active downloads to finish first. Opens a final 5-second confirmation.",
                                        "احفظ أعمالك المفتوحة وانتظر اكتمال التحميلات النشطة أولاً. يفتح تأكيداً نهائياً خلال 5 ثوانٍ.",
                                    )),
                                    Some(blocked_tip),
                                    Some(176.0),
                                )
                                .clicked()
                                {
                                    state.post_apply_restart_confirm_armed = true;
                                    state.post_apply_restart_feedback = None;
                                }
                            } else {
                                if rtl::btn_destructive(
                                    ui,
                                    lang,
                                    tr_logical(
                                        lang,
                                        "Confirm Restart (5s)",
                                        "تأكيد إعادة التشغيل (5 ثوانٍ)",
                                    ),
                                    Some(tr_logical(
                                        lang,
                                        "Confirm only after saving open work and finishing active downloads.",
                                        "أكّد فقط بعد حفظ الأعمال المفتوحة واكتمال التحميلات النشطة.",
                                    )),
                                )
                                .clicked()
                                    && !restart_blocked
                                {
                                    state.request_windows_restart_from_optimizer = true;
                                    state.post_apply_restart_confirm_armed = false;
                                }
                                if rtl::button_styled_with_min_width(
                                    ui,
                                    lang,
                                    ButtonVariant::Secondary,
                                    tr_logical(lang, "Cancel", "إلغاء"),
                                    false,
                                    true,
                                    None,
                                    None,
                                    Some(84.0),
                                )
                                .clicked()
                                {
                                    state.post_apply_restart_confirm_armed = false;
                                }
                            }
                            if rtl::button_styled_with_min_width(
                                ui,
                                lang,
                                ButtonVariant::Secondary,
                                tr_logical(
                                    lang,
                                    "Continue Without Restart",
                                    "المتابعة بدون إعادة تشغيل",
                                ),
                                false,
                                true,
                                Some(tr_logical(
                                    lang,
                                    "Keep working now; you can restart Windows later whenever your downloads and tasks finish.",
                                    "واصل العمل الآن؛ يمكنك إعادة تشغيل ويندوز لاحقاً بعد انتهاء التحميلات والمهام.",
                                )),
                                None,
                                Some(186.0),
                            )
                            .clicked()
                            {
                                state.post_apply_restart_dismissed = true;
                                state.post_apply_restart_confirm_armed = false;
                            }
                        });
                    });
                });
            ui.add_space(6.0);
        }

        // Pre-Apply Confirmation Card (plain-language list + auto-included linked changes + recovery guarantees)
        if state.confirm_apply_live && !live_staged_specs.is_empty() {
            egui::Window::new(tr_logical(lang, "Confirm changes", "تأكيد التغييرات"))
                .id(egui::Id::new("pcdx_confirm_optimizer_apply"))
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .frame(subcard_frame(true).fill(Color32::from_rgb(24, 19, 39)))
                .collapsible(false).movable(false).resizable(false).title_bar(false)
                .default_width(420.0).max_height((ui.ctx().screen_rect().height() * 0.72).max(150.0))
                .vscroll(true)
                .show(ui.ctx(), |ui| {
                    rtl::card_scope(ui, lang, |ui| {
                        rtl::strong(
                            ui,
                            lang,
                            tr_logical(
                                lang,
                                "Review & Confirm Windows Changes",
                                "مراجعة وتأكيد تغييرات ويندوز",
                            ),
                            Palette::TEXT_PRIMARY,
                        );
                        ui.add_space(4.0);
                        let mut needs_signout = false;
                        let mut needs_restart = false;
                        let mut warns_network = false;
                        for (id, val_spec) in &live_staged_specs {
                            let base_id = parse_tcp_interface_resource(id)
                                .map(|(b, _, _)| b)
                                .or_else(|| parse_nic_property_resource(id).map(|(b, _, _, _)| b))
                                .unwrap_or(id.as_str());
                            if let Some(def) = state.catalog.get(base_id) {
                                if def.impact.sign_out {
                                    needs_signout = true;
                                }
                                if def.impact.restart {
                                    needs_restart = true;
                                }
                                if def.impact.network {
                                    warns_network = true;
                                }
                            }
                            let name = if id == "power.balanced" {
                                tr_logical(
                                    lang,
                                    "• Windows Power Plan -> Balanced",
                                    "• خطة طاقة ويندوز ← متوازن",
                                )
                                .to_owned()
                            } else if id == "power.performance" {
                                tr_logical(
                                    lang,
                                    "• Windows Power Plan -> High Performance",
                                    "• خطة طاقة ويندوز ← أداء عالٍ",
                                )
                                .to_owned()
                            } else {
                                let title = state
                                    .catalog
                                    .get(base_id)
                                    .map(|d| plain_tweak_title(d, lang))
                                    .unwrap_or(base_id);
                                let cur_lbl = state.scan.as_ref().and_then(|scan| {
                                    state.catalog.get(base_id).map(|d| {
                                        let obs = pcdx_optimizer::scan::observe(d, scan);
                                        if let Some(svc) = UiServiceSnapshot::from_obs(&obs) {
                                            svc.plain_label(lang)
                                        } else if let Some((_, _, braced)) =
                                            parse_tcp_interface_resource(id)
                                        {
                                            normalize_guid_compact(&braced)
                                                .map(|c| match tcp_reading(scan, base_id, &c) {
                                                    DwordReading::Absent => tr_logical(
                                                        lang,
                                                        "Windows Default",
                                                        "افتراضي ويندوز",
                                                    )
                                                    .into(),
                                                    DwordReading::Value(v) => {
                                                        format_typed_target_label(
                                                            id,
                                                            &v.to_string(),
                                                            lang,
                                                        )
                                                    }
                                                    DwordReading::Unknown => tr_logical(
                                                        lang,
                                                        "Current setting",
                                                        "الإعداد الحالي",
                                                    )
                                                    .into(),
                                                })
                                                .unwrap_or_else(|| {
                                                    tr_logical(
                                                        lang,
                                                        "Current setting",
                                                        "الإعداد الحالي",
                                                    )
                                                    .into()
                                                })
                                        } else if let Some((_, _, _, braced)) =
                                            parse_nic_property_resource(id)
                                        {
                                            normalize_guid_compact(&braced)
                                                .and_then(|c| {
                                                    driver_nic_property_info(scan, base_id, &c)
                                                })
                                                .map(|info| {
                                                    if info.current_display_value.is_empty() {
                                                        info.current_registry_value
                                                    } else {
                                                        info.current_display_value
                                                    }
                                                })
                                                .unwrap_or_else(|| {
                                                    tr_logical(
                                                        lang,
                                                        "Current setting",
                                                        "الإعداد الحالي",
                                                    )
                                                    .into()
                                                })
                                        } else if base_id == VISUAL_MENU_DELAY_RESOURCE {
                                            match string_reading(&obs, &d.target) {
                                                Some(Some(s)) => {
                                                    format_typed_target_label(base_id, &s, lang)
                                                }
                                                Some(None) => tr_logical(
                                                    lang,
                                                    "Windows Default (400 ms)",
                                                    "افتراضي ويندوز (400 ms)",
                                                )
                                                .into(),
                                                None => tr_logical(
                                                    lang,
                                                    "Current setting",
                                                    "الإعداد الحالي",
                                                )
                                                .into(),
                                            }
                                        } else if is_multi_state_tweak(base_id) {
                                            match dword_reading(&obs, &d.target) {
                                                DwordReading::Absent => tr_logical(
                                                    lang,
                                                    "Windows Default",
                                                    "افتراضي ويندوز",
                                                )
                                                .into(),
                                                DwordReading::Value(v) => {
                                                    format_typed_target_label(
                                                        base_id,
                                                        &v.to_string(),
                                                        lang,
                                                    )
                                                }
                                                DwordReading::Unknown => {
                                                    if base_id == CPU_AC_MAXIMUM_RESOURCE {
                                                        parse_cpu_ac_max_from_obs(&obs)
                                                            .map(|p| format!("{p}%"))
                                                            .unwrap_or_else(|| {
                                                                tr_logical(
                                                                    lang,
                                                                    "Current setting",
                                                                    "الإعداد الحالي",
                                                                )
                                                                .into()
                                                            })
                                                    } else {
                                                        tr_logical(
                                                            lang,
                                                            "Current setting",
                                                            "الإعداد الحالي",
                                                        )
                                                        .into()
                                                    }
                                                }
                                            }
                                        } else {
                                            match obs.status {
                                                Status::Known => match obs.toggle() {
                                                    Some(true) => {
                                                        tr_logical(lang, "Enabled", "مفعّل").into()
                                                    }
                                                    Some(false) => {
                                                        tr_logical(lang, "Disabled", "معطّل").into()
                                                    }
                                                    None => {
                                                        if absent_registry_defaults_to_on(base_id) {
                                                            tr_logical(
                                                                lang,
                                                                "Default (Enabled)",
                                                                "افتراضي (مفعّل)",
                                                            )
                                                            .into()
                                                        } else {
                                                            tr_logical(
                                                                lang,
                                                                "Current setting",
                                                                "الإعداد الحالي",
                                                            )
                                                            .into()
                                                        }
                                                    }
                                                },
                                                other => status_label_logical(other, lang).into(),
                                            }
                                        }
                                    })
                                });
                                let target_lbl = if val_spec == "1" && !is_multi_state_tweak(base_id)
                                {
                                    tr_logical(lang, "Enabled (ON)", "مفعّل (تشغيل)").to_owned()
                                } else if val_spec == "0" && !is_multi_state_tweak(base_id) {
                                    tr_logical(lang, "Disabled (OFF)", "معطّل (إيقاف)").to_owned()
                                } else {
                                    format_typed_target_label(id, val_spec, lang)
                                };
                                match (cur_lbl, lang) {
                                    (Some(cur), Language::Arabic) => {
                                        format!("• {title}: {cur} ← {target_lbl}")
                                    }
                                    (Some(cur), Language::English) => {
                                        format!("• {title}: {cur} -> {target_lbl}")
                                    }
                                    (None, Language::Arabic) => format!("• {title} ← {target_lbl}"),
                                    (None, Language::English) => {
                                        format!("• {title} -> {target_lbl}")
                                    }
                                }
                            };
                            rtl::small(ui, lang, &name, Palette::TEXT_SECONDARY);
                        }
                        for (dep_id, dep_val) in &auto_deps {
                            let dep_title = state
                                .catalog
                                .get(dep_id)
                                .map(|d| plain_tweak_title(d, lang))
                                .unwrap_or(dep_id.as_str());
                            let target_lbl = if *dep_val {
                                tr_logical(lang, "Enabled (ON)", "مفعّل (تشغيل)")
                            } else {
                                tr_logical(lang, "Disabled (OFF)", "معطّل (إيقاف)")
                            };
                            let dep_msg = if lang == Language::Arabic {
                                format!(
                                    "• إعداد مرتبط مضاف تلقائياً: {dep_title} ← {target_lbl} (يربط ويندوز هذين الإعدادين وتُستعاد كلاهما معاً عند التراجع)"
                                )
                            } else {
                                format!(
                                    "• Auto-included linked setting: {dep_title} -> {target_lbl} (coupled by Windows; both are saved and restored together)"
                                )
                            };
                            rtl::small(ui, lang, &dep_msg, Palette::ACCENT_AMBER);
                        }

                        ui.add_space(4.0);
                        rtl::small(
                            ui,
                            lang,
                            tr_logical(
                                lang,
                                "Safety steps: Administrator approval (UAC) -> Fresh Windows Restore Point -> Encrypted rollback snapshot saved before any change.",
                                "خطوات الأمان: موافقة المسؤول (UAC) ← إنشاء نقطة استعادة جديدة في ويندوز ← حفظ نسخة استرداد مشفّرة قبل أي تعديل.",
                            ),
                            Palette::ACCENT_EMERALD,
                        );
                        if warns_network {
                            rtl::small(
                                ui,
                                lang,
                                tr_logical(
                                    lang,
                                    "Network notice: Selected network or adapter changes may briefly interrupt connectivity (2–5s) when applied.",
                                    "تنبيه الشبكة: قد تؤدي تغييرات الشبكة أو المحوّل المحددة إلى انقطاع مؤقت للاتصال (2–5 ثوانٍ) أثناء التطبيق.",
                                ),
                                Palette::ACCENT_AMBER,
                            );
                        }
                        if needs_restart {
                            rtl::small(
                                ui,
                                lang,
                                tr_logical(
                                    lang,
                                    "Restart notice: Some selected Windows system settings require a PC restart to take full effect.",
                                    "ملاحظة إعادة التشغيل: تتطلب بعض إعدادات النظام المحددة إعادة تشغيل الجهاز لسريان مفعولها بالكامل.",
                                ),
                                Palette::TEXT_MUTED,
                            );
                        } else if needs_signout {
                            rtl::small(
                                ui,
                                lang,
                                tr_logical(
                                    lang,
                                    "Note: Some selected capture settings take full effect after restarting your game or signing out.",
                                    "ملاحظة: بعض إعدادات التسجيل المحددة تسري بالكامل بعد إعادة تشغيل اللعبة أو تسجيل الخروج.",
                                ),
                                Palette::TEXT_MUTED,
                            );
                        }
                        ui.add_space(6.0);
                        rtl::row_wrapped(ui, lang, |ui| {
                            if rtl::button_styled_with_min_width(
                                ui,
                                lang,
                                ButtonVariant::Primary,
                                tr_logical(lang, "Confirm & Apply (UAC)", "تأكيد والتطبيق (UAC)"),
                                false,
                                can_apply,
                                None,
                                disabled_reason,
                                Some(164.0),
                            )
                            .clicked()
                            {
                                let spec: String = live_staged_specs
                                    .iter()
                                    .map(|(id, val)| format!("{id}={val}"))
                                    .collect::<Vec<_>>()
                                    .join(",");
                                state.confirm_apply_live = false;
                                state.request_pre_apply_safety_baseline = true;
                                state.submitted_requires_restart = needs_restart;
                                state.post_apply_restart_dismissed = false;
                                state.post_apply_restart_confirm_armed = false;
                                state.submitted_specs = live_staged_specs.iter().cloned().collect();
                                state.live_recovery.start_apply(spec);
                            }
                            if rtl::button_styled_with_min_width(
                                ui,
                                lang,
                                ButtonVariant::Secondary,
                                tr_logical(lang, "Cancel", "إلغاء"),
                                false,
                                true,
                                None,
                                None,
                                Some(84.0),
                            )
                            .clicked()
                            {
                                state.confirm_apply_live = false;
                            }
                        });
                    });
                });
            ui.add_space(6.0);
        }

        // Main Persistent Footer Strip: Pending count + Reset Selections + Apply Changes
        ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 32.0),
            egui::Layout::right_to_left(egui::Align::Center).with_main_wrap(true), |ui| {
            let apply_label = if busy && state.live_recovery.active_op() == Some("apply") {
                tr_logical(lang, "Applying…", "جارٍ التطبيق…")
            } else {
                tr_logical(lang, "Apply Changes", "تطبيق التغييرات")
            };
            if rtl::button_styled_with_min_width(
                ui,
                lang,
                ButtonVariant::Primary,
                apply_label,
                state.confirm_apply_live,
                can_apply,
                Some(tr_logical(
                    lang,
                    "Review your pending changes, create a Windows Restore Point, and apply safely via UAC.",
                    "مراجعة التغييرات المعلّقة وإنشاء نقطة استعادة وتطبيقها بأمان عبر UAC.",
                )),
                disabled_reason,
                Some(160.0),
            )
            .clicked()
            {
                state.confirm_apply_live = !state.confirm_apply_live;
            }

            let count = live_staged_specs.len();
            let pending_label = if count == 0 {
                tr_logical(lang, "0 pending changes", "0 تغييرات معلّقة").to_owned()
            } else if lang == Language::Arabic {
                format!("{count} تغيير معلّق (لم يُعدَّل ويندوز بعد)")
            } else if count == 1 {
                "1 pending change (not applied yet)".to_owned()
            } else {
                format!("{count} pending changes (not applied yet)")
            };
            rtl::pill(
                ui,
                lang,
                if count > 0 {
                    SeverityTone::Info
                } else {
                    SeverityTone::Neutral
                },
                &pending_label,
            );
            if !auto_deps.is_empty() {
                let dep_badge = if lang == Language::Arabic {
                    format!("+ {} إعداد مرتبط", auto_deps.len())
                } else {
                    format!("+ {} linked setting", auto_deps.len())
                };
                rtl::pill(ui, lang, SeverityTone::Warn, &dep_badge);
            }

            if rtl::button_styled_with_min_width(
                ui,
                lang,
                ButtonVariant::Secondary,
                tr_logical(lang, "Reset Selections", "إعادة ضبط الاختيارات"),
                false,
                total_staged > 0 && !busy,
                None,
                None,
                Some(126.0),
            )
            .clicked()
            {
                state.clear_all_selections();
            }

            if let Some(reason) = disabled_reason {
                rtl::small(
                    ui,
                    lang,
                    reason,
                    if !recovery_ready {
                        Palette::ACCENT_ROSE
                    } else {
                        Palette::TEXT_MUTED
                    },
                );
            }
        });
    });
}

fn observed_summary_label(obs: &Observation, lang: Language) -> String {
    match obs.status {
        Status::Known => match obs.toggle() {
            Some(true) => tr_logical(lang, "Actual: ON", "الفعلي: مفعّل").to_string(),
            Some(false) => tr_logical(lang, "Actual: OFF", "الفعلي: معطّل").to_string(),
            None if obs.rows.len() > 1 => {
                if lang == Language::Arabic {
                    format!("الفعلي: متعدد ({} عناصر)", obs.rows.len())
                } else {
                    format!("Actual: Multi-instance ({})", obs.rows.len())
                }
            }
            None => {
                tr_logical(lang, "Actual: Typed / Non-binary", "الفعلي: قيمة متعددة").to_string()
            }
        },
        other => status_label_logical(other, lang).to_string(),
    }
}

fn high_risk_warning_impact(id: &str, lang: Language) -> &'static str {
    if is_xbox_service_tweak(id) {
        tr_logical(
            lang,
            "Disabling Xbox services can stop Xbox sign-in, PC Game Pass authentication, cloud game saves, Xbox multiplayer networking, and Xbox wireless/USB controller accessories until re-enabled.",
            "تعطيل خدمات Xbox قد يوقف تسجيل الدخول إلى Xbox وPC Game Pass والمزامنة السحابية لحفظ الألعاب واللعب الجماعي وإدارة ملحقات وأذرع Xbox حتى تعيد تفعيلها.",
        )
    } else if id == "svc.bdesvc" {
        tr_logical(
            lang,
            "BitLocker Drive Encryption Service manages encrypted volumes and recovery keys. Disabling it prevents managing BitLocker encryption or unlocking recovery settings until restored.",
            "تُدير خدمة BitLocker الأقراص المشفّرة ومفاتيح الاسترداد. تعطيلها يمنع إدارة تشفير BitLocker أو إعدادات الاسترداد حتى تعيد تفعيلها.",
        )
    } else if id == "svc.uhssvc"
        || id.contains("update")
        || id.contains("reboot")
        || id.contains("remediation")
    {
        tr_logical(
            lang,
            "This setting controls Windows Update scheduling, repair, or driver delivery. Changing it can pause automatic security updates or update health checks. Windows TrustedInstaller may block certain update remediation tasks with Access Denied.",
            "يتحكم هذا الإعداد بجدولة تحديثات ويندوز أو إصلاحها أو توزيع التعريفات. تعديله قد يوقف التحديثات الأمنية التلقائية أو فحوصات سلامة التحديث. قد يمنع TrustedInstaller في ويندوز تعديل بعض مهام إصلاح التحديث برسالة رفض الوصول.",
        )
    } else if id == REG_ALLOW_GAMEDVR_RESOURCE
        || id == REG_ALLOW_TELEMETRY_RESOURCE
        || id == REG_EXCLUDE_WU_DRIVERS_RESOURCE
        || id == BACKGROUND_POLICY_RESOURCE
    {
        tr_logical(
            lang,
            "This modifies a machine-wide Windows Group Policy registry key under HKLM\\SOFTWARE\\Policies. It overrides user-level Windows Settings until restored to Windows Default (Unset) or rolled back via Recovery.",
            "يعدّل هذا الخيار مفتاح سياسة مجموعة على مستوى الجهاز بالكامل ضمن HKLM\\SOFTWARE\\Policies، مما يتجاوز إعدادات المستخدم في ويندوز حتى تعيده إلى الافتراضي أو تستعيده عبر الاسترداد.",
        )
    } else if id == "svc.netlogon"
        || id.contains("workplace")
        || id.contains("autopilot")
        || id.contains("device-join")
    {
        tr_logical(
            lang,
            "This controls Windows Domain sign-in, Workplace Join, or enterprise device provisioning. Only change it on a personal non-domain PC.",
            "يتحكم هذا الإعداد بتسجيل الدخول إلى النطاق (Domain) أو ربط أجهزة المؤسسة. عدّله فقط على جهاز شخصي غير مرتبط بشبكة عمل أو مؤسسة.",
        )
    } else if id.contains("license") || id.contains("svcrestart") {
        tr_logical(
            lang,
            "This affects Windows Store / Microsoft licensing validation or Software Protection restarts. Disabling it can interrupt Microsoft Store app licenses or activation checks until restored.",
            "يؤثر هذا الإعداد على التحقق من تراخيص تطبيقات متجر مايكروسوفت أو خدمة حماية التراخيص، وقد يعطّل تشغيل بعض التطبيقات المرخّصة حتى تستعيده.",
        )
    } else {
        tr_logical(
            lang,
            "This is a high-risk Windows system/security component. Changing it may affect OS diagnostics, family safety, kiosk filtering, or sandbox isolation until restored.",
            "هذا مكوّن نظام/أمان عالي الخطورة في ويندوز. تعديله قد يؤثر على تشخيصات النظام أو حماية العائلة أو عزل البيئات حتى تستعيده.",
        )
    }
}

fn render_high_risk_warning_modal(
    ctx: &egui::Context,
    state: &mut OptimizerUiState,
    lang: Language,
) {
    let Some(prompt) = state.pending_high_risk.clone() else {
        return;
    };
    let title = state
        .catalog
        .get(&prompt.id)
        .map(|d| plain_tweak_title(d, lang).to_owned())
        .unwrap_or_else(|| prompt.id.clone());
    let impact_msg = high_risk_warning_impact(&prompt.id, lang);
    let requested_label = match &prompt.action {
        PendingHighRiskKind::Bool(true) => {
            tr_logical(lang, "Enabled (ON)", "مفعّل (تشغيل)").to_owned()
        }
        PendingHighRiskKind::Bool(false) => {
            tr_logical(lang, "Disabled (OFF)", "معطّل (إيقاف)").to_owned()
        }
        PendingHighRiskKind::Typed(spec) => format_typed_target_label(&prompt.id, spec, lang),
    };

    let mut confirm_stage = false;
    let mut cancel_modal = false;

    egui::Window::new(rtl::visual_str(
        lang,
        tr_logical(
            lang,
            "High-Risk Setting Warning",
            "تحذير: إعداد عالي الخطورة",
        ),
    ))
    .id(egui::Id::new("pcdx_high_risk_warning_modal"))
    .collapsible(false)
    .resizable(false)
    .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
    .default_width(540.0)
    .max_width(580.0)
    .frame(
        card_frame()
            .fill(Color32::from_rgb(24, 18, 32))
            .stroke(egui::Stroke::new(1.8, Palette::ACCENT_AMBER))
            .inner_margin(egui::Margin::same(16.0)),
    )
    .show(ctx, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::pill(
                    ui,
                    lang,
                    SeverityTone::Critical,
                    tr_logical(lang, "High Risk — Confirmation Required", "خطورة عالية — يتطلب تأكيداً"),
                );
                rtl::strong(ui, lang, &title, Palette::TEXT_PRIMARY);
            });
            ui.add_space(6.0);
            let req_line = if lang == Language::Arabic {
                format!("التغيير المطلوب: {requested_label}")
            } else {
                format!("Requested change: {requested_label}")
            };
            rtl::small(ui, lang, &req_line, Palette::ACCENT_PURPLE_SOFT);
            ui.add_space(8.0);
            rtl::label_colored(ui, lang, impact_msg, Palette::ACCENT_AMBER);
            ui.add_space(8.0);
            rtl::small(
                ui,
                lang,
                tr_logical(
                    lang,
                    "Safety guarantee: Staging does not modify Windows immediately. When you click Apply Changes, PC Detective requires Administrator approval (UAC), creates a fresh Windows restore point, and saves an encrypted Recovery rollback snapshot. OS-hardened items may still be blocked by Windows (Access Denied).",
                    "ضمان الأمان: التجهيز لا يعدّل ويندوز فوراً. عند الضغط على «تطبيق التغييرات» سيطلب البرنامج تفويض المسؤول (UAC) وينشئ نقطة استعادة جديدة ويحفظ لقطة استرداد مشفّرة. قد تبقى بعض العناصر المحصّنة في ويندوز محظورة من قِبل النظام (تم رفض الوصول).",
                ),
                Palette::ACCENT_EMERALD,
            );
            ui.add_space(12.0);
            rtl::row_wrapped(ui, lang, |ui| {
                if rtl::button_styled_with_min_width(
                    ui,
                    lang,
                    ButtonVariant::Primary,
                    tr_logical(lang, "I Understand — Stage Setting", "أفهم المخاطر — تجهيز الإعداد"),
                    false,
                    true,
                    None,
                    None,
                    Some(210.0),
                )
                .clicked()
                {
                    confirm_stage = true;
                }
                if rtl::button_styled_with_min_width(
                    ui,
                    lang,
                    ButtonVariant::Secondary,
                    tr_logical(lang, "Cancel", "إلغاء"),
                    false,
                    true,
                    None,
                    None,
                    Some(96.0),
                )
                .clicked()
                {
                    cancel_modal = true;
                }
            });
        });
    });

    if confirm_stage {
        match prompt.action {
            PendingHighRiskKind::Bool(v) => {
                state.typed_selections.remove(&prompt.id);
                state.selections.insert(prompt.id, v);
            }
            PendingHighRiskKind::Typed(spec) => {
                state.selections.remove(&prompt.id);
                state.typed_selections.insert(prompt.id, spec);
            }
        }
        if !state.pending_high_risk_queue.is_empty() {
            state.pending_high_risk = Some(state.pending_high_risk_queue.remove(0));
        } else {
            state.pending_high_risk = None;
            if std::mem::take(&mut state.open_confirm_after_high_risk) {
                state.confirm_apply_live = !state.effective_live_pending_spec_entries().is_empty();
            }
        }
    } else if cancel_modal {
        if !state.pending_high_risk_queue.is_empty() {
            state.pending_high_risk = Some(state.pending_high_risk_queue.remove(0));
        } else {
            state.pending_high_risk = None;
            if std::mem::take(&mut state.open_confirm_after_high_risk) {
                state.confirm_apply_live = !state.effective_live_pending_spec_entries().is_empty();
            }
        }
    }
}

fn render_hardware_subview(
    ui: &mut Ui,
    state: &mut OptimizerUiState,
    lang: Language,
    host: &OptimizerHostContext<'_>,
) {
    let fallback_storage_summary = host
        .latest_frame
        .filter(|f| !f.storage_health.is_empty())
        .map(|frame| {
            let mut entries: Vec<String> = frame
                .storage_health
                .iter()
                .map(|disk| {
                    let clean_model = disk.model.split(" (").next().unwrap_or(&disk.model).trim();
                    if disk.capacity_gb > 0 {
                        format!(
                            "{clean_model} • {}",
                            pcdx_optimizer::hardware::format_capacity_bytes(
                                disk.capacity_gb.saturating_mul(1024 * 1024 * 1024)
                            )
                        )
                    } else {
                        clean_model.to_owned()
                    }
                })
                .collect();
            entries.sort();
            entries.dedup();
            entries.join(" | ")
        });
    let Some(ref hw) = state.hardware else {
        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::heading(
                    ui,
                    lang,
                    tr_logical(lang, "Hardware Overview", "معلومات العتاد"),
                );
                if host.inventory.is_some() || host.latest_frame.is_some() {
                    ui.add_space(6.0);
                    let mut live_facts: Vec<(&str, &str, String)> = Vec::new();
                    if let Some(inv) = host.inventory {
                        live_facts.push(("Windows OS", "نظام التشغيل", inv.os_version.clone()));
                        live_facts.push((
                            "Processor (CPU)",
                            "المعالج (CPU)",
                            format!(
                                "{} ({}C / {}T)",
                                inv.cpu_brand, inv.physical_cores, inv.logical_cores
                            ),
                        ));
                    }
                    if let Some(frame) = host.latest_frame {
                        if !frame.gpu.model_name.trim().is_empty() {
                            live_facts.push((
                                "Graphics (GPU)",
                                "بطاقة الرسوميات (GPU)",
                                frame.gpu.model_name.clone(),
                            ));
                        }
                        if frame.memory.total_physical_mb > 0 {
                            live_facts.push((
                                "Memory (RAM)",
                                "الذاكرة (RAM)",
                                if lang == Language::Arabic {
                                    format!(
                                        "{:.1} GB ({:.1} GB قيد الاستخدام)",
                                        frame.memory.total_physical_mb as f64 / 1024.0,
                                        frame.memory.in_use_physical_mb as f64 / 1024.0
                                    )
                                } else {
                                    format!(
                                        "{:.1} GB ({:.1} GB in use)",
                                        frame.memory.total_physical_mb as f64 / 1024.0,
                                        frame.memory.in_use_physical_mb as f64 / 1024.0
                                    )
                                },
                            ));
                        }
                    }
                    if let Some(storage_line) = fallback_storage_summary {
                        live_facts.push(("Storage", "التخزين", storage_line));
                    }
                    let cols = responsive_cols(ui, 360.0, 2);
                    for chunk in live_facts.chunks(cols) {
                        ui.columns(cols, |columns| {
                            for (i, (en, ar, val)) in chunk.iter().enumerate() {
                                subcard_frame(false).show(&mut columns[i], |ui| {
                                    rtl::card_scope(ui, lang, |ui| {
                                        rtl::small(
                                            ui,
                                            lang,
                                            tr_logical(lang, en, ar),
                                            Palette::TEXT_MUTED,
                                        );
                                        rtl::strong(ui, lang, val, Palette::TEXT_PRIMARY);
                                    });
                                });
                            }
                        });
                        ui.add_space(6.0);
                    }
                    rtl::small(
                        ui,
                        lang,
                        tr_logical(
                            lang,
                            "Full optimizer compatibility profile loads automatically after Refresh System State.",
                            "يكتمل ملف التوافق المفصّل تلقائياً بعد تحديث حالة النظام.",
                        ),
                        Palette::TEXT_MUTED,
                    );
                } else {
                    rtl::label_colored(
                        ui,
                        lang,
                        tr_logical(
                            lang,
                            "No read-only hardware scan loaded yet. Click 'Refresh System State' in the sidebar to inspect CPU, GPU, RAM, storage, and power settings safely.",
                            "لم يتم تحميل فحص العتاد بعد. اضغط «تحديث حالة النظام» في القائمة الجانبية لفحص المعالج والبطاقة والذاكرة والتخزين وخطة الطاقة بأمان.",
                        ),
                        Palette::TEXT_MUTED,
                    );
                }
            });
        });
        return;
    };

    // System & Compatibility Overview
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::heading(
                ui,
                lang,
                tr_logical(
                    lang,
                    "Smart Hardware & Windows Compatibility Profile",
                    "ملف العتاد الذكي وتوافقية ويندوز",
                ),
            );
            ui.add_space(6.0);

            rtl::row_wrapped(ui, lang, |ui| {
                rtl::pill(
                    ui,
                    lang,
                    if hw.windows_supported {
                        SeverityTone::Ok
                    } else {
                        SeverityTone::Warn
                    },
                    if hw.windows_supported {
                        tr_logical(lang, "Windows Client Build Supported", "إصدار ويندوز مدعوم")
                    } else {
                        tr_logical(
                            lang,
                            "Windows Build Unverified / Unsupported",
                            "إصدار ويندوز غير موثّق أو غير مدعوم",
                        )
                    },
                );
                let gaming_clear = hw.gaming_active == Some(false);
                rtl::pill(
                    ui,
                    lang,
                    if gaming_clear {
                        SeverityTone::Ok
                    } else {
                        SeverityTone::Critical
                    },
                    if gaming_clear {
                        tr_logical(lang, "Gaming Gate: Clear", "بوابة اللعب: آمنة")
                    } else {
                        tr_logical(
                            lang,
                            "Gaming Gate: Active or Unverified",
                            "بوابة اللعب: نشطة أو غير متحققة",
                        )
                    },
                );
                let form_lbl = match (hw.is_portable, lang) {
                    (Some(true), Language::English) => "Form Factor: Portable / Laptop",
                    (Some(true), Language::Arabic) => "نوع الجهاز: محمول (لابتوب)",
                    (Some(false), Language::English) => "Form Factor: Desktop Workstation",
                    (Some(false), Language::Arabic) => "نوع الجهاز: حاسوب مكتبي",
                    (None, Language::English) => "Form Factor: Unknown",
                    (None, Language::Arabic) => "نوع الجهاز: غير معروف",
                };
                rtl::pill(ui, lang, SeverityTone::Info, form_lbl);
            });

            ui.add_space(8.0);
            let cols = responsive_cols(ui, 360.0, 2);
            let build_str = hw
                .os_build
                .map(|b| b.to_string())
                .unwrap_or_else(|| "Unknown".to_string());
            let mut facts: Vec<(&str, &str, String)> = vec![
                (
                    "Windows OS",
                    "نظام التشغيل",
                    format!(
                        "{} (Build {}, Edition {})",
                        hw.os_caption.as_deref().unwrap_or("Unknown"),
                        build_str,
                        hw.os_edition.as_deref().unwrap_or("Unknown")
                    ),
                ),
                (
                    "Processor (CPU)",
                    "المعالج (CPU)",
                    hw.cpu_summary
                        .clone()
                        .unwrap_or_else(|| "Unknown".to_string()),
                ),
                (
                    "Graphics (GPU)",
                    "بطاقة الرسوميات (GPU)",
                    if hw.gpus.is_empty() {
                        "Unknown".to_string()
                    } else {
                        hw.gpus.join(" | ")
                    },
                ),
                (
                    "Memory (RAM)",
                    "الذاكرة (RAM)",
                    hw.ram_bytes
                        .map(|b| format!("{:.1} GB", b as f64 / (1024.0 * 1024.0 * 1024.0)))
                        .unwrap_or_else(|| "Unknown".to_string()),
                ),
                (
                    "Storage",
                    "التخزين",
                    if !hw.storage_media.is_empty() {
                        hw.storage_media.join(" | ")
                    } else {
                        fallback_storage_summary.unwrap_or_else(|| "Unknown".to_string())
                    },
                ),
                ("Active power plan", "خطة الطاقة النشطة", {
                    let base = hw
                        .active_power_plan
                        .as_deref()
                        .and_then(readable_power_plan_name)
                        .unwrap_or_else(|| tr_logical(lang, "Name unavailable", "الاسم غير متاح"))
                        .to_owned();
                    if hw.modern_standby_s0 == Some(true) {
                        format!(
                            "{base} — {}",
                            tr_logical(
                                lang,
                                "Modern Standby (S0)",
                                "الاستعداد الحديث (Modern Standby S0)"
                            )
                        )
                    } else {
                        base
                    }
                }),
                (
                    "Power & Battery",
                    "الطاقة والبطارية",
                    match (hw.has_battery, hw.on_battery) {
                        (Some(true), Some(true)) => tr_logical(
                            lang,
                            "Laptop — Running on Battery",
                            "لابتوب — يعمل على البطارية",
                        )
                        .to_string(),
                        (Some(true), Some(false)) => tr_logical(
                            lang,
                            "Laptop — Plugged In (AC Power)",
                            "لابتوب — متصل بالكهرباء (AC)",
                        )
                        .to_string(),
                        (Some(true), None) => tr_logical(lang, "Present", "موجودة").to_string(),
                        (Some(false), _) => {
                            tr_logical(lang, "Desktop (AC Power)", "حاسوب مكتبي (تيار كهربائي)")
                                .to_string()
                        }
                        (None, Some(true)) => {
                            tr_logical(lang, "Running on Battery", "يعمل على البطارية").to_string()
                        }
                        (None, Some(false)) => {
                            tr_logical(lang, "AC Power", "تيار كهربائي (AC)").to_string()
                        }
                        (None, None) => tr_logical(lang, "Unknown", "غير معروف").to_string(),
                    },
                ),
                (
                    "Degraded Probes",
                    "المجسات المتعثرة",
                    format!("{}", hw.degraded_probes.len()),
                ),
            ];
            if !host.view_mode.is_advanced() {
                facts.retain(|(en, _, _)| *en != "Degraded Probes");
            }
            for row_chunk in facts.chunks(cols) {
                ui.columns(cols, |columns| {
                    for (col_idx, (en, ar, val)) in row_chunk.iter().enumerate() {
                        subcard_frame(false).show(&mut columns[col_idx], |ui| {
                            rtl::card_scope(ui, lang, |ui| {
                                rtl::small(ui, lang, tr_logical(lang, en, ar), Palette::TEXT_MUTED);
                                rtl::strong(ui, lang, val, Palette::TEXT_PRIMARY);
                            });
                        });
                    }
                });
                ui.add_space(6.0);
            }
        });
    });

    ui.add_space(10.0);

    // Capabilities & Degraded Probes
    if !host.view_mode.is_advanced() {
        return;
    }
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::subheading(
                ui,
                lang,
                tr_logical(
                    lang,
                    "Detected Capabilities & Compatibility Gates",
                    "القدرات المرصودة وبوابات التوافقية",
                ),
                Palette::ACCENT_CYAN,
            );
            ui.add_space(6.0);
            rtl::row_wrapped(ui, lang, |ui| {
                for (en, ar, opt) in [
                    ("Ethernet", "إيثرنت", hw.has_ethernet),
                    ("Wi-Fi", "واي فاي", hw.has_wifi),
                    ("Bluetooth", "بلوتوث", hw.has_bluetooth),
                    ("Printers", "طابعات", hw.has_printers),
                    ("Xbox Components", "مكونات إكس بوكس", hw.has_xbox_app),
                    ("Brave Browser", "متصفح بريف", hw.has_brave),
                ] {
                    let (tone, state_txt) = match opt {
                        Some(true) => (SeverityTone::Ok, tr_logical(lang, "Present", "متوفر")),
                        Some(false) => (
                            SeverityTone::Neutral,
                            tr_logical(lang, "Absent", "غير موجود"),
                        ),
                        None => (
                            SeverityTone::Warn,
                            tr_logical(lang, "Unknown / Unverified", "غير معروف"),
                        ),
                    };
                    let txt = format!("{}: {state_txt}", tr_logical(lang, en, ar));
                    rtl::pill(ui, lang, tone, &txt);
                }
            });

            if !hw.degraded_probes.is_empty() {
                ui.add_space(8.0);
                egui::CollapsingHeader::new(rtl::rich(
                    lang,
                    tr_logical(
                        lang,
                        "Technical Details: Unverified Hardware Probes",
                        "التفاصيل التقنية: مجسات العتاد غير المؤكدة",
                    ),
                ))
                .id_salt("pcdx_hw_degraded_probes")
                .default_open(false)
                .show(ui, |ui| {
                    for (probe_name, st) in &hw.degraded_probes {
                        rtl::small(
                            ui,
                            lang,
                            &format!("• {probe_name}: {}", status_label_logical(*st, lang)),
                            Palette::TEXT_SECONDARY,
                        );
                    }
                });
            }
        });
    });
}

fn render_detective_subview(ui: &mut Ui, state: &mut OptimizerUiState, lang: Language) {
    let Some(ref report) = state.detective else {
        card_frame().show(ui, |ui| {
            rtl::card_scope(ui, lang, |ui| {
                rtl::heading(ui, lang, OptimizerSubView::Detective.label_logical(lang));
                rtl::label_colored(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "No read-only scan available yet. Click 'Refresh System State' above to inspect current configuration evidence.",
                        "لا يوجد فحص للقراءة فقط بعد. اضغط «تحديث حالة النظام» في الأعلى لفحص أدلة الإعدادات الحالية.",
                    ),
                    Palette::TEXT_MUTED,
                );
            });
        });
        return;
    };

    // Attribution safety disclaimer + Summary KPIs
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::heading(
                ui,
                lang,
                tr_logical(
                    lang,
                    "System Configuration Audit",
                    "تدقيق إعدادات النظام",
                ),
            );
            ui.add_space(4.0);
            rtl::label_colored(
                ui,
                lang,
                tr_logical(
                    lang,
                    "Reports only verified observed states, documented defaults where evidence exists, custom power plans, and policy overrides. Never falsely attributes changes to a specific external tweaker.",
                    "يعرض فقط الحالات المرصودة والافتراضيات الموثّقة عند توفر الدليل وخطط الطاقة المخصصة والسياسات، ولا ينسب أي تعديل تخميناً لأداة خارجية بعينها.",
                ),
                Palette::TEXT_SECONDARY,
            );
            ui.add_space(6.0);
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::pill(
                    ui,
                    lang,
                    SeverityTone::Ok,
                    &format!(
                        "{}: {}",
                        tr_logical(lang, "Total Definitions", "إجمالي التعريفات"),
                        report.total_definitions
                    ),
                );
                rtl::pill(
                    ui,
                    lang,
                    SeverityTone::Info,
                    &format!(
                        "{}: {} | {}: {}",
                        tr_logical(lang, "Reference", "مرجعي"),
                        report.reference_definitions,
                        tr_logical(lang, "Additional", "إضافي"),
                        report.additional_definitions
                    ),
                );
                rtl::pill(
                    ui,
                    lang,
                    SeverityTone::Warn,
                    &format!(
                        "{}: {}",
                        tr_logical(lang, "Findings", "النتائج المرصودة"),
                        report.findings.len()
                    ),
                );
                for (st_name, cnt) in &report.counts_by_status {
                    let localized_st = match (st_name.as_str(), lang) {
                        ("Known", Language::English) => "Observed",
                        ("Known", Language::Arabic) => "مرصود",
                        ("Unavailable", Language::English) => "Unavailable",
                        ("Unavailable", Language::Arabic) => "غير متاح",
                        ("Unsupported", Language::English) => "Unsupported",
                        ("Unsupported", Language::Arabic) => "غير مدعوم",
                        ("PolicyControlled", Language::English) => "Policy Managed",
                        ("PolicyControlled", Language::Arabic) => "خاضع لسياسة",
                        ("AccessDenied", Language::English) => "Permission Required",
                        ("AccessDenied", Language::Arabic) => "يتطلب إذناً",
                        ("Unknown", Language::English) => "Unknown",
                        ("Unknown", Language::Arabic) => "غير معروف",
                        (other, _) => other,
                    };
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Neutral,
                        &format!("{localized_st}: {cnt}"),
                    );
                }
            });
        });
    });

    ui.add_space(8.0);

    // Filter findings by FindingKind
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::small(
                    ui,
                    lang,
                    tr_logical(lang, "Filter Findings:", "تصفية النتائج:"),
                    Palette::TEXT_MUTED,
                );
                if rtl::button_styled(
                    ui,
                    lang,
                    ButtonVariant::Tab,
                    tr_logical(lang, "All", "الكل"),
                    state.detective_kind_filter.is_none(),
                    true,
                    None,
                    None,
                )
                .clicked()
                {
                    state.detective_kind_filter = None;
                }
                for kind in [
                    FindingKind::CustomPowerPlanActive,
                    FindingKind::PolicyControlled,
                    FindingKind::AccessDenied,
                    FindingKind::UnsupportedEnvironment,
                    FindingKind::MissingHardwareCapability,
                    FindingKind::MultiInstanceTarget,
                    FindingKind::ProtectedTargetObserved,
                ] {
                    let (lbl, _) = finding_kind_label(kind, lang);
                    if rtl::button_styled(
                        ui,
                        lang,
                        ButtonVariant::Tab,
                        lbl,
                        state.detective_kind_filter == Some(kind),
                        true,
                        None,
                        None,
                    )
                    .clicked()
                    {
                        state.detective_kind_filter = Some(kind);
                    }
                }
            });

            ui.add_space(8.0);

            let filtered: Vec<_> = report
                .findings
                .iter()
                .filter(|f| state.detective_kind_filter.is_none_or(|k| f.kind == k))
                .collect();

            if filtered.is_empty() {
                rtl::small(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "No configuration findings match the selected category.",
                        "لا توجد نتائج تطابق الفئة المحددة.",
                    ),
                    Palette::TEXT_MUTED,
                );
            } else {
                for f in filtered {
                    let (kind_lbl, tone) = finding_kind_label(f.kind, lang);
                    let display_title = state
                        .catalog
                        .get(&f.id)
                        .map(|d| plain_tweak_title(d, lang))
                        .unwrap_or(f.id.as_str());
                    let practical_meaning = match f.kind {
                        FindingKind::CustomPowerPlanActive => tr_logical(
                            lang,
                            "Your PC uses a custom power plan; PC Detective preserves it unless you explicitly choose Balanced or High Performance.",
                            "يستخدم جهازك خطة طاقة مخصصة؛ يحافظ عليها البرنامج إلا إذا اخترت تبديلها صراحةً.",
                        ),
                        FindingKind::PolicyControlled => tr_logical(
                            lang,
                            "Windows Group Policy manages this setting, so PC Detective keeps it read-only to avoid policy conflicts.",
                            "تتحكم سياسة المجموعة في ويندوز بهذا الإعداد، لذا يبقى للقراءة فقط لتفادي التعارض.",
                        ),
                        FindingKind::AccessDenied => tr_logical(
                            lang,
                            "Windows restricted standard-user read access; this does not mean the feature is disabled.",
                            "قيّد ويندوز قراءة هذا الإعداد بالمستخدم العادي؛ وهذا لا يعني أنه معطّل.",
                        ),
                        FindingKind::MissingHardwareCapability => tr_logical(
                            lang,
                            "The related hardware or app is not present on this PC, so changing this setting is not needed.",
                            "العتاد أو التطبيق المرتبط غير موجود على هذا الجهاز، لذا لا داعي لتعديل هذا الإعداد.",
                        ),
                        FindingKind::UnsupportedEnvironment => tr_logical(
                            lang,
                            "Not applicable to this Windows edition or build, so it is safely skipped.",
                            "غير منطبق على إصدار ويندوز الحالي، لذا يتم تجاوزه بأمان.",
                        ),
                        FindingKind::MultiInstanceTarget => tr_logical(
                            lang,
                            "Windows runs multiple instances of this component; inspect carefully before making changes.",
                            "يشغّل ويندوز عدة نُسخ من هذا المكوّن؛ راجع الحالة قبل إجراء أي تغيير.",
                        ),
                        FindingKind::ProtectedTargetObserved => tr_logical(
                            lang,
                            "Critical Windows security, update, or licensing setting — shown read-only for transparency.",
                            "إعداد حرج لأمان أو تحديثات أو تراخيص ويندوز — يُعرض للقراءة فقط للشفافية.",
                        ),
                    };
                    subcard_frame(false).show(ui, |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            rtl::row_wrapped(ui, lang, |ui| {
                                rtl::pill(ui, lang, tone, kind_lbl);
                                rtl::strong(ui, lang, display_title, Palette::TEXT_PRIMARY);
                            });
                            let summary = match lang {
                                Language::English => f.summary.en.as_str(),
                                Language::Arabic => f.summary.ar.as_str(),
                            };
                            rtl::label_colored(ui, lang, summary, Palette::TEXT_SECONDARY);
                            rtl::small(ui, lang, practical_meaning, Palette::TEXT_MUTED);
                            ui.push_id(&f.id, |ui| {
                                egui::CollapsingHeader::new(rtl::rich(
                                    lang,
                                    tr_logical(lang, "Technical Details", "التفاصيل التقنية"),
                                ))
                                .default_open(false)
                                .show(ui, |ui| {
                                    rtl::small(
                                        ui,
                                        lang,
                                        &format!("ID: {} | Evidence: {}", f.id, f.evidence_source),
                                        Palette::TEXT_MUTED,
                                    );
                                });
                            });
                        });
                    });
                    ui.add_space(4.0);
                }
            }
        });
    });

    ui.add_space(8.0);

    // Documented Defaults Where Evidence Exists
    if let Some(ref scan) = state.scan {
        let all_cards = cards(&state.catalog, scan, &state.selections, &Filter::default());
        let with_defaults: Vec<_> = all_cards
            .into_iter()
            .filter(|c| c.documented_default.is_some())
            .collect();
        if !with_defaults.is_empty() {
            card_frame().show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::subheading(
                        ui,
                        lang,
                        tr_logical(
                            lang,
                            "Observed Settings with Documented Microsoft Defaults",
                            "الإعدادات المرصودة التي لها قيم افتراضية موثّقة من مايكروسوفت",
                        ),
                        Palette::ACCENT_TEAL,
                    );
                    ui.add_space(4.0);
                    for c in with_defaults {
                        if let Some(note) = c.documented_default {
                            rtl::small(
                                ui,
                                lang,
                                &format!(
                                    "• {} ({}) — {} | Default: {} ({})",
                                    c.definition.id,
                                    match lang {
                                        Language::English => &c.definition.name.en,
                                        Language::Arabic => &c.definition.name.ar,
                                    },
                                    observed_summary_label(&c.observed, lang),
                                    note.value,
                                    note.scope
                                ),
                                Palette::TEXT_SECONDARY,
                            );
                        }
                    }
                });
            });
        }
    }
}

fn rehearsal_status(ui: &mut Ui, state: &OptimizerUiState, plan: &Preview, lang: Language) -> bool {
    if power_scheme::power_selection(&state.selections) {
        match state.power_rehearsal() {
            Ok((model, change)) => {
                if let Some(Value::Text(target)) = change.desired {
                    let label = tr_logical(
                        lang,
                        "Simulated power plan switch",
                        "تبديل خطة الطاقة في المحاكاة",
                    );
                    rtl::label(ui, lang, &format!("{label}: {} → {target}", model.active()));
                }
                true
            }
            Err(reason) => {
                rtl::label(ui, lang, localized_bilingual_text(&reason, lang));
                false
            }
        }
    } else if state.only_capture_preferences() {
        match state.capture_rehearsal() {
            Ok(steps) => {
                for (id, model, desired) in steps {
                    let original = model
                        .current()
                        .map(|v| format!("DWORD {v}"))
                        .unwrap_or_else(|| tr_logical(lang, "Absent", "غير موجودة").into());
                    rtl::label(
                        ui,
                        lang,
                        &format!(
                            "{} · {} → DWORD {}",
                            id.as_str(),
                            original,
                            u32::from(desired)
                        ),
                    );
                }
                true
            }
            Err(reason) => {
                rtl::label(ui, lang, localized_bilingual_text(&reason, lang));
                false
            }
        }
    } else if state.only_user_preferences() {
        match state.user_pref_rehearsal() {
            Ok(steps) => {
                for (id, model, desired) in steps {
                    rtl::label(
                        ui,
                        lang,
                        &format!(
                            "{} · {} → {}",
                            id.as_str(),
                            format_recovery_value(&model.current_value(), lang),
                            format_recovery_value(&desired, lang)
                        ),
                    );
                }
                true
            }
            Err(reason) => {
                rtl::label(ui, lang, localized_bilingual_text(&reason, lang));
                false
            }
        }
    } else if service_simulation::only_service_candidates(&state.selections) {
        match state.service_rehearsal() {
            Ok(steps) => {
                rtl::small(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Simulation only. Captures exact StartMode + DelayedAuto + Runtime snapshot for reversible rollback.",
                        "محاكاة فقط. تلتقط حالة بدء الخدمة والتشغيل بدقة (بما في ذلك البدء المؤجل) للاستعادة التامة.",
                    ),
                    Palette::TEXT_MUTED,
                );
                for (id, model, change) in steps {
                    rtl::label(
                        ui,
                        lang,
                        &format!(
                            "{} · {} → {}",
                            id.as_str(),
                            model.current().to_snapshot_string(),
                            format_recovery_value(&change.desired, lang)
                        ),
                    );
                }
                true
            }
            Err(reason) => {
                rtl::label(ui, lang, localized_bilingual_text(&reason, lang));
                false
            }
        }
    } else if nic_simulation::only_nic_candidates(&state.selections) {
        match state.nic_rehearsal() {
            Ok(steps) => {
                rtl::small(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Simulation only. Physical Ethernet bound by InterfaceGuid & raw RegistryValue; live adapters enforce a 15s link-up watchdog and brief (~1–3s) disconnect notice.",
                        "محاكاة فقط. مرتبطة بمعرّف محوّل الإيثرنت الفعلي والقيمة الخام؛ يتطلب التطبيق المستقبلي مؤقت استعادة اتصال (15 ثانية) وتحذير انقطاع لحظي.",
                    ),
                    Palette::ACCENT_AMBER,
                );
                for (id, model, change) in steps {
                    rtl::label(
                        ui,
                        lang,
                        &format!(
                            "{} ({}) · {} → {}",
                            id.as_str(),
                            model.current().adapter_name,
                            model.current().to_snapshot_string(),
                            format_recovery_value(&change.desired, lang)
                        ),
                    );
                }
                true
            }
            Err(reason) => {
                rtl::label(ui, lang, localized_bilingual_text(&reason, lang));
                false
            }
        }
    } else if optional_feature::only_optional_features(&state.selections) {
        match state.optional_feature_rehearsal() {
            Ok(steps) => {
                rtl::small(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Simulation only. Optional Windows features require administrator privileges and a system restart when applied live; zero FPS gain expected.",
                        "محاكاة فقط. تتطلب ميزات ويندوز الاختيارية صلاحيات المسؤول وإعادة تشغيل النظام عند التطبيق الفعلي؛ ولا يتوقع منها زيادة في الإطارات.",
                    ),
                    Palette::ACCENT_AMBER,
                );
                for (id, model, change) in steps {
                    rtl::label(
                        ui,
                        lang,
                        &format!(
                            "{} · {} → {}",
                            id.as_str(),
                            model.current_snapshot_string(),
                            format_recovery_value(&change.desired, lang)
                        ),
                    );
                }
                true
            }
            Err(reason) => {
                rtl::label(ui, lang, localized_bilingual_text(&reason, lang));
                false
            }
        }
    } else if feedback_tasks::only_feedback_tasks(&state.selections) {
        match state.feedback_rehearsal() {
            Ok(tasks) => {
                rtl::small(ui,lang,tr_logical(lang,"Simulation only. The effect of disabling these feedback tasks on this Windows build is unverified.","محاكاة فقط. لم يُتحقق من أثر تعطيل مهمتَي الملاحظات على هذا الإصدار من ويندوز."),Palette::TEXT_MUTED);
                let label = |enabled: bool| {
                    if enabled {
                        tr_logical(lang, "Enabled", "مفعّلة")
                    } else {
                        tr_logical(lang, "Disabled", "معطّلة")
                    }
                };
                for task in tasks {
                    rtl::label(
                        ui,
                        lang,
                        &format!(
                            "{} · {} → {}",
                            task.id.as_str(),
                            label(task.observed),
                            label(task.desired)
                        ),
                    );
                }
                true
            }
            Err(reason) => {
                rtl::label(ui, lang, localized_bilingual_text(&reason, lang));
                false
            }
        }
    } else {
        plan.dry_run_valid && plan.all_items_eligible
    }
}

fn render_review_subview(ui: &mut Ui, state: &mut OptimizerUiState, lang: Language) {
    let plan = state.current_preview();
    let (readiness_txt, readiness_tone) = readiness_label_and_tone(plan.readiness, lang);

    // Explicit Execution Readiness & Plan Digest Card
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::heading(
                ui,
                lang,
                tr_logical(
                    lang,
                    "Start Optimization — Dry Run & Execution Readiness Review",
                    "مراجعة التحسين — المعاينة الجافة وجاهزية التنفيذ",
                ),
            );
            ui.add_space(6.0);
            rtl::row_wrapped(ui, lang, |ui| {
                rtl::pill(ui, lang, readiness_tone, readiness_txt);
                rtl::pill(
                    ui,
                    lang,
                    if plan.dry_run_valid {
                        SeverityTone::Ok
                    } else {
                        SeverityTone::Neutral
                    },
                    if plan.dry_run_valid {
                        tr_logical(lang, "Plan Validated", "الخطة صالحة")
                    } else {
                        tr_logical(lang, "No Executable Plan", "لا توجد خطة قابلة للتنفيذ")
                    },
                );
                rtl::pill(
                    ui,
                    lang,
                    if plan.all_items_eligible {
                        SeverityTone::Ok
                    } else {
                        SeverityTone::Warn
                    },
                    if plan.all_items_eligible {
                        tr_logical(lang, "All Selected Items Eligible", "جميع الاختيارات مؤهلة")
                    } else {
                        tr_logical(lang, "Contains Conditional / Blocked Items", "تتضمن عناصر مشروطة أو محجوبة")
                    },
                );
            });
            ui.add_space(4.0);
            egui::CollapsingHeader::new(rtl::rich(
                lang,
                tr_logical(lang, "Technical Details", "التفاصيل التقنية"),
            ))
            .id_salt("pcdx_review_plan_tech_details")
            .default_open(false)
            .show(ui, |ui| {
                rtl::small(
                    ui,
                    lang,
                    &format!(
                        "dry_run_valid={} | all_items_eligible={} | checkpoint_verified={} | authorized={}",
                        plan.dry_run_valid,
                        plan.all_items_eligible,
                        plan.recovery_checkpoint_verified,
                        plan.authorized_for_execution
                    ),
                    Palette::TEXT_MUTED,
                );
                rtl::small(
                    ui,
                    lang,
                    &format!("Plan SHA-256 Digest: {}", plan.plan_digest),
                    Palette::TEXT_MUTED,
                );
            });
        });
    });

    ui.add_space(8.0);

    // Selected Changes & Original -> Desired Table
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::subheading(
                ui,
                lang,
                tr_logical(
                    lang,
                    "Selected Changes (Original -> Desired)",
                    "التغييرات المحددة (الحالة الأصلية ← المطلوبة)",
                ),
                Palette::TEXT_PRIMARY,
            );
            ui.add_space(4.0);

            if state.selections.is_empty() && state.typed_selections.is_empty() {
                rtl::label_colored(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "No changes selected yet. Choose one or more eligible or conditional tweaks from the Tweaks screen to generate a Dry Run preview.",
                        "لم يتم تحديد أي تغييرات بعد. اختر خياراً أو أكثر من شاشة التحسينات لإنشاء معاينة جافة.",
                    ),
                    Palette::TEXT_MUTED,
                );
            } else if plan.items.is_empty() && state.typed_selections.is_empty() {
                rtl::label_colored(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Selected items produced zero executable plan items (already at desired state or blocked below).",
                        "الاختيارات الحالية لم تُنتج عناصر تغيير قابلة للتخطيط (إما مطابقة للحالة الحالية أو محجوبة أدناه).",
                    ),
                    Palette::ACCENT_AMBER,
                );
            } else {
                let mut rendered_ids = std::collections::BTreeSet::new();
                for item in &plan.items {
                    rendered_ids.insert(item.resource.as_str().to_owned());
                    let def = state.catalog.get(item.resource.as_str());
                    let title = def
                        .map(|d| match lang {
                            Language::English => d.name.en.as_str(),
                            Language::Arabic => d.name.ar.as_str(),
                        })
                        .unwrap_or(item.resource.as_str());
                    let transition_pill = {
                        let from = observed_summary_label(&item.observed, lang);
                        let to = format_recovery_value(&Some(item.desired.clone()), lang);
                        if lang == Language::Arabic {
                            format!("{from} ← {to}")
                        } else {
                            format!("{from} → {to}")
                        }
                    };
                    subcard_frame(true).show(ui, |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            rtl::row_wrapped(ui, lang, |ui| {
                                rtl::strong(ui, lang, title, Palette::TEXT_PRIMARY);
                                rtl::small(ui, lang, item.resource.as_str(), Palette::TEXT_MUTED);
                                rtl::pill(ui, lang, SeverityTone::Info, &transition_pill);
                                let (support_lbl, support_tone) = production_support_badge(
                                    item.resource.as_str(),
                                    def.map(|d| d.class).unwrap_or(Class::Conditional),
                                    lang,
                                );
                                rtl::pill(ui, lang, support_tone, support_lbl);
                            });
                        });
                    });
                    ui.add_space(4.0);
                }
                for (typed_id, spec) in &state.typed_selections {
                    if rendered_ids.contains(typed_id) {
                        continue;
                    }
                    let base_id = parse_tcp_interface_resource(typed_id)
                        .map(|(b, _, _)| b)
                        .or_else(|| parse_nic_property_resource(typed_id).map(|(b, _, _, _)| b))
                        .unwrap_or(typed_id.as_str());
                    let def = state.catalog.get(base_id);
                    let title = def
                        .map(|d| plain_tweak_title(d, lang))
                        .unwrap_or(typed_id.as_str());
                    let desired_lbl = format_typed_target_label(typed_id, spec, lang);
                    let target_pill = if lang == Language::Arabic {
                        format!("الحالة المطلوبة: {desired_lbl}")
                    } else {
                        format!("Target: {desired_lbl}")
                    };
                    subcard_frame(true).show(ui, |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            rtl::row_wrapped(ui, lang, |ui| {
                                rtl::strong(ui, lang, title, Palette::TEXT_PRIMARY);
                                rtl::small(ui, lang, typed_id.as_str(), Palette::TEXT_MUTED);
                                rtl::pill(ui, lang, SeverityTone::Info, &target_pill);
                                let (support_lbl, support_tone) = production_support_badge(
                                    base_id,
                                    def.map(|d| d.class).unwrap_or(Class::Conditional),
                                    lang,
                                );
                                rtl::pill(ui, lang, support_tone, support_lbl);
                            });
                        });
                    });
                    ui.add_space(4.0);
                }
            }
        });
    });

    ui.add_space(8.0);

    // Blockers / Dependencies / Conflicts
    if !plan.issues.is_empty() {
        card_frame()
            .stroke(egui::Stroke::new(1.2, Palette::ACCENT_ROSE))
            .show(ui, |ui| {
                rtl::card_scope(ui, lang, |ui| {
                    rtl::subheading(
                        ui,
                        lang,
                        tr_logical(
                            lang,
                            "Dependencies, Conflicts & Blockers",
                            "التبعيات والتعارضات والعوائق",
                        ),
                        Palette::ACCENT_ROSE,
                    );
                    ui.add_space(4.0);
                    for issue in &plan.issues {
                        let reason = match lang {
                            Language::English => issue.reason.as_str(),
                            Language::Arabic => issue.reason_ar.as_str(),
                        };
                        rtl::label_colored(
                            ui,
                            lang,
                            &format!("• [{}] {reason}", issue.id),
                            Palette::TEXT_PRIMARY,
                        );
                    }
                });
            });
        ui.add_space(8.0);
    }

    // Impact Requirements & Recovery Prerequisites
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::subheading(
                ui,
                lang,
                tr_logical(
                    lang,
                    "Impact Requirements & Recovery Prerequisites",
                    "متطلبات التأثير واشتراطات الاسترداد",
                ),
                Palette::ACCENT_CYAN,
            );
            ui.add_space(6.0);
            rtl::row_wrapped(ui, lang, |ui| {
                let reqs = [
                    (
                        "Tweak Admin UAC",
                        "صلاحية مسؤول للتعديل",
                        plan.prerequisites.elevation_required,
                        SeverityTone::Warn,
                    ),
                    (
                        "Restore Point UAC",
                        "صلاحية مسؤول لنقطة الاستعادة",
                        plan.prerequisites.restore_point_elevation_required,
                        SeverityTone::Warn,
                    ),
                    (
                        "Restart Required",
                        "يتطلب إعادة تشغيل",
                        plan.impact.restart,
                        SeverityTone::Warn,
                    ),
                    (
                        "Sign-out Required",
                        "يتطلب تسجيل خروج",
                        plan.impact.sign_out,
                        SeverityTone::Info,
                    ),
                    (
                        "Network Interruption Risk",
                        "احتمال انقطاع الشبكة",
                        plan.impact.network,
                        SeverityTone::Warn,
                    ),
                    (
                        "Gaming Gate Clear",
                        "بوابة اللعب آمنة",
                        plan.prerequisites.gaming_gate_clear,
                        SeverityTone::Ok,
                    ),
                    (
                        "Original Snapshot Required",
                        "يتطلب نسخة أصلية",
                        plan.prerequisites.original_snapshot_required,
                        SeverityTone::Info,
                    ),
                    (
                        "Restore Point Required",
                        "يتطلب نقطة استعادة موثّقة",
                        plan.prerequisites.restore_point_required,
                        SeverityTone::Info,
                    ),
                ];
                for (en, ar, flag, active_tone) in reqs {
                    let tone = if flag {
                        active_tone
                    } else {
                        SeverityTone::Neutral
                    };
                    let val = if flag {
                        tr_logical(lang, "YES", "نعم")
                    } else {
                        tr_logical(lang, "NO", "لا")
                    };
                    rtl::pill(
                        ui,
                        lang,
                        tone,
                        &format!("{}: {val}", tr_logical(lang, en, ar)),
                    );
                }
            });

            if !plan.warnings.is_empty() {
                ui.add_space(6.0);
                for w in &plan.warnings {
                    let msg = match lang {
                        Language::English => w.en.as_str(),
                        Language::Arabic => w.ar.as_str(),
                    };
                    rtl::small(ui, lang, &format!("• {msg}"), Palette::ACCENT_AMBER);
                }
            }
        });
    });

    ui.add_space(8.0);

    // Simulation-Only Execution Bar (Real Apply Permanently Disabled!)
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::subheading(
                ui,
                lang,
                tr_logical(
                    lang,
                    "Isolated Simulation Sandbox (Zero Windows Writes)",
                    "صندوق المحاكاة المعزول (صفر تعديلات على ويندوز)",
                ),
                Palette::TEXT_PRIMARY,
            );
            ui.add_space(6.0);
            let sim_enabled = rehearsal_status(ui, state, &plan, lang);
            rtl::row_wrapped(ui, lang, |ui| {
                if rtl::button_styled(
                    ui,
                    lang,
                    ButtonVariant::Primary,
                    tr_logical(
                        lang,
                        "Run Isolated Simulation (Zero Windows Writes)",
                        "تشغيل محاكاة معزولة (صفر تعديلات على ويندوز)",
                    ),
                    false,
                    sim_enabled,
                    Some(tr_logical(
                        lang,
                        "Executes strictly against an isolated in-memory/temp RecoveryEngine sandbox; never modifies Windows",
                        "يعمل حصرياً ضد صندوق محاكاة معزول ومؤقت ولا يمس إعدادات ويندوز",
                    )),
                    Some(tr_logical(
                        lang,
                        "Select an unblocked Eligible item (e.g. Window animation) to run isolated simulation",
                        "اختر عنصراً مؤهلاً غير محجوب (مثل حركة النوافذ) لتشغيل المحاكاة المعزولة",
                    )),
                )
                .clicked()
                {
                    state.sim_error=state.run_isolated_simulation().err();
                }

                // Real Windows Apply button is ALWAYS DISABLED in Phase 4A!
                rtl::small(ui,lang,tr_logical(lang,"To apply supported changes, review them in Tweaks.","لتطبيق التغييرات المدعومة، راجعها في شاشة التحسينات."),Palette::TEXT_SECONDARY);
            });

            if let Some(ref err) = state.sim_error {
                ui.add_space(4.0);
                rtl::small(
                    ui,
                    lang,
                    localized_bilingual_text(err, lang),
                    Palette::ACCENT_ROSE,
                );
            }
            if let Some(ref sandbox) = state.sim_sandbox {
                if let Some((tone, ref en, ref ar)) = sandbox.last_message {
                    ui.add_space(4.0);
                    rtl::small(ui, lang, tr_logical(lang, en, ar), tone.color());
                }
            }
        });
    });
}

/// Main entry point for the Recovery workspace (`AppArea::Recovery`) kept compatible with
/// existing headless tests (defaults to Advanced diagnostic visibility).
pub fn render_recovery_screen(ui: &mut Ui, state: &mut OptimizerUiState, lang: Language) {
    render_recovery_screen_with_mode(ui, state, lang, UiViewMode::Advanced);
}

/// View-mode-aware entry point for `AppArea::Recovery`: Simple View prioritizes Recovery
/// readiness, Restore All Settings, and Advanced Recovery while keeping QA/simulation sandbox
/// and test-journal tools strictly inside Advanced View.
pub fn render_recovery_screen_with_mode(
    ui: &mut Ui,
    state: &mut OptimizerUiState,
    lang: Language,
    view_mode: UiViewMode,
) {
    let adv_view = view_mode.is_advanced();
    if !state.recovery_probe_requested_once
        && state.host_recovery_status.is_none()
        && !state.disable_auto_scan_for_test
    {
        state.trigger_async_recovery_probe();
    }

    // Keyboard shortcut: F5 refreshes Recovery status & install-boundary verification when idle.
    if !ui.ctx().wants_keyboard_input()
        && !state.is_probing_recovery()
        && !state.disable_auto_scan_for_test
        && ui
            .ctx()
            .input(|i| i.key_pressed(egui::Key::F5) && !i.modifiers.any())
    {
        state.trigger_async_recovery_probe();
    }

    // 1. Simplified Default Recovery View (Status + Short Explanation + Prepare Recovery + Restore Controls + Collapsed Advanced Diagnostics)
    let mut refresh_recovery_now = false;
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            rtl::heading(
                ui,
                lang,
                tr_logical(lang, "Recovery & Restore", "الاسترداد واستعادة النظام"),
            );
            ui.add_space(6.0);
            refresh_recovery_now = state.live_recovery.render_simplified_for_mode(
                ui,
                lang,
                state.host_recovery_status.as_ref(),
                adv_view,
            );
        });
    });
    if refresh_recovery_now && !state.disable_auto_scan_for_test {
        state.trigger_async_recovery_probe();
        state.trigger_async_readonly_scan();
    }

    // 2. Optional Collapsed Simulation Sandbox (Advanced View only — kept out of Simple View)
    if adv_view {
        ui.add_space(10.0);
        card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            egui::CollapsingHeader::new(rtl::rich(
                lang,
                tr_logical(
                    lang,
                    "Simulation Sandbox (Offline Rehearsal)",
                    "صندوق المحاكاة المعزول (اختبار دون تعديل النظام)",
                ),
            ))
            .default_open(false)
            .show(ui, |ui| {
                rtl::subheading(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Simulated Transaction History & Rollback Sandbox",
                        "سجل المعاملات المحاكى وصندوق التراجع المعزول",
                    ),
                    Palette::ACCENT_PURPLE_SOFT,
                );
            if let Some(ref sb) = state.sim_sandbox {
                let (total, active, pending) = sb.journal_summary_stats();
                let restored = total.saturating_sub(active);
                rtl::row_wrapped(ui, lang, |ui| {
                    rtl::pill(
                        ui,
                        lang,
                        SeverityTone::Neutral,
                        &format!("{}: {total}", tr_logical(lang, "Total TX", "إجمالي المعاملات")),
                    );
                    rtl::pill(
                        ui,
                        lang,
                        if active > 0 {
                            SeverityTone::Info
                        } else {
                            SeverityTone::Neutral
                        },
                        &format!("{}: {active}", tr_logical(lang, "Active", "نشطة")),
                    );
                    if pending > 0 {
                        rtl::pill(
                            ui,
                            lang,
                            SeverityTone::Warn,
                            &format!(
                                "{}: {pending}",
                                tr_logical(lang, "Pending Rollback", "استرداد معلّق")
                            ),
                        );
                    }
                    rtl::pill(
                        ui,
                        lang,
                        if restored > 0 {
                            SeverityTone::Ok
                        } else {
                            SeverityTone::Neutral
                        },
                        &format!("{}: {restored}", tr_logical(lang, "Restored", "مستعادة")),
                    );
                });
            }
            ui.add_space(6.0);

            let has_active_sim = state.sim_sandbox.as_ref().is_some_and(|s| {
                s.history
                    .iter()
                    .any(|tx| tx.state != TransactionState::RolledBack)
            });

            let mut do_undo_last = false;
            let mut do_restore_all = false;
            let mut do_restore_selected: Option<u64> = None;
            let mut do_retry_pending: Option<u64> = None;

            rtl::row_wrapped(ui, lang, |ui| {
                if rtl::button_styled(
                    ui,
                    lang,
                    ButtonVariant::Primary,
                    tr_logical(
                        lang,
                        "Undo Last Optimization (Simulated)",
                        "التراجع عن آخر تحسين (محاكاة)",
                    ),
                    false,
                    has_active_sim,
                    Some(tr_logical(
                        lang,
                        "Reverses the latest simulated transaction without requiring a restore point",
                        "يعكس أحدث معاملة محاكاة دون الحاجة لإنشاء نقطة استعادة",
                    )),
                    None,
                )
                .clicked()
                {
                    do_undo_last = true;
                }

                if rtl::button_styled(
                    ui,
                    lang,
                    ButtonVariant::Secondary,
                    tr_logical(
                        lang,
                        "Restore All / Emergency (Simulated)",
                        "استعادة الكل / استرداد طارئ (محاكاة)",
                    ),
                    false,
                    has_active_sim,
                    Some(tr_logical(
                        lang,
                        "Runs Emergency Recovery across all simulated transactions in reverse order",
                        "يشغّل الاسترداد الطارئ لجميع المعاملات المحاكاة بالترتيب العكسي",
                    )),
                    None,
                )
                .clicked()
                {
                    if let Some(s)=state.sim_sandbox.as_mut(){state.sim_error=s.review_all().err();}
                }
            });

            ui.add_space(6.0);

            if let Some(err) = &state.sim_error {
                rtl::label_colored(
                    ui,
                    lang,
                    localized_bilingual_text(err, lang),
                    Palette::ACCENT_ROSE,
                );
            }
            if let Some(ref mut sandbox) = state.sim_sandbox {
                let mut cancel_pending_all = false;
                if let Some(scope) = &sandbox.pending_all {
                    let tx_list = scope
                        .transactions
                        .iter()
                        .map(|id| format!("#{id}"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    subcard_frame(true).show(ui, |ui| {
                        rtl::card_scope(ui, lang, |ui| {
                            rtl::strong(
                                ui,
                                lang,
                                &format!(
                                    "{} ({tx_list})",
                                    tr_logical(
                                        lang,
                                        "Simulation · confirm full journal restore (newest first)",
                                        "محاكاة · تأكيد استعادة السجل بالكامل (بدءاً من الأحدث)",
                                    )
                                ),
                                Palette::ACCENT_AMBER,
                            );
                            rtl::small(
                                ui,
                                lang,
                                tr_logical(
                                    lang,
                                    "Explicit confirmation required. Empty or partial selections never trigger Restore All.",
                                    "يتطلب تأكيداً صريحاً. الاختيارات الفارغة أو الجزئية لا تُشغّل «استعادة الكل» مطلقاً.",
                                ),
                                Palette::TEXT_MUTED,
                            );
                            ui.add_space(4.0);
                            rtl::row_wrapped(ui, lang, |ui| {
                                if rtl::button_styled(
                                    ui,
                                    lang,
                                    ButtonVariant::Destructive,
                                    tr_logical(
                                        lang,
                                        "Confirm full journal restore",
                                        "تأكيد استعادة السجل بالكامل",
                                    ),
                                    false,
                                    true,
                                    None,
                                    None,
                                )
                                .clicked()
                                {
                                    do_restore_all = true;
                                }
                                if rtl::button_styled(
                                    ui,
                                    lang,
                                    ButtonVariant::Secondary,
                                    tr_logical(lang, "Cancel restore", "إلغاء الاستعادة"),
                                    false,
                                    true,
                                    None,
                                    None,
                                )
                                .clicked()
                                {
                                    cancel_pending_all = true;
                                }
                            });
                        });
                    });
                    ui.add_space(6.0);
                }
                if cancel_pending_all {
                    sandbox.pending_all = None;
                }
                if let Some((tone, ref en, ref ar)) = sandbox.last_message {
                    rtl::small(ui, lang, tr_logical(lang, en, ar), tone.color());
                    ui.add_space(4.0);
                }
                if rtl::button(ui,lang,tr_logical(lang,"Verify simulated journal and seal","التحقق من سجل المحاكاة وختمه")).clicked(){
                    sandbox.last_integrity_check=Some(sandbox.verify_journal());
                }
                match &sandbox.last_integrity_check {
                    Some(Ok(()))=>{rtl::small(ui,lang,tr_logical(lang,"Journal and seal verified","تم التحقق من السجل والختم"),Palette::ACCENT_EMERALD);}
                    Some(Err(e))=>{rtl::small(ui,lang,&format!("{}: {e}",tr_logical(lang,"Verification failed","فشل التحقق")),Palette::ACCENT_ROSE);}
                    None=>{}
                }
                ui.add_space(6.0);

                if sandbox.history.is_empty() {
                    rtl::label_colored(
                        ui,
                        lang,
                        tr_logical(
                            lang,
                            "No simulated transactions recorded yet. Run an isolated simulation from Optimizer -> Dry Run & Review.",
                            "لا توجد معاملات محاكاة بعد. شغّل محاكاة معزولة من شاشة المحسّن ← المعاينة الجافة والمراجعة.",
                        ),
                        Palette::TEXT_MUTED,
                    );
                } else {
                    let mut selection_changed = false;
                    for tx in sandbox.history.iter().rev() {
                        let active = tx.state != TransactionState::RolledBack;
                        let (state_lbl, state_tone) = transaction_state_label(tx.state, lang);
                        subcard_frame(active).show(ui, |ui| {
                            rtl::card_scope(ui, lang, |ui| {
                                rtl::row_wrapped(ui, lang, |ui| {
                                    rtl::strong(
                                        ui,
                                        lang,
                                        &format!("SIMULATED TX #{}", tx.tx_id),
                                        Palette::TEXT_PRIMARY,
                                    );
                                    rtl::pill(ui, lang, state_tone, state_lbl);
                                    rtl::pill(
                                        ui,
                                        lang,
                                        SeverityTone::Neutral,
                                        &format!("RP: {}", tx.restore_point_marker),
                                    );
                                    rtl::small(ui, lang, &tx.created_at_utc, Palette::TEXT_MUTED);
                                });

                                if tx.state == TransactionState::RollingBack {
                                    rtl::small(
                                        ui,
                                        lang,
                                        tr_logical(
                                            lang,
                                            "Recovery is pending (for example, a missing custom power plan or external change). Refresh Windows state and retry rollback safely.",
                                            "الاسترداد معلّق حالياً (مثلاً بسبب غياب خطة طاقة مخصصة أو تغيير خارجي). حدّث فحص ويندوز ثم أعد محاولة التراجع بأمان.",
                                        ),
                                        Palette::ACCENT_AMBER,
                                    );
                                    if rtl::button_styled(
                                        ui,
                                        lang,
                                        ButtonVariant::Primary,
                                        tr_logical(
                                            lang,
                                            "Retry Pending Rollback (Simulated)",
                                            "إعادة محاولة الاسترداد المعلّق (محاكاة)",
                                        ),
                                        false,
                                        true,
                                        Some(tr_logical(
                                            lang,
                                            "Retries rollback for this pending transaction after prerequisites return",
                                            "يعيد محاولة التراجع لهذه المعاملة المعلّقة بعد عودة المتطلبات",
                                        )),
                                        None,
                                    )
                                    .clicked()
                                    {
                                        do_retry_pending = Some(tx.tx_id);
                                    }
                                }
                                if let Some(reason) = sandbox.recovery_errors.get(&tx.tx_id) {
                                    rtl::label_colored(
                                        ui,
                                        lang,
                                        localized_bilingual_text(reason, lang),
                                        Palette::ACCENT_ROSE,
                                    );
                                }
                                let sel_set = sandbox
                                    .selected_restore_resources
                                    .entry(tx.tx_id)
                                    .or_default();
                                for (res_id, orig, desired) in &tx.changes {
                                    let mut checked = sel_set.contains(res_id);
                                    let orig_lbl = format_recovery_value(orig, lang);
                                    let desired_lbl = format_recovery_value(desired, lang);
                                    let display_name = if res_id == power_scheme::RESOURCE {
                                        tr_logical(lang, "Active Power Plan", "خطة الطاقة النشطة")
                                    } else if let Some(def) = state.catalog.get(res_id) {
                                        match lang {
                                            Language::English => def.name.en.as_str(),
                                            Language::Arabic => def.name.ar.as_str(),
                                        }
                                    } else {
                                        res_id.as_str()
                                    };
                                    ui.horizontal(|ui| {
                                        if ui
                                            .add_enabled(
                                                active,
                                                egui::Checkbox::new(
                                                    &mut checked,
                                                    rtl::rich(
                                                        lang,
                                                        &format!(
                                                            "{display_name} [{res_id}] ({orig_lbl} → {desired_lbl})"
                                                        ),
                                                    )
                                                    .color(Palette::TEXT_SECONDARY),
                                                ),
                                            )
                                            .changed()
                                        {
                                            if checked {
                                                sel_set.insert(res_id.clone());
                                            } else {
                                                sel_set.remove(res_id);
                                            }
                                            selection_changed = true;
                                        }
                                    });
                                }

                                let has_sel = !sel_set.is_empty();
                                if active
                                    && rtl::button_styled(
                                        ui,
                                        lang,
                                        ButtonVariant::Secondary,
                                        tr_logical(
                                            lang,
                                            "Restore Selected (Simulated)",
                                            "استعادة المحدد (محاكاة)",
                                        ),
                                        false,
                                        has_sel,
                                        None,
                                        None,
                                    )
                                    .clicked()
                                {
                                    do_restore_selected = Some(tx.tx_id);
                                }
                            });
                        });
                        ui.add_space(4.0);
                    }
                    if selection_changed {
                        sandbox.pending_all = None;
                    }
                }
            } else {
                rtl::label_colored(
                    ui,
                    lang,
                    tr_logical(
                        lang,
                        "Simulation sandbox is idle (zero temporary files created until you run an isolated simulation from Optimizer -> Dry Run & Review).",
                        "صندوق المحاكاة خامل حالياً (صفر ملفات مؤقتة حتى تشغّل محاكاة معزولة من المحسّن ← المعاينة الجافة والمراجعة).",
                    ),
                    Palette::TEXT_MUTED,
                );
            }

            if do_undo_last {
                if let Some(ref mut s) = state.sim_sandbox {
                    state.sim_error=s.undo_last().err();
                }
            }
            if do_restore_all {
                if let Some(ref mut s) = state.sim_sandbox {
                    state.sim_error=s.restore_all_emergency().err();
                }
            }
            if let Some(tx_id) = do_restore_selected {
                if let Some(ref mut s) = state.sim_sandbox {
                    state.sim_error = s.restore_selected(tx_id).err();
                }
            }
            if let Some(tx_id) = do_retry_pending {
                if let Some(ref mut s) = state.sim_sandbox {
                    state.sim_error = s.retry_pending_tx(tx_id).err();
                }
            }
            });
        });
    });
    } // end if adv_view

    ui.add_space(6.0);

    // 3. Collapsed Emergency Recovery & Safety Guide (kept out of default view)
    card_frame().show(ui, |ui| {
        rtl::card_scope(ui, lang, |ui| {
            egui::CollapsingHeader::new(rtl::rich(
                lang,
                tr_logical(
                    lang,
                    "Emergency Offline Recovery & Safety Guide",
                    "دليل الاسترداد الطارئ دون واجهة وإرشادات السلامة",
                ),
            ))
            .default_open(false)
            .show(ui, |ui| {
                for (en, ar) in [
                    (
                        "1. Emergency Recovery relies solely on the authenticated HMAC journal, head seal, and DPAPI-sealed key — it NEVER requires creating a new Windows System Restore point.",
                        "1. يعتمد الاسترداد الطارئ فقط على السجل الموقّع بـ HMAC وختم الرأس والمفتاح المحمي بـ DPAPI ولا يتطلب أبداً إنشاء نقطة استعادة جديدة.",
                    ),
                    (
                        "2. Standalone CLI recovery (pcdx-emergency-recovery.exe) can restore every applied optimization even if the main GUI cannot launch or in Windows Safe Mode.",
                        "2. تستطيع أداة الطوارئ المستقلة (pcdx-emergency-recovery.exe) استعادة كل تحسين تم تطبيقه حتى بدون الواجهة الرسومية أو في الوضع الآمن لويندوز.",
                    ),
                    (
                        "3. If authenticated recovery data exists, uninstall preserves C:\\ProgramData\\PCDetectiveX\\Recovery and a verified copy of pcdx-emergency-recovery.exe.",
                        "3. عند وجود سجل استرداد موثّق، تحفظ عملية الإزالة مجلد Recovery ونسخة مستقلة موثّقة من pcdx-emergency-recovery.exe.",
                    ),
                    (
                        "4. Shortcuts: Alt+1..Alt+7 switches Optimizer sub-tabs; F5 refreshes system state or Recovery status.",
                        "4. الاختصارات: Alt+1..Alt+7 للتبديل بين تبويبات المحسّن، وF5 لتحديث حالة النظام أو الاسترداد.",
                    ),
                ] {
                    rtl::small(ui, lang, tr_logical(lang, en, ar), Palette::TEXT_SECONDARY);
                }
            });
        });
    });
}

#[cfg(test)]
mod checking_state_tests {
    use super::*;

    fn collect_shapes_text(shapes: &[egui::epaint::ClippedShape]) -> String {
        fn walk(shape: &egui::Shape, out: &mut String) {
            match shape {
                egui::Shape::Text(t) => {
                    out.push_str(t.galley.text());
                    out.push('\n');
                }
                egui::Shape::Vec(items) => {
                    for item in items {
                        walk(item, out);
                    }
                }
                _ => {}
            }
        }
        let mut out = String::new();
        for clipped in shapes {
            walk(&clipped.shape, &mut out);
        }
        out
    }

    #[test]
    fn loading_state_renders_neutral_checking_never_off_or_not_checked_yet() {
        let dir = std::env::temp_dir().join(format!(
            "pcdx-checking-state-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let mut state = OptimizerUiState::new_with_data_dir(dir.clone());
        state.disable_auto_scan_for_test = true;
        let (_tx, rx) = crossbeam_channel::bounded(1);
        state.scan = None;
        state.pending_scan_rx = Some(rx);
        assert!(state.is_scanning());

        let ctx = egui::Context::default();
        for (group, lang) in [
            (OptimizerCategoryGroup::Gaming, Language::English),
            (OptimizerCategoryGroup::Gaming, Language::Arabic),
            (OptimizerCategoryGroup::CpuPower, Language::English),
        ] {
            state.group_filter = group;
            let raw = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1600.0, 1400.0),
                )),
                ..Default::default()
            };
            let full = ctx.run(raw, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    let host = OptimizerHostContext {
                        view_mode: UiViewMode::Simple,
                        apply_bar_pinned_externally: false,
                        ..Default::default()
                    };
                    render_optimizer_screen_with_context(ui, &mut state, lang, &host);
                });
            });
            let text = collect_shapes_text(&full.shapes);
            let lines: Vec<&str> = text.lines().map(str::trim).collect();
            assert!(
                !lines.contains(&"OFF"),
                "Checking state ({group:?}, {lang:?}) must never render OFF toggle labels: {text}"
            );
            assert!(
                !text.contains("Not checked yet"),
                "Checking state ({group:?}, {lang:?}) must never show amber Not checked yet: {text}"
            );
            if lang == Language::English {
                assert!(
                    text.contains("Checking…"),
                    "Checking state ({group:?}, EN) must show neutral Checking… pill: {text}"
                );
            }
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn tweak_count_stays_stable_during_background_rescan_after_initial_scan() {
        let dir = std::env::temp_dir().join(format!(
            "pcdx-rescan-count-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let mut state = OptimizerUiState::new_with_data_dir(dir.clone());
        state.disable_auto_scan_for_test = true;
        state.set_recovery_ready_for_test(true);

        // Seed a realistic host scan where some optional components/services are absent/unavailable.
        let mut scan = Scan::new();
        scan.insert(
            "os".into(),
            Observation {
                status: Status::Known,
                rows: vec![pcdx_optimizer::scan::Reading {
                    key: "26100".into(),
                    detail: "Windows 11".into(),
                    enabled: Some(true),
                }],
            },
        );
        scan.insert(
            "power".into(),
            Observation {
                status: Status::Known,
                rows: vec![pcdx_optimizer::scan::Reading {
                    key: "381b4222-f694-41f0-9685-ff5bb260df2e".into(),
                    detail: "Power Scheme GUID: 381b4222-f694-41f0-9685-ff5bb260df2e  (Balanced) *"
                        .into(),
                    enabled: Some(true),
                }],
            },
        );
        state.apply_scan_result(scan, "2026-12-13T00:00:00Z".into());

        let extract_count = |text: &str| -> usize {
            text.lines()
                .map(str::trim)
                .find_map(|line| {
                    let num = line.strip_suffix(" tweaks")?;
                    num.parse::<usize>().ok()
                })
                .unwrap_or_else(|| panic!("expected '<N> tweaks' header line in:\n{text}"))
        };

        let ctx = egui::Context::default();
        let host = OptimizerHostContext {
            view_mode: UiViewMode::Simple,
            apply_bar_pinned_externally: false,
            ..Default::default()
        };
        let render_once = |st: &mut OptimizerUiState| -> String {
            let raw = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1440.0, 960.0),
                )),
                ..Default::default()
            };
            let full = ctx.run(raw, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    render_optimizer_screen_with_context(ui, st, Language::English, &host);
                });
            });
            collect_shapes_text(&full.shapes)
        };

        // 1. Completed scan (idle)
        let idle_text = render_once(&mut state);
        let idle_count = extract_count(&idle_text);

        // 2. Subsequent background refresh in flight (simulates post-Prepare-Recovery / post-Apply Checking...)
        let (_tx, rx) = crossbeam_channel::bounded(1);
        state.pending_scan_rx = Some(rx);
        assert!(state.is_scanning());
        let rescan_text = render_once(&mut state);
        let rescan_count = extract_count(&rescan_text);

        assert_eq!(
            idle_count, rescan_count,
            "Visible tweak count must NOT jump during background refresh scan (was {idle_count}, jumped to {rescan_count})"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn simple_view_tweak_cards_replace_technical_jargon_while_advanced_view_preserves_it() {
        let dir = std::env::temp_dir().join(format!(
            "pcdx-jargon-check-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let mut state = OptimizerUiState::new_with_data_dir(dir.clone());
        state.disable_auto_scan_for_test = true;
        state.set_recovery_ready_for_test(true);

        let mut scan = Scan::new();
        scan.insert(
            "os".into(),
            Observation {
                status: Status::Known,
                rows: vec![pcdx_optimizer::scan::Reading {
                    key: "26100".into(),
                    detail: "Windows 11".into(),
                    enabled: Some(true),
                }],
            },
        );
        for (id, detail) in [
            (REG_POWER_THROTTLING_OFF_RESOURCE, "Absent"),
            (REG_WIN32_PRIORITY_RESOURCE, "DWord 38"),
            (GAMING_MMCSS_PRIORITY_RESOURCE, "DWord 2"),
            (GAMING_MMCSS_RESPONSIVENESS_RESOURCE, "DWord 20"),
        ] {
            let def = &state.catalog[id];
            scan.insert(
                id.into(),
                Observation {
                    status: Status::Known,
                    rows: vec![pcdx_optimizer::scan::Reading {
                        key: def.target.clone(),
                        detail: detail.into(),
                        enabled: None,
                    }],
                },
            );
        }
        state.apply_scan_result(scan, "2026-12-13T00:00:00Z".into());
        state.group_filter = OptimizerCategoryGroup::All;
        state.simple_category_filter = SimpleCategoryFilter::CpuPower;

        let ctx = egui::Context::default();
        let render_view = |st: &mut OptimizerUiState, view_mode: UiViewMode| -> String {
            let host = OptimizerHostContext {
                view_mode,
                apply_bar_pinned_externally: false,
                ..Default::default()
            };
            let raw = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1440.0, 2600.0),
                )),
                ..Default::default()
            };
            let full = ctx.run(raw, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    render_optimizer_screen_with_context(ui, st, Language::English, &host);
                });
            });
            collect_shapes_text(&full.shapes)
        };

        let simple_txt = render_view(&mut state, UiViewMode::Simple);
        assert!(
            simple_txt.contains("Background Power Throttling"),
            "Simple View must use plain title 'Background Power Throttling'"
        );
        assert!(
            simple_txt.contains("Game CPU Scheduling Priority"),
            "Simple View must use plain title 'Game CPU Scheduling Priority'"
        );
        assert!(
            simple_txt.contains("Responsive (38)") && simple_txt.contains("Steady Games (40)"),
            "Simple View must use plain priority option labels"
        );
        for jargon in [
            "EcoQoS",
            "Windows thread quantum length",
            "Short Var (38)",
            "Short Fix (40)",
            "Short Variable (38)",
            "MMCSS",
        ] {
            assert!(
                !simple_txt.contains(jargon),
                "Simple View CPU & Power cards must not leak developer jargon '{jargon}'"
            );
        }

        // Advanced View preserves exact technical labels
        state.group_filter = OptimizerCategoryGroup::CpuPower;
        let adv_txt = render_view(&mut state, UiViewMode::Advanced);
        assert!(
            adv_txt.contains("EcoQoS") || adv_txt.contains("Short Var (38)"),
            "Advanced View should preserve technical terminology for power users"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn recovery_probe_in_flight_preserves_verified_worker_boundary() {
        let dir = std::env::temp_dir().join(format!(
            "pcdx-recovery-flicker-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let mut state = OptimizerUiState::new_with_data_dir(dir.clone());
        state.disable_auto_scan_for_test = true;
        state.set_recovery_ready_for_test(true);
        assert!(state.is_worker_verified());
        assert!(state.can_mutate_tweaks_in_ui());

        // Simulating a re-probe in flight must not prematurely clear the verified boundary
        // (previously `set_worker_boundary(None)` caused a red-lock flicker).
        let (_tx, rx) = crossbeam_channel::bounded(1);
        state.pending_recovery_rx = Some(rx);
        assert!(
            state.is_worker_verified() && state.can_mutate_tweaks_in_ui(),
            "Recovery Gate must stay green/unlocked while an async re-probe is in flight"
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
