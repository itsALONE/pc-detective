//! Official `winget` Post-Format Essential Apps backend (100% official Microsoft Winget & Store
//! sources, zero hosted binaries, embedded real 48x48 PNG icons, strict exit-code & UAC-cancel
//! checking, post-action `winget list` verification, and async install/uninstall workers).

use crate::settings::Language;
use crossbeam_channel::{bounded, Receiver, Sender, TryRecvError};
use std::collections::{HashMap, HashSet};
use std::process::{Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Official Microsoft Store deep link for Windows App Installer (`winget`).
pub const MS_STORE_APP_INSTALLER_URI: &str = "ms-windows-store://pdp/?ProductId=9NBLGGH4NNS1";

/// Winget exit code when package is already installed and no newer update is applicable
/// (`APPINSTALLER_CLI_ERROR_UPDATE_NOT_APPLICABLE = 0x8A15002B`).
/// Still verified via post-action `winget list` before reporting `Installed`.
const WINGET_ALREADY_INSTALLED_NO_UPDATE: i32 = -1_978_335_189;

/// Known Windows / Winget / MSI exit codes indicating user cancellation (e.g., UAC declined).
const WIN32_ERROR_CANCELLED: i32 = 1223;
const MSI_ERROR_INSTALL_USEREXIT: i32 = 1602;
const HRESULT_ERROR_CANCELLED: i32 = -2_147_023_673; // 0x800704C7
const WINGET_CLI_ERROR_USER_CANCELLED: i32 = -1_978_335_217; // 0x8A15000F
const NTSTATUS_CONTROL_C_EXIT: i32 = -1_073_741_510; // 0xC000013A

/// Exit codes indicating the target package or its uninstaller executable was not found
/// (`CO_E_APPNOTFOUND = 0x800401F5`, `APPINSTALLER_CLI_ERROR_NO_APPLICATIONS_FOUND = 0x8A150014`).
pub const HRESULT_CO_E_APPNOTFOUND: i32 = -2_147_221_003; // 0x800401F5
pub const WINGET_CLI_ERROR_NO_APPLICATIONS_FOUND: i32 = -1_978_335_212; // 0x8A150014

/// Common Windows / WinINet / Winget network/offline error codes.
const HRESULT_WININET_NAME_NOT_RESOLVED: i32 = -2_147_012_889; // 0x80072EE7
const HRESULT_WININET_CANNOT_CONNECT: i32 = -2_147_012_867; // 0x80072EFD
const HRESULT_WININET_CONNECTION_ABORTED: i32 = -2_147_012_866; // 0x80072EFE
const HRESULT_WININET_TIMEOUT: i32 = -2_147_012_894; // 0x80072EE2
const WINGET_CLI_ERROR_NO_INTERNET: i32 = -1_978_335_227; // 0x8A150005

/// Maximum stdout/stderr bytes buffered per `winget` subprocess stream (remainder is drained & discarded
/// so the child can never deadlock on pipe full while host RAM stays strictly bounded).
const MAX_WINGET_PIPE_CAPTURE_BYTES: usize = 2 * 1024 * 1024;
const WINGET_VERSION_TIMEOUT: Duration = Duration::from_secs(20);
const WINGET_LIST_TIMEOUT: Duration = Duration::from_secs(45);
const WINGET_INSTALL_TIMEOUT: Duration = Duration::from_secs(300);
const WINGET_UNINSTALL_TIMEOUT: Duration = Duration::from_secs(180);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AppCategory {
    Browsers,
    GamingLaunchers,
    AiAndDev,
    SecurityAndDrivers,
    CommsAndMedia,
    EssentialUtilities,
    GamingRuntimes,
}

impl AppCategory {
    pub const ALL: [AppCategory; 7] = [
        AppCategory::Browsers,
        AppCategory::GamingLaunchers,
        AppCategory::AiAndDev,
        AppCategory::SecurityAndDrivers,
        AppCategory::CommsAndMedia,
        AppCategory::EssentialUtilities,
        AppCategory::GamingRuntimes,
    ];

    pub const fn label_logical(self, lang: Language) -> &'static str {
        match (self, lang) {
            (AppCategory::Browsers, Language::English) => "Browsers",
            (AppCategory::Browsers, Language::Arabic) => "المتصفحات",
            (AppCategory::GamingLaunchers, Language::English) => "Gaming Launchers",
            (AppCategory::GamingLaunchers, Language::Arabic) => "منصات الألعاب",
            (AppCategory::AiAndDev, Language::English) => "AI & Dev",
            (AppCategory::AiAndDev, Language::Arabic) => "الذكاء الاصطناعي والتطوير",
            (AppCategory::SecurityAndDrivers, Language::English) => "Security & Drivers",
            (AppCategory::SecurityAndDrivers, Language::Arabic) => "الحماية والتعريفات",
            (AppCategory::CommsAndMedia, Language::English) => "Comms & Media",
            (AppCategory::CommsAndMedia, Language::Arabic) => "التواصل والترفيه",
            (AppCategory::EssentialUtilities, Language::English) => "Essential Utilities",
            (AppCategory::EssentialUtilities, Language::Arabic) => "أدوات أساسية",
            (AppCategory::GamingRuntimes, Language::English) => "Gaming Runtimes",
            (AppCategory::GamingRuntimes, Language::Arabic) => "حزم تشغيل الألعاب",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppPreset {
    GamerPack,
    FreshFormat,
}

impl AppPreset {
    pub const fn label_logical(self, lang: Language) -> &'static str {
        match (self, lang) {
            (AppPreset::GamerPack, Language::English) => "Gamer Pack",
            (AppPreset::GamerPack, Language::Arabic) => "حزمة القيمر",
            (AppPreset::FreshFormat, Language::English) => "Fresh Format",
            (AppPreset::FreshFormat, Language::Arabic) => "بعد الفورمات",
        }
    }

    pub const fn winget_ids(self) -> &'static [&'static str] {
        match self {
            AppPreset::GamerPack => &[
                "Valve.Steam",
                "Discord.Discord",
                "OBSProject.OBSStudio",
                "XP8CLZL93F5Z4P", // NVIDIA App
                "Rem0o.FanControl",
                "REALiX.HWiNFO",
                "Guru3D.Afterburner",
                "File-New-Project.EarTrumpet",
                "Microsoft.VCRedist.2015+.x64",
                "Microsoft.VCRedist.2015+.x86",
                "Microsoft.DirectX",
            ],
            AppPreset::FreshFormat => &[
                "Brave.Brave",
                "Valve.Steam",
                "Discord.Discord",
                "Telegram.TelegramDesktop",
                "7zip.7zip",
                "voidtools.Everything",
                "AntibodySoftware.WizTree",
                "LocalSend.LocalSend",
                "SumatraPDF.SumatraPDF",
                "File-New-Project.EarTrumpet",
                "VideoLAN.VLC",
                "Notepad++.Notepad++",
                "REALiX.HWiNFO",
                "Bitwarden.Bitwarden",
                "Malwarebytes.Malwarebytes",
                "Microsoft.VCRedist.2015+.x64",
                "Microsoft.VCRedist.2015+.x86",
                "Microsoft.DirectX",
            ],
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct EssentialAppSpec {
    pub winget_id: &'static str,
    /// Optional explicit Winget source (e.g., `Some("msstore")` for official Store packages such
    /// as NVIDIA App and WhatsApp; `None` defaults to official `winget` community repository).
    pub winget_source: Option<&'static str>,
    pub name: &'static str,
    pub category: AppCategory,
    /// Embedded optimized 48x48 PNG icon bytes (decoded lazily into GPU texture).
    pub icon_png: &'static [u8],
    /// Fallback short monogram rendered only if PNG decoding ever fails.
    pub icon_badge: &'static str,
    /// Signature brand RGB accent color for subtle icon glow & fallback badge.
    pub brand_rgb: [u8; 3],
    pub desc_en: &'static str,
    pub desc_ar: &'static str,
    /// Optional exact case-insensitive display names reported in `winget list` when installed
    /// outside winget (e.g., ARP entries). Never uses fuzzy substrings that could match games.
    pub arp_exact_names: &'static [&'static str],
    /// Optional case-insensitive substrings matched ONLY against `ARP\...` or `MSIX\...` IDs.
    pub arp_id_markers: &'static [&'static str],
}

pub const ESSENTIAL_APPS: &[EssentialAppSpec] = &[
    // --- Browsers (3) ---
    EssentialAppSpec {
        winget_id: "Brave.Brave",
        winget_source: None,
        name: "Brave",
        category: AppCategory::Browsers,
        icon_png: include_bytes!("../../assets/app_icons/brave.png"),
        icon_badge: "B",
        brand_rgb: [251, 84, 43],
        desc_en: "Fast privacy-first browser with built-in ad & tracker blocking.",
        desc_ar: "متصفح سريع يركّز على الخصوصية مع حجب مدمج للإعلانات والتتبع.",
        arp_exact_names: &["brave", "brave browser"],
        arp_id_markers: &["bravesoftware brave-browser"],
    },
    EssentialAppSpec {
        winget_id: "Google.Chrome",
        winget_source: None,
        name: "Google Chrome",
        category: AppCategory::Browsers,
        icon_png: include_bytes!("../../assets/app_icons/chrome.png"),
        icon_badge: "C",
        brand_rgb: [66, 133, 244],
        desc_en: "Widely compatible web browser with Google account sync.",
        desc_ar: "المتصفح الأشهر والأوسع توافقاً مع مزامنة حساب Google.",
        arp_exact_names: &["google chrome"],
        arp_id_markers: &["\\google chrome"],
    },
    EssentialAppSpec {
        winget_id: "Mozilla.Firefox",
        winget_source: None,
        name: "Mozilla Firefox",
        category: AppCategory::Browsers,
        icon_png: include_bytes!("../../assets/app_icons/firefox.png"),
        icon_badge: "FF",
        brand_rgb: [255, 113, 57],
        desc_en: "Open-source browser focused on privacy and customization.",
        desc_ar: "متصفح مفتوح المصدر يركّز على الخصوصية وسهولة التخصيص.",
        arp_exact_names: &["mozilla firefox"],
        arp_id_markers: &["mozilla firefox"],
    },
    // --- Gaming Launchers (6) ---
    EssentialAppSpec {
        winget_id: "Valve.Steam",
        winget_source: None,
        name: "Steam",
        category: AppCategory::GamingLaunchers,
        icon_png: include_bytes!("../../assets/app_icons/steam.png"),
        icon_badge: "ST",
        brand_rgb: [42, 117, 179],
        desc_en: "Primary PC gaming storefront, library, and cloud saves.",
        desc_ar: "منصة ألعاب الحاسوب الرئيسية ومكتبة Steam والحفظ السحابي.",
        arp_exact_names: &["steam"],
        arp_id_markers: &["\\steam"],
    },
    EssentialAppSpec {
        winget_id: "EpicGames.EpicGamesLauncher",
        winget_source: None,
        name: "Epic Games Launcher",
        category: AppCategory::GamingLaunchers,
        icon_png: include_bytes!("../../assets/app_icons/epic.png"),
        icon_badge: "EG",
        brand_rgb: [71, 85, 105],
        desc_en: "Epic Games store, weekly free titles, and Unreal Engine.",
        desc_ar: "متجر Epic Games والألعاب المجانية الأسبوعية ومحرك Unreal.",
        arp_exact_names: &["epic games launcher"],
        arp_id_markers: &["epic games launcher"],
    },
    EssentialAppSpec {
        winget_id: "ElectronicArts.EADesktop",
        winget_source: None,
        name: "EA App",
        category: AppCategory::GamingLaunchers,
        icon_png: include_bytes!("../../assets/app_icons/ea.png"),
        icon_badge: "EA",
        brand_rgb: [239, 68, 68],
        desc_en: "Official desktop launcher for Electronic Arts PC games.",
        desc_ar: "المنصة الرسمية لتشغيل ألعاب Electronic Arts على الحاسوب.",
        arp_exact_names: &["ea app", "ea desktop"],
        arp_id_markers: &["ea desktop", "electronic arts\\ea desktop"],
    },
    EssentialAppSpec {
        winget_id: "Ubisoft.Connect",
        winget_source: None,
        name: "Ubisoft Connect",
        category: AppCategory::GamingLaunchers,
        icon_png: include_bytes!("../../assets/app_icons/ubisoft.png"),
        icon_badge: "UB",
        brand_rgb: [0, 112, 255],
        desc_en: "Official launcher and ecosystem for Ubisoft PC titles.",
        desc_ar: "المنصة الرسمية لألعاب Ubisoft وخدماتها على الحاسوب.",
        arp_exact_names: &["ubisoft connect", "ubisoft connect pc"],
        arp_id_markers: &["ubisoft connect", "uplay"],
    },
    EssentialAppSpec {
        winget_id: "Blizzard.BattleNet",
        winget_source: None,
        name: "Battle.net",
        category: AppCategory::GamingLaunchers,
        icon_png: include_bytes!("../../assets/app_icons/battlenet.png"),
        icon_badge: "BN",
        brand_rgb: [0, 174, 255],
        desc_en: "Official launcher for Blizzard and Activision PC games.",
        desc_ar: "المنصة الرسمية لألعاب Blizzard وActivision على الحاسوب.",
        arp_exact_names: &["battle.net"],
        arp_id_markers: &["\\battle.net"],
    },
    EssentialAppSpec {
        winget_id: "GOG.Galaxy",
        winget_source: None,
        name: "GOG Galaxy",
        category: AppCategory::GamingLaunchers,
        icon_png: include_bytes!("../../assets/app_icons/gog.png"),
        icon_badge: "GOG",
        brand_rgb: [134, 62, 232],
        desc_en: "DRM-free game client and unified cross-platform library.",
        desc_ar: "منصة ألعاب خالية من DRM ومجمّع موحد لمكتبات الألعاب.",
        arp_exact_names: &["gog galaxy"],
        arp_id_markers: &["gog galaxy"],
    },
    EssentialAppSpec {
        winget_id: "Playnite.Playnite",
        winget_source: None,
        name: "Playnite",
        category: AppCategory::GamingLaunchers,
        icon_png: include_bytes!("../../assets/app_icons/playnite.png"),
        icon_badge: "PL",
        brand_rgb: [249, 115, 22],
        desc_en: "Open-source unified library manager for all PC game storefronts.",
        desc_ar: "مدير مفتوح المصدر يجمع جميع مكتبات ألعابك ومنصاتك في مكان واحد.",
        arp_exact_names: &["playnite"],
        arp_id_markers: &["playnite"],
    },
    // --- AI & Dev (12) ---
    EssentialAppSpec {
        winget_id: "Anthropic.Claude",
        winget_source: None,
        name: "Claude",
        category: AppCategory::AiAndDev,
        icon_png: include_bytes!("../../assets/app_icons/claude.png"),
        icon_badge: "CL",
        brand_rgb: [217, 119, 87],
        desc_en: "Official Anthropic Claude Desktop AI assistant for Windows.",
        desc_ar: "تطبيق Claude الرسمي من Anthropic للذكاء الاصطناعي على سطح المكتب.",
        arp_exact_names: &["claude"],
        arp_id_markers: &["anthropic.claude", "\\claude"],
    },
    EssentialAppSpec {
        winget_id: "OpenAI.Codex",
        winget_source: None,
        name: "Codex",
        category: AppCategory::AiAndDev,
        icon_png: include_bytes!("../../assets/app_icons/codex.png"),
        icon_badge: ">_",
        brand_rgb: [16, 163, 127],
        desc_en: "Official OpenAI Codex CLI agent for terminal-native coding.",
        desc_ar: "أداة OpenAI Codex الرسمية للبرمجة والذكاء الاصطناعي من سطر الأوامر.",
        arp_exact_names: &["codex cli", "openai codex", "codex primary runtime"],
        arp_id_markers: &["openai.codex"],
    },
    EssentialAppSpec {
        winget_id: "Google.Antigravity",
        winget_source: None,
        name: "Antigravity",
        category: AppCategory::AiAndDev,
        icon_png: include_bytes!("../../assets/app_icons/antigravity.png"),
        icon_badge: "AG",
        brand_rgb: [99, 102, 241],
        desc_en: "Official Google Antigravity agentic development workspace.",
        desc_ar: "بيئة التطوير الذكية الرسمية Google Antigravity.",
        arp_exact_names: &["antigravity"],
        arp_id_markers: &["google.antigravity"],
    },
    EssentialAppSpec {
        winget_id: "Microsoft.VisualStudioCode",
        winget_source: None,
        name: "Visual Studio Code",
        category: AppCategory::AiAndDev,
        icon_png: include_bytes!("../../assets/app_icons/vscode.png"),
        icon_badge: "VS",
        brand_rgb: [0, 122, 204],
        desc_en: "Lightweight, extensible source code editor by Microsoft.",
        desc_ar: "محرر الشيفرة البرمجية الأشهر والأكثر مرونة من Microsoft.",
        arp_exact_names: &["microsoft visual studio code", "visual studio code"],
        arp_id_markers: &["visual studio code"],
    },
    EssentialAppSpec {
        winget_id: "Git.Git",
        winget_source: None,
        name: "Git",
        category: AppCategory::AiAndDev,
        icon_png: include_bytes!("../../assets/app_icons/git.png"),
        icon_badge: "Git",
        brand_rgb: [240, 80, 50],
        desc_en: "Distributed version control system with Git Bash for Windows.",
        desc_ar: "نظام إدارة الإصدارات الأساسي للمطورين مع Git Bash لويندوز.",
        arp_exact_names: &["git"],
        arp_id_markers: &["\\git_is1"],
    },
    EssentialAppSpec {
        winget_id: "Notion.Notion",
        winget_source: None,
        name: "Notion",
        category: AppCategory::AiAndDev,
        icon_png: include_bytes!("../../assets/app_icons/notion.png"),
        icon_badge: "N",
        brand_rgb: [148, 163, 184],
        desc_en: "All-in-one notes, docs, wikis, and project workspace.",
        desc_ar: "مساحة عمل متكاملة للملاحظات والمستندات وتنظيم المهام والمشاريع.",
        arp_exact_names: &["notion"],
        arp_id_markers: &["\\notion"],
    },
    EssentialAppSpec {
        winget_id: "Anysphere.Cursor",
        winget_source: None,
        name: "Cursor",
        category: AppCategory::AiAndDev,
        icon_png: include_bytes!("../../assets/app_icons/cursor.png"),
        icon_badge: "CR",
        brand_rgb: [226, 232, 240],
        desc_en: "AI-native code editor built for fast multi-file engineering.",
        desc_ar: "محرر برمجي ذكي مدعوم بالذكاء الاصطناعي لكتابة وتعديل الشيفرات بسرعة.",
        arp_exact_names: &["cursor", "cursor (user)"],
        arp_id_markers: &["anysphere.cursor", "\\cursor"],
    },
    EssentialAppSpec {
        winget_id: "Python.Python.3.13",
        winget_source: None,
        name: "Python 3",
        category: AppCategory::AiAndDev,
        icon_png: include_bytes!("../../assets/app_icons/python.png"),
        icon_badge: "Py",
        brand_rgb: [55, 118, 171],
        desc_en: "Official Python 3 programming language, pip, and standard runtime.",
        desc_ar: "لغة البرمجة الرسمية Python 3 مع مدير الحزم pip وبيئة التشغيل.",
        arp_exact_names: &["python 3"],
        arp_id_markers: &["python.python.3."],
    },
    EssentialAppSpec {
        winget_id: "OpenJS.NodeJS.LTS",
        winget_source: None,
        name: "Node.js LTS",
        category: AppCategory::AiAndDev,
        icon_png: include_bytes!("../../assets/app_icons/nodejs.png"),
        icon_badge: "JS",
        brand_rgb: [83, 158, 67],
        desc_en: "Long-Term Support JavaScript runtime and npm package ecosystem.",
        desc_ar: "بيئة تشغيل JavaScript الرسمية (إصدار LTS المستقر) مع مدير الحزم npm.",
        arp_exact_names: &["node.js"],
        arp_id_markers: &["openjs.nodejs"],
    },
    EssentialAppSpec {
        winget_id: "Microsoft.WindowsTerminal",
        winget_source: None,
        name: "Windows Terminal",
        category: AppCategory::AiAndDev,
        icon_png: include_bytes!("../../assets/app_icons/windowsterminal.png"),
        icon_badge: ">_",
        brand_rgb: [100, 116, 139],
        desc_en: "Modern GPU-accelerated tabbed terminal for PowerShell, CMD & WSL.",
        desc_ar: "طرفية حديثة بتبويبات متعددة لتشغيل PowerShell وCMD وWSL بسلاسة.",
        arp_exact_names: &["windows terminal"],
        arp_id_markers: &["microsoft.windowsterminal"],
    },
    EssentialAppSpec {
        winget_id: "Microsoft.PowerShell",
        winget_source: None,
        name: "PowerShell 7",
        category: AppCategory::AiAndDev,
        icon_png: include_bytes!("../../assets/app_icons/powershell.png"),
        icon_badge: "PS",
        brand_rgb: [56, 189, 248],
        desc_en: "Modern cross-platform PowerShell 7 shell and scripting engine.",
        desc_ar: "إصدار PowerShell 7 الحديث للأتمتة وإدارة النظام والسكربتات.",
        arp_exact_names: &["powershell 7", "powershell"],
        arp_id_markers: &["microsoft.powershell"],
    },
    EssentialAppSpec {
        winget_id: "Obsidian.Obsidian",
        winget_source: None,
        name: "Obsidian",
        category: AppCategory::AiAndDev,
        icon_png: include_bytes!("../../assets/app_icons/obsidian.png"),
        icon_badge: "OB",
        brand_rgb: [139, 92, 246],
        desc_en: "Private, local-first Markdown knowledge base and note-taking app.",
        desc_ar: "تطبيق ملاحظات وقاعدة معرفة محلية وخاصة بصيغة Markdown.",
        arp_exact_names: &["obsidian"],
        arp_id_markers: &["obsidian.obsidian", "\\obsidian"],
    },
    // --- Security & Drivers (8) ---
    EssentialAppSpec {
        winget_id: "Malwarebytes.Malwarebytes",
        winget_source: None,
        name: "Malwarebytes",
        category: AppCategory::SecurityAndDrivers,
        icon_png: include_bytes!("../../assets/app_icons/malwarebytes.png"),
        icon_badge: "MB",
        brand_rgb: [29, 78, 216],
        desc_en: "Trusted on-demand malware, adware, and PUP scanner.",
        desc_ar: "أداة موثوقة لفحص وإزالة البرمجيات الخبيثة والإعلانية عند الطلب.",
        arp_exact_names: &["malwarebytes", "malwarebytes anti-malware"],
        arp_id_markers: &["malwarebytes"],
    },
    EssentialAppSpec {
        winget_id: "Bitwarden.Bitwarden",
        winget_source: None,
        name: "Bitwarden",
        category: AppCategory::SecurityAndDrivers,
        icon_png: include_bytes!("../../assets/app_icons/bitwarden.png"),
        icon_badge: "BW",
        brand_rgb: [23, 93, 220],
        desc_en: "Open-source encrypted password manager with cross-device sync.",
        desc_ar: "مدير كلمات مرور مفتوح المصدر ومشفّر مع مزامنة آمنة عبر الأجهزة.",
        arp_exact_names: &["bitwarden"],
        arp_id_markers: &["\\bitwarden"],
    },
    EssentialAppSpec {
        winget_id: "Cloudflare.Warp",
        winget_source: None,
        name: "Cloudflare WARP",
        category: AppCategory::SecurityAndDrivers,
        icon_png: include_bytes!("../../assets/app_icons/warp.png"),
        icon_badge: "1.1",
        brand_rgb: [243, 128, 32],
        desc_en: "Fast encrypted 1.1.1.1 DNS and low-latency WARP tunnel client.",
        desc_ar: "تطبيق Cloudflare WARP لتسريع وتشفير اتصال 1.1.1.1 DNS بأمان.",
        arp_exact_names: &["cloudflare warp", "cloudflare one client"],
        arp_id_markers: &["cloudflare warp", "cloudflare.warp"],
    },
    EssentialAppSpec {
        winget_id: "XP8CLZL93F5Z4P",
        winget_source: Some("msstore"),
        name: "NVIDIA App",
        category: AppCategory::SecurityAndDrivers,
        icon_png: include_bytes!("../../assets/app_icons/nvidia.png"),
        icon_badge: "NV",
        brand_rgb: [118, 185, 0],
        desc_en: "Official NVIDIA GPU companion for Game Ready drivers & DLSS.",
        desc_ar: "تطبيق NVIDIA الرسمي لتحديث تعريفات GeForce وإدارة DLSS والـ Overlay.",
        arp_exact_names: &["nvidia app"],
        arp_id_markers: &["nvidia app", "nvidia.nvidiaapp", "_display.nvapp"],
    },
    EssentialAppSpec {
        winget_id: "Logitech.GHUB",
        winget_source: None,
        name: "Logitech G HUB",
        category: AppCategory::SecurityAndDrivers,
        icon_png: include_bytes!("../../assets/app_icons/logitech.png"),
        icon_badge: "G",
        brand_rgb: [0, 184, 252],
        desc_en: "Official software for Logitech G mice, keyboards, and headsets.",
        desc_ar: "البرنامج الرسمي لضبط ماوس وكيبورد وسماعات Logitech G وتحديثها.",
        arp_exact_names: &["logitech g hub"],
        arp_id_markers: &["logitech g hub", "lghub"],
    },
    EssentialAppSpec {
        winget_id: "Rem0o.FanControl",
        winget_source: None,
        name: "FanControl",
        category: AppCategory::SecurityAndDrivers,
        icon_png: include_bytes!("../../assets/app_icons/fancontrol.png"),
        icon_badge: "FC",
        brand_rgb: [226, 232, 240],
        desc_en: "Highly customizable, low-overhead GPU and case fan speed controller.",
        desc_ar: "أداة دقيقة وخفيفة لتخصيص منحنيات مراوح الكيس وكرت الشاشة.",
        arp_exact_names: &["fancontrol", "fan control"],
        arp_id_markers: &["rem0o.fancontrol", "\\fancontrol"],
    },
    EssentialAppSpec {
        winget_id: "SteelSeries.GG",
        winget_source: None,
        name: "SteelSeries GG",
        category: AppCategory::SecurityAndDrivers,
        icon_png: include_bytes!("../../assets/app_icons/steelseries.png"),
        icon_badge: "SS",
        brand_rgb: [255, 82, 0],
        desc_en: "Official SteelSeries Sonar EQ, Moments clips, and gear driver suite.",
        desc_ar: "برنامج SteelSeries الرسمي لضبط صوت Sonar والطرفيات وتسجيل اللقطات.",
        arp_exact_names: &["steelseries gg"],
        arp_id_markers: &["steelseries gg", "steelseries.gg"],
    },
    EssentialAppSpec {
        winget_id: "RazerInc.RazerInstaller.Synapse4",
        winget_source: None,
        name: "Razer Synapse 4",
        category: AppCategory::SecurityAndDrivers,
        icon_png: include_bytes!("../../assets/app_icons/razer.png"),
        icon_badge: "RZ",
        brand_rgb: [68, 214, 44],
        desc_en: "Official Razer hardware configuration, DPI profiles, and Chroma RGB.",
        desc_ar: "البرنامج الرسمي لضبط أجهزة Razer وملفات الحساسية وإضاءة Chroma.",
        arp_exact_names: &["razer synapse", "razer synapse 4", "razer synapse 3"],
        arp_id_markers: &["razer synapse", "razerinc.razerinstaller.synapse"],
    },
    // --- Comms & Media (11) ---
    EssentialAppSpec {
        winget_id: "Discord.Discord",
        winget_source: None,
        name: "Discord",
        category: AppCategory::CommsAndMedia,
        icon_png: include_bytes!("../../assets/app_icons/discord.png"),
        icon_badge: "DC",
        brand_rgb: [88, 101, 242],
        desc_en: "Voice, video, and community chat built for gamers.",
        desc_ar: "محادثات صوتية وفيديو ومجتمعات مصممة للاعبين.",
        arp_exact_names: &["discord"],
        arp_id_markers: &["\\discord"],
    },
    EssentialAppSpec {
        winget_id: "OBSProject.OBSStudio",
        winget_source: None,
        name: "OBS Studio",
        category: AppCategory::CommsAndMedia,
        icon_png: include_bytes!("../../assets/app_icons/obs.png"),
        icon_badge: "OBS",
        brand_rgb: [51, 65, 85],
        desc_en: "Free open-source screen recording and live streaming studio.",
        desc_ar: "برنامج مجاني ومفتوح المصدر لتسجيل الشاشة والبث المباشر.",
        arp_exact_names: &["obs studio"],
        arp_id_markers: &["obs studio"],
    },
    EssentialAppSpec {
        winget_id: "Spotify.Spotify",
        winget_source: None,
        name: "Spotify",
        category: AppCategory::CommsAndMedia,
        icon_png: include_bytes!("../../assets/app_icons/spotify.png"),
        icon_badge: "SP",
        brand_rgb: [29, 185, 84],
        desc_en: "Music and podcast streaming client for desktop.",
        desc_ar: "الاستماع للموسيقى والبودكاست بسهولة أثناء العمل واللعب.",
        arp_exact_names: &["spotify", "spotify music"],
        arp_id_markers: &["\\spotify", "spotifyab.spotifymusic"],
    },
    EssentialAppSpec {
        winget_id: "Stremio.Stremio",
        winget_source: None,
        name: "Stremio",
        category: AppCategory::CommsAndMedia,
        icon_png: include_bytes!("../../assets/app_icons/stremio.png"),
        icon_badge: "SM",
        brand_rgb: [123, 91, 245],
        desc_en: "Modern media center for organizing and streaming video libraries.",
        desc_ar: "مركز وسائط حديث لتنظيم ومشاهدة المكتبات والعروض بسهولة.",
        arp_exact_names: &["stremio", "stremio shell"],
        arp_id_markers: &["stremio"],
    },
    EssentialAppSpec {
        winget_id: "Telegram.TelegramDesktop",
        winget_source: None,
        name: "Telegram Desktop",
        category: AppCategory::CommsAndMedia,
        icon_png: include_bytes!("../../assets/app_icons/telegram.png"),
        icon_badge: "TG",
        brand_rgb: [38, 165, 228],
        desc_en: "Fast, lightweight cloud messaging client for Windows.",
        desc_ar: "تطبيق تيليجرام الرسمي السريع والخفيف للمراسلة ومشاركة الملفات.",
        arp_exact_names: &["telegram desktop"],
        arp_id_markers: &["telegram desktop"],
    },
    EssentialAppSpec {
        winget_id: "9NKSQGP7F2NH",
        winget_source: Some("msstore"),
        name: "WhatsApp",
        category: AppCategory::CommsAndMedia,
        icon_png: include_bytes!("../../assets/app_icons/whatsapp.png"),
        icon_badge: "WA",
        brand_rgb: [37, 211, 102],
        desc_en: "Official native WhatsApp desktop app from Microsoft Store.",
        desc_ar: "تطبيق WhatsApp الرسمي الأصلي لسطح المكتب من متجر Microsoft.",
        arp_exact_names: &["whatsapp", "whatsapp desktop"],
        arp_id_markers: &["5319275a.whatsappdesktop", "\\whatsapp"],
    },
    EssentialAppSpec {
        winget_id: "Audacity.Audacity",
        winget_source: None,
        name: "Audacity",
        category: AppCategory::CommsAndMedia,
        icon_png: include_bytes!("../../assets/app_icons/audacity.png"),
        icon_badge: "AU",
        brand_rgb: [236, 72, 153],
        desc_en: "Free open-source multi-track audio recorder and waveform editor.",
        desc_ar: "برنامج مجاني ومفتوح المصدر لتسجيل الصوت وتحرير المسارات الصوتية.",
        arp_exact_names: &["audacity"],
        arp_id_markers: &["audacity"],
    },
    EssentialAppSpec {
        winget_id: "HandBrake.HandBrake",
        winget_source: None,
        name: "HandBrake",
        category: AppCategory::CommsAndMedia,
        icon_png: include_bytes!("../../assets/app_icons/handbrake.png"),
        icon_badge: "HB",
        brand_rgb: [245, 158, 11],
        desc_en: "Open-source hardware-accelerated video transcoder and compressor.",
        desc_ar: "أداة مفتوحة المصدر لضغط وتحويل الفيديوهات بسرعة عالية بتسريع العتاد.",
        arp_exact_names: &["handbrake"],
        arp_id_markers: &["handbrake"],
    },
    EssentialAppSpec {
        winget_id: "Daum.PotPlayer",
        winget_source: None,
        name: "PotPlayer",
        category: AppCategory::CommsAndMedia,
        icon_png: include_bytes!("../../assets/app_icons/potplayer.png"),
        icon_badge: "PP",
        brand_rgb: [250, 204, 21],
        desc_en: "Fast, lightweight hardware-accelerated media player with deep codecs.",
        desc_ar: "مشغّل فيديو سريع وخفيف بتسريع عتادي ودعم شامل للترجمات والصيغ.",
        arp_exact_names: &[
            "potplayer",
            "potplayer-64 bit",
            "potplayer-32 bit",
            "daum potplayer",
        ],
        arp_id_markers: &["potplayer"],
    },
    EssentialAppSpec {
        winget_id: "MedalB.V.Medal",
        winget_source: None,
        name: "Medal",
        category: AppCategory::CommsAndMedia,
        icon_png: include_bytes!("../../assets/app_icons/medal.png"),
        icon_badge: "MD",
        brand_rgb: [251, 191, 36],
        desc_en: "Instant gameplay clipping, editing, and highlight sharing for PC.",
        desc_ar: "تسجيل وقص ومشاركة لقطات الألعاب بسرعة عالية وبضغطة زر.",
        arp_exact_names: &["medal", "medal.tv"],
        arp_id_markers: &["medalb.v.medal", "\\medal"],
    },
    EssentialAppSpec {
        winget_id: "Streamlabs.Streamlabs",
        winget_source: None,
        name: "Streamlabs Desktop",
        category: AppCategory::CommsAndMedia,
        icon_png: include_bytes!("../../assets/app_icons/streamlabs.png"),
        icon_badge: "SL",
        brand_rgb: [128, 245, 210],
        desc_en: "All-in-one live streaming studio with integrated alerts and overlays.",
        desc_ar: "استوديو بث مباشر متكامل مع تنبيهات وتراكبات جاهزة لصنّاع المحتوى.",
        arp_exact_names: &["streamlabs desktop", "streamlabs obs"],
        arp_id_markers: &["streamlabs desktop", "streamlabs.streamlabs"],
    },
    // --- Essential Utilities (21) ---
    EssentialAppSpec {
        winget_id: "File-New-Project.EarTrumpet",
        winget_source: None,
        name: "EarTrumpet",
        category: AppCategory::EssentialUtilities,
        icon_png: include_bytes!("../../assets/app_icons/eartrumpet.png"),
        icon_badge: "ET",
        brand_rgb: [14, 165, 233],
        desc_en: "Modern per-app Windows volume mixer right in your system tray.",
        desc_ar: "خلاط صوت عصري للتحكم بمستوى صوت كل تطبيق مباشرة من شريط النظام.",
        arp_exact_names: &["eartrumpet"],
        arp_id_markers: &["eartrumpet"],
    },
    EssentialAppSpec {
        winget_id: "AntibodySoftware.WizTree",
        winget_source: None,
        name: "WizTree",
        category: AppCategory::EssentialUtilities,
        icon_png: include_bytes!("../../assets/app_icons/wiztree.png"),
        icon_badge: "WT",
        brand_rgb: [245, 158, 11],
        desc_en: "Ultra-fast NTFS disk space analyzer to find huge files instantly.",
        desc_ar: "محلّل مساحة أقراص فائق السرعة لمعرفة الملفات والمجلدات الأكبر حجماً فوراً.",
        arp_exact_names: &["wiztree"],
        arp_id_markers: &["wiztree"],
    },
    EssentialAppSpec {
        winget_id: "CrystalDewWorld.CrystalDiskInfo",
        winget_source: None,
        name: "CrystalDiskInfo",
        category: AppCategory::EssentialUtilities,
        icon_png: include_bytes!("../../assets/app_icons/crystaldiskinfo.png"),
        icon_badge: "CD",
        brand_rgb: [56, 189, 248],
        desc_en: "Detailed SSD/NVMe & HDD SMART health and temperature monitor.",
        desc_ar: "مراقبة تفصيلية لصحة وحرارة أقراص SSD/NVMe وقراءات SMART.",
        arp_exact_names: &["crystaldiskinfo"],
        arp_id_markers: &["crystaldiskinfo"],
    },
    EssentialAppSpec {
        winget_id: "Rufus.Rufus",
        winget_source: None,
        name: "Rufus",
        category: AppCategory::EssentialUtilities,
        icon_png: include_bytes!("../../assets/app_icons/rufus.png"),
        icon_badge: "RF",
        brand_rgb: [100, 116, 139],
        desc_en: "Fast, reliable utility to create bootable Windows USB drives.",
        desc_ar: "الأداة الأسرع والأوثق لحرق نسخ Windows وإنشاء فلاشات إقلاع USB.",
        arp_exact_names: &["rufus"],
        arp_id_markers: &["\\rufus"],
    },
    EssentialAppSpec {
        winget_id: "7zip.7zip",
        winget_source: None,
        name: "7-Zip",
        category: AppCategory::EssentialUtilities,
        icon_png: include_bytes!("../../assets/app_icons/7zip.png"),
        icon_badge: "7z",
        brand_rgb: [71, 85, 105],
        desc_en: "Lightweight open-source archive extractor for ZIP, RAR, and 7z.",
        desc_ar: "أداة خفيفة ومجانية لضغط وفك ضغط ملفات ZIP وRAR و7z.",
        arp_exact_names: &["7-zip"],
        arp_id_markers: &["\\7-zip"],
    },
    EssentialAppSpec {
        winget_id: "RARLab.WinRAR",
        winget_source: None,
        name: "WinRAR",
        category: AppCategory::EssentialUtilities,
        icon_png: include_bytes!("../../assets/app_icons/winrar.png"),
        icon_badge: "RAR",
        brand_rgb: [147, 51, 234],
        desc_en: "Classic Windows archiver with native RAR & ZIP compression.",
        desc_ar: "برنامج ضغط وفك ضغط ملفات RAR وZIP الشهير على Windows.",
        arp_exact_names: &["winrar"],
        arp_id_markers: &["winrar archiver"],
    },
    EssentialAppSpec {
        winget_id: "RevoUninstaller.RevoUninstaller",
        winget_source: None,
        name: "Revo Uninstaller",
        category: AppCategory::EssentialUtilities,
        icon_png: include_bytes!("../../assets/app_icons/revo.png"),
        icon_badge: "RV",
        brand_rgb: [225, 29, 72],
        desc_en: "Deep app uninstaller that cleans leftover files & registry keys.",
        desc_ar: "إزالة عميقة للبرامج مع تنظيف الملفات وبقايا السجل بالكامل.",
        arp_exact_names: &["revo uninstaller", "revo uninstaller pro"],
        arp_id_markers: &["revo uninstaller"],
    },
    EssentialAppSpec {
        winget_id: "voidtools.Everything",
        winget_source: None,
        name: "Everything",
        category: AppCategory::EssentialUtilities,
        icon_png: include_bytes!("../../assets/app_icons/everything.png"),
        icon_badge: "EV",
        brand_rgb: [245, 158, 11],
        desc_en: "Instant NTFS file & folder search across all drives in milliseconds.",
        desc_ar: "بحث فوري خارق السرعة عن أي ملف أو مجلد في جميع الأقراص.",
        arp_exact_names: &["everything"],
        arp_id_markers: &["\\everything"],
    },
    EssentialAppSpec {
        winget_id: "ShareX.ShareX",
        winget_source: None,
        name: "ShareX",
        category: AppCategory::EssentialUtilities,
        icon_png: include_bytes!("../../assets/app_icons/sharex.png"),
        icon_badge: "SX",
        brand_rgb: [6, 182, 212],
        desc_en: "Open-source screen capture, GIF recorder, and annotation toolkit.",
        desc_ar: "أداة مفتوحة المصدر لالتقاط الشاشة وتسجيل المقاطع وتحرير الصور.",
        arp_exact_names: &["sharex"],
        arp_id_markers: &["sharex"],
    },
    EssentialAppSpec {
        winget_id: "qBittorrent.qBittorrent",
        winget_source: None,
        name: "qBittorrent",
        category: AppCategory::EssentialUtilities,
        icon_png: include_bytes!("../../assets/app_icons/qbittorrent.png"),
        icon_badge: "qB",
        brand_rgb: [47, 103, 186],
        desc_en: "Clean, ad-free open-source BitTorrent download client.",
        desc_ar: "عميل تورنت مفتوح المصدر نظيف وخفيف وخالٍ تماماً من الإعلانات.",
        arp_exact_names: &["qbittorrent"],
        arp_id_markers: &["qbittorrent"],
    },
    EssentialAppSpec {
        winget_id: "VideoLAN.VLC",
        winget_source: None,
        name: "VLC",
        category: AppCategory::EssentialUtilities,
        icon_png: include_bytes!("../../assets/app_icons/vlc.png"),
        icon_badge: "VLC",
        brand_rgb: [249, 115, 22],
        desc_en: "Universal media player supporting virtually every audio & video format.",
        desc_ar: "مشغّل وسائط شامل يدعم جميع صيغ الفيديو والصوت تقريباً.",
        arp_exact_names: &["vlc media player"],
        arp_id_markers: &["\\vlc media player"],
    },
    EssentialAppSpec {
        winget_id: "Notepad++.Notepad++",
        winget_source: None,
        name: "Notepad++",
        category: AppCategory::EssentialUtilities,
        icon_png: include_bytes!("../../assets/app_icons/notepadpp.png"),
        icon_badge: "N++",
        brand_rgb: [101, 163, 13],
        desc_en: "Fast, lightweight text and source code editor for Windows.",
        desc_ar: "محرر نصوص وأكواد خفيف وسريع جداً لنظام Windows.",
        arp_exact_names: &["notepad++", "notepad++ (64-bit x64)"],
        arp_id_markers: &["\\notepad++"],
    },
    EssentialAppSpec {
        winget_id: "REALiX.HWiNFO",
        winget_source: None,
        name: "HWiNFO",
        category: AppCategory::EssentialUtilities,
        icon_png: include_bytes!("../../assets/app_icons/hwinfo.png"),
        icon_badge: "HW",
        brand_rgb: [2, 132, 199],
        desc_en: "Deep hardware telemetry & Shared Memory CPU temp companion.",
        desc_ar: "قراءة متقدمة لمستشعرات العتاد ودرجات حرارة المعالج عبر الذاكرة المشتركة.",
        arp_exact_names: &["hwinfo64", "hwinfo32", "hwinfo", "hwinfo 64", "hwinfo 32"],
        arp_id_markers: &["hwinfo64", "hwinfo32"],
    },
    EssentialAppSpec {
        winget_id: "Guru3D.Afterburner",
        winget_source: None,
        name: "MSI Afterburner",
        category: AppCategory::EssentialUtilities,
        icon_png: include_bytes!("../../assets/app_icons/afterburner.png"),
        icon_badge: "MSI",
        brand_rgb: [220, 38, 38],
        desc_en: "GPU monitoring, custom fan curves, and on-screen OSD overlay.",
        desc_ar: "مراقبة كرت الشاشة والتحكم بمنحنى المراوح وشاشة العرض داخل الألعاب.",
        arp_exact_names: &["msi afterburner"],
        arp_id_markers: &["afterburner"],
    },
    EssentialAppSpec {
        winget_id: "CPUID.CPU-Z",
        winget_source: None,
        name: "CPU-Z",
        category: AppCategory::EssentialUtilities,
        icon_png: include_bytes!("../../assets/app_icons/cpuz.png"),
        icon_badge: "CPU",
        brand_rgb: [124, 58, 237],
        desc_en: "Detailed processor, motherboard, BIOS, and RAM timing inspection.",
        desc_ar: "عرض تفصيلي لمواصفات المعالج واللوحة الأم والـ BIOS وتواقيت الذاكرة.",
        arp_exact_names: &["cpuid cpu-z", "cpu-z"],
        arp_id_markers: &["cpuid cpu-z"],
    },
    EssentialAppSpec {
        winget_id: "TechPowerUp.GPU-Z",
        winget_source: None,
        name: "GPU-Z",
        category: AppCategory::EssentialUtilities,
        icon_png: include_bytes!("../../assets/app_icons/gpuz.png"),
        icon_badge: "GPU",
        brand_rgb: [14, 165, 233],
        desc_en: "Graphics card specs, PCIe link info, VBIOS, and GPU sensors.",
        desc_ar: "عرض مواصفات البطاقة الرسومية وربط PCIe ومستشعراتها بدقة.",
        arp_exact_names: &["techpowerup gpu-z", "gpu-z"],
        arp_id_markers: &["gpu-z"],
    },
    EssentialAppSpec {
        winget_id: "Microsoft.PowerToys",
        winget_source: None,
        name: "Microsoft PowerToys",
        category: AppCategory::EssentialUtilities,
        icon_png: include_bytes!("../../assets/app_icons/powertoys.png"),
        icon_badge: "PT",
        brand_rgb: [37, 99, 235],
        desc_en: "Official Windows productivity suite (FancyZones, Color Picker, Run).",
        desc_ar: "حزمة أدوات الإنتاجية الرسمية من Microsoft لنظام Windows.",
        arp_exact_names: &["powertoys (preview)", "microsoft powertoys", "powertoys"],
        arp_id_markers: &["powertoys"],
    },
    EssentialAppSpec {
        winget_id: "LocalSend.LocalSend",
        winget_source: None,
        name: "LocalSend",
        category: AppCategory::EssentialUtilities,
        icon_png: include_bytes!("../../assets/app_icons/localsend.png"),
        icon_badge: "LS",
        brand_rgb: [20, 184, 166],
        desc_en: "Open-source AirDrop-style local Wi-Fi file sharing across all devices.",
        desc_ar: "مشاركة ملفات سريعة ومفتوحة المصدر عبر الشبكة المحلية بدون إنترنت.",
        arp_exact_names: &["localsend"],
        arp_id_markers: &["localsend"],
    },
    EssentialAppSpec {
        winget_id: "DuongDieuPhap.ImageGlass",
        winget_source: None,
        name: "ImageGlass",
        category: AppCategory::EssentialUtilities,
        icon_png: include_bytes!("../../assets/app_icons/imageglass.png"),
        icon_badge: "IG",
        brand_rgb: [14, 165, 233],
        desc_en: "Fast, modern open-source image viewer supporting 80+ formats.",
        desc_ar: "عارض صور عصري وسريع ومفتوح المصدر يدعم أكثر من 80 صيغة.",
        arp_exact_names: &["imageglass"],
        arp_id_markers: &["imageglass"],
    },
    EssentialAppSpec {
        winget_id: "SumatraPDF.SumatraPDF",
        winget_source: None,
        name: "SumatraPDF",
        category: AppCategory::EssentialUtilities,
        icon_png: include_bytes!("../../assets/app_icons/sumatrapdf.png"),
        icon_badge: "PDF",
        brand_rgb: [250, 204, 21],
        desc_en: "Instant-launch, ultra-lightweight PDF, ePub, and comic reader.",
        desc_ar: "قارئ ملفات PDF وكتب إلكترونية فائق الخفة والسرعة بدون إعلانات.",
        arp_exact_names: &["sumatrapdf"],
        arp_id_markers: &["sumatrapdf"],
    },
    EssentialAppSpec {
        winget_id: "BleachBit.BleachBit",
        winget_source: None,
        name: "BleachBit",
        category: AppCategory::EssentialUtilities,
        icon_png: include_bytes!("../../assets/app_icons/bleachbit.png"),
        icon_badge: "BB",
        brand_rgb: [234, 179, 8],
        desc_en: "Open-source cache and privacy cleaner with zero telemetry or bloat.",
        desc_ar: "أداة مفتوحة المصدر لتنظيف الملفات المؤقتة والخصوصية بدون أي إعلانات.",
        arp_exact_names: &["bleachbit"],
        arp_id_markers: &["bleachbit"],
    },
    // --- Gaming Runtimes (3) ---
    EssentialAppSpec {
        winget_id: "Microsoft.VCRedist.2015+.x64",
        winget_source: None,
        name: "Visual C++ 2015–2022 x64",
        category: AppCategory::GamingRuntimes,
        icon_png: include_bytes!("../../assets/app_icons/vcredist64.png"),
        icon_badge: "C++",
        brand_rgb: [109, 40, 217],
        desc_en: "Required 64-bit C++ runtime libraries for modern PC games & apps.",
        desc_ar: "مكتبات تشغيل C++ الأساسية (64-bit) المطلوبة لمعظم الألعاب والبرامج.",
        arp_exact_names: &[],
        arp_id_markers: &["vcredist.2015+.x64"],
    },
    EssentialAppSpec {
        winget_id: "Microsoft.VCRedist.2015+.x86",
        winget_source: None,
        name: "Visual C++ 2015–2022 x86",
        category: AppCategory::GamingRuntimes,
        icon_png: include_bytes!("../../assets/app_icons/vcredist86.png"),
        icon_badge: "C++",
        brand_rgb: [91, 33, 182],
        desc_en: "Required 32-bit C++ runtime libraries for launchers & classic games.",
        desc_ar: "مكتبات تشغيل C++ الأساسية (32-bit) المطلوبة للمنصات والألعاب الكلاسيكية.",
        arp_exact_names: &[],
        arp_id_markers: &["vcredist.2015+.x86"],
    },
    EssentialAppSpec {
        winget_id: "Microsoft.DirectX",
        winget_source: None,
        name: "DirectX End-User Runtime",
        category: AppCategory::GamingRuntimes,
        icon_png: include_bytes!("../../assets/app_icons/directx.png"),
        icon_badge: "DX",
        brand_rgb: [22, 163, 74],
        desc_en: "Legacy DirectX 9/10/11 runtime libraries required by older titles.",
        desc_ar: "حزمة DirectX الكلاسيكية المطلوبة لتشغيل العديد من الألعاب القديمة والحديثة.",
        arp_exact_names: &["directx end-user runtime"],
        arp_id_markers: &["microsoft.directx"],
    },
];

pub fn find_app_spec(winget_id: &str) -> Option<&'static EssentialAppSpec> {
    ESSENTIAL_APPS
        .iter()
        .find(|spec| spec.winget_id.eq_ignore_ascii_case(winget_id))
}

/// Decodes an embedded PNG slice into `(rgba8_bytes, width, height)` cleanly via `png`.
pub fn decode_embedded_png_rgba(png_bytes: &[u8]) -> Option<(Vec<u8>, usize, usize)> {
    let mut decoder = png::Decoder::new(std::io::Cursor::new(png_bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().ok()?;
    let buf_size = reader.output_buffer_size()?;
    let mut buf = vec![0u8; buf_size];
    let info = reader.next_frame(&mut buf).ok()?;
    let data = &buf[..info.buffer_size()];
    let w = info.width as usize;
    let h = info.height as usize;
    if w == 0 || h == 0 {
        return None;
    }
    let rgba = match info.color_type {
        png::ColorType::Rgba => data.to_vec(),
        png::ColorType::Rgb => {
            let mut out = Vec::with_capacity(w * h * 4);
            for chunk in data.chunks_exact(3) {
                out.extend_from_slice(&[chunk[0], chunk[1], chunk[2], 255]);
            }
            out
        }
        png::ColorType::GrayscaleAlpha => {
            let mut out = Vec::with_capacity(w * h * 4);
            for chunk in data.chunks_exact(2) {
                out.extend_from_slice(&[chunk[0], chunk[0], chunk[0], chunk[1]]);
            }
            out
        }
        png::ColorType::Grayscale => {
            let mut out = Vec::with_capacity(w * h * 4);
            for &g in data {
                out.extend_from_slice(&[g, g, g, 255]);
            }
            out
        }
        png::ColorType::Indexed => return None,
    };
    if rgba.len() == w * h * 4 {
        Some((rgba, w, h))
    } else {
        None
    }
}

/// Validates that `winget_id` belongs to the curated official `ESSENTIAL_APPS` catalog and builds
/// exact non-interactive `winget install` arguments (prevents arbitrary package or flag injection).
pub fn build_winget_install_args(winget_id: &str) -> Option<Vec<String>> {
    let spec = find_app_spec(winget_id)?;
    let mut args = vec![
        "install".to_owned(),
        "--id".to_owned(),
        spec.winget_id.to_owned(),
        "-e".to_owned(),
    ];
    if let Some(src) = spec.winget_source {
        args.push("--source".to_owned());
        args.push(src.to_owned());
    }
    args.extend([
        "--silent".to_owned(),
        "--accept-package-agreements".to_owned(),
        "--accept-source-agreements".to_owned(),
        "--disable-interactivity".to_owned(),
    ]);
    Some(args)
}

/// Validates that `winget_id` belongs to the curated official `ESSENTIAL_APPS` catalog and builds
/// exact non-interactive `winget uninstall` arguments.
pub fn build_winget_uninstall_args(winget_id: &str) -> Option<Vec<String>> {
    let spec = find_app_spec(winget_id)?;
    let mut args = vec![
        "uninstall".to_owned(),
        "--id".to_owned(),
        spec.winget_id.to_owned(),
        "-e".to_owned(),
    ];
    if let Some(src) = spec.winget_source {
        args.push("--source".to_owned());
        args.push(src.to_owned());
    }
    args.extend([
        "--silent".to_owned(),
        "--accept-source-agreements".to_owned(),
        "--disable-interactivity".to_owned(),
    ]);
    Some(args)
}

/// Builds safe exact-name fallback `winget uninstall --name "<Exact DisplayName>"` arguments for
/// apps installed via an official standalone installer (e.g., `NVIDIA App 11.0.9.585`,
/// `Stremio version 5.0.29`) whose ARP entry is not mapped to the `msstore`/`winget` ID.
/// Strictly verifies that `winget_id` is in `ESSENTIAL_APPS` and that `exact_display_name`
/// matches that exact spec (rejecting arbitrary names or control characters).
pub fn build_winget_uninstall_by_name_args(
    winget_id: &str,
    exact_display_name: &str,
) -> Option<Vec<String>> {
    let spec = find_app_spec(winget_id)?;
    let trimmed = exact_display_name.trim();
    if trimmed.is_empty()
        || trimmed.len() > 200
        || trimmed.chars().any(|c| c.is_control())
        || !display_name_matches_spec(trimmed, spec)
    {
        return None;
    }
    Some(vec![
        "uninstall".to_owned(),
        "--name".to_owned(),
        trimmed.to_owned(),
        "-e".to_owned(),
        "--silent".to_owned(),
        "--accept-source-agreements".to_owned(),
        "--disable-interactivity".to_owned(),
    ])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WingetAvailability {
    Unchecked,
    Checking,
    Available {
        version: String,
    },
    Missing {
        reason_en: String,
        reason_ar: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppInstallStatus {
    Idle,
    Pending,
    Installing,
    Deleting,
    Installed,
    Uninstalled,
    Failed {
        reason_en: String,
        reason_ar: String,
    },
    Cancelled,
}

#[derive(Debug, Clone)]
pub enum ScanWorkerMessage {
    Completed {
        availability: WingetAvailability,
        installed_ids: HashSet<String>,
        installed_display_names: HashMap<String, String>,
        scan_error: Option<(String, String)>,
    },
}

#[derive(Debug, Clone)]
pub enum QueueWorkerMessage {
    ItemStatus {
        winget_id: String,
        status: AppInstallStatus,
        verified_installed_ids: Option<HashSet<String>>,
        verified_display_names: Option<HashMap<String, String>>,
    },
    Finished {
        installed_count: usize,
        failed_count: usize,
        cancelled_count: usize,
        cancelled: bool,
    },
}

#[derive(Debug, Clone)]
pub enum UninstallWorkerMessage {
    Completed {
        winget_id: String,
        status: AppInstallStatus,
        verified_installed_ids: Option<HashSet<String>>,
        verified_display_names: Option<HashMap<String, String>>,
        stale_cleared: bool,
    },
}

/// A read-only snapshot of a single Windows Uninstall Registry entry (`HKLM` / `WOW6432Node` / `HKCU`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegistryUninstallEntry {
    pub subkey_name: String,
    pub display_name: String,
    pub publisher: String,
    pub install_location: String,
    pub display_icon: String,
    pub uninstall_string: String,
    pub quiet_uninstall_string: String,
    pub system_component: bool,
}

/// Combined result of hybrid installed-app detection (`winget list` + Windows Uninstall Registry
/// with ghost/orphaned ARP filtering).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HybridDetectionResult {
    pub installed_ids: HashSet<String>,
    /// Verified exact Windows `DisplayName` per installed catalog `winget_id` (used for safe
    /// `--name "<Exact DisplayName>"` fallback when uninstalling standalone/non-winget installs).
    pub display_names: HashMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UninstallAttempt {
    Uninstalled,
    NotFound {
        reason_en: String,
        reason_ar: String,
    },
    Cancelled,
    Failed {
        reason_en: String,
        reason_ar: String,
    },
}

#[derive(Debug, Clone)]
struct WingetRowMatch {
    display_name: String,
    is_msix_or_store: bool,
}

fn normalize_display_name_for_match(raw: &str) -> String {
    raw.chars()
        .filter(|&c| c != '®' && c != '™')
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

/// Strict version-aware DisplayName matcher:
/// Matches `exact` OR `prefix` followed by a safe version/architecture/edition token
/// (e.g., `"NVIDIA App 11.0.9.585"`, `"Stremio version 5.0.29"`, `"Mozilla Firefox (x64 en-US)"`,
/// `"Revo Uninstaller 2.7.2"`, `"WizTree v4.23"`), while strictly rejecting unrelated products
/// such as `"NVIDIA App driver settings"`, `"Everything Toolbar"`, `"Git LFS"`, or `"Notion Calendar"`.
pub fn matches_versioned_display_name(display_name: &str, prefix: &str) -> bool {
    let name_low = normalize_display_name_for_match(display_name);
    let prefix_low = normalize_display_name_for_match(prefix);
    if name_low.is_empty() || prefix_low.is_empty() {
        return false;
    }
    if name_low == prefix_low {
        return true;
    }
    let Some(rest) = name_low.strip_prefix(&prefix_low) else {
        return false;
    };
    let Some(after_space) = rest.strip_prefix(' ') else {
        return false;
    };
    if after_space.is_empty() {
        return false;
    }
    let first_byte = after_space.as_bytes()[0];
    if first_byte.is_ascii_digit() || first_byte == b'(' {
        return true;
    }
    if after_space.starts_with("version ")
        || after_space.starts_with("x64")
        || after_space.starts_with("x86")
        || after_space.starts_with("64-bit")
        || after_space.starts_with("32-bit")
    {
        return true;
    }
    if let Some(after_v) = after_space.strip_prefix('v') {
        if after_v
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_digit())
        {
            return true;
        }
    }
    false
}

/// Returns `true` when `display_name` strictly matches `spec` (handles VC++ Redistributables and
/// versioned official installer names without fuzzy substring false positives).
pub fn display_name_matches_spec(display_name: &str, spec: &EssentialAppSpec) -> bool {
    let name_low = normalize_display_name_for_match(display_name);
    if name_low.is_empty() {
        return false;
    }

    if spec.winget_id == "Microsoft.VCRedist.2015+.x64" {
        return name_low.contains("visual c++")
            && (name_low.contains("2015-2022")
                || name_low.contains("2015–2022")
                || name_low.contains("v14"))
            && name_low.contains("x64")
            && name_low.contains("redistributable")
            && !name_low.contains("debug");
    }
    if spec.winget_id == "Microsoft.VCRedist.2015+.x86" {
        return name_low.contains("visual c++")
            && (name_low.contains("2015-2022")
                || name_low.contains("2015–2022")
                || name_low.contains("v14"))
            && name_low.contains("x86")
            && name_low.contains("redistributable")
            && !name_low.contains("debug");
    }
    if spec.winget_id == "Microsoft.DirectX" && name_low.contains("windows sdk") {
        return false;
    }
    if spec.winget_id == "Valve.Steam" {
        return name_low == "steam";
    }
    if spec.winget_id == "Python.Python.3.13" {
        if !name_low.starts_with("python 3.") {
            return false;
        }
        let excluded_sub = [
            "launcher",
            "pip",
            "development",
            "executables",
            "core interpreter",
            "standard library",
            "tcl/tk",
            "documentation",
            "test suite",
            "add to path",
            "bootstrap",
            "utility",
            "symbols",
            "debug",
        ];
        return !excluded_sub.iter().any(|tok| name_low.contains(tok));
    }
    if spec.winget_id == "Microsoft.PowerShell" {
        if name_low.contains("windows powershell") || name_low.contains("preview") {
            return false;
        }
        return name_low == "powershell"
            || name_low.starts_with("powershell 7")
            || matches_versioned_display_name(&name_low, "powershell");
    }
    if spec.winget_id == "Microsoft.WindowsTerminal" && name_low.contains("preview") {
        return false;
    }
    if spec.winget_id == "HandBrake.HandBrake" && name_low.contains("cli") {
        return false;
    }
    if spec.winget_id == "LocalSend.LocalSend" && name_low.contains("cli") {
        return false;
    }

    spec.arp_exact_names
        .iter()
        .any(|&prefix| matches_versioned_display_name(&name_low, prefix))
}

fn arp_id_matches_spec(id_or_key_low: &str, spec: &EssentialAppSpec) -> bool {
    if id_or_key_low.is_empty() {
        return false;
    }
    if id_or_key_low.contains("steam app ") && spec.winget_id == "Valve.Steam" {
        return false;
    }
    if spec.winget_id == "RARLab.WinRAR" && id_or_key_low.contains("winrar.shellextension") {
        return false;
    }
    if spec.winget_id == "HandBrake.HandBrake" && id_or_key_low.contains("handbrake.cli") {
        return false;
    }
    if spec.winget_id == "LocalSend.LocalSend" && id_or_key_low.contains("localsend.cli") {
        return false;
    }
    if spec.winget_id == "Microsoft.PowerShell" && id_or_key_low.contains("preview") {
        return false;
    }
    if spec.winget_id == "Microsoft.WindowsTerminal" && id_or_key_low.contains("preview") {
        return false;
    }
    if spec.winget_id == "XP8CLZL93F5Z4P" {
        // Match NVIDIA App official ARP key `{GUID}_Display.NvApp` strictly (never sub-components
        // like `_Display.NvApp.NvCPL`, `_Display.NvApp.NvBackend`, or `_Display.NvApp.MessageBus`).
        if id_or_key_low.ends_with("_display.nvapp") {
            return true;
        }
        return id_or_key_low.contains("nvidia.nvidiaapp")
            || id_or_key_low.ends_with("\\nvidia app");
    }
    if spec.winget_id == "Valve.Steam" {
        return id_or_key_low == "steam" || id_or_key_low.ends_with("\\steam");
    }
    spec.arp_id_markers.iter().any(|&marker| {
        if let Some(bare) = marker.strip_prefix('\\') {
            id_or_key_low == bare || id_or_key_low.ends_with(marker)
        } else {
            id_or_key_low.contains(marker)
        }
    })
}

fn is_windows_system_binary(path_str: &str) -> bool {
    let low = path_str.replace('/', "\\").to_ascii_lowercase();
    if low.contains("\\windows\\system32\\") || low.contains("\\windows\\syswow64\\") {
        return true;
    }
    let file_name = low.rsplit('\\').next().unwrap_or(&low);
    matches!(
        file_name,
        "msiexec.exe"
            | "rundll32.exe"
            | "cmd.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "shell32.dll"
            | "imageres.dll"
            | "regsvr32.exe"
    )
}

fn looks_like_drive_path(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
}

/// Extracts an explicit filesystem path from a Windows `DisplayIcon` / `UninstallString` /
/// `QuietUninstallString` value (handling quotes, `,0` icon indices, and unquoted spaces before
/// arguments like `C:\Users\...\Discord\Update.exe --uninstall`).
pub fn extract_app_path_from_command(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = if let Some(after_open) = trimmed.strip_prefix('"') {
        after_open.split('"').next().unwrap_or("").trim()
    } else {
        // Strip trailing icon resource index (e.g. `,0` or `,-101`) first.
        let before_comma = trimmed.split(',').next().unwrap_or(trimmed).trim();
        let low = before_comma.to_ascii_lowercase();
        let mut found_end = None;
        for ext in [".exe", ".dll", ".ico", ".msi", ".bat", ".cmd"] {
            if let Some(pos) = low.find(ext) {
                let end = pos + ext.len();
                let next_ok = end == before_comma.len()
                    || matches!(
                        before_comma.as_bytes()[end],
                        b' ' | b'\t' | b'"' | b',' | b'/'
                    );
                if next_ok {
                    found_end = Some(end);
                    break;
                }
            }
        }
        if let Some(end) = found_end {
            before_comma[..end].trim()
        } else {
            before_comma
        }
    };
    let clean = candidate
        .split(',')
        .next()
        .unwrap_or(candidate)
        .trim()
        .trim_matches('"');
    if !looks_like_drive_path(clean) || is_windows_system_binary(clean) {
        return None;
    }
    Some(clean.to_owned())
}

/// Collects non-system application filesystem paths referenced by an Uninstall Registry entry.
pub fn extract_registry_entry_app_paths(entry: &RegistryUninstallEntry) -> Vec<String> {
    let mut paths = Vec::new();
    let loc = entry
        .install_location
        .trim()
        .trim_matches('"')
        .trim_end_matches(['\\', '/']);
    if looks_like_drive_path(loc) && !is_windows_system_binary(loc) {
        paths.push(loc.to_owned());
    }
    for raw in [
        &entry.display_icon,
        &entry.quiet_uninstall_string,
        &entry.uninstall_string,
    ] {
        if let Some(p) = extract_app_path_from_command(raw) {
            if !paths
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(&p))
            {
                paths.push(p);
            }
        }
    }
    paths
}

/// Returns `true` if a Windows Uninstall Registry entry represents a live installed app, and
/// `false` when it is an orphaned ghost registry entry (specifies explicit app install/exe paths
/// on disk, yet NONE of them exist anymore — e.g., leftover `Mozilla Firefox` HKCU key after
/// deleting `C:\Program Files\Mozilla Firefox`).
pub fn is_registry_entry_live<F>(entry: &RegistryUninstallEntry, mut path_exists: F) -> bool
where
    F: FnMut(&str) -> bool,
{
    if entry.system_component
        || entry.display_name.trim().is_empty()
        || (entry.uninstall_string.trim().is_empty()
            && entry.quiet_uninstall_string.trim().is_empty())
    {
        return false;
    }
    let app_paths = extract_registry_entry_app_paths(entry);
    if app_paths.is_empty() {
        // MSI-only entries with no InstallLocation/DisplayIcon are treated as live.
        return true;
    }
    app_paths.iter().any(|p| path_exists(p))
}

/// Matches a single Uninstall Registry entry to its curated `EssentialAppSpec` (if any).
pub fn match_registry_entry_to_spec(
    entry: &RegistryUninstallEntry,
) -> Option<&'static EssentialAppSpec> {
    if entry.system_component || entry.display_name.trim().is_empty() {
        return None;
    }
    let key_low = entry.subkey_name.trim().to_ascii_lowercase();
    for spec in ESSENTIAL_APPS {
        if display_name_matches_spec(&entry.display_name, spec) {
            return Some(spec);
        }
        if arp_id_matches_spec(&key_low, spec) {
            // Extra guard: avoid matching NVIDIA sub-entries if DisplayName is clearly unrelated.
            if spec.winget_id == "XP8CLZL93F5Z4P"
                && !key_low.ends_with("_display.nvapp")
                && !display_name_matches_spec(&entry.display_name, spec)
            {
                continue;
            }
            return Some(spec);
        }
    }
    None
}

/// Parses `winget list` tabular output into detailed per-app matches (recording DisplayName and
/// whether the package came from `MSIX\` / `msstore`).
fn parse_winget_list_detailed(raw_output: &str) -> HashMap<String, WingetRowMatch> {
    let mut matches: HashMap<String, WingetRowMatch> = HashMap::new();
    let mut header_seen = false;
    let mut id_col_char: Option<usize> = None;

    for raw_line in raw_output.lines() {
        let line = raw_line.rsplit('\r').next().unwrap_or(raw_line).trim_end();
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if !header_seen {
            if trimmed.len() >= 20 && trimmed.chars().all(|c| c == '-' || c == ' ') {
                header_seen = true;
                continue;
            }
            if let Some(pos) = find_id_column_offset(line) {
                id_col_char = Some(pos);
            }
            continue;
        }

        if trimmed.ends_with("available.") || trimmed.starts_with("The following") {
            continue;
        }

        let (display_name, pkg_id) = extract_name_and_id_from_row(line, id_col_char);
        let id_low = pkg_id.to_ascii_lowercase();
        let is_arp_or_msix = id_low.starts_with("arp\\") || id_low.starts_with("msix\\");
        let is_msix_or_store = id_low.starts_with("msix\\")
            || line
                .split_whitespace()
                .last()
                .is_some_and(|tok| tok.eq_ignore_ascii_case("msstore"));

        for spec in ESSENTIAL_APPS {
            if spec.winget_id == "RARLab.WinRAR" && id_low.contains("winrar.shellextension") {
                continue;
            }
            let spec_id_low = spec.winget_id.to_ascii_lowercase();
            let exact_id = id_low == spec_id_low;
            let truncated_id = id_low.ends_with('…') && {
                let prefix = id_low.trim_end_matches('…');
                prefix.len() >= 12 && spec_id_low.starts_with(prefix)
            };
            let matched = exact_id
                || truncated_id
                || display_name_matches_spec(&display_name, spec)
                || (is_arp_or_msix && arp_id_matches_spec(&id_low, spec));

            if matched {
                let entry =
                    matches
                        .entry(spec.winget_id.to_owned())
                        .or_insert_with(|| WingetRowMatch {
                            display_name: display_name.clone(),
                            is_msix_or_store,
                        });
                if is_msix_or_store {
                    entry.is_msix_or_store = true;
                }
                if entry.display_name.is_empty() && !display_name.is_empty() {
                    entry.display_name = display_name.clone();
                }
            }
        }
    }

    matches
}

/// Parses `winget list` tabular output cleanly into the set of curated `ESSENTIAL_APPS` winget IDs
/// that are already installed on this machine.
pub fn parse_winget_list_output(raw_output: &str) -> HashSet<String> {
    parse_winget_list_detailed(raw_output).into_keys().collect()
}

/// Hybrid installed-app combiner (pure & unit-testable):
/// Merges `winget list` output with Windows Uninstall Registry entries, automatically:
/// 1. Detecting standalone official installers (e.g., `NVIDIA App 11.0.9.585`, `Stremio version 5.0.29`)
///    present in `HKLM` / `WOW6432Node` / `HKCU` Uninstall keys.
/// 2. Eliminating orphaned ghost ARP false positives (e.g., a leftover `Mozilla Firefox` HKCU key
///    whose `InstallLocation` and `UninstallString` executables no longer exist on disk) even when
///    `winget list` still echoes that ghost key!
pub fn combine_winget_and_registry_detection<F>(
    winget_list_output: Option<&str>,
    registry_entries: &[RegistryUninstallEntry],
    mut path_exists: F,
) -> HybridDetectionResult
where
    F: FnMut(&str) -> bool,
{
    let mut live_reg_matches: HashMap<String, String> = HashMap::new();
    let mut matched_reg_ids: HashSet<String> = HashSet::new();

    for entry in registry_entries {
        if let Some(spec) = match_registry_entry_to_spec(entry) {
            matched_reg_ids.insert(spec.winget_id.to_owned());
            if is_registry_entry_live(entry, &mut path_exists) {
                live_reg_matches
                    .entry(spec.winget_id.to_owned())
                    .or_insert_with(|| entry.display_name.trim().to_owned());
            }
        }
    }

    // Any app whose ONLY matching Uninstall Registry entries are dead ghosts (all explicit disk
    // paths missing) must NOT be falsely resurrected by `winget list` echoing that same ghost key.
    let ghost_only_ids: HashSet<String> = matched_reg_ids
        .into_iter()
        .filter(|id| !live_reg_matches.contains_key(id))
        .collect();

    let mut installed_ids: HashSet<String> = live_reg_matches.keys().cloned().collect();
    let mut display_names: HashMap<String, String> = live_reg_matches;

    if let Some(raw_winget) = winget_list_output {
        for (winget_id, row) in parse_winget_list_detailed(raw_winget) {
            if installed_ids.contains(&winget_id) {
                continue;
            }
            if ghost_only_ids.contains(&winget_id) && !row.is_msix_or_store {
                continue;
            }
            installed_ids.insert(winget_id.clone());
            if !row.display_name.is_empty() {
                display_names.insert(winget_id, row.display_name);
            }
        }
    }

    HybridDetectionResult {
        installed_ids,
        display_names,
    }
}

/// Fast, strictly read-only scan of Windows Uninstall Registry hives (`HKLM`, `HKLM\WOW6432Node`,
/// and `HKCU`). Never mutates any registry key or file.
#[cfg(target_os = "windows")]
pub fn scan_windows_uninstall_registry() -> Vec<RegistryUninstallEntry> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
        HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
    };

    fn read_reg_string(hkey: HKEY, name: &str) -> Option<String> {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut kind = REG_VALUE_TYPE(0);
        let mut size: u32 = 0;
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(wide.as_ptr()),
                None,
                Some(&mut kind),
                None,
                Some(&mut size),
            )
        };
        if status.is_err() || (kind != REG_SZ && kind != REG_EXPAND_SZ) || size == 0 || size > 8192
        {
            return None;
        }
        let mut buf = vec![0u16; (size as usize).div_ceil(2)];
        let status2 = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(wide.as_ptr()),
                None,
                Some(&mut kind),
                Some(buf.as_mut_ptr() as *mut u8),
                Some(&mut size),
            )
        };
        if status2.is_err() {
            return None;
        }
        let nul = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(String::from_utf16_lossy(&buf[..nul]).trim().to_owned())
    }

    fn read_reg_dword(hkey: HKEY, name: &str) -> Option<u32> {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut kind = REG_VALUE_TYPE(0);
        let mut val: u32 = 0;
        let mut size: u32 = std::mem::size_of::<u32>() as u32;
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(wide.as_ptr()),
                None,
                Some(&mut kind),
                Some(&mut val as *mut u32 as *mut u8),
                Some(&mut size),
            )
        };
        if status.is_ok() && kind == REG_DWORD {
            Some(val)
        } else {
            None
        }
    }

    let roots = [
        (
            HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        ),
        (
            HKEY_LOCAL_MACHINE,
            "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        ),
        (
            HKEY_CURRENT_USER,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        ),
    ];

    let mut entries = Vec::new();
    for (root, subkey) in roots {
        let sub_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
        let mut h_uninst = HKEY::default();
        if unsafe { RegOpenKeyExW(root, PCWSTR(sub_w.as_ptr()), 0, KEY_READ, &mut h_uninst) }
            .is_err()
        {
            continue;
        }

        let mut idx: u32 = 0;
        while idx < 4096 {
            let mut name_buf = [0u16; 260];
            let mut name_len = name_buf.len() as u32;
            let enum_res = unsafe {
                RegEnumKeyExW(
                    h_uninst,
                    idx,
                    windows::core::PWSTR(name_buf.as_mut_ptr()),
                    &mut name_len,
                    None,
                    windows::core::PWSTR::null(),
                    None,
                    None,
                )
            };
            idx += 1;
            if enum_res.is_err() {
                break;
            }
            let subkey_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let mut h_child = HKEY::default();
            if unsafe {
                RegOpenKeyExW(
                    h_uninst,
                    PCWSTR(name_buf.as_ptr()),
                    0,
                    KEY_READ,
                    &mut h_child,
                )
            }
            .is_ok()
            {
                let display_name = read_reg_string(h_child, "DisplayName").unwrap_or_default();
                if !display_name.is_empty() {
                    let system_component = read_reg_dword(h_child, "SystemComponent") == Some(1);
                    entries.push(RegistryUninstallEntry {
                        subkey_name,
                        display_name,
                        publisher: read_reg_string(h_child, "Publisher").unwrap_or_default(),
                        install_location: read_reg_string(h_child, "InstallLocation")
                            .unwrap_or_default(),
                        display_icon: read_reg_string(h_child, "DisplayIcon").unwrap_or_default(),
                        uninstall_string: read_reg_string(h_child, "UninstallString")
                            .unwrap_or_default(),
                        quiet_uninstall_string: read_reg_string(h_child, "QuietUninstallString")
                            .unwrap_or_default(),
                        system_component,
                    });
                }
                let _ = unsafe { RegCloseKey(h_child) };
            }
        }
        let _ = unsafe { RegCloseKey(h_uninst) };
    }

    entries
}

#[cfg(not(target_os = "windows"))]
pub fn scan_windows_uninstall_registry() -> Vec<RegistryUninstallEntry> {
    Vec::new()
}

/// Returns the character-column start index of the 2nd (`Id`) column on a `winget list` header
/// row across English (`Id`), German/French/Japanese/Chinese (`ID`), Arabic (`المعرف`),
/// Russian (`ИД`), Turkish (`Kimlik`), and any other localized Windows UI language.
fn find_id_column_offset(header_line: &str) -> Option<usize> {
    let spans = split_multi_space_columns_with_char_offsets(header_line);
    if spans.len() >= 2 {
        let (col1_char, col1_text) = spans[1];
        let low = col1_text.to_lowercase();
        let known_id_header = matches!(
            low.as_str(),
            "id" | "المعرف"
                | "معرف"
                | "معرّف"
                | "ид"
                | "kimlik"
                | "identifiant"
                | "identificador"
                | "識別子"
                | "标识符"
                | "아이디"
        );
        if col1_char >= 6 && (known_id_header || spans.len() >= 3) {
            return Some(col1_char);
        }
    }
    None
}

fn looks_like_winget_or_arp_id(tok: &str) -> bool {
    let t = tok.trim();
    if t.len() < 4 {
        return false;
    }
    let low = t.to_ascii_lowercase();
    if low.starts_with("arp\\") || low.starts_with("msix\\") {
        return true;
    }
    // Microsoft Store 12-char alphanumeric IDs (e.g., XP8CLZL93F5Z4P, 9NBLGGH4NNS1)
    if t.len() == 12
        && t.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        && (t.starts_with("XP") || t.starts_with('9'))
    {
        return true;
    }
    // Official Winget dotted package ID (Publisher.Package), requiring at least one ASCII letter
    // so numeric versions like `14.40.33810.0` are never mistaken for package IDs.
    if let Some((left, right)) = t.split_once('.') {
        !left.is_empty()
            && !right.is_empty()
            && !t.ends_with('.')
            && t.bytes().any(|b| b.is_ascii_alphabetic())
            && t.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+') || b >= 0x80
            })
    } else {
        false
    }
}

fn looks_like_numeric_version(tok: &str) -> bool {
    let t = tok.trim();
    !t.is_empty()
        && t.bytes().any(|b| b.is_ascii_digit())
        && t.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_' | b'<' | b'>' | b' '))
}

fn extract_name_and_id_from_row(line: &str, id_col_char: Option<usize>) -> (String, String) {
    let cols = split_multi_space_columns(line);
    if cols.len() >= 2 {
        // Guard against long app names separated from the package ID by only a single space
        // (e.g., `Microsoft Visual C++ 2015-2022 ... Microsoft.VCRedist.2015+.x64  14.40.33810.0`),
        // where multi-space splitting merges `Name + ID` into `cols[0]` and puts Version in `cols[1]`.
        if !looks_like_winget_or_arp_id(cols[1]) && looks_like_numeric_version(cols[1]) {
            if let Some((prefix, maybe_id)) = cols[0].rsplit_once(' ') {
                let maybe_id = maybe_id.trim();
                if looks_like_winget_or_arp_id(maybe_id) {
                    return (prefix.trim().to_owned(), maybe_id.to_owned());
                }
            }
        }
        return (cols[0].to_owned(), cols[1].to_owned());
    }
    if let Some(col_char) = id_col_char {
        if let Some((byte_idx, _)) = line.char_indices().nth(col_char) {
            let name = line[..byte_idx].trim().to_owned();
            let rest = line[byte_idx..].trim();
            let id = rest.split_whitespace().next().unwrap_or("").to_owned();
            if !id.is_empty() {
                return (name, id);
            }
        }
    }
    // Final fallback: scan whitespace tokens for an unambiguous Winget/ARP/MSIX package ID.
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if let Some(id_pos) = tokens.iter().position(|t| looks_like_winget_or_arp_id(t)) {
        let name = tokens[..id_pos].join(" ");
        return (name, tokens[id_pos].to_owned());
    }
    (line.trim().to_owned(), String::new())
}

fn split_multi_space_columns_with_char_offsets(line: &str) -> Vec<(usize, &str)> {
    let mut parts = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;
    let len = bytes.len();
    while i < len {
        while i < len && bytes[i] == b' ' {
            i += 1;
        }
        if i >= len {
            break;
        }
        let start = i;
        while i < len {
            if bytes[i] == b' ' && i + 1 < len && bytes[i + 1] == b' ' {
                break;
            }
            i += 1;
        }
        let chunk = line[start..i].trim();
        if !chunk.is_empty() {
            let char_off = line[..start].chars().count();
            parts.push((char_off, chunk));
        }
    }
    parts
}

fn split_multi_space_columns(line: &str) -> Vec<&str> {
    split_multi_space_columns_with_char_offsets(line)
        .into_iter()
        .map(|(_, s)| s)
        .collect()
}

/// Runs a read-only hybrid detection scan (`winget list` + Windows Uninstall Registry with
/// ghost/orphaned ARP filtering) and returns verified installed IDs plus exact Windows DisplayNames.
pub fn query_hybrid_installed_apps_blocking() -> Result<HybridDetectionResult, String> {
    let reg_entries = scan_windows_uninstall_registry();

    let mut list_cmd = Command::new("winget");
    list_cmd
        .args([
            "list",
            "--disable-interactivity",
            "--accept-source-agreements",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(target_os = "windows")]
    list_cmd.creation_flags(CREATE_NO_WINDOW);

    let mut child = match list_cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            // Even if `winget list` failed to launch, still surface verified Registry entries cleanly.
            let reg_only = combine_winget_and_registry_detection(None, &reg_entries, |p| {
                std::path::Path::new(p).exists()
            });
            if !reg_only.installed_ids.is_empty() {
                return Ok(reg_only);
            }
            return Err(format!("Could not run winget list: {err}"));
        }
    };

    let no_cancel = AtomicBool::new(false);
    match wait_child_draining_pipes_with_cancel_and_timeout(
        &mut child,
        &no_cancel,
        Some(WINGET_LIST_TIMEOUT),
    ) {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let combined =
                combine_winget_and_registry_detection(Some(&stdout), &reg_entries, |p| {
                    std::path::Path::new(p).exists()
                });
            if out.timed_out && combined.installed_ids.is_empty() {
                Err("winget list timed out after 45 seconds.".to_owned())
            } else if out.exit_code != Some(0) && combined.installed_ids.is_empty() {
                Err("winget list did not complete cleanly.".to_owned())
            } else {
                Ok(combined)
            }
        }
        Err(err) => {
            let reg_only = combine_winget_and_registry_detection(None, &reg_entries, |p| {
                std::path::Path::new(p).exists()
            });
            if !reg_only.installed_ids.is_empty() {
                Ok(reg_only)
            } else {
                Err(format!("Could not read winget list output: {err}"))
            }
        }
    }
}

/// Runs a read-only hybrid scan synchronously and returns the set of installed catalog IDs.
pub fn query_winget_installed_ids_blocking() -> Result<HashSet<String>, String> {
    query_hybrid_installed_apps_blocking().map(|res| res.installed_ids)
}

/// Runs a read-only `winget --version` + `winget list` scan on a background thread.
pub fn spawn_winget_scan_worker() -> Receiver<ScanWorkerMessage> {
    let (tx, rx) = bounded::<ScanWorkerMessage>(2);
    let _ = std::thread::Builder::new()
        .name("pcdx_winget_scan".to_owned())
        .spawn(move || {
            let msg = run_winget_scan_blocking();
            let _ = tx.send(msg);
        });
    rx
}

fn run_winget_scan_blocking() -> ScanWorkerMessage {
    let mut ver_cmd = Command::new("winget");
    ver_cmd
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(target_os = "windows")]
    ver_cmd.creation_flags(CREATE_NO_WINDOW);

    let no_cancel = AtomicBool::new(false);
    let ver_output = match ver_cmd.spawn().and_then(|mut c| {
        wait_child_draining_pipes_with_cancel_and_timeout(
            &mut c,
            &no_cancel,
            Some(WINGET_VERSION_TIMEOUT),
        )
    }) {
        Ok(out) if !out.timed_out && out.exit_code == Some(0) => out,
        Ok(out) => {
            let reg_entries = scan_windows_uninstall_registry();
            let reg_only = combine_winget_and_registry_detection(None, &reg_entries, |p| {
                std::path::Path::new(p).exists()
            });
            let detail = if out.timed_out {
                "winget --version timed out after 20 seconds".to_owned()
            } else {
                String::from_utf8_lossy(&out.stderr).trim().to_owned()
            };
            return ScanWorkerMessage::Completed {
                availability: WingetAvailability::Missing {
                    reason_en: if detail.is_empty() {
                        "winget returned a non-zero exit code. Install or repair App Installer from Microsoft Store.".to_owned()
                    } else {
                        format!("winget unavailable: {detail}")
                    },
                    reason_ar: "أداة winget غير متاحة حالياً. يمكنك تثبيت أو إصلاح App Installer من متجر Microsoft.".to_owned(),
                },
                installed_ids: reg_only.installed_ids,
                installed_display_names: reg_only.display_names,
                scan_error: None,
            };
        }
        Err(_) => {
            let reg_entries = scan_windows_uninstall_registry();
            let reg_only = combine_winget_and_registry_detection(None, &reg_entries, |p| {
                std::path::Path::new(p).exists()
            });
            return ScanWorkerMessage::Completed {
                availability: WingetAvailability::Missing {
                    reason_en: "Windows Package Manager (winget) is not installed on this PC. Install Microsoft's official App Installer from Microsoft Store to enable one-click installs.".to_owned(),
                    reason_ar: "مدير حزم ويندوز (winget) غير مثبّت على هذا الجهاز. ثبّت أداة App Installer الرسمية من متجر Microsoft لتفعيل التثبيت بنقرة واحدة.".to_owned(),
                },
                installed_ids: reg_only.installed_ids,
                installed_display_names: reg_only.display_names,
                scan_error: None,
            };
        }
    };

    let version = String::from_utf8_lossy(&ver_output.stdout)
        .trim()
        .to_owned();
    let availability = WingetAvailability::Available {
        version: if version.is_empty() {
            "installed".to_owned()
        } else {
            version
        },
    };

    match query_hybrid_installed_apps_blocking() {
        Ok(hybrid) => ScanWorkerMessage::Completed {
            availability,
            installed_ids: hybrid.installed_ids,
            installed_display_names: hybrid.display_names,
            scan_error: None,
        },
        Err(err) => ScanWorkerMessage::Completed {
            availability,
            installed_ids: HashSet::new(),
            installed_display_names: HashMap::new(),
            scan_error: Some((
                err.clone(),
                format!("لم يكتمل فحص البرامج المثبّتة عبر winget ({err})."),
            )),
        },
    }
}

/// Opens Microsoft Store directly to the official App Installer (`winget`) page.
pub fn open_microsoft_store_app_installer() -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        let mut cmd = Command::new("cmd");
        cmd.args(["/C", "start", "", MS_STORE_APP_INSTALLER_URI])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW);
        cmd.spawn()
            .map(|_| ())
            .map_err(|e| format!("Failed to open Microsoft Store: {e}"))
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err("Microsoft Store is only available on Windows.".to_owned())
    }
}

/// Returns `true` when the exit code or diagnostic output indicates UAC or user cancellation.
pub fn is_winget_user_cancelled(exit_code: Option<i32>, stdout: &str, stderr: &str) -> bool {
    if matches!(
        exit_code,
        Some(WIN32_ERROR_CANCELLED)
            | Some(MSI_ERROR_INSTALL_USEREXIT)
            | Some(HRESULT_ERROR_CANCELLED)
            | Some(WINGET_CLI_ERROR_USER_CANCELLED)
            | Some(NTSTATUS_CONTROL_C_EXIT)
    ) {
        return true;
    }
    let combined = format!("{stdout}\n{stderr}").to_ascii_lowercase();
    combined.contains("cancelled by the user")
        || combined.contains("canceled by the user")
        || combined.contains("operation was canceled")
        || combined.contains("operation was cancelled")
        || combined.contains("error_cancelled")
        || combined.contains("0x800704c7")
        || combined.contains("0x8a15000f")
        || combined.contains("exit code: 1223")
        || combined.contains("exit code: 1602")
}

/// Returns `true` when the exit code or diagnostic output indicates offline / network failure.
pub fn is_winget_offline_or_network_error(
    exit_code: Option<i32>,
    stdout: &str,
    stderr: &str,
) -> bool {
    if matches!(
        exit_code,
        Some(HRESULT_WININET_NAME_NOT_RESOLVED)
            | Some(HRESULT_WININET_CANNOT_CONNECT)
            | Some(HRESULT_WININET_CONNECTION_ABORTED)
            | Some(HRESULT_WININET_TIMEOUT)
            | Some(WINGET_CLI_ERROR_NO_INTERNET)
    ) {
        return true;
    }
    let combined = format!("{stdout}\n{stderr}").to_ascii_lowercase();
    combined.contains("0x80072ee7")
        || combined.contains("0x80072efd")
        || combined.contains("0x80072efe")
        || combined.contains("0x80072ee2")
        || combined.contains("0x8a150005")
        || combined.contains("no internet")
        || combined.contains("failed when searching source")
        || combined.contains("cannot connect to")
        || combined.contains("server name or address could not be resolved")
}

/// Picks the last non-spinner diagnostic line across `stderr` first, then `stdout` so spinner-only
/// `stderr` (`- \ | /`) never hides real error messages emitted on `stdout`.
fn extract_best_winget_error_detail(stdout: &str, stderr: &str) -> String {
    let from_stderr = extract_last_meaningful_line(stderr);
    if !from_stderr.is_empty() {
        from_stderr
    } else {
        extract_last_meaningful_line(stdout)
    }
}

/// Classifies a single `winget install` process result strictly (NEVER blindly marks non-zero or
/// UAC-cancelled runs as `Installed`).
pub fn classify_winget_install_exit(
    exit_code: Option<i32>,
    stdout: &str,
    stderr: &str,
    was_cancelled: bool,
) -> AppInstallStatus {
    if was_cancelled || is_winget_user_cancelled(exit_code, stdout, stderr) {
        return AppInstallStatus::Cancelled;
    }
    match exit_code {
        Some(0) | Some(WINGET_ALREADY_INSTALLED_NO_UPDATE) => AppInstallStatus::Installed,
        code => {
            let code_label = code
                .map(|c| format!("0x{:08X}", c as u32))
                .unwrap_or_else(|| "unknown".to_owned());
            if is_winget_offline_or_network_error(code, stdout, stderr) {
                return AppInstallStatus::Failed {
                    reason_en: format!(
                        "No internet connection or official winget source unreachable (code {code_label})."
                    ),
                    reason_ar: format!(
                        "تعذّر الاتصال بالإنترنت أو بخادم winget الرسمي ({code_label})."
                    ),
                };
            }
            let detail = extract_best_winget_error_detail(stdout, stderr);
            let reason_en = if detail.is_empty() {
                format!("Install exited with code {code_label}.")
            } else {
                format!("{detail} (code {code_label})")
            };
            let reason_ar = if detail.is_empty() {
                format!("فشل التثبيت برمز الخطأ {code_label}.")
            } else {
                format!("فشل التثبيت: {detail} ({code_label})")
            };
            AppInstallStatus::Failed {
                reason_en,
                reason_ar,
            }
        }
    }
}

/// Returns `true` when `winget uninstall` failed because the package or its uninstaller binary
/// was not found (`0x800401F5` / `0x8A150014` / `"No installed package found"`).
pub fn is_winget_not_found(exit_code: Option<i32>, stdout: &str, stderr: &str) -> bool {
    if matches!(
        exit_code,
        Some(HRESULT_CO_E_APPNOTFOUND) | Some(WINGET_CLI_ERROR_NO_APPLICATIONS_FOUND)
    ) {
        return true;
    }
    let combined = format!("{stdout}\n{stderr}").to_ascii_lowercase();
    combined.contains("0x800401f5")
        || combined.contains("0x8a150014")
        || combined.contains("no installed package found")
        || combined.contains("no package found")
        || combined.contains("application not found")
        || combined.contains("cannot find the file specified")
        || combined.contains("system cannot find the path specified")
}

/// Classifies a single `winget uninstall` attempt into `Uninstalled`, `NotFound` (`0x800401F5` /
/// `"No installed package found"`), `Cancelled`, or `Failed`.
pub fn classify_winget_uninstall_attempt(
    exit_code: Option<i32>,
    stdout: &str,
    stderr: &str,
) -> UninstallAttempt {
    if is_winget_user_cancelled(exit_code, stdout, stderr) {
        return UninstallAttempt::Cancelled;
    }
    if exit_code == Some(0) {
        return UninstallAttempt::Uninstalled;
    }
    let detail = extract_best_winget_error_detail(stdout, stderr);
    let code_label = exit_code
        .map(|c| format!("0x{:08X}", c as u32))
        .unwrap_or_else(|| "unknown".to_owned());
    let reason_en = if detail.is_empty() {
        format!("Uninstall exited with code {code_label}.")
    } else {
        format!("{detail} (code {code_label})")
    };
    let reason_ar = if detail.is_empty() {
        format!("فشل الحذف برمز الخطأ {code_label}.")
    } else {
        format!("فشل الحذف: {detail} ({code_label})")
    };
    if is_winget_not_found(exit_code, stdout, stderr) {
        UninstallAttempt::NotFound {
            reason_en,
            reason_ar,
        }
    } else {
        UninstallAttempt::Failed {
            reason_en,
            reason_ar,
        }
    }
}

/// Classifies a single `winget uninstall` process result strictly.
pub fn classify_winget_uninstall_exit(
    exit_code: Option<i32>,
    stdout: &str,
    stderr: &str,
) -> AppInstallStatus {
    match classify_winget_uninstall_attempt(exit_code, stdout, stderr) {
        UninstallAttempt::Uninstalled => AppInstallStatus::Uninstalled,
        UninstallAttempt::Cancelled => AppInstallStatus::Cancelled,
        UninstallAttempt::NotFound {
            reason_en,
            reason_ar,
        }
        | UninstallAttempt::Failed {
            reason_en,
            reason_ar,
        } => AppInstallStatus::Failed {
            reason_en,
            reason_ar,
        },
    }
}

/// Applies strict post-install verification against a fresh `winget list` result: even if
/// `winget install` returned exit code 0 (e.g., an elevated child installer exited silently after
/// UAC cancel), the app is ONLY marked `Installed` when actually present in `winget list`.
pub fn finalize_install_with_post_verify(
    winget_id: &str,
    raw_status: AppInstallStatus,
    verified_installed: Option<&HashSet<String>>,
) -> AppInstallStatus {
    match raw_status {
        AppInstallStatus::Installed => match verified_installed {
            Some(ids) if ids.contains(winget_id) => AppInstallStatus::Installed,
            Some(_) => AppInstallStatus::Cancelled,
            // If post-verify `winget list` itself could not execute, do not claim fake success.
            None => AppInstallStatus::Failed {
                reason_en: "Could not verify installation via winget list; please click Refresh."
                    .to_owned(),
                reason_ar: "تعذّر التحقق من اكتمال التثبيت عبر winget list؛ يرجى الضغط على تحديث."
                    .to_owned(),
            },
        },
        other => other,
    }
}

/// Applies strict post-uninstall verification against a fresh `winget list` result: the app is
/// ONLY marked `Uninstalled` when confirmed removed from `winget list`.
pub fn finalize_uninstall_with_post_verify(
    winget_id: &str,
    raw_status: AppInstallStatus,
    verified_installed: Option<&HashSet<String>>,
) -> AppInstallStatus {
    match raw_status {
        AppInstallStatus::Uninstalled => match verified_installed {
            Some(ids) if !ids.contains(winget_id) => AppInstallStatus::Uninstalled,
            Some(_) => AppInstallStatus::Cancelled,
            None => AppInstallStatus::Failed {
                reason_en: "Could not verify removal via winget list; please click Refresh."
                    .to_owned(),
                reason_ar: "تعذّر التحقق من الحذف عبر winget list؛ يرجى الضغط على تحديث.".to_owned(),
            },
        },
        other => other,
    }
}

fn extract_last_meaningful_line(text: &str) -> String {
    for raw in text.lines().rev() {
        let cleaned = raw.rsplit('\r').next().unwrap_or(raw).trim();
        if cleaned.is_empty()
            || cleaned
                .chars()
                .all(|c| matches!(c, '-' | '\\' | '|' | '/' | ' ' | '█' | '▒' | '░'))
        {
            continue;
        }
        let mut s = cleaned.to_owned();
        if s.len() > 140 {
            let mut end = 140;
            while !s.is_char_boundary(end) && end > 0 {
                end -= 1;
            }
            s.truncate(end);
            s.push_str("...");
        }
        return s;
    }
    String::new()
}

/// Runs a sequential installation queue with injectable runner & post-action verifier (used by
/// both the real background worker and deterministic dry-run/mock unit tests).
pub fn execute_install_queue_with_runner<F, V>(
    queue: &[String],
    cancel_flag: &AtomicBool,
    tx: &Sender<QueueWorkerMessage>,
    mut runner: F,
    mut verifier: V,
) where
    F: FnMut(&str, &AtomicBool) -> AppInstallStatus,
    V: FnMut() -> Option<HashSet<String>>,
{
    let mut installed_count = 0usize;
    let mut failed_count = 0usize;
    let mut cancelled_count = 0usize;
    let mut queue_cancelled = false;

    for (idx, winget_id) in queue.iter().enumerate() {
        if cancel_flag.load(Ordering::Relaxed) {
            queue_cancelled = true;
            for rem in &queue[idx..] {
                cancelled_count += 1;
                let _ = tx.send(QueueWorkerMessage::ItemStatus {
                    winget_id: rem.clone(),
                    status: AppInstallStatus::Cancelled,
                    verified_installed_ids: None,
                    verified_display_names: None,
                });
            }
            break;
        }

        if build_winget_install_args(winget_id).is_none() {
            failed_count += 1;
            let _ = tx.send(QueueWorkerMessage::ItemStatus {
                winget_id: winget_id.clone(),
                status: AppInstallStatus::Failed {
                    reason_en: "Rejected package ID outside official catalog.".to_owned(),
                    reason_ar: "تم رفض معرّف الحزمة لأنه خارج القائمة الرسمية المعتمدة.".to_owned(),
                },
                verified_installed_ids: None,
                verified_display_names: None,
            });
            continue;
        }

        let _ = tx.send(QueueWorkerMessage::ItemStatus {
            winget_id: winget_id.clone(),
            status: AppInstallStatus::Installing,
            verified_installed_ids: None,
            verified_display_names: None,
        });

        let raw_status = runner(winget_id, cancel_flag);
        // Post-action hybrid (`winget list` + Registry) verification whenever installer reported exit 0.
        let (final_status, verified_ids) = if matches!(raw_status, AppInstallStatus::Installed) {
            let refreshed = verifier();
            let checked =
                finalize_install_with_post_verify(winget_id, raw_status, refreshed.as_ref());
            (checked, refreshed)
        } else {
            (raw_status, None)
        };

        match &final_status {
            AppInstallStatus::Installed => installed_count += 1,
            AppInstallStatus::Failed { .. } => failed_count += 1,
            AppInstallStatus::Cancelled => cancelled_count += 1,
            _ => {}
        }

        let _ = tx.send(QueueWorkerMessage::ItemStatus {
            winget_id: winget_id.clone(),
            status: final_status,
            verified_installed_ids: verified_ids,
            verified_display_names: None,
        });

        if cancel_flag.load(Ordering::Relaxed) {
            queue_cancelled = true;
            for rem in &queue[idx + 1..] {
                cancelled_count += 1;
                let _ = tx.send(QueueWorkerMessage::ItemStatus {
                    winget_id: rem.clone(),
                    status: AppInstallStatus::Cancelled,
                    verified_installed_ids: None,
                    verified_display_names: None,
                });
            }
            break;
        }
    }

    let _ = tx.send(QueueWorkerMessage::Finished {
        installed_count,
        failed_count,
        cancelled_count,
        cancelled: queue_cancelled,
    });
}

/// Output captured from a child process whose stdout/stderr were drained concurrently.
#[derive(Debug, Clone)]
pub struct DrainedChildOutput {
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub cancelled: bool,
    pub timed_out: bool,
}

fn drain_pipe_bounded<R: std::io::Read>(mut reader: R, cap: usize) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if kept.len() < cap {
                    let take = (cap - kept.len()).min(n);
                    kept.extend_from_slice(&chunk[..take]);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    kept
}

/// Waits for a spawned child process while concurrently draining both `stdout` and `stderr`
/// on reader threads (preventing the 4 KiB Windows anonymous pipe deadlock on verbose output)
/// with bounded capture buffers, `cancel_flag`, and optional hard `timeout`.
pub fn wait_child_draining_pipes_with_cancel_and_timeout(
    child: &mut std::process::Child,
    cancel_flag: &AtomicBool,
    timeout: Option<Duration>,
) -> Result<DrainedChildOutput, std::io::Error> {
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_handle = std::thread::spawn(move || match stdout_pipe {
        Some(r) => drain_pipe_bounded(r, MAX_WINGET_PIPE_CAPTURE_BYTES),
        None => Vec::new(),
    });
    let stderr_handle = std::thread::spawn(move || match stderr_pipe {
        Some(r) => drain_pipe_bounded(r, MAX_WINGET_PIPE_CAPTURE_BYTES),
        None => Vec::new(),
    });

    let started = Instant::now();
    let mut cancelled = false;
    let mut timed_out = false;
    let status = loop {
        if cancel_flag.load(Ordering::Relaxed) {
            cancelled = true;
            let _ = child.kill();
            break child.wait()?;
        }
        if let Some(limit) = timeout {
            if started.elapsed() >= limit {
                timed_out = true;
                let _ = child.kill();
                break child.wait()?;
            }
        }
        match child.try_wait()? {
            Some(st) => break st,
            None => std::thread::sleep(Duration::from_millis(80)),
        }
    };

    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();
    Ok(DrainedChildOutput {
        exit_code: status.code(),
        stdout,
        stderr,
        cancelled,
        timed_out,
    })
}

/// Waits for a spawned child process while concurrently draining both `stdout` and `stderr`
/// on reader threads (preventing the 4 KiB Windows anonymous pipe deadlock on verbose output)
/// and honoring `cancel_flag`.
pub fn wait_child_draining_pipes_with_cancel(
    child: &mut std::process::Child,
    cancel_flag: &AtomicBool,
) -> Result<DrainedChildOutput, std::io::Error> {
    wait_child_draining_pipes_with_cancel_and_timeout(child, cancel_flag, None)
}

fn run_single_winget_install_blocking(
    winget_id: &str,
    cancel_flag: &AtomicBool,
) -> AppInstallStatus {
    let Some(args) = build_winget_install_args(winget_id) else {
        return AppInstallStatus::Failed {
            reason_en: "Rejected package ID outside official catalog.".to_owned(),
            reason_ar: "تم رفض معرّف الحزمة لأنه خارج القائمة الرسمية المعتمدة.".to_owned(),
        };
    };

    let mut cmd = Command::new("winget");
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(target_os = "windows")]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            return AppInstallStatus::Failed {
                reason_en: format!("Failed to start winget: {err}"),
                reason_ar: format!("تعذّر تشغيل winget: {err}"),
            };
        }
    };

    match wait_child_draining_pipes_with_cancel_and_timeout(
        &mut child,
        cancel_flag,
        Some(WINGET_INSTALL_TIMEOUT),
    ) {
        Ok(out) if out.cancelled => AppInstallStatus::Cancelled,
        Ok(out) if out.timed_out => AppInstallStatus::Failed {
            reason_en: "winget install timed out after 5 minutes (possible stalled installer or network hang).".to_owned(),
            reason_ar: "انتهت مهلة التثبيت عبر winget بعد 5 دقائق (قد يكون المثبّت أو الاتصال متوقفاً).".to_owned(),
        },
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            classify_winget_install_exit(
                out.exit_code,
                &stdout,
                &stderr,
                cancel_flag.load(Ordering::Relaxed),
            )
        }
        Err(err) => AppInstallStatus::Failed {
            reason_en: format!("Could not read winget result: {err}"),
            reason_ar: format!("تعذّرت قراءة نتيجة winget: {err}"),
        },
    }
}

/// Spawns the sequential background installation worker thread (never blocks the DX12 UI).
pub fn spawn_install_queue_worker(
    queue: Vec<String>,
) -> (Receiver<QueueWorkerMessage>, Arc<AtomicBool>) {
    let (tx, rx) = bounded::<QueueWorkerMessage>(128);
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let cancel_bg = Arc::clone(&cancel_flag);
    let _ = std::thread::Builder::new()
        .name("pcdx_winget_queue".to_owned())
        .spawn(move || {
            execute_install_queue_with_runner(
                &queue,
                &cancel_bg,
                &tx,
                run_single_winget_install_blocking,
                || query_winget_installed_ids_blocking().ok(),
            );
        });
    (rx, cancel_flag)
}

/// Executes a smart two-stage uninstall with injectable runners and hybrid detector:
/// 1. Runs `winget uninstall --id <ID> -e --silent`.
/// 2. If `--id` returns `NotFound` (`0x800401F5` / `0x8A150014` / `"No installed package found"`):
///    - Re-runs hybrid detection (`winget list` + Windows Uninstall Registry with ghost filtering).
///    - If the app is genuinely not installed, immediately clears any stale `Installed` badge
///      (`stale_cleared = true`, status `Uninstalled`) instead of getting stuck as `Installed + Failed`.
///    - If the app IS still installed under an official standalone installer DisplayName (e.g.,
///      `NVIDIA App 11.0.9.585`, `Stremio version 5.0.29`), attempts `winget uninstall --name "<Exact DisplayName>" -e --silent`
///      and re-verifies removal afterwards.
pub fn execute_uninstall_smart_with_runners<FId, FName, V>(
    winget_id: &str,
    known_display_name: Option<&str>,
    mut run_by_id: FId,
    mut run_by_name: FName,
    mut detect_hybrid: V,
) -> UninstallWorkerMessage
where
    FId: FnMut(&str) -> UninstallAttempt,
    FName: FnMut(&str, &str) -> UninstallAttempt,
    V: FnMut() -> Option<HybridDetectionResult>,
{
    if build_winget_uninstall_args(winget_id).is_none() {
        return UninstallWorkerMessage::Completed {
            winget_id: winget_id.to_owned(),
            status: AppInstallStatus::Failed {
                reason_en: "Rejected package ID outside official catalog.".to_owned(),
                reason_ar: "تم رفض معرّف الحزمة لأنه خارج القائمة الرسمية المعتمدة.".to_owned(),
            },
            verified_installed_ids: None,
            verified_display_names: None,
            stale_cleared: false,
        };
    }

    match run_by_id(winget_id) {
        UninstallAttempt::Uninstalled => {
            let refreshed = detect_hybrid();
            let ids_ref = refreshed.as_ref().map(|r| &r.installed_ids);
            let checked = finalize_uninstall_with_post_verify(
                winget_id,
                AppInstallStatus::Uninstalled,
                ids_ref,
            );
            let (v_ids, v_names) = match refreshed {
                Some(h) => (Some(h.installed_ids), Some(h.display_names)),
                None => (None, None),
            };
            UninstallWorkerMessage::Completed {
                winget_id: winget_id.to_owned(),
                status: checked,
                verified_installed_ids: v_ids,
                verified_display_names: v_names,
                stale_cleared: false,
            }
        }
        UninstallAttempt::Cancelled => UninstallWorkerMessage::Completed {
            winget_id: winget_id.to_owned(),
            status: AppInstallStatus::Cancelled,
            verified_installed_ids: None,
            verified_display_names: None,
            stale_cleared: false,
        },
        UninstallAttempt::Failed {
            reason_en,
            reason_ar,
        } => UninstallWorkerMessage::Completed {
            winget_id: winget_id.to_owned(),
            status: AppInstallStatus::Failed {
                reason_en,
                reason_ar,
            },
            verified_installed_ids: None,
            verified_display_names: None,
            stale_cleared: false,
        },
        UninstallAttempt::NotFound {
            reason_en,
            reason_ar,
        } => {
            // Re-run hybrid detection to distinguish an official non-winget DisplayName install
            // from a ghost / already-removed entry.
            let initial_refresh = detect_hybrid();
            if let Some(ref hybrid) = initial_refresh {
                if !hybrid.installed_ids.contains(winget_id) {
                    return UninstallWorkerMessage::Completed {
                        winget_id: winget_id.to_owned(),
                        status: AppInstallStatus::Uninstalled,
                        verified_installed_ids: Some(hybrid.installed_ids.clone()),
                        verified_display_names: Some(hybrid.display_names.clone()),
                        stale_cleared: true,
                    };
                }
            }

            let candidate_name = initial_refresh
                .as_ref()
                .and_then(|h| h.display_names.get(winget_id).cloned())
                .or_else(|| known_display_name.map(str::to_owned));

            if let Some(exact_name) = candidate_name {
                if build_winget_uninstall_by_name_args(winget_id, &exact_name).is_some() {
                    let stage2 = run_by_name(winget_id, &exact_name);
                    let after_stage2 = detect_hybrid().or(initial_refresh);
                    let ids_ref = after_stage2.as_ref().map(|r| &r.installed_ids);
                    let (final_status, stale_cleared) = match stage2 {
                        UninstallAttempt::Uninstalled => (
                            finalize_uninstall_with_post_verify(
                                winget_id,
                                AppInstallStatus::Uninstalled,
                                ids_ref,
                            ),
                            false,
                        ),
                        UninstallAttempt::NotFound {
                            reason_en: r2_en,
                            reason_ar: r2_ar,
                        } => {
                            if ids_ref.is_some_and(|ids| !ids.contains(winget_id)) {
                                (AppInstallStatus::Uninstalled, true)
                            } else {
                                (
                                    AppInstallStatus::Failed {
                                        reason_en: r2_en,
                                        reason_ar: r2_ar,
                                    },
                                    false,
                                )
                            }
                        }
                        UninstallAttempt::Cancelled => (AppInstallStatus::Cancelled, false),
                        UninstallAttempt::Failed {
                            reason_en: r2_en,
                            reason_ar: r2_ar,
                        } => (
                            AppInstallStatus::Failed {
                                reason_en: r2_en,
                                reason_ar: r2_ar,
                            },
                            false,
                        ),
                    };
                    let (v_ids, v_names) = match after_stage2 {
                        Some(h) => (Some(h.installed_ids), Some(h.display_names)),
                        None => (None, None),
                    };
                    return UninstallWorkerMessage::Completed {
                        winget_id: winget_id.to_owned(),
                        status: final_status,
                        verified_installed_ids: v_ids,
                        verified_display_names: v_names,
                        stale_cleared,
                    };
                }
            }

            let (v_ids, v_names) = match initial_refresh {
                Some(h) => (Some(h.installed_ids), Some(h.display_names)),
                None => (None, None),
            };
            UninstallWorkerMessage::Completed {
                winget_id: winget_id.to_owned(),
                status: AppInstallStatus::Failed {
                    reason_en,
                    reason_ar,
                },
                verified_installed_ids: v_ids,
                verified_display_names: v_names,
                stale_cleared: false,
            }
        }
    }
}

/// Executes a single uninstall with injectable runner & post-action verifier (deterministic tests).
pub fn execute_uninstall_with_runner<F, V>(
    winget_id: &str,
    mut runner: F,
    mut verifier: V,
) -> UninstallWorkerMessage
where
    F: FnMut(&str) -> AppInstallStatus,
    V: FnMut() -> Option<HashSet<String>>,
{
    execute_uninstall_smart_with_runners(
        winget_id,
        None,
        |id| match runner(id) {
            AppInstallStatus::Uninstalled => UninstallAttempt::Uninstalled,
            AppInstallStatus::Cancelled => UninstallAttempt::Cancelled,
            AppInstallStatus::Failed {
                reason_en,
                reason_ar,
            } => {
                if is_winget_not_found(None, &reason_en, "") {
                    UninstallAttempt::NotFound {
                        reason_en,
                        reason_ar,
                    }
                } else {
                    UninstallAttempt::Failed {
                        reason_en,
                        reason_ar,
                    }
                }
            }
            _ => UninstallAttempt::Failed {
                reason_en: "Unexpected uninstall status.".to_owned(),
                reason_ar: "حالة حذف غير متوقعة.".to_owned(),
            },
        },
        |_, _| UninstallAttempt::NotFound {
            reason_en: "No fallback runner provided.".to_owned(),
            reason_ar: "لم يتوفر مسار حذف بديل.".to_owned(),
        },
        || {
            verifier().map(|installed_ids| HybridDetectionResult {
                installed_ids,
                display_names: HashMap::new(),
            })
        },
    )
}

fn run_winget_uninstall_args_blocking(args: &[String]) -> UninstallAttempt {
    let mut cmd = Command::new("winget");
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(target_os = "windows")]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            return UninstallAttempt::Failed {
                reason_en: format!("Failed to start winget uninstall: {err}"),
                reason_ar: format!("تعذّر تشغيل winget لحذف التطبيق: {err}"),
            };
        }
    };
    let no_cancel = AtomicBool::new(false);
    match wait_child_draining_pipes_with_cancel_and_timeout(
        &mut child,
        &no_cancel,
        Some(WINGET_UNINSTALL_TIMEOUT),
    ) {
        Ok(out) if out.timed_out => UninstallAttempt::Failed {
            reason_en: "winget uninstall timed out after 3 minutes.".to_owned(),
            reason_ar: "انتهت مهلة حذف التطبيق عبر winget بعد 3 دقائق.".to_owned(),
        },
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            classify_winget_uninstall_attempt(out.exit_code, &stdout, &stderr)
        }
        Err(err) => UninstallAttempt::Failed {
            reason_en: format!("Could not read winget uninstall output: {err}"),
            reason_ar: format!("تعذّرت قراءة نتيجة حذف التطبيق عبر winget: {err}"),
        },
    }
}

fn run_single_winget_uninstall_by_id_blocking(winget_id: &str) -> UninstallAttempt {
    let Some(args) = build_winget_uninstall_args(winget_id) else {
        return UninstallAttempt::Failed {
            reason_en: "Rejected package ID outside official catalog.".to_owned(),
            reason_ar: "تم رفض معرّف الحزمة لأنه خارج القائمة الرسمية المعتمدة.".to_owned(),
        };
    };
    run_winget_uninstall_args_blocking(&args)
}

fn run_single_winget_uninstall_by_name_blocking(
    winget_id: &str,
    exact_display_name: &str,
) -> UninstallAttempt {
    let Some(args) = build_winget_uninstall_by_name_args(winget_id, exact_display_name) else {
        return UninstallAttempt::Failed {
            reason_en: "Rejected display name fallback outside official catalog.".to_owned(),
            reason_ar: "تم رفض اسم التطبيق البديل لأنه خارج القائمة الرسمية المعتمدة.".to_owned(),
        };
    };
    run_winget_uninstall_args_blocking(&args)
}

/// Spawns a background async uninstall worker for one verified catalog app (with automatic
/// `0x800401F5` / `--name` fallback & ghost/stale-badge cleanup).
pub fn spawn_uninstall_worker(
    winget_id: String,
    known_display_name: Option<String>,
) -> Receiver<UninstallWorkerMessage> {
    let (tx, rx) = bounded::<UninstallWorkerMessage>(2);
    let _ = std::thread::Builder::new()
        .name("pcdx_winget_uninstall".to_owned())
        .spawn(move || {
            let msg = execute_uninstall_smart_with_runners(
                &winget_id,
                known_display_name.as_deref(),
                run_single_winget_uninstall_by_id_blocking,
                run_single_winget_uninstall_by_name_blocking,
                || query_hybrid_installed_apps_blocking().ok(),
            );
            let _ = tx.send(msg);
        });
    rx
}

#[derive(Debug)]
pub struct EssentialAppsState {
    pub availability: WingetAvailability,
    pub installed_ids: HashSet<String>,
    /// Verified Windows `DisplayName` per installed app ID (from Registry / `winget list`).
    pub installed_display_names: HashMap<String, String>,
    pub selected_ids: HashSet<String>,
    pub statuses: HashMap<String, AppInstallStatus>,
    pub search_query: String,
    pub category_filter: Option<AppCategory>,
    pub scan_rx: Option<Receiver<ScanWorkerMessage>>,
    pub scan_requested_once: bool,
    pub scan_error: Option<(String, String)>,
    pub queue_rx: Option<Receiver<QueueWorkerMessage>>,
    pub queue_cancel: Option<Arc<AtomicBool>>,
    pub queue_total: usize,
    pub queue_completed: usize,
    pub current_installing_id: Option<String>,
    pub uninstall_rx: Option<Receiver<UninstallWorkerMessage>>,
    pub current_deleting_id: Option<String>,
    pub pending_delete_confirm_id: Option<String>,
    pub last_summary: Option<(String, String)>,
    pub pending_gaming_warning_confirm: bool,
    pub store_open_error: Option<(String, String)>,
    pub safe_mode_locked: bool,
    pub disable_auto_scan_for_test: bool,
}

impl Default for EssentialAppsState {
    fn default() -> Self {
        Self {
            availability: WingetAvailability::Unchecked,
            installed_ids: HashSet::new(),
            installed_display_names: HashMap::new(),
            selected_ids: HashSet::new(),
            statuses: HashMap::new(),
            search_query: String::new(),
            category_filter: None,
            scan_rx: None,
            scan_requested_once: false,
            scan_error: None,
            queue_rx: None,
            queue_cancel: None,
            queue_total: 0,
            queue_completed: 0,
            current_installing_id: None,
            uninstall_rx: None,
            current_deleting_id: None,
            pending_delete_confirm_id: None,
            last_summary: None,
            pending_gaming_warning_confirm: false,
            store_open_error: None,
            safe_mode_locked: false,
            disable_auto_scan_for_test: false,
        }
    }
}

impl EssentialAppsState {
    pub fn is_queue_running(&self) -> bool {
        self.queue_rx.is_some()
    }

    pub fn is_deleting(&self) -> bool {
        self.uninstall_rx.is_some()
    }

    pub fn is_busy(&self) -> bool {
        self.is_queue_running() || self.is_deleting()
    }

    pub fn is_scanning(&self) -> bool {
        self.scan_rx.is_some()
    }

    pub fn trigger_scan(&mut self) {
        if self.safe_mode_locked || self.scan_rx.is_some() || self.is_busy() {
            return;
        }
        self.scan_requested_once = true;
        self.availability = WingetAvailability::Checking;
        self.scan_error = None;
        self.scan_rx = Some(spawn_winget_scan_worker());
    }

    pub fn apply_preset(&mut self, preset: AppPreset) {
        if self.is_busy() {
            return;
        }
        self.selected_ids.clear();
        for &id in preset.winget_ids() {
            if !self.installed_ids.contains(id) {
                self.selected_ids.insert(id.to_owned());
            }
        }
        self.pending_gaming_warning_confirm = false;
    }

    pub fn clear_selection(&mut self) {
        if self.is_busy() {
            return;
        }
        self.selected_ids.clear();
        self.pending_gaming_warning_confirm = false;
    }

    pub fn start_selected_queue(&mut self) {
        if self.safe_mode_locked || self.is_busy() || self.selected_ids.is_empty() {
            self.pending_gaming_warning_confirm = false;
            return;
        }
        // Discard any older in-flight scan so stale results cannot clobber post-install state.
        self.scan_rx = None;
        // Filter out any already-installed apps defensively.
        let ordered: Vec<String> = ESSENTIAL_APPS
            .iter()
            .filter(|s| {
                self.selected_ids.contains(s.winget_id) && !self.installed_ids.contains(s.winget_id)
            })
            .map(|s| s.winget_id.to_owned())
            .collect();
        if ordered.is_empty() {
            self.selected_ids.clear();
            return;
        }
        self.statuses.clear();
        for id in &ordered {
            self.statuses.insert(id.clone(), AppInstallStatus::Pending);
        }
        self.queue_total = ordered.len();
        self.queue_completed = 0;
        self.current_installing_id = None;
        self.last_summary = None;
        self.pending_gaming_warning_confirm = false;
        let (rx, cancel) = spawn_install_queue_worker(ordered);
        self.queue_rx = Some(rx);
        self.queue_cancel = Some(cancel);
    }

    pub fn start_uninstall(&mut self, winget_id: &str) {
        if self.safe_mode_locked || self.is_busy() || find_app_spec(winget_id).is_none() {
            self.pending_delete_confirm_id = None;
            return;
        }
        // Discard any older in-flight scan so stale results cannot clobber post-uninstall state.
        self.scan_rx = None;
        let id = winget_id.to_owned();
        let known_display_name = self.installed_display_names.get(&id).cloned();
        self.pending_delete_confirm_id = None;
        self.current_deleting_id = Some(id.clone());
        self.last_summary = None;
        self.statuses.insert(id.clone(), AppInstallStatus::Deleting);
        self.uninstall_rx = Some(spawn_uninstall_worker(id, known_display_name));
    }

    pub fn request_cancel_queue(&mut self) {
        if let Some(flag) = &self.queue_cancel {
            flag.store(true, Ordering::Relaxed);
        }
    }

    pub fn poll_background(&mut self) -> bool {
        let mut changed = false;

        if let Some(rx) = &self.scan_rx {
            match rx.try_recv() {
                Ok(ScanWorkerMessage::Completed {
                    availability,
                    installed_ids,
                    installed_display_names,
                    scan_error,
                }) => {
                    self.availability = availability;
                    self.installed_ids = installed_ids;
                    self.installed_display_names = installed_display_names;
                    // Never keep already-installed apps checked for installation.
                    self.selected_ids
                        .retain(|id| !self.installed_ids.contains(id));
                    // Reconcile stale per-app status badges against freshly scanned host state
                    // (without clobbering active in-flight install/uninstall entries).
                    self.statuses.retain(|id, st| match st {
                        AppInstallStatus::Installing
                        | AppInstallStatus::Deleting
                        | AppInstallStatus::Pending => true,
                        AppInstallStatus::Installed => self.installed_ids.contains(id),
                        AppInstallStatus::Uninstalled => !self.installed_ids.contains(id),
                        AppInstallStatus::Failed { .. } | AppInstallStatus::Cancelled => {
                            !self.installed_ids.contains(id)
                        }
                        AppInstallStatus::Idle => false,
                    });
                    self.scan_error = scan_error;
                    self.scan_rx = None;
                    changed = true;
                }
                Err(TryRecvError::Disconnected) => {
                    self.scan_rx = None;
                    changed = true;
                }
                Err(TryRecvError::Empty) => {}
            }
        }

        if let Some(rx) = &self.uninstall_rx {
            match rx.try_recv() {
                Ok(UninstallWorkerMessage::Completed {
                    winget_id,
                    status,
                    verified_installed_ids,
                    verified_display_names,
                    stale_cleared,
                }) => {
                    changed = true;
                    if let Some(refreshed) = verified_installed_ids {
                        self.installed_ids = refreshed;
                    }
                    if let Some(names) = verified_display_names {
                        self.installed_display_names = names;
                    }
                    let app_name = find_app_spec(&winget_id)
                        .map(|s| s.name)
                        .unwrap_or(&winget_id);
                    match &status {
                        AppInstallStatus::Uninstalled => {
                            self.installed_ids.remove(&winget_id);
                            self.installed_display_names.remove(&winget_id);
                            self.last_summary = Some(if stale_cleared {
                                (
                                    format!(
                                        "{app_name} is not installed — refreshed and cleared stale status."
                                    ),
                                    format!(
                                        "{app_name} غير مثبّت حالياً — تم تحديث الحالة وإزالة الشارة."
                                    ),
                                )
                            } else {
                                (
                                    format!("Uninstalled {app_name} cleanly."),
                                    format!("تم حذف {app_name} بنجاح."),
                                )
                            });
                        }
                        AppInstallStatus::Cancelled => {
                            self.last_summary = Some((
                                format!("Uninstall of {app_name} was cancelled."),
                                format!("تم إلغاء حذف {app_name}."),
                            ));
                        }
                        AppInstallStatus::Failed { .. } => {
                            self.last_summary = Some((
                                format!("Could not uninstall {app_name}."),
                                format!("تعذّر حذف {app_name}."),
                            ));
                        }
                        _ => {}
                    }
                    self.statuses.insert(winget_id, status);
                    self.current_deleting_id = None;
                    self.uninstall_rx = None;
                }
                Err(TryRecvError::Disconnected) => {
                    if let Some(stuck_id) = self.current_deleting_id.take() {
                        self.statuses.insert(
                            stuck_id,
                            AppInstallStatus::Failed {
                                reason_en: "Uninstall worker stopped unexpectedly.".to_owned(),
                                reason_ar: "توقفت عملية الحذف بشكل غير متوقع.".to_owned(),
                            },
                        );
                    }
                    self.uninstall_rx = None;
                    changed = true;
                }
                Err(TryRecvError::Empty) => {}
            }
        }

        let mut finished = false;
        if let Some(rx) = &self.queue_rx {
            loop {
                match rx.try_recv() {
                    Ok(QueueWorkerMessage::ItemStatus {
                        winget_id,
                        status,
                        verified_installed_ids,
                        verified_display_names,
                    }) => {
                        changed = true;
                        if let Some(refreshed) = verified_installed_ids {
                            self.installed_ids = refreshed;
                        }
                        if let Some(names) = verified_display_names {
                            self.installed_display_names = names;
                        }
                        match &status {
                            AppInstallStatus::Installing => {
                                self.current_installing_id = Some(winget_id.clone());
                            }
                            AppInstallStatus::Installed => {
                                self.installed_ids.insert(winget_id.clone());
                                self.selected_ids.remove(&winget_id);
                                self.queue_completed =
                                    (self.queue_completed + 1).min(self.queue_total);
                                if self.current_installing_id.as_deref() == Some(winget_id.as_str())
                                {
                                    self.current_installing_id = None;
                                }
                            }
                            AppInstallStatus::Failed { .. } | AppInstallStatus::Cancelled => {
                                self.queue_completed =
                                    (self.queue_completed + 1).min(self.queue_total);
                                if self.current_installing_id.as_deref() == Some(winget_id.as_str())
                                {
                                    self.current_installing_id = None;
                                }
                            }
                            _ => {}
                        }
                        self.statuses.insert(winget_id, status);
                    }
                    Ok(QueueWorkerMessage::Finished {
                        installed_count,
                        failed_count,
                        cancelled_count,
                        cancelled,
                    }) => {
                        changed = true;
                        finished = true;
                        self.current_installing_id = None;
                        self.last_summary = Some(if cancelled || cancelled_count > 0 {
                            (
                                format!(
                                    "Cancelled — {installed_count} installed, {cancelled_count} cancelled, {failed_count} failed."
                                ),
                                format!(
                                    "تم الإلغاء — تم تثبيت {installed_count}، ملغى {cancelled_count}، وفشل {failed_count}."
                                ),
                            )
                        } else if failed_count == 0 && installed_count > 0 {
                            (
                                format!(
                                    "Completed cleanly — {installed_count} app(s) verified installed."
                                ),
                                format!(
                                    "اكتمل التثبيت بنجاح — تم التحقق من تثبيت {installed_count} تطبيق(ات)."
                                ),
                            )
                        } else {
                            (
                                format!(
                                    "Finished — {installed_count} installed, {failed_count} failed."
                                ),
                                format!(
                                    "اكتملت القائمة — تم تثبيت {installed_count}، وفشل {failed_count}."
                                ),
                            )
                        });
                        break;
                    }
                    Err(TryRecvError::Disconnected) => {
                        self.current_installing_id = None;
                        for status in self.statuses.values_mut() {
                            if matches!(
                                status,
                                AppInstallStatus::Installing | AppInstallStatus::Pending
                            ) {
                                *status = AppInstallStatus::Failed {
                                    reason_en: "Install queue stopped unexpectedly.".to_owned(),
                                    reason_ar: "توقفت قائمة التثبيت بشكل غير متوقع.".to_owned(),
                                };
                            }
                        }
                        finished = true;
                        changed = true;
                        break;
                    }
                    Err(TryRecvError::Empty) => break,
                }
            }
        }
        if finished {
            self.queue_rx = None;
            self.queue_cancel = None;
        }

        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curated_catalog_has_all_65_verified_apps_with_valid_embedded_png_icons() {
        assert_eq!(ESSENTIAL_APPS.len(), 65);
        let mut seen = HashSet::new();
        for app in ESSENTIAL_APPS {
            assert!(
                seen.insert(app.winget_id),
                "duplicate winget_id {}",
                app.winget_id
            );
            assert!(!app.name.trim().is_empty());
            assert!(!app.desc_en.trim().is_empty());
            assert!(!app.desc_ar.trim().is_empty());
            assert!(
                app.desc_ar
                    .chars()
                    .any(|c| ('\u{0600}'..='\u{06FF}').contains(&c)),
                "missing Arabic description for {}",
                app.winget_id
            );
            let decoded = decode_embedded_png_rgba(app.icon_png)
                .unwrap_or_else(|| panic!("invalid embedded PNG for {}", app.winget_id));
            assert_eq!(decoded.1, 48, "icon width must be 48 for {}", app.winget_id);
            assert_eq!(
                decoded.2, 48,
                "icon height must be 48 for {}",
                app.winget_id
            );
        }
        for preset in [AppPreset::GamerPack, AppPreset::FreshFormat] {
            for &id in preset.winget_ids() {
                assert!(
                    find_app_spec(id).is_some(),
                    "preset {preset:?} references unknown id {id}"
                );
            }
        }
    }

    #[test]
    fn winget_install_and_uninstall_args_reject_non_catalog_ids_and_handle_msstore() {
        assert!(build_winget_install_args("Evil.Unlisted.Pkg").is_none());
        assert!(build_winget_uninstall_args("Evil.Unlisted.Pkg").is_none());

        let uninst = build_winget_uninstall_args("Valve.Steam").expect("valid catalog id");
        assert_eq!(
            uninst,
            vec![
                "uninstall",
                "--id",
                "Valve.Steam",
                "-e",
                "--silent",
                "--accept-source-agreements",
                "--disable-interactivity",
            ]
        );

        let nvidia_uninst = build_winget_uninstall_args("XP8CLZL93F5Z4P").expect("valid msstore");
        assert!(nvidia_uninst.contains(&"--source".to_owned()));
        assert!(nvidia_uninst.contains(&"msstore".to_owned()));
    }

    #[test]
    fn uac_cancel_and_nonzero_exit_codes_never_mark_app_installed() {
        for cancel_code in [
            WIN32_ERROR_CANCELLED,
            MSI_ERROR_INSTALL_USEREXIT,
            HRESULT_ERROR_CANCELLED,
            WINGET_CLI_ERROR_USER_CANCELLED,
            NTSTATUS_CONTROL_C_EXIT,
        ] {
            assert_eq!(
                classify_winget_install_exit(Some(cancel_code), "", "", false),
                AppInstallStatus::Cancelled,
                "code {cancel_code} must classify as Cancelled"
            );
            assert_eq!(
                classify_winget_uninstall_exit(Some(cancel_code), "", ""),
                AppInstallStatus::Cancelled
            );
        }

        // Non-zero unknown error must become Failed, never Installed.
        assert!(matches!(
            classify_winget_install_exit(Some(-1_978_335_135), "", "Installer failed", false),
            AppInstallStatus::Failed { .. }
        ));

        // Even if an installer returned exit 0 silently after UAC was declined, post-action
        // `winget list` verification catches that the app is NOT actually installed!
        let empty_verified = HashSet::new();
        assert_eq!(
            finalize_install_with_post_verify(
                "7zip.7zip",
                AppInstallStatus::Installed,
                Some(&empty_verified)
            ),
            AppInstallStatus::Cancelled
        );

        // And queue counts MUST NOT increment installed_count or claim "Completed cleanly".
        let queue = vec!["7zip.7zip".to_owned()];
        let cancel = AtomicBool::new(false);
        let (tx, rx) = bounded(16);
        execute_install_queue_with_runner(
            &queue,
            &cancel,
            &tx,
            |_, _| classify_winget_install_exit(Some(WIN32_ERROR_CANCELLED), "", "", false),
            || Some(HashSet::new()),
        );
        let msgs: Vec<QueueWorkerMessage> = rx.try_iter().collect();
        assert!(msgs.iter().any(|m| matches!(
            m,
            QueueWorkerMessage::ItemStatus {
                winget_id,
                status: AppInstallStatus::Cancelled,
                ..
            } if winget_id == "7zip.7zip"
        )));
        assert!(msgs.iter().any(|m| matches!(
            m,
            QueueWorkerMessage::Finished {
                installed_count: 0,
                failed_count: 0,
                cancelled_count: 1,
                ..
            }
        )));
    }

    #[test]
    fn post_action_uninstall_verification_confirms_removal_and_detects_cancelled_uninstall() {
        // Confirmed removal (package absent from refreshed winget list)
        let after_removed = execute_uninstall_with_runner(
            "7zip.7zip",
            |_| AppInstallStatus::Uninstalled,
            || Some(HashSet::new()),
        );
        assert!(matches!(
            after_removed,
            UninstallWorkerMessage::Completed {
                status: AppInstallStatus::Uninstalled,
                ..
            }
        ));

        // Silent UAC cancel during uninstall (exit 0, but package still present in winget list)
        let mut still_present = HashSet::new();
        still_present.insert("7zip.7zip".to_owned());
        let not_removed = execute_uninstall_with_runner(
            "7zip.7zip",
            |_| AppInstallStatus::Uninstalled,
            || Some(still_present.clone()),
        );
        assert!(matches!(
            not_removed,
            UninstallWorkerMessage::Completed {
                status: AppInstallStatus::Cancelled,
                ..
            }
        ));
    }

    #[test]
    fn hybrid_detection_finds_nvidia_app_and_stremio_and_filters_ghost_firefox_and_subcomponents() {
        let winget_out = "\
Name                                      Id                                                                Version\n\
--------------------------------------------------------------------------------------------------------------------\n\
NVIDIA App 11.0.9.585                     ARP\\Machine\\X64\\{B2FE1952}_Display.NvApp                          11.0.9.585\n\
NVIDIA Control Panel                      MSIX\\NVIDIACorp.NVIDIAControlPanel_8.1.969.0_x64__56jybvy8sckqj  8.1.969.0\n\
Stremio version 5.0.29                    ARP\\User\\X64\\{DD3870DA}_is1                                      5.0.29\n\
Mozilla Firefox (x64 en-US)               Mozilla.Firefox                                                   161.0.1    winget\n\
Codex Primary Runtime                     MSIX\\OpenAI.CodexPrimaryRuntime_26.1205.35.0_x64__3k8sg7r9htsxt  26.1205.35.0\n";

        let reg_entries = vec![
            // Real NVIDIA App standalone installer
            RegistryUninstallEntry {
                subkey_name: "{B2FE1952}_Display.NvApp".to_owned(),
                display_name: "NVIDIA App 11.0.9.585".to_owned(),
                publisher: "NVIDIA Corporation".to_owned(),
                install_location: r"C:\Program Files\NVIDIA Corporation\Installer2\Display.NvApp.1"
                    .to_owned(),
                display_icon:
                    r"C:\Program Files\NVIDIA Corporation\Installer2\InstallerCore\NVI2.dll,0"
                        .to_owned(),
                uninstall_string: r#""C:\WINDOWS\SysWOW64\RunDll32.EXE" NVI2.DLL,UninstallPackage"#
                    .to_owned(),
                quiet_uninstall_string: String::new(),
                system_component: false,
            },
            // NVIDIA system sub-component that MUST NOT match NVIDIA App
            RegistryUninstallEntry {
                subkey_name: "{B2FE1952}_Display.NvApp.NvCPL".to_owned(),
                display_name: "NVIDIA App driver settings".to_owned(),
                publisher: "NVIDIA Corporation".to_owned(),
                install_location: String::new(),
                display_icon: String::new(),
                uninstall_string: String::new(),
                quiet_uninstall_string: String::new(),
                system_component: true,
            },
            // Real Stremio user-scope Inno installer
            RegistryUninstallEntry {
                subkey_name: "{DD3870DA}_is1".to_owned(),
                display_name: "Stremio version 5.0.29".to_owned(),
                publisher: "Smart Code OOD".to_owned(),
                install_location: r"C:\Users\demo\AppData\Local\Programs\Stremio\".to_owned(),
                display_icon:
                    r"C:\Users\demo\AppData\Local\Programs\Stremio\stremio-shell-ng.exe,0"
                        .to_owned(),
                uninstall_string: r#""C:\Users\demo\AppData\Local\Programs\Stremio\unins000.exe""#
                    .to_owned(),
                quiet_uninstall_string:
                    r#""C:\Users\demo\AppData\Local\Programs\Stremio\unins000.exe" /SILENT"#
                        .to_owned(),
                system_component: false,
            },
            // Orphaned ghost Firefox HKCU key (all disk paths missing!)
            RegistryUninstallEntry {
                subkey_name: "Mozilla Firefox 161.0.1 (x64 en-US)".to_owned(),
                display_name: "Mozilla Firefox (x64 en-US)".to_owned(),
                publisher: "Mozilla".to_owned(),
                install_location: r"C:\Program Files\Mozilla Firefox".to_owned(),
                display_icon: r"C:\Program Files\Mozilla Firefox\firefox.exe,0".to_owned(),
                uninstall_string: r#""C:\Program Files\Mozilla Firefox\uninstall\helper.exe""#
                    .to_owned(),
                quiet_uninstall_string: String::new(),
                system_component: false,
            },
            // Unrelated lookalike entries that MUST NOT false-positive
            RegistryUninstallEntry {
                subkey_name: "EverythingToolbar".to_owned(),
                display_name: "Everything Toolbar".to_owned(),
                publisher: "srwi".to_owned(),
                install_location: r"C:\Program Files\EverythingToolbar".to_owned(),
                display_icon: String::new(),
                uninstall_string: r"C:\Program Files\EverythingToolbar\unins000.exe".to_owned(),
                quiet_uninstall_string: String::new(),
                system_component: false,
            },
            RegistryUninstallEntry {
                subkey_name: "WindowsSdkDx".to_owned(),
                display_name: "Windows SDK DirectX x64 Remote".to_owned(),
                publisher: "Microsoft Corporation".to_owned(),
                install_location: String::new(),
                display_icon: String::new(),
                uninstall_string: "MsiExec.exe /X{4964941B}".to_owned(),
                quiet_uninstall_string: String::new(),
                system_component: false,
            },
        ];

        let existing_paths: HashSet<&str> = HashSet::from([
            r"C:\Program Files\NVIDIA Corporation\Installer2\Display.NvApp.1",
            r"C:\Users\demo\AppData\Local\Programs\Stremio",
            r"C:\Program Files\EverythingToolbar",
        ]);

        let result = combine_winget_and_registry_detection(Some(winget_out), &reg_entries, |p| {
            existing_paths.contains(p)
        });

        assert!(
            result.installed_ids.contains("XP8CLZL93F5Z4P"),
            "NVIDIA App must be detected"
        );
        assert_eq!(
            result
                .display_names
                .get("XP8CLZL93F5Z4P")
                .map(String::as_str),
            Some("NVIDIA App 11.0.9.585")
        );
        assert!(
            result.installed_ids.contains("Stremio.Stremio"),
            "Stremio must be detected"
        );
        assert_eq!(
            result
                .display_names
                .get("Stremio.Stremio")
                .map(String::as_str),
            Some("Stremio version 5.0.29")
        );
        assert!(
            result.installed_ids.contains("OpenAI.Codex"),
            "MSIX Codex must remain detected"
        );
        assert!(
            !result.installed_ids.contains("Mozilla.Firefox"),
            "Ghost Firefox with missing disk files must NOT be marked Installed"
        );
        assert!(
            !result.installed_ids.contains("voidtools.Everything"),
            "Everything Toolbar must NOT match Everything"
        );
        assert!(
            !result.installed_ids.contains("Microsoft.DirectX"),
            "Windows SDK DirectX Remote must NOT match DirectX End-User Runtime"
        );

        // Conversely, when Firefox files DO exist on disk, it MUST be detected cleanly.
        let with_firefox_files =
            combine_winget_and_registry_detection(Some(winget_out), &reg_entries, |p| {
                existing_paths.contains(p)
                    || p.eq_ignore_ascii_case(r"C:\Program Files\Mozilla Firefox")
            });
        assert!(with_firefox_files.installed_ids.contains("Mozilla.Firefox"));
    }

    #[test]
    fn uninstall_0x800401f5_falls_back_to_exact_name_or_clears_stale_installed_badge() {
        // 1. Standalone NVIDIA App: --id returns 0x800401F5 / NotFound, hybrid scan confirms live
        // DisplayName "NVIDIA App 11.0.9.585", so worker retries `--name "NVIDIA App 11.0.9.585"`.
        let mut fallback_called_with: Option<String> = None;
        let mut scan_calls = 0usize;
        let msg_fallback = execute_uninstall_smart_with_runners(
            "XP8CLZL93F5Z4P",
            Some("NVIDIA App 11.0.9.585"),
            |_| {
                classify_winget_uninstall_attempt(
                    Some(WINGET_CLI_ERROR_NO_APPLICATIONS_FOUND),
                    "No installed package found matching input criteria.",
                    "",
                )
            },
            |id, exact_name| {
                assert_eq!(id, "XP8CLZL93F5Z4P");
                fallback_called_with = Some(exact_name.to_owned());
                UninstallAttempt::Uninstalled
            },
            || {
                scan_calls += 1;
                if scan_calls == 1 {
                    Some(HybridDetectionResult {
                        installed_ids: HashSet::from(["XP8CLZL93F5Z4P".to_owned()]),
                        display_names: HashMap::from([(
                            "XP8CLZL93F5Z4P".to_owned(),
                            "NVIDIA App 11.0.9.585".to_owned(),
                        )]),
                    })
                } else {
                    Some(HybridDetectionResult::default())
                }
            },
        );
        assert_eq!(
            fallback_called_with.as_deref(),
            Some("NVIDIA App 11.0.9.585")
        );
        assert!(matches!(
            msg_fallback,
            UninstallWorkerMessage::Completed {
                status: AppInstallStatus::Uninstalled,
                stale_cleared: false,
                ..
            }
        ));

        // 2. Ghost Firefox returning 0x800401F5: hybrid re-scan shows it is NOT installed,
        // so worker immediately clears stale Installed badge instead of leaving Installed+Failed.
        let mut name_fallback_called = false;
        let msg_ghost = execute_uninstall_smart_with_runners(
            "Mozilla.Firefox",
            Some("Mozilla Firefox (x64 en-US)"),
            |_| {
                classify_winget_uninstall_attempt(
                    Some(HRESULT_CO_E_APPNOTFOUND),
                    "",
                    "Application not found (0x800401F5)",
                )
            },
            |_, _| {
                name_fallback_called = true;
                UninstallAttempt::Uninstalled
            },
            || Some(HybridDetectionResult::default()),
        );
        assert!(!name_fallback_called);
        assert!(matches!(
            msg_ghost,
            UninstallWorkerMessage::Completed {
                status: AppInstallStatus::Uninstalled,
                stale_cleared: true,
                ..
            }
        ));

        // 3. State machine clears stale Installed badge cleanly when polling that message.
        let mut state = EssentialAppsState {
            disable_auto_scan_for_test: true,
            ..Default::default()
        };
        state.installed_ids.insert("Mozilla.Firefox".to_owned());
        let (tx, rx) = bounded(2);
        let _ = tx.send(msg_ghost);
        state.uninstall_rx = Some(rx);
        assert!(state.poll_background());
        assert!(!state.installed_ids.contains("Mozilla.Firefox"));
        assert_eq!(
            state.statuses.get("Mozilla.Firefox"),
            Some(&AppInstallStatus::Uninstalled)
        );
        assert!(state
            .last_summary
            .as_ref()
            .is_some_and(|(en, _)| en.contains("cleared stale status")));
    }

    #[test]
    fn hybrid_detection_covers_all_19_expanded_apps_and_rejects_cli_preview_and_ghost_lookalikes() {
        let winget_out = "\
Name                                      Id                                                            Version\n\
----------------------------------------------------------------------------------------------------------------\n\
Python 3.14.10 (64-bit)                   Python.Python.3.14                                            3.14.10  winget\n\
Python Launcher                           Python.Launcher                                               3.15.2   winget\n\
Windows Terminal                          MSIX\\Microsoft.WindowsTerminal_1.25.3131.0_x64__8wekyb3d8bbwe 1.25.3131.0\n\
Windows Terminal Preview                  Microsoft.WindowsTerminal.Preview                             1.26.0   winget\n\
PowerShell Preview                        Microsoft.PowerShell.Preview                                  7.7.5.0  winget\n\
HandBrake CLI                             HandBrake.HandBrake.CLI                                       1.11.2   winget\n\
LocalSend CLI                             LocalSend.LocalSend.CLI                                       1.19.0   winget\n";

        let reg_entries = vec![
            RegistryUninstallEntry {
                subkey_name: "Cursor".to_owned(),
                display_name: "Cursor (User)".to_owned(),
                install_location: r"C:\Users\demo\AppData\Local\Programs\cursor".to_owned(),
                uninstall_string: r"C:\Users\demo\AppData\Local\Programs\cursor\unins000.exe"
                    .to_owned(),
                ..Default::default()
            },
            RegistryUninstallEntry {
                subkey_name: "{NODE-GUID}".to_owned(),
                display_name: "Node.js 26.14.0".to_owned(),
                install_location: r"C:\Program Files\nodejs".to_owned(),
                uninstall_string: "MsiExec.exe /X{NODE-GUID}".to_owned(),
                ..Default::default()
            },
            RegistryUninstallEntry {
                subkey_name: "{PWSH7-GUID}".to_owned(),
                display_name: "PowerShell 7-x64".to_owned(),
                install_location: r"C:\Program Files\PowerShell\7".to_owned(),
                uninstall_string: "MsiExec.exe /X{PWSH7-GUID}".to_owned(),
                ..Default::default()
            },
            RegistryUninstallEntry {
                subkey_name: "Obsidian".to_owned(),
                display_name: "Obsidian 1.15.1".to_owned(),
                install_location: r"C:\Users\demo\AppData\Local\Programs\Obsidian".to_owned(),
                uninstall_string:
                    r"C:\Users\demo\AppData\Local\Programs\Obsidian\Uninstall Obsidian.exe"
                        .to_owned(),
                ..Default::default()
            },
            RegistryUninstallEntry {
                subkey_name: "Playnite".to_owned(),
                display_name: "Playnite 10.65".to_owned(),
                install_location: r"C:\Users\demo\AppData\Local\Playnite".to_owned(),
                uninstall_string: r"C:\Users\demo\AppData\Local\Playnite\unins000.exe".to_owned(),
                ..Default::default()
            },
            RegistryUninstallEntry {
                subkey_name: "FanControl".to_owned(),
                display_name: "FanControl".to_owned(),
                install_location: r"C:\Program Files (x86)\FanControl".to_owned(),
                uninstall_string: r"C:\Program Files (x86)\FanControl\unins000.exe".to_owned(),
                ..Default::default()
            },
            RegistryUninstallEntry {
                subkey_name: "SteelSeries GG".to_owned(),
                display_name: "SteelSeries GG 125.0.0".to_owned(),
                install_location: r"C:\Program Files\SteelSeries\GG".to_owned(),
                uninstall_string: r"C:\Program Files\SteelSeries\GG\uninst.exe".to_owned(),
                ..Default::default()
            },
            RegistryUninstallEntry {
                subkey_name: "Razer Synapse 4".to_owned(),
                display_name: "Razer Synapse 4".to_owned(),
                install_location: r"C:\Program Files\Razer\Synapse4".to_owned(),
                uninstall_string: r"C:\Program Files\Razer\Synapse4\Uninstall.exe".to_owned(),
                ..Default::default()
            },
            RegistryUninstallEntry {
                subkey_name: "Audacity_is1".to_owned(),
                display_name: "Audacity 4.0.2".to_owned(),
                install_location: r"C:\Program Files\Audacity".to_owned(),
                uninstall_string: r"C:\Program Files\Audacity\unins000.exe".to_owned(),
                ..Default::default()
            },
            RegistryUninstallEntry {
                subkey_name: "HandBrake".to_owned(),
                display_name: "HandBrake 1.11.2".to_owned(),
                install_location: r"C:\Program Files\HandBrake".to_owned(),
                uninstall_string: r"C:\Program Files\HandBrake\uninst.exe".to_owned(),
                ..Default::default()
            },
            RegistryUninstallEntry {
                subkey_name: "PotPlayer64".to_owned(),
                display_name: "PotPlayer-64 bit".to_owned(),
                install_location: r"C:\Program Files\DAUM\PotPlayer".to_owned(),
                uninstall_string: r"C:\Program Files\DAUM\PotPlayer\Uninstall.exe".to_owned(),
                ..Default::default()
            },
            RegistryUninstallEntry {
                subkey_name: "Medal".to_owned(),
                display_name: "Medal".to_owned(),
                install_location: r"C:\Users\demo\AppData\Local\Medal".to_owned(),
                uninstall_string: r"C:\Users\demo\AppData\Local\Medal\Update.exe --uninstall"
                    .to_owned(),
                ..Default::default()
            },
            RegistryUninstallEntry {
                subkey_name: "Streamlabs Desktop".to_owned(),
                display_name: "Streamlabs Desktop 1.22.6".to_owned(),
                install_location: r"C:\Program Files\Streamlabs OBS".to_owned(),
                uninstall_string: r"C:\Program Files\Streamlabs OBS\Uninstall Streamlabs OBS.exe"
                    .to_owned(),
                ..Default::default()
            },
            RegistryUninstallEntry {
                subkey_name: "LocalSend_is1".to_owned(),
                display_name: "LocalSend version 1.19.0".to_owned(),
                install_location: r"C:\Program Files\LocalSend".to_owned(),
                uninstall_string: r"C:\Program Files\LocalSend\unins000.exe".to_owned(),
                ..Default::default()
            },
            RegistryUninstallEntry {
                subkey_name: "ImageGlass".to_owned(),
                display_name: "ImageGlass 10.0.906".to_owned(),
                install_location: r"C:\Program Files\ImageGlass".to_owned(),
                uninstall_string: r"C:\Program Files\ImageGlass\unins000.exe".to_owned(),
                ..Default::default()
            },
            RegistryUninstallEntry {
                subkey_name: "SumatraPDF".to_owned(),
                display_name: "SumatraPDF".to_owned(),
                install_location: r"C:\Users\demo\AppData\Local\SumatraPDF".to_owned(),
                uninstall_string:
                    r"C:\Users\demo\AppData\Local\SumatraPDF\SumatraPDF.exe -uninstall".to_owned(),
                ..Default::default()
            },
            // Ghost BleachBit key whose files are deleted on disk -> MUST NOT match
            RegistryUninstallEntry {
                subkey_name: "BleachBit".to_owned(),
                display_name: "BleachBit 6.0.6".to_owned(),
                install_location: r"C:\Program Files (x86)\BleachBit".to_owned(),
                uninstall_string: r"C:\Program Files (x86)\BleachBit\uninstall.exe".to_owned(),
                ..Default::default()
            },
        ];

        let detected = combine_winget_and_registry_detection(Some(winget_out), &reg_entries, |p| {
            !p.contains("BleachBit")
        });

        for expected_live in [
            "Anysphere.Cursor",
            "Python.Python.3.13",
            "OpenJS.NodeJS.LTS",
            "Microsoft.WindowsTerminal",
            "Microsoft.PowerShell",
            "Obsidian.Obsidian",
            "Playnite.Playnite",
            "Rem0o.FanControl",
            "SteelSeries.GG",
            "RazerInc.RazerInstaller.Synapse4",
            "Audacity.Audacity",
            "HandBrake.HandBrake",
            "Daum.PotPlayer",
            "MedalB.V.Medal",
            "Streamlabs.Streamlabs",
            "LocalSend.LocalSend",
            "DuongDieuPhap.ImageGlass",
            "SumatraPDF.SumatraPDF",
        ] {
            assert!(
                detected.installed_ids.contains(expected_live),
                "expected {expected_live} to be detected"
            );
        }
        assert!(
            !detected.installed_ids.contains("BleachBit.BleachBit"),
            "ghost BleachBit with deleted files must NOT be marked Installed"
        );

        // Verify lookalikes alone (Python Launcher, HandBrake CLI, LocalSend CLI, PowerShell Preview)
        // NEVER trigger false positives.
        let lookalikes_only = "\
Name                  Id                                Version\n\
---------------------------------------------------------------\n\
Python Launcher       Python.Launcher                   3.15.2\n\
HandBrake CLI         HandBrake.HandBrake.CLI           1.11.2\n\
LocalSend CLI         LocalSend.LocalSend.CLI           1.19.0\n\
PowerShell Preview    Microsoft.PowerShell.Preview      7.7.5.0\n\
Windows PowerShell    Microsoft.WindowsPowerShell       5.1\n";
        let false_pos_check =
            combine_winget_and_registry_detection(Some(lookalikes_only), &[], |_| true);
        assert!(
            false_pos_check.installed_ids.is_empty(),
            "CLI/Preview/Launcher lookalikes caused false positives: {:?}",
            false_pos_check.installed_ids
        );
    }

    #[test]
    fn queue_cancellation_mid_batch_cancels_remaining_items_without_running_them() {
        let queue = vec![
            "7zip.7zip".to_owned(),
            "LocalSend.LocalSend".to_owned(),
            "SumatraPDF.SumatraPDF".to_owned(),
        ];
        let cancel = AtomicBool::new(false);
        let (tx, rx) = bounded(32);
        let mut ran_ids = Vec::new();
        execute_install_queue_with_runner(
            &queue,
            &cancel,
            &tx,
            |id, flag| {
                ran_ids.push(id.to_owned());
                // User clicks Cancel Queue right after first item finishes
                flag.store(true, Ordering::Relaxed);
                AppInstallStatus::Installed
            },
            || Some(HashSet::from(["7zip.7zip".to_owned()])),
        );
        assert_eq!(ran_ids, vec!["7zip.7zip".to_owned()]);
        let msgs: Vec<QueueWorkerMessage> = rx.try_iter().collect();
        assert!(msgs.iter().any(|m| matches!(
            m,
            QueueWorkerMessage::Finished {
                installed_count: 1,
                failed_count: 0,
                cancelled_count: 2,
                cancelled: true
            }
        )));
    }

    #[test]
    fn poll_background_recovers_cleanly_from_install_and_uninstall_worker_disconnect() {
        let mut state = EssentialAppsState::default();

        // 1. Uninstall worker panics / disconnects mid-delete
        let (u_tx, u_rx) = bounded::<UninstallWorkerMessage>(1);
        drop(u_tx);
        state.current_deleting_id = Some("7zip.7zip".to_owned());
        state
            .statuses
            .insert("7zip.7zip".to_owned(), AppInstallStatus::Deleting);
        state.uninstall_rx = Some(u_rx);

        assert!(state.poll_background());
        assert!(state.current_deleting_id.is_none());
        assert!(state.uninstall_rx.is_none());
        assert!(
            matches!(
                state.statuses.get("7zip.7zip"),
                Some(AppInstallStatus::Failed { .. })
            ),
            "disconnected uninstall worker must transition Deleting -> Failed"
        );

        // 2. Install queue worker panics / disconnects mid-batch
        let (q_tx, q_rx) = bounded::<QueueWorkerMessage>(1);
        drop(q_tx);
        state.current_installing_id = Some("Brave.Brave".to_owned());
        state
            .statuses
            .insert("Brave.Brave".to_owned(), AppInstallStatus::Installing);
        state
            .statuses
            .insert("Valve.Steam".to_owned(), AppInstallStatus::Pending);
        state.queue_rx = Some(q_rx);

        assert!(state.poll_background());
        assert!(state.current_installing_id.is_none());
        assert!(state.queue_rx.is_none());
        assert!(matches!(
            state.statuses.get("Brave.Brave"),
            Some(AppInstallStatus::Failed { .. })
        ));
        assert!(matches!(
            state.statuses.get("Valve.Steam"),
            Some(AppInstallStatus::Failed { .. })
        ));
    }
}
