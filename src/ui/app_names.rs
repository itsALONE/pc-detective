//! Safe, cached, read-only friendly application & game display name resolver.
//!
//! Resolution priority:
//! 1. Curated known game & application display titles (for binaries whose PE metadata is generic,
//!    e.g., `Discovery-d.exe` -> `THE FINALS`, `brave.exe` -> `Brave Browser`).
//! 2. Windows PE version resource metadata (`FileDescription`, falling back to `ProductName`) read
//!    safely via `version.dll` (`GetFileVersionInfoSizeW` / `GetFileVersionInfoW` / `VerQueryValueW`)
//!    on validated local `.exe` paths only (strictly rejects UNC/network/device paths, zero elevation,
//!    never loads or executes the binary).
//! 3. Clean `.exe` stem fallback (e.g., `CustomBenchTool.exe` -> `CustomBenchTool`).
//!
//! All PE lookups are cached in a bounded LRU cache (`MAX_APP_NAME_CACHE_ENTRIES = 256`), including
//! negative entries, so repeated UI frames incur zero disk I/O.

use crate::settings::Language;
use crate::ui::icons::normalize_local_exe_path;
use crate::ui::rtl;
use crate::ui::theme::Palette;
use egui::{Color32, RichText, Ui};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

pub const MAX_APP_NAME_CACHE_ENTRIES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FriendlyAppName {
    /// Human-readable application or game display name (e.g. `Brave Browser`, `Discord`, `THE FINALS`).
    pub display_name: String,
    /// Subtle `.exe` filename shown underneath/beside `display_name` when present (e.g. `brave.exe`).
    pub exe_filename: Option<String>,
}

impl FriendlyAppName {
    /// Returns `true` when `exe_filename` carries useful extra identity beyond `display_name`.
    pub fn should_show_exe_subtitle(&self) -> bool {
        let Some(ref exe) = self.exe_filename else {
            return false;
        };
        let exe_trim = exe.trim();
        !exe_trim.is_empty() && !exe_trim.eq_ignore_ascii_case(self.display_name.trim())
    }
}

/// Pure, bounded LRU cache mapping normalized lowercase local `.exe` path -> `Option<String>`.
/// `Some(None)` is a negative cache entry to avoid repeating PE version reads for binaries without
/// usable `FileDescription` / `ProductName` metadata.
#[derive(Debug, Default)]
pub struct AppNameLru {
    capacity: usize,
    tick: u64,
    entries: HashMap<String, (u64, Option<String>)>,
}

impl AppNameLru {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            tick: 0,
            entries: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&mut self, key: &str) -> Option<&Option<String>> {
        self.tick = self.tick.saturating_add(1);
        let t = self.tick;
        if let Some((last_used, val)) = self.entries.get_mut(key) {
            *last_used = t;
            Some(val)
        } else {
            None
        }
    }

    pub fn insert(&mut self, key: String, val: Option<String>) {
        self.tick = self.tick.saturating_add(1);
        let t = self.tick;
        if let Some(slot) = self.entries.get_mut(&key) {
            *slot = (t, val);
            return;
        }
        while self.entries.len() >= self.capacity {
            if let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, (used, _))| *used)
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&oldest_key);
            } else {
                break;
            }
        }
        self.entries.insert(key, (t, val));
    }
}

fn global_pe_name_cache() -> &'static Mutex<AppNameLru> {
    static CACHE: OnceLock<Mutex<AppNameLru>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(AppNameLru::new(MAX_APP_NAME_CACHE_ENTRIES)))
}

/// Curated friendly display names for well-known applications, system components, and games
/// (especially binaries whose raw `.exe` name is cryptic or whose PE description is generic).
pub fn known_friendly_name_for_exe(exe_filename: &str) -> Option<&'static str> {
    let low = exe_filename.trim().to_ascii_lowercase();
    let name = match low.as_str() {
        // Browsers
        "brave.exe" => "Brave Browser",
        "chrome.exe" => "Google Chrome",
        "msedge.exe" => "Microsoft Edge",
        "firefox.exe" => "Mozilla Firefox",
        "opera.exe" | "opera_gx.exe" => "Opera Browser",
        "vivaldi.exe" => "Vivaldi Browser",
        "arc.exe" => "Arc Browser",
        // Communication & productivity
        "discord.exe" => "Discord",
        "discordptb.exe" => "Discord PTB",
        "discordcanary.exe" => "Discord Canary",
        "telegram.exe" => "Telegram Desktop",
        "whatsapp.exe" => "WhatsApp",
        "teams.exe" | "ms-teams.exe" => "Microsoft Teams",
        "slack.exe" => "Slack",
        "zoom.exe" => "Zoom",
        "spotify.exe" => "Spotify",
        "code.exe" => "Visual Studio Code",
        "devenv.exe" => "Visual Studio",
        "antigravity.exe" => "Antigravity",
        "cursor.exe" => "Cursor",
        "obs64.exe" | "obs32.exe" => "OBS Studio",
        "notepad.exe" => "Notepad",
        "notepad++.exe" => "Notepad++",
        "windowsterminal.exe" => "Windows Terminal",
        "powershell.exe" | "pwsh.exe" => "PowerShell",
        "cmd.exe" => "Command Prompt",
        // Launchers & GPU / Hardware overlays
        "steam.exe" => "Steam",
        "steamwebhelper.exe" => "Steam Web Helper",
        "epicgameslauncher.exe" => "Epic Games Launcher",
        "battle.net.exe" => "Battle.net",
        "eadesktop.exe" => "EA App",
        "upc.exe" => "Ubisoft Connect",
        "gogalaxy.exe" | "galaxyclient.exe" => "GOG Galaxy",
        "riotclientservices.exe" | "riotclientux.exe" => "Riot Client",
        "xboxpcapp.exe" => "Xbox App",
        "nvcontainer.exe" => "NVIDIA Container",
        "nvdisplay.container.exe" => "NVIDIA Display Container",
        "nvidia share.exe" | "nvidia overlay.exe" => "NVIDIA Overlay",
        "radeonsoftware.exe" => "AMD Software: Adrenalin Edition",
        "hwinfo64.exe" => "HWiNFO64",
        "msiafterburner.exe" => "MSI Afterburner",
        "rtss.exe" => "RivaTuner Statistics Server",
        "pc-detective-x.exe" => "PC Detective X",
        // Popular games (including Unreal/proprietary shipping binaries)
        "discovery.exe" | "discovery-d.exe" => "THE FINALS",
        "cod.exe" => "Call of Duty",
        "valorant-win64-shipping.exe" | "valorant.exe" => "VALORANT",
        "cs2.exe" => "Counter-Strike 2",
        "csgo.exe" => "Counter-Strike: Global Offensive",
        "fortniteclient-win64-shipping.exe" => "Fortnite",
        "r5apex.exe" | "r5apex_dx12.exe" => "Apex Legends",
        "overwatch.exe" => "Overwatch 2",
        "cyberpunk2077.exe" => "Cyberpunk 2077",
        "eldenring.exe" => "ELDEN RING",
        "helldivers2.exe" => "HELLDIVERS 2",
        "gta5.exe" | "gta5_enhanced.exe" => "Grand Theft Auto V",
        "rdr2.exe" => "Red Dead Redemption 2",
        "bg3.exe" | "bg3_dx11.exe" => "Baldur's Gate 3",
        "dota2.exe" => "Dota 2",
        "league of legends.exe" => "League of Legends",
        "rainbowsix.exe" | "rainbowsix_vulkan.exe" | "rainbowsix_be.exe" => {
            "Tom Clancy's Rainbow Six Siege"
        }
        "rocketleague.exe" => "Rocket League",
        "escapefromtarkov.exe" => "Escape from Tarkov",
        "tslgame.exe" => "PUBG: BATTLEGROUNDS",
        "destiny2.exe" => "Destiny 2",
        "warframe.x64.exe" => "Warframe",
        "witcher3.exe" => "The Witcher 3: Wild Hunt",
        "starfield.exe" => "Starfield",
        "forzahorizon5.exe" => "Forza Horizon 5",
        "minecraft.windows.exe" => "Minecraft",
        "robloxplayerbeta.exe" => "Roblox",
        "genshinimpact.exe" => "Genshin Impact",
        "marvel-win64-shipping.exe" => "Marvel Rivals",
        "arcraiders-win64-shipping.exe" => "ARC Raiders",
        // Core Windows processes
        "explorer.exe" => "Windows Explorer",
        "dwm.exe" => "Desktop Window Manager",
        "msmpeng.exe" => "Windows Defender Antivirus",
        "mpdefendercoreservice.exe" => "Microsoft Defender Core Service",
        "svchost.exe" => "Windows Service Host",
        "taskmgr.exe" => "Task Manager",
        "searchhost.exe" => "Windows Search",
        "startmenuexperiencehost.exe" => "Windows Start Menu",
        "shellexperiencehost.exe" => "Windows Shell Experience",
        "audiodg.exe" => "Windows Audio Device Graph",
        "vmmem" | "vmmemwsl" => "WSL / Hyper-V Virtual Machine",
        _ => return None,
    };
    Some(name)
}

/// Extracts the clean `.exe` filename from an optional path or raw process/game label.
pub fn extract_exe_filename(exe_path: Option<&str>, fallback_name: &str) -> Option<String> {
    if let Some(p) = exe_path {
        let trimmed = p.trim().trim_matches('"');
        if !trimmed.is_empty() {
            if let Some(file_name) = Path::new(trimmed).file_name().and_then(|s| s.to_str()) {
                let f = file_name.trim();
                if f.to_ascii_lowercase().ends_with(".exe") {
                    return Some(f.to_owned());
                }
            }
        }
    }
    let trimmed_fb = fallback_name.trim().trim_matches('"');
    if trimmed_fb.to_ascii_lowercase().ends_with(".exe") {
        let base = Path::new(trimmed_fb)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(trimmed_fb)
            .trim();
        if !base.is_empty() {
            return Some(base.to_owned());
        }
    }
    None
}

/// Strips `.exe` cleanly to derive a readable stem fallback (e.g., `MyGame.exe` -> `MyGame`).
pub fn stem_from_exe_name(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"');
    let base = Path::new(trimmed)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(trimmed)
        .trim();
    if base.len() > 4 && base[base.len() - 4..].eq_ignore_ascii_case(".exe") {
        base[..base.len() - 4].trim().to_owned()
    } else {
        base.to_owned()
    }
}

/// Rejects empty, control-only, or overly generic PE descriptions so callers fall back cleanly.
pub fn sanitize_pe_display_name(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if trimmed.len() < 2 || trimmed.len() > 96 {
        return None;
    }
    let low = trimmed.to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "application"
            | "app"
            | "bootstrap"
            | "bootstrapper"
            | "bootstrappackagedgame"
            | "game"
            | "launcher"
            | "client"
            | "shipping"
            | "unrealengine"
            | "unreal engine"
            | "ue4"
            | "ue5"
            | "binary"
            | "executable"
            | "setup"
            | "stub"
            | "todo"
            | "n/a"
            | "unknown"
    ) {
        return None;
    }
    Some(trimmed)
}

/// Safely reads `FileDescription` (falling back to `ProductName`) from a local Windows `.exe`
/// using read-only `version.dll` APIs. Strictly rejects UNC/network/device paths and missing files.
pub fn extract_pe_friendly_name_safe(exe_path: &str) -> Option<String> {
    let _norm = normalize_local_exe_path(exe_path)?;
    let path = Path::new(exe_path.trim().trim_matches('"'));
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() == 0 {
        return None;
    }
    #[cfg(windows)]
    {
        win_version::read_pe_version_display_name(path)
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Resolves a friendly app/game display name plus optional `.exe` filename using:
/// 1. Curated known app/game names,
/// 2. Cached read-only Windows PE `FileDescription` / `ProductName` (when `exe_path` is a local `.exe`),
/// 3. Clean `.exe` stem fallback (or existing human-readable game title if `fallback_name` is already
///    non-`.exe` and distinct).
pub fn resolve_friendly_app_name(exe_path: Option<&str>, fallback_name: &str) -> FriendlyAppName {
    let exe_filename = extract_exe_filename(exe_path, fallback_name);
    let trimmed_fb = fallback_name.trim();

    // 1. Curated known app/game titles take priority for cryptic/generic binaries
    if let Some(ref exe) = exe_filename {
        if let Some(known) = known_friendly_name_for_exe(exe) {
            return FriendlyAppName {
                display_name: known.to_owned(),
                exe_filename,
            };
        }
    } else if let Some(known) = known_friendly_name_for_exe(trimmed_fb) {
        return FriendlyAppName {
            display_name: known.to_owned(),
            exe_filename: None,
        };
    }

    // 2. If the caller already gave a real non-`.exe` display title (e.g., saved session title
    //    "Cyberpunk 2077" with `exe_path = Some("...\\Cyberpunk2077.exe")`), preserve it!
    if !trimmed_fb.is_empty() && !trimmed_fb.to_ascii_lowercase().ends_with(".exe") {
        let is_same_as_stem = exe_filename
            .as_deref()
            .is_some_and(|e| stem_from_exe_name(e).eq_ignore_ascii_case(trimmed_fb));
        if !is_same_as_stem {
            return FriendlyAppName {
                display_name: trimmed_fb.to_owned(),
                exe_filename,
            };
        }
    }

    // 3. Cached read-only Windows PE FileDescription / ProductName lookup for local `.exe` paths
    if let Some(path) = exe_path {
        if let Some(norm_key) = normalize_local_exe_path(path) {
            if let Ok(mut cache) = global_pe_name_cache().lock() {
                if let Some(cached) = cache.get(&norm_key) {
                    if let Some(ref pe_name) = cached {
                        return FriendlyAppName {
                            display_name: pe_name.clone(),
                            exe_filename,
                        };
                    }
                } else {
                    drop(cache);
                    let extracted = extract_pe_friendly_name_safe(path);
                    if let Ok(mut cache2) = global_pe_name_cache().lock() {
                        cache2.insert(norm_key, extracted.clone());
                    }
                    if let Some(pe_name) = extracted {
                        return FriendlyAppName {
                            display_name: pe_name,
                            exe_filename,
                        };
                    }
                }
            }
        }
    }

    // 4. Clean fallback to `.exe` stem (or raw name if not `.exe`)
    let fallback_display = if let Some(ref exe) = exe_filename {
        let stem = stem_from_exe_name(exe);
        if stem.is_empty() {
            exe.clone()
        } else {
            stem
        }
    } else if !trimmed_fb.is_empty() {
        trimmed_fb.to_owned()
    } else {
        "Unknown".to_owned()
    };

    FriendlyAppName {
        display_name: fallback_display,
        exe_filename,
    }
}

/// Renders the friendly display name prominently with the `.exe` filename subtly underneath
/// using a single tight `LayoutJob` so it never stretches width inside `horizontal_wrapped` rows.
pub fn render_friendly_name_stacked(
    ui: &mut Ui,
    lang: Language,
    name: &FriendlyAppName,
    primary_color: Color32,
) {
    let mut job = egui::text::LayoutJob::default();
    let display_vis = rtl::visual_str(lang, &name.display_name);
    job.append(
        &display_vis,
        0.0,
        egui::TextFormat {
            font_id: egui::FontId::proportional(13.0),
            color: primary_color,
            ..Default::default()
        },
    );
    if name.should_show_exe_subtitle() {
        if let Some(ref exe) = name.exe_filename {
            job.append(
                "\n",
                0.0,
                egui::TextFormat {
                    font_id: egui::FontId::proportional(10.0),
                    color: Palette::TEXT_MUTED,
                    ..Default::default()
                },
            );
            job.append(
                exe,
                0.0,
                egui::TextFormat {
                    font_id: egui::FontId::proportional(10.5),
                    color: Palette::TEXT_MUTED,
                    ..Default::default()
                },
            );
        }
    }
    ui.add(egui::Label::new(job).wrap_mode(egui::TextWrapMode::Extend));
}

/// Renders the friendly display name prominently with the `.exe` filename subtly beside it
/// for compact single-row headers and cards.
pub fn render_friendly_name_inline(
    ui: &mut Ui,
    lang: Language,
    name: &FriendlyAppName,
    primary_color: Color32,
) {
    rtl::strong(ui, lang, &name.display_name, primary_color);
    if name.should_show_exe_subtitle() {
        if let Some(ref exe) = name.exe_filename {
            ui.label(
                RichText::new(format!("({exe})"))
                    .size(11.0)
                    .color(Palette::TEXT_MUTED),
            );
        }
    }
}

#[cfg(windows)]
mod win_version {
    use super::sanitize_pe_display_name;
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    #[link(name = "version")]
    extern "system" {
        fn GetFileVersionInfoSizeW(lptstr_filename: *const u16, lpdw_handle: *mut u32) -> u32;
        fn GetFileVersionInfoW(
            lptstr_filename: *const u16,
            dw_handle: u32,
            dw_len: u32,
            lp_data: *mut c_void,
        ) -> i32;
        fn VerQueryValueW(
            p_block: *const c_void,
            lp_sub_block: *const u16,
            lplp_buffer: *mut *mut c_void,
            pu_len: *mut u32,
        ) -> i32;
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        let mut out: Vec<u16> = s.encode_utf16().collect();
        out.push(0);
        out
    }

    fn query_string_value(block: &[u8], sub_block: &str) -> Option<String> {
        let sub_w = to_wide_null(sub_block);
        let mut ptr: *mut c_void = std::ptr::null_mut();
        let mut len: u32 = 0;
        let ok = unsafe {
            VerQueryValueW(
                block.as_ptr().cast::<c_void>(),
                sub_w.as_ptr(),
                &mut ptr,
                &mut len,
            )
        };
        if ok == 0 || ptr.is_null() || len == 0 {
            return None;
        }
        let max_chars = (len as usize).min(256);
        let slice = unsafe { std::slice::from_raw_parts(ptr.cast::<u16>(), max_chars) };
        let nul_pos = slice.iter().position(|&u| u == 0).unwrap_or(slice.len());
        let decoded = String::from_utf16_lossy(&slice[..nul_pos]);
        sanitize_pe_display_name(&decoded)
    }

    pub fn read_pe_version_display_name(path: &Path) -> Option<String> {
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut handle: u32 = 0;
        let size = unsafe { GetFileVersionInfoSizeW(wide.as_ptr(), &mut handle) };
        if size == 0 || size > 4 * 1024 * 1024 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let ok = unsafe {
            GetFileVersionInfoW(
                wide.as_ptr(),
                handle,
                size,
                buf.as_mut_ptr().cast::<c_void>(),
            )
        };
        if ok == 0 {
            return None;
        }

        // Collect translation table (lang_id, codepage) pairs, then fallback standard pairs
        let mut codepages: Vec<(u16, u16)> = Vec::new();
        let trans_sub = to_wide_null(r"\VarFileInfo\Translation");
        let mut trans_ptr: *mut c_void = std::ptr::null_mut();
        let mut trans_len: u32 = 0;
        let has_trans = unsafe {
            VerQueryValueW(
                buf.as_ptr().cast::<c_void>(),
                trans_sub.as_ptr(),
                &mut trans_ptr,
                &mut trans_len,
            )
        };
        if has_trans != 0 && !trans_ptr.is_null() && trans_len >= 4 {
            let pair_count = ((trans_len as usize) / 4).min(8);
            let pairs =
                unsafe { std::slice::from_raw_parts(trans_ptr.cast::<[u16; 2]>(), pair_count) };
            for &[lang_id, cp] in pairs {
                codepages.push((lang_id, cp));
            }
        }
        for fallback in [(0x0409, 0x04B0), (0x0409, 0x04E4), (0x0000, 0x04B0)] {
            if !codepages.contains(&fallback) {
                codepages.push(fallback);
            }
        }

        // Prefer FileDescription first, then ProductName
        for field in ["FileDescription", "ProductName"] {
            for &(lang_id, cp) in &codepages {
                let key = format!(r"\StringFileInfo\{lang_id:04x}{cp:04x}\{field}");
                if let Some(name) = query_string_value(&buf, &key) {
                    return Some(name);
                }
            }
        }
        None
    }
}
