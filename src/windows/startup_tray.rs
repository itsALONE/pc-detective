//! Opt-in, per-user startup and tray. Never modifies machine-wide startup policies.

/// Embedded multi-resolution (`16..=256`) PC Detective Windows `.ico` asset used across
/// the application window icon, system tray icon, PE executable resource, and installer.
pub const EMBEDDED_APP_ICON_ICO: &[u8] = include_bytes!("../../assets/pc_detective.ico");

/// Lists the icon frame dimensions (`width x height`) stored inside a standard Windows `.ico` blob.
pub fn parse_ico_entry_sizes(ico: &[u8]) -> Result<Vec<(u32, u32)>, String> {
    if ico.len() < 6 {
        return Err("ICO blob too small".into());
    }
    let reserved = u16::from_le_bytes([ico[0], ico[1]]);
    let ico_type = u16::from_le_bytes([ico[2], ico[3]]);
    let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
    if reserved != 0 || ico_type != 1 || count == 0 || ico.len() < 6 + count * 16 {
        return Err("Invalid ICO header".into());
    }
    let mut sizes = Vec::with_capacity(count);
    for idx in 0..count {
        let off = 6 + idx * 16;
        let w = if ico[off] == 0 { 256 } else { ico[off] as u32 };
        let h = if ico[off + 1] == 0 {
            256
        } else {
            ico[off + 1] as u32
        };
        sizes.push((w, h));
    }
    Ok(sizes)
}

/// Decodes a 32-bit uncompressed DIB frame from `EMBEDDED_APP_ICON_ICO` closest to `preferred_size`
/// into top-down RGBA bytes (`width * height * 4`) with zero external image crate dependencies.
pub fn decode_embedded_app_icon_rgba(preferred_size: u32) -> Result<(Vec<u8>, u32, u32), String> {
    let ico = EMBEDDED_APP_ICON_ICO;
    if ico.len() < 6 {
        return Err("Embedded ICO too small".into());
    }
    let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
    if count == 0 || ico.len() < 6 + count * 16 {
        return Err("Invalid embedded ICO directory".into());
    }

    let mut best: Option<(u32, usize, usize, u32, u32)> = None;
    for idx in 0..count {
        let dir = 6 + idx * 16;
        let w = if ico[dir] == 0 { 256 } else { ico[dir] as u32 };
        let h = if ico[dir + 1] == 0 {
            256
        } else {
            ico[dir + 1] as u32
        };
        let bytes_in_res =
            u32::from_le_bytes([ico[dir + 8], ico[dir + 9], ico[dir + 10], ico[dir + 11]]) as usize;
        let img_off =
            u32::from_le_bytes([ico[dir + 12], ico[dir + 13], ico[dir + 14], ico[dir + 15]])
                as usize;
        let Some(img_end) = img_off.checked_add(bytes_in_res) else {
            continue;
        };
        if img_end > ico.len() || bytes_in_res < 40 {
            continue;
        }
        let slice = &ico[img_off..img_end];
        // Skip PNG-encoded frames (magic 89 50 4E 47) — pick uncompressed 32bpp BITMAPINFOHEADER DIBs
        if slice.starts_with(&[0x89, b'P', b'N', b'G']) {
            continue;
        }
        let hdr_size = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]) as usize;
        let bpp = u16::from_le_bytes([slice[14], slice[15]]);
        let compression = u32::from_le_bytes([slice[16], slice[17], slice[18], slice[19]]);
        let xor_bytes = (w as usize) * (h as usize) * 4;
        if hdr_size < 40 || bpp != 32 || compression != 0 || slice.len() < hdr_size + xor_bytes {
            continue;
        }
        let dist = w.abs_diff(preferred_size);
        if best.is_none_or(|(best_dist, ..)| dist < best_dist) {
            best = Some((dist, img_off + hdr_size, xor_bytes, w, h));
        }
    }

    let (_, px_off, xor_bytes, w, h) =
        best.ok_or_else(|| "No decodable 32bpp DIB frame found in embedded ICO".to_string())?;
    let bgra = &ico[px_off..px_off + xor_bytes];
    let mut rgba = vec![0u8; xor_bytes];
    let row_bytes = (w as usize) * 4;
    for y in 0..(h as usize) {
        let src_row = ((h as usize) - 1 - y) * row_bytes;
        let dst_row = y * row_bytes;
        for x in 0..(w as usize) {
            let s = src_row + x * 4;
            let d = dst_row + x * 4;
            rgba[d] = bgra[s + 2]; // R
            rgba[d + 1] = bgra[s + 1]; // G
            rgba[d + 2] = bgra[s]; // B
            rgba[d + 3] = bgra[s + 3]; // A
        }
    }
    Ok((rgba, w, h))
}

/// Returns the embedded PC Detective icon ready for `egui::ViewportBuilder::with_icon`.
pub fn load_egui_window_icon() -> Option<egui::IconData> {
    let (rgba, width, height) = decode_embedded_app_icon_rgba(64).ok()?;
    Some(egui::IconData {
        rgba,
        width,
        height,
    })
}

/// Formats the per-user HKCU Run command line so PC Detective boots silently into the system tray.
pub fn format_autostart_command(exe_path: &std::path::Path) -> String {
    format!("\"{}\" --minimized", exe_path.display())
}

#[cfg(windows)]
pub struct SystemTray {
    pub icon: tray_icon::TrayIcon,
    pub show_id: tray_icon::menu::MenuId,
    pub quit_id: tray_icon::menu::MenuId,
}

#[cfg(windows)]
pub fn create_tray() -> Result<SystemTray, String> {
    use tray_icon::{
        menu::{Menu, MenuItem},
        Icon, TrayIconBuilder,
    };
    let icon = match decode_embedded_app_icon_rgba(32) {
        Ok((rgba, w, h)) => Icon::from_rgba(rgba, w, h).map_err(|e| e.to_string())?,
        Err(_) => {
            let mut pixels = vec![0u8; 16 * 16 * 4];
            for y in 0..16 {
                for x in 0..16 {
                    let off = ((y * 16 + x) * 4) as usize;
                    pixels[off..off + 4].copy_from_slice(&[117, 62, 194, 255]);
                }
            }
            Icon::from_rgba(pixels, 16, 16).map_err(|e| e.to_string())?
        }
    };
    let menu = Menu::new();
    let show = MenuItem::new("Show PC Detective", true, None);
    let quit = MenuItem::new("Exit PC Detective", true, None);
    menu.append_items(&[&show, &quit])
        .map_err(|e| e.to_string())?;
    let tray = TrayIconBuilder::new()
        .with_icon(icon)
        .with_menu(Box::new(menu))
        .with_tooltip("PC Detective — local monitoring")
        .build()
        .map_err(|e| e.to_string())?;
    Ok(SystemTray {
        icon: tray,
        show_id: show.id().clone(),
        quit_id: quit.id().clone(),
    })
}

#[cfg(not(windows))]
pub struct SystemTray;
#[cfg(not(windows))]
pub fn create_tray() -> Result<SystemTray, String> {
    Err("Windows only".into())
}

/// Read-only check for whether the per-user `HKCU\...\Run\PCDetectiveX` startup entry exists.
#[cfg(windows)]
pub fn is_start_with_windows_registered() -> bool {
    type Hkey = isize;
    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hkey: Hkey,
            subkey: *const u16,
            options: u32,
            access: u32,
            result: *mut Hkey,
        ) -> i32;
        fn RegQueryValueExW(
            hkey: Hkey,
            name: *const u16,
            reserved: *const u32,
            kind: *mut u32,
            data: *mut u8,
            size: *mut u32,
        ) -> i32;
        fn RegCloseKey(hkey: Hkey) -> i32;
    }
    const HKCU: isize = 0x80000001u32 as isize;
    const KEY_QUERY_VALUE: u32 = 0x0001;
    let key_name: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Run"
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let value_name: Vec<u16> = "PCDetectiveX".encode_utf16().chain(Some(0)).collect();
    let mut key = 0isize;
    let open = unsafe { RegOpenKeyExW(HKCU, key_name.as_ptr(), 0, KEY_QUERY_VALUE, &mut key) };
    if open != 0 {
        return false;
    }
    let mut kind = 0u32;
    let mut size = 0u32;
    let q = unsafe {
        RegQueryValueExW(
            key,
            value_name.as_ptr(),
            std::ptr::null(),
            &mut kind,
            std::ptr::null_mut(),
            &mut size,
        )
    };
    let _ = unsafe { RegCloseKey(key) };
    q == 0 && size > 2
}

#[cfg(not(windows))]
pub fn is_start_with_windows_registered() -> bool {
    false
}

/// Set or remove the HKCU Run entry only on explicit user action.
/// Disabled automatically when Safe Mode is active.
#[cfg(windows)]
pub fn set_start_with_windows(enabled: bool) -> Result<(), String> {
    set_start_with_windows_with_guard(enabled, false)
}

#[cfg(windows)]
pub fn set_start_with_windows_with_guard(enabled: bool, safe_mode: bool) -> Result<(), String> {
    if safe_mode {
        return Err("Startup registry modification is disabled while Safe Mode is active.".into());
    }
    use std::os::windows::ffi::OsStrExt;
    type Hkey = isize;
    #[link(name = "advapi32")]
    extern "system" {
        fn RegCreateKeyExW(
            hkey: Hkey,
            subkey: *const u16,
            reserved: u32,
            class: *const u16,
            options: u32,
            access: u32,
            security: *const std::ffi::c_void,
            result: *mut Hkey,
            disposition: *mut u32,
        ) -> i32;
        fn RegOpenKeyExW(
            hkey: Hkey,
            subkey: *const u16,
            options: u32,
            access: u32,
            result: *mut Hkey,
        ) -> i32;
        fn RegSetValueExW(
            hkey: Hkey,
            name: *const u16,
            reserved: u32,
            kind: u32,
            data: *const u8,
            size: u32,
        ) -> i32;
        fn RegDeleteValueW(hkey: Hkey, name: *const u16) -> i32;
        fn RegCloseKey(hkey: Hkey) -> i32;
    }
    const HKCU: isize = 0x80000001u32 as isize;
    const KEY_SET_VALUE: u32 = 0x0002;
    const REG_SZ: u32 = 1;
    let key_name: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Run"
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let value_name: Vec<u16> = "PCDetectiveX".encode_utf16().chain(Some(0)).collect();
    let mut key = 0isize;
    let status = if enabled {
        let mut disposition = 0;
        unsafe {
            RegCreateKeyExW(
                HKCU,
                key_name.as_ptr(),
                0,
                std::ptr::null(),
                0,
                KEY_SET_VALUE,
                std::ptr::null(),
                &mut key,
                &mut disposition,
            )
        }
    } else {
        // Disabling autostart never creates the Run key if it does not already exist.
        let open_status =
            unsafe { RegOpenKeyExW(HKCU, key_name.as_ptr(), 0, KEY_SET_VALUE, &mut key) };
        if open_status == 2 {
            return Ok(());
        }
        open_status
    };
    if status != 0 {
        return Err(format!(
            "Cannot access per-user startup registry key: {status}"
        ));
    }
    let result = if enabled {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let command = format_autostart_command(&exe);
        let bytes: Vec<u16> = std::ffi::OsStr::new(&command)
            .encode_wide()
            .chain(Some(0))
            .collect();
        unsafe {
            RegSetValueExW(
                key,
                value_name.as_ptr(),
                0,
                REG_SZ,
                bytes.as_ptr().cast(),
                (bytes.len() * 2) as u32,
            )
        }
    } else {
        let r = unsafe { RegDeleteValueW(key, value_name.as_ptr()) };
        if r == 2 {
            0
        } else {
            r
        } // ERROR_FILE_NOT_FOUND is already disabled
    };
    let _ = unsafe { RegCloseKey(key) };
    if result == 0 {
        Ok(())
    } else {
        Err(format!("Registry access failed: {result}"))
    }
}

#[cfg(not(windows))]
pub fn set_start_with_windows(_enabled: bool) -> Result<(), String> {
    Err("Windows only".into())
}

#[cfg(not(windows))]
pub fn set_start_with_windows_with_guard(_enabled: bool, safe_mode: bool) -> Result<(), String> {
    if safe_mode {
        return Err("Startup registry modification is disabled while Safe Mode is active.".into());
    }
    Err("Windows only".into())
}
