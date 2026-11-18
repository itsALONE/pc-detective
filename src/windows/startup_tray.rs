//! Opt-in, per-user startup and tray. Never modifies machine-wide startup policies.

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
    let mut pixels = vec![0u8; 16 * 16 * 4];
    for y in 0..16 {
        for x in 0..16 {
            let off = ((y * 16 + x) * 4) as usize;
            let color = if (x > 4 && x < 11 && y > 4 && y < 11) || x == y || x + y == 15 {
                [56, 189, 248, 255]
            } else {
                [9, 15, 28, 255]
            };
            pixels[off..off + 4].copy_from_slice(&color);
        }
    }
    let icon = Icon::from_rgba(pixels, 16, 16).map_err(|e| e.to_string())?;
    let menu = Menu::new();
    let show = MenuItem::new("Show PC Detective X", true, None);
    let quit = MenuItem::new("Exit PC Detective X", true, None);
    menu.append_items(&[&show, &quit])
        .map_err(|e| e.to_string())?;
    let tray = TrayIconBuilder::new()
        .with_icon(icon)
        .with_menu(Box::new(menu))
        .with_tooltip("PC Detective X — local monitoring")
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
        let command = format!("\"{}\"", exe.display());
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
