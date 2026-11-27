const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
const KEY_READ: u32 = 0x0002_0019;
const REG_DWORD: u32 = 4;
const ERROR_SUCCESS: i32 = 0;
const ERROR_FILE_NOT_FOUND: i32 = 2;
const ERROR_PATH_NOT_FOUND: i32 = 3;

#[link(name = "advapi32")]
extern "system" {
    fn RegOpenKeyExW(
        hkey: isize,
        sub_key: *const u16,
        ul_options: u32,
        sam_desired: u32,
        phk_result: *mut isize,
    ) -> i32;
    fn RegQueryValueExW(
        hkey: isize,
        value_name: *const u16,
        reserved: *mut u32,
        value_type: *mut u32,
        data: *mut u8,
        data_len: *mut u32,
    ) -> i32;
    fn RegCloseKey(hkey: isize) -> i32;
}

fn wide_z(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn read_policy_dword(root: isize, subkey: &str, value_name: &str) -> Result<Option<u32>, String> {
    let subkey_w = wide_z(subkey);
    let value_w = wide_z(value_name);
    let mut hkey: isize = 0;
    let open_rc = unsafe { RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey) };
    if open_rc == ERROR_FILE_NOT_FOUND || open_rc == ERROR_PATH_NOT_FOUND {
        return Ok(None);
    }
    if open_rc != ERROR_SUCCESS || hkey == 0 {
        return Err(format!(
            "Animation policy registry access failed: {open_rc}"
        ));
    }
    let mut val_type: u32 = 0;
    let mut buf = [0u8; 4];
    let mut len: u32 = 4;
    let query_rc = unsafe {
        RegQueryValueExW(
            hkey,
            value_w.as_ptr(),
            std::ptr::null_mut(),
            &mut val_type,
            buf.as_mut_ptr(),
            &mut len,
        )
    };
    unsafe {
        RegCloseKey(hkey);
    }
    if query_rc == ERROR_SUCCESS && val_type == REG_DWORD && len == 4 {
        Ok(Some(u32::from_le_bytes(buf)))
    } else if query_rc == ERROR_FILE_NOT_FOUND {
        Ok(None)
    } else {
        Err(format!("Unreadable animation policy: {query_rc}"))
    }
}

pub fn animation_policy_controlled() -> Result<bool, String> {
    const EXPLORER_POLICIES: &str =
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer";
    const VALUE_NAME: &str = "TurnOffSPIAnimations";
    let hklm = read_policy_dword(HKEY_LOCAL_MACHINE, EXPLORER_POLICIES, VALUE_NAME)?;
    let hkcu = read_policy_dword(HKEY_CURRENT_USER, EXPLORER_POLICIES, VALUE_NAME)?;
    Ok(matches!(hklm, Some(v) if v != 0) || matches!(hkcu, Some(v) if v != 0))
}
