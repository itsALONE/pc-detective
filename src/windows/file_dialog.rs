//! Native Windows Open/Save file picker for Gaming Profiles (`comdlg32.dll`, zero new crates).
//!
//! Safety guarantees:
//! - Uses `OFN_NOCHANGEDIR` so opening/saving never alters the process current working directory.
//! - Never loads, parses, or executes any selected file — only returns the chosen `PathBuf`.
//! - All Phase 4B JSON validation, compatibility checks, and explicit import review gates run
//!   strictly after a file is chosen.

use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileDialogOutcome {
    Selected(PathBuf),
    Cancelled,
    Error(String),
}

/// Abstract file-dialog provider enabling deterministic testing of selection, cancellation,
/// and invalid-file handling without blocking on OS modal dialogs.
pub trait ProfileFileDialogProvider {
    fn open_profile_json(&self, title: &str) -> FileDialogOutcome;
    fn save_profile_json(&self, title: &str, suggested_file_name: &str) -> FileDialogOutcome;
}

/// Native Win32 `comdlg32.dll` implementation (`GetOpenFileNameW` / `GetSaveFileNameW`).
#[derive(Debug, Default, Clone, Copy)]
pub struct NativeWin32FileDialogProvider;

impl ProfileFileDialogProvider for NativeWin32FileDialogProvider {
    fn open_profile_json(&self, title: &str) -> FileDialogOutcome {
        native_open_profile_json(title)
    }

    fn save_profile_json(&self, title: &str, suggested_file_name: &str) -> FileDialogOutcome {
        native_save_profile_json(title, suggested_file_name)
    }
}

/// Deterministic mock file dialog provider for unit/integration testing.
#[derive(Debug, Clone)]
pub struct MockFileDialogProvider {
    pub open_outcome: FileDialogOutcome,
    pub save_outcome: FileDialogOutcome,
}

impl ProfileFileDialogProvider for MockFileDialogProvider {
    fn open_profile_json(&self, _title: &str) -> FileDialogOutcome {
        self.open_outcome.clone()
    }

    fn save_profile_json(&self, _title: &str, _suggested_file_name: &str) -> FileDialogOutcome {
        self.save_outcome.clone()
    }
}

/// Sanitize a profile name into a safe Windows filename stem (`.json` appended by caller).
pub fn sanitize_suggested_filename(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(64) + 5);
    for ch in raw.trim().chars().take(60) {
        if !ch.is_control() && !matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
            out.push(ch);
        }
    }
    let stem = out.trim().trim_matches('.');
    if stem.is_empty() {
        "pcdx_profile.json".to_string()
    } else if stem.to_ascii_lowercase().ends_with(".json") {
        stem.to_string()
    } else {
        format!("{stem}.json")
    }
}

#[cfg(target_os = "windows")]
mod win32_impl {
    use super::{sanitize_suggested_filename, FileDialogOutcome};
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::path::PathBuf;

    const OFN_OVERWRITEPROMPT: u32 = 0x0000_0002;
    const OFN_NOCHANGEDIR: u32 = 0x0000_0008;
    const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
    const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;
    const OFN_EXPLORER: u32 = 0x0008_0000;

    #[repr(C)]
    struct OpenFileNameW {
        l_struct_size: u32,
        hwnd_owner: isize,
        h_instance: isize,
        lpstr_filter: *const u16,
        lpstr_custom_filter: *mut u16,
        n_max_cust_filter: u32,
        n_filter_index: u32,
        lpstr_file: *mut u16,
        n_max_file: u32,
        lpstr_file_title: *mut u16,
        n_max_file_title: u32,
        lpstr_initial_dir: *const u16,
        lpstr_title: *const u16,
        flags: u32,
        n_file_offset: u16,
        n_file_extension: u16,
        lpstr_def_ext: *const u16,
        l_cust_data: isize,
        lpfn_hook: isize,
        lp_template_name: *const u16,
        pv_reserved: *mut core::ffi::c_void,
        dw_reserved: u32,
        flags_ex: u32,
    }

    #[link(name = "comdlg32")]
    extern "system" {
        fn GetOpenFileNameW(lpofn: *mut OpenFileNameW) -> i32;
        fn GetSaveFileNameW(lpofn: *mut OpenFileNameW) -> i32;
        fn CommDlgExtendedError() -> u32;
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn json_filter_wide() -> Vec<u16> {
        "PC Detective X Profile (*.json)\0*.json\0All Files (*.*)\0*.*\0\0"
            .encode_utf16()
            .collect()
    }

    fn extract_path(buf: &[u16]) -> Option<PathBuf> {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        if len == 0 {
            return None;
        }
        Some(PathBuf::from(OsString::from_wide(&buf[..len])))
    }

    pub fn open_dialog(title: &str) -> FileDialogOutcome {
        let filter = json_filter_wide();
        let title_w = to_wide_null(title);
        let def_ext = to_wide_null("json");
        let mut file_buf = vec![0u16; 4096];

        let mut ofn = OpenFileNameW {
            l_struct_size: std::mem::size_of::<OpenFileNameW>() as u32,
            hwnd_owner: 0,
            h_instance: 0,
            lpstr_filter: filter.as_ptr(),
            lpstr_custom_filter: std::ptr::null_mut(),
            n_max_cust_filter: 0,
            n_filter_index: 1,
            lpstr_file: file_buf.as_mut_ptr(),
            n_max_file: file_buf.len() as u32,
            lpstr_file_title: std::ptr::null_mut(),
            n_max_file_title: 0,
            lpstr_initial_dir: std::ptr::null(),
            lpstr_title: title_w.as_ptr(),
            flags: OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
            n_file_offset: 0,
            n_file_extension: 0,
            lpstr_def_ext: def_ext.as_ptr(),
            l_cust_data: 0,
            lpfn_hook: 0,
            lp_template_name: std::ptr::null(),
            pv_reserved: std::ptr::null_mut(),
            dw_reserved: 0,
            flags_ex: 0,
        };

        let ok = unsafe { GetOpenFileNameW(&mut ofn) };
        if ok != 0 {
            extract_path(&file_buf)
                .map_or(FileDialogOutcome::Cancelled, FileDialogOutcome::Selected)
        } else {
            let err = unsafe { CommDlgExtendedError() };
            if err == 0 {
                FileDialogOutcome::Cancelled
            } else {
                FileDialogOutcome::Error(format!(
                    "Windows Open File Dialog failed (code 0x{err:04X})."
                ))
            }
        }
    }

    pub fn save_dialog(title: &str, suggested_file_name: &str) -> FileDialogOutcome {
        let filter = json_filter_wide();
        let title_w = to_wide_null(title);
        let def_ext = to_wide_null("json");
        let suggested = sanitize_suggested_filename(suggested_file_name);
        let mut file_buf = vec![0u16; 4096];
        for (slot, unit) in file_buf.iter_mut().zip(suggested.encode_utf16()) {
            *slot = unit;
        }

        let mut ofn = OpenFileNameW {
            l_struct_size: std::mem::size_of::<OpenFileNameW>() as u32,
            hwnd_owner: 0,
            h_instance: 0,
            lpstr_filter: filter.as_ptr(),
            lpstr_custom_filter: std::ptr::null_mut(),
            n_max_cust_filter: 0,
            n_filter_index: 1,
            lpstr_file: file_buf.as_mut_ptr(),
            n_max_file: file_buf.len() as u32,
            lpstr_file_title: std::ptr::null_mut(),
            n_max_file_title: 0,
            lpstr_initial_dir: std::ptr::null(),
            lpstr_title: title_w.as_ptr(),
            flags: OFN_EXPLORER | OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR,
            n_file_offset: 0,
            n_file_extension: 0,
            lpstr_def_ext: def_ext.as_ptr(),
            l_cust_data: 0,
            lpfn_hook: 0,
            lp_template_name: std::ptr::null(),
            pv_reserved: std::ptr::null_mut(),
            dw_reserved: 0,
            flags_ex: 0,
        };

        let ok = unsafe { GetSaveFileNameW(&mut ofn) };
        if ok != 0 {
            extract_path(&file_buf)
                .map_or(FileDialogOutcome::Cancelled, FileDialogOutcome::Selected)
        } else {
            let err = unsafe { CommDlgExtendedError() };
            if err == 0 {
                FileDialogOutcome::Cancelled
            } else {
                FileDialogOutcome::Error(format!(
                    "Windows Save File Dialog failed (code 0x{err:04X})."
                ))
            }
        }
    }
}

pub fn native_open_profile_json(title: &str) -> FileDialogOutcome {
    #[cfg(target_os = "windows")]
    {
        win32_impl::open_dialog(title)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = title;
        FileDialogOutcome::Error("Native Windows file dialog is available on Windows only.".into())
    }
}

pub fn native_save_profile_json(title: &str, suggested_file_name: &str) -> FileDialogOutcome {
    #[cfg(target_os = "windows")]
    {
        win32_impl::save_dialog(title, suggested_file_name)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (title, suggested_file_name);
        FileDialogOutcome::Error("Native Windows file dialog is available on Windows only.".into())
    }
}
