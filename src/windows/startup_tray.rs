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

/// Finds the uncompressed 32bpp DIB frame inside `EMBEDDED_APP_ICON_ICO` closest to `preferred_size`.
fn find_embedded_app_icon_dib(
    preferred_size: u32,
) -> Result<(&'static [u8], usize, u32, u32), String> {
    let ico = EMBEDDED_APP_ICON_ICO;
    if ico.len() < 6 {
        return Err("Embedded ICO too small".into());
    }
    let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
    if count == 0 || ico.len() < 6 + count * 16 {
        return Err("Invalid embedded ICO directory".into());
    }

    let mut best: Option<(u32, &'static [u8], usize, u32, u32)> = None;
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
            best = Some((dist, slice, hdr_size, w, h));
        }
    }

    best.map(|(_, slice, hdr_size, w, h)| (slice, hdr_size, w, h))
        .ok_or_else(|| "No decodable 32bpp DIB frame found in embedded ICO".to_string())
}

/// Decodes a 32-bit uncompressed DIB frame from `EMBEDDED_APP_ICON_ICO` closest to `preferred_size`
/// into top-down RGBA bytes (`width * height * 4`) with zero external image crate dependencies.
pub fn decode_embedded_app_icon_rgba(preferred_size: u32) -> Result<(Vec<u8>, u32, u32), String> {
    let (slice, hdr_size, w, h) = find_embedded_app_icon_dib(preferred_size)?;
    let xor_bytes = (w as usize) * (h as usize) * 4;
    let bgra = &slice[hdr_size..hdr_size + xor_bytes];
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

/// Native system tray window class name (untitled hidden window so single-instance
/// title matching never confuses it with the main GUI window).
pub const TRAY_WINDOW_CLASS: &str = "PcdxTrayWindowClass";
/// Menu command ID for "Show PC Detective" in the native system tray context menu.
pub const TRAY_MENU_ID_SHOW: usize = 1001;
/// Menu command ID for "Exit PC Detective" in the native system tray context menu.
pub const TRAY_MENU_ID_EXIT: usize = 1002;

/// User actions emitted by the native system tray icon and popup menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    Show,
    Quit,
}

#[cfg(windows)]
mod native_tray {
    use super::{
        find_embedded_app_icon_dib, TrayAction, TRAY_MENU_ID_EXIT, TRAY_MENU_ID_SHOW,
        TRAY_WINDOW_CLASS,
    };
    use crossbeam_channel::{unbounded, Receiver, Sender};
    use std::sync::{
        atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering},
        Arc,
    };
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        GetLastError, ERROR_CLASS_ALREADY_EXISTS, HINSTANCE, HWND, LPARAM, LRESULT, POINT, WPARAM,
    };
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreateIconFromResourceEx, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
        DestroyIcon, DestroyMenu, DestroyWindow, FindWindowW, GetCursorPos, GetWindowLongPtrW,
        KillTimer, LoadIconW, PostMessageW, RegisterWindowMessageW, SetForegroundWindow, SetTimer,
        SetWindowLongPtrW, TrackPopupMenu, CREATESTRUCTW, CW_USEDEFAULT, GWLP_USERDATA, HICON,
        IDI_APPLICATION, LR_DEFAULTCOLOR, MF_STRING, TPM_BOTTOMALIGN, TPM_LEFTALIGN,
        TPM_RIGHTBUTTON, WM_APP, WM_COMMAND, WM_CONTEXTMENU, WM_DESTROY, WM_LBUTTONDBLCLK,
        WM_LBUTTONUP, WM_NCCREATE, WM_NULL, WM_RBUTTONUP, WM_TIMER, WS_EX_NOACTIVATE,
        WS_EX_TOOLWINDOW, WS_OVERLAPPED,
    };

    #[repr(C)]
    struct RawWndClassW {
        style: u32,
        lpfn_wnd_proc: Option<unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT>,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: HINSTANCE,
        h_icon: HICON,
        h_cursor: *mut std::ffi::c_void,
        hbr_background: *mut std::ffi::c_void,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
    }

    #[link(name = "user32")]
    extern "system" {
        fn RegisterClassW(lp_wnd_class: *const RawWndClassW) -> u16;
    }

    const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
    const TIMER_HIDDEN_PUMP_ID: usize = 1;
    const HIDDEN_PUMP_INTERVAL_MS: u32 = 500;
    /// While hidden in tray with no active game capture or update download, wake only every 4 ticks
    /// (`2000 ms`) instead of every `500 ms` (75% fewer background wakeups, near-zero idle CPU).
    const HIDDEN_PUMP_IDLE_DIVIDER: u32 = 4;
    static NEXT_TRAY_ID: AtomicU32 = AtomicU32::new(1);

    struct TrayWindowState {
        tray_id: u32,
        hicon: HICON,
        tooltip: String,
        taskbar_created_msg: u32,
        action_tx: Sender<TrayAction>,
        main_hwnd: Arc<AtomicIsize>,
        hidden_pump_active: Arc<AtomicBool>,
        hidden_pump_fast: Arc<AtomicBool>,
        arabic_menu: Arc<AtomicBool>,
        idle_tick_counter: AtomicU32,
        shell_icon_registered: Arc<AtomicBool>,
    }

    pub struct SystemTray {
        hwnd: isize,
        hicon: isize,
        tray_id: u32,
        action_rx: Receiver<TrayAction>,
        main_hwnd: Arc<AtomicIsize>,
        hidden_pump_active: Arc<AtomicBool>,
        hidden_pump_fast: Arc<AtomicBool>,
        arabic_menu: Arc<AtomicBool>,
        shell_icon_registered: Arc<AtomicBool>,
    }

    impl SystemTray {
        pub fn poll_actions(&self) -> Vec<TrayAction> {
            let mut out = Vec::new();
            while let Ok(action) = self.action_rx.try_recv() {
                out.push(action);
            }
            out
        }

        pub fn set_main_hwnd(&self, hwnd: isize) {
            self.main_hwnd.store(hwnd, Ordering::Release);
        }

        pub fn set_hidden_pump_active(&self, active: bool) {
            self.hidden_pump_active.store(active, Ordering::Release);
        }

        pub fn set_hidden_pump_fast(&self, fast: bool) {
            self.hidden_pump_fast.store(fast, Ordering::Release);
        }

        pub fn set_language_arabic(&self, arabic: bool) {
            self.arabic_menu.store(arabic, Ordering::Release);
        }

        pub fn trigger_hidden_wakeup(&self) {
            let main = resolve_main_hwnd(&self.main_hwnd);
            if main != 0 {
                crate::windows::wake_window_paint(main);
            }
        }

        pub fn tray_window_hwnd(&self) -> isize {
            self.hwnd
        }

        pub fn is_shell_icon_registered(&self) -> bool {
            self.shell_icon_registered.load(Ordering::Acquire)
        }
    }

    impl Drop for SystemTray {
        fn drop(&mut self) {
            self.hidden_pump_active.store(false, Ordering::Release);
            unsafe {
                if self.hwnd != 0 {
                    let hwnd = HWND(self.hwnd as *mut _);
                    if self.shell_icon_registered.swap(false, Ordering::AcqRel) {
                        remove_notify_icon(hwnd, self.tray_id);
                    }
                    let _ = DestroyWindow(hwnd);
                    self.hwnd = 0;
                }
                if self.hicon != 0 {
                    let _ = DestroyIcon(HICON(self.hicon as *mut _));
                    self.hicon = 0;
                }
            }
        }
    }

    fn encode_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn resolve_main_hwnd(slot: &AtomicIsize) -> isize {
        let cur = slot.load(Ordering::Acquire);
        if cur != 0 {
            return cur;
        }
        if let Some(found) = crate::windows::find_own_main_window_hwnd() {
            slot.store(found, Ordering::Release);
            return found;
        }
        0
    }

    unsafe fn create_embedded_tray_hicon() -> Result<HICON, String> {
        if let Ok((dib, _, w, h)) = find_embedded_app_icon_dib(32) {
            if let Ok(hicon) = CreateIconFromResourceEx(
                dib,
                true,
                0x0003_0000,
                w as i32,
                h as i32,
                LR_DEFAULTCOLOR,
            ) {
                if !hicon.0.is_null() {
                    return Ok(hicon);
                }
            }
        }
        LoadIconW(None, IDI_APPLICATION)
            .map_err(|e| format!("Failed creating tray icon handle: {e}"))
    }

    unsafe fn build_notify_icon_data(
        hwnd: HWND,
        tray_id: u32,
        hicon: Option<HICON>,
        tooltip: Option<&str>,
    ) -> NOTIFYICONDATAW {
        let mut nid = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: tray_id,
            uFlags: NIF_MESSAGE,
            uCallbackMessage: WM_TRAY_CALLBACK,
            ..Default::default()
        };
        if let Some(icon) = hicon {
            nid.uFlags |= NIF_ICON;
            nid.hIcon = icon;
        }
        if let Some(tip) = tooltip {
            nid.uFlags |= NIF_TIP;
            let wide = encode_wide_nul(tip);
            let max_len = nid.szTip.len().saturating_sub(1);
            for (idx, ch) in wide.into_iter().take(max_len).enumerate() {
                nid.szTip[idx] = ch;
            }
        }
        nid
    }

    unsafe fn is_shell_taskbar_present() -> bool {
        let cls = encode_wide_nul("Shell_TrayWnd");
        FindWindowW(PCWSTR(cls.as_ptr()), PCWSTR::null()).is_ok_and(|h| !h.0.is_null())
    }

    unsafe fn register_notify_icon(hwnd: HWND, tray_id: u32, hicon: HICON, tooltip: &str) -> bool {
        let nid = build_notify_icon_data(hwnd, tray_id, Some(hicon), Some(tooltip));
        Shell_NotifyIconW(NIM_ADD, &nid).as_bool()
    }

    unsafe fn remove_notify_icon(hwnd: HWND, tray_id: u32) {
        let nid = build_notify_icon_data(hwnd, tray_id, None, None);
        let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
    }

    unsafe fn show_context_menu(hwnd: HWND, arabic: bool) {
        let Ok(hmenu) = CreatePopupMenu() else {
            return;
        };
        let show_label = encode_wide_nul(if arabic {
            "إظهار PC Detective"
        } else {
            "Show PC Detective"
        });
        let exit_label = encode_wide_nul(if arabic {
            "إنهاء PC Detective"
        } else {
            "Exit PC Detective"
        });
        let _ = AppendMenuW(
            hmenu,
            MF_STRING,
            TRAY_MENU_ID_SHOW,
            PCWSTR(show_label.as_ptr()),
        );
        let _ = AppendMenuW(
            hmenu,
            MF_STRING,
            TRAY_MENU_ID_EXIT,
            PCWSTR(exit_label.as_ptr()),
        );
        let mut pt = POINT::default();
        let _ = GetCursorPos(&mut pt);
        let _ = SetForegroundWindow(hwnd);
        let _ = TrackPopupMenu(
            hmenu,
            TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON,
            pt.x,
            pt.y,
            0,
            hwnd,
            None,
        );
        let _ = PostMessageW(hwnd, WM_NULL, WPARAM(0), LPARAM(0));
        let _ = DestroyMenu(hmenu);
    }

    unsafe extern "system" fn tray_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if msg == WM_NCCREATE {
            let cs = &*(lparam.0 as *const CREATESTRUCTW);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, cs.lpCreateParams as isize);
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }

        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut TrayWindowState;
        if ptr.is_null() {
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        let state = &*ptr;

        match msg {
            WM_DESTROY => {
                let _ = KillTimer(hwnd, TIMER_HIDDEN_PUMP_ID);
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                drop(Box::from_raw(ptr));
                return LRESULT(0);
            }
            WM_TRAY_CALLBACK => {
                let mouse_msg = (lparam.0 as u32) & 0xFFFF;
                if mouse_msg == WM_LBUTTONUP || mouse_msg == WM_LBUTTONDBLCLK {
                    state.hidden_pump_active.store(false, Ordering::Release);
                    let _ = state.action_tx.send(TrayAction::Show);
                    let main = resolve_main_hwnd(&state.main_hwnd);
                    if main != 0 {
                        crate::windows::show_and_focus_window_handle(main);
                    }
                    return LRESULT(0);
                }
                if mouse_msg == WM_RBUTTONUP || mouse_msg == WM_CONTEXTMENU {
                    show_context_menu(hwnd, state.arabic_menu.load(Ordering::Acquire));
                    return LRESULT(0);
                }
            }
            WM_COMMAND => {
                let cmd_id = wparam.0 & 0xFFFF;
                if cmd_id == TRAY_MENU_ID_SHOW {
                    state.hidden_pump_active.store(false, Ordering::Release);
                    let _ = state.action_tx.send(TrayAction::Show);
                    let main = resolve_main_hwnd(&state.main_hwnd);
                    if main != 0 {
                        crate::windows::show_and_focus_window_handle(main);
                    }
                    return LRESULT(0);
                }
                if cmd_id == TRAY_MENU_ID_EXIT {
                    state.hidden_pump_active.store(false, Ordering::Release);
                    let _ = state.action_tx.send(TrayAction::Quit);
                    let main = resolve_main_hwnd(&state.main_hwnd);
                    if main != 0 {
                        crate::windows::wake_window_paint(main);
                    }
                    return LRESULT(0);
                }
            }
            WM_TIMER if wparam.0 == TIMER_HIDDEN_PUMP_ID => {
                // Retry Shell_NotifyIconW once Explorer's taskbar (`Shell_TrayWnd`) comes up
                // (fixes the classic Windows autostart boot race before Explorer is ready).
                if !state.shell_icon_registered.load(Ordering::Acquire)
                    && is_shell_taskbar_present()
                    && register_notify_icon(hwnd, state.tray_id, state.hicon, &state.tooltip)
                {
                    state.shell_icon_registered.store(true, Ordering::Release);
                }
                if state.hidden_pump_active.load(Ordering::Acquire) {
                    let fast = state.hidden_pump_fast.load(Ordering::Acquire);
                    let tick = state.idle_tick_counter.fetch_add(1, Ordering::Relaxed);
                    if fast || tick.is_multiple_of(HIDDEN_PUMP_IDLE_DIVIDER) {
                        let main = resolve_main_hwnd(&state.main_hwnd);
                        if main != 0 && !crate::windows::is_window_handle_visible(main) {
                            crate::windows::wake_window_paint(main);
                        }
                    }
                }
                return LRESULT(0);
            }
            _ if state.taskbar_created_msg != 0 && msg == state.taskbar_created_msg => {
                if state.shell_icon_registered.swap(false, Ordering::AcqRel) {
                    remove_notify_icon(hwnd, state.tray_id);
                }
                if register_notify_icon(hwnd, state.tray_id, state.hicon, &state.tooltip) {
                    state.shell_icon_registered.store(true, Ordering::Release);
                }
                return LRESULT(0);
            }
            _ => {}
        }

        DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    pub fn create_tray() -> Result<SystemTray, String> {
        unsafe {
            let hmod =
                GetModuleHandleW(None).map_err(|e| format!("GetModuleHandleW failed: {e}"))?;
            let hinstance = HINSTANCE(hmod.0);
            let class_name = encode_wide_nul(TRAY_WINDOW_CLASS);
            let wc = RawWndClassW {
                style: 0,
                lpfn_wnd_proc: Some(tray_wnd_proc),
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                h_instance: hinstance,
                h_icon: HICON::default(),
                h_cursor: std::ptr::null_mut(),
                hbr_background: std::ptr::null_mut(),
                lpsz_menu_name: std::ptr::null(),
                lpsz_class_name: class_name.as_ptr(),
            };
            let atom = RegisterClassW(&wc);
            if atom == 0 && GetLastError() != ERROR_CLASS_ALREADY_EXISTS {
                return Err(format!(
                    "RegisterClassW failed for tray window: {:?}",
                    GetLastError()
                ));
            }

            let hicon = create_embedded_tray_hicon()?;
            let tray_id = NEXT_TRAY_ID.fetch_add(1, Ordering::Relaxed);
            let tooltip = "PC Detective — local monitoring".to_owned();
            let taskbar_msg_name = encode_wide_nul("TaskbarCreated");
            let taskbar_created_msg = RegisterWindowMessageW(PCWSTR(taskbar_msg_name.as_ptr()));
            let (action_tx, action_rx) = unbounded();
            let main_hwnd = Arc::new(AtomicIsize::new(
                crate::windows::find_own_main_window_hwnd().unwrap_or(0),
            ));
            let hidden_pump_active = Arc::new(AtomicBool::new(false));
            let hidden_pump_fast = Arc::new(AtomicBool::new(false));
            let arabic_menu = Arc::new(AtomicBool::new(false));
            let shell_icon_registered = Arc::new(AtomicBool::new(false));

            let boxed_state = Box::new(TrayWindowState {
                tray_id,
                hicon,
                tooltip: tooltip.clone(),
                taskbar_created_msg,
                action_tx,
                main_hwnd: Arc::clone(&main_hwnd),
                hidden_pump_active: Arc::clone(&hidden_pump_active),
                hidden_pump_fast: Arc::clone(&hidden_pump_fast),
                arabic_menu: Arc::clone(&arabic_menu),
                idle_tick_counter: AtomicU32::new(0),
                shell_icon_registered: Arc::clone(&shell_icon_registered),
            });
            let state_ptr = Box::into_raw(boxed_state);

            // Keep title empty (`PCWSTR::null()`) so single-instance window lookup for
            // "PC Detective" never confuses this hidden tray window with the main GUI window.
            let hwnd = match CreateWindowExW(
                WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                PCWSTR(class_name.as_ptr()),
                PCWSTR::null(),
                WS_OVERLAPPED,
                CW_USEDEFAULT,
                0,
                CW_USEDEFAULT,
                0,
                None,
                None,
                hinstance,
                Some(state_ptr as *const std::ffi::c_void),
            ) {
                Ok(h) if !h.0.is_null() => h,
                other => {
                    drop(Box::from_raw(state_ptr));
                    let _ = DestroyIcon(hicon);
                    return Err(format!("CreateWindowExW failed for tray window: {other:?}"));
                }
            };

            // Register immediately when Explorer's taskbar (`Shell_TrayWnd`) is ready. If
            // launching at early Windows boot (or on a secondary desktop without Explorer),
            // keep the tray controller active and auto-register via `TaskbarCreated` / timer
            // as soon as `Shell_TrayWnd` appears.
            if is_shell_taskbar_present() && register_notify_icon(hwnd, tray_id, hicon, &tooltip) {
                shell_icon_registered.store(true, Ordering::Release);
            }

            let _ = SetTimer(hwnd, TIMER_HIDDEN_PUMP_ID, HIDDEN_PUMP_INTERVAL_MS, None);

            Ok(SystemTray {
                hwnd: hwnd.0 as isize,
                hicon: hicon.0 as isize,
                tray_id,
                action_rx,
                main_hwnd,
                hidden_pump_active,
                hidden_pump_fast,
                arabic_menu,
                shell_icon_registered,
            })
        }
    }
}

#[cfg(windows)]
pub use native_tray::{create_tray, SystemTray};

#[cfg(not(windows))]
pub struct SystemTray;
#[cfg(not(windows))]
impl SystemTray {
    pub fn poll_actions(&self) -> Vec<TrayAction> {
        Vec::new()
    }
    pub fn set_main_hwnd(&self, _hwnd: isize) {}
    pub fn set_hidden_pump_active(&self, _active: bool) {}
    pub fn set_hidden_pump_fast(&self, _fast: bool) {}
    pub fn set_language_arabic(&self, _arabic: bool) {}
    pub fn trigger_hidden_wakeup(&self) {}
    pub fn tray_window_hwnd(&self) -> isize {
        0
    }
    pub fn is_shell_icon_registered(&self) -> bool {
        false
    }
}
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
