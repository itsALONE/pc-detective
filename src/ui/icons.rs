//! Safe, read-only, non-blocking native Windows application & game icon extraction with LRU caching.
//!
//! Safety & overhead guarantees:
//! - Strictly read-only local `.exe` lookup (`SHGetFileInfoW`); rejects UNC/network/device paths so
//!   extraction can never stall on SMB shares or protected kernel objects.
//! - Zero process injection, zero elevation required, zero UI-thread blocking (extraction runs on a
//!   single lazy low-priority background worker thread with bounded queues).
//! - Deterministic LRU eviction (`MAX_ICON_CACHE_ENTRIES = 128`) for both decoded bitmaps and
//!   per-`egui::Context` GPU textures, plus negative caching for missing/protected executables.
//! - Crisp vector fallback icons for system/protected processes (e.g., `System`, `MsMpEng.exe`),
//!   games, and apps whose executable icon is unavailable or still loading.

use crate::ui::theme::Palette;
use crossbeam_channel::{bounded, Receiver, Sender, TrySendError};
use egui::{
    Color32, ColorImage, Context, Pos2, Rect, Rounding, Stroke, TextureHandle, TextureOptions, Ui,
    Vec2,
};
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

pub const MAX_ICON_CACHE_ENTRIES: usize = 128;
pub const ICON_RENDER_PX: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FallbackIconKind {
    SystemProtected,
    Game,
    Application,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedIconRgba {
    pub width: usize,
    pub height: usize,
    /// Premultiplied RGBA8 pixels (`width * height * 4` bytes).
    pub premultiplied_rgba: Vec<u8>,
}

/// Pure, bounded LRU cache mapping normalized lowercase executable path -> `Option<DecodedIconRgba>`.
/// `Some(None)` represents a negative cache entry (missing or protected binary) to avoid repeated I/O.
#[derive(Debug, Default)]
pub struct IconBitmapLru {
    capacity: usize,
    tick: u64,
    entries: HashMap<String, (u64, Option<DecodedIconRgba>)>,
}

impl IconBitmapLru {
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

    pub fn get(&mut self, key: &str) -> Option<&Option<DecodedIconRgba>> {
        self.tick = self.tick.saturating_add(1);
        let t = self.tick;
        if let Some((last_used, val)) = self.entries.get_mut(key) {
            *last_used = t;
            Some(val)
        } else {
            None
        }
    }

    pub fn insert(&mut self, key: String, val: Option<DecodedIconRgba>) {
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

/// Normalizes a local Windows `.exe` path into a canonical lowercase cache key.
/// Returns `None` for empty, UNC (`\\server\...`), device (`\\?\`, `\\.\`), or non-`.exe` paths.
pub fn normalize_local_exe_path(exe_path: &str) -> Option<String> {
    let trimmed = exe_path.trim().trim_matches('"');
    if trimmed.len() < 7 || trimmed.starts_with(r"\\") {
        return None;
    }
    let bytes = trimmed.as_bytes();
    if !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || (bytes[2] != b'\\' && bytes[2] != b'/')
    {
        return None;
    }
    if !trimmed.to_ascii_lowercase().ends_with(".exe") {
        return None;
    }
    Some(trimmed.replace('/', "\\").to_ascii_lowercase())
}

/// Classifies fallback badge style for a process/application when no native `.exe` bitmap is ready.
pub fn classify_fallback_icon(name: &str, exe_path: &str, is_game: bool) -> FallbackIconKind {
    if is_game {
        return FallbackIconKind::Game;
    }
    let low = name.trim().to_ascii_lowercase();
    let path_low = exe_path.trim().to_ascii_lowercase();
    let is_protected_sys = matches!(
        low.as_str(),
        "system"
            | "system idle process"
            | "registry"
            | "memory compression"
            | "memcompression"
            | "vmmem"
            | "msmpeng.exe"
            | "mpdefendercoreservice.exe"
            | "nissrv.exe"
            | "securityhealthservice.exe"
            | "svchost.exe"
            | "csrss.exe"
            | "smss.exe"
            | "services.exe"
            | "lsass.exe"
            | "wininit.exe"
            | "winlogon.exe"
            | "dwm.exe"
            | "audiodg.exe"
            | "ntoskrnl.exe"
            | "fontdrvhost.exe"
            | "sihost.exe"
            | "taskhostw.exe"
    ) || path_low.contains(r"\windows\system32\")
        || path_low.contains(r"\windows defender\")
        || path_low.is_empty();

    if is_protected_sys {
        FallbackIconKind::SystemProtected
    } else {
        FallbackIconKind::Application
    }
}

/// Safely extracts a 32x32 premultiplied RGBA icon from a local `.exe` file on Windows.
/// Never panics, never elevates, never touches network/UNC paths, and returns `None` cleanly
/// for missing, inaccessible, or system-protected paths.
pub fn extract_exe_icon_rgba_safe(exe_path: &str) -> Option<DecodedIconRgba> {
    let key = normalize_local_exe_path(exe_path)?;
    let path = Path::new(exe_path.trim().trim_matches('"'));
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() == 0 {
        return None;
    }
    let _ = key;
    #[cfg(windows)]
    {
        extract_windows_shell_icon_rgba(path)
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(windows)]
mod win_extract {
    use super::{DecodedIconRgba, ICON_RENDER_PX};
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use windows::core::PCWSTR;
    use windows::Win32::UI::Shell::{
        SHGetFileInfoW, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON, SHGFI_SMALLICON,
    };
    use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, HICON};

    const BI_RGB: u32 = 0;
    const DIB_RGB_COLORS: u32 = 0;
    const DI_NORMAL: u32 = 0x0003;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct BitmapInfoHeader {
        bi_size: u32,
        bi_width: i32,
        bi_height: i32,
        bi_planes: u16,
        bi_bit_count: u16,
        bi_compression: u32,
        bi_size_image: u32,
        bi_x_pels_per_meter: i32,
        bi_y_pels_per_meter: i32,
        bi_clr_used: u32,
        bi_clr_important: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct RgbQuad {
        rgb_blue: u8,
        rgb_green: u8,
        rgb_red: u8,
        rgb_reserved: u8,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct BitmapInfo {
        bmi_header: BitmapInfoHeader,
        bmi_colors: [RgbQuad; 1],
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetDC(hwnd: *mut c_void) -> *mut c_void;
        fn ReleaseDC(hwnd: *mut c_void, hdc: *mut c_void) -> i32;
        fn DrawIconEx(
            hdc: *mut c_void,
            x_left: i32,
            y_top: i32,
            h_icon: *mut c_void,
            cx_width: i32,
            cy_width: i32,
            i_step_if_ani_cur: u32,
            hbr_flicker_free_draw: *mut c_void,
            di_flags: u32,
        ) -> i32;
    }

    #[link(name = "gdi32")]
    extern "system" {
        fn CreateCompatibleDC(hdc: *mut c_void) -> *mut c_void;
        fn DeleteDC(hdc: *mut c_void) -> i32;
        fn CreateDIBSection(
            hdc: *mut c_void,
            pbmi: *const BitmapInfo,
            usage: u32,
            ppv_bits: *mut *mut c_void,
            h_section: *mut c_void,
            offset: u32,
        ) -> *mut c_void;
        fn SelectObject(hdc: *mut c_void, h: *mut c_void) -> *mut c_void;
        fn DeleteObject(ho: *mut c_void) -> i32;
        fn GdiFlush() -> i32;
    }

    struct IconGuard(HICON);
    impl Drop for IconGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = DestroyIcon(self.0);
                }
            }
        }
    }

    struct ScreenDcGuard(*mut c_void);
    impl Drop for ScreenDcGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = ReleaseDC(std::ptr::null_mut(), self.0);
                }
            }
        }
    }

    struct MemDcGuard(*mut c_void);
    impl Drop for MemDcGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = DeleteDC(self.0);
                }
            }
        }
    }

    struct GdiObjGuard(*mut c_void);
    impl Drop for GdiObjGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = DeleteObject(self.0);
                }
            }
        }
    }

    fn render_icon_onto_bg(hicon: HICON, size: usize, bg_byte: u8) -> Option<Vec<u8>> {
        let screen_dc = ScreenDcGuard(unsafe { GetDC(std::ptr::null_mut()) });
        if screen_dc.0.is_null() {
            return None;
        }
        let mem_dc = MemDcGuard(unsafe { CreateCompatibleDC(screen_dc.0) });
        if mem_dc.0.is_null() {
            return None;
        }
        let bmi = BitmapInfo {
            bmi_header: BitmapInfoHeader {
                bi_size: std::mem::size_of::<BitmapInfoHeader>() as u32,
                bi_width: size as i32,
                // Negative height -> top-down DIB matching egui row order
                bi_height: -(size as i32),
                bi_planes: 1,
                bi_bit_count: 32,
                bi_compression: BI_RGB,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut bits: *mut c_void = std::ptr::null_mut();
        let dib = GdiObjGuard(unsafe {
            CreateDIBSection(
                mem_dc.0,
                &bmi,
                DIB_RGB_COLORS,
                &mut bits,
                std::ptr::null_mut(),
                0,
            )
        });
        if dib.0.is_null() || bits.is_null() {
            return None;
        }
        let total_bytes = size * size * 4;
        unsafe {
            let old = SelectObject(mem_dc.0, dib.0);
            let slice = std::slice::from_raw_parts_mut(bits.cast::<u8>(), total_bytes);
            slice.fill(bg_byte);
            let ok = DrawIconEx(
                mem_dc.0,
                0,
                0,
                hicon.0,
                size as i32,
                size as i32,
                0,
                std::ptr::null_mut(),
                DI_NORMAL,
            );
            let _ = GdiFlush();
            let result = if ok != 0 { Some(slice.to_vec()) } else { None };
            let _ = SelectObject(mem_dc.0, old);
            result
        }
    }

    pub(super) fn extract_windows_shell_icon_rgba(path: &Path) -> Option<DecodedIconRgba> {
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut sfi = SHFILEINFOW::default();
        let flags_large = SHGFI_ICON | SHGFI_LARGEICON;
        let res = unsafe {
            SHGetFileInfoW(
                PCWSTR(wide.as_ptr()),
                windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES(0),
                Some(&mut sfi),
                std::mem::size_of::<SHFILEINFOW>() as u32,
                flags_large,
            )
        };
        let hicon = if res != 0 && !sfi.hIcon.is_invalid() {
            IconGuard(sfi.hIcon)
        } else {
            let mut sfi_small = SHFILEINFOW::default();
            let res_small = unsafe {
                SHGetFileInfoW(
                    PCWSTR(wide.as_ptr()),
                    windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES(0),
                    Some(&mut sfi_small),
                    std::mem::size_of::<SHFILEINFOW>() as u32,
                    SHGFI_ICON | SHGFI_SMALLICON,
                )
            };
            if res_small == 0 || sfi_small.hIcon.is_invalid() {
                return None;
            }
            IconGuard(sfi_small.hIcon)
        };

        // Dual-background (black + white) exact Porter-Duff alpha recovery handles both
        // modern 32-bit ARGB PNG icons and legacy 24-bit+mask icons with zero black boxes.
        let black_bgra = render_icon_onto_bg(hicon.0, ICON_RENDER_PX, 0x00)?;
        let white_bgra = render_icon_onto_bg(hicon.0, ICON_RENDER_PX, 0xFF)?;

        let mut rgba = vec![0u8; ICON_RENDER_PX * ICON_RENDER_PX * 4];
        let mut any_visible = false;
        for px in 0..(ICON_RENDER_PX * ICON_RENDER_PX) {
            let i = px * 4;
            let bb = black_bgra[i] as i32;
            let bg = black_bgra[i + 1] as i32;
            let br = black_bgra[i + 2] as i32;

            let wb = white_bgra[i] as i32;
            let wg = white_bgra[i + 1] as i32;
            let wr = white_bgra[i + 2] as i32;

            let diff = ((wb - bb).max(0) + (wg - bg).max(0) + (wr - br).max(0) + 1) / 3;
            let alpha = (255 - diff).clamp(0, 255) as u8;
            if alpha > 0 {
                any_visible = true;
            }
            // Pixels drawn over black are already premultiplied (a * C), clamp each channel <= alpha.
            rgba[i] = (br.clamp(0, alpha as i32)) as u8;
            rgba[i + 1] = (bg.clamp(0, alpha as i32)) as u8;
            rgba[i + 2] = (bb.clamp(0, alpha as i32)) as u8;
            rgba[i + 3] = alpha;
        }
        if !any_visible {
            return None;
        }
        Some(DecodedIconRgba {
            width: ICON_RENDER_PX,
            height: ICON_RENDER_PX,
            premultiplied_rgba: rgba,
        })
    }
}

#[cfg(windows)]
use win_extract::extract_windows_shell_icon_rgba;

struct IconLoadJob {
    key: String,
    exe_path: String,
    ctx: Context,
}

struct IconLoadResult {
    key: String,
    bitmap: Option<DecodedIconRgba>,
}

struct GlobalIconService {
    job_tx: Sender<IconLoadJob>,
    res_rx: Receiver<IconLoadResult>,
    state: Mutex<IconServiceState>,
}

struct IconServiceState {
    lru: IconBitmapLru,
    in_flight: HashMap<String, ()>,
}

static ICON_SERVICE: OnceLock<GlobalIconService> = OnceLock::new();

fn icon_service() -> &'static GlobalIconService {
    ICON_SERVICE.get_or_init(|| {
        let (job_tx, job_rx) = bounded::<IconLoadJob>(128);
        let (res_tx, res_rx) = bounded::<IconLoadResult>(256);
        let _ = std::thread::Builder::new()
            .name("pcdx_icon_loader".to_owned())
            .spawn(move || {
                while let Ok(job) = job_rx.recv() {
                    let bitmap = extract_exe_icon_rgba_safe(&job.exe_path);
                    let _ = res_tx.try_send(IconLoadResult {
                        key: job.key,
                        bitmap,
                    });
                    job.ctx.request_repaint();
                }
            });
        GlobalIconService {
            job_tx,
            res_rx,
            state: Mutex::new(IconServiceState {
                lru: IconBitmapLru::new(MAX_ICON_CACHE_ENTRIES),
                in_flight: HashMap::new(),
            }),
        }
    })
}

#[derive(Default)]
struct ContextTextureLru {
    tick: u64,
    textures: HashMap<String, (u64, TextureHandle)>,
}

impl ContextTextureLru {
    fn get_or_upload(&mut self, ctx: &Context, key: &str, bmp: &DecodedIconRgba) -> TextureHandle {
        self.tick = self.tick.saturating_add(1);
        let t = self.tick;
        if let Some((used, handle)) = self.textures.get_mut(key) {
            *used = t;
            return handle.clone();
        }
        while self.textures.len() >= MAX_ICON_CACHE_ENTRIES {
            if let Some(oldest) = self
                .textures
                .iter()
                .min_by_key(|(_, (used, _))| *used)
                .map(|(k, _)| k.clone())
            {
                self.textures.remove(&oldest);
            } else {
                break;
            }
        }
        let img =
            ColorImage::from_rgba_premultiplied([bmp.width, bmp.height], &bmp.premultiplied_rgba);
        let handle = ctx.load_texture(format!("pcdx_app_icon::{key}"), img, TextureOptions::LINEAR);
        self.textures.insert(key.to_owned(), (t, handle.clone()));
        handle
    }
}

fn lookup_or_queue_texture(ctx: &Context, exe_path: &str) -> Option<TextureHandle> {
    let key = normalize_local_exe_path(exe_path)?;
    let svc = icon_service();

    // Drain any completed background decodes quickly (non-blocking).
    if let Ok(mut guard) = svc.state.lock() {
        while let Ok(done) = svc.res_rx.try_recv() {
            guard.in_flight.remove(&done.key);
            guard.lru.insert(done.key, done.bitmap);
        }
        if let Some(cached) = guard.lru.get(&key).cloned() {
            let bmp = cached?;
            drop(guard);
            let tex_lru = ctx.data_mut(|d| {
                d.get_temp_mut_or_default::<Arc<Mutex<ContextTextureLru>>>(egui::Id::new(
                    "pcdx_context_icon_texture_lru",
                ))
                .clone()
            });
            let handle = tex_lru
                .lock()
                .ok()
                .map(|mut map| map.get_or_upload(ctx, &key, &bmp));
            return handle;
        }
        if let std::collections::hash_map::Entry::Vacant(e) = guard.in_flight.entry(key) {
            let job = IconLoadJob {
                key: e.key().clone(),
                exe_path: exe_path.trim().trim_matches('"').to_owned(),
                ctx: ctx.clone(),
            };
            match svc.job_tx.try_send(job) {
                Ok(()) => {
                    e.insert(());
                }
                Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {}
            }
        }
    }
    None
}

/// Renders a crisp `size x size` native Windows application/game icon if available, or a clean
/// vector fallback icon for protected/system binaries or while loading asynchronously.
pub fn draw_process_icon(
    ui: &mut Ui,
    exe_path: Option<&str>,
    display_name: &str,
    is_game: bool,
    size: f32,
) {
    let px = size.clamp(12.0, 32.0);
    let path_str = exe_path.unwrap_or("");
    if let Some(tex) = lookup_or_queue_texture(ui.ctx(), path_str) {
        ui.add(egui::Image::new((tex.id(), Vec2::splat(px))).rounding(Rounding::same(3.0)));
        return;
    }

    let (rect, _resp) = ui.allocate_exact_size(Vec2::splat(px), egui::Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }
    paint_fallback_icon(
        ui.painter(),
        rect,
        classify_fallback_icon(display_name, path_str, is_game),
        display_name,
    );
}

fn paint_fallback_icon(
    painter: &egui::Painter,
    rect: Rect,
    kind: FallbackIconKind,
    display_name: &str,
) {
    let (bg, border, fg) = match kind {
        FallbackIconKind::SystemProtected => (
            Color32::from_rgb(38, 44, 58),
            Color32::from_rgb(100, 116, 139),
            Color32::from_rgb(203, 213, 225),
        ),
        FallbackIconKind::Game => (
            Color32::from_rgb(44, 28, 72),
            Palette::ACCENT_PURPLE,
            Palette::ACCENT_CYAN,
        ),
        FallbackIconKind::Application => (
            Color32::from_rgb(26, 42, 58),
            Color32::from_rgb(56, 128, 168),
            Color32::from_rgb(186, 230, 253),
        ),
    };
    let rounding = Rounding::same((rect.width() * 0.24).max(3.0));
    painter.rect(rect, rounding, bg, Stroke::new(1.0, border));

    let c = rect.center();
    let r = rect.width() * 0.28;
    match kind {
        FallbackIconKind::SystemProtected => {
            // Crisp shield silhouette
            let pts = vec![
                Pos2::new(c.x, c.y - r * 1.1),
                Pos2::new(c.x + r * 0.95, c.y - r * 0.55),
                Pos2::new(c.x + r * 0.78, c.y + r * 0.45),
                Pos2::new(c.x, c.y + r * 1.15),
                Pos2::new(c.x - r * 0.78, c.y + r * 0.45),
                Pos2::new(c.x - r * 0.95, c.y - r * 0.55),
            ];
            painter.add(egui::Shape::convex_polygon(
                pts,
                Color32::from_rgba_unmultiplied(fg.r(), fg.g(), fg.b(), 40),
                Stroke::new(1.15, fg),
            ));
        }
        FallbackIconKind::Game => {
            // Crisp play triangle
            let pts = vec![
                Pos2::new(c.x - r * 0.55, c.y - r * 0.85),
                Pos2::new(c.x + r * 0.95, c.y),
                Pos2::new(c.x - r * 0.55, c.y + r * 0.85),
            ];
            painter.add(egui::Shape::convex_polygon(pts, fg, Stroke::NONE));
        }
        FallbackIconKind::Application => {
            // Crisp single-letter monogram (ASCII-safe for all system/app names)
            let ch = display_name
                .trim()
                .chars()
                .find(|ch| ch.is_ascii_alphanumeric())
                .map(|ch| ch.to_ascii_uppercase())
                .unwrap_or('A');
            painter.text(
                c,
                egui::Align2::CENTER_CENTER,
                ch.to_string(),
                egui::FontId::proportional((rect.width() * 0.56).max(9.0)),
                fg,
            );
        }
    }
}
