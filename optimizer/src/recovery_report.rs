//! One-shot, session-local result buffer. Written only by the worker and read by the GUI
//! after process exit. Carries display text only and never authorizes a recovery action.
use std::{ffi::c_void, io, ptr};

const BYTES: usize = 256 * 1024;
const READ: u32 = 4;
const WRITE: u32 = 2;

#[link(name = "kernel32")]
extern "system" {
    fn CreateFileMappingW(
        file: isize,
        security: *const c_void,
        protect: u32,
        high: u32,
        low: u32,
        name: *const u16,
    ) -> isize;
    fn OpenFileMappingW(access: u32, inherit: i32, name: *const u16) -> isize;
    fn MapViewOfFile(mapping: isize, access: u32, high: u32, low: u32, len: usize) -> *mut u8;
    fn UnmapViewOfFile(base: *const u8) -> i32;
    fn CloseHandle(handle: isize) -> i32;
    fn GetLastError() -> u32;
}

pub struct ReportBuffer {
    handle: isize,
    view: *mut u8,
    token: String,
    writable: bool,
}

impl ReportBuffer {
    pub fn create() -> Result<Self, String> {
        let mut nonce = [0u8; 16];
        pcdx_recovery::crypto::fill_random(&mut nonce).map_err(|e| e.to_string())?;
        let token = pcdx_recovery::crypto::sha256_hex(&nonce);
        Self::map(&token, true)
    }
    pub fn token(&self) -> &str {
        &self.token
    }
    pub fn open(token: &str) -> Result<Self, String> {
        Self::map(token, false)
    }
    fn map(token: &str, create: bool) -> Result<Self, String> {
        if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("Invalid report token".into());
        }
        let name: Vec<_> = format!("Local\\PCDX-Recovery-Report-{token}\0")
            .encode_utf16()
            .collect();
        let access = if create { READ } else { WRITE };
        unsafe {
            let handle = if create {
                CreateFileMappingW(-1, ptr::null(), 4, 0, BYTES as u32, name.as_ptr())
            } else {
                OpenFileMappingW(access, 0, name.as_ptr())
            };
            if handle == 0 {
                return Err(io::Error::last_os_error().to_string());
            }
            if create && GetLastError() == 183 {
                CloseHandle(handle);
                return Err("Report token already exists".into());
            }
            let view = MapViewOfFile(handle, access, 0, 0, BYTES);
            if view.is_null() {
                let err = io::Error::last_os_error();
                CloseHandle(handle);
                return Err(err.to_string());
            }
            Ok(Self {
                handle,
                view,
                token: token.into(),
                writable: !create,
            })
        }
    }
    pub fn write(&mut self, report: &str) -> Result<(), String> {
        if !self.writable {
            return Err("Read-only report mapping".into());
        }
        if report.len() > BYTES - 4 {
            return Err("Report exceeds maximum buffer size".into());
        }
        unsafe {
            ptr::copy_nonoverlapping(report.as_ptr(), self.view.add(4), report.len());
            ptr::write_volatile(self.view.cast::<u32>(), report.len() as u32);
        }
        Ok(())
    }

    pub fn write_truncated(&mut self, report: &str) -> Result<(), String> {
        let max_payload = BYTES - 4;
        if report.len() <= max_payload {
            return self.write(report);
        }
        let suffix = "\n...[truncated / تم اختصار التقرير]";
        let mut limit = max_payload.saturating_sub(suffix.len());
        while limit > 0 && !report.is_char_boundary(limit) {
            limit -= 1;
        }
        let payload = format!("{}{suffix}", &report[..limit]);
        self.write(&payload)
    }
    pub fn read(&self) -> Result<String, String> {
        let len = unsafe { ptr::read_volatile(self.view.cast::<u32>()) as usize };
        if len == 0 || len > BYTES - 4 {
            return Err("Missing or invalid recovery report".into());
        }
        let mut bytes = vec![0u8; len];
        unsafe {
            ptr::copy_nonoverlapping(self.view.add(4), bytes.as_mut_ptr(), len);
        }
        String::from_utf8(bytes).map_err(|e| e.to_string())
    }
}
impl Drop for ReportBuffer {
    fn drop(&mut self) {
        unsafe {
            UnmapViewOfFile(self.view);
            CloseHandle(self.handle);
        }
    }
}
