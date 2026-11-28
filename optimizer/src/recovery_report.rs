//! One-shot, session-local result buffer. Written only by the worker and read by the GUI
//! after process exit. Carries display text only and never authorizes a recovery action.
use std::{ffi::c_void, io, ptr};

const BYTES: usize = 256 * 1024;
pub const PROFILE_MISMATCH_EXIT: u8 = 73;
pub const PROFILE_MISMATCH: &str = "Use the same interactive Windows administrator account for UAC / يتطلب التفويض حساب مسؤول ويندوز التفاعلي نفسه";

const READ_CONTROL: u32 = 0x20000;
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

#[repr(C)]
struct SecurityAttributes {
    length: u32,
    descriptor: *mut c_void,
    inherit: i32,
}

#[link(name = "advapi32")]
extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        text: *const u16,
        revision: u32,
        out: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
    fn GetSecurityInfo(
        handle: *mut c_void,
        kind: u32,
        info: u32,
        owner: *mut *mut c_void,
        group: *mut *mut c_void,
        dacl: *mut *mut c_void,
        sacl: *mut *mut c_void,
        sd: *mut *mut c_void,
    ) -> u32;
    fn GetSecurityDescriptorOwner(
        sd: *mut c_void,
        owner: *mut *mut c_void,
        defaulted: *mut i32,
    ) -> i32;
    fn EqualSid(first: *mut c_void, second: *mut c_void) -> i32;
}
#[link(name = "kernel32")]
extern "system" {
    fn LocalFree(p: *mut c_void) -> *mut c_void;
}

struct Descriptor(*mut c_void);
impl Drop for Descriptor {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}
impl Descriptor {
    fn current() -> Result<Self, String> {
        let sid = crate::worker::current_token_sid()?;
        if !crate::worker::is_valid_interactive_user_sid(&sid) {
            return Err("Interactive account SID required".into());
        }
        let text: Vec<u16> = format!("O:{sid}D:P(A;;0x00020006;;;{sid})\0")
            .encode_utf16()
            .collect();
        let mut sd = ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                1,
                &mut sd,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error().to_string());
        }
        Ok(Self(sd))
    }
    fn check_owner(&self, handle: isize) -> Result<(), String> {
        let mut expected = ptr::null_mut();
        let mut defaulted = 0;
        let mut owner = ptr::null_mut();
        let mut actual = ptr::null_mut();
        unsafe {
            if GetSecurityDescriptorOwner(self.0, &mut expected, &mut defaulted) == 0
                || expected.is_null()
            {
                return Err("Cannot verify report identity".into());
            }
            let rc = GetSecurityInfo(
                handle as *mut c_void,
                6,
                1,
                &mut owner,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut actual,
            );
            if rc != 0 {
                return Err(io::Error::from_raw_os_error(rc as i32).to_string());
            }
            let _descriptor = Descriptor(actual);
            if owner.is_null() || EqualSid(expected, owner) == 0 {
                return Err(PROFILE_MISMATCH.into());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn one_shot_mapping_only_grants_its_creator_and_round_trips_utf8() {
        #[link(name = "advapi32")]
        extern "system" {
            fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd: *mut c_void,
                rev: u32,
                info: u32,
                text: *mut *mut u16,
                len: *mut u32,
            ) -> i32;
        }
        let reader = ReportBuffer::create().unwrap();
        let mut actual = ptr::null_mut();
        let mut acl = ptr::null_mut();
        unsafe {
            assert_eq!(
                GetSecurityInfo(
                    reader.handle as *mut c_void,
                    6,
                    4,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut acl,
                    ptr::null_mut(),
                    &mut actual
                ),
                0
            );
            let _guard = Descriptor(actual);
            assert!(!acl.is_null());
            let mut out = ptr::null_mut();
            let mut len = 0;
            assert_ne!(
                ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    actual, 1, 4, &mut out, &mut len
                ),
                0
            );
            let _text = Descriptor(out.cast());
            let s = String::from_utf16(std::slice::from_raw_parts(out, len as usize)).unwrap();
            // A section is a kernel object. Windows may normalize DACL control flags.
            // Verify the effective allow mask and sole trustee on the created object.
            assert!(s.contains("(A;;"));
            #[link(name = "advapi32")]
            extern "system" {
                fn GetAce(acl: *mut c_void, index: u32, ace: *mut *mut c_void) -> i32;
            }
            let mut ace = ptr::null_mut();
            assert_ne!(GetAce(acl, 0, &mut ace), 0);
            assert_eq!(*ace.cast::<u32>().add(1), READ_CONTROL | READ | WRITE);
            assert_eq!(s.matches('(').count(), 1);
            assert!(s.contains(&format!(
                ";;;{})",
                crate::worker::current_token_sid().unwrap()
            )));
        }
        let mut writer = ReportBuffer::open(reader.token()).unwrap();
        writer.write("Recovery — استرداد").unwrap();
        assert_eq!(reader.read().unwrap(), "Recovery — استرداد");
    }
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
        let sd = Descriptor::current()?;
        let attributes = SecurityAttributes {
            length: std::mem::size_of::<SecurityAttributes>() as u32,
            descriptor: sd.0,
            inherit: 0,
        };
        unsafe {
            let handle = if create {
                CreateFileMappingW(
                    -1,
                    (&attributes as *const SecurityAttributes).cast(),
                    4,
                    0,
                    BYTES as u32,
                    name.as_ptr(),
                )
            } else {
                OpenFileMappingW(access | READ_CONTROL, 0, name.as_ptr())
            };
            if handle == 0 {
                return Err(io::Error::last_os_error().to_string());
            }
            if create && GetLastError() == 183 {
                CloseHandle(handle);
                return Err("Report token already exists".into());
            }
            if let Err(e) = sd.check_owner(handle) {
                CloseHandle(handle);
                return Err(e);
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
