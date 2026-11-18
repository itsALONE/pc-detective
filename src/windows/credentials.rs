//! Optional per-user API token stored through Windows Credential Manager, not settings.json.
//! No credential is transmitted until user enables remote AI and explicitly requests analysis.
const TARGET: &str = "PCDetectiveX/AI_API_TOKEN";

#[cfg(windows)]
mod native {
    use super::TARGET;
    use std::ffi::c_void;
    #[repr(C)]
    #[derive(Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }
    #[repr(C)]
    struct Credential {
        flags: u32,
        kind: u32,
        target: *mut u16,
        comment: *mut u16,
        last_written: FileTime,
        blob_size: u32,
        blob: *mut u8,
        persist: u32,
        attribute_count: u32,
        attributes: *mut c_void,
        alias: *mut u16,
        username: *mut u16,
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn CredWriteW(credential: *const Credential, flags: u32) -> i32;
        fn CredReadW(
            target: *const u16,
            kind: u32,
            flags: u32,
            result: *mut *mut Credential,
        ) -> i32;
        fn CredFree(buffer: *mut c_void);
    }
    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    pub fn save(value: &str) -> Result<(), String> {
        if value.is_empty() || value.len() > 2048 {
            return Err("API key must be 1-2048 bytes".into());
        }
        let mut target = wide(TARGET);
        let mut username = wide("PCDetectiveX");
        let mut bytes = value.as_bytes().to_vec();
        let item = Credential {
            flags: 0,
            kind: 1,
            target: target.as_mut_ptr(),
            comment: std::ptr::null_mut(),
            last_written: FileTime::default(),
            blob_size: bytes.len() as u32,
            blob: bytes.as_mut_ptr(),
            persist: 2,
            attribute_count: 0,
            attributes: std::ptr::null_mut(),
            alias: std::ptr::null_mut(),
            username: username.as_mut_ptr(),
        };
        let ok = unsafe { CredWriteW(&item, 0) };
        bytes.fill(0);
        if ok == 0 {
            Err("Windows Credential Manager write failed".into())
        } else {
            Ok(())
        }
    }
    pub fn read() -> Option<String> {
        let target = wide(TARGET);
        let mut ptr: *mut Credential = std::ptr::null_mut();
        let ok = unsafe { CredReadW(target.as_ptr(), 1, 0, &mut ptr) };
        if ok == 0 || ptr.is_null() {
            return None;
        }
        let bytes = unsafe {
            let credential = &*ptr;
            if credential.blob.is_null() || credential.blob_size > 8192 {
                Vec::new()
            } else {
                std::slice::from_raw_parts(credential.blob, credential.blob_size as usize).to_vec()
            }
        };
        unsafe { CredFree(ptr.cast()) };
        String::from_utf8(bytes).ok()
    }
}

pub fn save_api_token(secret: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        native::save(secret)
    }
    #[cfg(not(windows))]
    {
        let _ = secret;
        Err(format!("{} is Windows-only", TARGET))
    }
}
pub fn read_api_token() -> Option<String> {
    #[cfg(windows)]
    {
        native::read()
    }
    #[cfg(not(windows))]
    {
        None
    }
}
