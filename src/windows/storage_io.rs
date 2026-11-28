//! Read-only, capability-gated Win32 physical storage telemetry.
//! Volume -> physical-device association is obtained using IOCTL_STORAGE_GET_DEVICE_NUMBER,
//! never inferred from enumeration order. Multi-extent volumes should be investigated separately.
use super::{SensorAvailability, SourcedMetric};
use std::path::Path;

#[derive(Clone, Debug)]
pub struct PhysicalDriveSensors {
    pub index: u32,
    pub temperature_c: SourcedMetric<i32>,
    pub predicted_failure: SourcedMetric<bool>,
}

#[cfg(windows)]
mod native {
    use super::*;
    use std::{ffi::c_void, os::windows::ffi::OsStrExt};

    const IOCTL_STORAGE_GET_DEVICE_NUMBER: u32 = 0x002d1080;
    const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002d1400;
    const IOCTL_STORAGE_PREDICT_FAILURE: u32 = 0x002d1100;
    const STORAGE_DEVICE_TEMPERATURE_PROPERTY: u32 = 0x34;
    const SHARE_READ_WRITE: u32 = 0x1 | 0x2;
    const OPEN_EXISTING: u32 = 3;
    const INVALID_HANDLE: isize = -1;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            security: *mut c_void,
            disposition: u32,
            flags: u32,
            template: isize,
        ) -> isize;
        fn DeviceIoControl(
            handle: isize,
            code: u32,
            input: *const c_void,
            in_len: u32,
            output: *mut c_void,
            out_len: u32,
            returned: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        fn CloseHandle(handle: isize) -> i32;
        fn GetLastError() -> u32;
    }
    const ERROR_ACCESS_DENIED: u32 = 5;
    struct Handle(isize);
    impl Drop for Handle {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
    fn open(name: &str) -> Result<Handle, SensorAvailability> {
        let wide: Vec<u16> = std::ffi::OsStr::new(name)
            .encode_wide()
            .chain(Some(0))
            .collect();
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                0,
                SHARE_READ_WRITE,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                0,
                0,
            )
        };
        if raw == INVALID_HANDLE || raw == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_ACCESS_DENIED {
                Err(SensorAvailability::AdminPrivilegeRequired)
            } else {
                Err(SensorAvailability::ApiUnavailable)
            }
        } else {
            Ok(Handle(raw))
        }
    }
    fn ioctl(
        handle: &Handle,
        code: u32,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, SensorAvailability> {
        let mut n = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                handle.0,
                code,
                input.as_ptr().cast(),
                input.len() as u32,
                output.as_mut_ptr().cast(),
                output.len() as u32,
                &mut n,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_ACCESS_DENIED {
                Err(SensorAvailability::AdminPrivilegeRequired)
            } else {
                Err(SensorAvailability::ApiUnavailable)
            }
        } else if n as usize > output.len() {
            Err(SensorAvailability::ApiUnavailable)
        } else {
            Ok(n as usize)
        }
    }
    pub fn volume_disk_number(mount: &Path) -> Option<u32> {
        let s = mount.to_string_lossy();
        let drive = s.get(..2)?;
        if !drive.ends_with(':') {
            return None;
        }
        let handle = open(&format!(r"\\.\{}", drive)).ok()?;
        let mut out = [0u8; 12];
        let len = ioctl(&handle, IOCTL_STORAGE_GET_DEVICE_NUMBER, &[], &mut out).ok()?;
        if len < 12 {
            return None;
        }
        let device_type = u32::from_le_bytes(out[0..4].try_into().ok()?);
        // FILE_DEVICE_DISK = 7; refuse unmappable volume types.
        if device_type != 7 {
            return None;
        }
        Some(u32::from_le_bytes(out[4..8].try_into().ok()?))
    }

    fn extract_c_ascii(buf: &[u8], offset: usize) -> Option<String> {
        if offset == 0 || offset >= buf.len() {
            return None;
        }
        let tail = &buf[offset..];
        let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
        let raw: String = tail[..end]
            .iter()
            .filter(|&&b| (0x20..=0x7E).contains(&b))
            .map(|&b| b as char)
            .collect();
        let normalized = raw.split_whitespace().collect::<Vec<_>>().join(" ");
        if normalized.is_empty() {
            None
        } else {
            Some(normalized)
        }
    }

    /// Queries the underlying physical device's VendorId + ProductId via standard
    /// unprivileged `IOCTL_STORAGE_QUERY_PROPERTY` (`StorageDeviceProperty`).
    pub fn query_volume_product_model(mount: &Path) -> Option<String> {
        let s = mount.to_string_lossy();
        let drive = s.get(..2)?;
        if !drive.ends_with(':') {
            return None;
        }
        let handle = open(&format!(r"\\.\{}", drive)).ok()?;
        // STORAGE_PROPERTY_QUERY: PropertyId = 0 (StorageDeviceProperty), QueryType = 0 (PropertyStandardQuery)
        let query = [0u8; 12];
        let mut out = [0u8; 1024];
        let n = ioctl(&handle, IOCTL_STORAGE_QUERY_PROPERTY, &query, &mut out).ok()?;
        if n < 28 {
            return None;
        }
        let slice = &out[..n];
        let vendor_off = u32::from_le_bytes(slice[12..16].try_into().ok()?) as usize;
        let product_off = u32::from_le_bytes(slice[16..20].try_into().ok()?) as usize;
        let vendor = extract_c_ascii(slice, vendor_off);
        let product = extract_c_ascii(slice, product_off);

        match (vendor, product) {
            (Some(v), Some(p)) => {
                let v_low = v.to_ascii_lowercase();
                let p_low = p.to_ascii_lowercase();
                if p_low.starts_with(&v_low) || matches!(v_low.as_str(), "nvme" | "ata" | "scsi") {
                    Some(p)
                } else {
                    Some(format!("{v} {p}"))
                }
            }
            (None, Some(p)) => Some(p),
            (Some(v), None) => Some(v),
            (None, None) => None,
        }
    }
    pub fn query_drive(index: u32) -> PhysicalDriveSensors {
        let handle = match open(&format!(r"\\.\PhysicalDrive{}", index)) {
            Ok(h) => h,
            Err(status) => {
                let reason = if status == SensorAvailability::AdminPrivilegeRequired {
                    "PhysicalDrive read-only handle requires Administrator privileges (skipped safely)"
                } else {
                    "PhysicalDrive read-only IOCTL unavailable"
                };
                return PhysicalDriveSensors {
                    index,
                    temperature_c: SourcedMetric::unavailable(status, reason),
                    predicted_failure: SourcedMetric::unavailable(status, reason),
                };
            }
        };
        let mut query = [0u8; 12];
        query[..4].copy_from_slice(&STORAGE_DEVICE_TEMPERATURE_PROPERTY.to_le_bytes());
        let mut output = [0u8; 512];
        let temperature_c = match ioctl(&handle, IOCTL_STORAGE_QUERY_PROPERTY, &query, &mut output)
        {
            Ok(n) => {
                // descriptor header is 24 bytes, first indexed sensor temperature at bytes 26..28
                let valid = n >= 28
                    && output[12..14]
                        .try_into()
                        .ok()
                        .map(u16::from_le_bytes)
                        .unwrap_or(0)
                        != 0;
                let value = output[26..28]
                    .try_into()
                    .ok()
                    .map(i16::from_le_bytes)
                    .map(|v| v as i32);
                match (valid, value) {
                    (true, Some(v)) if (-20..=130).contains(&v) => SourcedMetric::available(
                        v,
                        "IOCTL_STORAGE_QUERY_PROPERTY: StorageDeviceTemperatureProperty",
                    ),
                    _ => SourcedMetric::unavailable(
                        SensorAvailability::UnsupportedByHardware,
                        "StorageDeviceTemperatureProperty unsupported or invalid",
                    ),
                }
            }
            Err(status) => SourcedMetric::unavailable(
                status,
                "StorageDeviceTemperatureProperty unavailable or access denied",
            ),
        };
        let mut prediction = [0u8; 516];
        let predicted_failure = match ioctl(
            &handle,
            IOCTL_STORAGE_PREDICT_FAILURE,
            &[],
            &mut prediction,
        ) {
            Ok(n) if n >= 4 => {
                if let Ok(raw) = prediction[..4].try_into() {
                    SourcedMetric::available(
                        u32::from_le_bytes(raw) != 0,
                        "IOCTL_STORAGE_PREDICT_FAILURE",
                    )
                } else {
                    SourcedMetric::unavailable(
                        SensorAvailability::ApiUnavailable,
                        "IOCTL_STORAGE_PREDICT_FAILURE malformed length",
                    )
                }
            }
            Ok(_) => SourcedMetric::unavailable(
                SensorAvailability::ApiUnavailable,
                "IOCTL_STORAGE_PREDICT_FAILURE returned insufficient bytes",
            ),
            Err(status) => SourcedMetric::unavailable(
                status,
                if status == SensorAvailability::AdminPrivilegeRequired {
                    "IOCTL_STORAGE_PREDICT_FAILURE requires Administrator privileges on this controller"
                } else {
                    "IOCTL_STORAGE_PREDICT_FAILURE unsupported by this device"
                },
            ),
        };
        PhysicalDriveSensors {
            index,
            temperature_c,
            predicted_failure,
        }
    }
}

pub fn volume_disk_number(path: &Path) -> Option<u32> {
    #[cfg(windows)]
    {
        native::volume_disk_number(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        None
    }
}

/// Returns the hardware storage vendor/product model for the volume mounted at `path`
/// using read-only unprivileged `IOCTL_STORAGE_QUERY_PROPERTY`, or `None` if unavailable.
pub fn query_volume_product_model(path: &Path) -> Option<String> {
    #[cfg(windows)]
    {
        native::query_volume_product_model(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        None
    }
}

pub fn query_drive(index: u32) -> PhysicalDriveSensors {
    #[cfg(windows)]
    {
        native::query_drive(index)
    }
    #[cfg(not(windows))]
    {
        PhysicalDriveSensors {
            index,
            temperature_c: SourcedMetric::unavailable(
                SensorAvailability::ApiUnavailable,
                "Windows only",
            ),
            predicted_failure: SourcedMetric::unavailable(
                SensorAvailability::ApiUnavailable,
                "Windows only",
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volume_product_model_query_is_safe() {
        let res = query_volume_product_model(Path::new("C:\\"));
        if let Some(model) = res {
            assert!(!model.trim().is_empty());
        }
    }
}
