//! Optional, 100% driverless Windows 11 Energy Meter Interface (EMI / RAPL) CPU Package Power reader.
//!
//! Security & Honesty Guarantees:
//! - Uses ONLY Microsoft's inbox `GUID_DEVICE_ENERGY_METER` (`{45BD8344-7ED6-49CF-A440-C276C933B053}`)
//!   provided by Windows 11 (`intelppm.sys` / `amdppm.sys`) via standard-user read-only `DeviceIoControl`.
//! - ZERO third-party kernel drivers, ZERO Administrator privileges, ZERO UAC prompts, 100% anti-cheat safe.
//! - Measures **CPU Package Power (Watts)** — NEVER fabricates or conflates power with CPU temperature (°C).
//! - Strictly verifies `EMI_METADATA_V2` channel identity (`RAPL_Package0_PKG` / verified CPU Package channel
//!   with `EmiMeasurementUnitPicowattHours = 0`) and rejects `DRAM`, `PP1`, GPU, battery, or unknown channels.
//! - Disabled in Safe Mode and kept strictly optional (`emi_cpu_power_enabled`, default `false`).

use crate::windows::{SensorAvailability, SourcedMetric};
use serde::{Deserialize, Serialize};

/// Official Microsoft Windows `GUID_DEVICE_ENERGY_METER` (`emi.h`).
pub const GUID_DEVICE_ENERGY_METER_STR: &str = "{45bd8344-7ed6-49cf-a440-c276c933b053}";
/// `CTL_CODE(FILE_DEVICE_UNKNOWN=0x22, 0, METHOD_BUFFERED=0, FILE_READ_ACCESS=1)`
pub const IOCTL_EMI_GET_VERSION: u32 = 0x0022_4000;
/// `CTL_CODE(FILE_DEVICE_UNKNOWN=0x22, 1, METHOD_BUFFERED=0, FILE_READ_ACCESS=1)`
pub const IOCTL_EMI_GET_METADATA_SIZE: u32 = 0x0022_4004;
/// `CTL_CODE(FILE_DEVICE_UNKNOWN=0x22, 2, METHOD_BUFFERED=0, FILE_READ_ACCESS=1)`
pub const IOCTL_EMI_GET_METADATA: u32 = 0x0022_4008;
/// `CTL_CODE(FILE_DEVICE_UNKNOWN=0x22, 3, METHOD_BUFFERED=0, FILE_READ_ACCESS=1)`
pub const IOCTL_EMI_GET_MEASUREMENT: u32 = 0x0022_400C;

/// `EmiMeasurementUnitPicowattHours` from Microsoft `emi.h`.
pub const EMI_UNIT_PICOWATT_HOURS: u32 = 0;
/// Plausible desktop/laptop CPU Package power range in Watts (`0.5 W ..= 600.0 W`).
pub const EMI_CPU_POWER_MIN_W: f32 = 0.5;
pub const EMI_CPU_POWER_MAX_W: f32 = 600.0;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmiChannelInfo {
    pub index: usize,
    pub measurement_unit: u32,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmiMetadataV2 {
    pub hardware_oem: String,
    pub hardware_model: String,
    pub hardware_revision: u16,
    pub channels: Vec<EmiChannelInfo>,
}

/// Parses raw `EMI_METADATA_V2` bytes returned by `IOCTL_EMI_GET_METADATA`.
/// Layout per Windows WDK `emi.h` (verified on Windows 11 26200 Intel Core i9-14900KF: 492 bytes = 68 + 4*106):
/// - `HardwareOEM[16]` (`32` bytes UTF-16LE)
/// - `HardwareModel[16]` (`32` bytes UTF-16LE)
/// - `HardwareRevision` (`u16`), `ChannelCount` (`u16`) -> header = `68` bytes
/// - Repeated `EMI_CHANNEL_V2`: `MeasurementUnit (u32)`, `ChannelNameSize (u16, bytes)`, `ChannelName (UTF-16LE)`
pub fn parse_emi_metadata_v2(buf: &[u8]) -> Option<EmiMetadataV2> {
    if buf.len() < 68 {
        return None;
    }
    let hardware_oem = decode_utf16le_trimmed(&buf[0..32]);
    let hardware_model = decode_utf16le_trimmed(&buf[32..64]);
    let hardware_revision = u16::from_le_bytes([buf[64], buf[65]]);
    let channel_count = u16::from_le_bytes([buf[66], buf[67]]) as usize;
    if channel_count == 0 || channel_count > 64 {
        return None;
    }

    let mut channels = Vec::with_capacity(channel_count);
    let mut off = 68usize;
    for index in 0..channel_count {
        if off + 6 > buf.len() {
            return None;
        }
        let measurement_unit =
            u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
        let name_size = u16::from_le_bytes([buf[off + 4], buf[off + 5]]) as usize;
        if name_size == 0 || !name_size.is_multiple_of(2) || off + 6 + name_size > buf.len() {
            return None;
        }
        let name = decode_utf16le_trimmed(&buf[off + 6..off + 6 + name_size]);
        channels.push(EmiChannelInfo {
            index,
            measurement_unit,
            name,
        });
        off += 6 + name_size;
    }

    Some(EmiMetadataV2 {
        hardware_oem,
        hardware_model,
        hardware_revision,
        channels,
    })
}

fn decode_utf16le_trimmed(bytes: &[u8]) -> String {
    let words: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&w| w != 0)
        .collect();
    String::from_utf16_lossy(&words).trim().to_string()
}

/// Strictly selects ONLY a verified CPU Package RAPL energy channel (e.g. `RAPL_Package0_PKG`).
/// Explicitly rejects `DRAM`, `PP0` (core-only), `PP1` (iGPU), battery, or arbitrary unverified meters.
pub fn select_verified_cpu_package_channel(meta: &EmiMetadataV2) -> Option<&EmiChannelInfo> {
    meta.channels.iter().find(|ch| {
        if ch.measurement_unit != EMI_UNIT_PICOWATT_HOURS {
            return false;
        }
        let upper = ch.name.to_ascii_uppercase();
        upper.contains("RAPL")
            && (upper.ends_with("_PKG") || upper.contains("PACKAGE0_PKG"))
            && !upper.contains("DRAM")
            && !upper.contains("PP0")
            && !upper.contains("PP1")
            && !upper.contains("GPU")
    })
}

/// Computes CPU Package power in Watts from two consecutive `EMI_CHANNEL_MEASUREMENT_DATA` readings.
/// `delta_pwh` is picowatt-hours; `delta_time_100ns` is 100-nanosecond ticks.
/// Formula: `1 pWh = 3.6e-9 Joules`, `1 tick = 1e-7 s` => `Watts = (delta_pwh * 3.6e-9) / (delta_time_100ns * 1e-7)`.
pub fn compute_emi_power_watts(delta_pwh: u64, delta_time_100ns: u64) -> Option<f32> {
    if delta_pwh == 0 || delta_time_100ns < 500_000 {
        // Require >= 50 ms elapsed window and non-zero energy counter delta
        return None;
    }
    let joules = (delta_pwh as f64) * 3.6e-9;
    let seconds = (delta_time_100ns as f64) * 1.0e-7;
    if seconds <= 0.0 {
        return None;
    }
    let watts = (joules / seconds) as f32;
    if watts.is_finite() && (EMI_CPU_POWER_MIN_W..=EMI_CPU_POWER_MAX_W).contains(&watts) {
        Some(watts)
    } else {
        None
    }
}

/// Stateful, driverless Windows 11 EMI CPU Package Power sampler (standard user, read-only).
pub struct WindowsEmiCpuPowerProvider {
    device_path: Option<String>,
    channel_count: usize,
    pkg_channel_index: Option<usize>,
    pkg_channel_name: Option<String>,
    last_energy_pwh: Option<u64>,
    last_time_100ns: Option<u64>,
    probed: bool,
}

impl Default for WindowsEmiCpuPowerProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsEmiCpuPowerProvider {
    pub fn new() -> Self {
        Self {
            device_path: None,
            channel_count: 0,
            pkg_channel_index: None,
            pkg_channel_name: None,
            last_energy_pwh: None,
            last_time_100ns: None,
            probed: false,
        }
    }

    pub fn verified_channel_name(&self) -> Option<&str> {
        self.pkg_channel_name.as_deref()
    }

    /// Polls real CPU Package power (Watts) using Windows 11 inbox EMI without any third-party driver or UAC.
    pub fn poll(&mut self, enabled: bool, safe_mode: bool) -> SourcedMetric<f32> {
        if safe_mode {
            return SourcedMetric::unavailable(
                SensorAvailability::DisabledBySafeMode,
                "Windows EMI CPU Package Power",
            );
        }
        if !enabled {
            return SourcedMetric::unavailable(
                SensorAvailability::ApiUnavailable,
                "Windows EMI CPU Package Power (disabled)",
            );
        }

        #[cfg(target_os = "windows")]
        {
            if !self.probed {
                self.probed = true;
                self.discover_verified_cpu_package_meter();
            }
            let (Some(dev_path), Some(ch_idx), Some(ch_name)) = (
                self.device_path.as_deref(),
                self.pkg_channel_index,
                self.pkg_channel_name.as_deref(),
            ) else {
                return SourcedMetric::unavailable(
                    SensorAvailability::UnsupportedByHardware,
                    "Windows EMI (no verified CPU Package RAPL meter)",
                );
            };

            let Some((energy_pwh, time_100ns)) =
                read_emi_channel_measurement(dev_path, self.channel_count, ch_idx)
            else {
                return SourcedMetric::unavailable(
                    SensorAvailability::TemporarilyUnavailable,
                    "Windows EMI CPU Package Power",
                );
            };

            let prev_e = self.last_energy_pwh.replace(energy_pwh);
            let prev_t = self.last_time_100ns.replace(time_100ns);
            match (prev_e, prev_t) {
                (Some(e1), Some(t1)) if energy_pwh > e1 && time_100ns > t1 => {
                    if let Some(w) = compute_emi_power_watts(energy_pwh - e1, time_100ns - t1) {
                        SourcedMetric::available_owned(w, format!("Windows EMI ({ch_name})"))
                    } else {
                        SourcedMetric::unavailable(
                            SensorAvailability::TemporarilyUnavailable,
                            "Windows EMI CPU Package Power (sampling window)",
                        )
                    }
                }
                _ => SourcedMetric::unavailable(
                    SensorAvailability::TemporarilyUnavailable,
                    "Windows EMI CPU Package Power (priming baseline)",
                ),
            }
        }

        #[cfg(not(target_os = "windows"))]
        {
            SourcedMetric::unavailable(
                SensorAvailability::UnsupportedByHardware,
                "Windows EMI CPU Package Power",
            )
        }
    }

    #[cfg(target_os = "windows")]
    fn discover_verified_cpu_package_meter(&mut self) {
        for dev_path in enumerate_windows_emi_device_paths() {
            if let Some(meta) = query_emi_device_metadata(&dev_path) {
                if let Some(ch) = select_verified_cpu_package_channel(&meta) {
                    self.device_path = Some(dev_path);
                    self.channel_count = meta.channels.len();
                    self.pkg_channel_index = Some(ch.index);
                    self.pkg_channel_name = Some(ch.name.clone());
                    break;
                }
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn enumerate_windows_emi_device_paths() -> Vec<String> {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
    };

    let subkey =
        format!(r"SYSTEM\CurrentControlSet\Control\DeviceClasses\{GUID_DEVICE_ENERGY_METER_STR}");
    let subkey_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let mut hkey = HKEY::default();
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey_w.as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        )
    }
    .is_err()
    {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut idx = 0u32;
    loop {
        let mut name_buf = vec![0u16; 512];
        let mut name_len = name_buf.len() as u32;
        if unsafe {
            RegEnumKeyExW(
                hkey,
                idx,
                PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                PWSTR::null(),
                None,
                None,
            )
        }
        .is_err()
        {
            break;
        }
        let raw = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        // Registry key prefix `##?#...` translates directly to Win32 device path `\\?\...`
        if let Some(rest) = raw.strip_prefix("##?#") {
            out.push(format!(r"\\?\{rest}"));
        }
        idx += 1;
    }
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    out
}

#[cfg(target_os = "windows")]
fn query_emi_device_metadata(device_path: &str) -> Option<EmiMetadataV2> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, GENERIC_READ};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows::Win32::System::IO::DeviceIoControl;

    let path_w: Vec<u16> = device_path
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe {
        CreateFileW(
            PCWSTR(path_w.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    }
    .ok()?;

    let mut ver_buf = [0u8; 4];
    let mut ret = 0u32;
    let ver_ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_EMI_GET_VERSION,
            None,
            0,
            Some(ver_buf.as_mut_ptr().cast()),
            ver_buf.len() as u32,
            Some(&mut ret),
            None,
        )
        .is_ok()
    };
    if !ver_ok || u16::from_le_bytes([ver_buf[0], ver_buf[1]]) != 2 {
        unsafe {
            let _ = CloseHandle(handle);
        }
        return None;
    }

    let mut sz_buf = [0u8; 4];
    let sz_ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_EMI_GET_METADATA_SIZE,
            None,
            0,
            Some(sz_buf.as_mut_ptr().cast()),
            sz_buf.len() as u32,
            Some(&mut ret),
            None,
        )
        .is_ok()
    };
    let meta_size = u32::from_le_bytes(sz_buf) as usize;
    if !sz_ok || !(68..=65_536).contains(&meta_size) {
        unsafe {
            let _ = CloseHandle(handle);
        }
        return None;
    }

    let mut meta_buf = vec![0u8; meta_size];
    let meta_ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_EMI_GET_METADATA,
            None,
            0,
            Some(meta_buf.as_mut_ptr().cast()),
            meta_buf.len() as u32,
            Some(&mut ret),
            None,
        )
        .is_ok()
    };
    unsafe {
        let _ = CloseHandle(handle);
    }
    if !meta_ok {
        return None;
    }
    parse_emi_metadata_v2(&meta_buf[..ret as usize])
}

#[cfg(target_os = "windows")]
fn read_emi_channel_measurement(
    device_path: &str,
    channel_count: usize,
    channel_index: usize,
) -> Option<(u64, u64)> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, GENERIC_READ};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows::Win32::System::IO::DeviceIoControl;

    if channel_index >= channel_count || channel_count == 0 {
        return None;
    }
    let path_w: Vec<u16> = device_path
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe {
        CreateFileW(
            PCWSTR(path_w.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    }
    .ok()?;

    let mut meas_buf = vec![0u8; channel_count * 16];
    let mut ret = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_EMI_GET_MEASUREMENT,
            None,
            0,
            Some(meas_buf.as_mut_ptr().cast()),
            meas_buf.len() as u32,
            Some(&mut ret),
            None,
        )
        .is_ok()
    };
    unsafe {
        let _ = CloseHandle(handle);
    }
    let off = channel_index * 16;
    if !ok || (ret as usize) < off + 16 {
        return None;
    }
    let energy_pwh = u64::from_le_bytes(meas_buf[off..off + 8].try_into().ok()?);
    let time_100ns = u64::from_le_bytes(meas_buf[off + 8..off + 16].try_into().ok()?);
    Some((energy_pwh, time_100ns))
}
