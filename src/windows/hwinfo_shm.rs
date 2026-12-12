//! Safe, read-only native Windows integration with HWiNFO64 Shared Memory (`HWiNFO_SENS_SM2`).
//!
//! Security & Licensing Guarantees:
//! - Opens `Global\HWiNFO_SENS_SM2` strictly with `FILE_MAP_READ` (zero writes, zero injection,
//!   zero bundled proprietary binaries, zero kernel drivers loaded by PC DETECTIVE X).
//! - Validates the `"HWiS"` signature, rejects `"DEAD"`, validates section bounds, checks
//!   `poll_time` freshness (respecting HWiNFO's 12-hour Free edition Shared Memory limit by
//!   reverting cleanly to `StaleOrSessionExpired` / `Unavailable` instead of displaying stale
//!   or fabricated values), and strictly validates CPU Package sensor identity + temperature units.
//! - Never substitutes motherboard, ACPI thermal zone, GPU, SSD, VRM, or chipset sensors for
//!   CPU Package temperature.
//! - Completely disabled in PC DETECTIVE X Safe Mode.
//! - Optional launching of an already-installed `HWiNFO64.EXE` is strictly explicit-consent
//!   (button-triggered only, never silent, never auto-elevated or bundled).

use crate::windows::{SensorAvailability, SourcedMetric};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Active HWiNFO Shared Memory v2 signature (`"HWiS"` in little-endian: `0x53695748`).
pub const HWINFO_SM2_SIGNATURE: u32 = u32::from_le_bytes(*b"HWiS");
/// Inactive / closed HWiNFO Shared Memory signature (`"DEAD"` in little-endian: `0x44414544`).
pub const HWINFO_SM2_SIGNATURE_DEAD: u32 = u32::from_le_bytes(*b"DEAD");
/// HWiNFO `SENSOR_READING_TYPE::SENSOR_TYPE_TEMP` enum value.
pub const HWINFO_SENSOR_TYPE_TEMP: u32 = 1;

/// Minimum packed header size for `HWiNFO_SENSORS_SHARED_MEM2` (44 bytes).
pub const HWINFO_HEADER_MIN_LEN: usize = 44;
/// Minimum packed size for `HWiNFO_SENSORS_SENSOR_ELEMENT` (4 + 4 + 128 + 128 = 264 bytes).
pub const HWINFO_SENSOR_MIN_ELEM_LEN: usize = 264;
/// Minimum packed size for `HWiNFO_SENSORS_READING_ELEMENT` (4 + 4 + 4 + 128 + 128 + 16 + 32 = 316 bytes).
pub const HWINFO_READING_MIN_ELEM_LEN: usize = 316;

/// Maximum age (seconds) of `poll_time` before a Shared Memory snapshot is considered stale or expired
/// (e.g., HWiNFO paused, hung, or Free edition 12-hour Shared Memory session limit reached).
pub const MAX_HWINFO_STALE_SECS: i64 = 15;
/// Future clock-skew tolerance (seconds) for `poll_time`.
pub const MAX_HWINFO_FUTURE_SKEW_SECS: i64 = 60;

/// Safety bounds preventing corrupt/malicious headers from causing huge allocations.
pub const MAX_HWINFO_SENSOR_COUNT: usize = 4_096;
pub const MAX_HWINFO_READING_COUNT: usize = 32_768;
pub const MAX_HWINFO_MAP_BYTES: usize = 32 * 1024 * 1024;

/// Plausible physical CPU Package temperature window in Celsius.
pub const CPU_TEMP_MIN_VALID_C: f32 = 5.0;
pub const CPU_TEMP_MAX_VALID_C: f32 = 125.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum HwinfoProviderState {
    /// Live validated CPU Package temperature actively read from HWiNFO Shared Memory.
    Connected,
    /// User toggled HWiNFO Shared Memory integration off in Settings.
    DisabledByUser,
    /// Blocked because PC DETECTIVE X Safe Mode is active.
    DisabledBySafeMode,
    /// HWiNFO is not running or Shared Memory Support is not enabled in HWiNFO.
    #[default]
    NotRunningOrSharedMemoryDisabled,
    /// Shared Memory header reports `"DEAD"` (HWiNFO closed or stopped Shared Memory).
    SharedMemoryClosed,
    /// `poll_time` is older than `MAX_HWINFO_STALE_SECS` (paused or 12-hour Free session expired).
    StaleOrSessionExpired,
    /// Shared Memory is active & fresh, but no verified CPU Package temperature reading was found.
    CpuPackageSensorNotFound,
    /// Shared Memory header/section layout failed bounds or signature validation.
    InvalidLayout,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HwinfoCpuReading {
    pub temp_c: f32,
    pub sensor_name: String,
    pub reading_label: String,
    pub unit_label: String,
    pub poll_time_unix_secs: i64,
    pub age_secs: i64,
    pub hwinfo_version: u32,
    pub hwinfo_revision: u32,
    pub ranking_tier: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HwinfoInstallInfo {
    pub exe_path: Option<String>,
    pub ini_sensors_sm_enabled: Option<bool>,
    pub ini_sensors_only: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HwinfoStatusSnapshot {
    pub state: HwinfoProviderState,
    pub reading: Option<HwinfoCpuReading>,
    pub install: HwinfoInstallInfo,
    pub last_checked_unix_ms: i64,
    pub stale_age_secs: Option<i64>,
}

impl Default for HwinfoStatusSnapshot {
    fn default() -> Self {
        Self {
            state: HwinfoProviderState::NotRunningOrSharedMemoryDisabled,
            reading: None,
            install: HwinfoInstallInfo::default(),
            last_checked_unix_ms: 0,
            stale_age_secs: None,
        }
    }
}

/// Pure result of parsing raw `HWiNFO_SENS_SM2` shared-memory bytes.
#[derive(Debug, Clone, PartialEq)]
pub enum HwinfoParseOutcome {
    Connected(HwinfoCpuReading),
    Closed,
    StaleOrExpired { age_secs: i64, poll_time: i64 },
    CpuPackageSensorNotFound,
    InvalidLayout(&'static str),
}

/// Result of a complete read-only CPU temperature poll via HWiNFO64 Shared Memory.
#[derive(Debug, Clone)]
pub struct HwinfoPollResult {
    pub metric: SourcedMetric<f32>,
    pub status: HwinfoStatusSnapshot,
}

#[derive(Debug, Clone, Copy)]
struct ParsedHeader {
    signature: u32,
    version: u32,
    revision: u32,
    poll_time: i64,
    sensor_offset: usize,
    sensor_elem_size: usize,
    sensor_count: usize,
    reading_offset: usize,
    reading_elem_size: usize,
    reading_count: usize,
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let slice = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_i64_le(buf: &[u8], off: usize) -> Option<i64> {
    let slice = buf.get(off..off.checked_add(8)?)?;
    Some(i64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_f64_le(buf: &[u8], off: usize) -> Option<f64> {
    let slice = buf.get(off..off.checked_add(8)?)?;
    Some(f64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

/// Decodes a NUL-terminated fixed-width C string from HWiNFO Shared Memory.
/// Supports both UTF-8 and Windows-1252/Latin-1 (e.g. `0xB0` for `°`).
fn decode_hwinfo_cstr(raw: &[u8]) -> String {
    let nul_pos = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let bytes = &raw[..nul_pos];
    if let Ok(utf8) = std::str::from_utf8(bytes) {
        return utf8.trim().to_owned();
    }
    // Windows-1252/Latin-1 fallback (preserves 0xB0 -> '°', ASCII verbatim).
    bytes
        .iter()
        .map(|&b| b as char)
        .collect::<String>()
        .trim()
        .to_owned()
}

fn parse_header(buf: &[u8]) -> Result<ParsedHeader, &'static str> {
    if buf.len() < HWINFO_HEADER_MIN_LEN {
        return Err("Header shorter than 44 bytes");
    }
    let signature = read_u32_le(buf, 0).ok_or("Missing signature")?;
    let version = read_u32_le(buf, 4).ok_or("Missing version")?;
    let revision = read_u32_le(buf, 8).ok_or("Missing revision")?;
    let poll_time = read_i64_le(buf, 12).ok_or("Missing poll_time")?;
    let sensor_offset = read_u32_le(buf, 20).ok_or("Missing sensor_offset")? as usize;
    let sensor_elem_size = read_u32_le(buf, 24).ok_or("Missing sensor_elem_size")? as usize;
    let sensor_count = read_u32_le(buf, 28).ok_or("Missing sensor_count")? as usize;
    let reading_offset = read_u32_le(buf, 32).ok_or("Missing reading_offset")? as usize;
    let reading_elem_size = read_u32_le(buf, 36).ok_or("Missing reading_elem_size")? as usize;
    let reading_count = read_u32_le(buf, 40).ok_or("Missing reading_count")? as usize;

    Ok(ParsedHeader {
        signature,
        version,
        revision,
        poll_time,
        sensor_offset,
        sensor_elem_size,
        sensor_count,
        reading_offset,
        reading_elem_size,
        reading_count,
    })
}

fn required_mapping_size(hdr: &ParsedHeader) -> Result<usize, &'static str> {
    if hdr.sensor_count > MAX_HWINFO_SENSOR_COUNT {
        return Err("Sensor element count exceeds safety bound");
    }
    if hdr.reading_count > MAX_HWINFO_READING_COUNT {
        return Err("Reading element count exceeds safety bound");
    }
    if hdr.sensor_count > 0 && hdr.sensor_elem_size < HWINFO_SENSOR_MIN_ELEM_LEN {
        return Err("Sensor element size smaller than 264 bytes");
    }
    if hdr.reading_count > 0 && hdr.reading_elem_size < HWINFO_READING_MIN_ELEM_LEN {
        return Err("Reading element size smaller than 316 bytes");
    }
    let sensor_end = hdr
        .sensor_elem_size
        .checked_mul(hdr.sensor_count)
        .and_then(|n| hdr.sensor_offset.checked_add(n))
        .ok_or("Sensor section overflow")?;
    let reading_end = hdr
        .reading_elem_size
        .checked_mul(hdr.reading_count)
        .and_then(|n| hdr.reading_offset.checked_add(n))
        .ok_or("Reading section overflow")?;
    let total = sensor_end.max(reading_end).max(HWINFO_HEADER_MIN_LEN);
    if total > MAX_HWINFO_MAP_BYTES {
        return Err("Shared memory mapping exceeds 32 MiB safety cap");
    }
    Ok(total)
}

/// Returns `true` ONLY when `sensor_orig` identifies a genuine CPU sensor section
/// (never a motherboard SuperIO, ACPI thermal zone, GPU, NVMe/SSD, VRM, PCH, or cooler).
pub fn is_genuine_cpu_sensor_name(sensor_orig: &str) -> bool {
    let lower = sensor_orig.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }

    // Explicitly reject non-CPU sensor families so motherboard SuperIO "CPU" sensors
    // or ACPI thermal zones can NEVER masquerade as CPU Package DTS/Enhanced sensors.
    const EXCLUDED_FAMILIES: &[&str] = &[
        "motherboard",
        "mainboard",
        "asus",
        "asustek",
        "prime ",
        "rog ",
        "tuf ",
        "gigabyte",
        "aorus",
        "msi ",
        "asrock",
        "biostar",
        "evga",
        "nuvoton",
        "ite it",
        "fintek",
        "winbond",
        "superio",
        "acpi",
        "thermal zone",
        "gpu",
        "nvidia",
        "geforce",
        "rtx ",
        "gtx ",
        "radeon",
        "amd radeon",
        "intel arc",
        "nvme",
        "s.m.a.r.t",
        "smart",
        "drive",
        "kingston",
        "samsung ssd",
        "wd ",
        "crucial",
        "seagate",
        "toshiba",
        "battery",
        "dimm",
        "ddr4",
        "ddr5",
        "memory",
        "vrm",
        "pch",
        "chipset",
        "water",
        "liquid",
        "aio",
        "pump",
        "cooler",
        "corsair",
        "nzxt",
        "kraken",
        "aquacomputer",
        "system",
        "ec:",
    ];

    // Note: HWiNFO CPU sensor headers begin with e.g.:
    //   "CPU [#0]: Intel Core i9-14900KF: DTS"
    //   "CPU [#0]: Intel Core i9-14900KF: Enhanced"
    //   "CPU [#0]: AMD Ryzen 9 7950X3D"
    //   "CPU [#0]: AMD Ryzen 5 5600G with Radeon Graphics" (AMD APU — must NOT be rejected by "radeon"!)
    //   "CPU [#0]: Intel Core Ultra 7 155H w/ Intel Arc Graphics"
    let has_explicit_cpu_prefix =
        lower.starts_with("cpu [#") || lower.starts_with("cpu:") || lower.starts_with("cpu ");
    for bad in EXCLUDED_FAMILIES {
        if lower.contains(bad) {
            // Allow genuine AMD/Intel APU CPU sensors whose marketing name includes integrated
            // Radeon / Intel Arc graphics, as long as the header explicitly starts with `CPU [#` / `CPU:`.
            let is_igpu_suffix_on_cpu_header = has_explicit_cpu_prefix
                && matches!(*bad, "radeon" | "amd radeon" | "intel arc")
                && (lower.contains("ryzen")
                    || lower.contains("athlon")
                    || lower.contains("intel core")
                    || lower.contains("intel(r) core"));
            if !is_igpu_suffix_on_cpu_header {
                return false;
            }
        }
    }

    has_explicit_cpu_prefix
        || lower.contains("intel core")
        || lower.contains("intel(r) core")
        || lower.contains("intel xeon")
        || lower.contains("intel(r) xeon")
        || lower.contains("intel pentium")
        || lower.contains("intel celeron")
        || lower.contains("amd ryzen")
        || lower.contains("amd threadripper")
        || lower.contains("amd epyc")
}

/// Strictly ranks verified CPU Package / CPU Die temperature labels.
/// Rejects motherboard/ACPI proxies, thermal-throttling flags, Distance-to-TjMAX, and per-core labels.
pub fn rank_cpu_package_reading(
    sensor_orig: &str,
    label_orig: &str,
) -> Option<(u32, &'static str)> {
    if !is_genuine_cpu_sensor_name(sensor_orig) {
        return None;
    }

    let sensor = sensor_orig.trim().to_ascii_lowercase();
    let label = label_orig.trim().to_ascii_lowercase();

    // Reject thermal headroom/distance/boolean throttling readings even under a CPU sensor section.
    const REJECTED_LABEL_TOKENS: &[&str] = &[
        "distance", "tjmax", "throttl", "limit", "margin", "delta", "offset", "critical", "power",
        "voltage", "clock", "fan", "usage", "ratio", "prochot", "vrm", "soc", "ccd", "iod", "ring",
        "uncore", "gt ", "igpu",
    ];
    if REJECTED_LABEL_TOKENS.iter().any(|t| label.contains(t)) {
        return None;
    }

    if label == "cpu package" {
        if sensor.contains(": dts") || sensor.ends_with("dts") {
            return Some((100, "CPU Package (DTS)"));
        }
        if sensor.contains(": enhanced") || sensor.ends_with("enhanced") {
            return Some((96, "CPU Package (Enhanced)"));
        }
        return Some((92, "CPU Package"));
    }

    if label == "cpu (tctl/tdie)" {
        return Some((94, "CPU (Tctl/Tdie)"));
    }
    if label == "cpu package (tsi)" {
        return Some((90, "CPU Package (TSI)"));
    }
    if label == "cpu tdie" {
        return Some((86, "CPU Tdie"));
    }
    if label == "cpu tctl" {
        return Some((84, "CPU Tctl"));
    }
    if label == "cpu die (average)" {
        return Some((82, "CPU Die (Average)"));
    }

    None
}

/// Validates the HWiNFO reading unit and converts verified temperature readings to °C.
/// Accepts Celsius (`°C`, `\xB0C`, UTF-8 `°C`, `C`) and Fahrenheit (`°F`, `\xB0F`, `F` -> converted).
/// Rejects all non-temperature units (`%`, `W`, `V`, `RPM`, `MHz`, `K`, empty) and out-of-range values.
pub fn parse_hwinfo_temp_to_celsius(
    raw_value: f64,
    unit_raw: &[u8],
) -> Option<(f32, &'static str)> {
    if !raw_value.is_finite() {
        return None;
    }
    let unit = decode_hwinfo_cstr(unit_raw);
    let unit_trimmed = unit.trim();
    let unit_lower = unit_trimmed.to_ascii_lowercase();

    let (temp_c, norm_unit) = if unit_lower == "°c"
        || unit_lower == "c"
        || unit_lower == "degc"
        || unit_lower == "° c"
    {
        (raw_value as f32, "°C")
    } else if unit_lower == "°f" || unit_lower == "f" || unit_lower == "degf" || unit_lower == "° f"
    {
        (((raw_value - 32.0) * 5.0 / 9.0) as f32, "°F->°C")
    } else {
        return None;
    };

    if !temp_c.is_finite() || !(CPU_TEMP_MIN_VALID_C..=CPU_TEMP_MAX_VALID_C).contains(&temp_c) {
        return None;
    }
    Some((temp_c, norm_unit))
}

/// Pure, safe parser for a raw `HWiNFO_SENS_SM2` byte buffer.
/// Fully decoupled from Win32 APIs so all edge cases (valid, stale, expired, DEAD,
/// motherboard-only, malformed, Fahrenheit, v8.60 extended element sizes) are unit-tested.
pub fn parse_hwinfo_sm2_bytes(
    bytes: &[u8],
    now_unix_secs: i64,
    max_stale_secs: i64,
) -> HwinfoParseOutcome {
    let hdr = match parse_header(bytes) {
        Ok(h) => h,
        Err(reason) => return HwinfoParseOutcome::InvalidLayout(reason),
    };

    if hdr.signature == HWINFO_SM2_SIGNATURE_DEAD {
        return HwinfoParseOutcome::Closed;
    }
    if hdr.signature != HWINFO_SM2_SIGNATURE {
        return HwinfoParseOutcome::InvalidLayout("Unexpected Shared Memory signature");
    }
    if hdr.version == 0 {
        return HwinfoParseOutcome::InvalidLayout("Invalid Shared Memory version 0");
    }

    let needed = match required_mapping_size(&hdr) {
        Ok(n) => n,
        Err(reason) => return HwinfoParseOutcome::InvalidLayout(reason),
    };
    if bytes.len() < needed {
        return HwinfoParseOutcome::InvalidLayout("Shared Memory buffer truncated");
    }

    // Strict freshness / session expiry check: never show frozen or expired temperatures.
    if hdr.poll_time <= 0 {
        return HwinfoParseOutcome::StaleOrExpired {
            age_secs: i64::MAX,
            poll_time: hdr.poll_time,
        };
    }
    let age_secs = now_unix_secs.saturating_sub(hdr.poll_time);
    if age_secs > max_stale_secs
        || hdr.poll_time > now_unix_secs.saturating_add(MAX_HWINFO_FUTURE_SKEW_SECS)
    {
        return HwinfoParseOutcome::StaleOrExpired {
            age_secs,
            poll_time: hdr.poll_time,
        };
    }

    // Decode sensor original names indexed by sensor position.
    let mut sensor_names: Vec<String> = Vec::with_capacity(hdr.sensor_count);
    for idx in 0..hdr.sensor_count {
        let base = hdr.sensor_offset + idx * hdr.sensor_elem_size;
        let Some(orig_slice) = bytes.get(base + 8..base + 136) else {
            return HwinfoParseOutcome::InvalidLayout("Sensor element out of bounds");
        };
        sensor_names.push(decode_hwinfo_cstr(orig_slice));
    }

    // Scan temperature readings and select highest-priority verified CPU Package sensor.
    let mut best: Option<(u32, HwinfoCpuReading)> = None;
    for idx in 0..hdr.reading_count {
        let base = hdr.reading_offset + idx * hdr.reading_elem_size;
        let Some(reading_type) = read_u32_le(bytes, base) else {
            return HwinfoParseOutcome::InvalidLayout("Reading element out of bounds");
        };
        if reading_type != HWINFO_SENSOR_TYPE_TEMP {
            continue;
        }
        let Some(sensor_idx) = read_u32_le(bytes, base + 4) else {
            continue;
        };
        let Some(sensor_name) = sensor_names.get(sensor_idx as usize) else {
            continue;
        };
        let Some(label_orig_slice) = bytes.get(base + 12..base + 140) else {
            continue;
        };
        let Some(unit_slice) = bytes.get(base + 268..base + 284) else {
            continue;
        };
        let Some(raw_val) = read_f64_le(bytes, base + 284) else {
            continue;
        };

        let label_orig = decode_hwinfo_cstr(label_orig_slice);
        let Some((score, tier)) = rank_cpu_package_reading(sensor_name, &label_orig) else {
            continue;
        };
        let Some((temp_c, unit_norm)) = parse_hwinfo_temp_to_celsius(raw_val, unit_slice) else {
            continue;
        };

        let replace = best
            .as_ref()
            .is_none_or(|(best_score, _)| score > *best_score);
        if replace {
            best = Some((
                score,
                HwinfoCpuReading {
                    temp_c,
                    sensor_name: sensor_name.clone(),
                    reading_label: label_orig,
                    unit_label: unit_norm.to_owned(),
                    poll_time_unix_secs: hdr.poll_time,
                    age_secs: age_secs.max(0),
                    hwinfo_version: hdr.version,
                    hwinfo_revision: hdr.revision,
                    ranking_tier: tier.to_owned(),
                },
            ));
        }
    }

    match best {
        Some((_, reading)) => HwinfoParseOutcome::Connected(reading),
        None => HwinfoParseOutcome::CpuPackageSensorNotFound,
    }
}

/// Parses `HWiNFO64.INI` contents (read-only) for `SensorsSM=1` and `SensorsOnly=1`.
pub fn parse_hwinfo_ini_flags(ini_text: &str) -> (Option<bool>, Option<bool>) {
    let mut sm = None;
    let mut sensors_only = None;
    for raw_line in ini_text.lines() {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with(';')
            || line.starts_with('#')
            || line.starts_with('[')
        {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("SensorsSM") {
                sm = Some(val == "1");
            } else if key.eq_ignore_ascii_case("SensorsOnly") {
                sensors_only = Some(val == "1");
            }
        }
    }
    (sm, sensors_only)
}

/// Validates that a candidate HWiNFO executable path is an existing local HWiNFO binary
/// (`HWiNFO64.exe` / `HWiNFO32.exe`) with no shell metacharacters.
pub fn validate_hwinfo_launch_path(path: &Path) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err("HWiNFO executable path must be an absolute local path.".into());
    }
    let meta = std::fs::metadata(path)
        .map_err(|_| "Installed HWiNFO executable not found on disk.".to_string())?;
    if !meta.is_file() {
        return Err("HWiNFO path is not a regular executable file.".into());
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "Invalid HWiNFO executable filename.".to_string())?;
    if !file_name.eq_ignore_ascii_case("HWiNFO64.exe")
        && !file_name.eq_ignore_ascii_case("HWiNFO32.exe")
    {
        return Err("Refused to launch non-HWiNFO executable.".into());
    }
    let raw = path.to_string_lossy();
    if raw.contains('\0') || raw.contains('"') || raw.contains('&') || raw.contains('|') {
        return Err("Invalid characters in HWiNFO executable path.".into());
    }
    Ok(path.to_path_buf())
}

/// Read-only detection of an already-installed HWiNFO64 application and its `HWiNFO64.INI` flags.
/// Never modifies registry or disk and never installs software.
pub fn detect_installed_hwinfo() -> HwinfoInstallInfo {
    let mut candidates: Vec<PathBuf> = Vec::new();

    #[cfg(target_os = "windows")]
    {
        if let Some(reg_dir) = query_hwinfo_uninstall_install_dir() {
            candidates.push(reg_dir.join("HWiNFO64.EXE"));
            candidates.push(reg_dir.join("HWiNFO64.exe"));
        }
        if let Ok(pf) = std::env::var("ProgramFiles") {
            let base = PathBuf::from(pf).join("HWiNFO64");
            candidates.push(base.join("HWiNFO64.EXE"));
            candidates.push(base.join("HWiNFO64.exe"));
        }
        if let Ok(pf86) = std::env::var("ProgramFiles(x86)") {
            let base = PathBuf::from(pf86).join("HWiNFO64");
            candidates.push(base.join("HWiNFO64.EXE"));
            candidates.push(base.join("HWiNFO64.exe"));
        }
    }

    let found_exe = candidates
        .into_iter()
        .find(|p| validate_hwinfo_launch_path(p).is_ok());

    let mut info = HwinfoInstallInfo {
        exe_path: found_exe.as_ref().map(|p| p.to_string_lossy().into_owned()),
        ini_sensors_sm_enabled: None,
        ini_sensors_only: None,
    };

    if let Some(exe) = found_exe {
        if let Some(dir) = exe.parent() {
            for ini_name in ["HWiNFO64.INI", "HWiNFO64.ini"] {
                let ini_path = dir.join(ini_name);
                if let Ok(content) = std::fs::read_to_string(&ini_path) {
                    let (sm, so) = parse_hwinfo_ini_flags(&content);
                    info.ini_sensors_sm_enabled = sm;
                    info.ini_sensors_only = so;
                    break;
                }
            }
        }
    }

    info
}

#[cfg(target_os = "windows")]
fn query_hwinfo_uninstall_install_dir() -> Option<PathBuf> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
        HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ, REG_VALUE_TYPE,
    };

    fn read_reg_sz(hkey: HKEY, name: &str) -> Option<String> {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut kind = REG_VALUE_TYPE(0);
        let mut size: u32 = 0;
        let status = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(wide.as_ptr()),
                None,
                Some(&mut kind),
                None,
                Some(&mut size),
            )
        };
        if status.is_err() || kind != REG_SZ || size == 0 || size > 4096 {
            return None;
        }
        let mut buf = vec![0u16; (size as usize).div_ceil(2)];
        let status2 = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(wide.as_ptr()),
                None,
                Some(&mut kind),
                Some(buf.as_mut_ptr() as *mut u8),
                Some(&mut size),
            )
        };
        if status2.is_err() {
            return None;
        }
        let nul = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(String::from_utf16_lossy(&buf[..nul]).trim().to_owned())
    }

    let roots = [
        (
            HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        ),
        (
            HKEY_LOCAL_MACHINE,
            "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        ),
        (
            HKEY_CURRENT_USER,
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        ),
    ];

    for (root, subkey) in roots {
        let sub_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
        let mut h_uninst = HKEY::default();
        if unsafe { RegOpenKeyExW(root, PCWSTR(sub_w.as_ptr()), 0, KEY_READ, &mut h_uninst) }
            .is_err()
        {
            continue;
        }

        let mut idx: u32 = 0;
        let mut found: Option<PathBuf> = None;
        while idx < 2048 {
            let mut name_buf = [0u16; 256];
            let mut name_len = name_buf.len() as u32;
            let enum_res = unsafe {
                RegEnumKeyExW(
                    h_uninst,
                    idx,
                    windows::core::PWSTR(name_buf.as_mut_ptr()),
                    &mut name_len,
                    None,
                    windows::core::PWSTR::null(),
                    None,
                    None,
                )
            };
            idx += 1;
            if enum_res.is_err() {
                break;
            }
            let mut h_child = HKEY::default();
            if unsafe {
                RegOpenKeyExW(
                    h_uninst,
                    PCWSTR(name_buf.as_ptr()),
                    0,
                    KEY_READ,
                    &mut h_child,
                )
            }
            .is_ok()
            {
                let disp = read_reg_sz(h_child, "DisplayName").unwrap_or_default();
                if disp.to_ascii_lowercase().starts_with("hwinfo") {
                    if let Some(loc) = read_reg_sz(h_child, "InstallLocation") {
                        let cleaned = loc.trim_matches('"').trim();
                        if !cleaned.is_empty() {
                            found = Some(PathBuf::from(cleaned));
                        }
                    }
                    if found.is_none() {
                        if let Some(icon) = read_reg_sz(h_child, "DisplayIcon") {
                            let cleaned = icon.split(',').next().unwrap_or("").trim_matches('"');
                            let p = PathBuf::from(cleaned);
                            if let Some(parent) = p.parent() {
                                found = Some(parent.to_path_buf());
                            }
                        }
                    }
                }
                let _ = unsafe { RegCloseKey(h_child) };
                if found.is_some() {
                    break;
                }
            }
        }
        let _ = unsafe { RegCloseKey(h_uninst) };
        if found.is_some() {
            return found;
        }
    }
    None
}

/// Launches the user's already-installed `HWiNFO64.EXE` ONLY on explicit user consent (Settings button).
/// Never runs silently, never runs in Safe Mode, never bundles or auto-elevates silently.
/// Windows itself displays UAC if required by HWiNFO64's own manifest.
pub fn launch_installed_hwinfo_with_consent(path: &Path, safe_mode: bool) -> Result<(), String> {
    if safe_mode {
        return Err("Launching external tools is disabled in Safe Mode.".into());
    }
    let validated = validate_hwinfo_launch_path(path)?;

    #[cfg(target_os = "windows")]
    {
        use windows::core::{w, PCWSTR};
        use windows::Win32::UI::Shell::ShellExecuteW;
        use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let exe_w: Vec<u16> = validated
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let dir_w: Option<Vec<u16>> = validated.parent().map(|p| {
            p.to_string_lossy()
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect()
        });
        let dir_pcwstr = dir_w
            .as_ref()
            .map(|v| PCWSTR(v.as_ptr()))
            .unwrap_or(PCWSTR::null());

        let result = unsafe {
            ShellExecuteW(
                None,
                w!("open"),
                PCWSTR(exe_w.as_ptr()),
                PCWSTR::null(),
                dir_pcwstr,
                SW_SHOWNORMAL,
            )
        };
        if (result.0 as isize) <= 32 {
            return Err(format!(
                "Windows did not launch HWiNFO64 (code {} — user may have canceled UAC).",
                result.0 as isize
            ));
        }
        Ok(())
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = validated;
        Err("HWiNFO64 launch is only supported on Windows.".into())
    }
}

#[cfg(target_os = "windows")]
fn read_raw_hwinfo_sm2_bytes() -> Option<Vec<u8>> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
    use windows::Win32::System::Memory::{
        MapViewOfFile, OpenFileMappingW, UnmapViewOfFile, FILE_MAP_READ,
    };
    use windows::Win32::System::Threading::{
        OpenMutexW, ReleaseMutex, WaitForSingleObject, SYNCHRONIZATION_ACCESS_RIGHTS,
    };

    const SYNCHRONIZE_ACCESS: SYNCHRONIZATION_ACCESS_RIGHTS =
        SYNCHRONIZATION_ACCESS_RIGHTS(0x0010_0000);

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                let _ = unsafe { CloseHandle(self.0) };
            }
        }
    }

    struct MutexLockGuard {
        handle: HANDLE,
        locked: bool,
    }
    impl Drop for MutexLockGuard {
        fn drop(&mut self) {
            if self.locked {
                let _ = unsafe { ReleaseMutex(self.handle) };
            }
            if !self.handle.is_invalid() {
                let _ = unsafe { CloseHandle(self.handle) };
            }
        }
    }

    // Attempt bounded 25ms mutex lock if accessible; never block or fail if mutex is absent/restricted.
    let _mutex_guard = ["Global\\HWiNFO_SM2_MUTEX", "Local\\HWiNFO_SM2_MUTEX"]
        .iter()
        .find_map(|name| {
            let w: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            let h = unsafe { OpenMutexW(SYNCHRONIZE_ACCESS, false, PCWSTR(w.as_ptr())) }.ok()?;
            let wait = unsafe { WaitForSingleObject(h, 25) };
            Some(MutexLockGuard {
                handle: h,
                locked: wait == WAIT_OBJECT_0,
            })
        });

    let mapping_handle = ["Global\\HWiNFO_SENS_SM2", "Local\\HWiNFO_SENS_SM2"]
        .iter()
        .find_map(|name| {
            let w: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            unsafe { OpenFileMappingW(FILE_MAP_READ.0, false, PCWSTR(w.as_ptr())) }.ok()
        })?;
    let _map_guard = HandleGuard(mapping_handle);

    // 1. Map header (44 bytes) read-only and validate total size before mapping full section.
    let hdr_view =
        unsafe { MapViewOfFile(mapping_handle, FILE_MAP_READ, 0, 0, HWINFO_HEADER_MIN_LEN) };
    if hdr_view.Value.is_null() {
        return None;
    }
    let mut hdr_bytes = [0u8; HWINFO_HEADER_MIN_LEN];
    unsafe {
        std::ptr::copy_nonoverlapping(
            hdr_view.Value as *const u8,
            hdr_bytes.as_mut_ptr(),
            HWINFO_HEADER_MIN_LEN,
        );
        let _ = UnmapViewOfFile(hdr_view);
    }

    let hdr = match parse_header(&hdr_bytes) {
        Ok(h) => h,
        Err(_) => return Some(hdr_bytes.to_vec()),
    };
    if hdr.signature == HWINFO_SM2_SIGNATURE_DEAD || hdr.signature != HWINFO_SM2_SIGNATURE {
        return Some(hdr_bytes.to_vec());
    }
    let total_size = match required_mapping_size(&hdr) {
        Ok(n) => n,
        Err(_) => return Some(hdr_bytes.to_vec()),
    };

    // 2. Map the exact validated section size read-only and copy out immediately.
    // If mutex could not be locked, verify poll_time consistency across copy (1 retry) to avoid torn reads.
    let mutex_locked = _mutex_guard.as_ref().is_some_and(|g| g.locked);
    for attempt in 0..2 {
        let full_view = unsafe { MapViewOfFile(mapping_handle, FILE_MAP_READ, 0, 0, total_size) };
        if full_view.Value.is_null() {
            return None;
        }
        let mut snapshot = vec![0u8; total_size];
        let after_poll = unsafe {
            std::ptr::copy_nonoverlapping(
                full_view.Value as *const u8,
                snapshot.as_mut_ptr(),
                total_size,
            );
            let mut post_hdr = [0u8; 20];
            std::ptr::copy_nonoverlapping(full_view.Value as *const u8, post_hdr.as_mut_ptr(), 20);
            let _ = UnmapViewOfFile(full_view);
            read_i64_le(&post_hdr, 12)
        };
        let snap_poll = read_i64_le(&snapshot, 12);
        if mutex_locked || snap_poll == after_poll || attempt == 1 {
            return Some(snapshot);
        }
    }
    None
}

#[cfg(not(target_os = "windows"))]
fn read_raw_hwinfo_sm2_bytes() -> Option<Vec<u8>> {
    None
}

/// Ultra-lightweight 44-byte header-only poll of `HWiNFO_SENS_SM2.poll_time` (read-only).
/// Avoids copying/parsing hundreds of sensors during `--sync-hwinfo` edge-wait ticks so the probe
/// does not induce single-core turbo wakeups while waiting for HWiNFO64's next sweep.
#[cfg(target_os = "windows")]
pub fn read_hwinfo_sm2_poll_time_fast() -> Option<i64> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Memory::{
        MapViewOfFile, OpenFileMappingW, UnmapViewOfFile, FILE_MAP_READ,
    };

    let mapping_handle = ["Global\\HWiNFO_SENS_SM2", "Local\\HWiNFO_SENS_SM2"]
        .iter()
        .find_map(|name| {
            let w: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            unsafe { OpenFileMappingW(FILE_MAP_READ.0, false, PCWSTR(w.as_ptr())) }.ok()
        })?;

    let hdr_view =
        unsafe { MapViewOfFile(mapping_handle, FILE_MAP_READ, 0, 0, HWINFO_HEADER_MIN_LEN) };
    let poll_time = if !hdr_view.Value.is_null() {
        let mut hdr_bytes = [0u8; HWINFO_HEADER_MIN_LEN];
        unsafe {
            std::ptr::copy_nonoverlapping(
                hdr_view.Value as *const u8,
                hdr_bytes.as_mut_ptr(),
                HWINFO_HEADER_MIN_LEN,
            );
            let _ = UnmapViewOfFile(hdr_view);
        }
        parse_header(&hdr_bytes)
            .ok()
            .filter(|h| h.signature == HWINFO_SM2_SIGNATURE && h.poll_time > 0)
            .map(|h| h.poll_time)
    } else {
        None
    };
    unsafe {
        let _ = CloseHandle(mapping_handle);
    }
    poll_time
}

#[cfg(not(target_os = "windows"))]
pub fn read_hwinfo_sm2_poll_time_fast() -> Option<i64> {
    None
}

/// Polls HWiNFO64 Shared Memory (`FILE_MAP_READ` only) and returns both a `SourcedMetric<f32>`
/// ready for `TelemetryFrame.cpu_temp_c` and a rich `HwinfoStatusSnapshot` for UI/Settings.
pub fn poll_hwinfo_cpu_package_temp(
    enabled_by_user: bool,
    safe_mode: bool,
    cached_install: &HwinfoInstallInfo,
    now_unix_ms: i64,
) -> HwinfoPollResult {
    if safe_mode {
        return HwinfoPollResult {
            metric: SourcedMetric::unavailable(
                SensorAvailability::DisabledBySafeMode,
                "HWiNFO64 Shared Memory disabled in Safe Mode",
            ),
            status: HwinfoStatusSnapshot {
                state: HwinfoProviderState::DisabledBySafeMode,
                reading: None,
                install: cached_install.clone(),
                last_checked_unix_ms: now_unix_ms,
                stale_age_secs: None,
            },
        };
    }

    if !enabled_by_user {
        return HwinfoPollResult {
            metric: SourcedMetric::unavailable(
                SensorAvailability::KernelDriverRequired,
                "HWiNFO64 Shared Memory integration disabled in Settings",
            ),
            status: HwinfoStatusSnapshot {
                state: HwinfoProviderState::DisabledByUser,
                reading: None,
                install: cached_install.clone(),
                last_checked_unix_ms: now_unix_ms,
                stale_age_secs: None,
            },
        };
    }

    let now_unix_secs = now_unix_ms / 1000;
    let Some(raw) = read_raw_hwinfo_sm2_bytes() else {
        return HwinfoPollResult {
            metric: SourcedMetric::unavailable(
                SensorAvailability::TemporarilyUnavailable,
                "HWiNFO64 Shared Memory not active (open HWiNFO64 with Shared Memory enabled)",
            ),
            status: HwinfoStatusSnapshot {
                state: HwinfoProviderState::NotRunningOrSharedMemoryDisabled,
                reading: None,
                install: cached_install.clone(),
                last_checked_unix_ms: now_unix_ms,
                stale_age_secs: None,
            },
        };
    };

    interpret_parsed_hwinfo_outcome(
        parse_hwinfo_sm2_bytes(&raw, now_unix_secs, MAX_HWINFO_STALE_SECS),
        cached_install,
        now_unix_ms,
    )
}

/// Converts a `HwinfoParseOutcome` into a `HwinfoPollResult` (pure function, used by both live
/// Win32 polling and deterministic integration tests).
pub fn interpret_parsed_hwinfo_outcome(
    outcome: HwinfoParseOutcome,
    cached_install: &HwinfoInstallInfo,
    now_unix_ms: i64,
) -> HwinfoPollResult {
    match outcome {
        HwinfoParseOutcome::Connected(reading) => {
            let source = format!(
                "HWiNFO64 Shared Memory ({} — {})",
                reading.sensor_name, reading.reading_label
            );
            HwinfoPollResult {
                metric: SourcedMetric::available_owned(reading.temp_c, source),
                status: HwinfoStatusSnapshot {
                    state: HwinfoProviderState::Connected,
                    reading: Some(reading),
                    install: cached_install.clone(),
                    last_checked_unix_ms: now_unix_ms,
                    stale_age_secs: None,
                },
            }
        }
        HwinfoParseOutcome::Closed => HwinfoPollResult {
            metric: SourcedMetric::unavailable(
                SensorAvailability::TemporarilyUnavailable,
                "HWiNFO64 Shared Memory closed (DEAD) — waiting to reconnect",
            ),
            status: HwinfoStatusSnapshot {
                state: HwinfoProviderState::SharedMemoryClosed,
                reading: None,
                install: cached_install.clone(),
                last_checked_unix_ms: now_unix_ms,
                stale_age_secs: None,
            },
        },
        HwinfoParseOutcome::StaleOrExpired { age_secs, .. } => HwinfoPollResult {
            metric: SourcedMetric::unavailable_owned(
                SensorAvailability::TemporarilyUnavailable,
                format!(
                    "HWiNFO64 Shared Memory stale/expired ({}s old — paused or 12h Free limit reached)",
                    age_secs.max(0)
                ),
            ),
            status: HwinfoStatusSnapshot {
                state: HwinfoProviderState::StaleOrSessionExpired,
                reading: None,
                install: cached_install.clone(),
                last_checked_unix_ms: now_unix_ms,
                stale_age_secs: Some(age_secs.max(0)),
            },
        },
        HwinfoParseOutcome::CpuPackageSensorNotFound => HwinfoPollResult {
            metric: SourcedMetric::unavailable(
                SensorAvailability::UnsupportedByHardware,
                "HWiNFO64 active, but no verified CPU Package temperature sensor found (motherboard/ACPI rejected)",
            ),
            status: HwinfoStatusSnapshot {
                state: HwinfoProviderState::CpuPackageSensorNotFound,
                reading: None,
                install: cached_install.clone(),
                last_checked_unix_ms: now_unix_ms,
                stale_age_secs: None,
            },
        },
        HwinfoParseOutcome::InvalidLayout(reason) => HwinfoPollResult {
            metric: SourcedMetric::unavailable_owned(
                SensorAvailability::ApiUnavailable,
                format!("HWiNFO64 Shared Memory invalid layout: {reason}"),
            ),
            status: HwinfoStatusSnapshot {
                state: HwinfoProviderState::InvalidLayout,
                reading: None,
                install: cached_install.clone(),
                last_checked_unix_ms: now_unix_ms,
                stale_age_secs: None,
            },
        },
    }
}

/// Deterministic helper to build synthetic `HWiNFO_SENS_SM2` binary payloads for automated tests.
/// Supports configurable element strides (e.g., classic `264/316` or extended v8.x `392/460`).
pub struct SyntheticHwinfoReading<'a> {
    pub reading_type: u32,
    pub sensor_index: u32,
    pub reading_id: u32,
    pub label_orig: &'a str,
    pub label_user: &'a str,
    pub unit_bytes: &'a [u8],
    pub value: f64,
}

#[allow(clippy::too_many_arguments)]
pub fn build_synthetic_sm2_buffer(
    signature: u32,
    version: u32,
    revision: u32,
    poll_time: i64,
    sensor_elem_size: usize,
    reading_elem_size: usize,
    sensors: &[&str],
    readings: &[SyntheticHwinfoReading<'_>],
) -> Vec<u8> {
    let s_stride = sensor_elem_size.max(HWINFO_SENSOR_MIN_ELEM_LEN);
    let r_stride = reading_elem_size.max(HWINFO_READING_MIN_ELEM_LEN);
    let sensor_offset = HWINFO_HEADER_MIN_LEN;
    let reading_offset = sensor_offset + sensors.len() * s_stride;
    let total = reading_offset + readings.len() * r_stride;

    let mut buf = vec![0u8; total];
    buf[0..4].copy_from_slice(&signature.to_le_bytes());
    buf[4..8].copy_from_slice(&version.to_le_bytes());
    buf[8..12].copy_from_slice(&revision.to_le_bytes());
    buf[12..20].copy_from_slice(&poll_time.to_le_bytes());
    buf[20..24].copy_from_slice(&(sensor_offset as u32).to_le_bytes());
    buf[24..28].copy_from_slice(&(s_stride as u32).to_le_bytes());
    buf[28..32].copy_from_slice(&(sensors.len() as u32).to_le_bytes());
    buf[32..36].copy_from_slice(&(reading_offset as u32).to_le_bytes());
    buf[36..40].copy_from_slice(&(r_stride as u32).to_le_bytes());
    buf[40..44].copy_from_slice(&(readings.len() as u32).to_le_bytes());

    for (i, sname) in sensors.iter().enumerate() {
        let base = sensor_offset + i * s_stride;
        buf[base..base + 4].copy_from_slice(&(0xF000_0000u32 + i as u32).to_le_bytes());
        buf[base + 4..base + 8].copy_from_slice(&0u32.to_le_bytes());
        let sb = sname.as_bytes();
        let len = sb.len().min(127);
        buf[base + 8..base + 8 + len].copy_from_slice(&sb[..len]);
        buf[base + 136..base + 136 + len].copy_from_slice(&sb[..len]);
    }

    for (i, r) in readings.iter().enumerate() {
        let base = reading_offset + i * r_stride;
        buf[base..base + 4].copy_from_slice(&r.reading_type.to_le_bytes());
        buf[base + 4..base + 8].copy_from_slice(&r.sensor_index.to_le_bytes());
        buf[base + 8..base + 12].copy_from_slice(&r.reading_id.to_le_bytes());
        let lo = r.label_orig.as_bytes();
        let l1 = lo.len().min(127);
        buf[base + 12..base + 12 + l1].copy_from_slice(&lo[..l1]);
        let lu = r.label_user.as_bytes();
        let l2 = lu.len().min(127);
        buf[base + 140..base + 140 + l2].copy_from_slice(&lu[..l2]);
        let ul = r.unit_bytes.len().min(15);
        buf[base + 268..base + 268 + ul].copy_from_slice(&r.unit_bytes[..ul]);
        buf[base + 284..base + 292].copy_from_slice(&r.value.to_le_bytes());
        buf[base + 292..base + 300].copy_from_slice(&r.value.to_le_bytes());
        buf[base + 300..base + 308].copy_from_slice(&r.value.to_le_bytes());
        buf[base + 308..base + 316].copy_from_slice(&r.value.to_le_bytes());
    }

    buf
}
