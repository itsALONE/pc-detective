//! Native Rust Intel CPU Package DTS temperature sensor provider using signed PawnIO (`IntelMSR.bin`).
//!
//! Safety & legal design principles:
//! - NEVER bundles, drops, downloads, installs, or silently loads any kernel driver.
//! - NEVER uses vulnerable or Microsoft-blocklisted drivers (`WinRing0`, `RTCore64`, etc.).
//! - Dynamically loads an already-installed signed `PawnIOLib.dll` at runtime (`LoadLibraryW`),
//!   avoiding static GPL linkage into `pc-detective-x.exe`.
//! - Reads ONLY Intel architectural thermal MSRs (`0x1A2` `MSR_TEMPERATURE_TARGET` and
//!   `0x1B1` `IA32_PACKAGE_THERM_STATUS`, with `0x19C` fallback) via signed `IntelMSR.bin`
//!   (`ioctl_read_msr`) — strictly read-only, never writes MSRs.
//! - Completely disabled in Safe Mode; honestly reports `KernelDriverRequired` or
//!   `AdminPrivilegeRequired` instead of fabricating values or falling back to static ACPI zones.

use crate::windows::{is_process_elevated, SensorAvailability, SourcedMetric};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Intel architectural `MSR_TEMPERATURE_TARGET` (`TjMax` in bits 23:16, TCC offset in bits 29:24).
pub const MSR_TEMPERATURE_TARGET: u32 = 0x0000_01A2;
/// Intel architectural `IA32_PACKAGE_THERM_STATUS` (Digital Readout delta in bits 22:16).
/// Note: Per Intel SDM Vol. 4, bit 31 is reserved (reads 0) on `0x1B1`; availability is advertised by `CPUID.06H:EAX[bit 6]`.
pub const MSR_IA32_PACKAGE_THERM_STATUS: u32 = 0x0000_01B1;
/// Intel architectural per-core `IA32_THERM_STATUS` (bit 31 = Reading Valid, bits 22:16 = Digital Readout delta).
pub const MSR_IA32_THERM_STATUS: u32 = 0x0000_019C;

/// Strict read-only thermal MSR allowlist enforced by PC DETECTIVE X before every driver IOCTL.
/// Any MSR outside this 3-element thermal read set is rejected in user mode and never sent to PawnIO.
pub const ALLOWED_READONLY_THERMAL_MSRS: [u32; 3] = [
    MSR_TEMPERATURE_TARGET,
    MSR_IA32_PACKAGE_THERM_STATUS,
    MSR_IA32_THERM_STATUS,
];

/// Returns `true` ONLY for the 3 Intel architectural thermal MSRs needed to read CPU temperature.
pub const fn is_allowed_readonly_thermal_msr(msr: u32) -> bool {
    matches!(
        msr,
        MSR_TEMPERATURE_TARGET | MSR_IA32_PACKAGE_THERM_STATUS | MSR_IA32_THERM_STATUS
    )
}

/// Hardcoded PawnIO read-only IOCTL export name. Only read operations exist in this module;
/// write IOCTLs are intentionally never referenced, exposed, or callable from PC DETECTIVE X.
const PAWNIO_READ_MSR_IOCTL: &[u8] = b"ioctl_read_msr\0";

/// Verified official `namazso/PawnIO.Setup` release version and SHA-256 (verified 2026-11-21).
pub const OFFICIAL_PAWNIO_SETUP_VERSION: &str = "2.2.0";
pub const OFFICIAL_PAWNIO_SETUP_SHA256: &str =
    "1F519A22E47187F70A1379A48CA604981C4FCF694F4E65B734AAA74A9FBA3032";

/// Verified official `PawnIO v2.2.0` AMD64 user-mode `PawnIOLib.dll` SHA-256 (from signed v2.2.0 CAB).
pub const OFFICIAL_PAWNIO_LIB_DLL_SHA256: &str =
    "D71F62627D66983BB9F5B1C269F27BCD8C1B8A46E794377A6330F84C198F4443";

/// Verified official `PawnIO v2.2.0` AMD64 restricted WHQL-signed `PawnIO.sys` SHA-256.
pub const OFFICIAL_PAWNIO_SYS_AMD64_RESTRICTED_SHA256: &str =
    "FCA6E7D58B0CF38DBB913A2B9E532F48629145D395F454B16A9F58E97B8D3940";

/// Verified official `namazso/PawnIO.Modules` `IntelMSR.bin` version and SHA-256 (verified 2026-11-21).
pub const OFFICIAL_INTEL_MSR_BIN_VERSION: &str = "0.2.12";
pub const OFFICIAL_INTEL_MSR_BIN_SHA256: &str =
    "30A5A302283DE1E080DFEE99E686ECA91D7E53E911095CB91A320FB961F1CE12";

/// Returns the strictly trusted Administrator-only path for official `PawnIOLib.dll`
/// (`%ProgramFiles%\PawnIO\PawnIOLib.dll`), preventing DLL hijacking from user-writable folders.
pub fn trusted_official_pawnio_dll_path() -> PathBuf {
    let program_files = std::env::var_os("ProgramFiles")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
    program_files.join("PawnIO").join("PawnIOLib.dll")
}

/// Validates that a resolved `PawnIO.sys` path sits inside the official Windows DriverStore
/// (`%SystemRoot%\System32\DriverStore\FileRepository\pawnio.inf_amd64_*\PawnIO.sys`)
/// or `%SystemRoot%\System32\drivers\PawnIO.sys`.
pub fn is_trusted_pawnio_sys_path(path: &Path, system_root: &Path) -> bool {
    let norm = path
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    let root = system_root
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    let legacy = format!(r"{root}\system32\drivers\pawnio.sys");
    if norm == legacy {
        return true;
    }
    let ds_prefix = format!(r"{root}\system32\driverstore\filerepository\pawnio.inf_amd64_");
    if let Some(rest) = norm.strip_prefix(&ds_prefix) {
        if let Some(hash_part) = rest.strip_suffix(r"\pawnio.sys") {
            return !hash_part.is_empty() && hash_part.bytes().all(|b| b.is_ascii_hexdigit());
        }
    }
    false
}

/// Formats a packed PawnIOLib version (`(major << 16) | (minor << 8) | patch`) as `major.minor.patch`.
pub fn format_pawnio_version(packed: u32) -> String {
    format!(
        "{}.{}.{}",
        (packed >> 16) & 0xFF,
        (packed >> 8) & 0xFF,
        packed & 0xFF
    )
}

/// Zero-dependency pure-Rust FIPS 180-4 SHA-256 (uppercase hex) for pinning `IntelMSR.bin` integrity.
pub fn compute_sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let off = i * 4;
            *word =
                u32::from_be_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write as _;
        let _ = write!(out, "{word:08X}");
    }
    out
}

/// Verifies a file's SHA-256 matches `expected_hex` (case-insensitive) and returns the computed hex.
pub fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<String, NativeCpuSensorError> {
    let bytes = std::fs::read(path).map_err(|e| {
        NativeCpuSensorError::ModuleLoadFailed(format!(
            "Failed to read '{}' for SHA-256 verification: {e}",
            path.display()
        ))
    })?;
    let actual = compute_sha256_hex(&bytes);
    if !actual.eq_ignore_ascii_case(expected_hex.trim()) {
        return Err(NativeCpuSensorError::ModuleHashMismatch {
            expected: expected_hex.to_ascii_uppercase(),
            actual,
        });
    }
    Ok(actual)
}

/// Read-only guard checking whether any known anti-cheat or game process is currently running.
/// On Windows uses zero-allocation `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)` (~0.1 ms, zero
/// `sysinfo::System` heap churn, zero handle opens on game processes) to avoid any game interference.
pub fn detect_running_games_or_anticheat() -> Vec<String> {
    const BLOCKED_SUBSTRINGS: &[&str] = &[
        "vgc.exe",
        "vgtray.exe",
        "faceitclient",
        "faceitservice",
        "faceit.exe",
        "easyanticheat",
        "beservice",
        "bedaisy",
        "battleye",
        "esportal",
        "eseaclient",
        "ricochet",
        "vanguard",
        "eaanticheat",
        "rob run",
        "robrun",
        "rob_run",
        "rob-run",
        "tslgame",
        "faceit",
        "hoyokprotect",
        "xhunter1",
        "cs2.exe",
        "valorant",
        "overwatch.exe",
        "cod.exe",
        "r5apex.exe",
        "fortnite",
        "pubg",
        "eldenring.exe",
        "cyberpunk2077.exe",
    ];

    let mut found = Vec::new();

    #[cfg(target_os = "windows")]
    {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        };

        if let Ok(snap) = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) } {
            let mut entry = PROCESSENTRY32W {
                dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            let mut row = unsafe { Process32FirstW(snap, &mut entry) };
            while row.is_ok() {
                let nul_len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..nul_len]);
                let lower = name.to_ascii_lowercase();
                if BLOCKED_SUBSTRINGS
                    .iter()
                    .any(|needle| lower.contains(needle))
                {
                    found.push(format!("{name} (PID {})", entry.th32ProcessID));
                }
                row = unsafe { Process32NextW(snap, &mut entry) };
            }
            if row
                .err()
                .is_none_or(|e| e.code() != windows::core::HRESULT::from_win32(18))
            {
                found.push("Process inventory incomplete".into());
            }
            unsafe {
                let _ = CloseHandle(snap);
            }
        } else {
            found.push("Process inventory unavailable".into());
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};
        let mut sys = System::new();
        sys.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::new());
        for (pid, proc_info) in sys.processes() {
            let name = proc_info.name().to_string_lossy().to_string();
            let lower = name.to_ascii_lowercase();
            if BLOCKED_SUBSTRINGS
                .iter()
                .any(|needle| lower.contains(needle))
            {
                found.push(format!("{name} (PID {})", pid.as_u32()));
            }
        }
    }

    found.sort();
    found
}

/// Plausible Intel TjMax range in °C (`70°C..=125°C`).
pub const INTEL_TJMAX_MIN_C: i32 = 70;
pub const INTEL_TJMAX_MAX_C: i32 = 125;

/// Plausible real CPU package temperature range in °C (`5°C..=125°C`).
pub const NATIVE_CPU_TEMP_MIN_C: f32 = 5.0;
pub const NATIVE_CPU_TEMP_MAX_C: f32 = 125.0;

/// Ring-3 CPUID thermal capability summary (requires zero driver or elevation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CpuThermalCapabilities {
    pub vendor_id: String,
    pub is_intel: bool,
    /// `CPUID.06H:EAX[bit 0]` — Digital Temperature Sensor supported.
    pub supports_core_dts: bool,
    /// `CPUID.06H:EAX[bit 6]` — Package Thermal Management (`MSR 0x1B1`) supported.
    pub supports_package_dts: bool,
    /// `CPUID.01H:ECX[bit 8]` — Thermal Monitor 2 supported.
    pub supports_tm2: bool,
}

/// Queries x86_64 CPUID leaves `0x00`, `0x01`, and `0x06` safely in user mode (Ring 3).
pub fn detect_cpu_thermal_capabilities() -> CpuThermalCapabilities {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        #[cfg(target_arch = "x86")]
        use std::arch::x86::__cpuid;
        #[cfg(target_arch = "x86_64")]
        use std::arch::x86_64::__cpuid;

        let leaf0 = __cpuid(0);
        let max_leaf = leaf0.eax;
        let mut vendor_bytes = [0u8; 12];
        vendor_bytes[0..4].copy_from_slice(&leaf0.ebx.to_le_bytes());
        vendor_bytes[4..8].copy_from_slice(&leaf0.edx.to_le_bytes());
        vendor_bytes[8..12].copy_from_slice(&leaf0.ecx.to_le_bytes());
        let vendor_id = String::from_utf8_lossy(&vendor_bytes).to_string();
        let is_intel = vendor_id == "GenuineIntel";

        let supports_tm2 = if max_leaf >= 1 {
            let leaf1 = __cpuid(1);
            (leaf1.ecx & (1 << 8)) != 0
        } else {
            false
        };

        let (supports_core_dts, supports_package_dts) = if max_leaf >= 6 {
            let leaf6 = __cpuid(6);
            ((leaf6.eax & (1 << 0)) != 0, (leaf6.eax & (1 << 6)) != 0)
        } else {
            (false, false)
        };

        CpuThermalCapabilities {
            vendor_id,
            is_intel,
            supports_core_dts,
            supports_package_dts,
            supports_tm2,
        }
    }

    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        CpuThermalCapabilities::default()
    }
}

/// Decoded Intel Digital Thermal Sensor (DTS) reading.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IntelDtsSample {
    pub temp_c: f32,
    pub tj_max_c: i32,
    pub tcc_offset_c: i32,
    pub digital_readout_delta_c: i32,
    pub thermal_throttle_active: bool,
    pub prochot_active: bool,
    pub msr_source: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NativeCpuSensorError {
    DisabledBySafeMode,
    DisabledByUser,
    UnsupportedCpu(String),
    DriverNotInstalled,
    LibraryNotFound,
    ModuleNotFound,
    AdminPrivilegeRequired,
    DriverOpenFailed(String),
    ModuleLoadFailed(String),
    ModuleHashMismatch { expected: String, actual: String },
    MsrNotAllowed(u32),
    MsrReadFailed { msr: u32, detail: String },
    InvalidReading(String),
}

/// Decodes Intel `MSR_TEMPERATURE_TARGET` (`0x1A2`) -> `(tj_max_c, tcc_offset_c)`.
pub fn decode_intel_tjmax_from_msr_1a2(msr_1a2: u64) -> Result<(i32, i32), NativeCpuSensorError> {
    let tj_max_c = ((msr_1a2 >> 16) & 0xFF) as i32;
    let tcc_offset_c = ((msr_1a2 >> 24) & 0x3F) as i32;
    if !(INTEL_TJMAX_MIN_C..=INTEL_TJMAX_MAX_C).contains(&tj_max_c) {
        return Err(NativeCpuSensorError::InvalidReading(format!(
            "MSR 0x1A2 returned implausible TjMax={tj_max_c}°C (raw=0x{msr_1a2:016X})"
        )));
    }
    Ok((tj_max_c, tcc_offset_c))
}

/// Decodes Intel `IA32_PACKAGE_THERM_STATUS` (`0x1B1`) against `MSR_TEMPERATURE_TARGET` (`0x1A2`).
///
/// Intel SDM Vol. 4:
/// - `0x1A2` bits `[23:16]` = `TjMax` (°C)
/// - `0x1B1` bits `[22:16]` = Digital Readout (7-bit delta below `TjMax`)
/// - `0x1B1` bit `0` = Package Thermal Status (throttling)
/// - `0x1B1` bit `2` = Package PROCHOT# / FORCEPR# event
/// - `0x1B1` bit `31` is reserved (reads `0` on Intel CPUs including Raptor Lake); do not gate on bit 31.
pub fn decode_intel_package_dts(
    msr_1a2: u64,
    msr_1b1: u64,
) -> Result<IntelDtsSample, NativeCpuSensorError> {
    let (tj_max_c, tcc_offset_c) = decode_intel_tjmax_from_msr_1a2(msr_1a2)?;
    let delta_c = ((msr_1b1 >> 16) & 0x7F) as i32;
    let temp_c = (tj_max_c - delta_c) as f32;

    if !(NATIVE_CPU_TEMP_MIN_C..=NATIVE_CPU_TEMP_MAX_C).contains(&temp_c) {
        return Err(NativeCpuSensorError::InvalidReading(format!(
            "MSR 0x1B1 decoded out-of-range package temp {temp_c:.1}°C (TjMax={tj_max_c}, delta={delta_c}, raw=0x{msr_1b1:016X})"
        )));
    }

    Ok(IntelDtsSample {
        temp_c,
        tj_max_c,
        tcc_offset_c,
        digital_readout_delta_c: delta_c,
        thermal_throttle_active: (msr_1b1 & 0x1) != 0,
        prochot_active: (msr_1b1 & 0x4) != 0,
        msr_source: MSR_IA32_PACKAGE_THERM_STATUS,
    })
}

/// Decodes Intel per-core `IA32_THERM_STATUS` (`0x19C`) fallback when `CPUID.06H:EAX[bit 6]` is absent.
/// Unlike `0x1B1`, per-core `0x19C` defines bit `31` as `Reading Valid` and requires it to be `1`.
pub fn decode_intel_core_dts(
    msr_1a2: u64,
    msr_19c: u64,
) -> Result<IntelDtsSample, NativeCpuSensorError> {
    let reading_valid = (msr_19c & (1u64 << 31)) != 0;
    if !reading_valid {
        return Err(NativeCpuSensorError::InvalidReading(format!(
            "MSR 0x19C Reading Valid bit (31) is 0 (raw=0x{msr_19c:016X})"
        )));
    }
    let (tj_max_c, tcc_offset_c) = decode_intel_tjmax_from_msr_1a2(msr_1a2)?;
    let delta_c = ((msr_19c >> 16) & 0x7F) as i32;
    let temp_c = (tj_max_c - delta_c) as f32;

    if !(NATIVE_CPU_TEMP_MIN_C..=NATIVE_CPU_TEMP_MAX_C).contains(&temp_c) {
        return Err(NativeCpuSensorError::InvalidReading(format!(
            "MSR 0x19C decoded out-of-range core temp {temp_c:.1}°C (TjMax={tj_max_c}, delta={delta_c})"
        )));
    }

    Ok(IntelDtsSample {
        temp_c,
        tj_max_c,
        tcc_offset_c,
        digital_readout_delta_c: delta_c,
        thermal_throttle_active: (msr_19c & 0x1) != 0,
        prochot_active: (msr_19c & 0x4) != 0,
        msr_source: MSR_IA32_THERM_STATUS,
    })
}

/// Read-only inventory of PawnIO installation state on the local Windows host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PawnIoEnvironmentInfo {
    pub driver_sys_path: Option<PathBuf>,
    pub library_dll_path: Option<PathBuf>,
    pub intel_msr_module_path: Option<PathBuf>,
    pub process_is_elevated: bool,
    #[serde(default)]
    pub service_running: bool,
    #[serde(default)]
    pub has_residual_stopped_driver: bool,
}

impl PawnIoEnvironmentInfo {
    /// Returns `true` only when `PawnIO.sys` exists AND the `PawnIO` kernel service is actively running
    /// (preventing a stopped residual DriverStore entry after partial uninstall from appearing active).
    pub fn is_driver_present(&self) -> bool {
        self.driver_sys_path.is_some() && self.service_running
    }
}

/// Read-only Win32 SCM query checking whether the `PawnIO` kernel service is currently `SERVICE_RUNNING`.
/// Works cleanly as a standard user with zero modifications.
#[cfg(target_os = "windows")]
pub fn is_pawnio_service_running() -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx,
        SC_MANAGER_ENUMERATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS,
        SERVICE_RUNNING, SERVICE_STATUS_PROCESS,
    };

    let Ok(scm) = (unsafe { OpenSCManagerW(None, None, SC_MANAGER_ENUMERATE_SERVICE) }) else {
        return false;
    };
    let name: Vec<u16> = "PawnIO\0".encode_utf16().collect();
    let Ok(svc) = (unsafe { OpenServiceW(scm, PCWSTR(name.as_ptr()), SERVICE_QUERY_STATUS) })
    else {
        unsafe {
            let _ = CloseServiceHandle(scm);
        }
        return false;
    };
    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0u32;
    let buf = unsafe {
        std::slice::from_raw_parts_mut(
            (&mut status as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
        )
    };
    let ok = unsafe {
        QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, Some(buf), &mut needed).is_ok()
    };
    unsafe {
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
    }
    ok && status.dwCurrentState == SERVICE_RUNNING
}

#[cfg(not(target_os = "windows"))]
pub fn is_pawnio_service_running() -> bool {
    false
}

/// Strictly read-only detection of already-installed signed PawnIO components.
/// Never installs, downloads, writes, or elevates anything.
pub fn detect_pawnio_environment() -> PawnIoEnvironmentInfo {
    let process_is_elevated = is_process_elevated();
    #[cfg(target_os = "windows")]
    {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf));
        let program_files = std::env::var_os("ProgramFiles")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
        let system_root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));

        let pawnio_dir =
            query_pawnio_install_location().unwrap_or_else(|| program_files.join("PawnIO"));

        let legacy_sys = system_root
            .join("System32")
            .join("drivers")
            .join("PawnIO.sys");
        let driver_sys_path = query_pawnio_driver_sys_path(&system_root)
            .or_else(|| legacy_sys.is_file().then_some(legacy_sys));
        let service_running = is_pawnio_service_running();

        let mut dll_candidates = Vec::new();
        if let Ok(env_dll) = std::env::var("PCDX_PAWNIO_LIB_PATH") {
            let trimmed = env_dll.trim();
            if !trimmed.is_empty() {
                dll_candidates.push(PathBuf::from(trimmed));
            }
        }
        dll_candidates.push(pawnio_dir.join("PawnIOLib.dll"));
        if let Some(ref dir) = exe_dir {
            dll_candidates.push(dir.join("tools").join("PawnIO").join("PawnIOLib.dll"));
            dll_candidates.push(dir.join("PawnIOLib.dll"));
        }
        let library_dll_path = dll_candidates.into_iter().find(|p| p.is_file());
        let has_residual_stopped_driver =
            driver_sys_path.is_some() && (!service_running || library_dll_path.is_none());

        let mut mod_candidates = Vec::new();
        if let Ok(env_mod) = std::env::var("PCDX_PAWNIO_INTELMSR_PATH") {
            let trimmed = env_mod.trim();
            if !trimmed.is_empty() {
                mod_candidates.push(PathBuf::from(trimmed));
            }
        }
        if let Some(ref dir) = exe_dir {
            mod_candidates.push(
                dir.join("tools")
                    .join("PawnIO")
                    .join("modules")
                    .join("IntelMSR.bin"),
            );
            mod_candidates.push(dir.join("tools").join("PawnIO").join("IntelMSR.bin"));
        }
        mod_candidates.push(pawnio_dir.join("modules").join("IntelMSR.bin"));
        mod_candidates.push(pawnio_dir.join("IntelMSR.bin"));
        let intel_msr_module_path = mod_candidates.into_iter().find(|p| p.is_file());

        PawnIoEnvironmentInfo {
            driver_sys_path,
            library_dll_path,
            intel_msr_module_path,
            process_is_elevated,
            service_running,
            has_residual_stopped_driver,
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        PawnIoEnvironmentInfo {
            process_is_elevated,
            ..Default::default()
        }
    }
}

/// Resolves a Windows kernel service `ImagePath` registry value (e.g., `\SystemRoot\System32\DriverStore\...`
/// used by `DIRID 13` INF drivers such as official PawnIO v2.2.0, or legacy `System32\drivers\...`) to a concrete path.
pub fn resolve_windows_driver_image_path(raw: &str, system_root: &Path) -> Option<PathBuf> {
    let trimmed = raw.trim().trim_matches('\0').trim().trim_matches('"');
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(rest) = lower
        .strip_prefix(r"\systemroot\")
        .map(|r| &trimmed[trimmed.len() - r.len()..])
    {
        return Some(system_root.join(rest));
    }
    if let Some(rest) = lower
        .strip_prefix(r"%systemroot%\")
        .map(|r| &trimmed[trimmed.len() - r.len()..])
    {
        return Some(system_root.join(rest));
    }
    if let Some(rest) = trimmed.strip_prefix(r"\??\") {
        return Some(PathBuf::from(rest));
    }
    if lower.starts_with(r"system32\") {
        return Some(system_root.join(trimmed));
    }
    Some(PathBuf::from(trimmed))
}

#[cfg(target_os = "windows")]
fn query_pawnio_driver_sys_path(system_root: &Path) -> Option<PathBuf> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
        REG_VALUE_TYPE,
    };

    let wide_subkey: Vec<u16> = r"SYSTEM\CurrentControlSet\Services\PawnIO"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut hkey = HKEY::default();
    let opened = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(wide_subkey.as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        )
        .is_ok()
    };
    if !opened {
        return None;
    }

    let val_name: Vec<u16> = "ImagePath\0".encode_utf16().collect();
    let mut buf = vec![0u16; 1024];
    let mut buf_bytes = (buf.len() * 2) as u32;
    let mut kind = REG_VALUE_TYPE::default();
    let ok = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(val_name.as_ptr()),
            None,
            Some(&mut kind),
            Some(buf.as_mut_ptr() as *mut u8),
            Some(&mut buf_bytes),
        )
        .is_ok()
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if ok && buf_bytes >= 2 {
        let len = (buf_bytes as usize / 2).saturating_sub(1);
        let raw = String::from_utf16_lossy(&buf[..len]);
        if let Some(resolved) = resolve_windows_driver_image_path(&raw, system_root) {
            if resolved.is_file() {
                return Some(resolved);
            }
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn query_pawnio_install_location() -> Option<PathBuf> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
        REG_VALUE_TYPE,
    };

    let subkeys = [
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PawnIO",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\PawnIO",
    ];
    for key_path in subkeys {
        let wide_subkey: Vec<u16> = key_path.encode_utf16().chain(std::iter::once(0)).collect();
        let mut hkey = HKEY::default();
        let opened = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(wide_subkey.as_ptr()),
                0,
                KEY_READ,
                &mut hkey,
            )
            .is_ok()
        };
        if !opened {
            continue;
        }
        let val_name: Vec<u16> = "InstallLocation\0".encode_utf16().collect();
        let mut buf = vec![0u16; 512];
        let mut buf_bytes = (buf.len() * 2) as u32;
        let mut kind = REG_VALUE_TYPE::default();
        let ok = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(val_name.as_ptr()),
                None,
                Some(&mut kind),
                Some(buf.as_mut_ptr() as *mut u8),
                Some(&mut buf_bytes),
            )
            .is_ok()
        };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        if ok && buf_bytes >= 2 {
            let len = (buf_bytes as usize / 2).saturating_sub(1);
            let s = String::from_utf16_lossy(&buf[..len])
                .trim_matches('\0')
                .trim()
                .to_string();
            if !s.is_empty() {
                let p = PathBuf::from(s);
                if p.is_dir() {
                    return Some(p);
                }
            }
        }
    }
    None
}

/// Abstract read-only MSR reader interface so Intel DTS decoding & provider arbitration can be
/// exhaustively unit-tested without touching Ring 0.
pub trait MsrReader: Send {
    fn read_msr(&mut self, msr: u32) -> Result<u64, NativeCpuSensorError>;
    fn backend_label(&self) -> &'static str;
}

/// Dynamic runtime client for signed `PawnIOLib.dll` + signed `IntelMSR.bin` module.
/// Uses `LoadLibraryW` / `GetProcAddress` exclusively (zero static GPL linkage).
#[cfg(target_os = "windows")]
pub struct PawnIoIntelMsrClient {
    module_handle: windows::Win32::Foundation::HMODULE,
    driver_handle: *mut std::ffi::c_void,
    fn_execute: PawnIoExecuteFn,
    fn_close: PawnIoCloseFn,
    library_version: u32,
}

#[cfg(target_os = "windows")]
unsafe impl Send for PawnIoIntelMsrClient {}

#[cfg(target_os = "windows")]
type PawnIoVersionFn = unsafe extern "system" fn(version: *mut u32) -> i32;
#[cfg(target_os = "windows")]
type PawnIoOpenFn = unsafe extern "system" fn(handle: *mut *mut std::ffi::c_void) -> i32;
#[cfg(target_os = "windows")]
type PawnIoLoadFn =
    unsafe extern "system" fn(handle: *mut std::ffi::c_void, blob: *const u8, size: usize) -> i32;
#[cfg(target_os = "windows")]
type PawnIoExecuteFn = unsafe extern "system" fn(
    handle: *mut std::ffi::c_void,
    name: *const i8,
    input: *const u64,
    in_size: usize,
    output: *mut u64,
    out_size: usize,
    return_size: *mut usize,
) -> i32;
#[cfg(target_os = "windows")]
type PawnIoCloseFn = unsafe extern "system" fn(handle: *mut std::ffi::c_void) -> i32;

#[cfg(target_os = "windows")]
const HRESULT_E_ACCESSDENIED: i32 = 0x8007_0005u32 as i32;
#[cfg(target_os = "windows")]
const HRESULT_ERROR_FILE_NOT_FOUND: i32 = 0x8007_0002u32 as i32;

#[cfg(target_os = "windows")]
impl PawnIoIntelMsrClient {
    /// Opens an already-installed signed PawnIO driver via `PawnIOLib.dll` and loads `IntelMSR.bin`
    /// using a single in-memory read so the exact bytes passed to `pawnio_load` match
    /// `expected_module_sha256` with zero TOCTOU race. Never installs, extracts, or starts a driver,
    /// and exposes zero MSR-write methods.
    pub fn open_verified(
        dll_path: &Path,
        intel_msr_bin_path: &Path,
        expected_module_sha256: Option<&str>,
    ) -> Result<Self, NativeCpuSensorError> {
        let module_bytes = std::fs::read(intel_msr_bin_path).map_err(|e| {
            NativeCpuSensorError::ModuleLoadFailed(format!(
                "Failed to read IntelMSR module '{}': {e}",
                intel_msr_bin_path.display()
            ))
        })?;
        if module_bytes.is_empty() || module_bytes.len() > 2 * 1024 * 1024 {
            return Err(NativeCpuSensorError::ModuleLoadFailed(format!(
                "Unexpected IntelMSR.bin size ({} bytes)",
                module_bytes.len()
            )));
        }
        if let Some(expected) = expected_module_sha256 {
            let actual = compute_sha256_hex(&module_bytes);
            if !actual.eq_ignore_ascii_case(expected.trim()) {
                return Err(NativeCpuSensorError::ModuleHashMismatch {
                    expected: expected.to_ascii_uppercase(),
                    actual,
                });
            }
        }
        Self::open_with_module_bytes(dll_path, &module_bytes)
    }

    /// Internal opener invoked strictly through `open_verified`.
    /// Uses `LoadLibraryExW` with restricted DLL search paths and loads only the exact verified bytes.
    fn open_with_module_bytes(
        dll_path: &Path,
        module_bytes: &[u8],
    ) -> Result<Self, NativeCpuSensorError> {
        use std::ffi::CStr;
        use windows::core::{PCSTR, PCWSTR};
        use windows::Win32::Foundation::{FreeLibrary, HANDLE};
        use windows::Win32::System::LibraryLoader::{
            GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        };

        let wide_dll: Vec<u16> = dll_path
            .as_os_str()
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let hmod = unsafe {
            LoadLibraryExW(
                PCWSTR(wide_dll.as_ptr()),
                HANDLE::default(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        }
        .map_err(|e| {
            NativeCpuSensorError::DriverOpenFailed(format!(
                "LoadLibraryExW('{}') failed: {e}",
                dll_path.display()
            ))
        })?;

        unsafe fn load_sym<T>(
            hmod: windows::Win32::Foundation::HMODULE,
            name: &'static [u8],
        ) -> Result<T, NativeCpuSensorError> {
            let cstr = CStr::from_bytes_with_nul(name).map_err(|_| {
                NativeCpuSensorError::DriverOpenFailed("Invalid symbol name".into())
            })?;
            let proc =
                GetProcAddress(hmod, PCSTR(cstr.as_ptr() as *const u8)).ok_or_else(|| {
                    NativeCpuSensorError::DriverOpenFailed(format!(
                        "Missing export '{}' in PawnIOLib.dll",
                        cstr.to_string_lossy()
                    ))
                })?;
            Ok(std::mem::transmute_copy(&proc))
        }

        let resolved: Result<
            (
                PawnIoVersionFn,
                PawnIoOpenFn,
                PawnIoLoadFn,
                PawnIoExecuteFn,
                PawnIoCloseFn,
            ),
            NativeCpuSensorError,
        > = unsafe {
            Ok((
                load_sym(hmod, b"pawnio_version\0")?,
                load_sym(hmod, b"pawnio_open\0")?,
                load_sym(hmod, b"pawnio_load\0")?,
                load_sym(hmod, b"pawnio_execute\0")?,
                load_sym(hmod, b"pawnio_close\0")?,
            ))
        };

        let (fn_version, fn_open, fn_load, fn_execute, fn_close) = match resolved {
            Ok(fns) => fns,
            Err(e) => {
                unsafe {
                    let _ = FreeLibrary(hmod);
                }
                return Err(e);
            }
        };

        let mut library_version: u32 = 0;
        let _ = unsafe { fn_version(&mut library_version) };

        let mut driver_handle: *mut std::ffi::c_void = std::ptr::null_mut();
        let hr_open = unsafe { fn_open(&mut driver_handle) };
        if hr_open < 0 || driver_handle.is_null() {
            unsafe {
                let _ = FreeLibrary(hmod);
            }
            if hr_open == HRESULT_E_ACCESSDENIED {
                return Err(NativeCpuSensorError::AdminPrivilegeRequired);
            }
            if hr_open == HRESULT_ERROR_FILE_NOT_FOUND {
                return Err(NativeCpuSensorError::DriverNotInstalled);
            }
            return Err(NativeCpuSensorError::DriverOpenFailed(format!(
                "pawnio_open returned HRESULT 0x{:08X}",
                hr_open as u32
            )));
        }

        let hr_load = unsafe { fn_load(driver_handle, module_bytes.as_ptr(), module_bytes.len()) };
        if hr_load < 0 {
            unsafe {
                let _ = fn_close(driver_handle);
                let _ = FreeLibrary(hmod);
            }
            return Err(NativeCpuSensorError::ModuleLoadFailed(format!(
                "pawnio_load(IntelMSR.bin) returned HRESULT 0x{:08X}",
                hr_load as u32
            )));
        }

        Ok(Self {
            module_handle: hmod,
            driver_handle,
            fn_execute,
            fn_close,
            library_version,
        })
    }

    pub fn library_version(&self) -> u32 {
        self.library_version
    }
}

#[cfg(target_os = "windows")]
impl MsrReader for PawnIoIntelMsrClient {
    fn read_msr(&mut self, msr: u32) -> Result<u64, NativeCpuSensorError> {
        if !is_allowed_readonly_thermal_msr(msr) {
            return Err(NativeCpuSensorError::MsrNotAllowed(msr));
        }
        let input = [u64::from(msr)];
        let mut output = [0u64; 1];
        let mut return_size: usize = 0;
        let hr = unsafe {
            (self.fn_execute)(
                self.driver_handle,
                PAWNIO_READ_MSR_IOCTL.as_ptr() as *const i8,
                input.as_ptr(),
                input.len(),
                output.as_mut_ptr(),
                output.len(),
                &mut return_size,
            )
        };
        if hr < 0 {
            if hr == HRESULT_E_ACCESSDENIED {
                return Err(NativeCpuSensorError::AdminPrivilegeRequired);
            }
            return Err(NativeCpuSensorError::MsrReadFailed {
                msr,
                detail: format!("pawnio_execute(ioctl_read_msr) HRESULT=0x{:08X}", hr as u32),
            });
        }
        if return_size < 1 {
            return Err(NativeCpuSensorError::MsrReadFailed {
                msr,
                detail: format!("Expected >=1 output qword, got {return_size}"),
            });
        }
        Ok(output[0])
    }

    fn backend_label(&self) -> &'static str {
        "Native Intel DTS (PawnIO IntelMSR)"
    }
}

#[cfg(target_os = "windows")]
impl Drop for PawnIoIntelMsrClient {
    fn drop(&mut self) {
        use windows::Win32::Foundation::FreeLibrary;
        unsafe {
            if !self.driver_handle.is_null() {
                let _ = (self.fn_close)(self.driver_handle);
                self.driver_handle = std::ptr::null_mut();
            }
            if !self.module_handle.is_invalid() {
                let _ = FreeLibrary(self.module_handle);
            }
        }
    }
}

/// High-level state of the native Rust Intel DTS sensor provider (for Settings & Diagnostics UI).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum NativeCpuSensorState {
    Connected,
    HelperStarting,
    PausedForGameOrAntiCheat,
    DisabledBySafeMode,
    DisabledByUser,
    UnsupportedCpu,
    #[default]
    DriverNotInstalled,
    ModuleMissing,
    AdminPrivilegeRequired,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NativeCpuSensorStatusSnapshot {
    pub state: NativeCpuSensorState,
    pub cpu_caps: CpuThermalCapabilities,
    pub env: PawnIoEnvironmentInfo,
    pub sample: Option<IntelDtsSample>,
    pub detail: String,
    pub pawnio_version: Option<u32>,
    #[serde(default)]
    pub helper_active: bool,
    #[serde(default)]
    pub helper_exe_available: bool,
    #[serde(default)]
    pub broker_installed: bool,
    #[serde(default)]
    pub broker_active: bool,
    #[serde(default)]
    pub last_read_latency_us: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct NativeCpuPollResult {
    pub metric: SourcedMetric<f32>,
    pub status: NativeCpuSensorStatusSnapshot,
}

/// Reads real Intel CPU Package DTS temperature from any `MsrReader` (production PawnIO or test mock).
pub fn read_intel_package_temp_via_reader<R: MsrReader>(
    reader: &mut R,
    caps: &CpuThermalCapabilities,
    cached_msr_1a2: &mut Option<u64>,
) -> Result<IntelDtsSample, NativeCpuSensorError> {
    if !caps.is_intel {
        return Err(NativeCpuSensorError::UnsupportedCpu(format!(
            "CPU vendor '{}' is not Intel (IntelMSR prototype targets GenuineIntel DTS)",
            caps.vendor_id
        )));
    }
    if !caps.supports_package_dts && !caps.supports_core_dts {
        return Err(NativeCpuSensorError::UnsupportedCpu(
            "CPU does not advertise Intel Digital Thermal Sensor (CPUID.06H)".to_string(),
        ));
    }

    let msr_1a2 = match *cached_msr_1a2 {
        Some(v) => v,
        None => {
            let v = reader.read_msr(MSR_TEMPERATURE_TARGET)?;
            // Validate TjMax before caching
            let _ = decode_intel_tjmax_from_msr_1a2(v)?;
            *cached_msr_1a2 = Some(v);
            v
        }
    };

    if caps.supports_package_dts {
        let msr_1b1 = reader.read_msr(MSR_IA32_PACKAGE_THERM_STATUS)?;
        decode_intel_package_dts(msr_1a2, msr_1b1)
    } else {
        let msr_19c = reader.read_msr(MSR_IA32_THERM_STATUS)?;
        decode_intel_core_dts(msr_1a2, msr_19c)
    }
}

/// Stateful, ultra-low-overhead native CPU Package temperature provider for the collector thread.
/// Supports both:
/// - Isolated split-privilege `pcdx-sensor-helper.exe` (main GUI stays standard user; explicit UAC opt-in), and
/// - Direct read-only `PawnIoIntelMsrClient` when explicitly running elevated.
///
/// Tears down immediately in Safe Mode, when disabled, when exiting, or if a game/anti-cheat starts.
pub struct NativeCpuTempProvider {
    caps: CpuThermalCapabilities,
    env: PawnIoEnvironmentInfo,
    cached_msr_1a2: Option<u64>,
    helper_exe_path: Option<PathBuf>,
    last_helper_notice: Option<String>,
    last_ac_check: Option<std::time::Instant>,
    last_env_refresh: Option<std::time::Instant>,
    cached_ac_blockers: Vec<String>,
    #[cfg(target_os = "windows")]
    client: Option<PawnIoIntelMsrClient>,
    #[cfg(target_os = "windows")]
    helper_session: Option<crate::windows::native_helper_ipc::NativeHelperSession>,
    #[cfg(target_os = "windows")]
    broker_client: Option<crate::windows::thermal_broker_ipc::ThermalBrokerClient>,
    #[cfg(target_os = "windows")]
    broker_retry_after: Option<std::time::Instant>,
    #[cfg(target_os = "windows")]
    non_elevated_access_denied: bool,
}

impl Default for NativeCpuTempProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for NativeCpuTempProvider {
    fn drop(&mut self) {
        self.close_handle();
    }
}

impl NativeCpuTempProvider {
    pub fn new() -> Self {
        Self {
            caps: detect_cpu_thermal_capabilities(),
            env: detect_pawnio_environment(),
            cached_msr_1a2: None,
            helper_exe_path: crate::windows::native_helper_ipc::detect_helper_executable(),
            last_helper_notice: None,
            last_ac_check: None,
            last_env_refresh: Some(std::time::Instant::now()),
            cached_ac_blockers: Vec::new(),
            #[cfg(target_os = "windows")]
            client: None,
            #[cfg(target_os = "windows")]
            helper_session: None,
            #[cfg(target_os = "windows")]
            broker_client: None,
            #[cfg(target_os = "windows")]
            broker_retry_after: None,
            #[cfg(target_os = "windows")]
            non_elevated_access_denied: false,
        }
    }

    pub fn refresh_environment(&mut self) {
        self.env = detect_pawnio_environment();
        self.helper_exe_path = crate::windows::native_helper_ipc::detect_helper_executable();
        self.cached_msr_1a2 = None;
        self.last_helper_notice = None;
        self.last_ac_check = None;
        self.last_env_refresh = Some(std::time::Instant::now());
        self.cached_ac_blockers.clear();
        #[cfg(target_os = "windows")]
        {
            self.client = None;
            self.broker_retry_after = None;
            self.non_elevated_access_denied = false;
        }
    }

    pub fn stop_broker(&mut self) {
        #[cfg(target_os = "windows")]
        {
            if let Some(mut broker) = self.broker_client.take() {
                broker.release_and_disconnect();
            }
        }
    }

    pub fn clear_broker_retry_backoff(&mut self) {
        #[cfg(target_os = "windows")]
        {
            self.broker_retry_after = None;
        }
    }

    pub fn close_handle(&mut self) {
        #[cfg(target_os = "windows")]
        {
            self.client = None;
            if let Some(mut sess) = self.helper_session.take() {
                sess.request_shutdown();
            }
            if let Some(mut broker) = self.broker_client.take() {
                broker.release_and_disconnect();
            }
        }
    }

    /// Explicitly invoked ONLY when the user clicks "Start Native Thermal Helper (UAC)".
    /// Never called automatically on startup or silently in the background.
    pub fn start_helper_with_uac(&mut self, enabled: bool, safe_mode: bool) {
        if safe_mode || !enabled {
            self.last_helper_notice =
                Some("Helper launch blocked while Safe Mode or sensor is disabled.".into());
            return;
        }
        #[cfg(target_os = "windows")]
        {
            use crate::windows::native_helper_ipc::{
                detect_active_games_or_anticheat_all, detect_helper_executable, NativeHelperError,
                NativeHelperSession,
            };

            self.env = detect_pawnio_environment();
            self.helper_exe_path = detect_helper_executable();
            self.cached_ac_blockers = detect_active_games_or_anticheat_all();
            self.last_ac_check = Some(std::time::Instant::now());

            if !self.cached_ac_blockers.is_empty() {
                self.stop_helper();
                self.last_helper_notice = Some(format!(
                    "Paused while active game/anti-cheat detected: {}",
                    self.cached_ac_blockers.join(", ")
                ));
                return;
            }
            let Some(helper_exe) = self.helper_exe_path.clone() else {
                self.last_helper_notice =
                    Some("pcdx-sensor-helper.exe was not found next to pc-detective-x.exe.".into());
                return;
            };
            let (Some(dll_path), Some(mod_path)) = (
                self.env.library_dll_path.clone(),
                self.env.intel_msr_module_path.clone(),
            ) else {
                self.last_helper_notice =
                    Some("PawnIOLib.dll or verified IntelMSR.bin is missing.".into());
                return;
            };
            if let Err(e) = verify_file_sha256(&mod_path, OFFICIAL_INTEL_MSR_BIN_SHA256) {
                self.last_helper_notice = Some(format!("IntelMSR.bin SHA-256 check failed: {e:?}"));
                return;
            }

            // Tear down any stale session before launching a fresh one.
            self.stop_helper();
            match NativeHelperSession::launch_with_explicit_uac(&helper_exe, &dll_path, &mod_path) {
                Ok(session) => {
                    self.helper_session = Some(session);
                    self.last_helper_notice = None;
                }
                Err(NativeHelperError::UserDeclinedUac) => {
                    self.last_helper_notice = Some(
                        "UAC prompt declined by user; main app continues safely as standard user."
                            .into(),
                    );
                }
                Err(NativeHelperError::GameOrAntiCheatActive(list)) => {
                    self.last_helper_notice =
                        Some(format!("Blocked while game/anti-cheat is active: {list}"));
                }
                Err(err) => {
                    self.last_helper_notice = Some(format!("Helper launch failed: {err:?}"));
                }
            }
        }
    }

    pub fn stop_helper(&mut self) {
        #[cfg(target_os = "windows")]
        {
            if let Some(mut sess) = self.helper_session.take() {
                sess.request_shutdown();
            }
        }
    }

    fn refresh_ac_blockers_if_due(&mut self) -> &[String] {
        let should_check = self
            .last_ac_check
            .is_none_or(|t| t.elapsed() >= std::time::Duration::from_secs(2));
        if should_check {
            self.cached_ac_blockers =
                crate::windows::native_helper_ipc::detect_active_games_or_anticheat_all();
            self.last_ac_check = Some(std::time::Instant::now());
        }
        &self.cached_ac_blockers
    }

    fn helper_available(&self) -> bool {
        self.helper_exe_path.as_ref().is_some_and(|p| p.is_file())
    }

    pub fn poll(&mut self, enabled: bool, safe_mode: bool) -> NativeCpuPollResult {
        self.poll_with_broker_opt_in(enabled, false, safe_mode)
    }

    /// Polls native CPU Package DTS temperature, optionally using the experimental demand-start
    /// `PcdxThermalBroker` service ONLY when `broker_opt_in == true`, `enabled == true`, `!safe_mode`,
    /// the service is installed, PawnIO is active, and no game/anti-cheat is running.
    pub fn poll_with_broker_opt_in(
        &mut self,
        enabled: bool,
        broker_opt_in: bool,
        safe_mode: bool,
    ) -> NativeCpuPollResult {
        let helper_exe_available = self.helper_available();
        let broker_installed = !matches!(
            crate::windows::thermal_broker_ipc::query_broker_service_state(),
            crate::windows::thermal_broker_ipc::BrokerServiceState::NotInstalled
        );
        if safe_mode {
            self.close_handle();
            return NativeCpuPollResult {
                metric: SourcedMetric::unavailable(
                    SensorAvailability::DisabledBySafeMode,
                    "Native Intel DTS (Safe Mode)",
                ),
                status: NativeCpuSensorStatusSnapshot {
                    state: NativeCpuSensorState::DisabledBySafeMode,
                    cpu_caps: self.caps.clone(),
                    env: self.env.clone(),
                    sample: None,
                    detail: "Disabled in Safe Mode (strict OS-only telemetry).".to_string(),
                    pawnio_version: None,
                    helper_active: false,
                    helper_exe_available,
                    broker_installed,
                    broker_active: false,
                    last_read_latency_us: None,
                },
            };
        }

        if !enabled {
            self.close_handle();
            return NativeCpuPollResult {
                metric: SourcedMetric::unavailable(
                    SensorAvailability::ApiUnavailable,
                    "Native Intel DTS (Disabled)",
                ),
                status: NativeCpuSensorStatusSnapshot {
                    state: NativeCpuSensorState::DisabledByUser,
                    cpu_caps: self.caps.clone(),
                    env: self.env.clone(),
                    sample: None,
                    detail: "Disabled in Settings.".to_string(),
                    pawnio_version: None,
                    helper_active: false,
                    helper_exe_available,
                    broker_installed,
                    broker_active: false,
                    last_read_latency_us: None,
                },
            };
        }

        if !self.caps.is_intel || (!self.caps.supports_package_dts && !self.caps.supports_core_dts)
        {
            self.close_handle();
            return NativeCpuPollResult {
                metric: SourcedMetric::unavailable(
                    SensorAvailability::UnsupportedByHardware,
                    "Native Intel DTS",
                ),
                status: NativeCpuSensorStatusSnapshot {
                    state: NativeCpuSensorState::UnsupportedCpu,
                    cpu_caps: self.caps.clone(),
                    env: self.env.clone(),
                    sample: None,
                    detail: format!(
                        "Unsupported CPU vendor '{}' or missing CPUID.06H DTS.",
                        self.caps.vendor_id
                    ),
                    pawnio_version: None,
                    helper_active: false,
                    helper_exe_available,
                    broker_installed,
                    broker_active: false,
                    last_read_latency_us: None,
                },
            };
        }

        #[cfg(target_os = "windows")]
        {
            use crate::windows::native_helper_ipc::HelperStatusCode;
            use crate::windows::thermal_broker_ipc::{ThermalBrokerClient, ThermalBrokerError};

            if !broker_opt_in {
                self.stop_broker();
            }

            if self.client.is_none()
                && self.broker_client.is_none()
                && self.helper_session.is_none()
            {
                let env_stale = self
                    .last_env_refresh
                    .is_none_or(|t| t.elapsed() >= std::time::Duration::from_secs(5));
                if env_stale {
                    self.env = detect_pawnio_environment();
                    self.last_env_refresh = Some(std::time::Instant::now());
                }
            }

            // Requirement 11: Stop/disable native PawnIO access safely whenever any game or anti-cheat
            // process OR kernel driver is active (never interfere with games or anti-cheat).
            let has_active_session = self.helper_session.is_some()
                || self.broker_client.is_some()
                || self.client.is_some();
            let should_enforce_ac_guard = has_active_session
                || self.env.is_driver_present()
                || (broker_opt_in && broker_installed);
            if should_enforce_ac_guard && !self.refresh_ac_blockers_if_due().is_empty() {
                let list = self.cached_ac_blockers.join(", ");
                self.close_handle();
                return NativeCpuPollResult {
                    metric: SourcedMetric::unavailable(
                        SensorAvailability::TemporarilyUnavailable,
                        "Native Intel DTS (Paused for Game/Anti-Cheat)",
                    ),
                    status: NativeCpuSensorStatusSnapshot {
                        state: NativeCpuSensorState::PausedForGameOrAntiCheat,
                        cpu_caps: self.caps.clone(),
                        env: self.env.clone(),
                        sample: None,
                        detail: format!(
                            "Native thermal sensor safely stopped/paused while game/anti-cheat is active: {list}"
                        ),
                        pawnio_version: None,
                        helper_active: false,
                        helper_exe_available,
                        broker_installed,
                        broker_active: false,
                        last_read_latency_us: None,
                    },
                };
            }

            // Priority 0 (Experimental Opt-In): Demand-start `PcdxThermalBroker` service (zero repeated UAC,
            // zero manual button, stops automatically on app exit or game/anti-cheat launch).
            if broker_opt_in
                && broker_installed
                && self.helper_session.is_none()
                && self.client.is_none()
            {
                if self.broker_client.is_none() {
                    let retry_ready = self
                        .broker_retry_after
                        .is_none_or(|t| std::time::Instant::now() >= t);
                    if self.env.is_driver_present() {
                        if retry_ready {
                            match ThermalBrokerClient::connect_demand_start() {
                                Ok(bc) => {
                                    self.broker_client = Some(bc);
                                    self.broker_retry_after = None;
                                    self.last_helper_notice = None;
                                }
                                Err(ThermalBrokerError::GameOrAntiCheatActive(list)) => {
                                    self.broker_retry_after = Some(
                                        std::time::Instant::now()
                                            + std::time::Duration::from_secs(5),
                                    );
                                    let detail = format!(
                                        "Broker paused while game/anti-cheat active: {list}"
                                    );
                                    self.last_helper_notice = Some(detail.clone());
                                    return NativeCpuPollResult {
                                        metric: SourcedMetric::unavailable(
                                            SensorAvailability::TemporarilyUnavailable,
                                            "Native Intel DTS (Paused for Game/Anti-Cheat)",
                                        ),
                                        status: NativeCpuSensorStatusSnapshot {
                                            state: NativeCpuSensorState::PausedForGameOrAntiCheat,
                                            cpu_caps: self.caps.clone(),
                                            env: self.env.clone(),
                                            sample: None,
                                            detail,
                                            pawnio_version: None,
                                            helper_active: false,
                                            helper_exe_available,
                                            broker_installed,
                                            broker_active: false,
                                            last_read_latency_us: None,
                                        },
                                    };
                                }
                                Err(ThermalBrokerError::StartPermissionDenied) => {
                                    self.broker_retry_after = Some(
                                        std::time::Instant::now()
                                            + std::time::Duration::from_secs(15),
                                    );
                                    let detail = "Demand-start broker permission denied (click 'Enable Native CPU Temperature Now' to repair service permissions).".to_string();
                                    self.last_helper_notice = Some(detail.clone());
                                    if !self.env.process_is_elevated {
                                        return NativeCpuPollResult {
                                            metric: SourcedMetric::unavailable(
                                                SensorAvailability::TemporarilyUnavailable,
                                                "Native Intel DTS (Broker Permission Error)",
                                            ),
                                            status: NativeCpuSensorStatusSnapshot {
                                                state: NativeCpuSensorState::Error,
                                                cpu_caps: self.caps.clone(),
                                                env: self.env.clone(),
                                                sample: None,
                                                detail,
                                                pawnio_version: None,
                                                helper_active: false,
                                                helper_exe_available,
                                                broker_installed,
                                                broker_active: false,
                                                last_read_latency_us: None,
                                            },
                                        };
                                    }
                                }
                                Err(ThermalBrokerError::PipeServerPidMismatch {
                                    expected_pid,
                                    actual_pid,
                                }) => {
                                    self.broker_retry_after = Some(
                                        std::time::Instant::now()
                                            + std::time::Duration::from_secs(15),
                                    );
                                    let detail = format!(
                                        "Thermal broker security check rejected server PID mismatch (expected={expected_pid}, actual={actual_pid})."
                                    );
                                    self.last_helper_notice = Some(detail.clone());
                                    if !self.env.process_is_elevated {
                                        return NativeCpuPollResult {
                                            metric: SourcedMetric::unavailable(
                                                SensorAvailability::TemporarilyUnavailable,
                                                "Native Intel DTS (Broker Security Mismatch)",
                                            ),
                                            status: NativeCpuSensorStatusSnapshot {
                                                state: NativeCpuSensorState::Error,
                                                cpu_caps: self.caps.clone(),
                                                env: self.env.clone(),
                                                sample: None,
                                                detail,
                                                pawnio_version: None,
                                                helper_active: false,
                                                helper_exe_available,
                                                broker_installed,
                                                broker_active: false,
                                                last_read_latency_us: None,
                                            },
                                        };
                                    }
                                }
                                Err(err) => {
                                    self.broker_retry_after = Some(
                                        std::time::Instant::now()
                                            + std::time::Duration::from_secs(10),
                                    );
                                    let detail = format!(
                                        "Demand-start broker unavailable ({err:?}); reconnecting automatically."
                                    );
                                    self.last_helper_notice = Some(detail.clone());
                                    if !self.env.process_is_elevated {
                                        return NativeCpuPollResult {
                                            metric: SourcedMetric::unavailable(
                                                SensorAvailability::AdminPrivilegeRequired,
                                                "Native Intel DTS (Broker Reconnecting)",
                                            ),
                                            status: NativeCpuSensorStatusSnapshot {
                                                state: NativeCpuSensorState::AdminPrivilegeRequired,
                                                cpu_caps: self.caps.clone(),
                                                env: self.env.clone(),
                                                sample: None,
                                                detail,
                                                pawnio_version: None,
                                                helper_active: false,
                                                helper_exe_available,
                                                broker_installed,
                                                broker_active: false,
                                                last_read_latency_us: None,
                                            },
                                        };
                                    }
                                }
                            }
                        } else if !self.env.process_is_elevated {
                            let detail = self.last_helper_notice.clone().unwrap_or_else(|| {
                                "Demand-start PcdxThermalBroker is authorized and reconnecting automatically."
                                    .to_string()
                            });
                            let is_hard_error = detail.contains("permission denied")
                                || detail.contains("PID mismatch")
                                || detail.contains("out-of-range");
                            let (state, avail, metric_src) = if is_hard_error {
                                (
                                    NativeCpuSensorState::Error,
                                    SensorAvailability::TemporarilyUnavailable,
                                    "Native Intel DTS (Broker Error)",
                                )
                            } else {
                                (
                                    NativeCpuSensorState::AdminPrivilegeRequired,
                                    SensorAvailability::AdminPrivilegeRequired,
                                    "Native Intel DTS (Broker Reconnecting)",
                                )
                            };
                            return NativeCpuPollResult {
                                metric: SourcedMetric::unavailable(avail, metric_src),
                                status: NativeCpuSensorStatusSnapshot {
                                    state,
                                    cpu_caps: self.caps.clone(),
                                    env: self.env.clone(),
                                    sample: None,
                                    detail,
                                    pawnio_version: None,
                                    helper_active: false,
                                    helper_exe_available,
                                    broker_installed,
                                    broker_active: false,
                                    last_read_latency_us: None,
                                },
                            };
                        }
                    }
                }

                if let Some(ref mut broker) = self.broker_client {
                    match broker.poll_snapshot() {
                        Ok(resp) => match resp.status {
                            HelperStatusCode::Ok => {
                                if let Some(sample) = resp.to_dts_sample() {
                                    let source = format!(
                                        "Native Intel DTS (Thermal Broker) (0x{:X}, TjMax={}°C)",
                                        sample.msr_source, sample.tj_max_c
                                    );
                                    return NativeCpuPollResult {
                                        metric: SourcedMetric::available_owned(
                                            sample.temp_c,
                                            source,
                                        ),
                                        status: NativeCpuSensorStatusSnapshot {
                                            state: NativeCpuSensorState::Connected,
                                            cpu_caps: self.caps.clone(),
                                            env: self.env.clone(),
                                            sample: Some(sample),
                                            detail: "Live Intel CPU Package DTS via demand-start PcdxThermalBroker (main UI running as standard user; zero UAC).".to_string(),
                                            pawnio_version: Some(resp.pawnio_version_packed),
                                            helper_active: false,
                                            helper_exe_available,
                                            broker_installed: true,
                                            broker_active: true,
                                            last_read_latency_us: Some(resp.read_latency_us),
                                        },
                                    };
                                } else {
                                    self.stop_broker();
                                    self.broker_retry_after = Some(
                                        std::time::Instant::now()
                                            + std::time::Duration::from_secs(10),
                                    );
                                    let detail = "Thermal broker returned an out-of-range reading; disconnected safely.".to_string();
                                    self.last_helper_notice = Some(detail.clone());
                                    return NativeCpuPollResult {
                                        metric: SourcedMetric::unavailable(
                                            SensorAvailability::TemporarilyUnavailable,
                                            "Native Intel DTS (Broker Invalid Sample)",
                                        ),
                                        status: NativeCpuSensorStatusSnapshot {
                                            state: NativeCpuSensorState::Error,
                                            cpu_caps: self.caps.clone(),
                                            env: self.env.clone(),
                                            sample: None,
                                            detail,
                                            pawnio_version: None,
                                            helper_active: false,
                                            helper_exe_available,
                                            broker_installed: true,
                                            broker_active: false,
                                            last_read_latency_us: None,
                                        },
                                    };
                                }
                            }
                            HelperStatusCode::PausedForGameOrAntiCheat => {
                                self.stop_broker();
                                return NativeCpuPollResult {
                                    metric: SourcedMetric::unavailable(
                                        SensorAvailability::TemporarilyUnavailable,
                                        "Native Intel DTS (Paused for Game/Anti-Cheat)",
                                    ),
                                    status: NativeCpuSensorStatusSnapshot {
                                        state: NativeCpuSensorState::PausedForGameOrAntiCheat,
                                        cpu_caps: self.caps.clone(),
                                        env: self.env.clone(),
                                        sample: None,
                                        detail: "Demand-start thermal broker stopped safely because a game or anti-cheat became active.".to_string(),
                                        pawnio_version: None,
                                        helper_active: false,
                                        helper_exe_available,
                                        broker_installed: true,
                                        broker_active: false,
                                        last_read_latency_us: None,
                                    },
                                };
                            }
                            HelperStatusCode::DriverNotInstalled => {
                                self.stop_broker();
                                self.broker_retry_after = Some(
                                    std::time::Instant::now() + std::time::Duration::from_secs(10),
                                );
                                return NativeCpuPollResult {
                                    metric: SourcedMetric::unavailable(
                                        SensorAvailability::KernelDriverRequired,
                                        "Native Intel DTS (PawnIO not installed)",
                                    ),
                                    status: NativeCpuSensorStatusSnapshot {
                                        state: NativeCpuSensorState::DriverNotInstalled,
                                        cpu_caps: self.caps.clone(),
                                        env: self.env.clone(),
                                        sample: None,
                                        detail: "Signed PawnIO driver is not installed or stopped."
                                            .to_string(),
                                        pawnio_version: None,
                                        helper_active: false,
                                        helper_exe_available,
                                        broker_installed: true,
                                        broker_active: false,
                                        last_read_latency_us: None,
                                    },
                                };
                            }
                            other_status => {
                                self.stop_broker();
                                self.broker_retry_after = Some(
                                    std::time::Instant::now() + std::time::Duration::from_secs(10),
                                );
                                let detail = format!(
                                    "Thermal broker reported {other_status:?}; retrying automatically."
                                );
                                self.last_helper_notice = Some(detail.clone());
                                if !self.env.process_is_elevated {
                                    let state = match other_status {
                                        HelperStatusCode::Unauthorized
                                        | HelperStatusCode::ReadError => {
                                            NativeCpuSensorState::Error
                                        }
                                        _ => NativeCpuSensorState::AdminPrivilegeRequired,
                                    };
                                    let avail = if state == NativeCpuSensorState::Error {
                                        SensorAvailability::TemporarilyUnavailable
                                    } else {
                                        SensorAvailability::AdminPrivilegeRequired
                                    };
                                    return NativeCpuPollResult {
                                        metric: SourcedMetric::unavailable(
                                            avail,
                                            "Native Intel DTS (Broker Reconnecting)",
                                        ),
                                        status: NativeCpuSensorStatusSnapshot {
                                            state,
                                            cpu_caps: self.caps.clone(),
                                            env: self.env.clone(),
                                            sample: None,
                                            detail,
                                            pawnio_version: None,
                                            helper_active: false,
                                            helper_exe_available,
                                            broker_installed: true,
                                            broker_active: false,
                                            last_read_latency_us: None,
                                        },
                                    };
                                }
                            }
                        },
                        Err(err) => {
                            self.stop_broker();
                            self.broker_retry_after = Some(
                                std::time::Instant::now() + std::time::Duration::from_secs(10),
                            );
                            let detail = format!(
                                "Thermal broker session interrupted ({err:?}); reconnecting automatically."
                            );
                            self.last_helper_notice = Some(detail.clone());
                            if !self.env.process_is_elevated {
                                return NativeCpuPollResult {
                                    metric: SourcedMetric::unavailable(
                                        SensorAvailability::AdminPrivilegeRequired,
                                        "Native Intel DTS (Broker Reconnecting)",
                                    ),
                                    status: NativeCpuSensorStatusSnapshot {
                                        state: NativeCpuSensorState::AdminPrivilegeRequired,
                                        cpu_caps: self.caps.clone(),
                                        env: self.env.clone(),
                                        sample: None,
                                        detail,
                                        pawnio_version: None,
                                        helper_active: false,
                                        helper_exe_available,
                                        broker_installed: true,
                                        broker_active: false,
                                        last_read_latency_us: None,
                                    },
                                };
                            }
                        }
                    }
                }
            }

            // Priority 1: Active authenticated split-privilege helper session (main GUI stays standard user!).
            if let Some(ref mut sess) = self.helper_session {
                match sess.poll_snapshot() {
                    Ok(snap) => match snap.status {
                        HelperStatusCode::Ok => {
                            if let Some(sample) = snap.to_dts_sample() {
                                let source = format!(
                                    "Native Intel DTS (PawnIO Helper) (0x{:X}, TjMax={}°C)",
                                    sample.msr_source, sample.tj_max_c
                                );
                                return NativeCpuPollResult {
                                    metric: SourcedMetric::available_owned(sample.temp_c, source),
                                    status: NativeCpuSensorStatusSnapshot {
                                        state: NativeCpuSensorState::Connected,
                                        cpu_caps: self.caps.clone(),
                                        env: self.env.clone(),
                                        sample: Some(sample),
                                        detail: "Live Intel CPU Package DTS via isolated read-only pcdx-sensor-helper (main UI running as standard user)."
                                            .to_string(),
                                        pawnio_version: Some(snap.pawnio_version),
                                        helper_active: true,
                                        helper_exe_available,
                                        broker_installed,
                                        broker_active: false,
                                        last_read_latency_us: Some(snap.read_latency_us),
                                    },
                                };
                            }
                        }
                        HelperStatusCode::PausedForGameOrAntiCheat => {
                            self.stop_helper();
                            return NativeCpuPollResult {
                                metric: SourcedMetric::unavailable(
                                    SensorAvailability::TemporarilyUnavailable,
                                    "Native Intel DTS (Paused for Game/Anti-Cheat)",
                                ),
                                status: NativeCpuSensorStatusSnapshot {
                                    state: NativeCpuSensorState::PausedForGameOrAntiCheat,
                                    cpu_caps: self.caps.clone(),
                                    env: self.env.clone(),
                                    sample: None,
                                    detail: "Isolated thermal helper stopped safely because a game or anti-cheat became active."
                                        .to_string(),
                                    pawnio_version: None,
                                    helper_active: false,
                                    helper_exe_available,
                                    broker_installed,
                                    broker_active: false,
                                    last_read_latency_us: None,
                                },
                            };
                        }
                        HelperStatusCode::ShuttingDown | HelperStatusCode::DriverNotInstalled => {
                            self.stop_helper();
                        }
                        HelperStatusCode::ReadError | HelperStatusCode::Unauthorized => {
                            return NativeCpuPollResult {
                                metric: SourcedMetric::unavailable(
                                    SensorAvailability::TemporarilyUnavailable,
                                    "Native Intel DTS (Helper Read Error)",
                                ),
                                status: NativeCpuSensorStatusSnapshot {
                                    state: NativeCpuSensorState::Error,
                                    cpu_caps: self.caps.clone(),
                                    env: self.env.clone(),
                                    sample: None,
                                    detail: format!(
                                        "Isolated helper returned status {:?}.",
                                        snap.status
                                    ),
                                    pawnio_version: None,
                                    helper_active: true,
                                    helper_exe_available,
                                    broker_installed,
                                    broker_active: false,
                                    last_read_latency_us: None,
                                },
                            };
                        }
                    },
                    Err(_) if sess.is_starting() && sess.is_helper_process_alive() => {
                        return NativeCpuPollResult {
                            metric: SourcedMetric::unavailable(
                                SensorAvailability::TemporarilyUnavailable,
                                "Native Intel DTS (Starting Helper)",
                            ),
                            status: NativeCpuSensorStatusSnapshot {
                                state: NativeCpuSensorState::HelperStarting,
                                cpu_caps: self.caps.clone(),
                                env: self.env.clone(),
                                sample: None,
                                detail: "Connecting to isolated read-only pcdx-sensor-helper..."
                                    .to_string(),
                                pawnio_version: None,
                                helper_active: false,
                                helper_exe_available,
                                broker_installed,
                                broker_active: false,
                                last_read_latency_us: None,
                            },
                        };
                    }
                    Err(err) => {
                        let exit_code = sess.helper_exit_code();
                        self.stop_helper();
                        self.last_helper_notice = Some(match exit_code {
                            Some(4) => "Helper stopped because a game or anti-cheat became active."
                                .to_string(),
                            Some(5) => "Helper was not elevated via Administrator UAC.".to_string(),
                            Some(6) => "Helper rejected PawnIO.sys / PawnIOLib.dll / IntelMSR.bin integrity or driver state."
                                .to_string(),
                            Some(7) => "Helper failed to bind secure IPC pipe or open PawnIO."
                                .to_string(),
                            Some(code) if code != 0 => {
                                format!("Helper exited unexpectedly with code {code}.")
                            }
                            _ => format!("Helper session disconnected ({err:?})."),
                        });
                    }
                }
            }

            // Priority 2: Standard-user state check or direct elevated fallback.
            if self.client.is_none() {
                if self.non_elevated_access_denied && !self.env.process_is_elevated {
                    let detail = self.last_helper_notice.clone().unwrap_or_else(|| {
                        "Main app runs as standard user. Click 'Start Native Thermal Helper (UAC)' to launch the isolated read-only helper."
                            .to_string()
                    });
                    return NativeCpuPollResult {
                        metric: SourcedMetric::unavailable(
                            SensorAvailability::AdminPrivilegeRequired,
                            "Native Intel DTS (Helper UAC Required)",
                        ),
                        status: NativeCpuSensorStatusSnapshot {
                            state: NativeCpuSensorState::AdminPrivilegeRequired,
                            cpu_caps: self.caps.clone(),
                            env: self.env.clone(),
                            sample: None,
                            detail,
                            pawnio_version: None,
                            helper_active: false,
                            helper_exe_available,
                            broker_installed,
                            broker_active: false,
                            last_read_latency_us: None,
                        },
                    };
                }
                // Throttle idle Registry/SCM environment re-probes to once every 5s to keep CPU near 0%.
                let env_stale = self
                    .last_env_refresh
                    .is_none_or(|t| t.elapsed() >= std::time::Duration::from_secs(5));
                if env_stale {
                    self.env = detect_pawnio_environment();
                    self.last_env_refresh = Some(std::time::Instant::now());
                }
                if !self.env.is_driver_present() || self.env.library_dll_path.is_none() {
                    let detail = if self.env.has_residual_stopped_driver {
                        "PawnIO service is stopped / partially uninstalled (residual DriverStore entry only). Reinstall official PawnIO v2.2.0 or clean residual files after gaming."
                            .to_string()
                    } else {
                        "Signed PawnIO driver is not installed. Explicit user approval & one-time UAC setup required."
                            .to_string()
                    };
                    return NativeCpuPollResult {
                        metric: SourcedMetric::unavailable(
                            SensorAvailability::KernelDriverRequired,
                            "Native Intel DTS (PawnIO not installed)",
                        ),
                        status: NativeCpuSensorStatusSnapshot {
                            state: NativeCpuSensorState::DriverNotInstalled,
                            cpu_caps: self.caps.clone(),
                            env: self.env.clone(),
                            sample: None,
                            detail,
                            pawnio_version: None,
                            helper_active: false,
                            helper_exe_available,
                            broker_installed,
                            broker_active: false,
                            last_read_latency_us: None,
                        },
                    };
                }
                let Some(module_path) = self.env.intel_msr_module_path.clone() else {
                    return NativeCpuPollResult {
                        metric: SourcedMetric::unavailable(
                            SensorAvailability::KernelDriverRequired,
                            "Native Intel DTS (IntelMSR.bin missing)",
                        ),
                        status: NativeCpuSensorStatusSnapshot {
                            state: NativeCpuSensorState::ModuleMissing,
                            cpu_caps: self.caps.clone(),
                            env: self.env.clone(),
                            sample: None,
                            detail: "PawnIO is present, but signed IntelMSR.bin module was not found in tools\\PawnIO\\modules\\.".to_string(),
                            pawnio_version: None,
                            helper_active: false,
                            helper_exe_available,
                            broker_installed,
                            broker_active: false,
                            last_read_latency_us: None,
                        },
                    };
                };

                // If a game or anti-cheat is currently running, pause cleanly without touching PawnIO.
                if !self.refresh_ac_blockers_if_due().is_empty() {
                    let list = self.cached_ac_blockers.join(", ");
                    return NativeCpuPollResult {
                        metric: SourcedMetric::unavailable(
                            SensorAvailability::TemporarilyUnavailable,
                            "Native Intel DTS (Paused for Game/Anti-Cheat)",
                        ),
                        status: NativeCpuSensorStatusSnapshot {
                            state: NativeCpuSensorState::PausedForGameOrAntiCheat,
                            cpu_caps: self.caps.clone(),
                            env: self.env.clone(),
                            sample: None,
                            detail: format!(
                                "Native sensor paused safely while game/anti-cheat is active: {list}"
                            ),
                            pawnio_version: None,
                            helper_active: false,
                            helper_exe_available,
                            broker_installed,
                            broker_active: false,
                            last_read_latency_us: None,
                        },
                    };
                }

                let dll_path = self.env.library_dll_path.clone().unwrap();
                match PawnIoIntelMsrClient::open_verified(
                    &dll_path,
                    &module_path,
                    Some(OFFICIAL_INTEL_MSR_BIN_SHA256),
                ) {
                    Ok(client) => {
                        self.non_elevated_access_denied = false;
                        self.client = Some(client);
                    }
                    Err(NativeCpuSensorError::AdminPrivilegeRequired) => {
                        if !self.env.process_is_elevated {
                            self.non_elevated_access_denied = true;
                        }
                        let detail = self.last_helper_notice.clone().unwrap_or_else(|| {
                            "PawnIO device SDDL requires Administrator elevation. Use the isolated read-only helper (UAC) so the main UI stays standard user."
                                .to_string()
                        });
                        return NativeCpuPollResult {
                            metric: SourcedMetric::unavailable(
                                SensorAvailability::AdminPrivilegeRequired,
                                "Native Intel DTS (Helper UAC Required)",
                            ),
                            status: NativeCpuSensorStatusSnapshot {
                                state: NativeCpuSensorState::AdminPrivilegeRequired,
                                cpu_caps: self.caps.clone(),
                                env: self.env.clone(),
                                sample: None,
                                detail,
                                pawnio_version: None,
                                helper_active: false,
                                helper_exe_available,
                                broker_installed,
                                broker_active: false,
                                last_read_latency_us: None,
                            },
                        };
                    }
                    Err(NativeCpuSensorError::DriverNotInstalled) => {
                        return NativeCpuPollResult {
                            metric: SourcedMetric::unavailable(
                                SensorAvailability::KernelDriverRequired,
                                "Native Intel DTS (PawnIO service inactive)",
                            ),
                            status: NativeCpuSensorStatusSnapshot {
                                state: NativeCpuSensorState::DriverNotInstalled,
                                cpu_caps: self.caps.clone(),
                                env: self.env.clone(),
                                sample: None,
                                detail: "PawnIO driver service is not running or not installed."
                                    .to_string(),
                                pawnio_version: None,
                                helper_active: false,
                                helper_exe_available,
                                broker_installed,
                                broker_active: false,
                                last_read_latency_us: None,
                            },
                        };
                    }
                    Err(err) => {
                        return NativeCpuPollResult {
                            metric: SourcedMetric::unavailable(
                                SensorAvailability::TemporarilyUnavailable,
                                "Native Intel DTS (PawnIO init error)",
                            ),
                            status: NativeCpuSensorStatusSnapshot {
                                state: NativeCpuSensorState::Error,
                                cpu_caps: self.caps.clone(),
                                env: self.env.clone(),
                                sample: None,
                                detail: format!("PawnIO initialization error: {err:?}"),
                                pawnio_version: None,
                                helper_active: false,
                                helper_exe_available,
                                broker_installed,
                                broker_active: false,
                                last_read_latency_us: None,
                            },
                        };
                    }
                }
            }

            if let Some(ref mut client) = self.client {
                let ver = Some(client.library_version());
                let label = client.backend_label();
                let t0 = std::time::Instant::now();
                match read_intel_package_temp_via_reader(
                    client,
                    &self.caps,
                    &mut self.cached_msr_1a2,
                ) {
                    Ok(sample) => {
                        let lat_us = t0.elapsed().as_micros().min(u32::MAX as u128) as u32;
                        let source = format!(
                            "{label} (0x{:X}, TjMax={}°C)",
                            sample.msr_source, sample.tj_max_c
                        );
                        return NativeCpuPollResult {
                            metric: SourcedMetric::available_owned(sample.temp_c, source),
                            status: NativeCpuSensorStatusSnapshot {
                                state: NativeCpuSensorState::Connected,
                                cpu_caps: self.caps.clone(),
                                env: self.env.clone(),
                                sample: Some(sample),
                                detail: "Live Intel CPU Package DTS via signed PawnIO IntelMSR."
                                    .to_string(),
                                pawnio_version: ver,
                                helper_active: false,
                                helper_exe_available,
                                broker_installed,
                                broker_active: false,
                                last_read_latency_us: Some(lat_us),
                            },
                        };
                    }
                    Err(err) => {
                        self.client = None;
                        let (state, avail) = match err {
                            NativeCpuSensorError::AdminPrivilegeRequired => (
                                NativeCpuSensorState::AdminPrivilegeRequired,
                                SensorAvailability::AdminPrivilegeRequired,
                            ),
                            _ => (
                                NativeCpuSensorState::Error,
                                SensorAvailability::TemporarilyUnavailable,
                            ),
                        };
                        return NativeCpuPollResult {
                            metric: SourcedMetric::unavailable(avail, "Native Intel DTS"),
                            status: NativeCpuSensorStatusSnapshot {
                                state,
                                cpu_caps: self.caps.clone(),
                                env: self.env.clone(),
                                sample: None,
                                detail: format!("Native MSR read failed: {err:?}"),
                                pawnio_version: ver,
                                helper_active: false,
                                helper_exe_available,
                                broker_installed,
                                broker_active: false,
                                last_read_latency_us: None,
                            },
                        };
                    }
                }
            }
        }

        NativeCpuPollResult {
            metric: SourcedMetric::unavailable(
                SensorAvailability::UnsupportedByHardware,
                "Native Intel DTS (Non-Windows)",
            ),
            status: NativeCpuSensorStatusSnapshot {
                state: NativeCpuSensorState::UnsupportedCpu,
                cpu_caps: self.caps.clone(),
                env: self.env.clone(),
                sample: None,
                detail: "Native PawnIO IntelMSR provider is Windows-only.".to_string(),
                pawnio_version: None,
                helper_active: false,
                helper_exe_available,
                broker_installed,
                broker_active: false,
                last_read_latency_us: None,
            },
        }
    }
}

/// Deterministic provider priority arbitration:
/// 1. Native Rust Intel DTS (`PawnIO IntelMSR` / `pcdx-sensor-helper`) when live — zero HWiNFO64 dependency.
/// 2. HWiNFO64 Shared Memory when live as optional fallback.
/// 3. Honest OS/provider unavailability status — never fabricates or substitutes fake ACPI values.
pub fn select_preferred_cpu_temp_metric(
    native_poll: &NativeCpuPollResult,
    hwinfo_metric: SourcedMetric<f32>,
    hwinfo_is_connected: bool,
    os_fallback: SourcedMetric<f32>,
) -> SourcedMetric<f32> {
    if native_poll.status.state == NativeCpuSensorState::Connected
        && native_poll.metric.value.is_some()
    {
        return native_poll.metric.clone();
    }
    if hwinfo_is_connected && hwinfo_metric.value.is_some() {
        return hwinfo_metric;
    }
    if os_fallback.value.is_some() {
        return os_fallback;
    }
    if matches!(
        native_poll.status.state,
        NativeCpuSensorState::AdminPrivilegeRequired
            | NativeCpuSensorState::HelperStarting
            | NativeCpuSensorState::PausedForGameOrAntiCheat
            | NativeCpuSensorState::DriverNotInstalled
            | NativeCpuSensorState::ModuleMissing
            | NativeCpuSensorState::DisabledBySafeMode
    ) {
        return native_poll.metric.clone();
    }
    hwinfo_metric
}

/// Paired or standalone sample record for validating native Intel DTS readings against HWiNFO64.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NativeVsHwinfoSample {
    pub native_temp_c: f32,
    pub hwinfo_temp_c: Option<f32>,
    pub read_latency_us: u128,
}

/// Quantitative acceptance summary for live validation (paired vs HWiNFO64 + standalone HWiNFO-closed).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NativeValidationSummary {
    pub total_samples: usize,
    pub paired_samples: usize,
    pub standalone_samples: usize,
    pub native_min_c: f32,
    pub native_max_c: f32,
    pub avg_abs_delta_c: Option<f32>,
    pub max_abs_delta_c: Option<f32>,
    pub max_read_latency_us: u128,
    pub parity_passed: bool,
    pub standalone_passed: bool,
}

/// Evaluates live native Intel DTS samples against a strict acceptance bar:
/// - All samples must be finite and within `[NATIVE_CPU_TEMP_MIN_C, NATIVE_CPU_TEMP_MAX_C]`.
/// - Paired HWiNFO64 validation passes when `paired_samples >= min_samples` and `max_abs_delta_c <= max_allowed_delta_c`.
/// - Standalone validation (HWiNFO64 closed) passes when `standalone_samples >= min_samples`.
pub fn evaluate_native_validation_samples(
    samples: &[NativeVsHwinfoSample],
    min_samples: usize,
    max_allowed_delta_c: f32,
) -> Option<NativeValidationSummary> {
    if samples.is_empty() {
        return None;
    }
    let mut native_min = f32::INFINITY;
    let mut native_max = f32::NEG_INFINITY;
    let mut max_latency = 0u128;
    let mut deltas = Vec::new();
    let mut standalone = 0usize;

    for s in samples {
        if !s.native_temp_c.is_finite()
            || !(NATIVE_CPU_TEMP_MIN_C..=NATIVE_CPU_TEMP_MAX_C).contains(&s.native_temp_c)
        {
            return None;
        }
        native_min = native_min.min(s.native_temp_c);
        native_max = native_max.max(s.native_temp_c);
        max_latency = max_latency.max(s.read_latency_us);
        match s.hwinfo_temp_c {
            Some(ht) if ht.is_finite() => deltas.push((s.native_temp_c - ht).abs()),
            _ => standalone += 1,
        }
    }

    let paired = deltas.len();
    let (avg_delta, max_delta) = if paired > 0 {
        let sum: f32 = deltas.iter().sum();
        let max_d = deltas.iter().copied().fold(0.0f32, f32::max);
        (Some(sum / paired as f32), Some(max_d))
    } else {
        (None, None)
    };

    let parity_passed =
        paired >= min_samples && max_delta.is_some_and(|d| d <= max_allowed_delta_c);
    let standalone_passed = standalone >= min_samples;

    Some(NativeValidationSummary {
        total_samples: samples.len(),
        paired_samples: paired,
        standalone_samples: standalone,
        native_min_c: native_min,
        native_max_c: native_max,
        avg_abs_delta_c: avg_delta,
        max_abs_delta_c: max_delta,
        max_read_latency_us: max_latency,
        parity_passed,
        standalone_passed,
    })
}
