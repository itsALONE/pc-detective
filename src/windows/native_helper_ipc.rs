//! Hardened split-privilege IPC and read-only anti-cheat guard for `pcdx-sensor-helper.exe`.
//!
//! Security & Least-Privilege Architecture:
//! - Main `pc-detective-x.exe` stays a standard non-elevated user process at all times.
//! - `pcdx-sensor-helper.exe` runs elevated ONLY on explicit user UAC consent (`ShellExecuteExW("runas")`)
//!   and NEVER weakens `\\.\PawnIO` device ACL/SDDL permissions, NEVER creates a SYSTEM service or
//!   scheduled task, and NEVER accepts MSR addresses, IOCTL names, or write operations over IPC.
//! - Defense-in-depth Named Pipe boundary:
//!   1. `FILE_FLAG_FIRST_PIPE_INSTANCE | PIPE_REJECT_REMOTE_CLIENTS` (blocks pipe squatting & remote SMB).
//!   2. Explicit DACL restricted solely to the parent process's User SID + `BA` + `SY`.
//!   3. Kernel peer verification (`GetNamedPipeClientProcessId`) pinned to exact parent PID,
//!      process creation timestamp (`GetProcessTimes` anti-PID-recycling), and full executable path.
//!   4. Constant-time 128-bit CNG random session token (`BCryptGenRandom`), handed off via a one-time
//!      owner-only file immediately zeroized and deleted by the helper (never passed on the command line).
//!   5. Fixed-size binary wire frames (`32`-byte request, `64`-byte read-only response) with zero
//!      dynamic deserialization, strict opcode allowlist (`ReadSnapshot`, `Shutdown`), and instant
//!      parent-death watchdog (`WaitForMultipleObjects` on parent `SYNCHRONIZE` handle).

use crate::windows::native_cpu_sensor::{
    detect_running_games_or_anticheat, IntelDtsSample, NATIVE_CPU_TEMP_MAX_C, NATIVE_CPU_TEMP_MIN_C,
};
use std::path::{Path, PathBuf};

/// Fixed 4-byte wire magic (`"PDXH"`).
pub const HELPER_IPC_MAGIC: u32 = u32::from_le_bytes(*b"PDXH");
/// Wire protocol version.
pub const HELPER_IPC_VERSION: u16 = 1;
/// Exact wire length of a client -> helper request frame (zero MSR/IOCTL parameters).
pub const HELPER_REQUEST_BYTES: usize = 32;
/// Exact wire length of a helper -> client read-only telemetry response frame.
pub const HELPER_RESPONSE_BYTES: usize = 64;

/// Strictly allowlisted client commands (no MSR address, no IOCTL name, no write command).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum HelperOpcode {
    /// Request the current read-only Intel CPU Package DTS temperature snapshot.
    ReadSnapshot = 1,
    /// Gracefully tear down the helper, close `\\.\PawnIO`, and exit.
    Shutdown = 2,
}

impl HelperOpcode {
    pub fn from_u16(v: u16) -> Option<Self> {
        match v {
            1 => Some(Self::ReadSnapshot),
            2 => Some(Self::Shutdown),
            _ => None,
        }
    }
}

/// Fixed status codes returned by `pcdx-sensor-helper.exe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum HelperStatusCode {
    Ok = 0,
    PausedForGameOrAntiCheat = 1,
    DriverNotInstalled = 2,
    ReadError = 3,
    ShuttingDown = 4,
    Unauthorized = 5,
}

impl HelperStatusCode {
    pub fn from_u16(v: u16) -> Option<Self> {
        match v {
            0 => Some(Self::Ok),
            1 => Some(Self::PausedForGameOrAntiCheat),
            2 => Some(Self::DriverNotInstalled),
            3 => Some(Self::ReadError),
            4 => Some(Self::ShuttingDown),
            5 => Some(Self::Unauthorized),
            _ => None,
        }
    }
}

/// Fixed 32-byte authenticated client request (no MSR or IOCTL parameters exist in this schema).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperRequest {
    pub opcode: HelperOpcode,
    pub seq: u64,
    pub token: [u8; 16],
}

impl HelperRequest {
    pub fn encode(&self) -> [u8; HELPER_REQUEST_BYTES] {
        let mut buf = [0u8; HELPER_REQUEST_BYTES];
        buf[0..4].copy_from_slice(&HELPER_IPC_MAGIC.to_le_bytes());
        buf[4..6].copy_from_slice(&HELPER_IPC_VERSION.to_le_bytes());
        buf[6..8].copy_from_slice(&(self.opcode as u16).to_le_bytes());
        buf[8..16].copy_from_slice(&self.seq.to_le_bytes());
        buf[16..32].copy_from_slice(&self.token);
        buf
    }

    pub fn decode(buf: &[u8]) -> Result<Self, &'static str> {
        if buf.len() != HELPER_REQUEST_BYTES {
            return Err("Invalid request length");
        }
        let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if magic != HELPER_IPC_MAGIC {
            return Err("Invalid request magic");
        }
        let version = u16::from_le_bytes([buf[4], buf[5]]);
        if version != HELPER_IPC_VERSION {
            return Err("Unsupported request protocol version");
        }
        let raw_op = u16::from_le_bytes([buf[6], buf[7]]);
        let opcode = HelperOpcode::from_u16(raw_op).ok_or("Rejected unknown opcode")?;
        let seq = u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]);
        let mut token = [0u8; 16];
        token.copy_from_slice(&buf[16..32]);
        Ok(Self { opcode, seq, token })
    }
}

/// Fixed 64-byte read-only telemetry response returned by `pcdx-sensor-helper.exe`.
#[derive(Debug, Clone, PartialEq)]
pub struct HelperThermalSnapshot {
    pub status: HelperStatusCode,
    pub temp_c: f32,
    pub tj_max_c: i32,
    pub tcc_offset_c: i32,
    pub digital_readout_delta_c: i32,
    pub msr_source: u32,
    pub thermal_throttle_active: bool,
    pub prochot_active: bool,
    pub read_latency_us: u32,
    pub pawnio_version: u32,
    pub sample_seq: u64,
    pub timestamp_unix_ms: i64,
}

impl HelperThermalSnapshot {
    pub fn status_only(status: HelperStatusCode, seq: u64, now_ms: i64) -> Self {
        Self {
            status,
            temp_c: 0.0,
            tj_max_c: 0,
            tcc_offset_c: 0,
            digital_readout_delta_c: 0,
            msr_source: 0,
            thermal_throttle_active: false,
            prochot_active: false,
            read_latency_us: 0,
            pawnio_version: 0,
            sample_seq: seq,
            timestamp_unix_ms: now_ms,
        }
    }

    pub fn from_dts_sample(
        sample: &IntelDtsSample,
        read_latency_us: u32,
        pawnio_version: u32,
        sample_seq: u64,
        timestamp_unix_ms: i64,
    ) -> Self {
        Self {
            status: HelperStatusCode::Ok,
            temp_c: sample.temp_c,
            tj_max_c: sample.tj_max_c,
            tcc_offset_c: sample.tcc_offset_c,
            digital_readout_delta_c: sample.digital_readout_delta_c,
            msr_source: sample.msr_source,
            thermal_throttle_active: sample.thermal_throttle_active,
            prochot_active: sample.prochot_active,
            read_latency_us,
            pawnio_version,
            sample_seq,
            timestamp_unix_ms,
        }
    }

    pub fn to_dts_sample(&self) -> Option<IntelDtsSample> {
        use crate::windows::native_cpu_sensor::{
            ALLOWED_READONLY_THERMAL_MSRS, MSR_IA32_PACKAGE_THERM_STATUS,
        };
        if self.status != HelperStatusCode::Ok {
            return None;
        }
        if !self.temp_c.is_finite()
            || !(NATIVE_CPU_TEMP_MIN_C..=NATIVE_CPU_TEMP_MAX_C).contains(&self.temp_c)
        {
            return None;
        }
        if !(50..=130).contains(&self.tj_max_c) {
            return None;
        }
        if self.msr_source != 0 && !ALLOWED_READONLY_THERMAL_MSRS.contains(&self.msr_source) {
            return None;
        }
        Some(IntelDtsSample {
            temp_c: self.temp_c,
            tj_max_c: self.tj_max_c,
            tcc_offset_c: self.tcc_offset_c,
            digital_readout_delta_c: self.digital_readout_delta_c,
            thermal_throttle_active: self.thermal_throttle_active,
            prochot_active: self.prochot_active,
            msr_source: if self.msr_source == 0 {
                MSR_IA32_PACKAGE_THERM_STATUS
            } else {
                self.msr_source
            },
        })
    }

    pub fn encode(&self) -> [u8; HELPER_RESPONSE_BYTES] {
        let mut buf = [0u8; HELPER_RESPONSE_BYTES];
        let mut flags: u32 = 0;
        if self.thermal_throttle_active {
            flags |= 0x1;
        }
        if self.prochot_active {
            flags |= 0x2;
        }
        buf[0..4].copy_from_slice(&HELPER_IPC_MAGIC.to_le_bytes());
        buf[4..6].copy_from_slice(&HELPER_IPC_VERSION.to_le_bytes());
        buf[6..8].copy_from_slice(&(self.status as u16).to_le_bytes());
        buf[8..12].copy_from_slice(&self.temp_c.to_bits().to_le_bytes());
        buf[12..16].copy_from_slice(&self.tj_max_c.to_le_bytes());
        buf[16..20].copy_from_slice(&self.tcc_offset_c.to_le_bytes());
        buf[20..24].copy_from_slice(&self.digital_readout_delta_c.to_le_bytes());
        buf[24..28].copy_from_slice(&self.msr_source.to_le_bytes());
        buf[28..32].copy_from_slice(&flags.to_le_bytes());
        buf[32..36].copy_from_slice(&self.read_latency_us.to_le_bytes());
        buf[36..40].copy_from_slice(&self.pawnio_version.to_le_bytes());
        buf[40..48].copy_from_slice(&self.sample_seq.to_le_bytes());
        buf[48..56].copy_from_slice(&self.timestamp_unix_ms.to_le_bytes());
        // bytes 56..64 reserved (zeroed)
        buf
    }

    pub fn decode(buf: &[u8]) -> Result<Self, &'static str> {
        if buf.len() != HELPER_RESPONSE_BYTES {
            return Err("Invalid response length");
        }
        let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if magic != HELPER_IPC_MAGIC {
            return Err("Invalid response magic");
        }
        let version = u16::from_le_bytes([buf[4], buf[5]]);
        if version != HELPER_IPC_VERSION {
            return Err("Unsupported response protocol version");
        }
        let raw_status = u16::from_le_bytes([buf[6], buf[7]]);
        let status = HelperStatusCode::from_u16(raw_status).ok_or("Unknown response status")?;
        let temp_c = f32::from_bits(u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]));
        if status == HelperStatusCode::Ok
            && (!temp_c.is_finite()
                || !(NATIVE_CPU_TEMP_MIN_C..=NATIVE_CPU_TEMP_MAX_C).contains(&temp_c))
        {
            return Err("Response temperature out of physical bounds");
        }
        let tj_max_c = i32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
        let tcc_offset_c = i32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
        let digital_readout_delta_c = i32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]);
        let msr_source = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]);
        let flags = u32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]);
        let read_latency_us = u32::from_le_bytes([buf[32], buf[33], buf[34], buf[35]]);
        let pawnio_version = u32::from_le_bytes([buf[36], buf[37], buf[38], buf[39]]);
        let sample_seq = u64::from_le_bytes([
            buf[40], buf[41], buf[42], buf[43], buf[44], buf[45], buf[46], buf[47],
        ]);
        let timestamp_unix_ms = i64::from_le_bytes([
            buf[48], buf[49], buf[50], buf[51], buf[52], buf[53], buf[54], buf[55],
        ]);
        Ok(Self {
            status,
            temp_c,
            tj_max_c,
            tcc_offset_c,
            digital_readout_delta_c,
            msr_source,
            thermal_throttle_active: (flags & 0x1) != 0,
            prochot_active: (flags & 0x2) != 0,
            read_latency_us,
            pawnio_version,
            sample_seq,
            timestamp_unix_ms,
        })
    }
}

/// Constant-time 16-byte equality check for session authentication tokens.
pub fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff: u8 = 0;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

pub fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

pub fn decode_hex_exact<const N: usize>(hex: &str) -> Result<[u8; N], &'static str> {
    let trimmed = hex.trim();
    if trimmed.len() != N * 2 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Invalid hex length or characters");
    }
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        let pair = &trimmed[i * 2..i * 2 + 2];
        *slot = u8::from_str_radix(pair, 16).map_err(|_| "Hex parse error")?;
    }
    Ok(out)
}

/// Validates `pipe_id_hex` (strictly 16 ASCII hex chars) and returns the canonical local Named Pipe path.
pub fn build_helper_pipe_name(parent_pid: u32, pipe_id_hex: &str) -> Result<String, &'static str> {
    if parent_pid == 0 {
        return Err("Invalid parent PID 0");
    }
    let clean = pipe_id_hex.trim();
    if clean.len() != 16 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Invalid pipe_id_hex (must be exactly 16 ASCII hex chars)");
    }
    Ok(format!(
        r"\\.\pipe\PCDX_NativeThermal_{parent_pid}_{}",
        clean.to_ascii_lowercase()
    ))
}

/// Discovers `pcdx-sensor-helper.exe` next to the running `pc-detective-x.exe` (or in `tools\PawnIO\`).
/// Never searches PATH or arbitrary directories.
pub fn detect_helper_executable() -> Option<PathBuf> {
    let exe_dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    let candidates = [
        exe_dir.join("pcdx-sensor-helper.exe"),
        exe_dir
            .join("tools")
            .join("PawnIO")
            .join("pcdx-sensor-helper.exe"),
    ];
    candidates.into_iter().find(|p| p.is_file())
}

/// Read-only SCM check for active (running / start-pending) anti-cheat kernel drivers.
/// Uses `SC_MANAGER_ENUMERATE_SERVICE` + `SERVICE_QUERY_STATUS` — works as both standard user
/// and Administrator with zero PowerShell overhead and zero interference with any game or driver.
pub fn detect_running_anticheat_kernel_drivers() -> Vec<String> {
    #[cfg(target_os = "windows")]
    {
        use windows::core::PCWSTR;
        use windows::Win32::System::Services::{
            CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx,
            SC_MANAGER_ENUMERATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS,
            SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS_PROCESS,
        };

        const KNOWN_ANTICHEAT_DRIVERS: &[&str] = &[
            "EasyAntiCheat_EOSSys",
            "EasyAntiCheatSys",
            "EasyAntiCheat",
            "EasyAntiCheat_EOS",
            "vgk",
            "vgc",
            "FACEIT",
            "FACEIT_AC",
            "BEDaisy",
            "BEService",
            "atvi-randgrid_sr",
            "Randgrid",
            "EAAntiCheatService",
            "xhunter1",
            "HoYoKProtect",
            "mhyprot2",
            "ESEADriver2",
        ];

        let mut active = Vec::new();
        let Ok(scm) = (unsafe { OpenSCManagerW(None, None, SC_MANAGER_ENUMERATE_SERVICE) }) else {
            return vec!["SCM status unavailable".into()];
        };

        for &drv_name in KNOWN_ANTICHEAT_DRIVERS {
            let wide: Vec<u16> = drv_name.encode_utf16().chain(std::iter::once(0)).collect();
            let svc =
                match unsafe { OpenServiceW(scm, PCWSTR(wide.as_ptr()), SERVICE_QUERY_STATUS) } {
                    Ok(svc) => svc,
                    Err(e) => {
                        if e.code() != windows::core::HRESULT::from_win32(1060) {
                            active.push(format!("{drv_name} [status unavailable]"));
                        }
                        continue;
                    }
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
            }
            if !ok {
                active.push(format!("{drv_name} [status unavailable]"));
            }
            if ok
                && (status.dwCurrentState == SERVICE_RUNNING
                    || status.dwCurrentState == SERVICE_START_PENDING)
            {
                active.push(format!("{drv_name} [KernelDriver:Running]"));
            }
        }

        unsafe {
            let _ = CloseServiceHandle(scm);
        }
        active.sort();
        active
    }

    #[cfg(not(target_os = "windows"))]
    {
        Vec::new()
    }
}

/// Combined read-only guard checking BOTH active game/anti-cheat processes AND running anti-cheat kernel drivers.
pub fn detect_active_games_or_anticheat_all() -> Vec<String> {
    let mut found = detect_running_games_or_anticheat();
    found.extend(detect_running_anticheat_kernel_drivers());
    found.sort();
    found.dedup();
    found
}

/// Generates cryptographically strong random bytes via Windows CNG (`BCryptGenRandom`).
#[cfg(target_os = "windows")]
pub fn fill_secure_random(dest: &mut [u8]) -> Result<(), String> {
    use windows::Win32::Security::Cryptography::{
        BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
    };
    let status = unsafe { BCryptGenRandom(None, dest, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    if status.is_ok() {
        Ok(())
    } else {
        Err(format!(
            "BCryptGenRandom failed: NTSTATUS 0x{:08X}",
            status.0 as u32
        ))
    }
}

#[cfg(not(target_os = "windows"))]
pub fn fill_secure_random(_dest: &mut [u8]) -> Result<(), String> {
    Err("Windows CNG random generator is Windows-only".into())
}

/// Writes the one-time 128-bit session token + parent executable path into an owner-only file
/// (`D:P(A;;GA;;;<USER_SID>)(A;;GA;;;BA)(A;;GA;;;SY)`), never placing secrets on the command line.
#[cfg(target_os = "windows")]
pub fn write_session_handoff_file(
    path: &Path,
    token: &[u8; 16],
    parent_exe: &Path,
) -> Result<(), String> {
    use windows::core::{PCWSTR, PSTR};
    use windows::Win32::Foundation::{CloseHandle, LocalFree, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, WriteFile, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, FILE_GENERIC_WRITE,
        FILE_SHARE_READ,
    };

    let user_sid = query_process_user_sid_string(std::process::id())?;
    let sddl = format!("D:P(A;;GA;;;{user_sid})(A;;GA;;;BA)(A;;GA;;;SY)");
    let wide_sddl: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut raw_sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(wide_sddl.as_ptr()),
            SDDL_REVISION_1,
            &mut raw_sd,
            None,
        )
        .map_err(|e| format!("Failed to build handoff file DACL: {e}"))?;
    }

    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: raw_sd.0,
        bInheritHandle: false.into(),
    };
    let wide_path: Vec<u16> = path
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let handle_res = unsafe {
        CreateFileW(
            PCWSTR(wide_path.as_ptr()),
            FILE_GENERIC_WRITE.0,
            FILE_SHARE_READ,
            Some(&sa),
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_TEMPORARY,
            None,
        )
    };
    unsafe {
        let _ = LocalFree(HLOCAL(raw_sd.0));
    }

    let handle = handle_res.map_err(|e| format!("Failed to create handoff token file: {e}"))?;
    let payload = format!("{}\n{}\n", encode_hex_lower(token), parent_exe.display());
    let mut written = 0u32;
    let write_res =
        unsafe { WriteFile(handle, Some(payload.as_bytes()), Some(&mut written), None) };
    unsafe {
        let _ = CloseHandle(handle);
    }
    let _ = PSTR::null();
    write_res.map_err(|e| format!("Failed to write handoff token file: {e}"))?;
    if written as usize != payload.len() {
        return Err("Short write on session handoff file".into());
    }
    Ok(())
}

/// Overwrites a 16-byte session secret in memory using volatile writes so it does not linger after drop.
pub fn zeroize_bytes_16(buf: &mut [u8; 16]) {
    for slot in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(slot, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Verifies that the parent executable is `pc-detective-x.exe` co-located in the exact installation
/// directory of `pcdx-sensor-helper.exe` (or parent of `tools\PawnIO`), preventing cross-directory abuse.
pub fn validate_helper_parent_affinity(helper_exe: &Path, parent_exe: &Path) -> Result<(), String> {
    let parent_name_ok = parent_exe
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("pc-detective-x.exe"));
    if !parent_name_ok {
        return Err(format!(
            "Unauthorized parent executable filename '{}'",
            parent_exe.display()
        ));
    }
    let Some(parent_dir) = parent_exe.parent() else {
        return Err("Parent executable has no parent directory".into());
    };
    let Some(helper_dir) = helper_exe.parent() else {
        return Err("Helper executable has no parent directory".into());
    };

    if paths_match_ci(helper_dir, parent_dir) {
        return Ok(());
    }
    // Also allow helper placed under `<app_dir>\tools\PawnIO\pcdx-sensor-helper.exe`.
    let tools_pawnio = parent_dir.join("tools").join("PawnIO");
    if paths_match_ci(helper_dir, &tools_pawnio) {
        return Ok(());
    }
    Err(format!(
        "Parent executable '{}' is not co-located with helper '{}'",
        parent_exe.display(),
        helper_exe.display()
    ))
}

/// Reads the one-time session handoff file and IMMEDIATELY overwrites and deletes it from disk.
/// Rejects symlinks / NTFS reparse points and directories BEFORE reading or deleting to prevent
/// elevated arbitrary-file-delete attacks.
pub fn consume_session_handoff_file(path: &Path) -> Result<([u8; 16], PathBuf), String> {
    #[cfg(target_os = "windows")]
    {
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::{
            GetFileAttributesW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
            INVALID_FILE_ATTRIBUTES,
        };
        let wide: Vec<u16> = path
            .as_os_str()
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
        if attrs == INVALID_FILE_ATTRIBUTES {
            return Err("Session handoff file does not exist or is inaccessible".into());
        }
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
            return Err("Refused symlink/reparse-point session handoff file".into());
        }
        if (attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0 {
            return Err("Refused directory path as session handoff file".into());
        }
    }

    let content = std::fs::read_to_string(path)
        .map_err(|e| format!("Failed to read session handoff file: {e}"))?;
    // Best-effort zeroize + delete immediately regardless of parse outcome.
    let zeros = vec![b'0'; content.len().max(64)];
    let _ = std::fs::write(path, &zeros);
    let _ = std::fs::remove_file(path);

    let mut lines = content.lines();
    let token_hex = lines
        .next()
        .ok_or_else(|| "Missing session token line".to_string())?;
    let exe_line = lines
        .next()
        .ok_or_else(|| "Missing parent executable path line".to_string())?
        .trim();
    if exe_line.is_empty() {
        return Err("Empty parent executable path in handoff file".into());
    }
    let token = decode_hex_exact::<16>(token_hex).map_err(|e| e.to_string())?;
    Ok((token, PathBuf::from(exe_line)))
}

/// Queries the Windows User SID string (e.g. `S-1-5-21-...`) of a live process PID.
#[cfg(target_os = "windows")]
pub fn query_process_user_sid_string(pid: u32) -> Result<String, String> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, LocalFree, HLOCAL};
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        .map_err(|e| format!("OpenProcess(PID {pid}) failed: {e}"))?;
    let mut tok = windows::Win32::Foundation::HANDLE::default();
    let tok_res = unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY, &mut tok) };
    unsafe {
        let _ = CloseHandle(proc_handle);
    }
    tok_res.map_err(|e| format!("OpenProcessToken(PID {pid}) failed: {e}"))?;

    let mut needed = 0u32;
    let _ = unsafe { GetTokenInformation(tok, TokenUser, None, 0, &mut needed) };
    if needed == 0 {
        unsafe {
            let _ = CloseHandle(tok);
        }
        return Err("GetTokenInformation(TokenUser) returned size 0".into());
    }
    let mut buf = vec![0u8; needed as usize];
    let info_res = unsafe {
        GetTokenInformation(
            tok,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            needed,
            &mut needed,
        )
    };
    unsafe {
        let _ = CloseHandle(tok);
    }
    info_res.map_err(|e| format!("GetTokenInformation(TokenUser) failed: {e}"))?;

    let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    let mut sid_pwstr = PWSTR::null();
    unsafe {
        ConvertSidToStringSidW(token_user.User.Sid, &mut sid_pwstr)
            .map_err(|e| format!("ConvertSidToStringSidW failed: {e}"))?;
    }
    let sid_string = unsafe { sid_pwstr.to_string() }.unwrap_or_default();
    unsafe {
        let _ = LocalFree(HLOCAL(sid_pwstr.0.cast()));
    }
    if sid_string.is_empty() || !sid_string.starts_with("S-1-") {
        return Err(format!("Unexpected User SID format: '{sid_string}'"));
    }
    Ok(sid_string)
}

/// Queries the full Win32 executable path and creation timestamp (`FILETIME` as `u64`) of a process.
#[cfg(target_os = "windows")]
pub fn query_process_identity(pid: u32) -> Result<(PathBuf, u64), String> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, FILETIME};
    use windows::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        .map_err(|e| format!("OpenProcess(PID {pid}) failed: {e}"))?;

    let mut name_buf = vec![0u16; 1024];
    let mut name_len = name_buf.len() as u32;
    let name_res = unsafe {
        QueryFullProcessImageNameW(
            h,
            PROCESS_NAME_WIN32,
            PWSTR(name_buf.as_mut_ptr()),
            &mut name_len,
        )
    };

    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    let time_res = unsafe { GetProcessTimes(h, &mut creation, &mut exit, &mut kernel, &mut user) };

    unsafe {
        let _ = CloseHandle(h);
    }

    name_res.map_err(|e| format!("QueryFullProcessImageNameW(PID {pid}) failed: {e}"))?;
    time_res.map_err(|e| format!("GetProcessTimes(PID {pid}) failed: {e}"))?;

    let path_str = String::from_utf16_lossy(&name_buf[..name_len as usize]);
    let creation_u64 = ((creation.dwHighDateTime as u64) << 32) | (creation.dwLowDateTime as u64);
    Ok((PathBuf::from(path_str), creation_u64))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeHelperError {
    HelperExeNotFound,
    UserDeclinedUac,
    GameOrAntiCheatActive(String),
    LaunchFailed(String),
    NotConnected,
    IpcFailed(String),
}

/// Active authenticated client handle to a running `pcdx-sensor-helper.exe` session.
#[cfg(target_os = "windows")]
pub struct NativeHelperSession {
    pipe_name: String,
    token: [u8; 16],
    token_file: PathBuf,
    seq: u64,
    launched_at: std::time::Instant,
    connected_once: bool,
    helper_process_handle: Option<windows::Win32::Foundation::HANDLE>,
    expected_server_pid: Option<u32>,
}

#[cfg(target_os = "windows")]
unsafe impl Send for NativeHelperSession {}

#[cfg(target_os = "windows")]
impl NativeHelperSession {
    /// Creates an in-process test session pointing at a known local pipe (used by loopback IPC tests).
    pub fn from_existing_pipe_for_test(pipe_name: String, token: [u8; 16]) -> Self {
        Self {
            pipe_name,
            token,
            token_file: PathBuf::new(),
            seq: 0,
            launched_at: std::time::Instant::now(),
            connected_once: true,
            helper_process_handle: None,
            expected_server_pid: Some(std::process::id()),
        }
    }

    /// Creates a loopback test session pinned to an explicit expected server PID (for testing anti-squatting).
    pub fn from_existing_pipe_with_expected_pid_for_test(
        pipe_name: String,
        token: [u8; 16],
        expected_server_pid: u32,
    ) -> Self {
        Self {
            pipe_name,
            token,
            token_file: PathBuf::new(),
            seq: 0,
            launched_at: std::time::Instant::now(),
            connected_once: true,
            helper_process_handle: None,
            expected_server_pid: Some(expected_server_pid),
        }
    }

    /// Launches `pcdx-sensor-helper.exe` ONLY on explicit user consent through normal Windows UAC (`runas`).
    /// Never passes an untrusted DLL path across the UAC boundary (helper pins `%ProgramFiles%\PawnIO\PawnIOLib.dll`
    /// and its exact SHA-256 directly). Never modifies PawnIO ACLs or creates services/scheduled tasks.
    pub fn launch_with_explicit_uac(
        helper_exe: &Path,
        _dll_path: &Path,
        module_path: &Path,
    ) -> Result<Self, NativeHelperError> {
        use windows::core::PCWSTR;
        use windows::Win32::System::Threading::GetProcessId;
        use windows::Win32::UI::Shell::{
            ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
        };
        use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

        if !helper_exe.is_file() {
            return Err(NativeHelperError::HelperExeNotFound);
        }

        let blockers = detect_active_games_or_anticheat_all();
        if !blockers.is_empty() {
            return Err(NativeHelperError::GameOrAntiCheatActive(
                blockers.join(", "),
            ));
        }

        let parent_pid = std::process::id();
        let parent_exe = std::env::current_exe()
            .map_err(|e| NativeHelperError::LaunchFailed(format!("current_exe failed: {e}")))?;

        let mut pipe_id_bytes = [0u8; 8];
        fill_secure_random(&mut pipe_id_bytes).map_err(NativeHelperError::LaunchFailed)?;
        let pipe_id_hex = encode_hex_lower(&pipe_id_bytes);
        let pipe_name = build_helper_pipe_name(parent_pid, &pipe_id_hex)
            .map_err(|e| NativeHelperError::LaunchFailed(e.to_string()))?;

        let mut token = [0u8; 16];
        fill_secure_random(&mut token).map_err(NativeHelperError::LaunchFailed)?;

        let token_file = std::env::temp_dir().join(format!(
            "pcdx_helper_session_{parent_pid}_{pipe_id_hex}.tok"
        ));
        write_session_handoff_file(&token_file, &token, &parent_exe)
            .map_err(NativeHelperError::LaunchFailed)?;

        let params = format!(
            "--parent-pid {parent_pid} --pipe-id {pipe_id_hex} --session-file \"{}\" --module \"{}\"",
            token_file.display(),
            module_path.display()
        );
        let verb_w: Vec<u16> = "runas\0".encode_utf16().collect();
        let file_w: Vec<u16> = helper_exe
            .as_os_str()
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let params_w: Vec<u16> = params.encode_utf16().chain(std::iter::once(0)).collect();

        let mut sei = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
            lpVerb: PCWSTR(verb_w.as_ptr()),
            lpFile: PCWSTR(file_w.as_ptr()),
            lpParameters: PCWSTR(params_w.as_ptr()),
            nShow: SW_HIDE.0,
            ..Default::default()
        };

        let ok = unsafe { ShellExecuteExW(&mut sei).is_ok() };
        if !ok {
            let err = windows::core::Error::from_win32();
            let _ = std::fs::remove_file(&token_file);
            zeroize_bytes_16(&mut token);
            // ERROR_CANCELLED (1223 / 0x800704C7) => user clicked "No" on UAC prompt.
            if (err.code().0 as u32) == 0x8007_04C7 {
                return Err(NativeHelperError::UserDeclinedUac);
            }
            return Err(NativeHelperError::LaunchFailed(format!(
                "ShellExecuteExW(runas) failed: {err}"
            )));
        }

        let (helper_process_handle, expected_server_pid) = if !sei.hProcess.is_invalid() {
            let pid = unsafe { GetProcessId(sei.hProcess) };
            (Some(sei.hProcess), (pid != 0).then_some(pid))
        } else {
            (None, None)
        };

        Ok(Self {
            pipe_name,
            token,
            token_file,
            seq: 0,
            launched_at: std::time::Instant::now(),
            connected_once: false,
            helper_process_handle,
            expected_server_pid,
        })
    }

    pub fn is_starting(&self) -> bool {
        !self.connected_once && self.launched_at.elapsed() < std::time::Duration::from_secs(10)
    }

    pub fn is_helper_process_alive(&self) -> bool {
        use windows::Win32::Foundation::WAIT_TIMEOUT;
        use windows::Win32::System::Threading::WaitForSingleObject;
        if let Some(h) = self.helper_process_handle {
            unsafe { WaitForSingleObject(h, 0) == WAIT_TIMEOUT }
        } else {
            true
        }
    }

    /// Returns the helper process exit code if it has already terminated (`None` if still running).
    pub fn helper_exit_code(&self) -> Option<u32> {
        use windows::Win32::Foundation::STILL_ACTIVE;
        use windows::Win32::System::Threading::GetExitCodeProcess;
        let h = self.helper_process_handle?;
        let mut code = 0u32;
        if unsafe { GetExitCodeProcess(h, &mut code).is_ok() } && code != STILL_ACTIVE.0 as u32 {
            Some(code)
        } else {
            None
        }
    }

    /// Sends one authenticated fixed 32-byte request over the Named Pipe and decodes the 64-byte response.
    fn transact(
        &mut self,
        opcode: HelperOpcode,
    ) -> Result<HelperThermalSnapshot, NativeHelperError> {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{CloseHandle, ERROR_PIPE_BUSY};
        use windows::Win32::Storage::FileSystem::{
            CreateFileW, ReadFile, WriteFile, FILE_FLAGS_AND_ATTRIBUTES, FILE_GENERIC_READ,
            FILE_GENERIC_WRITE, FILE_SHARE_NONE, OPEN_EXISTING, SECURITY_IDENTIFICATION,
            SECURITY_SQOS_PRESENT,
        };
        use windows::Win32::System::Pipes::{
            GetNamedPipeServerProcessId, SetNamedPipeHandleState, WaitNamedPipeW,
            PIPE_READMODE_MESSAGE,
        };

        self.seq = self.seq.saturating_add(1);
        let req = HelperRequest {
            opcode,
            seq: self.seq,
            token: self.token,
        };
        let req_bytes = req.encode();

        let wide_pipe: Vec<u16> = self
            .pipe_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        // Bounded retry on ERROR_PIPE_BUSY so back-to-back single-instance pipe transactions
        // (e.g. poll immediately followed by Shutdown) never race the server's Disconnect/Connect cycle.
        let flags = FILE_FLAGS_AND_ATTRIBUTES(SECURITY_SQOS_PRESENT.0 | SECURITY_IDENTIFICATION.0);
        let open_deadline = std::time::Instant::now() + std::time::Duration::from_millis(250);
        let handle = loop {
            let _ = unsafe { WaitNamedPipeW(PCWSTR(wide_pipe.as_ptr()), 50) };
            match unsafe {
                CreateFileW(
                    PCWSTR(wide_pipe.as_ptr()),
                    (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    flags,
                    None,
                )
            } {
                Ok(h) => break h,
                Err(e)
                    if (e.code().0 as u32) == (0x8007_0000 | ERROR_PIPE_BUSY.0)
                        && std::time::Instant::now() < open_deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(e) => {
                    return Err(NativeHelperError::IpcFailed(format!(
                        "Pipe open failed: {e}"
                    )));
                }
            }
        };

        // Mutual Peer Authentication: verify the pipe server's kernel PID matches our exact launched
        // elevated helper BEFORE transmitting the 128-bit session token (defeats UAC-window pipe squatting).
        if let Some(expected_srv_pid) = self.expected_server_pid {
            let mut actual_srv_pid = 0u32;
            let pid_ok =
                unsafe { GetNamedPipeServerProcessId(handle, &mut actual_srv_pid).is_ok() };
            if !pid_ok || actual_srv_pid != expected_srv_pid {
                unsafe {
                    let _ = CloseHandle(handle);
                }
                return Err(NativeHelperError::IpcFailed(format!(
                    "Pipe server PID mismatch (actual={actual_srv_pid}, expected={expected_srv_pid})"
                )));
            }
        }

        let mode = PIPE_READMODE_MESSAGE;
        let _ = unsafe { SetNamedPipeHandleState(handle, Some(&mode), None, None) };

        let mut written = 0u32;
        let wr = unsafe { WriteFile(handle, Some(&req_bytes), Some(&mut written), None) };
        if let Err(e) = wr {
            unsafe {
                let _ = CloseHandle(handle);
            }
            return Err(NativeHelperError::IpcFailed(format!(
                "Pipe write failed: {e}"
            )));
        }
        if written as usize != HELPER_REQUEST_BYTES {
            unsafe {
                let _ = CloseHandle(handle);
            }
            return Err(NativeHelperError::IpcFailed("Short pipe write".into()));
        }

        let mut resp_buf = [0u8; HELPER_RESPONSE_BYTES];
        let mut read = 0u32;
        let rd = unsafe { ReadFile(handle, Some(&mut resp_buf), Some(&mut read), None) };
        unsafe {
            let _ = CloseHandle(handle);
        }
        rd.map_err(|e| NativeHelperError::IpcFailed(format!("Pipe read failed: {e}")))?;
        if read as usize != HELPER_RESPONSE_BYTES {
            return Err(NativeHelperError::IpcFailed(format!(
                "Unexpected response size ({read} bytes)"
            )));
        }

        let snap = HelperThermalSnapshot::decode(&resp_buf)
            .map_err(|e| NativeHelperError::IpcFailed(e.to_string()))?;
        self.connected_once = true;
        Ok(snap)
    }

    pub fn poll_snapshot(&mut self) -> Result<HelperThermalSnapshot, NativeHelperError> {
        self.transact(HelperOpcode::ReadSnapshot)
    }

    pub fn request_shutdown(&mut self) {
        let _ = self.transact(HelperOpcode::Shutdown);
        if !self.token_file.as_os_str().is_empty() {
            let _ = std::fs::remove_file(&self.token_file);
        }
    }
}

#[cfg(target_os = "windows")]
impl Drop for NativeHelperSession {
    fn drop(&mut self) {
        self.request_shutdown();
        zeroize_bytes_16(&mut self.token);
        if let Some(h) = self.helper_process_handle.take() {
            unsafe {
                let _ = windows::Win32::Foundation::CloseHandle(h);
            }
        }
    }
}

/// Hardened single-instance Named Pipe server used by `pcdx-sensor-helper.exe`.
/// Enforces:
/// 1. `FILE_FLAG_FIRST_PIPE_INSTANCE | PIPE_REJECT_REMOTE_CLIENTS`
/// 2. Parent-User-SID-only DACL (`D:P(A;;GRGW;;;<PARENT_USER_SID>)(A;;GA;;;BA)(A;;GA;;;SY)`)
/// 3. Kernel peer PID (`GetNamedPipeClientProcessId`) + `CreationTime` + `ImagePath` pinning
/// 4. Constant-time 128-bit token check + monotonic `seq` anti-replay + fixed 32-byte opcode validation
/// 5. Instant teardown when parent process exits (`SYNCHRONIZE` handle watchdog)
#[cfg(target_os = "windows")]
pub struct HardenedHelperPipeServer {
    pipe_handle: windows::Win32::Foundation::HANDLE,
    parent_handle: windows::Win32::Foundation::HANDLE,
    connect_event: windows::Win32::Foundation::HANDLE,
    expected_parent_pid: u32,
    expected_parent_creation: u64,
    expected_parent_exe: PathBuf,
    expected_token: [u8; 16],
    last_seen_seq: std::sync::atomic::AtomicU64,
}

#[cfg(target_os = "windows")]
unsafe impl Send for HardenedHelperPipeServer {}

#[cfg(target_os = "windows")]
impl HardenedHelperPipeServer {
    pub fn bind(
        pipe_name: &str,
        expected_parent_pid: u32,
        expected_parent_exe: PathBuf,
        expected_token: [u8; 16],
    ) -> Result<Self, String> {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{CloseHandle, LocalFree, HLOCAL, INVALID_HANDLE_VALUE};
        use windows::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
        use windows::Win32::Storage::FileSystem::{
            FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
        };
        use windows::Win32::System::Pipes::{
            CreateNamedPipeW, PIPE_READMODE_MESSAGE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_MESSAGE,
            PIPE_WAIT,
        };
        use windows::Win32::System::Threading::{
            CreateEventW, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
        };

        // Pin exact live parent identity (exe path + creation time + user SID).
        let (actual_exe, creation_time) = query_process_identity(expected_parent_pid)?;
        if !paths_match_ci(&actual_exe, &expected_parent_exe) {
            return Err(format!(
                "Parent executable mismatch (live='{}', expected='{}')",
                actual_exe.display(),
                expected_parent_exe.display()
            ));
        }
        let parent_user_sid = query_process_user_sid_string(expected_parent_pid)?;

        let parent_handle = unsafe {
            OpenProcess(
                PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                expected_parent_pid,
            )
        }
        .map_err(|e| format!("Failed to open parent watchdog handle: {e}"))?;

        let sddl = format!("D:P(A;;GRGW;;;{parent_user_sid})(A;;GA;;;BA)(A;;GA;;;SY)");
        let wide_sddl: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut raw_sd = PSECURITY_DESCRIPTOR::default();
        if let Err(e) = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(wide_sddl.as_ptr()),
                SDDL_REVISION_1,
                &mut raw_sd,
                None,
            )
        } {
            unsafe {
                let _ = CloseHandle(parent_handle);
            }
            return Err(format!("Failed to construct pipe security descriptor: {e}"));
        }

        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: raw_sd.0,
            bInheritHandle: false.into(),
        };
        let wide_pipe: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();
        let pipe_handle = unsafe {
            CreateNamedPipeW(
                PCWSTR(wide_pipe.as_ptr()),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                256,
                256,
                1000,
                Some(&sa),
            )
        };
        unsafe {
            let _ = LocalFree(HLOCAL(raw_sd.0));
        }

        if pipe_handle.is_invalid() || pipe_handle == INVALID_HANDLE_VALUE {
            let err = windows::core::Error::from_win32();
            unsafe {
                let _ = CloseHandle(parent_handle);
            }
            return Err(format!("CreateNamedPipeW failed: {err}"));
        }

        let connect_event = match unsafe { CreateEventW(None, true, false, None) } {
            Ok(ev) => ev,
            Err(e) => {
                unsafe {
                    let _ = CloseHandle(pipe_handle);
                    let _ = CloseHandle(parent_handle);
                }
                return Err(format!("CreateEventW failed: {e}"));
            }
        };

        Ok(Self {
            pipe_handle,
            parent_handle,
            connect_event,
            expected_parent_pid,
            expected_parent_creation: creation_time,
            expected_parent_exe: actual_exe,
            expected_token,
            last_seen_seq: std::sync::atomic::AtomicU64::new(0),
        })
    }

    pub fn is_parent_alive(&self) -> bool {
        use windows::Win32::Foundation::WAIT_TIMEOUT;
        use windows::Win32::System::Threading::WaitForSingleObject;
        unsafe { WaitForSingleObject(self.parent_handle, 0) == WAIT_TIMEOUT }
    }

    /// Waits up to `timeout_ms` for a client connection OR immediate parent process termination.
    /// Returns: `Ok(Some(req))` on authenticated request, `Ok(None)` on timeout (keep looping),
    /// or `Err("PARENT_EXITED")` when the parent process dies.
    pub fn accept_one_request<F>(&self, timeout_ms: u32, handler: F) -> Result<bool, String>
    where
        F: FnOnce(HelperRequest) -> HelperThermalSnapshot,
    {
        use windows::Win32::Foundation::{
            ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_PIPE_CONNECTED, WAIT_OBJECT_0,
        };
        use windows::Win32::Storage::FileSystem::{FlushFileBuffers, ReadFile, WriteFile};
        use windows::Win32::System::Pipes::{
            ConnectNamedPipe, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        };
        use windows::Win32::System::Threading::{ResetEvent, WaitForMultipleObjects};
        use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

        if !self.is_parent_alive() {
            return Err("PARENT_EXITED".into());
        }

        let _ = unsafe { ResetEvent(self.connect_event) };
        let mut ov = OVERLAPPED {
            hEvent: self.connect_event,
            ..Default::default()
        };

        let conn_res = unsafe { ConnectNamedPipe(self.pipe_handle, Some(&mut ov)) };
        let connected = match conn_res {
            Ok(()) => true,
            Err(e) => {
                let code = e.code().0 as u32;
                if code == (0x8007_0000 | ERROR_PIPE_CONNECTED.0) {
                    true
                } else if code == (0x8007_0000 | ERROR_NO_DATA.0) {
                    // A client opened and closed the pipe before ConnectNamedPipe ran; reset pipe cleanly.
                    let _ = unsafe { DisconnectNamedPipe(self.pipe_handle) };
                    return Ok(false);
                } else if code == (0x8007_0000 | ERROR_IO_PENDING.0) {
                    let handles = [self.connect_event, self.parent_handle];
                    let wait = unsafe { WaitForMultipleObjects(&handles, false, timeout_ms) };
                    if wait == WAIT_OBJECT_0 {
                        let mut dummy = 0u32;
                        unsafe {
                            GetOverlappedResult(self.pipe_handle, &ov, &mut dummy, true).is_ok()
                        }
                    } else if wait == windows::Win32::Foundation::WAIT_EVENT(WAIT_OBJECT_0.0 + 1) {
                        let _ = unsafe { CancelIoEx(self.pipe_handle, Some(&ov)) };
                        let mut dummy = 0u32;
                        let _ =
                            unsafe { GetOverlappedResult(self.pipe_handle, &ov, &mut dummy, true) };
                        return Err("PARENT_EXITED".into());
                    } else {
                        let _ = unsafe { CancelIoEx(self.pipe_handle, Some(&ov)) };
                        let mut dummy = 0u32;
                        // Synchronize kernel completion before `ov` leaves the stack; if a client connected
                        // during the cancel race, proceed to handle or disconnect cleanly.
                        if unsafe {
                            GetOverlappedResult(self.pipe_handle, &ov, &mut dummy, true).is_ok()
                        } {
                            true
                        } else {
                            return Ok(false);
                        }
                    }
                } else {
                    let _ = unsafe { DisconnectNamedPipe(self.pipe_handle) };
                    return Err(format!("ConnectNamedPipe failed: {e}"));
                }
            }
        };

        if !connected {
            return Ok(false);
        }

        // Strict Peer Authentication Layer: verify kernel client PID + creation time + image path.
        let mut client_pid = 0u32;
        let pid_ok =
            unsafe { GetNamedPipeClientProcessId(self.pipe_handle, &mut client_pid).is_ok() };
        let peer_authenticated = pid_ok
            && client_pid == self.expected_parent_pid
            && query_process_identity(client_pid)
                .map(|(p, c)| {
                    c == self.expected_parent_creation
                        && paths_match_ci(&p, &self.expected_parent_exe)
                })
                .unwrap_or(false);

        if !peer_authenticated {
            let _ = unsafe { DisconnectNamedPipe(self.pipe_handle) };
            return Ok(true);
        }

        // Read fixed 32-byte request with overlapped timeout (<= 500 ms).
        let mut req_buf = [0u8; HELPER_REQUEST_BYTES];
        let mut bytes_read = 0u32;
        let _ = unsafe { ResetEvent(self.connect_event) };
        let mut ov_rd = OVERLAPPED {
            hEvent: self.connect_event,
            ..Default::default()
        };
        let rd_ok = match unsafe {
            ReadFile(
                self.pipe_handle,
                Some(&mut req_buf),
                Some(&mut bytes_read),
                Some(&mut ov_rd),
            )
        } {
            Ok(()) => true,
            Err(e) if (e.code().0 as u32) == (0x8007_0000 | ERROR_IO_PENDING.0) => {
                let handles = [self.connect_event, self.parent_handle];
                let wait = unsafe { WaitForMultipleObjects(&handles, false, 500) };
                if wait == WAIT_OBJECT_0 {
                    unsafe {
                        GetOverlappedResult(self.pipe_handle, &ov_rd, &mut bytes_read, true).is_ok()
                    }
                } else {
                    let _ = unsafe { CancelIoEx(self.pipe_handle, Some(&ov_rd)) };
                    let _ = unsafe {
                        GetOverlappedResult(self.pipe_handle, &ov_rd, &mut bytes_read, true)
                    };
                    false
                }
            }
            Err(_) => false,
        };

        if rd_ok && bytes_read as usize == HELPER_REQUEST_BYTES {
            let now_ms = chrono::Utc::now().timestamp_millis();
            let resp = match HelperRequest::decode(&req_buf) {
                Ok(req) if ct_eq_16(&req.token, &self.expected_token) => {
                    let prev_seq = self
                        .last_seen_seq
                        .load(std::sync::atomic::Ordering::Acquire);
                    if req.seq > prev_seq {
                        self.last_seen_seq
                            .store(req.seq, std::sync::atomic::Ordering::Release);
                        handler(req)
                    } else {
                        // Reject replayed or out-of-order request sequence numbers.
                        HelperThermalSnapshot::status_only(
                            HelperStatusCode::Unauthorized,
                            0,
                            now_ms,
                        )
                    }
                }
                _ => HelperThermalSnapshot::status_only(HelperStatusCode::Unauthorized, 0, now_ms),
            };
            let resp_bytes = resp.encode();
            let mut written = 0u32;
            let _ = unsafe { ResetEvent(self.connect_event) };
            let mut ov_wr = OVERLAPPED {
                hEvent: self.connect_event,
                ..Default::default()
            };
            let wr_res = unsafe {
                WriteFile(
                    self.pipe_handle,
                    Some(&resp_bytes),
                    Some(&mut written),
                    Some(&mut ov_wr),
                )
            };
            if let Err(e) = wr_res {
                if (e.code().0 as u32) == (0x8007_0000 | ERROR_IO_PENDING.0) {
                    let handles = [self.connect_event, self.parent_handle];
                    if unsafe { WaitForMultipleObjects(&handles, false, 500) } == WAIT_OBJECT_0 {
                        let _ = unsafe {
                            GetOverlappedResult(self.pipe_handle, &ov_wr, &mut written, true)
                        };
                    } else {
                        let _ = unsafe { CancelIoEx(self.pipe_handle, Some(&ov_wr)) };
                        let _ = unsafe {
                            GetOverlappedResult(self.pipe_handle, &ov_wr, &mut written, true)
                        };
                    }
                }
            }
            let _ = unsafe { FlushFileBuffers(self.pipe_handle) };
        }

        let _ = unsafe { DisconnectNamedPipe(self.pipe_handle) };
        Ok(true)
    }
}

#[cfg(target_os = "windows")]
impl Drop for HardenedHelperPipeServer {
    fn drop(&mut self) {
        zeroize_bytes_16(&mut self.expected_token);
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(self.connect_event);
            let _ = windows::Win32::Foundation::CloseHandle(self.pipe_handle);
            let _ = windows::Win32::Foundation::CloseHandle(self.parent_handle);
        }
    }
}

fn paths_match_ci(a: &Path, b: &Path) -> bool {
    let na = a.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    let nb = b.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    na == nb
}
