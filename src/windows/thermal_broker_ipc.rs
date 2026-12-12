//! Experimental Demand-Start Windows Thermal Broker IPC & Lifecycle Policy (`PcdxThermalBroker`).
//!
//! Security & Least-Privilege Architecture:
//! - Main GUI (`pc-detective-x.exe`) remains 100% standard-user (`asInvoker`).
//! - Broker runs ONLY as a `SERVICE_DEMAND_START` (`Manual`) Windows Service installed exclusively
//!   under Administrator-writable `%ProgramFiles%\PC Detective X Thermal Broker\` (eliminating
//!   user-writable binary replacement LPE).
//! - Service DACL grants Interactive Users (`IU`) ONLY `SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS`
//!   (`RPWPLC`) — NEVER `SERVICE_CHANGE_CONFIG`, `WRITE_DAC`, `WRITE_OWNER`, or `DELETE`.
//! - Service runs with `SERVICE_SID_TYPE_UNRESTRICTED` (`1`) + minimal privilege
//!   (`SeChangeNotifyPrivilege` only, enforced by SCM `RequiredPrivileges` AND in-process
//!   startup stripping via `AdjustTokenPrivileges(SE_PRIVILEGE_REMOVED)`).
//!   NOTE on `SERVICE_SID_TYPE_RESTRICTED`: Windows attaches a write-restricted token whose
//!   `RestrictedSids` do not match official `\\.\PawnIO` (`D:P(A;;GA;;;SY)(A;;GA;;;BA)`), failing
//!   `SeAccessCheck` Pass 2 with `ERROR_ACCESS_DENIED (5)`. Using `SERVICE_SID_TYPE_UNRESTRICTED`
//!   keeps the unique per-service SID for auditability without weakening `\\.\PawnIO`.
//! - Never weakens `\\.\PawnIO` device SDDL (`SYSTEM` & `Administrators` only).
//! - Fixed 32-byte request / 64-byte response wire schema with ONLY `{ReadSnapshot=1, ReleaseClient=2}`:
//!   zero MSR address parameters, zero IOCTL names, zero write operations, zero file paths.
//! - Mutual anti-squatting & anti-impersonation authentication:
//!   - Server creates pipe with `FILE_FLAG_FIRST_PIPE_INSTANCE | PIPE_REJECT_REMOTE_CLIENTS` and explicit
//!     DACL mask `0x0012019B` (`IU`) — explicitly omitting `FILE_CREATE_PIPE_INSTANCE (0x0004)` —
//!     and verifies `GetNamedPipeClientProcessId`, interactive session (`SessionId != 0`), non-reparse
//!     `QueryFullProcessImageNameW` (`pc-detective-x.exe`), `CreationTime`, monotonic `seq == 1..`,
//!     bounded client table (`<= 8`), and per-client rate limit (`>= 100 ms`).
//!   - Client opens pipe with `SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS` (preventing token
//!     impersonation by any server) + `BROKER_PIPE_CLIENT_DESIRED_ACCESS (0x00100183)`, and verifies
//!     both `GetNamedPipeServerProcessId(pipe) == scm_service_pid` AND live SCM PID before sending.
//! - Automatic zero-residue stop: broker immediately closes `\\.\PawnIO` and transitions to `SERVICE_STOPPED`
//!   when the last client sends `ReleaseClient`, when all clients exit/crash, after `15s` idle, or
//!   immediately upon detecting any active game or anti-cheat process/kernel driver.

use crate::windows::native_cpu_sensor::{
    IntelDtsSample, ALLOWED_READONLY_THERMAL_MSRS, MSR_IA32_PACKAGE_THERM_STATUS,
};
use crate::windows::native_helper_ipc::{
    fill_secure_random, HelperStatusCode, HelperThermalSnapshot,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Windows Service internal name for the experimental demand-start read-only thermal broker.
pub const THERMAL_BROKER_SERVICE_NAME: &str = "PcdxThermalBroker";
/// Human-readable Windows Service display name.
pub const THERMAL_BROKER_DISPLAY_NAME: &str = "PC DETECTIVE X Read-Only Thermal Broker (On-Demand)";
/// Expected Administrator-only installation folder under `%ProgramFiles%`.
pub const THERMAL_BROKER_PROGRAMFILES_SUBDIR: &str = "PC Detective X Thermal Broker";
/// Expected broker executable basename.
pub const THERMAL_BROKER_EXE_NAME: &str = "pcdx-thermal-broker.exe";
/// Allowed client executable basename (strict least-privilege allowlist).
pub const ALLOWED_BROKER_CLIENT_EXE: &str = "pc-detective-x.exe";
/// Fixed local Named Pipe path served by `PcdxThermalBroker`.
pub const THERMAL_BROKER_PIPE_NAME: &str = r"\\.\pipe\pcdx_thermal_broker_v1";

/// Least-privilege Windows SCM Service DACL SDDL:
/// - `SY` (SYSTEM): full service control
/// - `BA` (Built-in Administrators): full service control + config + delete
/// - `IU` (Interactive Users): ONLY `RP` (START), `WP` (STOP), `LC` (QUERY_STATUS).
///   Explicitly omits `DC` (CHANGE_CONFIG), `WD` (WRITE_DAC), `WO` (WRITE_OWNER), `SD` (DELETE).
pub const THERMAL_BROKER_SERVICE_SDDL: &str =
    "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;RPWPLC;;;IU)";

pub const BROKER_PIPE_RIGHT_READ_DATA: u32 = 0x0000_0001;
pub const BROKER_PIPE_RIGHT_WRITE_DATA: u32 = 0x0000_0002;
pub const BROKER_PIPE_RIGHT_CREATE_INSTANCE: u32 = 0x0000_0004;
pub const BROKER_PIPE_RIGHT_READ_EA: u32 = 0x0000_0008;
pub const BROKER_PIPE_RIGHT_WRITE_EA: u32 = 0x0000_0010;
pub const BROKER_PIPE_RIGHT_READ_ATTRIBUTES: u32 = 0x0000_0080;
pub const BROKER_PIPE_RIGHT_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
pub const BROKER_PIPE_RIGHT_DELETE: u32 = 0x0001_0000;
pub const BROKER_PIPE_RIGHT_READ_CONTROL: u32 = 0x0002_0000;
pub const BROKER_PIPE_RIGHT_WRITE_DAC: u32 = 0x0004_0000;
pub const BROKER_PIPE_RIGHT_WRITE_OWNER: u32 = 0x0008_0000;
pub const BROKER_PIPE_RIGHT_SYNCHRONIZE: u32 = 0x0010_0000;

/// Explicit least-privilege Interactive User (`IU`) pipe access mask (`0x0012019B`):
/// grants read/write/attributes/EA/READ_CONTROL/SYNCHRONIZE while explicitly OMITTING
/// `FILE_CREATE_PIPE_INSTANCE (0x0004)`, `DELETE`, `WRITE_DAC`, and `WRITE_OWNER`.
pub const BROKER_PIPE_IU_ACCESS_MASK: u32 = BROKER_PIPE_RIGHT_SYNCHRONIZE
    | BROKER_PIPE_RIGHT_READ_CONTROL
    | BROKER_PIPE_RIGHT_READ_DATA
    | BROKER_PIPE_RIGHT_WRITE_DATA
    | BROKER_PIPE_RIGHT_READ_EA
    | BROKER_PIPE_RIGHT_WRITE_EA
    | BROKER_PIPE_RIGHT_READ_ATTRIBUTES
    | BROKER_PIPE_RIGHT_WRITE_ATTRIBUTES;

/// Exact client `CreateFileW` desired access (`0x00100183`) — strict subset of
/// `BROKER_PIPE_IU_ACCESS_MASK` that never requests `GENERIC_WRITE`/`FILE_CREATE_PIPE_INSTANCE`.
pub const BROKER_PIPE_CLIENT_DESIRED_ACCESS: u32 = BROKER_PIPE_RIGHT_SYNCHRONIZE
    | BROKER_PIPE_RIGHT_READ_DATA
    | BROKER_PIPE_RIGHT_WRITE_DATA
    | BROKER_PIPE_RIGHT_READ_ATTRIBUTES
    | BROKER_PIPE_RIGHT_WRITE_ATTRIBUTES;

/// Hardened Named Pipe DACL SDDL:
/// - `SY` / `BA`: Generic All
/// - `IU` (Locally logged-in Interactive Users): explicit `0x0012019B` (NO `FILE_CREATE_PIPE_INSTANCE`,
///   NO `DELETE`, NO `WRITE_DAC`, NO `WRITE_OWNER`, zero anonymous, zero network, zero AppContainer).
pub const THERMAL_BROKER_PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019B;;;IU)";
/// Upper bound on tracked concurrent client PIDs in `BrokerClientRegistry` (anti-memory-DoS).
pub const MAX_ACTIVE_BROKER_CLIENTS: usize = 8;
/// Only privilege permitted on the hardened `PcdxThermalBroker` process token.
pub const BROKER_ALLOWED_PRIVILEGE: &str = "SeChangeNotifyPrivilege";

/// Automatic idle shutdown timeout when no authenticated client polls the broker.
pub const THERMAL_BROKER_IDLE_TIMEOUT_SECS: u64 = 15;
/// Per-client minimum interval between consecutive `ReadSnapshot` polls (anti-DoS).
pub const THERMAL_BROKER_MIN_POLL_INTERVAL_MS: u64 = 100;

/// Fixed 32-byte broker request wire size (`PCDB` v2).
pub const BROKER_REQUEST_BYTES: usize = 32;
/// Fixed 64-byte broker response wire size (`PCDB` v2).
pub const BROKER_RESPONSE_BYTES: usize = 64;
const BROKER_WIRE_MAGIC: [u8; 4] = *b"PCDB";
const BROKER_WIRE_VERSION: u16 = 2;

/// Strict fixed read-only command set accepted by `PcdxThermalBroker`.
/// Intentionally contains ZERO MSR addresses, ZERO IOCTL strings, ZERO write commands, and ZERO file paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum BrokerOpcode {
    /// Request one read-only Intel CPU Package DTS temperature snapshot.
    ReadSnapshot = 1,
    /// Notify broker that this client is shutting down so broker can stop itself immediately if idle.
    ReleaseClient = 2,
}

impl BrokerOpcode {
    pub fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            1 => Some(Self::ReadSnapshot),
            2 => Some(Self::ReleaseClient),
            _ => None,
        }
    }
}

/// Fixed 32-byte read-only request sent from standard-user `pc-detective-x.exe` to `PcdxThermalBroker`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrokerRequest {
    pub opcode: BrokerOpcode,
    pub seq: u32,
    pub client_nonce: [u8; 16],
}

impl BrokerRequest {
    pub fn encode(&self) -> [u8; BROKER_REQUEST_BYTES] {
        let mut buf = [0u8; BROKER_REQUEST_BYTES];
        buf[0..4].copy_from_slice(&BROKER_WIRE_MAGIC);
        buf[4..6].copy_from_slice(&BROKER_WIRE_VERSION.to_le_bytes());
        buf[6..8].copy_from_slice(&(self.opcode as u16).to_le_bytes());
        buf[8..12].copy_from_slice(&self.seq.to_le_bytes());
        // bytes 12..16 reserved (must be 0)
        buf[16..32].copy_from_slice(&self.client_nonce);
        buf
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() != BROKER_REQUEST_BYTES || buf[0..4] != BROKER_WIRE_MAGIC {
            return None;
        }
        let ver = u16::from_le_bytes([buf[4], buf[5]]);
        if ver != BROKER_WIRE_VERSION {
            return None;
        }
        let opcode = BrokerOpcode::from_u16(u16::from_le_bytes([buf[6], buf[7]]))?;
        let seq = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        // Reject non-zero reserved bytes to block smuggling arbitrary parameters
        if buf[12..16] != [0u8; 4] {
            return None;
        }
        let mut client_nonce = [0u8; 16];
        client_nonce.copy_from_slice(&buf[16..32]);
        Some(Self {
            opcode,
            seq,
            client_nonce,
        })
    }
}

/// Fixed 64-byte response returned by `PcdxThermalBroker` (echoes `client_nonce` + `seq` to prevent spoofing).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrokerResponse {
    pub status: HelperStatusCode,
    pub seq: u32,
    pub client_nonce: [u8; 16],
    pub temp_milli_c: i32,
    pub tj_max_c: i16,
    pub tcc_offset_c: i16,
    pub digital_readout_delta_c: i16,
    pub flags: u16,
    pub msr_source: u32,
    pub read_latency_us: u32,
    pub pawnio_version_packed: u32,
    pub timestamp_unix_ms: i64,
}

impl BrokerResponse {
    pub fn from_dts_sample(
        seq: u32,
        client_nonce: [u8; 16],
        sample: &IntelDtsSample,
        read_latency_us: u32,
        pawnio_version_packed: u32,
        timestamp_unix_ms: i64,
    ) -> Self {
        let mut flags = 0u16;
        if sample.thermal_throttle_active {
            flags |= 0x01;
        }
        if sample.prochot_active {
            flags |= 0x02;
        }
        Self {
            status: HelperStatusCode::Ok,
            seq,
            client_nonce,
            temp_milli_c: (sample.temp_c * 1000.0).round() as i32,
            tj_max_c: sample.tj_max_c as i16,
            tcc_offset_c: sample.tcc_offset_c as i16,
            digital_readout_delta_c: sample.digital_readout_delta_c as i16,
            flags,
            msr_source: sample.msr_source,
            read_latency_us,
            pawnio_version_packed,
            timestamp_unix_ms,
        }
    }

    pub fn status_only(
        status: HelperStatusCode,
        seq: u32,
        client_nonce: [u8; 16],
        timestamp_unix_ms: i64,
    ) -> Self {
        Self {
            status,
            seq,
            client_nonce,
            temp_milli_c: 0,
            tj_max_c: 0,
            tcc_offset_c: 0,
            digital_readout_delta_c: 0,
            flags: 0,
            msr_source: 0,
            read_latency_us: 0,
            pawnio_version_packed: 0,
            timestamp_unix_ms,
        }
    }

    pub fn to_helper_snapshot(&self) -> HelperThermalSnapshot {
        HelperThermalSnapshot {
            status: self.status,
            temp_c: self.temp_milli_c as f32 / 1000.0,
            tj_max_c: self.tj_max_c as i32,
            tcc_offset_c: self.tcc_offset_c as i32,
            digital_readout_delta_c: self.digital_readout_delta_c as i32,
            thermal_throttle_active: (self.flags & 0x01) != 0,
            prochot_active: (self.flags & 0x02) != 0,
            msr_source: self.msr_source,
            read_latency_us: self.read_latency_us,
            pawnio_version: self.pawnio_version_packed,
            sample_seq: self.seq as u64,
            timestamp_unix_ms: self.timestamp_unix_ms,
        }
    }

    pub fn to_dts_sample(&self) -> Option<IntelDtsSample> {
        if self.status != HelperStatusCode::Ok {
            return None;
        }
        let temp_c = self.temp_milli_c as f32 / 1000.0;
        if !(5.0..=125.0).contains(&temp_c) {
            return None;
        }
        if !(50..=130).contains(&self.tj_max_c) {
            return None;
        }
        if self.msr_source != 0 && !ALLOWED_READONLY_THERMAL_MSRS.contains(&self.msr_source) {
            return None;
        }
        Some(IntelDtsSample {
            temp_c,
            tj_max_c: self.tj_max_c as i32,
            tcc_offset_c: self.tcc_offset_c as i32,
            digital_readout_delta_c: self.digital_readout_delta_c as i32,
            thermal_throttle_active: (self.flags & 0x01) != 0,
            prochot_active: (self.flags & 0x02) != 0,
            msr_source: if self.msr_source == 0 {
                MSR_IA32_PACKAGE_THERM_STATUS
            } else {
                self.msr_source
            },
        })
    }

    pub fn encode(&self) -> [u8; BROKER_RESPONSE_BYTES] {
        let mut buf = [0u8; BROKER_RESPONSE_BYTES];
        buf[0..4].copy_from_slice(&BROKER_WIRE_MAGIC);
        buf[4..6].copy_from_slice(&BROKER_WIRE_VERSION.to_le_bytes());
        buf[6..8].copy_from_slice(&(self.status as u16).to_le_bytes());
        buf[8..12].copy_from_slice(&self.seq.to_le_bytes());
        buf[12..28].copy_from_slice(&self.client_nonce);
        buf[28..32].copy_from_slice(&self.temp_milli_c.to_le_bytes());
        buf[32..34].copy_from_slice(&self.tj_max_c.to_le_bytes());
        buf[34..36].copy_from_slice(&self.tcc_offset_c.to_le_bytes());
        buf[36..38].copy_from_slice(&self.digital_readout_delta_c.to_le_bytes());
        buf[38..40].copy_from_slice(&self.flags.to_le_bytes());
        buf[40..44].copy_from_slice(&self.msr_source.to_le_bytes());
        buf[44..48].copy_from_slice(&self.read_latency_us.to_le_bytes());
        buf[48..52].copy_from_slice(&self.pawnio_version_packed.to_le_bytes());
        buf[52..60].copy_from_slice(&self.timestamp_unix_ms.to_le_bytes());
        // bytes 60..64 reserved zero
        buf
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() != BROKER_RESPONSE_BYTES || buf[0..4] != BROKER_WIRE_MAGIC {
            return None;
        }
        let ver = u16::from_le_bytes([buf[4], buf[5]]);
        if ver != BROKER_WIRE_VERSION {
            return None;
        }
        let status = HelperStatusCode::from_u16(u16::from_le_bytes([buf[6], buf[7]]))?;
        let seq = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        // Reject non-zero reserved trailing bytes for encode/decode symmetry.
        if buf[60..64] != [0u8; 4] {
            return None;
        }
        let mut client_nonce = [0u8; 16];
        client_nonce.copy_from_slice(&buf[12..28]);
        Some(Self {
            status,
            seq,
            client_nonce,
            temp_milli_c: i32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]),
            tj_max_c: i16::from_le_bytes([buf[32], buf[33]]),
            tcc_offset_c: i16::from_le_bytes([buf[34], buf[35]]),
            digital_readout_delta_c: i16::from_le_bytes([buf[36], buf[37]]),
            flags: u16::from_le_bytes([buf[38], buf[39]]),
            msr_source: u32::from_le_bytes([buf[40], buf[41], buf[42], buf[43]]),
            read_latency_us: u32::from_le_bytes([buf[44], buf[45], buf[46], buf[47]]),
            pawnio_version_packed: u32::from_le_bytes([buf[48], buf[49], buf[50], buf[51]]),
            timestamp_unix_ms: i64::from_le_bytes([
                buf[52], buf[53], buf[54], buf[55], buf[56], buf[57], buf[58], buf[59],
            ]),
        })
    }
}

/// Validates that the broker executable path sits strictly inside Administrator-only `%ProgramFiles%\PC Detective X Thermal Broker\`.
/// Rejects `%LOCALAPPDATA%`, `%TEMP%`, UNC paths, and `..` path traversal to prevent standard-user binary-replacement LPE.
pub fn is_admin_only_broker_install_path(exe_path: &Path, program_files: &Path) -> bool {
    let raw = exe_path.to_string_lossy();
    if raw.starts_with(r"\\") || raw.contains("..") {
        return false;
    }
    let norm_exe = raw.replace('/', "\\").to_ascii_lowercase();
    let norm_pf = program_files
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    if norm_pf.is_empty() || norm_pf.starts_with(r"\\") {
        return false;
    }
    let expected = format!(
        r"{norm_pf}\{}\{}",
        THERMAL_BROKER_PROGRAMFILES_SUBDIR.to_ascii_lowercase(),
        THERMAL_BROKER_EXE_NAME
    );
    norm_exe == expected
}

/// Returns the strictly pinned Administrator-only path for `IntelMSR.bin` bundled with the broker
/// (`%ProgramFiles%\PC Detective X Thermal Broker\tools\PawnIO\modules\IntelMSR.bin`).
pub fn trusted_broker_intel_msr_path(program_files: &Path) -> PathBuf {
    program_files
        .join(THERMAL_BROKER_PROGRAMFILES_SUBDIR)
        .join("tools")
        .join("PawnIO")
        .join("modules")
        .join("IntelMSR.bin")
}

/// Returns `true` if `path` or any existing ancestor directory (excluding drive root `C:\`) is an
/// NTFS reparse point / junction / symlink, blocking elevated file-redirection attacks.
pub fn path_or_ancestors_have_reparse_point(path: &Path) -> Result<bool, String> {
    #[cfg(target_os = "windows")]
    {
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::{
            GetFileAttributesW, FILE_ATTRIBUTE_REPARSE_POINT, INVALID_FILE_ATTRIBUTES,
        };

        for ancestor in path.ancestors() {
            let s = ancestor.as_os_str().to_string_lossy();
            if s.is_empty() || (s.len() <= 3 && (s.ends_with('\\') || s.ends_with('/'))) {
                continue;
            }
            let wide: Vec<u16> = ancestor
                .as_os_str()
                .to_string_lossy()
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
            if attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
                return Ok(true);
            }
        }
        Ok(false)
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = path;
        Ok(false)
    }
}

/// Validates that a connecting client image path is a local executable matching the strict allowlist
/// (`pc-detective-x.exe`), rejecting UNC paths, traversal, and NTFS Alternate Data Streams.
pub fn validate_broker_client_image(
    client_exe: &Path,
    allowed_exe_name: &str,
) -> Result<(), String> {
    let raw = client_exe.to_string_lossy();
    if raw.is_empty()
        || raw.starts_with(r"\\")
        || raw.contains("..")
        || raw.get(2..).is_some_and(|rest| rest.contains(':'))
    {
        return Err(format!(
            "Rejected non-local, ADS, or malformed client path '{raw}'"
        ));
    }
    let file_name = client_exe
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "Client image path missing executable basename".to_string())?;
    if !file_name.eq_ignore_ascii_case(allowed_exe_name) {
        return Err(format!(
            "Unauthorized broker client '{file_name}' (only '{allowed_exe_name}' is permitted)"
        ));
    }
    Ok(())
}

/// Windows Service SID type posture evaluated against `\\.\PawnIO`'s `D:P(A;;GA;;;SY)(A;;GA;;;BA)` DACL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceSidTypePolicy {
    None = 0,
    Unrestricted = 1,
    Restricted = 3,
}

/// Models Windows `SeAccessCheck` compatibility against official `\\.\PawnIO` SDDL
/// `D:P(A;;GA;;;SY)(A;;GA;;;BA)`. `SERVICE_SID_TYPE_RESTRICTED` attaches a write-restricted token
/// (`NT SERVICE\PcdxThermalBroker`, `Everyone`, `S-1-5-33`) that fails Pass 2 with `ERROR_ACCESS_DENIED (5)`.
pub fn evaluate_pawnio_device_access_compatibility(
    sid_type: ServiceSidTypePolicy,
) -> Result<(), String> {
    match sid_type {
        ServiceSidTypePolicy::Unrestricted => Ok(()),
        ServiceSidTypePolicy::Restricted => Err(
            "SERVICE_SID_TYPE_RESTRICTED fails SeAccessCheck Pass 2 against \\\\.\\PawnIO (D:P(A;;GA;;;SY)(A;;GA;;;BA)) with ERROR_ACCESS_DENIED (5); use SERVICE_SID_TYPE_UNRESTRICTED + SeChangeNotifyPrivilege-only + in-process privilege stripping.".into(),
        ),
        ServiceSidTypePolicy::None => Err(
            "SERVICE_SID_TYPE_NONE omits per-service SID auditing; use SERVICE_SID_TYPE_UNRESTRICTED.".into(),
        ),
    }
}

/// Snapshot of a process token's restriction flag and remaining privilege names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessTokenPosture {
    pub is_restricted: bool,
    pub privileges: Vec<String>,
}

/// Verifies that the broker's effective token is non-restricted (compatible with `\\.\PawnIO`)
/// and holds ZERO privileges beyond `SeChangeNotifyPrivilege`.
pub fn evaluate_broker_token_posture(posture: &ProcessTokenPosture) -> Result<(), String> {
    if posture.is_restricted {
        return Err(
            "Token is restricted (SERVICE_SID_TYPE_RESTRICTED breaks \\\\.\\PawnIO access).".into(),
        );
    }
    let forbidden: Vec<&str> = posture
        .privileges
        .iter()
        .map(String::as_str)
        .filter(|p| !p.eq_ignore_ascii_case(BROKER_ALLOWED_PRIVILEGE))
        .collect();
    if !forbidden.is_empty() {
        return Err(format!(
            "Forbidden privileges remain on broker token: {}",
            forbidden.join(", ")
        ));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
mod token_security {
    use super::{evaluate_broker_token_posture, ProcessTokenPosture, BROKER_ALLOWED_PRIVILEGE};
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, LUID};
    use windows::Win32::Security::{
        AdjustTokenPrivileges, GetTokenInformation, IsTokenRestricted, LookupPrivilegeNameW,
        TokenPrivileges, TokenRestrictedSids, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_REMOVED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_GROUPS, TOKEN_INFORMATION_CLASS, TOKEN_PRIVILEGES,
        TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    fn query_token_info_u64s(
        token: HANDLE,
        class: TOKEN_INFORMATION_CLASS,
    ) -> Result<Vec<u64>, String> {
        let mut needed = 0u32;
        let first = unsafe { GetTokenInformation(token, class, None, 0, &mut needed) };
        match first {
            Ok(()) => {}
            Err(err) if err.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult() && needed > 0 => {}
            Err(err) => return Err(format!("GetTokenInformation(size) failed: {err}")),
        }
        let words = (needed as usize).max(16).div_ceil(8);
        let mut buf = vec![0u64; words];
        let mut actual = 0u32;
        unsafe {
            GetTokenInformation(
                token,
                class,
                Some(buf.as_mut_ptr().cast::<std::ffi::c_void>()),
                (buf.len() * 8) as u32,
                &mut actual,
            )
        }
        .map_err(|e| format!("GetTokenInformation(data) failed: {e}"))?;
        let used_words = (actual as usize).div_ceil(8);
        buf.truncate(used_words.min(buf.len()));
        Ok(buf)
    }

    fn is_token_restricted_handle(token: HANDLE) -> Result<bool, String> {
        let buf = query_token_info_u64s(token, TokenRestrictedSids)?;
        let byte_len = buf.len() * 8;
        if byte_len < std::mem::size_of::<u32>() {
            return Err("TokenRestrictedSids buffer shorter than GroupCount".into());
        }
        let header = buf.as_ptr().cast::<TOKEN_GROUPS>();
        let group_count = unsafe { (*header).GroupCount };
        Ok(group_count > 0 || unsafe { IsTokenRestricted(token).is_ok() })
    }

    fn enumerate_token_privileges(token: HANDLE) -> Result<Vec<(LUID, String)>, String> {
        let buf = query_token_info_u64s(token, TokenPrivileges)?;
        let byte_len = buf.len() * 8;
        if byte_len < std::mem::size_of::<u32>() {
            return Err("TokenPrivileges buffer shorter than PrivilegeCount".into());
        }
        let header = buf.as_ptr().cast::<TOKEN_PRIVILEGES>();
        let count = unsafe { (*header).PrivilegeCount } as usize;
        let first_elem = unsafe { std::ptr::addr_of!((*header).Privileges[0]) };
        let header_offset = (first_elem as usize).saturating_sub(header as usize);
        let max_elems =
            byte_len.saturating_sub(header_offset) / std::mem::size_of::<LUID_AND_ATTRIBUTES>();
        let slice = unsafe { std::slice::from_raw_parts(first_elem, count.min(max_elems)) };

        let mut out = Vec::with_capacity(slice.len());
        let mut name_buf = vec![0u16; 128];
        for entry in slice {
            let mut cch = name_buf.len() as u32;
            let name = if unsafe {
                LookupPrivilegeNameW(
                    PCWSTR::null(),
                    &entry.Luid,
                    PWSTR(name_buf.as_mut_ptr()),
                    &mut cch,
                )
            }
            .is_ok()
            {
                String::from_utf16_lossy(&name_buf[..cch as usize])
            } else {
                format!(
                    "LUID(0x{:08X},0x{:08X})",
                    entry.Luid.HighPart, entry.Luid.LowPart
                )
            };
            out.push((entry.Luid, name));
        }
        Ok(out)
    }

    fn inspect_token_posture_from_handle(token: HANDLE) -> Result<ProcessTokenPosture, String> {
        let is_restricted = is_token_restricted_handle(token)?;
        let privileges = enumerate_token_privileges(token)?
            .into_iter()
            .map(|(_, name)| name)
            .collect();
        Ok(ProcessTokenPosture {
            is_restricted,
            privileges,
        })
    }

    pub fn inspect_current_process_token_posture() -> Result<ProcessTokenPosture, String> {
        let mut token = HANDLE::default();
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
            .map_err(|e| format!("OpenProcessToken(TOKEN_QUERY) failed: {e}"))?;
        let res = inspect_token_posture_from_handle(token);
        unsafe {
            let _ = CloseHandle(token);
        }
        res
    }

    pub fn harden_and_verify_broker_process_token() -> Result<ProcessTokenPosture, String> {
        let mut token = HANDLE::default();
        unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES,
                &mut token,
            )
        }
        .map_err(|e| format!("OpenProcessToken(QUERY|ADJUST_PRIVILEGES) failed: {e}"))?;

        let outcome = (|| -> Result<ProcessTokenPosture, String> {
            if is_token_restricted_handle(token)? {
                return Err(
                    "Refused to run broker under restricted token; SERVICE_SID_TYPE_RESTRICTED breaks \\\\.\\PawnIO access."
                        .into(),
                );
            }
            for (luid, name) in enumerate_token_privileges(token)? {
                if !name.eq_ignore_ascii_case(BROKER_ALLOWED_PRIVILEGE) {
                    let tp = TOKEN_PRIVILEGES {
                        PrivilegeCount: 1,
                        Privileges: [LUID_AND_ATTRIBUTES {
                            Luid: luid,
                            Attributes: SE_PRIVILEGE_REMOVED,
                        }],
                    };
                    unsafe { AdjustTokenPrivileges(token, false, Some(&tp), 0, None, None) }
                        .map_err(|e| format!("AdjustTokenPrivileges(REMOVE {name}) failed: {e}"))?;
                }
            }
            let posture = inspect_token_posture_from_handle(token)?;
            evaluate_broker_token_posture(&posture)?;
            Ok(posture)
        })();

        unsafe {
            let _ = CloseHandle(token);
        }
        outcome
    }
}

#[cfg(target_os = "windows")]
pub use token_security::{
    harden_and_verify_broker_process_token, inspect_current_process_token_posture,
};

#[cfg(not(target_os = "windows"))]
pub fn inspect_current_process_token_posture() -> Result<ProcessTokenPosture, String> {
    Ok(ProcessTokenPosture {
        is_restricted: false,
        privileges: Vec::new(),
    })
}

#[cfg(not(target_os = "windows"))]
pub fn harden_and_verify_broker_process_token() -> Result<ProcessTokenPosture, String> {
    inspect_current_process_token_posture()
}

/// Reason why the demand-start broker should immediately transition to `SERVICE_STOPPED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrokerAutoStopReason {
    /// Active game or anti-cheat process/kernel driver detected.
    GameOrAntiCheatActive,
    /// Last registered client explicitly sent `ReleaseClient` on shutdown.
    AllClientsReleased,
    /// All previously connected clients exited or crashed (detected via PID liveness).
    AllClientsExited,
    /// No client polled within the configured idle window (`THERMAL_BROKER_IDLE_TIMEOUT_SECS`).
    IdleTimeout,
}

#[derive(Debug, Clone)]
struct RegisteredBrokerClient {
    creation_time_100ns: u64,
    session_nonce: [u8; 16],
    last_seq: u32,
    last_poll: Instant,
    last_read_snapshot: Option<Instant>,
}

/// Pure, OS-independent broker client session table, anti-replay, rate-limiter, and auto-stop state machine.
#[derive(Debug)]
pub struct BrokerClientRegistry {
    clients: HashMap<u32, RegisteredBrokerClient>,
    started_at: Instant,
    last_activity: Instant,
    had_any_client: bool,
    idle_timeout: Duration,
    min_poll_interval: Duration,
}

impl BrokerClientRegistry {
    pub fn new(now: Instant, idle_timeout: Duration, min_poll_interval: Duration) -> Self {
        Self {
            clients: HashMap::new(),
            started_at: now,
            last_activity: now,
            had_any_client: false,
            idle_timeout,
            min_poll_interval,
        }
    }

    pub fn active_client_count(&self) -> usize {
        self.clients.len()
    }

    /// Validates a client's `(pid, creation_time, seq)` using a zero placeholder session nonce.
    /// Kept for backwards compatibility with existing unit tests.
    pub fn authorize_request(
        &mut self,
        client_pid: u32,
        creation_time_100ns: u64,
        opcode: BrokerOpcode,
        seq: u32,
        now: Instant,
    ) -> Result<bool, HelperStatusCode> {
        self.authorize_session_request(client_pid, creation_time_100ns, [0u8; 16], opcode, seq, now)
    }

    /// Validates a client's `(pid, creation_time, client_nonce, seq)` and enforces monotonic
    /// anti-replay, initial `seq == 1`, controlled reconnect nonce rotation on `seq == 1`,
    /// bounded concurrent client count, and rate limiting.
    /// Rejects unauthorized requests WITHOUT extending `last_activity` or setting `had_any_client`.
    pub fn authorize_session_request(
        &mut self,
        client_pid: u32,
        creation_time_100ns: u64,
        client_nonce: [u8; 16],
        opcode: BrokerOpcode,
        seq: u32,
        now: Instant,
    ) -> Result<bool, HelperStatusCode> {
        if seq == 0 {
            return Err(HelperStatusCode::Unauthorized);
        }

        match opcode {
            BrokerOpcode::ReleaseClient => {
                let Some(entry) = self.clients.get(&client_pid) else {
                    return Err(HelperStatusCode::Unauthorized);
                };
                if entry.creation_time_100ns != creation_time_100ns
                    || entry.session_nonce != client_nonce
                    || seq <= entry.last_seq
                {
                    return Err(HelperStatusCode::Unauthorized);
                }
                self.clients.remove(&client_pid);
                self.last_activity = now;
                Ok(true)
            }
            BrokerOpcode::ReadSnapshot => {
                if let Some(entry) = self.clients.get_mut(&client_pid) {
                    if entry.creation_time_100ns != creation_time_100ns {
                        // PID was recycled by a brand-new process; replace state cleanly only if seq == 1
                        if seq != 1 {
                            return Err(HelperStatusCode::Unauthorized);
                        }
                        *entry = RegisteredBrokerClient {
                            creation_time_100ns,
                            session_nonce: client_nonce,
                            last_seq: seq,
                            last_poll: now,
                            last_read_snapshot: Some(now),
                        };
                        self.last_activity = now;
                        self.had_any_client = true;
                        return Ok(true);
                    }
                    if entry.session_nonce != client_nonce {
                        // Same verified process reconnected cleanly with a fresh non-zero session nonce.
                        if seq != 1 || client_nonce == [0u8; 16] {
                            return Err(HelperStatusCode::Unauthorized);
                        }
                        entry.session_nonce = client_nonce;
                    } else if seq <= entry.last_seq {
                        return Err(HelperStatusCode::Unauthorized);
                    }
                    entry.last_seq = seq;
                    entry.last_poll = now;
                    self.last_activity = now;
                    self.had_any_client = true;
                    let allow_fresh_read = entry
                        .last_read_snapshot
                        .map(|t| now.saturating_duration_since(t) >= self.min_poll_interval)
                        .unwrap_or(true);
                    if allow_fresh_read {
                        entry.last_read_snapshot = Some(now);
                    }
                    Ok(allow_fresh_read)
                } else {
                    if seq != 1 || self.clients.len() >= MAX_ACTIVE_BROKER_CLIENTS {
                        return Err(HelperStatusCode::Unauthorized);
                    }
                    self.clients.insert(
                        client_pid,
                        RegisteredBrokerClient {
                            creation_time_100ns,
                            session_nonce: client_nonce,
                            last_seq: seq,
                            last_poll: now,
                            last_read_snapshot: Some(now),
                        },
                    );
                    self.last_activity = now;
                    self.had_any_client = true;
                    Ok(true)
                }
            }
        }
    }

    /// Removes clients whose PID is no longer alive (using caller-supplied liveness predicate for testability).
    pub fn prune_dead_clients<F>(&mut self, mut is_alive: F) -> usize
    where
        F: FnMut(u32, u64) -> bool,
    {
        let before = self.clients.len();
        self.clients
            .retain(|&pid, entry| is_alive(pid, entry.creation_time_100ns));
        before.saturating_sub(self.clients.len())
    }

    /// Evaluates whether the demand-start broker should stop itself immediately.
    pub fn check_auto_stop(
        &self,
        now: Instant,
        game_or_ac_active: bool,
        pruned_last_client_dead: bool,
    ) -> Option<BrokerAutoStopReason> {
        if game_or_ac_active {
            return Some(BrokerAutoStopReason::GameOrAntiCheatActive);
        }
        if self.had_any_client && self.clients.is_empty() {
            return Some(if pruned_last_client_dead {
                BrokerAutoStopReason::AllClientsExited
            } else {
                BrokerAutoStopReason::AllClientsReleased
            });
        }
        let idle_ref = if self.had_any_client {
            self.last_activity
        } else {
            self.started_at
        };
        if now.saturating_duration_since(idle_ref) >= self.idle_timeout {
            return Some(BrokerAutoStopReason::IdleTimeout);
        }
        None
    }
}

/// Service runtime status reported by Windows SCM (read-only query).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrokerServiceState {
    NotInstalled,
    Stopped,
    StartPending,
    Running { pid: u32 },
    StopPending,
    Other(u32),
}

/// Errors returned by the standard-user `ThermalBrokerClient`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThermalBrokerError {
    ServiceNotInstalled,
    StartPermissionDenied,
    StartFailed(String),
    GameOrAntiCheatActive(String),
    PipeServerPidMismatch { expected_pid: u32, actual_pid: u32 },
    PipeIo(String),
    InvalidResponse,
}

#[cfg(target_os = "windows")]
pub fn query_broker_service_state() -> BrokerServiceState {
    use windows::core::PCWSTR;
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_MANAGER_CONNECT,
        SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START_PENDING,
        SERVICE_STATUS_PROCESS, SERVICE_STOPPED, SERVICE_STOP_PENDING,
    };

    let Ok(scm) = (unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) })
    else {
        return BrokerServiceState::NotInstalled;
    };
    let svc_w: Vec<u16> = THERMAL_BROKER_SERVICE_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let svc = match unsafe { OpenServiceW(scm, PCWSTR(svc_w.as_ptr()), SERVICE_QUERY_STATUS) } {
        Ok(s) => s,
        Err(e) => {
            unsafe {
                let _ = CloseServiceHandle(scm);
            }
            if e.code().0 as u32 == 0x8007_0005 {
                return BrokerServiceState::Other(5);
            }
            return BrokerServiceState::NotInstalled;
        }
    };

    let mut ssp = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0u32;
    let buf = unsafe {
        std::slice::from_raw_parts_mut(
            (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
        )
    };
    let ok = unsafe { QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, Some(buf), &mut needed) };
    unsafe {
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
    }
    if ok.is_err() {
        return BrokerServiceState::NotInstalled;
    }
    match ssp.dwCurrentState {
        SERVICE_STOPPED => BrokerServiceState::Stopped,
        SERVICE_START_PENDING => BrokerServiceState::StartPending,
        SERVICE_RUNNING => BrokerServiceState::Running {
            pid: ssp.dwProcessId,
        },
        SERVICE_STOP_PENDING => BrokerServiceState::StopPending,
        other => BrokerServiceState::Other(other.0),
    }
}

#[cfg(not(target_os = "windows"))]
pub fn query_broker_service_state() -> BrokerServiceState {
    BrokerServiceState::NotInstalled
}

#[cfg(target_os = "windows")]
fn start_demand_broker_service_and_wait_pid(timeout_ms: u64) -> Result<u32, ThermalBrokerError> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_SERVICE_ALREADY_RUNNING;
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, StartServiceW,
        SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
        SERVICE_START, SERVICE_STATUS_PROCESS, SERVICE_STOPPED,
    };

    let scm = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
        .map_err(|e| ThermalBrokerError::StartFailed(format!("OpenSCManagerW failed: {e}")))?;
    let svc_w: Vec<u16> = THERMAL_BROKER_SERVICE_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let svc = unsafe {
        OpenServiceW(
            scm,
            PCWSTR(svc_w.as_ptr()),
            SERVICE_START | SERVICE_QUERY_STATUS,
        )
    }
    .map_err(|e| {
        unsafe {
            let _ = CloseServiceHandle(scm);
        }
        if e.code().0 as u32 == 0x8007_0005 {
            ThermalBrokerError::StartPermissionDenied
        } else {
            ThermalBrokerError::ServiceNotInstalled
        }
    })?;

    if let Err(err) = unsafe { StartServiceW(svc, None) } {
        let already = err.code() == ERROR_SERVICE_ALREADY_RUNNING.to_hresult();
        if !already {
            unsafe {
                let _ = CloseServiceHandle(svc);
                let _ = CloseServiceHandle(scm);
            }
            return Err(ThermalBrokerError::StartFailed(format!(
                "StartServiceW failed: {err}"
            )));
        }
    }

    let started = Instant::now();
    let timeout = Duration::from_millis(timeout_ms);
    let mut running_pid = None;
    let mut stopped_early = false;
    while started.elapsed() < timeout {
        let mut ssp = SERVICE_STATUS_PROCESS::default();
        let mut needed = 0u32;
        let buf = unsafe {
            std::slice::from_raw_parts_mut(
                (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
                std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
            )
        };
        if unsafe { QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, Some(buf), &mut needed) }
            .is_ok()
        {
            if ssp.dwCurrentState == SERVICE_RUNNING && ssp.dwProcessId != 0 {
                running_pid = Some(ssp.dwProcessId);
                break;
            }
            if ssp.dwCurrentState == SERVICE_STOPPED
                && started.elapsed() >= Duration::from_millis(160)
            {
                stopped_early = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(40));
    }

    unsafe {
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
    }

    if stopped_early {
        return Err(ThermalBrokerError::StartFailed(
            "PcdxThermalBroker stopped immediately during startup (likely active gaming gate or PawnIO unavailable)".into(),
        ));
    }

    running_pid.ok_or_else(|| {
        ThermalBrokerError::StartFailed("PcdxThermalBroker did not reach SERVICE_RUNNING".into())
    })
}

/// Standard-user client session talking to `PcdxThermalBroker` with anti-squatting server PID pinning.
#[cfg(target_os = "windows")]
pub struct ThermalBrokerClient {
    pipe_name: String,
    expected_server_pid: u32,
    verify_scm_pid: bool,
    client_nonce: [u8; 16],
    next_seq: u32,
    released: bool,
}

#[cfg(target_os = "windows")]
impl Drop for ThermalBrokerClient {
    fn drop(&mut self) {
        if !self.released {
            self.release_and_disconnect();
        }
    }
}

#[cfg(target_os = "windows")]
impl ThermalBrokerClient {
    /// Starts `PcdxThermalBroker` on demand (zero UAC via least-privilege `RPWPLC` DACL) and binds
    /// to its SCM-reported server PID. Refuses to start if any game or anti-cheat is active.
    pub fn connect_demand_start() -> Result<Self, ThermalBrokerError> {
        let blockers = crate::windows::native_helper_ipc::detect_active_games_or_anticheat_all();
        if !blockers.is_empty() {
            return Err(ThermalBrokerError::GameOrAntiCheatActive(
                blockers.join(", "),
            ));
        }
        let expected_server_pid = start_demand_broker_service_and_wait_pid(4000)?;
        let mut client_nonce = [0u8; 16];
        fill_secure_random(&mut client_nonce)
            .map_err(|e| ThermalBrokerError::PipeIo(format!("CSPRNG failed: {e}")))?;
        Ok(Self {
            pipe_name: THERMAL_BROKER_PIPE_NAME.to_string(),
            expected_server_pid,
            verify_scm_pid: true,
            client_nonce,
            next_seq: 1,
            released: false,
        })
    }

    /// Test-only constructor pointing at a local loopback broker pipe with explicit expected server PID.
    pub fn from_loopback_for_test(pipe_name: String, expected_server_pid: u32) -> Self {
        let mut client_nonce = [0u8; 16];
        let _ = fill_secure_random(&mut client_nonce);
        Self {
            pipe_name,
            expected_server_pid,
            verify_scm_pid: false,
            client_nonce,
            next_seq: 1,
            released: false,
        }
    }

    pub fn server_pid(&self) -> u32 {
        self.expected_server_pid
    }

    pub fn poll_snapshot(&mut self) -> Result<BrokerResponse, ThermalBrokerError> {
        self.transact(BrokerOpcode::ReadSnapshot)
    }

    pub fn release_and_disconnect(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        let _ = self.transact(BrokerOpcode::ReleaseClient);
    }

    fn transact(&mut self, opcode: BrokerOpcode) -> Result<BrokerResponse, ThermalBrokerError> {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{
            CloseHandle, ERROR_IO_PENDING, ERROR_PIPE_BUSY, WAIT_OBJECT_0,
        };
        use windows::Win32::Storage::FileSystem::{
            CreateFileW, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL, FILE_FLAGS_AND_ATTRIBUTES,
            FILE_FLAG_OVERLAPPED, FILE_SHARE_MODE, OPEN_EXISTING, SECURITY_ANONYMOUS,
            SECURITY_SQOS_PRESENT,
        };
        use windows::Win32::System::Pipes::{GetNamedPipeServerProcessId, WaitNamedPipeW};
        use windows::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
        use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

        const CLIENT_IO_TIMEOUT_MS: u32 = 500;

        let pipe_w: Vec<u16> = self
            .pipe_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut handle_opt = None;
        for _ in 0..8 {
            match unsafe {
                CreateFileW(
                    PCWSTR(pipe_w.as_ptr()),
                    BROKER_PIPE_CLIENT_DESIRED_ACCESS,
                    FILE_SHARE_MODE(0),
                    None,
                    OPEN_EXISTING,
                    FILE_FLAGS_AND_ATTRIBUTES(
                        FILE_ATTRIBUTE_NORMAL.0
                            | FILE_FLAG_OVERLAPPED.0
                            | SECURITY_SQOS_PRESENT.0
                            | SECURITY_ANONYMOUS.0,
                    ),
                    None,
                )
            } {
                Ok(h) => {
                    handle_opt = Some(h);
                    break;
                }
                Err(err) if err.code() == ERROR_PIPE_BUSY.to_hresult() => {
                    let _ = unsafe { WaitNamedPipeW(PCWSTR(pipe_w.as_ptr()), 250) };
                }
                Err(err) => {
                    return Err(ThermalBrokerError::PipeIo(format!(
                        "CreateFileW('{}') failed: {err}",
                        self.pipe_name
                    )));
                }
            }
        }
        let h = handle_opt
            .ok_or_else(|| ThermalBrokerError::PipeIo("Broker pipe busy after retries".into()))?;

        // ANTI-SQUATTING DEFENSE: Verify kernel-reported server PID matches SCM service PID BEFORE writing,
        // and confirm live SCM PID has not been recycled!
        let mut actual_pid = 0u32;
        let pid_ok = unsafe { GetNamedPipeServerProcessId(h, &mut actual_pid) };
        let scm_matches = if self.verify_scm_pid {
            query_broker_service_state()
                == BrokerServiceState::Running {
                    pid: self.expected_server_pid,
                }
        } else {
            true
        };
        if pid_ok.is_err() || actual_pid != self.expected_server_pid || !scm_matches {
            unsafe {
                let _ = CloseHandle(h);
            }
            return Err(ThermalBrokerError::PipeServerPidMismatch {
                expected_pid: self.expected_server_pid,
                actual_pid,
            });
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let req = BrokerRequest {
            opcode,
            seq,
            client_nonce: self.client_nonce,
        }
        .encode();

        let Ok(wr_ev) = (unsafe { CreateEventW(None, true, false, None) }) else {
            unsafe {
                let _ = CloseHandle(h);
            }
            return Err(ThermalBrokerError::PipeIo(
                "CreateEventW(write) failed".into(),
            ));
        };
        let mut wr_ov = OVERLAPPED {
            hEvent: wr_ev,
            ..Default::default()
        };
        let mut written = 0u32;
        let wr_ok = match unsafe { WriteFile(h, Some(&req), Some(&mut written), Some(&mut wr_ov)) }
        {
            Ok(()) => true,
            Err(err) if err.code() == ERROR_IO_PENDING.to_hresult() => {
                if unsafe { WaitForSingleObject(wr_ev, CLIENT_IO_TIMEOUT_MS) } == WAIT_OBJECT_0 {
                    unsafe { GetOverlappedResult(h, &wr_ov, &mut written, false).is_ok() }
                } else {
                    unsafe {
                        let _ = CancelIoEx(h, Some(&wr_ov));
                        let mut xfer = 0u32;
                        let _ = GetOverlappedResult(h, &wr_ov, &mut xfer, true);
                    }
                    false
                }
            }
            Err(_) => false,
        };
        unsafe {
            let _ = CloseHandle(wr_ev);
        }
        if !wr_ok || written as usize != BROKER_REQUEST_BYTES {
            unsafe {
                let _ = CloseHandle(h);
            }
            return Err(ThermalBrokerError::PipeIo(
                "Failed writing 32-byte broker request".into(),
            ));
        }

        let mut resp_buf = [0u8; BROKER_RESPONSE_BYTES];
        let Ok(rd_ev) = (unsafe { CreateEventW(None, true, false, None) }) else {
            unsafe {
                let _ = CloseHandle(h);
            }
            return Err(ThermalBrokerError::PipeIo(
                "CreateEventW(read) failed".into(),
            ));
        };
        let mut rd_ov = OVERLAPPED {
            hEvent: rd_ev,
            ..Default::default()
        };
        let mut read = 0u32;
        let rd_ok = match unsafe {
            ReadFile(h, Some(&mut resp_buf), Some(&mut read), Some(&mut rd_ov))
        } {
            Ok(()) => true,
            Err(err) if err.code() == ERROR_IO_PENDING.to_hresult() => {
                if unsafe { WaitForSingleObject(rd_ev, CLIENT_IO_TIMEOUT_MS) } == WAIT_OBJECT_0 {
                    unsafe { GetOverlappedResult(h, &rd_ov, &mut read, false).is_ok() }
                } else {
                    unsafe {
                        let _ = CancelIoEx(h, Some(&rd_ov));
                        let mut xfer = 0u32;
                        let _ = GetOverlappedResult(h, &rd_ov, &mut xfer, true);
                    }
                    false
                }
            }
            Err(_) => false,
        };
        unsafe {
            let _ = CloseHandle(rd_ev);
            let _ = CloseHandle(h);
        }
        if !rd_ok || read as usize != BROKER_RESPONSE_BYTES {
            return Err(ThermalBrokerError::PipeIo(
                "Failed reading 64-byte broker response".into(),
            ));
        }

        let resp = BrokerResponse::decode(&resp_buf).ok_or(ThermalBrokerError::InvalidResponse)?;
        if resp.client_nonce != self.client_nonce || resp.seq != seq {
            return Err(ThermalBrokerError::InvalidResponse);
        }
        Ok(resp)
    }
}

/// Hardened Windows Named Pipe server used by `pcdx-thermal-broker.exe` (and offline loopback tests).
#[cfg(target_os = "windows")]
pub struct HardenedBrokerPipeServer {
    pipe_handle: windows::Win32::Foundation::HANDLE,
    allowed_client_exe: String,
    require_interactive_session: bool,
}

#[cfg(target_os = "windows")]
// SAFETY: `pipe_handle` is uniquely owned by `HardenedBrokerPipeServer` and closed in `Drop`.
unsafe impl Send for HardenedBrokerPipeServer {}

#[cfg(target_os = "windows")]
impl Drop for HardenedBrokerPipeServer {
    fn drop(&mut self) {
        use windows::Win32::Foundation::CloseHandle;
        unsafe {
            let _ = CloseHandle(self.pipe_handle);
        }
    }
}

#[cfg(target_os = "windows")]
#[derive(Debug, Clone)]
pub struct VerifiedBrokerClient {
    pub pid: u32,
    pub creation_time_100ns: u64,
    pub image_path: PathBuf,
}

#[cfg(target_os = "windows")]
impl HardenedBrokerPipeServer {
    /// Binds a hardened local Named Pipe with `FILE_FLAG_FIRST_PIPE_INSTANCE | PIPE_REJECT_REMOTE_CLIENTS`
    /// and `THERMAL_BROKER_PIPE_SDDL` (Interactive Users RW, Admins/SYSTEM Full).
    pub fn bind(
        pipe_name: &str,
        allowed_client_exe: String,
        require_interactive_session: bool,
    ) -> Result<Self, String> {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::LocalFree;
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

        let sddl_w: Vec<u16> = THERMAL_BROKER_PIPE_SDDL
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut psd = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl_w.as_ptr()),
                SDDL_REVISION_1,
                &mut psd,
                None,
            )
        }
        .map_err(|e| format!("ConvertStringSecurityDescriptorW failed: {e}"))?;

        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: psd.0,
            bInheritHandle: false.into(),
        };
        let pipe_w: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();
        let handle = unsafe {
            CreateNamedPipeW(
                PCWSTR(pipe_w.as_ptr()),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                BROKER_RESPONSE_BYTES as u32,
                BROKER_REQUEST_BYTES as u32,
                250,
                Some(&sa),
            )
        };
        unsafe {
            let _ = LocalFree(windows::Win32::Foundation::HLOCAL(psd.0));
        }
        if handle == windows::Win32::Foundation::INVALID_HANDLE_VALUE || handle.is_invalid() {
            return Err("CreateNamedPipeW failed (INVALID_HANDLE_VALUE)".into());
        }
        Ok(Self {
            pipe_handle: handle,
            allowed_client_exe,
            require_interactive_session,
        })
    }

    /// Waits up to `timeout_ms` for one client connection, strictly verifies peer PID/session/image,
    /// parses the fixed 32-byte request, invokes `handler`, writes the 64-byte response, and disconnects.
    pub fn accept_one_request<F>(&self, timeout_ms: u32, mut handler: F) -> Result<bool, String>
    where
        F: FnMut(&VerifiedBrokerClient, &BrokerRequest) -> BrokerResponse,
    {
        use windows::Win32::Foundation::{
            CloseHandle, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_PIPE_CONNECTED, WAIT_OBJECT_0,
            WAIT_TIMEOUT,
        };
        use windows::Win32::Storage::FileSystem::{ReadFile, WriteFile};
        use windows::Win32::System::Pipes::{
            ConnectNamedPipe, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        };
        use windows::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
        use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

        let ev = unsafe { CreateEventW(None, true, false, None) }
            .map_err(|e| format!("CreateEventW failed: {e}"))?;
        let mut ov = OVERLAPPED {
            hEvent: ev,
            ..Default::default()
        };
        let connect_res = unsafe { ConnectNamedPipe(self.pipe_handle, Some(&mut ov)) };
        let connected = match connect_res {
            Ok(()) => true,
            Err(err) if err.code() == ERROR_PIPE_CONNECTED.to_hresult() => true,
            Err(err) if err.code() == ERROR_NO_DATA.to_hresult() => {
                unsafe {
                    let _ = DisconnectNamedPipe(self.pipe_handle);
                    let _ = CloseHandle(ev);
                }
                return Ok(false);
            }
            Err(err) if err.code() == ERROR_IO_PENDING.to_hresult() => {
                let wait = unsafe { WaitForSingleObject(ev, timeout_ms) };
                if wait == WAIT_OBJECT_0 {
                    let mut xfer = 0u32;
                    unsafe { GetOverlappedResult(self.pipe_handle, &ov, &mut xfer, false).is_ok() }
                } else {
                    unsafe {
                        let _ = CancelIoEx(self.pipe_handle, Some(&ov));
                        let mut xfer = 0u32;
                        let _ = GetOverlappedResult(self.pipe_handle, &ov, &mut xfer, true);
                    }
                    if wait == WAIT_TIMEOUT {
                        unsafe {
                            let _ = CloseHandle(ev);
                        }
                        return Ok(false);
                    }
                    false
                }
            }
            Err(_) => false,
        };
        unsafe {
            let _ = CloseHandle(ev);
        }
        if !connected {
            return Ok(false);
        }

        // Guaranteed non-blocking disconnect before returning (no FlushFileBuffers Slowloris deadlock).
        struct DisconnectGuard(windows::Win32::Foundation::HANDLE);
        impl Drop for DisconnectGuard {
            fn drop(&mut self) {
                unsafe {
                    let _ = DisconnectNamedPipe(self.0);
                }
            }
        }
        let _guard = DisconnectGuard(self.pipe_handle);

        let mut client_pid = 0u32;
        if unsafe { GetNamedPipeClientProcessId(self.pipe_handle, &mut client_pid) }.is_err()
            || client_pid == 0
        {
            return Ok(false);
        }

        // Read fixed 32-byte request with bounded overlapped wait (300 ms).
        let mut req_buf = [0u8; BROKER_REQUEST_BYTES];
        let rd_ev = unsafe { CreateEventW(None, true, false, None) }
            .map_err(|e| format!("CreateEventW(read) failed: {e}"))?;
        let mut rd_ov = OVERLAPPED {
            hEvent: rd_ev,
            ..Default::default()
        };
        let mut read = 0u32;
        let rd_ok = match unsafe {
            ReadFile(
                self.pipe_handle,
                Some(&mut req_buf),
                Some(&mut read),
                Some(&mut rd_ov),
            )
        } {
            Ok(()) => true,
            Err(err) if err.code() == ERROR_IO_PENDING.to_hresult() => {
                if unsafe { WaitForSingleObject(rd_ev, 300) } == WAIT_OBJECT_0 {
                    unsafe {
                        GetOverlappedResult(self.pipe_handle, &rd_ov, &mut read, false).is_ok()
                    }
                } else {
                    unsafe {
                        let _ = CancelIoEx(self.pipe_handle, Some(&rd_ov));
                        let mut xfer = 0u32;
                        let _ = GetOverlappedResult(self.pipe_handle, &rd_ov, &mut xfer, true);
                    }
                    false
                }
            }
            Err(_) => false,
        };
        unsafe {
            let _ = CloseHandle(rd_ev);
        }
        if !rd_ok || read as usize != BROKER_REQUEST_BYTES {
            return Ok(false);
        }

        let Some(req) = BrokerRequest::decode(&req_buf) else {
            return Ok(false);
        };

        let now_ms = chrono::Utc::now().timestamp_millis();
        let resp = match query_verified_client_identity(
            client_pid,
            &self.allowed_client_exe,
            self.require_interactive_session,
        ) {
            Ok(client) => handler(&client, &req),
            Err(_) => BrokerResponse::status_only(
                HelperStatusCode::Unauthorized,
                req.seq,
                req.client_nonce,
                now_ms,
            ),
        };

        let out = resp.encode();
        let wr_ev = unsafe { CreateEventW(None, true, false, None) }
            .map_err(|e| format!("CreateEventW(write) failed: {e}"))?;
        let mut wr_ov = OVERLAPPED {
            hEvent: wr_ev,
            ..Default::default()
        };
        let mut written = 0u32;
        let write_ok = match unsafe {
            WriteFile(
                self.pipe_handle,
                Some(&out),
                Some(&mut written),
                Some(&mut wr_ov),
            )
        } {
            Ok(()) => true,
            Err(err) if err.code() == ERROR_IO_PENDING.to_hresult() => {
                if unsafe { WaitForSingleObject(wr_ev, 300) } == WAIT_OBJECT_0 {
                    unsafe {
                        GetOverlappedResult(self.pipe_handle, &wr_ov, &mut written, false).is_ok()
                    }
                } else {
                    unsafe {
                        let _ = CancelIoEx(self.pipe_handle, Some(&wr_ov));
                        let mut xfer = 0u32;
                        let _ = GetOverlappedResult(self.pipe_handle, &wr_ov, &mut xfer, true);
                    }
                    false
                }
            }
            Err(_) => false,
        };
        unsafe {
            let _ = CloseHandle(wr_ev);
        }

        // Wait bounded up to 150 ms for an authorized client to read the 64-byte response and
        // close its handle (immediate ERROR_BROKEN_PIPE), while preventing Slowloris hangs.
        if write_ok
            && written as usize == BROKER_RESPONSE_BYTES
            && resp.status != HelperStatusCode::Unauthorized
        {
            if let Ok(eof_ev) = unsafe { CreateEventW(None, true, false, None) } {
                let mut eof_ov = OVERLAPPED {
                    hEvent: eof_ev,
                    ..Default::default()
                };
                let mut eof_byte = [0u8; 1];
                let mut eof_read = 0u32;
                if let Err(err) = unsafe {
                    ReadFile(
                        self.pipe_handle,
                        Some(&mut eof_byte),
                        Some(&mut eof_read),
                        Some(&mut eof_ov),
                    )
                } {
                    if err.code() == ERROR_IO_PENDING.to_hresult() {
                        if unsafe { WaitForSingleObject(eof_ev, 150) } == WAIT_OBJECT_0 {
                            let mut xfer = 0u32;
                            let _ = unsafe {
                                GetOverlappedResult(self.pipe_handle, &eof_ov, &mut xfer, false)
                            };
                        } else {
                            unsafe {
                                let _ = CancelIoEx(self.pipe_handle, Some(&eof_ov));
                                let mut xfer = 0u32;
                                let _ =
                                    GetOverlappedResult(self.pipe_handle, &eof_ov, &mut xfer, true);
                            }
                        }
                    }
                }
                unsafe {
                    let _ = CloseHandle(eof_ev);
                }
            }
        }

        Ok(true)
    }
}

/// Verifies peer client PID session, image basename allowlist, non-reparse path, and process creation time.
#[cfg(target_os = "windows")]
pub fn query_verified_client_identity(
    pid: u32,
    allowed_exe_name: &str,
    require_interactive_session: bool,
) -> Result<VerifiedBrokerClient, String> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, FILETIME};
    use windows::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_FORMAT,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    #[link(name = "kernel32")]
    extern "system" {
        fn ProcessIdToSessionId(dwProcessId: u32, pSessionId: *mut u32) -> i32;
    }

    if require_interactive_session {
        let mut session_id = 0u32;
        if unsafe { ProcessIdToSessionId(pid, &mut session_id) } == 0 || session_id == 0 {
            return Err("Rejected client in non-interactive Session 0".into());
        }
    }

    let proc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        .map_err(|e| format!("OpenProcess({pid}) failed: {e}"))?;

    let mut path_buf = vec![0u16; 1024];
    let mut len = path_buf.len() as u32;
    let q_ok = unsafe {
        QueryFullProcessImageNameW(
            proc,
            PROCESS_NAME_FORMAT(0),
            PWSTR(path_buf.as_mut_ptr()),
            &mut len,
        )
    };
    let mut ct = FILETIME::default();
    let mut et = FILETIME::default();
    let mut kt = FILETIME::default();
    let mut ut = FILETIME::default();
    let t_ok = unsafe { GetProcessTimes(proc, &mut ct, &mut et, &mut kt, &mut ut) };
    unsafe {
        let _ = CloseHandle(proc);
    }

    q_ok.map_err(|e| format!("QueryFullProcessImageNameW({pid}) failed: {e}"))?;
    t_ok.map_err(|e| format!("GetProcessTimes({pid}) failed: {e}"))?;

    let image_path = PathBuf::from(String::from_utf16_lossy(&path_buf[..len as usize]));
    validate_broker_client_image(&image_path, allowed_exe_name)?;
    if path_or_ancestors_have_reparse_point(&image_path)? {
        return Err("Rejected client image on NTFS reparse point".into());
    }
    let creation_time_100ns = ((ct.dwHighDateTime as u64) << 32) | (ct.dwLowDateTime as u64);
    Ok(VerifiedBrokerClient {
        pid,
        creation_time_100ns,
        image_path,
    })
}

/// Checks whether a previously registered client `(pid, creation_time_100ns)` is still alive.
#[cfg(target_os = "windows")]
pub fn is_broker_client_still_alive(pid: u32, expected_creation_time_100ns: u64) -> bool {
    use windows::Win32::Foundation::{CloseHandle, FILETIME, STILL_ACTIVE};
    use windows::Win32::System::Threading::{
        GetExitCodeProcess, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let Ok(proc) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }) else {
        return false;
    };
    let mut exit_code = 0u32;
    let mut ct = FILETIME::default();
    let mut et = FILETIME::default();
    let mut kt = FILETIME::default();
    let mut ut = FILETIME::default();
    let alive = unsafe { GetExitCodeProcess(proc, &mut exit_code).is_ok() }
        && exit_code == STILL_ACTIVE.0 as u32
        && unsafe { GetProcessTimes(proc, &mut ct, &mut et, &mut kt, &mut ut).is_ok() }
        && (((ct.dwHighDateTime as u64) << 32) | (ct.dwLowDateTime as u64))
            == expected_creation_time_100ns;
    unsafe {
        let _ = CloseHandle(proc);
    }
    alive
}
