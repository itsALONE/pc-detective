//! Hardened same-user IPC stream and verification helpers for instant elevated PresentMon FPS capture.
//!
//! Security & lifecycle invariants:
//! - Main `pc-detective-x.exe` remains standard-user (`asInvoker`); NO permanent Windows service
//!   and NO kernel driver are created.
//! - Elevated `pcdx-optimizer-worker.exe fps-capture` is invoked ONLY on explicit user click
//!   (`Start Live FPS Now (No Restart)`) and ONLY when standard-user ETW is pending sign-out or
//!   denied in the current logon session.
//! - The worker NEVER accepts a caller-supplied PresentMon executable path; it strictly resolves
//!   and SHA-256-verifies the companion bundled `tools\PresentMon\PresentMon-2.6.0-x64.exe` next
//!   to its hardened Program Files executable (rejecting symlinks/reparse points and locking with
//!   `FILE_SHARE_READ`).
//! - Named pipe (`\\.\pipe\PCDX-LiveFps-<64hex>`) and manual-reset stop event
//!   (`Local\PCDX-LiveFps-Stop-<64hex>`) use an explicit restrictive DACL restricted SOLELY to the
//!   current interactive user SID (`O:{sid}D:P(A;;GA;;;{sid})`), `FILE_FLAG_FIRST_PIPE_INSTANCE`,
//!   `PIPE_REJECT_REMOTE_CLIENTS`, kernel client PID verification (`GetNamedPipeClientProcessId`),
//!   and owner SID verification (`GetSecurityInfo` + `EqualSid`).
//! - Overlapped I/O stores `OVERLAPPED` on the heap (`Box<Overlapped>`) and guarantees explicit
//!   completion/cancellation (`CancelIoEx` + `GetOverlappedResult`) before any buffer or
//!   `OVERLAPPED` drops.
//! - Elevated worker binds PresentMon to a `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Job Object and
//!   watches both the stop event and parent process handle (`SYNCHRONIZE`) with zero polling so
//!   stopping capture, game exit, or closing/killing `pc-detective-x.exe` tears down cleanly with
//!   zero lingering child processes.

use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};

/// Pinned SHA-256 of the official bundled PresentMon 2.6.0 console executable.
pub const BUNDLED_PRESENTMON_SHA256: &str =
    "B2A706BC6AD475749E3B7E3409263AA1E6906D45BDCF993F6DBC0F660188F1AF";

/// Upper bound when reading the bundled PresentMon binary for SHA-256 validation.
pub const MAX_PRESENTMON_BINARY_BYTES: u64 = 32 * 1024 * 1024;

/// Validates a 64-character hexadecimal session channel token.
pub fn is_valid_channel_token(token: &str) -> bool {
    token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Validates a scoped PresentMon ETW session name owned exclusively by PC DETECTIVE X.
pub fn is_valid_session_name(name: &str) -> bool {
    name.starts_with("PCDX_Live_")
        && (11..=64).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Validates a non-kernel target or parent process ID.
pub fn is_valid_target_pid(pid: u32) -> bool {
    pid > 4
}

/// Returns the validated local named-pipe path for an instant FPS capture channel token.
pub fn pipe_path_for_token(token: &str) -> Result<String, String> {
    if !is_valid_channel_token(token) {
        return Err("Invalid FPS stream channel token".into());
    }
    Ok(format!(r"\\.\pipe\PCDX-LiveFps-{token}"))
}

/// Returns the validated session-local stop event name for an instant FPS capture channel token.
pub fn stop_event_name_for_token(token: &str) -> Result<String, String> {
    if !is_valid_channel_token(token) {
        return Err("Invalid FPS stream channel token".into());
    }
    Ok(format!("Local\\PCDX-LiveFps-Stop-{token}"))
}

/// Builds strictly allowlisted PresentMon CLI arguments targeting ONLY `target_pid` and an owned
/// `session_name`. Never passes `--restart_as_admin` or desktop-wide capture flags.
pub fn build_bundled_presentmon_args(
    target_pid: u32,
    session_name: &str,
) -> Result<Vec<String>, String> {
    if !is_valid_target_pid(target_pid) {
        return Err("Invalid target game PID".into());
    }
    if !is_valid_session_name(session_name) {
        return Err("Invalid PresentMon session name".into());
    }
    Ok(vec![
        "--process_id".to_owned(),
        target_pid.to_string(),
        "--output_stdout".to_owned(),
        "--no_console_stats".to_owned(),
        "--terminate_on_proc_exit".to_owned(),
        "--session_name".to_owned(),
        session_name.to_owned(),
    ])
}

/// Builds cleanup arguments to terminate ONLY the dedicated `PCDX_Live_*` PresentMon ETW session.
pub fn build_terminate_session_args(session_name: &str) -> Result<Vec<String>, String> {
    if !is_valid_session_name(session_name) {
        return Err("Invalid PresentMon session name".into());
    }
    Ok(vec![
        "--terminate_existing_session".to_owned(),
        "--session_name".to_owned(),
        session_name.to_owned(),
    ])
}

fn is_reparse_or_symlink(path: &Path) -> Result<bool, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("PresentMon path metadata check failed: {e}"))?;
    if meta.file_type().is_symlink() {
        return Ok(true);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Resolves and verifies the bundled PresentMon 2.6.0 executable relative to `worker_exe`,
/// rejecting any symlink/reparse point and validating the pinned SHA-256 while holding a
/// `FILE_SHARE_READ`-only handle so the binary cannot be replaced before spawn.
pub fn resolve_and_verify_bundled_presentmon(worker_exe: &Path) -> Result<(PathBuf, File), String> {
    let dir = worker_exe
        .parent()
        .ok_or_else(|| "Unable to resolve installation directory for PresentMon".to_owned())?;
    let tools_dir = dir.join("tools");
    let pm_dir = tools_dir.join("PresentMon");
    let pm_exe = pm_dir.join("PresentMon-2.6.0-x64.exe");

    for check in [&tools_dir, &pm_dir, &pm_exe] {
        if is_reparse_or_symlink(check)? {
            return Err(
                "Reparse point or symbolic link detected in bundled PresentMon path / تم رصد رابط رمزي غير موثوق في مسار PresentMon"
                    .into(),
            );
        }
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.share_mode(1); // FILE_SHARE_READ only
    }
    let file = opts
        .open(&pm_exe)
        .map_err(|e| format!("Bundled PresentMon unavailable: {e}"))?;

    let mut bytes = Vec::new();
    (&file)
        .take(MAX_PRESENTMON_BINARY_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("Failed to read bundled PresentMon: {e}"))?;
    if bytes.len() as u64 > MAX_PRESENTMON_BINARY_BYTES
        || !pcdx_recovery::crypto::sha256_hex(&bytes)
            .eq_ignore_ascii_case(BUNDLED_PRESENTMON_SHA256)
    {
        return Err(
            "Bundled PresentMon SHA-256 verification failed / فشل التحقق من بصمة PresentMon المدمج"
                .into(),
        );
    }
    Ok((pm_exe, file))
}

#[cfg(windows)]
mod win32_ipc {
    use super::*;
    use std::ffi::c_void;
    use std::io;
    use std::ptr::{null, null_mut};
    use std::sync::Arc;

    const INVALID_HANDLE_VALUE: isize = -1;
    const PIPE_ACCESS_INBOUND: u32 = 0x0000_0001;
    const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
    const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
    const PIPE_WAIT: u32 = 0x0000_0000;
    const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;

    const GENERIC_WRITE: u32 = 0x4000_0000;
    const READ_CONTROL: u32 = 0x0002_0000;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const OPEN_EXISTING: u32 = 3;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;

    const PROCESS_TERMINATE: u32 = 0x0001;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;

    const ERROR_BROKEN_PIPE: u32 = 109;
    const ERROR_ALREADY_EXISTS: u32 = 183;
    const ERROR_NO_DATA: u32 = 232;
    const ERROR_PIPE_NOT_CONNECTED: u32 = 233;
    const ERROR_PIPE_CONNECTED: u32 = 535;
    const ERROR_IO_PENDING: u32 = 997;

    const WAIT_OBJECT_0: u32 = 0;
    const WAIT_TIMEOUT: u32 = 258;
    const INFINITE: u32 = u32::MAX;

    const SE_KERNEL_OBJECT: u32 = 6;
    const OWNER_SECURITY_INFORMATION: u32 = 1;

    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

    #[repr(C)]
    struct SecurityAttributes {
        length: u32,
        descriptor: *mut c_void,
        inherit: i32,
    }

    #[repr(C)]
    pub(crate) struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        event: isize,
    }

    impl Overlapped {
        fn with_event(event: isize) -> Self {
            Self {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                event,
            }
        }
    }

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    pub(crate) struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: [u64; 6],
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateNamedPipeW(
            name: *const u16,
            open_mode: u32,
            pipe_mode: u32,
            max_instances: u32,
            out_buf_size: u32,
            in_buf_size: u32,
            default_timeout: u32,
            security: *const SecurityAttributes,
        ) -> isize;
        fn ConnectNamedPipe(pipe: isize, overlapped: *mut Overlapped) -> i32;
        fn DisconnectNamedPipe(pipe: isize) -> i32;
        fn GetNamedPipeClientProcessId(pipe: isize, client_pid: *mut u32) -> i32;
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share_mode: u32,
            security: *const c_void,
            creation: u32,
            flags: u32,
            template: isize,
        ) -> isize;
        fn ReadFile(
            file: isize,
            buf: *mut u8,
            len: u32,
            read: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        fn WriteFile(
            file: isize,
            buf: *const u8,
            len: u32,
            written: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        fn GetOverlappedResult(
            file: isize,
            overlapped: *const Overlapped,
            transferred: *mut u32,
            wait: i32,
        ) -> i32;
        fn CancelIoEx(file: isize, overlapped: *const Overlapped) -> i32;
        fn CreateEventW(
            security: *const SecurityAttributes,
            manual_reset: i32,
            initial_state: i32,
            name: *const u16,
        ) -> isize;
        fn OpenEventW(access: u32, inherit: i32, name: *const u16) -> isize;
        fn SetEvent(event: isize) -> i32;
        fn ResetEvent(event: isize) -> i32;
        fn WaitForSingleObject(handle: isize, timeout_ms: u32) -> u32;
        fn WaitForMultipleObjects(
            count: u32,
            handles: *const isize,
            wait_all: i32,
            timeout_ms: u32,
        ) -> u32;
        fn CreateJobObjectW(security: *const c_void, name: *const u16) -> isize;
        fn SetInformationJobObject(
            job: isize,
            info_class: u32,
            info: *const c_void,
            info_len: u32,
        ) -> i32;
        fn AssignProcessToJobObject(job: isize, process: isize) -> i32;
        fn TerminateJobObject(job: isize, exit_code: u32) -> i32;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
        fn TerminateProcess(process: isize, exit_code: u32) -> i32;
        fn QueryFullProcessImageNameW(
            process: isize,
            flags: u32,
            exe_name: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn CloseHandle(handle: isize) -> i32;
        fn GetLastError() -> u32;
        fn LocalFree(p: *mut c_void) -> *mut c_void;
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
        fn OpenProcessToken(process: isize, access: u32, token: *mut isize) -> i32;
        fn GetTokenInformation(
            token: isize,
            class: u32,
            buf: *mut c_void,
            len: u32,
            ret: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
    }

    struct LocalAllocGuard(*mut c_void);
    impl Drop for LocalAllocGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    struct OwnerDescriptor(*mut c_void);
    impl Drop for OwnerDescriptor {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    impl OwnerDescriptor {
        fn current_user_exclusive() -> Result<Self, String> {
            let sid = crate::worker::current_token_sid()?;
            if !crate::worker::is_valid_interactive_user_sid(&sid) {
                return Err("Interactive account SID required for FPS stream IPC".into());
            }
            let sddl: Vec<u16> = format!("O:{sid}D:P(A;;GA;;;{sid})\0")
                .encode_utf16()
                .collect();
            let mut sd = null_mut();
            if unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    1,
                    &mut sd,
                    null_mut(),
                )
            } == 0
                || sd.is_null()
            {
                return Err(format!(
                    "Failed to build FPS stream security descriptor: {}",
                    io::Error::last_os_error()
                ));
            }
            Ok(Self(sd))
        }

        fn verify_handle_owner(&self, handle: isize) -> Result<(), String> {
            let mut expected = null_mut();
            let mut defaulted = 0i32;
            let mut owner = null_mut();
            let mut actual_sd = null_mut();
            unsafe {
                if GetSecurityDescriptorOwner(self.0, &mut expected, &mut defaulted) == 0
                    || expected.is_null()
                {
                    return Err("Unable to extract expected FPS stream owner SID".into());
                }
                let rc = GetSecurityInfo(
                    handle as *mut c_void,
                    SE_KERNEL_OBJECT,
                    OWNER_SECURITY_INFORMATION,
                    &mut owner,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    &mut actual_sd,
                );
                if rc != 0 {
                    return Err(format!("FPS stream handle owner check failed (win32={rc})"));
                }
                let _guard = LocalAllocGuard(actual_sd);
                if owner.is_null() || EqualSid(expected, owner) == 0 {
                    return Err(crate::recovery_report::PROFILE_MISMATCH.into());
                }
            }
            Ok(())
        }
    }

    /// RAII wrapper around an unnamed manual-reset Win32 event.
    pub struct ManualResetEvent {
        handle: isize,
    }

    impl ManualResetEvent {
        pub fn new() -> Result<Self, String> {
            let h = unsafe { CreateEventW(null(), 1, 0, null()) };
            if h == 0 {
                return Err(format!(
                    "CreateEventW failed: {}",
                    io::Error::last_os_error()
                ));
            }
            Ok(Self { handle: h })
        }

        pub fn signal(&self) {
            unsafe {
                let _ = SetEvent(self.handle);
            }
        }

        pub fn reset(&self) {
            unsafe {
                let _ = ResetEvent(self.handle);
            }
        }

        pub fn raw_handle(&self) -> isize {
            self.handle
        }
    }

    impl Drop for ManualResetEvent {
        fn drop(&mut self) {
            if self.handle != 0 && self.handle != INVALID_HANDLE_VALUE {
                unsafe {
                    let _ = CloseHandle(self.handle);
                }
            }
        }
    }

    /// Shared stop signal created by standard-user `pc-detective-x.exe` and observed by both
    /// the local overlapped pipe reader and the elevated `pcdx-optimizer-worker.exe` watchdog.
    pub struct FpsStopSignal {
        event: isize,
    }

    impl FpsStopSignal {
        pub fn signal(&self) {
            unsafe {
                let _ = SetEvent(self.event);
            }
        }

        pub fn is_signaled(&self) -> bool {
            unsafe { WaitForSingleObject(self.event, 0) == WAIT_OBJECT_0 }
        }

        pub fn raw_handle(&self) -> isize {
            self.event
        }
    }

    impl Drop for FpsStopSignal {
        fn drop(&mut self) {
            if self.event != 0 && self.event != INVALID_HANDLE_VALUE {
                unsafe {
                    let _ = CloseHandle(self.event);
                }
            }
        }
    }

    /// Result of waiting for the elevated worker to connect to the named pipe.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum AcceptWaitResult {
        Connected,
        Stopped,
        WorkerExited,
        TimedOut,
        PeerMismatch,
        Error(String),
    }

    /// Result of reading a chunk from the named pipe with instant stop-event interruption.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ReadChunkResult {
        Data(usize),
        Eof,
        Stopped,
        Error(String),
    }

    /// Heap-pinned pending `ConnectNamedPipe` state (safe to move across thread boundaries).
    pub struct PendingPipeAccept {
        pipe: isize,
        event: ManualResetEvent,
        ov: Box<Overlapped>,
        already_connected: bool,
        completed: bool,
    }

    impl Drop for PendingPipeAccept {
        fn drop(&mut self) {
            if !self.completed && !self.already_connected {
                unsafe {
                    let _ = CancelIoEx(self.pipe, &*self.ov);
                    let mut dummy = 0u32;
                    let _ = GetOverlappedResult(self.pipe, &*self.ov, &mut dummy, 1);
                }
            }
        }
    }

    /// Standard-user named-pipe server created by `pc-detective-x.exe`.
    pub struct FpsStreamServer {
        pipe: isize,
        stop_signal: Arc<FpsStopSignal>,
        token: String,
    }

    impl FpsStreamServer {
        pub fn create() -> Result<Self, String> {
            let mut nonce = [0u8; 16];
            pcdx_recovery::crypto::fill_random(&mut nonce).map_err(|e| e.to_string())?;
            let token = pcdx_recovery::crypto::sha256_hex(&nonce);

            let sd = OwnerDescriptor::current_user_exclusive()?;
            let sa = SecurityAttributes {
                length: std::mem::size_of::<SecurityAttributes>() as u32,
                descriptor: sd.0,
                inherit: 0,
            };

            let ev_name: Vec<u16> = stop_event_name_for_token(&token)?
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let event = unsafe { CreateEventW(&sa, 1, 0, ev_name.as_ptr()) };
            if event == 0 {
                return Err(format!(
                    "CreateEventW for FPS stop signal failed: {}",
                    io::Error::last_os_error()
                ));
            }
            if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
                unsafe {
                    let _ = CloseHandle(event);
                }
                return Err("FPS stream stop event collision".into());
            }
            let stop_signal = Arc::new(FpsStopSignal { event });

            let pipe_name: Vec<u16> = pipe_path_for_token(&token)?
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let pipe = unsafe {
                CreateNamedPipeW(
                    pipe_name.as_ptr(),
                    PIPE_ACCESS_INBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    1,
                    4096,
                    65536,
                    0,
                    &sa,
                )
            };
            if pipe == 0 || pipe == INVALID_HANDLE_VALUE {
                return Err(format!(
                    "CreateNamedPipeW for FPS stream failed: {}",
                    io::Error::last_os_error()
                ));
            }

            Ok(Self {
                pipe,
                stop_signal,
                token,
            })
        }

        pub fn token(&self) -> &str {
            &self.token
        }

        pub fn stop_signal(&self) -> Arc<FpsStopSignal> {
            Arc::clone(&self.stop_signal)
        }

        /// Starts an overlapped `ConnectNamedPipe` before launching the elevated worker so the
        /// pipe is listening before the worker starts.
        pub fn begin_accept(&self) -> Result<PendingPipeAccept, String> {
            let event = ManualResetEvent::new()?;
            let mut ov = Box::new(Overlapped::with_event(event.raw_handle()));
            let ok = unsafe { ConnectNamedPipe(self.pipe, &mut *ov) };
            if ok != 0 {
                return Ok(PendingPipeAccept {
                    pipe: self.pipe,
                    event,
                    ov,
                    already_connected: true,
                    completed: true,
                });
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_PIPE_CONNECTED {
                Ok(PendingPipeAccept {
                    pipe: self.pipe,
                    event,
                    ov,
                    already_connected: true,
                    completed: true,
                })
            } else if err == ERROR_IO_PENDING {
                Ok(PendingPipeAccept {
                    pipe: self.pipe,
                    event,
                    ov,
                    already_connected: false,
                    completed: false,
                })
            } else {
                Err(format!("ConnectNamedPipe failed (win32={err})"))
            }
        }

        /// Waits for the elevated worker to connect, verifying kernel client PID when provided.
        pub fn wait_for_accept(
            &self,
            mut pending: PendingPipeAccept,
            worker_proc_handle: Option<isize>,
            expected_worker_pid: Option<u32>,
            timeout_ms: u32,
        ) -> AcceptWaitResult {
            let connected = if pending.already_connected {
                true
            } else {
                let mut handles = [pending.event.raw_handle(), self.stop_signal.raw_handle(), 0];
                let count = if let Some(proc_h) = worker_proc_handle {
                    handles[2] = proc_h;
                    3
                } else {
                    2
                };
                let wait =
                    unsafe { WaitForMultipleObjects(count, handles.as_ptr(), 0, timeout_ms) };
                if wait == WAIT_OBJECT_0 {
                    let mut dummy = 0u32;
                    let ok = unsafe { GetOverlappedResult(self.pipe, &*pending.ov, &mut dummy, 1) };
                    pending.completed = true;
                    ok != 0
                } else {
                    unsafe {
                        let _ = CancelIoEx(self.pipe, &*pending.ov);
                        let mut dummy = 0u32;
                        let _ = GetOverlappedResult(self.pipe, &*pending.ov, &mut dummy, 1);
                    }
                    pending.completed = true;
                    if wait == WAIT_OBJECT_0 + 1 {
                        return AcceptWaitResult::Stopped;
                    }
                    if worker_proc_handle.is_some() && wait == WAIT_OBJECT_0 + 2 {
                        return AcceptWaitResult::WorkerExited;
                    }
                    if wait == WAIT_TIMEOUT {
                        return AcceptWaitResult::TimedOut;
                    }
                    return AcceptWaitResult::Error(format!(
                        "WaitForMultipleObjects failed (code={wait})"
                    ));
                }
            };

            if !connected {
                return AcceptWaitResult::Error("Named pipe accept failed".into());
            }

            if let Some(exp_pid) = expected_worker_pid {
                let mut client_pid = 0u32;
                let ok = unsafe { GetNamedPipeClientProcessId(self.pipe, &mut client_pid) };
                if ok == 0 || client_pid != exp_pid {
                    unsafe {
                        let _ = DisconnectNamedPipe(self.pipe);
                    }
                    return AcceptWaitResult::PeerMismatch;
                }
            }

            AcceptWaitResult::Connected
        }

        /// Reads up to `buf.len()` bytes from the connected pipe, waking immediately if
        /// `stop_signal` fires (cancelling overlapped I/O cleanly before returning).
        pub fn read_chunk_interruptible(
            &self,
            buf: &mut [u8],
            read_event: &ManualResetEvent,
        ) -> ReadChunkResult {
            if self.stop_signal.is_signaled() {
                return ReadChunkResult::Stopped;
            }
            read_event.reset();
            let mut ov = Overlapped::with_event(read_event.raw_handle());
            let mut read_now = 0u32;
            let ok = unsafe {
                ReadFile(
                    self.pipe,
                    buf.as_mut_ptr(),
                    buf.len().min(u32::MAX as usize) as u32,
                    &mut read_now,
                    (&mut ov as *mut Overlapped).cast(),
                )
            };
            if ok != 0 {
                return if read_now == 0 {
                    ReadChunkResult::Eof
                } else {
                    ReadChunkResult::Data(read_now as usize)
                };
            }
            let err = unsafe { GetLastError() };
            if err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED || err == ERROR_NO_DATA {
                return ReadChunkResult::Eof;
            }
            if err != ERROR_IO_PENDING {
                return ReadChunkResult::Error(format!("ReadFile failed (win32={err})"));
            }

            let handles = [read_event.raw_handle(), self.stop_signal.raw_handle()];
            let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
            if wait == WAIT_OBJECT_0 {
                let mut transferred = 0u32;
                let done = unsafe { GetOverlappedResult(self.pipe, &ov, &mut transferred, 1) };
                if done != 0 && transferred > 0 {
                    ReadChunkResult::Data(transferred as usize)
                } else {
                    ReadChunkResult::Eof
                }
            } else {
                unsafe {
                    let _ = CancelIoEx(self.pipe, &ov);
                    let mut dummy = 0u32;
                    let _ = GetOverlappedResult(self.pipe, &ov, &mut dummy, 1);
                }
                if wait == WAIT_OBJECT_0 + 1 {
                    ReadChunkResult::Stopped
                } else {
                    ReadChunkResult::Error(format!("Pipe wait failed (code={wait})"))
                }
            }
        }
    }

    impl Drop for FpsStreamServer {
        fn drop(&mut self) {
            if self.pipe != 0 && self.pipe != INVALID_HANDLE_VALUE {
                unsafe {
                    let _ = DisconnectNamedPipe(self.pipe);
                    let _ = CloseHandle(self.pipe);
                }
            }
        }
    }

    /// Elevated worker-side pipe client that verifies same-user ownership on BOTH the stop event
    /// and the named pipe before writing a single byte.
    pub struct FpsStreamClient {
        pipe: isize,
        stop_event: isize,
    }

    impl FpsStreamClient {
        pub fn connect(token: &str) -> Result<Self, String> {
            let sd = OwnerDescriptor::current_user_exclusive()?;

            let ev_name: Vec<u16> = stop_event_name_for_token(token)?
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let stop_event = unsafe { OpenEventW(SYNCHRONIZE | READ_CONTROL, 0, ev_name.as_ptr()) };
            if stop_event == 0 {
                return Err(format!(
                    "OpenEventW for FPS stop signal failed: {}",
                    io::Error::last_os_error()
                ));
            }
            if let Err(e) = sd.verify_handle_owner(stop_event) {
                unsafe {
                    let _ = CloseHandle(stop_event);
                }
                return Err(e);
            }

            let pipe_name: Vec<u16> = pipe_path_for_token(token)?
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let pipe = unsafe {
                CreateFileW(
                    pipe_name.as_ptr(),
                    GENERIC_WRITE | READ_CONTROL,
                    0,
                    null(),
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    0,
                )
            };
            if pipe == 0 || pipe == INVALID_HANDLE_VALUE {
                let err = io::Error::last_os_error();
                unsafe {
                    let _ = CloseHandle(stop_event);
                }
                return Err(format!("CreateFileW on FPS stream pipe failed: {err}"));
            }
            if let Err(e) = sd.verify_handle_owner(pipe) {
                unsafe {
                    let _ = CloseHandle(pipe);
                    let _ = CloseHandle(stop_event);
                }
                return Err(e);
            }

            Ok(Self { pipe, stop_event })
        }

        pub fn stop_event_handle(&self) -> isize {
            self.stop_event
        }

        pub fn write_all(&self, mut data: &[u8]) -> Result<(), io::Error> {
            while !data.is_empty() {
                let mut written = 0u32;
                let chunk_len = data.len().min(u32::MAX as usize) as u32;
                let ok = unsafe {
                    WriteFile(
                        self.pipe,
                        data.as_ptr(),
                        chunk_len,
                        &mut written,
                        null_mut(),
                    )
                };
                if ok == 0 {
                    return Err(io::Error::last_os_error());
                }
                if written == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Zero bytes written to FPS stream pipe",
                    ));
                }
                data = &data[written as usize..];
            }
            Ok(())
        }
    }

    impl Drop for FpsStreamClient {
        fn drop(&mut self) {
            if self.pipe != 0 && self.pipe != INVALID_HANDLE_VALUE {
                unsafe {
                    let _ = CloseHandle(self.pipe);
                }
            }
            if self.stop_event != 0 && self.stop_event != INVALID_HANDLE_VALUE {
                unsafe {
                    let _ = CloseHandle(self.stop_event);
                }
            }
        }
    }

    /// RAII Win32 Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` so PresentMon
    /// can NEVER survive the elevated worker's exit.
    pub struct KillOnCloseJob {
        handle: isize,
    }

    impl KillOnCloseJob {
        pub fn new() -> Result<Self, String> {
            let h = unsafe { CreateJobObjectW(null(), null()) };
            if h == 0 {
                return Err(format!(
                    "CreateJobObjectW failed: {}",
                    io::Error::last_os_error()
                ));
            }
            let info = JobObjectExtendedLimitInformation {
                basic_limit_information: JobObjectBasicLimitInformation {
                    per_process_user_time_limit: 0,
                    per_job_user_time_limit: 0,
                    limit_flags: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
                    minimum_working_set_size: 0,
                    maximum_working_set_size: 0,
                    active_process_limit: 0,
                    affinity: 0,
                    priority_class: 0,
                    scheduling_class: 0,
                },
                io_info: [0; 6],
                process_memory_limit: 0,
                job_memory_limit: 0,
                peak_process_memory_used: 0,
                peak_job_memory_used: 0,
            };
            let ok = unsafe {
                SetInformationJobObject(
                    h,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    (&info as *const JobObjectExtendedLimitInformation).cast(),
                    std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
                )
            };
            if ok == 0 {
                let err = io::Error::last_os_error();
                unsafe {
                    let _ = CloseHandle(h);
                }
                return Err(format!("SetInformationJobObject failed: {err}"));
            }
            Ok(Self { handle: h })
        }

        pub fn assign_pid(&self, pid: u32) -> Result<(), String> {
            const PROCESS_SET_QUOTA: u32 = 0x0100;
            let proc_h = unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid) };
            if proc_h == 0 {
                return Err(format!(
                    "OpenProcess(PID {pid}) for job assignment failed: {}",
                    io::Error::last_os_error()
                ));
            }
            let ok = unsafe { AssignProcessToJobObject(self.handle, proc_h) };
            let err = io::Error::last_os_error();
            unsafe {
                let _ = CloseHandle(proc_h);
            }
            if ok == 0 {
                return Err(format!("AssignProcessToJobObject failed: {err}"));
            }
            Ok(())
        }

        pub fn terminate(&self) {
            unsafe {
                let _ = TerminateJobObject(self.handle, 0);
            }
        }

        pub fn raw_handle(&self) -> isize {
            self.handle
        }
    }

    impl Drop for KillOnCloseJob {
        fn drop(&mut self) {
            if self.handle != 0 && self.handle != INVALID_HANDLE_VALUE {
                unsafe {
                    let _ = CloseHandle(self.handle);
                }
            }
        }
    }

    /// RAII wrapper around an owned Win32 kernel handle (e.g., parent process `SYNCHRONIZE` handle).
    pub struct OwnedKernelHandle {
        handle: isize,
    }

    impl OwnedKernelHandle {
        pub fn raw_handle(&self) -> isize {
            self.handle
        }

        pub fn terminate_process(&self) {
            unsafe {
                let _ = TerminateProcess(self.handle, 0);
            }
        }
    }

    impl Drop for OwnedKernelHandle {
        fn drop(&mut self) {
            if self.handle != 0 && self.handle != INVALID_HANDLE_VALUE {
                unsafe {
                    let _ = CloseHandle(self.handle);
                }
            }
        }
    }

    /// Opens a `PROCESS_TERMINATE` handle for fallback termination if job assignment is unavailable.
    pub fn open_process_for_terminate(pid: u32) -> Option<OwnedKernelHandle> {
        let h = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
        if h == 0 || h == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(OwnedKernelHandle { handle: h })
        }
    }

    /// Verifies that `parent_pid` is running the exact expected companion `pc-detective-x.exe`
    /// under `expected_user_sid`, and returns a `SYNCHRONIZE` handle for zero-CPU parent-death watch.
    pub fn open_verified_parent_process(
        parent_pid: u32,
        expected_exe: &Path,
        expected_user_sid: &str,
    ) -> Result<OwnedKernelHandle, String> {
        if !is_valid_target_pid(parent_pid) {
            return Err("Invalid parent process ID".into());
        }
        let proc_h = unsafe {
            OpenProcess(
                SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                parent_pid,
            )
        };
        if proc_h == 0 || proc_h == INVALID_HANDLE_VALUE {
            return Err("Unable to verify invoking PC Detective X parent process".into());
        }
        let guard = OwnedKernelHandle { handle: proc_h };

        // 1. Verify parent executable image path matches the companion pc-detective-x.exe.
        let mut path_buf = vec![0u16; 1024];
        let mut path_len = path_buf.len() as u32;
        if unsafe {
            QueryFullProcessImageNameW(guard.handle, 0, path_buf.as_mut_ptr(), &mut path_len)
        } == 0
        {
            return Err("Unable to query invoking parent executable path".into());
        }
        let actual_path = String::from_utf16_lossy(&path_buf[..path_len as usize]);
        let actual_norm = actual_path
            .strip_prefix(r"\\?\")
            .unwrap_or(&actual_path)
            .replace('/', "\\")
            .to_ascii_lowercase();
        let expected_raw = expected_exe.to_string_lossy();
        let expected_norm = expected_raw
            .strip_prefix(r"\\?\")
            .unwrap_or(&expected_raw)
            .replace('/', "\\")
            .to_ascii_lowercase();
        if actual_norm != expected_norm {
            return Err(
                "Unauthorized caller: FPS capture worker accepts requests only from installed PC Detective X"
                    .into(),
            );
        }

        // 2. Verify parent process user SID matches expected interactive user SID.
        let mut tok: isize = 0;
        if unsafe { OpenProcessToken(guard.handle, TOKEN_QUERY, &mut tok) } == 0 || tok == 0 {
            return Err("Unable to inspect invoking parent process token".into());
        }
        let _tok_guard = OwnedKernelHandle { handle: tok };
        let mut needed = 0u32;
        unsafe {
            GetTokenInformation(tok, TOKEN_USER_CLASS, null_mut(), 0, &mut needed);
        }
        if needed == 0 {
            return Err("Unable to read invoking parent token user".into());
        }
        let mut buf = vec![0u8; needed as usize];
        if unsafe {
            GetTokenInformation(
                tok,
                TOKEN_USER_CLASS,
                buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        } == 0
        {
            return Err("Failed to query invoking parent token user".into());
        }
        let user_sid = unsafe { (*(buf.as_ptr() as *const SidAndAttributes)).sid };
        if user_sid.is_null() {
            return Err("Missing parent token user SID".into());
        }
        let mut sid_ptr: *mut u16 = null_mut();
        if unsafe { ConvertSidToStringSidW(user_sid, &mut sid_ptr) } == 0 || sid_ptr.is_null() {
            return Err("Failed to format invoking parent user SID".into());
        }
        let _sid_guard = LocalAllocGuard(sid_ptr.cast());
        let mut len = 0usize;
        unsafe {
            while *sid_ptr.add(len) != 0 {
                len += 1;
            }
        }
        let parent_sid =
            String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(sid_ptr, len) });
        if !parent_sid.eq_ignore_ascii_case(expected_user_sid) {
            return Err(crate::recovery_report::PROFILE_MISMATCH.into());
        }

        Ok(guard)
    }

    /// Blocks with zero polling until any handle in `handles` is signaled (`INFINITE`).
    /// Returns the index into `handles` that fired, or `None` on Win32 wait failure.
    pub fn wait_any_infinite(handles: &[isize]) -> Option<usize> {
        if handles.is_empty() {
            return None;
        }
        let count = handles.len().min(64) as u32;
        let rc = unsafe { WaitForMultipleObjects(count, handles.as_ptr(), 0, INFINITE) };
        if (WAIT_OBJECT_0..WAIT_OBJECT_0 + count).contains(&rc) {
            Some((rc - WAIT_OBJECT_0) as usize)
        } else {
            None
        }
    }

    /// Helper to terminate a job object by raw handle from a watchdog thread.
    pub fn terminate_job_raw(job_handle: isize) {
        if job_handle != 0 && job_handle != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = TerminateJobObject(job_handle, 0);
            }
        }
    }

    /// Helper to terminate a process by raw handle from a watchdog thread.
    pub fn terminate_process_raw(proc_handle: isize) {
        if proc_handle != 0 && proc_handle != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = TerminateProcess(proc_handle, 0);
            }
        }
    }
}

#[cfg(windows)]
pub use win32_ipc::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_token_session_and_args_validation_enforces_strict_allowlist() {
        let good_token = "a".repeat(64);
        assert!(is_valid_channel_token(&good_token));
        assert!(!is_valid_channel_token("short"));
        assert!(!is_valid_channel_token(&format!("{}z", "a".repeat(63))));

        assert!(is_valid_session_name("PCDX_Live_1234_1"));
        assert!(!is_valid_session_name("OtherSession_1"));
        assert!(!is_valid_session_name("PCDX_Live_"));
        assert!(!is_valid_session_name("PCDX_Live_123;evil"));

        assert!(!is_valid_target_pid(0));
        assert!(!is_valid_target_pid(4));
        assert!(is_valid_target_pid(4242));

        let args = build_bundled_presentmon_args(4242, "PCDX_Live_1000_2").unwrap();
        assert_eq!(
            args,
            vec![
                "--process_id",
                "4242",
                "--output_stdout",
                "--no_console_stats",
                "--terminate_on_proc_exit",
                "--session_name",
                "PCDX_Live_1000_2",
            ]
        );
        assert!(
            !args.iter().any(|a| a.contains("restart_as_admin")),
            "Must never pass --restart_as_admin to PresentMon"
        );
        assert!(build_bundled_presentmon_args(0, "PCDX_Live_1000_2").is_err());
        assert!(build_bundled_presentmon_args(4242, "BadSession").is_err());
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn win32_ffi_struct_sizes_match_x64_abi() {
        assert_eq!(std::mem::size_of::<Overlapped>(), 32);
        assert_eq!(
            std::mem::size_of::<JobObjectExtendedLimitInformation>(),
            144
        );
    }

    #[cfg(windows)]
    #[test]
    fn fps_stream_pipe_roundtrips_lines_and_wakes_immediately_on_stop_signal() {
        let server = FpsStreamServer::create().unwrap();
        let token = server.token().to_owned();
        let stop = server.stop_signal();
        let pending = server.begin_accept().unwrap();

        let writer = std::thread::spawn(move || {
            let client = FpsStreamClient::connect(&token).unwrap();
            client
                .write_all(b"Application,ProcessID,TimeInSeconds,MsBetweenPresents\nGame.exe,4242,0.016,8.33\n")
                .unwrap();
            // Wait for stop signal without polling (proves client observes stop event cleanly).
            let idx = wait_any_infinite(&[client.stop_event_handle()]);
            assert_eq!(idx, Some(0));
        });

        let accepted = server.wait_for_accept(pending, None, Some(std::process::id()), 5_000);
        assert_eq!(accepted, AcceptWaitResult::Connected);

        let read_event = ManualResetEvent::new().unwrap();
        let mut buf = [0u8; 512];
        let mut collected = String::new();
        while !collected.contains("Game.exe,4242,0.016,8.33\n") {
            match server.read_chunk_interruptible(&mut buf, &read_event) {
                ReadChunkResult::Data(n) => {
                    collected.push_str(&String::from_utf8_lossy(&buf[..n]));
                }
                other => panic!("Unexpected pipe read result: {other:?}"),
            }
        }

        // Now trigger stop_signal while a read would otherwise block -> must wake immediately.
        let stop_clone = std::sync::Arc::clone(&stop);
        let stopper = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(25));
            stop_clone.signal();
        });
        let started = std::time::Instant::now();
        let res = server.read_chunk_interruptible(&mut buf, &read_event);
        assert_eq!(res, ReadChunkResult::Stopped);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "Interruptible read must wake immediately on stop signal"
        );

        stopper.join().unwrap();
        writer.join().unwrap();
    }
}
