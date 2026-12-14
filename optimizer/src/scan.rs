use crate::catalog::{catalog, Definition, Source};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, io::Write, process::Stdio};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Status {
    Known,
    Unsupported,
    Unavailable,
    Unknown,
    PolicyControlled,
    AccessDenied,
}
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Reading {
    pub key: String,
    pub detail: String,
    pub enabled: Option<bool>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    pub status: Status,
    pub rows: Vec<Reading>,
}
impl Observation {
    pub fn empty(status: Status) -> Self {
        Self {
            status,
            rows: vec![],
        }
    }
    pub fn toggle(&self) -> Option<bool> {
        if self.status != Status::Known || self.rows.len() != 1 {
            return None;
        }
        self.rows[0].enabled
    }
}
pub type Scan = BTreeMap<String, Observation>;
pub fn gaming_clear(s: &Scan) -> bool {
    s.get("gaming").and_then(Observation::toggle) == Some(false)
}

pub use pcdx_recovery::gaming::{
    check_gaming_safety_gate, parse_gaming_safety_gate_json, GamingBlockerEntry,
    GamingSafetyGateReport,
};
pub fn supported(d: &Definition, s: &Scan) -> bool {
    s.get("os").is_some_and(|os| {
        os.toggle() == Some(true)
            && os.rows[0].key.parse::<u32>().is_ok_and(|n| {
                (n == 19045 || n >= 22000) && (d.min_build..=d.max_build).contains(&n)
            })
    })
}
fn task_matches(target: &str, key: &str) -> bool {
    if key.eq_ignore_ascii_case(target) {
        return true;
    }
    // Some Brave registrations append a GUID. Match only that grammar in the same folder.
    if !target.starts_with("\\BraveSoftwareUpdateTaskMachine") {
        return false;
    }
    let Some(prefix) = key.get(..target.len()) else {
        return false;
    };
    let suffix = &key[target.len()..];
    let Some(guid) = suffix.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return false;
    };
    let groups: Vec<_> = guid.split('-').collect();
    prefix.eq_ignore_ascii_case(target)
        && groups.len() == 5
        && groups
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(g, n)| g.len() == n && g.bytes().all(|b| b.is_ascii_hexdigit()))
}
pub fn observe(d: &Definition, s: &Scan) -> Observation {
    if s.get("os")
        .is_some_and(|os| os.status == Status::Known && os.toggle().is_some())
        && !supported(d, s)
    {
        return Observation::empty(Status::Unsupported);
    }
    if d.source == Source::Adapter
        && s.get("ethernet")
            .is_some_and(|v| v.status == Status::Known && v.rows.is_empty())
    {
        return Observation::empty(Status::Unsupported);
    }
    let group = match d.source {
        Source::Service => "services",
        Source::Task
            if crate::adapters::feedback_tasks::is_candidate(&d.id) && s.contains_key(&d.id) =>
        {
            &d.id
        }
        Source::Task => "tasks",
        Source::Adapter => "adapters",
        Source::Fact => &d.target,
        _ => &d.id,
    };
    let Some(raw) = s.get(group) else {
        return Observation::empty(Status::Unknown);
    };
    if raw.status != Status::Known {
        return Observation::empty(raw.status);
    }
    let mut rows: Vec<_> = match d.source {
        Source::Service => match d.target.strip_suffix("_*") {
            Some(base) => {
                let instances: Vec<_> = raw
                    .rows
                    .iter()
                    .filter(|r| {
                        r.key.rsplit_once('_').is_some_and(|(name, suffix)| {
                            name.eq_ignore_ascii_case(base)
                                && !suffix.is_empty()
                                && suffix.bytes().all(|b| b.is_ascii_hexdigit())
                        })
                    })
                    .cloned()
                    .collect();
                // Prefer the exact single active per-user instance when present.
                // When 0 instances exist (disabled & rebooted) or >1 instances exist (multi-session
                // host), use the persistent SCM template row (`BluetoothUserService` / `WpnUserService`)
                // so the card remains controllable and never arbitrarily picks a random session row.
                if instances.len() == 1 {
                    instances
                } else {
                    let template_rows: Vec<_> = raw
                        .rows
                        .iter()
                        .filter(|r| r.key.eq_ignore_ascii_case(base))
                        .cloned()
                        .collect();
                    if !template_rows.is_empty() {
                        template_rows
                    } else {
                        instances
                    }
                }
            }
            None => raw
                .rows
                .iter()
                .filter(|r| r.key.eq_ignore_ascii_case(&d.target))
                .cloned()
                .collect(),
        },
        Source::Task => raw
            .rows
            .iter()
            .filter(|r| task_matches(&d.target, &r.key))
            .cloned()
            .collect(),
        Source::Adapter => raw
            .rows
            .iter()
            .filter(|r| r.key.eq_ignore_ascii_case(&d.target))
            .cloned()
            .collect(),
        _ => raw.rows.clone(),
    };
    rows.sort();
    if rows.is_empty() {
        return Observation::empty(Status::Unavailable);
    }
    let is_direct_writable_policy_key = matches!(
        d.id.as_str(),
        "reg.allowgamedvr"
            | "reg.allowtelemetry"
            | "reg.excludewudriversinqualityupdate"
            | "background.policy"
            | "privacy.bing-search"
            | "privacy.copilot-button"
            | "privacy.consumer-features"
            | "updates.delivery-optimization"
    );
    let policy = (!is_direct_writable_policy_key && d.target.contains("\\Policies\\"))
        || (matches!(
            d.id.as_str(),
            "reg.gamedvr-enabled" | "reg.appcaptureenabled"
        ) && s.get("reg.allowgamedvr").is_some_and(|v| {
            v.status == Status::Known
                && v.rows
                    .iter()
                    .any(|r| r.detail != "Absent" || r.enabled.is_some())
        }))
        || (d.id == "privacy.advertising"
            && s.get("privacy.advertising.policy").is_some_and(|v| {
                v.status == Status::Known
                    && v.rows
                        .iter()
                        .any(|r| r.detail != "Absent" || r.enabled.is_some())
            }));
    Observation {
        status: if policy {
            Status::PolicyControlled
        } else {
            Status::Known
        },
        rows,
    }
}
/// Run only the bundled, fixed Windows queries. Selections are never supplied as commands.
pub fn inspect() -> Result<Scan, String> {
    let c = catalog()?;

    let script = concat!(
        include_str!("../../scripts/game_safety.ps1"),
        "\n",
        include_str!("inspect.ps1")
    );
    let input: Vec<_> = c
        .values()
        .filter(|d| matches!(d.source, Source::Registry | Source::Tcp))
        .map(|d| serde_json::json!({"id":d.id,"source":d.source,"target":d.target}))
        .collect();
    let input_bytes = serde_json::to_string(&input)
        .map_err(|e| e.to_string())?
        .into_bytes();

    #[cfg(windows)]
    let (success, stdout, stderr) = if win32_deelevate::is_current_process_elevated()? {
        win32_deelevate::run_inspect_deelevated(script, &input_bytes)?
    } else {
        run_inspect_direct(script, &input_bytes)?
    };
    #[cfg(not(windows))]
    let (success, stdout, stderr) = run_inspect_direct(script, &input_bytes)?;

    if !success {
        return Err(String::from_utf8_lossy(&stderr).to_string());
    }
    let mut scan: Scan = serde_json::from_slice(&stdout)
        .map_err(|e| format!("invalid scan: {e}: {}", String::from_utf8_lossy(&stderr)))?;
    // Native Win32 `powrprof.dll` / `kernel32.dll` reads for `cpu-limit`, `modern-standby`, and
    // `ac-power` (zero `Add-Type`/`csc.exe` overhead, works identically across all Windows UI
    // languages + WDAC/AppLocker, and handles laptops vs desktops accurately).
    #[cfg(windows)]
    {
        match pcdx_recovery::real_adapters::read_windows_cpu_ac_max_percent() {
            Ok(pct) => {
                scan.insert(
                    "cpu-limit".to_owned(),
                    Observation {
                        status: Status::Known,
                        rows: vec![Reading {
                            key: "AC percent".to_owned(),
                            detail: pct.to_string(),
                            enabled: None,
                        }],
                    },
                );
            }
            Err(_) => {
                scan.entry("cpu-limit".to_owned())
                    .or_insert_with(|| Observation::empty(Status::Unknown));
            }
        }
        if let Some(aoac) = query_windows_modern_standby_aoac() {
            scan.insert(
                "modern-standby".to_owned(),
                Observation {
                    status: Status::Known,
                    rows: vec![Reading {
                        key: "AoAc".to_owned(),
                        detail: if aoac {
                            "S0 Low Power Idle (Modern Standby)".to_owned()
                        } else {
                            "Legacy S3 Standby".to_owned()
                        },
                        enabled: Some(aoac),
                    }],
                },
            );
        }
        if let Some((ac_online, battery_pct)) = query_windows_ac_power_status() {
            let detail = match (ac_online, battery_pct) {
                (Some(true), Some(pct)) => format!("AC Power ({pct}%)"),
                (Some(true), None) => "AC Power".to_owned(),
                (Some(false), Some(pct)) => format!("Battery ({pct}%)"),
                (Some(false), None) => "Battery".to_owned(),
                (None, _) => "Unknown".to_owned(),
            };
            scan.insert(
                "ac-power".to_owned(),
                Observation {
                    status: Status::Known,
                    rows: vec![Reading {
                        key: "ACLineStatus".to_owned(),
                        detail,
                        enabled: ac_online,
                    }],
                },
            );
        }
    }
    for sensor in scan.values_mut() {
        sensor.rows.sort()
    }
    Ok(scan)
}

fn run_inspect_direct(
    script: &str,
    input_bytes: &[u8],
) -> Result<(bool, Vec<u8>, Vec<u8>), String> {
    let mut child = pcdx_recovery::gaming::background_powershell()?
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    child
        .stdin
        .take()
        .ok_or("missing stdin")?
        .write_all(input_bytes)
        .map_err(|e| e.to_string())?;
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    Ok((out.status.success(), out.stdout, out.stderr))
}

#[cfg(windows)]
fn query_windows_modern_standby_aoac() -> Option<bool> {
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct BatteryReportingScale {
        granularity: u32,
        capacity: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Win32SystemPowerCapabilities {
        power_button_present: u8,
        sleep_button_present: u8,
        lid_present: u8,
        system_s1: u8,
        system_s2: u8,
        system_s3: u8,
        system_s4: u8,
        system_s5: u8,
        hiber_file_present: u8,
        full_wake: u8,
        video_dim_present: u8,
        apm_present: u8,
        ups_present: u8,
        thermal_control: u8,
        processor_throttle: u8,
        processor_min_throttle: u8,
        processor_max_throttle: u8,
        fast_system_s4: u8,
        hiberboot: u8,
        wake_alarm_present: u8,
        ao_ac: u8,
        disk_spin_down: u8,
        hiber_file_type: u8,
        ao_ac_connectivity_supported: u8,
        spare3: [u8; 6],
        system_batteries_present: u8,
        batteries_are_short_term: u8,
        battery_scale: [BatteryReportingScale; 3],
        ac_online_wake: i32,
        soft_lid_wake: i32,
        rtc_wake: i32,
        min_device_wake_state: i32,
        default_low_latency_wake: i32,
    }
    const _: [(); 76] = [(); std::mem::size_of::<Win32SystemPowerCapabilities>()];

    #[link(name = "powrprof")]
    extern "system" {
        fn GetPwrCapabilities(lpspc: *mut Win32SystemPowerCapabilities) -> u8;
    }

    let mut caps = Win32SystemPowerCapabilities::default();
    let ok = unsafe { GetPwrCapabilities(&mut caps) };
    (ok != 0).then_some(caps.ao_ac != 0)
}

#[cfg(windows)]
fn query_windows_ac_power_status() -> Option<(Option<bool>, Option<u8>)> {
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Win32SystemPowerStatus {
        ac_line_status: u8,
        battery_flag: u8,
        battery_life_percent: u8,
        system_status_flag: u8,
        battery_life_time: u32,
        battery_full_life_time: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemPowerStatus(lp_system_power_status: *mut Win32SystemPowerStatus) -> i32;
    }

    let mut st = Win32SystemPowerStatus::default();
    let ok = unsafe { GetSystemPowerStatus(&mut st) };
    if ok == 0 {
        return None;
    }
    let ac_online = match st.ac_line_status {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    };
    let pct = (st.battery_life_percent <= 100 && (st.battery_flag & 128) == 0)
        .then_some(st.battery_life_percent);
    Some((ac_online, pct))
}

#[cfg(windows)]
mod win32_deelevate {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_DUPLICATE: u32 = 0x0002;
    const TOKEN_ASSIGN_PRIMARY: u32 = 0x0001;
    const TOKEN_ADJUST_DEFAULT: u32 = 0x0080;
    const TOKEN_ADJUST_SESSIONID: u32 = 0x0100;
    const TOKEN_USER_CLASS: u32 = 1;
    const TOKEN_ELEVATION_CLASS: u32 = 20;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const SECURITY_IMPERSONATION: u32 = 2;
    const TOKEN_PRIMARY: u32 = 1;
    const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;
    const STARTF_USESHOWWINDOW: u32 = 0x0000_0001;
    const STARTF_USESTDHANDLES: u32 = 0x0000_0100;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const WAIT_INFINITE: u32 = 0xFFFF_FFFF;

    #[repr(C)]
    struct TokenElevation {
        token_is_elevated: u32,
    }

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct SecurityAttributes {
        length: u32,
        security_descriptor: *mut c_void,
        inherit_handle: i32,
    }

    #[repr(C)]
    struct StartupInfoW {
        cb: u32,
        reserved: *mut u16,
        desktop: *mut u16,
        title: *mut u16,
        x: u32,
        y: u32,
        x_size: u32,
        y_size: u32,
        x_count_chars: u32,
        y_count_chars: u32,
        fill_attribute: u32,
        flags: u32,
        show_window: u16,
        cb_reserved2: u16,
        lp_reserved2: *mut u8,
        std_input: isize,
        std_output: isize,
        std_error: isize,
    }

    #[repr(C)]
    struct ProcessInformation {
        process: isize,
        thread: isize,
        process_id: u32,
        thread_id: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
        fn CloseHandle(handle: isize) -> i32;
        fn CreatePipe(
            read: *mut isize,
            write: *mut isize,
            sa: *const SecurityAttributes,
            size: u32,
        ) -> i32;
        fn SetHandleInformation(handle: isize, mask: u32, flags: u32) -> i32;
        fn ReadFile(
            file: isize,
            buf: *mut u8,
            to_read: u32,
            read: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        fn WriteFile(
            file: isize,
            buf: *const u8,
            to_write: u32,
            written: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        fn WaitForSingleObject(handle: isize, ms: u32) -> u32;
        fn GetExitCodeProcess(process: isize, code: *mut u32) -> i32;
        fn GetLastError() -> u32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(process: isize, access: u32, token: *mut isize) -> i32;
        fn GetTokenInformation(
            token: isize,
            class: u32,
            info: *mut c_void,
            len: u32,
            ret_len: *mut u32,
        ) -> i32;
        fn EqualSid(sid1: *mut c_void, sid2: *mut c_void) -> i32;
        fn DuplicateTokenEx(
            existing: isize,
            access: u32,
            attrs: *const c_void,
            impersonation: u32,
            token_type: u32,
            new_token: *mut isize,
        ) -> i32;
        fn CreateProcessWithTokenW(
            token: isize,
            logon_flags: u32,
            app_name: *const u16,
            cmd_line: *mut u16,
            creation_flags: u32,
            env: *const c_void,
            current_dir: *const u16,
            startup_info: *const StartupInfoW,
            process_info: *mut ProcessInformation,
        ) -> i32;
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetShellWindow() -> isize;
        fn GetWindowThreadProcessId(hwnd: isize, pid: *mut u32) -> u32;
    }

    struct OwnedHandle(isize);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if self.0 != 0 && self.0 != -1 {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    fn token_is_elevated(token: isize) -> Result<bool, String> {
        let mut elev = TokenElevation {
            token_is_elevated: 0,
        };
        let mut len = 0u32;
        let ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_ELEVATION_CLASS,
                (&mut elev as *mut TokenElevation).cast(),
                std::mem::size_of::<TokenElevation>() as u32,
                &mut len,
            )
        };
        if ok == 0 || len as usize != std::mem::size_of::<TokenElevation>() {
            return Err("Unable to verify the inspection token's elevation".into());
        }
        Ok(elev.token_is_elevated != 0)
    }

    pub(super) fn is_current_process_elevated() -> Result<bool, String> {
        let mut tok: isize = 0;
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) };
        if ok == 0 {
            return Err("Unable to open the inspection token".into());
        }
        let guard = OwnedHandle(tok);
        token_is_elevated(guard.0)
    }

    fn read_token_user_buf(token: isize) -> Result<Vec<u8>, String> {
        let mut needed = 0u32;
        unsafe {
            GetTokenInformation(token, TOKEN_USER_CLASS, null_mut(), 0, &mut needed);
        }
        if needed == 0 {
            return Err("Unable to query process user identity".into());
        }
        let mut buf = vec![0u8; needed as usize];
        let ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err("Unable to read process user identity".into());
        }
        Ok(buf)
    }

    fn quote_win_arg(arg: &str) -> String {
        if !arg.is_empty() && !arg.bytes().any(|b| b == b' ' || b == b'\t' || b == b'"') {
            return arg.to_owned();
        }
        let mut out = String::with_capacity(arg.len() + 2);
        out.push('"');
        let mut backslashes = 0usize;
        for ch in arg.chars() {
            if ch == '\\' {
                backslashes += 1;
            } else if ch == '"' {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                backslashes = 0;
                out.push('"');
            } else {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
        for _ in 0..(backslashes * 2) {
            out.push('\\');
        }
        out.push('"');
        out
    }

    fn read_all_handle(handle: isize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let mut n = 0u32;
            let ok = unsafe {
                ReadFile(
                    handle,
                    chunk.as_mut_ptr(),
                    chunk.len() as u32,
                    &mut n,
                    null_mut(),
                )
            };
            if ok == 0 || n == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..n as usize]);
        }
        out
    }

    /// Runs `inspect.ps1` using the interactive desktop shell's standard-user medium-integrity token
    /// when the GUI was launched elevated as the same user — keeping `inspect.ps1`'s standard-user
    /// guard 100% intact and failing closed if launched under a different administrator account.
    pub(super) fn run_inspect_deelevated(
        script: &str,
        input_bytes: &[u8],
    ) -> Result<(bool, Vec<u8>, Vec<u8>), String> {
        let mut cur_tok: isize = 0;
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut cur_tok) } == 0 {
            return Err("ELEVATED_INSPECT_UNAVAILABLE: Unable to inspect current token".into());
        }
        let cur_tok = OwnedHandle(cur_tok);
        let cur_user_buf = read_token_user_buf(cur_tok.0)?;
        let cur_sid = unsafe { (*(cur_user_buf.as_ptr() as *const SidAndAttributes)).sid };

        let shell_hwnd = unsafe { GetShellWindow() };
        if shell_hwnd == 0 {
            return Err(
                "ELEVATED_INSPECT_UNAVAILABLE: Desktop shell session unavailable for standard-user inspection. Launch PC DETECTIVE X normally without Run as Administrator."
                    .into(),
            );
        }
        let mut shell_pid = 0u32;
        unsafe {
            GetWindowThreadProcessId(shell_hwnd, &mut shell_pid);
        }
        if shell_pid == 0 {
            return Err(
                "ELEVATED_INSPECT_UNAVAILABLE: Desktop shell process unavailable. Launch PC DETECTIVE X normally."
                    .into(),
            );
        }
        let shell_proc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, shell_pid) };
        if shell_proc == 0 {
            return Err(
                "ELEVATED_SEPARATE_ADMIN: PC DETECTIVE X is running under a different administrator account. Launch normally as your signed-in Windows account."
                    .into(),
            );
        }
        let shell_proc = OwnedHandle(shell_proc);

        let mut shell_tok: isize = 0;
        if unsafe { OpenProcessToken(shell_proc.0, TOKEN_DUPLICATE | TOKEN_QUERY, &mut shell_tok) }
            == 0
        {
            return Err(
                "ELEVATED_SEPARATE_ADMIN: PC DETECTIVE X is running under a different administrator account. Launch normally as your signed-in Windows account."
                    .into(),
            );
        }
        let shell_tok = OwnedHandle(shell_tok);
        let shell_user_buf = read_token_user_buf(shell_tok.0)?;
        let shell_sid = unsafe { (*(shell_user_buf.as_ptr() as *const SidAndAttributes)).sid };

        if unsafe { EqualSid(cur_sid, shell_sid) } == 0 {
            return Err(
                "ELEVATED_SEPARATE_ADMIN: PC DETECTIVE X is running under a different administrator account. Launch normally as your signed-in Windows account to inspect and apply optimizations safely."
                    .into(),
            );
        }
        if token_is_elevated(shell_tok.0)? {
            return Err(
                "ELEVATED_INSPECT_UNAVAILABLE: Windows desktop shell is running elevated (UAC disabled); standard-user inspection requires standard UAC mode."
                    .into(),
            );
        }

        let mut primary_tok: isize = 0;
        let dup_ok = unsafe {
            DuplicateTokenEx(
                shell_tok.0,
                TOKEN_ASSIGN_PRIMARY
                    | TOKEN_DUPLICATE
                    | TOKEN_QUERY
                    | TOKEN_ADJUST_DEFAULT
                    | TOKEN_ADJUST_SESSIONID,
                null(),
                SECURITY_IMPERSONATION,
                TOKEN_PRIMARY,
                &mut primary_tok,
            )
        };
        if dup_ok == 0 {
            return Err(format!(
                "ELEVATED_INSPECT_UNAVAILABLE: Failed to prepare standard-user inspection token (win32={})",
                unsafe { GetLastError() }
            ));
        }
        let primary_tok = OwnedHandle(primary_tok);

        let sa = SecurityAttributes {
            length: std::mem::size_of::<SecurityAttributes>() as u32,
            security_descriptor: null_mut(),
            inherit_handle: 1,
        };
        let (mut in_r, mut in_w) = (0isize, 0isize);
        let (mut out_r, mut out_w) = (0isize, 0isize);
        let (mut err_r, mut err_w) = (0isize, 0isize);
        if unsafe { CreatePipe(&mut in_r, &mut in_w, &sa, 0) } == 0
            || unsafe { CreatePipe(&mut out_r, &mut out_w, &sa, 0) } == 0
            || unsafe { CreatePipe(&mut err_r, &mut err_w, &sa, 0) } == 0
        {
            for h in [in_r, in_w, out_r, out_w, err_r, err_w] {
                if h != 0 {
                    unsafe {
                        CloseHandle(h);
                    }
                }
            }
            return Err("ELEVATED_INSPECT_UNAVAILABLE: Failed to create inspection pipes".into());
        }
        let in_r = OwnedHandle(in_r);
        let in_w = OwnedHandle(in_w);
        let out_r = OwnedHandle(out_r);
        let out_w = OwnedHandle(out_w);
        let err_r = OwnedHandle(err_r);
        let err_w = OwnedHandle(err_w);

        unsafe {
            SetHandleInformation(in_w.0, HANDLE_FLAG_INHERIT, 0);
            SetHandleInformation(out_r.0, HANDLE_FLAG_INHERIT, 0);
            SetHandleInformation(err_r.0, HANDLE_FLAG_INHERIT, 0);
        }

        let ps_exe = pcdx_recovery::gaming::system_powershell()?;
        let ps_str = ps_exe.to_string_lossy();
        let full_cmd = deelevated_command_line(&ps_str);
        let stdin_payload = build_deelevated_stdin_payload(script, input_bytes)?;
        let ps_wide: Vec<u16> = ps_exe
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut cmd_wide: Vec<u16> = std::ffi::OsStr::new(&full_cmd)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let si = StartupInfoW {
            cb: std::mem::size_of::<StartupInfoW>() as u32,
            reserved: null_mut(),
            desktop: null_mut(),
            title: null_mut(),
            x: 0,
            y: 0,
            x_size: 0,
            y_size: 0,
            x_count_chars: 0,
            y_count_chars: 0,
            fill_attribute: 0,
            flags: STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW,
            show_window: 0,
            cb_reserved2: 0,
            lp_reserved2: null_mut(),
            std_input: in_r.0,
            std_output: out_w.0,
            std_error: err_w.0,
        };
        let mut pi = ProcessInformation {
            process: 0,
            thread: 0,
            process_id: 0,
            thread_id: 0,
        };

        let created = unsafe {
            CreateProcessWithTokenW(
                primary_tok.0,
                0,
                ps_wide.as_ptr(),
                cmd_wide.as_mut_ptr(),
                CREATE_NO_WINDOW,
                null(),
                null(),
                &si,
                &mut pi,
            )
        };
        if created == 0 {
            return Err(format!(
                "ELEVATED_INSPECT_UNAVAILABLE: Unable to start standard-user inspection (win32={})",
                unsafe { GetLastError() }
            ));
        }
        let proc_guard = OwnedHandle(pi.process);
        let _thread_guard = OwnedHandle(pi.thread);

        // Close child ends in parent so reader threads see EOF cleanly when child exits
        drop(in_r);
        drop(out_w);
        drop(err_w);

        let out_handle = out_r.0;
        let err_handle = err_r.0;
        let out_thread = std::thread::spawn(move || read_all_handle(out_handle));
        let err_thread = std::thread::spawn(move || read_all_handle(err_handle));

        let mut offset = 0usize;
        while offset < stdin_payload.len() {
            let mut written = 0u32;
            let ok = unsafe {
                WriteFile(
                    in_w.0,
                    stdin_payload[offset..].as_ptr(),
                    (stdin_payload.len() - offset) as u32,
                    &mut written,
                    null_mut(),
                )
            };
            if ok == 0 || written == 0 {
                break;
            }
            offset += written as usize;
        }
        drop(in_w);

        unsafe {
            WaitForSingleObject(proc_guard.0, WAIT_INFINITE);
        }
        let mut exit_code = 1u32;
        unsafe {
            GetExitCodeProcess(proc_guard.0, &mut exit_code);
        }
        let stdout = out_thread.join().unwrap_or_default();
        let stderr = err_thread.join().unwrap_or_default();
        drop(out_r);
        drop(err_r);
        Ok((exit_code == 0, stdout, stderr))
    }

    /// `CreateProcessWithTokenW` enforces a hard 1,024-character limit on `lpCommandLine`.
    /// Keep the command line short and feed the compiled read-only script + queries over our
    /// private anonymous stdin pipe.
    pub(super) fn deelevated_command_line(ps_exe: &str) -> String {
        format!(
            "{} -NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -Command {}",
            quote_win_arg(ps_exe),
            quote_win_arg(
                "[Console]::InputEncoding=[Text.UTF8Encoding]::new($false); & ([ScriptBlock]::Create([Console]::In.ReadToEnd()))"
            )
        )
    }

    pub(super) fn build_deelevated_stdin_payload(
        script: &str,
        input_bytes: &[u8],
    ) -> Result<Vec<u8>, String> {
        let input_str = std::str::from_utf8(input_bytes)
            .map_err(|e| format!("invalid inspection input: {e}"))?;
        let escaped_json = input_str.replace('\'', "''");
        let mut payload = String::with_capacity(escaped_json.len() + script.len() + 48);
        payload.push_str("$queries = '");
        payload.push_str(&escaped_json);
        payload.push_str("' | ConvertFrom-Json\n");
        payload.push_str(script);
        Ok(payload.into_bytes())
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::win32_deelevate::{build_deelevated_stdin_payload, deelevated_command_line};

    #[test]
    fn deelevated_command_line_stays_well_under_create_process_with_token_limit() {
        let cmd =
            deelevated_command_line(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
        // CreateProcessWithTokenW rejects lpCommandLine > 1024 UTF-16 chars (win32=87).
        assert!(
            cmd.encode_utf16().count() < 512,
            "deelevated command line too long for CreateProcessWithTokenW: {} chars",
            cmd.encode_utf16().count()
        );
        assert!(cmd.contains("-WindowStyle Hidden"));
        assert!(cmd.contains("[Text.UTF8Encoding]::new($false)"));
    }

    #[test]
    fn deelevated_stdin_payload_embeds_escaped_queries_and_script() {
        let queries = br#"[{"id":"a'b","source":"Registry","target":"HKCU:\\Test"}]"#;
        let script = "if (Test-IsElevated) { throw 'Standard-user inspection required' }";
        let bytes = build_deelevated_stdin_payload(script, queries).expect("payload");
        let text = String::from_utf8(bytes).expect("utf8");
        assert!(text.starts_with("$queries = '[{\"id\":\"a''b\""));
        assert!(text.contains("| ConvertFrom-Json\n"));
        assert!(text.ends_with(script));
    }
}
