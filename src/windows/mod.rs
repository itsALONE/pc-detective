pub mod classify;
pub mod credentials;
pub mod disk_latency;
pub mod dxgi;
pub mod emi_power;
pub mod file_dialog;
pub mod graphics;
pub mod hwinfo_shm;
pub mod native_cpu_sensor;
pub mod native_helper_ipc;
pub mod network;
pub mod startup_tray;
pub mod storage_io;
pub mod thermal_broker_ipc;
pub mod winget_apps;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SensorAvailability {
    Available,
    UnsupportedByHardware,
    PermissionRequired,
    AdminPrivilegeRequired,
    KernelDriverRequired,
    UnsupportedFirmwareInterface,
    TemporarilyUnavailable,
    ApiUnavailable,
    DisabledBySafeMode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourcedMetric<T> {
    pub value: Option<T>,
    pub status: SensorAvailability,
    pub source: String,
}

impl<T> SourcedMetric<T> {
    pub fn available(val: T, source: &'static str) -> Self {
        Self {
            value: Some(val),
            status: SensorAvailability::Available,
            source: source.to_string(),
        }
    }

    pub fn available_owned(val: T, source: String) -> Self {
        Self {
            value: Some(val),
            status: SensorAvailability::Available,
            source,
        }
    }

    pub fn unavailable(status: SensorAvailability, source: &'static str) -> Self {
        Self {
            value: None,
            status,
            source: source.to_string(),
        }
    }

    pub fn unavailable_owned(status: SensorAvailability, source: String) -> Self {
        Self {
            value: None,
            status,
            source,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareInventory {
    pub hostname: String,
    pub os_version: String,
    pub cpu_brand: String,
    pub physical_cores: usize,
    pub logical_cores: usize,
    pub motherboard_vendor: String,
    pub motherboard_product: String,
    pub bios_version: String,
    pub bios_release_date: String,
    pub is_elevated_admin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowsSystemEvent {
    pub record_id: u64,
    pub timestamp_unix_ms: i64,
    pub provider_name: String,
    pub event_id: u32,
    pub level: u8, // 1 = Critical, 2 = Error, 3 = Warning
    pub channel: String,
    pub summary: String,
    #[serde(default)]
    pub provider_guid: Option<String>,
    #[serde(default)]
    pub kind: classify::EventKind,
    #[serde(default)]
    pub event_data: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageSmartHealth {
    pub drive_index: u32,
    pub model: String,
    pub serial_redacted: String,
    pub capacity_gb: u64,
    #[serde(default)]
    pub used_gb: u64,
    #[serde(default)]
    pub available_gb: u64,
    pub temperature_c: SourcedMetric<i32>,
    pub remaining_life_pct: SourcedMetric<u8>,
    pub predicted_failure: SourcedMetric<bool>,
    pub unsafe_shutdowns: SourcedMetric<u32>,
    pub media_errors: SourcedMetric<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemMemoryDetails {
    pub total_physical_mb: u64,
    pub available_physical_mb: u64,
    pub in_use_physical_mb: u64,
    pub standby_cached_mb: SourcedMetric<u64>,
    pub commit_total_mb: SourcedMetric<u64>,
    pub commit_limit_mb: SourcedMetric<u64>,
    pub page_faults_per_sec: SourcedMetric<f64>,
}

/// Queries motherboard & BIOS fields from `HKLM\HARDWARE\DESCRIPTION\System\BIOS`
pub fn query_motherboard_and_bios() -> (String, String, String, String) {
    #[cfg(target_os = "windows")]
    {
        use windows::core::PCWSTR;
        use windows::Win32::System::Registry::{
            RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
            REG_VALUE_TYPE,
        };

        unsafe fn read_reg_sz(hkey: HKEY, name: &str) -> Option<String> {
            let wide_name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            let mut buf = vec![0u16; 256];
            let mut buf_bytes = (buf.len() * 2) as u32;
            let mut kind = REG_VALUE_TYPE::default();
            let status = RegQueryValueExW(
                hkey,
                PCWSTR(wide_name.as_ptr()),
                None,
                Some(&mut kind),
                Some(buf.as_mut_ptr() as *mut u8),
                Some(&mut buf_bytes),
            );
            if status.is_ok() {
                let len = (buf_bytes as usize / 2).saturating_sub(1);
                Some(String::from_utf16_lossy(&buf[..len]).trim().to_string())
            } else {
                None
            }
        }

        unsafe {
            let subkey: Vec<u16> = "HARDWARE\\DESCRIPTION\\System\\BIOS\0"
                .encode_utf16()
                .collect();
            let mut hkey = HKEY::default();
            if RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(subkey.as_ptr()),
                0,
                KEY_READ,
                &mut hkey,
            )
            .is_ok()
            {
                let vendor = read_reg_sz(hkey, "BaseBoardManufacturer")
                    .unwrap_or_else(|| "Unavailable".into());
                let product =
                    read_reg_sz(hkey, "BaseBoardProduct").unwrap_or_else(|| "Unavailable".into());
                let bios_ver =
                    read_reg_sz(hkey, "BIOSVersion").unwrap_or_else(|| "Unavailable".into());
                let bios_date =
                    read_reg_sz(hkey, "BIOSReleaseDate").unwrap_or_else(|| "Unavailable".into());
                let _ = RegCloseKey(hkey);
                return (vendor, product, bios_ver, bios_date);
            }
        }
    }

    (
        "Unavailable (Non-Windows)".into(),
        "Unavailable".into(),
        "Unavailable".into(),
        "Unavailable".into(),
    )
}

/// Checks if the current process token has Administrator elevation
pub fn is_process_elevated() -> bool {
    #[cfg(target_os = "windows")]
    unsafe {
        use windows::Win32::Foundation::{CloseHandle, HANDLE};
        use windows::Win32::Security::{
            GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
        };
        use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_ok() {
            let mut elevation = TOKEN_ELEVATION::default();
            let mut size = std::mem::size_of::<TOKEN_ELEVATION>() as u32;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                Some(&mut elevation as *mut _ as *mut _),
                size,
                &mut size,
            )
            .is_ok();
            let _ = CloseHandle(token);
            if ok {
                return elevation.TokenIsElevated != 0;
            }
        }
        false
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

/// Read-only check returning `true` when the current token has either Administrator elevation
/// or membership in `Performance Log Users` (`WinBuiltinPerfLoggingUsersSid`, `S-1-5-32-559`),
/// which Windows requires for unprivileged PresentMon / ETW session capture.
pub fn has_etw_trace_permission() -> bool {
    if is_process_elevated() {
        return true;
    }
    #[cfg(target_os = "windows")]
    unsafe {
        use windows::Win32::Foundation::BOOL;
        use windows::Win32::Security::{
            CheckTokenMembership, CreateWellKnownSid, WinBuiltinPerfLoggingUsersSid, PSID,
        };

        let mut sid_buf = [0u8; 68];
        let mut sid_len = sid_buf.len() as u32;
        let psid = PSID(sid_buf.as_mut_ptr() as *mut _);
        if CreateWellKnownSid(WinBuiltinPerfLoggingUsersSid, None, psid, &mut sid_len).is_ok() {
            let mut is_member = BOOL(0);
            if CheckTokenMembership(None, psid, &mut is_member).is_ok() {
                return is_member.as_bool();
            }
        }
        false
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

/// Authoritative read-only status of Windows ETW / PresentMon monitoring permission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EtwMonitoringPermissionState {
    /// Current token already has Administrator elevation or active `Performance Log Users` membership.
    Ready,
    /// User is in the local `Performance Log Users` group in Windows SAM, but must sign out/in once
    /// for Windows to include the group SID in their active logon token. Instant elevated capture
    /// is available immediately for the current session without restarting.
    PendingSignOut,
    /// User is neither elevated nor a member of `Performance Log Users`.
    NotConfigured,
}

impl EtwMonitoringPermissionState {
    pub fn is_zero_uac_ready(self) -> bool {
        matches!(self, Self::Ready)
    }

    pub fn is_instant_fallback_available(self) -> bool {
        matches!(self, Self::PendingSignOut)
    }

    pub fn needs_setup(self) -> bool {
        matches!(self, Self::NotConfigured)
    }

    pub fn label_logical(self, lang: crate::settings::Language) -> &'static str {
        match (self, lang) {
            (Self::Ready, crate::settings::Language::English) => "Ready (Zero-UAC)",
            (Self::Ready, crate::settings::Language::Arabic) => "جاهز (بدون UAC)",
            (Self::PendingSignOut, crate::settings::Language::English) => {
                "Sign-Out Pending — Instant Mode Available"
            }
            (Self::PendingSignOut, crate::settings::Language::Arabic) => {
                "بانتظار إعادة الدخول — الوضع الفوري متاح"
            }
            (Self::NotConfigured, crate::settings::Language::English) => "Setup Needed",
            (Self::NotConfigured, crate::settings::Language::Arabic) => "يلزم الإعداد",
        }
    }
}

/// Pure 3-state classifier for Windows `Performance Log Users` (`S-1-5-32-559`) permission status.
pub fn classify_etw_monitoring_permission(
    token_has_etw_right: bool,
    account_in_perf_log_users_sam: bool,
) -> EtwMonitoringPermissionState {
    if token_has_etw_right {
        EtwMonitoringPermissionState::Ready
    } else if account_in_perf_log_users_sam {
        EtwMonitoringPermissionState::PendingSignOut
    } else {
        EtwMonitoringPermissionState::NotConfigured
    }
}

/// Read-only inspection of whether automatic PresentMon/ETW FPS monitoring is ready right now,
/// configured in Windows SAM pending a sign-out/restart, or not yet configured.
pub fn inspect_etw_monitoring_permission() -> EtwMonitoringPermissionState {
    let token_ready = has_etw_trace_permission();
    if token_ready {
        return classify_etw_monitoring_permission(true, true);
    }
    #[cfg(target_os = "windows")]
    let in_sam = is_current_user_in_perf_log_users_sam();
    #[cfg(not(target_os = "windows"))]
    let in_sam = false;
    classify_etw_monitoring_permission(false, in_sam)
}

#[cfg(target_os = "windows")]
fn is_current_user_in_perf_log_users_sam() -> bool {
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    use pcdx_optimizer::worker::PERF_LOGGING_USERS_SID_TYPE;
    const MAX_PREFERRED_LENGTH: u32 = u32::MAX;

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }
    #[repr(C)]
    struct LocalGroupMembersInfo0 {
        sid: *mut c_void,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn CloseHandle(h: isize) -> i32;
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(proc_h: isize, access: u32, tok: *mut isize) -> i32;
        fn GetTokenInformation(
            tok: isize,
            class: u32,
            buf: *mut c_void,
            len: u32,
            ret: *mut u32,
        ) -> i32;
        fn CreateWellKnownSid(
            sid_type: u32,
            domain_sid: *const c_void,
            sid: *mut c_void,
            cb_sid: *mut u32,
        ) -> i32;
        fn LookupAccountSidW(
            system_name: *const u16,
            sid: *const c_void,
            name: *mut u16,
            cch_name: *mut u32,
            referenced_domain: *mut u16,
            cch_referenced_domain: *mut u32,
            pe_use: *mut u32,
        ) -> i32;
        fn EqualSid(sid1: *const c_void, sid2: *const c_void) -> i32;
    }
    #[link(name = "netapi32")]
    extern "system" {
        fn NetLocalGroupGetMembers(
            servername: *const u16,
            localgroupname: *const u16,
            level: u32,
            bufptr: *mut *mut c_void,
            prefmaxlen: u32,
            entriesread: *mut u32,
            totalentries: *mut u32,
            resumehandle: *mut usize,
        ) -> u32;
        fn NetApiBufferFree(buffer: *mut c_void) -> u32;
    }

    unsafe {
        let mut tok: isize = 0;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
            return false;
        }
        let mut needed = 0u32;
        GetTokenInformation(tok, TOKEN_USER_CLASS, null_mut(), 0, &mut needed);
        if needed == 0 {
            CloseHandle(tok);
            return false;
        }
        let mut user_buf = vec![0u8; needed as usize];
        let ok = GetTokenInformation(
            tok,
            TOKEN_USER_CLASS,
            user_buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        );
        CloseHandle(tok);
        if ok == 0 {
            return false;
        }
        let user_sid = (*(user_buf.as_ptr() as *const SidAndAttributes)).sid;
        if user_sid.is_null() {
            return false;
        }

        let mut group_sid = [0u8; 68];
        let mut group_sid_len = group_sid.len() as u32;
        if CreateWellKnownSid(
            PERF_LOGGING_USERS_SID_TYPE,
            null(),
            group_sid.as_mut_ptr().cast(),
            &mut group_sid_len,
        ) == 0
        {
            return false;
        }

        let mut name_len = 256u32;
        let mut dom_len = 256u32;
        let mut name_buf = vec![0u16; name_len as usize];
        let mut dom_buf = vec![0u16; dom_len as usize];
        let mut sid_use = 0u32;
        if LookupAccountSidW(
            null(),
            group_sid.as_ptr().cast(),
            name_buf.as_mut_ptr(),
            &mut name_len,
            dom_buf.as_mut_ptr(),
            &mut dom_len,
            &mut sid_use,
        ) == 0
        {
            return false;
        }
        name_buf.truncate(name_len as usize);
        name_buf.push(0);

        let mut buf: *mut c_void = null_mut();
        let mut read = 0u32;
        let mut total = 0u32;
        let mut resume = 0usize;
        let mut found = false;
        loop {
            let st = NetLocalGroupGetMembers(
                null(),
                name_buf.as_ptr(),
                0,
                &mut buf,
                MAX_PREFERRED_LENGTH,
                &mut read,
                &mut total,
                &mut resume,
            );
            if st != 0 && st != 234 {
                if !buf.is_null() {
                    NetApiBufferFree(buf);
                }
                return false;
            }
            if !buf.is_null() {
                let entries =
                    std::slice::from_raw_parts(buf as *const LocalGroupMembersInfo0, read as usize);
                if entries
                    .iter()
                    .any(|e| !e.sid.is_null() && EqualSid(e.sid, user_sid) != 0)
                {
                    found = true;
                }
                NetApiBufferFree(buf);
                buf = null_mut();
            }
            if found || st == 0 || read == 0 {
                break;
            }
        }
        found
    }
}

/// Queries Win32 `GetPerformanceInfo` and `GlobalMemoryStatusEx` for accurate Commit Charge & Standby RAM
pub fn query_windows_memory_details(sys: &sysinfo::System) -> SystemMemoryDetails {
    let total_mb = sys.total_memory() / (1024 * 1024);
    let avail_mb = sys.available_memory() / (1024 * 1024);
    let used_mb = sys.used_memory() / (1024 * 1024);

    #[cfg(target_os = "windows")]
    unsafe {
        use windows::Win32::System::ProcessStatus::{GetPerformanceInfo, PERFORMANCE_INFORMATION};

        let mut perf = PERFORMANCE_INFORMATION {
            cb: std::mem::size_of::<PERFORMANCE_INFORMATION>() as u32,
            ..Default::default()
        };
        if GetPerformanceInfo(&mut perf, perf.cb).is_ok() {
            let page_size = perf.PageSize as u64;
            let commit_total_mb = (perf.CommitTotal as u64 * page_size) / (1024 * 1024);
            let commit_limit_mb = (perf.CommitLimit as u64 * page_size) / (1024 * 1024);

            return SystemMemoryDetails {
                total_physical_mb: total_mb,
                available_physical_mb: avail_mb,
                in_use_physical_mb: used_mb,
                // SystemCache does not report the actual standby-list size.
                standby_cached_mb: SourcedMetric::unavailable(
                    SensorAvailability::ApiUnavailable,
                    "Standby list requires SystemMemoryListInformation",
                ),
                commit_total_mb: SourcedMetric::available(
                    commit_total_mb,
                    "Win32 GetPerformanceInfo (CommitTotal)",
                ),
                commit_limit_mb: SourcedMetric::available(
                    commit_limit_mb,
                    "Win32 GetPerformanceInfo (CommitLimit)",
                ),
                page_faults_per_sec: SourcedMetric::unavailable(
                    SensorAvailability::ApiUnavailable,
                    "PDH \\Memory\\Page Reads/sec",
                ),
            };
        }
    }

    SystemMemoryDetails {
        total_physical_mb: total_mb,
        available_physical_mb: avail_mb,
        in_use_physical_mb: used_mb,
        standby_cached_mb: SourcedMetric::unavailable(
            SensorAvailability::ApiUnavailable,
            "Win32 GetPerformanceInfo",
        ),
        commit_total_mb: SourcedMetric::unavailable(
            SensorAvailability::ApiUnavailable,
            "Win32 GetPerformanceInfo failed",
        ),
        commit_limit_mb: SourcedMetric::unavailable(
            SensorAvailability::ApiUnavailable,
            "Win32 GetPerformanceInfo failed",
        ),
        page_faults_per_sec: SourcedMetric::unavailable(
            SensorAvailability::ApiUnavailable,
            "PDH Counter",
        ),
    }
}

/// Targeted read-only queries from both System and Application logs.
/// A parser failure never invents a timestamp or an EventID.
/// Provider-qualified selection: an Event ID is never selected on its own.
pub const EVENT_QUERY_XPATH: &str = concat!(
    "*[System[",
    "(Provider[@Name='Microsoft-Windows-WHEA-Logger'])",
    " or (Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=41)",
    " or (Provider[@Name='EventLog'] and EventID=6008)",
    " or (Provider[@Name='Microsoft-Windows-WER-SystemErrorReporting'] and EventID=1001)",
    " or (Provider[@Name='Windows Error Reporting'] and EventID=1001)",
    " or (Provider[@Name='Application Error'] and EventID=1000)",
    " or (Provider[@Name='Application Hang'] and EventID=1002)",
    " or (Provider[@Name='Display'] and EventID=4101)",
    " or (Provider[@Name='nvlddmkm'] or Provider[@Name='amdkmdap'] or Provider[@Name='igfx'])",
    " or ((Provider[@Name='stornvme'] or Provider[@Name='storahci'] or Provider[@Name='storport']) and EventID=129)",
    " or (Provider[@Name='disk'] and (EventID=7 or EventID=11 or EventID=51 or EventID=153))",
    " or (Provider[@Name='Microsoft-Windows-Resource-Exhaustion-Detector'] and EventID=2004)",
    "]]"
);

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WindowsEventQueryMetadata {
    pub channels_queried: Vec<String>,
    pub max_events_requested: usize,
    pub per_channel_limit: usize,
    pub truncated_to_subset: bool,
    pub timed_out: bool,
    pub oldest_returned_ms: Option<i64>,
    pub newest_returned_ms: Option<i64>,
    pub total_scanned_records: usize,
    pub returned_count: usize,
}

pub fn query_recent_windows_events(max_events: usize) -> Vec<WindowsSystemEvent> {
    query_recent_windows_events_cancellable(max_events, std::time::Duration::from_secs(4), None)
}

pub fn query_recent_windows_events_cancellable(
    max_events: usize,
    timeout: std::time::Duration,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> Vec<WindowsSystemEvent> {
    query_recent_windows_events_with_meta(max_events, timeout, cancel).0
}

pub fn query_recent_windows_events_with_meta(
    max_events: usize,
    timeout: std::time::Duration,
    cancel: Option<&std::sync::atomic::AtomicBool>,
) -> (Vec<WindowsSystemEvent>, WindowsEventQueryMetadata) {
    #[cfg(target_os = "windows")]
    unsafe {
        use std::sync::atomic::Ordering;
        use std::time::Instant;
        use windows::core::PCWSTR;
        use windows::Win32::System::EventLog::{
            EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender,
            EvtRenderEventXml, EVT_HANDLE,
        };
        let mut results = Vec::new();
        let query_start = Instant::now();
        // Reserve a result budget for each channel; System events must not starve Application.
        let per_channel_limit = max_events.div_ceil(2);
        let max_scanned_per_channel = per_channel_limit.saturating_mul(8).max(64);
        let mut truncated_to_subset = false;
        let mut timed_out = false;
        let mut total_scanned_records = 0usize;
        let mut channels_queried = Vec::new();
        for channel_name in ["System", "Application"] {
            if query_start.elapsed() >= timeout {
                timed_out = true;
                truncated_to_subset = true;
                break;
            }
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                truncated_to_subset = true;
                break;
            }
            channels_queried.push(channel_name.to_owned());
            let mut channel_count = 0usize;
            let mut scanned_records = 0usize;
            let channel: Vec<u16> = channel_name.encode_utf16().chain(Some(0)).collect();
            let xpath: Vec<u16> = EVENT_QUERY_XPATH.encode_utf16().chain(Some(0)).collect();
            let handle = match EvtQuery(
                EVT_HANDLE::default(),
                PCWSTR(channel.as_ptr()),
                PCWSTR(xpath.as_ptr()),
                EvtQueryChannelPath.0 | EvtQueryReverseDirection.0,
            ) {
                Ok(h) => h,
                Err(_) => continue,
            };
            let mut events = [isize::default(); 16];
            let mut returned = 0u32;
            while channel_count < per_channel_limit && scanned_records < max_scanned_per_channel {
                if query_start.elapsed() >= timeout {
                    timed_out = true;
                    truncated_to_subset = true;
                    break;
                }
                if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                    truncated_to_subset = true;
                    break;
                }
                if EvtNext(handle, &mut events, 0, 0, &mut returned).is_err() || returned == 0 {
                    break;
                }
                scanned_records += returned as usize;
                for event in events.iter().take(returned as usize) {
                    let event_handle = EVT_HANDLE(*event);
                    if channel_count < per_channel_limit
                        && query_start.elapsed() < timeout
                        && !cancel.is_some_and(|c| c.load(Ordering::Acquire))
                    {
                        let mut size = 0u32;
                        let mut properties = 0u32;
                        let _ = EvtRender(
                            EVT_HANDLE::default(),
                            event_handle,
                            EvtRenderEventXml.0,
                            0,
                            None,
                            &mut size,
                            &mut properties,
                        );
                        if (2..=262_144).contains(&size) && size.is_multiple_of(2) {
                            let mut data = vec![0u16; size as usize / 2];
                            if EvtRender(
                                EVT_HANDLE::default(),
                                event_handle,
                                EvtRenderEventXml.0,
                                size,
                                Some(data.as_mut_ptr() as *mut _),
                                &mut size,
                                &mut properties,
                            )
                            .is_ok()
                            {
                                let xml = String::from_utf16_lossy(
                                    &data[..(size as usize / 2).min(data.len())],
                                );
                                if let Some(evt) = parse_event_xml_in_channel(&xml, channel_name) {
                                    results.push(evt);
                                    channel_count += 1;
                                }
                            }
                        }
                    } else if channel_count >= per_channel_limit {
                        truncated_to_subset = true;
                    }
                    let _ = EvtClose(event_handle);
                }
            }
            // If we hit either limit cleanly at batch boundary, peek one more item to tell whether more exist.
            if !truncated_to_subset
                && (channel_count >= per_channel_limit
                    || scanned_records >= max_scanned_per_channel)
            {
                let mut more_probe = [isize::default(); 1];
                let mut more_returned = 0u32;
                if EvtNext(handle, &mut more_probe, 0, 0, &mut more_returned).is_ok()
                    && more_returned > 0
                {
                    truncated_to_subset = true;
                    let _ = EvtClose(EVT_HANDLE(more_probe[0]));
                }
            }
            total_scanned_records += scanned_records;
            let _ = EvtClose(handle);
        }
        results.sort_by(|a, b| b.timestamp_unix_ms.cmp(&a.timestamp_unix_ms));
        if results.len() > max_events {
            truncated_to_subset = true;
            results.truncate(max_events);
        }
        let newest_returned_ms = results.iter().map(|e| e.timestamp_unix_ms).max();
        let oldest_returned_ms = results.iter().map(|e| e.timestamp_unix_ms).min();
        let meta = WindowsEventQueryMetadata {
            channels_queried,
            max_events_requested: max_events,
            per_channel_limit,
            truncated_to_subset,
            timed_out,
            oldest_returned_ms,
            newest_returned_ms,
            total_scanned_records,
            returned_count: results.len(),
        };
        (results, meta)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (max_events, timeout, cancel);
        (Vec::new(), WindowsEventQueryMetadata::default())
    }
}

fn xml_attr(tag: &quick_xml::events::BytesStart<'_>, name: &[u8]) -> Option<String> {
    tag.attributes()
        .flatten()
        .find(|a| a.key.as_ref() == name)
        .and_then(|a| a.unescape_value().ok().map(|v| v.into_owned()))
}

pub fn parse_event_xml(xml: &str) -> Option<WindowsSystemEvent> {
    parse_event_xml_in_channel(xml, "System")
}

pub fn parse_event_xml_in_channel(xml: &str, channel: &str) -> Option<WindowsSystemEvent> {
    use quick_xml::{events::Event, Reader};
    let mut reader = Reader::from_str(xml.trim_matches(char::from(0)));
    reader.config_mut().trim_text(true);
    let mut current = String::new();
    let mut data_name: Option<String> = None;
    let mut provider = String::new();
    let mut provider_guid: Option<String> = None;
    let mut data_pos = 0usize;
    let mut timestamp = None;
    let mut id = None;
    let mut level = 4;
    let mut record_id = 0;
    let mut data = BTreeMap::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(ref tag)) => {
                current = String::from_utf8_lossy(tag.name().as_ref()).into_owned();
                match current.as_str() {
                    "Provider" => {
                        provider = xml_attr(tag, b"Name").unwrap_or_default();
                        provider_guid = xml_attr(tag, b"Guid");
                    }
                    "TimeCreated" => {
                        timestamp = xml_attr(tag, b"SystemTime")
                            .and_then(|x| chrono::DateTime::parse_from_rfc3339(&x).ok())
                            .map(|d| d.timestamp_millis())
                    }
                    "Data" => {
                        data_name = xml_attr(tag, b"Name").filter(|n| !n.is_empty());
                        data_pos += 1;
                    }
                    _ => {}
                }
            }
            Ok(Event::Empty(ref tag)) => {
                // Self-closing elements never emit Event::End; clear `current` & `data_name`
                // immediately so subsequent text nodes are never misattributed.
                let tag_name_q = tag.name();
                let tag_name = String::from_utf8_lossy(tag_name_q.as_ref());
                match tag_name.as_ref() {
                    "Provider" => {
                        provider = xml_attr(tag, b"Name").unwrap_or_default();
                        provider_guid = xml_attr(tag, b"Guid");
                    }
                    "TimeCreated" => {
                        timestamp = xml_attr(tag, b"SystemTime")
                            .and_then(|x| chrono::DateTime::parse_from_rfc3339(&x).ok())
                            .map(|d| d.timestamp_millis())
                    }
                    "Data" => {
                        let key = xml_attr(tag, b"Name")
                            .filter(|n| !n.is_empty())
                            .unwrap_or_else(|| format!("Data{data_pos}"));
                        data_pos += 1;
                        data.entry(key).or_default();
                    }
                    _ => {}
                }
                current.clear();
                data_name = None;
            }
            Ok(Event::Text(ref txt)) => {
                let value = txt.unescape().ok()?.into_owned();
                match current.as_str() {
                    "EventID" => id = value.trim().parse::<u32>().ok(),
                    "Level" => level = value.trim().parse::<u8>().unwrap_or(4),
                    "EventRecordID" => record_id = value.trim().parse::<u64>().unwrap_or(0),
                    "Data" => {
                        let key = match &data_name {
                            Some(name) => name.clone(),
                            None => format!("Data{}", data_pos - 1),
                        };
                        data.insert(key, value);
                    }
                    _ => {}
                }
            }
            Ok(Event::End(ref end)) => {
                if end.name().as_ref() == b"Data" {
                    data_name = None;
                }
                current.clear();
            }
            Ok(Event::Eof) => break,
            Err(_) => return None,
            _ => {}
        }
    }
    let event_id = id?;
    let provider_name = if provider.is_empty() {
        "Unknown".to_owned()
    } else {
        provider
    };
    let class = classify::classify(&provider_name, event_id, channel, level, &data);
    Some(WindowsSystemEvent {
        record_id,
        timestamp_unix_ms: timestamp?,
        provider_name,
        event_id,
        level,
        channel: channel.to_owned(),
        summary: class.summary,
        provider_guid,
        kind: class.kind,
        event_data: data,
    })
}

#[cfg(windows)]
#[repr(C)]
#[derive(Default)]
struct ProcessMemoryCountersEx {
    cb: u32,
    page_fault_count: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
    private_usage: usize,
}

/// Read-only process private committed bytes. Returns unavailable on access denied.
pub fn query_private_bytes(pid: u32) -> SourcedMetric<u64> {
    #[cfg(windows)]
    unsafe {
        #[link(name = "kernel32")]
        extern "system" {
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
            fn K32GetProcessMemoryInfo(
                handle: isize,
                counters: *mut ProcessMemoryCountersEx,
                size: u32,
            ) -> i32;
            fn CloseHandle(handle: isize) -> i32;
            fn GetLastError() -> u32;
        }
        const ERROR_ACCESS_DENIED: u32 = 5;
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        const PROCESS_VM_READ: u32 = 0x0010;
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, pid);
        if handle == 0 {
            let err = GetLastError();
            return if err == ERROR_ACCESS_DENIED {
                SourcedMetric::unavailable(
                    SensorAvailability::AdminPrivilegeRequired,
                    "K32GetProcessMemoryInfo: Access denied (protected or elevated process)",
                )
            } else {
                SourcedMetric::unavailable(
                    SensorAvailability::PermissionRequired,
                    "K32GetProcessMemoryInfo: OpenProcess failed",
                )
            };
        }
        let mut counters = ProcessMemoryCountersEx {
            cb: std::mem::size_of::<ProcessMemoryCountersEx>() as u32,
            ..Default::default()
        };
        let ok = K32GetProcessMemoryInfo(handle, &mut counters, counters.cb);
        let _ = CloseHandle(handle);
        if ok != 0 {
            return SourcedMetric::available(
                counters.private_usage as u64,
                "K32GetProcessMemoryInfo PrivateUsage",
            );
        }
        SourcedMetric::unavailable(
            SensorAvailability::ApiUnavailable,
            "K32GetProcessMemoryInfo failed",
        )
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        SourcedMetric::unavailable(SensorAvailability::ApiUnavailable, "Windows-only API")
    }
}

/// Total CPU time (kernel + user, 100 ns units) consumed by this process since start,
/// from `GetProcessTimes`. This is the same counter Task Manager derives CPU % from.
pub fn self_cpu_time_100ns() -> Option<u64> {
    #[cfg(windows)]
    unsafe {
        use windows::Win32::Foundation::FILETIME;
        use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
        let (mut c, mut e, mut k, mut u) = (
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
        );
        GetProcessTimes(GetCurrentProcess(), &mut c, &mut e, &mut k, &mut u).ok()?;
        let to_u64 = |f: FILETIME| ((f.dwHighDateTime as u64) << 32) | f.dwLowDateTime as u64;
        Some(to_u64(k) + to_u64(u))
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Tracks process CPU % over wall-clock intervals, normalised to total logical CPU capacity
/// (matches Task Manager's per-process "CPU" column).
pub struct SelfCpuMeter {
    last_wall: std::time::Instant,
    last_cpu: Option<u64>,
    last_pct: f32,
}

impl Default for SelfCpuMeter {
    fn default() -> Self {
        Self::new()
    }
}

impl SelfCpuMeter {
    pub fn new() -> Self {
        Self {
            last_wall: std::time::Instant::now(),
            last_cpu: self_cpu_time_100ns(),
            last_pct: 0.0,
        }
    }

    pub fn last_pct(&self) -> f32 {
        self.last_pct
    }

    /// CPU % since the previous call, or 0.0 when the interval is too short / unsupported.
    pub fn sample(&mut self, logical_cpus: usize) -> f32 {
        let now = std::time::Instant::now();
        let cpu = self_cpu_time_100ns();
        let wall_100ns = now.saturating_duration_since(self.last_wall).as_nanos() as f64 / 100.0;
        let pct = match (self.last_cpu, cpu) {
            (Some(a), Some(b)) if wall_100ns >= 1_000_000.0 => {
                ((b.saturating_sub(a)) as f64 / (wall_100ns * logical_cpus.max(1) as f64) * 100.0)
                    as f32
            }
            _ => return self.last_pct,
        };
        self.last_wall = now;
        self.last_cpu = cpu;
        self.last_pct = pct;
        pct
    }
}

/// Returns true when running in automated, screenshot, or explicitly non-interactive mode
/// where blocking OS dialogs must never be displayed.
pub fn is_non_interactive_launch() -> bool {
    let env_truthy = |name: &str| {
        std::env::var(name)
            .ok()
            .is_some_and(|v| !v.trim().is_empty() && v.trim() != "0")
    };
    env_truthy("PCDX_NON_INTERACTIVE")
        || env_truthy("PCDX_SCREENSHOT_BMP")
        || env_truthy("PCDX_NO_ERROR_UI")
}

/// Appends a bounded timestamped diagnostic entry inside `<data_dir>/logs/pcdx_startup.log`
/// so release GUI launches without an attached console retain startup & lock diagnostics.
pub fn write_startup_diagnostic_log(data_dir: &std::path::Path, level: &str, msg: &str) {
    let logs_dir = data_dir.join("logs");
    if std::fs::create_dir_all(&logs_dir).is_err() {
        return;
    }
    let log_path = logs_dir.join("pcdx_startup.log");
    const MAX_LOG_BYTES: u64 = 512 * 1024;
    if std::fs::metadata(&log_path)
        .map(|m| m.len() > MAX_LOG_BYTES)
        .unwrap_or(false)
    {
        let prev = logs_dir.join("pcdx_startup.prev.log");
        let _ = std::fs::remove_file(&prev);
        let _ = std::fs::rename(&log_path, &prev);
    }
    let ts = chrono::Utc::now().to_rfc3339();
    let line = format!("[{ts}] [{level}] [pid={}] {msg}\n", std::process::id());
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
    {
        use std::io::Write;
        let _ = file.write_all(line.as_bytes());
    }
}

/// Attempts to bring an already-running visible or tray-hidden window whose title contains
/// `title_substring` into the foreground without creating locks, hooks, or blocking prompts.
pub fn bring_existing_window_to_front(title_substring: &str) -> bool {
    #[cfg(windows)]
    unsafe {
        use std::sync::atomic::{AtomicBool, Ordering};
        use windows::Win32::Foundation::{BOOL, HWND, LPARAM, WPARAM};
        use windows::Win32::UI::WindowsAndMessaging::{
            EnumWindows, GetWindow, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId,
            IsIconic, IsWindowVisible, PostMessageW, SetForegroundWindow, ShowWindow, GW_OWNER,
            SW_RESTORE, SW_SHOW, WM_PAINT,
        };

        struct SearchCtx<'a> {
            needle: &'a str,
            self_pid: u32,
            found: AtomicBool,
        }

        unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
            let ctx = &*(lparam.0 as *const SearchCtx<'_>);
            let mut win_pid: u32 = 0;
            GetWindowThreadProcessId(hwnd, Some(&mut win_pid));
            if win_pid == 0 || win_pid == ctx.self_pid {
                return BOOL(1);
            }
            // Allow restoring an existing top-level PC Detective window even when it started
            // hidden in the system tray (`--minimized` / `Visible(false)`), while ignoring
            // owned helper/tooltip windows.
            let is_visible = IsWindowVisible(hwnd).as_bool();
            if !is_visible && GetWindow(hwnd, GW_OWNER).is_ok_and(|o| !o.0.is_null()) {
                return BOOL(1);
            }
            let len = GetWindowTextLengthW(hwnd);
            if len <= 0 {
                return BOOL(1);
            }
            let mut buf = vec![0u16; (len as usize) + 2];
            let copied = GetWindowTextW(hwnd, &mut buf);
            if copied > 0 {
                let title = String::from_utf16_lossy(&buf[..copied as usize]);
                if title.contains(ctx.needle) {
                    let _ = ShowWindow(hwnd, SW_SHOW);
                    if IsIconic(hwnd).as_bool() || !is_visible {
                        let _ = ShowWindow(hwnd, SW_RESTORE);
                    }
                    let _ = SetForegroundWindow(hwnd);
                    let _ = PostMessageW(hwnd, WM_PAINT, WPARAM(0), LPARAM(0));
                    ctx.found.store(true, Ordering::Release);
                    return BOOL(0);
                }
            }
            BOOL(1)
        }

        let ctx = SearchCtx {
            needle: title_substring,
            self_pid: std::process::id(),
            found: AtomicBool::new(false),
        };
        let ptr = &ctx as *const SearchCtx<'_> as isize;
        let _ = EnumWindows(Some(enum_cb), LPARAM(ptr));
        ctx.found.load(Ordering::Acquire)
    }
    #[cfg(not(windows))]
    {
        let _ = title_substring;
        false
    }
}

/// Locates this process's own top-level main PC Detective GUI window (`HWND` as `isize`).
/// Ignores owned helper windows and untitled message/tray windows.
pub fn find_own_main_window_hwnd() -> Option<isize> {
    #[cfg(windows)]
    unsafe {
        use std::sync::atomic::{AtomicIsize, Ordering};
        use windows::Win32::Foundation::{BOOL, HWND, LPARAM};
        use windows::Win32::UI::WindowsAndMessaging::{
            EnumWindows, GetWindow, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId,
            GW_OWNER,
        };

        struct OwnSearchCtx {
            self_pid: u32,
            found: AtomicIsize,
        }

        unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
            let ctx = &*(lparam.0 as *const OwnSearchCtx);
            let mut win_pid: u32 = 0;
            GetWindowThreadProcessId(hwnd, Some(&mut win_pid));
            if win_pid != ctx.self_pid {
                return BOOL(1);
            }
            if GetWindow(hwnd, GW_OWNER).is_ok_and(|o| !o.0.is_null()) {
                return BOOL(1);
            }
            let len = GetWindowTextLengthW(hwnd);
            if len <= 0 {
                return BOOL(1);
            }
            let mut buf = vec![0u16; (len as usize) + 2];
            let copied = GetWindowTextW(hwnd, &mut buf);
            if copied > 0 {
                let title = String::from_utf16_lossy(&buf[..copied as usize]);
                if title.starts_with("PC Detective") {
                    ctx.found.store(hwnd.0 as isize, Ordering::Release);
                    return BOOL(0);
                }
            }
            BOOL(1)
        }

        let ctx = OwnSearchCtx {
            self_pid: std::process::id(),
            found: AtomicIsize::new(0),
        };
        let _ = EnumWindows(Some(enum_cb), LPARAM(&ctx as *const OwnSearchCtx as isize));
        let raw = ctx.found.load(Ordering::Acquire);
        if raw != 0 {
            Some(raw)
        } else {
            None
        }
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Returns whether a native Win32 window handle is currently visible (`IsWindowVisible`).
pub fn is_window_handle_visible(hwnd_raw: isize) -> bool {
    #[cfg(windows)]
    unsafe {
        if hwnd_raw == 0 {
            return false;
        }
        use windows::Win32::Foundation::HWND;
        use windows::Win32::UI::WindowsAndMessaging::IsWindowVisible;
        IsWindowVisible(HWND(hwnd_raw as *mut _)).as_bool()
    }
    #[cfg(not(windows))]
    {
        let _ = hwnd_raw;
        false
    }
}

/// Hides a native Win32 window cleanly (`ShowWindow(SW_HIDE)`) without minimizing to 0x0.
pub fn hide_window_handle(hwnd_raw: isize) {
    #[cfg(windows)]
    unsafe {
        if hwnd_raw == 0 {
            return;
        }
        use windows::Win32::Foundation::HWND;
        use windows::Win32::UI::WindowsAndMessaging::{ShowWindow, SW_HIDE};
        let _ = ShowWindow(HWND(hwnd_raw as *mut _), SW_HIDE);
    }
    #[cfg(not(windows))]
    {
        let _ = hwnd_raw;
    }
}

/// Shows, un-minimizes, focuses, and queues a paint wakeup for a native Win32 window.
pub fn show_and_focus_window_handle(hwnd_raw: isize) {
    #[cfg(windows)]
    unsafe {
        if hwnd_raw == 0 {
            return;
        }
        use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
        use windows::Win32::UI::WindowsAndMessaging::{
            IsIconic, PostMessageW, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW, WM_PAINT,
        };
        let hwnd = HWND(hwnd_raw as *mut _);
        let _ = ShowWindow(hwnd, SW_SHOW);
        if IsIconic(hwnd).as_bool() {
            let _ = ShowWindow(hwnd, SW_RESTORE);
        }
        let _ = SetForegroundWindow(hwnd);
        let _ = PostMessageW(hwnd, WM_PAINT, WPARAM(0), LPARAM(0));
    }
    #[cfg(not(windows))]
    {
        let _ = hwnd_raw;
    }
}

/// Posts a direct `WM_PAINT` wakeup to `hwnd_raw` so `winit`/`eframe` executes one update pass
/// even while the window is hidden (`SW_HIDE`) in the system tray.
pub fn wake_window_paint(hwnd_raw: isize) {
    #[cfg(windows)]
    unsafe {
        if hwnd_raw == 0 {
            return;
        }
        use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
        use windows::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_PAINT};
        let _ = PostMessageW(HWND(hwnd_raw as *mut _), WM_PAINT, WPARAM(0), LPARAM(0));
    }
    #[cfg(not(windows))]
    {
        let _ = hwnd_raw;
    }
}

/// Native error notification fallback. Avoids modal blocking in non-interactive runs
/// (such as automated audits/headless screenshots) and prints cleanly to stderr.
pub fn show_error_box(title: &str, text: &str) {
    eprintln!("{title}: {text}");
    if is_non_interactive_launch() {
        return;
    }
    #[cfg(windows)]
    unsafe {
        use windows::core::PCWSTR;
        use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
        let t: Vec<u16> = title.encode_utf16().chain(Some(0)).collect();
        let m: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
        MessageBoxW(
            None,
            PCWSTR(m.as_ptr()),
            PCWSTR(t.as_ptr()),
            MB_OK | MB_ICONERROR,
        );
    }
}

/// Non-invasive read-only query of the foreground window's owning process ID via `GetForegroundWindow`
/// + `GetWindowThreadProcessId`. Never hooks, injects, or inspects window contents.
pub fn query_foreground_process_id() -> Option<u32> {
    #[cfg(windows)]
    unsafe {
        use windows::Win32::UI::WindowsAndMessaging::{
            GetForegroundWindow, GetWindowThreadProcessId,
        };
        let hwnd = GetForegroundWindow();
        if hwnd.0.is_null() {
            return None;
        }
        let mut pid: u32 = 0;
        let tid = GetWindowThreadProcessId(hwnd, Some(&mut pid));
        if tid == 0 || pid == 0 {
            None
        } else {
            Some(pid)
        }
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(all(test, windows))]
mod monitoring_permission_tests {
    #[test]
    fn setup_uses_the_same_logging_group_as_token_verification() {
        assert_eq!(
            pcdx_optimizer::worker::PERF_LOGGING_USERS_SID_TYPE,
            windows::Win32::Security::WinBuiltinPerfLoggingUsersSid.0 as u32
        );
    }
}
