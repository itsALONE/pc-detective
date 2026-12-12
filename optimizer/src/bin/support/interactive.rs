//! Fixed commands shared by the bilingual Recovery/Optimizer UI and the protected worker.
use super::*;
use pcdx_recovery::{
    engine::{AdapterRead, RecoveryEngine, ResourceAdapter},
    gaming::require_clear,
    keystore::{
        StorageAclChecker, HOST_CANARY_APPROVAL_PHRASE as APPROVAL, HOST_CANARY_ENV_VALUE as TOKEN,
    },
    real_adapters::{
        dynamic_service_prefix_for_resource, dynamic_task_prefix_for_resource,
        format_dynamic_task_snapshot, format_mouse_accel_snapshot, format_nic_property_snapshot,
        is_access_denied_error, is_any_production_service, is_binary_registry_tweak,
        is_inverted_bool_registry_tweak, is_production_real_tweak, is_sensitive_security_tweak,
        is_user_scoped_resource, parse_mouse_accel_snapshot, parse_nic_property_resource,
        parse_tcp_interface_resource, service_name_for_resource, task_path_for_resource,
        ServiceRuntimeState, ServiceSnapshot, ServiceStartMode, WindowsRealTweaksAdapter,
        APPCAPTURE_ENABLED_RESOURCE, BACKGROUND_POLICY_RESOURCE, CPU_AC_MAXIMUM_RESOURCE,
        GAMEDVR_ENABLED_RESOURCE, GAMING_FILTER_KEYS_RESOURCE, GAMING_FULLSCREEN_OPT_RESOURCE,
        GAMING_MMCSS_PRIORITY_RESOURCE, GAMING_MMCSS_RESPONSIVENESS_RESOURCE,
        GAMING_MOUSE_ACCEL_RESOURCE, GAMING_STICKY_KEYS_RESOURCE, POWER_ACTIVE_SCHEME_RESOURCE,
        POWER_BALANCED_GUID, POWER_BALANCED_ID, POWER_PERFORMANCE_GUID, POWER_PERFORMANCE_ID,
        REG_ALLOW_GAMEDVR_RESOURCE, REG_ALLOW_TELEMETRY_RESOURCE, REG_ENABLE_PREFETCHER_RESOURCE,
        REG_EXCLUDE_WU_DRIVERS_RESOURCE, REG_NETWORK_THROTTLING_RESOURCE,
        REG_POWER_THROTTLING_OFF_RESOURCE, REG_WIN32_PRIORITY_RESOURCE, STARTUP_PCDX_RESOURCE,
        UPDATES_DELIVERY_OPT_RESOURCE, VISUAL_ANIMATION_RESOURCE, VISUAL_MENU_DELAY_RESOURCE,
    },
    restore_point::{create_verified_restore_point, RestorePointBackend},
    Change, ResourceId, Value,
};
use std::collections::BTreeMap;

pub(super) fn dispatch(args: Vec<String>) -> Result<(), String> {
    let (token, request) = args.split_last().ok_or("Missing report channel")?;
    if let [_, sid, _, _] = request {
        if *sid != pcdx_optimizer::worker::current_token_sid()? {
            return Err(pcdx_optimizer::recovery_report::PROFILE_MISMATCH.into());
        }
    }
    let mut output = pcdx_optimizer::recovery_report::ReportBuffer::open(token)?;
    let result = execute(request);
    let detail = match &result {
        Ok(s) => s.clone(),
        Err(e) => {
            let trimmed = e.trim_start();
            if trimmed.starts_with('[') || trimmed.starts_with('{') {
                e.clone()
            } else {
                format!("Recovery stopped / توقف الاسترداد\n{e}")
            }
        }
    };
    output.write_truncated(&detail)?;
    println!("{detail}");
    result.map(|_| ())
}

/// Elevated same-user instant PresentMon FPS capture bridge invoked ONLY on explicit user click
/// (`Start Live FPS Now (No Restart)`). Runs strictly read-only bundled `PresentMon-2.6.0-x64.exe`
/// scoped to a single game PID, streams stdout CSV lines over a user-exclusive named pipe, and
/// tears down automatically on stop event, game exit, or parent `pc-detective-x.exe` exit.
#[cfg(windows)]
pub(super) fn dispatch_fps_capture(args: Vec<String>) -> Result<(), String> {
    let [sid, target_pid_str, parent_pid_str, session_name, channel_token, report_token] =
        args.as_slice()
    else {
        return Err("Invalid instant FPS capture worker arguments".into());
    };
    if *sid != pcdx_optimizer::worker::current_token_sid()? {
        return Err(pcdx_optimizer::recovery_report::PROFILE_MISMATCH.into());
    }
    let mut report = pcdx_optimizer::recovery_report::ReportBuffer::open(report_token)?;
    match execute_fps_capture(
        sid,
        target_pid_str,
        parent_pid_str,
        session_name,
        channel_token,
    ) {
        Ok(()) => {
            let _ = report.write_truncated("OK");
            Ok(())
        }
        Err(e) => {
            let _ = report.write_truncated(&e);
            Err(e)
        }
    }
}

#[cfg(not(windows))]
pub(super) fn dispatch_fps_capture(_args: Vec<String>) -> Result<(), String> {
    Err("Instant elevated FPS capture is Windows-only".into())
}

#[cfg(windows)]
fn execute_fps_capture(
    sid: &str,
    target_pid_str: &str,
    parent_pid_str: &str,
    session_name: &str,
    channel_token: &str,
) -> Result<(), String> {
    use pcdx_optimizer::fps_stream::{
        build_bundled_presentmon_args, build_terminate_session_args, is_valid_channel_token,
        is_valid_session_name, is_valid_target_pid, open_process_for_terminate,
        open_verified_parent_process, resolve_and_verify_bundled_presentmon, terminate_job_raw,
        terminate_process_raw, wait_any_infinite, FpsStreamClient, KillOnCloseJob,
        ManualResetEvent,
    };
    use std::os::windows::process::CommandExt;
    use std::process::Stdio;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let self_exe = std::env::current_exe().map_err(|e| e.to_string())?;
    pcdx_optimizer::worker::verify_self_install_boundary(&self_exe)
        .map_err(|e| format!("{} / {}", e.bilingual().en, e.bilingual().ar))?;

    let os = WindowsOsIdentityProvider.inspect_current_caller()?;
    if !os.is_elevated
        || !os.is_admin_member
        || os.worker_session_id == 0
        || sid != os.worker_process_sid.as_str()
        || !pcdx_optimizer::worker::is_valid_interactive_user_sid(sid)
    {
        return Err(pcdx_optimizer::recovery_report::PROFILE_MISMATCH.into());
    }

    let target_pid: u32 = target_pid_str
        .parse()
        .map_err(|_| "Invalid target game PID".to_owned())?;
    let parent_pid: u32 = parent_pid_str
        .parse()
        .map_err(|_| "Invalid parent process PID".to_owned())?;
    if !is_valid_target_pid(target_pid) || !is_valid_target_pid(parent_pid) {
        return Err("Target or parent PID outside valid user process range".into());
    }
    if !is_valid_session_name(session_name) || !is_valid_channel_token(channel_token) {
        return Err("Invalid PresentMon session name or channel token".into());
    }

    let expected_gui = self_exe.with_file_name("pc-detective-x.exe");
    let parent_handle = open_verified_parent_process(parent_pid, &expected_gui, sid)?;
    let (pm_exe, _pm_lock) = resolve_and_verify_bundled_presentmon(&self_exe)?;
    let pm_args = build_bundled_presentmon_args(target_pid, session_name)?;
    let client = FpsStreamClient::connect(channel_token)?;

    let job = KillOnCloseJob::new()?;
    let local_done = ManualResetEvent::new()?;

    let mut cmd = Command::new(&pm_exe);
    cmd.args(&pm_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to start PresentMon: {e}"))?;
    let job_assigned = job.assign_pid(child.id()).is_ok();
    let fallback_term = open_process_for_terminate(child.id());

    let mut stdout = child.stdout.take().ok_or_else(|| {
        let _ = child.kill();
        let _ = child.wait();
        "PresentMon stdout pipe unavailable".to_owned()
    })?;
    let stderr = child.stderr.take();
    let stderr_handle = stderr.map(|err_pipe| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = err_pipe.take(8192).read_to_end(&mut buf);
            String::from_utf8_lossy(&buf).into_owned()
        })
    });

    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_flag_wd = Arc::clone(&stop_flag);
    let wd_stop_h = client.stop_event_handle();
    let wd_parent_h = parent_handle.raw_handle();
    let wd_done_h = local_done.raw_handle();
    let wd_job_h = if job_assigned { job.raw_handle() } else { 0 };
    let wd_term_h = fallback_term.as_ref().map_or(0, |h| h.raw_handle());

    let watchdog = std::thread::spawn(move || {
        let handles = [wd_stop_h, wd_parent_h, wd_done_h];
        if let Some(0 | 1) = wait_any_infinite(&handles) {
            stop_flag_wd.store(true, Ordering::SeqCst);
            if wd_job_h != 0 {
                terminate_job_raw(wd_job_h);
            }
            if wd_term_h != 0 {
                terminate_process_raw(wd_term_h);
            }
        }
    });

    let mut buf = [0u8; 4096];
    loop {
        if stop_flag.load(Ordering::Acquire) {
            break;
        }
        match stdout.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if client.write_all(&buf[..n]).is_err() {
                    stop_flag.store(true, Ordering::SeqCst);
                    job.terminate();
                    if let Some(ref ft) = fallback_term {
                        ft.terminate_process();
                    }
                    break;
                }
            }
            Err(_) => break,
        }
    }

    local_done.signal();
    let _ = watchdog.join();
    if stop_flag.load(Ordering::Acquire) {
        let _ = child.kill();
    }
    let exit_status = child.wait().ok();
    let stderr_tail = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    if stop_flag.load(Ordering::Acquire) {
        if let Ok(term_args) = build_terminate_session_args(session_name) {
            let mut cleanup = Command::new(&pm_exe);
            cleanup
                .args(&term_args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW);
            if let Ok(mut c) = cleanup.spawn() {
                for _ in 0..10 {
                    if matches!(c.try_wait(), Ok(Some(_))) {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                let _ = c.kill();
                let _ = c.wait();
            }
        }
        return Ok(());
    }

    match exit_status.and_then(|s| s.code()) {
        Some(0) => Ok(()),
        Some(code) => {
            let trimmed = stderr_tail.trim();
            if trimmed.is_empty() {
                Err(format!("PresentMon exited with code {code}"))
            } else {
                Err(format!(
                    "PresentMon exited with code {code}: {}",
                    trimmed.chars().take(240).collect::<String>()
                ))
            }
        }
        None => Err("PresentMon process ended unexpectedly".into()),
    }
}

fn confirm_recovery(message: &str) -> bool {
    #[cfg(windows)]
    {
        #[link(name = "user32")]
        extern "system" {
            fn MessageBoxW(hwnd: isize, text: *const u16, title: *const u16, kind: u32) -> i32;
        }
        let msg: Vec<_> = message.encode_utf16().chain(Some(0)).collect();
        let title: Vec<_> = "Recovery — PC DETECTIVE X\0".encode_utf16().collect();
        // MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2 | MB_SETFOREGROUND | MB_TOPMOST
        unsafe { MessageBoxW(0, msg.as_ptr(), title.as_ptr(), 0x0005_0124) == 6 }
    }
    #[cfg(not(windows))]
    {
        let _ = message;
        false
    }
}

/// Atomically create only missing directories with a protected admin-only ACL. Never re-ACL or
/// replace an existing journal. A writable or redirected parent cannot host elevated I/O.
fn prepare_protected_store_dir(leaf_name: &str) -> Result<(), String> {
    if !matches!(leaf_name, "Recovery" | "HostCanary_VisualAnimation") {
        return Err("Unsupported protected store directory name".into());
    }
    let script = format!(
        r#"
$ErrorActionPreference='Stop'
$env:PSModulePath=Join-Path $PSHOME 'Modules'
$base=[Environment]::GetFolderPath('CommonApplicationData')
if ($base -ne $env:ProgramData){{throw 'Unexpected ProgramData path'}}
if(([IO.DirectoryInfo]::new($base).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){{throw 'Redirected ProgramData root'}}
$acl=New-Object System.Security.AccessControl.DirectorySecurity
$acl.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
foreach($name in 'PCDetectiveX','{leaf_name}'){{
    $base=[IO.Path]::Combine($base,$name)
    $d=[IO.DirectoryInfo]::new($base)
    if(!$d.Exists){{$d.Create($acl)}}
    $d.Refresh()
    if(($d.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){{throw 'Redirected storage path'}}
    $a=$d.GetAccessControl()
    if(-not $a.AreAccessRulesProtected){{throw 'Unprotected inherited storage ACL'}}
    if($a.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin 'S-1-5-32-544','S-1-5-18'){{throw 'Untrusted storage owner'}}
    foreach($rule in $a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){{
        if($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin 'S-1-5-32-544','S-1-5-18' -and (([int]$rule.FileSystemRights) -band 0x500D0156)){{throw 'Writable storage path'}}
    }}
}}
"#
    );
    let out = pcdx_recovery::gaming::background_powershell()?
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_owned())
    }
}

/// Typed desired target parsed from the worker apply specification string.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ApplyTarget {
    Bool(bool),
    /// Service startup configuration plus whether to stop a running service (`stop_if_running`)
    /// or leave its current runtime state untouched (Startup-Only mode).
    Service {
        start_mode: ServiceStartMode,
        delayed_auto: bool,
        stop_if_running: bool,
    },
    /// Validated HKLM/HKCU/CPU integer value (`None` = delete/restore absent default).
    IntegerOrAbsent(Option<u32>),
    /// Validated HKCU REG_SZ string value (`None` = delete/restore absent default).
    StringOrAbsent(Option<String>),
    /// Driver-validated `(registry_keyword, registry_value)` for an explicitly selected NIC GUID.
    NicProperty {
        keyword: String,
        value: String,
    },
}

impl ApplyTarget {
    fn disables_or_stops_service(&self) -> bool {
        self.as_bool() == Some(false)
            || matches!(
                self,
                Self::Service {
                    stop_if_running: true,
                    ..
                }
            )
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            Self::Service { start_mode, .. } => Some(*start_mode != ServiceStartMode::Disabled),
            _ => None,
        }
    }
}

fn parse_service_target(id: &str, raw: &str) -> Result<ApplyTarget, String> {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "1" | "true" => Ok(ApplyTarget::Service {
            start_mode: ServiceStartMode::Manual,
            delayed_auto: false,
            stop_if_running: false,
        }),
        "0" | "false" => Ok(ApplyTarget::Service {
            start_mode: ServiceStartMode::Disabled,
            delayed_auto: false,
            stop_if_running: true,
        }),
        _ => {
            let (mode_str, runtime_mod) = match lower.split_once(':') {
                Some((m, r)) => (m.trim(), Some(r.trim())),
                None => (lower.as_str(), None),
            };
            let (start_mode, delayed_auto) = match mode_str {
                "auto" | "automatic" => (ServiceStartMode::Auto, false),
                "auto-delayed" | "autodelayed" | "delayed-auto" => (ServiceStartMode::Auto, true),
                "manual" | "demand" => (ServiceStartMode::Manual, false),
                "disabled" => (ServiceStartMode::Disabled, false),
                _ => {
                    return Err(format!(
                        "Invalid service startup mode '{raw}' for '{id}' (use auto|auto-delayed|manual|disabled[:keep|:stop])"
                    ));
                }
            };
            let stop_if_running = match runtime_mod {
                None | Some("keep") => false,
                Some("stop") => true,
                Some(other) => {
                    return Err(format!(
                        "Invalid service runtime action '{other}' for '{id}' (use :keep or :stop)"
                    ));
                }
            };
            Ok(ApplyTarget::Service {
                start_mode,
                delayed_auto,
                stop_if_running,
            })
        }
    }
}

fn parse_hklm_or_cpu_target(id: &str, raw: &str) -> Result<ApplyTarget, String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower == "absent" || lower == "delete" {
        if id == CPU_AC_MAXIMUM_RESOURCE {
            return Err("cpu.ac-maximum requires an integer percentage (50..=100)".into());
        }
        return Ok(ApplyTarget::IntegerOrAbsent(None));
    }
    let val: u32 = match id {
        REG_NETWORK_THROTTLING_RESOURCE => match lower.as_str() {
            "default" | "10" => 10,
            "relaxed" | "20" => 20,
            "disabled" | "off" | "0xffffffff" | "4294967295" => u32::MAX,
            _ => {
                return Err(format!(
                    "Invalid NetworkThrottlingIndex target '{raw}' (allowed: default/10, relaxed/20, disabled/4294967295)"
                ));
            }
        },
        REG_POWER_THROTTLING_OFF_RESOURCE => match lower.as_str() {
            "0" | "false" | "default" | "on" => 0,
            "1" | "true" | "off" | "disabled" => 1,
            _ => {
                return Err(format!(
                    "Invalid PowerThrottlingOff target '{raw}' (allowed: 0, 1, absent)"
                ));
            }
        },
        REG_WIN32_PRIORITY_RESOURCE => match lower.as_str() {
            "default" | "2" => 2,
            "long-var-high" | "22" | "0x16" => 22,
            "balanced-bg" | "24" | "0x18" => 24,
            "short-var-high" | "38" | "0x26" => 38,
            "short-fixed-high" | "40" | "0x28" => 40,
            _ => {
                return Err(format!(
                    "Invalid Win32PrioritySeparation target '{raw}' (allowed: 2, 22, 24, 38, 40)"
                ));
            }
        },
        REG_ENABLE_PREFETCHER_RESOURCE => match lower.as_str() {
            "0" | "disabled" => 0,
            "1" | "app" => 1,
            "2" | "boot" => 2,
            "3" | "both" | "default" => 3,
            _ => {
                return Err(format!(
                    "Invalid EnablePrefetcher target '{raw}' (allowed: 0, 1, 2, 3)"
                ));
            }
        },
        REG_ALLOW_GAMEDVR_RESOURCE | REG_EXCLUDE_WU_DRIVERS_RESOURCE => match lower.as_str() {
            "0" | "false" | "disabled" => 0,
            "1" | "true" | "enabled" => 1,
            "absent" | "default" => return Ok(ApplyTarget::IntegerOrAbsent(None)),
            _ => {
                return Err(format!(
                    "Invalid policy DWORD target '{raw}' for '{id}' (allowed: 0, 1, absent)"
                ));
            }
        },
        REG_ALLOW_TELEMETRY_RESOURCE => match lower.as_str() {
            "0" | "security" => 0,
            "1" | "basic" | "required" => 1,
            "2" | "enhanced" => 2,
            "3" | "full" | "optional" => 3,
            "absent" | "default" => return Ok(ApplyTarget::IntegerOrAbsent(None)),
            _ => {
                return Err(format!(
                    "Invalid AllowTelemetry target '{raw}' (allowed: 0, 1, 2, 3, absent)"
                ));
            }
        },
        BACKGROUND_POLICY_RESOURCE => match lower.as_str() {
            "0" | "user" => 0,
            "1" | "allow" => 1,
            "2" | "deny" | "disabled" => 2,
            "absent" | "default" => return Ok(ApplyTarget::IntegerOrAbsent(None)),
            _ => {
                return Err(format!(
                    "Invalid LetAppsRunInBackground target '{raw}' (allowed: 0, 1, 2, absent)"
                ));
            }
        },
        CPU_AC_MAXIMUM_RESOURCE => {
            let n = lower
                .trim_end_matches('%')
                .parse::<u32>()
                .map_err(|_| format!("Invalid CPU percentage '{raw}'"))?;
            if !(50..=100).contains(&n) {
                return Err(format!(
                    "CPU AC maximum state '{n}%' outside safe range (50..=100%)"
                ));
            }
            n
        }
        GAMING_FULLSCREEN_OPT_RESOURCE => match lower.as_str() {
            "0" | "enabled" | "on" => 0,
            "2" | "disabled" | "off" => 2,
            "absent" | "default" => return Ok(ApplyTarget::IntegerOrAbsent(None)),
            _ => {
                return Err(format!(
                    "Invalid Fullscreen Optimizations target '{raw}' (allowed: 0, 2, absent)"
                ));
            }
        },
        UPDATES_DELIVERY_OPT_RESOURCE => match lower.as_str() {
            "0" | "http" | "http-only" | "off" | "disabled" => 0,
            "1" | "lan" => 1,
            "absent" | "default" => return Ok(ApplyTarget::IntegerOrAbsent(None)),
            _ => {
                return Err(format!(
                    "Invalid Delivery Optimization DODownloadMode target '{raw}' (allowed: 0, 1, absent)"
                ));
            }
        },
        GAMING_MMCSS_RESPONSIVENESS_RESOURCE => match lower.as_str() {
            "10" | "gaming" => 10,
            "20" | "default" => 20,
            "absent" => return Ok(ApplyTarget::IntegerOrAbsent(None)),
            _ => {
                return Err(format!(
                    "Invalid MMCSS SystemResponsiveness target '{raw}' (allowed: 10, 20, absent)"
                ));
            }
        },
        GAMING_MMCSS_PRIORITY_RESOURCE => match lower.as_str() {
            "2" | "default" => 2,
            "6" | "high" | "gaming" => 6,
            "absent" => return Ok(ApplyTarget::IntegerOrAbsent(None)),
            _ => {
                return Err(format!(
                    "Invalid MMCSS Games Priority target '{raw}' (allowed: 2, 6, absent)"
                ));
            }
        },
        _ => return Err(format!("Unsupported multi-state tweak '{id}'")),
    };
    Ok(ApplyTarget::IntegerOrAbsent(Some(val)))
}

fn parse_menu_delay_target(raw: &str) -> Result<ApplyTarget, String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower == "absent" || lower == "delete" {
        return Ok(ApplyTarget::StringOrAbsent(None));
    }
    let ms = match lower.as_str() {
        "default" => 400u32,
        "snappy" => 20u32,
        "instant" => 0u32,
        other => other
            .trim_end_matches("ms")
            .trim()
            .parse::<u32>()
            .map_err(|_| format!("Invalid MenuShowDelay '{raw}' (allowed: 0..=1000, absent)"))?,
    };
    if ms > 1000 {
        return Err(format!(
            "MenuShowDelay '{ms}' outside safe range (0..=1000 ms)"
        ));
    }
    Ok(ApplyTarget::StringOrAbsent(Some(ms.to_string())))
}

fn parse_apply_spec(spec: &str) -> Result<BTreeMap<String, ApplyTarget>, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed == "none" {
        return Err("No optimizer changes selected / لم يتم تحديد أي تغييرات للتطبيق".into());
    }
    let mut out = BTreeMap::new();
    for pair in trimmed.split(',') {
        let Some((id, val)) = pair.split_once('=') else {
            return Err("Invalid optimizer change specification / صيغة تغييرات غير صالحة".into());
        };
        let id = id.trim();
        let val = val.trim();

        let parsed = if let Some((_, val_name, _)) = parse_tcp_interface_resource(id) {
            if val.eq_ignore_ascii_case("absent") || val.eq_ignore_ascii_case("default") {
                ApplyTarget::IntegerOrAbsent(None)
            } else {
                let n = val
                    .parse::<u32>()
                    .map_err(|_| format!("Invalid TCP value '{val}' for '{id}'"))?;
                if val_name == "TCPNoDelay" && n > 1 {
                    return Err(format!("TCPNoDelay must be 0, 1, or absent; got {n}"));
                }
                if val_name == "TcpAckFrequency" && !(1..=255).contains(&n) {
                    return Err(format!(
                        "TcpAckFrequency must be 1..=255 or absent; got {n}"
                    ));
                }
                ApplyTarget::IntegerOrAbsent(Some(n))
            }
        } else if parse_nic_property_resource(id).is_some() {
            let Some((kw, rv)) = val.split_once(':') else {
                return Err(format!(
                    "NIC property '{id}' requires '<keyword>:<registry_value>' / يتطلب تعديل المحوّل تحديد الخاصية والقيمة صراحة"
                ));
            };
            let kw = kw.trim();
            let rv = rv.trim();
            if kw.is_empty()
                || rv.is_empty()
                || !kw
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"*_-".contains(&b))
                || !rv
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            {
                return Err(format!("Invalid NIC keyword/value '{val}' for '{id}'"));
            }
            ApplyTarget::NicProperty {
                keyword: kw.to_owned(),
                value: rv.to_owned(),
            }
        } else if matches!(
            id,
            "tcp.tcpnodelay"
                | "tcp.tcpackfrequency"
                | "nic.energy-efficient-ethernet"
                | "nic.advanced-eee"
                | "nic.green-ethernet"
                | "nic.interrupt-moderation"
                | "nic.jumbo-packet"
                | "nic.power-saving-mode"
                | "nic.gigabit-lite"
        ) {
            return Err(format!(
                "Network tweak '{id}' requires an explicit selected adapter GUID ('{id}.<32hex>') — PC Detective X never auto-modifies the first adapter / يتطلب خيار الشبكة تحديد محوّل شبكة صريحاً"
            ));
        } else if !is_production_real_tweak(id) {
            return Err(format!(
                "Tweak '{id}' is not enabled for live production writes / هذا الخيار غير مفعّل للتنفيذ الفعلي"
            ));
        } else if is_any_production_service(id) {
            parse_service_target(id, val)?
        } else if matches!(
            id,
            REG_NETWORK_THROTTLING_RESOURCE
                | REG_POWER_THROTTLING_OFF_RESOURCE
                | REG_WIN32_PRIORITY_RESOURCE
                | REG_ENABLE_PREFETCHER_RESOURCE
                | REG_ALLOW_GAMEDVR_RESOURCE
                | REG_ALLOW_TELEMETRY_RESOURCE
                | REG_EXCLUDE_WU_DRIVERS_RESOURCE
                | BACKGROUND_POLICY_RESOURCE
                | CPU_AC_MAXIMUM_RESOURCE
                | GAMING_FULLSCREEN_OPT_RESOURCE
                | UPDATES_DELIVERY_OPT_RESOURCE
                | GAMING_MMCSS_RESPONSIVENESS_RESOURCE
                | GAMING_MMCSS_PRIORITY_RESOURCE
        ) {
            parse_hklm_or_cpu_target(id, val)?
        } else if id == VISUAL_MENU_DELAY_RESOURCE {
            parse_menu_delay_target(val)?
        } else {
            let desired = match val {
                "1" | "true" => true,
                "0" | "false" => false,
                _ => return Err(format!("Invalid boolean target for '{id}'")),
            };
            ApplyTarget::Bool(desired)
        };

        if out.insert(id.to_owned(), parsed).is_some() {
            return Err(format!("Duplicate tweak '{id}' in selection"));
        }
        if out.len() > 128 {
            return Err("Selection exceeds maximum batch size".into());
        }
    }
    if out.get(POWER_PERFORMANCE_ID).and_then(ApplyTarget::as_bool) == Some(true)
        && out.get(POWER_BALANCED_ID).and_then(ApplyTarget::as_bool) == Some(true)
    {
        return Err(
            "Cannot activate Balanced and High Performance power plans simultaneously / لا يمكن تفعيل خطتي طاقة معاً"
                .into(),
        );
    }
    Ok(out)
}

#[cfg(windows)]
fn ensure_user_in_perf_log_users(user_sid_str: &str) -> Result<bool, String> {
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};

    use pcdx_optimizer::worker::PERF_LOGGING_USERS_SID_TYPE;
    const ERROR_MEMBER_IN_ALIAS: u32 = 1378;
    const MAX_PREFERRED_LENGTH: u32 = u32::MAX;

    #[repr(C)]
    struct LocalGroupMembersInfo0 {
        sid: *mut c_void,
    }

    #[link(name = "advapi32")]
    extern "system" {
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
        fn ConvertStringSidToSidW(string_sid: *const u16, sid: *mut *mut c_void) -> i32;
        fn EqualSid(sid1: *const c_void, sid2: *const c_void) -> i32;
    }

    #[link(name = "netapi32")]
    extern "system" {
        fn NetLocalGroupAddMembers(
            servername: *const u16,
            groupname: *const u16,
            level: u32,
            buf: *const c_void,
            totalentries: u32,
        ) -> u32;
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

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(hmem: *mut c_void) -> *mut c_void;
    }

    let mut group_sid = [0u8; 68];
    let mut group_sid_len = group_sid.len() as u32;
    if unsafe {
        CreateWellKnownSid(
            PERF_LOGGING_USERS_SID_TYPE,
            null(),
            group_sid.as_mut_ptr().cast(),
            &mut group_sid_len,
        )
    } == 0
    {
        return Err("Unable to resolve Performance Log Users group SID".into());
    }

    let mut name_len = 256u32;
    let mut dom_len = 256u32;
    let mut name_buf = vec![0u16; name_len as usize];
    let mut dom_buf = vec![0u16; dom_len as usize];
    let mut sid_use = 0u32;
    if unsafe {
        LookupAccountSidW(
            null(),
            group_sid.as_ptr().cast(),
            name_buf.as_mut_ptr(),
            &mut name_len,
            dom_buf.as_mut_ptr(),
            &mut dom_len,
            &mut sid_use,
        )
    } == 0
    {
        return Err("Unable to resolve localized Performance Log Users group name".into());
    }
    name_buf.truncate(name_len as usize);
    name_buf.push(0);

    let sid_wide: Vec<u16> = user_sid_str
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut user_sid: *mut c_void = null_mut();
    if unsafe { ConvertStringSidToSidW(sid_wide.as_ptr(), &mut user_sid) } == 0
        || user_sid.is_null()
    {
        return Err("Invalid caller Windows user SID".into());
    }
    struct LocalSidGuard(*mut c_void);
    impl Drop for LocalSidGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }
    let _sid_guard = LocalSidGuard(user_sid);

    let member = LocalGroupMembersInfo0 { sid: user_sid };
    let add_status = unsafe {
        NetLocalGroupAddMembers(
            null(),
            name_buf.as_ptr(),
            0,
            (&member as *const LocalGroupMembersInfo0).cast(),
            1,
        )
    };
    let already_member = match add_status {
        0 => false,
        ERROR_MEMBER_IN_ALIAS => true,
        other => {
            return Err(format!(
                "Could not update Performance Log Users permission (code {other})"
            ));
        }
    };

    // Independently verify membership in Windows SAM instead of assuming success.
    let mut buf: *mut c_void = null_mut();
    let mut read = 0u32;
    let mut total = 0u32;
    let mut resume = 0usize;
    let mut verified = false;
    loop {
        let st = unsafe {
            NetLocalGroupGetMembers(
                null(),
                name_buf.as_ptr(),
                0,
                &mut buf,
                MAX_PREFERRED_LENGTH,
                &mut read,
                &mut total,
                &mut resume,
            )
        };
        if st != 0 && st != 234 {
            if !buf.is_null() {
                unsafe {
                    NetApiBufferFree(buf);
                }
            }
            return Err(format!(
                "Monitoring group verification failed (Windows error {st})"
            ));
        }
        if !buf.is_null() {
            let entries = unsafe {
                std::slice::from_raw_parts(buf as *const LocalGroupMembersInfo0, read as usize)
            };
            if entries
                .iter()
                .any(|e| !e.sid.is_null() && unsafe { EqualSid(e.sid, user_sid) } != 0)
            {
                verified = true;
            }
            unsafe {
                NetApiBufferFree(buf);
            }
            buf = null_mut();
        }
        if verified || st == 0 || read == 0 {
            break;
        }
    }
    if !verified {
        return Err(
            "Monitoring group membership could not be verified after setup / تعذّر التحقق من صلاحية المراقبة بعد الإعداد"
                .into(),
        );
    }
    Ok(already_member)
}

#[cfg(not(windows))]
fn ensure_user_in_perf_log_users(_user_sid_str: &str) -> Result<bool, String> {
    Err("Windows-only permission setup".into())
}

fn check_capability_absent_for_disable(kind: &str) -> Result<(), String> {
    let script = match kind {
        "printers" => {
            "$p=@(Get-CimInstance Win32_Printer -ErrorAction Stop | Where-Object { $_.Name -notmatch 'Microsoft Print to PDF|Microsoft XPS Document Writer|OneNote|Fax' -and $_.DriverName -notmatch 'Microsoft Print to PDF|Microsoft XPS Document Writer|Microsoft Software Printer Driver|OneNote|Fax' }); Write-Output $p.Count"
        }
        "bitlocker" => {
            "$b=@(try { Get-CimInstance -Namespace 'root/CIMV2/Security/MicrosoftVolumeEncryption' -ClassName 'Win32_EncryptableVolume' -ErrorAction Stop | Where-Object { $_.ConversionStatus -in 2,3 } } catch { @() }); Write-Output $b.Count"
        }
        _ => return Err(format!("Unknown capability probe: {kind}")),
    };
    let out = pcdx_recovery::gaming::background_powershell()?
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .map_err(|e| format!("Capability probe failed ({kind}): {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "Unable to verify '{kind}' safety gate; refusing change / تعذّر التحقق من شرط السلامة ({kind})"
        ));
    }
    let count: usize = String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .map_err(|_| format!("Unparseable capability probe result for '{kind}'"))?;
    if count > 0 {
        return match kind {
            "printers" => Err(
                "Physical printer detected — disabling Print Spooler is blocked / تم رصد طابعة فعلية — تم حجب تعطيل خدمة الطباعة"
                    .into(),
            ),
            "bitlocker" => Err(
                "BitLocker encryption/decryption is actively in progress — disabling BDESVC is blocked / تشفير BitLocker قيد التنفيذ حالياً — تم حجب تعطيل الخدمة"
                    .into(),
            ),
            _ => Err("Capability safety gate blocked change".into()),
        };
    }
    Ok(())
}

fn execute(args: &[String]) -> Result<String, String> {
    let [op, sid, store, tx] = args else {
        return Err("Invalid recovery request".into());
    };
    let self_exe = std::env::current_exe().map_err(|e| e.to_string())?;
    pcdx_optimizer::worker::verify_self_install_boundary(&self_exe)
        .map_err(|e| format!("{} / {}", e.bilingual().en, e.bilingual().ar))?;
    let os = WindowsOsIdentityProvider.inspect_current_caller()?;
    if !os.is_elevated
        || !os.is_admin_member
        || os.worker_session_id == 0
        || sid != &os.worker_process_sid
        || !pcdx_optimizer::worker::is_valid_interactive_user_sid(sid)
    {
        return Err(
            "Use the same interactive Windows administrator account for UAC / يتطلب التفويض حساب مسؤول ويندوز التفاعلي نفسه"
                .into(),
        );
    }
    let dir = match store.as_str() {
        "canary" => default_host_canary_store_dir(),
        "recovery" => default_host_canary_store_dir().with_file_name("Recovery"),
        _ => return Err("Unknown recovery store".into()),
    };
    require_clear()?;
    if op == "points" {
        let b = WindowsRestorePointBackend::read_only();
        let info = b.probe_protection().map_err(|e| e.bilingual().en.clone())?;
        let rows = b
            .list_restore_points()
            .map_err(|e| e.bilingual().en.clone())?;
        return serde_json::to_string_pretty(&(info, rows)).map_err(|e| e.to_string());
    }
    if op == "point" {
        let mut tag = [0u8; 12];
        pcdx_recovery::crypto::fill_random(&mut tag).map_err(|e| e.to_string())?;
        let tag = pcdx_recovery::crypto::sha256_hex(&tag);
        let v = create_verified_restore_point(
            &WindowsRestorePointBackend::for_confirmed_restore_point(),
            &tag[..24],
            &format!(
                "unix:{}",
                std::time::UNIX_EPOCH
                    .elapsed()
                    .map_err(|e| e.to_string())?
                    .as_secs()
            ),
        )
        .map_err(|e| format!("{}\n{}", e.bilingual().ar, e.bilingual().en))?;
        return serde_json::to_string_pretty(&v).map_err(|e| e.to_string());
    }
    if op == "prepare" && store == "recovery" {
        prepare_protected_store_dir("Recovery")?;
        let acl = WindowsStorageAclChecker;
        let dpapi = WindowsDpapiProvider::with_explicit_vm_or_production_opt_in();
        let key_file = dir.join(pcdx_recovery::keystore::KEY_FILE_NAME);
        let store_id = if key_file.exists() {
            let inspected = RecoveryEngine::inspect_with_keystore(&dir, &dpapi, &acl)
                .map_err(|e| e.to_string())?;
            inspected.verify_journal().map_err(|e| e.to_string())?;
            inspected.store_id().to_owned()
        } else {
            let created = RecoveryEngine::create_with_keystore(&dir, &dpapi, &acl)
                .map_err(|e| e.to_string())?;
            created.store_id().to_owned()
        };
        let rp_backend = WindowsRestorePointBackend::read_only();
        let protection = rp_backend
            .probe_protection()
            .map_err(|e| format!("{}\n{}", e.bilingual().ar, e.bilingual().en))?;
        if protection.protection_enabled != Some(true)
            || protection.availability
                != pcdx_recovery::restore_point::SystemRestoreAvailability::Available
        {
            return Err(format!(
                "Windows System Protection or VSS is unavailable on drive C: ({:?}). Enable System Protection and ensure the Volume Shadow Copy (VSS) service is available, then click Prepare Recovery again.\nحماية النظام أو خدمة VSS غير متاحة على القرص C: ({:?}). فعّل حماية النظام وتأكد من توفر خدمة VSS ثم اضغط «تهيئة الاسترداد» مجدداً.",
                protection.availability, protection.availability
            ));
        }
        // Do NOT consume Windows's 1-per-24-hour System Restore cooldown slot during Prepare;
        // every `apply` transaction creates and verifies its own fresh restore point right before
        // modifying Windows settings (and users can still create a manual point via `op == "point"`).
        let out = serde_json::json!({
            "mode": "prepare-recovery",
            "ready": true,
            "store_dir": dir,
            "store_id": store_id,
            "system_protection_enabled": true,
            "system_protection_availability": format!("{:?}", protection.availability),
            "restore_point_policy": "created_fresh_before_apply",
        });
        return serde_json::to_string_pretty(&out).map_err(|e| e.to_string());
    }
    if op == "setup-monitoring" && store == "recovery" {
        let already_member = ensure_user_in_perf_log_users(sid)?;
        // Setup grants only monitoring access. Inspect an existing recovery store
        // without creating or healing it. Prepare Recovery owns initialization.
        let inspected = RecoveryEngine::inspect_with_keystore(
            &dir,
            &WindowsDpapiProvider::with_explicit_vm_or_production_opt_in(),
            &WindowsStorageAclChecker,
        )
        .map_err(|e| e.to_string())
        .and_then(|inspection| inspection.verify_journal().map_err(|e| e.to_string()));
        let protection = WindowsRestorePointBackend::read_only().probe_protection();
        let system_protection_enabled = protection.as_ref().is_ok_and(|state| {
            state.protection_enabled == Some(true)
                && state.availability
                    == pcdx_recovery::restore_point::SystemRestoreAvailability::Available
        });
        let recovery_ready = inspected.is_ok() && system_protection_enabled;
        let recovery_note = inspected.err().or_else(|| match protection {
            Ok(state) if !system_protection_enabled => Some(format!("{:?}", state.availability)),
            Err(e) => Some(e.bilingual().en.clone()),
            _ => None,
        });
        let out = serde_json::json!({
            "mode": "setup-monitoring",
            "monitoring_group_verified": true,
            "already_member": already_member,
            "recovery_ready": recovery_ready,
            "system_protection_enabled": system_protection_enabled,
            "recovery_note": recovery_note,
        });
        return serde_json::to_string_pretty(&out).map_err(|e| e.to_string());
    }
    if op == "setup-thermal-sensor" && store == "recovery" {
        return setup_native_cpu_thermal_sensor(&self_exe);
    }
    if op == "apply" && store == "recovery" {
        let selections = parse_apply_spec(tx)?;
        if !dir.exists() || !dir.join(pcdx_recovery::keystore::KEY_FILE_NAME).exists() {
            return Err(
                "Recovery is not prepared yet. Open Recovery and click 'Prepare Recovery' first.\nالاسترداد غير مهيّأ بعد. افتح قسم الاسترداد واضغط «تهيئة الاسترداد» أولاً."
                    .into(),
            );
        }
        let acl = WindowsStorageAclChecker;
        if !acl
            .inspect_storage_acl(&dir)
            .map_err(|e| e.bilingual().en.clone())?
            .is_restrictive_admin_only()
        {
            return Err(
                "Protected recovery storage ACL check failed / فشل فحص صلاحيات مخزن الاسترداد المحمي"
                    .into(),
            );
        }
        let dpapi = WindowsDpapiProvider::with_explicit_vm_or_production_opt_in();
        // Verify journal integrity and absence of interrupted transactions read-only BEFORE
        // creating a Windows System Restore point (preserves Windows' 24-hour RP frequency quota).
        {
            let inspected = RecoveryEngine::inspect_with_keystore(&dir, &dpapi, &acl)
                .map_err(|e| e.to_string())?;
            if inspected.has_interrupted_transaction() {
                return Err(
                    "An interrupted transaction must be recovered before applying new changes (use Restore All Settings first) / يجب استرداد معاملة متوقفة قبل تطبيق تغييرات جديدة (استخدم «استعادة جميع الإعدادات» أولاً)"
                        .into(),
                );
            }
            inspected.verify_journal().map_err(|e| e.to_string())?;
        }
        // Check hardware/active-operation safety gates (Spooler printer check & BitLocker active conversion)
        if selections
            .get("svc.spooler")
            .is_some_and(ApplyTarget::disables_or_stops_service)
        {
            check_capability_absent_for_disable("printers")?;
        }
        if selections
            .get("svc.bdesvc")
            .is_some_and(ApplyTarget::disables_or_stops_service)
        {
            check_capability_absent_for_disable("bitlocker")?;
        }

        let gui_exe = self_exe.with_file_name("pc-detective-x.exe");
        let startup_cmd = format!("\"{}\" --minimized", gui_exe.display());

        #[cfg(windows)]
        let mut adapter = WindowsRealTweaksAdapter::writable(
            pcdx_recovery::real_adapters::win32::Win32RealTweakBackend::for_authorized_production_write(),
        );
        #[cfg(not(windows))]
        return Err("Production apply is Windows-only".into());

        #[cfg(windows)]
        {
            let (changes, pre_denied) =
                plan_apply_changes_with_denied(&selections, &adapter, &startup_cmd)?;

            if changes.is_empty() && !pre_denied.is_empty() {
                let out = serde_json::json!({
                    "mode": "apply-tweaks",
                    "tx_id": 0,
                    "tx_ids": [],
                    "applied_count": 0,
                    "blocked_count": pre_denied.len(),
                    "failed_count": 0,
                    "resources": [],
                    "access_denied_items": pre_denied,
                });
                return serde_json::to_string_pretty(&out).map_err(|e| e.to_string());
            }

            require_clear()?;
            let mut tag = [0u8; 12];
            pcdx_recovery::crypto::fill_random(&mut tag).map_err(|e| e.to_string())?;
            let tag_hex = pcdx_recovery::crypto::sha256_hex(&tag);
            let unix_secs = std::time::UNIX_EPOCH
                .elapsed()
                .map_err(|e| e.to_string())?
                .as_secs();
            let rp = create_verified_restore_point(
                &WindowsRestorePointBackend::for_confirmed_restore_point(),
                &format!("opt-{}", &tag_hex[..16]),
                &format!("unix:{unix_secs}"),
            )
            .map_err(|e| format!("{}\n{}", e.bilingual().ar, e.bilingual().en))?;

            let mut engine = RecoveryEngine::open_with_keystore(&dir, &dpapi, &acl)
                .map_err(|e| e.to_string())?;
            let rp_seq = rp.sequence_number;
            let rp_desc = rp.description.clone();
            let outcome = execute_apply_batch_with_access_denied_isolation(
                &mut engine,
                changes,
                pre_denied,
                sid,
                &os.worker_process_sid,
                &rp,
                &mut adapter,
            )?;
            let last_tx_id = outcome.tx_ids.last().copied().unwrap_or(0);
            let out = serde_json::json!({
                "mode": "apply-tweaks",
                "tx_id": last_tx_id,
                "tx_ids": outcome.tx_ids,
                "applied_count": outcome.applied_resources.len(),
                "blocked_count": outcome.access_denied_items.len(),
                "failed_count": outcome.failed_items.len(),
                "resources": outcome.applied_resources,
                "access_denied_items": outcome.access_denied_items,
                "failed_items": outcome.failed_items,
                "restore_point_sequence": rp_seq,
                "restore_point_description": rp_desc,
            });
            return serde_json::to_string_pretty(&out).map_err(|e| e.to_string());
        }
    }
    if op == "canary" && store == "canary" {
        let preview = preflight_host_canary_read_only(&dir)?;
        if !preview.gaming_safety_gate.clear
            || preview.visual_animation_observed.is_none()
            || preview.visual_animation_policy_controlled
            || preview.system_protection.protection_enabled != Some(true)
        {
            return Err(serde_json::to_string_pretty(&preview).map_err(|e| e.to_string())?);
        }
        if !confirm_recovery(
            "Create a Windows restore point and run the reversible window animation verification test?\n\nهل توافق على إنشاء نقطة استعادة وتنفيذ اختبار التحقق من حركة النوافذ وإعادتها؟",
        ) {
            return Err("Cancelled / أُلغي الاختبار".into());
        }
        require_clear()?;
        prepare_protected_store_dir("HostCanary_VisualAnimation")?;
        let pre = preflight_host_canary_read_only(&dir)?;
        if !pre.ready_for_explicit_approval
            || !pre.store_acl_restrictive_admin_only
            || fs::read_dir(&dir)
                .map_err(|e| e.to_string())?
                .next()
                .is_some()
        {
            return Err(format!("An empty protected canary store is required / يتطلب الاختبار مخزناً محمياً فارغاً\n{:?}",pre.preflight_notes));
        }
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let emergency = exe.with_file_name("pcdx-emergency-recovery.exe");
        let pin = option_env!("PCDX_EMERGENCY_SHA256")
            .ok_or("Missing emergency executable release pin")?;
        pcdx_optimizer::worker::verify_recovery_binary(&emergency, pin)?;
        let mut child_cmd = Command::new(exe);
        child_cmd
            .args([
                "host-canary-visual-animation",
                "--execute-approved-host-canary",
                "--approval-phrase",
                APPROVAL,
                "--store-dir",
            ])
            .arg(dir)
            .arg("--emergency-cli")
            .arg(emergency)
            .env(HOST_CANARY_ENV_VAR, TOKEN);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            child_cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let out = child_cmd.output().map_err(|e| e.to_string())?;
        return if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).into_owned())
        };
    }
    if !matches!(op.as_str(), "history" | "last" | "selected" | "all") {
        return Err("Unsupported recovery command".into());
    }
    let acl = WindowsStorageAclChecker;
    let dpapi = if store == "recovery" {
        WindowsDpapiProvider::with_explicit_vm_or_production_opt_in()
    } else {
        WindowsDpapiProvider::for_explicitly_approved_host_canary(
            HOST_CANARY_VISUAL_ANIMATION_RESOURCE,
            APPROVAL,
            TOKEN,
        )
        .map_err(|e| e.bilingual().en.clone())?
    };
    if op == "history" {
        let report =
            pcdx_optimizer::host_acceptance::inspect_protected_journal(&dir, &dpapi, &acl)?;
        return serde_json::to_string_pretty(&report).map_err(|e| e.to_string());
    }
    if !dir.exists() {
        return Err(
            "No protected recovery journal exists yet / لا يوجد سجل استرداد محمي بعد".into(),
        );
    }
    if !acl
        .inspect_storage_acl(&dir)
        .map_err(|e| e.bilingual().en.clone())?
        .is_restrictive_admin_only()
    {
        return Err("Protected recovery journal unavailable / تعذر فتح سجل الاسترداد المحمي".into());
    }
    // Pre-validate user ownership and explicit interactive confirmation strictly read-only
    // so a cross-user rejection or cancelled "Restore All" prompt NEVER mutates journal/seal files.
    let reviewed_scope = {
        let inspected =
            RecoveryEngine::inspect_with_keystore(&dir, &dpapi, &acl).map_err(|e| e.to_string())?;
        for (id, state) in inspected.transactions() {
            if state != TransactionState::RolledBack {
                let has_user = inspected
                    .transaction_resources(id)
                    .map_err(|e| e.to_string())?
                    .iter()
                    .any(|r| is_user_scoped_resource(r.as_str()));
                if has_user
                    && inspected
                        .metadata(id)
                        .map_err(|e| e.to_string())?
                        .target_user_sid
                        != *sid
                {
                    return Err("Journal contains another user's active transaction".into());
                }
            }
        }
        if op == "all" {
            let scope = inspected.restore_all_scope().ok_or(
                "No active transactions in this journal / لا توجد معاملات نشطة في هذا السجل",
            )?;
            let tx_count = scope.transactions.len();
            if !confirm_recovery(&format!(
                "Restore all {tx_count} recorded optimization transaction(s) back to their original Windows settings?\n\nهل تريد استعادة جميع معاملات التحسين المسجلة ({tx_count}) إلى إعدادات ويندوز الأصلية؟"
            )) {
                return Err("Cancelled / أُلغيت الاستعادة".into());
            }
            Some(scope)
        } else {
            None
        }
    };
    require_clear()?;
    let mut engine =
        RecoveryEngine::open_with_keystore(&dir, &dpapi, &acl).map_err(|e| e.to_string())?;
    let history = engine.transactions();
    for (id, state) in &history {
        if *state != TransactionState::RolledBack {
            let has_user = engine
                .transaction_resources(*id)
                .map_err(|e| e.to_string())?
                .iter()
                .any(|r| is_user_scoped_resource(r.as_str()));
            if has_user
                && engine
                    .metadata(*id)
                    .map_err(|e| e.to_string())?
                    .target_user_sid
                    != *sid
            {
                return Err("Journal contains another user's active transaction".into());
            }
        }
    }
    #[cfg(windows)]
    let mut adapter = WindowsRealTweaksAdapter::writable(
        pcdx_recovery::real_adapters::win32::Win32RealTweakBackend::for_authorized_production_write(
        ),
    );
    #[cfg(not(windows))]
    return Err("Recovery rollback is Windows-only".into());

    #[cfg(windows)]
    match op.as_str() {
        "last" => undo_last_optimization_batch(&mut engine, &mut adapter),
        "selected" => {
            let id = tx.parse::<u64>().map_err(|e| e.to_string())?;
            engine
                .rollback_transaction(id, &[], &mut adapter)
                .map_err(|e| e.to_string())?;
            Ok(format!(
                "Transaction #{id} restored / تمت استعادة المعاملة #{id}"
            ))
        }
        "all" => {
            let scope = reviewed_scope.ok_or(
                "No active transactions in this journal / لا توجد معاملات نشطة في هذا السجل",
            )?;
            let rows = engine
                .restore_reviewed_scope(&scope, &mut adapter)
                .map_err(|e| e.to_string())?;
            let conflicts = rows
                .iter()
                .filter(|r| r.conflict_resource.is_some())
                .count();
            let adapter_errors = rows
                .iter()
                .filter(|r| r.adapter_error_resource.is_some())
                .count();
            let restored = rows.iter().filter(|r| !r.has_failure()).count();
            let report = serde_json::to_string_pretty(&serde_json::json!({
                "mode": "restore-all-v2",
                "ok": conflicts == 0 && adapter_errors == 0,
                "restored_count": restored,
                "total_count": rows.len(),
                "conflict_count": conflicts,
                "adapter_error_count": adapter_errors,
                "rows": rows,
            }))
            .map_err(|e| e.to_string())?;
            if conflicts > 0 || adapter_errors > 0 {
                Err(report)
            } else {
                Ok(report)
            }
        }
        _ => unreachable!(),
    }
}

/// Rolls back the entire most recent apply batch (including mixed standard + sensitive split
/// transactions that share the same unique restore-point marker `PCDX-V7-opt-<hex>` or legacy
/// `opt-<hex>` description) in reverse order. Reports partial progress in structured JSON if an
/// older transaction in the batch fails so the caller never loses track of already-restored TXs.
fn undo_last_optimization_batch(
    engine: &mut RecoveryEngine,
    adapter: &mut dyn ResourceAdapter,
) -> Result<String, String> {
    let active_desc: Vec<u64> = engine
        .transactions()
        .into_iter()
        .rev()
        .filter(|(_, st)| *st != pcdx_recovery::TransactionState::RolledBack)
        .map(|(id, _)| id)
        .collect();
    let Some(&latest_id) = active_desc.first() else {
        return Err("no optimization transaction to undo".into());
    };
    let latest_meta = engine.metadata(latest_id).map_err(|e| e.to_string())?;
    let batch_marker = latest_meta.restore_point.unique_marker.clone();
    let batch_desc = latest_meta.restore_point.description.clone();
    let batch_sid = latest_meta.target_user_sid.clone();
    let batch_seq = latest_meta.restore_point.sequence_number;
    let group_by_marker =
        batch_marker.starts_with("PCDX-V7-opt-") || batch_marker.starts_with("opt-");
    let group_by_desc = batch_desc.starts_with("opt-");
    let mut batch_ids = vec![latest_id];
    if group_by_marker || group_by_desc {
        for &older_id in active_desc.iter().skip(1) {
            let Ok(meta) = engine.metadata(older_id) else {
                break;
            };
            let same_batch = meta.target_user_sid == batch_sid
                && meta.restore_point.sequence_number == batch_seq
                && if group_by_marker {
                    meta.restore_point.unique_marker == batch_marker
                } else {
                    meta.restore_point.description == batch_desc
                };
            if same_batch {
                batch_ids.push(older_id);
            } else {
                break;
            }
        }
    }
    let mut rolled_back = Vec::with_capacity(batch_ids.len());
    let mut failed_rows = Vec::new();
    for tx_id in batch_ids {
        match engine.rollback_transaction(tx_id, &[], adapter) {
            Ok(()) => rolled_back.push(tx_id),
            Err(err) => {
                let (conflict_res, adapter_res, adapter_err) = match &err {
                    pcdx_recovery::Error::Conflict(r) => (Some(r.as_str().to_owned()), None, None),
                    pcdx_recovery::Error::Adapter {
                        resource,
                        operation,
                        detail,
                    } => (
                        None,
                        Some(resource.as_str().to_owned()),
                        Some(format!("{operation}: {detail}")),
                    ),
                    other => (None, None, Some(other.to_string())),
                };
                failed_rows.push(serde_json::json!({
                    "tx_id": tx_id,
                    "final_state": format!("{:?}", engine.state(tx_id).unwrap_or(pcdx_recovery::TransactionState::RollingBack)),
                    "conflict_resource": conflict_res,
                    "adapter_error_resource": adapter_res,
                    "adapter_error": adapter_err,
                }));
            }
        }
    }
    if !failed_rows.is_empty() {
        let mut all_rows: Vec<serde_json::Value> = rolled_back
            .iter()
            .map(|&tx_id| {
                serde_json::json!({
                    "tx_id": tx_id,
                    "final_state": "RolledBack",
                    "conflict_resource": serde_json::Value::Null,
                    "adapter_error_resource": serde_json::Value::Null,
                    "adapter_error": serde_json::Value::Null,
                })
            })
            .collect();
        all_rows.extend(failed_rows);
        let payload = serde_json::to_string_pretty(&serde_json::json!({
            "mode": "undo-last-batch",
            "ok": false,
            "rolled_back_tx_ids": rolled_back,
            "rows": all_rows,
        }))
        .map_err(|e| e.to_string())?;
        return Err(payload);
    }
    if rolled_back.len() == 1 {
        let tx = rolled_back[0];
        Ok(format!(
            "Rolled back transaction #{tx} / تم التراجع عن المعاملة #{tx}"
        ))
    } else {
        let list = rolled_back
            .iter()
            .map(|id| format!("#{id}"))
            .collect::<Vec<_>>()
            .join(", ");
        Ok(format!(
            "Rolled back last batch ({list}) / تم التراجع عن الدفعة الأخيرة ({list})"
        ))
    }
}

/// Service dependency edges `(dependent_service_id, parent_service_id)` where stopping/disabling
/// the parent requires stopping/disabling the dependent FIRST (and rollback restores the parent FIRST).
const SERVICE_DEPENDENCY_EDGES: &[(&str, &str)] = &[
    ("svc.btagservice", "svc.bthserv"),
    ("svc.bthavctpsvc", "svc.bthserv"),
    ("svc.wdiservicehost", "svc.dps"),
    ("svc.wdisystemhost", "svc.dps"),
    ("svc.sessionenv", "svc.termservice"),
    ("svc.umrdpservice", "svc.termservice"),
    ("svc.remoteaccess", "svc.rasman"),
];

#[derive(Debug, Clone, serde::Serialize, PartialEq, Eq)]
struct AccessDeniedItem {
    id: String,
    status: &'static str,
    reason_en: &'static str,
    reason_ar: &'static str,
}

#[derive(Debug, Clone, serde::Serialize, PartialEq, Eq)]
struct FailedApplyItem {
    id: String,
    reason: String,
}

#[derive(Debug, Clone, Default)]
struct ApplyBatchOutcome {
    tx_ids: Vec<u64>,
    applied_resources: Vec<String>,
    access_denied_items: Vec<AccessDeniedItem>,
    failed_items: Vec<FailedApplyItem>,
}

fn access_denied_record(id: &str) -> AccessDeniedItem {
    AccessDeniedItem {
        id: id.to_owned(),
        status: "access_denied",
        reason_en: "Protected by Windows — Access Denied",
        reason_ar: "محمي بواسطة ويندوز — تم رفض الوصول",
    }
}

fn execute_apply_batch_with_access_denied_isolation(
    engine: &mut RecoveryEngine,
    changes: Vec<Change>,
    mut access_denied_items: Vec<AccessDeniedItem>,
    sid: &str,
    admin_sid: &str,
    rp: &pcdx_recovery::restore_point::RestorePointVerification,
    adapter: &mut dyn ResourceAdapter,
) -> Result<ApplyBatchOutcome, String> {
    let mut standard_changes = Vec::new();
    let mut sensitive_changes = Vec::new();
    for c in changes {
        if is_sensitive_security_tweak(c.id.as_str()) {
            sensitive_changes.push(c);
        } else {
            standard_changes.push(c);
        }
    }

    let mut outcome = ApplyBatchOutcome {
        tx_ids: Vec::new(),
        applied_resources: Vec::new(),
        access_denied_items: Vec::new(),
        failed_items: Vec::new(),
    };
    outcome.access_denied_items.append(&mut access_denied_items);

    if !standard_changes.is_empty() {
        let ids: Vec<String> = standard_changes
            .iter()
            .map(|c| c.id.as_str().to_owned())
            .collect();
        let digest = pcdx_recovery::crypto::sha256_hex(
            serde_json::to_string(&standard_changes)
                .map_err(|e| e.to_string())?
                .as_bytes(),
        );
        let tx_id = engine
            .apply_transaction(
                digest,
                sid.to_owned(),
                Some(admin_sid.to_owned()),
                rp.clone(),
                standard_changes,
                adapter,
            )
            .map_err(|e| e.to_string())?;
        outcome.tx_ids.push(tx_id);
        outcome.applied_resources.extend(ids);
    }

    for change in sensitive_changes {
        let res_id = change.id.as_str().to_owned();
        let before_max_tx = engine
            .transactions()
            .into_iter()
            .map(|(id, _)| id)
            .max()
            .unwrap_or(0);
        let digest = pcdx_recovery::crypto::sha256_hex(
            serde_json::to_string(&[&change])
                .map_err(|e| e.to_string())?
                .as_bytes(),
        );
        match engine.apply_transaction(
            digest,
            sid.to_owned(),
            Some(admin_sid.to_owned()),
            rp.clone(),
            vec![change],
            adapter,
        ) {
            Ok(tx_id) => {
                outcome.tx_ids.push(tx_id);
                outcome.applied_resources.push(res_id);
            }
            Err(e) if is_access_denied_error(&e.to_string()) => {
                // If an Applying intent was opened before OS denied the write, verify unchanged
                // and mark it cleanly RolledBack so unrelated transactions and future applies stay clean.
                for (tx_id, state) in engine.transactions() {
                    if tx_id > before_max_tx && state == pcdx_recovery::TransactionState::Applying {
                        let _ = engine.rollback_transaction(tx_id, &[], adapter);
                    }
                }
                outcome
                    .access_denied_items
                    .push(access_denied_record(&res_id));
            }
            Err(e) => {
                // Clean up any half-opened Applying transaction for this sensitive item so the
                // journal stays consistent. If earlier TXs already committed in this batch,
                // record the partial failure in `outcome.failed_items` instead of discarding
                // committed TX IDs and desynchronizing the GUI/Recovery state!
                for (tx_id, state) in engine.transactions() {
                    if tx_id > before_max_tx && state == pcdx_recovery::TransactionState::Applying {
                        let _ = engine.rollback_transaction(tx_id, &[], adapter);
                    }
                }
                if outcome.tx_ids.is_empty() {
                    return Err(e.to_string());
                }
                outcome.failed_items.push(FailedApplyItem {
                    id: res_id,
                    reason: e.to_string(),
                });
            }
        }
    }

    Ok(outcome)
}

#[cfg(windows)]
fn setup_native_cpu_thermal_sensor(self_exe: &std::path::Path) -> Result<String, String> {
    use std::os::windows::fs::MetadataExt;
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    const PAWNIO_V220_SETUP_SHA256: &str =
        "1f519a22e47187f70a1379a48ca604981c4fcf694f4e65b734aaa74a9fba3032";
    const PAWNIO_V220_SETUP_URL: &str =
        "https://github.com/namazso/PawnIO.Setup/releases/download/2.2.0/PawnIO_setup.exe";
    const PAWNIO_V220_INTEL_MSR_SHA256: &str =
        "30a5a302283de1e080dfee99e686eca91d7e53e911095cb91a320fb961f1ce12";
    const THERMAL_BROKER_SERVICE_NAME: &str = "PcdxThermalBroker";
    const THERMAL_BROKER_DISPLAY_NAME: &str = "PC DETECTIVE X Read-Only Thermal Broker (On-Demand)";
    const THERMAL_BROKER_SDDL: &str =
        "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;RPWPLC;;;IU)";

    fn assert_no_reparse_in_chain(path: &Path) -> Result<(), String> {
        let mut cur = Some(path);
        while let Some(p) = cur {
            if let Ok(meta) = std::fs::symlink_metadata(p) {
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    return Err(format!(
                        "Security check aborted: symbolic link or junction detected at '{}'.\nإيقاف أمني: تم رصد رابط رمزي في المسار '{}'.",
                        p.display(),
                        p.display()
                    ));
                }
            }
            cur = p.parent();
        }
        Ok(())
    }

    fn file_sha256_hex(path: &Path) -> Result<String, String> {
        let bytes =
            std::fs::read(path).map_err(|e| format!("Failed reading '{}': {e}", path.display()))?;
        Ok(pcdx_recovery::crypto::sha256_hex(&bytes))
    }

    fn run_hidden_exe(exe: &Path, args: &[&str]) -> Result<(i32, String, String), String> {
        let out = std::process::Command::new(exe)
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Failed to execute '{}': {e}", exe.display()))?;
        let code = out.status.code().unwrap_or(-1);
        Ok((
            code,
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ))
    }

    fn lock_admin_only_path(icacls: &Path, path: &Path, is_dir: bool) -> Result<(), String> {
        let path_s = path.to_string_lossy();
        let grant_sy = if is_dir {
            "*S-1-5-18:(OI)(CI)F"
        } else {
            "*S-1-5-18:F"
        };
        let grant_ba = if is_dir {
            "*S-1-5-32-544:(OI)(CI)F"
        } else {
            "*S-1-5-32-544:F"
        };
        let (code, _, err) = run_hidden_exe(
            icacls,
            &[
                path_s.as_ref(),
                "/inheritance:r",
                "/grant:r",
                grant_sy,
                "/grant:r",
                grant_ba,
            ],
        )?;
        if code != 0 {
            return Err(format!(
                "ACL hardening failed on '{}' (exit {code}): {}",
                path.display(),
                err.trim()
            ));
        }
        Ok(())
    }

    fn has_pawnio_driver_binary(system_root: &Path) -> bool {
        if system_root.join(r"System32\drivers\PawnIO.sys").is_file() {
            return true;
        }
        // Official PawnIO v2.2.0 installs as a DIRID 13 driver inside DriverStore\FileRepository.
        let repo = system_root.join(r"System32\DriverStore\FileRepository");
        if let Ok(entries) = std::fs::read_dir(&repo) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if name.starts_with("pawnio.inf_") && entry.path().join("PawnIO.sys").is_file() {
                    return true;
                }
            }
        }
        false
    }

    fn is_intel_host_cpu() -> bool {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            #[cfg(target_arch = "x86")]
            use std::arch::x86::__cpuid;
            #[cfg(target_arch = "x86_64")]
            use std::arch::x86_64::__cpuid;
            let leaf0 = __cpuid(0);
            let mut vendor = [0u8; 12];
            vendor[0..4].copy_from_slice(&leaf0.ebx.to_le_bytes());
            vendor[4..8].copy_from_slice(&leaf0.edx.to_le_bytes());
            vendor[8..12].copy_from_slice(&leaf0.ecx.to_le_bytes());
            &vendor == b"GenuineIntel"
        }
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
        {
            false
        }
    }

    fn is_pawnio_running(sc_exe: &Path, system_root: &Path) -> bool {
        if !has_pawnio_driver_binary(system_root) {
            return false;
        }
        run_hidden_exe(sc_exe, &["query", "PawnIO"])
            .map(|(code, out, _)| code == 0 && out.to_ascii_uppercase().contains("RUNNING"))
            .unwrap_or(false)
    }

    if !is_intel_host_cpu() {
        return Err(
            "Native Intel MSR thermal sensor requires an Intel CPU. On AMD CPUs, use HWiNFO64 Shared Memory in Settings.\nمستشعر حرارة المعالج المدمج (Intel MSR) مخصّص لمعالجات Intel فقط. لمعالجات AMD، استخدم HWiNFO64 Shared Memory من الإعدادات."
                .into(),
        );
    }

    let system_root = PathBuf::from(
        std::env::var_os("SystemRoot").ok_or("Windows SystemRoot environment variable missing")?,
    );
    let program_files = PathBuf::from(
        std::env::var_os("ProgramFiles")
            .ok_or("Windows ProgramFiles environment variable missing")?,
    );
    let program_data =
        PathBuf::from(std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into()));
    let sc_exe = system_root.join(r"System32\sc.exe");
    let icacls_exe = system_root.join(r"System32\icacls.exe");
    let install_dir = self_exe
        .parent()
        .ok_or("Unable to resolve PC Detective installation directory")?;

    let pawnio_pre_existing = is_pawnio_running(&sc_exe, &system_root);
    let mut pawnio_installed = pawnio_pre_existing;

    if !pawnio_pre_existing {
        let mut nonce = [0u8; 8];
        pcdx_recovery::crypto::fill_random(&mut nonce).map_err(|e| e.to_string())?;
        let nonce_hex = pcdx_recovery::crypto::sha256_hex(&nonce);
        let vault_dir = system_root
            .join("Temp")
            .join(format!("PCDX_PawnIO_{}", &nonce_hex[..16]));
        assert_no_reparse_in_chain(&vault_dir)?;
        std::fs::create_dir_all(&vault_dir)
            .map_err(|e| format!("Failed creating admin staging vault: {e}"))?;
        if let Err(e) = lock_admin_only_path(&icacls_exe, &vault_dir, true) {
            let _ = std::fs::remove_dir_all(&vault_dir);
            return Err(e);
        }

        let vault_setup = vault_dir.join("PawnIO_setup.exe");
        let bundled_setup = install_dir.join(r"tools\PawnIO\PawnIO_setup.exe");
        let stage_res: Result<(), String> = (|| {
            if bundled_setup.is_file() {
                assert_no_reparse_in_chain(&bundled_setup)?;
                std::fs::copy(&bundled_setup, &vault_setup)
                    .map_err(|e| format!("Failed copying bundled PawnIO_setup.exe: {e}"))?;
            } else {
                let dest_s = vault_setup.to_string_lossy().replace('\'', "''");
                let dl_script = format!(
                    "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; \
                     Invoke-WebRequest -Uri '{PAWNIO_V220_SETUP_URL}' -OutFile '{dest_s}' -UseBasicParsing -MaximumRedirection 5 -TimeoutSec 45"
                );
                let out = pcdx_recovery::gaming::background_powershell()?
                    .args(["-NoProfile", "-NonInteractive", "-Command", &dl_script])
                    .output()
                    .map_err(|e| {
                        format!("Failed downloading official signed PawnIO v2.2.0: {e}")
                    })?;
                if !out.status.success() || !vault_setup.is_file() {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    return Err(format!(
                        "Could not download official signed PawnIO v2.2.0 (check your internet connection): {}\nتعذّر تنزيل تعريف PawnIO v2.2.0 الموقّع الرسمي (تحقّق من اتصالك بالإنترنت).",
                        stderr.trim()
                    ));
                }
            }

            lock_admin_only_path(&icacls_exe, &vault_setup, false)?;
            assert_no_reparse_in_chain(&vault_setup)?;
            let actual_hash = file_sha256_hex(&vault_setup)?;
            if !actual_hash.eq_ignore_ascii_case(PAWNIO_V220_SETUP_SHA256) {
                return Err(format!(
                    "Security abort: PawnIO_setup.exe SHA-256 verification failed ({actual_hash}). Installation stopped cleanly.\nإيقاف أمني: فشل التحقق من بصمة SHA-256 لملف PawnIO_setup.exe. تم إيقاف التثبيت بأمان."
                ));
            }
            Ok(())
        })();

        if let Err(e) = stage_res {
            let _ = std::fs::remove_dir_all(&vault_dir);
            return Err(e);
        }

        let install_run = run_hidden_exe(&vault_setup, &["-install", "-silent"]);
        let _ = std::fs::remove_dir_all(&vault_dir);
        let (code, _, stderr) = install_run?;
        if code == 3010 {
            let out = serde_json::json!({
                "mode": "setup-thermal-sensor",
                "pawnio_installed": true,
                "pawnio_pre_existing": false,
                "broker_installed": false,
                "reboot_required": true,
                "activated_live": false,
            });
            return serde_json::to_string_pretty(&out).map_err(|e| e.to_string());
        }
        if code != 0 {
            return Err(format!(
                "Signed PawnIO installer exited with code {code}: {}\nفشل تثبيت تعريف PawnIO الموقّع برمز خروج {code}.",
                stderr.trim()
            ));
        }

        for _ in 0..4 {
            if is_pawnio_running(&sc_exe, &system_root) {
                pawnio_installed = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
        if !pawnio_installed {
            return Err(
                "PawnIO setup finished, but the PawnIO driver service is not running yet. Restart Windows once and try again.\nانتهى تثبيت PawnIO لكن خدمة التعريف لم تعمل بعد. أعد تشغيل ويندوز مرة واحدة ثم أعد المحاولة."
                    .into(),
            );
        }
    }

    let mut broker_installed = false;
    let broker_src = install_dir.join("pcdx-thermal-broker.exe");
    let msr_src = install_dir.join(r"tools\PawnIO\modules\IntelMSR.bin");
    if broker_src.is_file() && msr_src.is_file() {
        assert_no_reparse_in_chain(&broker_src)?;
        assert_no_reparse_in_chain(&msr_src)?;

        let msr_hash = file_sha256_hex(&msr_src)?;
        if !msr_hash.eq_ignore_ascii_case(PAWNIO_V220_INTEL_MSR_SHA256) {
            return Err(
                "Security abort: IntelMSR.bin SHA-256 verification failed.\nإيقاف أمني: فشل التحقق من بصمة ملف IntelMSR.bin."
                    .into(),
            );
        }
        let broker_src_hash = file_sha256_hex(&broker_src)?;
        if let Some(pinned_broker) = option_env!("PCDX_THERMAL_BROKER_SHA256") {
            if !broker_src_hash.eq_ignore_ascii_case(pinned_broker) {
                return Err(
                    "Security abort: pcdx-thermal-broker.exe SHA-256 mismatch.\nإيقاف أمني: فشل التحقق من بصمة الوسيط الحراري."
                        .into(),
                );
            }
        }

        let broker_dir = program_files.join("PC Detective X Thermal Broker");
        let target_exe = broker_dir.join("pcdx-thermal-broker.exe");
        let target_mod_dir = broker_dir.join(r"tools\PawnIO\modules");
        let target_mod = target_mod_dir.join("IntelMSR.bin");

        assert_no_reparse_in_chain(&broker_dir)?;
        assert_no_reparse_in_chain(&target_mod_dir)?;

        let existing_svc = run_hidden_exe(&sc_exe, &["query", THERMAL_BROKER_SERVICE_NAME])
            .map(|(code, _, _)| code == 0)
            .unwrap_or(false);
        if existing_svc {
            let _ = run_hidden_exe(&sc_exe, &["stop", THERMAL_BROKER_SERVICE_NAME]);
            std::thread::sleep(std::time::Duration::from_millis(600));
        }

        std::fs::create_dir_all(&target_mod_dir)
            .map_err(|e| format!("Failed creating thermal broker directory: {e}"))?;
        lock_admin_only_path(&icacls_exe, &broker_dir, true)?;
        std::fs::copy(&broker_src, &target_exe)
            .map_err(|e| format!("Failed installing thermal broker executable: {e}"))?;
        std::fs::copy(&msr_src, &target_mod)
            .map_err(|e| format!("Failed installing IntelMSR.bin module: {e}"))?;
        lock_admin_only_path(&icacls_exe, &broker_dir, true)?;
        lock_admin_only_path(&icacls_exe, &target_exe, false)?;
        lock_admin_only_path(&icacls_exe, &target_mod, false)?;

        // Zero-TOCTOU post-lock SHA-256 verification before SCM registration
        if !file_sha256_hex(&target_exe)?.eq_ignore_ascii_case(&broker_src_hash) {
            return Err("Security abort: post-lock thermal broker digest mismatch.".into());
        }
        if !file_sha256_hex(&target_mod)?.eq_ignore_ascii_case(PAWNIO_V220_INTEL_MSR_SHA256) {
            return Err("Security abort: post-lock IntelMSR.bin digest mismatch.".into());
        }

        let expected_image_path = format!("\"{}\" --service", target_exe.display());
        let sc_verb = if existing_svc { "config" } else { "create" };
        let (sc_code, _, sc_err) = run_hidden_exe(
            &sc_exe,
            &[
                sc_verb,
                THERMAL_BROKER_SERVICE_NAME,
                "binPath=",
                &expected_image_path,
                "start=",
                "demand",
                "DisplayName=",
                THERMAL_BROKER_DISPLAY_NAME,
            ],
        )?;
        if sc_code != 0 {
            return Err(format!(
                "Failed registering demand-start thermal broker (sc {sc_verb} exit {sc_code}): {}",
                sc_err.trim()
            ));
        }
        let (sid_code, _, _) = run_hidden_exe(
            &sc_exe,
            &["sidtype", THERMAL_BROKER_SERVICE_NAME, "unrestricted"],
        )?;
        let (priv_code, _, _) = run_hidden_exe(
            &sc_exe,
            &[
                "privs",
                THERMAL_BROKER_SERVICE_NAME,
                "SeChangeNotifyPrivilege",
            ],
        )?;
        let (sd_code, _, _) = run_hidden_exe(
            &sc_exe,
            &["sdset", THERMAL_BROKER_SERVICE_NAME, THERMAL_BROKER_SDDL],
        )?;
        if sid_code != 0 || priv_code != 0 || sd_code != 0 {
            return Err(format!(
                "Failed hardening thermal broker permissions (sid={sid_code}, priv={priv_code}, sd={sd_code})."
            ));
        }
        broker_installed = true;

        // Write ownership receipt so future uninstalls protect any pre-existing PawnIO
        let audit_dir = program_data.join("PCDetectiveX_Audit");
        if std::fs::create_dir_all(&audit_dir).is_ok() {
            let receipt_path = audit_dir.join("broker_install_receipt.json");
            if !receipt_path.exists() {
                let receipt = serde_json::json!({
                    "pawnio_owned_by_pcdx": !pawnio_pre_existing,
                    "broker_service": THERMAL_BROKER_SERVICE_NAME,
                    "source": "in_app_setup_thermal_sensor",
                });
                if let Ok(text) = serde_json::to_string_pretty(&receipt) {
                    let _ = std::fs::write(&receipt_path, text);
                }
            }
        }
    }

    let out = serde_json::json!({
        "mode": "setup-thermal-sensor",
        "pawnio_installed": pawnio_installed,
        "pawnio_pre_existing": pawnio_pre_existing,
        "broker_installed": broker_installed,
        "reboot_required": false,
        "activated_live": pawnio_installed && broker_installed,
    });
    serde_json::to_string_pretty(&out).map_err(|e| e.to_string())
}

#[cfg(not(windows))]
fn setup_native_cpu_thermal_sensor(_self_exe: &std::path::Path) -> Result<String, String> {
    Err("Native CPU temperature sensor setup is Windows-only".into())
}

#[cfg(test)]
fn plan_apply_changes(
    selections: &BTreeMap<String, ApplyTarget>,
    adapter: &dyn ResourceAdapter,
    startup_cmd: &str,
) -> Result<Vec<Change>, String> {
    let (changes, _) = plan_apply_changes_with_denied(selections, adapter, startup_cmd)?;
    Ok(changes)
}

fn plan_apply_changes_with_denied(
    selections: &BTreeMap<String, ApplyTarget>,
    adapter: &dyn ResourceAdapter,
    startup_cmd: &str,
) -> Result<(Vec<Change>, Vec<AccessDeniedItem>), String> {
    if let (Some(gdvr_on), Some(appcap_on)) = (
        selections
            .get(GAMEDVR_ENABLED_RESOURCE)
            .and_then(ApplyTarget::as_bool),
        selections
            .get(APPCAPTURE_ENABLED_RESOURCE)
            .and_then(ApplyTarget::as_bool),
    ) {
        if gdvr_on != appcap_on {
            return Err(
                "Windows synchronizes GameDVR_Enabled with AppCaptureEnabled; conflicting values cannot be applied simultaneously / يقوم ويندوز بمزامنة GameDVR_Enabled مع AppCaptureEnabled تلقائياً؛ لا يمكن تطبيق قيمتين متعارضتين معاً"
                    .into(),
            );
        }
    }

    let mut changes: Vec<Change> = Vec::new();
    let mut denied_items: Vec<AccessDeniedItem> = Vec::new();
    let mut seen_power = false;
    // Plan `power.active-scheme` FIRST (before alphabetical `cpu.ac-maximum`) so `cpu.ac-maximum`
    // compares against the TARGET power scheme's real pre-change value instead of the old active scheme.
    for (id, target) in selections {
        if id == POWER_PERFORMANCE_ID || id == POWER_BALANCED_ID {
            if target.as_bool() != Some(true) || seen_power {
                continue;
            }
            seen_power = true;
            let target_guid = if id == POWER_PERFORMANCE_ID {
                POWER_PERFORMANCE_GUID
            } else {
                POWER_BALANCED_GUID
            };
            let rid = ResourceId::new(POWER_ACTIVE_SCHEME_RESOURCE).map_err(|e| e.to_string())?;
            if let AdapterRead::Observed {
                value: Some(Value::Text(cur)),
                ..
            } = adapter.read(&rid)
            {
                if cur.eq_ignore_ascii_case(target_guid) {
                    continue;
                }
            }
            changes.push(Change {
                id: rid,
                desired: Some(Value::Text(target_guid.to_owned())),
                requires: vec![],
            });
        }
    }
    for (id, target) in selections {
        if id == POWER_PERFORMANCE_ID || id == POWER_BALANCED_ID {
            continue;
        }

        let rid = ResourceId::new(id).map_err(|e| e.to_string())?;
        let current_val = if id == CPU_AC_MAXIMUM_RESOURCE && !changes.is_empty() {
            match adapter.read_for_transaction_snapshot(&rid, &changes) {
                AdapterRead::Observed {
                    value,
                    policy_controlled: false,
                } => value,
                AdapterRead::Observed {
                    policy_controlled: true,
                    ..
                } => return Err(format!("Resource '{id}' is controlled by Group Policy")),
                AdapterRead::Unsupported(m) => return Err(format!("Unsupported '{id}': {m}")),
                AdapterRead::AccessDenied(m) => return Err(format!("ACCESS_DENIED: {id}: {m}")),
                AdapterRead::Error(m) => return Err(m),
            }
        } else {
            match read_uncontrolled_resource(adapter, &rid, id) {
                Ok(v) => v,
                Err(e) if is_sensitive_security_tweak(id) && is_access_denied_error(&e) => {
                    denied_items.push(access_denied_record(id));
                    continue;
                }
                Err(e) => return Err(e),
            }
        };

        let desired_val: Option<Value> = if id == VISUAL_ANIMATION_RESOURCE
            || task_path_for_resource(id).is_some()
        {
            let ApplyTarget::Bool(desired_on) = target else {
                return Err(format!("Expected boolean target for '{id}'"));
            };
            Some(Value::Bool(*desired_on))
        } else if dynamic_task_prefix_for_resource(id).is_some() {
            let ApplyTarget::Bool(desired_on) = target else {
                return Err(format!("Expected boolean target for dynamic task '{id}'"));
            };
            let Some(Value::Text(cur_snap)) = &current_val else {
                return Err(format!("Dynamic task '{id}' missing live path snapshot"));
            };
            let Some((path, _)) =
                pcdx_recovery::real_adapters::parse_dynamic_task_snapshot(cur_snap)
            else {
                return Err(format!("Unparseable dynamic task snapshot for '{id}'"));
            };
            Some(Value::Text(format_dynamic_task_snapshot(
                &path,
                *desired_on,
            )))
        } else if is_binary_registry_tweak(id) {
            let ApplyTarget::Bool(desired_on) = target else {
                return Err(format!("Expected boolean target for '{id}'"));
            };
            let reg_bit = if is_inverted_bool_registry_tweak(id) {
                !*desired_on
            } else {
                *desired_on
            };
            Some(Value::Integer(i64::from(reg_bit)))
        } else if id == GAMING_MOUSE_ACCEL_RESOURCE {
            let ApplyTarget::Bool(desired_on) = target else {
                return Err("Expected boolean target for gaming.mouse-acceleration".into());
            };
            if let Some(Value::Text(cur_snap)) = &current_val {
                if let Some((_, _, cur_accel)) = parse_mouse_accel_snapshot(cur_snap) {
                    if (cur_accel != 0) == *desired_on {
                        continue;
                    }
                }
            }
            Some(Value::Text(if *desired_on {
                format_mouse_accel_snapshot(6, 10, 1)
            } else {
                format_mouse_accel_snapshot(0, 0, 0)
            }))
        } else if matches!(
            id.as_str(),
            GAMING_STICKY_KEYS_RESOURCE | GAMING_FILTER_KEYS_RESOURCE
        ) {
            let ApplyTarget::Bool(desired_on) = target else {
                return Err(format!("Expected boolean target for '{id}'"));
            };
            let default_flags: u32 = if id == GAMING_STICKY_KEYS_RESOURCE {
                510
            } else {
                126
            };
            let cur_flags = match &current_val {
                Some(Value::Text(s)) => s.trim().parse::<u32>().unwrap_or(default_flags),
                _ => default_flags,
            };
            if ((cur_flags & 0x4) != 0) == *desired_on {
                continue;
            }
            let next_flags = if *desired_on {
                cur_flags | 0x4
            } else {
                cur_flags & !0x5
            };
            Some(Value::Text(next_flags.to_string()))
        } else if id == VISUAL_MENU_DELAY_RESOURCE {
            let ApplyTarget::StringOrAbsent(opt_s) = target else {
                return Err("Expected string/absent target for visual.menu-delay".into());
            };
            opt_s.clone().map(Value::Text)
        } else if id == STARTUP_PCDX_RESOURCE {
            let ApplyTarget::Bool(desired_on) = target else {
                return Err("Expected boolean target for startup.pcdx".into());
            };
            if *desired_on {
                Some(Value::Text(startup_cmd.to_owned()))
            } else {
                None
            }
        } else if matches!(
            id.as_str(),
            REG_NETWORK_THROTTLING_RESOURCE
                | REG_POWER_THROTTLING_OFF_RESOURCE
                | REG_WIN32_PRIORITY_RESOURCE
                | REG_ENABLE_PREFETCHER_RESOURCE
                | REG_ALLOW_GAMEDVR_RESOURCE
                | REG_ALLOW_TELEMETRY_RESOURCE
                | REG_EXCLUDE_WU_DRIVERS_RESOURCE
                | BACKGROUND_POLICY_RESOURCE
                | CPU_AC_MAXIMUM_RESOURCE
                | GAMING_FULLSCREEN_OPT_RESOURCE
                | UPDATES_DELIVERY_OPT_RESOURCE
                | GAMING_MMCSS_RESPONSIVENESS_RESOURCE
                | GAMING_MMCSS_PRIORITY_RESOURCE
        ) || parse_tcp_interface_resource(id).is_some()
        {
            let ApplyTarget::IntegerOrAbsent(opt_u32) = target else {
                return Err(format!("Expected typed integer/absent target for '{id}'"));
            };
            opt_u32.map(|v| Value::Integer(i64::from(v)))
        } else if parse_nic_property_resource(id).is_some() {
            let ApplyTarget::NicProperty { keyword, value } = target else {
                return Err(format!("Expected NIC property target for '{id}'"));
            };
            Some(Value::Text(format_nic_property_snapshot(keyword, value)))
        } else if service_name_for_resource(id).is_some() {
            let ApplyTarget::Service {
                start_mode,
                delayed_auto,
                stop_if_running,
            } = target
            else {
                return Err(format!("Expected Service target for '{id}'"));
            };
            let cur_runtime = match &current_val {
                Some(Value::Text(s)) => {
                    ServiceSnapshot::parse(s)
                        .ok_or_else(|| format!("Unparseable service snapshot for '{id}'"))?
                        .runtime
                }
                _ => return Err(format!("Missing service snapshot for '{id}'")),
            };
            let desired_runtime = if *stop_if_running {
                ServiceRuntimeState::Stopped
            } else {
                cur_runtime
            };
            let target_snap = ServiceSnapshot {
                start_mode: *start_mode,
                delayed_auto: *delayed_auto && *start_mode == ServiceStartMode::Auto,
                runtime: desired_runtime,
            };
            Some(Value::Text(target_snap.to_snapshot_string()))
        } else if dynamic_service_prefix_for_resource(id).is_some() {
            let ApplyTarget::Service {
                start_mode,
                delayed_auto,
                stop_if_running,
            } = target
            else {
                return Err(format!("Expected Service target for dynamic '{id}'"));
            };
            let Some(Value::Text(cur_str)) = &current_val else {
                return Err(format!(
                    "Dynamic service '{id}' missing live instance snapshot"
                ));
            };
            let Some((instance, cur_snap)) = ServiceSnapshot::parse_with_instance(cur_str) else {
                return Err(format!("Unparseable dynamic service snapshot for '{id}'"));
            };
            let desired_runtime = if *stop_if_running {
                ServiceRuntimeState::Stopped
            } else {
                cur_snap.runtime
            };
            let target_snap = ServiceSnapshot {
                start_mode: *start_mode,
                delayed_auto: *delayed_auto && *start_mode == ServiceStartMode::Auto,
                runtime: desired_runtime,
            };
            Some(Value::Text(target_snap.with_instance(&instance)))
        } else {
            return Err(format!("Unsupported tweak '{id}'"));
        };

        if current_val == desired_val {
            continue;
        }
        changes.push(Change {
            id: rid,
            desired: desired_val,
            requires: vec![],
        });
    }

    // Attach explicit `requires` edges between coupled services when BOTH dependent and parent
    // are in the same transaction:
    // - Disabling/stopping: dependent stops/disables FIRST -> parent AFTER (rollback reverses cleanly).
    // - Re-enabling: parent enables FIRST -> dependent AFTER (rollback reverses cleanly).
    for &(dep_id, parent_id) in SERVICE_DEPENDENCY_EDGES {
        let dep_in_batch = changes.iter().any(|c| c.id.as_str() == dep_id);
        let parent_in_batch = changes.iter().any(|c| c.id.as_str() == parent_id);
        if dep_in_batch && parent_in_batch {
            let parent_disabling = selections
                .get(parent_id)
                .is_some_and(ApplyTarget::disables_or_stops_service);
            if parent_disabling {
                let dep_rid = ResourceId::new(dep_id).map_err(|e| e.to_string())?;
                if let Some(parent_change) = changes.iter_mut().find(|c| c.id.as_str() == parent_id)
                {
                    if !parent_change.requires.contains(&dep_rid) {
                        parent_change.requires.push(dep_rid);
                    }
                }
            } else {
                let parent_rid = ResourceId::new(parent_id).map_err(|e| e.to_string())?;
                if let Some(dep_change) = changes.iter_mut().find(|c| c.id.as_str() == dep_id) {
                    if !dep_change.requires.contains(&parent_rid) {
                        dep_change.requires.push(parent_rid);
                    }
                }
            }
        }
    }

    // Windows BroadcastDVR synchronously mirrors writes to `AppCaptureEnabled` (`0` or `1`)
    // onto `GameDVR_Enabled`, but deleting `AppCaptureEnabled` does NOT revert `GameDVR_Enabled`.
    // Therefore, whenever `reg.appcaptureenabled` is mutated, we MUST also snapshot and include
    // `reg.gamedvr-enabled` BEFORE it in the same transaction (with an explicit `requires` edge),
    // so apply never hits a false self-conflict AND rollback always restores both keys cleanly!
    if let Some(appcap_desired) = changes
        .iter()
        .find(|c| c.id.as_str() == APPCAPTURE_ENABLED_RESOURCE)
        .and_then(|c| c.desired.clone())
    {
        let gdvr_rid = ResourceId::new(GAMEDVR_ENABLED_RESOURCE).map_err(|e| e.to_string())?;
        let gdvr_already_planned = changes
            .iter()
            .any(|c| c.id.as_str() == GAMEDVR_ENABLED_RESOURCE);
        if !gdvr_already_planned {
            let cur_gdvr =
                read_uncontrolled_resource(adapter, &gdvr_rid, GAMEDVR_ENABLED_RESOURCE)?;
            if cur_gdvr != Some(appcap_desired.clone()) {
                changes.push(Change {
                    id: gdvr_rid.clone(),
                    desired: Some(appcap_desired),
                    requires: vec![],
                });
            }
        }
        if changes
            .iter()
            .any(|c| c.id.as_str() == GAMEDVR_ENABLED_RESOURCE)
        {
            if let Some(appcap_change) = changes
                .iter_mut()
                .find(|c| c.id.as_str() == APPCAPTURE_ENABLED_RESOURCE)
            {
                if !appcap_change.requires.contains(&gdvr_rid) {
                    appcap_change.requires.push(gdvr_rid);
                }
            }
        }
    }

    // Windows stores `PROCTHROTTLEMAX` (`cpu.ac-maximum`) per active power scheme.
    // Whenever `power.active-scheme` and `cpu.ac-maximum` are changed in the same transaction,
    // `power.active-scheme` MUST run FIRST (with an explicit `requires` edge on `cpu.ac-maximum`),
    // so apply mutates the newly activated scheme and rollback restores `cpu.ac-maximum` on that
    // scheme FIRST before switching back to the original power scheme (zero preflight conflict!).
    if changes
        .iter()
        .any(|c| c.id.as_str() == POWER_ACTIVE_SCHEME_RESOURCE)
        && changes
            .iter()
            .any(|c| c.id.as_str() == CPU_AC_MAXIMUM_RESOURCE)
    {
        let power_rid = ResourceId::new(POWER_ACTIVE_SCHEME_RESOURCE).map_err(|e| e.to_string())?;
        if let Some(cpu_change) = changes
            .iter_mut()
            .find(|c| c.id.as_str() == CPU_AC_MAXIMUM_RESOURCE)
        {
            if !cpu_change.requires.contains(&power_rid) {
                cpu_change.requires.push(power_rid);
            }
        }
    }

    if changes.is_empty() && denied_items.is_empty() {
        return Err(
            "All selected tweaks are already in their requested state / جميع الخيارات المحددة في حالتها المطلوبة بالفعل"
                .into(),
        );
    }
    order_apply_changes(&mut changes);
    Ok((changes, denied_items))
}

fn read_uncontrolled_resource(
    adapter: &dyn ResourceAdapter,
    rid: &ResourceId,
    label: &str,
) -> Result<Option<Value>, String> {
    match adapter.read(rid) {
        AdapterRead::Observed {
            policy_controlled: true,
            ..
        } => Err(format!(
            "'{label}' is controlled by Group Policy / «{label}» محكوم بسياسة المجموعة"
        )),
        AdapterRead::Observed { value, .. } => Ok(value),
        AdapterRead::Unsupported(msg)
        | AdapterRead::AccessDenied(msg)
        | AdapterRead::Error(msg) => Err(format!("'{label}' unavailable: {msg}")),
    }
}

fn order_apply_changes(changes: &mut [Change]) {
    let is_service_re_enabling = |c: &Change| -> bool {
        match &c.desired {
            Some(Value::Text(raw)) => ServiceSnapshot::parse(raw).is_some_and(|snap| {
                snap.start_mode != pcdx_recovery::real_adapters::ServiceStartMode::Disabled
                    && snap.runtime != pcdx_recovery::real_adapters::ServiceRuntimeState::Stopped
            }),
            _ => false,
        }
    };
    changes.sort_by_key(|c| {
        let id = c.id.as_str();
        let is_dep = SERVICE_DEPENDENCY_EDGES.iter().any(|&(dep, _)| dep == id);
        let is_parent = SERVICE_DEPENDENCY_EDGES
            .iter()
            .any(|&(_, parent)| parent == id);
        let re_enabling = is_service_re_enabling(c);
        let priority: u8 = if id == GAMEDVR_ENABLED_RESOURCE {
            0
        } else if id == POWER_ACTIVE_SCHEME_RESOURCE
            || (is_dep && !re_enabling)
            || (is_parent && re_enabling)
        {
            1
        } else if id == CPU_AC_MAXIMUM_RESOURCE
            || (is_parent && !re_enabling)
            || (is_dep && re_enabling)
        {
            3
        } else if id == APPCAPTURE_ENABLED_RESOURCE {
            4
        } else {
            2
        };
        (priority, id.to_owned())
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcdx_recovery::{
        crypto::SecretKey32, engine::RecoveryEngine, restore_point::RestorePointVerification,
        Error as RecoveryError, TransactionState,
    };

    /// Faithful Windows 10/11 GameDVR/AppCapture coupling adapter for unit testing:
    /// - Writing `AppCaptureEnabled = v` synchronously overwrites `GameDVR_Enabled = v`.
    /// - Deleting `AppCaptureEnabled` does NOT restore `GameDVR_Enabled`.
    /// - Writing `GameDVR_Enabled` does NOT touch `AppCaptureEnabled`.
    struct CoupledGameDvrAdapter {
        gamedvr: Option<i64>,
        appcapture: Option<i64>,
        fail_appcapture_write: bool,
    }

    impl CoupledGameDvrAdapter {
        fn win10_default() -> Self {
            Self {
                gamedvr: Some(1),
                appcapture: None,
                fail_appcapture_write: false,
            }
        }
    }

    impl ResourceAdapter for CoupledGameDvrAdapter {
        fn read(&self, id: &ResourceId) -> AdapterRead {
            let value = match id.as_str() {
                GAMEDVR_ENABLED_RESOURCE => self.gamedvr.map(Value::Integer),
                APPCAPTURE_ENABLED_RESOURCE => self.appcapture.map(Value::Integer),
                other => return AdapterRead::Unsupported(other.into()),
            };
            AdapterRead::Observed {
                value,
                policy_controlled: false,
            }
        }

        fn apply(&mut self, id: &ResourceId, desired: &Option<Value>) -> Result<(), String> {
            match id.as_str() {
                GAMEDVR_ENABLED_RESOURCE => {
                    self.gamedvr = match desired {
                        None => None,
                        Some(Value::Integer(n)) => Some(*n),
                        _ => return Err("bad gamedvr value".into()),
                    };
                    Ok(())
                }
                APPCAPTURE_ENABLED_RESOURCE => {
                    if self.fail_appcapture_write {
                        return Err("simulated partial failure on AppCaptureEnabled".into());
                    }
                    match desired {
                        None => {
                            // Windows does NOT revert GameDVR_Enabled when AppCaptureEnabled is deleted!
                            self.appcapture = None;
                        }
                        Some(Value::Integer(n)) => {
                            self.appcapture = Some(*n);
                            // Windows BroadcastDVR synchronously mirrors AppCaptureEnabled onto GameDVR_Enabled!
                            self.gamedvr = Some(*n);
                        }
                        _ => return Err("bad appcapture value".into()),
                    }
                    Ok(())
                }
                other => Err(format!("unsupported: {other}")),
            }
        }
    }

    fn temp_engine_dir(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "pcdx_gamedvr_test_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn test_rp() -> RestorePointVerification {
        RestorePointVerification {
            previous_max_sequence: 0,
            sequence_number: 1,
            description: "PC Detective X V7 [PCDX-V7-TEST]".into(),
            unique_marker: "PCDX-V7-TEST".into(),
            created_at_utc: "2026-12-01T00:00:00Z".into(),
            verified: true,
        }
    }

    #[test]
    fn gamedvr_alone_appcapture_alone_and_both_together_rollback_cleanly_under_os_coupling() {
        let dir = temp_engine_dir("all_modes");
        let key = SecretKey32::from_bytes([0x42u8; 32]);
        let mut engine = RecoveryEngine::create(&dir, &key).unwrap();
        let mut adapter = CoupledGameDvrAdapter::win10_default();

        // 1. GameDVR alone: 1 -> 0 -> 1 (AppCapture stays None)
        let sel1 = parse_apply_spec("reg.gamedvr-enabled=0").unwrap();
        let changes1 = plan_apply_changes(&sel1, &adapter, "").unwrap();
        assert_eq!(changes1.len(), 1);
        let tx1 = engine
            .apply_transaction(
                "1".repeat(64),
                "S-1-5-21-1-2-3-1000".into(),
                None,
                test_rp(),
                changes1,
                &mut adapter,
            )
            .unwrap();
        assert_eq!((adapter.gamedvr, adapter.appcapture), (Some(0), None));
        engine.undo_last_optimization(&mut adapter).unwrap();
        assert_eq!(engine.state(tx1).unwrap(), TransactionState::RolledBack);
        assert_eq!((adapter.gamedvr, adapter.appcapture), (Some(1), None));

        // 2. AppCaptureEnabled ALONE: must auto-pair GameDVR_Enabled so rollback restores BOTH!
        let sel2 = parse_apply_spec("reg.appcaptureenabled=0").unwrap();
        let changes2 = plan_apply_changes(&sel2, &adapter, "").unwrap();
        assert_eq!(changes2.len(), 2);
        assert_eq!(changes2[0].id.as_str(), GAMEDVR_ENABLED_RESOURCE);
        assert_eq!(changes2[1].id.as_str(), APPCAPTURE_ENABLED_RESOURCE);
        assert_eq!(changes2[1].requires.len(), 1);
        let tx2 = engine
            .apply_transaction(
                "2".repeat(64),
                "S-1-5-21-1-2-3-1000".into(),
                None,
                test_rp(),
                changes2,
                &mut adapter,
            )
            .unwrap();
        assert_eq!((adapter.gamedvr, adapter.appcapture), (Some(0), Some(0)));
        engine.undo_last_optimization(&mut adapter).unwrap();
        assert_eq!(engine.state(tx2).unwrap(), TransactionState::RolledBack);
        assert_eq!(
            (adapter.gamedvr, adapter.appcapture),
            (Some(1), None),
            "AppCaptureEnabled rollback MUST also restore OS-coupled GameDVR_Enabled back to 1!"
        );

        // 3. BOTH together: zero self-conflict on apply, exact rollback of BOTH!
        let sel3 = parse_apply_spec("reg.appcaptureenabled=0,reg.gamedvr-enabled=0").unwrap();
        let changes3 = plan_apply_changes(&sel3, &adapter, "").unwrap();
        assert_eq!(changes3.len(), 2);
        let tx3 = engine
            .apply_transaction(
                "3".repeat(64),
                "S-1-5-21-1-2-3-1000".into(),
                None,
                test_rp(),
                changes3,
                &mut adapter,
            )
            .unwrap();
        assert_eq!((adapter.gamedvr, adapter.appcapture), (Some(0), Some(0)));
        engine.undo_last_optimization(&mut adapter).unwrap();
        assert_eq!(engine.state(tx3).unwrap(), TransactionState::RolledBack);
        assert_eq!((adapter.gamedvr, adapter.appcapture), (Some(1), None));

        // 4. Conflicting values rejected fail-closed!
        let sel_conflict =
            parse_apply_spec("reg.appcaptureenabled=0,reg.gamedvr-enabled=1").unwrap();
        assert!(plan_apply_changes(&sel_conflict, &adapter, "").is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gamedvr_appcapture_partial_failure_and_external_change_are_safe() {
        let dir = temp_engine_dir("partial_and_ext");
        let key = SecretKey32::from_bytes([0x43u8; 32]);
        let mut engine = RecoveryEngine::create(&dir, &key).unwrap();
        let mut adapter = CoupledGameDvrAdapter::win10_default();

        // 1. Partial failure: GameDVR writes 0, then AppCapture write fails -> rollback restores GameDVR=1!
        adapter.fail_appcapture_write = true;
        let sel = parse_apply_spec("reg.appcaptureenabled=0").unwrap();
        let changes = plan_apply_changes(&sel, &adapter, "").unwrap();
        let err = engine.apply_transaction(
            "4".repeat(64),
            "S-1-5-21-1-2-3-1000".into(),
            None,
            test_rp(),
            changes,
            &mut adapter,
        );
        assert!(err.is_err());
        // RecoveryEngine leaves failed tx in Applying/Failed state; rolling back restores GameDVR=1 cleanly!
        adapter.fail_appcapture_write = false;
        let last_tx = engine.transactions().last().unwrap().0;
        engine
            .rollback_transaction(last_tx, &[], &mut adapter)
            .unwrap();
        assert_eq!((adapter.gamedvr, adapter.appcapture), (Some(1), None));

        // 2. External modification after apply MUST trigger Conflict without overwriting external value!
        let sel2 = parse_apply_spec("reg.appcaptureenabled=0,reg.gamedvr-enabled=0").unwrap();
        let changes2 = plan_apply_changes(&sel2, &adapter, "").unwrap();
        let tx = engine
            .apply_transaction(
                "5".repeat(64),
                "S-1-5-21-1-2-3-1000".into(),
                None,
                test_rp(),
                changes2,
                &mut adapter,
            )
            .unwrap();
        // External tool modifies GameDVR_Enabled to 2
        adapter.gamedvr = Some(2);
        let rb_err = engine.undo_last_optimization(&mut adapter);
        assert!(
            matches!(rb_err, Err(RecoveryError::Conflict(r)) if r.as_str() == GAMEDVR_ENABLED_RESOURCE)
        );
        assert_eq!(engine.state(tx).unwrap(), TransactionState::Committed);
        assert_eq!(
            adapter.gamedvr,
            Some(2),
            "External modification must NEVER be overwritten!"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn order_apply_changes_places_gamedvr_before_appcapture() {
        let mut changes = vec![
            Change {
                id: ResourceId::new(APPCAPTURE_ENABLED_RESOURCE).unwrap(),
                desired: Some(Value::Integer(0)),
                requires: vec![],
            },
            Change {
                id: ResourceId::new(GAMEDVR_ENABLED_RESOURCE).unwrap(),
                desired: Some(Value::Integer(0)),
                requires: vec![],
            },
        ];
        order_apply_changes(&mut changes);
        assert_eq!(changes[0].id.as_str(), GAMEDVR_ENABLED_RESOURCE);
        assert_eq!(changes[1].id.as_str(), APPCAPTURE_ENABLED_RESOURCE);
    }

    #[test]
    fn parse_apply_spec_rejects_simultaneous_power_plans_and_unknown_ids() {
        let both = parse_apply_spec("power.balanced=1,power.performance=1");
        assert!(both.is_err());

        let unknown = parse_apply_spec("svc.windefend=0");
        assert!(unknown.is_err());

        let single_perf = parse_apply_spec("power.performance=1,visual.animation=0,svc.spooler=0")
            .expect("valid single power plan + safe real tweaks");
        assert_eq!(
            single_perf
                .get("power.performance")
                .and_then(ApplyTarget::as_bool),
            Some(true)
        );
        assert_eq!(
            single_perf
                .get("visual.animation")
                .and_then(ApplyTarget::as_bool),
            Some(false)
        );
        assert_eq!(
            single_perf.get("svc.spooler"),
            Some(&ApplyTarget::Service {
                start_mode: ServiceStartMode::Disabled,
                delayed_auto: false,
                stop_if_running: true,
            })
        );
    }

    #[test]
    fn parse_apply_spec_supports_expanded_modes_and_enforces_explicit_nic_guid() {
        for id in [
            "svc.spooler",
            "svc.xblauthmanager",
            "svc.xblgamesave",
            "svc.xboxgipsvc",
            "svc.xboxnetapisvc",
        ] {
            for target in ["manual:stop", "auto:stop", "disabled:keep", "disabled:stop"] {
                assert!(parse_apply_spec(&format!("{id}={target}")).unwrap()[id]
                    .disables_or_stops_service());
            }
            assert!(!parse_apply_spec(&format!("{id}=manual:keep")).unwrap()[id]
                .disables_or_stops_service());
        }
        // 4 service startup modes + explicit :keep (startup-only) vs :stop
        let svc_spec = parse_apply_spec(
            "svc.bthserv=disabled:keep,svc.btagservice=disabled:stop,svc.nvdisplay-containerlocalsystem=manual:keep,svc.wsearch=auto-delayed:keep",
        )
        .unwrap();
        assert_eq!(
            svc_spec.get("svc.bthserv"),
            Some(&ApplyTarget::Service {
                start_mode: ServiceStartMode::Disabled,
                delayed_auto: false,
                stop_if_running: false,
            })
        );
        assert_eq!(
            svc_spec.get("svc.btagservice"),
            Some(&ApplyTarget::Service {
                start_mode: ServiceStartMode::Disabled,
                delayed_auto: false,
                stop_if_running: true,
            })
        );
        assert_eq!(
            svc_spec.get("svc.wsearch"),
            Some(&ApplyTarget::Service {
                start_mode: ServiceStartMode::Auto,
                delayed_auto: true,
                stop_if_running: false,
            })
        );

        // Multi-state HKLM registry & CPU specs
        let reg_spec = parse_apply_spec(
            "reg.networkthrottlingindex=disabled,reg.powerthrottlingoff=1,reg.win32priorityseparation=38,reg.enableprefetcher=0,cpu.ac-maximum=99",
        )
        .unwrap();
        assert_eq!(
            reg_spec.get(REG_NETWORK_THROTTLING_RESOURCE),
            Some(&ApplyTarget::IntegerOrAbsent(Some(u32::MAX)))
        );
        assert_eq!(
            reg_spec.get(REG_WIN32_PRIORITY_RESOURCE),
            Some(&ApplyTarget::IntegerOrAbsent(Some(38)))
        );
        assert_eq!(
            reg_spec.get(CPU_AC_MAXIMUM_RESOURCE),
            Some(&ApplyTarget::IntegerOrAbsent(Some(99)))
        );

        // Bare NIC or TCP without explicit adapter GUID MUST be rejected fail-closed!
        assert!(parse_apply_spec("tcp.tcpnodelay=1").is_err());
        assert!(parse_apply_spec("nic.energy-efficient-ethernet=0").is_err());

        // Explicit adapter GUID for TCP and NIC properties succeeds cleanly!
        let net_spec = parse_apply_spec(
            "tcp.tcpnodelay.aabbccdd112233445566778899aabbcc=1,nic.energy-efficient-ethernet.aabbccdd112233445566778899aabbcc=*EEE:0",
        )
        .unwrap();
        assert_eq!(
            net_spec.get("tcp.tcpnodelay.aabbccdd112233445566778899aabbcc"),
            Some(&ApplyTarget::IntegerOrAbsent(Some(1)))
        );
        assert_eq!(
            net_spec.get("nic.energy-efficient-ethernet.aabbccdd112233445566778899aabbcc"),
            Some(&ApplyTarget::NicProperty {
                keyword: "*EEE".into(),
                value: "0".into(),
            })
        );

        // Windows Defender services remain permanently refused
        assert!(parse_apply_spec("svc.windefend=0").is_err());
        assert!(parse_apply_spec("svc.wdnissvc=0").is_err());

        // Unlocked non-AV sensitive policy keys, tasks, and services parse cleanly
        let sens = parse_apply_spec(
            "reg.allowtelemetry=1,task.license-validation=0,svc.bdesvc=disabled:keep,background.policy=2",
        )
        .expect("unlocked sensitive tweaks parse cleanly");
        assert_eq!(
            sens.get(REG_ALLOW_TELEMETRY_RESOURCE),
            Some(&ApplyTarget::IntegerOrAbsent(Some(1)))
        );
        assert_eq!(
            sens.get("task.license-validation")
                .and_then(ApplyTarget::as_bool),
            Some(false)
        );
        assert_eq!(
            sens.get(BACKGROUND_POLICY_RESOURCE),
            Some(&ApplyTarget::IntegerOrAbsent(Some(2)))
        );
    }

    #[test]
    fn apply_batch_isolates_access_denied_without_rolling_back_unrelated_changes() {
        struct MixedAccessAdapter {
            anim: bool,
        }
        impl ResourceAdapter for MixedAccessAdapter {
            fn read(&self, id: &ResourceId) -> AdapterRead {
                match id.as_str() {
                    VISUAL_ANIMATION_RESOURCE => AdapterRead::Observed {
                        value: Some(Value::Bool(self.anim)),
                        policy_controlled: false,
                    },
                    "task.performremediation" => AdapterRead::Observed {
                        value: Some(Value::Bool(true)),
                        policy_controlled: false,
                    },
                    other => AdapterRead::Unsupported(other.into()),
                }
            }
            fn apply(&mut self, id: &ResourceId, desired: &Option<Value>) -> Result<(), String> {
                match id.as_str() {
                    VISUAL_ANIMATION_RESOURCE => {
                        self.anim = matches!(desired, Some(Value::Bool(true)));
                        Ok(())
                    }
                    "task.performremediation" => Err(
                        "ACCESS_DENIED: schtasks /Change failed: ERROR: Access is denied.".into(),
                    ),
                    other => Err(other.into()),
                }
            }
            fn verify(&self, id: &ResourceId, desired: &Option<Value>) -> Result<bool, String> {
                match self.read(id) {
                    AdapterRead::Observed { value, .. } => Ok(&value == desired),
                    _ => Ok(false),
                }
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "pcdx-access-denied-iso-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let mut engine = RecoveryEngine::create(&dir, &SecretKey32::from_bytes([7u8; 32])).unwrap();
        let rp = RestorePointVerification {
            verified: true,
            sequence_number: 42,
            previous_max_sequence: 41,
            unique_marker: "m".into(),
            description: "pcdx-test m".into(),
            created_at_utc: "2026-12-06T00:00:00Z".into(),
        };
        let changes = vec![
            Change {
                id: ResourceId::new(VISUAL_ANIMATION_RESOURCE).unwrap(),
                desired: Some(Value::Bool(false)),
                requires: vec![],
            },
            Change {
                id: ResourceId::new("task.performremediation").unwrap(),
                desired: Some(Value::Bool(false)),
                requires: vec![],
            },
        ];
        let mut adapter = MixedAccessAdapter { anim: true };
        let outcome = execute_apply_batch_with_access_denied_isolation(
            &mut engine,
            changes,
            Vec::new(),
            "S-1-5-21-1-2-3-1001",
            "S-1-5-21-1-2-3-1001",
            &rp,
            &mut adapter,
        )
        .expect("mixed batch must succeed for standard item and isolate AccessDenied item");

        assert_eq!(outcome.applied_resources, vec![VISUAL_ANIMATION_RESOURCE]);
        assert!(
            !adapter.anim,
            "unrelated standard tweak must remain applied"
        );
        assert_eq!(outcome.access_denied_items.len(), 1);
        assert_eq!(outcome.access_denied_items[0].id, "task.performremediation");
        assert_eq!(
            outcome.access_denied_items[0].reason_en,
            "Protected by Windows — Access Denied"
        );
        // Journal must have zero stuck Applying transactions and allow clean rollback of visual.animation!
        let last_ok = outcome.tx_ids[0];
        engine
            .rollback_transaction(last_ok, &[], &mut adapter)
            .expect("rollback of committed standard tx must succeed cleanly");
        assert!(adapter.anim, "visual.animation restored cleanly");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn service_dependency_chain_orders_dependents_before_parent_and_attaches_requires() {
        let mut changes = vec![
            Change {
                id: ResourceId::new("svc.bthserv").unwrap(),
                desired: Some(Value::Text(
                    ServiceSnapshot::DISABLED_STOPPED.to_snapshot_string(),
                )),
                requires: vec![],
            },
            Change {
                id: ResourceId::new("svc.btagservice").unwrap(),
                desired: Some(Value::Text(
                    ServiceSnapshot::DISABLED_STOPPED.to_snapshot_string(),
                )),
                requires: vec![],
            },
            Change {
                id: ResourceId::new("svc.dps").unwrap(),
                desired: Some(Value::Text(
                    ServiceSnapshot::DISABLED_STOPPED.to_snapshot_string(),
                )),
                requires: vec![],
            },
            Change {
                id: ResourceId::new("svc.wdiservicehost").unwrap(),
                desired: Some(Value::Text(
                    ServiceSnapshot::DISABLED_STOPPED.to_snapshot_string(),
                )),
                requires: vec![],
            },
        ];
        order_apply_changes(&mut changes);
        let pos = |id: &str| changes.iter().position(|c| c.id.as_str() == id).unwrap();
        assert!(pos("svc.btagservice") < pos("svc.bthserv"));
        assert!(pos("svc.wdiservicehost") < pos("svc.dps"));
    }

    #[test]
    fn power_scheme_precedes_cpu_ac_maximum_with_dependency_edge() {
        let mut changes = vec![
            Change {
                id: ResourceId::new(CPU_AC_MAXIMUM_RESOURCE).unwrap(),
                desired: Some(Value::Integer(99)),
                requires: vec![ResourceId::new(POWER_ACTIVE_SCHEME_RESOURCE).unwrap()],
            },
            Change {
                id: ResourceId::new(POWER_ACTIVE_SCHEME_RESOURCE).unwrap(),
                desired: Some(Value::Text(POWER_PERFORMANCE_GUID.into())),
                requires: vec![],
            },
        ];
        order_apply_changes(&mut changes);
        assert_eq!(changes[0].id.as_str(), POWER_ACTIVE_SCHEME_RESOURCE);
        assert_eq!(changes[1].id.as_str(), CPU_AC_MAXIMUM_RESOURCE);
        assert_eq!(
            changes[1].requires,
            vec![ResourceId::new(POWER_ACTIVE_SCHEME_RESOURCE).unwrap()]
        );
    }

    #[test]
    fn parse_apply_spec_covers_all_25_new_tweaks_and_all_18_safe_to_turn_off_picks() {
        let new_25_specs = [
            "privacy.start-suggestions=0",
            "privacy.lockscreen-tips=0",
            "privacy.explorer-ads=0",
            "privacy.settings-suggestions=0",
            "privacy.welcome-experience=0",
            "privacy.bing-search=0",
            "background.widgets=0",
            "privacy.copilot-button=0",
            "privacy.tailored-experiences=0",
            "privacy.app-launch-tracking=0",
            "privacy.feedback-frequency=0",
            "privacy.consumer-features=0",
            "updates.delivery-optimization=0",
            "background.uwp-apps=0",
            "gaming.gamebar-tips=0",
            "gaming.mouse-acceleration=0",
            "gaming.sticky-keys=0",
            "gaming.filter-keys=0",
            "gaming.fullscreen-optimizations=2",
            "gaming.mmcss-responsiveness=10",
            "gaming.mmcss-priority=6",
            "visual.transparency=0",
            "visual.aero-shake=0",
            "visual.menu-delay=20",
            "visual.snap-assist-flyout=0",
        ];
        assert_eq!(new_25_specs.len(), 25);
        for spec in new_25_specs {
            let expected_id = spec.split_once('=').unwrap().0;
            let parsed = parse_apply_spec(spec)
                .unwrap_or_else(|e| panic!("parse_apply_spec failed for {spec}: {e}"));
            assert!(
                parsed.contains_key(expected_id),
                "parsed map missing key {expected_id}: {parsed:?}"
            );
            assert!(
                pcdx_recovery::real_adapters::is_production_real_tweak(expected_id),
                "{expected_id} must be production-supported"
            );
        }

        // Verify every single curated Safe-to-Turn-Off spec parses cleanly!
        for &(id, target) in pcdx_recovery::real_adapters::SAFE_TO_TURN_OFF_CURATED_SPECS {
            let spec = format!("{id}={target}");
            let parsed = parse_apply_spec(&spec)
                .unwrap_or_else(|e| panic!("Safe-to-Turn-Off spec {spec} failed to parse: {e}"));
            assert!(parsed.contains_key(id), "missing {id} in {parsed:?}");
        }

        // Fault injection: out-of-range / malformed specs must fail closed.
        for invalid in [
            "updates.delivery-optimization=99",
            "gaming.fullscreen-optimizations=7",
            "gaming.mmcss-responsiveness=500",
            "gaming.mmcss-priority=99",
            "visual.menu-delay=99999",
            "visual.menu-delay=abc",
            "privacy.start-suggestions=maybe",
        ] {
            assert!(
                parse_apply_spec(invalid).is_err(),
                "invalid spec must fail closed: {invalid}"
            );
        }
    }

    #[test]
    fn service_dependency_order_reverses_when_re_enabling_services() {
        let mut enable_changes = vec![
            Change {
                id: ResourceId::new("svc.btagservice").unwrap(),
                desired: Some(Value::Text(
                    ServiceSnapshot {
                        start_mode: pcdx_recovery::real_adapters::ServiceStartMode::Manual,
                        delayed_auto: false,
                        runtime: pcdx_recovery::real_adapters::ServiceRuntimeState::Running,
                    }
                    .to_snapshot_string(),
                )),
                requires: vec![],
            },
            Change {
                id: ResourceId::new("svc.bthserv").unwrap(),
                desired: Some(Value::Text(
                    ServiceSnapshot {
                        start_mode: pcdx_recovery::real_adapters::ServiceStartMode::Manual,
                        delayed_auto: false,
                        runtime: pcdx_recovery::real_adapters::ServiceRuntimeState::Running,
                    }
                    .to_snapshot_string(),
                )),
                requires: vec![],
            },
        ];
        order_apply_changes(&mut enable_changes);
        assert_eq!(
            enable_changes[0].id.as_str(),
            "svc.bthserv",
            "when re-enabling, parent dependency svc.bthserv must start BEFORE dependent svc.btagservice"
        );
        assert_eq!(enable_changes[1].id.as_str(), "svc.btagservice");
    }

    #[test]
    fn sensitive_partial_batch_failure_preserves_already_committed_tx_ids() {
        struct PartialSensitiveAdapter {
            anim: bool,
        }
        impl ResourceAdapter for PartialSensitiveAdapter {
            fn read(&self, id: &ResourceId) -> AdapterRead {
                match id.as_str() {
                    VISUAL_ANIMATION_RESOURCE => AdapterRead::Observed {
                        value: Some(Value::Bool(self.anim)),
                        policy_controlled: false,
                    },
                    _ => AdapterRead::Observed {
                        value: Some(Value::Text("present:0".into())),
                        policy_controlled: false,
                    },
                }
            }
            fn apply(&mut self, id: &ResourceId, target: &Option<Value>) -> Result<(), String> {
                match id.as_str() {
                    VISUAL_ANIMATION_RESOURCE => {
                        self.anim = matches!(target, Some(Value::Bool(true)));
                        Ok(())
                    }
                    _ => Err("simulated transient write failure on sensitive tweak".into()),
                }
            }
            fn verify(&self, id: &ResourceId, desired: &Option<Value>) -> Result<bool, String> {
                match self.read(id) {
                    AdapterRead::Observed { value, .. } => Ok(&value == desired),
                    _ => Ok(false),
                }
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "pcdx_partial_sens_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut engine = RecoveryEngine::create(&dir, &SecretKey32::from_bytes([8u8; 32])).unwrap();
        let rp = RestorePointVerification {
            verified: true,
            sequence_number: 99,
            previous_max_sequence: 98,
            unique_marker: "m2".into(),
            description: "pcdx-test m2".into(),
            created_at_utc: "2026-12-12T00:00:00Z".into(),
        };
        let changes = vec![
            Change {
                id: ResourceId::new(VISUAL_ANIMATION_RESOURCE).unwrap(),
                desired: Some(Value::Bool(false)),
                requires: vec![],
            },
            Change {
                id: ResourceId::new(pcdx_recovery::real_adapters::SENSITIVE_SECURITY_TWEAK_IDS[0])
                    .unwrap(),
                desired: Some(Value::Text("present:1".into())),
                requires: vec![],
            },
        ];
        let mut adapter = PartialSensitiveAdapter { anim: true };
        let outcome = execute_apply_batch_with_access_denied_isolation(
            &mut engine,
            changes,
            Vec::new(),
            "S-1-5-21-1-2-3-1001",
            "S-1-5-21-1-2-3-1001",
            &rp,
            &mut adapter,
        )
        .expect("partial sensitive failure must preserve earlier committed standard tx");

        assert_eq!(outcome.applied_resources, vec![VISUAL_ANIMATION_RESOURCE]);
        assert_eq!(outcome.tx_ids.len(), 1);
        assert_eq!(outcome.failed_items.len(), 1);
        assert!(!adapter.anim);
        engine
            .rollback_transaction(outcome.tx_ids[0], &[], &mut adapter)
            .expect("earlier committed tx must still be rollback-able");
        assert!(adapter.anim);
        let _ = std::fs::remove_dir_all(dir);
    }
}
