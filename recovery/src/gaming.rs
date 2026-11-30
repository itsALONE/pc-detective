use serde::{Deserialize, Serialize};
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GamingBlockerEntry {
    pub kind: String,
    pub raw: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GamingSafetyGateReport {
    pub clear: bool,
    pub timestamp_utc: String,
    pub detection_source: String,
    pub caller_is_elevated: bool,
    pub blockers: Vec<GamingBlockerEntry>,
    pub error: Option<String>,
}

/// Parses JSON emitted by `check_gaming_safety_gate()` into a structured, fail-closed report.
pub fn parse_gaming_safety_gate_json(raw: &str) -> Result<GamingSafetyGateReport, String> {
    #[derive(Deserialize)]
    struct RawGate {
        timestamp_utc: String,
        caller_is_elevated: bool,
        hits: Vec<String>,
    }
    let parsed: RawGate = serde_json::from_str(raw.trim())
        .map_err(|e| format!("Invalid gaming safety gate JSON: {e}"))?;
    if parsed.timestamp_utc.trim().is_empty()
        || parsed
            .hits
            .iter()
            .any(|h| !(h.starts_with("Process:") || h.starts_with("Driver:")))
    {
        return Err("Incomplete gaming gate evidence".into());
    }
    let blockers: Vec<GamingBlockerEntry> = parsed
        .hits
        .into_iter()
        .filter(|h| !h.trim().is_empty())
        .map(|h| {
            let kind = h
                .split_once(':')
                .map(|(k, _)| k.to_string())
                .unwrap_or_else(|| "Unknown".to_string());
            GamingBlockerEntry { kind, raw: h }
        })
        .collect();
    Ok(GamingSafetyGateReport {
        clear: blockers.is_empty(),
        timestamp_utc: parsed.timestamp_utc,
        detection_source: "scripts/game_safety.ps1::Find-ActiveGamesOrAntiCheat".to_string(),
        caller_is_elevated: parsed.caller_is_elevated,
        blockers,
        error: None,
    })
}

/// Resolve Windows PowerShell from the operating system, independently of caller environment.
pub fn system_powershell() -> Result<std::path::PathBuf, String> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        #[link(name = "kernel32")]
        extern "system" {
            fn GetSystemDirectoryW(path: *mut u16, size: u32) -> u32;
        }
        let mut path = vec![0u16; 32768];
        let n = unsafe { GetSystemDirectoryW(path.as_mut_ptr(), path.len() as u32) } as usize;
        if n == 0 || n >= path.len() {
            return Err("Windows system directory unavailable".into());
        }
        Ok(
            std::path::PathBuf::from(std::ffi::OsString::from_wide(&path[..n]))
                .join("WindowsPowerShell/v1.0/powershell.exe"),
        )
    }
    #[cfg(not(windows))]
    {
        Err("Windows required".into())
    }
}

/// Construct an ordinary noninteractive child. UAC and interactive launches use separate paths.
pub fn background_powershell() -> Result<Command, String> {
    let command = Command::new(system_powershell()?);
    #[cfg(windows)]
    let command = {
        let mut command = command;
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
        command
    };
    Ok(command)
}

/// Authoritative, elevation-safe, read-only Gaming & Anti-Cheat Safety Gate check.
///
/// Uses the EXACT same bundled `scripts/game_safety.ps1::Find-ActiveGamesOrAntiCheat` source
/// as the host launcher, WITHOUT invoking `inspect.ps1`'s standard-user-only catalog guard.
/// Always fails closed on probe error and reports exact blocking processes/drivers with timestamp.
pub fn check_gaming_safety_gate() -> Result<GamingSafetyGateReport, String> {
    let script = concat!(
        "$env:PSModulePath = [IO.Path]::Combine($PSHOME,'Modules')\n$ErrorActionPreference='Stop'\n",
        include_str!("../../scripts/game_safety.ps1"),
        "\n",
        "$ErrorActionPreference = 'Stop'\n",
        "$hits = @(Find-ActiveGamesOrAntiCheat | ForEach-Object { \"$_\" })\n",
        "$out = [ordered]@{\n",
        "    timestamp_utc = (Get-Date).ToUniversalTime().ToString('o')\n",
        "    caller_is_elevated = [bool](Test-IsElevated)\n",
        "    hits = $hits\n",
        "}\n",
        "$out | ConvertTo-Json -Compress -Depth 4\n"
    );
    let out = background_powershell()?
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
        ])
        .output()
        .map_err(|e| format!("Failed to invoke gaming safety gate check: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!(
            "Gaming safety gate probe failed (exit={:?}): {stderr}",
            out.status.code()
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_gaming_safety_gate_json(&stdout)
}
/// Formats active game/anti-cheat blockers cleanly for bilingual UI/CLI messages
/// without leaking raw Rust `Debug` representation.
pub fn format_blockers_bilingual(gate: &GamingSafetyGateReport) -> String {
    if let Some(ref err) = gate.error {
        return format!(
            "Gaming safety gate check failed ({err}) / فشل فحص بوابة أمان الألعاب ({err})"
        );
    }
    let items: Vec<&str> = gate.blockers.iter().map(|b| b.raw.as_str()).collect();
    let list = if items.is_empty() {
        "active game or anti-cheat".to_string()
    } else {
        items.join(", ")
    };
    format!(
        "Active game or anti-cheat detected ({list}) / تم رصد لعبة أو نظام مكافحة غش نشط ({list})"
    )
}

pub fn require_clear() -> Result<(), String> {
    let gate = check_gaming_safety_gate()?;
    if gate.clear {
        Ok(())
    } else {
        Err(format_blockers_bilingual(&gate))
    }
}
