//! Windows System Restore availability, protection-status detection, enumeration,
//! and fail-closed verified restore point creation.
//!
//! Safety invariants:
//! - NEVER modifies `SystemRestorePointCreationFrequency` or bypasses Windows frequency limits.
//! - NEVER enables System Protection silently without explicit user action.
//! - Always re-enumerates restore points after creation and requires a strictly newer
//!   sequence number matching the unique transaction marker.
//! - Emergency rollback and Undo Last Optimization NEVER require creating a new restore point.

use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BilingualError {
    pub en: String,
    pub ar: String,
}

impl BilingualError {
    pub fn new(en: impl Into<String>, ar: impl Into<String>) -> Self {
        Self {
            en: en.into(),
            ar: ar.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SystemRestoreAvailability {
    Available,
    SystemProtectionDisabled,
    ServiceUnavailable,
    AccessDenied,
    Unsupported,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemProtectionInfo {
    pub availability: SystemRestoreAvailability,
    pub system_drive: String,
    pub protection_enabled: Option<bool>,
    /// Read-only value of `SystemRestorePointCreationFrequency` (minutes) if present.
    /// Windows defaults to 1440 minutes (24 hours) when absent. Never modified.
    pub frequency_limit_minutes: Option<u32>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestorePointRecord {
    pub sequence_number: u32,
    pub description: String,
    pub creation_time: String,
    pub restore_point_type: u32,
    pub event_type: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestorePointVerification {
    pub verified: bool,
    pub sequence_number: u32,
    pub previous_max_sequence: u32,
    pub unique_marker: String,
    pub description: String,
    pub created_at_utc: String,
}

impl RestorePointVerification {
    pub fn is_valid(&self) -> bool {
        self.verified
            && self.sequence_number > self.previous_max_sequence
            && !self.unique_marker.is_empty()
            && self.description.contains(&self.unique_marker)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RestorePointError {
    SystemProtectionDisabled(BilingualError),
    ServiceUnavailable(BilingualError),
    AccessDenied(BilingualError),
    FrequencyThrottled(BilingualError),
    StaleOrReusedSequence {
        previous_max: u32,
        observed_max: u32,
        message: BilingualError,
    },
    MarkerNotFound {
        expected_marker: String,
        message: BilingualError,
    },
    InvalidTransactionTag(BilingualError),
    BackendFailure(BilingualError),
}

impl RestorePointError {
    pub fn bilingual(&self) -> &BilingualError {
        match self {
            Self::SystemProtectionDisabled(m)
            | Self::ServiceUnavailable(m)
            | Self::AccessDenied(m)
            | Self::FrequencyThrottled(m)
            | Self::InvalidTransactionTag(m)
            | Self::BackendFailure(m) => m,
            Self::StaleOrReusedSequence { message, .. } | Self::MarkerNotFound { message, .. } => {
                message
            }
        }
    }
}

impl fmt::Display for RestorePointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = self.bilingual();
        write!(f, "{} / {}", msg.en, msg.ar)
    }
}

impl std::error::Error for RestorePointError {}

pub trait RestorePointBackend {
    fn probe_protection(&self) -> Result<SystemProtectionInfo, RestorePointError>;
    fn list_restore_points(&self) -> Result<Vec<RestorePointRecord>, RestorePointError>;
    /// Create a restore point using official Windows APIs only.
    /// Must respect Windows' restore point frequency limits and NEVER modify registry policy.
    fn create_restore_point(&self, description: &str) -> Result<(), RestorePointError>;
}

/// Build a strictly bounded, ASCII-safe unique restore point marker for a transaction.
pub fn format_restore_point_marker(tx_tag: &str) -> Result<String, RestorePointError> {
    if tx_tag.is_empty()
        || tx_tag.len() > 32
        || !tx_tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    {
        return Err(RestorePointError::InvalidTransactionTag(
            BilingualError::new(
                "Invalid transaction tag for restore point marker.",
                "معرّف المعاملة غير صالح لوسم نقطة الاستعادة.",
            ),
        ));
    }
    Ok(format!("PCDX-V7-{tx_tag}"))
}

/// Fail-closed verified restore point creation:
/// 1. Verifies System Restore availability and System Protection status.
/// 2. Enumerates existing restore points and captures `previous_max_sequence`.
/// 3. Requests creation of a uniquely marked restore point without bypassing frequency limits.
/// 4. Re-enumerates restore points and verifies a strictly newer sequence number matching
///    the exact unique transaction marker.
pub fn create_verified_restore_point(
    backend: &dyn RestorePointBackend,
    tx_tag: &str,
    created_at_utc: &str,
) -> Result<RestorePointVerification, RestorePointError> {
    if created_at_utc.trim().is_empty() || created_at_utc.len() > 64 {
        return Err(RestorePointError::InvalidTransactionTag(
            BilingualError::new(
                "Invalid restore point UTC timestamp.",
                "طابع الوقت UTC لنقطة الاستعادة غير صالح.",
            ),
        ));
    }
    let marker = format_restore_point_marker(tx_tag)?;
    let info = backend.probe_protection()?;
    match info.availability {
        SystemRestoreAvailability::Available if info.protection_enabled == Some(true) => {}
        SystemRestoreAvailability::SystemProtectionDisabled => {
            return Err(RestorePointError::SystemProtectionDisabled(
                BilingualError::new(
                    format!(
                        "System Protection is disabled on {}. Enable System Protection in Windows before applying optimizations.",
                        info.system_drive
                    ),
                    format!(
                        "حماية النظام معطّلة على القرص {}. فعّل حماية النظام في ويندوز قبل تطبيق أي تحسينات.",
                        info.system_drive
                    ),
                ),
            ));
        }
        SystemRestoreAvailability::ServiceUnavailable => {
            return Err(RestorePointError::ServiceUnavailable(BilingualError::new(
                "Windows System Restore service is unavailable; optimization batch blocked fail-closed.",
                "خدمة استعادة النظام في ويندوز غير متوفرة؛ تم حجب دفعة التحسين احترازياً.",
            )));
        }
        SystemRestoreAvailability::AccessDenied => {
            return Err(RestorePointError::AccessDenied(BilingualError::new(
                "Administrator permission is required to inspect or create a Windows System Restore point.",
                "يلزم تفويض المسؤول لفحص أو إنشاء نقطة استعادة في ويندوز.",
            )));
        }
        _ => {
            return Err(RestorePointError::SystemProtectionDisabled(
                BilingualError::new(
                    "System Restore protection status could not be verified; refusing to apply tweaks.",
                    "تعذّر التحقق من تفعيل حماية النظام؛ تم رفض تطبيق التعديلات حفاظاً على السلامة.",
                ),
            ));
        }
    }

    let before = backend.list_restore_points()?;
    let previous_max_sequence = before.iter().map(|r| r.sequence_number).max().unwrap_or(0);

    let description = format!("PC Detective X V7 [{marker}]");
    backend.create_restore_point(&description)?;

    let after = backend.list_restore_points()?;
    let observed_max = after.iter().map(|r| r.sequence_number).max().unwrap_or(0);

    // Fail closed if Windows silently skipped creation (e.g. frequency cap) or reused a sequence.
    if observed_max <= previous_max_sequence {
        return Err(RestorePointError::StaleOrReusedSequence {
            previous_max: previous_max_sequence,
            observed_max,
            message: BilingualError::new(
                format!(
                    "No new restore point was recorded (previous max #{previous_max_sequence}, observed max #{observed_max}). Windows restore point frequency limits may have skipped creation; PC DETECTIVE X does not bypass this restriction."
                ),
                format!(
                    "لم تُسجّل نقطة استعادة جديدة (أعلى رقم سابق #{previous_max_sequence}، والمرصود #{observed_max}). قد يكون حد تكرار نقاط الاستعادة في ويندوز قد منع الإنشاء، ولن يتجاوز التطبيق هذا القيد."
                ),
            ),
        });
    }

    let mut matched = after
        .iter()
        .filter(|r| r.sequence_number > previous_max_sequence)
        .filter(|r| r.description == description);

    let Some(created) = matched.next() else {
        return Err(RestorePointError::MarkerNotFound {
            expected_marker: marker.clone(),
            message: BilingualError::new(
                format!(
                    "New restore point sequence #{observed_max} did not match expected unique marker '{marker}'; rejecting unverified checkpoint."
                ),
                format!(
                    "نقطة الاستعادة الجديدة رقم #{observed_max} لا تطابق المعرّف الفريد المتوقع «{marker}»؛ تم رفض نقطة الاستعادة غير المؤكدة."
                ),
            ),
        });
    };

    if matched.next().is_some() {
        return Err(RestorePointError::BackendFailure(BilingualError::new(
            "More than one new restore point matches this request. Verification is ambiguous.",
            "تطابقت عدة نقاط استعادة جديدة مع الطلب. تعذّر تحديد النقطة التي أنشأها التطبيق.",
        )));
    }
    Ok(RestorePointVerification {
        verified: true,
        sequence_number: created.sequence_number,
        previous_max_sequence,
        unique_marker: marker,
        description: created.description.clone(),
        created_at_utc: created_at_utc.to_string(),
    })
}

/// Real Windows System Restore backend.
/// - `probe_protection()` and `list_restore_points()` are strictly read-only.
/// - `create_restore_point()` requires explicit construction with `allow_live_creation: true`
///   (never enabled on the development host during Phase 3) and NEVER bypasses frequency limits.
pub struct WindowsRestorePointBackend {
    allow_live_creation: bool,
}

impl WindowsRestorePointBackend {
    pub fn read_only() -> Self {
        Self {
            allow_live_creation: false,
        }
    }

    /// Called by the confirmed, elevated interactive recovery command.
    pub fn for_confirmed_restore_point() -> Self {
        Self {
            allow_live_creation: true,
        }
    }

    /// Explicitly opt in to live Windows `Checkpoint-Computer` execution (disposable VM only).
    pub fn with_explicit_vm_live_creation() -> Self {
        Self {
            allow_live_creation: true,
        }
    }

    /// Narrowly scoped opt-in for the explicitly approved low-risk host canary (`visual.animation` only).
    /// Still NEVER modifies `SystemRestorePointCreationFrequency` and still enforces unique marker verification.
    pub fn with_explicit_host_canary_creation(
        approval_phrase: &str,
        env_token: &str,
    ) -> Result<Self, RestorePointError> {
        if approval_phrase != crate::keystore::HOST_CANARY_APPROVAL_PHRASE
            || env_token != crate::keystore::HOST_CANARY_ENV_VALUE
        {
            return Err(RestorePointError::AccessDenied(BilingualError::new(
                "BLOCKED: Host canary restore-point creation requires explicit approval phrase and environment token.",
                "ممنوع: يتطلب إنشاء نقطة استعادة لاختبار المضيف المحدود عبارة الموافقة ورمز التفويض الصريحين.",
            )));
        }
        Ok(Self {
            allow_live_creation: true,
        })
    }

    fn powershell_path() -> Result<std::path::PathBuf, RestorePointError> {
        let root = std::env::var_os("SystemRoot").ok_or_else(|| {
            RestorePointError::ServiceUnavailable(BilingualError::new(
                "Windows SystemRoot environment variable is missing.",
                "متغير البيئة SystemRoot غير متوفر في النظام.",
            ))
        })?;
        Ok(
            std::path::PathBuf::from(root)
                .join("System32\\WindowsPowerShell\\v1.0\\powershell.exe"),
        )
    }
}

impl RestorePointBackend for WindowsRestorePointBackend {
    fn probe_protection(&self) -> Result<SystemProtectionInfo, RestorePointError> {
        let ps = Self::powershell_path()?;
        // Authoritative Windows 10/11 System Protection probe:
        // - NEVER infers System Protection is disabled solely from legacy `RPSessionInterval=0`.
        // - Checks Group Policy `DisableSR`, local `DisableSR`, `VSS` + `swprv` services,
        //   and authoritative `HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SPP\Clients`
        //   matched against the real `Win32_Volume` GUID for the system drive.
        // - Returns `AccessDenied` honestly when a non-admin caller cannot read `SPP\Clients`.
        let script = r#"
$ErrorActionPreference = 'Stop'
$env:PSModulePath = Join-Path $PSHOME 'Modules'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$sysDrive = if ($env:SystemDrive) { $env:SystemDrive } else { 'C:' }
$reg = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore' -ErrorAction SilentlyContinue
$pol = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore' -ErrorAction SilentlyContinue
$cfg = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore\cfg' -ErrorAction SilentlyContinue
$disableSr = if ($reg -and $null -ne $reg.DisableSR) { [int]$reg.DisableSR } else { 0 }
$polDisableSr = if ($pol -and $null -ne $pol.DisableSR) { [int]$pol.DisableSR } else { 0 }
$rps = if ($reg -and $null -ne $reg.RPSessionInterval) { [int]$reg.RPSessionInterval } else { 0 }
$lastIdx = if ($reg -and $null -ne $reg.LastIndex) { [int]$reg.LastIndex } else { 0 }
$diskPct = if ($cfg -and $null -ne $cfg.DiskPercent) { [int]$cfg.DiskPercent } else { $null }
$freq = if ($reg -and $null -ne $reg.SystemRestorePointCreationFrequency) { [int]$reg.SystemRestorePointCreationFrequency } else { $null }
$vss = Get-Service VSS -ErrorAction SilentlyContinue
$swprv = Get-Service swprv -ErrorAction SilentlyContinue
$vssCim = Get-CimInstance Win32_Service -Filter "Name='VSS'" -ErrorAction SilentlyContinue
$swprvCim = Get-CimInstance Win32_Service -Filter "Name='swprv'" -ErrorAction SilentlyContinue
$vssDisabled = ($null -ne $vssCim -and $vssCim.StartMode -eq 'Disabled') -or ($null -ne $swprvCim -and $swprvCim.StartMode -eq 'Disabled')
$vol = Get-CimInstance Win32_Volume -Filter "DriveLetter='$sysDrive'" -ErrorAction SilentlyContinue
$volGuid = if ($vol) { [string]$vol.DeviceID } else { '' }

$sppState = 'UNKNOWN'
$protEnabled = $null
try {
    $sppKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion\SPP\Clients')
    if ($null -eq $sppKey) {
        $sppState = 'KEY_ABSENT'
        $protEnabled = $false
    } else {
        try {
            $vals = @()
            foreach ($vn in $sppKey.GetValueNames()) {
                $v = $sppKey.GetValue($vn)
                if ($v -is [System.Array]) { $vals += $v } elseif ($null -ne $v) { $vals += "$v" }
            }
            $driveEsc = [Uri]::EscapeDataString($sysDrive)
            $matched = $false
            foreach ($entry in $vals) {
                $s = "$entry"
                if (($volGuid -and $s.IndexOf($volGuid, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) -or
                    ($s.IndexOf($driveEsc, [System.StringComparison]::OrdinalIgnoreCase) -ge 0)) {
                    $matched = $true
                    break
                }
            }
            $protEnabled = $matched
            $sppState = if ($matched) { 'PROTECTED_IN_SPP_CLIENTS' } else { 'NOT_LISTED_IN_SPP_CLIENTS' }
        } finally {
            $sppKey.Close()
        }
    }
} catch [System.Security.SecurityException] {
    $sppState = 'ACCESS_DENIED_ADMIN_REQUIRED'
    $protEnabled = $null
} catch [System.UnauthorizedAccessException] {
    $sppState = 'ACCESS_DENIED_ADMIN_REQUIRED'
    $protEnabled = $null
} catch {
    $sppState = "PROBE_ERROR:$($_.Exception.Message)"
    $protEnabled = $null
}

$avail = if ($null -eq $vss -or $null -eq $swprv -or $vssDisabled) {
    'ServiceUnavailable'
} elseif ($polDisableSr -ne 0 -or $disableSr -ne 0) {
    $protEnabled = $false
    'SystemProtectionDisabled'
} elseif ($sppState -eq 'ACCESS_DENIED_ADMIN_REQUIRED') {
    'AccessDenied'
} elseif ($protEnabled -eq $true) {
    'Available'
} elseif ($protEnabled -eq $false) {
    'SystemProtectionDisabled'
} else {
    'Unknown'
}

[ordered]@{
    availability = $avail
    system_drive = $sysDrive
    protection_enabled = $protEnabled
    frequency_limit_minutes = $freq
    detail = "SPP=$sppState; PolicyDisableSR=$polDisableSr; DisableSR=$disableSr; DiskPercent=$diskPct; LastIndex=$lastIdx; LegacyRPSessionInterval=$rps; VSS=$($vssCim.StartMode)/$($vssCim.State); swprv=$($swprvCim.StartMode)/$($swprvCim.State)"
} | ConvertTo-Json -Compress
"#;
        let out = std::process::Command::new(ps)
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                script,
            ])
            .output()
            .map_err(|e| {
                RestorePointError::BackendFailure(BilingualError::new(
                    format!("Failed to probe System Restore status: {e}"),
                    format!("تعذّر فحص حالة استعادة النظام: {e}"),
                ))
            })?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(RestorePointError::BackendFailure(BilingualError::new(
                format!("System Restore probe failed: {err}"),
                format!("فشل فحص حماية النظام: {err}"),
            )));
        }
        serde_json::from_slice(&out.stdout).map_err(|e| {
            RestorePointError::BackendFailure(BilingualError::new(
                format!("Invalid System Restore probe output: {e}"),
                format!("مخرجات فحص حماية النظام غير صالحة: {e}"),
            ))
        })
    }

    fn list_restore_points(&self) -> Result<Vec<RestorePointRecord>, RestorePointError> {
        let ps = Self::powershell_path()?;
        let script = r#"
$ErrorActionPreference = 'Stop'
$env:PSModulePath = Join-Path $PSHOME 'Modules'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
try {
    $pts = @(Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop | ForEach-Object {
        [ordered]@{
            sequence_number = [uint32]$_.SequenceNumber
            description = [string]$_.Description
            creation_time = [string]$_.CreationTime
            restore_point_type = [uint32]$_.RestorePointType
            event_type = [uint32]$_.EventType
        }
    })
    ConvertTo-Json -InputObject $pts -Compress
} catch {
    if ($_.Exception.Message -match '(?i)Access (is )?denied|0x80041003|PermissionDenied') {
        [Console]::Error.WriteLine('ACCESS_DENIED')
        exit 5
    }
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
"#;
        let out = std::process::Command::new(ps)
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                script,
            ])
            .output()
            .map_err(|e| {
                RestorePointError::BackendFailure(BilingualError::new(
                    format!("Failed to enumerate restore points: {e}"),
                    format!("تعذّر تعداد نقاط الاستعادة: {e}"),
                ))
            })?;
        if out.status.code() == Some(5) {
            return Err(RestorePointError::AccessDenied(BilingualError::new(
                "Administrator privileges are required to enumerate Windows System Restore points.",
                "تتطلب قراءة قائمة نقاط الاستعادة في ويندوز صلاحيات المسؤول.",
            )));
        }
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(RestorePointError::BackendFailure(BilingualError::new(
                format!("Restore point enumeration failed: {err}"),
                format!("فشل تعداد نقاط الاستعادة: {err}"),
            )));
        }
        let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if raw.is_empty() || raw == "null" {
            return Ok(vec![]);
        }
        serde_json::from_str(&raw).map_err(|e| {
            RestorePointError::BackendFailure(BilingualError::new(
                format!("Invalid restore point enumeration output: {e}"),
                format!("صيغة قائمة نقاط الاستعادة غير صالحة: {e}"),
            ))
        })
    }

    fn create_restore_point(&self, description: &str) -> Result<(), RestorePointError> {
        if !self.allow_live_creation {
            return Err(RestorePointError::AccessDenied(BilingualError::new(
                "Live Windows restore point creation is disabled in read-only/host mode.",
                "إنشاء نقطة استعادة حقيقية معطّل في وضع القراءة فقط لحماية الجهاز المضيف.",
            )));
        }
        // Strictly reject shell metacharacters before passing description to Windows API.
        if description.is_empty()
            || description.len() > 128
            || !description
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b" -_[]".contains(&b))
        {
            return Err(RestorePointError::InvalidTransactionTag(
                BilingualError::new(
                    "Restore point description contains disallowed characters.",
                    "وصف نقطة الاستعادة يحتوي على رموز غير مسموح بها.",
                ),
            ));
        }
        let ps = Self::powershell_path()?;
        let script = format!(
            "$ErrorActionPreference='Stop'; $env:PSModulePath = Join-Path $PSHOME 'Modules'; \
             try {{ Checkpoint-Computer -Description '{description}' -RestorePointType 'MODIFY_SETTINGS' -WarningVariable w -ErrorAction Stop; \
             if ($w -and (($w -join ' ') -match '(?i)frequency|24 hours|1440|skipped')) {{ exit 1440 }} }} \
             catch {{ if ($_.Exception.Message -match '(?i)Access (is )?denied|Administrator') {{ exit 5 }} \
             if ($_.Exception.Message -match '(?i)frequency|24 hours|1440') {{ exit 1440 }} \
             Write-Error $_.Exception.Message; exit 1 }}"
        );
        let out = std::process::Command::new(ps)
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &script,
            ])
            .output()
            .map_err(|e| {
                RestorePointError::BackendFailure(BilingualError::new(
                    format!("Failed to invoke Windows System Restore: {e}"),
                    format!("تعذّر استدعاء استعادة النظام في ويندوز: {e}"),
                ))
            })?;
        match out.status.code() {
            Some(0) => Ok(()),
            Some(5) => Err(RestorePointError::AccessDenied(BilingualError::new(
                "Administrator privileges are required to create a Windows System Restore point.",
                "يتطلب إنشاء نقطة استعادة في ويندوز صلاحيات المسؤول.",
            ))),
            Some(1440) => Err(RestorePointError::FrequencyThrottled(BilingualError::new(
                "Windows System Restore frequency limit skipped creation. Wait for the Windows cooldown window; PC DETECTIVE X will never bypass this restriction.",
                "منع حد تكرار نقاط الاستعادة في ويندوز إنشاء نقطة جديدة. انتظر انتهاء المهلة الرسمية؛ ولن يتجاوز التطبيق هذا القيد.",
            ))),
            _ => {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                Err(RestorePointError::BackendFailure(BilingualError::new(
                    format!("Restore point creation failed: {err}"),
                    format!("فشل إنشاء نقطة الاستعادة: {err}"),
                )))
            }
        }
    }
}
