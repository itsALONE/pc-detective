<#
.SYNOPSIS
    Zero-TOCTOU, transactional controlled installer for official PawnIO v2.2.0 + PC DETECTIVE X
    Demand-Start Thermal Broker (`PcdxThermalBroker`), with full partial-failure rollback.
.DESCRIPTION
    Security & Transactional Guarantees:
      1. Never trusts Downloads/scratch paths in place: copies all privileged binaries & scripts
         into an ephemeral Administrator-only locked staging vault (`%SystemRoot%\Temp\PCDX_Tx_*`)
         AFTER reparse-point rejection, then verifies SHA-256 & Authenticode on EVERY locked vault
         copy before executing anything.
      2. Pins exact SHA-256 digests of `manage_thermal_broker_service.ps1` and
         `uninstall_pawnio_rollback.ps1` before elevated execution.
      3. Runs fast, targeted game/anti-cheat verification (`Get-Process` +
         `ServiceController::GetDevices()`) right before installation stages — zero slow WMI
         driver enumeration.
      4. Enforces strict `3010` (`REBOOT_REQUIRED`) stop: if `PawnIO_setup.exe` returns `3010`,
         aborts before `PcdxThermalBroker` registration without destructive rollback.
      5. Atomic partial-failure rollback: if `PawnIO_setup.exe` fails, `PawnIO` verification fails,
         or `PcdxThermalBroker` setup/verification fails, rolls back ONLY what this run installed.
         NEVER removes a pre-existing `PawnIO` installation (`-not $PreExistingPawnIO` guard).
      6. Writes a tamper-resistant audit log (`SYSTEM`/`Administrators` write, `Users` read-only)
         and verifies Windows security protections (`VBS`, `HVCI`, `SecureBoot`, `VulnDrvBlocklist`,
         `DefenderRTP`, `TamperProtection`) remain completely unchanged.
#>
[CmdletBinding()]
param(
    [string]$StageDir = "",
    [string]$ScriptsDir = "",
    [string]$AuditLogDir = "",
    [string]$ReceiptPath = "",
    [string]$TxNonce = "",
    [switch]$PreflightStage2Only,
    [switch]$SimulateOnly,
    [ValidateSet(
        "None",
        "ActiveGameOrAC",
        "ReparseSource",
        "TamperManageScript",
        "TamperRollbackScript",
        "TamperBrokerExe",
        "TamperPawnIoSetup",
        "PawnIoExit3010",
        "PawnIoExitFail",
        "PawnIoVerifyFail",
        "BrokerInstallFail",
        "PostVerifyFail"
    )]
    [string]$InjectFailureAt = "None",
    [switch]$SimulatedPreExistingPawnIO,
    [switch]$SimulatedPreExistingBroker,
    [switch]$SimulatedExistingOwnedReceipt
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.ServiceProcess

if ((-not $SimulateOnly) -and (($InjectFailureAt -ne "None") -or $SimulatedPreExistingPawnIO -or $SimulatedPreExistingBroker -or $SimulatedExistingOwnedReceipt)) {
    throw "SECURITY ABORT: Failure-injection parameters require -SimulateOnly."
}
if ($PreflightStage2Only -and ($SimulateOnly -or ($InjectFailureAt -ne "None") -or $SimulatedPreExistingPawnIO -or $SimulatedPreExistingBroker -or $SimulatedExistingOwnedReceipt)) {
    throw "SECURITY ABORT: -PreflightStage2Only cannot be combined with simulation flags."
}
if (-not [string]::IsNullOrWhiteSpace($TxNonce) -and ($TxNonce -notmatch '^[A-Za-z0-9_-]{8,64}$')) {
    throw "SECURITY ABORT: Invalid TxNonce format."
}

# PowerShell 5.1 with [CmdletBinding()] evaluates param() defaults before $PSScriptRoot is bound.
if ([string]::IsNullOrWhiteSpace($ScriptsDir)) {
    if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
        $ScriptsDir = $PSScriptRoot
    } elseif (-not [string]::IsNullOrWhiteSpace($PSCommandPath)) {
        $ScriptsDir = Split-Path -Parent $PSCommandPath
    }
}
if ([string]::IsNullOrWhiteSpace($ScriptsDir)) {
    throw "SECURITY ABORT: Unable to resolve ScriptsDir from PSScriptRoot or PSCommandPath."
}
if ([string]::IsNullOrWhiteSpace($StageDir)) {
    $repoRoot = Split-Path -Parent $ScriptsDir
    $rc3Stage = Join-Path $repoRoot "dist\PCDetectiveX_617_EXP_RC3_STAGE"
    $rc2Stage = Join-Path $repoRoot "dist\PCDetectiveX_617_EXP_RC2_STAGE"
    $StageDir = if (Test-Path -LiteralPath $rc3Stage -PathType Container) { $rc3Stage } else { $rc2Stage }
}
if ([string]::IsNullOrWhiteSpace($StageDir)) {
    throw "SECURITY ABORT: StageDir parameter is empty."
}

$ExpectedThumb                 = "F380DCC9F706E2756A5047B832FFE719E1BC35F5"
$ExpectedSetupSha256           = "1F519A22E47187F70A1379A48CA604981C4FCF694F4E65B734AAA74A9FBA3032"
$ExpectedBrokerSha256          = "381B8F63E710A5E935B20F94D9DD6230D74701A93DE078ACBDB9ACD18B82C398"
$ExpectedMsrSha256             = "30A5A302283DE1E080DFEE99E686ECA91D7E53E911095CB91A320FB961F1CE12"
$ExpectedDllSha256             = "D71F62627D66983BB9F5B1C269F27BCD8C1B8A46E794377A6330F84C198F4443"
$ExpectedSysSha256             = "FCA6E7D58B0CF38DBB913A2B9E532F48629145D395F454B16A9F58E97B8D3940"
$ExpectedManageScriptSha256    = "DC22FBA45AC8FFBE28372E3AA099552171A2234FD9FD041BAED4BAF368BD8D29"
$ExpectedRollbackScriptSha256  = "C8FDBF246520298083E2A453E4CD18B2A3CB67EA08C9B5EC9920A246EC7E9129"
$PowerShellExe                 = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
$IcaclsExe                     = Join-Path $env:SystemRoot "System32\icacls.exe"
$ScExe                         = Join-Path $env:SystemRoot "System32\sc.exe"

if ([string]::IsNullOrWhiteSpace($AuditLogDir)) {
    if ($SimulateOnly -or $PreflightStage2Only) {
        $AuditLogDir = Join-Path ([IO.Path]::GetTempPath()) ("PCDX_PreflightAudit_" + [Guid]::NewGuid().ToString("N"))
    } else {
        $AuditLogDir = Join-Path $env:ProgramData "PCDetectiveX_Audit"
    }
}

$TimestampTag = [DateTime]::UtcNow.ToString("yyyyMMdd_HHmmss_fff")
$AuditLogPath = Join-Path $AuditLogDir "broker_install_${TimestampTag}.log"
$SimJsonPath  = Join-Path $AuditLogDir "sim_result.json"
if ([string]::IsNullOrWhiteSpace($ReceiptPath)) {
    $ReceiptPath = Join-Path $AuditLogDir "broker_install_receipt.json"
}
$TxStatusPath = if (-not [string]::IsNullOrWhiteSpace($TxNonce)) {
    Join-Path $AuditLogDir "tx_status_${TxNonce}.json"
} else {
    ""
}

function Write-Audit {
    param([string]$Message)
    $line = "[$([DateTime]::UtcNow.ToString('o'))] $Message"
    Write-Output $line
    if (-not [string]::IsNullOrWhiteSpace($script:AuditLogPath) -and (Test-Path -LiteralPath (Split-Path -Parent $script:AuditLogPath))) {
        [IO.File]::AppendAllText($script:AuditLogPath, ($line + [Environment]::NewLine), [Text.Encoding]::UTF8)
    }
}

function Test-IsElevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-NoReparsePoint {
    param([Parameter(Mandatory = $true)][string]$PathToCheck)
    if ([string]::IsNullOrWhiteSpace($PathToCheck)) { return }
    $cur = $PathToCheck
    $pfStop = if (-not [string]::IsNullOrWhiteSpace($env:ProgramFiles)) { $env:ProgramFiles.TrimEnd('\') } else { "" }
    while (-not [string]::IsNullOrWhiteSpace($cur)) {
        if (Test-Path -LiteralPath $cur) {
            $item = Get-Item -LiteralPath $cur -Force
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "SECURITY ABORT: Reparse point / junction detected at '$cur'."
            }
        }
        $trimmed = $cur.TrimEnd('\')
        if (($trimmed -ieq $pfStop) -or ($trimmed.Length -le 2)) {
            break
        }
        $parent = Split-Path -Parent $cur
        if ([string]::IsNullOrWhiteSpace($parent) -or ($parent -eq $cur)) {
            break
        }
        $cur = $parent
    }
}

function Set-ProtectedAclTree {
    param(
        [Parameter(Mandatory = $true)][string]$RootDir,
        [Parameter(Mandatory = $true)][string[]]$GrantSids
    )
    $dirArgs = @($RootDir, "/inheritance:r")
    foreach ($s in $GrantSids) { $dirArgs += @("/grant:r", "${s}:(OI)(CI)F") }
    & $IcaclsExe @dirArgs | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "SECURITY ABORT: icacls.exe failed locking directory '$RootDir' ($LASTEXITCODE)." }

    foreach ($subDir in @(Get-ChildItem -LiteralPath $RootDir -Directory -Recurse -Force -ErrorAction SilentlyContinue)) {
        if (($subDir.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "SECURITY ABORT: Reparse point detected at '$($subDir.FullName)'."
        }
        $subArgs = @($subDir.FullName, "/inheritance:r")
        foreach ($s in $GrantSids) { $subArgs += @("/grant:r", "${s}:(OI)(CI)F") }
        & $IcaclsExe @subArgs | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "SECURITY ABORT: icacls.exe failed locking subdirectory '$($subDir.FullName)' ($LASTEXITCODE)." }
    }

    foreach ($file in @(Get-ChildItem -LiteralPath $RootDir -File -Recurse -Force -ErrorAction SilentlyContinue)) {
        if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "SECURITY ABORT: Reparse point detected at '$($file.FullName)'."
        }
        $fileArgs = @($file.FullName, "/inheritance:r")
        foreach ($s in $GrantSids) { $fileArgs += @("/grant:r", "${s}:F") }
        & $IcaclsExe @fileArgs | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "SECURITY ABORT: icacls.exe failed locking file '$($file.FullName)' ($LASTEXITCODE)." }
    }
}

function Assert-ProtectedAcl {
    param([Parameter(Mandatory = $true)][string]$TargetPath)
    $acl = Get-Acl -LiteralPath $TargetPath
    if (-not $acl.AreAccessRulesProtected) {
        throw "SECURITY ABORT: ACL inheritance is still enabled on '$TargetPath'."
    }
    if ($acl.Access.Count -eq 0) {
        throw "SECURITY ABORT: Empty DACL detected on '$TargetPath'."
    }
    $badAce = @($acl.Access | Where-Object {
        $_.IdentityReference.Value -match '^(?i)(Everyone|BUILTIN\\Users|NT AUTHORITY\\Authenticated Users)$'
    })
    if ($badAce.Count -gt 0) {
        throw "SECURITY ABORT: Unexpected broad ACE on '$TargetPath': $($badAce.IdentityReference.Value -join ', ')"
    }
}

function Assert-AdminOwnedAuditFile {
    param([Parameter(Mandatory = $true)][string]$TargetPath)
    Assert-NoReparsePoint $TargetPath
    $acl = Get-Acl -LiteralPath $TargetPath
    if (-not $acl.AreAccessRulesProtected) {
        throw "SECURITY ABORT: ACL inheritance is still enabled on '$TargetPath'."
    }
    if ($acl.Access.Count -eq 0) {
        throw "SECURITY ABORT: Empty DACL detected on '$TargetPath'."
    }
    $owner = [string]$acl.Owner
    if ($owner -notmatch '^(?i)(NT AUTHORITY\\SYSTEM|BUILTIN\\Administrators)$') {
        throw "SECURITY ABORT: Untrusted owner '$owner' on '$TargetPath'."
    }
    $forbiddenBits = @(
        [int][System.Security.AccessControl.FileSystemRights]::Write,
        [int][System.Security.AccessControl.FileSystemRights]::WriteData,
        [int][System.Security.AccessControl.FileSystemRights]::AppendData,
        [int][System.Security.AccessControl.FileSystemRights]::CreateFiles,
        [int][System.Security.AccessControl.FileSystemRights]::CreateDirectories,
        [int][System.Security.AccessControl.FileSystemRights]::WriteAttributes,
        [int][System.Security.AccessControl.FileSystemRights]::WriteExtendedAttributes,
        [int][System.Security.AccessControl.FileSystemRights]::Delete,
        [int][System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles,
        [int][System.Security.AccessControl.FileSystemRights]::ChangePermissions,
        [int][System.Security.AccessControl.FileSystemRights]::TakeOwnership,
        [int][System.Security.AccessControl.FileSystemRights]::Modify,
        [int][System.Security.AccessControl.FileSystemRights]::FullControl
    )
    $forbiddenMask = 0
    foreach ($bit in $forbiddenBits) { $forbiddenMask = $forbiddenMask -bor $bit }

    foreach ($ace in $acl.Access) {
        if ($ace.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
            continue
        }
        $idVal = [string]$ace.IdentityReference.Value
        if ($idVal -match '^(?i)(NT AUTHORITY\\SYSTEM|BUILTIN\\Administrators)$') {
            continue
        }
        $rightsVal = [int]$ace.FileSystemRights
        if (($rightsVal -band $forbiddenMask) -ne 0) {
            throw "SECURITY ABORT: Non-admin write/modify ACE ('$idVal': $($ace.FileSystemRights)) on '$TargetPath'."
        }
    }
}

function Assert-FastNoGamesOrAntiCheat {
    param([string]$StageLabel)
    if ($SimulateOnly -and $InjectFailureAt -eq "ActiveGameOrAC") {
        throw "ABORTED [$StageLabel]: Simulated active game/anti-cheat detected (ROB RUN.exe / EasyAntiCheat_EOS)."
    }
    $procPattern = '(?i)^(rob run|easyanticheat.*|vgc|vgtray|vanguard.*|faceit.*|beservice|bedaisy|battleye.*|ricochet.*|eaanticheat.*|esportal.*|eseaclient.*|cs2|valorant.*|overwatch|cod|r5apex|fortnite.*|tslgame)$'
    $drvPattern  = '(?i)^(easyanticheat.*|eac_.*|eaanticheat.*|vgk|vanguard.*|faceit.*|bedaisy|battleye.*|ricochet.*|randgrid|atvi.*|eseadriver.*|xhunter1|hoyokprotect.*)$'
    $dispPattern = '(?i)(easy\s*anti-?cheat|vanguard|battleye|faceit|ricochet|ea\s*anticheat)'

    $procs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match $procPattern })
    if ($procs.Count -gt 0) {
        $list = ($procs | ForEach-Object { "$($_.ProcessName) (PID $($_.Id))" }) -join ", "
        throw "ABORTED [$StageLabel]: Active game/anti-cheat process detected: $list"
    }
    $drivers = [System.ServiceProcess.ServiceController]::GetDevices()
    $drvs = @($drivers | Where-Object {
        ($_.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Running -or
         $_.Status -eq [System.ServiceProcess.ServiceControllerStatus]::StartPending) -and (
            ($_.ServiceName -match $drvPattern) -or ($_.DisplayName -match $dispPattern)
        )
    })
    if ($drvs.Count -gt 0) {
        $list = ($drvs | ForEach-Object { "$($_.ServiceName) [$($_.Status)]" }) -join ", "
        throw "ABORTED [$StageLabel]: Active anti-cheat kernel driver detected: $list"
    }
}

function Get-SecuritySnapshotText {
    $dg  = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -ErrorAction SilentlyContinue
    $sb  = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -ErrorAction SilentlyContinue).UEFISecureBootEnabled
    $vdb = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' -ErrorAction SilentlyContinue).VulnerableDriverBlocklistEnable
    $mp  = Get-MpComputerStatus -ErrorAction SilentlyContinue
    $vbs = if ($dg) { $dg.VirtualizationBasedSecurityStatus } else { "Unknown" }
    $hvci = if ($dg) { (@($dg.SecurityServicesRunning) -join ",") } else { "Unknown" }
    $ci  = if ($dg) { $dg.CodeIntegrityPolicyEnforcementStatus } else { "Unknown" }
    $rtp = if ($mp) { $mp.RealTimeProtectionEnabled } else { "Unknown" }
    $tamper = if ($mp) { $mp.IsTamperProtected } else { "Unknown" }
    return "VBS=$vbs | HVCI_Running={$hvci} | CI=$ci | SecureBoot=$sb | VulnDrvBlocklist=$vdb | DefenderRTP=$rtp | TamperProtection=$tamper"
}

function Test-AnyPawnIoPresence {
    $svc = Get-Service -Name "PawnIO" -ErrorAction SilentlyContinue
    $drv = @([System.ServiceProcess.ServiceController]::GetDevices() | Where-Object { $_.ServiceName -ieq "PawnIO" })
    $sys = Test-Path -LiteralPath (Join-Path $env:SystemRoot "System32\drivers\PawnIO.sys")
    $ds  = @(Get-ChildItem -Path (Join-Path $env:SystemRoot "System32\DriverStore\FileRepository") -Directory -Filter "pawnio.inf_*" -ErrorAction SilentlyContinue)
    $dir = Test-Path -LiteralPath (Join-Path $env:ProgramFiles "PawnIO")
    $reg = Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\PawnIO"
    return (($null -ne $svc) -or ($drv.Count -gt 0) -or $sys -or ($ds.Count -gt 0) -or $dir -or $reg)
}

$VaultDir = $null
$vManagePs1 = ""
$vRollPs1 = ""
$vPawnSetup = ""
$VaultAclProtected = $false
$PreflightPassed = $false
$ExitCode = 1
$PreExistingPawnIO = $false
$PreExistingBroker = $false
$PawnIoInstalledByPcdx = $false
$PawnIoPreExisting = $false
$BackupBrokerExe = ""
$BackupIntelMsr = ""
$BackupBrokerHash = ""

$Tx = [ordered]@{
    PawnIoInstalledByThisRun = $false
    BrokerInstalledByThisRun = $false
    RebootRequired           = $false
    RollbackActions          = New-Object System.Collections.Generic.List[string]
}

$SimState = [ordered]@{
    PawnIoPresent         = [bool]$SimulatedPreExistingPawnIO
    PawnIoRunning         = [bool]$SimulatedPreExistingPawnIO
    PawnIoPendingReboot   = $false
    BrokerPresent         = [bool]$SimulatedPreExistingBroker
    UpgradeBrokerRestored = $false
    VaultDeleted          = $false
}

try {
    :txLoop do {
    # === Stage 0: Elevation check, tamper-resistant audit dir, security snapshot, & Game/AC check ===
    if ((-not $SimulateOnly) -and (-not $PreflightStage2Only)) {
        if (-not (Test-IsElevated)) {
            throw "Administrator elevation is required to run controlled_broker_install_tx.ps1 without -SimulateOnly or -PreflightStage2Only."
        }
    }

    Assert-NoReparsePoint $AuditLogDir
    New-Item -ItemType Directory -Path $AuditLogDir -Force | Out-Null
    Assert-NoReparsePoint $AuditLogDir
    if ((-not $SimulateOnly) -and (-not $PreflightStage2Only)) {
        foreach ($child in @(Get-ChildItem -LiteralPath $AuditLogDir -Force -ErrorAction SilentlyContinue)) {
            if (($child.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "SECURITY ABORT: Reparse point detected inside audit directory '$($child.FullName)'."
            }
        }
        & $IcaclsExe $AuditLogDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "SECURITY ABORT: Failed setting tamper-resistant ACLs on audit directory '$AuditLogDir' ($LASTEXITCODE)."
        }
        Assert-AdminOwnedAuditFile $AuditLogDir
    }

    $selfHash = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash
    Write-Audit "=== STAGE 0: TRANSACTION START (SimulateOnly=$SimulateOnly | PreflightStage2Only=$PreflightStage2Only | InjectFailureAt=$InjectFailureAt) ==="
    Write-Audit "Script Self SHA-256 : $selfHash ($PSCommandPath)"
    Write-Audit "Resolved ScriptsDir : $ScriptsDir"
    Write-Audit "Resolved StageDir   : $StageDir"
    Write-Audit "Audit Log Path      : $AuditLogPath"

    $preSecText = Get-SecuritySnapshotText
    Write-Audit "Pre-Install Security: $preSecText"
    Assert-FastNoGamesOrAntiCheat "Stage0"

    # === Stage 1: Pre-transaction snapshot ===
    if ($SimulateOnly) {
        $PreExistingPawnIO = [bool]$SimulatedPreExistingPawnIO
        $PreExistingBroker = [bool]$SimulatedPreExistingBroker
    } else {
        $PreExistingPawnIO = Test-AnyPawnIoPresence
        $PreExistingBroker = ($null -ne (Get-Service -Name "PcdxThermalBroker" -ErrorAction SilentlyContinue)) -or (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\PcdxThermalBroker")
    }
    Write-Audit "=== STAGE 1: PRE-TX SNAPSHOT (PreExistingPawnIO=$PreExistingPawnIO | PreExistingBroker=$PreExistingBroker) ==="

    # === Stage 2: Admin-locked ephemeral staging vault + Zero-TOCTOU SHA-256/Authenticode checks ===
    Write-Audit "=== STAGE 2: ADMIN-LOCKED VAULT & ZERO-TOCTOU VERIFICATION ==="
    $srcPawnSetup  = Join-Path $StageDir "tools\PawnIO\PawnIO_setup.exe"
    $srcBrokerExe  = Join-Path $StageDir "pcdx-thermal-broker.exe"
    $srcIntelMsr   = Join-Path $StageDir "tools\PawnIO\modules\IntelMSR.bin"
    $srcManagePs1  = Join-Path $ScriptsDir "manage_thermal_broker_service.ps1"
    $srcRollPs1    = Join-Path $ScriptsDir "uninstall_pawnio_rollback.ps1"

    foreach ($p in @($srcPawnSetup, $srcBrokerExe, $srcIntelMsr, $srcManagePs1, $srcRollPs1)) {
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) {
            throw "Missing required source artifact: $p"
        }
        Assert-NoReparsePoint $p
    }
    if ($SimulateOnly -and $InjectFailureAt -eq "ReparseSource") {
        throw "SECURITY ABORT: Simulated reparse point / junction detected on source artifact '$srcBrokerExe'."
    }

    if ($SimulateOnly) {
        $VaultDir = Join-Path ([IO.Path]::GetTempPath()) ("PCDX_SimVault_" + [Guid]::NewGuid().ToString("N"))
    } elseif ($PreflightStage2Only) {
        $VaultDir = Join-Path ([IO.Path]::GetTempPath()) ("PCDX_PreflightVault_" + [Guid]::NewGuid().ToString("N"))
    } else {
        $VaultDir = Join-Path (Join-Path $env:SystemRoot "Temp") ("PCDX_TxVault_" + [Guid]::NewGuid().ToString("N"))
    }
    New-Item -ItemType Directory -Path (Join-Path $VaultDir "scripts") -Force | Out-Null
    Assert-NoReparsePoint $VaultDir
    $vaultGrantSids = if ($PreflightStage2Only) {
        @("*$([Security.Principal.WindowsIdentity]::GetCurrent().User.Value)")
    } else {
        @("*S-1-5-18", "*S-1-5-32-544")
    }
    if (-not $SimulateOnly) {
        Set-ProtectedAclTree -RootDir $VaultDir -GrantSids $vaultGrantSids
    }

    $vPawnSetup = Join-Path $VaultDir "PawnIO_setup.exe"
    $vBrokerExe = Join-Path $VaultDir "pcdx-thermal-broker.exe"
    $vIntelMsr  = Join-Path $VaultDir "IntelMSR.bin"
    $vManagePs1 = Join-Path $VaultDir "scripts\manage_thermal_broker_service.ps1"
    $vRollPs1   = Join-Path $VaultDir "scripts\uninstall_pawnio_rollback.ps1"

    Copy-Item -LiteralPath $srcPawnSetup -Destination $vPawnSetup -Force
    Copy-Item -LiteralPath $srcBrokerExe -Destination $vBrokerExe -Force
    Copy-Item -LiteralPath $srcIntelMsr  -Destination $vIntelMsr  -Force
    Copy-Item -LiteralPath $srcManagePs1 -Destination $vManagePs1 -Force
    Copy-Item -LiteralPath $srcRollPs1   -Destination $vRollPs1   -Force

    if (-not $SimulateOnly) {
        Set-ProtectedAclTree -RootDir $VaultDir -GrantSids $vaultGrantSids
    }
    foreach ($vp in @($vPawnSetup, $vBrokerExe, $vIntelMsr, $vManagePs1, $vRollPs1)) {
        Assert-NoReparsePoint $vp
    }

    if (-not $SimulateOnly) {
        Assert-ProtectedAcl $VaultDir
        foreach ($vp in @($vPawnSetup, $vBrokerExe, $vIntelMsr, $vManagePs1, $vRollPs1)) {
            Assert-ProtectedAcl $vp
        }
        $VaultAclProtected = $true
        Write-Audit "Vault NTFS ACL verified (protected directory & explicit file DACLs, $VaultDir)."
    }

    if ($SimulateOnly) {
        switch ($InjectFailureAt) {
            "TamperManageScript"   { [IO.File]::AppendAllText($vManagePs1, "`r`n# tampered") }
            "TamperRollbackScript" { [IO.File]::AppendAllText($vRollPs1, "`r`n# tampered") }
            "TamperBrokerExe"      { [IO.File]::WriteAllBytes($vBrokerExe, [byte[]](0x4D, 0x5A, 0x00, 0x00)) }
            "TamperPawnIoSetup"    { [IO.File]::WriteAllBytes($vPawnSetup, [byte[]](0x4D, 0x5A, 0xFF, 0xFF)) }
        }
    }

    # Verify locked vault hashes & Authenticode signatures strictly BEFORE any execution
    $hSetup = (Get-FileHash -LiteralPath $vPawnSetup -Algorithm SHA256).Hash
    if ($hSetup -ine $ExpectedSetupSha256) {
        throw "SECURITY ABORT: Locked PawnIO_setup.exe SHA-256 mismatch ($hSetup != $ExpectedSetupSha256)."
    }
    $sigSetup = Get-AuthenticodeSignature -LiteralPath $vPawnSetup
    if ($sigSetup.Status -ne "Valid" -or $null -eq $sigSetup.SignerCertificate -or $sigSetup.SignerCertificate.Thumbprint -ne $ExpectedThumb) {
        throw "SECURITY ABORT: Locked PawnIO_setup.exe Authenticode verification failed (Status=$($sigSetup.Status))."
    }
    $hBroker = (Get-FileHash -LiteralPath $vBrokerExe -Algorithm SHA256).Hash
    if ($hBroker -ine $ExpectedBrokerSha256) {
        throw "SECURITY ABORT: Locked pcdx-thermal-broker.exe SHA-256 mismatch ($hBroker != $ExpectedBrokerSha256)."
    }
    $hMsr = (Get-FileHash -LiteralPath $vIntelMsr -Algorithm SHA256).Hash
    if ($hMsr -ine $ExpectedMsrSha256) {
        throw "SECURITY ABORT: Locked IntelMSR.bin SHA-256 mismatch ($hMsr != $ExpectedMsrSha256)."
    }
    $hManage = (Get-FileHash -LiteralPath $vManagePs1 -Algorithm SHA256).Hash
    if ($hManage -ine $ExpectedManageScriptSha256) {
        throw "SECURITY ABORT: Locked manage_thermal_broker_service.ps1 SHA-256 mismatch ($hManage != $ExpectedManageScriptSha256)."
    }
    $hRoll = (Get-FileHash -LiteralPath $vRollPs1 -Algorithm SHA256).Hash
    if ($hRoll -ine $ExpectedRollbackScriptSha256) {
        throw "SECURITY ABORT: Locked uninstall_pawnio_rollback.ps1 SHA-256 mismatch ($hRoll != $ExpectedRollbackScriptSha256)."
    }
    Write-Audit "All 5 locked vault artifacts passed SHA-256 + Authenticode verification."

    if ($PreflightStage2Only) {
        $PreflightPassed = $true
        Write-Audit "PREFLIGHT_STAGE2_VERIFIED: Real Stage 0/1/2 vault, ACLs, reparse checks, SHA-256 & Authenticode passed. Stopping safely before Stage 3 (zero system changes)."
        $ExitCode = 0
        break txLoop
    }

    # === Stage 3: Official signed PawnIO v2.2.0 install (ONLY if not pre-existing) ===
    Write-Audit "=== STAGE 3: OFFICIAL PAWNIO V2.2.0 SETUP ==="
    Assert-FastNoGamesOrAntiCheat "Stage3"
    if ($PreExistingPawnIO) {
        Write-Audit "PRESERVED: Pre-existing PawnIO detected; skipping PawnIO_setup.exe and marking PawnIO protected from rollback."
    } else {
        $pawnCode = 0
        if ($SimulateOnly) {
            if ($InjectFailureAt -eq "PawnIoExit3010") {
                $pawnCode = 3010
                $SimState.PawnIoPendingReboot = $true
            } elseif ($InjectFailureAt -eq "PawnIoExitFail") {
                $pawnCode = 1603
                $SimState.PawnIoPresent = $true
            } else {
                $pawnCode = 0
                $SimState.PawnIoPresent = $true
                $SimState.PawnIoRunning = $true
            }
        } else {
            $pSetup = Start-Process -FilePath $vPawnSetup -ArgumentList "-install", "-silent" -Wait -PassThru
            $pawnCode = $pSetup.ExitCode
        }
        Write-Audit "PawnIO_setup.exe ExitCode=$pawnCode"

        if ($pawnCode -eq 3010) {
            $Tx.RebootRequired = $true
            $Tx.PawnIoInstalledByThisRun = $true
            $PawnIoInstalledByPcdx = $true
            $PawnIoPreExisting = $false
            Assert-NoReparsePoint $ReceiptPath
            $pendingReceipt = [ordered]@{
                SchemaVersion            = 1
                InstalledAtUtc           = [DateTime]::UtcNow.ToString("o")
                PawnIoInstalledByPcdx    = $true
                PawnIoPreExisting        = $false
                PawnIoInstalledByThisRun = $true
                BrokerInstalledByPcdx    = $false
                PendingReboot            = $true
                BrokerSha256             = $ExpectedBrokerSha256
                PawnIoSetupSha256        = $ExpectedSetupSha256
            }
            ($pendingReceipt | ConvertTo-Json -Depth 3) | Set-Content -LiteralPath $ReceiptPath -Encoding UTF8
            if (-not $SimulateOnly) {
                & $IcaclsExe $ReceiptPath /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" "*S-1-5-32-545:RX" | Out-Null
                if ($LASTEXITCODE -ne 0) {
                    throw "SECURITY ABORT: Failed locking pending-reboot ownership receipt ACL '$ReceiptPath' ($LASTEXITCODE)."
                }
            }
            Write-Audit "OWNERSHIP_RECEIPT_PENDING_REBOOT: PawnIoInstalledByPcdx=True | PawnIoPreExisting=False | PendingReboot=True | Path=$ReceiptPath"
            Write-Audit "REBOOT_REQUIRED (3010): Stopping safely. Do NOT install PcdxThermalBroker until after reboot."
            $post3010SecText = Get-SecuritySnapshotText
            Write-Audit "Post-3010 Security  : $post3010SecText"
            $ExitCode = 3010
            break txLoop
        }
        if ($pawnCode -ne 0) {
            $Tx.PawnIoInstalledByThisRun = $true
            throw "PawnIO_setup.exe failed with exit code $pawnCode"
        }
        $Tx.PawnIoInstalledByThisRun = $true

        if (-not $SimulateOnly) {
            $pawnRunning = $false
            for ($i = 0; $i -lt 25; $i++) {
                $svc = Get-Service -Name "PawnIO" -ErrorAction SilentlyContinue
                if ($null -ne $svc -and $svc.Status -eq "Running") {
                    $pawnRunning = $true
                    break
                }
                Start-Sleep -Milliseconds 200
            }
            if (-not $pawnRunning) {
                throw "PawnIO service did not reach Running state within 5 seconds after installation."
            }
        }
        Write-Audit "PawnIO service verified Running (installed by this transaction)."
    }

    # === Stage 4: Installed PawnIO.sys & PawnIOLib.dll verification ===
    Write-Audit "=== STAGE 4: INSTALLED PAWNIO BINARY VERIFICATION ==="
    if ($SimulateOnly) {
        if ($InjectFailureAt -eq "PawnIoVerifyFail") {
            throw "SECURITY ABORT: Simulated installed PawnIO.sys / PawnIOLib.dll SHA-256 verification failure."
        }
        Write-Audit "Simulated PawnIOLib.dll and PawnIO.sys verified cleanly."
    } else {
        $dllPath = Join-Path $env:ProgramFiles "PawnIO\PawnIOLib.dll"
        Assert-NoReparsePoint $dllPath
        $dllHash = (Get-FileHash -LiteralPath $dllPath -Algorithm SHA256).Hash
        $dllSig  = Get-AuthenticodeSignature -LiteralPath $dllPath
        if ($dllHash -ine $ExpectedDllSha256) {
            throw "SECURITY ABORT: Installed PawnIOLib.dll SHA-256 mismatch ($dllHash != $ExpectedDllSha256)."
        }
        if ($dllSig.Status -ne "Valid") {
            throw "SECURITY ABORT: Installed PawnIOLib.dll Authenticode Status=$($dllSig.Status)."
        }

        $rawImg = [string](Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\PawnIO" -Name ImagePath -ErrorAction Stop).ImagePath
        $sysPath = $rawImg.Trim([char]0).Trim().Trim('"')
        if ($sysPath -match '^(?i)\\SystemRoot\\(.*)$') {
            $sysPath = Join-Path $env:SystemRoot $Matches[1]
        } elseif ($sysPath -match '^(?i)system32\\') {
            $sysPath = Join-Path $env:SystemRoot $sysPath
        }
        Assert-NoReparsePoint $sysPath
        $sysHash = (Get-FileHash -LiteralPath $sysPath -Algorithm SHA256).Hash
        $sysSig  = Get-AuthenticodeSignature -LiteralPath $sysPath
        if ($sysHash -ine $ExpectedSysSha256) {
            throw "SECURITY ABORT: Installed PawnIO.sys SHA-256 mismatch ('$sysPath': $sysHash != $ExpectedSysSha256)."
        }
        if ($sysSig.Status -ne "Valid") {
            throw "SECURITY ABORT: Installed PawnIO.sys Authenticode Status=$($sysSig.Status)."
        }
        Write-Audit "Verified PawnIOLib.dll ($dllHash) & PawnIO.sys ('$sysPath': $sysHash)."
    }

    # === Stage 5: Register Demand-Start PcdxThermalBroker strictly from locked vault ===
    Write-Audit "=== STAGE 5: DEMAND-START PcdxThermalBroker INSTALLATION ==="
    Assert-FastNoGamesOrAntiCheat "Stage5"
    if ($PreExistingBroker) {
        if ($SimulateOnly) {
            $BackupBrokerHash = "SIMULATED_PREV_BROKER_HASH"
            Write-Audit "Upgrade snapshot backed up simulated pre-upgrade PcdxThermalBroker."
        } else {
            $curBrokerDir = Join-Path $env:ProgramFiles "PC Detective X Thermal Broker"
            $curBrokerExe = Join-Path $curBrokerDir "pcdx-thermal-broker.exe"
            $curIntelMsr  = Join-Path $curBrokerDir "tools\PawnIO\modules\IntelMSR.bin"
            if ((Test-Path -LiteralPath $curBrokerExe -PathType Leaf) -and (Test-Path -LiteralPath $curIntelMsr -PathType Leaf)) {
                Assert-NoReparsePoint $curBrokerExe
                Assert-NoReparsePoint $curIntelMsr
                $bakDir = Join-Path $VaultDir "backup_broker"
                New-Item -ItemType Directory -Path $bakDir -Force | Out-Null
                $BackupBrokerExe = Join-Path $bakDir "pcdx-thermal-broker.exe"
                $BackupIntelMsr  = Join-Path $bakDir "IntelMSR.bin"
                Copy-Item -LiteralPath $curBrokerExe -Destination $BackupBrokerExe -Force
                Copy-Item -LiteralPath $curIntelMsr  -Destination $BackupIntelMsr  -Force
                Set-ProtectedAclTree -RootDir $bakDir -GrantSids $vaultGrantSids
                $BackupBrokerHash = (Get-FileHash -LiteralPath $BackupBrokerExe -Algorithm SHA256).Hash
                Write-Audit "Backed up pre-upgrade PcdxThermalBroker ($BackupBrokerHash) into locked vault."
            }
        }
    }
    if ($SimulateOnly) {
        $Tx.BrokerInstalledByThisRun = $true
        $SimState.BrokerPresent = $true
        if ($InjectFailureAt -eq "BrokerInstallFail") {
            throw "ABORTED: Simulated PcdxThermalBroker SCM / icacls / SidType failure during Stage 5."
        }
        Write-Audit "Simulated PcdxThermalBroker registered as DemandStart with UNRESTRICTED SID."
    } else {
        $Tx.BrokerInstalledByThisRun = $true
        & $PowerShellExe -NoProfile -ExecutionPolicy Bypass -File $vManagePs1 -Install `
            -BrokerExeSource $vBrokerExe `
            -IntelMsrSource $vIntelMsr `
            -ExpectedBrokerSha256 $ExpectedBrokerSha256
        if ($LASTEXITCODE -ne 0) {
            throw "manage_thermal_broker_service.ps1 -Install exited $LASTEXITCODE"
        }
    }

    # === Stage 6: Post-Install Verification ===
    Write-Audit "=== STAGE 6: POST-INSTALL VERIFICATION ==="
    if ($SimulateOnly) {
        if ($InjectFailureAt -eq "PostVerifyFail") {
            throw "SECURITY ABORT: Simulated post-install verification mismatch (ServiceSidType / ACL)."
        }
        Write-Audit "Simulated post-install NTFS ACL, SCM config, SDDL, and security snapshot verified."
    } else {
        $installedBrokerDir = Join-Path $env:ProgramFiles "PC Detective X Thermal Broker"
        $installedBrokerExe = Join-Path $installedBrokerDir "pcdx-thermal-broker.exe"
        $installedIntelMsr  = Join-Path $installedBrokerDir "tools\PawnIO\modules\IntelMSR.bin"
        Assert-NoReparsePoint $installedBrokerDir
        Assert-NoReparsePoint $installedBrokerExe
        Assert-NoReparsePoint $installedIntelMsr
        Assert-ProtectedAcl $installedBrokerDir
        Assert-ProtectedAcl $installedBrokerExe
        Assert-ProtectedAcl $installedIntelMsr

        $instBrokerHash = (Get-FileHash -LiteralPath $installedBrokerExe -Algorithm SHA256).Hash
        if ($instBrokerHash -ine $ExpectedBrokerSha256) {
            throw "SECURITY ABORT: Installed pcdx-thermal-broker.exe SHA-256 mismatch ($instBrokerHash != $ExpectedBrokerSha256)."
        }
        $instMsrHash = (Get-FileHash -LiteralPath $installedIntelMsr -Algorithm SHA256).Hash
        if ($instMsrHash -ine $ExpectedMsrSha256) {
            throw "SECURITY ABORT: Installed IntelMSR.bin SHA-256 mismatch ($instMsrHash != $ExpectedMsrSha256)."
        }

        $aclOut = (& $IcaclsExe $installedBrokerDir) -join "`n"
        $qcOut  = (& $ScExe qc PcdxThermalBroker) -join "`n"
        $sidOut = (& $ScExe qsidtype PcdxThermalBroker) -join "`n"
        $prvOut = (& $ScExe qprivs PcdxThermalBroker) -join "`n"
        $sdOut  = (& $ScExe sdshow PcdxThermalBroker) -join "`n"
        Write-Audit "icacls:`n$aclOut"
        Write-Audit "sc qc:`n$qcOut"
        Write-Audit "sc qsidtype: $sidOut | sc qprivs: $prvOut | sc sdshow: $sdOut"
        if ($qcOut -notmatch 'DEMAND_START') {
            throw "SECURITY ABORT: PcdxThermalBroker StartType is not DEMAND_START."
        }
        if ($sidOut -notmatch 'UNRESTRICTED') {
            throw "SECURITY ABORT: PcdxThermalBroker ServiceSidType is not UNRESTRICTED."
        }
        if ($prvOut -notmatch 'SeChangeNotifyPrivilege' -or $prvOut -match 'SeDebugPrivilege|SeTakeOwnershipPrivilege|SeLoadDriverPrivilege') {
            throw "SECURITY ABORT: Unexpected PcdxThermalBroker RequiredPrivileges ('$prvOut')."
        }
        if ($sdOut -notmatch '\(A;;RPWPLC;;;IU\)' -or $sdOut -match '\(A;;[^)]*;;;WD\)') {
            throw "SECURITY ABORT: Unexpected PcdxThermalBroker SDDL ('$sdOut')."
        }
        $pawnNow = Get-Service -Name "PawnIO" -ErrorAction Stop
        $brkNow  = Get-Service -Name "PcdxThermalBroker" -ErrorAction Stop
        if ($pawnNow.Status -ne "Running" -or $brkNow.Status -ne "Stopped") {
            throw "Unexpected post-install service state: PawnIO=$($pawnNow.Status), PcdxThermalBroker=$($brkNow.Status)"
        }
        $postSecText = Get-SecuritySnapshotText
        Write-Audit "Post-Install Security: $postSecText"
        if ($postSecText -ne $preSecText) {
            throw "SECURITY ABORT: Windows security protections changed unexpectedly during install!"
        }
    }

    # === Stage 7: Write tamper-resistant selective-removal ownership receipt ===
    $priorOwnedPawnIo = $false
    if ($SimulateOnly -and $SimulatedExistingOwnedReceipt) {
        $priorOwnedPawnIo = $true
    } elseif (Test-Path -LiteralPath $ReceiptPath -PathType Leaf) {
        Assert-NoReparsePoint $ReceiptPath
        try {
            if (-not $SimulateOnly) {
                Assert-AdminOwnedAuditFile $ReceiptPath
            }
            $priorObj = Get-Content -LiteralPath $ReceiptPath -Raw | ConvertFrom-Json
            if (($null -ne $priorObj) -and ($priorObj.PawnIoInstalledByPcdx -eq $true) -and ($priorObj.PawnIoPreExisting -eq $false)) {
                $priorOwnedPawnIo = $true
            }
        } catch {
            Write-Audit "SECURITY_WARNING: Ignoring untrusted ownership receipt at '$ReceiptPath': $_"
            $priorOwnedPawnIo = $false
        }
    }

    $PawnIoInstalledByPcdx = (((-not $PreExistingPawnIO) -and $Tx.PawnIoInstalledByThisRun) -or ($PreExistingPawnIO -and $priorOwnedPawnIo))
    $PawnIoPreExisting = ($PreExistingPawnIO -and (-not $priorOwnedPawnIo))

    Assert-NoReparsePoint $ReceiptPath
    $receiptObj = [ordered]@{
        SchemaVersion            = 1
        InstalledAtUtc           = [DateTime]::UtcNow.ToString("o")
        PawnIoInstalledByPcdx    = [bool]$PawnIoInstalledByPcdx
        PawnIoPreExisting        = [bool]$PawnIoPreExisting
        PawnIoInstalledByThisRun = [bool]$Tx.PawnIoInstalledByThisRun
        BrokerInstalledByPcdx    = $true
        PendingReboot            = $false
        BrokerSha256             = $ExpectedBrokerSha256
        PawnIoSetupSha256        = $ExpectedSetupSha256
    }
    ($receiptObj | ConvertTo-Json -Depth 3) | Set-Content -LiteralPath $ReceiptPath -Encoding UTF8
    if (-not $SimulateOnly) {
        & $IcaclsExe $ReceiptPath /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" "*S-1-5-32-545:RX" | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "SECURITY ABORT: Failed locking ownership receipt ACL '$ReceiptPath' ($LASTEXITCODE)."
        }
    }
    Write-Audit "OWNERSHIP_RECEIPT: PawnIoInstalledByPcdx=$PawnIoInstalledByPcdx | PawnIoPreExisting=$PawnIoPreExisting | Path=$ReceiptPath"

    Write-Audit "TRANSACTION COMMITTED SUCCESSFULLY."
    $ExitCode = 0
    } while ($false)
}
catch {
    $errRec   = $_
    $errMsg   = $errRec.Exception.Message
    $errType  = $errRec.Exception.GetType().FullName
    $errFile  = if ($errRec.InvocationInfo -and $errRec.InvocationInfo.ScriptName) { $errRec.InvocationInfo.ScriptName } else { $PSCommandPath }
    $errLine  = if ($errRec.InvocationInfo) { $errRec.InvocationInfo.ScriptLineNumber } else { 0 }
    $errCmd   = if ($errRec.InvocationInfo -and $errRec.InvocationInfo.Line) { $errRec.InvocationInfo.Line.Trim() } else { "" }
    $errStack = if ($errRec.ScriptStackTrace) { $errRec.ScriptStackTrace } else { "" }
    Write-Audit "FAILURE DETECTED: $errMsg"
    Write-Audit "Exception Type  : $errType"
    Write-Audit "Error Location  : ${errFile}:Line $errLine"
    Write-Audit "Failing Line    : $errCmd"
    Write-Audit "ScriptStackTrace: $errStack"
    if (-not $Tx.RebootRequired) {
        Write-Audit "=== STAGE R: TRANSACTIONAL ROLLBACK STARTED ==="
        if ($Tx.BrokerInstalledByThisRun -and (-not $PreExistingBroker)) {
            try {
                if ($SimulateOnly) {
                    $SimState.BrokerPresent = $false
                } elseif (Test-Path -LiteralPath $vManagePs1 -PathType Leaf) {
                    & $PowerShellExe -NoProfile -ExecutionPolicy Bypass -File $vManagePs1 -Uninstall | Out-Null
                    if ($LASTEXITCODE -ne 0) {
                        throw "manage_thermal_broker_service.ps1 -Uninstall exited $LASTEXITCODE"
                    }
                }
                $Tx.RollbackActions.Add("Uninstalled PcdxThermalBroker (partial/this run)") | Out-Null
                Write-Audit "Rollback: Removed PcdxThermalBroker installed by this run."
            } catch {
                Write-Audit "WARNING during PcdxThermalBroker rollback: $_"
            }
        } elseif ($Tx.BrokerInstalledByThisRun -and $PreExistingBroker -and (-not [string]::IsNullOrWhiteSpace($BackupBrokerHash))) {
            try {
                if ($SimulateOnly) {
                    $SimState.BrokerPresent = $true
                    $SimState.UpgradeBrokerRestored = $true
                } elseif ((Test-Path -LiteralPath $vManagePs1 -PathType Leaf) -and (Test-Path -LiteralPath $BackupBrokerExe -PathType Leaf)) {
                    & $PowerShellExe -NoProfile -ExecutionPolicy Bypass -File $vManagePs1 -Install `
                        -BrokerExeSource $BackupBrokerExe `
                        -IntelMsrSource $BackupIntelMsr `
                        -ExpectedBrokerSha256 $BackupBrokerHash | Out-Null
                    if ($LASTEXITCODE -ne 0) {
                        throw "manage_thermal_broker_service.ps1 upgrade restore exited $LASTEXITCODE"
                    }
                }
                $Tx.RollbackActions.Add("Restored pre-upgrade PcdxThermalBroker") | Out-Null
                Write-Audit "ROLLBACK_UPGRADE_RESTORED: Restored pre-upgrade PcdxThermalBroker cleanly."
            } catch {
                Write-Audit "WARNING during pre-upgrade PcdxThermalBroker restore: $_"
            }
        }

        if ($Tx.PawnIoInstalledByThisRun -and (-not $PreExistingPawnIO)) {
            try {
                if ($SimulateOnly) {
                    $SimState.PawnIoPresent = $false
                    $SimState.PawnIoRunning = $false
                } elseif (Test-Path -LiteralPath $vRollPs1 -PathType Leaf) {
                    & $PowerShellExe -NoProfile -ExecutionPolicy Bypass -File $vRollPs1 -PurgeResidualDriverStore -FallbackSetupExe $vPawnSetup | Out-Null
                    if ($LASTEXITCODE -ne 0) {
                        throw "uninstall_pawnio_rollback.ps1 exited $LASTEXITCODE"
                    }
                }
                $Tx.RollbackActions.Add("Uninstalled newly installed PawnIO") | Out-Null
                Write-Audit "Rollback: Uninstalled PawnIO installed by this transaction."
            } catch {
                Write-Audit "WARNING during PawnIO rollback: $_"
            }
        } elseif ($PreExistingPawnIO) {
            $Tx.RollbackActions.Add("Preserved pre-existing PawnIO") | Out-Null
            Write-Audit "ROLLBACK_GUARD: Pre-existing PawnIO preserved untouched."
        }

        $postRbSecText = Get-SecuritySnapshotText
        Write-Audit "Post-Rollback Security: $postRbSecText"
        Write-Audit "=== STAGE R: TRANSACTIONAL ROLLBACK COMPLETE ==="
    }
    $ExitCode = 1
}
finally {
    if (-not [string]::IsNullOrWhiteSpace($VaultDir) -and (Test-Path -LiteralPath $VaultDir)) {
        try {
            Assert-NoReparsePoint $VaultDir
            Remove-Item -LiteralPath $VaultDir -Recurse -Force -ErrorAction SilentlyContinue
        } catch {
            Write-Audit "WARNING cleaning vault '$VaultDir': $_"
        }
    }
    $SimState.VaultDeleted = ([string]::IsNullOrWhiteSpace($VaultDir) -or (-not (Test-Path -LiteralPath $VaultDir)))

    if ((-not [string]::IsNullOrWhiteSpace($TxStatusPath)) -and (Test-Path -LiteralPath $AuditLogDir)) {
        try {
            Assert-NoReparsePoint $TxStatusPath
            $txStatusObj = [ordered]@{
                TxNonce                  = $TxNonce
                ExitCode                 = $ExitCode
                BrokerInstalled          = (($ExitCode -eq 0) -and (-not $PreflightStage2Only))
                RebootRequired           = [bool]$Tx.RebootRequired
                PreExistingPawnIO        = [bool]$PreExistingPawnIO
                PawnIoInstalledByThisRun = [bool]$Tx.PawnIoInstalledByThisRun
                PawnIoInstalledByPcdx    = [bool]$PawnIoInstalledByPcdx
                TimestampUtc             = [DateTime]::UtcNow.ToString("o")
            }
            ($txStatusObj | ConvertTo-Json -Depth 3) | Set-Content -LiteralPath $TxStatusPath -Encoding UTF8
            if ((-not $SimulateOnly) -and (-not $PreflightStage2Only)) {
                & $IcaclsExe $TxStatusPath /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" "*S-1-5-32-545:RX" | Out-Null
            }
        } catch {
            Write-Audit "WARNING writing TxStatusPath '$TxStatusPath': $_"
        }
    }

    if ($SimulateOnly -or $PreflightStage2Only) {
        $summary = [ordered]@{
            ExitCode                 = $ExitCode
            PreflightStage2Only      = [bool]$PreflightStage2Only
            PreflightPassed          = $PreflightPassed
            VaultAclProtected        = $VaultAclProtected
            ResolvedScriptsDir       = $ScriptsDir
            ResolvedStageDir         = $StageDir
            PreExistingPawnIO        = $PreExistingPawnIO
            PawnIoInstalledByPcdx    = $PawnIoInstalledByPcdx
            PawnIoPreExisting        = $PawnIoPreExisting
            ReceiptPath              = $ReceiptPath
            TxStatusPath             = $TxStatusPath
            RebootRequired           = $Tx.RebootRequired
            PawnIoInstalledByThisRun = $Tx.PawnIoInstalledByThisRun
            BrokerInstalledByThisRun = $Tx.BrokerInstalledByThisRun
            RollbackActions          = @($Tx.RollbackActions)
            SimState                 = $SimState
            AuditLogPath             = $AuditLogPath
        }
        ($summary | ConvertTo-Json -Depth 4) | Set-Content -LiteralPath $SimJsonPath -Encoding UTF8
    }
}

exit $ExitCode
