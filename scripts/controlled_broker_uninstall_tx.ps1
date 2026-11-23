<#
.SYNOPSIS
    Zero-TOCTOU controlled uninstallation and rollback verifier for `PcdxThermalBroker` + `PawnIO`.
.DESCRIPTION
    Copies `manage_thermal_broker_service.ps1`, `uninstall_pawnio_rollback.ps1`, and `PawnIO_setup.exe`
    into an ephemeral Administrator-only locked staging vault (`%SystemRoot%\Temp\PCDX_UninstTx_*`),
    verifies SHA-256 digests and Authenticode signatures on all locked vault copies BEFORE execution,
    checks fast game/anti-cheat absence via `Get-Process` + `ServiceController::GetDevices()`,
    invokes clean uninstall, handles exit code `3010` cleanly without forcing mid-reboot removal,
    and writes a tamper-resistant audit log under `%ProgramData%\PCDetectiveX_Audit\`.
#>
[CmdletBinding()]
param(
    [string]$StageDir = "",
    [string]$ScriptsDir = "",
    [string]$AuditLogDir = "",
    [string]$ReceiptPath = "",
    [string]$TxNonce = "",
    [switch]$BrokerOnly,
    [switch]$RespectOwnershipReceipt,
    [switch]$PreflightStage2Only,
    [switch]$SimulateOnly,
    [ValidateSet("None", "ActiveGameOrAC", "TamperRollbackScript", "Exit3010")]
    [string]$InjectFailureAt = "None"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.ServiceProcess

if ((-not $SimulateOnly) -and ($InjectFailureAt -ne "None")) {
    throw "SECURITY ABORT: Failure-injection parameters require -SimulateOnly."
}
if ($PreflightStage2Only -and ($SimulateOnly -or ($InjectFailureAt -ne "None"))) {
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
$ExpectedManageScriptSha256    = "DC22FBA45AC8FFBE28372E3AA099552171A2234FD9FD041BAED4BAF368BD8D29"
$ExpectedRollbackScriptSha256  = "C8FDBF246520298083E2A453E4CD18B2A3CB67EA08C9B5EC9920A246EC7E9129"
$PowerShellExe                 = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
$IcaclsExe                     = Join-Path $env:SystemRoot "System32\icacls.exe"

if ([string]::IsNullOrWhiteSpace($AuditLogDir)) {
    if ($SimulateOnly -or $PreflightStage2Only) {
        $AuditLogDir = Join-Path ([IO.Path]::GetTempPath()) ("PCDX_PreflightUninstAudit_" + [Guid]::NewGuid().ToString("N"))
    } else {
        $AuditLogDir = Join-Path $env:ProgramData "PCDetectiveX_Audit"
    }
}

$TimestampTag = [DateTime]::UtcNow.ToString("yyyyMMdd_HHmmss_fff")
$AuditLogPath = Join-Path $AuditLogDir "broker_uninstall_${TimestampTag}.log"
$SimJsonPath  = Join-Path $AuditLogDir "sim_uninstall_result.json"
if ([string]::IsNullOrWhiteSpace($ReceiptPath)) {
    $ReceiptPath = Join-Path $AuditLogDir "broker_install_receipt.json"
}
$TxStatusPath = if (-not [string]::IsNullOrWhiteSpace($TxNonce)) {
    Join-Path $AuditLogDir "tx_uninst_status_${TxNonce}.json"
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

function Assert-FastNoGamesOrAntiCheat {
    if ($SimulateOnly -and $InjectFailureAt -eq "ActiveGameOrAC") {
        throw "ABORTED: Simulated active game/anti-cheat detected before uninstall."
    }
    $procPattern = '(?i)^(rob run|easyanticheat.*|vgc|vgtray|vanguard.*|faceit.*|beservice|bedaisy|battleye.*|ricochet.*|eaanticheat.*|esportal.*|eseaclient.*|cs2|valorant.*|overwatch|cod|r5apex|fortnite.*|tslgame)$'
    $drvPattern  = '(?i)^(easyanticheat.*|eac_.*|eaanticheat.*|vgk|vanguard.*|faceit.*|bedaisy|battleye.*|ricochet.*|randgrid|atvi.*|eseadriver.*|xhunter1|hoyokprotect.*)$'
    $dispPattern = '(?i)(easy\s*anti-?cheat|vanguard|battleye|faceit|ricochet|ea\s*anticheat)'
    $procs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match $procPattern })
    if ($procs.Count -gt 0) {
        $list = ($procs | ForEach-Object { "$($_.ProcessName) (PID $($_.Id))" }) -join ", "
        throw "ABORTED: Close active game/anti-cheat processes first: $list"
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
        throw "ABORTED: Active anti-cheat kernel driver detected: $list"
    }
}

$VaultDir = $null
$vManagePs1 = ""
$vRollPs1 = ""
$vPawnSetup = ""
$VaultAclProtected = $false
$PreflightPassed = $false
$ExitCode = 1
$RemovedCleanly = $false
$BrokerRemoved = $false
$PawnIoRemoved = $false
$PawnIoPreserved = $false
$SelectiveGuardTriggered = $false

try {
    :uninstLoop do {
    if ((-not $SimulateOnly) -and (-not $PreflightStage2Only)) {
        if (-not (Test-IsElevated)) {
            throw "Administrator elevation is required to run controlled_broker_uninstall_tx.ps1 without -SimulateOnly or -PreflightStage2Only."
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
            throw "SECURITY ABORT: Failed locking audit directory '$AuditLogDir' ($LASTEXITCODE)."
        }
        Assert-AdminOwnedAuditFile $AuditLogDir
    }

    $selfHash = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash
    Write-Audit "=== CONTROLLED UNINSTALL TRANSACTION START (SimulateOnly=$SimulateOnly | PreflightStage2Only=$PreflightStage2Only | InjectFailureAt=$InjectFailureAt) ==="
    Write-Audit "Script Self SHA-256 : $selfHash ($PSCommandPath)"
    Write-Audit "Resolved ScriptsDir : $ScriptsDir"
    Write-Audit "Resolved StageDir   : $StageDir"
    $preSecText = Get-SecuritySnapshotText
    Write-Audit "Pre-Uninstall Security: $preSecText"
    Assert-FastNoGamesOrAntiCheat

    $srcManagePs1 = Join-Path $ScriptsDir "manage_thermal_broker_service.ps1"
    $srcRollPs1   = Join-Path $ScriptsDir "uninstall_pawnio_rollback.ps1"
    $srcPawnSetup = Join-Path $StageDir "tools\PawnIO\PawnIO_setup.exe"
    foreach ($p in @($srcManagePs1, $srcRollPs1, $srcPawnSetup)) {
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) {
            throw "Missing required uninstall artifact: $p"
        }
        Assert-NoReparsePoint $p
    }

    if ($SimulateOnly) {
        $VaultDir = Join-Path ([IO.Path]::GetTempPath()) ("PCDX_SimUninstVault_" + [Guid]::NewGuid().ToString("N"))
    } elseif ($PreflightStage2Only) {
        $VaultDir = Join-Path ([IO.Path]::GetTempPath()) ("PCDX_PreflightUninstVault_" + [Guid]::NewGuid().ToString("N"))
    } else {
        $VaultDir = Join-Path (Join-Path $env:SystemRoot "Temp") ("PCDX_UninstTxVault_" + [Guid]::NewGuid().ToString("N"))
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

    $vManagePs1 = Join-Path $VaultDir "scripts\manage_thermal_broker_service.ps1"
    $vRollPs1   = Join-Path $VaultDir "scripts\uninstall_pawnio_rollback.ps1"
    $vPawnSetup = Join-Path $VaultDir "PawnIO_setup.exe"
    Copy-Item -LiteralPath $srcManagePs1 -Destination $vManagePs1 -Force
    Copy-Item -LiteralPath $srcRollPs1   -Destination $vRollPs1   -Force
    Copy-Item -LiteralPath $srcPawnSetup -Destination $vPawnSetup -Force

    if (-not $SimulateOnly) {
        Set-ProtectedAclTree -RootDir $VaultDir -GrantSids $vaultGrantSids
    }
    foreach ($vp in @($vManagePs1, $vRollPs1, $vPawnSetup)) {
        Assert-NoReparsePoint $vp
    }

    if (-not $SimulateOnly) {
        Assert-ProtectedAcl $VaultDir
        foreach ($vp in @($vManagePs1, $vRollPs1, $vPawnSetup)) {
            Assert-ProtectedAcl $vp
        }
        $VaultAclProtected = $true
        Write-Audit "Uninstall vault NTFS ACL verified (protected directory & explicit file DACLs, $VaultDir)."
    }

    if ($SimulateOnly -and $InjectFailureAt -eq "TamperRollbackScript") {
        [IO.File]::AppendAllText($vRollPs1, "`r`n# tampered")
    }

    $hManage = (Get-FileHash -LiteralPath $vManagePs1 -Algorithm SHA256).Hash
    if ($hManage -ine $ExpectedManageScriptSha256) {
        throw "SECURITY ABORT: Locked manage_thermal_broker_service.ps1 SHA-256 mismatch ($hManage)."
    }
    $hRoll = (Get-FileHash -LiteralPath $vRollPs1 -Algorithm SHA256).Hash
    if ($hRoll -ine $ExpectedRollbackScriptSha256) {
        throw "SECURITY ABORT: Locked uninstall_pawnio_rollback.ps1 SHA-256 mismatch ($hRoll)."
    }
    $hSetup = (Get-FileHash -LiteralPath $vPawnSetup -Algorithm SHA256).Hash
    if ($hSetup -ine $ExpectedSetupSha256) {
        throw "SECURITY ABORT: Locked PawnIO_setup.exe SHA-256 mismatch ($hSetup)."
    }
    $sigSetup = Get-AuthenticodeSignature -LiteralPath $vPawnSetup
    if ($sigSetup.Status -ne "Valid" -or $null -eq $sigSetup.SignerCertificate -or $sigSetup.SignerCertificate.Thumbprint -ne $ExpectedThumb) {
        throw "SECURITY ABORT: Locked PawnIO_setup.exe Authenticode verification failed."
    }
    Write-Audit "All locked uninstall scripts & fallback installer verified."

    if ($PreflightStage2Only) {
        $PreflightPassed = $true
        Write-Audit "PREFLIGHT_UNINSTALL_STAGE2_VERIFIED: Real uninstall vault, ACLs, reparse checks, SHA-256 & Authenticode passed. Stopping safely (zero system changes)."
        $ExitCode = 0
        break uninstLoop
    }

    $removePawnIO = $false
    $receiptObj = $null
    $receiptOwnedPawnIo = $false
    $receiptPreExistingPawnIo = $false
    if (Test-Path -LiteralPath $ReceiptPath -PathType Leaf) {
        try {
            Assert-NoReparsePoint $ReceiptPath
            if (-not $SimulateOnly) {
                Assert-AdminOwnedAuditFile $ReceiptPath
            }
            $receiptObj = Get-Content -LiteralPath $ReceiptPath -Raw | ConvertFrom-Json
            if (($null -ne $receiptObj) -and
                ($null -ne $receiptObj.PSObject.Properties["PawnIoInstalledByPcdx"]) -and
                ($null -ne $receiptObj.PSObject.Properties["PawnIoPreExisting"])) {
                $receiptOwnedPawnIo = ($receiptObj.PawnIoInstalledByPcdx -eq $true)
                $receiptPreExistingPawnIo = ($receiptObj.PawnIoPreExisting -eq $true)
            }
        } catch {
            Write-Audit "SECURITY_WARNING: Ignoring untrusted ownership receipt at '$ReceiptPath': $_"
            $receiptObj = $null
            $receiptOwnedPawnIo = $false
            $receiptPreExistingPawnIo = $false
        }
    }

    if ($BrokerOnly) {
        $removePawnIO = $false
        Write-Audit "SELECTIVE_REMOVAL: -BrokerOnly requested; removing PcdxThermalBroker only and preserving PawnIO untouched."
    } elseif ($RespectOwnershipReceipt) {
        if ($receiptOwnedPawnIo -and (-not $receiptPreExistingPawnIo)) {
            $removePawnIO = $true
            Write-Audit "SELECTIVE_REMOVAL: Ownership receipt confirms PawnIO was installed by PC DETECTIVE X; removing PcdxThermalBroker + PawnIO."
        } else {
            $removePawnIO = $false
            $SelectiveGuardTriggered = $true
            Write-Audit "SELECTIVE_REMOVAL_GUARD: Preserved pre-existing or unowned PawnIO; removing PcdxThermalBroker only."
        }
    } else {
        $removePawnIO = $true
        Write-Audit "FULL_ROLLBACK_MODE: Removing both PcdxThermalBroker and PawnIO."
    }

    if ($SimulateOnly) {
        if ($removePawnIO -and ($InjectFailureAt -eq "Exit3010")) {
            $BrokerRemoved = $true
            if (Test-Path -LiteralPath $ReceiptPath -PathType Leaf) {
                Assert-NoReparsePoint $ReceiptPath
                Remove-Item -LiteralPath $ReceiptPath -Force -ErrorAction SilentlyContinue
                Write-Audit "OWNERSHIP_RECEIPT_CLEARED_ON_3010: Removed ownership receipt because PawnIO uninstall is pending reboot."
            }
            Write-Audit "REBOOT_REQUIRED (3010): Simulated pending reboot on PawnIO uninstall."
            $ExitCode = 3010
            break uninstLoop
        }
        $BrokerRemoved = $true
        if ($removePawnIO) {
            $PawnIoRemoved = $true
            $PawnIoPreserved = $false
            $RemovedCleanly = $true
            if (Test-Path -LiteralPath $ReceiptPath -PathType Leaf) {
                Remove-Item -LiteralPath $ReceiptPath -Force -ErrorAction SilentlyContinue
            }
            Write-Audit "Simulated uninstall + PawnIO rollback completed cleanly (CleanAndRemoved=True)."
        } else {
            $PawnIoRemoved = $false
            $PawnIoPreserved = $true
            $RemovedCleanly = $true
            if ($null -ne $receiptObj -and $receiptOwnedPawnIo) {
                $updated = [ordered]@{
                    SchemaVersion         = 1
                    InstalledAtUtc        = [string]$receiptObj.InstalledAtUtc
                    PawnIoInstalledByPcdx = $true
                    PawnIoPreExisting     = $false
                    BrokerInstalledByPcdx = $false
                    BrokerRemovedAtUtc    = [DateTime]::UtcNow.ToString("o")
                }
                ($updated | ConvertTo-Json -Depth 3) | Set-Content -LiteralPath $ReceiptPath -Encoding UTF8
            } elseif (Test-Path -LiteralPath $ReceiptPath -PathType Leaf) {
                Remove-Item -LiteralPath $ReceiptPath -Force -ErrorAction SilentlyContinue
            }
            Write-Audit "Simulated selective broker-only uninstall completed cleanly (PawnIO preserved)."
        }
        $ExitCode = 0
    } else {
        if ($removePawnIO) {
            & $PowerShellExe -NoProfile -ExecutionPolicy Bypass -File $vManagePs1 -Uninstall -IncludePawnIO `
                -ExpectedRollbackSha256 $ExpectedRollbackScriptSha256 `
                -PawnIoSetupFallback $vPawnSetup
        } else {
            & $PowerShellExe -NoProfile -ExecutionPolicy Bypass -File $vManagePs1 -Uninstall
        }
        $code = $LASTEXITCODE
        if ($code -eq 3010) {
            $BrokerRemoved = $true
            if ($removePawnIO -and (Test-Path -LiteralPath $ReceiptPath -PathType Leaf)) {
                Assert-NoReparsePoint $ReceiptPath
                Remove-Item -LiteralPath $ReceiptPath -Force -ErrorAction SilentlyContinue
                Write-Audit "OWNERSHIP_RECEIPT_CLEARED_ON_3010: Removed ownership receipt because PawnIO uninstall is pending reboot."
            }
            Write-Audit "REBOOT_REQUIRED (3010): Reboot required to complete PawnIO removal."
            $ExitCode = 3010
            break uninstLoop
        }
        if ($code -ne 0) {
            throw "manage_thermal_broker_service.ps1 -Uninstall failed with exit code $code"
        }
        $BrokerRemoved = $true
        $PawnIoRemoved = [bool]$removePawnIO
        $PawnIoPreserved = (-not $removePawnIO)
        if ($removePawnIO) {
            if (Test-Path -LiteralPath $ReceiptPath -PathType Leaf) {
                Assert-NoReparsePoint $ReceiptPath
                Remove-Item -LiteralPath $ReceiptPath -Force -ErrorAction SilentlyContinue
            }
        } elseif ($null -ne $receiptObj -and $receiptOwnedPawnIo) {
            Assert-NoReparsePoint $ReceiptPath
            $updated = [ordered]@{
                SchemaVersion         = 1
                InstalledAtUtc        = [string]$receiptObj.InstalledAtUtc
                PawnIoInstalledByPcdx = $true
                PawnIoPreExisting     = $false
                BrokerInstalledByPcdx = $false
                BrokerRemovedAtUtc    = [DateTime]::UtcNow.ToString("o")
            }
            ($updated | ConvertTo-Json -Depth 3) | Set-Content -LiteralPath $ReceiptPath -Encoding UTF8
            & $IcaclsExe $ReceiptPath /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" "*S-1-5-32-545:RX" | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "SECURITY ABORT: Failed locking updated receipt ACL '$ReceiptPath' ($LASTEXITCODE)."
            }
        } elseif (Test-Path -LiteralPath $ReceiptPath -PathType Leaf) {
            Assert-NoReparsePoint $ReceiptPath
            Remove-Item -LiteralPath $ReceiptPath -Force -ErrorAction SilentlyContinue
        }

        $brokerProgramDir = Join-Path $env:ProgramFiles "PC Detective X Thermal Broker"
        if ($null -ne (Get-Service -Name "PcdxThermalBroker" -ErrorAction SilentlyContinue)) {
            throw "POST-UNINSTALL CHECK FAILED: PcdxThermalBroker service still exists."
        }
        if (Test-Path -LiteralPath $brokerProgramDir) {
            throw "POST-UNINSTALL CHECK FAILED: Broker directory still exists at '$brokerProgramDir'."
        }
        if ($removePawnIO) {
            if ($null -ne (Get-Service -Name "PawnIO" -ErrorAction SilentlyContinue)) {
                throw "POST-UNINSTALL CHECK FAILED: PawnIO service still exists."
            }
            $dsRemain = @(Get-ChildItem -Path (Join-Path $env:SystemRoot "System32\DriverStore\FileRepository") -Directory -Filter "pawnio.inf_*" -ErrorAction SilentlyContinue)
            if ($dsRemain.Count -gt 0) {
                throw "POST-UNINSTALL CHECK FAILED: Residual PawnIO DriverStore packages remain ($($dsRemain.Count))."
            }
            $pawnProgramDir = Join-Path $env:ProgramFiles "PawnIO"
            if (Test-Path -LiteralPath $pawnProgramDir) {
                throw "POST-UNINSTALL CHECK FAILED: PawnIO directory still exists at '$pawnProgramDir'."
            }
        }
        $postSecText = Get-SecuritySnapshotText
        Write-Audit "Post-Uninstall Security: $postSecText"
        if ($postSecText -ne $preSecText) {
            throw "SECURITY ABORT: Windows security protections changed unexpectedly during uninstall!"
        }

        $RemovedCleanly = $true
        $ExitCode = 0
        Write-Audit "UNINSTALL & ROLLBACK VERIFIED CLEANLY (BrokerRemoved=$BrokerRemoved | PawnIoRemoved=$PawnIoRemoved | PawnIoPreserved=$PawnIoPreserved)."
    }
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
    Write-Audit "UNINSTALL FAILURE: $errMsg"
    Write-Audit "Exception Type  : $errType"
    Write-Audit "Error Location  : ${errFile}:Line $errLine"
    Write-Audit "Failing Line    : $errCmd"
    Write-Audit "ScriptStackTrace: $errStack"
    $ExitCode = 1
}
finally {
    if (-not [string]::IsNullOrWhiteSpace($VaultDir) -and (Test-Path -LiteralPath $VaultDir)) {
        try {
            Assert-NoReparsePoint $VaultDir
            Remove-Item -LiteralPath $VaultDir -Recurse -Force -ErrorAction SilentlyContinue
        } catch {
            Write-Audit "WARNING cleaning uninstall vault: $_"
        }
    }
    if ((-not [string]::IsNullOrWhiteSpace($TxStatusPath)) -and (Test-Path -LiteralPath $AuditLogDir)) {
        try {
            Assert-NoReparsePoint $TxStatusPath
            $txStatusObj = [ordered]@{
                TxNonce                 = $TxNonce
                ExitCode                = $ExitCode
                BrokerRemoved           = [bool]$BrokerRemoved
                PawnIoRemoved           = [bool]$PawnIoRemoved
                PawnIoPreserved         = [bool]$PawnIoPreserved
                SelectiveGuardTriggered = [bool]$SelectiveGuardTriggered
                RebootRequired          = ($ExitCode -eq 3010)
                TimestampUtc            = [DateTime]::UtcNow.ToString("o")
            }
            ($txStatusObj | ConvertTo-Json -Depth 3) | Set-Content -LiteralPath $TxStatusPath -Encoding UTF8
            if ((-not $SimulateOnly) -and (-not $PreflightStage2Only)) {
                & $IcaclsExe $TxStatusPath /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" "*S-1-5-32-545:RX" | Out-Null
            }
        } catch {
            Write-Audit "WARNING writing uninstall TxStatusPath '$TxStatusPath': $_"
        }
    }
    if ($SimulateOnly -or $PreflightStage2Only) {
        $summary = [ordered]@{
            ExitCode                = $ExitCode
            PreflightStage2Only     = [bool]$PreflightStage2Only
            PreflightPassed         = $PreflightPassed
            VaultAclProtected       = $VaultAclProtected
            ResolvedScriptsDir      = $ScriptsDir
            ResolvedStageDir        = $StageDir
            RemovedCleanly          = $RemovedCleanly
            BrokerRemoved           = $BrokerRemoved
            PawnIoRemoved           = $PawnIoRemoved
            PawnIoPreserved         = $PawnIoPreserved
            SelectiveGuardTriggered = $SelectiveGuardTriggered
            ReceiptPath             = $ReceiptPath
            TxStatusPath            = $TxStatusPath
            VaultDeleted            = ([string]::IsNullOrWhiteSpace($VaultDir) -or (-not (Test-Path -LiteralPath $VaultDir)))
            AuditLogPath            = $AuditLogPath
        }
        ($summary | ConvertTo-Json -Depth 3) | Set-Content -LiteralPath $SimJsonPath -Encoding UTF8
    }
}

exit $ExitCode
