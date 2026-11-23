<#
.SYNOPSIS
    Experimental least-privilege setup and complete removal script for the PC DETECTIVE X
    Demand-Start Thermal Broker service (`PcdxThermalBroker`).
.DESCRIPTION
    Security & Least-Privilege Guarantees:
      1. -CheckOnly is 100% read-only (safe to run as standard user with zero system changes).
      2. -Install requires explicit Administrator elevation, verifies zero active games/anti-cheat,
         requires mandatory -ExpectedBrokerSha256 matching pcdx-thermal-broker.exe, rejects any
         NTFS reparse point / junction / symlink along source or target paths, verifies SHA-256 of
         `IntelMSR.bin`, installs ONLY into Administrator-writable `%ProgramFiles%\PC Detective X Thermal Broker\`
         with explicit `icacls.exe` SYSTEM + Built-in Administrators ACLs (inheritance disabled),
         creates `PcdxThermalBroker` as `DemandStart` (NEVER `AutoStart`), verifies the actual
         HKLM `ImagePath` registry value is strictly quoted (`"$TargetExe" --service`), applies
         `SERVICE_SID_TYPE_UNRESTRICTED` (`1`) with minimal privilege (`SeChangeNotifyPrivilege` only),
         and applies least-privilege SCM SDDL granting Interactive Users ONLY `START | STOP | QUERY_STATUS`
         (`RPWPLC`) — NEVER `CHANGE_CONFIG`, `WRITE_DAC`, `WRITE_OWNER`, or `DELETE`.
         Note on `SERVICE_SID_TYPE_RESTRICTED`: Windows attaches a write-restricted token whose
         `RestrictedSids` do not appear in `\\.\PawnIO`'s `D:P(A;;GA;;;SY)(A;;GA;;;BA)` DACL,
         causing `SeAccessCheck` Pass 2 to deny access (`ERROR_ACCESS_DENIED`). `UNRESTRICTED` +
         `SeChangeNotifyPrivilege`-only keeps per-service SID isolation without weakening `\\.\PawnIO`.
      3. NEVER weakens `\\.\PawnIO` device SDDL (`SYSTEM`/`Administrators` only) and NEVER modifies
         VBS, HVCI, Secure Boot, Defender, or Vulnerable Driver Blocklist.
      4. -Uninstall rejects any NTFS reparse point before removing `%ProgramFiles%\PC Detective X Thermal Broker\`,
         cleanly stops and deletes `PcdxThermalBroker`.
         Pass -IncludePawnIO to also invoke `uninstall_pawnio_rollback.ps1 -PurgeResidualDriverStore`.
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [switch]$Install,
    [switch]$Uninstall,
    [switch]$IncludePawnIO,
    [string]$BrokerExeSource = "",
    [string]$IntelMsrSource = "",
    [string]$ExpectedBrokerSha256 = "",
    [string]$PawnIoSetupFallback = "",
    [string]$ExpectedRollbackSha256 = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.ServiceProcess

$ServiceName = "PcdxThermalBroker"
$DisplayName = "PC DETECTIVE X Read-Only Thermal Broker (On-Demand)"
$InstallDir  = Join-Path $env:ProgramFiles "PC Detective X Thermal Broker"
$TargetExe   = Join-Path $InstallDir "pcdx-thermal-broker.exe"
$TargetMod   = Join-Path $InstallDir "tools\PawnIO\modules\IntelMSR.bin"
$ExpectedIntelMsrSha256 = "30A5A302283DE1E080DFEE99E686ECA91D7E53E911095CB91A320FB961F1CE12"

# Least-privilege SDDL: Interactive Users (IU) get ONLY RP (START), WP (STOP), LC (QUERY_STATUS).
$LeastPrivilegeServiceSddl = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;RPWPLC;;;IU)"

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
    & icacls.exe @dirArgs | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "SECURITY ABORT: icacls.exe failed locking directory '$RootDir' ($LASTEXITCODE)." }

    foreach ($subDir in @(Get-ChildItem -LiteralPath $RootDir -Directory -Recurse -Force -ErrorAction SilentlyContinue)) {
        if (($subDir.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "SECURITY ABORT: Reparse point detected at '$($subDir.FullName)'."
        }
        $subArgs = @($subDir.FullName, "/inheritance:r")
        foreach ($s in $GrantSids) { $subArgs += @("/grant:r", "${s}:(OI)(CI)F") }
        & icacls.exe @subArgs | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "SECURITY ABORT: icacls.exe failed locking subdirectory '$($subDir.FullName)' ($LASTEXITCODE)." }
    }

    foreach ($file in @(Get-ChildItem -LiteralPath $RootDir -File -Recurse -Force -ErrorAction SilentlyContinue)) {
        if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "SECURITY ABORT: Reparse point detected at '$($file.FullName)'."
        }
        $fileArgs = @($file.FullName, "/inheritance:r")
        foreach ($s in $GrantSids) { $fileArgs += @("/grant:r", "${s}:F") }
        & icacls.exe @fileArgs | Out-Null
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

function Get-BrokerStatusReport {
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    $pawnSvc = Get-Service -Name "PawnIO" -ErrorAction SilentlyContinue
    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
    $regExists = Test-Path -LiteralPath $regPath
    $props = if ($regExists) { Get-ItemProperty -LiteralPath $regPath -ErrorAction SilentlyContinue } else { $null }
    $startMode = if ($null -ne $props -and $null -ne $props.PSObject.Properties["Start"]) { $props.Start } else { $null }
    $sidType   = if ($null -ne $props -and $null -ne $props.PSObject.Properties["ServiceSidType"]) { $props.ServiceSidType } else { $null }
    $reqPrivs  = if ($null -ne $props -and $null -ne $props.PSObject.Properties["RequiredPrivileges"]) { @($props.RequiredPrivileges) -join "," } else { "" }
    $imagePath = if ($null -ne $props -and $null -ne $props.PSObject.Properties["ImagePath"]) { [string]$props.ImagePath } else { "" }
    $expectedQuoted = "`"$TargetExe`" --service"
    [pscustomobject]@{
        ServiceName         = $ServiceName
        ServiceInstalled    = ($null -ne $svc)
        ServiceStatus       = if ($svc) { $svc.Status.ToString() } else { "NotInstalled" }
        PawnIoServiceStatus = if ($pawnSvc) { $pawnSvc.Status.ToString() } else { "NotInstalled" }
        StartTypeRaw        = $startMode
        ServiceSidType      = $sidType
        ExpectedSidType     = "1 (Unrestricted)"
        RequiredPrivileges  = $reqPrivs
        ImagePath           = $imagePath
        ImagePathQuoted     = ($imagePath -eq $expectedQuoted)
        AdminInstallDir     = $InstallDir
        BrokerExePresent    = (Test-Path -LiteralPath $TargetExe -PathType Leaf)
        IntelMsrPresent     = (Test-Path -LiteralPath $TargetMod -PathType Leaf)
        CleanAndRemoved     = (($null -eq $svc) -and (-not $regExists) -and (-not (Test-Path -LiteralPath $InstallDir)))
    }
}

function Assert-NoActiveGamesOrAntiCheat {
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

if ($CheckOnly -or ((-not $Install) -and (-not $Uninstall))) {
    Write-Host "=== PC DETECTIVE X DEMAND-START THERMAL BROKER STATUS (READ-ONLY) ==="
    Get-BrokerStatusReport | Format-List
    Write-Host "CHECK-ONLY MODE: Zero changes performed."
    exit 0
}

if (-not (Test-IsElevated)) {
    throw "Administrator elevation is required for -Install or -Uninstall."
}

if ($Install) {
    Assert-NoActiveGamesOrAntiCheat
    if ([string]::IsNullOrWhiteSpace($BrokerExeSource)) {
        throw "Specify -BrokerExeSource pointing to the verified pcdx-thermal-broker.exe binary."
    }
    if ([string]::IsNullOrWhiteSpace($IntelMsrSource)) {
        throw "Specify -IntelMsrSource pointing to verified IntelMSR.bin v0.2.12."
    }
    if ($ExpectedBrokerSha256 -notmatch '^[0-9A-Fa-f]{64}$') {
        throw "Specify a valid 64-hex-character -ExpectedBrokerSha256 matching pcdx-thermal-broker.exe."
    }
    if ([IO.Path]::GetFileName($BrokerExeSource) -ine "pcdx-thermal-broker.exe") {
        throw "SECURITY ABORT: BrokerExeSource filename must be pcdx-thermal-broker.exe."
    }
    if (-not (Test-Path -LiteralPath $BrokerExeSource -PathType Leaf)) {
        throw "Missing BrokerExeSource: $BrokerExeSource"
    }
    if (-not (Test-Path -LiteralPath $IntelMsrSource -PathType Leaf)) {
        throw "Missing IntelMsrSource: $IntelMsrSource"
    }

    Assert-NoReparsePoint $BrokerExeSource
    Assert-NoReparsePoint $IntelMsrSource
    Assert-NoReparsePoint $InstallDir
    Assert-NoReparsePoint (Join-Path $InstallDir "tools")
    Assert-NoReparsePoint (Join-Path $InstallDir "tools\PawnIO")
    Assert-NoReparsePoint (Split-Path -Parent $TargetMod)

    $brokerHash = (Get-FileHash -LiteralPath $BrokerExeSource -Algorithm SHA256).Hash
    if ($brokerHash -ine $ExpectedBrokerSha256) {
        throw "SECURITY ABORT: Broker EXE SHA-256 mismatch ($brokerHash != $ExpectedBrokerSha256)."
    }
    $modHash = (Get-FileHash -LiteralPath $IntelMsrSource -Algorithm SHA256).Hash
    if ($modHash -ine $ExpectedIntelMsrSha256) {
        throw "SECURITY ABORT: IntelMSR.bin SHA-256 mismatch ($modHash != $ExpectedIntelMsrSha256)."
    }

    # Stop existing broker if upgrading
    $existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($null -ne $existing -and $existing.Status -ne "Stopped") {
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 1
    }

    $dirExistedBefore = Test-Path -LiteralPath $InstallDir
    $expectedImagePath = "`"$TargetExe`" --service"
    $escapedBinPath = $expectedImagePath.Replace('"', '\"')
    $scVerb = if ($null -eq $existing) { "create" } else { "config" }
    $scArgs = "$scVerb $ServiceName binPath= `"$escapedBinPath`" start= demand DisplayName= `"$DisplayName`""

    try {
        $adminSids = @("*S-1-5-18", "*S-1-5-32-544")
        if (-not $dirExistedBefore) {
            New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
        }
        Assert-NoReparsePoint $InstallDir
        Set-ProtectedAclTree -RootDir $InstallDir -GrantSids $adminSids

        Assert-NoReparsePoint (Join-Path $InstallDir "tools")
        Assert-NoReparsePoint (Join-Path $InstallDir "tools\PawnIO")
        Assert-NoReparsePoint (Split-Path -Parent $TargetMod)
        New-Item -ItemType Directory -Path (Split-Path -Parent $TargetMod) -Force | Out-Null

        Copy-Item -LiteralPath $BrokerExeSource -Destination $TargetExe -Force
        Copy-Item -LiteralPath $IntelMsrSource  -Destination $TargetMod -Force
        Set-ProtectedAclTree -RootDir $InstallDir -GrantSids $adminSids

        Assert-NoReparsePoint $TargetExe
        Assert-NoReparsePoint $TargetMod
        Assert-ProtectedAcl $InstallDir
        Assert-ProtectedAcl $TargetExe
        Assert-ProtectedAcl $TargetMod

        # Post-lock Zero-TOCTOU SHA-256 verification on the locked destination binaries before SCM registration
        $lockedBrokerHash = (Get-FileHash -LiteralPath $TargetExe -Algorithm SHA256).Hash
        if ($lockedBrokerHash -ine $ExpectedBrokerSha256) {
            throw "SECURITY ABORT: Post-lock TargetExe SHA-256 mismatch ($lockedBrokerHash != $ExpectedBrokerSha256)."
        }
        $lockedModHash = (Get-FileHash -LiteralPath $TargetMod -Algorithm SHA256).Hash
        if ($lockedModHash -ine $ExpectedIntelMsrSha256) {
            throw "SECURITY ABORT: Post-lock TargetMod SHA-256 mismatch ($lockedModHash != $ExpectedIntelMsrSha256)."
        }

        $proc = Start-Process -FilePath "sc.exe" -ArgumentList $scArgs -NoNewWindow -Wait -PassThru
        if ($proc.ExitCode -ne 0) { throw "sc.exe $scVerb failed ($($proc.ExitCode))" }

        $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
        $actualImagePath = [string](Get-ItemProperty -LiteralPath $regPath -Name ImagePath -ErrorAction Stop).ImagePath
        if ($actualImagePath -ne $expectedImagePath) {
            throw "SECURITY ABORT: Service ImagePath was not strictly quoted ('$actualImagePath' != '$expectedImagePath')."
        }

        # Harden service identity: UNRESTRICTED per-service SID (compatible with \\.\PawnIO DACL) +
        # minimal privilege (SeChangeNotifyPrivilege only) + least-privilege Interactive User SDDL (RPWPLC only).
        & sc.exe sidtype $ServiceName unrestricted | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "sc.exe sidtype unrestricted failed ($LASTEXITCODE)" }
        & sc.exe privs $ServiceName SeChangeNotifyPrivilege | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "sc.exe privs failed ($LASTEXITCODE)" }
        & sc.exe sdset $ServiceName $LeastPrivilegeServiceSddl | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "sc.exe sdset failed ($LASTEXITCODE)" }

        $verifyProps = Get-ItemProperty -LiteralPath $regPath -ErrorAction Stop
        $vStart = if ($null -ne $verifyProps.PSObject.Properties["Start"]) { [int]$verifyProps.Start } else { -1 }
        $vSid   = if ($null -ne $verifyProps.PSObject.Properties["ServiceSidType"]) { [int]$verifyProps.ServiceSidType } else { -1 }
        $vPrivs = if ($null -ne $verifyProps.PSObject.Properties["RequiredPrivileges"]) { @($verifyProps.RequiredPrivileges) -join "," } else { "" }
        if ($vStart -ne 3) {
            throw "SECURITY ABORT: Expected Start=3 (DemandStart), got $vStart."
        }
        if ($vSid -ne 1) {
            throw "SECURITY ABORT: Expected ServiceSidType=1 (Unrestricted), got $vSid."
        }
        if ($vPrivs -ne "SeChangeNotifyPrivilege") {
            throw "SECURITY ABORT: Expected RequiredPrivileges=SeChangeNotifyPrivilege, got '$vPrivs'."
        }
    } catch {
        if ($null -eq $existing) {
            & sc.exe delete $ServiceName 2>$null | Out-Null
            if (-not $dirExistedBefore -and (Test-Path -LiteralPath $InstallDir -PathType Container)) {
                try {
                    Assert-NoReparsePoint $InstallDir
                    Remove-Item -LiteralPath $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
                } catch {
                    Write-Warning "Rollback directory cleanup skipped safely: $_"
                }
            }
        }
        throw
    }

    $pawnCheck = Get-Service -Name "PawnIO" -ErrorAction SilentlyContinue
    if ($null -eq $pawnCheck -or $pawnCheck.Status -ne "Running") {
        Write-Warning "PawnIO kernel driver is not currently running; broker will stay stopped until official signed PawnIO v2.2.0 is installed."
    }

    Write-Host "=== DEMAND-START THERMAL BROKER INSTALLED (STOPPED / ON-DEMAND) ==="
    Get-BrokerStatusReport | Format-List
    exit 0
}

if ($Uninstall) {
    Assert-NoActiveGamesOrAntiCheat
    $existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($null -ne $existing) {
        if ($existing.Status -ne "Stopped") {
            Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 1
        }
        & sc.exe delete $ServiceName | Out-Null
        if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1072) {
            throw "sc.exe delete $ServiceName failed ($LASTEXITCODE)"
        }
        Start-Sleep -Seconds 1
    }
    if (Test-Path -LiteralPath $InstallDir -PathType Container) {
        Assert-NoReparsePoint $InstallDir
        Remove-Item -LiteralPath $InstallDir -Recurse -Force
    }
    $rbCode = 0
    if ($IncludePawnIO) {
        $rb = Join-Path $PSScriptRoot "uninstall_pawnio_rollback.ps1"
        if (-not (Test-Path -LiteralPath $rb -PathType Leaf)) {
            throw "Missing PawnIO rollback script at $rb"
        }
        Assert-NoReparsePoint $rb
        if (-not [string]::IsNullOrWhiteSpace($ExpectedRollbackSha256)) {
            if ($ExpectedRollbackSha256 -notmatch '^[0-9A-Fa-f]{64}$') {
                throw "Invalid -ExpectedRollbackSha256 format."
            }
            $rbHash = (Get-FileHash -LiteralPath $rb -Algorithm SHA256).Hash
            if ($rbHash -ine $ExpectedRollbackSha256) {
                throw "SECURITY ABORT: uninstall_pawnio_rollback.ps1 SHA-256 mismatch ($rbHash != $ExpectedRollbackSha256)."
            }
        }
        if (-not [string]::IsNullOrWhiteSpace($PawnIoSetupFallback)) {
            & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $rb -PurgeResidualDriverStore -FallbackSetupExe $PawnIoSetupFallback
        } else {
            & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $rb -PurgeResidualDriverStore
        }
        $rbCode = $LASTEXITCODE
        if ($rbCode -eq 3010) {
            Write-Warning "PawnIO rollback requested REBOOT (ExitCode=3010)."
        } elseif ($rbCode -ne 0) {
            throw "PawnIO rollback exited with $rbCode"
        }
    }
    Write-Host "=== DEMAND-START THERMAL BROKER REMOVED ==="
    Get-BrokerStatusReport | Format-List
    if ($rbCode -eq 3010) { exit 3010 }
    exit 0
}
