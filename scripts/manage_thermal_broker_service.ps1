<#
.SYNOPSIS
    Experimental least-privilege setup and complete removal script for the PC DETECTIVE X
    Demand-Start Thermal Broker service (`PcdxThermalBroker`).
.DESCRIPTION
    Security & Least-Privilege Guarantees:
      1. -CheckOnly is 100% read-only (safe to run as standard user with zero system changes).
      2. -Install requires explicit Administrator elevation, verifies zero active games/anti-cheat,
         installs ONLY into Administrator-writable `%ProgramFiles%\PC Detective X Thermal Broker\`
         (eliminating user-writable binary-replacement LPE), verifies SHA-256 of `IntelMSR.bin`,
         registers `PcdxThermalBroker` as `DemandStart` (NEVER `AutoStart`), applies
         `SERVICE_SID_TYPE_RESTRICTED`, drops unnecessary privileges (`SeChangeNotifyPrivilege` only),
         and applies least-privilege SCM SDDL granting Interactive Users ONLY `START | STOP | QUERY_STATUS`
         (`RPWPLC`) — NEVER `CHANGE_CONFIG`, `WRITE_DAC`, `WRITE_OWNER`, or `DELETE`.
      3. NEVER weakens `\\.\PawnIO` device SDDL (`SYSTEM`/`Administrators` only) and NEVER modifies
         VBS, HVCI, Secure Boot, Defender, or Vulnerable Driver Blocklist.
      4. -Uninstall cleanly stops and deletes `PcdxThermalBroker` and `%ProgramFiles%\PC Detective X Thermal Broker\`.
         Pass -IncludePawnIO to also invoke `uninstall_pawnio_rollback.ps1 -PurgeResidualDriverStore`.
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [switch]$Install,
    [switch]$Uninstall,
    [switch]$IncludePawnIO,
    [string]$BrokerExeSource = "",
    [string]$IntelMsrSource = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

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

function Get-BrokerStatusReport {
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
    $regExists = Test-Path -LiteralPath $regPath
    $startMode = if ($regExists) { (Get-ItemProperty -LiteralPath $regPath -ErrorAction SilentlyContinue).Start } else { $null }
    $sidType   = if ($regExists) { (Get-ItemProperty -LiteralPath $regPath -ErrorAction SilentlyContinue).ServiceSidType } else { $null }
    $reqPrivs  = if ($regExists) { @((Get-ItemProperty -LiteralPath $regPath -ErrorAction SilentlyContinue).RequiredPrivileges) -join "," } else { "" }
    [pscustomobject]@{
        ServiceName         = $ServiceName
        ServiceInstalled    = ($null -ne $svc)
        ServiceStatus       = if ($svc) { $svc.Status.ToString() } else { "NotInstalled" }
        StartTypeRaw        = $startMode
        ServiceSidType      = $sidType
        RequiredPrivileges  = $reqPrivs
        AdminInstallDir     = $InstallDir
        BrokerExePresent    = (Test-Path -LiteralPath $TargetExe -PathType Leaf)
        IntelMsrPresent     = (Test-Path -LiteralPath $TargetMod -PathType Leaf)
        CleanAndRemoved     = (($null -eq $svc) -and (-not $regExists) -and (-not (Test-Path -LiteralPath $InstallDir)))
    }
}

function Assert-NoActiveGamesOrAntiCheat {
    $procPattern = '(?i)^(rob run|easyanticheat.*|vgc|vgtray|vanguard.*|faceit.*|beservice|bedaisy|battleye.*|ricochet.*|eaanticheat.*|esportal.*|eseaclient.*|cs2|valorant.*|overwatch|cod|r5apex|fortnite.*|tslgame)$'
    $drvPattern  = '(?i)^(easyanticheat.*|eac_.*|eaanticheat.*|vgk|vanguard.*|faceit.*|bedaisy|battleye.*|ricochet.*|randgrid|atvi.*|eseadriver.*|xhunter1|hoyokprotect.*)$'
    $procs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match $procPattern })
    if ($procs.Count -gt 0) {
        $list = ($procs | ForEach-Object { "$($_.ProcessName) (PID $($_.Id))" }) -join ", "
        throw "ABORTED: Close active game/anti-cheat processes first: $list"
    }
    $drvs = @(Get-CimInstance -ClassName Win32_SystemDriver -ErrorAction Stop | Where-Object {
        ($_.State -eq "Running" -or $_.State -eq "Start Pending") -and ($_.Name -match $drvPattern)
    })
    if ($drvs.Count -gt 0) {
        $list = ($drvs | ForEach-Object { "$($_.Name) [$($_.State)]" }) -join ", "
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
    if (-not (Test-Path -LiteralPath $BrokerExeSource -PathType Leaf)) {
        throw "Missing BrokerExeSource: $BrokerExeSource"
    }
    if (-not (Test-Path -LiteralPath $IntelMsrSource -PathType Leaf)) {
        throw "Missing IntelMsrSource: $IntelMsrSource"
    }
    $modHash = (Get-FileHash -LiteralPath $IntelMsrSource -Algorithm SHA256).Hash
    if ($modHash -ne $ExpectedIntelMsrSha256) {
        throw "SECURITY ABORT: IntelMSR.bin SHA-256 mismatch ($modHash != $ExpectedIntelMsrSha256)."
    }

    # Stop existing broker if upgrading
    $existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($null -ne $existing -and $existing.Status -ne "Stopped") {
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 1
    }

    New-Item -ItemType Directory -Path (Split-Path -Parent $TargetMod) -Force | Out-Null
    Copy-Item -LiteralPath $BrokerExeSource -Destination $TargetExe -Force
    Copy-Item -LiteralPath $IntelMsrSource  -Destination $TargetMod -Force

    $binPath = "`"$TargetExe`" --service"
    if ($null -eq $existing) {
        & sc.exe create $ServiceName binPath= $binPath start= demand DisplayName= $DisplayName | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "sc.exe create failed ($LASTEXITCODE)" }
    } else {
        & sc.exe config $ServiceName binPath= $binPath start= demand DisplayName= $DisplayName | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "sc.exe config failed ($LASTEXITCODE)" }
    }

    # Harden service identity: RESTRICTED SID + minimal privileges + least-privilege Interactive User SDDL (RPWPLC only)
    & sc.exe sidtype $ServiceName restricted | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sc.exe sidtype restricted failed ($LASTEXITCODE)" }
    & sc.exe privs $ServiceName SeChangeNotifyPrivilege | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sc.exe privs failed ($LASTEXITCODE)" }
    & sc.exe sdset $ServiceName $LeastPrivilegeServiceSddl | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sc.exe sdset failed ($LASTEXITCODE)" }

    Write-Host "=== DEMAND-START THERMAL BROKER INSTALLED (STOPPED / ON-DEMAND) ==="
    Get-BrokerStatusReport | Format-List
    exit 0
}

if ($Uninstall) {
    $existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($null -ne $existing) {
        if ($existing.Status -ne "Stopped") {
            Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 1
        }
        & sc.exe delete $ServiceName | Out-Null
        Start-Sleep -Seconds 1
    }
    if (Test-Path -LiteralPath $InstallDir -PathType Container) {
        Remove-Item -LiteralPath $InstallDir -Recurse -Force
    }
    if ($IncludePawnIO) {
        $rb = Join-Path $PSScriptRoot "uninstall_pawnio_rollback.ps1"
        if (-not (Test-Path -LiteralPath $rb -PathType Leaf)) {
            throw "Missing PawnIO rollback script at $rb"
        }
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $rb -PurgeResidualDriverStore
        if ($LASTEXITCODE -ne 0) { throw "PawnIO rollback exited with $LASTEXITCODE" }
    }
    Write-Host "=== DEMAND-START THERMAL BROKER REMOVED ==="
    Get-BrokerStatusReport | Format-List
    exit 0
}
