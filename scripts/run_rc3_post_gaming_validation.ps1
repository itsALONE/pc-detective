<#
.SYNOPSIS
    Non-privileged post-gaming RC3 Release validation runner for PC DETECTIVE X v6.17.
.DESCRIPTION
    Hard Safety & Cleanliness Guarantees:
      - Must run as a STANDARD (non-elevated) user; aborts (exit 3) if elevated.
      - Checks running games and anti-cheat processes/kernel drivers immediately via fast
        ToolHelp/Get-Process + ServiceController::GetDevices(). Aborts cleanly with exit 2
        (`GAMING_SAFE_ABORT`) while ROB RUN, EasyAntiCheat, Vanguard, FACEIT, BattlEye, etc. run.
      - NEVER installs PawnIO, NEVER registers PcdxThermalBroker, NEVER triggers UAC, and
        preserves all stable releases, earlier installers, scripts, and user AppData untouched.
      - Supports -CheckGateOnly to verify the non-privileged + game/anti-cheat guard safely
        during active gameplay without building or launching DX12 GUI.
#>
[CmdletBinding()]
param(
    [string]$IsccPath = "C:\Users\iitsa\.gemini\antigravity\brain\cfa03bf4-448c-4abb-bf49-cef2f7874245\scratch\inno_tool\is6\ISCC.exe",
    [string]$ReleaseVersion = "6.17.0-exp-rc3",
    [switch]$UpdatePinnedBrokerHash,
    [switch]$CheckGateOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.ServiceProcess

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$ScExe    = Join-Path $env:SystemRoot "System32\sc.exe"
$PnpUtil  = Join-Path $env:SystemRoot "System32\pnputil.exe"
$PsExe    = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"

function Test-IsElevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Find-ActiveGamesOrAntiCheat {
    $procPattern = '(?i)^(rob run|easyanticheat.*|vgc|vgtray|vanguard.*|faceit.*|beservice|bedaisy|battleye.*|ricochet.*|eaanticheat.*|esportal.*|eseaclient.*|cs2|valorant.*|overwatch|cod|r5apex|fortnite.*|tslgame|pubg|eldenring|cyberpunk2077)$'
    $drvPattern  = '(?i)^(easyanticheat.*|eac_.*|eaanticheat.*|vgk|vanguard.*|faceit.*|bedaisy|battleye.*|ricochet.*|randgrid|atvi.*|eseadriver.*|xhunter1|hoyokprotect.*)$'
    $dispPattern = '(?i)(easy\s*anti-?cheat|vanguard|battleye|faceit|ricochet|ea\s*anticheat)'
    $hits = New-Object System.Collections.Generic.List[string]

    foreach ($p in @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match $procPattern })) {
        $hits.Add("Process:$($p.ProcessName)(PID $($p.Id))")
    }
    foreach ($d in @([System.ServiceProcess.ServiceController]::GetDevices() | Where-Object {
        ($_.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Running -or
         $_.Status -eq [System.ServiceProcess.ServiceControllerStatus]::StartPending) -and (
            ($_.ServiceName -match $drvPattern) -or ($_.DisplayName -match $dispPattern)
        )
    })) {
        $hits.Add("Driver:$($d.ServiceName)[$($d.Status)]")
    }
    return @($hits | Sort-Object -Unique)
}

function Get-DriverStorePawnIoCount {
    $ds = @(& $PnpUtil /enum-drivers 2>$null | Where-Object { $_ -match '(?i)pawnio' })
    $repoMatches = @(Get-ChildItem -Path (Join-Path $env:SystemRoot "System32\DriverStore\FileRepository") -Directory -Filter "pawnio.inf_*" -ErrorAction SilentlyContinue)
    return [Math]::Max($ds.Count, $repoMatches.Count)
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

function Assert-ServiceAbsent1060 {
    param([Parameter(Mandatory = $true)][string]$ServiceName)
    $null = & $ScExe query $ServiceName 2>&1
    if ($LASTEXITCODE -ne 1060) {
        throw "BASELINE VIOLATION: Service '$ServiceName' returned sc.exe query exit code $LASTEXITCODE (expected 1060 absent)."
    }
}

function Assert-Sha256SumsMatch {
    param([Parameter(Mandatory = $true)][string]$AppDir)
    $sumsPath = Join-Path $AppDir "SHA256SUMS.txt"
    if (-not (Test-Path -LiteralPath $sumsPath -PathType Leaf)) {
        throw "Missing SHA256SUMS.txt in '$AppDir'."
    }
    $lines = Get-Content -LiteralPath $sumsPath | Where-Object { $_ -match '^[0-9A-Fa-f]{64}\s+\*?(.+)$' }
    $total = 0; $matched = 0
    foreach ($ln in $lines) {
        if ($ln -match '^([0-9A-Fa-f]{64})\s+\*?(.+)$') {
            $total++
            $exp = $Matches[1].ToUpperInvariant()
            $rel = $Matches[2].Trim()
            $target = Join-Path $AppDir $rel
            if (-not (Test-Path -LiteralPath $target -PathType Leaf)) {
                throw "Missing installed file '$rel' in '$AppDir'."
            }
            $act = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToUpperInvariant()
            if ($act -ne $exp) {
                throw "SHA256SUMS mismatch for '$rel': expected $exp, got $act."
            }
            $matched++
        }
    }
    if ($total -eq 0 -or $matched -ne $total) {
        throw "SHA256SUMS verification incomplete ($matched/$total)."
    }
    return "$matched/$total"
}

function Measure-Dx12GuiLaunch {
    param(
        [Parameter(Mandatory = $true)][string]$AppExe,
        [Parameter(Mandatory = $true)][string]$DataDir,
        [Parameter(Mandatory = $true)][string]$LaunchLabel,
        [string]$ExpectedLanguage = ""
    )
    if (-not [string]::IsNullOrWhiteSpace($ExpectedLanguage)) {
        $sf = Join-Path $DataDir "settings.json"
        if (Test-Path -LiteralPath $sf -PathType Leaf) {
            $obj = Get-Content -LiteralPath $sf -Raw | ConvertFrom-Json
            if ($obj.language -ne $ExpectedLanguage) {
                $obj.language = $ExpectedLanguage
                ($obj | ConvertTo-Json -Depth 6) | Set-Content -LiteralPath $sf -Encoding UTF8
            }
        }
    }
    $prevDataDir = $env:PCDX_DATA_DIR
    $proc = $null
    try {
        $env:PCDX_DATA_DIR = $DataDir
        $proc = Start-Process -FilePath $AppExe -WorkingDirectory (Split-Path -Parent $AppExe) -PassThru
        Start-Sleep -Seconds 5
        $proc.Refresh()
        if ($proc.HasExited) {
            throw "[$LaunchLabel] pc-detective-x.exe exited unexpectedly early with ExitCode=$($proc.ExitCode)."
        }
        $wsMb   = [math]::Round($proc.WorkingSet64 / 1MB, 2)
        $privMb = [math]::Round($proc.PrivateMemorySize64 / 1MB, 2)
        $cpuSec = [math]::Round($proc.TotalProcessorTime.TotalSeconds, 3)

        $closed = $proc.CloseMainWindow()
        $exitedClean = $proc.WaitForExit(8000)
        if (-not $exitedClean) {
            Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
            throw "[$LaunchLabel] GUI did not exit cleanly within 8s after CloseMainWindow()."
        }
        if ($proc.ExitCode -ne 0) {
            throw "[$LaunchLabel] GUI exited with non-zero ExitCode=$($proc.ExitCode)."
        }
        Start-Sleep -Milliseconds 600
        $leftover = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match '^(pc-detective-x|pcdx-|PresentMon)' })
        if ($leftover.Count -gt 0) {
            $names = ($leftover | ForEach-Object { "$($_.ProcessName)($($_.Id))" }) -join ", "
            throw "[$LaunchLabel] Leftover background processes after exit: $names"
        }
        $diagLog = Join-Path $DataDir "logs\pcdx_startup.log"
        $diagText = if (Test-Path -LiteralPath $diagLog -PathType Leaf) { Get-Content -LiteralPath $diagLog -Raw } else { "" }
        return [ordered]@{
            Label           = $LaunchLabel
            ExitCode        = $proc.ExitCode
            WorkingSetMB    = $wsMb
            PrivateMemoryMB = $privMb
            CpuSeconds      = $cpuSec
            CloseWindowSent = $closed
            Dx12Logged      = ($diagText -match '(?i)Dx12|D3D12')
            LeftoverProcs   = 0
        }
    } finally {
        if ($null -eq $prevDataDir) { Remove-Item Env:PCDX_DATA_DIR -ErrorAction SilentlyContinue } else { $env:PCDX_DATA_DIR = $prevDataDir }
    }
}

# --- Hard Gate 1: Strictly non-privileged ---
if (Test-IsElevated) {
    Write-Error "SECURITY ABORT: run_rc3_post_gaming_validation.ps1 MUST run as a non-elevated standard user (never Administrator)."
    exit 3
}

# --- Hard Gate 2: Active game / anti-cheat detection ---
$activeBlockers = @(Find-ActiveGamesOrAntiCheat)
if ($activeBlockers.Count -gt 0) {
    Write-Output ("GAMING_SAFE_ABORT: Active game/anti-cheat detected (" + ($activeBlockers -join ", ") + "). Deferring builds, installer tests, and DX12 GUI until gameplay ends.")
    exit 2
}

if ($CheckGateOnly) {
    Write-Output "POST_GAMING_GATE_CLEAR: Standard user verified and zero active games/anti-cheat detected."
    exit 0
}

# --- Full Post-Gaming Non-Privileged RC3 Pipeline ---
Assert-ServiceAbsent1060 "PawnIO"
Assert-ServiceAbsent1060 "PcdxThermalBroker"
if ((Get-DriverStorePawnIoCount) -ne 0) {
    throw "BASELINE VIOLATION: Residual PawnIO DriverStore packages exist before validation."
}

$PreSecText = Get-SecuritySnapshotText
$PreservedPaths = @(
    (Join-Path $RepoRoot "dist\PCDetectiveX_V6158\pc-detective-x.exe"),
    (Join-Path $RepoRoot "dist\installer_output\PCDetectiveX-6.16.0-rc1-Setup.exe"),
    (Join-Path $RepoRoot "dist\installer_output\PCDetectiveX-6.17.0-exp-broker-Setup.exe"),
    (Join-Path $RepoRoot "dist\installer_output\PCDetectiveX-6.17.0-exp-rc2-Setup.exe"),
    (Join-Path $RepoRoot "scripts\manage_thermal_broker_service.ps1"),
    (Join-Path $RepoRoot "scripts\uninstall_pawnio_rollback.ps1")
)
$RealSettingsPath = Join-Path $env:LOCALAPPDATA "PCDetectiveX\data\settings.json"
$PreHashes = [ordered]@{}
foreach ($p in ($PreservedPaths + @($RealSettingsPath))) {
    $PreHashes[$p] = if (Test-Path -LiteralPath $p -PathType Leaf) {
        (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToUpperInvariant()
    } else {
        "ABSENT"
    }
}

Push-Location $RepoRoot
$TempRoot = Join-Path ([IO.Path]::GetTempPath()) ("PCDX_RC3_E2E_" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
$SummaryOut = Join-Path ([IO.Path]::GetTempPath()) "PCDX_RC3_Validation_Summary.json"

try {
    Write-Output "=== 1. CARGO FMT, CLIPPY & UNIT TESTS ==="
    & cargo fmt -- --check
    if ($LASTEXITCODE -ne 0) { throw "cargo fmt -- --check failed ($LASTEXITCODE)" }
    & cargo clippy --all-targets -- -D warnings
    if ($LASTEXITCODE -ne 0) { throw "cargo clippy failed ($LASTEXITCODE)" }
    & cargo test --test thermal_broker_exp_test
    if ($LASTEXITCODE -ne 0) { throw "thermal_broker_exp_test failed ($LASTEXITCODE)" }
    & cargo test --test native_cpu_sensor_poc_test
    if ($LASTEXITCODE -ne 0) { throw "native_cpu_sensor_poc_test failed ($LASTEXITCODE)" }

    Write-Output "=== 2. CARGO RELEASE BUILD & PINNED BROKER HASH CHECK ==="
    & cargo build --release --bins
    if ($LASTEXITCODE -ne 0) { throw "cargo build --release --bins failed ($LASTEXITCODE)" }

    $BrokerReleaseExe = Join-Path $RepoRoot "target\release\pcdx-thermal-broker.exe"
    $BrokerReleaseSha = (Get-FileHash -LiteralPath $BrokerReleaseExe -Algorithm SHA256).Hash.ToUpperInvariant()
    $InstallTxPath    = Join-Path $RepoRoot "scripts\controlled_broker_install_tx.ps1"
    $InstallTxContent = Get-Content -LiteralPath $InstallTxPath -Raw
    if ($InstallTxContent -match '\$ExpectedBrokerSha256\s*=\s*"([0-9A-Fa-f]{64})"') {
        $CurrentPinned = $Matches[1].ToUpperInvariant()
        if ($CurrentPinned -ne $BrokerReleaseSha) {
            if ($UpdatePinnedBrokerHash) {
                $updatedTx = $InstallTxContent -replace '(\$ExpectedBrokerSha256\s*=\s*")[0-9A-Fa-f]{64}(")', "`${1}$BrokerReleaseSha`$2"
                [IO.File]::WriteAllText($InstallTxPath, $updatedTx, [Text.UTF8Encoding]::new($false))
                Write-Output "Updated `$ExpectedBrokerSha256 in controlled_broker_install_tx.ps1 -> $BrokerReleaseSha"
            } else {
                throw "Broker EXE SHA-256 changed ($CurrentPinned -> $BrokerReleaseSha). Re-run with -UpdatePinnedBrokerHash to synchronize controlled_broker_install_tx.ps1."
            }
        }
    }

    Write-Output "=== 3. PACKAGE $ReleaseVersion SETUP.EXE ==="
    & $PsExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $RepoRoot "scripts\package_exp_broker_installer.ps1") `
        -ReleaseVersion $ReleaseVersion -IsccPath $IsccPath
    if ($LASTEXITCODE -ne 0) { throw "package_exp_broker_installer.ps1 failed ($LASTEXITCODE)" }

    $Rc3SetupExe = Join-Path $RepoRoot "dist\installer_output\PCDetectiveX-$ReleaseVersion-Setup.exe"
    $Rc3SetupSha = (Get-FileHash -LiteralPath $Rc3SetupExe -Algorithm SHA256).Hash.ToUpperInvariant()
    $Rc3SetupLen = (Get-Item -LiteralPath $Rc3SetupExe).Length
    $Rc3StageDir = Join-Path $RepoRoot "dist\PCDetectiveX_617_EXP_RC3_STAGE"

    Write-Output "=== 4. FULL 29-SCENARIO TRANSACTIONAL SECURITY SUITE ==="
    & $PsExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $RepoRoot "tests\broker_install_tx_simulation.ps1") -StageDir $Rc3StageDir
    if ($LASTEXITCODE -ne 0) { throw "broker_install_tx_simulation.ps1 failed ($LASTEXITCODE)" }

    Write-Output "=== 5. REAL NON-PRIVILEGED RC3 INSTALLER E2E TESTS ==="
    New-Item -ItemType Directory -Path $TempRoot -Force | Out-Null
    $AppFresh    = Join-Path $TempRoot "AppFresh"
    $AppSilentAc = Join-Path $TempRoot "AppSilentTask"
    $AppUpgrade  = Join-Path $TempRoot "AppUpgrade"
    $DataUpg     = Join-Path $TempRoot "DataUpgrade"
    $DataDis     = Join-Path $TempRoot "DataDisable"
    New-Item -ItemType Directory -Path $DataUpg, $DataDis -Force | Out-Null

    # E2E-1: Fresh install without PawnIO
    $pE1 = Start-Process -FilePath $Rc3SetupExe -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/NOICONS',"/DIR=`"$AppFresh`"") -Wait -PassThru
    if ($pE1.ExitCode -ne 0) { throw "E2E-1 fresh install failed: $($pE1.ExitCode)" }
    $e1Sums = Assert-Sha256SumsMatch $AppFresh
    $e1Files = @(Get-ChildItem -Path $AppFresh -Recurse -File)
    $e1Mb = [math]::Round((($e1Files | Measure-Object -Property Length -Sum).Sum) / 1MB, 2)
    Assert-ServiceAbsent1060 "PawnIO"
    Assert-ServiceAbsent1060 "PcdxThermalBroker"

    # E2E-2: Explicit rejection of silent PawnIO installation (/TASKS="enablebroker")
    $pE2 = Start-Process -FilePath $Rc3SetupExe -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/NOICONS','/TASKS="enablebroker"',"/DIR=`"$AppSilentAc`"") -Wait -PassThru
    if ($pE2.ExitCode -ne 0) { throw "E2E-2 silent-consent test failed: $($pE2.ExitCode)" }
    Assert-ServiceAbsent1060 "PawnIO"
    Assert-ServiceAbsent1060 "PcdxThermalBroker"
    if ((Get-DriverStorePawnIoCount) -ne 0) { throw "E2E-2 FAILED: DriverStore PawnIO appeared during silent /TASKS=enablebroker!" }
    $pE2Un = Start-Process -FilePath (Join-Path $AppSilentAc "unins000.exe") -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
    if ($pE2Un.ExitCode -ne 0) { throw "E2E-2 uninstall failed: $($pE2Un.ExitCode)" }

    # E2E-3: Real Upgrade from earlier RC2 -> RC3 + UTF-8 BOM & config preservation + selective disable
    $Rc2SetupExe = Join-Path $RepoRoot "dist\installer_output\PCDetectiveX-6.17.0-exp-rc2-Setup.exe"
    $pRc2 = Start-Process -FilePath $Rc2SetupExe -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/NOICONS',"/DIR=`"$AppUpgrade`"") -Wait -PassThru
    if ($pRc2.ExitCode -ne 0) { throw "E2E-3 RC2 base install failed: $($pRc2.ExitCode)" }

    $seedJson = @'
{
  "language": "Arabic",
  "mode": "Eco",
  "view_mode": "Advanced",
  "retention_hours": 120,
  "hwinfo_cpu_temp_enabled": false,
  "custom_user_key": "keep_me"
}
'@
    $UpgSettings = Join-Path $DataUpg "settings.json"
    [IO.File]::WriteAllText($UpgSettings, $seedJson, [Text.UTF8Encoding]::new($true))

    $prevEnv = $env:PCDX_DATA_DIR
    try {
        $env:PCDX_DATA_DIR = $DataUpg
        $pEn = Start-Process -FilePath (Join-Path $AppUpgrade "pc-detective-x.exe") -ArgumentList @('--enable-authorized-thermal-broker') -NoNewWindow -Wait -PassThru
        if ($pEn.ExitCode -ne 0) { throw "E2E-3 enable config failed: $($pEn.ExitCode)" }
    } finally {
        if ($null -eq $prevEnv) { Remove-Item Env:PCDX_DATA_DIR -ErrorAction SilentlyContinue } else { $env:PCDX_DATA_DIR = $prevEnv }
    }

    $pUpg = Start-Process -FilePath $Rc3SetupExe -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/NOICONS',"/DIR=`"$AppUpgrade`"") -Wait -PassThru
    if ($pUpg.ExitCode -ne 0) { throw "E2E-3 upgrade RC2->RC3 failed: $($pUpg.ExitCode)" }
    $e3Sums = Assert-Sha256SumsMatch $AppUpgrade
    $upgObj = Get-Content -LiteralPath $UpgSettings -Raw | ConvertFrom-Json
    if (-not ($upgObj.native_thermal_broker_enabled -and $upgObj.language -eq "Arabic" -and $upgObj.mode -eq "Eco" -and $upgObj.view_mode -eq "Advanced" -and $upgObj.retention_hours -eq 120 -and $upgObj.custom_user_key -eq "keep_me")) {
        throw "E2E-3 settings preservation check failed after RC2->RC3 upgrade."
    }

    # E2E-3b: Selective disable config verification BEFORE GUI launch (since GUI Save drops unknown keys like custom_user_key)
    $DisSettings = Join-Path $DataDis "settings.json"
    Copy-Item -LiteralPath $UpgSettings -Destination $DisSettings -Force
    try {
        $env:PCDX_DATA_DIR = $DataDis
        $pDis = Start-Process -FilePath (Join-Path $AppUpgrade "pc-detective-x.exe") -ArgumentList @('--disable-thermal-broker-config') -NoNewWindow -Wait -PassThru
        if ($pDis.ExitCode -ne 0) { throw "E2E-3 disable config failed: $($pDis.ExitCode)" }
    } finally {
        if ($null -eq $prevEnv) { Remove-Item Env:PCDX_DATA_DIR -ErrorAction SilentlyContinue } else { $env:PCDX_DATA_DIR = $prevEnv }
    }
    $disObj = Get-Content -LiteralPath $DisSettings -Raw | ConvertFrom-Json
    if ($disObj.native_thermal_broker_enabled -ne $false -or $disObj.language -ne "Arabic" -or $disObj.mode -ne "Eco" -or $disObj.custom_user_key -ne "keep_me") {
        throw "Selective disable failed or clobbered settings."
    }

    # E2E-4: Live DX12 GUI Launch #1 (Arabic) & Launch #2 (English) + resource measurement + persistence + zero leftovers
    $launch1 = Measure-Dx12GuiLaunch -AppExe (Join-Path $AppUpgrade "pc-detective-x.exe") -DataDir $DataUpg -LaunchLabel "Launch1_Arabic"
    $launch2 = Measure-Dx12GuiLaunch -AppExe (Join-Path $AppUpgrade "pc-detective-x.exe") -DataDir $DataUpg -LaunchLabel "Launch2_English" -ExpectedLanguage "English"
    $afterGuiObj = Get-Content -LiteralPath $UpgSettings -Raw | ConvertFrom-Json
    if ($afterGuiObj.language -ne "English" -or $afterGuiObj.mode -ne "Eco" -or $afterGuiObj.view_mode -ne "Advanced" -or $afterGuiObj.retention_hours -ne 120) {
        throw "E2E-4 persistence check failed across live DX12 GUI launches."
    }

    # E2E-5: Clean uninstall both test installs
    foreach ($dir in @($AppFresh, $AppUpgrade)) {
        $pUn = Start-Process -FilePath (Join-Path $dir "unins000.exe") -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
        if ($pUn.ExitCode -ne 0) { throw "Uninstall failed for '$dir': $($pUn.ExitCode)" }
        Start-Sleep -Milliseconds 400
        if (Test-Path -LiteralPath $dir) { throw "App dir not cleanly removed: $dir" }
    }
    if (-not (Test-Path -LiteralPath $UpgSettings)) { throw "Isolated user settings were deleted on uninstall!" }

    # Final Preservation, Service & Security Audit
    Assert-ServiceAbsent1060 "PawnIO"
    Assert-ServiceAbsent1060 "PcdxThermalBroker"
    if ((Get-DriverStorePawnIoCount) -ne 0) { throw "Final check FAILED: DriverStore PawnIO packages found!" }
    $PostSecText = Get-SecuritySnapshotText
    if ($PostSecText -ne $PreSecText) { throw "Windows Security changed unexpectedly! Pre=[$PreSecText] Post=[$PostSecText]" }
    foreach ($p in $PreHashes.Keys) {
        $act = if (Test-Path -LiteralPath $p -PathType Leaf) { (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToUpperInvariant() } else { "ABSENT" }
        if ($act -ne $PreHashes[$p]) {
            throw "Preserved file hash changed for '$p': $($PreHashes[$p]) -> $act"
        }
    }

    $summary = [ordered]@{
        CompletedAtUtc        = [DateTime]::UtcNow.ToString("o")
        ReleaseVersion        = $ReleaseVersion
        SetupExe              = $Rc3SetupExe
        SetupSizeBytes        = $Rc3SetupLen
        SetupSha256           = $Rc3SetupSha
        FreshFileCount        = $e1Files.Count
        FreshTotalMB          = $e1Mb
        FreshShaSums          = $e1Sums
        UpgradeShaSums        = $e3Sums
        SilentPawnIoBlocked   = $true
        Launch1               = $launch1
        Launch2               = $launch2
        SecuritySnapshot      = $PostSecText
        PreservedHashesIntact = $true
    }
    ($summary | ConvertTo-Json -Depth 5) | Set-Content -LiteralPath $SummaryOut -Encoding UTF8
    Write-Output "=== RC3 POST-GAMING VALIDATION COMPLETE (ALL CHECKS PASSED) ==="
    Write-Output ($summary | ConvertTo-Json -Depth 5)
}
finally {
    Pop-Location
    if (Test-Path -LiteralPath $TempRoot) {
        Remove-Item -LiteralPath $TempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
