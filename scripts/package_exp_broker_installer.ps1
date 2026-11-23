<#
.SYNOPSIS
    Packages the experimental PC DETECTIVE X v6.17.0 Demand-Start Thermal Broker stage bundle and
    compiles a unified Arabic/English single-file Windows Setup.exe (optional broker/PawnIO OFF by default).
.DESCRIPTION
    Hard safety guarantees:
      - NEVER touches PCDetectiveX_V6158, PCDetectiveX_NativeSensor_RC_STAGE, PCDetectiveX_ThermalBroker_EXP_TEST,
        PCDetectiveX-6.16.0-rc1-Setup.exe, backups, real AppData, or host Windows services/drivers.
      - Verifies asInvoker + zero VCRUNTIME140.dll imports on all release binaries.
      - Verifies pinned SHA-256 & Authenticode on PawnIO_setup.exe, IntelMSR.bin, manage_thermal_broker_service.ps1,
        and uninstall_pawnio_rollback.ps1, and verifies controlled_broker_install_tx.ps1 pins the exact broker EXE hash.
      - Compiles Inno Setup 6 project with compile-time SHA-256 constants and verifies output Setup.exe manifest.
#>
[CmdletBinding()]
param(
    [string]$OutDir = "",
    [string]$IsccPath = "",
    [string]$ReleaseVersion = "6.17.0-exp-rc3",
    [string]$PawnIoSetupPath = "",
    [string]$IntelMsrBinPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($ReleaseVersion -in @("6.16.0-rc1", "6.17.0-exp-broker", "6.17.0-exp-rc2")) {
    throw "SAFETY ABORT: Refusing to overwrite preserved release installer '$ReleaseVersion'."
}

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $RepoRoot "dist\PCDetectiveX_617_EXP_RC3_STAGE"
}

$normOut = ([IO.Path]::GetFullPath($OutDir)).TrimEnd('\').ToLowerInvariant()
if ($normOut -like "*pcdetectivex_v6158*" -or
    $normOut -like "*full_backup*" -or
    $normOut -like "*nativesensor_rc_stage*" -or
    $normOut -like "*thermalbroker_exp_test*" -or
    $normOut -like "*thermalbroker_exp_stage*" -or
    $normOut -like "*617_exp_rc2_stage*") {
    throw "SAFETY ABORT: Refusing to package into protected directory '$OutDir'."
}

$ExpectedIntelMsrSha256        = "30A5A302283DE1E080DFEE99E686ECA91D7E53E911095CB91A320FB961F1CE12"
$ExpectedPawnIoSetupSha256     = "1F519A22E47187F70A1379A48CA604981C4FCF694F4E65B734AAA74A9FBA3032"
$ExpectedPawnIoThumbprint      = "F380DCC9F706E2756A5047B832FFE719E1BC35F5"
$ExpectedManageScriptSha256    = "DC22FBA45AC8FFBE28372E3AA099552171A2234FD9FD041BAED4BAF368BD8D29"
$ExpectedRollbackScriptSha256  = "C8FDBF246520298083E2A453E4CD18B2A3CB67EA08C9B5EC9920A246EC7E9129"

$mainExe   = Join-Path $RepoRoot "target\release\pc-detective-x.exe"
$brokerExe = Join-Path $RepoRoot "target\release\pcdx-thermal-broker.exe"
$helperExe = Join-Path $RepoRoot "target\release\pcdx-sensor-helper.exe"
$probeExe  = Join-Path $RepoRoot "target\release\native_cpu_temp_probe.exe"

foreach ($bin in @($mainExe, $brokerExe, $helperExe, $probeExe)) {
    if (-not (Test-Path -LiteralPath $bin -PathType Leaf)) {
        throw "Missing release binary '$bin'. Run 'cargo build --release --bins' first."
    }
    $ascii = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($bin))
    if ($ascii -match 'level="requireAdministrator"' -or $ascii -notmatch 'level="asInvoker"') {
        throw "SECURITY ABORT: '$bin' must embed level=`"asInvoker`" and NEVER requireAdministrator."
    }
    if ($ascii -match '(?i)VCRUNTIME140\.dll') {
        throw "PACKAGING ABORT: '$bin' dynamically imports VCRUNTIME140.dll; rebuild with +crt-static."
    }
}

$brokerSha256 = (Get-FileHash -LiteralPath $brokerExe -Algorithm SHA256).Hash.ToUpperInvariant()

$installTxPath  = Join-Path $RepoRoot "scripts\controlled_broker_install_tx.ps1"
$uninstTxPath   = Join-Path $RepoRoot "scripts\controlled_broker_uninstall_tx.ps1"
$managePs1Path  = Join-Path $RepoRoot "scripts\manage_thermal_broker_service.ps1"
$rollbackPs1Path = Join-Path $RepoRoot "scripts\uninstall_pawnio_rollback.ps1"

$hManage = (Get-FileHash -LiteralPath $managePs1Path -Algorithm SHA256).Hash.ToUpperInvariant()
if ($hManage -ne $ExpectedManageScriptSha256) {
    throw "SECURITY ABORT: manage_thermal_broker_service.ps1 SHA-256 drifted ($hManage != $ExpectedManageScriptSha256)."
}
$hRoll = (Get-FileHash -LiteralPath $rollbackPs1Path -Algorithm SHA256).Hash.ToUpperInvariant()
if ($hRoll -ne $ExpectedRollbackScriptSha256) {
    throw "SECURITY ABORT: uninstall_pawnio_rollback.ps1 SHA-256 drifted ($hRoll != $ExpectedRollbackScriptSha256)."
}

$installTxText = Get-Content -LiteralPath $installTxPath -Raw
$pinPattern = '\$ExpectedBrokerSha256\s*=\s*"' + [regex]::Escape($brokerSha256) + '"'
if ($installTxText -notmatch $pinPattern) {
    throw "SECURITY ABORT: controlled_broker_install_tx.ps1 does not pin current pcdx-thermal-broker.exe SHA-256 ($brokerSha256)."
}

$installTxSha256 = (Get-FileHash -LiteralPath $installTxPath -Algorithm SHA256).Hash.ToUpperInvariant()
$uninstTxSha256  = (Get-FileHash -LiteralPath $uninstTxPath  -Algorithm SHA256).Hash.ToUpperInvariant()

foreach ($psCheck in @($installTxPath, $uninstTxPath, $managePs1Path, $rollbackPs1Path)) {
    $astTokens = $null; $astErr = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($psCheck, [ref]$astTokens, [ref]$astErr)
    if (@($astErr).Count -gt 0) {
        throw "SECURITY ABORT: PowerShell AST syntax error in '$psCheck'."
    }
}

foreach ($reqPin in @(
    @{ Name = 'ExpectedManageScriptSha256'; Hash = $ExpectedManageScriptSha256 },
    @{ Name = 'ExpectedRollbackScriptSha256'; Hash = $ExpectedRollbackScriptSha256 },
    @{ Name = 'ExpectedSetupSha256'; Hash = $ExpectedPawnIoSetupSha256 },
    @{ Name = 'ExpectedMsrSha256'; Hash = $ExpectedIntelMsrSha256 },
    @{ Name = 'ExpectedBrokerSha256'; Hash = $brokerSha256 }
)) {
    $p = '\$' + [regex]::Escape($reqPin.Name) + '\s*=\s*"' + [regex]::Escape($reqPin.Hash) + '"'
    if ($installTxText -notmatch $p) {
        throw "SECURITY ABORT: controlled_broker_install_tx.ps1 missing/mismatched pin $($reqPin.Name)."
    }
}

$uninstTxText = Get-Content -LiteralPath $uninstTxPath -Raw
foreach ($reqPin in @(
    @{ Name = 'ExpectedManageScriptSha256'; Hash = $ExpectedManageScriptSha256 },
    @{ Name = 'ExpectedRollbackScriptSha256'; Hash = $ExpectedRollbackScriptSha256 },
    @{ Name = 'ExpectedSetupSha256'; Hash = $ExpectedPawnIoSetupSha256 }
)) {
    $p = '\$' + [regex]::Escape($reqPin.Name) + '\s*=\s*"' + [regex]::Escape($reqPin.Hash) + '"'
    if ($uninstTxText -notmatch $p) {
        throw "SECURITY ABORT: controlled_broker_uninstall_tx.ps1 missing/mismatched pin $($reqPin.Name)."
    }
}

$issSecurityPath = Join-Path $RepoRoot "installer\PCDetectiveX_ThermalBroker_Exp.iss"
$issText = Get-Content -LiteralPath $issSecurityPath -Raw
if ($issText -match 'PrivilegesRequired\s*=\s*admin' -or
    $issText -notmatch 'PrivilegesRequired\s*=\s*lowest' -or
    $issText -notmatch 'BrokerConsentConfirmed' -or
    $issText -notmatch 'WizardSilent' -or
    $issText -notmatch 'Flags:\s*unchecked') {
    throw "SECURITY ABORT: installer/PCDetectiveX_ThermalBroker_Exp.iss failed consent/least-privilege gate."
}

if ([string]::IsNullOrWhiteSpace($IntelMsrBinPath)) {
    foreach ($cand in @(
        (Join-Path $RepoRoot "dist\PCDetectiveX_ThermalBroker_EXP_TEST\tools\PawnIO\modules\IntelMSR.bin"),
        (Join-Path $RepoRoot "dist\PCDetectiveX_NativeSensor_RC_STAGE\tools\PawnIO\modules\IntelMSR.bin"),
        (Join-Path $RepoRoot "dist\PCDetectiveX_NativeSensor_TEST\tools\PawnIO\modules\IntelMSR.bin")
    )) {
        if (Test-Path -LiteralPath $cand -PathType Leaf) {
            $IntelMsrBinPath = $cand
            break
        }
    }
}
if ([string]::IsNullOrWhiteSpace($IntelMsrBinPath) -or (-not (Test-Path -LiteralPath $IntelMsrBinPath -PathType Leaf))) {
    throw "Verified IntelMSR.bin not found."
}
$modHash = (Get-FileHash -LiteralPath $IntelMsrBinPath -Algorithm SHA256).Hash.ToUpperInvariant()
if ($modHash -ne $ExpectedIntelMsrSha256) {
    throw "IntelMSR.bin SHA-256 mismatch ($modHash != $ExpectedIntelMsrSha256)."
}

if ([string]::IsNullOrWhiteSpace($PawnIoSetupPath)) {
    foreach ($cand in @(
        (Join-Path $RepoRoot "dist\PCDetectiveX_ThermalBroker_EXP_TEST\tools\PawnIO\PawnIO_setup.exe"),
        (Join-Path $RepoRoot "dist\PCDetectiveX_NativeSensor_RC_STAGE\tools\PawnIO\PawnIO_setup.exe")
    )) {
        if (Test-Path -LiteralPath $cand -PathType Leaf) {
            $PawnIoSetupPath = $cand
            break
        }
    }
}
if ([string]::IsNullOrWhiteSpace($PawnIoSetupPath) -or (-not (Test-Path -LiteralPath $PawnIoSetupPath -PathType Leaf))) {
    throw "Official PawnIO_setup.exe not found in local verified stages."
}
$sHash = (Get-FileHash -LiteralPath $PawnIoSetupPath -Algorithm SHA256).Hash.ToUpperInvariant()
$sSig  = Get-AuthenticodeSignature -LiteralPath $PawnIoSetupPath
if ($sHash -ne $ExpectedPawnIoSetupSha256) {
    throw "PawnIO_setup.exe SHA-256 mismatch ($sHash != $ExpectedPawnIoSetupSha256)."
}
if ($sSig.Status -ne "Valid" -or $null -eq $sSig.SignerCertificate -or $sSig.SignerCertificate.Thumbprint -ne $ExpectedPawnIoThumbprint) {
    throw "PawnIO_setup.exe Authenticode verification failed ($($sSig.Status))."
}

if (Test-Path -LiteralPath $OutDir) {
    Remove-Item -LiteralPath $OutDir -Recurse -Force
}
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $OutDir "docs") -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $OutDir "scripts") -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $OutDir "tools\PresentMon") -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $OutDir "tools\PawnIO\modules") -Force | Out-Null

Copy-Item -LiteralPath $mainExe   -Destination (Join-Path $OutDir "pc-detective-x.exe") -Force
Copy-Item -LiteralPath $brokerExe -Destination (Join-Path $OutDir "pcdx-thermal-broker.exe") -Force
Copy-Item -LiteralPath $helperExe -Destination (Join-Path $OutDir "pcdx-sensor-helper.exe") -Force
Copy-Item -LiteralPath $installTxPath   -Destination (Join-Path $OutDir "scripts\controlled_broker_install_tx.ps1") -Force
Copy-Item -LiteralPath $uninstTxPath    -Destination (Join-Path $OutDir "scripts\controlled_broker_uninstall_tx.ps1") -Force
Copy-Item -LiteralPath $managePs1Path   -Destination (Join-Path $OutDir "scripts\manage_thermal_broker_service.ps1") -Force
Copy-Item -LiteralPath $rollbackPs1Path -Destination (Join-Path $OutDir "scripts\uninstall_pawnio_rollback.ps1") -Force
Copy-Item -LiteralPath (Join-Path $RepoRoot "docs\NATIVE_CPU_SENSOR_AND_ANTICHEAT.md") -Destination (Join-Path $OutDir "docs\NATIVE_CPU_SENSOR_AND_ANTICHEAT.md") -Force

foreach ($pmFile in @("PresentMon-2.6.0-x64.exe", "LICENSE.txt", "THIRD_PARTY_NOTICES.txt")) {
    $src = Join-Path $RepoRoot ("tools\PresentMon\" + $pmFile)
    if (-not (Test-Path -LiteralPath $src -PathType Leaf)) { throw "Missing PresentMon file: $src" }
    Copy-Item -LiteralPath $src -Destination (Join-Path $OutDir ("tools\PresentMon\" + $pmFile)) -Force
}

Copy-Item -LiteralPath $IntelMsrBinPath -Destination (Join-Path $OutDir "tools\PawnIO\modules\IntelMSR.bin") -Force
Copy-Item -LiteralPath $PawnIoSetupPath -Destination (Join-Path $OutDir "tools\PawnIO\PawnIO_setup.exe") -Force

$pawnNotice = @(
    "THIRD-PARTY NOTICES -- PAWNIO & INTELMSR MODULE",
    "===============================================",
    "",
    "1. PawnIO Setup (PawnIO_setup.exe v2.2.0 -- Optional, Unmodified Official Installer)",
    "   Copyright (c) namazso. All rights reserved. Redistributed unmodified.",
    "   Official source: https://github.com/namazso/PawnIO.Setup",
    "   SHA-256: $ExpectedPawnIoSetupSha256",
    "   Note: Installed ONLY when the user explicitly opts in via normal Windows UAC.",
    "",
    "2. IntelMSR.bin (v0.2.12 -- Signed Read-Only Thermal Module Used by PC DETECTIVE X)",
    "   License: LGPL-2.1-or-later",
    "   Official source: https://github.com/namazso/PawnIO.Modules",
    "   SHA-256: $ExpectedIntelMsrSha256",
    "   Note: Loaded read-only for {0x1A2, 0x1B1, 0x19C}; zero write IOCTLs."
) -join "`r`n"
[IO.File]::WriteAllText((Join-Path $OutDir "tools\PawnIO\THIRD_PARTY_NOTICES.txt"), $pawnNotice, [Text.UTF8Encoding]::new($false))

$allFiles = @(Get-ChildItem -LiteralPath $OutDir -Recurse -File | Sort-Object FullName)
$sumLines = New-Object System.Collections.Generic.List[string]
$fileMap  = [ordered]@{}
foreach ($f in $allFiles) {
    $rel = $f.FullName.Substring($OutDir.Length + 1).Replace('\', '/')
    $h   = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToUpperInvariant()
    $sumLines.Add("$h  $rel")
    $fileMap[$rel] = [ordered]@{
        size_bytes = [int64]$f.Length
        sha256     = $h
    }
}
[IO.File]::WriteAllText((Join-Path $OutDir "SHA256SUMS.txt"), (($sumLines -join "`r`n") + "`r`n"), [Text.UTF8Encoding]::new($false))

$manifest = [ordered]@{
    product                    = "PC DETECTIVE X"
    release_version            = $ReleaseVersion
    packaged_at_utc            = [DateTime]::UtcNow.ToString("o")
    main_app_execution_level   = "asInvoker"
    thermal_broker_service     = "PcdxThermalBroker (DemandStart, UNRESTRICTED SID, optional opt-in OFF by default)"
    optional_pawnio_bundled    = $true
    driver_free_claim          = $false
    universal_anticheat_claim  = $false
    files                      = $fileMap
}
[IO.File]::WriteAllText((Join-Path $OutDir "RELEASE_MANIFEST.json"), ($manifest | ConvertTo-Json -Depth 6), [Text.UTF8Encoding]::new($false))

Write-Output "=== EXPERIMENTAL THERMAL BROKER STAGE READY ==="
Write-Output "Stage Dir          : $OutDir"
Write-Output "Broker EXE SHA-256 : $brokerSha256"
Write-Output "InstallTx SHA-256  : $installTxSha256"
Write-Output "UninstTx SHA-256   : $uninstTxSha256"

if (-not [string]::IsNullOrWhiteSpace($IsccPath)) {
    if (-not (Test-Path -LiteralPath $IsccPath -PathType Leaf)) {
        throw "ISCC.exe not found at '$IsccPath'."
    }
    $issPath = Join-Path $RepoRoot "installer\PCDetectiveX_ThermalBroker_Exp.iss"
    foreach ($utf8BomFile in @(
        $issPath,
        (Join-Path $RepoRoot "installer\INFO_BEFORE_BROKER_EN.txt"),
        (Join-Path $RepoRoot "installer\INFO_BEFORE_BROKER_AR.txt")
    )) {
        $bytes = [IO.File]::ReadAllBytes($utf8BomFile)
        if ($bytes.Length -lt 3 -or $bytes[0] -ne 0xEF -or $bytes[1] -ne 0xBB -or $bytes[2] -ne 0xBF) {
            $txt = [Text.Encoding]::UTF8.GetString($bytes)
            [IO.File]::WriteAllText($utf8BomFile, $txt, [Text.UTF8Encoding]::new($true))
        }
    }

    & $IsccPath `
        "/DMyAppVersion=$ReleaseVersion" `
        "/DStageDir=$OutDir" `
        "/DExpectedInstallTxSha256=$installTxSha256" `
        "/DExpectedUninstallTxSha256=$uninstTxSha256" `
        "/DExpectedBrokerExeSha256=$brokerSha256" `
        "/DExpectedManageScriptSha256=$ExpectedManageScriptSha256" `
        "/DExpectedRollbackScriptSha256=$ExpectedRollbackScriptSha256" `
        "/DExpectedIntelMsrSha256=$ExpectedIntelMsrSha256" `
        $issPath
    if ($LASTEXITCODE -ne 0) {
        throw "ISCC.exe failed with exit code $LASTEXITCODE"
    }

    $setupExe = Join-Path $RepoRoot "dist\installer_output\PCDetectiveX-$ReleaseVersion-Setup.exe"
    if (-not (Test-Path -LiteralPath $setupExe -PathType Leaf)) {
        throw "Expected Setup.exe not produced at '$setupExe'."
    }
    $setupAscii = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($setupExe))
    if ($setupAscii -match 'level="requireAdministrator"' -or $setupAscii -notmatch 'level="asInvoker"') {
        throw "SECURITY ABORT: Compiled Setup.exe must embed level=`"asInvoker`"."
    }
    $setupSha = (Get-FileHash -LiteralPath $setupExe -Algorithm SHA256).Hash.ToUpperInvariant()
    $setupSize = (Get-Item -LiteralPath $setupExe).Length
    [IO.File]::WriteAllText(($setupExe + ".sha256"), "$setupSha  $(Split-Path -Leaf $setupExe)`r`n", [Text.UTF8Encoding]::new($false))

    Write-Output "=== EXPERIMENTAL SETUP.EXE COMPILED SUCCESSFULLY ==="
    Write-Output "Setup EXE  : $setupExe"
    Write-Output "Size Bytes : $setupSize"
    Write-Output "SHA-256    : $setupSha"
    Write-Output "Manifest   : level=asInvoker verified"
}
