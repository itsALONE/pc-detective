<#
.SYNOPSIS
    Packages a complete, release-ready PC DETECTIVE X native-sensor bundle (standard-user main app +
    isolated read-only pcdx-sensor-helper.exe + verified IntelMSR.bin + optional official PawnIO_setup.exe +
    PresentMon + standard-user installer/uninstaller + anti-cheat documentation + SHA256SUMS.txt).
.DESCRIPTION
    Never modifies dist\PCDetectiveX_V6158, backups, real AppData, or Windows system state.
#>
[CmdletBinding()]
param(
    [string]$OutDir = "",
    [string]$ReleaseVersion = "v6.16.0-rc1-native",
    [string]$PawnIoSetupPath = "",
    [string]$IntelMsrBinPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $RepoRoot "dist\PCDetectiveX_NativeSensor_RC_STAGE"
}

# Hard safety guard: never overwrite V6.15.8 stable folder
$normOut = ([System.IO.Path]::GetFullPath($OutDir)).TrimEnd('\').ToLowerInvariant()
if ($normOut -like "*pcdetectivex_v6158*" -or $normOut -like "*full_backup*") {
    throw "SAFETY ABORT: Refusing to package into protected V6.15.8 or backup directory '$OutDir'."
}

$ExpectedIntelMsrSha256    = "30A5A302283DE1E080DFEE99E686ECA91D7E53E911095CB91A320FB961F1CE12"
$ExpectedPawnIoSetupSha256 = "1F519A22E47187F70A1379A48CA604981C4FCF694F4E65B734AAA74A9FBA3032"
$ExpectedPawnIoThumbprint  = "F380DCC9F706E2756A5047B832FFE719E1BC35F5"

$mainExe   = Join-Path $RepoRoot "target\release\pc-detective-x.exe"
$helperExe = Join-Path $RepoRoot "target\release\pcdx-sensor-helper.exe"
$probeExe  = Join-Path $RepoRoot "target\release\native_cpu_temp_probe.exe"

foreach ($bin in @($mainExe, $helperExe, $probeExe)) {
    if (-not (Test-Path -LiteralPath $bin -PathType Leaf)) {
        throw "Missing release binary '$bin'. Run 'cargo build --release' first."
    }
}

# Verify embedded asInvoker manifest and static CRT (no VCRUNTIME140.dll dependency) on packaged binaries
foreach ($binCheck in @($mainExe, $helperExe)) {
    $binAscii = [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes($binCheck))
    if ($binAscii -match 'level="requireAdministrator"' -or $binAscii -notmatch 'level="asInvoker"') {
        throw "SECURITY ABORT: '$binCheck' must embed level=`"asInvoker`" and NEVER requireAdministrator."
    }
    if ($binAscii -match '(?i)VCRUNTIME140\.dll') {
        throw "PACKAGING ABORT: '$binCheck' dynamically imports VCRUNTIME140.dll; rebuild with +crt-static (.cargo/config.toml)."
    }
}

if ([string]::IsNullOrWhiteSpace($IntelMsrBinPath)) {
    $IntelMsrBinPath = Join-Path $RepoRoot "dist\PCDetectiveX_NativeSensor_TEST\tools\PawnIO\modules\IntelMSR.bin"
}
if (-not (Test-Path -LiteralPath $IntelMsrBinPath -PathType Leaf)) {
    throw "Verified IntelMSR.bin not found at '$IntelMsrBinPath'."
}
$modHash = (Get-FileHash -LiteralPath $IntelMsrBinPath -Algorithm SHA256).Hash
if ($modHash -ne $ExpectedIntelMsrSha256) {
    throw "IntelMSR.bin SHA-256 mismatch ($modHash != $ExpectedIntelMsrSha256)."
}

# Clean target staging directory
if (Test-Path -LiteralPath $OutDir) {
    Remove-Item -LiteralPath $OutDir -Recurse -Force
}
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $OutDir "docs") -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $OutDir "scripts") -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $OutDir "tools\PresentMon") -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $OutDir "tools\PawnIO\modules") -Force | Out-Null

Copy-Item -LiteralPath $mainExe   -Destination (Join-Path $OutDir "pc-detective-x.exe") -Force
Copy-Item -LiteralPath $helperExe -Destination (Join-Path $OutDir "pcdx-sensor-helper.exe") -Force
Copy-Item -LiteralPath (Join-Path $RepoRoot "installer\Install_PC_Detective_X.ps1")   -Destination (Join-Path $OutDir "Install_PC_Detective_X.ps1") -Force
Copy-Item -LiteralPath (Join-Path $RepoRoot "installer\Install_PC_Detective_X.cmd")   -Destination (Join-Path $OutDir "Install_PC_Detective_X.cmd") -Force
Copy-Item -LiteralPath (Join-Path $RepoRoot "installer\Uninstall_PC_Detective_X.ps1") -Destination (Join-Path $OutDir "Uninstall_PC_Detective_X.ps1") -Force
Copy-Item -LiteralPath (Join-Path $RepoRoot "scripts\uninstall_pawnio_rollback.ps1")  -Destination (Join-Path $OutDir "scripts\uninstall_pawnio_rollback.ps1") -Force
Copy-Item -LiteralPath (Join-Path $RepoRoot "docs\NATIVE_CPU_SENSOR_AND_ANTICHEAT.md") -Destination (Join-Path $OutDir "docs\NATIVE_CPU_SENSOR_AND_ANTICHEAT.md") -Force

# PresentMon tools & notices
foreach ($pmFile in @("PresentMon-2.6.0-x64.exe", "LICENSE.txt", "THIRD_PARTY_NOTICES.txt")) {
    $src = Join-Path $RepoRoot ("tools\PresentMon\" + $pmFile)
    if (-not (Test-Path -LiteralPath $src -PathType Leaf)) { throw "Missing PresentMon file: $src" }
    Copy-Item -LiteralPath $src -Destination (Join-Path $OutDir ("tools\PresentMon\" + $pmFile)) -Force
}

# Verified IntelMSR.bin module & third-party notice
Copy-Item -LiteralPath $IntelMsrBinPath -Destination (Join-Path $OutDir "tools\PawnIO\modules\IntelMSR.bin") -Force
$pawnNotice = @(
    "THIRD-PARTY NOTICES -- PAWNIO & INTELMSR MODULE",
    "===============================================",
    "",
    "1. PawnIO Setup (PawnIO_setup.exe v2.2.0 -- Optional, Unmodified Official Installer)",
    "   Copyright (c) namazso. All rights reserved. This installer can be redistributed unmodified.",
    "   Official source: https://github.com/namazso/PawnIO.Setup",
    "   SHA-256: $ExpectedPawnIoSetupSha256",
    "   Note: Installed ONLY when the user explicitly opts in via normal Windows UAC.",
    "",
    "2. IntelMSR.bin (v0.2.12 -- Signed Read-Only Thermal Module Used by PC DETECTIVE X)",
    "   License: LGPL-2.1-or-later",
    "   Official source: https://github.com/namazso/PawnIO.Modules",
    "   SHA-256: $ExpectedIntelMsrSha256",
    "   Note: Loaded dynamically at runtime through PawnIOLib.dll; PC DETECTIVE X strictly invokes",
    "   read-only ioctl_read_msr on {0x1A2, 0x1B1, 0x19C} and never invokes write IOCTLs."
) -join "`r`n"
[System.IO.File]::WriteAllText(
    (Join-Path $OutDir "tools\PawnIO\THIRD_PARTY_NOTICES.txt"),
    $pawnNotice,
    [System.Text.UTF8Encoding]::new($false)
)

$bundledPawnIoSetup = $false
if (-not [string]::IsNullOrWhiteSpace($PawnIoSetupPath) -and (Test-Path -LiteralPath $PawnIoSetupPath -PathType Leaf)) {
    $sHash = (Get-FileHash -LiteralPath $PawnIoSetupPath -Algorithm SHA256).Hash
    $sSig  = Get-AuthenticodeSignature -LiteralPath $PawnIoSetupPath
    if ($sHash -ne $ExpectedPawnIoSetupSha256) {
        throw "PawnIO_setup.exe SHA-256 mismatch ($sHash != $ExpectedPawnIoSetupSha256)."
    }
    if ($sSig.Status -ne "Valid" -or $null -eq $sSig.SignerCertificate -or $sSig.SignerCertificate.Thumbprint -ne $ExpectedPawnIoThumbprint) {
        throw "PawnIO_setup.exe Authenticode verification failed (Status=$($sSig.Status))."
    }
    Copy-Item -LiteralPath $PawnIoSetupPath -Destination (Join-Path $OutDir "tools\PawnIO\PawnIO_setup.exe") -Force
    $bundledPawnIoSetup = $true
}

# Generate SHA256SUMS.txt & RELEASE_MANIFEST.json for every file in bundle
$allFiles = @(Get-ChildItem -LiteralPath $OutDir -Recurse -File | Sort-Object FullName)
$sumLines = New-Object System.Collections.Generic.List[string]
$fileMap  = [ordered]@{}
foreach ($f in $allFiles) {
    $rel = $f.FullName.Substring($OutDir.Length + 1).Replace('\', '/')
    $h   = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
    $sumLines.Add("$h  $rel")
    $fileMap[$rel] = [ordered]@{
        size_bytes = [int64]$f.Length
        sha256     = $h
    }
}
[System.IO.File]::WriteAllText(
    (Join-Path $OutDir "SHA256SUMS.txt"),
    (($sumLines -join "`r`n") + "`r`n"),
    [System.Text.UTF8Encoding]::new($false)
)

$manifest = [ordered]@{
    product                    = "PC DETECTIVE X"
    release_version            = $ReleaseVersion
    packaged_at_utc            = [DateTime]::UtcNow.ToString("o")
    main_app_execution_level   = "asInvoker"
    split_privilege_helper     = "pcdx-sensor-helper.exe"
    optional_pawnio_bundled    = $bundledPawnIoSetup
    driver_free_claim          = $false
    universal_anticheat_claim  = $false
    files                      = $fileMap
}
[System.IO.File]::WriteAllText(
    (Join-Path $OutDir "RELEASE_MANIFEST.json"),
    ($manifest | ConvertTo-Json -Depth 6),
    [System.Text.UTF8Encoding]::new($false)
)

Write-Host "=== RELEASE BUNDLE PACKAGED SUCCESSFULLY ==="
Write-Host "Output Directory        : $OutDir"
Write-Host "Release Version         : $ReleaseVersion"
Write-Host "Files Packaged          : $($allFiles.Count + 2) (incl. SHA256SUMS.txt & RELEASE_MANIFEST.json)"
Write-Host "Optional PawnIO Bundled : $bundledPawnIoSetup"
