<#
.SYNOPSIS
    Packages a verified native release binary of PC DETECTIVE X and bundled PresentMon tools
    into a self-contained portable directory with strict provenance and SHA-256 verification.

.DESCRIPTION
    Correct Build & Packaging Workflow:
      1. Build release binary:
         cargo build --release
      2. Package into new versioned directory:
         powershell -NoProfile -ExecutionPolicy Bypass -File scripts\package_portable.ps1 `
           -OutDir C:\Users\iitsa\Downloads\pc-detective-x\dist\PCDetectiveX_V6158
#>
param(
    [string]$ExePath = "",
    [string]$OutDir = "",
    [string]$ReleaseVersion = "V6.15.8",
    [switch]$AllowOlderBinary
)

$ErrorActionPreference = "Stop"

# A Windows PowerShell child of pwsh can inherit the parent's module search path.
# Resolve hashing, JSON and signature verification from this host's bundled modules.
foreach ($module in 'Microsoft.PowerShell.Utility','Microsoft.PowerShell.Security') {
    Import-Module (Join-Path $PSHOME "Modules\$module\$module.psd1") -ErrorAction Stop
}

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$CanonicalReleaseExe = Join-Path $RepoRoot "target\release\pc-detective-x.exe"

if ([string]::IsNullOrWhiteSpace($ExePath)) {
    $ExePath = $CanonicalReleaseExe
}
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $RepoRoot "dist\PCDetectiveX_V6158"
}

if (!(Test-Path $ExePath -PathType Leaf)) {
    throw "pc-detective-x release binary not found at: $ExePath. Run 'cargo build --release' first."
}

$ResolvedExePath = (Resolve-Path $ExePath).Path
$StaleTargetPattern = '(?i)[\\/]target[\\/]x86_64-pc-windows-msvc[\\/]release[\\/]'
if ($ResolvedExePath -match $StaleTargetPattern -and (Test-Path $CanonicalReleaseExe -PathType Leaf)) {
    $canonItem = Get-Item $CanonicalReleaseExe
    $givenItem = Get-Item $ResolvedExePath
    if ($canonItem.LastWriteTimeUtc -gt $givenItem.LastWriteTimeUtc) {
        throw ("Rejected stale cross-target binary at '$ResolvedExePath' (LastWriteUtc=$($givenItem.LastWriteTimeUtc.ToString('o'))); " +
               "newer canonical build exists at '$CanonicalReleaseExe' (LastWriteUtc=$($canonItem.LastWriteTimeUtc.ToString('o'))). Run 'cargo build --release' and omit stale cross-target path.")
    }
}

$exeItem = Get-Item $ResolvedExePath
$srcHash = (Get-FileHash $ResolvedExePath -Algorithm SHA256).Hash
$srcSize = [int64]$exeItem.Length
$srcLastWriteUtc = $exeItem.LastWriteTimeUtc

$KnownStaleV692Hash = "063FF08851F2010D63FE6BEECDF9FA511169FE5D01ED59A5B7D1C1E4DD18DE9E"
if ($srcHash -eq $KnownStaleV692Hash) {
    throw "Rejected known stale V6.9.2 executable (SHA256=$KnownStaleV692Hash) at '$ResolvedExePath'."
}
if ($srcSize -lt 13000000) {
    throw "Rejected undersized executable at '$ResolvedExePath' (Size=$srcSize bytes; expected >= 13,000,000 bytes for V6.15+ release)."
}

if (-not $AllowOlderBinary) {
    $sourceFiles = @()
    $srcDir = Join-Path $RepoRoot "src"
    if (Test-Path $srcDir -PathType Container) {
        $sourceFiles += Get-ChildItem -Path $srcDir -Recurse -Filter "*.rs" -File
    }
    $cargoToml = Join-Path $RepoRoot "Cargo.toml"
    if (Test-Path $cargoToml -PathType Leaf) {
        $sourceFiles += Get-Item $cargoToml
    }
    if ($sourceFiles.Count -gt 0) {
        $newestSource = ($sourceFiles | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1)
        $skewSeconds = ($srcLastWriteUtc - $newestSource.LastWriteTimeUtc).TotalSeconds
        if ($skewSeconds -lt -5.0) {
            throw ("Stale binary detected: '$ResolvedExePath' (LastWriteUtc=$($srcLastWriteUtc.ToString('o'))) is older than source file " +
                   "'$($newestSource.FullName)' (LastWriteUtc=$($newestSource.LastWriteTimeUtc.ToString('o'))). Rebuild with 'cargo build --release'.")
        }
    }
}

$RequiredMarkers = @(
    "7. Saved Game Sessions",
    "8. Compare Sessions",
    "smart_auto_capture_enabled",
    "smart_auto_save_lightweight_normal",
    "game_session_retention_hours",
    "game_session_max_storage_mib",
    "settings.json.corrupt_backup.",
    "telemetry database lock held by an active instance",
    "logical rows"
)
$exeBytes = [System.IO.File]::ReadAllBytes($ResolvedExePath)
$exeText = [System.Text.Encoding]::UTF8.GetString($exeBytes)
$missingMarkers = @()
foreach ($marker in $RequiredMarkers) {
    if (-not $exeText.Contains($marker)) {
        $missingMarkers += $marker
    }
}
if ($missingMarkers.Count -gt 0) {
    throw ("Rejected binary '$ResolvedExePath': missing required feature/reliability markers: " + ($missingMarkers -join ", "))
}

$PresentMonSrcDir = Join-Path $RepoRoot "tools\PresentMon"
$PresentMonExe = Join-Path $PresentMonSrcDir "PresentMon-2.6.0-x64.exe"
$LicenseFile = Join-Path $PresentMonSrcDir "LICENSE.txt"
$NoticesFile = Join-Path $PresentMonSrcDir "THIRD_PARTY_NOTICES.txt"

foreach ($req in @($PresentMonExe, $LicenseFile, $NoticesFile)) {
    if (!(Test-Path $req -PathType Leaf)) {
        throw "Required bundled PresentMon asset missing: $req"
    }
}

$sig = Get-AuthenticodeSignature $PresentMonExe
if ($sig.Status -ne "Valid") {
    Write-Warning "Authenticode status for bundled PresentMon binary: $($sig.Status) ($($sig.StatusMessage))"
}

$srcPmHash = (Get-FileHash $PresentMonExe -Algorithm SHA256).Hash
$srcPmSize = [int64](Get-Item $PresentMonExe).Length

function Copy-IfHashDiffers {
    param(
        [string]$Source,
        [string]$Destination
    )
    if (Test-Path $Destination -PathType Leaf) {
        $hSrc = (Get-FileHash $Source -Algorithm SHA256).Hash
        $hDst = (Get-FileHash $Destination -Algorithm SHA256).Hash
        if ($hSrc -eq $hDst) {
            return
        }
    }
    Copy-Item -Force $Source -Destination $Destination
}

# Stage tools\PresentMon next to the release target directory so running cargo's binary directly auto-detects it
$ExeDir = Split-Path -Parent $ResolvedExePath
$ReleaseToolsDir = Join-Path $ExeDir "tools\PresentMon"
New-Item -ItemType Directory -Force -Path $ReleaseToolsDir | Out-Null
Copy-IfHashDiffers -Source $PresentMonExe -Destination (Join-Path $ReleaseToolsDir "PresentMon-2.6.0-x64.exe")
Copy-IfHashDiffers -Source $LicenseFile -Destination (Join-Path $ReleaseToolsDir "LICENSE.txt")
Copy-IfHashDiffers -Source $NoticesFile -Destination (Join-Path $ReleaseToolsDir "THIRD_PARTY_NOTICES.txt")

# Assemble portable distribution directory
$DistToolsDir = Join-Path $OutDir "tools\PresentMon"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
New-Item -ItemType Directory -Force -Path $DistToolsDir | Out-Null

$DstExePath = Join-Path $OutDir "pc-detective-x.exe"
$DstPmPath = Join-Path $DistToolsDir "PresentMon-2.6.0-x64.exe"
$DstLicensePath = Join-Path $DistToolsDir "LICENSE.txt"
$DstNoticesPath = Join-Path $DistToolsDir "THIRD_PARTY_NOTICES.txt"

Copy-Item -Force $ResolvedExePath -Destination $DstExePath
Copy-IfHashDiffers -Source $PresentMonExe -Destination $DstPmPath
Copy-IfHashDiffers -Source $LicenseFile -Destination $DstLicensePath
Copy-IfHashDiffers -Source $NoticesFile -Destination $DstNoticesPath

# Post-copy validation
foreach ($reqOut in @($DstExePath, $DstPmPath, $DstLicensePath, $DstNoticesPath)) {
    if (!(Test-Path $reqOut -PathType Leaf)) {
        throw "Portable package validation failed: missing expected output '$reqOut'"
    }
}

$hashExe = (Get-FileHash $DstExePath -Algorithm SHA256).Hash
$dstSize = [int64](Get-Item $DstExePath).Length
if ($hashExe -ne $srcHash -or $dstSize -ne $srcSize) {
    throw "Post-copy exe verification failed: src=($srcHash, $srcSize B) vs dst=($hashExe, $dstSize B)"
}

$hashPm = (Get-FileHash $DstPmPath -Algorithm SHA256).Hash
$dstPmSize = [int64](Get-Item $DstPmPath).Length
if ($hashPm -ne $srcPmHash -or $dstPmSize -ne $srcPmSize) {
    throw "Post-copy PresentMon verification failed: src=($srcPmHash, $srcPmSize B) vs dst=($hashPm, $dstPmSize B)"
}

$manifestObj = [ordered]@{
    release_version    = $ReleaseVersion
    packaged_at_utc    = [DateTime]::UtcNow.ToString("o")
    source_exe_path    = $ResolvedExePath
    exe_size_bytes     = $dstSize
    exe_last_write_utc = $srcLastWriteUtc.ToString("o")
    exe_sha256         = $hashExe
    presentmon_sha256  = $hashPm
    verified_markers   = $RequiredMarkers
}
$manifestPath = Join-Path $OutDir "RELEASE_MANIFEST.json"
$manifestJson = $manifestObj | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText($manifestPath, $manifestJson, [System.Text.UTF8Encoding]::new($false))

Write-Host "Portable distribution packaged at: $OutDir ($ReleaseVersion)"
Write-Host "  Source Exe:                      $ResolvedExePath"
Write-Host "  pc-detective-x.exe Size:         $dstSize bytes"
Write-Host "  pc-detective-x.exe SHA256:       $hashExe"
Write-Host "  PresentMon-2.6.0-x64.exe SHA256: $hashPm"
Write-Host "  Release Manifest:                $manifestPath"
