param(
    [string]$ExePath = "",
    [string]$OutDir = ""
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if ([string]::IsNullOrWhiteSpace($ExePath)) {
    $ExePath = Join-Path $RepoRoot "target\x86_64-pc-windows-msvc\release\pc-detective-x.exe"
}
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $RepoRoot "dist\PCDetectiveX"
}

$PresentMonSrcDir = Join-Path $RepoRoot "tools\PresentMon"
$PresentMonExe = Join-Path $PresentMonSrcDir "PresentMon-2.6.0-x64.exe"
$LicenseFile = Join-Path $PresentMonSrcDir "LICENSE.txt"
$NoticesFile = Join-Path $PresentMonSrcDir "THIRD_PARTY_NOTICES.txt"

if (!(Test-Path $ExePath -PathType Leaf)) {
    throw "pc-detective-x release binary not found at: $ExePath. Run cargo build --release --target x86_64-pc-windows-msvc first."
}
foreach ($req in @($PresentMonExe, $LicenseFile, $NoticesFile)) {
    if (!(Test-Path $req -PathType Leaf)) {
        throw "Required bundled PresentMon asset missing: $req"
    }
}

$sig = Get-AuthenticodeSignature $PresentMonExe
if ($sig.Status -ne "Valid") {
    Write-Warning "Authenticode status for bundled PresentMon binary: $($sig.Status) ($($sig.StatusMessage))"
}

# Stage tools\PresentMon next to the release target directory so running cargo's binary directly auto-detects it
$ExeDir = Split-Path -Parent $ExePath
$ReleaseToolsDir = Join-Path $ExeDir "tools\PresentMon"
New-Item -ItemType Directory -Force -Path $ReleaseToolsDir | Out-Null
Copy-Item -Force $PresentMonExe, $LicenseFile, $NoticesFile -Destination $ReleaseToolsDir

# Assemble portable distribution directory
$DistToolsDir = Join-Path $OutDir "tools\PresentMon"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
New-Item -ItemType Directory -Force -Path $DistToolsDir | Out-Null

Copy-Item -Force $ExePath -Destination (Join-Path $OutDir "pc-detective-x.exe")
Copy-Item -Force $PresentMonExe, $LicenseFile, $NoticesFile -Destination $DistToolsDir

$hashExe = (Get-FileHash (Join-Path $OutDir "pc-detective-x.exe") -Algorithm SHA256).Hash
$hashPm = (Get-FileHash (Join-Path $DistToolsDir "PresentMon-2.6.0-x64.exe") -Algorithm SHA256).Hash

Write-Host "Portable distribution packaged at: $OutDir"
Write-Host "  pc-detective-x.exe SHA256:       $hashExe"
Write-Host "  PresentMon-2.6.0-x64.exe SHA256: $hashPm"
