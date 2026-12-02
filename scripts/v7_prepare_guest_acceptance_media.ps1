<#
.SYNOPSIS
    Standard-user builder for the read-only PC DETECTIVE X V7 guest acceptance medium (`PCDX_GUEST_QA`).

.DESCRIPTION
    Replaces all retired privileged host orchestration with a 100% standard-user, zero-UAC
    read-only media packager:
      - Default `-Mode PlanOnly` is strictly read-only (zero disk writes).
      - `-Mode BuildMedia` verifies the independent Host QA report via
        `scripts/v7_release_qa.ps1 -Mode VerifyHostOnly`, validates every binary & installer SHA-256,
        stages the read-only guest acceptance directory (`scripts/`, `payload/`, `media.json`),
        and optionally builds a mountable read-only ISO (`PCDX_GUEST_QA`) using built-in
        standard-user Windows IMAPI2 (`IMAPI2FS.MsftFileSystemImage`) — zero admin elevation,
        zero host system modifications, zero modifications to existing VMs or checkpoints.
#>
[CmdletBinding()]
param(
    [ValidateSet('PlanOnly', 'BuildMedia')]
    [string]$Mode = 'PlanOnly',

    [string]$HostReport = '',

    [ValidatePattern('^$|^[a-fA-F0-9]{40}$')]
    [string]$EvidenceRevision = '',

    [string]$RecoveryTestExePath = '',

    [string]$LegacyV6InstallerPath = '',

    [string]$OutDir = '',

    [string]$IsoPath = '',

    [string]$SupersedesMediaJsonPath = '',

    [string]$SupersedesReason = 'QA-script-only update; installer and installed production files unchanged',

    [switch]$SkipIso
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$SysPs = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
. (Join-Path $PSScriptRoot 'game_safety.ps1')

$GuestScripts = @(
    'v7_guest_acceptance.ps1',
    'v7_guest_identity.ps1',
    'v7_guest_evidence.ps1',
    'v7_guest_stages.ps1',
    'v7_guest_faults.ps1',
    'v7_guest_optimizer_measure.ps1',
    'v7_guest_benchmark_compare.ps1',
    'v7_guest_26_tweak_verify.ps1',
    'v7_guest_96_tweak_verify.ps1',
    'v7_guest_review.ps1',
    'v7_vm_installer_acceptance.ps1',
    'v7_vm_acceptance_harness.ps1',
    'v7_harden_install_acl.ps1',
    'game_safety.ps1',
    'capture_window.ps1'
)

$ExpectedLegacyV6Sha256 = '72D0A4DE17DAA4AC9BE09436E1FFB0C800D004BB595F6B9D19750BB0D85E7EC1'

if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $RepoRoot 'dist\V7_GUEST_ACCEPTANCE_MEDIA'
}
if ([string]::IsNullOrWhiteSpace($IsoPath)) {
    $IsoPath = Join-Path $RepoRoot 'dist\PCDX_V7_GUEST_ACCEPTANCE.iso'
}
if ([string]::IsNullOrWhiteSpace($LegacyV6InstallerPath)) {
    $LegacyV6InstallerPath = Join-Path $RepoRoot 'dist\installer_output\PCDetectiveX-6.17.0-exp-rc3-Setup.exe'
}

if ($Mode -eq 'PlanOnly') {
    $scriptStatus = [ordered]@{}
    foreach ($s in $GuestScripts) {
        $p = Join-Path $PSScriptRoot $s
        $scriptStatus[$s] = [bool](Test-Path -LiteralPath $p -PathType Leaf)
    }
    $plan = [ordered]@{
        mode                     = 'PlanOnly'
        zero_writes_performed    = $true
        requires_elevation       = $false
        volume_label             = 'PCDX_GUEST_QA'
        default_out_dir          = $OutDir
        default_iso_path         = $IsoPath
        legacy_v6_present        = [bool](Test-Path -LiteralPath $LegacyV6InstallerPath -PathType Leaf)
        required_scripts         = $scriptStatus
        all_required_scripts_ok  = (@($scriptStatus.Values | Where-Object { -not $_ }).Count -eq 0)
        payload_entries          = @('payload/setup.exe', 'payload/recovery-tests.exe', 'payload/setup-v6.exe')
        gaming_gate_clear        = (@(Find-ActiveGamesOrAntiCheat).Count -eq 0)
    }
    Write-Output ($plan | ConvertTo-Json -Depth 5)
    return
}

# BuildMedia: strictly standard-user and gaming-safe.
if (Test-IsElevated) {
    throw 'BLOCKED: BuildMedia must run from a standard-user console (never elevated).'
}
$activeGames = @(Find-ActiveGamesOrAntiCheat)
if ($activeGames.Count -gt 0) {
    throw "BLOCKED (GAMING SAFETY GATE): Active game/anti-cheat detected ($($activeGames -join ', '))."
}

if ([string]::IsNullOrWhiteSpace($HostReport) -or [string]::IsNullOrWhiteSpace($EvidenceRevision)) {
    throw 'BuildMedia requires -HostReport and -EvidenceRevision (40-hex commit SHA).'
}
if (!(Test-Path -LiteralPath $HostReport -PathType Leaf)) {
    throw "Host QA report not found: $HostReport"
}
if ([string]::IsNullOrWhiteSpace($RecoveryTestExePath) -or !(Test-Path -LiteralPath $RecoveryTestExePath -PathType Leaf)) {
    throw "Test-only recovery-tests.exe not found: $RecoveryTestExePath"
}

# 1. Independently verify the Host QA report via v7_release_qa.ps1 -Mode VerifyHostOnly
$qaScript = Join-Path $PSScriptRoot 'v7_release_qa.ps1'
$verifyRaw = & $SysPs -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $qaScript -Mode VerifyHostOnly -HostReport $HostReport -EvidenceRevision $EvidenceRevision
if ($LASTEXITCODE -ne 0) {
    throw "Host QA verification failed (exit $LASTEXITCODE)."
}
$verifiedHost = ($verifyRaw -join [Environment]::NewLine) | ConvertFrom-Json -ErrorAction Stop

$hostRunDir = Split-Path -Parent (Resolve-Path -LiteralPath $HostReport).Path
$setupSource = Join-Path $hostRunDir 'installer\PCDetectiveX-7.0.0-rc1-Setup.exe'
$stageSource = Join-Path $hostRunDir 'stage'
if (!(Test-Path -LiteralPath $setupSource -PathType Leaf)) {
    throw "Verified Host QA installer missing: $setupSource"
}
if (!(Test-Path -LiteralPath $stageSource -PathType Container)) {
    throw "Verified Host QA stage directory missing: $stageSource"
}
$actualSetupHash = (Get-FileHash -LiteralPath $setupSource -Algorithm SHA256).Hash.ToUpperInvariant()
if ($actualSetupHash -ne ([string]$verifiedHost.installer_sha256).ToUpperInvariant()) {
    throw "Installer SHA-256 mismatch against verified Host QA report ($actualSetupHash != $($verifiedHost.installer_sha256))."
}

# 2. Verify test-only recovery-tests.exe exposes authenticated_guest_transaction (and is distinct from production binaries)
$testListRaw = (& $RecoveryTestExePath --list --ignored 2>&1) | Out-String
if ($LASTEXITCODE -ne 0 -or $testListRaw -notmatch 'engine::guest_fault::authenticated_guest_transaction') {
    throw 'Supplied recovery-tests.exe does not expose ignored test engine::guest_fault::authenticated_guest_transaction.'
}

# 3. Verify all guest scripts exist and pass PowerShell AST parse
foreach ($s in $GuestScripts) {
    $src = Join-Path $PSScriptRoot $s
    if (!(Test-Path -LiteralPath $src -PathType Leaf)) {
        throw "Missing required guest script: $src"
    }
    if ($s -notmatch '^[a-z0-9_.-]+$') {
        throw "Script filename violates lowercase media manifest constraint: $s"
    }
    $errs = $null
    [void][Management.Automation.Language.Parser]::ParseFile($src, [ref]$null, [ref]$errs)
    if (@($errs).Count -gt 0) {
        throw "Syntax error in ${s}: $($errs[0].Message)"
    }
}

# 4. Prepare clean staging directory
$normOut = ([IO.Path]::GetFullPath($OutDir)).TrimEnd('\')
if ($normOut -notmatch '(?i)\\dist\\|\\target\\') {
    throw "Refusing to write guest acceptance media outside dist/ or target/: $OutDir"
}
if ((Test-Path -LiteralPath $OutDir) -or
    (!$SkipIso -and ((Test-Path -LiteralPath $IsoPath) -or (Test-Path -LiteralPath "$IsoPath.sha256")))) {
    throw 'Select fresh output names. Existing evidence will be preserved.'
}
$scriptsDest = Join-Path $OutDir 'scripts'
$payloadDest = Join-Path $OutDir 'payload'
$null = New-Item -ItemType Directory -Path $scriptsDest, $payloadDest -Force

foreach ($s in $GuestScripts) {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $s) -Destination (Join-Path $scriptsDest $s) -Force
}
Copy-Item -LiteralPath $setupSource -Destination (Join-Path $payloadDest 'setup.exe') -Force
Copy-Item -LiteralPath $RecoveryTestExePath -Destination (Join-Path $payloadDest 'recovery-tests.exe') -Force

$legacyV6Included = $false
$legacyV6Hash = ''
if (Test-Path -LiteralPath $LegacyV6InstallerPath -PathType Leaf) {
    $legacyV6Hash = (Get-FileHash -LiteralPath $LegacyV6InstallerPath -Algorithm SHA256).Hash.ToUpperInvariant()
    if ($legacyV6Hash -ne $ExpectedLegacyV6Sha256) {
        throw "Legacy v6.17 installer SHA-256 mismatch ($legacyV6Hash != $ExpectedLegacyV6Sha256)."
    }
    Copy-Item -LiteralPath $LegacyV6InstallerPath -Destination (Join-Path $payloadDest 'setup-v6.exe') -Force
    $legacyV6Included = $true
}

# 5. Hash every staged media file (matching ^(scripts|payload)/[a-z0-9_.-]+$) and every expected installed file
$mediaFiles = [ordered]@{}
foreach ($sub in 'scripts', 'payload') {
    $subDir = Join-Path $OutDir $sub
    foreach ($f in @(Get-ChildItem -LiteralPath $subDir -File | Sort-Object Name)) {
        $rel = "$sub/$($f.Name)"
        if ($rel -notmatch '^(scripts|payload)/[a-z0-9_.-]+$') {
            throw "Invalid media entry name: $rel"
        }
        $mediaFiles[$rel] = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToUpperInvariant()
    }
}

$installedMap = [ordered]@{}
foreach ($f in @(Get-ChildItem -LiteralPath $stageSource -Recurse -File | Sort-Object FullName)) {
    $rel = $f.FullName.Substring($stageSource.TrimEnd('\').Length + 1).Replace('\', '/')
    $installedMap[$rel] = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToUpperInvariant()
}
foreach ($binName in 'pc-detective-x.exe', 'pcdx-optimizer.exe', 'pcdx-optimizer-worker.exe', 'pcdx-emergency-recovery.exe') {
    if (!$installedMap.Contains($binName) -or $installedMap[$binName] -ne ([string]$verifiedHost.binary_hashes.$binName).ToUpperInvariant()) {
        throw "Staged installed file hash mismatch for $binName"
    }
}
if (!$installedMap.Contains('RELEASE_MANIFEST.json') -or !$installedMap.Contains('SHA256SUMS.txt')) {
    throw 'Expected RELEASE_MANIFEST.json and SHA256SUMS.txt in Host QA stage directory.'
}

$supersedesMediaSha = ''
if (-not [string]::IsNullOrWhiteSpace($SupersedesMediaJsonPath)) {
    if (!(Test-Path -LiteralPath $SupersedesMediaJsonPath -PathType Leaf)) {
        throw "SupersedesMediaJsonPath not found: $SupersedesMediaJsonPath"
    }
    $priorDoc = Get-Content -LiteralPath $SupersedesMediaJsonPath -Raw | ConvertFrom-Json -ErrorAction Stop
    if ([string]$priorDoc.revision -cne $EvidenceRevision -or
        [string]$priorDoc.installer_sha256 -cne $actualSetupHash -or
        [string]$priorDoc.legacy_v6_sha256 -cne $legacyV6Hash) {
        throw 'Cannot mark medium as superseding prior media.json: revision or installer SHA-256 differs.'
    }
    foreach ($payKey in 'payload/setup.exe', 'payload/recovery-tests.exe', 'payload/setup-v6.exe') {
        $inNew = $mediaFiles.Contains($payKey)
        $inOld = ($null -ne $priorDoc.files.PSObject.Properties[$payKey])
        if ($inNew -ne $inOld -or ($inNew -and [string]$priorDoc.files.$payKey -cne $mediaFiles[$payKey])) {
            throw "Cannot mark medium as superseding prior media.json: payload digest mismatch for '$payKey'."
        }
    }
    $oldInstalledProps = @($priorDoc.installed.PSObject.Properties)
    if ($oldInstalledProps.Count -ne $installedMap.Count) {
        throw 'Cannot mark medium as superseding prior media.json: installed file count differs.'
    }
    foreach ($op in $oldInstalledProps) {
        if (-not $installedMap.Contains($op.Name) -or $installedMap[$op.Name] -cne [string]$op.Value) {
            throw "Cannot mark medium as superseding prior media.json: installed file digest differs for '$($op.Name)'."
        }
    }
    $supersedesMediaSha = (Get-FileHash -LiteralPath $SupersedesMediaJsonPath -Algorithm SHA256).Hash.ToUpperInvariant()
}

$mediaDoc = [ordered]@{
    schema             = 1
    volume_label       = 'PCDX_GUEST_QA'
    revision           = $EvidenceRevision
    created_utc        = [datetime]::UtcNow.ToString('o')
    installer_sha256   = $actualSetupHash
    legacy_v6_included = $legacyV6Included
    legacy_v6_sha256   = $legacyV6Hash
    files              = $mediaFiles
    installed          = $installedMap
}
if (-not [string]::IsNullOrWhiteSpace($supersedesMediaSha)) {
    $mediaDoc['supersedes_media_sha256'] = $supersedesMediaSha
    $mediaDoc['supersedes_reason'] = $SupersedesReason
}
$mediaJsonPath = Join-Path $OutDir 'media.json'
[IO.File]::WriteAllText($mediaJsonPath, ($mediaDoc | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
$mediaJsonHash = (Get-FileHash -LiteralPath $mediaJsonPath -Algorithm SHA256).Hash.ToUpperInvariant()

# 6. Optionally build a read-only ISO (`PCDX_GUEST_QA`) via standard-user IMAPI2 COM API
$isoCreated = $false
$isoHash = ''
$isoNote = 'Skipped (-SkipIso)'
if (-not $SkipIso) {
    $isoParent = Split-Path -Parent $IsoPath
    if (!(Test-Path -LiteralPath $isoParent -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $isoParent -Force
    }
    Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;

public static class PcdxIsoWriter {
    public static void WriteStreamToFile(object comStream, string targetPath) {
        IStream src = (IStream)comStream;
        byte[] buffer = new byte[1024 * 1024];
        IntPtr readPtr = Marshal.AllocHGlobal(sizeof(int));
        try {
            using (FileStream dst = new FileStream(targetPath, FileMode.CreateNew, FileAccess.Write, FileShare.None)) {
                while (true) {
                    src.Read(buffer, buffer.Length, readPtr);
                    int n = Marshal.ReadInt32(readPtr);
                    if (n <= 0) break;
                    dst.Write(buffer, 0, n);
                }
                dst.Flush(true);
            }
        } finally {
            Marshal.FreeHGlobal(readPtr);
            Marshal.FinalReleaseComObject(src);
        }
    }
}
"@
    $fsi = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
    try {
        $fsi.FileSystemsToCreate = 7 # ISO9660 (1) + Joliet (2) + UDF (4)
        $fsi.VolumeName = 'PCDX_GUEST_QA'
        $fsi.FreeMediaBlocks = 0
        $fsi.Root.AddTree($OutDir, $false)
        $imgResult = $fsi.CreateResultImage()
        [PcdxIsoWriter]::WriteStreamToFile($imgResult.ImageStream, $IsoPath)
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($imgResult)
    } finally {
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($fsi)
    }
    $isoCreated = $true
    $isoHash = (Get-FileHash -LiteralPath $IsoPath -Algorithm SHA256).Hash.ToUpperInvariant()
    $isoNote = 'Created via standard-user IMAPI2FS (ISO9660+Joliet+UDF)'
    [IO.File]::WriteAllText("$IsoPath.sha256", "$isoHash  $(Split-Path -Leaf $IsoPath)`r`n", [Text.UTF8Encoding]::new($false))
}

$summary = [ordered]@{
    mode                 = 'BuildMedia'
    status               = 'PASS'
    requires_elevation   = $false
    revision             = $EvidenceRevision
    out_dir              = $OutDir
    media_json_sha256    = $mediaJsonHash
    installer_sha256     = $actualSetupHash
    legacy_v6_included   = $legacyV6Included
    legacy_v6_sha256     = $legacyV6Hash
    media_file_count     = $mediaFiles.Count
    installed_file_count = $installedMap.Count
    iso_created          = $isoCreated
    iso_path             = if ($isoCreated) { $IsoPath } else { '' }
    iso_sha256           = $isoHash
    iso_note             = $isoNote
}
Write-Output ($summary | ConvertTo-Json -Depth 6)
