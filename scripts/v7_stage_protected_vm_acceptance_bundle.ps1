<#
.SYNOPSIS
    PC DETECTIVE X V7 — Protected Administrator-Controlled VM Acceptance Bundle Stager & Trust-Boundary Verifier.

.DESCRIPTION
    Resolves the host elevation trust boundary for Hyper-V VM acceptance testing:
      - NEVER executes elevated scripts from user-writable workspace directories (`C:\PCDX\pc-detective-x`,
        `C:\PCDX\VMs`, `%TEMP%`, or `%USERPROFILE%`).
      - Default `-Mode PlanOnly` is 100% READ-ONLY and safe in non-elevated shells (zero writes, zero ACL edits).
      - `-Mode VerifyProtectedBundle` performs strict read-only verification of an administrator-controlled bundle:
          * Privileged owner (`S-1-5-18`, `S-1-5-32-544`, or TrustedInstaller) on root, subdirectories,
            launcher, every PowerShell dependency, and every ancestor directory up to volume root.
          * Protected DACL (`SE_DACL_PROTECTED`) with ZERO non-admin write bits (`WRITE_MASK = 0x500D0156`)
            on Bundle/Launcher/Scripts, and strictly Admin+SYSTEM-only ACLs on `Reports` and `Temp`.
          * ZERO reparse points / symlinks / directory junctions on any target or ancestor directory.
          * ZERO NTFS hardlinks (`NumberOfLinks == 1` via `GetFileInformationByHandle`) on every bundle file.
          * Exact SHA-256 verification of the launcher, every PowerShell dependency, Host QA report,
            V7 installer, and legacy V6 installer against `BUNDLE_MANIFEST.json` + independent trusted pins.
          * Verifies full system PowerShell path (`%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`)
            and ZERO `-NoExit` flags in the protected launcher.
      - `-Mode StageProtectedBundle` requires an explicitly elevated Administrator session (NEVER bypasses UAC)
        and stages the verified immutable execution bundle into `C:\ProgramData\PCDetectiveX_VmAcceptance`.
#>
[CmdletBinding()]
param(
    [ValidateSet('PlanOnly', 'VerifyProtectedBundle', 'StageProtectedBundle', 'LibraryOnly')]
    [string]$Mode = 'PlanOnly',

    [ValidateSet('Win10', 'Win11')]
    [string]$Guest = 'Win11',

    [string]$ProtectedRoot = 'C:\ProgramData\PCDetectiveX_VmAcceptance',

    [string]$SourceRepoRoot = '',

    [string]$HostQaReportPath = '',

    [string]$ExpectedHostQaRevision = '5883a12eca550b165d671ae0b84a071d4299b4b8',

    [string]$ExpectedInstallerSha256 = '2EED87039DCBDDA2C884CE64CD6BA404641A43693EA43DCF383530BE24843EB6',

    [string]$ExpectedLegacyV6InstallerSha256 = '72D0A4DE17DAA4AC9BE09436E1FFB0C800D004BB595F6B9D19750BB0D85E7EC1',

    [string]$LegacyV6InstallerPath = '',

    [string]$ProtectedSourceVmName = 'PCDX-WIN11-TEST',

    [string]$ProtectedSourceVmId = '4ad17a5a-e782-4332-9129-29835f4ae02c',

    [string]$ProtectedCleanCheckpointName = '01_CLEAN_WIN11',

    [string]$ProtectedCleanCheckpointId = '43257d72-b5cd-472f-95d8-a45fdced7e45',

    [string]$ExpectedScriptHashesPath = '',

    [switch]$AllowUnpinnedSourceReview
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:WRITE_MASK = [int]0x500D0156
$script:PRIVILEGED_SIDS = @(
    'S-1-5-18',
    'S-1-5-32-544',
    'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
)
# Read+Execute for Users (0x1200a9 has ZERO overlap with WRITE_MASK 0x500D0156), Full for SYSTEM + Administrators, Protected DACL
$script:BUNDLE_READONLY_SDDL = 'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)'
# Strictly Admin + SYSTEM only (zero non-admin access) for elevated Reports, Temp, and DisposableVM roots
$script:ADMIN_ONLY_SDDL = 'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'

$script:REQUIRED_SCRIPT_DEPENDENCIES = @(
    'scripts/v7_stage_protected_vm_acceptance_bundle.ps1',
    'scripts/v7_run_hyperv_vm_acceptance.ps1',
    'scripts/game_safety.ps1',
    'scripts/v7_harden_install_acl.ps1',
    'scripts/v7_vm_installer_acceptance.ps1',
    'scripts/v7_vm_acceptance_harness.ps1',
    'scripts/v7_release_qa.ps1'
)

$script:REQUIRED_HOST_QA_STAGES = @(
    'preflight', 'static', 'offline_probes', 'simulations',
    'rust_package', 'installer', 'captures', 'idle'
)

if (-not ('PcdxTrustBoundaryProbe' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

public static class PcdxTrustBoundaryProbe {
    [StructLayout(LayoutKind.Sequential)]
    private struct FILETIME { public uint dwLowDateTime; public uint dwHighDateTime; }

    [StructLayout(LayoutKind.Sequential)]
    private struct BY_HANDLE_FILE_INFORMATION {
        public uint FileAttributes;
        public FILETIME CreationTime;
        public FILETIME LastAccessTime;
        public FILETIME LastWriteTime;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle hFile, out BY_HANDLE_FILE_INFORMATION info);

    public sealed class FileHandleAudit {
        public uint LinkCount { get; set; }
        public uint Attributes { get; set; }
        public long SizeBytes { get; set; }
        public string Sha256Upper { get; set; }
    }

    public static FileHandleAudit InspectAndHashLockedReadOnly(string path) {
        using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read)) {
            BY_HANDLE_FILE_INFORMATION info;
            if (!GetFileInformationByHandle(fs.SafeFileHandle, out info)) {
                throw new InvalidOperationException("GetFileInformationByHandle failed: win32=" + Marshal.GetLastWin32Error());
            }
            using (var sha = SHA256.Create()) {
                byte[] hash = sha.ComputeHash(fs);
                return new FileHandleAudit {
                    LinkCount = info.NumberOfLinks,
                    Attributes = info.FileAttributes,
                    SizeBytes = fs.Length,
                    Sha256Upper = BitConverter.ToString(hash).Replace("-", "").ToUpperInvariant()
                };
            }
        }
    }
}
'@
}

function Test-CurrentProcessElevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $pr = New-Object Security.Principal.WindowsPrincipal($id)
    return [bool]$pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-VerifiedSystemPowerShellPath {
    $sysRoot = [Environment]::GetFolderPath('Windows')
    if ([string]::IsNullOrWhiteSpace($sysRoot)) {
        throw 'SECURITY ABORT: Unable to resolve Windows system root.'
    }
    $pwsh = Join-Path $sysRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (-not (Test-Path -LiteralPath $pwsh -PathType Leaf)) {
        throw "SECURITY ABORT: System PowerShell missing at '$pwsh'."
    }
    if (Test-HasReparsePointInChain -TargetPath $pwsh) {
        throw "SECURITY ABORT: Reparse point detected in system PowerShell path '$pwsh'."
    }
    $acl = Get-PathTrustAudit -TargetPath $pwsh -AllowStandardUserReadOnly
    if (-not $acl.owner_is_privileged -or $acl.non_admin_write_present) {
        throw "SECURITY ABORT: System PowerShell ACL/owner check failed: $($acl.reasons -join '; ')"
    }
    return $pwsh
}

function Assert-SafeNonTraversalAbsolutePath {
    param(
        [Parameter(Mandatory)][string]$PathValue,
        [Parameter(Mandatory)][string]$Label
    )
    if ([string]::IsNullOrWhiteSpace($PathValue)) {
        throw "SECURITY ABORT: $Label path is empty."
    }
    if ($PathValue.StartsWith('\\') -or $PathValue.StartsWith('//') -or $PathValue -match '(^|[\\/])\.\.([\\/]|$)') {
        throw "SECURITY ABORT: $Label rejects UNC paths and relative traversal ('$PathValue')."
    }
    if (-not [IO.Path]::IsPathRooted($PathValue)) {
        throw "SECURITY ABORT: $Label must be a rooted absolute path ('$PathValue')."
    }
    $full = [IO.Path]::GetFullPath($PathValue).TrimEnd('\')
    if ($full -notmatch '^[A-Za-z]:\\') {
        throw "SECURITY ABORT: $Label must reside on a local drive letter ('$full')."
    }
    return $full
}

function Test-HasReparsePointInChain {
    param([Parameter(Mandatory)][string]$TargetPath)
    $cur = $TargetPath.TrimEnd('\')
    while (-not [string]::IsNullOrWhiteSpace($cur)) {
        if ($cur -match '^[A-Za-z]:$') { break }
        if (Test-Path -LiteralPath $cur) {
            $item = Get-Item -LiteralPath $cur -Force
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                return $true
            }
        }
        $parent = Split-Path -Parent $cur
        if ([string]::IsNullOrWhiteSpace($parent) -or $parent -eq $cur) { break }
        $cur = $parent.TrimEnd('\')
    }
    return $false
}

function Get-PathTrustAudit {
    param(
        [Parameter(Mandatory)][string]$TargetPath,
        [switch]$RequireAdminOnlyNoUsers,
        [switch]$AllowStandardUserReadOnly,
        [switch]$AllowUnprotectedSystemAncestor
    )
    if (-not (Test-Path -LiteralPath $TargetPath)) {
        return [ordered]@{
            path                    = $TargetPath
            exists                  = $false
            owner_sid               = ''
            owner_is_privileged     = $false
            dacl_protected          = $false
            non_admin_write_present = $true
            non_admin_read_present  = $false
            has_reparse_point       = (Test-HasReparsePointInChain -TargetPath $TargetPath)
            compliant               = $false
            reasons                 = @('Path does not exist')
        }
    }

    $reparse = Test-HasReparsePointInChain -TargetPath $TargetPath
    $acl = Get-Acl -LiteralPath $TargetPath
    $ownerSid = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    $ownerPriv = $ownerSid -in $script:PRIVILEGED_SIDS
    $daclProtected = [bool]$acl.AreAccessRulesProtected
    $nonAdminWrite = $false
    $nonAdminRead = $false
    $offending = New-Object System.Collections.Generic.List[string]

    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }
        $sid = $rule.IdentityReference.Value
        if ($sid -in $script:PRIVILEGED_SIDS) { continue }
        $rights = [int]$rule.FileSystemRights
        if (($rights -band $script:WRITE_MASK) -ne 0) {
            $nonAdminWrite = $true
            $offending.Add("Non-admin write ACE: $sid (0x$($rights.ToString('X8')))")
        }
        if ($RequireAdminOnlyNoUsers) {
            $nonAdminRead = $true
            $offending.Add("Non-admin access ACE on admin-only path: $sid (0x$($rights.ToString('X8')))")
        }
    }

    $reasons = New-Object System.Collections.Generic.List[string]
    if ($reparse) { $reasons.Add('Reparse point / symlink / junction detected in path chain') }
    if (-not $ownerPriv) { $reasons.Add("Untrusted owner SID: $ownerSid") }
    if ((-not $AllowUnprotectedSystemAncestor) -and (-not $daclProtected)) {
        $reasons.Add('DACL is not protected from inheritance (SE_DACL_PROTECTED=0)')
    }
    if ($nonAdminWrite) { $reasons.Add('Non-admin write/modify/delete/take-ownership ACE present') }
    if ($RequireAdminOnlyNoUsers -and $nonAdminRead) { $reasons.Add('Non-admin read ACE present on admin-only path') }
    foreach ($o in $offending) { $reasons.Add($o) }

    $compliant = (-not $reparse) -and $ownerPriv -and ($AllowUnprotectedSystemAncestor -or $daclProtected) -and (-not $nonAdminWrite) -and ((-not $RequireAdminOnlyNoUsers) -or (-not $nonAdminRead))
    return [ordered]@{
        path                    = $TargetPath
        exists                  = $true
        owner_sid               = $ownerSid
        owner_is_privileged     = $ownerPriv
        dacl_protected          = $daclProtected
        non_admin_write_present = $nonAdminWrite
        non_admin_read_present  = $nonAdminRead
        has_reparse_point       = $reparse
        compliant               = $compliant
        reasons                 = $reasons.ToArray()
    }
}

function Assert-AncestorChainProtected {
    param(
        [Parameter(Mandatory)][string]$TargetPath,
        [Parameter(Mandatory)][string]$ProtectedBaseDir,
        [switch]$RequireAdminOnlyInsideBase
    )
    $normTarget = Assert-SafeNonTraversalAbsolutePath -PathValue $TargetPath -Label 'TargetPath'
    $normBase = Assert-SafeNonTraversalAbsolutePath -PathValue $ProtectedBaseDir -Label 'ProtectedBaseDir'

    $targetCmp = $normTarget.ToLowerInvariant()
    $baseCmp = $normBase.ToLowerInvariant()
    if ($targetCmp -ne $baseCmp -and (-not $targetCmp.StartsWith($baseCmp + '\'))) {
        throw "SECURITY ABORT: Path '$normTarget' escapes protected root '$normBase'."
    }
    if (Test-HasReparsePointInChain -TargetPath $normTarget) {
        throw "SECURITY ABORT: Reparse point detected in path chain of '$normTarget'."
    }

    $cur = $normTarget
    while ($true) {
        $isInsideBase = ($cur.ToLowerInvariant() -eq $baseCmp) -or ($cur.ToLowerInvariant().StartsWith($baseCmp + '\'))
        if ($isInsideBase) {
            $audit = Get-PathTrustAudit -TargetPath $cur -RequireAdminOnlyNoUsers:$RequireAdminOnlyInsideBase
            if (-not $audit.compliant) {
                throw "SECURITY ABORT: Protected path '$cur' failed trust audit ($($audit.reasons -join '; '))."
            }
        } else {
            # Ancestors above ProtectedRoot (e.g., C:\ProgramData or C:\): must be privileged-owned,
            # zero reparse points, and must not allow non-admin replace/delete/write-DAC on the parent!
            if ($cur -match '^[A-Za-z]:\\?$') { break }
            $ancAudit = Get-PathTrustAudit -TargetPath $cur -AllowUnprotectedSystemAncestor
            if (-not $ancAudit.owner_is_privileged) {
                throw "SECURITY ABORT: Ancestor directory '$cur' is not owned by SYSTEM/Administrators/TrustedInstaller (owner=$($ancAudit.owner_sid))."
            }
            if ($ancAudit.has_reparse_point) {
                throw "SECURITY ABORT: Ancestor directory '$cur' contains a reparse point."
            }
            # Note: C:\ProgramData natively grants Users CreateFiles/CreateFolders on itself so apps can create subfolders,
            # while ONLY Administrators/SYSTEM/CREATOR OWNER can rename/delete/modify subdirectories owned by Administrators.
            # Reject any non-standard ancestor (such as C:\PCDX or user profile dirs) that grants Users generic Modify/Delete!
            $progDataNorm = [IO.Path]::GetFullPath([Environment]::GetFolderPath('CommonApplicationData')).TrimEnd('\').ToLowerInvariant()
            if ($cur.ToLowerInvariant() -ne $progDataNorm -and $ancAudit.non_admin_write_present) {
                throw "SECURITY ABORT: Non-standard ancestor directory '$cur' grants non-admin write/modify access ($($ancAudit.reasons -join '; '))."
            }
        }
        $parent = Split-Path -Parent $cur
        if ([string]::IsNullOrWhiteSpace($parent) -or $parent -eq $cur) { break }
        $cur = $parent.TrimEnd('\')
    }
}

function Assert-ProtectedHostRootAllowed {
    param([Parameter(Mandatory)][string]$NormRoot)
    $progData = [IO.Path]::GetFullPath([Environment]::GetFolderPath('CommonApplicationData')).TrimEnd('\')
    $progFiles = [IO.Path]::GetFullPath([Environment]::GetFolderPath('ProgramFiles')).TrimEnd('\')
    $lower = $NormRoot.ToLowerInvariant()
    $allowedPrefixes = @(
        ($progData.ToLowerInvariant() + '\pcdetectivex_vmacceptance'),
        ($progFiles.ToLowerInvariant() + '\pc detective x')
    )
    $ok = $false
    foreach ($p in $allowedPrefixes) {
        if ($lower -eq $p -or $lower.StartsWith($p + '\')) { $ok = $true; break }
    }
    if (-not $ok) {
        throw "SECURITY ABORT: Protected execution root '$NormRoot' MUST reside under '$progData\PCDetectiveX_VmAcceptance' (refusing user-writable workspaces, C:\PCDX, %TEMP%, or %USERPROFILE%)."
    }
}

function Assert-VerifiedHostQaReport {
    param(
        [Parameter(Mandatory)][string]$ReportPath,
        [Parameter(Mandatory)][string]$ExpectedRev,
        [Parameter(Mandatory)][string]$ExpectedV7InstallerSha
    )
    $normReport = Assert-SafeNonTraversalAbsolutePath -PathValue $ReportPath -Label 'HostQaReportPath'
    if (-not (Test-Path -LiteralPath $normReport -PathType Leaf)) {
        throw "INTEGRITY ABORT: Authoritative Host QA report not found at '$normReport'."
    }
    if (Test-HasReparsePointInChain -TargetPath $normReport) {
        throw "SECURITY ABORT: Reparse point detected on Host QA report '$normReport'."
    }
    $audit = [PcdxTrustBoundaryProbe]::InspectAndHashLockedReadOnly($normReport)
    if ($audit.LinkCount -gt 1) {
        throw "SECURITY ABORT: NTFS hardlink detected on Host QA report '$normReport' (links=$($audit.LinkCount))."
    }
    $doc = (Get-Content -LiteralPath $normReport -Raw) | ConvertFrom-Json -ErrorAction Stop
    if ($doc.schema -ne 2 -or $doc.mode -ne 'Host' -or $doc.complete -isnot [bool] -or (-not $doc.complete)) {
        throw "INTEGRITY ABORT: Host QA report '$normReport' is incomplete or not schema-2 Host evidence."
    }
    if ([string]::IsNullOrWhiteSpace($ExpectedRev) -or $ExpectedRev -notmatch '^[0-9a-fA-F]{40}$') {
        throw 'INTEGRITY ABORT: ExpectedHostQaRevision must be a full 40-hex Git commit SHA.'
    }
    if ([string]$doc.revision -ne $ExpectedRev) {
        throw "INTEGRITY ABORT: Host QA report revision '$($doc.revision)' does not match expected revision '$ExpectedRev'."
    }
    try {
        [void][DateTime]::ParseExact([string]$doc.updated_utc, 'yyyy-MM-ddTHH:mm:ss.fffffffZ', [Globalization.CultureInfo]::InvariantCulture)
    } catch {
        throw "INTEGRITY ABORT: Host QA report updated_utc timestamp invalid ('$($doc.updated_utc)')."
    }

    $stageMap = @{}
    foreach ($reqId in $script:REQUIRED_HOST_QA_STAGES) {
        $matches = @($doc.stages | Where-Object { $_.id -eq $reqId })
        if ($matches.Count -ne 1 -or $matches[0].status -ne 'PASS') {
            throw "INTEGRITY ABORT: Host QA report missing passing stage '$reqId' (found=$($matches.Count))."
        }
        $stageMap[$reqId] = $matches[0]
    }

    $instSha = ([string]$stageMap['installer'].artifact_sha256).ToUpperInvariant()
    if ($instSha -notmatch '^[0-9A-F]{64}$') {
        throw 'INTEGRITY ABORT: Host QA report installer stage missing valid 64-hex SHA-256.'
    }
    $expUpper = $ExpectedV7InstallerSha.Trim().ToUpperInvariant()
    if ($expUpper -notmatch '^[0-9A-F]{64}$' -or $instSha -ne $expUpper) {
        throw "INTEGRITY ABORT: Host QA report installer SHA-256 ($instSha) differs from independently trusted pin ($expUpper)."
    }

    $binHashes = [ordered]@{}
    foreach ($bn in @('pc-detective-x.exe', 'pcdx-optimizer.exe', 'pcdx-optimizer-worker.exe', 'pcdx-emergency-recovery.exe')) {
        $h = ([string]$stageMap['rust_package'].binary_hashes.$bn).ToUpperInvariant()
        if ($h -notmatch '^[0-9A-F]{64}$') {
            throw "INTEGRITY ABORT: Host QA report missing valid binary SHA-256 for '$bn'."
        }
        $binHashes[$bn] = $h
    }

    return [ordered]@{
        report_path   = $normReport
        report_sha256 = $audit.Sha256Upper
        revision      = [string]$doc.revision
        run_id        = [string]$doc.run
        updated_utc   = [string]$doc.updated_utc
        installer_sha = $instSha
        binary_hashes = $binHashes
    }
}

function Invoke-VerifyProtectedBundle {
    param(
        [Parameter(Mandatory)][string]$BundleRootDir,
        [Parameter(Mandatory)][string]$ExpectedV7Sha,
        [Parameter(Mandatory)][string]$ExpectedV6Sha,
        [Parameter(Mandatory)][string]$ExpectedRev,
        [switch]$AllowUnrestrictedRootForTest
    )
    $normRoot = Assert-SafeNonTraversalAbsolutePath -PathValue $BundleRootDir -Label 'ProtectedRoot'
    if (-not $AllowUnrestrictedRootForTest) {
        Assert-ProtectedHostRootAllowed -NormRoot $normRoot
    }
    $bundleDir = Join-Path $normRoot 'Bundle'
    $reportsDir = Join-Path $normRoot 'Reports'
    $tempDir = Join-Path $normRoot 'Temp'
    $dispVmDir = Join-Path $normRoot 'DisposableVMs'
    $manifestPath = Join-Path $bundleDir 'BUNDLE_MANIFEST.json'

    foreach ($d in @($normRoot, $bundleDir)) {
        if (-not (Test-Path -LiteralPath $d -PathType Container)) {
            throw "TRUST BOUNDARY ABORT: Protected directory missing: '$d'."
        }
        Assert-AncestorChainProtected -TargetPath $d -ProtectedBaseDir $normRoot
    }
    foreach ($adminDir in @($reportsDir, $tempDir, $dispVmDir)) {
        if (-not (Test-Path -LiteralPath $adminDir -PathType Container)) {
            throw "TRUST BOUNDARY ABORT: Protected admin-only directory missing: '$adminDir'."
        }
        Assert-AncestorChainProtected -TargetPath $adminDir -ProtectedBaseDir $normRoot -RequireAdminOnlyInsideBase
    }

    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        throw "TRUST BOUNDARY ABORT: Bundle manifest missing at '$manifestPath'."
    }
    Assert-AncestorChainProtected -TargetPath $manifestPath -ProtectedBaseDir $normRoot
    $manAudit = [PcdxTrustBoundaryProbe]::InspectAndHashLockedReadOnly($manifestPath)
    if ($manAudit.LinkCount -gt 1) {
        throw "SECURITY ABORT: NTFS hardlink detected on BUNDLE_MANIFEST.json (links=$($manAudit.LinkCount))."
    }
    $manifest = (Get-Content -LiteralPath $manifestPath -Raw) | ConvertFrom-Json -ErrorAction Stop
    if ($manifest.schema_version -ne 1 -or [string]$manifest.expected_host_qa_revision -ne $ExpectedRev) {
        throw "INTEGRITY ABORT: Bundle manifest schema or Host QA revision mismatch."
    }
    if (([string]$manifest.expected_v7_installer_sha256).ToUpperInvariant() -ne $ExpectedV7Sha.ToUpperInvariant()) {
        throw "INTEGRITY ABORT: Bundle manifest V7 installer SHA-256 pin mismatch."
    }
    if (([string]$manifest.expected_v6_installer_sha256).ToUpperInvariant() -ne $ExpectedV6Sha.ToUpperInvariant()) {
        throw "INTEGRITY ABORT: Bundle manifest V6 installer SHA-256 pin mismatch."
    }

    # Verify every single pinned file in BUNDLE_MANIFEST.json (launcher, scripts, Host QA report, V7 & V6 installers)
    $requiredRelFiles = @(
        'Run_PCDX_V7_RC1_Win11_Acceptance_Protected.cmd',
        'artifacts/host_report.json',
        'artifacts/PCDetectiveX-7.0.0-rc1-Setup.exe',
        'artifacts/PCDetectiveX-6.17.0-exp-rc3-Setup.exe'
    ) + $script:REQUIRED_SCRIPT_DEPENDENCIES

    $verifiedFiles = [ordered]@{}
    foreach ($rel in $requiredRelFiles) {
        $prop = $manifest.files_sha256.PSObject.Properties[$rel]
        if ($null -eq $prop) {
            throw "INTEGRITY ABORT: Required bundle file '$rel' missing from BUNDLE_MANIFEST.json."
        }
        $expHash = ([string]$prop.Value).ToUpperInvariant()
        if ($expHash -notmatch '^[0-9A-F]{64}$') {
            throw "INTEGRITY ABORT: Invalid SHA-256 format for '$rel' in BUNDLE_MANIFEST.json."
        }
        $absFile = Join-Path $bundleDir ($rel -replace '/', '\')
        if (-not (Test-Path -LiteralPath $absFile -PathType Leaf)) {
            throw "INTEGRITY ABORT: Required bundle file missing on disk: '$absFile'."
        }
        Assert-AncestorChainProtected -TargetPath $absFile -ProtectedBaseDir $normRoot
        $fAudit = [PcdxTrustBoundaryProbe]::InspectAndHashLockedReadOnly($absFile)
        if ($fAudit.LinkCount -gt 1) {
            throw "SECURITY ABORT: NTFS hardlink detected on bundle file '$absFile' (links=$($fAudit.LinkCount))."
        }
        if ($fAudit.Sha256Upper -ne $expHash) {
            throw "INTEGRITY ABORT: SHA-256 mismatch on '$rel' (actual=$($fAudit.Sha256Upper) expected=$expHash)."
        }
        $verifiedFiles[$rel] = $fAudit.Sha256Upper
    }

    # Cross-check V7 & V6 installer digests against independently trusted parameters
    if ($verifiedFiles['artifacts/PCDetectiveX-7.0.0-rc1-Setup.exe'] -ne $ExpectedV7Sha.ToUpperInvariant()) {
        throw 'INTEGRITY ABORT: Bundled V7 installer hash does not match independent trusted SHA-256.'
    }
    if ($verifiedFiles['artifacts/PCDetectiveX-6.17.0-exp-rc3-Setup.exe'] -ne $ExpectedV6Sha.ToUpperInvariant()) {
        throw 'INTEGRITY ABORT: Bundled legacy V6 installer hash does not match independent trusted SHA-256.'
    }

    # Verify bundled Host QA report is complete and matches revision + installer pin
    $qaCheck = Assert-VerifiedHostQaReport `
        -ReportPath (Join-Path $bundleDir 'artifacts\host_report.json') `
        -ExpectedRev $ExpectedRev `
        -ExpectedV7InstallerSha $ExpectedV7Sha

    # Verify launcher content: full system powershell.exe path, ZERO -NoExit, ZERO writable repo paths
    $launcherPath = Join-Path $bundleDir 'Run_PCDX_V7_RC1_Win11_Acceptance_Protected.cmd'
    $launcherRaw = Get-Content -LiteralPath $launcherPath -Raw
    if ($launcherRaw -match '(?i)-NoExit') {
        throw 'SECURITY ABORT: Protected launcher must NOT contain -NoExit.'
    }
    if ($launcherRaw -notmatch '(?i)%SystemRoot%\\System32\\WindowsPowerShell\\v1\.0\\powershell\.exe|C:\\Windows\\System32\\WindowsPowerShell\\v1\.0\\powershell\.exe') {
        throw 'SECURITY ABORT: Protected launcher must invoke full system PowerShell executable path.'
    }
    if ($launcherRaw -match '(?i)C:\\PCDX\\pc-detective-x|C:\\PCDX\\VMs') {
        throw 'SECURITY ABORT: Protected launcher must NEVER reference user-writable workspace paths.'
    }

    $sysPwsh = Get-VerifiedSystemPowerShellPath

    return [ordered]@{
        verified            = $true
        protected_root      = $normRoot
        bundle_dir          = $bundleDir
        reports_dir         = $reportsDir
        temp_dir            = $tempDir
        disposable_vms_dir  = $dispVmDir
        manifest_path       = $manifestPath
        manifest_sha256     = $manAudit.Sha256Upper
        system_powershell   = $sysPwsh
        host_qa             = $qaCheck
        verified_file_count = $verifiedFiles.Count
        verified_files      = $verifiedFiles
        manifest            = $manifest
    }
}

if ($Mode -eq 'LibraryOnly') {
    return
}

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if ([string]::IsNullOrWhiteSpace($SourceRepoRoot)) {
    $SourceRepoRoot = Split-Path -Parent $ScriptDir
}
$normRoot = Assert-SafeNonTraversalAbsolutePath -PathValue $ProtectedRoot -Label 'ProtectedRoot'
$sysPwsh = Get-VerifiedSystemPowerShellPath

if ($Mode -eq 'PlanOnly') {
    $existingBundleVerified = $false
    $existingBundleError = $null
    if (Test-Path -LiteralPath (Join-Path $normRoot 'Bundle\BUNDLE_MANIFEST.json') -PathType Leaf) {
        try {
            $null = Invoke-VerifyProtectedBundle -BundleRootDir $normRoot -ExpectedV7Sha $ExpectedInstallerSha256 -ExpectedV6Sha $ExpectedLegacyV6InstallerSha256 -ExpectedRev $ExpectedHostQaRevision
            $existingBundleVerified = $true
        } catch {
            $existingBundleError = $_.Exception.Message
        }
    } else {
        $existingBundleError = 'Protected bundle not yet staged (requires explicit Administrator staging after independent security review).'
    }

    $repoAcl = Get-PathTrustAudit -TargetPath $SourceRepoRoot
    $plan = [ordered]@{
        schema_version                = 1
        mode                          = 'PlanOnly'
        zero_writes_performed         = $true
        current_session_elevated      = (Test-CurrentProcessElevated)
        system_powershell_verified    = $sysPwsh
        source_repo_root              = $SourceRepoRoot
        source_repo_trust_compliant   = $repoAcl.compliant
        source_repo_trust_reasons     = $repoAcl.reasons
        protected_root                = $normRoot
        bundle_dir                    = (Join-Path $normRoot 'Bundle')
        reports_dir                   = (Join-Path $normRoot 'Reports')
        temp_dir                      = (Join-Path $normRoot 'Temp')
        disposable_vms_dir            = (Join-Path $normRoot 'DisposableVMs')
        existing_bundle_verified      = $existingBundleVerified
        existing_bundle_status_detail = $existingBundleError
        required_script_dependencies  = $script:REQUIRED_SCRIPT_DEPENDENCIES
        expected_host_qa_revision     = $ExpectedHostQaRevision
        expected_v7_installer_sha256  = $ExpectedInstallerSha256.ToUpperInvariant()
        expected_v6_installer_sha256  = $ExpectedLegacyV6InstallerSha256.ToUpperInvariant()
        protected_source_vm           = [ordered]@{
            name                = $ProtectedSourceVmName
            id                  = $ProtectedSourceVmId
            clean_checkpoint    = $ProtectedCleanCheckpointName
            clean_checkpoint_id = $ProtectedCleanCheckpointId
        }
    }
    Write-Output ($plan | ConvertTo-Json -Depth 6)
    exit 0
}

if ($Mode -eq 'VerifyProtectedBundle') {
    $res = Invoke-VerifyProtectedBundle -BundleRootDir $normRoot -ExpectedV7Sha $ExpectedInstallerSha256 -ExpectedV6Sha $ExpectedLegacyV6InstallerSha256 -ExpectedRev $ExpectedHostQaRevision
    Write-Output ($res | ConvertTo-Json -Depth 7)
    exit 0
}

# --- StageProtectedBundle (Requires explicit elevated Administrator session; NEVER bypasses UAC) ---
if (-not (Test-CurrentProcessElevated)) {
    throw 'BLOCKED: StageProtectedBundle requires an explicitly user-elevated Administrator PowerShell session. Never bypass UAC.'
}
Assert-ProtectedHostRootAllowed -NormRoot $normRoot

if ([string]::IsNullOrWhiteSpace($HostQaReportPath)) {
    $HostQaReportPath = Join-Path $SourceRepoRoot 'target\release-qa\97a2bfb0ac3d43688a1310934eccf8e8\report.json'
}
$qa = Assert-VerifiedHostQaReport -ReportPath $HostQaReportPath -ExpectedRev $ExpectedHostQaRevision -ExpectedV7InstallerSha $ExpectedInstallerSha256

$v7Src = Join-Path (Split-Path -Parent $qa.report_path) 'installer\PCDetectiveX-7.0.0-rc1-Setup.exe'
if (-not (Test-Path -LiteralPath $v7Src -PathType Leaf)) {
    throw "INTEGRITY ABORT: Verified V7 installer missing at '$v7Src'."
}
$v7Audit = [PcdxTrustBoundaryProbe]::InspectAndHashLockedReadOnly($v7Src)
if ($v7Audit.LinkCount -gt 1 -or $v7Audit.Sha256Upper -ne $ExpectedInstallerSha256.ToUpperInvariant()) {
    throw "INTEGRITY ABORT: V7 installer failed hash/hardlink check (sha=$($v7Audit.Sha256Upper), links=$($v7Audit.LinkCount))."
}

if ([string]::IsNullOrWhiteSpace($LegacyV6InstallerPath)) {
    $LegacyV6InstallerPath = Join-Path $SourceRepoRoot 'dist\installer_output\PCDetectiveX-6.17.0-exp-rc3-Setup.exe'
}
if (-not (Test-Path -LiteralPath $LegacyV6InstallerPath -PathType Leaf)) {
    throw "INTEGRITY ABORT: Legacy V6 installer missing at '$LegacyV6InstallerPath'."
}
$v6Audit = [PcdxTrustBoundaryProbe]::InspectAndHashLockedReadOnly($LegacyV6InstallerPath)
if ($v6Audit.LinkCount -gt 1 -or $v6Audit.Sha256Upper -ne $ExpectedLegacyV6InstallerSha256.ToUpperInvariant()) {
    throw "INTEGRITY ABORT: Legacy V6 installer failed independent SHA-256/hardlink check (sha=$($v6Audit.Sha256Upper), expected=$($ExpectedLegacyV6InstallerSha256.ToUpperInvariant()), links=$($v6Audit.LinkCount))."
}

function Set-ProtectedAcl {
    param([string]$Path, [string]$Sddl, [switch]$IsDir)
    if (Test-HasReparsePointInChain -TargetPath $Path) {
        throw "SECURITY ABORT: Reparse point detected at '$Path'."
    }
    if ($IsDir) {
        $sd = New-Object System.Security.AccessControl.DirectorySecurity
        $sd.SetSecurityDescriptorSddlForm($Sddl)
        [IO.Directory]::SetAccessControl($Path, $sd)
    } else {
        $sd = New-Object System.Security.AccessControl.FileSecurity
        $sd.SetSecurityDescriptorSddlForm($Sddl)
        [IO.File]::SetAccessControl($Path, $sd)
    }
}

function Ensure-ProtectedDirectoryCleanOrOwned {
    param([string]$Path, [string]$Sddl)
    if (Test-HasReparsePointInChain -TargetPath $Path) {
        throw "SECURITY ABORT: Reparse point detected at '$Path'."
    }
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        $sd = New-Object System.Security.AccessControl.DirectorySecurity
        $sd.SetSecurityDescriptorSddlForm($Sddl)
        [void][IO.Directory]::CreateDirectory($Path, $sd)
    } else {
        # Never adopt a pre-existing directory planted/owned by a standard user!
        $existingAudit = Get-PathTrustAudit -TargetPath $Path -AllowUnprotectedSystemAncestor
        if (-not $existingAudit.owner_is_privileged) {
            throw "SECURITY ABORT: Pre-existing directory '$Path' is owned by untrusted SID '$($existingAudit.owner_sid)'. Refusing to adopt."
        }
        Set-ProtectedAcl -Path $Path -Sddl $Sddl -IsDir
    }
}

$bundleDir = Join-Path $normRoot 'Bundle'
$reportsDir = Join-Path $normRoot 'Reports'
$tempDir = Join-Path $normRoot 'Temp'
$dispVmDir = Join-Path $normRoot 'DisposableVMs'
$scriptsDst = Join-Path $bundleDir 'scripts'
$artDst = Join-Path $bundleDir 'artifacts'

foreach ($d in @($normRoot, $bundleDir, $scriptsDst, $artDst)) {
    Ensure-ProtectedDirectoryCleanOrOwned -Path $d -Sddl $script:BUNDLE_READONLY_SDDL
}
foreach ($ad in @($reportsDir, $tempDir, $dispVmDir)) {
    Ensure-ProtectedDirectoryCleanOrOwned -Path $ad -Sddl $script:ADMIN_ONLY_SDDL
}

$expectedScriptPins = $null
if (-not [string]::IsNullOrWhiteSpace($ExpectedScriptHashesPath)) {
    $normPinFile = Assert-SafeNonTraversalAbsolutePath -PathValue $ExpectedScriptHashesPath -Label 'ExpectedScriptHashesPath'
    if (-not (Test-Path -LiteralPath $normPinFile -PathType Leaf)) {
        throw "INTEGRITY ABORT: ExpectedScriptHashesPath not found at '$normPinFile'."
    }
    $pinAudit = [PcdxTrustBoundaryProbe]::InspectAndHashLockedReadOnly($normPinFile)
    if ($pinAudit.LinkCount -gt 1) { throw "SECURITY ABORT: Hardlink detected on ExpectedScriptHashesPath '$normPinFile'." }
    $expectedScriptPins = (Get-Content -LiteralPath $normPinFile -Raw) | ConvertFrom-Json -ErrorAction Stop
} elseif (-not $AllowUnpinnedSourceReview) {
    throw 'SECURITY ABORT: StageProtectedBundle requires -ExpectedScriptHashesPath (trusted script SHA-256 manifest) OR explicit -AllowUnpinnedSourceReview after manual review.'
}

$filesSha = [ordered]@{}
foreach ($rel in $script:REQUIRED_SCRIPT_DEPENDENCIES) {
    $src = Join-Path $SourceRepoRoot ($rel -replace '/', '\')
    if (-not (Test-Path -LiteralPath $src -PathType Leaf)) { throw "Missing script dependency: $src" }
    if (Test-HasReparsePointInChain -TargetPath $src) { throw "SECURITY ABORT: Reparse point detected on source script: $src" }
    $astErrs = $null
    [void][Management.Automation.Language.Parser]::ParseFile($src, [ref]$null, [ref]$astErrs)
    if (@($astErrs).Count -gt 0) { throw "SYNTAX ABORT: Source script '$rel' failed AST parse." }
    $sAudit = [PcdxTrustBoundaryProbe]::InspectAndHashLockedReadOnly($src)
    if ($sAudit.LinkCount -gt 1) { throw "Hardlink detected on source script: $src" }
    if ($null -ne $expectedScriptPins) {
        $pinProp = $expectedScriptPins.PSObject.Properties[$rel]
        if ($null -eq $pinProp) { throw "INTEGRITY ABORT: Missing expected SHA-256 pin for '$rel' in ExpectedScriptHashesPath." }
        $expPin = ([string]$pinProp.Value).ToUpperInvariant()
        if ($expPin -notmatch '^[0-9A-F]{64}$' -or $sAudit.Sha256Upper -ne $expPin) {
            throw "INTEGRITY ABORT: Source script '$rel' SHA-256 ($($sAudit.Sha256Upper)) does not match trusted pin ($expPin)."
        }
    }
    $dst = Join-Path $bundleDir ($rel -replace '/', '\')
    Copy-Item -LiteralPath $src -Destination $dst -Force
    Set-ProtectedAcl -Path $dst -Sddl $script:BUNDLE_READONLY_SDDL
    $dAudit = [PcdxTrustBoundaryProbe]::InspectAndHashLockedReadOnly($dst)
    if ($dAudit.Sha256Upper -ne $sAudit.Sha256Upper) { throw "Copy verification mismatch on $rel" }
    $filesSha[$rel] = $dAudit.Sha256Upper
}

$artPairs = @(
    @{ rel = 'artifacts/host_report.json'; src = $qa.report_path; exp = $qa.report_sha256 },
    @{ rel = 'artifacts/PCDetectiveX-7.0.0-rc1-Setup.exe'; src = $v7Src; exp = $ExpectedInstallerSha256.ToUpperInvariant() },
    @{ rel = 'artifacts/PCDetectiveX-6.17.0-exp-rc3-Setup.exe'; src = $LegacyV6InstallerPath; exp = $ExpectedLegacyV6InstallerSha256.ToUpperInvariant() }
)
foreach ($ap in $artPairs) {
    $dst = Join-Path $bundleDir ($ap.rel -replace '/', '\')
    Copy-Item -LiteralPath $ap.src -Destination $dst -Force
    Set-ProtectedAcl -Path $dst -Sddl $script:BUNDLE_READONLY_SDDL
    $dAudit = [PcdxTrustBoundaryProbe]::InspectAndHashLockedReadOnly($dst)
    if ($dAudit.Sha256Upper -ne $ap.exp) { throw "Artifact hash mismatch after copy: $($ap.rel)" }
    $filesSha[$ap.rel] = $dAudit.Sha256Upper
}

$launcherDst = Join-Path $bundleDir 'Run_PCDX_V7_RC1_Win11_Acceptance_Protected.cmd'
$orchDst = Join-Path $bundleDir 'scripts\v7_run_hyperv_vm_acceptance.ps1'
$manDst = Join-Path $bundleDir 'BUNDLE_MANIFEST.json'
$launcherContent = @"
@echo off
setlocal
title PC DETECTIVE X V7.0.0-rc1 - Protected Elevated Win11 Disposable-Clone Acceptance
set "PCDX_PWSH=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if not exist "%PCDX_PWSH%" (
  echo ERROR: System PowerShell executable missing at "%PCDX_PWSH%".
  exit /b 1
)
"%PCDX_PWSH%" -NoLogo -NoProfile -ExecutionPolicy Bypass -Command "`$p = Start-Process -FilePath '%PCDX_PWSH%' -Verb RunAs -Wait -PassThru -ArgumentList '-NoLogo','-NoProfile','-ExecutionPolicy','Bypass','-File','$orchDst','-Mode','ExecuteVmAcceptance','-Guest','$Guest','-ProtectedRoot','$normRoot','-BundleManifestPath','$manDst','-ProtectedSourceVmName','$ProtectedSourceVmName','-ProtectedSourceVmId','$ProtectedSourceVmId','-ProtectedCleanCheckpointName','$ProtectedCleanCheckpointName','-ProtectedCleanCheckpointId','$ProtectedCleanCheckpointId'; exit `$p.ExitCode"
exit /b %ERRORLEVEL%
"@
[IO.File]::WriteAllText($launcherDst, $launcherContent, [Text.UTF8Encoding]::new($false))
Set-ProtectedAcl -Path $launcherDst -Sddl $script:BUNDLE_READONLY_SDDL
$lAudit = [PcdxTrustBoundaryProbe]::InspectAndHashLockedReadOnly($launcherDst)
$filesSha['Run_PCDX_V7_RC1_Win11_Acceptance_Protected.cmd'] = $lAudit.Sha256Upper

$manifestObj = [ordered]@{
    schema_version                   = 1
    staged_utc                       = [DateTime]::UtcNow.ToString('o')
    guest                            = $Guest
    protected_root                   = $normRoot
    expected_host_qa_revision        = $ExpectedHostQaRevision
    expected_v7_installer_sha256     = $ExpectedInstallerSha256.ToUpperInvariant()
    expected_v6_installer_sha256     = $ExpectedLegacyV6InstallerSha256.ToUpperInvariant()
    expected_binary_hashes           = $qa.binary_hashes
    protected_source_vm_name         = $ProtectedSourceVmName
    protected_source_vm_id           = $ProtectedSourceVmId
    protected_clean_checkpoint_name  = $ProtectedCleanCheckpointName
    protected_clean_checkpoint_id    = $ProtectedCleanCheckpointId
    files_sha256                     = $filesSha
}
[IO.File]::WriteAllText($manDst, (($manifestObj | ConvertTo-Json -Depth 6) + "`r`n"), [Text.UTF8Encoding]::new($false))
Set-ProtectedAcl -Path $manDst -Sddl $script:BUNDLE_READONLY_SDDL

$verified = Invoke-VerifyProtectedBundle -BundleRootDir $normRoot -ExpectedV7Sha $ExpectedInstallerSha256 -ExpectedV6Sha $ExpectedLegacyV6InstallerSha256 -ExpectedRev $ExpectedHostQaRevision
Write-Output ($verified | ConvertTo-Json -Depth 7)
exit 0
