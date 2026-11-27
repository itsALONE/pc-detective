<#
.SYNOPSIS
    PC DETECTIVE X V7 — Protected Program Files ACL Hardener, Integrity Verifier & Uninstall Safety Inspector.

.DESCRIPTION
    Aligns NTFS permissions and integrity verification on the V7 installation directory
    (`C:\Program Files\PC Detective X`) and recovery storage root (`C:\ProgramData\PCDetectiveX`)
    with the exact Win32 security invariants enforced by `optimizer/src/worker.rs`
    (`validate_install_integrity`, `verify_recovery_binary`) and `recovery/src/keystore.rs`
    (`WindowsStorageAclChecker`).

    Security invariants:
      - Owner MUST be BUILTIN\Administrators (S-1-5-32-544), SYSTEM (S-1-5-18), or TrustedInstaller.
      - DACL MUST have SE_DACL_PROTECTED enabled (`AreAccessRulesProtected = $true`).
      - Zero non-admin Allow ACEs with any write/modify/delete/take-ownership bit in
        WRITE_MASK = 0x500D0156 (matching worker.rs:1648 and keystore.rs:863).
      - Zero reparse points / symlinks / directory junctions anywhere in the ancestor path.
      - Exact SHA-256 verification for all 4 V7 executables when pins are supplied.
      - NEVER overwrites, deletes, or regenerates existing DPAPI recovery keys, authenticated
        journals, head seals, or HostCanary stores.
#>
[CmdletBinding()]
param(
    [ValidateSet('VerifyOnly', 'HardenAndVerify', 'CheckUninstallSafety')]
    [string]$Mode = 'VerifyOnly',

    [string]$InstallDir = 'C:\Program Files\PC Detective X',

    [string]$RecoveryRoot = 'C:\ProgramData\PCDetectiveX',

    [string]$ExpectedMainSha256 = '',
    [string]$ExpectedOptimizerSha256 = '',
    [string]$ExpectedWorkerSha256 = '',
    [string]$ExpectedEmergencySha256 = '',

    [string]$AuditDir = '',

    [switch]$AllowNonProgramFilesForTest,
    [switch]$SkipGamingGateForTest
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Exact bitmask matching optimizer/src/worker.rs:1648 and recovery/src/keystore.rs:863:
# FILE_WRITE_DATA(0x2) | FILE_APPEND_DATA(0x4) | FILE_WRITE_EA(0x10) | FILE_DELETE_CHILD(0x40) |
# FILE_WRITE_ATTRIBUTES(0x100) | DELETE(0x10000) | WRITE_DAC(0x40000) | WRITE_OWNER(0x80000) |
# GENERIC_ALL(0x10000000) | GENERIC_WRITE(0x40000000) = 0x500D0156 (fits in positive Int32)
$script:WRITE_MASK = [int]0x500D0156

# Exact privileged SID allowlist matching worker.rs:1811 and keystore.rs:952
$script:PRIVILEGED_SIDS = @(
    'S-1-5-18',
    'S-1-5-32-544',
    'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
)

# Install directory SDDL:
# Owner = BUILTIN\Administrators (BA), Group = BA, Protected DACL (P),
# SYSTEM = Full (FA), Administrators = Full (FA), Builtin Users = Read+Execute ONLY (0x1200a9)
# Note: (0x1200a9 -band 0x500D0156) == 0 -> zero non-admin write bits!
$script:INSTALL_HARDENED_SDDL = 'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)'

# Recovery storage SDDL: Admin + SYSTEM ONLY (zero non-admin access)
$script:RECOVERY_HARDENED_SDDL = 'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'

$script:V7_BINARIES = @(
    'pc-detective-x.exe',
    'pcdx-optimizer.exe',
    'pcdx-optimizer-worker.exe',
    'pcdx-emergency-recovery.exe'
)

function Test-IsAdministrator {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $pr = New-Object Security.Principal.WindowsPrincipal($id)
    return $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-SafeAbsolutePath {
    param(
        [Parameter(Mandatory)][string]$PathValue,
        [Parameter(Mandatory)][string]$Label
    )
    if ([string]::IsNullOrWhiteSpace($PathValue)) {
        throw "SECURITY ABORT: $Label path is empty."
    }
    if ($PathValue.StartsWith('\\') -or $PathValue.StartsWith('//') -or $PathValue -match '(^|[\\/])\.\.([\\/]|$)') {
        throw "SECURITY ABORT: $Label rejects UNC paths or path traversal ('$PathValue')."
    }
    if (-not [IO.Path]::IsPathRooted($PathValue)) {
        throw "SECURITY ABORT: $Label must be an absolute path ('$PathValue')."
    }
    $full = [IO.Path]::GetFullPath($PathValue).TrimEnd('\')
    return $full
}

function Assert-ProtectedInstallRoot {
    param([Parameter(Mandatory)][string]$NormInstallDir)
    if ($AllowNonProgramFilesForTest) {
        return
    }
    $allowed = @(
        'c:\program files\pc detective x',
        'c:\program files (x86)\pc detective x'
    )
    $lower = $NormInstallDir.ToLowerInvariant()
    if ($lower -notin $allowed) {
        throw "SECURITY ABORT: Install directory '$NormInstallDir' is outside allowed protected Program Files roots."
    }
}

function Test-HasReparsePointInAncestors {
    param([Parameter(Mandatory)][string]$TargetPath)
    $cur = $TargetPath
    while (-not [string]::IsNullOrWhiteSpace($cur)) {
        if (Test-Path -LiteralPath $cur) {
            $item = Get-Item -LiteralPath $cur -Force
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                return $true
            }
        }
        $parent = Split-Path -Parent $cur
        if ([string]::IsNullOrWhiteSpace($parent) -or $parent -eq $cur) {
            break
        }
        $cur = $parent
    }
    return $false
}

function Get-PathAclAudit {
    param(
        [Parameter(Mandatory)][string]$TargetPath,
        [switch]$RequireAdminOnlyNoUsers
    )
    if (-not (Test-Path -LiteralPath $TargetPath)) {
        return [ordered]@{
            path                   = $TargetPath
            exists                 = $false
            owner_sid              = ''
            owner_is_privileged    = $false
            dacl_protected         = $false
            non_admin_write_present = $true
            non_admin_read_present  = $false
            has_reparse_point      = (Test-HasReparsePointInAncestors -TargetPath $TargetPath)
            compliant              = $false
            reasons                = @('Target path does not exist')
        }
    }

    $reparse = Test-HasReparsePointInAncestors -TargetPath $TargetPath
    $acl = Get-Acl -LiteralPath $TargetPath
    $ownerSid = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    $ownerPriv = $ownerSid -in $script:PRIVILEGED_SIDS
    $daclProtected = [bool]$acl.AreAccessRulesProtected
    $nonAdminWrite = $false
    $nonAdminRead = $false
    $offendingRules = New-Object System.Collections.Generic.List[string]

    $rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
    foreach ($rule in $rules) {
        if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) {
            continue
        }
        $sid = $rule.IdentityReference.Value
        if ($sid -in $script:PRIVILEGED_SIDS) {
            continue
        }
        $rights = [int]$rule.FileSystemRights
        if (($rights -band $script:WRITE_MASK) -ne 0) {
            $nonAdminWrite = $true
            $offendingRules.Add("Non-admin write ACE: $sid (0x$($rights.ToString('X8')))")
        }
        if ($RequireAdminOnlyNoUsers) {
            $nonAdminRead = $true
            $offendingRules.Add("Non-admin access ACE on admin-only store: $sid (0x$($rights.ToString('X8')))")
        }
    }

    $reasons = New-Object System.Collections.Generic.List[string]
    if ($reparse) { $reasons.Add('Reparse point / symlink / junction detected in path') }
    if (-not $ownerPriv) { $reasons.Add("Untrusted owner SID: $ownerSid") }
    if (-not $daclProtected) { $reasons.Add('DACL is not protected from inheritance (SE_DACL_PROTECTED=0)') }
    if ($nonAdminWrite) { $reasons.Add('Non-admin write/delete/modify ACE present') }
    if ($RequireAdminOnlyNoUsers -and $nonAdminRead) { $reasons.Add('Non-admin read ACE present on admin-only storage') }
    foreach ($o in $offendingRules) { $reasons.Add($o) }

    $compliant = (-not $reparse) -and $ownerPriv -and $daclProtected -and (-not $nonAdminWrite) -and ((-not $RequireAdminOnlyNoUsers) -or (-not $nonAdminRead))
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

function Set-HardenedSddlOnPath {
    param(
        [Parameter(Mandatory)][string]$TargetPath,
        [Parameter(Mandatory)][string]$Sddl,
        [switch]$IsDirectory
    )
    if (Test-HasReparsePointInAncestors -TargetPath $TargetPath) {
        throw "SECURITY ABORT: Refusing to apply ACL to reparse-point path '$TargetPath'."
    }
    if ($IsDirectory) {
        $sd = New-Object System.Security.AccessControl.DirectorySecurity
        $sd.SetSecurityDescriptorSddlForm($Sddl)
        [IO.Directory]::SetAccessControl($TargetPath, $sd)
    } else {
        $sd = New-Object System.Security.AccessControl.FileSecurity
        $sd.SetSecurityDescriptorSddlForm($Sddl)
        [IO.File]::SetAccessControl($TargetPath, $sd)
    }
}

function Verify-PinnedBinaryHashes {
    param([Parameter(Mandatory)][string]$NormInstallDir)
    $pins = [ordered]@{
        'pc-detective-x.exe'          = $ExpectedMainSha256
        'pcdx-optimizer.exe'          = $ExpectedOptimizerSha256
        'pcdx-optimizer-worker.exe'   = $ExpectedWorkerSha256
        'pcdx-emergency-recovery.exe' = $ExpectedEmergencySha256
    }
    $results = [ordered]@{}
    foreach ($name in $pins.Keys) {
        $expected = $pins[$name].Trim().ToUpperInvariant()
        $filePath = Join-Path $NormInstallDir $name
        if (-not (Test-Path -LiteralPath $filePath -PathType Leaf)) {
            throw "INTEGRITY ABORT: Required V7 executable missing: '$filePath'."
        }
        if (Test-HasReparsePointInAncestors -TargetPath $filePath) {
            throw "SECURITY ABORT: Reparse point detected on binary '$filePath'."
        }
        $actual = (Get-FileHash -LiteralPath $filePath -Algorithm SHA256).Hash.ToUpperInvariant()
        if (-not [string]::IsNullOrEmpty($expected)) {
            if ($expected -notmatch '^[0-9A-F]{64}$') {
                throw "INTEGRITY ABORT: Invalid expected SHA-256 pin format for '$name'."
            }
            if ($actual -ne $expected) {
                throw "INTEGRITY ABORT: SHA-256 mismatch for '$name' (actual=$actual expected=$expected)."
            }
        }
        $results[$name] = [ordered]@{
            sha256   = $actual
            pinned   = (-not [string]::IsNullOrEmpty($expected))
            verified = $true
        }
    }
    return $results
}

function Invoke-UninstallSafetyCheck {
    param([Parameter(Mandatory)][string]$NormRecoveryRoot)
    $recDir = Join-Path $NormRecoveryRoot 'Recovery'
    $canaryDir = Join-Path $NormRecoveryRoot 'HostCanary_VisualAnimation'

    $hasJournal = Test-Path -LiteralPath (Join-Path $recDir 'recovery-journal.v2') -PathType Leaf
    $hasKey = Test-Path -LiteralPath (Join-Path $recDir 'recovery-key.v1.dpapi') -PathType Leaf
    $hasSeal = Test-Path -LiteralPath (Join-Path $recDir 'recovery-head.v2.seal') -PathType Leaf
    $hasCanaryJournal = Test-Path -LiteralPath (Join-Path $canaryDir 'recovery-journal.v2') -PathType Leaf
    $hasCanaryKey = Test-Path -LiteralPath (Join-Path $canaryDir 'recovery-key.v1.dpapi') -PathType Leaf

    $warningRequired = $hasJournal -or $hasKey -or $hasSeal -or $hasCanaryJournal -or $hasCanaryKey
    return [ordered]@{
        mode                    = 'CheckUninstallSafety'
        recovery_root           = $NormRecoveryRoot
        has_recovery_journal    = $hasJournal
        has_recovery_key        = $hasKey
        has_head_seal           = $hasSeal
        has_canary_journal      = $hasCanaryJournal
        has_canary_key          = $hasCanaryKey
        warning_required        = $warningRequired
        preserve_recovery_store = $true
        zero_writes_performed   = $true
    }
}

$normRecovery = Assert-SafeAbsolutePath -PathValue $RecoveryRoot -Label 'RecoveryRoot'

if ($Mode -eq 'CheckUninstallSafety') {
    $res = Invoke-UninstallSafetyCheck -NormRecoveryRoot $normRecovery
    Write-Output ($res | ConvertTo-Json -Depth 5)
    exit 0
}

$normInstall = Assert-SafeAbsolutePath -PathValue $InstallDir -Label 'InstallDir'
Assert-ProtectedInstallRoot -NormInstallDir $normInstall

if ($Mode -eq 'HardenAndVerify') {
    if (-not $SkipGamingGateForTest) {
        $gameSafety = Join-Path $PSScriptRoot 'game_safety.ps1'
        if (Test-Path -LiteralPath $gameSafety -PathType Leaf) {
            . $gameSafety
            $hits = @(Find-ActiveGamesOrAntiCheat)
            if ($hits.Count -gt 0) {
                throw "BLOCKED (GAMING SAFETY GATE): Active game/anti-cheat detected ($($hits -join ', '))."
            }
        }
    }
    if (-not (Test-IsAdministrator)) {
        throw 'SECURITY ABORT: HardenAndVerify requires Administrator privileges.'
    }
    if (-not (Test-Path -LiteralPath $normInstall -PathType Container)) {
        throw "INSTALL ABORT: Install directory does not exist: '$normInstall'."
    }
    if (Test-HasReparsePointInAncestors -TargetPath $normInstall) {
        throw "SECURITY ABORT: Reparse point detected in install path '$normInstall'."
    }

    # 1. Verify all 4 binary hashes BEFORE hardening ACLs.
    $hashReport = Verify-PinnedBinaryHashes -NormInstallDir $normInstall

    # 2. Harden install root directory + all contained subdirectories and files.
    Set-HardenedSddlOnPath -TargetPath $normInstall -Sddl $script:INSTALL_HARDENED_SDDL -IsDirectory
    foreach ($subDir in @(Get-ChildItem -LiteralPath $normInstall -Recurse -Directory -Force)) {
        if (($subDir.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "SECURITY ABORT: Reparse point subdirectory detected inside install root: '$($subDir.FullName)'."
        }
        Set-HardenedSddlOnPath -TargetPath $subDir.FullName -Sddl $script:INSTALL_HARDENED_SDDL -IsDirectory
    }
    foreach ($file in @(Get-ChildItem -LiteralPath $normInstall -Recurse -File -Force)) {
        if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "SECURITY ABORT: Reparse point file detected inside install root: '$($file.FullName)'."
        }
        Set-HardenedSddlOnPath -TargetPath $file.FullName -Sddl $script:INSTALL_HARDENED_SDDL
    }

    # 3. Ensure Recovery root exists with Admin+SYSTEM-only ACL WITHOUT touching existing keys/journals!
    if (Test-HasReparsePointInAncestors -TargetPath $normRecovery) {
        throw "SECURITY ABORT: Reparse point detected in recovery root '$normRecovery'."
    }
    if (-not (Test-Path -LiteralPath $normRecovery -PathType Container)) {
        $sd = New-Object System.Security.AccessControl.DirectorySecurity
        $sd.SetSecurityDescriptorSddlForm($script:RECOVERY_HARDENED_SDDL)
        [void][IO.Directory]::CreateDirectory($normRecovery, $sd)
    }
    $recSub = Join-Path $normRecovery 'Recovery'
    if (-not (Test-Path -LiteralPath $recSub -PathType Container)) {
        $sd = New-Object System.Security.AccessControl.DirectorySecurity
        $sd.SetSecurityDescriptorSddlForm($script:RECOVERY_HARDENED_SDDL)
        [void][IO.Directory]::CreateDirectory($recSub, $sd)
    }

    # 4. Re-verify EVERY hardened target independently after applying ACLs.
    $audits = New-Object System.Collections.Generic.List[object]
    $audits.Add((Get-PathAclAudit -TargetPath $normInstall))
    foreach ($bin in $script:V7_BINARIES) {
        $audits.Add((Get-PathAclAudit -TargetPath (Join-Path $normInstall $bin)))
    }
    $audits.Add((Get-PathAclAudit -TargetPath $normRecovery -RequireAdminOnlyNoUsers))
    $audits.Add((Get-PathAclAudit -TargetPath $recSub -RequireAdminOnlyNoUsers))

    $auditsArr = $audits.ToArray()
    $failed = @($auditsArr | Where-Object { -not $_.compliant })
    $report = [ordered]@{
        mode                = 'HardenAndVerify'
        timestamp_utc       = [DateTime]::UtcNow.ToString('o')
        install_dir         = $normInstall
        recovery_root       = $normRecovery
        all_compliant       = ($failed.Count -eq 0)
        binary_hashes       = $hashReport
        acl_audits          = $auditsArr
        recovery_preserved  = $true
    }
    $json = $report | ConvertTo-Json -Depth 6
    if (-not [string]::IsNullOrWhiteSpace($AuditDir)) {
        New-Item -ItemType Directory -Path $AuditDir -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $AuditDir 'v7_install_acl_audit.json'), $json, [Text.UTF8Encoding]::new($false))
    }
    Write-Output $json
    if ($failed.Count -gt 0) {
        throw "ACL VERIFICATION FAILED on $($failed.Count) path(s)."
    }
    exit 0
}

# VerifyOnly mode (100% read-only, zero writes)
$verifyHashes = $null
if (Test-Path -LiteralPath $normInstall -PathType Container) {
    $allBinsPresent = $true
    foreach ($bin in $script:V7_BINARIES) {
        if (-not (Test-Path -LiteralPath (Join-Path $normInstall $bin) -PathType Leaf)) {
            $allBinsPresent = $false
        }
    }
    if ($allBinsPresent) {
        $verifyHashes = Verify-PinnedBinaryHashes -NormInstallDir $normInstall
    }
}

$verifyAudits = New-Object System.Collections.Generic.List[object]
$verifyAudits.Add((Get-PathAclAudit -TargetPath $normInstall))
foreach ($bin in $script:V7_BINARIES) {
    $p = Join-Path $normInstall $bin
    if (Test-Path -LiteralPath $p) {
        $verifyAudits.Add((Get-PathAclAudit -TargetPath $p))
    }
}
if (Test-Path -LiteralPath $normRecovery) {
    $verifyAudits.Add((Get-PathAclAudit -TargetPath $normRecovery -RequireAdminOnlyNoUsers))
}
$recSubCheck = Join-Path $normRecovery 'Recovery'
if (Test-Path -LiteralPath $recSubCheck) {
    $verifyAudits.Add((Get-PathAclAudit -TargetPath $recSubCheck -RequireAdminOnlyNoUsers))
}

$verifyAuditsArr = $verifyAudits.ToArray()
$failedVerify = @($verifyAuditsArr | Where-Object { -not $_.compliant })
$out = [ordered]@{
    mode                  = 'VerifyOnly'
    zero_writes_performed = $true
    install_dir           = $normInstall
    recovery_root         = $normRecovery
    all_compliant         = ($failedVerify.Count -eq 0)
    binary_hashes         = $verifyHashes
    acl_audits            = $verifyAuditsArr
}
Write-Output ($out | ConvertTo-Json -Depth 6)
if ($failedVerify.Count -gt 0) {
    exit 2
}
exit 0
