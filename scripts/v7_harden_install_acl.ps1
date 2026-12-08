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
    [ValidateSet('VerifyOnly', 'HardenAndVerify', 'CheckUninstallSafety', 'PreserveEmergencyForUninstall', 'BackupBeforeUpgrade', 'RestoreUpgradeBackup', 'CleanupUpgradeBackup', 'GrantPerfLogUsers')]
    [string]$Mode = 'VerifyOnly',

    [string]$InstallDir = 'C:\Program Files\PC Detective X',

    [string]$RecoveryRoot = 'C:\ProgramData\PCDetectiveX',

    [string]$UpgradeBackupDir = 'C:\ProgramData\PCDetectiveX_UpgradeBackup',

    [string]$ExpectedMainSha256 = '',
    [string]$ExpectedOptimizerSha256 = '',
    [string]$ExpectedWorkerSha256 = '',
    [string]$ExpectedEmergencySha256 = '',

    [string]$AuditDir = '',

    [string]$DiagnosticLogPath = '',

    [string]$TargetUserSid = '',

    [switch]$AllowNonProgramFilesForTest,
    [switch]$SkipGamingGateForTest,
    [switch]$SkipRecoveryInit,
    [switch]$DryRunForTest
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')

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

# Leaf file SDDL (same exact principals and masks without container OICI flags):
$script:INSTALL_FILE_HARDENED_SDDL = 'O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)'

# Recovery storage SDDL: Admin + SYSTEM ONLY (zero non-admin access)
$script:RECOVERY_HARDENED_SDDL = 'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'

$script:CurrentOp = 'init'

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

if (-not ('PcdxWin32HardLinkProbe' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class PcdxWin32HardLinkProbe {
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

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool MoveFileExW(string lpExistingFileName, string lpNewFileName, uint dwFlags);

    public static uint GetLinkCount(string path) {
        using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) {
            BY_HANDLE_FILE_INFORMATION info;
            if (!GetFileInformationByHandle(fs.SafeFileHandle, out info)) {
                throw new InvalidOperationException("GetFileInformationByHandle failed: " + Marshal.GetLastWin32Error());
            }
            return info.NumberOfLinks;
        }
    }

    public static void AtomicReplaceFile(string sourcePath, string destinationPath) {
        const uint MOVEFILE_REPLACE_EXISTING = 0x1;
        const uint MOVEFILE_WRITE_THROUGH = 0x8;
        if (!MoveFileExW(sourcePath, destinationPath, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            throw new InvalidOperationException("MoveFileExW atomic replace failed: win32=" + Marshal.GetLastWin32Error());
        }
    }
}
'@
}

if (-not ('PcdxWin32PerfGroup' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Security.Principal;

public static class PcdxWin32PerfGroup {
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const uint TOKEN_QUERY = 0x0008;

    [StructLayout(LayoutKind.Sequential)]
    private struct LOCALGROUP_MEMBERS_INFO_0 {
        public IntPtr lgrmi0_sid;
    }

    [DllImport("user32.dll")]
    private static extern IntPtr GetShellWindow();

    [DllImport("user32.dll", SetLastError = true)]
    private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern uint NetLocalGroupAddMembers(
        string servername,
        string groupname,
        uint level,
        ref LOCALGROUP_MEMBERS_INFO_0 buf,
        uint totalentries);

    public static string TryGetDesktopShellUserSid() {
        IntPtr hwnd = GetShellWindow();
        if (hwnd == IntPtr.Zero) return "";
        uint pid = 0;
        GetWindowThreadProcessId(hwnd, out pid);
        if (pid <= 4) return "";
        IntPtr proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (proc == IntPtr.Zero) return "";
        try {
            IntPtr tok = IntPtr.Zero;
            if (!OpenProcessToken(proc, TOKEN_QUERY, out tok) || tok == IntPtr.Zero) return "";
            try {
                using (var id = new WindowsIdentity(tok)) {
                    return id.User != null ? id.User.Value : "";
                }
            } finally {
                CloseHandle(tok);
            }
        } finally {
            CloseHandle(proc);
        }
    }

    public static uint AddSidToLocalGroup(string localizedGroupName, string userSidStr) {
        var sid = new SecurityIdentifier(userSidStr);
        byte[] bytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(bytes, 0);
        IntPtr ptr = Marshal.AllocHGlobal(bytes.Length);
        try {
            Marshal.Copy(bytes, 0, ptr, bytes.Length);
            var member = new LOCALGROUP_MEMBERS_INFO_0 { lgrmi0_sid = ptr };
            return NetLocalGroupAddMembers(null, localizedGroupName, 0, ref member, 1);
        } finally {
            Marshal.FreeHGlobal(ptr);
        }
    }
}
'@
}

function Test-ValidInteractiveUserSid {
    param([string]$SidValue)
    if ([string]::IsNullOrWhiteSpace($SidValue)) {
        return $false
    }
    # Accept both standard Local/AD SIDs (S-1-5-21-...-RID>=1000 or 500) and Microsoft Entra ID (Azure AD) SIDs (S-1-12-1-...)
    return ($SidValue -match '^(S-1-5-21-\d+-\d+-\d+-(500|[1-9]\d{3,})|S-1-12-1-\d+-\d+-\d+-\d+)$')
}

function Resolve-LocalizedPerfLogUsersGroupName {
    # Always resolve from well-known SID S-1-5-32-559 (never hardcode English group names).
    $groupSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-559')
    $ntAccount = $groupSid.Translate([System.Security.Principal.NTAccount]).Value
    if ($ntAccount.Contains('\')) {
        return $ntAccount.Split('\', 2)[1]
    }
    return $ntAccount
}

function Resolve-InteractiveInstallingUserSid {
    param([string]$ExplicitSid = '')
    if (-not [string]::IsNullOrWhiteSpace($ExplicitSid)) {
        if (-not (Test-ValidInteractiveUserSid -SidValue $ExplicitSid)) {
            throw "SECURITY ABORT: Rejected non-interactive or invalid target user SID '$ExplicitSid'."
        }
        return $ExplicitSid
    }
    # Prefer the kernel-verified desktop shell (explorer.exe) user SID so both Split-Token UAC
    # and Over-the-Shoulder separate-admin UAC target the actual logged-on installing user.
    $shellSid = ''
    try {
        $shellSid = [PcdxWin32PerfGroup]::TryGetDesktopShellUserSid()
    } catch {
        $shellSid = ''
    }
    if (Test-ValidInteractiveUserSid -SidValue $shellSid) {
        return $shellSid
    }
    $curSid = ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
    if (Test-ValidInteractiveUserSid -SidValue $curSid) {
        return $curSid
    }
    throw "SECURITY ABORT: Unable to resolve a valid interactive Windows user SID for S-1-5-32-559 setup."
}

function Get-FileHardLinkCount {
    param([Parameter(Mandatory)][string]$FilePath)
    return [uint32][PcdxWin32HardLinkProbe]::GetLinkCount($FilePath)
}

function Assert-NoHardlink {
    param([Parameter(Mandatory)][string]$FilePath)
    $links = Get-FileHardLinkCount -FilePath $FilePath
    if ($links -gt 1) {
        throw "SECURITY ABORT: NTFS hardlink detected on '$FilePath' (NumberOfLinks=$links)."
    }
}

function Write-HardenedAuditJson {
    param(
        [Parameter(Mandatory)][string]$TargetAuditDir,
        [Parameter(Mandatory)][string]$FileName,
        [Parameter(Mandatory)][string]$JsonContent
    )
    $normAudit = Assert-SafeAbsolutePath -PathValue $TargetAuditDir -Label 'AuditDir'
    if (Test-HasReparsePointInAncestors -TargetPath $normAudit) {
        throw "SECURITY ABORT: Reparse point detected in AuditDir '$normAudit'."
    }
    if (-not (Test-Path -LiteralPath $normAudit -PathType Container)) {
        $sd = New-Object System.Security.AccessControl.DirectorySecurity
        $sd.SetSecurityDescriptorSddlForm($script:RECOVERY_HARDENED_SDDL)
        [void][IO.Directory]::CreateDirectory($normAudit, $sd)
    } else {
        $auditCheck = Get-PathAclAudit -TargetPath $normAudit -RequireAdminOnlyNoUsers
        if (-not $auditCheck.compliant) {
            throw "SECURITY ABORT: Existing AuditDir '$normAudit' failed hardened admin-only ACL verification ($($auditCheck.reasons -join '; '))."
        }
    }
    $outFile = Join-Path $normAudit $FileName
    if (Test-Path -LiteralPath $outFile) {
        if (Test-HasReparsePointInAncestors -TargetPath $outFile) {
            throw "SECURITY ABORT: Audit file '$outFile' is a reparse point."
        }
        Assert-NoHardlink -FilePath $outFile
    }
    [IO.File]::WriteAllText($outFile, $JsonContent, [Text.UTF8Encoding]::new($false))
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

function Format-HelperDiagText {
    param([AllowEmptyString()][string]$Text)
    if ($null -eq $Text) { return '' }
    $s = ($Text -replace '[\r\n]+', ' ').Trim()
    if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
        $s = $s -ireplace [regex]::Escape($env:USERPROFILE), '%USERPROFILE%'
    }
    $s = $s -replace '(?i)(?<=[A-Za-z]:\\Users\\)[^\\]+', '<user>'
    $s = $s -replace '(?is)(?:\b(?:password|passwd|token|secret|api[_-]?key|authorization|credential)\b["'']?\s*[:=]|\bbearer\s+).*', '[REDACTED]'
    if ($s.Length -gt 512) {
        $s = $s.Substring(0, 512) + '...[truncated]'
    }
    return $s
}

function Test-TrustedDiagParentDir {
    param([Parameter(Mandatory)][string]$DirPath)
    if ($AllowNonProgramFilesForTest) {
        return $true
    }
    $curSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $allowedSids = @($script:PRIVILEGED_SIDS) + @($curSid)
    $acl = Get-Acl -LiteralPath $DirPath
    $ownerSid = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($ownerSid -notin $allowedSids) {
        return $false
    }
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) {
            continue
        }
        $sid = $rule.IdentityReference.Value
        if ($sid -in $allowedSids) {
            continue
        }
        if (([int]$rule.FileSystemRights -band $script:WRITE_MASK) -ne 0) {
            return $false
        }
    }
    return $true
}

function Write-HelperDiag {
    param([Parameter(Mandatory)][string]$Message)
    if ([string]::IsNullOrWhiteSpace($DiagnosticLogPath)) {
        return
    }
    try {
        $normDiag = Assert-SafeAbsolutePath -PathValue $DiagnosticLogPath -Label 'DiagnosticLogPath'
        if (Test-HasReparsePointInAncestors -TargetPath $normDiag) {
            return
        }
        $diagParent = Split-Path -Parent $normDiag
        if ([string]::IsNullOrWhiteSpace($diagParent) -or (-not (Test-Path -LiteralPath $diagParent -PathType Container))) {
            return
        }
        if (-not (Test-TrustedDiagParentDir -DirPath $diagParent)) {
            return
        }
        if (Test-Path -LiteralPath $normDiag) {
            Assert-NoHardlink -FilePath $normDiag
            if ((Get-Item -LiteralPath $normDiag -Force).Length -ge 65536) {
                return
            }
        }
        $ts = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        $safeMsg = Format-HelperDiagText -Text $Message
        $line = "[$ts] [op=$($script:CurrentOp)] $safeMsg" + [Environment]::NewLine
        [IO.File]::AppendAllText($normDiag, $line, [Text.UTF8Encoding]::new($false))
    } catch {
        # Never mask the primary operation result because of diagnostic log I/O.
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
        $effectiveSddl = if ($Sddl -eq $script:INSTALL_HARDENED_SDDL) { $script:INSTALL_FILE_HARDENED_SDDL } else { $Sddl }
        $sd = New-Object System.Security.AccessControl.FileSecurity
        $sd.SetSecurityDescriptorSddlForm($effectiveSddl)
        [IO.File]::SetAccessControl($TargetPath, $sd)
    }
}

function Find-NestedReparsePoint {
    param([Parameter(Mandatory)][string]$RootDir)
    if (-not (Test-Path -LiteralPath $RootDir -PathType Container)) {
        return $null
    }
    # Non-following BFS walk: checks ReparsePoint attribute BEFORE ever descending into any child directory.
    $queue = New-Object System.Collections.Generic.Queue[string]
    $queue.Enqueue($RootDir)
    while ($queue.Count -gt 0) {
        $cur = $queue.Dequeue()
        foreach ($entry in [IO.Directory]::GetFileSystemEntries($cur)) {
            $attrs = [IO.File]::GetAttributes($entry)
            if (($attrs -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                return $entry
            }
            if (($attrs -band [IO.FileAttributes]::Directory) -ne 0) {
                $queue.Enqueue($entry)
            }
        }
    }
    return $null
}

function Ensure-HardenedRecoveryDirectory {
    param(
        [Parameter(Mandatory)][string]$DirPath,
        [Parameter(Mandatory)][string]$Label,
        [switch]$RefuseIfPopulatedRecoveryStore
    )
    if (Test-HasReparsePointInAncestors -TargetPath $DirPath) {
        throw "SECURITY ABORT: Reparse point detected in $Label '$DirPath'."
    }
    if (-not (Test-Path -LiteralPath $DirPath -PathType Container)) {
        if (Test-Path -LiteralPath $DirPath) {
            throw "SECURITY ABORT: $Label '$DirPath' exists as a non-directory file."
        }
        $sd = New-Object System.Security.AccessControl.DirectorySecurity
        $sd.SetSecurityDescriptorSddlForm($script:RECOVERY_HARDENED_SDDL)
        [void][IO.Directory]::CreateDirectory($DirPath, $sd)
        Write-HelperDiag "$Label-acl=CREATED_HARDENED"
        return
    }

    $nestedReparse = Find-NestedReparsePoint -RootDir $DirPath
    if ($null -ne $nestedReparse) {
        throw "SECURITY ABORT: Nested reparse point detected inside $Label at '$nestedReparse'."
    }

    $audit = Get-PathAclAudit -TargetPath $DirPath -RequireAdminOnlyNoUsers
    if ($audit.compliant) {
        Write-HelperDiag "$Label-acl=ALREADY_COMPLIANT"
        return
    }
    if (-not $audit.owner_is_privileged) {
        throw "SECURITY ABORT: Existing $Label '$DirPath' has untrusted owner ($($audit.owner_sid)); refusing to adopt non-admin pre-created directory."
    }
    if ($RefuseIfPopulatedRecoveryStore) {
        $hasStoreFiles =
            (Test-Path -LiteralPath (Join-Path $DirPath 'recovery-journal.v2') -PathType Leaf) -or
            (Test-Path -LiteralPath (Join-Path $DirPath 'recovery-key.v1.dpapi') -PathType Leaf) -or
            (Test-Path -LiteralPath (Join-Path $DirPath 'recovery-head.v2.seal') -PathType Leaf) -or
            (Test-Path -LiteralPath (Join-Path $DirPath 'recovery-store.v2.meta') -PathType Leaf)
        if ($hasStoreFiles) {
            throw "SECURITY ABORT: Existing $Label '$DirPath' contains authenticated recovery records under non-compliant ACL ($($audit.reasons -join '; ')); refusing to mask tampered ACL."
        }
    }
    # Harden the pre-existing privileged-owner directory in place without touching any existing children/keys/journals.
    Set-HardenedSddlOnPath -TargetPath $DirPath -Sddl $script:RECOVERY_HARDENED_SDDL -IsDirectory
    Write-HelperDiag "$Label-acl=HARDENED_EXISTING"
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
        Assert-NoHardlink -FilePath $filePath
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
    $hasStoreMeta = Test-Path -LiteralPath (Join-Path $recDir 'recovery-store.v2.meta') -PathType Leaf
    $hasCanaryJournal = Test-Path -LiteralPath (Join-Path $canaryDir 'recovery-journal.v2') -PathType Leaf
    $hasCanaryKey = Test-Path -LiteralPath (Join-Path $canaryDir 'recovery-key.v1.dpapi') -PathType Leaf
    $hasCanarySeal = Test-Path -LiteralPath (Join-Path $canaryDir 'recovery-head.v2.seal') -PathType Leaf

    $warningRequired = $hasJournal -or $hasKey -or $hasSeal -or $hasStoreMeta -or $hasCanaryJournal -or $hasCanaryKey -or $hasCanarySeal
    return [ordered]@{
        mode                    = 'CheckUninstallSafety'
        recovery_root           = $NormRecoveryRoot
        has_recovery_journal    = $hasJournal
        has_recovery_key        = $hasKey
        has_head_seal           = $hasSeal
        has_store_meta          = $hasStoreMeta
        has_canary_journal      = $hasCanaryJournal
        has_canary_key          = $hasCanaryKey
        has_canary_seal         = $hasCanarySeal
        warning_required        = $warningRequired
        preserve_recovery_store = $true
        zero_writes_performed   = $true
    }
}

try {
$script:CurrentOp = 'validate-paths'
Write-HelperDiag ("START mode=$Mode ps=$($PSVersionTable.PSVersion) is_admin=$(Test-IsAdministrator) script_root=$PSScriptRoot")

$normRecovery = Assert-SafeAbsolutePath -PathValue $RecoveryRoot -Label 'RecoveryRoot'

if ($Mode -eq 'CheckUninstallSafety') {
    $script:CurrentOp = 'check-uninstall-safety'
    $res = Invoke-UninstallSafetyCheck -NormRecoveryRoot $normRecovery
    Write-HelperDiag 'DONE mode=CheckUninstallSafety exit=0'
    Write-Output ($res | ConvertTo-Json -Depth 5)
    exit 0
}

$normInstall = Assert-SafeAbsolutePath -PathValue $InstallDir -Label 'InstallDir'
Assert-ProtectedInstallRoot -NormInstallDir $normInstall

$script:UPGRADE_BACKUP_FILES = @(
    'pc-detective-x.exe',
    'pcdx-optimizer.exe',
    'pcdx-optimizer-worker.exe',
    'pcdx-emergency-recovery.exe',
    'SHA256SUMS.txt',
    'RELEASE_MANIFEST.json',
    'scripts\v7_harden_install_acl.ps1',
    'scripts\game_safety.ps1'
)

function Test-ValidUpgradeBackup {
    param([Parameter(Mandatory)][string]$BackupPath)
    if (-not (Test-Path -LiteralPath $BackupPath -PathType Container)) { return $false }
    if (Test-HasReparsePointInAncestors -TargetPath $BackupPath) { return $false }
    $manifestPath = Join-Path $BackupPath 'backup_manifest.json'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { return $false }
    try {
        Assert-NoHardlink -FilePath $manifestPath
        $manifest = (Get-Content -LiteralPath $manifestPath -Raw) | ConvertFrom-Json
        $count = 0
        foreach ($prop in $manifest.files_sha256.PSObject.Properties) {
            $rel = $prop.Name
            if ($rel -notin $script:UPGRADE_BACKUP_FILES) { return $false }
            $expHash = ([string]$prop.Value).ToUpperInvariant()
            $bFile = Join-Path $BackupPath $rel
            if (-not (Test-Path -LiteralPath $bFile -PathType Leaf)) { return $false }
            if (Test-HasReparsePointInAncestors -TargetPath $bFile) { return $false }
            Assert-NoHardlink -FilePath $bFile
            $actHash = (Get-FileHash -LiteralPath $bFile -Algorithm SHA256).Hash.ToUpperInvariant()
            if ($actHash -ne $expHash) { return $false }
            $count++
        }
        return ($count -gt 0)
    } catch {
        return $false
    }
}

function Copy-FileAtomicVerified {
    param(
        [Parameter(Mandatory)][string]$SourcePath,
        [Parameter(Mandatory)][string]$DestinationPath,
        [Parameter(Mandatory)][string]$ExpectedSha256,
        [switch]$ApplyInstallAcl
    )
    $dstParent = Split-Path -Parent $DestinationPath
    if (-not (Test-Path -LiteralPath $dstParent -PathType Container)) {
        New-Item -ItemType Directory -Path $dstParent -Force | Out-Null
    }
    $tmpPath = $DestinationPath + '.pcdx_restore_tmp'
    if (Test-Path -LiteralPath $tmpPath) {
        Remove-Item -LiteralPath $tmpPath -Force
    }
    try {
        Copy-Item -LiteralPath $SourcePath -Destination $tmpPath -Force
        $verifyHash = (Get-FileHash -LiteralPath $tmpPath -Algorithm SHA256).Hash.ToUpperInvariant()
        if ($verifyHash -ne $ExpectedSha256) {
            throw "RESTORE ABORT: Staged file hash mismatch for '$DestinationPath' ($verifyHash != $ExpectedSha256)."
        }
        if ($ApplyInstallAcl) {
            Set-HardenedSddlOnPath -TargetPath $tmpPath -Sddl $script:INSTALL_HARDENED_SDDL
        }
        [PcdxWin32HardLinkProbe]::AtomicReplaceFile($tmpPath, $DestinationPath)
    } catch {
        if (Test-Path -LiteralPath $tmpPath) {
            Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue
        }
        throw
    }
}

function Copy-VerifiedEmergencyCliIfRecoveryExists {
    param(
        [Parameter(Mandatory)][string]$SourceInstallDir,
        [Parameter(Mandatory)][string]$TargetRecoveryRoot,
        [string]$ExpectedSha256 = ''
    )
    $safety = Invoke-UninstallSafetyCheck -NormRecoveryRoot $TargetRecoveryRoot
    if (-not $safety.warning_required) {
        return [ordered]@{
            preserved             = $false
            reason                = 'No authenticated recovery store detected.'
            zero_writes_performed = $true
        }
    }
    if (Test-HasReparsePointInAncestors -TargetPath $SourceInstallDir) {
        throw "SECURITY ABORT: Reparse point detected in install path '$SourceInstallDir'."
    }
    if (Test-HasReparsePointInAncestors -TargetPath $TargetRecoveryRoot) {
        throw "SECURITY ABORT: Reparse point detected in recovery root '$TargetRecoveryRoot'."
    }
    $srcEmergency = Join-Path $SourceInstallDir 'pcdx-emergency-recovery.exe'
    if (-not (Test-Path -LiteralPath $srcEmergency -PathType Leaf)) {
        throw "RECOVERY ABORT: Standalone emergency recovery binary missing at '$srcEmergency'."
    }
    if (Test-HasReparsePointInAncestors -TargetPath $srcEmergency) {
        throw "SECURITY ABORT: Reparse point detected on '$srcEmergency'."
    }
    Assert-NoHardlink -FilePath $srcEmergency
    $srcHash = (Get-FileHash -LiteralPath $srcEmergency -Algorithm SHA256).Hash.ToUpperInvariant()
    $expEmerg = $ExpectedSha256.Trim().ToUpperInvariant()
    if (-not [string]::IsNullOrEmpty($expEmerg)) {
        if ($expEmerg -notmatch '^[0-9A-F]{64}$' -or $srcHash -ne $expEmerg) {
            throw "INTEGRITY ABORT: pcdx-emergency-recovery.exe SHA-256 mismatch before preservation (actual=$srcHash expected=$expEmerg)."
        }
    }

    $emergDir = Join-Path $TargetRecoveryRoot 'EmergencyRecovery'
    if (Test-HasReparsePointInAncestors -TargetPath $emergDir) {
        throw "SECURITY ABORT: Reparse point detected in EmergencyRecovery destination '$emergDir'."
    }
    if (-not (Test-Path -LiteralPath $emergDir -PathType Container)) {
        if ($AllowNonProgramFilesForTest) {
            New-Item -ItemType Directory -Path $emergDir -Force | Out-Null
        } else {
            $sd = New-Object System.Security.AccessControl.DirectorySecurity
            $sd.SetSecurityDescriptorSddlForm($script:INSTALL_HARDENED_SDDL)
            [void][IO.Directory]::CreateDirectory($emergDir, $sd)
        }
    }
    $dstEmergency = Join-Path $emergDir 'pcdx-emergency-recovery.exe'
    if (Test-Path -LiteralPath $dstEmergency) {
        if (Test-HasReparsePointInAncestors -TargetPath $dstEmergency) {
            throw "SECURITY ABORT: Reparse point detected at '$dstEmergency'."
        }
        Assert-NoHardlink -FilePath $dstEmergency
    }
    Copy-FileAtomicVerified -SourcePath $srcEmergency -DestinationPath $dstEmergency -ExpectedSha256 $srcHash -ApplyInstallAcl:(-not $AllowNonProgramFilesForTest)
    $dstHash = (Get-FileHash -LiteralPath $dstEmergency -Algorithm SHA256).Hash.ToUpperInvariant()
    if ($dstHash -ne $srcHash) {
        throw "INTEGRITY ABORT: Preserved emergency recovery copy hash mismatch ($dstHash != $srcHash)."
    }

    $readmeText = @(
        'PC DETECTIVE X V7 — PRESERVED STANDALONE EMERGENCY RECOVERY',
        '===========================================================',
        'Authenticated recovery records were detected and preserved untouched.',
        '',
        'Emergency Recovery CLI : pcdx-emergency-recovery.exe',
        "Verified SHA-256       : $dstHash",
        "Recovery Store Root    : $TargetRecoveryRoot",
        '',
        'Read-only inspection (no restore point required):',
        "  pcdx-emergency-recovery.exe inspect-v2 `"$TargetRecoveryRoot\Recovery`"",
        '  pcdx-emergency-recovery.exe probe-system-protection',
        '',
        'تم حفظ أداة الاسترداد الطارئ المستقلة ومخزن الاسترداد الموثّق بالكامل دون حذف.'
    ) -join "`r`n"
    $readmePath = Join-Path $emergDir 'README_EMERGENCY_RECOVERY.txt'
    [IO.File]::WriteAllText($readmePath, $readmeText, [Text.UTF8Encoding]::new($false))

    if (-not $AllowNonProgramFilesForTest) {
        Set-HardenedSddlOnPath -TargetPath $emergDir -Sddl $script:INSTALL_HARDENED_SDDL -IsDirectory
        Set-HardenedSddlOnPath -TargetPath $dstEmergency -Sddl $script:INSTALL_HARDENED_SDDL
        Set-HardenedSddlOnPath -TargetPath $readmePath -Sddl $script:INSTALL_HARDENED_SDDL
    }

    return [ordered]@{
        preserved             = $true
        destination_exe       = $dstEmergency
        destination_sha256    = $dstHash
        readme_path           = $readmePath
        recovery_store_safe   = $true
        zero_writes_performed = $false
    }
}

if ($Mode -eq 'BackupBeforeUpgrade') {
    $script:CurrentOp = 'backup-before-upgrade'
    if (-not $AllowNonProgramFilesForTest -and (-not (Test-IsAdministrator))) {
        throw 'SECURITY ABORT: BackupBeforeUpgrade requires Administrator privileges.'
    }
    $normBackup = Assert-SafeAbsolutePath -PathValue $UpgradeBackupDir -Label 'UpgradeBackupDir'
    if (Test-HasReparsePointInAncestors -TargetPath $normInstall) {
        throw "SECURITY ABORT: Reparse point detected in install path '$normInstall'."
    }
    $nestedInstallReparse = Find-NestedReparsePoint -RootDir $normInstall
    if ($null -ne $nestedInstallReparse) {
        throw "SECURITY ABORT: Nested reparse point detected inside install root at '$nestedInstallReparse'."
    }
    if (Test-HasReparsePointInAncestors -TargetPath $normBackup) {
        throw "SECURITY ABORT: Reparse point detected in upgrade backup path '$normBackup'."
    }

    # Crash-consistency invariant: if an earlier upgrade crashed mid-replacement, NEVER overwrite
    # the intact verified backup of the previously working V7 installation!
    if (Test-ValidUpgradeBackup -BackupPath $normBackup) {
        $existingManifest = (Get-Content -LiteralPath (Join-Path $normBackup 'backup_manifest.json') -Raw) | ConvertFrom-Json
        $existingCount = @($existingManifest.files_sha256.PSObject.Properties).Count
        $outPreserved = [ordered]@{
            mode                      = 'BackupBeforeUpgrade'
            backup_dir                = $normBackup
            files_count               = $existingCount
            preserved_existing_backup = $true
            verified                  = $true
        }
        Write-Output ($outPreserved | ConvertTo-Json -Depth 5)
        exit 0
    }

    if (-not (Test-Path -LiteralPath $normInstall -PathType Container)) {
        throw "BACKUP ABORT: Existing install directory not found: '$normInstall'."
    }

    # Also ensure standalone Emergency Recovery is preserved outside Program Files BEFORE file replacement
    # whenever authenticated recovery data exists.
    $emergBackup = Copy-VerifiedEmergencyCliIfRecoveryExists -SourceInstallDir $normInstall -TargetRecoveryRoot $normRecovery

    # Two-phase staging so a crash mid-backup never creates a partial backup_manifest.json.
    $stagingDir = $normBackup + '.staging'
    if (Test-Path -LiteralPath $stagingDir) {
        if (Test-HasReparsePointInAncestors -TargetPath $stagingDir) {
            throw "SECURITY ABORT: Reparse point detected in staging backup path '$stagingDir'."
        }
        Remove-Item -LiteralPath $stagingDir -Recurse -Force
    }
    if ($AllowNonProgramFilesForTest) {
        New-Item -ItemType Directory -Path $stagingDir -Force | Out-Null
    } else {
        $sd = New-Object System.Security.AccessControl.DirectorySecurity
        $sd.SetSecurityDescriptorSddlForm($script:RECOVERY_HARDENED_SDDL)
        [void][IO.Directory]::CreateDirectory($stagingDir, $sd)
    }

    $manifestFiles = [ordered]@{}
    foreach ($rel in $script:UPGRADE_BACKUP_FILES) {
        $src = Join-Path $normInstall $rel
        if (-not (Test-Path -LiteralPath $src -PathType Leaf)) {
            continue
        }
        if (Test-HasReparsePointInAncestors -TargetPath $src) {
            throw "SECURITY ABORT: Reparse point detected on existing file '$src'."
        }
        Assert-NoHardlink -FilePath $src
        $dst = Join-Path $stagingDir $rel
        $dstParent = Split-Path -Parent $dst
        if (-not (Test-Path -LiteralPath $dstParent -PathType Container)) {
            New-Item -ItemType Directory -Path $dstParent -Force | Out-Null
        }
        $srcHash = (Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash.ToUpperInvariant()
        Copy-Item -LiteralPath $src -Destination $dst -Force
        $dstHash = (Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash.ToUpperInvariant()
        if ($dstHash -ne $srcHash) {
            throw "BACKUP ABORT: Hash verification failed while backing up '$rel'."
        }
        $manifestFiles[$rel] = $srcHash
    }
    if ($manifestFiles.Count -eq 0) {
        Remove-Item -LiteralPath $stagingDir -Recurse -Force -ErrorAction SilentlyContinue
        throw 'BACKUP ABORT: No existing V7 binaries found to back up.'
    }
    $manifest = [ordered]@{
        version      = 1
        created_utc  = [DateTime]::UtcNow.ToString('o')
        install_dir  = $normInstall
        files_sha256 = $manifestFiles
    }
    [IO.File]::WriteAllText((Join-Path $stagingDir 'backup_manifest.json'), ($manifest | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false))
    if (-not $AllowNonProgramFilesForTest) {
        Set-HardenedSddlOnPath -TargetPath $stagingDir -Sddl $script:RECOVERY_HARDENED_SDDL -IsDirectory
    }
    if (Test-Path -LiteralPath $normBackup) {
        Remove-Item -LiteralPath $normBackup -Recurse -Force
    }
    [IO.Directory]::Move($stagingDir, $normBackup)
    $outBackup = [ordered]@{
        mode                      = 'BackupBeforeUpgrade'
        backup_dir                = $normBackup
        files_count               = $manifestFiles.Count
        preserved_existing_backup = $false
        emergency_cli_preserved   = [bool]$emergBackup.preserved
        verified                  = $true
    }
    Write-Output ($outBackup | ConvertTo-Json -Depth 5)
    exit 0
}

if ($Mode -eq 'RestoreUpgradeBackup') {
    $script:CurrentOp = 'restore-upgrade-backup'
    if (-not $AllowNonProgramFilesForTest -and (-not (Test-IsAdministrator))) {
        throw 'SECURITY ABORT: RestoreUpgradeBackup requires Administrator privileges.'
    }
    $normBackup = Assert-SafeAbsolutePath -PathValue $UpgradeBackupDir -Label 'UpgradeBackupDir'
    if (Test-HasReparsePointInAncestors -TargetPath $normInstall) {
        throw "SECURITY ABORT: Reparse point detected in install path '$normInstall'."
    }
    $nestedInstallReparse = Find-NestedReparsePoint -RootDir $normInstall
    if ($null -ne $nestedInstallReparse) {
        throw "SECURITY ABORT: Nested reparse point detected inside install root at '$nestedInstallReparse'."
    }
    if (Test-HasReparsePointInAncestors -TargetPath $normBackup) {
        throw "SECURITY ABORT: Reparse point detected in upgrade backup path '$normBackup'."
    }
    $manifestPath = Join-Path $normBackup 'backup_manifest.json'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        throw "RESTORE ABORT: Upgrade backup manifest not found at '$manifestPath'."
    }
    Assert-NoHardlink -FilePath $manifestPath
    $manifest = (Get-Content -LiteralPath $manifestPath -Raw) | ConvertFrom-Json
    $restored = New-Object System.Collections.Generic.List[string]

    # Pre-verify every backup file BEFORE overwriting anything in InstallDir!
    foreach ($prop in $manifest.files_sha256.PSObject.Properties) {
        $rel = $prop.Name
        if ($rel -notin $script:UPGRADE_BACKUP_FILES) {
            throw "SECURITY ABORT: Disallowed relative path '$rel' in backup_manifest.json."
        }
        $expHash = ([string]$prop.Value).ToUpperInvariant()
        $bFile = Join-Path $normBackup $rel
        if (-not (Test-Path -LiteralPath $bFile -PathType Leaf)) {
            throw "RESTORE ABORT: Missing backed-up file '$rel'."
        }
        if (Test-HasReparsePointInAncestors -TargetPath $bFile) {
            throw "SECURITY ABORT: Reparse point detected in backup file '$bFile'."
        }
        Assert-NoHardlink -FilePath $bFile
        $actHash = (Get-FileHash -LiteralPath $bFile -Algorithm SHA256).Hash.ToUpperInvariant()
        if ($actHash -ne $expHash) {
            throw "INTEGRITY ABORT: Backup file '$rel' SHA-256 mismatch ($actHash != $expHash)."
        }
    }

    if (-not (Test-Path -LiteralPath $normInstall -PathType Container)) {
        New-Item -ItemType Directory -Path $normInstall -Force | Out-Null
    }
    foreach ($prop in $manifest.files_sha256.PSObject.Properties) {
        $rel = $prop.Name
        $expHash = ([string]$prop.Value).ToUpperInvariant()
        $src = Join-Path $normBackup $rel
        $dst = Join-Path $normInstall $rel
        Copy-FileAtomicVerified -SourcePath $src -DestinationPath $dst -ExpectedSha256 $expHash -ApplyInstallAcl:(-not $AllowNonProgramFilesForTest)
        $restored.Add($rel)
    }
    if (-not $AllowNonProgramFilesForTest) {
        Set-HardenedSddlOnPath -TargetPath $normInstall -Sddl $script:INSTALL_HARDENED_SDDL -IsDirectory
    }
    $outRestore = [ordered]@{
        mode               = 'RestoreUpgradeBackup'
        restored_count     = $restored.Count
        restored_files     = $restored.ToArray()
        recovery_preserved = $true
        verified           = $true
    }
    Write-Output ($outRestore | ConvertTo-Json -Depth 5)
    exit 0
}

if ($Mode -eq 'GrantPerfLogUsers') {
    $script:CurrentOp = 'grant-perf-log-users'
    if (-not $DryRunForTest -and (-not (Test-IsAdministrator))) {
        throw 'SECURITY ABORT: GrantPerfLogUsers requires Administrator privileges.'
    }
    $resolvedUserSid = Resolve-InteractiveInstallingUserSid -ExplicitSid $TargetUserSid
    $localizedGroupName = Resolve-LocalizedPerfLogUsersGroupName
    if ([string]::IsNullOrWhiteSpace($localizedGroupName)) {
        throw 'Unable to resolve localized group name for SID S-1-5-32-559.'
    }
    $alreadyMember = $false
    $granted = $false
    if ($DryRunForTest) {
        $granted = $true
        Write-HelperDiag ("grant-perf-log-users dry-run sid=$resolvedUserSid group_sid=S-1-5-32-559")
    } else {
        $rc = [uint32][PcdxWin32PerfGroup]::AddSidToLocalGroup($localizedGroupName, $resolvedUserSid)
        if ($rc -eq 0) {
            $granted = $true
            $alreadyMember = $false
        } elseif ($rc -eq 1378) {
            $granted = $true
            $alreadyMember = $true
        } else {
            throw "NetLocalGroupAddMembers for S-1-5-32-559 failed (win32=$rc)."
        }
        Write-HelperDiag ("grant-perf-log-users ok already_member=$alreadyMember group_sid=S-1-5-32-559")
    }
    $outPerf = [ordered]@{
        mode                       = 'GrantPerfLogUsers'
        group_sid                  = 'S-1-5-32-559'
        group_name                 = $localizedGroupName
        target_user_sid            = $resolvedUserSid
        granted                    = $granted
        already_member             = $alreadyMember
        dry_run                    = [bool]$DryRunForTest
        permanent_services_created = 0
        kernel_drivers_installed   = 0
    }
    Write-Output ($outPerf | ConvertTo-Json -Depth 5)
    exit 0
}

if ($Mode -eq 'CleanupUpgradeBackup') {
    $script:CurrentOp = 'cleanup-upgrade-backup'
    if (-not $AllowNonProgramFilesForTest -and (-not (Test-IsAdministrator))) {
        throw 'SECURITY ABORT: CleanupUpgradeBackup requires Administrator privileges.'
    }
    $normBackup = Assert-SafeAbsolutePath -PathValue $UpgradeBackupDir -Label 'UpgradeBackupDir'
    foreach ($dirToClean in @($normBackup, ($normBackup + '.staging'))) {
        if (Test-Path -LiteralPath $dirToClean) {
            if (Test-HasReparsePointInAncestors -TargetPath $dirToClean) {
                throw "SECURITY ABORT: Refusing to clean up reparse-point path '$dirToClean'."
            }
            Remove-Item -LiteralPath $dirToClean -Recurse -Force
        }
    }
    $outClean = [ordered]@{
        mode       = 'CleanupUpgradeBackup'
        backup_dir = $normBackup
        cleaned    = $true
    }
    Write-Output ($outClean | ConvertTo-Json -Depth 5)
    exit 0
}

if ($Mode -eq 'PreserveEmergencyForUninstall') {
    $script:CurrentOp = 'preserve-emergency'
    $safety = Invoke-UninstallSafetyCheck -NormRecoveryRoot $normRecovery
    if (-not $safety.warning_required) {
        $skipOut = [ordered]@{
            mode                  = 'PreserveEmergencyForUninstall'
            preserved             = $false
            reason                = 'No authenticated recovery store detected; clean uninstall allowed.'
            zero_writes_performed = $true
        }
        Write-Output ($skipOut | ConvertTo-Json -Depth 5)
        exit 0
    }
    if (-not $AllowNonProgramFilesForTest -and (-not (Test-IsAdministrator))) {
        throw 'SECURITY ABORT: PreserveEmergencyForUninstall requires Administrator privileges.'
    }
    $copyRes = Copy-VerifiedEmergencyCliIfRecoveryExists -SourceInstallDir $normInstall -TargetRecoveryRoot $normRecovery -ExpectedSha256 $ExpectedEmergencySha256
    $presOut = [ordered]@{
        mode                = 'PreserveEmergencyForUninstall'
        preserved           = $copyRes.preserved
        destination_exe     = $copyRes.destination_exe
        destination_sha256  = $copyRes.destination_sha256
        readme_path         = $copyRes.readme_path
        recovery_store_safe = $true
    }
    Write-Output ($presOut | ConvertTo-Json -Depth 5)
    exit 0
}

if ($Mode -eq 'HardenAndVerify') {
    if (-not $SkipGamingGateForTest) {
        $script:CurrentOp = 'harden-gaming-gate'
        $gameSafety = Join-Path $PSScriptRoot 'game_safety.ps1'
        if (-not (Test-Path -LiteralPath $gameSafety -PathType Leaf)) {
            throw "SECURITY ABORT: Missing required gaming safety gate script '$gameSafety'."
        }
        . $gameSafety
        $hits = @(Find-ActiveGamesOrAntiCheat)
        if ($hits.Count -gt 0) {
            throw "BLOCKED (GAMING SAFETY GATE): Active game/anti-cheat detected ($($hits -join ', '))."
        }
        Write-HelperDiag 'gaming-gate=CLEAR'
    }
    $script:CurrentOp = 'harden-admin-check'
    if (-not (Test-IsAdministrator)) {
        throw 'SECURITY ABORT: HardenAndVerify requires Administrator privileges.'
    }
    $script:CurrentOp = 'harden-install-dir-check'
    if (-not (Test-Path -LiteralPath $normInstall -PathType Container)) {
        throw "INSTALL ABORT: Install directory does not exist: '$normInstall'."
    }
    if (Test-HasReparsePointInAncestors -TargetPath $normInstall) {
        throw "SECURITY ABORT: Reparse point detected in install path '$normInstall'."
    }
    $nestedInstallReparse = Find-NestedReparsePoint -RootDir $normInstall
    if ($null -ne $nestedInstallReparse) {
        throw "SECURITY ABORT: Nested reparse point detected inside install root at '$nestedInstallReparse'."
    }

    # 1. Verify all 4 binary hashes BEFORE hardening ACLs.
    $script:CurrentOp = 'harden-verify-hashes'
    $hashReport = Verify-PinnedBinaryHashes -NormInstallDir $normInstall
    Write-HelperDiag 'binary-hashes=VERIFIED'

    # 2. Harden install root directory + all contained subdirectories and files.
    $script:CurrentOp = 'harden-acl-install-root'
    Set-HardenedSddlOnPath -TargetPath $normInstall -Sddl $script:INSTALL_HARDENED_SDDL -IsDirectory
    $script:CurrentOp = 'harden-acl-install-subdirs'
    foreach ($subDir in @(Get-ChildItem -LiteralPath $normInstall -Recurse -Directory -Force)) {
        if (($subDir.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "SECURITY ABORT: Reparse point subdirectory detected inside install root: '$($subDir.FullName)'."
        }
        Set-HardenedSddlOnPath -TargetPath $subDir.FullName -Sddl $script:INSTALL_HARDENED_SDDL -IsDirectory
    }
    $script:CurrentOp = 'harden-acl-install-files'
    foreach ($file in @(Get-ChildItem -LiteralPath $normInstall -Recurse -File -Force)) {
        if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "SECURITY ABORT: Reparse point file detected inside install root: '$($file.FullName)'."
        }
        Set-HardenedSddlOnPath -TargetPath $file.FullName -Sddl $script:INSTALL_FILE_HARDENED_SDDL
    }
    Write-HelperDiag 'install-acls=APPLIED'

    # 3. Ensure Recovery root & Recovery subdir exist with Admin+SYSTEM-only ACL WITHOUT touching existing keys/journals!
    #    If a legitimate privileged-owner directory already exists with inherited ProgramData ACLs (e.g., from HostCanary
    #    or prior tooling), harden it in place while preserving all existing children untouched and failing closed on any
    #    reparse point, non-admin owner squatting, or tampered ACL over an already-populated Recovery store.
    $script:CurrentOp = 'harden-create-recovery-dirs'
    $recSub = Join-Path $normRecovery 'Recovery'
    if (-not $SkipRecoveryInit) {
        Ensure-HardenedRecoveryDirectory -DirPath $normRecovery -Label 'recovery-root'
        Ensure-HardenedRecoveryDirectory -DirPath $recSub -Label 'recovery-store' -RefuseIfPopulatedRecoveryStore
    } else {
        Write-HelperDiag 'recovery-init=SKIPPED_BY_USER_TASK'
    }

    # 4. Re-verify EVERY hardened target independently after applying ACLs.
    $script:CurrentOp = 'harden-verify-acls'
    $audits = New-Object System.Collections.Generic.List[object]
    $audits.Add((Get-PathAclAudit -TargetPath $normInstall))
    foreach ($bin in $script:V7_BINARIES) {
        $audits.Add((Get-PathAclAudit -TargetPath (Join-Path $normInstall $bin)))
    }
    if ((-not $SkipRecoveryInit) -or (Test-Path -LiteralPath $normRecovery)) {
        $audits.Add((Get-PathAclAudit -TargetPath $normRecovery -RequireAdminOnlyNoUsers))
    }
    if ((-not $SkipRecoveryInit) -or (Test-Path -LiteralPath $recSub)) {
        $audits.Add((Get-PathAclAudit -TargetPath $recSub -RequireAdminOnlyNoUsers))
    }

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
        $script:CurrentOp = 'harden-write-audit-json'
        Write-HardenedAuditJson -TargetAuditDir $AuditDir -FileName 'v7_install_acl_audit.json' -JsonContent $json
    }
    Write-Output $json
    if ($failed.Count -gt 0) {
        $script:CurrentOp = 'harden-verify-acls'
        $failedDetails = ($failed | ForEach-Object { "$($_.path) [$($_.reasons -join ', ')]" }) -join '; '
        Write-HelperDiag ("acl-verify-failed=$failedDetails")
        throw "ACL VERIFICATION FAILED on $($failed.Count) path(s): $failedDetails"
    }
    Write-HelperDiag 'DONE mode=HardenAndVerify exit=0'
    exit 0
}

# VerifyOnly mode (100% read-only, zero writes)
$script:CurrentOp = 'verify-only'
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
    $recRootAudit = Get-PathAclAudit -TargetPath $normRecovery -RequireAdminOnlyNoUsers
    if ((-not $recRootAudit.has_reparse_point) -and (Test-Path -LiteralPath $normRecovery -PathType Container) -and ($AllowNonProgramFilesForTest -or (Test-IsAdministrator))) {
        $nestedRecRoot = Find-NestedReparsePoint -RootDir $normRecovery
        if ($null -ne $nestedRecRoot) {
            $recRootAudit.has_reparse_point = $true
            $recRootAudit.compliant = $false
            $recRootAudit.reasons = @($recRootAudit.reasons) + @("Nested reparse point detected at '$nestedRecRoot'")
        }
    }
    $verifyAudits.Add($recRootAudit)
}
$recSubCheck = Join-Path $normRecovery 'Recovery'
if (Test-Path -LiteralPath $recSubCheck) {
    $recSubAudit = Get-PathAclAudit -TargetPath $recSubCheck -RequireAdminOnlyNoUsers
    if ((-not $recSubAudit.has_reparse_point) -and (Test-Path -LiteralPath $recSubCheck -PathType Container) -and ($AllowNonProgramFilesForTest -or (Test-IsAdministrator))) {
        $nestedRecSub = Find-NestedReparsePoint -RootDir $recSubCheck
        if ($null -ne $nestedRecSub) {
            $recSubAudit.has_reparse_point = $true
            $recSubAudit.compliant = $false
            $recSubAudit.reasons = @($recSubAudit.reasons) + @("Nested reparse point detected at '$nestedRecSub'")
        }
    }
    $verifyAudits.Add($recSubAudit)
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
    Write-HelperDiag ("DONE mode=VerifyOnly exit=2 failed=$($failedVerify.Count)")
    exit 2
}
Write-HelperDiag 'DONE mode=VerifyOnly exit=0'
exit 0
} catch {
    $errLine = if ($null -ne $_.InvocationInfo) { $_.InvocationInfo.ScriptLineNumber } else { 0 }
    $errType = if ($null -ne $_.Exception) { $_.Exception.GetType().FullName } else { 'UnknownException' }
    $errMsg  = if ($null -ne $_.Exception) { $_.Exception.Message } else { [string]$_ }
    $safeErrMsg = Format-HelperDiagText -Text $errMsg
    Write-HelperDiag ("ERROR type=$errType line=$errLine message=$safeErrMsg")
    [Console]::Error.WriteLine("PCDX_HELPER_ERROR mode=$Mode op=$($script:CurrentOp) line=$errLine type=$errType message=$safeErrMsg")
    throw
}
