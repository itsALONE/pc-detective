<#
.SYNOPSIS
    PC DETECTIVE X V7 — Offline Gaming-Safe Installer, ACL & Recovery Preservation Regression Suite.

.DESCRIPTION
    Validates 30 end-to-end installer, crash-consistency, fail-closed gaming gate, Program Files ACL,
    reparse-point, hardlink, cross-pin, upgrade/rollback, VM harness, mojibake, and recovery preservation scenarios inside an isolated temp directory with:
      - ZERO Cargo builds or Rust compilations
      - ZERO Inno Setup (ISCC.exe) executions
      - ZERO Program Files or ProgramData writes
      - ZERO UAC prompts or Windows security changes
      - 100% safe to run while gaming (ROB RUN / EasyAntiCheat active).
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$HardenPs1 = Join-Path $RepoRoot 'scripts\v7_harden_install_acl.ps1'
$PkgPs1 = Join-Path $RepoRoot 'scripts\package_v7_installer.ps1'
$IssV7 = Join-Path $RepoRoot 'installer\PCDetectiveX_V7.iss'
$IssV6 = Join-Path $RepoRoot 'installer\PCDetectiveX_ThermalBroker_Exp.iss'

$passed = 0
$failed = 0
$results = New-Object System.Collections.Generic.List[string]

function Invoke-Scenario {
    param(
        [Parameter(Mandatory)][string]$Id,
        [Parameter(Mandatory)][string]$Title,
        [Parameter(Mandatory)][scriptblock]$Body
    )
    try {
        & $Body
        $script:passed++
        $results.Add("PASS [$Id] $Title")
    } catch {
        $script:failed++
        $results.Add("FAIL [$Id] $Title :: $($_.Exception.Message)")
    }
}

function Invoke-ChildPs {
    param([Parameter(Mandatory)][string[]]$Arguments)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & powershell.exe -NoProfile -ExecutionPolicy Bypass @Arguments 2>&1
        $code = $LASTEXITCODE
        return [ordered]@{
            ExitCode = $code
            Output   = (($output | ForEach-Object { $_.ToString() }) -join "`n")
        }
    } finally {
        $ErrorActionPreference = $prev
    }
}

$tmpRoot = Join-Path ([IO.Path]::GetTempPath()) ("pcdx_v7_inst_sim_" + [Guid]::NewGuid().ToString('N').Substring(0, 10))
New-Item -ItemType Directory -Path $tmpRoot -Force | Out-Null

try {
    Invoke-Scenario 'S01' 'PowerShell AST syntax clean across all V7 installer & packaging scripts' {
        $scripts = @(
            'scripts\v7_harden_install_acl.ps1',
            'scripts\package_v7_installer.ps1',
            'scripts\v7_build_recovery_package.ps1',
            'scripts\v7_phase5c_functional_acceptance.ps1',
            'scripts\game_safety.ps1'
        )
        foreach ($rel in $scripts) {
            $full = Join-Path $RepoRoot $rel
            if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { throw "Missing script: $rel" }
            $tokens = $null; $errs = $null
            [void][System.Management.Automation.Language.Parser]::ParseFile($full, [ref]$tokens, [ref]$errs)
            if (@($errs).Count -gt 0) { throw "AST error in $rel" }
        }
    }

    Invoke-Scenario 'S02' 'PCDetectiveX_V7.iss enforces admin Program Files root, asInvoker launch, gaming/reparse gates & recovery preservation' {
        $txt = Get-Content -LiteralPath $IssV7 -Raw
        $mustMatch = @(
            'PrivilegesRequired\s*=\s*admin',
            'DisableDirPage\s*=\s*yes',
            'UsePreviousAppDir\s*=\s*no',
            'DefaultDirName\s*=\s*\{commonpf64\}\\\{#MyAppName\}',
            'CloseApplications\s*=\s*no',
            'Flags:.*runasoriginaluser',
            'ExpectedMainExeSha256',
            'ExpectedOptimizerExeSha256',
            'ExpectedWorkerExeSha256',
            'ExpectedEmergencyExeSha256',
            'ExpectedHardenScriptSha256',
            'IsAnyGameOrAntiCheatRunning',
            'HasReparsePointInInstallChain',
            'HasAuthenticatedRecoveryStore',
            'v7_harden_install_acl\.ps1',
            'INFO_BEFORE_V7_EN\.txt',
            'INFO_BEFORE_V7_AR\.txt'
        )
        foreach ($pat in $mustMatch) {
            if ($txt -notmatch $pat) { throw "Missing required pattern: $pat" }
        }
        if ($txt -match 'PrivilegesRequired\s*=\s*lowest') {
            throw 'V7 installer must not silently downgrade to PrivilegesRequired=lowest'
        }
        if ($txt -match 'DelTree.*PCDetectiveX' -or $txt -match 'RemoveDir.*Recovery') {
            throw 'Installer must NEVER delete Recovery or user data stores'
        }
        foreach ($info in @('installer\INFO_BEFORE_V7_EN.txt', 'installer\INFO_BEFORE_V7_AR.txt')) {
            if (-not (Test-Path -LiteralPath (Join-Path $RepoRoot $info) -PathType Leaf)) {
                throw "Missing InfoBefore file: $info"
            }
        }
    }

    Invoke-Scenario 'S03' 'package_v7_installer.ps1 -ValidateOnly passes with cross-binary SHA-256 pin verification' {
        $r = Invoke-ChildPs @('-File', $PkgPs1, '-ValidateOnly')
        if ($r.ExitCode -ne 0) { throw "ValidateOnly failed ($($r.ExitCode)): $($r.Output)" }
        $json = $r.Output | ConvertFrom-Json
        if (-not $json.zero_builds_executed -or -not $json.zero_iscc_executed -or -not $json.cross_pin_verified) {
            throw 'Unexpected ValidateOnly report flags'
        }
    }

    Invoke-Scenario 'S04' 'v7_harden_install_acl.ps1 rejects non-Program-Files, UNC, and traversal paths by default' {
        $badPaths = @(
            'C:\Temp\PC Detective X',
            '\\evilserver\share\PC Detective X',
            'C:\Program Files\PC Detective X\..\Evil'
        )
        foreach ($bp in $badPaths) {
            $r = Invoke-ChildPs @('-File', $HardenPs1, '-Mode', 'VerifyOnly', '-InstallDir', $bp)
            if ($r.ExitCode -eq 0) { throw "Accepted unsafe path: $bp" }
        }
    }

    Invoke-Scenario 'S05' 'v7_harden_install_acl.ps1 -Mode VerifyOnly flags unhardened temp directory as non-compliant' {
        $fakeDir = Join-Path $tmpRoot 'unhardened_install'
        New-Item -ItemType Directory -Path $fakeDir -Force | Out-Null
        foreach ($b in @('pc-detective-x.exe', 'pcdx-optimizer.exe', 'pcdx-optimizer-worker.exe', 'pcdx-emergency-recovery.exe')) {
            [IO.File]::WriteAllText((Join-Path $fakeDir $b), "dummy-$b")
        }
        $r = Invoke-ChildPs @('-File', $HardenPs1, '-Mode', 'VerifyOnly', '-InstallDir', $fakeDir, '-RecoveryRoot', (Join-Path $tmpRoot 'rec_empty'), '-AllowNonProgramFilesForTest')
        if ($r.ExitCode -ne 2) { throw "Expected exit code 2 for non-compliant ACL, got $($r.ExitCode): $($r.Output)" }
        $json = $r.Output | ConvertFrom-Json
        if ($json.all_compliant -ne $false -or $json.zero_writes_performed -ne $true) {
            throw 'Expected all_compliant=false and zero_writes_performed=true'
        }
    }

    Invoke-Scenario 'S06' 'v7_harden_install_acl.ps1 fails closed on binary SHA-256 pin mismatch' {
        $fakeDir = Join-Path $tmpRoot 'tampered_install'
        New-Item -ItemType Directory -Path $fakeDir -Force | Out-Null
        foreach ($b in @('pc-detective-x.exe', 'pcdx-optimizer.exe', 'pcdx-optimizer-worker.exe', 'pcdx-emergency-recovery.exe')) {
            [IO.File]::WriteAllText((Join-Path $fakeDir $b), "binary-$b")
        }
        $badPin = '0' * 64
        $r = Invoke-ChildPs @('-File', $HardenPs1, '-Mode', 'VerifyOnly', '-InstallDir', $fakeDir, '-ExpectedWorkerSha256', $badPin, '-AllowNonProgramFilesForTest')
        if ($r.ExitCode -eq 0) { throw 'Tampered worker SHA-256 pin was not rejected' }
        if ($r.Output -notmatch 'SHA-256 mismatch') { throw "Unexpected error output: $($r.Output)" }
    }

    Invoke-Scenario 'S07' 'v7_harden_install_acl.ps1 detects NTFS directory junction (reparse point) and fails closed' {
        $realTarget = Join-Path $tmpRoot 'real_target'
        $junctionPath = Join-Path $tmpRoot 'junction_install'
        New-Item -ItemType Directory -Path $realTarget -Force | Out-Null
        $null = New-Item -ItemType Junction -Path $junctionPath -Target $realTarget
        $r = Invoke-ChildPs @('-File', $HardenPs1, '-Mode', 'VerifyOnly', '-InstallDir', $junctionPath, '-RecoveryRoot', (Join-Path $tmpRoot 'rec_junc'), '-AllowNonProgramFilesForTest')
        if ($r.ExitCode -ne 2) { throw "Expected exit code 2 on junction path, got $($r.ExitCode): $($r.Output)" }
        $json = $r.Output | ConvertFrom-Json
        if ($json.acl_audits[0].has_reparse_point -ne $true -or $json.acl_audits[0].compliant -ne $false) {
            throw 'Junction was not detected as has_reparse_point=true'
        }
    }

    Invoke-Scenario 'S08' 'CheckUninstallSafety reports warning_required=false on empty recovery root' {
        $emptyRec = Join-Path $tmpRoot 'rec_none'
        $r = Invoke-ChildPs @('-File', $HardenPs1, '-Mode', 'CheckUninstallSafety', '-RecoveryRoot', $emptyRec)
        if ($r.ExitCode -ne 0) { throw "CheckUninstallSafety failed ($($r.ExitCode)): $($r.Output)" }
        $json = $r.Output | ConvertFrom-Json
        if ($json.warning_required -ne $false -or $json.preserve_recovery_store -ne $true -or $json.zero_writes_performed -ne $true) {
            throw 'Unexpected CheckUninstallSafety result for empty store'
        }
    }

    Invoke-Scenario 'S09' 'CheckUninstallSafety detects active recovery journal/key/seal and preserves all files untouched' {
        $activeRec = Join-Path $tmpRoot 'rec_active'
        $recSub = Join-Path $activeRec 'Recovery'
        New-Item -ItemType Directory -Path $recSub -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $recSub 'recovery-journal.v2'), 'journal-data')
        [IO.File]::WriteAllText((Join-Path $recSub 'recovery-key.v1.dpapi'), 'sealed-key')
        [IO.File]::WriteAllText((Join-Path $recSub 'recovery-head.v2.seal'), 'head-seal')

        $r = Invoke-ChildPs @('-File', $HardenPs1, '-Mode', 'CheckUninstallSafety', '-RecoveryRoot', $activeRec)
        if ($r.ExitCode -ne 0) { throw "CheckUninstallSafety failed ($($r.ExitCode)): $($r.Output)" }
        $json = $r.Output | ConvertFrom-Json
        if (-not $json.warning_required -or -not $json.has_recovery_journal -or -not $json.has_recovery_key -or -not $json.has_head_seal -or -not $json.preserve_recovery_store) {
            throw 'CheckUninstallSafety did not detect all recovery files'
        }
        if ((Get-Content -LiteralPath (Join-Path $recSub 'recovery-journal.v2') -Raw) -ne 'journal-data') {
            throw 'CheckUninstallSafety mutated recovery-journal.v2'
        }
    }

    Invoke-Scenario 'S10' 'HardenAndVerify refuses execution when non-elevated (standard user fail-closed)' {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = New-Object Security.Principal.WindowsPrincipal($id)
        if (-not $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            $r = Invoke-ChildPs @('-File', $HardenPs1, '-Mode', 'HardenAndVerify', '-InstallDir', (Join-Path $tmpRoot 'unhardened_install'), '-AllowNonProgramFilesForTest', '-SkipGamingGateForTest')
            if ($r.ExitCode -eq 0) { throw 'Non-elevated HardenAndVerify should have failed closed' }
            if ($r.Output -notmatch 'Administrator privileges') { throw "Unexpected error: $($r.Output)" }
        }
    }

    Invoke-Scenario 'S11' 'V7 installer AppId is distinct from legacy v6.17 experimental installer AppId' {
        $v7Id = ([regex]::Match((Get-Content -LiteralPath $IssV7 -Raw), 'AppId\s*=\s*(\{\{[^}]+\})')).Groups[1].Value
        $v6Id = ([regex]::Match((Get-Content -LiteralPath $IssV6 -Raw), 'AppId\s*=\s*(\{\{[^}]+\})')).Groups[1].Value
        if ([string]::IsNullOrWhiteSpace($v7Id) -or [string]::IsNullOrWhiteSpace($v6Id) -or $v7Id -eq $v6Id) {
            throw "V7 AppId ('$v7Id') must be non-empty and distinct from V6 AppId ('$v6Id')"
        }
    }

    Invoke-Scenario 'S12' 'Program Files Users RX mask (0x1200a9) has ZERO bit overlap with worker WRITE_MASK (0x500D0156)' {
        $usersRx = [int64]0x1200a9
        $writeMask = [int64]0x500D0156
        if (($usersRx -band $writeMask) -ne 0) {
            throw 'Users RX mask overlaps with WRITE_MASK!'
        }
        $workerRs = Get-Content -LiteralPath (Join-Path $RepoRoot 'optimizer\src\worker.rs') -Raw
        $interactiveRs = Get-Content -LiteralPath (Join-Path $RepoRoot 'optimizer\src\bin\support\interactive.rs') -Raw
        if ($workerRs -notmatch 'verify_self_install_boundary' -or $workerRs -notmatch 'file_hardlink_count' -or $interactiveRs -notmatch '0x500D0156' -or $interactiveRs -notmatch 'AreAccessRulesProtected') {
            throw 'Worker / interactive.rs ACL & hardlink hardening invariants missing!'
        }
    }

    Invoke-Scenario 'S13' 'v7_harden_install_acl.ps1 detects NTFS hardlinked worker binary (NumberOfLinks > 1) and fails closed' {
        $hlDir = Join-Path $tmpRoot 'hardlink_install'
        New-Item -ItemType Directory -Path $hlDir -Force | Out-Null
        foreach ($b in @('pc-detective-x.exe', 'pcdx-optimizer.exe', 'pcdx-optimizer-worker.exe', 'pcdx-emergency-recovery.exe')) {
            [IO.File]::WriteAllText((Join-Path $hlDir $b), "hl-$b")
        }
        $aliasPath = Join-Path $tmpRoot 'evil_worker_alias.exe'
        $null = New-Item -ItemType HardLink -Path $aliasPath -Value (Join-Path $hlDir 'pcdx-optimizer-worker.exe')
        $r = Invoke-ChildPs @('-File', $HardenPs1, '-Mode', 'VerifyOnly', '-InstallDir', $hlDir, '-RecoveryRoot', (Join-Path $tmpRoot 'rec_hl'), '-AllowNonProgramFilesForTest')
        if ($r.ExitCode -eq 0) { throw 'Hardlinked worker binary was not rejected' }
        if ($r.Output -notmatch 'hardlink detected') { throw "Unexpected hardlink error: $($r.Output)" }
    }

    Invoke-Scenario 'S14' 'PreserveEmergencyForUninstall copies verified pcdx-emergency-recovery.exe & README when recovery store exists' {
        $srcDir = Join-Path $tmpRoot 'pres_install'
        $recRoot = Join-Path $tmpRoot 'pres_rec'
        $recSub = Join-Path $recRoot 'Recovery'
        New-Item -ItemType Directory -Path $srcDir, $recSub -Force | Out-Null
        $emergSrc = Join-Path $srcDir 'pcdx-emergency-recovery.exe'
        [IO.File]::WriteAllText($emergSrc, 'standalone-emergency-binary-payload')
        $emergHash = (Get-FileHash -LiteralPath $emergSrc -Algorithm SHA256).Hash.ToUpperInvariant()
        [IO.File]::WriteAllText((Join-Path $recSub 'recovery-journal.v2'), 'journal-bytes')
        [IO.File]::WriteAllText((Join-Path $recSub 'recovery-key.v1.dpapi'), 'dpapi-bytes')
        [IO.File]::WriteAllText((Join-Path $recSub 'recovery-head.v2.seal'), 'seal-bytes')

        $r = Invoke-ChildPs @('-File', $HardenPs1, '-Mode', 'PreserveEmergencyForUninstall', '-InstallDir', $srcDir, '-RecoveryRoot', $recRoot, '-ExpectedEmergencySha256', $emergHash, '-AllowNonProgramFilesForTest')
        if ($r.ExitCode -ne 0) { throw "PreserveEmergencyForUninstall failed ($($r.ExitCode)): $($r.Output)" }
        $json = $r.Output | ConvertFrom-Json
        if (-not $json.preserved -or $json.destination_sha256 -ne $emergHash) {
            throw 'Preserved emergency binary hash or status invalid'
        }
        if (-not (Test-Path -LiteralPath $json.destination_exe -PathType Leaf) -or -not (Test-Path -LiteralPath $json.readme_path -PathType Leaf)) {
            throw 'Preserved emergency binary or README missing'
        }
        if ((Get-Content -LiteralPath (Join-Path $recSub 'recovery-journal.v2') -Raw) -ne 'journal-bytes') {
            throw 'Existing recovery-journal.v2 was modified!'
        }
    }

    Invoke-Scenario 'S15' 'PreserveEmergencyForUninstall skips cleanly (zero writes) when no recovery store exists' {
        $srcDir = Join-Path $tmpRoot 'pres_install'
        $cleanRec = Join-Path $tmpRoot 'clean_no_rec'
        $r = Invoke-ChildPs @('-File', $HardenPs1, '-Mode', 'PreserveEmergencyForUninstall', '-InstallDir', $srcDir, '-RecoveryRoot', $cleanRec, '-AllowNonProgramFilesForTest')
        if ($r.ExitCode -ne 0) { throw "Clean uninstall skip failed ($($r.ExitCode)): $($r.Output)" }
        $json = $r.Output | ConvertFrom-Json
        if ($json.preserved -ne $false -or $json.zero_writes_performed -ne $true -or (Test-Path -LiteralPath (Join-Path $cleanRec 'EmergencyRecovery'))) {
            throw 'Clean uninstall unexpectedly wrote EmergencyRecovery files'
        }
    }

    Invoke-Scenario 'S16' 'PreserveEmergencyForUninstall fails closed on tampered emergency binary SHA-256 without copying' {
        $srcDir = Join-Path $tmpRoot 'pres_install'
        $recRoot = Join-Path $tmpRoot 'pres_rec_badhash'
        $recSub = Join-Path $recRoot 'Recovery'
        New-Item -ItemType Directory -Path $recSub -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $recSub 'recovery-journal.v2'), 'journal-bytes')
        $badPin = 'F' * 64
        $r = Invoke-ChildPs @('-File', $HardenPs1, '-Mode', 'PreserveEmergencyForUninstall', '-InstallDir', $srcDir, '-RecoveryRoot', $recRoot, '-ExpectedEmergencySha256', $badPin, '-AllowNonProgramFilesForTest')
        if ($r.ExitCode -eq 0) { throw 'Tampered emergency binary pin was accepted' }
        if ($r.Output -notmatch 'SHA-256 mismatch' -or (Test-Path -LiteralPath (Join-Path $recRoot 'EmergencyRecovery\pcdx-emergency-recovery.exe'))) {
            throw "Unexpected tampered preservation behavior: $($r.Output)"
        }
    }

    Invoke-Scenario 'S17' 'PreserveEmergencyForUninstall rejects NTFS hardlinked emergency binary' {
        $hlEmergDir = Join-Path $tmpRoot 'hl_emerg_install'
        $recRoot = Join-Path $tmpRoot 'pres_rec_hl'
        $recSub = Join-Path $recRoot 'Recovery'
        New-Item -ItemType Directory -Path $hlEmergDir, $recSub -Force | Out-Null
        $emergFile = Join-Path $hlEmergDir 'pcdx-emergency-recovery.exe'
        [IO.File]::WriteAllText($emergFile, 'hl-emerg-bytes')
        $null = New-Item -ItemType HardLink -Path (Join-Path $tmpRoot 'hl_emerg_alias.exe') -Value $emergFile
        [IO.File]::WriteAllText((Join-Path $recSub 'recovery-journal.v2'), 'journal-bytes')
        $r = Invoke-ChildPs @('-File', $HardenPs1, '-Mode', 'PreserveEmergencyForUninstall', '-InstallDir', $hlEmergDir, '-RecoveryRoot', $recRoot, '-AllowNonProgramFilesForTest')
        if ($r.ExitCode -eq 0) { throw 'Hardlinked emergency binary was accepted' }
        if ($r.Output -notmatch 'hardlink detected') { throw "Unexpected hardlink error: $($r.Output)" }
    }

    Invoke-Scenario 'S18' 'PCDetectiveX_V7.iss enforces partial-install quarantine, gated launch, kernel anti-cheat driver check & uninstall preservation abort' {
        $txt = Get-Content -LiteralPath $IssV7 -Raw
        foreach ($pat in @(
            'Check:\s*IsPostInstallVerified',
            'QuarantineUnverifiedWorker',
            'IsAnyAntiCheatDriverRunning',
            'EasyAntiCheat_EOSSys',
            'PreserveEmergencyRecoveryBeforeUninstall',
            'UninstallPreserveFailed',
            'BackupBeforeUpgrade',
            'RestoreUpgradeBackup',
            'CleanupUpgradeBackup'
        )) {
            if ($txt -notmatch $pat) { throw "Missing safety pattern in PCDetectiveX_V7.iss: $pat" }
        }
    }

    Invoke-Scenario 'S19' 'BackupBeforeUpgrade snapshots working V7 binaries with verified SHA-256 manifest' {
        $upgInstall = Join-Path $tmpRoot 'upg_install'
        $upgScripts = Join-Path $upgInstall 'scripts'
        $upgBackup = Join-Path $tmpRoot 'upg_backup'
        New-Item -ItemType Directory -Path $upgScripts -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $upgInstall 'pc-detective-x.exe'), 'v7-good-main')
        [IO.File]::WriteAllText((Join-Path $upgInstall 'pcdx-optimizer.exe'), 'v7-good-opt')
        [IO.File]::WriteAllText((Join-Path $upgInstall 'pcdx-optimizer-worker.exe'), 'v7-good-worker')
        [IO.File]::WriteAllText((Join-Path $upgInstall 'pcdx-emergency-recovery.exe'), 'v7-good-emerg')
        [IO.File]::WriteAllText((Join-Path $upgScripts 'v7_harden_install_acl.ps1'), '# stub')

        $r = Invoke-ChildPs @('-File', $HardenPs1, '-Mode', 'BackupBeforeUpgrade', '-InstallDir', $upgInstall, '-UpgradeBackupDir', $upgBackup, '-AllowNonProgramFilesForTest')
        if ($r.ExitCode -ne 0) { throw "BackupBeforeUpgrade failed ($($r.ExitCode)): $($r.Output)" }
        $json = $r.Output | ConvertFrom-Json
        if (-not $json.verified -or $json.files_count -lt 5 -or (-not (Test-Path -LiteralPath (Join-Path $upgBackup 'backup_manifest.json')))) {
            throw 'Upgrade backup manifest missing or incomplete'
        }
    }

    Invoke-Scenario 'S20' 'RestoreUpgradeBackup restores previously working V7 installation byte-for-byte after simulated broken upgrade' {
        $upgInstall = Join-Path $tmpRoot 'upg_install'
        $upgBackup = Join-Path $tmpRoot 'upg_backup'
        # Simulate broken upgrade corrupting main + worker + emergency binaries
        [IO.File]::WriteAllText((Join-Path $upgInstall 'pc-detective-x.exe'), 'BROKEN-UPGRADE-CORRUPT')
        [IO.File]::WriteAllText((Join-Path $upgInstall 'pcdx-optimizer-worker.exe'), 'BROKEN-WORKER')
        [IO.File]::WriteAllText((Join-Path $upgInstall 'pcdx-emergency-recovery.exe'), 'BROKEN-EMERG')

        $r = Invoke-ChildPs @('-File', $HardenPs1, '-Mode', 'RestoreUpgradeBackup', '-InstallDir', $upgInstall, '-UpgradeBackupDir', $upgBackup, '-AllowNonProgramFilesForTest')
        if ($r.ExitCode -ne 0) { throw "RestoreUpgradeBackup failed ($($r.ExitCode)): $($r.Output)" }
        if ((Get-Content -LiteralPath (Join-Path $upgInstall 'pc-detective-x.exe') -Raw) -ne 'v7-good-main' -or
            (Get-Content -LiteralPath (Join-Path $upgInstall 'pcdx-optimizer-worker.exe') -Raw) -ne 'v7-good-worker' -or
            (Get-Content -LiteralPath (Join-Path $upgInstall 'pcdx-emergency-recovery.exe') -Raw) -ne 'v7-good-emerg') {
            throw 'RestoreUpgradeBackup did not restore exact original binary contents!'
        }
    }

    Invoke-Scenario 'S21' 'RestoreUpgradeBackup fails closed if backup file is tampered before overwriting InstallDir' {
        $upgInstall = Join-Path $tmpRoot 'upg_install'
        $upgBackup = Join-Path $tmpRoot 'upg_backup'
        [IO.File]::WriteAllText((Join-Path $upgBackup 'pcdx-optimizer-worker.exe'), 'TAMPERED-BACKUP')
        $r = Invoke-ChildPs @('-File', $HardenPs1, '-Mode', 'RestoreUpgradeBackup', '-InstallDir', $upgInstall, '-UpgradeBackupDir', $upgBackup, '-AllowNonProgramFilesForTest')
        if ($r.ExitCode -eq 0) { throw 'Tampered upgrade backup was not rejected' }
        if ($r.Output -notmatch 'SHA-256 mismatch') { throw "Unexpected tamper error: $($r.Output)" }
        if ((Get-Content -LiteralPath (Join-Path $upgInstall 'pcdx-optimizer-worker.exe') -Raw) -ne 'v7-good-worker') {
            throw 'InstallDir was modified despite tampered backup!'
        }
    }

    Invoke-Scenario 'S22' 'CleanupUpgradeBackup removes temporary backup cleanly & package_v7_installer rejects invalid version strings' {
        $upgInstall = Join-Path $tmpRoot 'upg_install'
        $upgBackup = Join-Path $tmpRoot 'upg_backup'
        $r = Invoke-ChildPs @('-File', $HardenPs1, '-Mode', 'CleanupUpgradeBackup', '-InstallDir', $upgInstall, '-UpgradeBackupDir', $upgBackup, '-AllowNonProgramFilesForTest')
        if ($r.ExitCode -ne 0 -or (Test-Path -LiteralPath $upgBackup)) {
            throw "CleanupUpgradeBackup failed: $($r.Output)"
        }
        $badVer = Invoke-ChildPs @('-File', $PkgPs1, '-ValidateOnly', '-ReleaseVersion', '6.17.0-exp-rc3')
        if ($badVer.ExitCode -eq 0) { throw 'package_v7_installer accepted preserved v6 version' }
        $badVer2 = Invoke-ChildPs @('-File', $PkgPs1, '-ValidateOnly', '-ReleaseVersion', 'invalid-ver')
        if ($badVer2.ExitCode -eq 0) { throw 'package_v7_installer accepted non-semantic V7 version' }
    }

    Invoke-Scenario 'S23' 'PCDetectiveX_V7.iss passes NULL (0, 0) to OpenSCManagerW via DWORD_PTR and exposes GetCustomSetupExitCode' {
        $txt = Get-Content -LiteralPath $IssV7 -Raw
        if ($txt -match "OpenSCManagerW\s*\(\s*''") {
            throw 'OpenSCManagerW still passes empty string instead of NULL (0, 0)!'
        }
        if ($txt -notmatch 'function\s+OpenSCManagerW\s*\(\s*lpMachineName\s*,\s*lpDatabaseName\s*:\s*DWORD_PTR') {
            throw 'OpenSCManagerW declaration must use DWORD_PTR for NULL pointer arguments'
        }
        if ($txt -notmatch 'OpenSCManagerW\s*\(\s*0\s*,\s*0\s*,\s*PCDX_SC_MANAGER_CONNECT\s*\)') {
            throw 'OpenSCManagerW must be invoked with (0, 0, PCDX_SC_MANAGER_CONNECT)'
        }
        if ($txt -notmatch 'function\s+GetCustomSetupExitCode\s*:\s*Integer') {
            throw 'GetCustomSetupExitCode missing for non-zero silent exit on post-install failure'
        }
    }

    Invoke-Scenario 'S24' 'v7_vm_installer_acceptance.ps1 passes AST, PlanOnly lists INST-01..INST-14 read-only & rejects ReportPath' {
        $vmInstScript = Join-Path $RepoRoot 'scripts\v7_vm_installer_acceptance.ps1'
        if (-not (Test-Path -LiteralPath $vmInstScript -PathType Leaf)) {
            throw 'Missing scripts/v7_vm_installer_acceptance.ps1'
        }
        $tokens = $null; $errs = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($vmInstScript, [ref]$tokens, [ref]$errs)
        if (@($errs).Count -gt 0) { throw 'AST parse error in v7_vm_installer_acceptance.ps1' }

        $planRes = Invoke-ChildPs @('-File', $vmInstScript, '-Mode', 'PlanOnly')
        if ($planRes.ExitCode -ne 0) { throw "PlanOnly failed ($($planRes.ExitCode)): $($planRes.Output)" }
        $planJson = $planRes.Output | ConvertFrom-Json
        if ($planJson.zero_writes_performed -ne $true -or @($planJson.scenarios).Count -ne 14) {
            throw "Expected zero_writes_performed=true and 14 scenarios, got $($planJson.zero_writes_performed) / $(@($planJson.scenarios).Count)"
        }
        $badReport = Invoke-ChildPs @('-File', $vmInstScript, '-Mode', 'PlanOnly', '-ReportPath', (Join-Path $tmpRoot 'forbidden.json'))
        if ($badReport.ExitCode -eq 0 -or (Test-Path -LiteralPath (Join-Path $tmpRoot 'forbidden.json'))) {
            throw 'PlanOnly mode must refuse -ReportPath to guarantee zero disk writes'
        }
    }

    Invoke-Scenario 'S25' 'v7_vm_installer_acceptance.ps1 refuses live execution on physical host (triple-lock fail-closed)' {
        $vmInstScript = Join-Path $RepoRoot 'scripts\v7_vm_installer_acceptance.ps1'
        $liveRes = Invoke-ChildPs @('-File', $vmInstScript, '-Mode', 'VerifyCleanInstall', '-ConfirmDisposableVm')
        if ($liveRes.ExitCode -eq 0) {
            throw 'Live mode unexpectedly succeeded without disposable VM approval + VM detection'
        }
        if ($liveRes.Output -notmatch 'BLOCKED') {
            throw "Expected BLOCKED message, got: $($liveRes.Output)"
        }
    }

    Invoke-Scenario 'S26' 'Zero UTF-8 mojibake across all V7 source/test/installer files & PresentMon license notices intact' {
        $pat = '\u00D8[\u00A7-\u00BF]|\u00D9[\u0080-\u00BF]|\u00E2\u20AC[\u2013\u2014\u2018\u2019\u201C\u201D\u2022]'
        $scanDirs = @('src', 'optimizer', 'recovery', 'tests', 'installer', 'scripts') | ForEach-Object { Join-Path $RepoRoot $_ }
        $files = Get-ChildItem -Path $scanDirs -Recurse -File -Include *.rs,*.ps1,*.iss,*.txt
        $bad = New-Object System.Collections.Generic.List[string]
        foreach ($f in $files) {
            $txt = [IO.File]::ReadAllText($f.FullName, [Text.UTF8Encoding]::new($false))
            if ([regex]::IsMatch($txt, $pat)) { $bad.Add($f.FullName) }
        }
        if ($bad.Count -gt 0) {
            throw "UTF-8 mojibake detected in: $($bad -join ', ')"
        }
        foreach ($lic in @('tools\PresentMon\LICENSE.txt', 'tools\PresentMon\THIRD_PARTY_NOTICES.txt')) {
            $p = Join-Path $RepoRoot $lic
            if (-not (Test-Path -LiteralPath $p -PathType Leaf) -or (Get-Item -LiteralPath $p).Length -lt 200) {
                throw "Missing or empty third-party license/notice file: $lic"
            }
        }
    }

    Invoke-Scenario 'S27' 'Interrupted-upgrade crash consistency: re-running BackupBeforeUpgrade preserves original good backup instead of overwriting with broken binaries' {
        $crashInst = Join-Path $tmpRoot 'crash_upg_install'
        $crashScripts = Join-Path $crashInst 'scripts'
        $crashBkp = Join-Path $tmpRoot 'crash_upg_backup'
        New-Item -ItemType Directory -Path $crashScripts -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $crashInst 'pc-detective-x.exe'), 'ORIGINAL-GOOD-MAIN')
        [IO.File]::WriteAllText((Join-Path $crashInst 'pcdx-optimizer.exe'), 'ORIGINAL-GOOD-OPT')
        [IO.File]::WriteAllText((Join-Path $crashInst 'pcdx-optimizer-worker.exe'), 'ORIGINAL-GOOD-WORKER')
        [IO.File]::WriteAllText((Join-Path $crashInst 'pcdx-emergency-recovery.exe'), 'ORIGINAL-GOOD-EMERG')
        [IO.File]::WriteAllText((Join-Path $crashScripts 'v7_harden_install_acl.ps1'), '# stub')

        # Step 1: First backup snapshots working V7 install
        $b1 = Invoke-ChildPs @('-File', $HardenPs1, '-Mode', 'BackupBeforeUpgrade', '-InstallDir', $crashInst, '-RecoveryRoot', (Join-Path $tmpRoot 'crash_rec_empty'), '-UpgradeBackupDir', $crashBkp, '-AllowNonProgramFilesForTest')
        if ($b1.ExitCode -ne 0) { throw "Initial backup failed: $($b1.Output)" }

        # Step 2: Simulate power-cut / crash halfway through file replacement
        [IO.File]::WriteAllText((Join-Path $crashInst 'pc-detective-x.exe'), 'HALF-REPLACED-CORRUPT')
        [IO.File]::WriteAllText((Join-Path $crashInst 'pcdx-optimizer-worker.exe'), 'MISMATCHED-WORKER')

        # Step 3: Re-running BackupBeforeUpgrade MUST preserve the original good backup untouched!
        $b2 = Invoke-ChildPs @('-File', $HardenPs1, '-Mode', 'BackupBeforeUpgrade', '-InstallDir', $crashInst, '-RecoveryRoot', (Join-Path $tmpRoot 'crash_rec_empty'), '-UpgradeBackupDir', $crashBkp, '-AllowNonProgramFilesForTest')
        if ($b2.ExitCode -ne 0) { throw "Retry backup failed: $($b2.Output)" }
        $b2Json = $b2.Output | ConvertFrom-Json
        if ($b2Json.preserved_existing_backup -ne $true) {
            throw 'BackupBeforeUpgrade overwrote intact pre-upgrade backup instead of preserving it!'
        }

        # Step 4: Rollback restores ORIGINAL-GOOD binaries atomically
        $rst = Invoke-ChildPs @('-File', $HardenPs1, '-Mode', 'RestoreUpgradeBackup', '-InstallDir', $crashInst, '-UpgradeBackupDir', $crashBkp, '-AllowNonProgramFilesForTest')
        if ($rst.ExitCode -ne 0) { throw "Atomic restore failed: $($rst.Output)" }
        if ((Get-Content -LiteralPath (Join-Path $crashInst 'pc-detective-x.exe') -Raw) -ne 'ORIGINAL-GOOD-MAIN' -or
            (Get-Content -LiteralPath (Join-Path $crashInst 'pcdx-optimizer-worker.exe') -Raw) -ne 'ORIGINAL-GOOD-WORKER') {
            throw 'Original working installation was NOT restored after interrupted upgrade!'
        }
    }

    Invoke-Scenario 'S28' 'BackupBeforeUpgrade preserves standalone Emergency Recovery CLI outside Program Files when recovery journal exists' {
        $emInst = Join-Path $tmpRoot 'emerg_pre_install'
        $emRecRoot = Join-Path $tmpRoot 'emerg_pre_rec'
        $emRecSub = Join-Path $emRecRoot 'Recovery'
        $emBkp = Join-Path $tmpRoot 'emerg_pre_bkp'
        New-Item -ItemType Directory -Path $emInst, $emRecSub -Force | Out-Null
        $emergSrc = Join-Path $emInst 'pcdx-emergency-recovery.exe'
        [IO.File]::WriteAllText((Join-Path $emInst 'pc-detective-x.exe'), 'main-v7')
        [IO.File]::WriteAllText($emergSrc, 'verified-emergency-cli-for-upgrade')
        $expectedSha = (Get-FileHash -LiteralPath $emergSrc -Algorithm SHA256).Hash.ToUpperInvariant()
        [IO.File]::WriteAllText((Join-Path $emRecSub 'recovery-journal.v2'), 'journal-entry')

        $b = Invoke-ChildPs @('-File', $HardenPs1, '-Mode', 'BackupBeforeUpgrade', '-InstallDir', $emInst, '-RecoveryRoot', $emRecRoot, '-UpgradeBackupDir', $emBkp, '-AllowNonProgramFilesForTest')
        if ($b.ExitCode -ne 0) { throw "Pre-upgrade backup with recovery failed: $($b.Output)" }
        $bJson = $b.Output | ConvertFrom-Json
        $preservedCli = Join-Path $emRecRoot 'EmergencyRecovery\pcdx-emergency-recovery.exe'
        if (-not $bJson.emergency_cli_preserved -or (-not (Test-Path -LiteralPath $preservedCli -PathType Leaf))) {
            throw 'BackupBeforeUpgrade did not preserve standalone Emergency Recovery CLI!'
        }
        if ((Get-FileHash -LiteralPath $preservedCli -Algorithm SHA256).Hash.ToUpperInvariant() -ne $expectedSha) {
            throw 'Preserved Emergency Recovery CLI SHA-256 mismatch!'
        }
    }

    Invoke-Scenario 'S29' 'PCDetectiveX_V7.iss fails closed on Win32 SCM/Service/Toolhelp errors & aborts upgrade if backup fails on complete install' {
        $txt = Get-Content -LiteralPath $IssV7 -Raw
        foreach ($pat in @(
            'PCDX_ERROR_SERVICE_DOES_NOT_EXIST\s*=\s*1060',
            'DLLGetLastError',
            'if\s+LastErr\s*<>\s*PCDX_ERROR_SERVICE_DOES_NOT_EXIST\s+then',
            'if\s+not\s+QueryServiceStatus\(hSvc,\s*St\)\s+then\s+Result\s*:=\s*True',
            'if\s+hScm\s*=\s*0\s+then\s+begin\s+Result\s*:=\s*True;',
            'if\s+Snap\s*=\s*THandle\(PCDX_INVALID_HANDLE\)\s+then\s+begin[\s\S]*?Result\s*:=\s*True;',
            'if\s+not\s+Process32FirstW\(Snap,\s*PE\)\s+then\s+begin\s+Result\s*:=\s*True;',
            'HasCompleteExistingV7Install',
            'UpgradeBackupFailedAbort'
        )) {
            if ($txt -notmatch $pat) {
                throw "Missing fail-closed installer invariant: $pat"
            }
        }
    }

    Invoke-Scenario 'S30' 'HardenAndVerify fails closed if game_safety.ps1 is missing & CleanupUpgradeBackup removes leftover .staging dir' {
        $isolatedScriptDir = Join-Path $tmpRoot 'isolated_missing_gs'
        New-Item -ItemType Directory -Path $isolatedScriptDir -Force | Out-Null
        $copiedHarden = Join-Path $isolatedScriptDir 'v7_harden_install_acl.ps1'
        Copy-Item -LiteralPath $HardenPs1 -Destination $copiedHarden -Force
        $missRes = Invoke-ChildPs @('-File', $copiedHarden, '-Mode', 'HardenAndVerify', '-InstallDir', (Join-Path $tmpRoot 'unhardened_install'), '-AllowNonProgramFilesForTest')
        if ($missRes.ExitCode -eq 0 -or ($missRes.Output -notmatch 'Missing required gaming safety gate script')) {
            throw "HardenAndVerify did not fail closed on missing game_safety.ps1: $($missRes.Output)"
        }

        $staleBkp = Join-Path $tmpRoot 'stale_bkp'
        $staleStage = $staleBkp + '.staging'
        New-Item -ItemType Directory -Path $staleBkp, $staleStage -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $staleStage 'partial.tmp'), 'partial')
        $cleanRes = Invoke-ChildPs @('-File', $HardenPs1, '-Mode', 'CleanupUpgradeBackup', '-InstallDir', (Join-Path $tmpRoot 'unhardened_install'), '-UpgradeBackupDir', $staleBkp, '-AllowNonProgramFilesForTest')
        if ($cleanRes.ExitCode -ne 0 -or (Test-Path -LiteralPath $staleBkp) -or (Test-Path -LiteralPath $staleStage)) {
            throw "CleanupUpgradeBackup failed to clean both backup and .staging dirs: $($cleanRes.Output)"
        }
    }

    Invoke-Scenario 'S31' 'Invoke-UninstallSafetyCheck matches PCDetectiveX_V7.iss parity for recovery-store.v2.meta and canary seal' {
        $metaRoot = Join-Path $tmpRoot 'meta_only_rec'
        $metaSub = Join-Path $metaRoot 'Recovery'
        New-Item -ItemType Directory -Path $metaSub -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $metaSub 'recovery-store.v2.meta'), '{"v":2}')
        $mRes = Invoke-ChildPs @('-File', $HardenPs1, '-Mode', 'CheckUninstallSafety', '-RecoveryRoot', $metaRoot)
        if ($mRes.ExitCode -ne 0) { throw "CheckUninstallSafety failed on store.meta: $($mRes.Output)" }
        $mJson = $mRes.Output | ConvertFrom-Json
        if (-not $mJson.has_store_meta -or (-not $mJson.warning_required)) {
            throw "CheckUninstallSafety missed recovery-store.v2.meta: $($mRes.Output)"
        }

        $canarySealRoot = Join-Path $tmpRoot 'canary_seal_only'
        $canarySub = Join-Path $canarySealRoot 'HostCanary_VisualAnimation'
        New-Item -ItemType Directory -Path $canarySub -Force | Out-Null
        [IO.File]::WriteAllText((Join-Path $canarySub 'recovery-head.v2.seal'), 'seal-bytes')
        $cRes = Invoke-ChildPs @('-File', $HardenPs1, '-Mode', 'CheckUninstallSafety', '-RecoveryRoot', $canarySealRoot)
        if ($cRes.ExitCode -ne 0) { throw "CheckUninstallSafety failed on canary seal: $($cRes.Output)" }
        $cJson = $cRes.Output | ConvertFrom-Json
        if (-not $cJson.has_canary_seal -or (-not $cJson.warning_required)) {
            throw "CheckUninstallSafety missed HostCanary_VisualAnimation\recovery-head.v2.seal: $($cRes.Output)"
        }
    }

    Invoke-Scenario 'S32' 'v7_run_hyperv_vm_acceptance.ps1 & bundle stager parse cleanly (incl. embedded scripts/C#), cover all 28 scenarios, isolate original VM, remove -NoExit & self-hash, and fail closed non-elevated' {
        $hvScript = Join-Path $RepoRoot 'scripts\v7_run_hyperv_vm_acceptance.ps1'
        $stScript = Join-Path $RepoRoot 'scripts\v7_stage_protected_vm_acceptance_bundle.ps1'
        foreach ($sc in @($hvScript, $stScript)) {
            if (-not (Test-Path -LiteralPath $sc -PathType Leaf)) { throw "Missing $sc" }
            $t = $null; $e = $null
            [void][System.Management.Automation.Language.Parser]::ParseFile($sc, [ref]$t, [ref]$e)
            if (@($e).Count -gt 0) { throw "AST error in $($sc): $($e | ForEach-Object { $_.Message })" }
        }

        $rawHv = Get-Content -LiteralPath $hvScript -Raw
        $rawSt = Get-Content -LiteralPath $stScript -Raw
        if ($rawHv -match '(?i)\b(Remove-VMSnapshot|Rename-VMSnapshot)\b') {
            throw 'SAFETY VIOLATION: v7_run_hyperv_vm_acceptance.ps1 must NEVER delete or rename checkpoints!'
        }
        if ($rawHv -match '(?i)(Set-ItemProperty|New-ItemProperty|reg(\.exe)?\s+add)[^\r\n]*SystemRestorePointCreationFrequency') {
            throw 'SAFETY VIOLATION: v7_run_hyperv_vm_acceptance.ps1 must NEVER modify SystemRestorePointCreationFrequency!'
        }
        if ($rawHv -match '(?i)-NoExit\b') {
            throw 'SECURITY VIOLATION: v7_run_hyperv_vm_acceptance.ps1 must NOT contain -NoExit!'
        }
        if ($rawHv -match '(?i)git\s+(bundle|archive|clone|checkout)') {
            throw 'SECURITY VIOLATION: Elevated orchestrator must NEVER run git against user-writable workspace!'
        }
        # Verify every embedded PowerShell here-string AST-parses cleanly AND embedded C# compiles cleanly!
        $hereBlocks = [regex]::Matches($rawHv, "@'\r?\n([\s\S]*?)\r?\n'@")
        foreach ($mb in $hereBlocks) {
            $body = $mb.Groups[1].Value
            if ($body -match '^@echo off') {
                continue
            } elseif ($body -match '(?m)^using System;') {
                $clsMatch = [regex]::Match($body, 'public\s+static\s+class\s+(\w+)')
                if (-not $clsMatch.Success) { throw "Embedded C# block missing public static class declaration" }
                $clsName = $clsMatch.Groups[1].Value
                if (-not ($clsName -as [type])) {
                    Add-Type -TypeDefinition $body -ErrorAction Stop
                }
            } else {
                $et = $null; $ee = $null
                [void][System.Management.Automation.Language.Parser]::ParseInput($body, [ref]$et, [ref]$ee)
                if (@($ee).Count -gt 0) { throw "Embedded PS AST error: $($ee | ForEach-Object { $_.Message })" }
            }
        }

        $pRes = Invoke-ChildPs @('-File', $hvScript, '-Mode', 'PlanOnly')
        if ($pRes.ExitCode -ne 0) { throw "PlanOnly failed: $($pRes.Output)" }
        $pJson = $pRes.Output | ConvertFrom-Json
        if (-not $pJson.zero_writes_performed -or
            $pJson.scenario_count -ne 28 -or
            (-not $pJson.elevation_trust_boundary.execute_from_workspace_blocked) -or
            $pJson.elevation_trust_boundary.uses_no_exit_flag -or
            (-not $pJson.vm_isolation_architecture.original_vm_strictly_read_only) -or
            $pJson.vm_isolation_architecture.shared_or_passthrough_disks_allowed -or
            $pJson.vm_isolation_architecture.protected_source_vm_id -ne '4ad17a5a-e782-4332-9129-29835f4ae02c' -or
            $pJson.vm_isolation_architecture.protected_clean_checkpoint_id -ne '43257d72-b5cd-472f-95d8-a45fdced7e45' -or
            (-not $pJson.integrity_pins.self_hashing_fallback_removed) -or
            (-not $pJson.default_destructive_gates.vm12_hard_power_off_enabled) -or
            (-not $pJson.default_destructive_gates.vm13_safe_mode_enabled)) {
            throw "Unexpected hardened 28-scenario PlanOnly output: $($pRes.Output)"
        }
        $idSet = @($pJson.scenarios | ForEach-Object { $_.id })
        foreach ($i in 1..14) {
            $instId = 'INST-{0:D2}' -f $i
            $vmId   = 'VM-{0:D2}' -f $i
            if ($instId -notin $idSet) { throw "Missing scenario $instId in orchestrator catalog" }
            if ($vmId   -notin $idSet) { throw "Missing scenario $vmId in orchestrator catalog" }
        }

        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = New-Object Security.Principal.WindowsPrincipal($id)
        if (-not $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            $xRes = Invoke-ChildPs @('-File', $hvScript, '-Mode', 'ExecuteVmAcceptance')
            if ($xRes.ExitCode -eq 0 -or $xRes.Output -notmatch 'BLOCKED:') {
                throw "ExecuteVmAcceptance did not fail closed for non-elevated caller: $($xRes.Output)"
            }
        }
    }

    Invoke-Scenario 'S33' 'Phase 1 Trust Boundary: writable workspace launcher disabled, PlanOnly flags writable repo, StageProtectedBundle fails non-elevated, and bundle verifier rejects untrusted roots/hardlinks/junctions' {
        $stScript = Join-Path $RepoRoot 'scripts\v7_stage_protected_vm_acceptance_bundle.ps1'
        $oldLauncher = 'C:\PCDX\VMs\Run_PCDX_V7_RC1_Win11_Acceptance.cmd'
        if (Test-Path -LiteralPath $oldLauncher -PathType Leaf) {
            $oldRaw = Get-Content -LiteralPath $oldLauncher -Raw
            if ($oldRaw -match '(?i)RunAs|ExecuteVmAcceptance|-NoExit') {
                throw 'SECURITY VIOLATION: Writable C:\PCDX\VMs launcher must be disarmed with zero RunAs elevation!'
            }
        }
        $stPlanRes = Invoke-ChildPs @('-File', $stScript, '-Mode', 'PlanOnly')
        if ($stPlanRes.ExitCode -ne 0) { throw "Stager PlanOnly failed: $($stPlanRes.Output)" }
        $stPlan = $stPlanRes.Output | ConvertFrom-Json
        if (-not $stPlan.zero_writes_performed -or $stPlan.source_repo_trust_compliant) {
            throw "Expected user-writable workspace to fail trust compliance in PlanOnly: $($stPlanRes.Output)"
        }
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = New-Object Security.Principal.WindowsPrincipal($id)
        if (-not $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            $stStageRes = Invoke-ChildPs @('-File', $stScript, '-Mode', 'StageProtectedBundle')
            if ($stStageRes.ExitCode -eq 0 -or $stStageRes.Output -notmatch 'BLOCKED:') {
                throw "StageProtectedBundle did not fail closed non-elevated: $($stStageRes.Output)"
            }
        }

        # Dot-source LibraryOnly to unit-test path/ACL/reparse/hardlink/HostQA boundary validators with zero UAC!
        . $stScript -Mode LibraryOnly
        foreach ($badRoot in @('C:\PCDX\pc-detective-x', 'C:\PCDX\VMs', $env:TEMP, $env:USERPROFILE, '\\server\share\bundle', 'C:\ProgramData\..\Windows')) {
            $threw = $false
            try {
                $nr = Assert-SafeNonTraversalAbsolutePath -PathValue $badRoot -Label 'TestRoot'
                Assert-ProtectedHostRootAllowed -NormRoot $nr
            } catch { $threw = $true }
            if (-not $threw) { throw "Failed to reject untrusted protected root '$badRoot'" }
        }
        # Verify user-writable temp directory fails Invoke-VerifyProtectedBundle (even with AllowUnrestrictedRootForTest)
        $fakeBundleRoot = Join-Path $tmpRoot 'fake_writable_bundle'
        New-Item -ItemType Directory -Path (Join-Path $fakeBundleRoot 'Bundle'), (Join-Path $fakeBundleRoot 'Reports'), (Join-Path $fakeBundleRoot 'Temp'), (Join-Path $fakeBundleRoot 'DisposableVMs') -Force | Out-Null
        $bundleRejected = $false
        try {
            $null = Invoke-VerifyProtectedBundle -BundleRootDir $fakeBundleRoot `
                -ExpectedV7Sha '2EED87039DCBDDA2C884CE64CD6BA404641A43693EA43DCF383530BE24843EB6' `
                -ExpectedV6Sha '72D0A4DE17DAA4AC9BE09436E1FFB0C800D004BB595F6B9D19750BB0D85E7EC1' `
                -ExpectedRev '5883a12eca550b165d671ae0b84a071d4299b4b8' -AllowUnrestrictedRootForTest
        } catch { $bundleRejected = ($_.Exception.Message -match 'SECURITY ABORT') }
        if (-not $bundleRejected) { throw 'Invoke-VerifyProtectedBundle failed to reject user-writable directory!' }

        # Verify hardlink probe detects LinkCount == 2 on a real temp hardlink
        $hlOrig = Join-Path $tmpRoot 'hl_probe_orig.txt'
        $hlLink = Join-Path $tmpRoot 'hl_probe_link.txt'
        [IO.File]::WriteAllText($hlOrig, 'probe-content')
        & cmd.exe /c "mklink /H `"$hlLink`" `"$hlOrig`"" | Out-Null
        $hlAudit = [PcdxTrustBoundaryProbe]::InspectAndHashLockedReadOnly($hlOrig)
        if ($hlAudit.LinkCount -ne 2) { throw "Expected LinkCount=2 on hardlinked file, got $($hlAudit.LinkCount)" }
    }

    Invoke-Scenario 'S34' 'Phase 2 VM Isolation: original PCDX-WIN11-TEST cannot be targeted, duplicate/ambiguous checkpoints rejected, and shared/differencing/passthrough disks fail closed' {
        $hvScript = Join-Path $RepoRoot 'scripts\v7_run_hyperv_vm_acceptance.ps1'
        . $hvScript -Mode LibraryOnly

        # 1. Protected original VM blocked by both Name and VMId
        foreach ($badTarget in @(
            @{ name = 'PCDX-WIN11-TEST'; id = '11111111-1111-1111-1111-111111111111' },
            @{ name = 'pcdx-win11-test'; id = '11111111-1111-1111-1111-111111111111' },
            @{ name = 'PCDX-WIN11-DISP-TEST'; id = '4ad17a5a-e782-4332-9129-29835f4ae02c' }
        )) {
            $blocked = $false
            try {
                Assert-DisposableTargetNotProtected -TargetVmName $badTarget.name -TargetVmId $badTarget.id -SourceVmName 'PCDX-WIN11-TEST' -SourceVmId '4ad17a5a-e782-4332-9129-29835f4ae02c'
            } catch { $blocked = ($_.Exception.Message -match 'SAFETY ABORT') }
            if (-not $blocked) { throw "Failed to block protected original VM target ($($badTarget.name) / $($badTarget.id))" }
        }

        # 2. Ambiguous/duplicate checkpoint matches rejected; exact unique match accepted
        $vms = @([pscustomobject]@{ Name = 'PCDX-WIN11-TEST'; Id = '4ad17a5a-e782-4332-9129-29835f4ae02c' })
        $dupSnaps = @(
            [pscustomobject]@{ Name = '01_CLEAN_WIN11'; Id = '43257d72-b5cd-472f-95d8-a45fdced7e45' },
            [pscustomobject]@{ Name = '01_CLEAN_WIN11'; Id = '99999999-9999-9999-9999-999999999999' }
        )
        $dupRejected = $false
        try {
            $null = Test-ProtectedSourceCheckpointSelection -Vms $vms -Snapshots $dupSnaps -ExpectedVmName 'PCDX-WIN11-TEST' -ExpectedVmId '4ad17a5a-e782-4332-9129-29835f4ae02c' -ExpectedSnapName '01_CLEAN_WIN11' -ExpectedSnapId '43257d72-b5cd-472f-95d8-a45fdced7e45'
        } catch { $dupRejected = ($_.Exception.Message -match 'Ambiguous duplicate checkpoint') }
        if (-not $dupRejected) { throw 'Failed to reject duplicate checkpoint names!' }

        $uniqSnaps = @([pscustomobject]@{ Name = '01_CLEAN_WIN11'; Id = '43257d72-b5cd-472f-95d8-a45fdced7e45' })
        $okSel = Test-ProtectedSourceCheckpointSelection -Vms $vms -Snapshots $uniqSnaps -ExpectedVmName 'PCDX-WIN11-TEST' -ExpectedVmId '4ad17a5a-e782-4332-9129-29835f4ae02c' -ExpectedSnapName '01_CLEAN_WIN11' -ExpectedSnapId '43257d72-b5cd-472f-95d8-a45fdced7e45'
        if ($okSel.checkpoint.Id -ne '43257d72-b5cd-472f-95d8-a45fdced7e45') { throw 'Unique valid checkpoint rejected unexpectedly' }

        # 3. Disk isolation model rejects pass-through, shared VHDX, differencing parent to original, outside root, and reparse points
        $origDisks = @('C:\PCDX\VMs\PCDX-WIN11-TEST\Virtual Hard Disks\PCDX-WIN11-TEST.vhdx')
        $cloneRoot = 'C:\ProgramData\PCDetectiveX_VmAcceptance\DisposableVMs\clone_1\vhd'
        $badDriveCases = @(
            @{ path = "$cloneRoot\disk.vhdx"; parent_path = ''; disk_number = 2; has_reparse_point = $false },
            @{ path = $origDisks[0]; parent_path = ''; disk_number = $null; has_reparse_point = $false },
            @{ path = "$cloneRoot\diff.avhdx"; parent_path = $origDisks[0]; disk_number = $null; has_reparse_point = $false },
            @{ path = 'C:\PCDX\VMs\Other\disk.vhdx'; parent_path = ''; disk_number = $null; has_reparse_point = $false },
            @{ path = "$cloneRoot\link.vhdx"; parent_path = ''; disk_number = $null; has_reparse_point = $true }
        )
        foreach ($bd in $badDriveCases) {
            $isoRejected = $false
            try {
                $null = Assert-DisposableDiskIsolationModel -DisposableVmId '22222222-2222-2222-2222-222222222222' -DisposableVmName 'PCDX-WIN11-DISP-TEST' -SourceVmId '4ad17a5a-e782-4332-9129-29835f4ae02c' -SourceVmName 'PCDX-WIN11-TEST' -ExpectedCloneVhdRoot $cloneRoot -ProtectedSourceDiskPaths $origDisks -DisposableDrives @([pscustomobject]$bd)
            } catch { $isoRejected = ($_.Exception.Message -match 'ISOLATION ABORT') }
            if (-not $isoRejected) { throw "Disk isolation failed to reject unsafe drive: $($bd | ConvertTo-Json -Compress)" }
        }
        $goodDrive = [pscustomobject]@{ path = "$cloneRoot\clean_clone.vhdx"; parent_path = ''; disk_number = $null; has_reparse_point = $false }
        if (-not (Assert-DisposableDiskIsolationModel -DisposableVmId '22222222-2222-2222-2222-222222222222' -DisposableVmName 'PCDX-WIN11-DISP-TEST' -SourceVmId '4ad17a5a-e782-4332-9129-29835f4ae02c' -SourceVmName 'PCDX-WIN11-TEST' -ExpectedCloneVhdRoot $cloneRoot -ProtectedSourceDiskPaths $origDisks -DisposableDrives @($goodDrive))) {
            throw 'Valid isolated clone disk rejected unexpectedly'
        }
    }

    Invoke-Scenario 'S35' 'Phase 3 Guest Identity Gate: executes read-only BEFORE Copy-VMFile/writes and rejects wrong OS build, dirty Program Files, bare-metal, active games, or disabled VSS (works without Git)' {
        $hvScript = Join-Path $RepoRoot 'scripts\v7_run_hyperv_vm_acceptance.ps1'
        $rawHv = Get-Content -LiteralPath $hvScript -Raw
        $posPhase3 = $rawHv.IndexOf('=== PHASE 3: Read-Only Guest Identity')
        $posCopyVm = $rawHv.IndexOf("DestinationPath `"`$guestRunDir\stage.zip`"")
        $posNewUsr = $rawHv.IndexOf("New-LocalUser -Name 'pcdx_user'")
        if ($posPhase3 -le 0 -or $posCopyVm -le $posPhase3 -or $posNewUsr -le $posCopyVm) {
            throw "Guest preflight ordering violation: Phase3=$posPhase3, CopyVMFile=$posCopyVm, NewLocalUser=$posNewUsr"
        }

        . $hvScript -Mode LibraryOnly
        $cleanWin11 = [ordered]@{
            manufacturer = 'Microsoft Corporation'; model = 'Virtual Machine'; vm_name_param = 'PCDX-WIN11-DISP-12345678'
            computer_name = 'GUEST-WIN11'; product_type = 1; os_architecture = '64-bit'; os_caption = 'Microsoft Windows 11 Pro'; os_build = 26300
            pf_install_dir_exists = $false; recovery_has_files = $false; upgrade_backup_exists = $false; v7_uninstall_key_exists = $false
            gaming_gate_clear = $true; c_free_gb = 45.0; vss_start_mode = 'Manual'; safeboot_option = ''; has_git = $false
        }
        $eOk = Test-GuestPreflightEligibility -PreflightObj ([pscustomobject]$cleanWin11) -ExpectedGuest 'Win11' -ExpectedDisposableVmName 'PCDX-WIN11-DISP-12345678' -HostComputerName 'ALONE'
        if (-not $eOk.eligible) { throw "Clean Win11 guest rejected unexpectedly: $($eOk.reasons -join '; ')" }

        foreach ($mutation in @(
            @{ key = 'os_build'; val = 19045 },
            @{ key = 'manufacturer'; val = 'ASUS' },
            @{ key = 'pf_install_dir_exists'; val = $true },
            @{ key = 'recovery_has_files'; val = $true },
            @{ key = 'gaming_gate_clear'; val = $false },
            @{ key = 'c_free_gb'; val = 12.5 },
            @{ key = 'vss_start_mode'; val = 'Disabled' },
            @{ key = 'safeboot_option'; val = 'MINIMAL' },
            @{ key = 'vm_name_param'; val = 'PCDX-WIN11-TEST' }
        )) {
            $bad = [ordered]@{}
            foreach ($k in $cleanWin11.Keys) { $bad[$k] = $cleanWin11[$k] }
            $bad[$mutation.key] = $mutation.val
            $eBad = Test-GuestPreflightEligibility -PreflightObj ([pscustomobject]$bad) -ExpectedGuest 'Win11' -ExpectedDisposableVmName 'PCDX-WIN11-DISP-12345678' -HostComputerName 'ALONE'
            if ($eBad.eligible) { throw "Guest preflight failed to reject bad $($mutation.key)=$($mutation.val)" }
        }
    }

    Invoke-Scenario 'S36' 'Phase 4 Integrity: verifies authoritative Host QA report (all 8 stages + revision + V7/V6 pins) and rejects incomplete, stale-revision, or mismatched-hash reports' {
        $stScript = Join-Path $RepoRoot 'scripts\v7_stage_protected_vm_acceptance_bundle.ps1'
        . $stScript -Mode LibraryOnly
        $realQa = Join-Path $RepoRoot 'target\release-qa\97a2bfb0ac3d43688a1310934eccf8e8\report.json'
        if (Test-Path -LiteralPath $realQa -PathType Leaf) {
            $qaOk = Assert-VerifiedHostQaReport -ReportPath $realQa -ExpectedRev '5883a12eca550b165d671ae0b84a071d4299b4b8' -ExpectedV7InstallerSha '2EED87039DCBDDA2C884CE64CD6BA404641A43693EA43DCF383530BE24843EB6'
            if ($qaOk.installer_sha -ne '2EED87039DCBDDA2C884CE64CD6BA404641A43693EA43DCF383530BE24843EB6') { throw 'Unexpected Host QA installer hash' }

            $wrongRevRejected = $false
            try {
                $null = Assert-VerifiedHostQaReport -ReportPath $realQa -ExpectedRev '0000000000000000000000000000000000000000' -ExpectedV7InstallerSha '2EED87039DCBDDA2C884CE64CD6BA404641A43693EA43DCF383530BE24843EB6'
            } catch { $wrongRevRejected = ($_.Exception.Message -match 'revision') }
            if (-not $wrongRevRejected) { throw 'Failed to reject wrong Host QA revision!' }

            $wrongShaRejected = $false
            try {
                $null = Assert-VerifiedHostQaReport -ReportPath $realQa -ExpectedRev '5883a12eca550b165d671ae0b84a071d4299b4b8' -ExpectedV7InstallerSha 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
            } catch { $wrongShaRejected = ($_.Exception.Message -match 'differs from independently trusted pin') }
            if (-not $wrongShaRejected) { throw 'Failed to reject mismatched V7 installer SHA-256 pin!' }
        }
        $badQaPath = Join-Path $tmpRoot 'incomplete_host_report.json'
        [IO.File]::WriteAllText($badQaPath, '{"schema":2,"mode":"Host","complete":false,"revision":"5883a12eca550b165d671ae0b84a071d4299b4b8","stages":[]}')
        $incRejected = $false
        try {
            $null = Assert-VerifiedHostQaReport -ReportPath $badQaPath -ExpectedRev '5883a12eca550b165d671ae0b84a071d4299b4b8' -ExpectedV7InstallerSha '2EED87039DCBDDA2C884CE64CD6BA404641A43693EA43DCF383530BE24843EB6'
        } catch { $incRejected = ($_.Exception.Message -match 'incomplete') }
        if (-not $incRejected) { throw 'Failed to reject incomplete Host QA report!' }
    }

    Invoke-Scenario 'S37' 'Phases 5 & 6 Anti-False-Positive & Reporting Semantics: accurate PASS/FAIL/BLOCKED/NOT_RUN, protected-VM audit gate, VM-05 WMI error rejection, real INST-10/INST-06/VM-03/VM-10..13 proofs' {
        $hvScript = Join-Path $RepoRoot 'scripts\v7_run_hyperv_vm_acceptance.ps1'
        $vmHarness = Join-Path $RepoRoot 'scripts\v7_vm_acceptance_harness.ps1'
        . $hvScript -Mode LibraryOnly

        $allPassRows = @(1..28 | ForEach-Object { [pscustomobject]@{ id = "T$_"; status = 'PASS' } })
        $c1 = Test-FinalAcceptanceCompleteness -ScenarioRows $allPassRows -ProtectedOriginalVmAuditPassed $true
        if (-not $c1.all_28_passed -or $c1.acceptance_status -ne 'COMPLETE_28_OF_28_PASS') { throw 'Expected COMPLETE_28_OF_28_PASS' }

        # Must NEVER report complete if final protected-VM preservation audit fails!
        $c2 = Test-FinalAcceptanceCompleteness -ScenarioRows $allPassRows -ProtectedOriginalVmAuditPassed $false
        if ($c2.all_28_passed -or $c2.acceptance_status -ne 'FAILED_PROTECTED_VM_AUDIT') { throw "Expected FAILED_PROTECTED_VM_AUDIT when original VM audit fails, got $($c2.acceptance_status)" }

        $mixedRows = @(1..24 | ForEach-Object { [pscustomobject]@{ id = "P$_"; status = 'PASS' } }) +
            @([pscustomobject]@{ id = 'B1'; status = 'BLOCKED' }, [pscustomobject]@{ id = 'B2'; status = 'PENDING_INTERACTIVE_DESKTOP' }, [pscustomobject]@{ id = 'N1'; status = 'NOT_RUN' }, [pscustomobject]@{ id = 'F1'; status = 'FAIL' })
        $c3 = Test-FinalAcceptanceCompleteness -ScenarioRows $mixedRows -ProtectedOriginalVmAuditPassed $true
        if ($c3.all_28_passed -or $c3.passed -ne 24 -or $c3.failed -ne 1 -or $c3.blocked_or_pending -ne 2 -or $c3.not_run -ne 1 -or $c3.acceptance_status -ne 'FAILED') {
            throw "Unexpected mixed status summary: $($c3 | ConvertTo-Json -Compress)"
        }

        $partialRows = @(1..25 | ForEach-Object { [pscustomobject]@{ id = "P$_"; status = 'PASS' } }) +
            @([pscustomobject]@{ id = 'B1'; status = 'BLOCKED' }, [pscustomobject]@{ id = 'B2'; status = 'PENDING_INTERACTIVE_DESKTOP' }, [pscustomobject]@{ id = 'N1'; status = 'NOT_RUN' })
        $c4 = Test-FinalAcceptanceCompleteness -ScenarioRows $partialRows -ProtectedOriginalVmAuditPassed $true
        if ($c4.all_28_passed -or $c4.acceptance_status -ne 'PARTIAL_INCOMPLETE') { throw "Expected PARTIAL_INCOMPLETE, got $($c4.acceptance_status)" }

        # Static verification of anti-false-positive fixes in v7_vm_acceptance_harness.ps1 & v7_run_hyperv_vm_acceptance.ps1
        $rawVmH = Get-Content -LiteralPath $vmHarness -Raw
        if ($rawVmH -notmatch 'FAIL_UNRELATED_WMI_OR_SYSTEM_ERROR' -or $rawVmH -notmatch 'FAIL_MISSING_REQUIRED_KEY_OR_JOURNAL') {
            throw 'v7_vm_acceptance_harness.ps1 missing anti-false-positive VM-05 or VM-12/13 key/journal guards!'
        }
        $rawHv = Get-Content -LiteralPath $hvScript -Raw
        foreach ($requiredProof in @(
            'INST10_PRIOR_MARKER_',
            'uac_native_error_code -eq 1223',
            'Use the same interactive Windows administrator account for UAC',
            'host-canary-rollback',
            'DISP_PRE_SAFEMODE_',
            'safeboot_removed_verified'
        )) {
            if ($rawHv -notmatch [regex]::Escape($requiredProof)) {
                throw "v7_run_hyperv_vm_acceptance.ps1 missing required anti-false-positive proof marker: $requiredProof"
            }
        }
    }

    Invoke-Scenario 'S38' 'VM-10 interrupted Intent (Applying) & UndoIntent (RollingBack) CRC32 fixtures pass end-to-end against real pcdx-emergency-recovery.exe binary' {
        $emergExe = Join-Path $RepoRoot 'dist\V7_RC1_RELEASE_PACKAGE\bin\pcdx-emergency-recovery.exe'
        if (-not (Test-Path -LiteralPath $emergExe -PathType Leaf)) {
            throw "Expected verified pcdx-emergency-recovery.exe at $emergExe"
        }
        if (-not ('PcdxCrc32SimTest' -as [type])) {
            Add-Type -TypeDefinition 'using System; using System.Text; public static class PcdxCrc32SimTest { public static uint Compute(string domain, ulong seq, uint prev, string payload) { byte[] dom = Encoding.UTF8.GetBytes(domain); byte[] s = BitConverter.GetBytes(seq); byte[] p = BitConverter.GetBytes(prev); byte[] pl = Encoding.UTF8.GetBytes(payload); uint crc = 0xFFFFFFFFu; foreach (var arr in new[] { dom, s, p, pl }) { foreach (byte b in arr) { crc ^= b; for (int k = 0; k < 8; k++) crc = (crc & 1u) != 0 ? (crc >> 1) ^ 0xEDB88320u : (crc >> 1); } } return ~crc; } }'
        }
        function Write-TestCrcLog([string]$Path, [string]$Domain, [string[]]$Payloads) {
            $lines = New-Object System.Collections.Generic.List[string]
            [uint32]$prev = 0
            for ([uint64]$seq = 0; $seq -lt $Payloads.Count; $seq++) {
                $pl = $Payloads[[int]$seq]
                [uint32]$crc = [PcdxCrc32SimTest]::Compute($Domain, $seq, $prev, $pl)
                $frame = [ordered]@{ version = 1; sequence = $seq; previous = $prev; payload = $pl; crc = $crc } | ConvertTo-Json -Compress
                $lines.Add($frame)
                $prev = $crc
            }
            [IO.File]::WriteAllText($Path, (($lines -join "`n") + "`n"), [Text.UTF8Encoding]::new($false))
        }
        $prepPl = '{"Prepare":{"tx":1,"snapshots":[{"change":{"id":"visual.animation","desired":{"Bool":false},"requires":[]},"original":{"Bool":true}}]}}'

        foreach ($case in @(
            @{ name = 'apply_crash'; expect_before = '1\s+Applying'; events = @($prepPl, '{"Intent":[1,0]}') },
            @{ name = 'undo_crash';  expect_before = '1\s+RollingBack'; events = @($prepPl, '{"Intent":[1,0]}', '{"Applied":[1,0]}', '{"Commit":1}', '{"UndoIntent":[1,0]}') }
        )) {
            $cDir = Join-Path $tmpRoot ("vm10_" + $case.name)
            New-Item -ItemType Directory -Path $cDir -Force | Out-Null
            [IO.File]::WriteAllText((Join-Path $cDir 'simulator.lock'), "PCDX simulated resources v1`n", [Text.UTF8Encoding]::new($false))
            Write-TestCrcLog -Path (Join-Path $cDir 'simulated-values.v1') -Domain 'simulated-values.v1' -Payloads @('{"id":"visual.animation","value":{"Bool":true}}', '{"id":"visual.animation","value":{"Bool":false}}')
            Write-TestCrcLog -Path (Join-Path $cDir 'transactions.v1') -Domain 'transactions.v1' -Payloads $case.events

            $stB = (& $emergExe status $cDir 2>&1) | Out-String
            if ($LASTEXITCODE -ne 0 -or $stB -notmatch $case.expect_before) {
                throw "Case $($case.name) status before failed (exit=$LASTEXITCODE): $stB"
            }
            $rbO = (& $emergExe rollback $cDir '1' 2>&1) | Out-String
            if ($LASTEXITCODE -ne 0) {
                throw "Case $($case.name) rollback failed (exit=$LASTEXITCODE): $rbO"
            }
            $stA = (& $emergExe status $cDir 2>&1) | Out-String
            $valsA = Get-Content -LiteralPath (Join-Path $cDir 'simulated-values.v1') -Raw
            if ($LASTEXITCODE -ne 0 -or $stA -notmatch '1\s+RolledBack' -or $valsA -notmatch '"sequence":2.*Bool\\":true') {
                throw "Case $($case.name) post-rollback verification failed: status=$stA vals=$valsA"
            }
        }
    }
} finally {
    if (Test-Path -LiteralPath $tmpRoot) {
        # Remove junction safely before recursive cleanup
        $j = Join-Path $tmpRoot 'junction_install'
        if (Test-Path -LiteralPath $j) {
            [IO.Directory]::Delete($j, $false)
        }
        Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

foreach ($line in $results) {
    Write-Output $line
}
Write-Output "SUMMARY: $passed passed, $failed failed (total $($passed + $failed))"
if ($failed -gt 0) {
    exit 1
}
exit 0
