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
    # A simulated installation must never inherit the production ProgramData recovery root.
    if ($Arguments -contains $HardenPs1 -and $Arguments -notcontains '-RecoveryRoot') {
        $Arguments += @('-RecoveryRoot', (Join-Path $tmpRoot 'isolated_recovery'))
    }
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

    Invoke-Scenario 'S32' 'Retired host launchers reject historical execution modes' {
        foreach ($entry in @(
            @('v7_stage_protected_vm_acceptance_bundle.ps1', 'StageProtectedBundle'),
            @('v7_run_hyperv_vm_acceptance.ps1', 'ExecuteVmAcceptance')
        )) {
            $path = Join-Path $RepoRoot ('scripts/' + $entry[0])
            $result = Invoke-ChildPs @('-File', $path, '-Mode', $entry[1])
            if ($result.ExitCode -eq 0 -or $result.Output -notmatch 'Host acceptance automation is retired') { throw "Host entry point enabled: $path" }
        }
    }
    Invoke-Scenario 'S33' 'Guest acceptance validators reject ambiguous and incomplete evidence' {
        $result = Invoke-ChildPs @('-File', (Join-Path $RepoRoot 'tests/v7_guest_acceptance_test.ps1'))
        if ($result.ExitCode -ne 0 -or $result.Output -notmatch 'PASS guest acceptance regressions') { throw $result.Output }
    }
    Invoke-Scenario 'S34' 'Embedded {tmp} pcdx_setup_helper.ps1 + game_safety.ps1 dependency resolution, diagnostic log capture & fail-closed worker removal contract' {
        # 1. Reproduce the real Win11 guest failure: pcdx_setup_helper.ps1 in isolated {tmp} WITHOUT game_safety.ps1
        $simTmp = Join-Path $tmpRoot 'sim_inno_tmp'
        New-Item -ItemType Directory -Path $simTmp -Force | Out-Null
        $simHelper = Join-Path $simTmp 'pcdx_setup_helper.ps1'
        $simDiag1 = Join-Path $simTmp 'diag_missing_gs.log'
        Copy-Item -LiteralPath $HardenPs1 -Destination $simHelper -Force

        $rMissing = Invoke-ChildPs @('-File', $simHelper, '-Mode', 'HardenAndVerify', '-InstallDir', (Join-Path $tmpRoot 'unhardened_install'), '-DiagnosticLogPath', $simDiag1, '-AllowNonProgramFilesForTest')
        if ($rMissing.ExitCode -eq 0) { throw 'Expected failure when game_safety.ps1 is absent beside pcdx_setup_helper.ps1' }
        if ($rMissing.Output -notmatch 'Missing required gaming safety gate script' -or $rMissing.Output -notmatch 'PCDX_HELPER_ERROR.*op=harden-gaming-gate') {
            throw "Expected exact structured gaming-gate missing diagnostic in stderr: $($rMissing.Output)"
        }
        if (-not (Test-Path -LiteralPath $simDiag1 -PathType Leaf)) {
            throw 'DiagnosticLogPath was not created on helper failure'
        }
        $diag1Text = Get-Content -LiteralPath $simDiag1 -Raw
        if ($diag1Text -notmatch 'START mode=HardenAndVerify' -or $diag1Text -notmatch '\[op=harden-gaming-gate\] ERROR' -or $diag1Text -notmatch 'Missing required gaming safety gate script') {
            throw "Diagnostic log missing exact failure stage/exception: $diag1Text"
        }
        if (-not [string]::IsNullOrWhiteSpace($env:USERNAME) -and $diag1Text -match ([regex]::Escape("\Users\$($env:USERNAME)\"))) {
            throw "Diagnostic log leaked raw Windows username path: $diag1Text"
        }

        # 1b. Verify diagnostic log refuses reparse-point target directory (junction safety)
        $diagJuncReal = Join-Path $simTmp 'diag_junc_real'
        $diagJuncLink = Join-Path $simTmp 'diag_junc_link'
        New-Item -ItemType Directory -Path $diagJuncReal -Force | Out-Null
        $null = New-Item -ItemType Junction -Path $diagJuncLink -Target $diagJuncReal
        try {
            $juncDiagFile = Join-Path $diagJuncLink 'refused.log'
            $null = Invoke-ChildPs @('-File', $simHelper, '-Mode', 'HardenAndVerify', '-InstallDir', (Join-Path $tmpRoot 'unhardened_install'), '-DiagnosticLogPath', $juncDiagFile, '-AllowNonProgramFilesForTest')
            if (Test-Path -LiteralPath (Join-Path $diagJuncReal 'refused.log')) {
                throw 'Diagnostic log unexpectedly wrote through a directory junction!'
            }
        } finally {
            if (Test-Path -LiteralPath $diagJuncLink) { [IO.Directory]::Delete($diagJuncLink, $false) }
        }

        # 2. Place game_safety.ps1 beside pcdx_setup_helper.ps1 (matching the fixed installer) -> MUST resolve dependency cleanly!
        Copy-Item -LiteralPath (Join-Path $RepoRoot 'scripts\game_safety.ps1') -Destination (Join-Path $simTmp 'game_safety.ps1') -Force
        $simDiag2 = Join-Path $simTmp 'diag_with_gs.log'
        $rPresent = Invoke-ChildPs @('-File', $simHelper, '-Mode', 'HardenAndVerify', '-InstallDir', (Join-Path $tmpRoot 'unhardened_install'), '-DiagnosticLogPath', $simDiag2, '-AllowNonProgramFilesForTest')
        if ($rPresent.Output -match 'Missing required gaming safety gate script') {
            throw "Helper still failed to resolve game_safety.ps1 even when present beside pcdx_setup_helper.ps1: $($rPresent.Output)"
        }
        if (-not (Test-Path -LiteralPath $simDiag2 -PathType Leaf)) {
            throw 'DiagnosticLogPath was not created when game_safety.ps1 was present'
        }
        $diag2Text = Get-Content -LiteralPath $simDiag2 -Raw
        if ($diag2Text -match 'Missing required gaming safety gate script') {
            throw "Diagnostic log unexpectedly reported missing game_safety.ps1: $diag2Text"
        }

        # 3. Verify -SkipGamingGateForTest advances to harden-admin-check on standard user and records structured stage in diag log
        $idNow = [Security.Principal.WindowsIdentity]::GetCurrent()
        $prNow = New-Object Security.Principal.WindowsPrincipal($idNow)
        if (-not $prNow.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            $simDiag3 = Join-Path $simTmp 'diag_admin_check.log'
            $rAdmin = Invoke-ChildPs @('-File', $simHelper, '-Mode', 'HardenAndVerify', '-InstallDir', (Join-Path $tmpRoot 'unhardened_install'), '-DiagnosticLogPath', $simDiag3, '-AllowNonProgramFilesForTest', '-SkipGamingGateForTest')
            $diag3Text = Get-Content -LiteralPath $simDiag3 -Raw
            if ($rAdmin.ExitCode -eq 0 -or $diag3Text -notmatch '\[op=harden-admin-check\] ERROR.*Administrator privileges') {
                throw "Expected structured harden-admin-check failure in diag log: $diag3Text"
            }
        }

        # 4. Verify PCDetectiveX_V7.iss & package_v7_installer.ps1 embed + hash-pin game_safety.ps1 in {tmp}, wire diagnostics & log fail-closed worker removal
        $issTxt = Get-Content -LiteralPath $IssV7 -Raw
        $pkgTxt = Get-Content -LiteralPath $PkgPs1 -Raw
        $hardenTxt = Get-Content -LiteralPath $HardenPs1 -Raw
        foreach ($pat in @(
            '#ifndef ExpectedGameSafetySha256',
            'Source:\s*"\{#StageDir\}\\scripts\\game_safety\.ps1";\s*DestDir:\s*"\{tmp\}";\s*DestName:\s*"game_safety\.ps1";\s*Flags:\s*dontcopy',
            "ExtractTemporaryFile\('game_safety\.ps1'\)",
            "Uppercase\(GetSHA256OfFile\(GameSafetyTmp\)\)\s*<>\s*'\{#ExpectedGameSafetySha256\}'",
            'procedure\s+LogHelperDiagnostics',
            'IsPathReparsePoint\(DiagLogPath\)',
            '-DiagnosticLogPath',
            'PCDX:helper-exec stage=',
            'PCDX:worker-removed-fail-closed=True'
        )) {
            if ($issTxt -notmatch $pat) { throw "Missing fixed installer contract in PCDetectiveX_V7.iss: $pat" }
        }
        if ($pkgTxt -notmatch '/DExpectedGameSafetySha256=\$gameSafetyHash') {
            throw 'package_v7_installer.ps1 missing /DExpectedGameSafetySha256 pass-through to ISCC'
        }
        if ($hardenTxt -notmatch "INSTALL_FILE_HARDENED_SDDL\s*=\s*'O:BAG:BAD:P\(A;;FA;;;SY\)\(A;;FA;;;BA\)\(A;;0x1200a9;;;BU\)'") {
            throw 'v7_harden_install_acl.ps1 missing clean leaf-file SDDL without container OICI flags'
        }
    }
    Invoke-Scenario 'S38' 'VM-10 interrupted Intent (Applying) & UndoIntent (RollingBack) CRC32 fixtures pass end-to-end against real pcdx-emergency-recovery.exe binary' {
        $emergCandidates = @(
            (Join-Path $RepoRoot 'recovery\target\release\pcdx-emergency-recovery.exe'),
            (Join-Path $RepoRoot 'dist\V7_RC1_RELEASE_PACKAGE\bin\pcdx-emergency-recovery.exe')
        )
        $latestRecPkg = Get-ChildItem -LiteralPath (Join-Path $RepoRoot 'dist') -Directory -Filter 'V7_RECOVERY_*' -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($latestRecPkg) {
            $emergCandidates = @((Join-Path $latestRecPkg.FullName 'bin\pcdx-emergency-recovery.exe')) + $emergCandidates
        }
        $emergExe = $emergCandidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
        if (-not $emergExe) {
            throw "Expected verified pcdx-emergency-recovery.exe in recovery\target\release or dist\V7_RECOVERY_*"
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

    Invoke-Scenario 'S39' 'Pre-existing RecoveryRoot & nested reparse points: VerifyOnly fails closed without weakening ACLs or modifying HostCanary' {
        # 1. VerifyOnly MUST still report pre-existing unhardened RecoveryRoot as non-compliant (no ACL weakening)
        $preInstall = Join-Path $tmpRoot 's39_install'
        $preRecRoot = Join-Path $tmpRoot 's39_preexisting_recroot'
        $preCanary  = Join-Path $preRecRoot 'HostCanary_VisualAnimation'
        New-Item -ItemType Directory -Path $preInstall, $preCanary -Force | Out-Null
        foreach ($b in @('pc-detective-x.exe', 'pcdx-optimizer.exe', 'pcdx-optimizer-worker.exe', 'pcdx-emergency-recovery.exe')) {
            [IO.File]::WriteAllText((Join-Path $preInstall $b), "s39-$b")
        }
        $canaryJournal = Join-Path $preCanary 'recovery-journal.v2'
        [IO.File]::WriteAllText($canaryJournal, 'preserved-canary-journal-v2')

        $vPre = Invoke-ChildPs @('-File', $HardenPs1, '-Mode', 'VerifyOnly', '-InstallDir', $preInstall, '-RecoveryRoot', $preRecRoot, '-AllowNonProgramFilesForTest')
        if ($vPre.ExitCode -ne 2) { throw "VerifyOnly should return exit 2 on unhardened pre-existing RecoveryRoot, got $($vPre.ExitCode): $($vPre.Output)" }
        $vPreJson = $vPre.Output | ConvertFrom-Json
        $recAudit = $vPreJson.acl_audits | Where-Object { $_.path -eq $preRecRoot } | Select-Object -First 1
        if ($null -eq $recAudit -or $recAudit.compliant -ne $false -or $recAudit.dacl_protected -ne $false) {
            throw "VerifyOnly failed to flag unhardened pre-existing RecoveryRoot: $($vPre.Output)"
        }
        if ((Get-Content -LiteralPath $canaryJournal -Raw) -ne 'preserved-canary-journal-v2') {
            throw 'VerifyOnly mutated pre-existing HostCanary journal!'
        }

        # 2. Top-level junction at RecoveryRoot MUST still be rejected fail-closed
        $jRecTarget = Join-Path $tmpRoot 's39_junc_target'
        $jRecLink   = Join-Path $tmpRoot 's39_junc_recroot'
        New-Item -ItemType Directory -Path $jRecTarget -Force | Out-Null
        $null = New-Item -ItemType Junction -Path $jRecLink -Target $jRecTarget
        try {
            $vJunc = Invoke-ChildPs @('-File', $HardenPs1, '-Mode', 'VerifyOnly', '-InstallDir', $preInstall, '-RecoveryRoot', $jRecLink, '-AllowNonProgramFilesForTest')
            if ($vJunc.ExitCode -ne 2) { throw "Expected exit 2 on RecoveryRoot junction, got $($vJunc.ExitCode)" }
            $vJuncJson = $vJunc.Output | ConvertFrom-Json
            $jAudit = $vJuncJson.acl_audits | Where-Object { $_.path -eq $jRecLink } | Select-Object -First 1
            if ($null -eq $jAudit -or $jAudit.has_reparse_point -ne $true -or $jAudit.compliant -ne $false) {
                throw "RecoveryRoot junction was not rejected fail-closed: $($vJunc.Output)"
            }
        } finally {
            if (Test-Path -LiteralPath $jRecLink) { [IO.Directory]::Delete($jRecLink, $false) }
        }

        # 3. Nested directory junction INSIDE RecoveryRoot AND inside Recovery MUST be flagged by VerifyOnly without traversal
        $nestedTarget = Join-Path $tmpRoot 's39_nested_target'
        $nestedRecDir = Join-Path $tmpRoot 's39_nested_recroot'
        $nestedSub    = Join-Path $nestedRecDir 'Recovery'
        $nestedCanary = Join-Path $nestedRecDir 'HostCanary_VisualAnimation'
        New-Item -ItemType Directory -Path $nestedTarget, $nestedSub, $nestedCanary -Force | Out-Null
        $nestedLink1 = Join-Path $nestedCanary 'evil_nested_junc'
        $nestedLink2 = Join-Path $nestedSub 'evil_store_junc'
        $null = New-Item -ItemType Junction -Path $nestedLink1 -Target $nestedTarget
        $null = New-Item -ItemType Junction -Path $nestedLink2 -Target $nestedTarget
        try {
            $vNest = Invoke-ChildPs @('-File', $HardenPs1, '-Mode', 'VerifyOnly', '-InstallDir', $preInstall, '-RecoveryRoot', $nestedRecDir, '-AllowNonProgramFilesForTest')
            if ($vNest.ExitCode -ne 2) { throw "Expected exit 2 on nested reparse points, got $($vNest.ExitCode)" }
            $vNestJson = $vNest.Output | ConvertFrom-Json
            $nRootAudit = $vNestJson.acl_audits | Where-Object { $_.path -eq $nestedRecDir } | Select-Object -First 1
            $nSubAudit  = $vNestJson.acl_audits | Where-Object { $_.path -eq $nestedSub } | Select-Object -First 1
            if ($null -eq $nRootAudit -or $nRootAudit.has_reparse_point -ne $true -or (($nRootAudit.reasons -join ';') -notmatch 'Nested reparse point detected')) {
                throw "VerifyOnly missed nested junction inside RecoveryRoot: $($vNest.Output)"
            }
            if ($null -eq $nSubAudit -or $nSubAudit.has_reparse_point -ne $true -or (($nSubAudit.reasons -join ';') -notmatch 'Nested reparse point detected')) {
                throw "VerifyOnly missed nested junction inside Recovery store: $($vNest.Output)"
            }
        } finally {
            if (Test-Path -LiteralPath $nestedLink1) { [IO.Directory]::Delete($nestedLink1, $false) }
            if (Test-Path -LiteralPath $nestedLink2) { [IO.Directory]::Delete($nestedLink2, $false) }
        }
    }

    Invoke-Scenario 'S40' 'Behavioral execution of Ensure-HardenedRecoveryDirectory & Find-NestedReparsePoint across existing dirs, untrusted owner, insecure recovery data & nested reparse points' {
        # Extract the exact production functions from scripts/v7_harden_install_acl.ps1 via PowerShell AST (zero test backdoors in production script)
        $tokens = $null; $errs = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($HardenPs1, [ref]$tokens, [ref]$errs)
        if (@($errs).Count -gt 0) { throw 'AST parse error in v7_harden_install_acl.ps1' }
        $fnNames = @('Test-HasReparsePointInAncestors', 'Get-PathAclAudit', 'Find-NestedReparsePoint', 'Ensure-HardenedRecoveryDirectory')
        $fnCode = New-Object System.Collections.Generic.List[string]
        foreach ($fn in $fnNames) {
            $node = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $fn }, $true)
            if ($null -eq $node) { throw "Production function missing from v7_harden_install_acl.ps1: $fn" }
            $fnCode.Add($node.Extent.Text)
        }

        $harnessPath = Join-Path $tmpRoot 's40_behavioral_harness.ps1'
        $s40Root = Join-Path $tmpRoot 's40_cases'
        New-Item -ItemType Directory -Path $s40Root -Force | Out-Null

        $harnessBody = @"
Set-StrictMode -Version Latest
`$ErrorActionPreference = 'Stop'
`$script:WRITE_MASK = [int]0x500D0156
`$script:PRIVILEGED_SIDS = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
`$script:RECOVERY_HARDENED_SDDL = 'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
`$script:DiagEvents = New-Object System.Collections.Generic.List[string]
`$script:AppliedHardening = New-Object System.Collections.Generic.List[object]
function Write-HelperDiag { param([string]`$Message) `$script:DiagEvents.Add(`$Message) }
function Set-HardenedSddlOnPath {
    param([string]`$TargetPath, [string]`$Sddl, [switch]`$IsDirectory)
    `$script:AppliedHardening.Add([pscustomobject]@{ path = `$TargetPath; sddl = `$Sddl; is_dir = [bool]`$IsDirectory })
}
$($fnCode -join "`r`n`r`n")

`$base = '$s40Root'

# CASE 1: Untrusted ownership (real NTFS dir owned by current non-admin user -> ZERO mocks on Get-PathAclAudit!)
`$idNow = [Security.Principal.WindowsIdentity]::GetCurrent()
`$prNow = New-Object Security.Principal.WindowsPrincipal(`$idNow)
if (-not `$prNow.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    `$untrustedDir = Join-Path `$base 'case1_untrusted_owner'
    New-Item -ItemType Directory -Path `$untrustedDir -Force | Out-Null
    `$threwUntrusted = `$false
    try {
        Ensure-HardenedRecoveryDirectory -DirPath `$untrustedDir -Label 'recovery-root'
    } catch {
        if (`$_.Exception.Message -match 'untrusted owner.*refusing to adopt non-admin pre-created directory') {
            `$threwUntrusted = `$true
        } else { throw }
    }
    if (-not `$threwUntrusted -or `$script:AppliedHardening.Count -ne 0) {
        throw 'CASE 1 FAILED: Untrusted non-admin owned directory was not rejected fail-closed!'
    }
}

# CASE 2: Nested reparse point inside existing RecoveryRoot AND inside Recovery store (real NTFS junctions, ZERO mocks!)
`$jTarget = Join-Path `$base 'case2_target'
`$jRecRoot = Join-Path `$base 'case2_recroot'
`$jRecSub  = Join-Path `$jRecRoot 'Recovery'
`$jSubDir  = Join-Path `$jRecRoot 'HostCanary_VisualAnimation'
New-Item -ItemType Directory -Path `$jTarget, `$jRecSub, `$jSubDir -Force | Out-Null
`$jLink1 = Join-Path `$jSubDir 'nested_evil_junc'
`$jLink2 = Join-Path `$jRecSub 'nested_store_junc'
`$null = New-Item -ItemType Junction -Path `$jLink1 -Target `$jTarget
`$null = New-Item -ItemType Junction -Path `$jLink2 -Target `$jTarget
try {
    foreach (`$pair in @(@{ p = `$jRecRoot; l = 'recovery-root'; r = `$false }, @{ p = `$jRecSub; l = 'recovery-store'; r = `$true })) {
        `$threwNested = `$false
        try {
            if (`$pair.r) {
                Ensure-HardenedRecoveryDirectory -DirPath `$pair.p -Label `$pair.l -RefuseIfPopulatedRecoveryStore
            } else {
                Ensure-HardenedRecoveryDirectory -DirPath `$pair.p -Label `$pair.l
            }
        } catch {
            if (`$_.Exception.Message -match 'Nested reparse point detected') { `$threwNested = `$true } else { throw }
        }
        if (-not `$threwNested) { throw "CASE 2 FAILED: Nested junction inside `$(`$pair.l) was not aborted!" }
    }
    if (`$script:AppliedHardening.Count -ne 0) { throw 'CASE 2 FAILED: ACL write occurred despite nested reparse point!' }
} finally {
    if (Test-Path -LiteralPath `$jLink1) { [IO.Directory]::Delete(`$jLink1, `$false) }
    if (Test-Path -LiteralPath `$jLink2) { [IO.Directory]::Delete(`$jLink2, `$false) }
}

# CASE 3 & 4: Pre-existing privileged-owner directories (simulate Get-PathAclAudit returning owner_is_privileged=true, compliant=false)
function Get-PathAclAudit {
    param([string]`$TargetPath, [switch]`$RequireAdminOnlyNoUsers)
    return [ordered]@{
        path = `$TargetPath; exists = `$true; owner_sid = 'S-1-5-32-544'; owner_is_privileged = `$true;
        dacl_protected = `$false; non_admin_write_present = `$true; non_admin_read_present = `$true;
        has_reparse_point = `$false; compliant = `$false; reasons = @('DACL is not protected from inheritance (SE_DACL_PROTECTED=0)')
    }
}

# CASE 3: Insecure recovery data -> MUST refuse to mask tampered ACL on EVERY recovery store artifact & preserve data untouched
foreach (`$artifact in @('recovery-journal.v2', 'recovery-key.v1.dpapi', 'recovery-head.v2.seal', 'recovery-store.v2.meta')) {
    `$popDir = Join-Path `$base ("case3_populated_" + (`$artifact -replace '[^a-z0-9]','_'))
    New-Item -ItemType Directory -Path `$popDir -Force | Out-Null
    `$artFile = Join-Path `$popDir `$artifact
    [IO.File]::WriteAllText(`$artFile, "auth-data-`$artifact")
    `$threwPop = `$false
    try {
        Ensure-HardenedRecoveryDirectory -DirPath `$popDir -Label 'recovery-store' -RefuseIfPopulatedRecoveryStore
    } catch {
        if (`$_.Exception.Message -match 'contains authenticated recovery records under non-compliant ACL.*refusing to mask tampered ACL') {
            `$threwPop = `$true
        } else { throw }
    }
    if (-not `$threwPop) { throw "CASE 3 FAILED: Populated store with `$artifact was not rejected fail-closed!" }
    if ((Get-Content -LiteralPath `$artFile -Raw) -ne "auth-data-`$artifact") { throw "CASE 3 FAILED: `$artifact was modified!" }
}
if (`$script:AppliedHardening.Count -ne 0) { throw 'CASE 3 FAILED: Tampered populated Recovery store was masked!' }

# CASE 4: Existing privileged-owner RecoveryRoot (with HostCanary data) + empty Recovery -> MUST harden in place with RECOVERY_HARDENED_SDDL & preserve HostCanary
`$exRoot = Join-Path `$base 'case4_existing_recroot'
`$exCanary = Join-Path `$exRoot 'HostCanary_VisualAnimation'
`$exSub = Join-Path `$exRoot 'Recovery'
New-Item -ItemType Directory -Path `$exCanary, `$exSub -Force | Out-Null
`$exJournal = Join-Path `$exCanary 'recovery-journal.v2'
[IO.File]::WriteAllText(`$exJournal, 'keep-my-canary-intact')
Ensure-HardenedRecoveryDirectory -DirPath `$exRoot -Label 'recovery-root'
Ensure-HardenedRecoveryDirectory -DirPath `$exSub -Label 'recovery-store' -RefuseIfPopulatedRecoveryStore
if (`$script:AppliedHardening.Count -ne 2 -or
    `$script:AppliedHardening[0].path -ne `$exRoot -or `$script:AppliedHardening[0].sddl -ne `$script:RECOVERY_HARDENED_SDDL -or (-not `$script:AppliedHardening[0].is_dir) -or
    `$script:AppliedHardening[1].path -ne `$exSub  -or `$script:AppliedHardening[1].sddl -ne `$script:RECOVERY_HARDENED_SDDL -or (-not `$script:AppliedHardening[1].is_dir)) {
    throw 'CASE 4 FAILED: Pre-existing privileged RecoveryRoot/empty Recovery did not invoke exact RECOVERY_HARDENED_SDDL hardening!'
}
if ((Get-Content -LiteralPath `$exJournal -Raw) -ne 'keep-my-canary-intact') {
    throw 'CASE 4 FAILED: Pre-existing HostCanary journal was modified!'
}
Write-Output 'S40_BEHAVIORAL_ALL_4_CASES_PASS'
"@
        [IO.File]::WriteAllText($harnessPath, $harnessBody, [Text.UTF8Encoding]::new($false))
        $hRes = Invoke-ChildPs @('-File', $harnessPath)
        if ($hRes.ExitCode -ne 0 -or $hRes.Output -notmatch 'S40_BEHAVIORAL_ALL_4_CASES_PASS') {
            throw "S40 behavioral regression harness failed ($($hRes.ExitCode)): $($hRes.Output)"
        }

        # Also verify live elevated HardenAndVerify if running as Administrator
        $idNow = [Security.Principal.WindowsIdentity]::GetCurrent()
        $prNow = New-Object Security.Principal.WindowsPrincipal($idNow)
        if ($prNow.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            $elInst = Join-Path $tmpRoot 's40_elev_inst'
            $elRoot = Join-Path $tmpRoot 's40_elev_recroot'
            $elCan  = Join-Path $elRoot 'HostCanary_VisualAnimation'
            New-Item -ItemType Directory -Path $elInst, $elCan -Force | Out-Null
            foreach ($b in @('pc-detective-x.exe', 'pcdx-optimizer.exe', 'pcdx-optimizer-worker.exe', 'pcdx-emergency-recovery.exe')) {
                [IO.File]::WriteAllText((Join-Path $elInst $b), "s40-$b")
            }
            $elJ = Join-Path $elCan 'recovery-journal.v2'
            [IO.File]::WriteAllText($elJ, 'elevated-preserved-canary')
            $eRes = Invoke-ChildPs @('-File', $HardenPs1, '-Mode', 'HardenAndVerify', '-InstallDir', $elInst, '-RecoveryRoot', $elRoot, '-AllowNonProgramFilesForTest', '-SkipGamingGateForTest')
            if ($eRes.ExitCode -ne 0 -or (Get-Content -LiteralPath $elJ -Raw) -ne 'elevated-preserved-canary') {
                throw "Elevated live HardenAndVerify failed: $($eRes.Output)"
            }
        }
    }

    Invoke-Scenario 'S41' 'PCDetectiveX_V7.iss defines default-checked, user-uncheckable, non-fatal S-1-5-32-559 FPS permission task with ZERO permanent service or driver' {
        $txt = Get-Content -LiteralPath $IssV7 -Raw
        $mustHave = @(
            'english\.PerfLogUsersTask=Enable automatic game FPS recording permission \(adds your user account to Windows Performance Log Users',
            'arabic\.PerfLogUsersTask=',
            '(?m)^\s*Name:\s*"perflogusers";\s*Description:\s*"\{cm:PerfLogUsersTask\}";\s*GroupDescription:\s*"\{cm:PermissionsGroup\}"\s*$',
            'procedure GrantOptionalPerfLogUsersPermission',
            'WizardIsTaskSelected\(''perflogusers''\)',
            '-Mode GrantPerfLogUsers',
            'GrantOptionalPerfLogUsersPermission\(AppDir,\s*HelperScript,\s*PsExe\)'
        )
        foreach ($pat in $mustHave) {
            if ($txt -notmatch $pat) {
                throw "Missing required default-checked perflogusers pattern in PCDetectiveX_V7.iss: $pat"
            }
        }
        $taskLineMatch = [regex]::Match($txt, '(?m)^\s*Name:\s*"perflogusers".*$')
        if (-not $taskLineMatch.Success) {
            throw 'Could not locate perflogusers task line in PCDetectiveX_V7.iss'
        }
        if ($taskLineMatch.Value -match '(?i)\bunchecked\b') {
            throw "perflogusers task must be checked by default (no Flags: unchecked): $($taskLineMatch.Value)"
        }
        if ($taskLineMatch.Value -match '(?i)\bfixed\b') {
            throw "perflogusers task must remain user-uncheckable (no Flags: fixed): $($taskLineMatch.Value)"
        }
        if ($txt -match '(?i)(sc\.exe\s+create|New-Service|CreateServiceW|PcdxThermalBroker)') {
            throw 'V7 installer must NEVER create any permanent Windows service or kernel driver'
        }
        # Confirm GrantOptionalPerfLogUsersPermission never marks PostInstallFailed := True (must be non-fatal)
        $m = [regex]::Match($txt, '(?s)procedure GrantOptionalPerfLogUsersPermission.*?procedure CurStepChanged')
        if (-not $m.Success) { throw 'Could not extract GrantOptionalPerfLogUsersPermission body' }
        if ($m.Value -match 'PostInstallFailed\s*:=\s*True' -or $m.Value -match 'PostInstallVerified\s*:=\s*False') {
            throw 'GrantOptionalPerfLogUsersPermission must remain strictly non-fatal'
        }
    }

    Invoke-Scenario 'S42' 'v7_harden_install_acl.ps1 -Mode GrantPerfLogUsers resolves localized S-1-5-32-559 group, validates interactive SIDs, and creates zero services' {
        $hardenTxt = Get-Content -LiteralPath $HardenPs1 -Raw
        if ($hardenTxt -notmatch 'S-1-5-32-559' -or $hardenTxt -notmatch 'NetLocalGroupAddMembers' -or $hardenTxt -notmatch 'GetShellWindow') {
            throw 'GrantPerfLogUsers must resolve localized group via S-1-5-32-559, shell user SID, and NetLocalGroupAddMembers'
        }
        if ($hardenTxt -match '(?i)Add-LocalGroupMember\s+-Group\s+[''"]Performance Log Users[''"]') {
            throw 'Must NEVER hardcode English group name Performance Log Users'
        }
        $goodSid = 'S-1-5-21-111111111-222222222-333333333-1001'
        $rOk = Invoke-ChildPs @('-File', $HardenPs1, '-Mode', 'GrantPerfLogUsers', '-TargetUserSid', $goodSid, '-DryRunForTest')
        if ($rOk.ExitCode -ne 0) {
            throw "GrantPerfLogUsers -DryRunForTest failed ($($rOk.ExitCode)): $($rOk.Output)"
        }
        $jOk = $rOk.Output | ConvertFrom-Json
        if ($jOk.group_sid -ne 'S-1-5-32-559' -or [string]::IsNullOrWhiteSpace($jOk.group_name) -or $jOk.target_user_sid -ne $goodSid -or (-not $jOk.granted) -or $jOk.permanent_services_created -ne 0 -or $jOk.kernel_drivers_installed -ne 0) {
            throw "Unexpected GrantPerfLogUsers output: $($rOk.Output)"
        }
        foreach ($badSid in @('S-1-5-18', 'S-1-5-19', 'S-1-5-20', 'S-1-5-21-111-222-333-501', 'not-a-sid')) {
            $rBad = Invoke-ChildPs @('-File', $HardenPs1, '-Mode', 'GrantPerfLogUsers', '-TargetUserSid', $badSid, '-DryRunForTest')
            if ($rBad.ExitCode -eq 0) {
                throw "GrantPerfLogUsers accepted invalid/non-interactive SID: $badSid"
            }
        }
        $idNow = [Security.Principal.WindowsIdentity]::GetCurrent()
        $prNow = New-Object Security.Principal.WindowsPrincipal($idNow)
        if (-not $prNow.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            $rNoAdmin = Invoke-ChildPs @('-File', $HardenPs1, '-Mode', 'GrantPerfLogUsers', '-TargetUserSid', $goodSid)
            if ($rNoAdmin.ExitCode -eq 0) {
                throw 'Non-elevated GrantPerfLogUsers (without -DryRunForTest) must fail closed'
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
