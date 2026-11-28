<#
.SYNOPSIS
    PC DETECTIVE X V7 — Disposable Windows 10/11 VM Installer Acceptance Harness (INST-01..INST-14).

.DESCRIPTION
    Structured verification harness covering all 14 release-readiness installer acceptance checks
    (`INST-01` through `INST-14` in `docs/V7_RELEASE_READINESS_AND_TEST_MATRIX.md`).

    SAFETY & HOST-PROTECTION INVARIANTS (NON-NEGOTIABLE):
      - Default mode (`PlanOnly`) is 100% READ-ONLY and gaming-safe: ZERO writes, ZERO installs,
        ZERO UAC prompts, ZERO Inno Setup calls, ZERO VM mutations.
      - Every live verification / execution mode is TRIPLE-LOCKED and aborts immediately unless:
          1. `-ConfirmDisposableVm` is explicitly passed, AND
          2. `$env:PCDX_DISPOSABLE_VM_APPROVED -eq 'YES_DISPOSABLE_VM_ONLY'`, AND
          3. SMBIOS/BIOS hardware detection confirms a virtual machine (refuses physical bare-metal hosts), AND
          4. `scripts/game_safety.ps1` confirms zero active games or anti-cheat processes/drivers.
      - NEVER disables Windows Defender, VBS, HVCI, Secure Boot, SmartScreen, or restore-point cooldowns.
      - NEVER deletes `C:\ProgramData\PCDetectiveX\Recovery` or `%LOCALAPPDATA%\PCDetectiveX`.
#>
[CmdletBinding()]
param(
    [ValidateSet(
        'PlanOnly',
        'CaptureDataSnapshot',
        'RunSilentInstallAndVerify',
        'VerifyCleanInstall',
        'VerifyUpgradePreservation',
        'VerifyUninstallPreservation'
    )]
    [string]$Mode = 'PlanOnly',

    [switch]$ConfirmDisposableVm,

    [string]$InstallerPath = '',

    [string]$InstallDir = 'C:\Program Files\PC Detective X',

    [string]$RecoveryRoot = 'C:\ProgramData\PCDetectiveX',

    [string]$UserDataDir = '',

    [string]$BaselineSnapshotPath = '',

    [string]$ReportPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir
$GameSafetyScript = Join-Path $ScriptDir 'game_safety.ps1'
$HardenScript = Join-Path $ScriptDir 'v7_harden_install_acl.ps1'

if (-not (Test-Path -LiteralPath $GameSafetyScript -PathType Leaf)) {
    throw "Missing required gaming safety helper: $GameSafetyScript"
}
if (-not (Test-Path -LiteralPath $HardenScript -PathType Leaf)) {
    throw "Missing required ACL hardening helper: $HardenScript"
}
. $GameSafetyScript

if ([string]::IsNullOrWhiteSpace($UserDataDir)) {
    $UserDataDir = Join-Path $env:LOCALAPPDATA 'PCDetectiveX'
}

function Test-IsDisposableVmEnvironment {
    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $bios = Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop
        $combined = "$($cs.Manufacturer) $($cs.Model) $($bios.Manufacturer) $($bios.SerialNumber)"
        $isVm = $combined -match '(?i)Microsoft Corporation.*Virtual Machine|Hyper-V|VMware|VirtualBox|innotek|QEMU|KVM|Bochs|Parallels|Xen'
        return [ordered]@{
            detected_vm  = [bool]$isVm
            manufacturer = [string]$cs.Manufacturer
            model        = [string]$cs.Model
            bios         = [string]$bios.Manufacturer
        }
    } catch {
        return [ordered]@{
            detected_vm  = $false
            manufacturer = 'Unknown'
            model        = 'Unknown'
            bios         = 'Unknown'
            error        = $_.Exception.Message
        }
    }
}

function Assert-TripleDisposableVmGuard {
    param([string]$RequestedMode)

    if (-not $ConfirmDisposableVm) {
        throw "BLOCKED: Live installer mode '$RequestedMode' requires -ConfirmDisposableVm. Physical host execution is forbidden."
    }
    if ($env:PCDX_DISPOSABLE_VM_APPROVED -ne 'YES_DISPOSABLE_VM_ONLY') {
        throw "BLOCKED: Live installer mode '$RequestedMode' requires `$env:PCDX_DISPOSABLE_VM_APPROVED='YES_DISPOSABLE_VM_ONLY'."
    }
    $vm = Test-IsDisposableVmEnvironment
    if (-not $vm.detected_vm) {
        throw "BLOCKED: Physical bare-metal host detected ($($vm.manufacturer) / $($vm.model)). Installer acceptance tests MUST run ONLY inside an approved disposable Windows 10/11 VM."
    }
    $activeGames = @(Find-ActiveGamesOrAntiCheat)
    if ($activeGames.Count -gt 0) {
        throw "BLOCKED (GAMING SAFETY GATE): Active game/anti-cheat detected ($($activeGames -join ', '))."
    }
    . (Join-Path $PSScriptRoot 'v7_guest_identity.ps1')
    $null = Get-VerifiedAcceptanceGuest
    return $vm
}

function Find-LocalIsccPath {
    $candidates = @(
        'C:\PCDX\antigravity_dev_artifacts\scratch\inno_tool\is6\ISCC.exe',
        'C:\Program Files (x86)\Inno Setup 6\ISCC.exe',
        'C:\Program Files\Inno Setup 6\ISCC.exe',
        (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe')
    )
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath $c -PathType Leaf) {
            return $c
        }
    }
    $cmd = Get-Command iscc.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    return ''
}

function Get-InstallerScenarioMatrix {
    return @(
        [ordered]@{ id = 'INST-01'; title = 'Clean install on Win10 22H2 + Win11 (23H2/24H2/26300) into protected Program Files with hardened ACLs'; execution_kind = 'AutomatedVmCheck'; harness_mode = 'RunSilentInstallAndVerify / VerifyCleanInstall' },
        [ordered]@{ id = 'INST-02'; title = 'Standard-user post-install launch (runasoriginaluser, level=asInvoker, zero UAC at startup)'; execution_kind = 'InteractiveVmGuided'; harness_mode = 'Interactive desktop check + VerifyCleanInstall' },
        [ordered]@{ id = 'INST-03'; title = 'Zero kernel drivers & zero permanent background Windows services installed'; execution_kind = 'AutomatedVmCheck'; harness_mode = 'VerifyCleanInstall' },
        [ordered]@{ id = 'INST-04'; title = 'Privileged worker self-check passes from Program Files and rejects untrusted %TEMP% copy'; execution_kind = 'AutomatedVmCheck'; harness_mode = 'VerifyCleanInstall' },
        [ordered]@{ id = 'INST-05'; title = 'In-place V7 upgrade preserves %LOCALAPPDATA%\PCDetectiveX and C:\ProgramData\PCDetectiveX\Recovery byte-for-byte'; execution_kind = 'AutomatedVmCheck'; harness_mode = 'CaptureDataSnapshot -> Upgrade -> VerifyUpgradePreservation' },
        [ordered]@{ id = 'INST-06'; title = 'Repair install restores missing/corrupted binaries and re-applies SE_DACL_PROTECTED ACLs without touching journals'; execution_kind = 'AutomatedVmCheck'; harness_mode = 'CaptureDataSnapshot -> Repair -> VerifyUpgradePreservation' },
        [ordered]@{ id = 'INST-07'; title = 'Legacy v6.x coexistence notice when %LOCALAPPDATA%\Programs\PC DETECTIVE X exists while preserving user data'; execution_kind = 'InteractiveVmGuided'; harness_mode = 'Interactive wizard check in VM' },
        [ordered]@{ id = 'INST-08'; title = 'Gaming & anti-cheat safety gate blocks install/upgrade/uninstall on active process or kernel driver (OpenSCManagerW(0,0))'; execution_kind = 'InteractiveVmGuided'; harness_mode = 'Controlled dummy process/service gate test in VM' },
        [ordered]@{ id = 'INST-09'; title = 'Partial-install failure quarantines unverified worker and returns non-zero Setup exit code (GetCustomSetupExitCode)'; execution_kind = 'AutomatedVmCheck'; harness_mode = 'Fault-injection test + offline S18..S22' },
        [ordered]@{ id = 'INST-10'; title = 'Broken upgrade triggers RestoreUpgradeBackup byte-for-byte rollback to prior working V7 installation'; execution_kind = 'AutomatedVmCheck'; harness_mode = 'Fault-injection test + offline S19..S21' },
        [ordered]@{ id = 'INST-11'; title = 'Reparse point / NTFS junction or hardlink in install path is rejected fail-closed'; execution_kind = 'AutomatedVmCheck'; harness_mode = 'Offline S07/S13/S17 + VM junction probe' },
        [ordered]@{ id = 'INST-12'; title = 'Running pc-detective-x.exe is never forcibly terminated (CloseApplications=no, Retry/Cancel prompt)'; execution_kind = 'InteractiveVmGuided'; harness_mode = 'Interactive wizard check with app open' },
        [ordered]@{ id = 'INST-13'; title = 'UAC cancellation during Setup or Recovery causes zero system writes and clear bilingual message'; execution_kind = 'InteractiveVmGuided'; harness_mode = 'Interactive UAC cancel check in VM' },
        [ordered]@{ id = 'INST-14'; title = 'Uninstall with active recovery journal preserves Recovery store + standalone pcdx-emergency-recovery.exe + README'; execution_kind = 'AutomatedVmCheck'; harness_mode = 'CaptureDataSnapshot -> Uninstall -> VerifyUninstallPreservation' }
    )
}

function Get-DirectoryFileHashes {
    param([string]$RootPath)
    $map = [ordered]@{}
    if (-not (Test-Path -LiteralPath $RootPath -PathType Container)) {
        return $map
    }
    $files = @(Get-ChildItem -LiteralPath $RootPath -Recurse -File -Force -ErrorAction Stop | Sort-Object FullName)
    foreach ($f in $files) {
        $rel = $f.FullName.Substring($RootPath.TrimEnd('\').Length + 1).Replace('\', '/')
        $map[$rel] = [ordered]@{
            size_bytes = [int64]$f.Length
            sha256     = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToUpperInvariant()
        }
    }
    return $map
}

function Compare-HashSnapshot {
    param(
        $ExpectedMap,
        $ActualMap
    )
    $mismatches = New-Object System.Collections.Generic.List[string]
    if ($null -eq $ExpectedMap) { throw 'Baseline file map missing' }
    foreach ($prop in $ExpectedMap.PSObject.Properties) {
        $k = $prop.Name
        $expHash = [string]$prop.Value.sha256
        if (-not $ActualMap.Contains($k)) {
            $mismatches.Add("MISSING: $k")
        } elseif ($ActualMap[$k].sha256 -ne $expHash) {
            $mismatches.Add("CHANGED: $k (expected $expHash, got $($ActualMap[$k].sha256))")
        }
    }
    foreach ($k in $ActualMap.Keys) {
        if ($null -eq $ExpectedMap.PSObject.Properties[$k]) { $mismatches.Add("ADDED: $k") }
    }
    return $mismatches.ToArray()
}

function Invoke-CleanInstallChecks {
    $checks = New-Object System.Collections.Generic.List[object]

    # 1. Verify Program Files ACLs & binaries via v7_harden_install_acl.ps1
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $aclRaw = (& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $HardenScript -Mode VerifyOnly -InstallDir $InstallDir -RecoveryRoot $RecoveryRoot 2>&1) | Out-String
    $aclExit = $LASTEXITCODE
    $ErrorActionPreference = $prev
    $aclJson = try { $aclRaw | ConvertFrom-Json } catch { $null }
    $checks.Add([ordered]@{
        id        = 'INST-01'
        status    = if ($aclExit -eq 0 -and $null -ne $aclJson -and $aclJson.all_compliant) { 'PASS' } else { 'FAIL' }
        exit_code = $aclExit
        detail    = if ($null -ne $aclJson) { $aclJson } else { $aclRaw.Trim() }
    })

    if ($checks[0].status -ne 'PASS') { throw 'Refusing to execute installed tools after ACL verification failure' }
    if ([IO.Path]::GetFullPath($InstallDir) -ne (Join-Path $env:ProgramFiles 'PC Detective X')) {
        throw 'Installed worker checks require the canonical protected install directory'
    }

    # 2. Verify main app manifest is asInvoker (never requireAdministrator) and third-party PresentMon licenses exist
    $mainExe = Join-Path $InstallDir 'pc-detective-x.exe'
    $pmLicense = Join-Path $InstallDir 'tools\PresentMon\LICENSE.txt'
    $pmNotices = Join-Path $InstallDir 'tools\PresentMon\THIRD_PARTY_NOTICES.txt'
    $manifestOk = $false
    if (Test-Path -LiteralPath $mainExe -PathType Leaf) {
        $ascii = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($mainExe))
        $manifestOk = ($ascii -match 'level="asInvoker"') -and ($ascii -notmatch 'level="requireAdministrator"')
    }
    $checks.Add([ordered]@{
        id                        = 'INST-02-MANIFEST'
        status                    = if ($manifestOk -and (Test-Path -LiteralPath $pmLicense) -and (Test-Path -LiteralPath $pmNotices)) { 'PASS' } else { 'FAIL' }
        main_exe_as_invoker       = $manifestOk
        presentmon_license_exists = [bool](Test-Path -LiteralPath $pmLicense)
        presentmon_notices_exists = [bool](Test-Path -LiteralPath $pmNotices)
    })

    # 3. Verify zero kernel drivers and zero permanent background services registered for PC Detective X
    $pcdxServices = @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop | Where-Object {
        $_.Name -match '(?i)pcdx|pc\s*detective' -or $_.PathName -match '(?i)PC Detective X|pcdx-'
    })
    $pcdxDrivers = @(Get-CimInstance -ClassName Win32_SystemDriver -ErrorAction Stop | Where-Object {
        $_.Name -match '(?i)pcdx|pc\s*detective' -or $_.PathName -match '(?i)PC Detective X|pcdx-'
    })
    $checks.Add([ordered]@{
        id                = 'INST-03'
        status            = if ($pcdxServices.Count -eq 0 -and $pcdxDrivers.Count -eq 0) { 'PASS' } else { 'FAIL' }
        matching_services = @($pcdxServices | ForEach-Object { $_.Name })
        matching_drivers  = @($pcdxDrivers | ForEach-Object { $_.Name })
    })

    # 4. Privileged worker self-check from Program Files + negative untrusted %TEMP% rejection
    $workerExe = Join-Path $InstallDir 'pcdx-optimizer-worker.exe'
    $workerPass = $false
    $selfObj = $null
    if (Test-Path -LiteralPath $workerExe -PathType Leaf) {
        $selfRaw = (& $workerExe self-check 2>&1) | Out-String
        if ($LASTEXITCODE -eq 0) {
            $selfObj = $selfRaw | ConvertFrom-Json
            $workerPass = [bool](
                $selfObj.under_protected_install_root -and
                $selfObj.inspection.owner_is_privileged -and
                (-not $selfObj.inspection.non_admin_write_acl_present) -and
                $selfObj.inspection.dacl_protected_from_inheritance -and
                $selfObj.inspection.parent_owner_is_privileged -and
                (-not $selfObj.inspection.parent_non_admin_write_acl_present) -and
                $selfObj.inspection.parent_dacl_protected -and
                (-not $selfObj.inspection.has_reparse_point_in_path) -and
                (-not $selfObj.has_hardlink)
            )
        }
        # A standard-user negative-path probe requires separate evidence.
        # Never copy and execute a binary in writable TEMP from an elevated verifier.
    }
    $checks.Add([ordered]@{
        id                           = 'INST-04'
        status                       = if ($workerPass) { 'PASS' } else { 'FAIL' }
        worker_self_check_pass       = $workerPass
        untrusted_temp_copy_check    = 'NOT RUN'
        self_check                   = $selfObj
    })

    return $checks.ToArray()
}

function Get-ReadOnlyPathState {
    param(
        [Parameter(Mandatory)][string]$TargetPath,
        [ValidateSet('Any', 'Container', 'Leaf')]
        [string]$ExpectedKind = 'Any'
    )
    if ([string]::IsNullOrWhiteSpace($TargetPath)) {
        return [ordered]@{ state = 'unknown'; exists = $null; error = 'Empty path' }
    }
    try {
        $testArgs = @{ LiteralPath = $TargetPath; ErrorAction = 'Stop' }
        if ($ExpectedKind -ne 'Any') {
            $testArgs['PathType'] = $ExpectedKind
        }
        $present = [bool](Test-Path @testArgs)
        if (-not $present) {
            $parent = Split-Path -Parent $TargetPath
            if (-not [string]::IsNullOrWhiteSpace($parent) -and $parent -ne $TargetPath) {
                try {
                    if (Test-Path -LiteralPath $parent -PathType Container -ErrorAction Stop) {
                        $null = [IO.Directory]::EnumerateFileSystemEntries($parent) | Select-Object -First 1
                    }
                } catch {
                    if ($_.Exception -is [System.UnauthorizedAccessException] -or $_.CategoryInfo.Category -eq 'PermissionDenied' -or $_.FullyQualifiedErrorId -match 'UnauthorizedAccess') {
                        return [ordered]@{ state = 'access_denied'; exists = $null; error = $_.Exception.Message }
                    }
                }
            }
            return [ordered]@{ state = 'missing'; exists = $false; error = $null }
        }
        if ($ExpectedKind -eq 'Container' -or (($ExpectedKind -eq 'Any') -and (Test-Path -LiteralPath $TargetPath -PathType Container -ErrorAction Stop))) {
            $null = [IO.Directory]::EnumerateFileSystemEntries($TargetPath) | Select-Object -First 1
        } else {
            $fs = [IO.File]::Open($TargetPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
            $fs.Dispose()
        }
        return [ordered]@{ state = 'accessible'; exists = $true; error = $null }
    } catch {
        $isAccessDenied = ($_.Exception -is [System.UnauthorizedAccessException]) -or
            ($null -ne $_.Exception.InnerException -and $_.Exception.InnerException -is [System.UnauthorizedAccessException]) -or
            ($_.CategoryInfo.Category -eq 'PermissionDenied') -or
            ($_.FullyQualifiedErrorId -match 'UnauthorizedAccess') -or
            ($_.Exception.Message -match '(?i)Access.*denied|UnauthorizedAccess')
        if ($isAccessDenied) {
            return [ordered]@{ state = 'access_denied'; exists = $null; error = $_.Exception.Message }
        }
        return [ordered]@{ state = 'unknown'; exists = $null; error = $_.Exception.Message }
    }
}

$os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
$vmInfo = Test-IsDisposableVmEnvironment
$games = @(Find-ActiveGamesOrAntiCheat)
$isccDetected = Find-LocalIsccPath
$installProbe = Get-ReadOnlyPathState -TargetPath $InstallDir -ExpectedKind Container
$recoveryRootProbe = Get-ReadOnlyPathState -TargetPath $RecoveryRoot -ExpectedKind Container
$userDataProbe = Get-ReadOnlyPathState -TargetPath $UserDataDir -ExpectedKind Container
$installerProbe = if ($InstallerPath) { Get-ReadOnlyPathState -TargetPath $InstallerPath -ExpectedKind Leaf } else { [ordered]@{ state = 'missing'; exists = $false; error = $null } }

$report = [ordered]@{
    schema_version        = 1
    mode                  = $Mode
    timestamp_utc         = [DateTime]::UtcNow.ToString('o')
    zero_writes_performed = $true
    preflight             = [ordered]@{
        os_caption            = if ($os) { [string]$os.Caption } else { 'Unknown' }
        os_build              = if ($os) { [string]$os.BuildNumber } else { 'Unknown' }
        is_elevated           = [bool](Test-IsElevated)
        vm_detection          = $vmInfo
        gaming_gate_clear     = ($games.Count -eq 0)
        active_game_blockers  = $games
        iscc_found            = (-not [string]::IsNullOrWhiteSpace($isccDetected))
        iscc_path             = $isccDetected
        install_dir_state     = $installProbe.state
        install_dir_exists    = $installProbe.exists
        recovery_root_state   = $recoveryRootProbe.state
        recovery_root_exists  = $recoveryRootProbe.exists
        user_data_dir_state   = $userDataProbe.state
        user_data_dir_exists  = $userDataProbe.exists
        installer_path_state  = $installerProbe.state
        installer_path_exists = $installerProbe.exists
    }
    scenarios             = Get-InstallerScenarioMatrix
    results               = @()
}

switch ($Mode) {
    'PlanOnly' {
        if ($ReportPath) {
            throw 'ReportPath writing is forbidden in PlanOnly mode to guarantee zero disk writes.'
        }
        $report.note = 'Strictly read-only INST-01..INST-14 plan & preflight completed. Zero disk or Windows writes performed.'
    }
    'CaptureDataSnapshot' {
        $null = Assert-TripleDisposableVmGuard -RequestedMode $Mode
        $snap = [ordered]@{
            captured_at_utc = [DateTime]::UtcNow.ToString('o')
            recovery_dir    = (Join-Path $RecoveryRoot 'Recovery')
            user_data_dir   = $UserDataDir
            recovery_files  = Get-DirectoryFileHashes -RootPath (Join-Path $RecoveryRoot 'Recovery')
            user_data_files = Get-DirectoryFileHashes -RootPath $UserDataDir
        }
        $report.snapshot = $snap
        if ($ReportPath) {
            $report.zero_writes_performed = $false
        }
    }
    'RunSilentInstallAndVerify' {
        $null = Assert-TripleDisposableVmGuard -RequestedMode $Mode
        if (-not (Test-IsElevated)) {
            throw 'RunSilentInstallAndVerify requires an elevated Administrator session inside the disposable VM.'
        }
        if ([string]::IsNullOrWhiteSpace($InstallerPath) -or (-not (Test-Path -LiteralPath $InstallerPath -PathType Leaf))) {
            throw "InstallerPath is required and must point to compiled PCDetectiveX-<ver>-Setup.exe: '$InstallerPath'"
        }
        $report.zero_writes_performed = $false
        $proc = Start-Process -FilePath $InstallerPath -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART') -Wait -PassThru
        $report.installer_exit_code = $proc.ExitCode
        if ($proc.ExitCode -ne 0) {
            $report.results = @([ordered]@{
                id        = 'INST-01-SILENT'
                status    = 'FAIL'
                exit_code = $proc.ExitCode
            })
        } else {
            $report.results = @(Invoke-CleanInstallChecks)
        }
    }
    'VerifyCleanInstall' {
        $null = Assert-TripleDisposableVmGuard -RequestedMode $Mode
        $report.results = @(Invoke-CleanInstallChecks)
    }
    'VerifyUpgradePreservation' {
        $null = Assert-TripleDisposableVmGuard -RequestedMode $Mode
        if (!$BaselineSnapshotPath -or !(Test-Path -LiteralPath $BaselineSnapshotPath -PathType Leaf)) {
            throw 'Upgrade preservation requires the pre-upgrade snapshot'
        }
        $res = New-Object System.Collections.Generic.List[object]
        foreach ($c in (Invoke-CleanInstallChecks)) { $res.Add($c) }

        $backupResidual = Test-Path -LiteralPath (Join-Path (Split-Path -Parent $RecoveryRoot) 'PCDetectiveX_UpgradeBackup')
        $recMismatches = @()
        $userMismatches = @()
        if ($BaselineSnapshotPath -and (Test-Path -LiteralPath $BaselineSnapshotPath -PathType Leaf)) {
            $baseObj = (Get-Content -LiteralPath $BaselineSnapshotPath -Raw) | ConvertFrom-Json
            $baseSnap = if ($baseObj.PSObject.Properties['snapshot']) { $baseObj.snapshot } else { $baseObj }
            $recMismatches = @(Compare-HashSnapshot -ExpectedMap $baseSnap.recovery_files -ActualMap (Get-DirectoryFileHashes -RootPath (Join-Path $RecoveryRoot 'Recovery')))
            $userMismatches = @(Compare-HashSnapshot -ExpectedMap $baseSnap.user_data_files -ActualMap (Get-DirectoryFileHashes -RootPath $UserDataDir))
        }
        $res.Add([ordered]@{
            id                       = 'INST-05-06-PRESERVATION'
            status                   = if ((-not $backupResidual) -and $recMismatches.Count -eq 0 -and $userMismatches.Count -eq 0) { 'PASS' } else { 'FAIL' }
            upgrade_backup_cleaned   = (-not $backupResidual)
            recovery_file_mismatches = $recMismatches
            user_data_mismatches     = $userMismatches
        })
        $report.results = $res.ToArray()
    }
    'VerifyUninstallPreservation' {
        $null = Assert-TripleDisposableVmGuard -RequestedMode $Mode
        $remainingExes = if (Test-Path -LiteralPath $InstallDir -PathType Container) {
            @(Get-ChildItem -LiteralPath $InstallDir -Filter '*.exe' -File -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
        } else { @() }
        $recDir = Join-Path $RecoveryRoot 'Recovery'
        if (!$BaselineSnapshotPath -or !(Test-Path -LiteralPath $BaselineSnapshotPath -PathType Leaf)) {
            throw 'Uninstall preservation requires the pre-uninstall snapshot'
        }
        $emergExe = Join-Path $RecoveryRoot 'EmergencyRecovery\pcdx-emergency-recovery.exe'
        $emergReadme = Join-Path $RecoveryRoot 'EmergencyRecovery\README_EMERGENCY_RECOVERY.txt'
        $recMismatches = @()
        $userMismatches = @()
        if ($BaselineSnapshotPath -and (Test-Path -LiteralPath $BaselineSnapshotPath -PathType Leaf)) {
            $baseObj = (Get-Content -LiteralPath $BaselineSnapshotPath -Raw) | ConvertFrom-Json
            $baseSnap = if ($baseObj.PSObject.Properties['snapshot']) { $baseObj.snapshot } else { $baseObj }
            $recMismatches = @(Compare-HashSnapshot -ExpectedMap $baseSnap.recovery_files -ActualMap (Get-DirectoryFileHashes -RootPath $recDir))
            $userMismatches = @(Compare-HashSnapshot -ExpectedMap $baseSnap.user_data_files -ActualMap (Get-DirectoryFileHashes -RootPath $UserDataDir))
        }
        $emergCliExit = $null
        if (Test-Path -LiteralPath $emergExe -PathType Leaf) {
            $prev = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            $null = (& $emergExe inspect-v2 $recDir 2>&1) | Out-String
            $emergCliExit = $LASTEXITCODE
            $ErrorActionPreference = $prev
        }
        $canaryDir = Join-Path $RecoveryRoot 'HostCanary_VisualAnimation'
        $hasRecFiles = ((Get-DirectoryFileHashes -RootPath $recDir).Count -gt 0) -or ((Get-DirectoryFileHashes -RootPath $canaryDir).Count -gt 0)
        $emergExePresent = [bool](Test-Path -LiteralPath $emergExe -PathType Leaf)
        $emergReadmePresent = [bool](Test-Path -LiteralPath $emergReadme -PathType Leaf)
        $emergReady = if ($hasRecFiles) {
            $emergExePresent -and $emergReadmePresent -and ($emergCliExit -eq 0)
        } else {
            (-not $emergExePresent)
        }
        $report.results = @([ordered]@{
            id                       = 'INST-14'
            status                   = if ($remainingExes.Count -eq 0 -and $recMismatches.Count -eq 0 -and $userMismatches.Count -eq 0 -and $emergReady) { 'PASS' } else { 'FAIL' }
            remaining_install_exes   = $remainingExes
            recovery_files_present   = $hasRecFiles
            emergency_cli_preserved  = $emergExePresent
            emergency_readme_present = $emergReadmePresent
            emergency_inspect_exit   = $emergCliExit
            recovery_file_mismatches = $recMismatches
            user_data_mismatches     = $userMismatches
        })
    }
}

if ($Mode -ne 'PlanOnly') { $report.zero_writes_performed = $false }
$json = $report | ConvertTo-Json -Depth 8
if ($ReportPath) {
    $report.zero_writes_performed = $false
    [IO.File]::WriteAllText($ReportPath, ($json + "`r`n"), [Text.UTF8Encoding]::new($false))
}
Write-Output $json
if (@($report.results | Where-Object { $_.status -ne 'PASS' }).Count) { exit 1 }
