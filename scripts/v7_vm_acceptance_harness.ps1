<#
.SYNOPSIS
    PC DETECTIVE X V7.0 (Phase 5A) — Reproducible Disposable Windows 10 / Windows 11 VM Acceptance Harness.

.DESCRIPTION
    Prepares and executes structured acceptance checks (VM-01 through VM-14) ONLY inside an
    explicitly approved disposable Windows 10 (22H2) or Windows 11 (23H2/24H2/26300) virtual machine.

    HONEST EXECUTION CLASSIFICATION (PHASE 5A AUDIT):
    - AutomatedVmCheck        : Executed programmatically by this harness inside the approved VM.
    - InteractiveVmGuided     : Requires real interactive desktop / UAC / GUI / toggle step inside the VM.
    - HypervisorManualTrigger : Requires real hypervisor hard Power-Off, then -Mode PostPowerCutVerify.
    - RebootSafeModeGuided    : Requires rebooting the VM into Safe Mode (Minimal), then -Mode SafeModeVerify.

    HOST PROTECTION INVARIANTS (NON-NEGOTIABLE):
    - Default mode (`PlanAndPreflightOnly`) is 100% READ-ONLY and performs ZERO system mutations.
    - All live-write modes are triple-locked and abort immediately unless:
        1. `-ConfirmDisposableVm` is explicitly passed, AND
        2. `$env:PCDX_DISPOSABLE_VM_APPROVED -eq 'YES_DISPOSABLE_VM_ONLY'`, AND
        3. Hardware/BIOS VM detection confirms a virtual machine environment, AND
        4. `scripts/game_safety.ps1` confirms zero active games/anti-cheat processes or drivers.
    - NEVER modifies `SystemRestorePointCreationFrequency` or bypasses Windows restore point limits.
    - NEVER disables Defender, VBS, HVCI, Secure Boot, or SmartScreen.
#>
[CmdletBinding()]
param(
    [ValidateSet('PlanAndPreflightOnly', 'PrepareVmAcl', 'RunLiveVmSuite', 'PostPowerCutVerify', 'SafeModeVerify', 'UninstallPreserveVerify')]
    [string]$Mode = 'PlanAndPreflightOnly',

    [switch]$ConfirmDisposableVm,

    [string]$InstallDir = 'C:\Program Files\PC Detective X',

    [string]$RecoveryDir = 'C:\ProgramData\PCDetectiveX\Recovery',

    [string]$ArtifactBinDir = '',

    [string]$ReportPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir
$GameSafetyScript = Join-Path $ScriptDir 'game_safety.ps1'

if (-not (Test-Path $GameSafetyScript)) {
    throw "Missing required gaming safety helper: $GameSafetyScript"
}
. $GameSafetyScript

function Test-IsDisposableVirtualMachine {
    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $bios = Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop
        $combined = "$($cs.Manufacturer) $($cs.Model) $($bios.Manufacturer) $($bios.SerialNumber)"
        $matched = $combined -match '(?i)Microsoft Corporation.*Virtual Machine|Hyper-V|VMware|VirtualBox|innotek|QEMU|KVM|Bochs|Parallels|Xen'
        return [ordered]@{
            detected_vm = [bool]$matched
            manufacturer = [string]$cs.Manufacturer
            model = [string]$cs.Model
            bios = [string]$bios.Manufacturer
        }
    } catch {
        return [ordered]@{
            detected_vm = $false
            manufacturer = 'Unknown'
            model = 'Unknown'
            bios = 'Unknown'
            error = $_.Exception.Message
        }
    }
}

function Assert-TripleDisposableVmLock {
    param([string]$RequestedMode)

    if (-not $ConfirmDisposableVm) {
        throw "BLOCKED: Live VM mode '$RequestedMode' requires -ConfirmDisposableVm switch. Host execution is forbidden."
    }
    if ($env:PCDX_DISPOSABLE_VM_APPROVED -ne 'YES_DISPOSABLE_VM_ONLY') {
        throw "BLOCKED: Live VM mode '$RequestedMode' requires environment variable PCDX_DISPOSABLE_VM_APPROVED=YES_DISPOSABLE_VM_ONLY."
    }
    $vmCheck = Test-IsDisposableVirtualMachine
    if (-not $vmCheck.detected_vm) {
        throw "BLOCKED: Physical bare-metal machine detected ($($vmCheck.manufacturer) / $($vmCheck.model)). Real-write acceptance tests MUST run ONLY inside an approved disposable Windows VM."
    }
    $activeGames = @(Find-ActiveGamesOrAntiCheat)
    if ($activeGames.Count -gt 0) {
        throw "BLOCKED: Gaming safety gate detected active game/anti-cheat: $($activeGames -join ', ')"
    }
    . (Join-Path $PSScriptRoot 'v7_guest_identity.ps1')
    $null = Get-VerifiedAcceptanceGuest
    return $vmCheck
}

function Get-VmScenarioMatrix {
    return @(
        [ordered]@{ id = 'VM-01'; title = 'Standard user & separate administrator accounts baseline'; scope = 'Win10 + Win11'; requires_vm_writes = $false; execution_kind = 'AutomatedVmCheck'; harness_mode = 'RunLiveVmSuite' },
        [ordered]@{ id = 'VM-02'; title = 'Protected worker install under Program Files with hardened SE_DACL_PROTECTED ACLs & manifest pin (+ untrusted %TEMP% rejection)'; scope = 'Win10 + Win11'; requires_vm_writes = $true; execution_kind = 'AutomatedVmCheck'; harness_mode = 'PrepareVmAcl + RunLiveVmSuite' },
        [ordered]@{ id = 'VM-03'; title = 'Explicit UAC authorization (Split-Token & Separate-Admin) + UAC cancel zero-write check'; scope = 'Win10 + Win11'; requires_vm_writes = $true; execution_kind = 'InteractiveVmGuided'; harness_mode = 'Runbook VM-03 (interactive UAC prompt)' },
        [ordered]@{ id = 'VM-04'; title = 'Real Windows System Restore creation & WMI root/default:SystemRestore unique marker verification'; scope = 'Win10 + Win11'; requires_vm_writes = $true; execution_kind = 'AutomatedVmCheck'; harness_mode = 'RunLiveVmSuite (elevated)' },
        [ordered]@{ id = 'VM-05'; title = 'Stale/reused restore point & 24-hour Windows frequency cooldown fail-closed check (no bypass)'; scope = 'Win10 + Win11'; requires_vm_writes = $true; execution_kind = 'AutomatedVmCheck'; harness_mode = 'RunLiveVmSuite (elevated)' },
        [ordered]@{ id = 'VM-06'; title = 'System Protection disabled / VSS disabled fail-closed check'; scope = 'Win10 + Win11'; requires_vm_writes = $true; execution_kind = 'InteractiveVmGuided'; harness_mode = 'Runbook VM-06 (toggle VSS / SR in VM)' },
        [ordered]@{ id = 'VM-07'; title = 'First real visual.animation apply via SystemParametersInfoW(SPI_SETANIMATION) & verify'; scope = 'Win10 + Win11'; requires_vm_writes = $true; execution_kind = 'InteractiveVmGuided'; harness_mode = 'Runbook VM-07 (post-VM-01..06 gate)' },
        [ordered]@{ id = 'VM-08'; title = 'Exact original-state restoration without creating a new restore point'; scope = 'Win10 + Win11'; requires_vm_writes = $true; execution_kind = 'InteractiveVmGuided'; harness_mode = 'Runbook VM-08' },
        [ordered]@{ id = 'VM-09'; title = 'External modification conflict detection refusing unsafe overwrite'; scope = 'Win10 + Win11'; requires_vm_writes = $true; execution_kind = 'InteractiveVmGuided'; harness_mode = 'Runbook VM-09' },
        [ordered]@{ id = 'VM-10'; title = 'Interrupted apply & interrupted rollback recovery + single-frame seal reconciliation'; scope = 'Win10 + Win11'; requires_vm_writes = $true; execution_kind = 'InteractiveVmGuided'; harness_mode = 'Runbook VM-10' },
        [ordered]@{ id = 'VM-11'; title = 'Standalone CLI emergency recovery without GUI and with System Restore unavailable'; scope = 'Win10 + Win11'; requires_vm_writes = $true; execution_kind = 'AutomatedVmCheck'; harness_mode = 'RunLiveVmSuite (inspect-v2 + verify-v2-dpapi)' },
        [ordered]@{ id = 'VM-12'; title = 'Hypervisor VM hard power-off at sync boundary & post-boot journal/seal recovery'; scope = 'Win10 + Win11'; requires_vm_writes = $true; execution_kind = 'HypervisorManualTrigger'; harness_mode = 'PostPowerCutVerify (after hypervisor hard Power-Off)' },
        [ordered]@{ id = 'VM-13'; title = 'Safe Mode (minimal) DPAPI & offline recovery feasibility verification'; scope = 'Win10 + Win11'; requires_vm_writes = $true; execution_kind = 'RebootSafeModeGuided'; harness_mode = 'SafeModeVerify (inside Safe Mode minimal)' },
        [ordered]@{ id = 'VM-14'; title = 'Clean uninstallation preserving protected recovery data & DPAPI key store'; scope = 'Win10 + Win11'; requires_vm_writes = $true; execution_kind = 'AutomatedVmCheck'; harness_mode = 'UninstallPreserveVerify' }
    )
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
            # Distinguish truly missing path from an inaccessible ancestor directory.
            $parent = Split-Path -Parent $TargetPath
            if (-not [string]::IsNullOrWhiteSpace($parent) -and $parent -ne $TargetPath) {
                try {
                    if (Test-Path -LiteralPath $parent -PathType Container -ErrorAction Stop) {
                        $null = [IO.Directory]::EnumerateFileSystemEntries($parent) | Select-Object -First 1
                    }
                } catch [System.UnauthorizedAccessException] {
                    return [ordered]@{ state = 'access_denied'; exists = $null; error = $_.Exception.Message }
                } catch {
                    if ($_.Exception -is [System.UnauthorizedAccessException] -or $_.CategoryInfo.Category -eq 'PermissionDenied' -or $_.FullyQualifiedErrorId -match 'UnauthorizedAccess') {
                        return [ordered]@{ state = 'access_denied'; exists = $null; error = $_.Exception.Message }
                    }
                }
            }
            return [ordered]@{ state = 'missing'; exists = $false; error = $null }
        }
        # Path exists in parent listing; verify actual read/traverse accessibility without modifying anything.
        if ($ExpectedKind -eq 'Container' -or (($ExpectedKind -eq 'Any') -and (Test-Path -LiteralPath $TargetPath -PathType Container -ErrorAction Stop))) {
            $null = [IO.Directory]::EnumerateFileSystemEntries($TargetPath) | Select-Object -First 1
        } else {
            $fs = [IO.File]::Open($TargetPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
            $fs.Dispose()
        }
        return [ordered]@{ state = 'accessible'; exists = $true; error = $null }
    } catch [System.UnauthorizedAccessException] {
        return [ordered]@{ state = 'access_denied'; exists = $null; error = $_.Exception.Message }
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

function Get-ReadOnlyRegistryState {
    param([Parameter(Mandatory)][string]$RegistryPath)
    try {
        if (-not (Test-Path -LiteralPath $RegistryPath -ErrorAction Stop)) {
            return [ordered]@{ state = 'missing'; properties = $null; error = $null }
        }
        $props = Get-ItemProperty -LiteralPath $RegistryPath -ErrorAction Stop
        return [ordered]@{ state = 'accessible'; properties = $props; error = $null }
    } catch {
        $isAccessDenied = ($_.Exception -is [System.UnauthorizedAccessException]) -or
            ($_.Exception -is [System.Security.SecurityException]) -or
            ($_.CategoryInfo.Category -eq 'PermissionDenied') -or
            ($_.FullyQualifiedErrorId -match 'UnauthorizedAccess|SecurityError') -or
            ($_.Exception.Message -match '(?i)Access.*denied|Requested registry access is not allowed')
        if ($isAccessDenied) {
            return [ordered]@{ state = 'access_denied'; properties = $null; error = $_.Exception.Message }
        }
        return [ordered]@{ state = 'unknown'; properties = $null; error = $_.Exception.Message }
    }
}

function Get-ReadOnlyPreflight {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
    $vm = Test-IsDisposableVirtualMachine
    $games = @(Find-ActiveGamesOrAntiCheat)
    $srProbe = Get-ReadOnlyRegistryState -RegistryPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore'
    $srReg = $srProbe.properties
    $vssStateProbe = 'unknown'
    $vss = $null
    try {
        $vss = Get-CimInstance Win32_Service -Filter "Name='VSS'" -ErrorAction Stop
        $vssStateProbe = if ($null -ne $vss) { 'accessible' } else { 'missing' }
    } catch {
        $vssStateProbe = if ($_.Exception.Message -match '(?i)Access.*denied|Unauthorized') { 'access_denied' } else { 'unknown' }
    }
    $safeBoot = if ($env:SAFEBOOT_OPTION) { [string]$env:SAFEBOOT_OPTION } else { 'Normal' }
    $disableSrProp = if ($srReg) { $srReg.PSObject.Properties['DisableSR'] } else { $null }
    $rpsProp = if ($srReg) { $srReg.PSObject.Properties['RPSessionInterval'] } else { $null }
    $installProbe = Get-ReadOnlyPathState -TargetPath $InstallDir -ExpectedKind Container
    $recoveryProbe = Get-ReadOnlyPathState -TargetPath $RecoveryDir -ExpectedKind Container
    return [ordered]@{
        os_caption = if ($os) { [string]$os.Caption } else { 'Unknown' }
        os_build = if ($os) { [string]$os.BuildNumber } else { 'Unknown' }
        boot_mode = $safeBoot
        is_elevated = [bool](Test-IsElevated)
        vm_detection = $vm
        gaming_gate_clear = ($games.Count -eq 0)
        system_restore_registry_state = $srProbe.state
        system_restore_disable_sr = if ($srProbe.state -eq 'accessible') { if ($disableSrProp) { [int]$disableSrProp.Value } else { 0 } } else { $null }
        system_restore_rp_session_interval = if ($srProbe.state -eq 'accessible') { if ($rpsProp) { [int]$rpsProp.Value } else { 0 } } else { $null }
        vss_service_probe_state = $vssStateProbe
        vss_start_mode = if ($vss) { [string]$vss.StartMode } elseif ($vssStateProbe -eq 'missing') { 'Missing' } else { $vssStateProbe }
        vss_state = if ($vss) { [string]$vss.State } elseif ($vssStateProbe -eq 'missing') { 'Missing' } else { $vssStateProbe }
        install_dir_state = $installProbe.state
        install_dir_exists = $installProbe.exists
        install_dir_probe = $installProbe
        recovery_dir_state = $recoveryProbe.state
        recovery_dir_exists = $recoveryProbe.exists
        recovery_dir_probe = $recoveryProbe
    }
}

function Invoke-EmergencyCliCheck {
    param(
        [string]$EmergencyExe,
        [string]$TargetRecoveryDir,
        [switch]$RunDpapiVerify
    )
    if (-not (Test-Path $EmergencyExe)) {
        return [ordered]@{
            available = $false
            error = "Emergency recovery binary missing at $EmergencyExe"
        }
    }
    $inspectRaw = (& $EmergencyExe inspect-v2 $TargetRecoveryDir 2>&1) | Out-String
    $inspectExit = $LASTEXITCODE
    $inspectObj = try { $inspectRaw | ConvertFrom-Json } catch { [ordered]@{ raw = $inspectRaw.Trim() } }

    $dpapiObj = $null
    $dpapiExit = $null
    if ($RunDpapiVerify) {
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        $dpapiRaw = (& $EmergencyExe verify-v2-dpapi $TargetRecoveryDir --confirm-vm-dpapi 2>&1) | Out-String
        $dpapiExit = $LASTEXITCODE
        $ErrorActionPreference = $prevEap
        $dpapiObj = try { $dpapiRaw | ConvertFrom-Json } catch { [ordered]@{ raw = $dpapiRaw.Trim() } }
    }

    return [ordered]@{
        available = $true
        inspect_exit_code = $inspectExit
        inspect = $inspectObj
        dpapi_exit_code = $dpapiExit
        dpapi = $dpapiObj
    }
}

function Invoke-ProtectedAclProvisioning {
    if (-not (Test-IsElevated)) {
        throw 'PrepareVmAcl requires an elevated Administrator PowerShell session inside the disposable VM.'
    }
    if (-not (Test-Path $InstallDir)) {
        New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    }
    if (-not (Test-Path $RecoveryDir)) {
        New-Item -ItemType Directory -Path $RecoveryDir -Force | Out-Null
    }
    # Protect InstallDir from inheritance (`SE_DACL_PROTECTED`): SYSTEM & Administrators full, Users read/execute only.
    & icacls.exe $InstallDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls failed on InstallDir ($LASTEXITCODE)" }

    # Protect RecoveryDir from inheritance (`SE_DACL_PROTECTED`): SYSTEM & Administrators ONLY (zero non-admin access).
    & icacls.exe $RecoveryDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls failed on RecoveryDir ($LASTEXITCODE)" }

    $staged = @()
    if ($ArtifactBinDir -and (Test-Path $ArtifactBinDir)) {
        foreach ($bin in @('pc-detective-x.exe', 'pcdx-optimizer.exe', 'pcdx-optimizer-worker.exe', 'pcdx-emergency-recovery.exe')) {
            $src = Join-Path $ArtifactBinDir $bin
            if (Test-Path $src) {
                $dst = Join-Path $InstallDir $bin
                Copy-Item -Path $src -Destination $dst -Force
                $hash = (Get-FileHash -Path $dst -Algorithm SHA256).Hash
                $staged += [ordered]@{ name = $bin; sha256 = $hash }
            }
        }
        $workerDst = Join-Path $InstallDir 'pcdx-optimizer-worker.exe'
        if (Test-Path $workerDst) {
            $workerHash = (Get-FileHash -Path $workerDst -Algorithm SHA256).Hash
            $manifestObj = [ordered]@{
                version = 1
                worker_exe_name = 'pcdx-optimizer-worker.exe'
                worker_exe_sha256 = $workerHash
                companion_files_sha256 = [ordered]@{}
            }
            foreach ($s in $staged) {
                if ($s.name -ne 'pcdx-optimizer-worker.exe') {
                    $manifestObj.companion_files_sha256[$s.name] = $s.sha256
                }
            }
            $manifestPath = Join-Path $InstallDir 'worker-integrity.manifest.json'
            ($manifestObj | ConvertTo-Json -Depth 4) | Set-Content -Path $manifestPath -Encoding UTF8
            & icacls.exe $InstallDir /reset /T | Out-Null
            & icacls.exe $InstallDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' /T | Out-Null
        }
    }
    return [ordered]@{
        install_dir = $InstallDir
        recovery_dir = $RecoveryDir
        staged_binaries = $staged
    }
}

$output = [ordered]@{
    schema_version = 2
    mode = $Mode
    timestamp_utc = (Get-Date).ToUniversalTime().ToString('o')
    zero_writes_performed = $true
    preflight = Get-ReadOnlyPreflight
    scenarios = Get-VmScenarioMatrix
    results = @()
}

switch ($Mode) {
    'PlanAndPreflightOnly' {
        $output.note = 'Strictly read-only plan & preflight audit completed. Zero host modifications performed.'
    }
    'PrepareVmAcl' {
        $null = Assert-TripleDisposableVmLock -RequestedMode $Mode
        $output.zero_writes_performed = $false
        $output.provisioning = Invoke-ProtectedAclProvisioning
    }
    'RunLiveVmSuite' {
        $null = Assert-TripleDisposableVmLock -RequestedMode $Mode
        $output.zero_writes_performed = $false
        $workerExe = Join-Path $InstallDir 'pcdx-optimizer-worker.exe'
        $emergencyExe = Join-Path $InstallDir 'pcdx-emergency-recovery.exe'
        if (-not (Test-Path $workerExe)) {
            throw "Worker binary not staged at $workerExe. Run -Mode PrepareVmAcl first inside the disposable VM."
        }

        # VM-01: Verify separate Standard User and Administrator local accounts exist inside the VM
        try {
            $enabledUsers = @(Get-LocalUser | Where-Object { $_.Enabled })
            $adminMembers = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { $_.Name.Split('\')[-1] })
            $nonAdminUsers = @($enabledUsers | Where-Object { $adminMembers -notcontains $_.Name })
            $adminUsers = @($enabledUsers | Where-Object { $adminMembers -contains $_.Name })
            $output.results += [ordered]@{
                id = 'VM-01'
                execution_kind = 'AutomatedVmCheck'
                status = if ($adminUsers.Count -ge 1 -and $nonAdminUsers.Count -ge 1) { 'PASS' } else { 'FAIL_MISSING_SEPARATE_STANDARD_OR_ADMIN_ACCOUNT' }
                enabled_admin_accounts = @($adminUsers | ForEach-Object { $_.Name })
                enabled_standard_accounts = @($nonAdminUsers | ForEach-Object { $_.Name })
            }
        } catch {
            $output.results += [ordered]@{
                id = 'VM-01'
                execution_kind = 'AutomatedVmCheck'
                status = 'ERROR'
                error = $_.Exception.Message
            }
        }

        # VM-02: Protected install root self-check + negative %TEMP% untrusted copy rejection
        $selfCheckRaw = & $workerExe self-check
        if ($LASTEXITCODE -ne 0) { throw "Worker self-check failed ($LASTEXITCODE)" }
        $selfCheck = $selfCheckRaw | ConvertFrom-Json

        $tempProbe = Join-Path $env:TEMP ('pcdx-vm02-untrusted-' + [guid]::NewGuid().ToString('N') + '.exe')
        $untrustedRejected = $false
        if (!(Test-IsElevated)) {
          try {
            Copy-Item -Path $workerExe -Destination $tempProbe -Force
            $tempCheck = (& $tempProbe self-check) | ConvertFrom-Json
            $untrustedRejected = (-not [bool]$tempCheck.under_protected_install_root)
        } finally {
            if (Test-Path $tempProbe) { Remove-Item -Path $tempProbe -Force -ErrorAction SilentlyContinue }
        }

        }
        $output.results += [ordered]@{
            id = 'VM-02'
            execution_kind = 'AutomatedVmCheck'
            status = if (
                $selfCheck.under_protected_install_root -and
                ($untrustedRejected -or (Test-IsElevated)) -and
                $selfCheck.inspection.owner_is_privileged -and
                (-not $selfCheck.inspection.non_admin_write_acl_present) -and
                $selfCheck.inspection.dacl_protected_from_inheritance -and
                $selfCheck.inspection.parent_owner_is_privileged -and
                (-not $selfCheck.inspection.parent_non_admin_write_acl_present) -and
                $selfCheck.inspection.parent_dacl_protected -and
                (-not $selfCheck.inspection.has_reparse_point_in_path)
            ) { if (Test-IsElevated) { 'PENDING_STANDARD_USER_TEMP_PROBE' } else { 'PASS' } } else { 'FAIL' }
            untrusted_temp_copy_rejected = if (Test-IsElevated) { $null } else { $untrustedRejected }
            detail = $selfCheck
        }

        # VM-04 & VM-05: Real System Restore creation + immediate 24-hour cooldown check (NEVER bypasses frequency policy!)
        if (Test-IsElevated) {
            $beforePts = @(Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop)
            $prevMax = if ($beforePts.Count -gt 0) { ($beforePts | Measure-Object -Property SequenceNumber -Maximum).Maximum } else { 0 }
            $txTag = 'VM04_' + (Get-Date).ToUniversalTime().ToString('yyyyMMddHHmmss')
            $desc = "PC Detective X V7 [PCDX-V7-$txTag]"
            $warn = @()
            $vm04Seq = $prevMax
            try {
                Checkpoint-Computer -Description $desc -RestorePointType 'MODIFY_SETTINGS' -WarningVariable warn -ErrorAction Stop
                $afterPts = @(Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop)
                $matched = @($afterPts | Where-Object { $_.SequenceNumber -gt $prevMax -and $_.Description -like "*PCDX-V7-$txTag*" })
                if ($matched.Count -ge 1) {
                    $vm04Seq = ($matched | Measure-Object -Property SequenceNumber -Maximum).Maximum
                }
                $output.results += [ordered]@{
                    id = 'VM-04'
                    execution_kind = 'AutomatedVmCheck'
                    status = if ($matched.Count -ge 1) { 'PASS' } else { 'FAIL_OR_THROTTLED' }
                    previous_max_sequence = $prevMax
                    verified_sequence = $vm04Seq
                    matched_count = $matched.Count
                    warnings = @($warn | ForEach-Object { "$_" })
                }

                # VM-05: Immediate second restore point MUST be throttled/detected without bypassing Windows cooldown!
                # NEVER mark unrelated WMI/COM/access errors as cooldown PASS!
                $freqProp = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore' -Name 'SystemRestorePointCreationFrequency' -ErrorAction SilentlyContinue
                $freqUnmodified = ($null -eq $freqProp)
                $txTag2 = 'VM05_' + (Get-Date).ToUniversalTime().ToString('yyyyMMddHHmmss')
                $desc2 = "PC Detective X V7 [PCDX-V7-$txTag2]"
                $warn2 = @()
                try {
                    Checkpoint-Computer -Description $desc2 -RestorePointType 'MODIFY_SETTINGS' -WarningVariable warn2 -ErrorAction Stop
                    $afterPts2 = @(Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop)
                    $matched2 = @($afterPts2 | Where-Object { $_.SequenceNumber -gt $vm04Seq -and $_.Description -like "*PCDX-V7-$txTag2*" })
                    $afterMax2 = if ($afterPts2.Count -gt 0) { ($afterPts2 | Measure-Object -Property SequenceNumber -Maximum).Maximum } else { 0 }
                    $warnText = (@($warn2 | ForEach-Object { "$_" }) -join ' | ')
                    $hasCooldownWarning = ($warnText -match '(?i)1440|frequency|already been created|cooldown|within the past')
                    $cooldownDetected = ($matched2.Count -eq 0 -and $afterMax2 -eq $vm04Seq -and $freqUnmodified -and $hasCooldownWarning)
                    $output.results += [ordered]@{
                        id = 'VM-05'
                        execution_kind = 'AutomatedVmCheck'
                        status = if ($cooldownDetected) { 'PASS_COOLDOWN_DETECTED_FAIL_CLOSED' } elseif (-not $freqUnmodified) { 'FAIL_FREQUENCY_POLICY_MODIFIED' } else { 'UNEXPECTED_SECOND_POINT_CREATED' }
                        previous_sequence = $vm04Seq
                        after_max_sequence = $afterMax2
                        second_matched_count = $matched2.Count
                        frequency_policy_unmodified = $freqUnmodified
                        cooldown_warning_observed = $hasCooldownWarning
                        warnings = @($warn2 | ForEach-Object { "$_" })
                    }
                } catch {
                    $errMsg = $_.Exception.Message
                    $isExplicitCooldownError = ($errMsg -match '(?i)1440|frequency|already been created|cooldown|within the past')
                    $wmiStillHealthy = $false
                    $afterMax2 = -1
                    try {
                        $probePts = @(Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop)
                        $afterMax2 = if ($probePts.Count -gt 0) { ($probePts | Measure-Object -Property SequenceNumber -Maximum).Maximum } else { 0 }
                        $wmiStillHealthy = ($afterMax2 -eq $vm04Seq)
                    } catch {
                        $wmiStillHealthy = $false
                    }
                    $vssSvc = Get-CimInstance Win32_Service -Filter "Name='VSS'" -ErrorAction SilentlyContinue
                    $vssHealthy = ($null -ne $vssSvc -and $vssSvc.StartMode -ne 'Disabled')
                    $output.results += [ordered]@{
                        id = 'VM-05'
                        execution_kind = 'AutomatedVmCheck'
                        status = if ($isExplicitCooldownError -and $wmiStillHealthy -and $vssHealthy -and $freqUnmodified) {
                            'PASS_COOLDOWN_ERROR_FAIL_CLOSED'
                        } else {
                            'FAIL_UNRELATED_WMI_OR_SYSTEM_ERROR'
                        }
                        previous_sequence = $vm04Seq
                        after_max_sequence = $afterMax2
                        wmi_still_healthy = $wmiStillHealthy
                        vss_healthy = $vssHealthy
                        frequency_policy_unmodified = $freqUnmodified
                        explicit_cooldown_error = $isExplicitCooldownError
                        error = $errMsg
                    }
                }
            } catch {
                $output.results += [ordered]@{
                    id = 'VM-04'
                    execution_kind = 'AutomatedVmCheck'
                    status = 'BLOCKED_FAIL_CLOSED'
                    error = $_.Exception.Message
                }
                $output.results += [ordered]@{
                    id = 'VM-05'
                    execution_kind = 'AutomatedVmCheck'
                    status = 'SKIPPED_VM04_NOT_CREATED'
                }
            }
        } else {
            $output.results += [ordered]@{
                id = 'VM-04'
                execution_kind = 'AutomatedVmCheck'
                status = 'REQUIRES_ELEVATED_VM_SESSION'
                detail = 'Re-run RunLiveVmSuite inside an elevated VM session for System Restore verification.'
            }
            $output.results += [ordered]@{
                id = 'VM-05'
                execution_kind = 'AutomatedVmCheck'
                status = 'REQUIRES_ELEVATED_VM_SESSION'
            }
        }

        # VM-11: Standalone emergency CLI check (works without GUI and without System Restore)
        $cliRes = Invoke-EmergencyCliCheck -EmergencyExe $emergencyExe -TargetRecoveryDir $RecoveryDir -RunDpapiVerify:(Test-Path (Join-Path $RecoveryDir 'recovery-key.v1.dpapi'))
        $output.results += [ordered]@{
            id = 'VM-11'
            execution_kind = 'AutomatedVmCheck'
            status = if ($cliRes.available -and $cliRes.inspect_exit_code -eq 0) { 'PASS_CLI_READY' } else { 'FAIL' }
            detail = $cliRes
        }

        # Honest explicit status for interactive/manual scenarios so none are misrepresented as automated passes
        foreach ($manualId in @('VM-03', 'VM-06', 'VM-07', 'VM-08', 'VM-09', 'VM-10', 'VM-12', 'VM-13', 'VM-14')) {
            $meta = $output.scenarios | Where-Object { $_.id -eq $manualId } | Select-Object -First 1
            $output.results += [ordered]@{
                id = $manualId
                execution_kind = $meta.execution_kind
                status = 'PENDING_MANUAL_OR_DEDICATED_MODE'
                next_action = $meta.harness_mode
            }
        }
    }
    'PostPowerCutVerify' {
        $null = Assert-TripleDisposableVmLock -RequestedMode $Mode
        $output.zero_writes_performed = $true
        $files = if (Test-Path $RecoveryDir) {
            @(Get-ChildItem -Path $RecoveryDir -File | Select-Object Name, Length, LastWriteTimeUtc)
        } else { @() }
        $emergencyExe = Join-Path $InstallDir 'pcdx-emergency-recovery.exe'
        $hasKey = Test-Path -LiteralPath (Join-Path $RecoveryDir 'recovery-key.v1.dpapi') -PathType Leaf
        $hasJournal = Test-Path -LiteralPath (Join-Path $RecoveryDir 'recovery-journal.v2') -PathType Leaf
        $hasSeal = Test-Path -LiteralPath (Join-Path $RecoveryDir 'recovery-head.v2.seal') -PathType Leaf
        $hasMeta = Test-Path -LiteralPath (Join-Path $RecoveryDir 'recovery-store.v2.meta') -PathType Leaf
        $allRequiredStoreFiles = ($hasKey -and $hasJournal -and $hasSeal -and $hasMeta)
        $cliRes = Invoke-EmergencyCliCheck -EmergencyExe $emergencyExe -TargetRecoveryDir $RecoveryDir -RunDpapiVerify:$allRequiredStoreFiles
        $dpapiOk = ($allRequiredStoreFiles -and $cliRes.dpapi_exit_code -eq 0 -and $null -ne $cliRes.dpapi -and $cliRes.dpapi.PSObject.Properties['dpapi_unseal_ok'] -and [bool]$cliRes.dpapi.dpapi_unseal_ok)
        $output.results += [ordered]@{
            id = 'VM-12'
            execution_kind = 'HypervisorManualTrigger'
            status = if ($allRequiredStoreFiles -and $cliRes.available -and $cliRes.inspect_exit_code -eq 0 -and $dpapiOk) {
                'PASS_POST_POWER_CUT_VERIFIED'
            } elseif (-not $allRequiredStoreFiles) {
                'FAIL_MISSING_REQUIRED_KEY_OR_JOURNAL'
            } else {
                'FAIL_OR_REQUIRES_ADMIN_INSPECT'
            }
            key_file_present = [bool]$hasKey
            journal_v2_present = [bool]$hasJournal
            head_seal_v2_present = [bool]$hasSeal
            store_meta_present = [bool]$hasMeta
            recovery_files = $files
            emergency_cli = $cliRes
        }
    }
    'SafeModeVerify' {
        $null = Assert-TripleDisposableVmLock -RequestedMode $Mode
        $output.zero_writes_performed = $true
        $inSafeMode = ($null -ne $env:SAFEBOOT_OPTION -and $env:SAFEBOOT_OPTION -ne '')
        $emergencyExe = Join-Path $InstallDir 'pcdx-emergency-recovery.exe'
        $hasKey = Test-Path -LiteralPath (Join-Path $RecoveryDir 'recovery-key.v1.dpapi') -PathType Leaf
        $hasJournal = Test-Path -LiteralPath (Join-Path $RecoveryDir 'recovery-journal.v2') -PathType Leaf
        $hasSeal = Test-Path -LiteralPath (Join-Path $RecoveryDir 'recovery-head.v2.seal') -PathType Leaf
        $hasMeta = Test-Path -LiteralPath (Join-Path $RecoveryDir 'recovery-store.v2.meta') -PathType Leaf
        $allRequiredStoreFiles = ($hasKey -and $hasJournal -and $hasSeal -and $hasMeta)
        $cliRes = Invoke-EmergencyCliCheck -EmergencyExe $emergencyExe -TargetRecoveryDir $RecoveryDir -RunDpapiVerify:($inSafeMode -and $allRequiredStoreFiles)
        $dpapiOk = ($allRequiredStoreFiles -and $cliRes.dpapi_exit_code -eq 0 -and $null -ne $cliRes.dpapi -and $cliRes.dpapi.PSObject.Properties['dpapi_unseal_ok'] -and [bool]$cliRes.dpapi.dpapi_unseal_ok)
        $output.results += [ordered]@{
            id = 'VM-13'
            execution_kind = 'RebootSafeModeGuided'
            status = if ($inSafeMode -and $allRequiredStoreFiles -and $cliRes.available -and $cliRes.inspect_exit_code -eq 0 -and $dpapiOk) {
                'PASS_SAFE_MODE_DPAPI_VERIFIED'
            } elseif (-not $inSafeMode) {
                'NOT_IN_SAFE_MODE'
            } elseif (-not $allRequiredStoreFiles) {
                'FAIL_MISSING_REQUIRED_KEY_OR_JOURNAL'
            } else {
                'FAIL_SAFE_MODE_VERIFY'
            }
            safeboot_option = if ($inSafeMode) { [string]$env:SAFEBOOT_OPTION } else { 'Normal' }
            recovery_dir_accessible = [bool](Test-Path $RecoveryDir)
            key_file_present = [bool]$hasKey
            journal_v2_present = [bool]$hasJournal
            head_seal_v2_present = [bool]$hasSeal
            store_meta_present = [bool]$hasMeta
            emergency_cli = $cliRes
        }
    }
    'UninstallPreserveVerify' {
        $null = Assert-TripleDisposableVmLock -RequestedMode $Mode
        $output.zero_writes_performed = $true
        $remainingBins = if (Test-Path $InstallDir) {
            @(Get-ChildItem -Path $InstallDir -Filter '*.exe' -File | Select-Object -ExpandProperty Name)
        } else { @() }
        $preservedFiles = if (Test-Path $RecoveryDir) {
            @(Get-ChildItem -Path $RecoveryDir -File | ForEach-Object {
                [ordered]@{
                    name = $_.Name
                    length = $_.Length
                    sha256 = (Get-FileHash -Path $_.FullName -Algorithm SHA256).Hash
                }
            })
        } else { @() }
        $preservedNames = @($preservedFiles | ForEach-Object { $_.name })
        $requiredNames = @('recovery-key.v1.dpapi', 'recovery-journal.v2', 'recovery-head.v2.seal', 'recovery-store.v2.meta')
        $missingRequired = @($requiredNames | Where-Object { $_ -notin $preservedNames })
        $output.results += [ordered]@{
            id = 'VM-14'
            execution_kind = 'AutomatedVmCheck'
            status = if ($remainingBins.Count -eq 0 -and (Test-Path $RecoveryDir) -and $missingRequired.Count -eq 0) {
                'PASS_RECOVERY_PRESERVED_AFTER_UNINSTALL'
            } elseif ($remainingBins.Count -gt 0) {
                'PENDING_UNINSTALL_BINARIES_STILL_PRESENT'
            } else {
                'FAIL_RECOVERY_MISSING_OR_INCOMPLETE'
            }
            remaining_install_binaries = $remainingBins
            missing_required_recovery_files = $missingRequired
            preserved_recovery_files = $preservedFiles
        }
    }
}

$json = $output | ConvertTo-Json -Depth 8
if ($ReportPath) {
    if ($Mode -eq 'PlanAndPreflightOnly') {
        throw 'ReportPath writing is disabled in PlanAndPreflightOnly mode to guarantee zero disk writes.'
    }
    $json | Set-Content -Path $ReportPath -Encoding UTF8
}
Write-Output $json
