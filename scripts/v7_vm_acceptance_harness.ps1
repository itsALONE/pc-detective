<#
.SYNOPSIS
    PC DETECTIVE X V7.0 (Phase 3B) — Reproducible Disposable Windows 10 / Windows 11 VM Acceptance Harness.

.DESCRIPTION
    Prepares and executes structured acceptance checks (VM-01 through VM-14) ONLY inside an
    explicitly approved disposable Windows 10 (22H2) or Windows 11 (23H2/24H2/26300) virtual machine.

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
    [ValidateSet('PlanAndPreflightOnly', 'PrepareVmAcl', 'RunLiveVmSuite', 'PostPowerCutVerify', 'SafeModeVerify')]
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
    return $vmCheck
}

function Get-VmScenarioMatrix {
    return @(
        [ordered]@{ id = 'VM-01'; title = 'Standard user & separate administrator accounts baseline'; scope = 'Win10 + Win11'; requires_vm_writes = $false },
        [ordered]@{ id = 'VM-02'; title = 'Protected worker install under Program Files with hardened SE_DACL_PROTECTED ACLs & manifest pin'; scope = 'Win10 + Win11'; requires_vm_writes = $true },
        [ordered]@{ id = 'VM-03'; title = 'Explicit UAC authorization (Split-Token & Separate-Admin) + UAC cancel zero-write check'; scope = 'Win10 + Win11'; requires_vm_writes = $true },
        [ordered]@{ id = 'VM-04'; title = 'Real Windows System Restore creation & WMI root/default:SystemRestore unique marker verification'; scope = 'Win10 + Win11'; requires_vm_writes = $true },
        [ordered]@{ id = 'VM-05'; title = 'Stale/reused restore point & 24-hour Windows frequency cooldown fail-closed check (no bypass)'; scope = 'Win10 + Win11'; requires_vm_writes = $true },
        [ordered]@{ id = 'VM-06'; title = 'System Protection disabled / VSS disabled fail-closed check'; scope = 'Win10 + Win11'; requires_vm_writes = $true },
        [ordered]@{ id = 'VM-07'; title = 'First real visual.animation apply via SystemParametersInfoW(SPI_SETANIMATION) & verify'; scope = 'Win10 + Win11'; requires_vm_writes = $true },
        [ordered]@{ id = 'VM-08'; title = 'Exact original-state restoration without creating a new restore point'; scope = 'Win10 + Win11'; requires_vm_writes = $true },
        [ordered]@{ id = 'VM-09'; title = 'External modification conflict detection refusing unsafe overwrite'; scope = 'Win10 + Win11'; requires_vm_writes = $true },
        [ordered]@{ id = 'VM-10'; title = 'Interrupted apply & interrupted rollback recovery + single-frame seal reconciliation'; scope = 'Win10 + Win11'; requires_vm_writes = $true },
        [ordered]@{ id = 'VM-11'; title = 'Standalone CLI emergency recovery without GUI and with System Restore unavailable'; scope = 'Win10 + Win11'; requires_vm_writes = $true },
        [ordered]@{ id = 'VM-12'; title = 'Hypervisor VM hard power-off at sync boundary & post-boot journal/seal recovery'; scope = 'Win10 + Win11'; requires_vm_writes = $true },
        [ordered]@{ id = 'VM-13'; title = 'Safe Mode (minimal) DPAPI & offline recovery feasibility verification'; scope = 'Win10 + Win11'; requires_vm_writes = $true },
        [ordered]@{ id = 'VM-14'; title = 'Clean uninstallation preserving protected recovery data & DPAPI key store'; scope = 'Win10 + Win11'; requires_vm_writes = $true }
    )
}

function Get-ReadOnlyPreflight {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
    $vm = Test-IsDisposableVirtualMachine
    $games = @(Find-ActiveGamesOrAntiCheat)
    $srReg = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore' -ErrorAction SilentlyContinue
    $vss = Get-CimInstance Win32_Service -Filter "Name='VSS'" -ErrorAction SilentlyContinue
    $safeBoot = if ($env:SAFEBOOT_OPTION) { [string]$env:SAFEBOOT_OPTION } else { 'Normal' }
    $disableSrProp = if ($srReg) { $srReg.PSObject.Properties['DisableSR'] } else { $null }
    $rpsProp = if ($srReg) { $srReg.PSObject.Properties['RPSessionInterval'] } else { $null }
    return [ordered]@{
        os_caption = if ($os) { [string]$os.Caption } else { 'Unknown' }
        os_build = if ($os) { [string]$os.BuildNumber } else { 'Unknown' }
        boot_mode = $safeBoot
        is_elevated = [bool](Test-IsElevated)
        vm_detection = $vm
        gaming_gate_clear = ($games.Count -eq 0)
        system_restore_disable_sr = if ($disableSrProp) { [int]$disableSrProp.Value } else { 0 }
        system_restore_rp_session_interval = if ($rpsProp) { [int]$rpsProp.Value } else { 0 }
        vss_start_mode = if ($vss) { [string]$vss.StartMode } else { 'Missing' }
        vss_state = if ($vss) { [string]$vss.State } else { 'Missing' }
        install_dir_exists = [bool](Test-Path $InstallDir)
        recovery_dir_exists = [bool](Test-Path $RecoveryDir)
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
        foreach ($bin in @('pcdx-optimizer.exe', 'pcdx-optimizer-worker.exe', 'pcdx-emergency-recovery.exe')) {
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
    schema_version = 1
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
        if (-not (Test-Path $workerExe)) {
            throw "Worker binary not staged at $workerExe. Run -Mode PrepareVmAcl first inside the disposable VM."
        }
        $selfCheckRaw = & $workerExe self-check
        if ($LASTEXITCODE -ne 0) { throw "Worker self-check failed ($LASTEXITCODE)" }
        $selfCheck = $selfCheckRaw | ConvertFrom-Json
        $output.results += [ordered]@{
            id = 'VM-02'
            status = if (
                $selfCheck.under_protected_install_root -and
                $selfCheck.inspection.owner_is_privileged -and
                (-not $selfCheck.inspection.non_admin_write_acl_present) -and
                $selfCheck.inspection.dacl_protected_from_inheritance -and
                $selfCheck.inspection.parent_owner_is_privileged -and
                (-not $selfCheck.inspection.parent_non_admin_write_acl_present) -and
                $selfCheck.inspection.parent_dacl_protected -and
                (-not $selfCheck.inspection.has_reparse_point_in_path)
            ) { 'PASS' } else { 'FAIL' }
            detail = $selfCheck
        }

        if (Test-IsElevated) {
            # VM-04 / VM-05: Read-only WMI enumeration before & after official Checkpoint-Computer (never modifies frequency policy!).
            $beforePts = @(Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop)
            $prevMax = if ($beforePts.Count -gt 0) { ($beforePts | Measure-Object -Property SequenceNumber -Maximum).Maximum } else { 0 }
            $txTag = 'VM04_' + (Get-Date).ToUniversalTime().ToString('yyyyMMddHHmmss')
            $desc = "PC Detective X V7 [PCDX-V7-$txTag]"
            $warn = @()
            try {
                Checkpoint-Computer -Description $desc -RestorePointType 'MODIFY_SETTINGS' -WarningVariable warn -ErrorAction Stop
                $afterPts = @(Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop)
                $matched = @($afterPts | Where-Object { $_.SequenceNumber -gt $prevMax -and $_.Description -like "*PCDX-V7-$txTag*" })
                $output.results += [ordered]@{
                    id = 'VM-04'
                    status = if ($matched.Count -ge 1) { 'PASS' } else { 'FAIL_OR_THROTTLED' }
                    previous_max_sequence = $prevMax
                    matched_count = $matched.Count
                    warnings = @($warn | ForEach-Object { "$_" })
                }
            } catch {
                $output.results += [ordered]@{
                    id = 'VM-04'
                    status = 'BLOCKED_FAIL_CLOSED'
                    error = $_.Exception.Message
                }
            }
        } else {
            $output.results += [ordered]@{
                id = 'VM-04'
                status = 'REQUIRES_ELEVATED_VM_SESSION'
                detail = 'Re-run RunLiveVmSuite inside an elevated VM session for System Restore verification.'
            }
        }
    }
    'PostPowerCutVerify' {
        $null = Assert-TripleDisposableVmLock -RequestedMode $Mode
        $output.zero_writes_performed = $true
        $files = if (Test-Path $RecoveryDir) {
            @(Get-ChildItem -Path $RecoveryDir -File | Select-Object Name, Length, LastWriteTimeUtc)
        } else { @() }
        $output.results += [ordered]@{
            id = 'VM-12'
            status = if ($files.Count -gt 0) { 'FILES_PRESENT_FOR_ENGINE_VERIFY' } else { 'NO_RECOVERY_DATA' }
            recovery_files = $files
        }
    }
    'SafeModeVerify' {
        $null = Assert-TripleDisposableVmLock -RequestedMode $Mode
        $output.zero_writes_performed = $true
        $inSafeMode = ($null -ne $env:SAFEBOOT_OPTION -and $env:SAFEBOOT_OPTION -ne '')
        $output.results += [ordered]@{
            id = 'VM-13'
            status = if ($inSafeMode) { 'SAFE_MODE_DETECTED' } else { 'NOT_IN_SAFE_MODE' }
            safeboot_option = if ($inSafeMode) { [string]$env:SAFEBOOT_OPTION } else { 'Normal' }
            recovery_dir_accessible = [bool](Test-Path $RecoveryDir)
            key_file_present = [bool](Test-Path (Join-Path $RecoveryDir 'recovery-key.v1.dpapi'))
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
