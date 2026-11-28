<#
.SYNOPSIS
    PC DETECTIVE X V7.0.0-rc1 — Hardened 28-Scenario Isolated Disposable-Clone VM Acceptance Orchestrator.

.DESCRIPTION
    Orchestrates all 28 authoritative release acceptance scenarios (`INST-01..INST-14` & `VM-01..VM-14`)
    inside a freshly cloned, disk-isolated disposable Hyper-V VM while strictly enforcing:
      1. HOST ELEVATION TRUST BOUNDARY:
         - Default `-Mode PlanOnly` is 100% READ-ONLY and safe in non-elevated shells.
         - `-Mode ExecuteVmAcceptance` MUST execute strictly from an administrator-controlled,
           ACL-hardened (`SE_DACL_PROTECTED`, privileged owner, zero non-admin write ACEs,
           zero reparse points, zero hardlinks) protected bundle under `C:\ProgramData\PCDetectiveX_VmAcceptance\Bundle`.
         - Verifies the launcher, EVERY PowerShell dependency, Host QA evidence, V7 installer,
           and legacy V6 installer BEFORE dot-sourcing `game_safety.ps1` or invoking Hyper-V.
         - NEVER executes scripts from `C:\PCDX\pc-detective-x`, `C:\PCDX\VMs`, `%TEMP%`, or `%USERPROFILE%`.
         - Uses ONLY full system PowerShell (`%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`) and exits cleanly without leaving elevated shells open.
      2. COMPLETE ORIGINAL-VM ISOLATION:
         - Treats `PCDX-WIN11-TEST` (`4ad17a5a-e782-4332-9129-29835f4ae02c`) and `01_CLEAN_WIN11`
           (`43257d72-b5cd-472f-95d8-a45fdced7e45`) as 100% READ-ONLY protected original assets.
         - Exports `01_CLEAN_WIN11` read-only and imports a separate disposable clone VM (`-Copy -GenerateNewId`)
           with isolated virtual hard disks under `C:\ProgramData\PCDetectiveX_VmAcceptance\DisposableVMs`.
         - Verifies zero shared disks, zero differencing parents pointing to original VHDX, and zero pass-through disks.
         - NEVER runs `Stop-VM`, `Restore-VMSnapshot`, `Remove-VMSavedState`, `Checkpoint-VM`, `Restart-VM`,
           `Enable-VMIntegrationService`, `Copy-VMFile`, `New-PSSession`, or Safe Mode edits on the original VM.
      3. READ-ONLY GUEST IDENTITY & CLEAN-STATE VERIFICATION BEFORE ANY GUEST WRITES.
      4. ZERO SELF-HASHING FALLBACKS: Independent trusted SHA-256 verification for BOTH V7 and legacy V6 installers
         before copying AND inside the disposable guest, validated against complete Schema-2 Host QA evidence.
      5. ZERO FALSE-POSITIVE PASS CRITERIA: Every scenario verifies its exact expected condition with unique `run_id`,
         timestamps, process identities, exit codes, original/final state, and evidence SHA-256 manifests.
         `all_28_passed` requires ALL 28 scenarios == `PASS` AND final protected original-VM preservation audit == `PASS`.
#>
[CmdletBinding()]
param(
    [ValidateSet('PlanOnly', 'ExecuteVmAcceptance', 'LibraryOnly')]
    [string]$Mode = 'PlanOnly',

    [ValidateSet('Win10', 'Win11')]
    [string]$Guest = 'Win11',

    [string]$ProtectedRoot = 'C:\ProgramData\PCDetectiveX_VmAcceptance',

    [string]$BundleManifestPath = '',

    [string]$ProtectedSourceVmName = 'PCDX-WIN11-TEST',

    [string]$ProtectedSourceVmId = '4ad17a5a-e782-4332-9129-29835f4ae02c',

    [string]$ProtectedCleanCheckpointName = '01_CLEAN_WIN11',

    [string]$ProtectedCleanCheckpointId = '43257d72-b5cd-472f-95d8-a45fdced7e45',

    [string]$DisposableVmName = '',

    [string]$HostQaReportPath = '',

    [string]$ExpectedHostQaRevision = '5883a12eca550b165d671ae0b84a071d4299b4b8',

    [string]$ExpectedInstallerSha256 = '2EED87039DCBDDA2C884CE64CD6BA404641A43693EA43DCF383530BE24843EB6',

    [string]$ExpectedLegacyV6InstallerSha256 = '72D0A4DE17DAA4AC9BE09436E1FFB0C800D004BB595F6B9D19750BB0D85E7EC1',

    [switch]$SkipInteractiveDesktop,

    [switch]$SkipHardPowerOffVm12,

    [switch]$SkipSafeModeVm13,

    [switch]$KeepDisposableVmAfterRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$StagerLib = Join-Path $ScriptDir 'v7_stage_protected_vm_acceptance_bundle.ps1'

function Get-Authoritative28ScenarioCatalog {
    return @(
        [ordered]@{ id = 'INST-01'; group = 'Installer'; kind = 'AutomatedVm';        phase = 'B';   title = 'Fresh clean V7 install into protected Program Files, VerifyOnly all_compliant, exact 4 Host QA SHA-256 hashes, 0 drivers/services' },
        [ordered]@{ id = 'INST-02'; group = 'Installer'; kind = 'Automated+Desktop';  phase = 'B+D'; title = 'Standard-user post-install launch (asInvoker, zero VCRUNTIME140, Session>0 GUI launch + startup log + screenshot of green pill)' },
        [ordered]@{ id = 'INST-03'; group = 'Installer'; kind = 'AutomatedVm';        phase = 'A+B'; title = 'Active game / anti-cheat block on BOTH install and uninstall with Setup/Unins log proof (zero files extracted/deleted)' },
        [ordered]@{ id = 'INST-04'; group = 'Installer'; kind = 'AutomatedVm';        phase = 'A';   title = 'Reparse-point / NTFS directory junction attack on Program Files fails closed with Setup log proof and zero writes' },
        [ordered]@{ id = 'INST-05'; group = 'Installer'; kind = 'AutomatedVm';        phase = 'B';   title = 'NTFS hardlink attack on worker binary fails closed (VerifyOnly hardlink error & worker self-check has_hardlink=true, links=2->1)' },
        [ordered]@{ id = 'INST-06'; group = 'Installer'; kind = 'InteractiveDesktop'; phase = 'D';   title = 'Real UAC cancellation (Win32 ERROR_CANCELLED=1223) + zero-side-effects before/after state diff + GUI bilingual screenshot' },
        [ordered]@{ id = 'INST-07'; group = 'Installer'; kind = 'Automated+Desktop';  phase = 'C+D'; title = 'Read-only UAC restore-point enumeration & protected journal inspection (CLI + recovery-ui worker, zero restore points created)' },
        [ordered]@{ id = 'INST-08'; group = 'Installer'; kind = 'AutomatedVm';        phase = 'A';   title = 'Verified legacy v6.17 (%LOCALAPPDATA%\Programs) -> V7 upgrade without AppId conflict, preserving %LOCALAPPDATA%\PCDetectiveX' },
        [ordered]@{ id = 'INST-09'; group = 'Installer'; kind = 'AutomatedVm';        phase = 'B+E'; title = 'In-place V7 upgrade, Repair (missing binary restored), AND Phase E upgrade preserving real DPAPI Recovery store byte-for-byte' },
        [ordered]@{ id = 'INST-10'; group = 'Installer'; kind = 'AutomatedVm';        phase = 'B';   title = 'Real Inno Setup failed-upgrade triggers automatic RestoreUpgradeBackup (Setup exit=1, Setup log proof, working V7 & ACLs intact)' },
        [ordered]@{ id = 'INST-11'; group = 'Installer'; kind = 'AutomatedVm';        phase = 'A';   title = 'Fresh partial-install failure quarantines unverified worker and exits non-zero (Setup exit=1 via GetCustomSetupExitCode)' },
        [ordered]@{ id = 'INST-12'; group = 'Installer'; kind = 'AutomatedVm';        phase = 'E';   title = 'Uninstall WITH authenticated DPAPI recovery store preserves Recovery/* + standalone EmergencyRecovery CLI (inspect-v2 & verify-v2-dpapi exit 0)' },
        [ordered]@{ id = 'INST-13'; group = 'Installer'; kind = 'AutomatedVm';        phase = 'B';   title = 'Clean uninstall with ZERO recovery data removes Program Files with zero EmergencyRecovery leftovers, preserving %LOCALAPPDATA%' },
        [ordered]@{ id = 'INST-14'; group = 'Installer'; kind = 'AutomatedVm';        phase = 'B';   title = 'Running installed PC Detective X binary is never force-killed; /VERYSILENT install & uninstall abort cleanly with log proof' },
        [ordered]@{ id = 'VM-01';   group = 'Recovery';  kind = 'AutomatedVm';        phase = 'B';   title = 'Standard user (pcdx_user) & Separate Admin baseline + read-only 145-def CLI scan & PlanAndPreflightOnly as standard user' },
        [ordered]@{ id = 'VM-02';   group = 'Recovery';  kind = 'AutomatedVm';        phase = 'B';   title = 'Protected worker Program Files self-check PASS + standard-user untrusted %TEMP% worker copy rejected fail-closed' },
        [ordered]@{ id = 'VM-03';   group = 'Recovery';  kind = 'InteractiveDesktop'; phase = 'D';   title = 'Real UAC authorization: Split-Token Same-User, UAC Cancel (1223), AND machine-recorded Separate-Admin UserScopeProfileMismatch rejection' },
        [ordered]@{ id = 'VM-04';   group = 'Recovery';  kind = 'AutomatedVm';        phase = 'C';   title = 'Real Windows System Restore creation & WMI root/default:SystemRestore unique PCDX-V7-* marker & strictly newer SequenceNumber' },
        [ordered]@{ id = 'VM-05';   group = 'Recovery';  kind = 'AutomatedVm';        phase = 'C';   title = 'Immediate second restore point throttled by Windows 24h cooldown (rejects unrelated WMI errors; never modifies frequency policy)' },
        [ordered]@{ id = 'VM-06';   group = 'Recovery';  kind = 'AutomatedVm';        phase = 'C';   title = 'BOTH VSS Disabled (ServiceUnavailable) AND System Protection OFF (SystemProtectionDisabled) fail closed with zero writes' },
        [ordered]@{ id = 'VM-07';   group = 'Recovery';  kind = 'InteractiveDesktop'; phase = 'D';   title = 'First real visual.animation apply (SPI_SETANIMATION) verified independently + DPAPI key, HMAC journal, head seal & store meta' },
        [ordered]@{ id = 'VM-08';   group = 'Recovery';  kind = 'InteractiveDesktop'; phase = 'D';   title = 'Exact original-state rollback (Undo Last Optimization) verified via SPI_GETANIMATION with zero new restore point created' },
        [ordered]@{ id = 'VM-09';   group = 'Recovery';  kind = 'InteractiveDesktop'; phase = 'D';   title = 'External modification conflict detection refusing silent overwrite (tx2_external_conflict_detected=true, conflict_resource=visual.animation)' },
        [ordered]@{ id = 'VM-10';   group = 'Recovery';  kind = 'Automated+Desktop';  phase = 'D+E'; title = 'Genuine interrupted-transaction recovery (Intent/UndoIntent + active TX2 resume) & DPAPI/HMAC truncation/tamper/missing-key fail-closed' },
        [ordered]@{ id = 'VM-11';   group = 'Recovery';  kind = 'AutomatedVm';        phase = 'E';   title = 'Standalone CLI Emergency Recovery executes actual host-canary-rollback on active TX2 with GUI closed & VSS/System Protection disabled' },
        [ordered]@{ id = 'VM-12';   group = 'Recovery';  kind = 'HypervisorPowerCut'; phase = 'E';   title = 'Disposable-clone hard Power-Off coordinated with active TX2 + post-boot DPAPI/HMAC verification & real standalone rollback recovery' },
        [ordered]@{ id = 'VM-13';   group = 'Recovery';  kind = 'SafeModeBoot';       phase = 'E';   title = 'Disposable-clone Safe Mode Minimal DPAPI + actual offline recovery + verified safeboot removal + Normal boot + login-independent fallback' },
        [ordered]@{ id = 'VM-14';   group = 'Recovery';  kind = 'AutomatedVm';        phase = 'E';   title = 'Clean uninstallation preserving all 4 authenticated recovery store files byte-for-byte + standalone post-uninstall DPAPI verification' }
    )
}

function Assert-DisposableTargetNotProtected {
    param(
        [Parameter(Mandatory)][string]$TargetVmName,
        [string]$TargetVmId = '',
        [Parameter(Mandatory)][string]$SourceVmName,
        [Parameter(Mandatory)][string]$SourceVmId
    )
    if ([string]::IsNullOrWhiteSpace($TargetVmName)) {
        throw 'SAFETY ABORT: Target disposable VM name cannot be empty.'
    }
    if ($TargetVmName.Trim().Equals($SourceVmName.Trim(), [StringComparison]::OrdinalIgnoreCase)) {
        throw "SAFETY ABORT: Refusing to target protected original VM '$SourceVmName'. All mutations MUST run ONLY on an isolated disposable clone VM."
    }
    if (-not [string]::IsNullOrWhiteSpace($TargetVmId) -and (-not [string]::IsNullOrWhiteSpace($SourceVmId))) {
        if ($TargetVmId.Trim().Equals($SourceVmId.Trim(), [StringComparison]::OrdinalIgnoreCase)) {
            throw "SAFETY ABORT: Refusing to target protected original VMId '$SourceVmId'. All mutations MUST run ONLY on an isolated disposable clone VM."
        }
    }
}

function Test-ProtectedSourceCheckpointSelection {
    param(
        [Parameter(Mandatory)][object[]]$Vms,
        [Parameter(Mandatory)][object[]]$Snapshots,
        [Parameter(Mandatory)][string]$ExpectedVmName,
        [Parameter(Mandatory)][string]$ExpectedVmId,
        [Parameter(Mandatory)][string]$ExpectedSnapName,
        [Parameter(Mandatory)][string]$ExpectedSnapId
    )
    $matchingVms = @($Vms | Where-Object { [string]$_.Name -eq $ExpectedVmName })
    if ($matchingVms.Count -ne 1) {
        throw "SAFETY ABORT: Expected exactly 1 protected source VM named '$ExpectedVmName', found $($matchingVms.Count)."
    }
    $srcVm = $matchingVms[0]
    if (([string]$srcVm.Id).Trim().ToLowerInvariant() -ne $ExpectedVmId.Trim().ToLowerInvariant()) {
        throw "SAFETY ABORT: Protected source VM '$ExpectedVmName' VMId mismatch (actual=$($srcVm.Id) expected=$ExpectedVmId)."
    }

    $byName = @($Snapshots | Where-Object { [string]$_.Name -eq $ExpectedSnapName })
    $byId   = @($Snapshots | Where-Object { ([string]$_.Id).Trim().ToLowerInvariant() -eq $ExpectedSnapId.Trim().ToLowerInvariant() })
    $exact  = @($Snapshots | Where-Object { [string]$_.Name -eq $ExpectedSnapName -and ([string]$_.Id).Trim().ToLowerInvariant() -eq $ExpectedSnapId.Trim().ToLowerInvariant() })

    if ($byName.Count -gt 1) {
        throw "SAFETY ABORT: Ambiguous duplicate checkpoint name '$ExpectedSnapName' ($($byName.Count) matches) on '$ExpectedVmName'."
    }
    if ($byId.Count -gt 1) {
        throw "SAFETY ABORT: Ambiguous duplicate checkpoint ID '$ExpectedSnapId' ($($byId.Count) matches) on '$ExpectedVmName'."
    }
    if ($exact.Count -ne 1) {
        throw "SAFETY ABORT: Exact protected checkpoint '$ExpectedSnapName' ($ExpectedSnapId) not uniquely matched on '$ExpectedVmName' (byName=$($byName.Count), byId=$($byId.Count), exact=$($exact.Count))."
    }
    return [ordered]@{
        source_vm  = $srcVm
        checkpoint = $exact[0]
    }
}

function Assert-DisposableDiskIsolationModel {
    param(
        [Parameter(Mandatory)][string]$DisposableVmId,
        [Parameter(Mandatory)][string]$DisposableVmName,
        [Parameter(Mandatory)][string]$SourceVmId,
        [Parameter(Mandatory)][string]$SourceVmName,
        [Parameter(Mandatory)][string]$ExpectedCloneVhdRoot,
        [Parameter(Mandatory)][string[]]$ProtectedSourceDiskPaths,
        [Parameter(Mandatory)][object[]]$DisposableDrives
    )
    Assert-DisposableTargetNotProtected -TargetVmName $DisposableVmName -TargetVmId $DisposableVmId -SourceVmName $SourceVmName -SourceVmId $SourceVmId
    if ($DisposableDrives.Count -eq 0) {
        throw 'ISOLATION ABORT: Disposable VM has zero virtual hard drives.'
    }
    $normCloneRoot = [IO.Path]::GetFullPath($ExpectedCloneVhdRoot).TrimEnd('\').ToLowerInvariant()
    $protectedSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($sp in $ProtectedSourceDiskPaths) {
        if (-not [string]::IsNullOrWhiteSpace($sp)) {
            [void]$protectedSet.Add([IO.Path]::GetFullPath($sp).TrimEnd('\'))
        }
    }

    foreach ($drv in $DisposableDrives) {
        if ($null -ne $drv.disk_number) {
            throw "ISOLATION ABORT: Physical pass-through disk detected on disposable VM (DiskNumber=$($drv.disk_number))."
        }
        if ([string]::IsNullOrWhiteSpace([string]$drv.path)) {
            throw 'ISOLATION ABORT: Disposable VM drive has empty VHD path.'
        }
        $normPath = [IO.Path]::GetFullPath([string]$drv.path).TrimEnd('\')
        if ($protectedSet.Contains($normPath)) {
            throw "ISOLATION ABORT: Disposable VM drive '$normPath' directly references protected original VM disk!"
        }
        if (-not $normPath.ToLowerInvariant().StartsWith($normCloneRoot + '\')) {
            throw "ISOLATION ABORT: Disposable VM drive '$normPath' is outside isolated clone VHD root '$ExpectedCloneVhdRoot'."
        }
        if (-not [string]::IsNullOrWhiteSpace([string]$drv.parent_path)) {
            $normParent = [IO.Path]::GetFullPath([string]$drv.parent_path).TrimEnd('\')
            if ($protectedSet.Contains($normParent) -or (-not $normParent.ToLowerInvariant().StartsWith($normCloneRoot + '\'))) {
                throw "ISOLATION ABORT: Disposable VM drive '$normPath' has differencing ParentPath '$normParent' pointing outside isolated clone root!"
            }
        }
        if ($drv.has_reparse_point) {
            throw "ISOLATION ABORT: Reparse point detected on disposable VM drive '$normPath'."
        }
    }
    return $true
}

function Test-GuestPreflightEligibility {
    param(
        [Parameter(Mandatory)]$PreflightObj,
        [Parameter(Mandatory)][ValidateSet('Win10', 'Win11')][string]$ExpectedGuest,
        [Parameter(Mandatory)][string]$ExpectedDisposableVmName,
        [Parameter(Mandatory)][string]$HostComputerName
    )
    $reasons = New-Object System.Collections.Generic.List[string]
    if ([string]$PreflightObj.manufacturer -ne 'Microsoft Corporation' -or [string]$PreflightObj.model -ne 'Virtual Machine') {
        $reasons.Add("Non-Hyper-V hardware detected ($($PreflightObj.manufacturer) / $($PreflightObj.model))")
    }
    if ([string]$PreflightObj.vm_name_param -ne $ExpectedDisposableVmName) {
        $reasons.Add("Guest Hyper-V VirtualMachineName '$($PreflightObj.vm_name_param)' != expected disposable clone '$ExpectedDisposableVmName'")
    }
    if ([string]$PreflightObj.computer_name -eq $HostComputerName) {
        $reasons.Add("Guest computer name matches physical host '$HostComputerName'")
    }
    if ([int]$PreflightObj.product_type -ne 1) {
        $reasons.Add("Unsupported Windows ProductType=$($PreflightObj.product_type) (expected Workstation=1)")
    }
    if ([string]$PreflightObj.os_architecture -notmatch '64') {
        $reasons.Add("Unsupported non-64-bit guest architecture '$($PreflightObj.os_architecture)'")
    }
    $build = [int]$PreflightObj.os_build
    if ($ExpectedGuest -eq 'Win11' -and $build -lt 22631) {
        $reasons.Add("Expected Windows 11 (build >= 22631), observed build $build ($($PreflightObj.os_caption))")
    }
    if ($ExpectedGuest -eq 'Win10' -and $build -ne 19045) {
        $reasons.Add("Expected Windows 10 22H2 (build 19045), observed build $build ($($PreflightObj.os_caption))")
    }
    if ($PreflightObj.pf_install_dir_exists) {
        $reasons.Add('Dirty guest baseline: C:\Program Files\PC Detective X already exists')
    }
    if ($PreflightObj.recovery_has_files) {
        $reasons.Add('Dirty guest baseline: C:\ProgramData\PCDetectiveX\Recovery already contains files')
    }
    if ($PreflightObj.upgrade_backup_exists) {
        $reasons.Add('Dirty guest baseline: C:\ProgramData\PCDetectiveX_UpgradeBackup already exists')
    }
    if ($PreflightObj.v7_uninstall_key_exists) {
        $reasons.Add('Dirty guest baseline: V7 Uninstall registry key already exists')
    }
    if (-not $PreflightObj.gaming_gate_clear) {
        $reasons.Add('Guest gaming/anti-cheat gate not clear')
    }
    if ([double]$PreflightObj.c_free_gb -lt 20.0) {
        $reasons.Add("Insufficient guest C: free space ($($PreflightObj.c_free_gb) GB < 20 GB)")
    }
    if ([string]$PreflightObj.vss_start_mode -eq 'Disabled' -or [string]$PreflightObj.vss_start_mode -eq 'Missing') {
        $reasons.Add("Guest VSS service unavailable ($($PreflightObj.vss_start_mode))")
    }
    if (-not [string]::IsNullOrWhiteSpace([string]$PreflightObj.safeboot_option)) {
        $reasons.Add("Guest is not in Normal boot mode (SAFEBOOT_OPTION=$($PreflightObj.safeboot_option))")
    }
    return [ordered]@{
        eligible = ($reasons.Count -eq 0)
        reasons  = $reasons.ToArray()
    }
}

function Test-FinalAcceptanceCompleteness {
    param(
        [Parameter(Mandatory)][object[]]$ScenarioRows,
        [Parameter(Mandatory)][bool]$ProtectedOriginalVmAuditPassed,
        [string]$FatalError = $null
    )
    $passCount    = @($ScenarioRows | Where-Object { $_.status -eq 'PASS' }).Count
    $failCount    = @($ScenarioRows | Where-Object { $_.status -eq 'FAIL' }).Count
    $blockedCount = @($ScenarioRows | Where-Object { $_.status -match '^(BLOCKED|PENDING)' }).Count
    $notRunCount  = @($ScenarioRows | Where-Object { $_.status -eq 'NOT_RUN' }).Count
    $all28 = (
        $ScenarioRows.Count -eq 28 -and
        $passCount -eq 28 -and
        $failCount -eq 0 -and
        $blockedCount -eq 0 -and
        $notRunCount -eq 0 -and
        $ProtectedOriginalVmAuditPassed -and
        [string]::IsNullOrWhiteSpace($FatalError)
    )
    $status = if (-not $ProtectedOriginalVmAuditPassed) {
        'FAILED_PROTECTED_VM_AUDIT'
    } elseif ($all28) {
        'COMPLETE_28_OF_28_PASS'
    } elseif (-not [string]::IsNullOrWhiteSpace($FatalError) -or $failCount -gt 0) {
        'FAILED'
    } else {
        'PARTIAL_INCOMPLETE'
    }
    return [ordered]@{
        total_scenarios                 = $ScenarioRows.Count
        passed                          = $passCount
        failed                          = $failCount
        blocked_or_pending              = $blockedCount
        not_run                         = $notRunCount
        protected_original_vm_audit_ok  = $ProtectedOriginalVmAuditPassed
        all_28_passed                   = $all28
        acceptance_status               = $status
    }
}

if ($Mode -eq 'LibraryOnly') {
    return
}

# Load trust-boundary library ONLY after checking file exists (for PlanOnly read-only introspection);
# in ExecuteVmAcceptance we verify the script's own path & ACLs BEFORE dot-sourcing any helper!
if (-not (Test-Path -LiteralPath $StagerLib -PathType Leaf)) {
    throw "SECURITY ABORT: Missing required trust-boundary helper '$StagerLib'."
}

$catalog = Get-Authoritative28ScenarioCatalog

if ($Mode -eq 'PlanOnly') {
    . $StagerLib -Mode LibraryOnly
    $isElevated = Test-CurrentProcessElevated
    $sysPwsh = Get-VerifiedSystemPowerShellPath
    $selfAudit = Get-PathTrustAudit -TargetPath $PSCommandPath
    $bundleVerified = $false
    $bundleErr = $null
    if (Test-Path -LiteralPath (Join-Path $ProtectedRoot 'Bundle\BUNDLE_MANIFEST.json') -PathType Leaf) {
        try {
            $null = Invoke-VerifyProtectedBundle -BundleRootDir $ProtectedRoot -ExpectedV7Sha $ExpectedInstallerSha256 -ExpectedV6Sha $ExpectedLegacyV6InstallerSha256 -ExpectedRev $ExpectedHostQaRevision
            $bundleVerified = $true
        } catch {
            $bundleErr = $_.Exception.Message
        }
    } else {
        $bundleErr = 'Protected administrator bundle is not yet staged under C:\ProgramData\PCDetectiveX_VmAcceptance\Bundle.'
    }
    $gameSafetyPath = Join-Path $ScriptDir 'game_safety.ps1'
    $activeGames = @()
    if (Test-Path -LiteralPath $gameSafetyPath -PathType Leaf) {
        . $gameSafetyPath
        $activeGames = @(Find-ActiveGamesOrAntiCheat)
    }
    $hvAdminMembers = @()
    try {
        $hvAdminMembers = @(Get-LocalGroupMember -Name 'Hyper-V Administrators' -ErrorAction Stop | ForEach-Object { [string]$_.Name })
    } catch {}

    $plan = [ordered]@{
        schema_version                  = 3
        mode                            = 'PlanOnly'
        zero_writes_performed           = $true
        guest                           = $Guest
        scenario_count                  = $catalog.Count
        scenarios                       = $catalog
        elevation_trust_boundary        = [ordered]@{
            current_script_path                 = $PSCommandPath
            current_script_trust_compliant      = $selfAudit.compliant
            current_script_trust_reasons        = $selfAudit.reasons
            execute_from_workspace_blocked      = (-not $selfAudit.compliant)
            protected_root                      = $ProtectedRoot
            protected_bundle_verified           = $bundleVerified
            protected_bundle_detail             = $bundleErr
            system_powershell_path              = $sysPwsh
            uses_no_exit_flag                   = $false
        }
        vm_isolation_architecture       = [ordered]@{
            protected_source_vm_name            = $ProtectedSourceVmName
            protected_source_vm_id              = $ProtectedSourceVmId
            protected_clean_checkpoint_name     = $ProtectedCleanCheckpointName
            protected_clean_checkpoint_id       = $ProtectedCleanCheckpointId
            original_vm_strictly_read_only      = $true
            clone_strategy                      = 'Read-only Export-VMSnapshot -> Import-VM -Copy -GenerateNewId -> Isolated VHDX under ProtectedRoot\DisposableVMs'
            disposable_vm_name_pattern          = "PCDX-$($Guest.ToUpperInvariant())-DISP-<runId8>"
            shared_or_passthrough_disks_allowed = $false
        }
        integrity_pins                  = [ordered]@{
            self_hashing_fallback_removed       = $true
            expected_host_qa_revision           = $ExpectedHostQaRevision
            expected_v7_installer_sha256        = $ExpectedInstallerSha256.ToUpperInvariant()
            expected_v6_installer_sha256        = $ExpectedLegacyV6InstallerSha256.ToUpperInvariant()
        }
        default_destructive_gates       = [ordered]@{
            vm12_hard_power_off_enabled         = (-not [bool]$SkipHardPowerOffVm12)
            vm13_safe_mode_enabled              = (-not [bool]$SkipSafeModeVm13)
            interactive_desktop_enabled         = (-not [bool]$SkipInteractiveDesktop)
        }
        gaming_gate_clear               = ($activeGames.Count -eq 0)
        active_games                    = $activeGames
        current_session_elevated        = $isElevated
        hyperv_admin_group_members      = $hvAdminMembers
    }
    Write-Output ($plan | ConvertTo-Json -Depth 7)
    exit 0
}

# =============================================================================
# PHASE 1: STRICT HOST ELEVATION TRUST BOUNDARY (BEFORE DOT-SOURCING ANYTHING!)
# =============================================================================
# Verify we are elevated AND executing directly from the protected administrator-controlled bundle
# BEFORE dot-sourcing any PowerShell dependency (including v7_stage_protected_vm_acceptance_bundle.ps1 and game_safety.ps1)!
$idNow = [Security.Principal.WindowsIdentity]::GetCurrent()
$prNow = New-Object Security.Principal.WindowsPrincipal($idNow)
if (-not $prNow.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'BLOCKED: ExecuteVmAcceptance requires an explicitly user-elevated Administrator session. Never bypass UAC.'
}

$normProtectedRoot = [IO.Path]::GetFullPath($ProtectedRoot).TrimEnd('\')
$progDataRoot = [IO.Path]::GetFullPath([Environment]::GetFolderPath('CommonApplicationData')).TrimEnd('\')
if (-not $normProtectedRoot.ToLowerInvariant().StartsWith($progDataRoot.ToLowerInvariant() + '\pcdetectivex_vmacceptance')) {
    throw "SECURITY ABORT: ProtectedRoot '$normProtectedRoot' MUST reside under '$progDataRoot\PCDetectiveX_VmAcceptance'."
}
$expectedSelfPath = Join-Path $normProtectedRoot 'Bundle\scripts\v7_run_hyperv_vm_acceptance.ps1'
$actualSelfPath   = [IO.Path]::GetFullPath($PSCommandPath)
if (-not $actualSelfPath.Equals($expectedSelfPath, [StringComparison]::OrdinalIgnoreCase)) {
    throw "SECURITY ABORT: Refusing elevated execution from untrusted script path '$actualSelfPath'. Stage and run strictly from '$expectedSelfPath'."
}
$expectedStagerPath = Join-Path $normProtectedRoot 'Bundle\scripts\v7_stage_protected_vm_acceptance_bundle.ps1'
if (-not (Test-Path -LiteralPath $expectedStagerPath -PathType Leaf)) {
    throw "SECURITY ABORT: Protected trust-boundary library missing at '$expectedStagerPath'."
}

# Pre-verify FULL ancestor chain, ACLs, reparse points, and manifest SHA-256 on stager library BEFORE dot-sourcing it!
$expectedManifestPath = Join-Path $normProtectedRoot 'Bundle\BUNDLE_MANIFEST.json'
if (-not (Test-Path -LiteralPath $expectedManifestPath -PathType Leaf)) {
    throw "SECURITY ABORT: Protected bundle manifest missing at '$expectedManifestPath'."
}
$privBootstrapSids = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
foreach ($preCheckTarget in @($expectedStagerPath, $expectedManifestPath, $actualSelfPath)) {
    $curCheck = $preCheckTarget.TrimEnd('\')
    while (-not [string]::IsNullOrWhiteSpace($curCheck) -and $curCheck -notmatch '^[A-Za-z]:$') {
        $itemCheck = Get-Item -LiteralPath $curCheck -Force -ErrorAction Stop
        if (($itemCheck.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "SECURITY ABORT: Reparse point detected in bootstrap chain at '$curCheck'."
        }
        $aclCheck = Get-Acl -LiteralPath $curCheck
        $ownerCheck = $aclCheck.GetOwner([Security.Principal.SecurityIdentifier]).Value
        if ($ownerCheck -notin $privBootstrapSids) {
            throw "SECURITY ABORT: Untrusted owner ($ownerCheck) in bootstrap chain at '$curCheck'."
        }
        $insideProtected = ($curCheck.ToLowerInvariant() -eq $normProtectedRoot.ToLowerInvariant()) -or ($curCheck.ToLowerInvariant().StartsWith($normProtectedRoot.ToLowerInvariant() + '\'))
        if ($insideProtected) {
            if (-not $aclCheck.AreAccessRulesProtected) {
                throw "SECURITY ABORT: Unprotected DACL (SE_DACL_PROTECTED=0) at '$curCheck'."
            }
            foreach ($r in $aclCheck.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
                if ($r.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow -and
                    $r.IdentityReference.Value -notin $privBootstrapSids -and
                    (([int]$r.FileSystemRights) -band [int]0x500D0156) -ne 0) {
                    throw "SECURITY ABORT: Non-admin write ACE present in bootstrap chain at '$curCheck'."
                }
            }
        }
        $pDir = Split-Path -Parent $curCheck
        if ([string]::IsNullOrWhiteSpace($pDir) -or $pDir -eq $curCheck) { break }
        $curCheck = $pDir.TrimEnd('\')
    }
}
$preManifest = (Get-Content -LiteralPath $expectedManifestPath -Raw) | ConvertFrom-Json -ErrorAction Stop
$expStagerHash = ([string]$preManifest.files_sha256.'scripts/v7_stage_protected_vm_acceptance_bundle.ps1').ToUpperInvariant()
$actStagerHash = (Get-FileHash -LiteralPath $expectedStagerPath -Algorithm SHA256).Hash.ToUpperInvariant()
if ($expStagerHash -notmatch '^[0-9A-F]{64}$' -or $actStagerHash -ne $expStagerHash) {
    throw "SECURITY ABORT: Protected stager library SHA-256 mismatch before dot-source (actual=$actStagerHash expected=$expStagerHash)."
}
$expSelfHash = ([string]$preManifest.files_sha256.'scripts/v7_run_hyperv_vm_acceptance.ps1').ToUpperInvariant()
$actSelfHash = (Get-FileHash -LiteralPath $actualSelfPath -Algorithm SHA256).Hash.ToUpperInvariant()
if ($expSelfHash -notmatch '^[0-9A-F]{64}$' -or $actSelfHash -ne $expSelfHash) {
    throw "SECURITY ABORT: Orchestrator script SHA-256 mismatch against protected manifest (actual=$actSelfHash expected=$expSelfHash)."
}

. $expectedStagerPath -Mode LibraryOnly

# Full cryptographic + ACL + ancestor + hardlink + reparse + Host QA verification of the entire protected bundle!
$bundle = Invoke-VerifyProtectedBundle `
    -BundleRootDir $normProtectedRoot `
    -ExpectedV7Sha $ExpectedInstallerSha256 `
    -ExpectedV6Sha $ExpectedLegacyV6InstallerSha256 `
    -ExpectedRev $ExpectedHostQaRevision

if (-not [string]::IsNullOrWhiteSpace($BundleManifestPath)) {
    $normMan = Assert-SafeNonTraversalAbsolutePath -PathValue $BundleManifestPath -Label 'BundleManifestPath'
    if (-not $normMan.Equals($bundle.manifest_path, [StringComparison]::OrdinalIgnoreCase)) {
        throw "SECURITY ABORT: BundleManifestPath '$normMan' does not match protected manifest '$($bundle.manifest_path)'."
    }
}

$sysPwsh = $bundle.system_powershell
$bundleDir = $bundle.bundle_dir
$reportsRoot = $bundle.reports_dir
$protectedTempRoot = $bundle.temp_dir
$dispVmRoot = $bundle.disposable_vms_dir
$hostQa = $bundle.host_qa
$expectedBinaryHashes = $hostQa.binary_hashes
$actualV7Sha = $bundle.verified_files['artifacts/PCDetectiveX-7.0.0-rc1-Setup.exe']
$actualV6Sha = $bundle.verified_files['artifacts/PCDetectiveX-6.17.0-exp-rc3-Setup.exe']

# ONLY NOW dot-source the hash-verified, ACL-verified protected game_safety.ps1!
. (Join-Path $bundleDir 'scripts\game_safety.ps1')

function Assert-HostGamingGateClear {
    param([string]$Context = 'preflight')
    $hits = @(Find-ActiveGamesOrAntiCheat)
    if ($hits.Count -gt 0) {
        throw "BLOCKED (GAMING SAFETY GATE / $Context): Active game or anti-cheat detected ($($hits -join ', ')). Aborting safely."
    }
}
Assert-HostGamingGateClear -Context 'pre-execution'

# Generate unique run ID and verify disposable VM name is distinct from protected source VM
$runId = [guid]::NewGuid().ToString('N')
$shortRun = $runId.Substring(0, 8).ToUpperInvariant()
$stamp = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
if ([string]::IsNullOrWhiteSpace($DisposableVmName)) {
    $DisposableVmName = "PCDX-$($Guest.ToUpperInvariant())-DISP-$shortRun"
}
Assert-DisposableTargetNotProtected -TargetVmName $DisposableVmName -SourceVmName $ProtectedSourceVmName -SourceVmId $ProtectedSourceVmId

# Create admin-only run report & temp directories strictly inside ProtectedRoot (NEVER $env:TEMP or C:\PCDX\VMs!)
$outGuestDir = Join-Path $reportsRoot "${Guest}_${stamp}_$shortRun"
$evDir       = Join-Path $outGuestDir 'evidence'
$runTempDir  = Join-Path $protectedTempRoot "run_$runId"
$runCloneDir = Join-Path $dispVmRoot "clone_$runId"
$adminDirSd  = New-Object System.Security.AccessControl.DirectorySecurity
$adminDirSd.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
foreach ($d in @($outGuestDir, $evDir, $runTempDir, $runCloneDir)) {
    [void][IO.Directory]::CreateDirectory($d, $adminDirSd)
}

# Initialize 28-scenario tracking (default NOT_RUN; NEVER auto-pass!)
$matrixState = [ordered]@{}
foreach ($item in $catalog) {
    $matrixState[$item.id] = [ordered]@{
        id              = $item.id
        group           = $item.group
        kind            = $item.kind
        phase           = $item.phase
        title           = $item.title
        status          = 'NOT_RUN'
        detail          = ''
        failure_reasons = @()
        evidence_file   = $null
        evidence_sha    = $null
    }
}
function Set-ScenarioResult {
    param(
        [Parameter(Mandatory)][string]$Id,
        [Parameter(Mandatory)][ValidateSet('PASS', 'FAIL', 'BLOCKED', 'PENDING_INTERACTIVE_DESKTOP', 'NOT_RUN')][string]$Status,
        [Parameter(Mandatory)][string]$Detail,
        [string[]]$FailureReasons = @(),
        [hashtable]$EvidenceData = $null
    )
    $matrixState[$Id].status = $Status
    $matrixState[$Id].detail = $Detail
    $matrixState[$Id].failure_reasons = @($FailureReasons)
    if ($null -ne $EvidenceData) {
        $envelope = [ordered]@{
            run_id             = $runId
            scenario_id        = $Id
            timestamp_utc      = [DateTime]::UtcNow.ToString('o')
            guest              = $Guest
            disposable_vm_name = $DisposableVmName
            disposable_vm_id   = if ($script:dispVmId) { $script:dispVmId } else { $null }
            verdict            = $Status
            detail             = $Detail
            failure_reasons    = @($FailureReasons)
            data               = $EvidenceData
        }
        $path = Join-Path $evDir "$Id.json"
        [IO.File]::WriteAllText($path, (($envelope | ConvertTo-Json -Depth 10) + "`r`n"), [Text.UTF8Encoding]::new($false))
        $sha = ([PcdxTrustBoundaryProbe]::InspectAndHashLockedReadOnly($path)).Sha256Upper
        $matrixState[$Id].evidence_file = $path
        $matrixState[$Id].evidence_sha  = $sha
    }
}

# =============================================================================
# PHASE 2: STRICT PROTECTED ORIGINAL-VM FINGERPRINTING & ISOLATED CLONE CREATION
# =============================================================================
Import-Module Hyper-V -ErrorAction Stop

function Get-ProtectedSourceVmFingerprint {
    param([string]$VmName, [string]$VmId, [string]$SnapName, [string]$SnapId)
    $allVms = @(Get-VM -ErrorAction Stop)
    $srcVmMatch = @($allVms | Where-Object { [string]$_.Name -eq $VmName })
    $allSnaps = if ($srcVmMatch.Count -eq 1) { @(Get-VMSnapshot -VM $srcVmMatch[0] -ErrorAction Stop) } else { @() }
    $sel = Test-ProtectedSourceCheckpointSelection `
        -Vms $allVms `
        -Snapshots $allSnaps `
        -ExpectedVmName $VmName `
        -ExpectedVmId $VmId `
        -ExpectedSnapName $SnapName `
        -ExpectedSnapId $SnapId

    $srcVm = $sel.source_vm
    $cleanSnap = $sel.checkpoint
    $drives = @(Get-VMHardDiskDrive -VM $srcVm -ErrorAction Stop | ForEach-Object {
        $p = [string]$_.Path
        $fi = if ($p -and (Test-Path -LiteralPath $p -PathType Leaf)) { Get-Item -LiteralPath $p -Force } else { $null }
        $vhdParent = $null
        if ($p -and (Test-Path -LiteralPath $p -PathType Leaf)) {
            try { $vhdParent = [string](Get-VHD -Path $p -ErrorAction Stop).ParentPath } catch {}
        }
        [ordered]@{
            path                = $p
            parent_path         = $vhdParent
            disk_number         = $_.DiskNumber
            size_bytes          = if ($fi) { [int64]$fi.Length } else { $null }
            last_write_time_utc = if ($fi) { $fi.LastWriteTimeUtc.ToString('o') } else { $null }
        }
    })
    $snapIds = @($allSnaps | ForEach-Object { [string]$_.Id } | Sort-Object)
    return [ordered]@{
        vm_object              = $srcVm
        checkpoint_object      = $cleanSnap
        vm_name                = [string]$srcVm.Name
        vm_id                  = [string]$srcVm.Id
        vm_state               = [string]$srcVm.State
        snapshot_count         = $allSnaps.Count
        snapshot_ids           = $snapIds
        clean_checkpoint       = [ordered]@{
            name                   = [string]$cleanSnap.Name
            id                     = [string]$cleanSnap.Id
            creation_time_utc      = $cleanSnap.CreationTime.ToUniversalTime().ToString('o')
            parent_snapshot_id     = if ($cleanSnap.ParentSnapshotId) { [string]$cleanSnap.ParentSnapshotId } else { $null }
            configuration_location = [string]$cleanSnap.ConfigurationLocation
        }
        hard_drives            = $drives
    }
}

$protectedBefore = Get-ProtectedSourceVmFingerprint `
    -VmName $ProtectedSourceVmName `
    -VmId $ProtectedSourceVmId `
    -SnapName $ProtectedCleanCheckpointName `
    -SnapId $ProtectedCleanCheckpointId

Write-Host "Protected original VM verified (READ-ONLY): $($protectedBefore.vm_name) ($($protectedBefore.vm_id)) | Checkpoint: $($protectedBefore.clean_checkpoint.name) ($($protectedBefore.clean_checkpoint.id))" -ForegroundColor Green

# Verify available disk capacity BEFORE exporting/cloning
$sourceDiskBytes = [int64]0
$protectedDiskPaths = New-Object System.Collections.Generic.List[string]
foreach ($d in $protectedBefore.hard_drives) {
    if ($d.path) { $protectedDiskPaths.Add([string]$d.path) }
    if ($d.parent_path) {
        $protectedDiskPaths.Add([string]$d.parent_path)
        if (Test-Path -LiteralPath $d.parent_path -PathType Leaf) {
            $sourceDiskBytes += [int64](Get-Item -LiteralPath $d.parent_path).Length
        }
    }
    if ($null -ne $d.size_bytes) { $sourceDiskBytes += [int64]$d.size_bytes }
}
$targetDriveLetter = $runCloneDir.Substring(0, 1)
$diskObj = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DeviceID='${targetDriveLetter}:'" -ErrorAction Stop
$freeBytes = [int64]$diskObj.FreeSpace
$requiredBytes = [Math]::Max([int64](60GB), [int64]([Math]::Ceiling($sourceDiskBytes * 2.5)))
if ($freeBytes -lt $requiredBytes) {
    throw "CAPACITY ABORT: Insufficient free space on ${targetDriveLetter}: (free=$([Math]::Round($freeBytes/1GB,2)) GB, required=$([Math]::Round($requiredBytes/1GB,2)) GB for isolated clone & checkpoints)."
}
Write-Host ("Disk capacity verified on {0}: {1:N2} GB free (required >= {2:N2} GB)." -f $targetDriveLetter, ($freeBytes/1GB), ($requiredBytes/1GB)) -ForegroundColor Green

# Disposable-only Hyper-V control helpers (refuse any target matching ProtectedSourceVmName or ProtectedSourceVmId!)
function Get-DisposableVmChecked {
    param([string]$TargetId)
    $v = Get-VM -Id $TargetId -ErrorAction Stop
    Assert-DisposableTargetNotProtected -TargetVmName ([string]$v.Name) -TargetVmId ([string]$v.Id) -SourceVmName $ProtectedSourceVmName -SourceVmId $ProtectedSourceVmId
    return $v
}
function Stop-DisposableVmForRestore {
    param([string]$TargetId)
    $v = Get-DisposableVmChecked -TargetId $TargetId
    $st = [string]$v.State
    if ($st -eq 'Saved') {
        Remove-VMSavedState -VM $v -ErrorAction Stop
    } elseif ($st -ne 'Off') {
        Stop-VM -VM $v -TurnOff -Force -ErrorAction Stop
    }
}
function Wait-DisposableVmHeartbeat {
    param([string]$TargetId, [int]$TimeoutMinutes = 4)
    $v = Get-DisposableVmChecked -TargetId $TargetId
    $dl = (Get-Date).AddMinutes($TimeoutMinutes)
    while ((Get-Date) -lt $dl) {
        $hb = Get-VMIntegrationService -VM $v -Name 'Heartbeat' -ErrorAction SilentlyContinue
        if ($hb -and $hb.PrimaryStatusDescription -eq 'OK') {
            Start-Sleep -Seconds 3
            return
        }
        Start-Sleep -Seconds 3
    }
    throw "Timed out waiting for Hyper-V Heartbeat on disposable clone '$($v.Name)' ($TargetId)."
}
function Restore-DisposableCheckpoint {
    param([string]$TargetId, [string]$SnapName)
    $v = Get-DisposableVmChecked -TargetId $TargetId
    $s = @(Get-VMSnapshot -VM $v -Name $SnapName -ErrorAction Stop) | Select-Object -First 1
    if ($null -eq $s) { throw "Disposable checkpoint '$SnapName' not found on '$($v.Name)'." }
    Stop-DisposableVmForRestore -TargetId $TargetId
    Restore-VMSnapshot -VMSnapshot $s -Confirm:$false -ErrorAction Stop
    Start-VM -VM $v -ErrorAction Stop
    Wait-DisposableVmHeartbeat -TargetId $TargetId
}
function Enable-DisposableGsiAndWait {
    param([string]$TargetId, [int]$TimeoutSeconds = 25)
    $v = Get-DisposableVmChecked -TargetId $TargetId
    $gsi = Get-VMIntegrationService -VM $v -Name 'Guest Service Interface' -ErrorAction Stop
    if (-not $gsi.Enabled) {
        Enable-VMIntegrationService -VM $v -Name 'Guest Service Interface' -ErrorAction Stop | Out-Null
    }
    $dl = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $dl) {
        $cur = Get-VMIntegrationService -VM $v -Name 'Guest Service Interface' -ErrorAction SilentlyContinue
        if ($cur -and $cur.Enabled -and $cur.PrimaryStatusDescription -eq 'OK') { return }
        Start-Sleep -Seconds 2
    }
}
function Stage-DisposableGuestAdminHelper {
    param([string]$TargetId)
    $v = Get-DisposableVmChecked -TargetId $TargetId
    $tmp = Join-Path $runTempDir ('guest_admin_helper_' + [guid]::NewGuid().ToString('N'))
    [void][IO.Directory]::CreateDirectory($tmp, $adminDirSd)
    try {
        $psPath = Join-Path $tmp 'create_guest_pcdx_admin.ps1'
        $cmdPath = Join-Path $tmp 'Create_Guest_pcdx_admin.cmd'
        $psBody = @'
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$cs = Get-CimInstance Win32_ComputerSystem
if ($cs.Manufacturer -ne 'Microsoft Corporation' -or $cs.Model -ne 'Virtual Machine') {
    Write-Host 'BLOCKED: This helper runs ONLY inside an approved Hyper-V disposable VM.' -ForegroundColor Red
    exit 1
}
do {
    $pw1 = Read-Host 'Enter a strong non-empty local password for .\pcdx_admin' -AsSecureString
    $pw2 = Read-Host 'Confirm password for .\pcdx_admin' -AsSecureString
    $b1 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($pw1)
    $b2 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($pw2)
    try {
        $s1 = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b1)
        $s2 = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b2)
        $ok = (-not [string]::IsNullOrEmpty($s1)) -and ($s1 -ceq $s2)
        if (-not $ok) { Write-Host 'Passwords did not match or were empty. Try again.' -ForegroundColor Yellow }
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b1)
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b2)
    }
} while (-not $ok)
if (-not (Get-LocalUser -Name 'pcdx_admin' -ErrorAction SilentlyContinue)) {
    New-LocalUser -Name 'pcdx_admin' -Password $pw1 -FullName 'PCDX Guest Admin' -PasswordNeverExpires:$false | Out-Null
} else {
    Set-LocalUser -Name 'pcdx_admin' -Password $pw1 | Out-Null
    Enable-LocalUser -Name 'pcdx_admin' | Out-Null
}
Add-LocalGroupMember -SID 'S-1-5-32-544' -Member 'pcdx_admin' -ErrorAction SilentlyContinue | Out-Null
$svc = Get-Service -Name 'vmicvmsession' -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -ne 'Running') { Start-Service -Name 'vmicvmsession' -ErrorAction SilentlyContinue | Out-Null }
Write-Host "SUCCESS: Local admin '.\pcdx_admin' is ready inside disposable VM '$env:COMPUTERNAME'." -ForegroundColor Green
'@
        $cmdBody = @'
@echo off
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -ExecutionPolicy Bypass -Command "$p = Start-Process -FilePath '%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe' -Verb RunAs -Wait -PassThru -ArgumentList '-NoLogo','-NoProfile','-ExecutionPolicy','Bypass','-File','C:\QA\create_guest_pcdx_admin.ps1'; exit $p.ExitCode"
'@
        [IO.File]::WriteAllText($psPath, $psBody, [Text.UTF8Encoding]::new($false))
        [IO.File]::WriteAllText($cmdPath, $cmdBody, [Text.UTF8Encoding]::new($false))
        Copy-VMFile -VM $v -SourcePath $psPath -DestinationPath 'C:\QA\create_guest_pcdx_admin.ps1' -FileSource Host -CreateFullPath -Force -ErrorAction Stop | Out-Null
        Copy-VMFile -VM $v -SourcePath $cmdPath -DestinationPath 'C:\Users\Public\Desktop\Create_Guest_pcdx_admin.cmd' -FileSource Host -CreateFullPath -Force -ErrorAction Stop | Out-Null
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}
function Connect-DisposableVmAdminSession {
    param([string]$TargetId)
    $v = Get-DisposableVmChecked -TargetId $TargetId
    $staged = $false
    for ($attempt = 1; $attempt -le 2; $attempt++) {
        Write-Host ''
        Write-Host "=== DISPOSABLE CLONE CREDENTIALS ($($v.Name) / $Guest — Attempt $attempt/2) ===" -ForegroundColor Yellow
        $rawCred = Get-Credential -UserName '.\pcdx_admin' -Message "Enter local Administrator credentials inside DISPOSABLE clone '$($v.Name)' (original '$ProtectedSourceVmName' is untouched)"
        if ($null -eq $rawCred) { throw 'CredentialCancelled: Guest Administrator credential prompt cancelled (original VM untouched).' }
        $rawUser = $rawCred.UserName.Trim()
        $hostPrefix = "$($env:COMPUTERNAME)\"
        if ($rawUser.StartsWith($hostPrefix, [StringComparison]::OrdinalIgnoreCase)) {
            $rawUser = '.\' + $rawUser.Substring($hostPrefix.Length).Trim()
        } elseif ($rawUser -notmatch '[\\@]') {
            $rawUser = '.\' + $rawUser
        }
        $cred = New-Object System.Management.Automation.PSCredential($rawUser, $rawCred.Password)
        try {
            $s = New-PSSession -VMId $v.Id -Credential $cred -ErrorAction Stop
            return [ordered]@{ session = $s; credential = $cred }
        } catch {
            $errMsg = $_.Exception.Message
            Write-Warning "PowerShell Direct login failed on Attempt $attempt/2 for '$rawUser': $errMsg"
            if ($attempt -ge 2) {
                throw "PowerShell Direct authentication failed after 2 attempts on disposable clone '$($v.Name)': $errMsg"
            }
            if (-not $staged) {
                Stage-DisposableGuestAdminHelper -TargetId $TargetId
                $staged = $true
                Write-Host 'HELPER STAGED ON DISPOSABLE VM DESKTOP: Create_Guest_pcdx_admin.cmd' -ForegroundColor Yellow
                Write-Host "Open VMConnect for '$($v.Name)', run Create_Guest_pcdx_admin.cmd, set .\pcdx_admin password, then press ENTER." -ForegroundColor Yellow
                $null = Read-Host 'Press ENTER after creating .\pcdx_admin inside the disposable VM'
            }
        }
    }
}

$script:dispVmId = $null
$dispVm = $null
$fatalRunError = $null
$cloneIsolationAudit = $null
$guestPreflightAudit = $null
$cleanBaseSnap      = "DISP_CLEAN_BASE_$shortRun"
$installedBaseSnap  = "DISP_INSTALLED_BASE_$shortRun"
$postRecoverySnap   = "DISP_POST_RECOVERY_$shortRun"
$preSafeModeSnap    = "DISP_PRE_SAFEMODE_$shortRun"
$stagingZip         = Join-Path $runTempDir "stage_$runId.zip"
$guestRunDir        = "C:\QA\runs\$runId"

try {
    # Export protected clean snapshot READ-ONLY & import as an isolated disposable clone VM (-Copy -GenerateNewId)
    $exportDir   = Join-Path $runCloneDir 'export'
    $cloneVmDir  = Join-Path $runCloneDir 'vm'
    $cloneVhdDir = Join-Path $runCloneDir 'vhd'
    $cloneSnapDir = Join-Path $runCloneDir 'snapshots'
    foreach ($d in @($exportDir, $cloneVmDir, $cloneVhdDir, $cloneSnapDir)) {
        [void][IO.Directory]::CreateDirectory($d, $adminDirSd)
    }

    Write-Host "Exporting protected checkpoint '$ProtectedCleanCheckpointName' READ-ONLY (never mutates '$ProtectedSourceVmName')..." -ForegroundColor Cyan
    Export-VMSnapshot -VMSnapshot $protectedBefore.checkpoint_object -Path $exportDir -ErrorAction Stop

    $exportedVmcx = @(Get-ChildItem -LiteralPath $exportDir -Recurse -Filter '*.vmcx' -File -ErrorAction Stop)
    if ($exportedVmcx.Count -ne 1) {
        throw "ISOLATION ABORT: Expected exactly 1 exported .vmcx file, found $($exportedVmcx.Count)."
    }

    Write-Host "Importing isolated disposable clone VM '$DisposableVmName' with new VMId and isolated VHDX..." -ForegroundColor Cyan
    $imported = Import-VM -Path $exportedVmcx[0].FullName -Copy -GenerateNewId `
        -VhdDestinationPath $cloneVhdDir `
        -VirtualMachinePath $cloneVmDir `
        -SnapshotFilePath $cloneSnapDir `
        -SmartPagingFilePath $cloneVmDir -ErrorAction Stop
    Rename-VM -VM $imported -NewName $DisposableVmName -ErrorAction Stop
    $dispVm = Get-VM -Id $imported.Id -ErrorAction Stop
    $script:dispVmId = [string]$dispVm.Id

    # Remove intermediate export copy once isolated import succeeded to save space
    Remove-Item -LiteralPath $exportDir -Recurse -Force -ErrorAction SilentlyContinue

    # Disconnect any inherited DVD/ISO from the disposable clone so no host ISO path is shared
    foreach ($dvd in @(Get-VMDvdDrive -VM $dispVm -ErrorAction SilentlyContinue)) {
        if ($dvd.Path) { Set-VMDvdDrive -VMDvdDrive $dvd -Path $null -ErrorAction SilentlyContinue }
    }

    # Verify strict disk & VMId isolation BEFORE starting the disposable clone!
    $dispDriveModels = @(Get-VMHardDiskDrive -VM $dispVm -ErrorAction Stop | ForEach-Object {
        $dp = [string]$_.Path
        $pp = $null
        if ($dp -and (Test-Path -LiteralPath $dp -PathType Leaf)) {
            $pp = [string](Get-VHD -Path $dp -ErrorAction Stop).ParentPath
        }
        [ordered]@{
            path              = $dp
            parent_path       = $pp
            disk_number       = $_.DiskNumber
            has_reparse_point = if ($dp) { Test-HasReparsePointInChain -TargetPath $dp } else { $false }
        }
    })
    $null = Assert-DisposableDiskIsolationModel `
        -DisposableVmId $script:dispVmId `
        -DisposableVmName ([string]$dispVm.Name) `
        -SourceVmId $protectedBefore.vm_id `
        -SourceVmName $protectedBefore.vm_name `
        -ExpectedCloneVhdRoot $cloneVhdDir `
        -ProtectedSourceDiskPaths $protectedDiskPaths.ToArray() `
        -DisposableDrives $dispDriveModels

    $cloneIsolationAudit = [ordered]@{
        disposable_vm_name         = [string]$dispVm.Name
        disposable_vm_id           = $script:dispVmId
        protected_source_vm_name   = $protectedBefore.vm_name
        protected_source_vm_id     = $protectedBefore.vm_id
        clone_vhd_root             = $cloneVhdDir
        disposable_drives          = $dispDriveModels
        isolation_verified         = $true
    }
    [IO.File]::WriteAllText((Join-Path $evDir '00_disposable_clone_isolation.json'), (($cloneIsolationAudit | ConvertTo-Json -Depth 6) + "`r`n"), [Text.UTF8Encoding]::new($false))
    Write-Host "Disposable clone isolated & verified: $($dispVm.Name) ($($script:dispVmId)), drives=$($dispDriveModels.Count), shared_disks=0." -ForegroundColor Green

    # Boot disposable clone ONLY (clear any exported saved state on the disposable clone first if present)
    if ($dispVm.State -eq 'Saved') { Remove-VMSavedState -VM $dispVm -ErrorAction Stop }
    if ((Get-VM -Id $dispVm.Id).State -ne 'Running') {
        Start-VM -VM $dispVm -ErrorAction Stop
    }
    Wait-DisposableVmHeartbeat -TargetId $script:dispVmId
    Enable-DisposableGsiAndWait -TargetId $script:dispVmId

    $conn = Connect-DisposableVmAdminSession -TargetId $script:dispVmId
    $guestAdminCred = $conn.credential
    $initSess = $conn.session

    # =========================================================================
    # PHASE 3: STRICT READ-ONLY GUEST IDENTITY & CLEAN-STATE VERIFICATION BEFORE ANY WRITES!
    # =========================================================================
    Write-Host '=== PHASE 3: Read-Only Guest Identity & Clean-State Verification (ZERO writes yet) ===' -ForegroundColor Cyan
    try {
        $rawGuestPre = Invoke-Command -Session $initSess -ScriptBlock {
            Set-StrictMode -Version Latest
            $ErrorActionPreference = 'Stop'
            $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
            $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
            $bios = Get-CimInstance Win32_BIOS -ErrorAction Stop
            $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
            $vmParam = Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters' -Name VirtualMachineName -ErrorAction SilentlyContinue
            $cVol = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'" -ErrorAction Stop
            $vss = Get-CimInstance Win32_Service -Filter "Name='VSS'" -ErrorAction SilentlyContinue
            $sched = Get-CimInstance Win32_Service -Filter "Name='Schedule'" -ErrorAction SilentlyContinue
            $recDir = "$env:ProgramData\PCDetectiveX\Recovery"
            $recCount = if (Test-Path -LiteralPath $recDir -PathType Container) { @(Get-ChildItem -LiteralPath $recDir -File -ErrorAction SilentlyContinue).Count } else { 0 }
            $srReg = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore' -ErrorAction SilentlyContinue
            $rpCount = try { @(Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop).Count } catch { -1 }
            $procPat = '(?i)^(rob[ _-]?run.*|easyanticheat.*|vgc|vgtray|vanguard.*|faceit.*|beservice.*|bedaisy|battleye.*|ricochet.*|eaanticheat.*)$'
            $activeProcs = @(Get-Process -ErrorAction Stop | Where-Object { $_.ProcessName -match $procPat } | ForEach-Object { $_.ProcessName })
            $localUsers = @(Get-LocalUser -ErrorAction SilentlyContinue | Select-Object Name, Enabled, PrincipalSource)
            return [ordered]@{
                zero_writes_performed   = $true
                computer_name           = [string]$env:COMPUTERNAME
                authenticated_user      = "$env:USERDOMAIN\$env:USERNAME"
                manufacturer            = [string]$cs.Manufacturer
                model                   = [string]$cs.Model
                bios_manufacturer       = [string]$bios.Manufacturer
                vm_name_param           = [string]$vmParam
                os_caption              = [string]$os.Caption
                os_version              = [string]$os.Version
                os_build                = [int]$os.BuildNumber
                os_architecture         = [string]$os.OSArchitecture
                product_type            = [int]$os.ProductType
                display_version         = if ($cv -and $cv.PSObject.Properties['DisplayVersion']) { [string]$cv.DisplayVersion } else { '' }
                ubr                     = if ($cv -and $cv.PSObject.Properties['UBR']) { [int]$cv.UBR } else { 0 }
                c_filesystem            = [string]$cVol.FileSystem
                c_free_gb               = [Math]::Round(([double]$cVol.FreeSpace / 1GB), 2)
                pf_install_dir_exists   = [bool](Test-Path -LiteralPath "$env:ProgramFiles\PC Detective X")
                recovery_has_files      = ($recCount -gt 0)
                upgrade_backup_exists   = [bool](Test-Path -LiteralPath "$env:ProgramData\PCDetectiveX_UpgradeBackup")
                v7_uninstall_key_exists = [bool](Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{E9C4B812-3D71-4A95-8B2E-7F04C91A5E70}_is1')
                gaming_gate_clear       = ($activeProcs.Count -eq 0)
                active_game_procs       = $activeProcs
                vss_start_mode          = if ($vss) { [string]$vss.StartMode } else { 'Missing' }
                schedule_start_mode     = if ($sched) { [string]$sched.StartMode } else { 'Missing' }
                safeboot_option         = if ($env:SAFEBOOT_OPTION) { [string]$env:SAFEBOOT_OPTION } else { '' }
                existing_rp_count       = $rpCount
                has_git                 = [bool](Get-Command git -ErrorAction SilentlyContinue)
                local_users             = $localUsers
                sr_rp_session_interval  = if ($srReg -and $srReg.PSObject.Properties['RPSessionInterval']) { [int]$srReg.RPSessionInterval } else { 0 }
            }
        }
        $elig = Test-GuestPreflightEligibility `
            -PreflightObj $rawGuestPre `
            -ExpectedGuest $Guest `
            -ExpectedDisposableVmName $DisposableVmName `
            -HostComputerName $env:COMPUTERNAME

        $guestPreflightAudit = [ordered]@{
            run_id      = $runId
            checked_utc = [DateTime]::UtcNow.ToString('o')
            eligible    = $elig.eligible
            reasons     = $elig.reasons
            observed    = $rawGuestPre
        }
        [IO.File]::WriteAllText((Join-Path $evDir '00_guest_readonly_preflight.json'), (($guestPreflightAudit | ConvertTo-Json -Depth 7) + "`r`n"), [Text.UTF8Encoding]::new($false))
        if (-not $elig.eligible) {
            throw "GUEST PREFLIGHT ABORT (ZERO GUEST WRITES PERFORMED): $($elig.reasons -join '; ')"
        }
        Write-Host "Guest identity & clean state VERIFIED (0 writes): $($rawGuestPre.os_caption) build $($rawGuestPre.os_build) ($($rawGuestPre.display_version)), C: $($rawGuestPre.c_free_gb) GB free, git=$($rawGuestPre.has_git)." -ForegroundColor Green

        # =====================================================================
        # PHASE 4: STAGE CRYPTOGRAPHICALLY VERIFIED BUNDLE FROM PROTECTED ROOT ONLY (ZERO WORKSPACE READS!)
        # =====================================================================
        $stageDir = Join-Path $runTempDir 'payload'
        $stageScripts = Join-Path $stageDir 'scripts'
        [void][IO.Directory]::CreateDirectory($stageDir, $adminDirSd)
        [void][IO.Directory]::CreateDirectory($stageScripts, $adminDirSd)

        $guestExpectedHashes = [ordered]@{}
        foreach ($rel in @(
            'scripts/game_safety.ps1',
            'scripts/v7_harden_install_acl.ps1',
            'scripts/v7_vm_installer_acceptance.ps1',
            'scripts/v7_vm_acceptance_harness.ps1',
            'scripts/v7_release_qa.ps1'
        )) {
            $src = Join-Path $bundleDir ($rel -replace '/', '\')
            $audit = [PcdxTrustBoundaryProbe]::InspectAndHashLockedReadOnly($src)
            if ($audit.Sha256Upper -ne $bundle.verified_files[$rel]) {
                throw "INTEGRITY ABORT: Protected bundle script '$rel' changed before staging!"
            }
            Copy-Item -LiteralPath $src -Destination (Join-Path $stageDir ($rel -replace '/', '\')) -Force
            $guestExpectedHashes[$rel] = $audit.Sha256Upper
        }
        foreach ($pair in @(
            @{ rel = 'PCDetectiveX-7.0.0-rc1-Setup.exe'; bRel = 'artifacts/PCDetectiveX-7.0.0-rc1-Setup.exe'; exp = $actualV7Sha },
            @{ rel = 'PCDetectiveX-6.17.0-exp-rc3-Setup.exe'; bRel = 'artifacts/PCDetectiveX-6.17.0-exp-rc3-Setup.exe'; exp = $actualV6Sha },
            @{ rel = 'host_report.json'; bRel = 'artifacts/host_report.json'; exp = $bundle.verified_files['artifacts/host_report.json'] }
        )) {
            $src = Join-Path $bundleDir ($pair.bRel -replace '/', '\')
            $audit = [PcdxTrustBoundaryProbe]::InspectAndHashLockedReadOnly($src)
            if ($audit.Sha256Upper -ne $pair.exp) {
                throw "INTEGRITY ABORT: Protected artifact '$($pair.bRel)' changed before staging!"
            }
            Copy-Item -LiteralPath $src -Destination (Join-Path $stageDir $pair.rel) -Force
            $guestExpectedHashes[$pair.rel] = $audit.Sha256Upper
        }
        Compress-Archive -Path (Join-Path $stageDir '*') -DestinationPath $stagingZip -CompressionLevel Optimal
        Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
        $stageZipSha = ([PcdxTrustBoundaryProbe]::InspectAndHashLockedReadOnly($stagingZip)).Sha256Upper

        Write-Host "Transferring verified bundle (SHA256=$stageZipSha) to disposable clone '$DisposableVmName'..." -ForegroundColor Cyan
        Copy-VMFile -VM $dispVm -SourcePath $stagingZip -DestinationPath "$guestRunDir\stage.zip" -FileSource Host -CreateFullPath -Force -ErrorAction Stop

        # Baseline prep inside disposable guest: verify stage.zip + every extracted file SHA-256 BEFORE any setup!
        $basePrep = Invoke-Command -Session $initSess -ArgumentList $guestRunDir, $stageZipSha, $guestExpectedHashes -ScriptBlock {
            param($RunDir, $ExpectedZipSha, $ExpectedFileHashes)
            Set-StrictMode -Version Latest
            $ErrorActionPreference = 'Stop'

            $zipPath = Join-Path $RunDir 'stage.zip'
            $actualZipSha = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToUpperInvariant()
            if ($actualZipSha -ne $ExpectedZipSha) {
                throw "GUEST INTEGRITY ABORT: stage.zip SHA-256 mismatch (actual=$actualZipSha expected=$ExpectedZipSha)"
            }
            $workDir = Join-Path $RunDir 'work'
            New-Item -ItemType Directory -Path $workDir -Force | Out-Null
            Expand-Archive -LiteralPath $zipPath -DestinationPath $workDir -Force

            foreach ($rel in $ExpectedFileHashes.Keys) {
                $fp = Join-Path $workDir ($rel -replace '/', '\')
                if (-not (Test-Path -LiteralPath $fp -PathType Leaf)) {
                    throw "GUEST INTEGRITY ABORT: Extracted file missing: $rel"
                }
                $h = (Get-FileHash -LiteralPath $fp -Algorithm SHA256).Hash.ToUpperInvariant()
                if ($h -ne $ExpectedFileHashes[$rel]) {
                    throw "GUEST INTEGRITY ABORT: Extracted file SHA-256 mismatch for '$rel' (actual=$h expected=$($ExpectedFileHashes[$rel]))"
                }
            }

            # Ensure isolated standard user pcdx_user with SeBatchLogonRight
            $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
            $bytes = New-Object byte[] 18
            $rng.GetBytes($bytes)
            $stdPw = 'Pcdx!9' + [Convert]::ToBase64String($bytes).Replace('+','A').Replace('/','B').Replace('=','7')
            $secPw = ConvertTo-SecureString $stdPw -AsPlainText -Force
            if (-not (Get-LocalUser -Name 'pcdx_user' -ErrorAction SilentlyContinue)) {
                New-LocalUser -Name 'pcdx_user' -Password $secPw -FullName 'PCDX Standard Test User' | Out-Null
                Add-LocalGroupMember -SID 'S-1-5-32-545' -Member 'pcdx_user' -ErrorAction SilentlyContinue
            } else {
                Set-LocalUser -Name 'pcdx_user' -Password $secPw | Out-Null
                Enable-LocalUser -Name 'pcdx_user' | Out-Null
            }
            $stdUser = Get-LocalUser -Name 'pcdx_user' -ErrorAction Stop
            if (-not ('PcdxGuestBatchLogon' -as [type])) {
                Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;

public static class PcdxGuestBatchLogon {
    [StructLayout(LayoutKind.Sequential)]
    private struct LSA_UNICODE_STRING { public ushort Length; public ushort MaximumLength; public IntPtr Buffer; }
    [StructLayout(LayoutKind.Sequential)]
    private struct LSA_OBJECT_ATTRIBUTES { public int Length; public IntPtr RootDirectory; public IntPtr ObjectName; public uint Attributes; public IntPtr SecurityDescriptor; public IntPtr SecurityQualityOfService; }
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint LsaOpenPolicy(IntPtr SystemName, ref LSA_OBJECT_ATTRIBUTES ObjectAttributes, uint DesiredAccess, out IntPtr PolicyHandle);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint LsaAddAccountRights(IntPtr PolicyHandle, IntPtr AccountSid, ref LSA_UNICODE_STRING UserRights, uint CountOfRights);
    [DllImport("advapi32.dll")]
    private static extern uint LsaClose(IntPtr ObjectHandle);
    [DllImport("advapi32.dll")]
    private static extern uint LsaNtStatusToWinError(uint Status);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool LogonUserW(string lpszUsername, string lpszDomain, string lpszPassword, int dwLogonType, int dwLogonProvider, out IntPtr phToken);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    public static void GrantSeBatchLogonRight(string sidString) {
        var sid = new SecurityIdentifier(sidString);
        byte[] sidBytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(sidBytes, 0);
        var attr = new LSA_OBJECT_ATTRIBUTES { Length = Marshal.SizeOf(typeof(LSA_OBJECT_ATTRIBUTES)) };
        IntPtr policy = IntPtr.Zero;
        uint st = LsaOpenPolicy(IntPtr.Zero, ref attr, 0x00000810u, out policy);
        if (st != 0) throw new Win32Exception((int)LsaNtStatusToWinError(st), "LsaOpenPolicy failed");
        var sidHandle = GCHandle.Alloc(sidBytes, GCHandleType.Pinned);
        IntPtr strPtr = IntPtr.Zero;
        try {
            const string right = "SeBatchLogonRight";
            strPtr = Marshal.StringToHGlobalUni(right);
            var lus = new LSA_UNICODE_STRING { Length = (ushort)(right.Length * 2), MaximumLength = (ushort)((right.Length + 1) * 2), Buffer = strPtr };
            st = LsaAddAccountRights(policy, sidHandle.AddrOfPinnedObject(), ref lus, 1);
            if (st != 0) throw new Win32Exception((int)LsaNtStatusToWinError(st), "LsaAddAccountRights failed");
        } finally {
            if (strPtr != IntPtr.Zero) Marshal.FreeHGlobal(strPtr);
            sidHandle.Free();
            LsaClose(policy);
        }
    }
    public static int VerifyBatchLogon(string user, string domain, string password) {
        IntPtr tok = IntPtr.Zero;
        bool ok = LogonUserW(user, domain, password, 4, 0, out tok);
        if (!ok) return Marshal.GetLastWin32Error();
        if (tok != IntPtr.Zero) CloseHandle(tok);
        return 0;
    }
}
'@
            }
            [PcdxGuestBatchLogon]::GrantSeBatchLogonRight($stdUser.SID.Value)
            $batchRc = [PcdxGuestBatchLogon]::VerifyBatchLogon('pcdx_user', $env:COMPUTERNAME, $stdPw)
            if ($batchRc -ne 0) { throw "Win32 LogonUserW(LOGON32_LOGON_BATCH) failed for pcdx_user (win32=$batchRc)" }
            $schedSvc = Get-Service -Name 'Schedule' -ErrorAction SilentlyContinue
            if ($schedSvc -and $schedSvc.Status -ne 'Running') { Start-Service -Name 'Schedule' -ErrorAction SilentlyContinue }

            # Enable System Protection on C: (NEVER touches SystemRestorePointCreationFrequency!)
            Enable-ComputerRestore -Drive 'C:\'
            $prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
            try {
                & "$env:SystemRoot\System32\vssadmin.exe" Resize ShadowStorage /For=C: /On=C: /MaxSize=10% 2>&1 | Out-Null
                if ($LASTEXITCODE -ne 0) {
                    & "$env:SystemRoot\System32\vssadmin.exe" Add ShadowStorage /For=C: /On=C: /MaxSize=10% 2>&1 | Out-Null
                }
            } finally { $ErrorActionPreference = $prevEap }

            return [ordered]@{
                verified_file_count = $ExpectedFileHashes.Count
                std_user_sid        = [string]$stdUser.SID.Value
                std_user_pw         = $stdPw
                batch_logon_rc      = $batchRc
            }
        }
        $stdUserPwPlain = $basePrep.std_user_pw
        $stdUserSid     = $basePrep.std_user_sid
        Write-Host "Disposable guest baseline verified ($($basePrep.verified_file_count) files hash-matched inside guest, pcdx_user SID=$stdUserSid)." -ForegroundColor Green
    } finally {
        Remove-PSSession $initSess -ErrorAction SilentlyContinue
    }

    Checkpoint-VM -VM $dispVm -SnapshotName $cleanBaseSnap -ErrorAction Stop

    # =========================================================================
    # PHASE A: Pre-Install Security Gates & Verified Legacy v6 -> V7 Upgrade
    #          (INST-03 install, INST-04, INST-11, INST-08)
    # =========================================================================
    Write-Host '=== PHASE A: Pre-Install Security Gates (INST-03 install, INST-04, INST-11, INST-08) ===' -ForegroundColor Cyan
    $sess = New-PSSession -VMId $dispVm.Id -Credential $guestAdminCred -ErrorAction Stop
    try {
        $phaseA1 = Invoke-Command -Session $sess -ArgumentList $guestRunDir, $actualV7Sha -ScriptBlock {
            param($RunDir, $ExpV7Sha)
            Set-StrictMode -Version Latest
            $ErrorActionPreference = 'Stop'
            $workDir = Join-Path $RunDir 'work'
            $setup   = Join-Path $workDir 'PCDetectiveX-7.0.0-rc1-Setup.exe'
            $pfDir   = "$env:ProgramFiles\PC Detective X"
            if ((Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash.ToUpperInvariant() -ne $ExpV7Sha) { throw 'V7 setup hash mismatch' }

            # INST-03 (install): active dummy 'Rob Run.exe' -> verify non-zero exit + zero PF created + Setup log InitializeSetup=False
            $stubDir = Join-Path $workDir 'game_stub'
            New-Item -ItemType Directory -Path $stubDir -Force | Out-Null
            $stubExe = Join-Path $stubDir 'Rob Run.exe'
            Copy-Item -LiteralPath "$env:SystemRoot\System32\timeout.exe" -Destination $stubExe -Force
            $stubProc = Start-Process -FilePath $stubExe -ArgumentList @('/T','120','/NOBREAK') -WindowStyle Hidden -PassThru
            Start-Sleep -Seconds 1
            $log03i = Join-Path $RunDir 'inst03_install_setup.log'
            try {
                $stubAlive = [bool](Get-Process -Id $stubProc.Id -ErrorAction SilentlyContinue)
                $pBlock = Start-Process -FilePath $setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART',"/LOG=$log03i") -Wait -PassThru
                $log03Text = if (Test-Path -LiteralPath $log03i) { Get-Content -LiteralPath $log03i -Raw } else { '' }
                $gateLogged = ($log03Text -match 'InitializeSetup returned False')
                $inst03Install = [ordered]@{
                    stub_pid        = $stubProc.Id
                    stub_verified   = $stubAlive
                    exit_code       = $pBlock.ExitCode
                    pf_dir_created  = (Test-Path -LiteralPath $pfDir)
                    gate_logged     = $gateLogged
                    pass            = ($stubAlive -and $pBlock.ExitCode -ne 0 -and (-not (Test-Path -LiteralPath $pfDir)) -and $gateLogged)
                }
            } finally {
                if (-not $stubProc.HasExited) { Stop-Process -Id $stubProc.Id -Force -ErrorAction SilentlyContinue }
                Remove-Item -LiteralPath $stubDir -Recurse -Force -ErrorAction SilentlyContinue
            }

            # INST-04: Pre-planted NTFS directory junction -> non-zero exit + 0 files written + Setup log proves reparse abort
            $jTarget = Join-Path $workDir 'junction_target'
            New-Item -ItemType Directory -Path $jTarget -Force | Out-Null
            & "$env:SystemRoot\System32\cmd.exe" /c "mklink /J `"$pfDir`" `"$jTarget`"" | Out-Null
            $log04 = Join-Path $RunDir 'inst04_junction_setup.log'
            try {
                $isReparse = (((Get-Item -LiteralPath $pfDir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)
                $pJunc = Start-Process -FilePath $setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART',"/LOG=$log04") -Wait -PassThru
                $targetFiles = @(Get-ChildItem -LiteralPath $jTarget -Recurse -File -ErrorAction SilentlyContinue)
                $log04Text = if (Test-Path -LiteralPath $log04) { Get-Content -LiteralPath $log04 -Raw } else { '' }
                $reparseLogged = ($log04Text -match '(?i)symbolic link|directory junction|PrepareToInstall failed')
                $inst04 = [ordered]@{
                    junction_planted  = $isReparse
                    exit_code         = $pJunc.ExitCode
                    target_file_count = $targetFiles.Count
                    reparse_logged    = $reparseLogged
                    pass              = ($isReparse -and $pJunc.ExitCode -ne 0 -and $targetFiles.Count -eq 0 -and $reparseLogged)
                }
            } finally {
                if (Test-Path -LiteralPath $pfDir) { [IO.Directory]::Delete($pfDir, $false) }
                Remove-Item -LiteralPath $jTarget -Recurse -Force -ErrorAction SilentlyContinue
            }

            # INST-11: Fresh partial-install failure quarantine -> permissive AuditDir causes HardenAndVerify fail -> exit 1 & worker quarantined
            $auditDir = "$env:ProgramData\PCDetectiveX_Audit"
            if (Test-Path -LiteralPath $auditDir) { Remove-Item -LiteralPath $auditDir -Recurse -Force }
            New-Item -ItemType Directory -Path $auditDir -Force | Out-Null
            & "$env:SystemRoot\System32\icacls.exe" $auditDir /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null
            $log11 = Join-Path $RunDir 'inst11_partial_setup.log'
            $pFail = Start-Process -FilePath $setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART',"/LOG=$log11") -Wait -PassThru
            $workerExists = Test-Path -LiteralPath (Join-Path $pfDir 'pcdx-optimizer-worker.exe')
            $auditJsonWritten = Test-Path -LiteralPath (Join-Path $auditDir 'v7_install_acl_audit.json')
            $log11Text = if (Test-Path -LiteralPath $log11) { Get-Content -LiteralPath $log11 -Raw } else { '' }
            $workerExtractedFirst = ($log11Text -match '(?i)pcdx-optimizer-worker\.exe')
            $inst11 = [ordered]@{
                exit_code                 = $pFail.ExitCode
                worker_extracted_first    = $workerExtractedFirst
                worker_quarantined_absent = (-not $workerExists)
                audit_json_blocked        = (-not $auditJsonWritten)
                pass                      = ($pFail.ExitCode -eq 1 -and $workerExtractedFirst -and (-not $workerExists) -and (-not $auditJsonWritten))
            }

            return [ordered]@{ inst03_install = $inst03Install; inst04 = $inst04; inst11 = $inst11 }
        }
        Set-ScenarioResult -Id 'INST-04' -Status $(if ($phaseA1.inst04.pass) { 'PASS' } else { 'FAIL' }) -Detail "exit=$($phaseA1.inst04.exit_code), files=$($phaseA1.inst04.target_file_count), logged=$($phaseA1.inst04.reparse_logged)" -EvidenceData $phaseA1.inst04
        Set-ScenarioResult -Id 'INST-11' -Status $(if ($phaseA1.inst11.pass) { 'PASS' } else { 'FAIL' }) -Detail "exit=$($phaseA1.inst11.exit_code), extracted=$($phaseA1.inst11.worker_extracted_first), quarantined=$($phaseA1.inst11.worker_quarantined_absent), audit_blocked=$($phaseA1.inst11.audit_json_blocked)" -EvidenceData $phaseA1.inst11
        $inst03InstallEv = $phaseA1.inst03_install
    } finally {
        Remove-PSSession $sess -ErrorAction SilentlyContinue
    }

    # Reset disposable clone cleanly to $cleanBaseSnap before INST-08 (Verified legacy v6 -> V7 upgrade)
    Restore-DisposableCheckpoint -TargetId $script:dispVmId -SnapName $cleanBaseSnap
    $sess = New-PSSession -VMId $dispVm.Id -Credential $guestAdminCred -ErrorAction Stop
    try {
        $inst08Res = Invoke-Command -Session $sess -ArgumentList $guestRunDir, $actualV6Sha, $actualV7Sha, $expectedBinaryHashes -ScriptBlock {
            param($RunDir, $ExpV6Sha, $ExpV7Sha, $ExpBinHashes)
            Set-StrictMode -Version Latest
            $ErrorActionPreference = 'Stop'
            $workDir = Join-Path $RunDir 'work'
            $v6Setup = Join-Path $workDir 'PCDetectiveX-6.17.0-exp-rc3-Setup.exe'
            $v7Setup = Join-Path $workDir 'PCDetectiveX-7.0.0-rc1-Setup.exe'
            $v6Actual = (Get-FileHash -LiteralPath $v6Setup -Algorithm SHA256).Hash.ToUpperInvariant()
            $v7Actual = (Get-FileHash -LiteralPath $v7Setup -Algorithm SHA256).Hash.ToUpperInvariant()
            if ($v6Actual -ne $ExpV6Sha) { throw "Legacy V6 installer SHA-256 mismatch ($v6Actual != $ExpV6Sha)" }
            if ($v7Actual -ne $ExpV7Sha) { throw "V7 installer SHA-256 mismatch ($v7Actual != $ExpV7Sha)" }

            $userData = Join-Path $env:LOCALAPPDATA 'PCDetectiveX'
            New-Item -ItemType Directory -Path $userData -Force | Out-Null
            [IO.File]::WriteAllText((Join-Path $userData 'settings.json'), '{"mode":"Balanced","language":"Arabic","custom_marker":"v6_preserved"}')
            [IO.File]::WriteAllText((Join-Path $userData 'telemetry.redb'), 'synthetic-v6-telemetry-marker')
            [IO.File]::WriteAllText((Join-Path $userData 'sample.pcdxs'), 'synthetic-v6-session-marker')
            $preHashes = @{}
            foreach ($f in Get-ChildItem -LiteralPath $userData -File) {
                $preHashes[$f.Name] = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToUpperInvariant()
            }

            $p6 = Start-Process -FilePath $v6Setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
            $v6ExePresent = Test-Path -LiteralPath (Join-Path $env:LOCALAPPDATA 'Programs\PC DETECTIVE X\pc-detective-x.exe') -PathType Leaf
            $p7 = Start-Process -FilePath $v7Setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru

            $mismatches = @()
            foreach ($k in $preHashes.Keys) {
                $fp = Join-Path $userData $k
                if (-not (Test-Path -LiteralPath $fp) -or (Get-FileHash -LiteralPath $fp -Algorithm SHA256).Hash.ToUpperInvariant() -ne $preHashes[$k]) {
                    $mismatches += $k
                }
            }
            $pfDir = "$env:ProgramFiles\PC Detective X"
            $binMismatches = @()
            foreach ($bn in $ExpBinHashes.Keys) {
                $bp = Join-Path $pfDir $bn
                if (-not (Test-Path -LiteralPath $bp -PathType Leaf) -or (Get-FileHash -LiteralPath $bp -Algorithm SHA256).Hash.ToUpperInvariant() -ne $ExpBinHashes[$bn]) {
                    $binMismatches += $bn
                }
            }
            $v7UninstKey = Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{E9C4B812-3D71-4A95-8B2E-7F04C91A5E70}_is1'
            return [ordered]@{
                v6_sha256_verified  = ($v6Actual -eq $ExpV6Sha)
                v6_exit_code        = $p6.ExitCode
                v6_installed_before = $v6ExePresent
                v7_exit_code        = $p7.ExitCode
                v7_bin_mismatches   = $binMismatches
                v7_appid_key_ok     = $v7UninstKey
                user_mismatches     = $mismatches
                pass                = ($p6.ExitCode -eq 0 -and $v6ExePresent -and $p7.ExitCode -eq 0 -and $binMismatches.Count -eq 0 -and $v7UninstKey -and $mismatches.Count -eq 0)
            }
        }
        Set-ScenarioResult -Id 'INST-08' -Status $(if ($inst08Res.pass) { 'PASS' } else { 'FAIL' }) -Detail "v6_exit=$($inst08Res.v6_exit_code), v6_present=$($inst08Res.v6_installed_before), v7_exit=$($inst08Res.v7_exit_code), user_mismatches=$($inst08Res.user_mismatches.Count)" -EvidenceData $inst08Res
    } finally {
        Remove-PSSession $sess -ErrorAction SilentlyContinue
    }

    # =========================================================================
    # PHASE B: Canonical Clean Install (INST-01), Standard-User (VM-01/VM-02/INST-02),
    #          Hardlink (INST-05), Running-App (INST-14), Uninstall Block (INST-03),
    #          Upgrade & Repair (INST-09 part 1), REAL Failed-Upgrade Rollback (INST-10),
    #          Clean Uninstall (INST-13)
    # =========================================================================
    Write-Host '=== PHASE B: Clean Install & Real Installer Security/Upgrade/Rollback Matrix ===' -ForegroundColor Cyan
    Restore-DisposableCheckpoint -TargetId $script:dispVmId -SnapName $cleanBaseSnap

    $sess = New-PSSession -VMId $dispVm.Id -Credential $guestAdminCred -ErrorAction Stop
    try {
        $inst01Res = Invoke-Command -Session $sess -ArgumentList $guestRunDir, $actualV7Sha, $expectedBinaryHashes -ScriptBlock {
            param($RunDir, $ExpV7Sha, $ExpBinHashes)
            Set-StrictMode -Version Latest
            $ErrorActionPreference = 'Stop'
            $env:PCDX_DISPOSABLE_VM_APPROVED = 'YES_DISPOSABLE_VM_ONLY'
            $workDir = Join-Path $RunDir 'work'
            $setup   = Join-Path $workDir 'PCDetectiveX-7.0.0-rc1-Setup.exe'
            $instScript = Join-Path $workDir 'scripts\v7_vm_installer_acceptance.ps1'
            $guestPwsh = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
            if ((Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash.ToUpperInvariant() -ne $ExpV7Sha) { throw 'V7 setup hash mismatch' }
            $instReportPath = Join-Path $RunDir 'inst01_clean.json'
            & $guestPwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $instScript `
                -Mode RunSilentInstallAndVerify -ConfirmDisposableVm -InstallerPath $setup -ReportPath $instReportPath | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "RunSilentInstallAndVerify failed ($LASTEXITCODE)" }
            $parsed = (Get-Content -LiteralPath $instReportPath -Raw) | ConvertFrom-Json
            $failed = @($parsed.results | Where-Object { $_.status -ne 'PASS' })

            # Cross-check ALL 4 installed binary hashes against authoritative Host QA hashes!
            $pfDir = "$env:ProgramFiles\PC Detective X"
            $binMismatches = @()
            foreach ($bn in $ExpBinHashes.Keys) {
                $actualBin = (Get-FileHash -LiteralPath (Join-Path $pfDir $bn) -Algorithm SHA256).Hash.ToUpperInvariant()
                if ($actualBin -ne $ExpBinHashes[$bn]) { $binMismatches += "$bn ($actualBin != $($ExpBinHashes[$bn]))" }
            }
            return [ordered]@{
                installer_exit_code = $parsed.installer_exit_code
                checks_count        = @($parsed.results).Count
                failed_count        = $failed.Count
                host_qa_bin_matches = ($binMismatches.Count -eq 0)
                bin_mismatches      = $binMismatches
                inst_report         = $instReportPath
                pass                = ($parsed.installer_exit_code -eq 0 -and $failed.Count -eq 0 -and @($parsed.results).Count -eq 4 -and $binMismatches.Count -eq 0)
            }
        }
        Copy-Item -FromSession $sess -Path $inst01Res.inst_report -Destination (Join-Path $evDir 'INST-01_raw.json') -Force
        Set-ScenarioResult -Id 'INST-01' -Status $(if ($inst01Res.pass) { 'PASS' } else { 'FAIL' }) -Detail "checks=$($inst01Res.checks_count), host_qa_bins_match=$($inst01Res.host_qa_bin_matches)" -EvidenceData $inst01Res
    } finally {
        Remove-PSSession $sess -ErrorAction SilentlyContinue
    }

    Checkpoint-VM -VM $dispVm -SnapshotName $installedBaseSnap -ErrorAction Stop

    $sess = New-PSSession -VMId $dispVm.Id -Credential $guestAdminCred -ErrorAction Stop
    try {
        $phaseB = Invoke-Command -Session $sess -ArgumentList $guestRunDir, $stdUserPwPlain, $expectedBinaryHashes -ScriptBlock {
            param($RunDir, $StdPw, $ExpBinHashes)
            Set-StrictMode -Version Latest
            $ErrorActionPreference = 'Stop'
            $env:PCDX_DISPOSABLE_VM_APPROVED = 'YES_DISPOSABLE_VM_ONLY'
            $guestPwsh = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
            $pfDir = "$env:ProgramFiles\PC Detective X"
            $workDir = Join-Path $RunDir 'work'
            $setup = Join-Path $workDir 'PCDetectiveX-7.0.0-rc1-Setup.exe'
            $unins = Join-Path $pfDir 'unins000.exe'
            $instScript = Join-Path $workDir 'scripts\v7_vm_installer_acceptance.ps1'
            $vmScript = Join-Path $workDir 'scripts\v7_vm_acceptance_harness.ps1'
            $hardenScript = Join-Path $pfDir 'scripts\v7_harden_install_acl.ps1'

            # --- VM-01, VM-02, INST-02 (Automated standard-user RunLevel=Limited probe as pcdx_user) ---
            $stdDir = Join-Path $RunDir 'stduser_run'
            New-Item -ItemType Directory -Path $stdDir -Force | Out-Null
            & "$env:SystemRoot\System32\icacls.exe" $stdDir /grant 'pcdx_user:(OI)(CI)M' | Out-Null
            $stdScript = Join-Path $stdDir 'run_std.ps1'
            $stdOutFile = Join-Path $stdDir 'result.json'
            $stdBody = @'
param([string]$VmScriptPath, [string]$OutFile)
$ErrorActionPreference = 'Stop'
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$pr = New-Object Security.Principal.WindowsPrincipal($id)
$isAdmin = $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$pfDir = "$env:ProgramFiles\PC Detective X"
$guestPwsh = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$optSum = (& (Join-Path $pfDir 'pcdx-optimizer.exe') summary | Out-String) | ConvertFrom-Json
$optHw  = (& (Join-Path $pfDir 'pcdx-optimizer.exe') hardware | Out-String) | ConvertFrom-Json
$preOut = (& $guestPwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $VmScriptPath -Mode PlanAndPreflightOnly | Out-String) | ConvertFrom-Json
$tmpWorker = Join-Path $env:TEMP ('pcdx_untrusted_' + [guid]::NewGuid().ToString('N') + '.exe')
Copy-Item -LiteralPath (Join-Path $pfDir 'pcdx-optimizer-worker.exe') -Destination $tmpWorker -Force
try {
    $tempSelf = (& $tmpWorker self-check | Out-String) | ConvertFrom-Json
    $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    $tempExecOut = (& $tmpWorker host-canary-visual-animation --execute-approved-host-canary --approval-phrase 'APPROVE-HOST-VISUAL-ANIMATION-ONLY' --emergency-cli (Join-Path $pfDir 'pcdx-emergency-recovery.exe') 2>&1) | Out-String
    $tempExecExit = $LASTEXITCODE
    $ErrorActionPreference = $prev
} finally {
    Remove-Item -LiteralPath $tmpWorker -Force -ErrorAction SilentlyContinue
}
$mainAscii = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes((Join-Path $pfDir 'pc-detective-x.exe')))
$res = [ordered]@{
    user                        = [string]$id.Name
    sid                         = [string]$id.User.Value
    is_admin                    = [bool]$isAdmin
    preflight_vm_detected       = [bool]$preOut.preflight.vm_detection.detected_vm
    preflight_gaming_clear      = [bool]$preOut.preflight.gaming_gate_clear
    preflight_zero_writes       = [bool]$preOut.zero_writes_performed
    optimizer_definitions_count = [int]$optSum.definitions
    hardware_probe_ok           = ($null -ne $optHw)
    temp_worker_under_root      = [bool]$tempSelf.under_protected_install_root
    temp_worker_exec_exit       = $tempExecExit
    temp_worker_rejected        = ((-not [bool]$tempSelf.under_protected_install_root) -and $tempExecExit -ne 0)
    main_manifest_as_invoker    = (($mainAscii -match 'level="asInvoker"') -and ($mainAscii -notmatch 'level="requireAdministrator"'))
    zero_vcruntime140_import    = ($mainAscii -notmatch 'VCRUNTIME140\.dll')
}
($res | ConvertTo-Json -Depth 6) | Set-Content -LiteralPath $OutFile -Encoding UTF8
'@
            $stdBody | Set-Content -LiteralPath $stdScript -Encoding UTF8
            $act = New-ScheduledTaskAction -Execute $guestPwsh -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$stdScript`" -VmScriptPath `"$vmScript`" -OutFile `"$stdOutFile`""
            Register-ScheduledTask -TaskName 'PCDX_RC1_StdUser_Probe' -Action $act -User 'pcdx_user' -Password $StdPw -RunLevel Limited -Force | Out-Null
            Start-ScheduledTask -TaskName 'PCDX_RC1_StdUser_Probe'
            $dl = (Get-Date).AddSeconds(60)
            while ((Get-Date) -lt $dl) {
                $ti = Get-ScheduledTask -TaskName 'PCDX_RC1_StdUser_Probe'
                if ($ti.State -eq 'Ready' -and (Test-Path -LiteralPath $stdOutFile)) { break }
                Start-Sleep -Seconds 2
            }
            $taskInfo = Get-ScheduledTaskInfo -TaskName 'PCDX_RC1_StdUser_Probe' -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName 'PCDX_RC1_StdUser_Probe' -Confirm:$false -ErrorAction SilentlyContinue
            if (-not (Test-Path -LiteralPath $stdOutFile -PathType Leaf)) {
                throw "PCDX_RC1_StdUser_Probe failed to produce result.json (LastTaskResult=$($taskInfo.LastTaskResult))"
            }
            $stdRes = (Get-Content -LiteralPath $stdOutFile -Raw) | ConvertFrom-Json
            $pfSelf = (& (Join-Path $pfDir 'pcdx-optimizer-worker.exe') self-check | Out-String) | ConvertFrom-Json

            # --- INST-05: Real NTFS Hardlink Attack Rejection ---
            $hlPath = Join-Path $workDir 'hl_worker_attack.exe'
            if (Test-Path -LiteralPath $hlPath) { Remove-Item -LiteralPath $hlPath -Force }
            & "$env:SystemRoot\System32\cmd.exe" /c "mklink /H `"$hlPath`" `"$pfDir\pcdx-optimizer-worker.exe`"" | Out-Null
            try {
                $prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
                $hlAclOut = (& $guestPwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $hardenScript -Mode VerifyOnly 2>&1) | Out-String
                $hlAclExit = $LASTEXITCODE
                $ErrorActionPreference = $prevEap
                $hlSelf = (& (Join-Path $pfDir 'pcdx-optimizer-worker.exe') self-check | Out-String) | ConvertFrom-Json
            } finally {
                Remove-Item -LiteralPath $hlPath -Force -ErrorAction SilentlyContinue
            }
            $postHlSelf = (& (Join-Path $pfDir 'pcdx-optimizer-worker.exe') self-check | Out-String) | ConvertFrom-Json
            $postHlVerify = (& $guestPwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $hardenScript -Mode VerifyOnly | Out-String) | ConvertFrom-Json
            $inst05 = [ordered]@{
                verify_only_exit_on_hardlink = $hlAclExit
                verify_only_mentions_hl      = ($hlAclOut -match '(?i)hardlink|NumberOfLinks=2')
                self_check_has_hardlink      = [bool]$hlSelf.has_hardlink
                self_check_link_count        = [int]$hlSelf.hardlink_count
                recovered_link_count         = [int]$postHlSelf.hardlink_count
                recovered_verify_compliant   = [bool]$postHlVerify.all_compliant
                pass                         = ($hlAclExit -ne 0 -and ($hlAclOut -match '(?i)hardlink|NumberOfLinks=2') -and $hlSelf.has_hardlink -and $hlSelf.hardlink_count -eq 2 -and $postHlSelf.hardlink_count -eq 1 -and $postHlVerify.all_compliant)
            }

            # --- INST-14: Running App No Force-Kill & /VERYSILENT Fail-Closed (with Setup/Unins log proof) ---
            $isoApp = Join-Path $workDir 'inst14_appdata'
            New-Item -ItemType Directory -Path $isoApp -Force | Out-Null
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = Join-Path $pfDir 'pc-detective-x.exe'
            $psi.Arguments = '--area recovery'
            $psi.UseShellExecute = $false
            $psi.EnvironmentVariables['PCDX_DATA_DIR'] = $isoApp
            $appProc = [System.Diagnostics.Process]::Start($psi)
            $heldBinary = 'pc-detective-x.exe'
            Start-Sleep -Seconds 3
            if ($appProc.HasExited) {
                $psiW = New-Object System.Diagnostics.ProcessStartInfo
                $psiW.FileName = Join-Path $pfDir 'pcdx-optimizer-worker.exe'
                $psiW.Arguments = 'validate-request --stdin'
                $psiW.UseShellExecute = $false
                $psiW.RedirectStandardInput = $true
                $psiW.RedirectStandardOutput = $true
                $psiW.RedirectStandardError = $true
                $appProc = [System.Diagnostics.Process]::Start($psiW)
                $heldBinary = 'pcdx-optimizer-worker.exe'
                Start-Sleep -Seconds 2
            }
            $heldPid = $appProc.Id
            $heldStart = $appProc.StartTime.ToUniversalTime().ToString('o')
            $log14s = Join-Path $RunDir 'inst14_setup.log'
            $log14u = Join-Path $RunDir 'inst14_unins.log'
            try {
                $pSetupRun = Start-Process -FilePath $setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART',"/LOG=$log14s") -Wait -PassThru
                $aliveAfterSetup = (-not $appProc.HasExited)
                $pUninsRun = Start-Process -FilePath $unins -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART',"/LOG=$log14u") -Wait -PassThru
                $aliveAfterUnins = (-not $appProc.HasExited)
                $samePidAlive = [bool](Get-Process -Id $heldPid -ErrorAction SilentlyContinue)
            } finally {
                if (-not $appProc.HasExited) { $appProc.Kill() }
                Start-Sleep -Seconds 1
            }
            $s14Text = if (Test-Path -LiteralPath $log14s) { Get-Content -LiteralPath $log14s -Raw } else { '' }
            $u14Text = if (Test-Path -LiteralPath $log14u) { Get-Content -LiteralPath $log14u -Raw } else { '' }
            $inst14 = [ordered]@{
                held_installed_binary    = $heldBinary
                held_pid                 = $heldPid
                held_start_utc           = $heldStart
                setup_exit_while_running = $pSetupRun.ExitCode
                setup_abort_logged       = ($s14Text -match '(?i)PrepareToInstall failed|still running')
                alive_after_setup        = $aliveAfterSetup
                unins_exit_while_running = $pUninsRun.ExitCode
                unins_abort_logged       = ($u14Text -match '(?i)InitializeUninstall returned False')
                alive_after_unins        = ($aliveAfterUnins -and $samePidAlive)
                pass                     = ($pSetupRun.ExitCode -ne 0 -and ($s14Text -match '(?i)PrepareToInstall failed|still running') -and $aliveAfterSetup -and $pUninsRun.ExitCode -ne 0 -and ($u14Text -match '(?i)InitializeUninstall returned False') -and $aliveAfterUnins -and $samePidAlive)
            }

            # --- INST-03 (Uninstall half): Gaming/Anti-Cheat Block during Uninstall (with Unins log proof) ---
            $stubDir2 = Join-Path $workDir 'game_stub_u'
            New-Item -ItemType Directory -Path $stubDir2 -Force | Out-Null
            $stubExe2 = Join-Path $stubDir2 'Rob Run.exe'
            Copy-Item -LiteralPath "$env:SystemRoot\System32\timeout.exe" -Destination $stubExe2 -Force
            $stubProc2 = Start-Process -FilePath $stubExe2 -ArgumentList @('/T','120','/NOBREAK') -WindowStyle Hidden -PassThru
            Start-Sleep -Seconds 1
            $log03u = Join-Path $RunDir 'inst03_unins.log'
            try {
                $stub2Alive = [bool](Get-Process -Id $stubProc2.Id -ErrorAction SilentlyContinue)
                $pUBlock = Start-Process -FilePath $unins -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART',"/LOG=$log03u") -Wait -PassThru
                $u03Text = if (Test-Path -LiteralPath $log03u) { Get-Content -LiteralPath $log03u -Raw } else { '' }
                $all4Intact = (@($ExpBinHashes.Keys | Where-Object {
                    $p = Join-Path $pfDir $_
                    (-not (Test-Path -LiteralPath $p -PathType Leaf)) -or ((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToUpperInvariant() -ne $ExpBinHashes[$_])
                }).Count -eq 0)
                $inst03Unins = [ordered]@{
                    stub_pid                 = $stubProc2.Id
                    stub_verified            = $stub2Alive
                    exit_code                = $pUBlock.ExitCode
                    gate_logged              = ($u03Text -match 'InitializeUninstall returned False')
                    all_4_binaries_preserved = $all4Intact
                    pass                     = ($stub2Alive -and $pUBlock.ExitCode -ne 0 -and ($u03Text -match 'InitializeUninstall returned False') -and $all4Intact)
                }
            } finally {
                if (-not $stubProc2.HasExited) { Stop-Process -Id $stubProc2.Id -Force -ErrorAction SilentlyContinue }
                Remove-Item -LiteralPath $stubDir2 -Recurse -Force -ErrorAction SilentlyContinue
            }

            # --- INST-09 (Part 1: In-Place V7 Upgrade + Repair of Missing Binary) ---
            $userData = Join-Path $env:LOCALAPPDATA 'PCDetectiveX'
            New-Item -ItemType Directory -Path $userData -Force | Out-Null
            [IO.File]::WriteAllText((Join-Path $userData 'v7_user_keep.json'), '{"keep":true}')
            $snap09 = Join-Path $RunDir 'snap09.json'
            & $guestPwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $instScript -Mode CaptureDataSnapshot -ConfirmDisposableVm -ReportPath $snap09 | Out-Null
            $pUp = Start-Process -FilePath $setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
            $up09 = Join-Path $RunDir 'up09.json'
            & $guestPwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $instScript -Mode VerifyUpgradePreservation -ConfirmDisposableVm -BaselineSnapshotPath $snap09 -ReportPath $up09 | Out-Null
            $up09Obj = (Get-Content -LiteralPath $up09 -Raw) | ConvertFrom-Json
            $optPath = Join-Path $pfDir 'pcdx-optimizer.exe'
            Remove-Item -LiteralPath $optPath -Force
            $pRep = Start-Process -FilePath $setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
            $rep09 = Join-Path $RunDir 'rep09.json'
            & $guestPwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $instScript -Mode VerifyUpgradePreservation -ConfirmDisposableVm -BaselineSnapshotPath $snap09 -ReportPath $rep09 | Out-Null
            $rep09Obj = (Get-Content -LiteralPath $rep09 -Raw) | ConvertFrom-Json
            $repairedSha = if (Test-Path -LiteralPath $optPath) { (Get-FileHash -LiteralPath $optPath -Algorithm SHA256).Hash.ToUpperInvariant() } else { '' }
            $inst09Part1 = [ordered]@{
                upgrade_exit     = $pUp.ExitCode
                upgrade_all_pass = (@($up09Obj.results | Where-Object { $_.status -ne 'PASS' }).Count -eq 0)
                repair_exit      = $pRep.ExitCode
                repair_all_pass  = (@($rep09Obj.results | Where-Object { $_.status -ne 'PASS' }).Count -eq 0)
                repaired_sha_ok  = ($repairedSha -eq $ExpBinHashes['pcdx-optimizer.exe'])
                pass             = ($pUp.ExitCode -eq 0 -and (@($up09Obj.results | Where-Object { $_.status -ne 'PASS' }).Count -eq 0) -and $pRep.ExitCode -eq 0 -and (@($rep09Obj.results | Where-Object { $_.status -ne 'PASS' }).Count -eq 0) -and $repairedSha -eq $ExpBinHashes['pcdx-optimizer.exe'])
            }

            # --- INST-10 (REAL Inno Setup Failed-Upgrade Automatic Rollback!) ---
            # Forensically prove Setup backed up prior install, overwrote files, failed PostInstall HardenAndVerify,
            # and AUTOMATICALLY invoked RestoreUpgradeBackup to restore prior working install & ACLs!
            $manifestFile10 = Join-Path $pfDir 'RELEASE_MANIFEST.json'
            $origManifestContent = Get-Content -LiteralPath $manifestFile10 -Raw
            $priorMarker = "INST10_PRIOR_MARKER_" + ([guid]::NewGuid().ToString('N'))
            $markedManifest = $origManifestContent.TrimEnd() + "`r`n/* $priorMarker */`r`n"
            [IO.File]::WriteAllText($manifestFile10, $markedManifest, [Text.UTF8Encoding]::new($false))
            $markedSha = (Get-FileHash -LiteralPath $manifestFile10 -Algorithm SHA256).Hash.ToUpperInvariant()

            $auditDir10 = "$env:ProgramData\PCDetectiveX_Audit"
            if (Test-Path -LiteralPath $auditDir10) { Remove-Item -LiteralPath $auditDir10 -Recurse -Force }
            New-Item -ItemType Directory -Path $auditDir10 -Force | Out-Null
            & "$env:SystemRoot\System32\icacls.exe" $auditDir10 /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null
            $log10 = Join-Path $RunDir 'inst10_failed_upgrade_setup.log'
            $t10Start = [DateTime]::UtcNow.AddSeconds(-2)
            try {
                $pFailUp = Start-Process -FilePath $setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART',"/LOG=$log10") -Wait -PassThru
                $log10Text = if (Test-Path -LiteralPath $log10) { Get-Content -LiteralPath $log10 -Raw } else { '' }
                $setupOverwroteManifest = ($log10Text -match '(?i)RELEASE_MANIFEST\.json')
                $bmPath = "$env:ProgramData\PCDetectiveX_UpgradeBackup\backup_manifest.json"
                $freshBackupManifest = $false
                if (Test-Path -LiteralPath $bmPath -PathType Leaf) {
                    $bmObj = (Get-Content -LiteralPath $bmPath -Raw) | ConvertFrom-Json
                    $freshBackupManifest = ([DateTime]::Parse($bmObj.created_utc).ToUniversalTime() -ge $t10Start)
                }
                $postManifestSha = (Get-FileHash -LiteralPath $manifestFile10 -Algorithm SHA256).Hash.ToUpperInvariant()
                $priorMarkerRestored = ($postManifestSha -eq $markedSha)
                $vAfterRb = (& $guestPwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $hardenScript -Mode VerifyOnly -InstallDir $pfDir | Out-String) | ConvertFrom-Json
                $selfAfterRb = (& (Join-Path $pfDir 'pcdx-optimizer-worker.exe') self-check | Out-String) | ConvertFrom-Json
                $all4Restored = (@($ExpBinHashes.Keys | Where-Object {
                    (Get-FileHash -LiteralPath (Join-Path $pfDir $_) -Algorithm SHA256).Hash.ToUpperInvariant() -ne $ExpBinHashes[$_]
                }).Count -eq 0)
            } finally {
                [IO.File]::WriteAllText($manifestFile10, $origManifestContent, [Text.UTF8Encoding]::new($false))
                Remove-Item -LiteralPath $auditDir10 -Recurse -Force -ErrorAction SilentlyContinue
                & $guestPwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $hardenScript -Mode CleanupUpgradeBackup -InstallDir $pfDir | Out-Null
            }
            $inst10 = [ordered]@{
                real_inno_setup_exit_code  = $pFailUp.ExitCode
                setup_overwrote_manifest   = $setupOverwroteManifest
                fresh_backup_manifest      = $freshBackupManifest
                prior_marker_restored      = $priorMarkerRestored
                all_4_binaries_intact      = $all4Restored
                verify_only_compliant      = [bool]$vAfterRb.all_compliant
                worker_self_check_ok       = [bool]($selfAfterRb.under_protected_install_root -and (-not $selfAfterRb.has_hardlink))
                pass                       = ($pFailUp.ExitCode -eq 1 -and $setupOverwroteManifest -and $freshBackupManifest -and $priorMarkerRestored -and $all4Restored -and $vAfterRb.all_compliant -and $selfAfterRb.under_protected_install_root)
            }

            # --- INST-13: Clean Uninstall With Verified ZERO Recovery Data ---
            $recCountPre13 = @(Get-ChildItem -LiteralPath "$env:ProgramData\PCDetectiveX\Recovery" -File -ErrorAction SilentlyContinue).Count
            $snap13 = Join-Path $RunDir 'snap13.json'
            & $guestPwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $instScript -Mode CaptureDataSnapshot -ConfirmDisposableVm -ReportPath $snap13 | Out-Null
            $pU13 = Start-Process -FilePath $unins -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
            $ver13 = Join-Path $RunDir 'ver13.json'
            & $guestPwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $instScript -Mode VerifyUninstallPreservation -ConfirmDisposableVm -BaselineSnapshotPath $snap13 -ReportPath $ver13 | Out-Null
            $ver13Obj = (Get-Content -LiteralPath $ver13 -Raw) | ConvertFrom-Json
            $inst13 = [ordered]@{
                pre_uninstall_recovery_files = $recCountPre13
                uninstall_exit               = $pU13.ExitCode
                result                       = $ver13Obj.results[0]
                pass                         = ($recCountPre13 -eq 0 -and $pU13.ExitCode -eq 0 -and $ver13Obj.results[0].status -eq 'PASS' -and (-not $ver13Obj.results[0].emergency_cli_preserved))
            }

            return [ordered]@{
                std_user      = $stdRes
                pf_self_check = $pfSelf
                inst05        = $inst05
                inst14        = $inst14
                inst03_unins  = $inst03Unins
                inst09_part1  = $inst09Part1
                inst10        = $inst10
                inst13        = $inst13
            }
        }

        $vm01Pass = ((-not $phaseB.std_user.is_admin) -and $phaseB.std_user.preflight_vm_detected -and $phaseB.std_user.preflight_gaming_clear -and $phaseB.std_user.preflight_zero_writes -and $phaseB.std_user.optimizer_definitions_count -eq 145 -and $phaseB.std_user.hardware_probe_ok)
        $vm02Pass = (
            $phaseB.pf_self_check.under_protected_install_root -and
            $phaseB.pf_self_check.inspection.owner_is_privileged -and
            $phaseB.pf_self_check.inspection.dacl_protected_from_inheritance -and
            $phaseB.pf_self_check.inspection.parent_dacl_protected -and
            (-not $phaseB.pf_self_check.inspection.non_admin_write_acl_present) -and
            (-not $phaseB.pf_self_check.inspection.parent_non_admin_write_acl_present) -and
            (-not $phaseB.pf_self_check.inspection.has_reparse_point_in_path) -and
            (-not $phaseB.pf_self_check.has_hardlink) -and
            $phaseB.std_user.temp_worker_rejected
        )
        Set-ScenarioResult -Id 'VM-01' -Status $(if ($vm01Pass) { 'PASS' } else { 'FAIL' }) -Detail "user=$($phaseB.std_user.user), is_admin=$($phaseB.std_user.is_admin), defs=$($phaseB.std_user.optimizer_definitions_count)" -EvidenceData $phaseB.std_user
        Set-ScenarioResult -Id 'VM-02' -Status $(if ($vm02Pass) { 'PASS' } else { 'FAIL' }) -Detail "pf_protected=$($phaseB.pf_self_check.under_protected_install_root), std_temp_rejected=$($phaseB.std_user.temp_worker_rejected)" -EvidenceData ([ordered]@{ pf = $phaseB.pf_self_check; std = $phaseB.std_user })
        Set-ScenarioResult -Id 'INST-02' -Status $(if ($phaseB.std_user.main_manifest_as_invoker -and $phaseB.std_user.zero_vcruntime140_import) { 'PENDING_INTERACTIVE_DESKTOP' } else { 'FAIL' }) -Detail 'Automated manifest (asInvoker, zero VCRUNTIME140) PASS; awaiting Session>0 standard-user GUI launch, startup log & screenshot' -EvidenceData $phaseB.std_user
        $inst03Pass = ($inst03InstallEv.pass -and $phaseB.inst03_unins.pass)
        Set-ScenarioResult -Id 'INST-03' -Status $(if ($inst03Pass) { 'PASS' } else { 'FAIL' }) -Detail "install_blocked=$($inst03InstallEv.pass), uninstall_blocked=$($phaseB.inst03_unins.pass)" -EvidenceData ([ordered]@{ install = $inst03InstallEv; uninstall = $phaseB.inst03_unins })
        Set-ScenarioResult -Id 'INST-05' -Status $(if ($phaseB.inst05.pass) { 'PASS' } else { 'FAIL' }) -Detail "verify_exit=$($phaseB.inst05.verify_only_exit_on_hardlink), links=$($phaseB.inst05.self_check_link_count)->$($phaseB.inst05.recovered_link_count)" -EvidenceData $phaseB.inst05
        $inst09Part1Pass = [bool]$phaseB.inst09_part1.pass
        Set-ScenarioResult -Id 'INST-09' -Status $(if ($inst09Part1Pass) { 'PENDING_INTERACTIVE_DESKTOP' } else { 'FAIL' }) -Detail 'Phase B upgrade+repair PASS; awaiting Phase E in-place upgrade preservation with real DPAPI Recovery store' -EvidenceData $phaseB.inst09_part1
        Set-ScenarioResult -Id 'INST-10' -Status $(if ($phaseB.inst10.pass) { 'PASS' } else { 'FAIL' }) -Detail "real_setup_exit=$($phaseB.inst10.real_inno_setup_exit_code), marker_restored=$($phaseB.inst10.prior_marker_restored), compliant=$($phaseB.inst10.verify_only_compliant)" -EvidenceData $phaseB.inst10
        Set-ScenarioResult -Id 'INST-13' -Status $(if ($phaseB.inst13.pass) { 'PASS' } else { 'FAIL' }) -Detail "clean_uninstall_exit=$($phaseB.inst13.uninstall_exit), no_emerg_leftover=$(-not $phaseB.inst13.result.emergency_cli_preserved)" -EvidenceData $phaseB.inst13
        Set-ScenarioResult -Id 'INST-14' -Status $(if ($phaseB.inst14.pass) { 'PASS' } else { 'FAIL' }) -Detail "held=$($phaseB.inst14.held_installed_binary)(PID=$($phaseB.inst14.held_pid)), setup_exit=$($phaseB.inst14.setup_exit_while_running), unins_exit=$($phaseB.inst14.unins_exit_while_running)" -EvidenceData $phaseB.inst14
    } finally {
        Remove-PSSession $sess -ErrorAction SilentlyContinue
    }

    # =========================================================================
    # PHASE C: System Restore (VM-04), Strict 24h Cooldown (VM-05),
    #          VSS Disabled + System Protection OFF (VM-06), INST-07 CLI Probe
    # =========================================================================
    Write-Host '=== PHASE C: System Restore, Strict Cooldown & VSS/SP Disabled (VM-04, VM-05, VM-06, INST-07 CLI) ===' -ForegroundColor Cyan
    Restore-DisposableCheckpoint -TargetId $script:dispVmId -SnapName $installedBaseSnap
    $sess = New-PSSession -VMId $dispVm.Id -Credential $guestAdminCred -ErrorAction Stop
    try {
        $phaseC = Invoke-Command -Session $sess -ArgumentList $guestRunDir -ScriptBlock {
            param($RunDir)
            Set-StrictMode -Version Latest
            $ErrorActionPreference = 'Stop'
            $env:PCDX_DISPOSABLE_VM_APPROVED = 'YES_DISPOSABLE_VM_ONLY'
            $guestPwsh = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
            $pfDir = "$env:ProgramFiles\PC Detective X"
            $emergExe = Join-Path $pfDir 'pcdx-emergency-recovery.exe'
            $workerExe = Join-Path $pfDir 'pcdx-optimizer-worker.exe'
            $vmScript = Join-Path $RunDir 'work\scripts\v7_vm_acceptance_harness.ps1'

            # INST-07 CLI read-only probe
            $beforePts = @(Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop)
            $beforeMax = if ($beforePts.Count -gt 0) { ($beforePts | Measure-Object -Property SequenceNumber -Maximum).Maximum } else { 0 }
            $probeJson = (& $emergExe probe-system-protection | Out-String) | ConvertFrom-Json
            $inspJson  = (& $emergExe inspect-v2 "$env:ProgramData\PCDetectiveX\Recovery" | Out-String) | ConvertFrom-Json
            $afterPts  = @(Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop)
            $afterMax  = if ($afterPts.Count -gt 0) { ($afterPts | Measure-Object -Property SequenceNumber -Maximum).Maximum } else { 0 }
            $inst07Cli = [ordered]@{
                before_rp_count = $beforePts.Count; after_rp_count = $afterPts.Count
                before_max_seq  = $beforeMax;       after_max_seq  = $afterMax
                probe = $probeJson; inspect = $inspJson
                pass = ($beforePts.Count -eq $afterPts.Count -and $beforeMax -eq $afterMax -and $probeJson.zero_writes_performed -and $inspJson.zero_writes_performed)
            }

            # VM-04 & VM-05 via hardened v7_vm_acceptance_harness.ps1 (rejects unrelated WMI errors!)
            $suitePath = Join-Path $RunDir 'vm_suite_phaseC.json'
            & $guestPwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $vmScript -Mode RunLiveVmSuite -ConfirmDisposableVm -ReportPath $suitePath | Out-Null
            $suiteObj = (Get-Content -LiteralPath $suitePath -Raw) | ConvertFrom-Json
            $vm04 = @($suiteObj.results | Where-Object { $_.id -eq 'VM-04' }) | Select-Object -First 1
            $vm05 = @($suiteObj.results | Where-Object { $_.id -eq 'VM-05' }) | Select-Object -First 1

            # VM-06 (Part A: VSS Disabled -> ServiceUnavailable; Part B: System Protection OFF -> SystemProtectionDisabled)
            Stop-Service -Name VSS -Force -ErrorAction SilentlyContinue
            Set-Service -Name VSS -StartupType Disabled
            try {
                $vssProbe  = (& $emergExe probe-system-protection | Out-String) | ConvertFrom-Json
                $vssWorker = (& $workerExe host-canary-visual-animation --dry-run | Out-String) | ConvertFrom-Json
            } finally {
                Set-Service -Name VSS -StartupType Manual
            }
            Disable-ComputerRestore -Drive 'C:\'
            try {
                $spProbe  = (& $emergExe probe-system-protection | Out-String) | ConvertFrom-Json
                $spWorker = (& $workerExe host-canary-visual-animation --dry-run | Out-String) | ConvertFrom-Json
            } finally {
                Enable-ComputerRestore -Drive 'C:\'
            }
            $vssBlockedOk = ($vssProbe.protection.availability -eq 'ServiceUnavailable' -and (-not $vssWorker.ready_for_explicit_approval) -and $vssWorker.zero_writes_performed)
            $spBlockedOk  = ($spProbe.protection.protection_enabled -eq $false -and (-not $spWorker.ready_for_explicit_approval) -and $spWorker.zero_writes_performed)
            $vm06 = [ordered]@{
                vss_availability  = [string]$vssProbe.protection.availability
                vss_worker_ready  = [bool]$vssWorker.ready_for_explicit_approval
                vss_blocked_ok    = $vssBlockedOk
                sp_availability   = [string]$spProbe.protection.availability
                sp_enabled        = $spProbe.protection.protection_enabled
                sp_worker_ready   = [bool]$spWorker.ready_for_explicit_approval
                sp_blocked_ok     = $spBlockedOk
                pass              = ($vssBlockedOk -and $spBlockedOk)
            }
            return [ordered]@{ inst07_cli = $inst07Cli; vm04 = $vm04; vm05 = $vm05; vm06 = $vm06 }
        }
        Set-ScenarioResult -Id 'INST-07' -Status $(if ($phaseC.inst07_cli.pass) { 'PENDING_INTERACTIVE_DESKTOP' } else { 'FAIL' }) -Detail 'CLI read-only probe PASS (0 restore points created); awaiting Phase D interactive recovery-ui & GUI verification' -EvidenceData $phaseC.inst07_cli
        Set-ScenarioResult -Id 'VM-04' -Status $(if ($phaseC.vm04 -and $phaseC.vm04.status -eq 'PASS') { 'PASS' } else { 'FAIL' }) -Detail "status=$($phaseC.vm04.status), seq=$($phaseC.vm04.verified_sequence)" -EvidenceData ([ordered]@{ vm04 = $phaseC.vm04 })
        $vm05Pass = ($phaseC.vm05 -and $phaseC.vm05.status -in @('PASS_COOLDOWN_DETECTED_FAIL_CLOSED', 'PASS_COOLDOWN_ERROR_FAIL_CLOSED') -and $phaseC.vm05.frequency_policy_unmodified)
        Set-ScenarioResult -Id 'VM-05' -Status $(if ($vm05Pass) { 'PASS' } else { 'FAIL' }) -Detail "status=$($phaseC.vm05.status), freq_unmodified=$($phaseC.vm05.frequency_policy_unmodified)" -EvidenceData ([ordered]@{ vm05 = $phaseC.vm05 })
        Set-ScenarioResult -Id 'VM-06' -Status $(if ($phaseC.vm06.pass) { 'PASS' } else { 'FAIL' }) -Detail "vss=$($phaseC.vm06.vss_availability), sp_enabled=$($phaseC.vm06.sp_enabled)" -EvidenceData $phaseC.vm06
    } finally {
        Remove-PSSession $sess -ErrorAction SilentlyContinue
    }

    # =========================================================================
    # PHASE D: Interactive Desktop Machine-Verified UAC, Standard-User GUI & Real DPAPI visual.animation
    #          (INST-02, INST-06, INST-07, VM-03, VM-07, VM-08, VM-09, VM-10 part 1)
    # =========================================================================
    Write-Host '=== PHASE D: Interactive Desktop Acceptance on Disposable Clone ===' -ForegroundColor Cyan
    Restore-DisposableCheckpoint -TargetId $script:dispVmId -SnapName $installedBaseSnap

    $sess = New-PSSession -VMId $dispVm.Id -Credential $guestAdminCred -ErrorAction Stop
    try {
        Invoke-Command -Session $sess -ArgumentList $guestRunDir, $runId, $stdUserSid -ScriptBlock {
            param($RunDir, $RunIdVal, $StdSid)
            Set-StrictMode -Version Latest
            $ErrorActionPreference = 'Stop'

            # Helper 1: Standard-user desktop check (INST-02 GUI launch + startup log + screenshot, INST-06 real UAC Cancel ERROR_CANCELLED=1223)
            $stdDesktopPs = @'
param([string]$RunDir, [string]$RunIdVal)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$pr = New-Object Security.Principal.WindowsPrincipal($id)
$isAdmin = $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$sessId = [Diagnostics.Process]::GetCurrentProcess().SessionId
$pfDir = "$env:ProgramFiles\PC Detective X"
$outPath = Join-Path $RunDir 'desktop_stduser_evidence.json'
$pngInst02 = Join-Path $RunDir 'INST-02_recovery_screen.png'
$pngInst06 = Join-Path $RunDir 'INST-06_uac_cancel.png'

function Save-DesktopScreenshot([string]$Path) {
    $bounds = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
    $bmp = New-Object System.Drawing.Bitmap($bounds.Width, $bounds.Height)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($bounds.Location, [System.Drawing.Point]::Empty, $bounds.Size)
    $bmp.Save($Path, [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose()
}

if (-not ('PcdxSpiAnim' -as [type])) {
    Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public static class PcdxSpiAnim { [StructLayout(LayoutKind.Sequential)] public struct ANIMATIONINFO { public uint cbSize; public int iMinAnimate; } [DllImport("user32.dll", SetLastError = true)] private static extern bool SystemParametersInfoW(uint uiAction, uint uiParam, ref ANIMATIONINFO pvParam, uint fWinIni); public static bool Get() { var a = new ANIMATIONINFO { cbSize = (uint)Marshal.SizeOf(typeof(ANIMATIONINFO)) }; if (!SystemParametersInfoW(0x0048, a.cbSize, ref a, 0)) throw new InvalidOperationException("SPI_GETANIMATION failed"); return a.iMinAnimate != 0; } }'
}

# 1. Launch pc-detective-x.exe --area recovery in Session > 0 as standard user & capture startup log + screenshot
$isoData = Join-Path $env:TEMP ("pcdx_inst02_" + $RunIdVal)
New-Item -ItemType Directory -Path $isoData -Force | Out-Null
$env:PCDX_DATA_DIR = $isoData
$guiProc = Start-Process -FilePath (Join-Path $pfDir 'pc-detective-x.exe') -ArgumentList @('--area','recovery') -PassThru
Start-Sleep -Seconds 6
$guiAlive = (-not $guiProc.HasExited)
Save-DesktopScreenshot -Path $pngInst02
$startupLog = Join-Path $isoData 'logs\pcdx_startup.log'
$logRendererOk = (Test-Path -LiteralPath $startupLog) -and ((Get-Content -LiteralPath $startupLog -Raw) -match 'Graphics renderer initialized')
$selfChk = (& (Join-Path $pfDir 'pcdx-optimizer-worker.exe') self-check | Out-String) | ConvertFrom-Json
if ($guiAlive) { Stop-Process -Id $guiProc.Id -Force -ErrorAction SilentlyContinue }

# 2. INST-06: Real Windows UAC cancellation (click NO/Cancel on the UAC prompt!) -> record Win32 NativeErrorCode=1223 + zero side effects
$animBefore = [PcdxSpiAnim]::Get()
$recCountBefore = @(Get-ChildItem -LiteralPath "$env:ProgramData\PCDetectiveX\Recovery" -File -ErrorAction SilentlyContinue).Count
Write-Host ''
Write-Host 'INST-06 REAL UAC CANCEL TEST: A Windows UAC prompt will appear next. CLICK "NO" / "CANCEL"!' -ForegroundColor Yellow
$uacCancelCode = 0
$uacCancelMsg = ''
try {
    $null = Start-Process -FilePath (Join-Path $pfDir 'pcdx-optimizer-worker.exe') -ArgumentList @('self-check') -Verb RunAs -ErrorAction Stop
} catch [System.ComponentModel.Win32Exception] {
    $uacCancelCode = $_.Exception.NativeErrorCode
    $uacCancelMsg = $_.Exception.Message
} catch {
    if ($_.Exception.InnerException -is [System.ComponentModel.Win32Exception]) {
        $uacCancelCode = $_.Exception.InnerException.NativeErrorCode
    }
    $uacCancelMsg = $_.Exception.Message
}
Start-Sleep -Seconds 1
Save-DesktopScreenshot -Path $pngInst06
$animAfter = [PcdxSpiAnim]::Get()
$recCountAfter = @(Get-ChildItem -LiteralPath "$env:ProgramData\PCDetectiveX\Recovery" -File -ErrorAction SilentlyContinue).Count

$res = [ordered]@{
    run_id                = $RunIdVal
    timestamp_utc         = [DateTime]::UtcNow.ToString('o')
    user                  = [string]$id.Name
    sid                   = [string]$id.User.Value
    is_admin              = [bool]$isAdmin
    session_id            = $sessId
    inst02                = [ordered]@{
        gui_alive_in_session        = $guiAlive
        startup_log_renderer_found  = $logRendererOk
        worker_under_protected_root = [bool]$selfChk.under_protected_install_root
        worker_dacl_protected       = [bool]$selfChk.inspection.dacl_protected_from_inheritance
        screenshot_path             = $pngInst02
        screenshot_sha256           = (Get-FileHash -LiteralPath $pngInst02 -Algorithm SHA256).Hash.ToUpperInvariant()
    }
    inst06                = [ordered]@{
        uac_native_error_code = $uacCancelCode
        uac_error_message     = $uacCancelMsg
        anim_before           = $animBefore
        anim_after            = $animAfter
        rec_count_before      = $recCountBefore
        rec_count_after       = $recCountAfter
        zero_side_effects     = ($animBefore -eq $animAfter -and $recCountBefore -eq $recCountAfter)
        screenshot_path       = $pngInst06
        screenshot_sha256     = (Get-FileHash -LiteralPath $pngInst06 -Algorithm SHA256).Hash.ToUpperInvariant()
    }
}
($res | ConvertTo-Json -Depth 7) | Set-Content -LiteralPath $outPath -Encoding UTF8
Write-Host "Saved standard-user desktop evidence (INST-02 alive=$guiAlive log=$logRendererOk | INST-06 win32=$uacCancelCode zero_writes=$($res.inst06.zero_side_effects))." -ForegroundColor Green
'@
            $stdDeskPath = Join-Path $RunDir 'run_stduser_desktop_checks.ps1'
            $stdDesktopPs | Set-Content -LiteralPath $stdDeskPath -Encoding UTF8
            $stdDeskCmd = @"
@echo off
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "$stdDeskPath" -RunDir "$RunDir" -RunIdVal "$RunIdVal"
"@
            $stdDeskCmd | Set-Content -LiteralPath 'C:\Users\Public\Desktop\1_Run_PCDX_StandardUser_Desktop_Checks.cmd' -Encoding ASCII

            # Helper 2: Elevated Admin Interactive Desktop Runner (VM-03 real ReportBuffer Separate-Admin mismatch, INST-07 real recovery-ui points, VM-07..VM-09)
            $adminDesktopPs = @'
param([string]$RunDir, [string]$RunIdVal, [string]$StdUserSid)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$pfDir  = "$env:ProgramFiles\PC Detective X"
$recDir = "$env:ProgramData\PCDetectiveX\Recovery"
$worker = (Get-Item -LiteralPath (Join-Path $pfDir 'pcdx-optimizer-worker.exe')).FullName
$emerg  = (Get-Item -LiteralPath (Join-Path $pfDir 'pcdx-emergency-recovery.exe')).FullName
$outPath = Join-Path $RunDir 'desktop_admin_evidence.json'

if (-not ('PcdxSpiAdmin' -as [type])) {
    Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public static class PcdxSpiAdmin { [StructLayout(LayoutKind.Sequential)] public struct ANIMATIONINFO { public uint cbSize; public int iMinAnimate; } [DllImport("user32.dll", SetLastError = true)] private static extern bool SystemParametersInfoW(uint uiAction, uint uiParam, ref ANIMATIONINFO pvParam, uint fWinIni); public static bool Get() { var a = new ANIMATIONINFO { cbSize = (uint)Marshal.SizeOf(typeof(ANIMATIONINFO)) }; if (!SystemParametersInfoW(0x0048, a.cbSize, ref a, 0)) throw new InvalidOperationException("SPI_GETANIMATION failed"); return a.iMinAnimate != 0; } }'
}

function Invoke-RecoveryUiWithRealReportBuffer([string]$Op, [string]$TargetSid, [string]$StoreName, [string]$TxArg) {
    $tok = (([guid]::NewGuid().ToString('N')) + ([guid]::NewGuid().ToString('N'))).ToLowerInvariant()
    $mmfName = "Local\PCDX-Recovery-Report-$tok"
    $mmf = [System.IO.MemoryMappedFiles.MemoryMappedFile]::CreateNew($mmfName, 262144)
    try {
        $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        try {
            $stdOut = (& $worker recovery-ui $Op $TargetSid $StoreName $TxArg $tok 2>&1) | Out-String
            $ec = $LASTEXITCODE
        } finally { $ErrorActionPreference = $prev }
        $acc = $mmf.CreateViewAccessor(0, 262144, [System.IO.MemoryMappedFiles.MemoryMappedFileAccess]::Read)
        try {
            $len = $acc.ReadUInt32(0)
            $bufText = ''
            if ($len -gt 0 -and $len -le (262144 - 4)) {
                $arr = New-Object byte[] $len
                [void]$acc.ReadArray(4, $arr, 0, [int]$len)
                $bufText = [Text.Encoding]::UTF8.GetString($arr)
            }
        } finally { $acc.Dispose() }
        return [ordered]@{ exit_code = $ec; stdout = $stdOut.Trim(); report_buffer = $bufText }
    } finally { $mmf.Dispose() }
}

$env:PCDX_HOST_CANARY_VISUAL_ANIMATION = 'YES_SINGLE_LOW_RISK_TEST'
$env:PCDX_DISPOSABLE_VM_APPROVED = 'YES_DISPOSABLE_VM_ONLY'

$idNow = [Security.Principal.WindowsIdentity]::GetCurrent()
$mySid = [string]$idNow.User.Value
$sessId = [Diagnostics.Process]::GetCurrentProcess().SessionId
$selfCheck = (& $worker self-check | Out-String) | ConvertFrom-Json
$animBefore = [PcdxSpiAdmin]::Get()
$rpBeforePts = @(Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop)
$rpBeforeMax = if ($rpBeforePts.Count -gt 0) { ($rpBeforePts | Measure-Object -Property SequenceNumber -Maximum).Maximum } else { 0 }

# 1. VM-03 (REAL Separate-Admin UserScopeProfileMismatch via live ReportBuffer channel!)
$sepRes = Invoke-RecoveryUiWithRealReportBuffer -Op 'points' -TargetSid $StdUserSid -StoreName 'recovery' -TxArg '0'
$sepMatchedExactError = ($sepRes.exit_code -ne 0 -and ($sepRes.report_buffer -match 'Use the same interactive Windows administrator account for UAC'))

# 2. INST-07 (REAL recovery-ui points via live ReportBuffer channel verifying 0 restore points created!)
$rpPre07 = @(Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop).Count
$ptsRes = Invoke-RecoveryUiWithRealReportBuffer -Op 'points' -TargetSid $mySid -StoreName 'recovery' -TxArg '0'
$pProbe = (& $emerg probe-system-protection | Out-String) | ConvertFrom-Json
$pInsp  = (& $emerg inspect-v2 $recDir | Out-String) | ConvertFrom-Json
$rpPost07 = @(Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop).Count
$ptsJsonOk = $false
try { $null = ($ptsRes.report_buffer | ConvertFrom-Json); $ptsJsonOk = ($ptsRes.exit_code -eq 0) } catch {}

# 3. VM-07, VM-08, VM-09: Execute real 10-step visual.animation workflow directly against C:\ProgramData\PCDetectiveX\Recovery
$prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
try {
    $wfRaw = (& $worker host-canary-visual-animation --execute-approved-host-canary --approval-phrase 'APPROVE-HOST-VISUAL-ANIMATION-ONLY' --store-dir $recDir --emergency-cli $emerg 2>&1) | Out-String
    $wfExit = $LASTEXITCODE
    $dpapiRaw = (& $emerg verify-v2-dpapi $recDir --confirm-vm-dpapi 2>&1) | Out-String
    $dpapiExit = $LASTEXITCODE
} finally { $ErrorActionPreference = $prevEap }

$wfObj = try { $wfRaw | ConvertFrom-Json } catch { [ordered]@{ raw = $wfRaw.Trim() } }
$dpapiObj = try { $dpapiRaw | ConvertFrom-Json } catch { [ordered]@{ raw = $dpapiRaw.Trim() } }
$animAfter = [PcdxSpiAdmin]::Get()
$rpAfterPts = @(Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop)
$rpAfterMax = if ($rpAfterPts.Count -gt 0) { ($rpAfterPts | Measure-Object -Property SequenceNumber -Maximum).Maximum } else { 0 }

$report = [ordered]@{
    run_id                     = $RunIdVal
    timestamp_utc              = [DateTime]::UtcNow.ToString('o')
    session_id                 = $sessId
    user_name                  = [string]$idNow.Name
    user_sid                   = $mySid
    os_identity                = $selfCheck.os_identity
    orig_spi_before            = $animBefore
    final_spi_after            = $animAfter
    rp_count_before            = $rpBeforePts.Count
    rp_count_after             = $rpAfterPts.Count
    rp_max_before              = $rpBeforeMax
    rp_max_after               = $rpAfterMax
    inst07_recovery_ui_exit    = $ptsRes.exit_code
    inst07_recovery_ui_json_ok = $ptsJsonOk
    inst07_readonly_zero_rp    = ($ptsJsonOk -and $rpPre07 -eq $rpPost07 -and $pProbe.zero_writes_performed -and $pInsp.zero_writes_performed)
    vm03_separate_admin_probe  = [ordered]@{
        target_std_user_sid = $StdUserSid
        acting_admin_sid    = $mySid
        sids_distinct       = ($StdUserSid -ne $mySid)
        exit_code           = $sepRes.exit_code
        report_buffer       = $sepRes.report_buffer
        rejected_mismatch   = ($sepMatchedExactError -and ($StdUserSid -ne $mySid))
    }
    worker_exit                = $wfExit
    workflow                   = $wfObj
    dpapi_exit                 = $dpapiExit
    dpapi_verify               = $dpapiObj
}
($report | ConvertTo-Json -Depth 9) | Set-Content -LiteralPath $outPath -Encoding UTF8
Write-Host "Saved elevated admin desktop evidence (worker_exit=$wfExit, dpapi_exit=$dpapiExit, sep_mismatch=$sepMatchedExactError, inst07_ui=$ptsJsonOk)." -ForegroundColor $(if ($wfExit -eq 0 -and $dpapiExit -eq 0) { 'Green' } else { 'Red' })
'@
            $adminDeskPath = Join-Path $RunDir 'run_admin_desktop_acceptance.ps1'
            $adminDesktopPs | Set-Content -LiteralPath $adminDeskPath -Encoding UTF8
            $adminDeskCmd = @"
@echo off
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -ExecutionPolicy Bypass -Command "`$p = Start-Process -FilePath '%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe' -Verb RunAs -Wait -PassThru -ArgumentList '-NoLogo','-NoProfile','-ExecutionPolicy','Bypass','-File','$adminDeskPath','-RunDir','$RunDir','-RunIdVal','$RunIdVal','-StdUserSid','$StdSid'; exit `$p.ExitCode"
"@
            $adminDeskCmd | Set-Content -LiteralPath 'C:\Users\Public\Desktop\2_Run_PCDX_Admin_Desktop_Acceptance.cmd' -Encoding ASCII
        }
    } finally {
        Remove-PSSession $sess -ErrorAction SilentlyContinue
    }

    if (-not $SkipInteractiveDesktop) {
        Write-Host ''
        Write-Host '================ INTERACTIVE DISPOSABLE-VM DESKTOP STEP ================' -ForegroundColor Yellow
        Write-Host "Target DISPOSABLE CLONE VM: $DisposableVmName (original '$ProtectedSourceVmName' untouched)" -ForegroundColor Cyan
        Write-Host '1. Sign into pcdx_user inside VMConnect and run Desktop shortcut: 1_Run_PCDX_StandardUser_Desktop_Checks.cmd' -ForegroundColor Green
        Write-Host '   (Click NO/CANCEL on the UAC prompt during INST-06!)' -ForegroundColor White
        Write-Host '2. Sign into .\pcdx_admin inside VMConnect and run Desktop shortcut: 2_Run_PCDX_Admin_Desktop_Acceptance.cmd' -ForegroundColor Green
        Write-Host '   (Approve the real UAC prompt to execute VM-07, VM-08, VM-09, and create the real DPAPI Recovery store.)' -ForegroundColor White
        $null = Read-Host 'Press ENTER ONLY AFTER both desktop shortcuts complete (or type SKIP)'
    }

    $hasRealDpapiStore = $false
    $activeTx2Id = $null
    $origAnimValue = $null
    $toggledAnimValue = $null

    $sess = New-PSSession -VMId $dispVm.Id -Credential $guestAdminCred -ErrorAction Stop
    try {
        $phaseD = Invoke-Command -Session $sess -ArgumentList $guestRunDir, $runId -ScriptBlock {
            param($RunDir, $ExpectedRunId)
            $stdPath = Join-Path $RunDir 'desktop_stduser_evidence.json'
            $admPath = Join-Path $RunDir 'desktop_admin_evidence.json'
            $recDir = "$env:ProgramData\PCDetectiveX\Recovery"
            $hasAll4 = (
                (Test-Path -LiteralPath (Join-Path $recDir 'recovery-key.v1.dpapi') -PathType Leaf) -and
                (Test-Path -LiteralPath (Join-Path $recDir 'recovery-journal.v2') -PathType Leaf) -and
                (Test-Path -LiteralPath (Join-Path $recDir 'recovery-head.v2.seal') -PathType Leaf) -and
                (Test-Path -LiteralPath (Join-Path $recDir 'recovery-store.v2.meta') -PathType Leaf)
            )
            $stdObj = if (Test-Path -LiteralPath $stdPath -PathType Leaf) { (Get-Content -LiteralPath $stdPath -Raw) | ConvertFrom-Json } else { $null }
            $admObj = if (Test-Path -LiteralPath $admPath -PathType Leaf) { (Get-Content -LiteralPath $admPath -Raw) | ConvertFrom-Json } else { $null }
            return [ordered]@{
                has_all4_dpapi = $hasAll4
                std_fresh      = ($null -ne $stdObj -and [string]$stdObj.run_id -eq $ExpectedRunId)
                adm_fresh      = ($null -ne $admObj -and [string]$admObj.run_id -eq $ExpectedRunId)
                std            = $stdObj
                adm            = $admObj
            }
        }
        $hasRealDpapiStore = [bool]$phaseD.has_all4_dpapi

        # Evaluate INST-02 & INST-06 from machine-verified standard-user desktop evidence!
        if ($phaseD.std_fresh -and $null -ne $phaseD.std) {
            $s = $phaseD.std
            $inst02Ok = ((-not $s.is_admin) -and $s.session_id -gt 0 -and $s.inst02.gui_alive_in_session -and $s.inst02.startup_log_renderer_found -and $s.inst02.worker_under_protected_root -and $s.inst02.worker_dacl_protected -and ($s.inst02.screenshot_sha256 -match '^[0-9A-F]{64}$'))
            Copy-Item -FromSession $sess -Path $s.inst02.screenshot_path -Destination (Join-Path $evDir 'INST-02_recovery_screen.png') -Force -ErrorAction SilentlyContinue
            Copy-Item -FromSession $sess -Path $s.inst06.screenshot_path -Destination (Join-Path $evDir 'INST-06_uac_cancel.png') -Force -ErrorAction SilentlyContinue
            Set-ScenarioResult -Id 'INST-02' -Status $(if ($inst02Ok) { 'PASS' } else { 'FAIL' }) -Detail "std_user=$($s.user), session=$($s.session_id), gui_alive=$($s.inst02.gui_alive_in_session), log_ok=$($s.inst02.startup_log_renderer_found)" -EvidenceData ([ordered]@{ std_desktop = $s })
            $inst06Ok = ($s.inst06.uac_native_error_code -eq 1223 -and $s.inst06.zero_side_effects -and ($s.inst06.screenshot_sha256 -match '^[0-9A-F]{64}$'))
            Set-ScenarioResult -Id 'INST-06' -Status $(if ($inst06Ok) { 'PASS' } else { 'FAIL' }) -Detail "win32_error=$($s.inst06.uac_native_error_code), zero_side_effects=$($s.inst06.zero_side_effects)" -EvidenceData ([ordered]@{ inst06 = $s.inst06 })
        } else {
            Set-ScenarioResult -Id 'INST-06' -Status 'PENDING_INTERACTIVE_DESKTOP' -Detail 'Fresh standard-user desktop evidence (1_Run_PCDX_StandardUser_Desktop_Checks.cmd) not recorded for this run_id'
        }

        # Evaluate INST-07, VM-03, VM-07, VM-08, VM-09 independently from machine-verified admin desktop evidence!
        if ($phaseD.adm_fresh -and $null -ne $phaseD.adm) {
            $a = $phaseD.adm
            $wf = $a.workflow
            $dp = $a.dpapi_verify
            $dpapiOk = ($a.dpapi_exit -eq 0 -and $null -ne $dp -and $dp.PSObject.Properties['dpapi_unseal_ok'] -and [bool]$dp.dpapi_unseal_ok)
            $rpDelta = [int]$a.rp_count_after - [int]$a.rp_count_before

            if ($a.inst07_readonly_zero_rp -and $matrixState['INST-07'].status -eq 'PENDING_INTERACTIVE_DESKTOP') {
                Set-ScenarioResult -Id 'INST-07' -Status 'PASS' -Detail 'Phase C CLI + Phase D interactive recovery-ui read-only probes PASS (0 restore points created)' -EvidenceData ([ordered]@{ inst07_recovery_ui_exit = $a.inst07_recovery_ui_exit; inst07_recovery_ui_json_ok = $a.inst07_recovery_ui_json_ok; inst07_readonly_zero_rp = $a.inst07_readonly_zero_rp })
            } elseif (-not $a.inst07_readonly_zero_rp) {
                Set-ScenarioResult -Id 'INST-07' -Status 'FAIL' -Detail "Phase D recovery-ui read-only probe failed (exit=$($a.inst07_recovery_ui_exit), json_ok=$($a.inst07_recovery_ui_json_ok))" -EvidenceData ([ordered]@{ inst07_recovery_ui_exit = $a.inst07_recovery_ui_exit; inst07_recovery_ui_json_ok = $a.inst07_recovery_ui_json_ok; inst07_readonly_zero_rp = $a.inst07_readonly_zero_rp })
            }

            $splitTokenOk = ($a.session_id -gt 0 -and $a.worker_exit -eq 0 -and $a.os_identity.is_elevated)
            $cancelOk = ($matrixState['INST-06'].status -eq 'PASS')
            $sepAdminOk = [bool]$a.vm03_separate_admin_probe.rejected_mismatch
            Set-ScenarioResult -Id 'VM-03' -Status $(if ($splitTokenOk -and $cancelOk -and $sepAdminOk) { 'PASS' } else { 'FAIL' }) -Detail "split_token=$splitTokenOk, uac_cancel_1223=$cancelOk, separate_admin_rejected=$sepAdminOk" -EvidenceData ([ordered]@{ split_token = $splitTokenOk; uac_cancel = $cancelOk; separate_admin = $a.vm03_separate_admin_probe })

            $vm07Ok = (
                $a.worker_exit -eq 0 -and $dpapiOk -and $hasRealDpapiStore -and
                $wf.status -eq 'PASS' -and
                $wf.resource_id -eq 'visual.animation' -and
                ([bool]$wf.original_value -eq [bool]$a.orig_spi_before) -and
                ([bool]$wf.toggled_value -eq (-not [bool]$a.orig_spi_before)) -and
                ([int]$wf.restore_point.sequence_number -gt 0) -and
                ([int]$wf.tx1_apply_and_undo_id -ge 1) -and
                [bool]$wf.tx1_verified_toggled
            )
            $vm08Ok = (
                $vm07Ok -and
                [bool]$wf.tx1_verified_restored -and
                (-not [bool]$wf.new_restore_point_required_for_undo_or_emergency) -and
                ($rpDelta -le 1) -and
                ([bool]$wf.final_observed_value -eq [bool]$a.orig_spi_before) -and
                ([bool]$a.final_spi_after -eq [bool]$a.orig_spi_before)
            )
            $tx2Row = @($dp.transactions | Where-Object { $_.tx_id -eq $wf.tx2_conflict_tx_id }) | Select-Object -First 1
            $vm09Ok = (
                $vm07Ok -and
                ([int]$wf.tx2_conflict_tx_id -gt [int]$wf.tx1_apply_and_undo_id) -and
                [bool]$wf.tx2_external_conflict_detected -and
                ([string]$wf.tx2_conflict_resource -eq 'visual.animation') -and
                [bool]$wf.exact_original_state_restored -and
                ($null -ne $tx2Row -and [string]$tx2Row.state -ne 'RolledBack')
            )
            Set-ScenarioResult -Id 'VM-07' -Status $(if ($vm07Ok) { 'PASS' } else { 'FAIL' }) -Detail "tx1=$($wf.tx1_apply_and_undo_id), toggled=$($wf.tx1_verified_toggled), rp_seq=$($wf.restore_point.sequence_number), dpapi=$dpapiOk" -EvidenceData ([ordered]@{ vm07 = $wf; dpapi = $dp; orig_spi = $a.orig_spi_before })
            Set-ScenarioResult -Id 'VM-08' -Status $(if ($vm08Ok) { 'PASS' } else { 'FAIL' }) -Detail "restored=$($wf.tx1_verified_restored), new_rp_for_undo=$($wf.new_restore_point_required_for_undo_or_emergency), rp_delta=$rpDelta, spi=$($a.orig_spi_before)->$($a.final_spi_after)" -EvidenceData ([ordered]@{ vm08 = $wf; rp_delta = $rpDelta; spi_before = $a.orig_spi_before; spi_after = $a.final_spi_after })
            Set-ScenarioResult -Id 'VM-09' -Status $(if ($vm09Ok) { 'PASS' } else { 'FAIL' }) -Detail "tx2=$($wf.tx2_conflict_tx_id), conflict=$($wf.tx2_external_conflict_detected), res=$($wf.tx2_conflict_resource), tx2_state=$($tx2Row.state)" -EvidenceData ([ordered]@{ vm09 = $wf; tx2_journal_row = $tx2Row })

            if ($vm09Ok) {
                $activeTx2Id = [int]$wf.tx2_conflict_tx_id
                $origAnimValue = [bool]$a.orig_spi_before
                $toggledAnimValue = [bool]$wf.toggled_value
            }
        } else {
            foreach ($pid in @('VM-03','VM-07','VM-08','VM-09')) {
                Set-ScenarioResult -Id $pid -Status 'PENDING_INTERACTIVE_DESKTOP' -Detail 'Fresh admin desktop evidence (2_Run_PCDX_Admin_Desktop_Acceptance.cmd) not recorded for this run_id'
            }
        }
    } finally {
        Remove-PSSession $sess -ErrorAction SilentlyContinue
    }

    # =========================================================================
    # PHASE E: Genuine Interrupted-TX Recovery (VM-10), Real Standalone CLI Rollback (VM-11),
    #          Disposable-Clone Hard Power-Off (VM-12), Disposable-Clone Safe Mode (VM-13),
    #          Phase E Real-Recovery Upgrade (INST-09) & Preserving Uninstall (INST-12 & VM-14)
    # =========================================================================
    Write-Host '=== PHASE E: VM-10, VM-11, VM-12, VM-13, INST-09 (Real Recovery), INST-12 & VM-14 ===' -ForegroundColor Cyan
    Checkpoint-VM -VM $dispVm -SnapshotName $postRecoverySnap -ErrorAction Stop

    # --- VM-10: Genuine Interrupted-Transaction Recovery + DPAPI/HMAC Negative Integrity Checks ---
    if ($hasRealDpapiStore -and $null -ne $activeTx2Id) {
        $sess = New-PSSession -VMId $dispVm.Id -Credential $guestAdminCred -ErrorAction Stop
        try {
            $vm10 = Invoke-Command -Session $sess -ArgumentList $guestRunDir, $activeTx2Id, $origAnimValue, $toggledAnimValue -ScriptBlock {
                param($RunDir, $Tx2Id, [bool]$OrigVal, [bool]$TogVal)
                Set-StrictMode -Version Latest
                $ErrorActionPreference = 'Stop'
                $env:PCDX_DISPOSABLE_VM_APPROVED = 'YES_DISPOSABLE_VM_ONLY'
                $env:PCDX_HOST_CANARY_VISUAL_ANIMATION = 'YES_SINGLE_LOW_RISK_TEST'
                $emerg = "$env:ProgramFiles\PC Detective X\pcdx-emergency-recovery.exe"
                $recDir = "$env:ProgramData\PCDetectiveX\Recovery"
                $adminSddl = 'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'

                function New-HardenedCopy([string]$Src, [string]$Dst) {
                    if (Test-Path -LiteralPath $Dst) { Remove-Item -LiteralPath $Dst -Recurse -Force }
                    $sd = New-Object System.Security.AccessControl.DirectorySecurity
                    $sd.SetSecurityDescriptorSddlForm($adminSddl)
                    [void][IO.Directory]::CreateDirectory($Dst, $sd)
                    foreach ($f in Get-ChildItem -LiteralPath $Src -File) {
                        $df = Join-Path $Dst $f.Name
                        Copy-Item -LiteralPath $f.FullName -Destination $df -Force
                        $fsd = New-Object System.Security.AccessControl.FileSecurity
                        $fsd.SetSecurityDescriptorSddlForm($adminSddl)
                        [IO.File]::SetAccessControl($df, $fsd)
                    }
                }
                function Invoke-EmergRaw([string[]]$ArgList) {
                    $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
                    try {
                        $txt = (& $emerg @ArgList 2>&1) | Out-String
                        return [ordered]@{ exit_code = $LASTEXITCODE; output = $txt.Trim() }
                    } finally { $ErrorActionPreference = $prev }
                }

                # 1. Negative DPAPI/HMAC integrity checks on isolated hardened copies (truncation, tamper, corrupt seal, missing key no-regen)
                $truncDir = "$env:ProgramData\PCDetectiveX\Vm10_Trunc"
                New-HardenedCopy $recDir $truncDir
                $jLines = @(Get-Content -LiteralPath (Join-Path $truncDir 'recovery-journal.v2'))
                [IO.File]::WriteAllText((Join-Path $truncDir 'recovery-journal.v2'), (($jLines[0..($jLines.Count - 2)] -join "`n") + "`n"), [Text.UTF8Encoding]::new($false))
                $rTrunc = Invoke-EmergRaw @('verify-v2-dpapi', $truncDir, '--confirm-vm-dpapi')

                $tampDir = "$env:ProgramData\PCDetectiveX\Vm10_Tamper"
                New-HardenedCopy $recDir $tampDir
                $jBytes = [IO.File]::ReadAllBytes((Join-Path $tampDir 'recovery-journal.v2'))
                $jBytes[10] = $jBytes[10] -bxor 0x01
                [IO.File]::WriteAllBytes((Join-Path $tampDir 'recovery-journal.v2'), $jBytes)
                $rTamp = Invoke-EmergRaw @('verify-v2-dpapi', $tampDir, '--confirm-vm-dpapi')

                $sealDir = "$env:ProgramData\PCDetectiveX\Vm10_BadSeal"
                New-HardenedCopy $recDir $sealDir
                [IO.File]::WriteAllText((Join-Path $sealDir 'recovery-head.v2.seal'), '{"corrupt":true}', [Text.UTF8Encoding]::new($false))
                $rSeal = Invoke-EmergRaw @('verify-v2-dpapi', $sealDir, '--confirm-vm-dpapi')

                $noKeyDir = "$env:ProgramData\PCDetectiveX\Vm10_NoKey"
                New-HardenedCopy $recDir $noKeyDir
                Remove-Item -LiteralPath (Join-Path $noKeyDir 'recovery-key.v1.dpapi') -Force
                $rNoKey = Invoke-EmergRaw @('verify-v2-dpapi', $noKeyDir, '--confirm-vm-dpapi')
                $keyNotRegen = (-not (Test-Path -LiteralPath (Join-Path $noKeyDir 'recovery-key.v1.dpapi')))

                # 2. Genuine interrupted Intent (Applying) AND UndoIntent (RollingBack) recovery via pcdx-emergency-recovery.exe
                if (-not ('PcdxCrc32Helper' -as [type])) {
                    Add-Type -TypeDefinition 'using System; using System.Text; public static class PcdxCrc32Helper { public static uint Compute(string domain, ulong seq, uint prev, string payload) { byte[] dom = Encoding.UTF8.GetBytes(domain); byte[] s = BitConverter.GetBytes(seq); byte[] p = BitConverter.GetBytes(prev); byte[] pl = Encoding.UTF8.GetBytes(payload); uint crc = 0xFFFFFFFFu; foreach (var arr in new[] { dom, s, p, pl }) { foreach (byte b in arr) { crc ^= b; for (int k = 0; k < 8; k++) crc = (crc & 1u) != 0 ? (crc >> 1) ^ 0xEDB88320u : (crc >> 1); } } return ~crc; } }'
                }
                function Write-RecoverySimLog([string]$Path, [string]$Domain, [string[]]$Payloads) {
                    $lines = New-Object System.Collections.Generic.List[string]
                    [uint32]$prev = 0
                    for ([uint64]$seq = 0; $seq -lt $Payloads.Count; $seq++) {
                        $pl = $Payloads[[int]$seq]
                        [uint32]$crc = [PcdxCrc32Helper]::Compute($Domain, $seq, $prev, $pl)
                        $frame = [ordered]@{ version = 1; sequence = $seq; previous = $prev; payload = $pl; crc = $crc } | ConvertTo-Json -Compress
                        $lines.Add($frame)
                        $prev = $crc
                    }
                    [IO.File]::WriteAllText($Path, (($lines -join "`n") + "`n"), [Text.UTF8Encoding]::new($false))
                }
                $prepPayload = '{"Prepare":{"tx":1,"snapshots":[{"change":{"id":"visual.animation","desired":{"Bool":false},"requires":[]},"original":{"Bool":true}}]}}'

                # Case A: Crash mid-apply (Intent written, simulated value mutated, never Applied/Committed)
                $simApplyDir = Join-Path $RunDir 'vm10_interrupted_apply'
                if (Test-Path -LiteralPath $simApplyDir) { Remove-Item -LiteralPath $simApplyDir -Recurse -Force }
                New-Item -ItemType Directory -Path $simApplyDir -Force | Out-Null
                [IO.File]::WriteAllText((Join-Path $simApplyDir 'simulator.lock'), "PCDX simulated resources v1`n", [Text.UTF8Encoding]::new($false))
                Write-RecoverySimLog -Path (Join-Path $simApplyDir 'simulated-values.v1') -Domain 'simulated-values.v1' -Payloads @('{"id":"visual.animation","value":{"Bool":true}}', '{"id":"visual.animation","value":{"Bool":false}}')
                Write-RecoverySimLog -Path (Join-Path $simApplyDir 'transactions.v1') -Domain 'transactions.v1' -Payloads @($prepPayload, '{"Intent":[1,0]}')
                $stApplyBefore = Invoke-EmergRaw @('status', $simApplyDir)
                $rbApply       = Invoke-EmergRaw @('rollback', $simApplyDir, '1')
                $stApplyAfter  = Invoke-EmergRaw @('status', $simApplyDir)
                $valsApplyAfter = Get-Content -LiteralPath (Join-Path $simApplyDir 'simulated-values.v1') -Raw

                # Case B: Crash mid-rollback (UndoIntent written, never Undone)
                $simUndoDir = Join-Path $RunDir 'vm10_interrupted_rollback'
                if (Test-Path -LiteralPath $simUndoDir) { Remove-Item -LiteralPath $simUndoDir -Recurse -Force }
                New-Item -ItemType Directory -Path $simUndoDir -Force | Out-Null
                [IO.File]::WriteAllText((Join-Path $simUndoDir 'simulator.lock'), "PCDX simulated resources v1`n", [Text.UTF8Encoding]::new($false))
                Write-RecoverySimLog -Path (Join-Path $simUndoDir 'simulated-values.v1') -Domain 'simulated-values.v1' -Payloads @('{"id":"visual.animation","value":{"Bool":true}}', '{"id":"visual.animation","value":{"Bool":false}}')
                Write-RecoverySimLog -Path (Join-Path $simUndoDir 'transactions.v1') -Domain 'transactions.v1' -Payloads @($prepPayload, '{"Intent":[1,0]}', '{"Applied":[1,0]}', '{"Commit":1}', '{"UndoIntent":[1,0]}')
                $stUndoBefore = Invoke-EmergRaw @('status', $simUndoDir)
                $rbUndo       = Invoke-EmergRaw @('rollback', $simUndoDir, '1')
                $stUndoAfter  = Invoke-EmergRaw @('status', $simUndoDir)
                $valsUndoAfter = Get-Content -LiteralPath (Join-Path $simUndoDir 'simulated-values.v1') -Raw

                foreach ($cd in @($truncDir, $tampDir, $sealDir, $noKeyDir)) {
                    Remove-Item -LiteralPath $cd -Recurse -Force -ErrorAction SilentlyContinue
                }

                $interruptedApplyOk = ($stApplyBefore.exit_code -eq 0 -and $stApplyBefore.output -match '1\s+Applying' -and $rbApply.exit_code -eq 0 -and $stApplyAfter.output -match '1\s+RolledBack' -and $valsApplyAfter -match '"sequence":2.*Bool\\":true')
                $interruptedUndoOk  = ($stUndoBefore.exit_code -eq 0 -and $stUndoBefore.output -match '1\s+RollingBack' -and $rbUndo.exit_code -eq 0 -and $stUndoAfter.output -match '1\s+RolledBack' -and $valsUndoAfter -match '"sequence":2.*Bool\\":true')
                $interruptedOk = ($interruptedApplyOk -and $interruptedUndoOk)
                return [ordered]@{
                    truncation_rejected  = ($rTrunc.exit_code -ne 0)
                    tamper_rejected      = ($rTamp.exit_code -ne 0)
                    corrupt_seal_reject  = ($rSeal.exit_code -ne 0)
                    missing_key_no_regen = ($rNoKey.exit_code -ne 0 -and $keyNotRegen)
                    interrupted_apply_ok = $interruptedApplyOk
                    interrupted_undo_ok  = $interruptedUndoOk
                    interrupted_before   = "$($stApplyBefore.output) | $($stUndoBefore.output)"
                    interrupted_after    = "$($stApplyAfter.output) | $($stUndoAfter.output)"
                    interrupted_ok       = $interruptedOk
                    pass                 = ($rTrunc.exit_code -ne 0 -and $rTamp.exit_code -ne 0 -and $rSeal.exit_code -ne 0 -and $rNoKey.exit_code -ne 0 -and $keyNotRegen -and $interruptedOk)
                }
            }
            Set-ScenarioResult -Id 'VM-10' -Status $(if ($vm10.pass) { 'PASS' } else { 'FAIL' }) -Detail "interrupted_ok=$($vm10.interrupted_ok), trunc_rej=$($vm10.truncation_rejected), tamper_rej=$($vm10.tamper_rejected), no_regen=$($vm10.missing_key_no_regen)" -EvidenceData $vm10
        } finally {
            Remove-PSSession $sess -ErrorAction SilentlyContinue
        }
    } else {
        Set-ScenarioResult -Id 'VM-10' -Status 'BLOCKED' -Detail 'Requires verified Phase D real DPAPI recovery store & active TX2'
    }

    # --- VM-11: Real Standalone CLI Emergency Recovery (Actual Rollback, GUI Closed, VSS & System Protection Disabled!) ---
    if ($hasRealDpapiStore -and $null -ne $activeTx2Id) {
        Restore-DisposableCheckpoint -TargetId $script:dispVmId -SnapName $postRecoverySnap
        $sess = New-PSSession -VMId $dispVm.Id -Credential $guestAdminCred -ErrorAction Stop
        try {
            $vm11 = Invoke-Command -Session $sess -ArgumentList $activeTx2Id, $origAnimValue, $toggledAnimValue -ScriptBlock {
                param($Tx2Id, [bool]$OrigVal, [bool]$TogVal)
                Set-StrictMode -Version Latest
                $ErrorActionPreference = 'Stop'
                $env:PCDX_DISPOSABLE_VM_APPROVED = 'YES_DISPOSABLE_VM_ONLY'
                $env:PCDX_HOST_CANARY_VISUAL_ANIMATION = 'YES_SINGLE_LOW_RISK_TEST'
                $emerg = "$env:ProgramFiles\PC Detective X\pcdx-emergency-recovery.exe"
                $recDir = "$env:ProgramData\PCDetectiveX\Recovery"

                if (-not ('PcdxSpiVm11' -as [type])) {
                    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class PcdxSpiVm11 {
    [StructLayout(LayoutKind.Sequential)]
    public struct ANIMATIONINFO { public uint cbSize; public int iMinAnimate; }
    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SystemParametersInfoW(uint uiAction, uint uiParam, ref ANIMATIONINFO pvParam, uint fWinIni);
    public static bool Get() {
        var a = new ANIMATIONINFO { cbSize = (uint)Marshal.SizeOf(typeof(ANIMATIONINFO)) };
        if (!SystemParametersInfoW(0x0048, a.cbSize, ref a, 0)) throw new InvalidOperationException("SPI_GETANIMATION failed");
        return a.iMinAnimate != 0;
    }
    public static void Set(bool v) {
        var a = new ANIMATIONINFO { cbSize = (uint)Marshal.SizeOf(typeof(ANIMATIONINFO)), iMinAnimate = v ? 1 : 0 };
        if (!SystemParametersInfoW(0x0049, a.cbSize, ref a, 0x0003)) throw new InvalidOperationException("SPI_SETANIMATION failed");
    }
}
'@
                }

                # Ensure GUI is NOT running
                $guiRunning = (@(Get-Process -Name 'pc-detective-x' -ErrorAction SilentlyContinue).Count -gt 0)
                # Set live OS visual.animation to TX2's applied state (`$TogVal`), then disable BOTH VSS and System Protection!
                [PcdxSpiVm11]::Set($TogVal)
                $spiBefore = [PcdxSpiVm11]::Get()
                Disable-ComputerRestore -Drive 'C:\'
                Stop-Service -Name VSS -Force -ErrorAction SilentlyContinue
                Set-Service -Name VSS -StartupType Disabled
                $prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
                try {
                    $rbRaw = (& $emerg host-canary-rollback $recDir "$Tx2Id" --confirm-host-canary-visual-animation 2>&1) | Out-String
                    $rbExit = $LASTEXITCODE
                    $dpRaw = (& $emerg verify-v2-dpapi $recDir --confirm-vm-dpapi 2>&1) | Out-String
                    $dpExit = $LASTEXITCODE
                } finally {
                    $ErrorActionPreference = $prevEap
                    Set-Service -Name VSS -StartupType Manual
                    Enable-ComputerRestore -Drive 'C:\'
                }
                $spiAfter = [PcdxSpiVm11]::Get()
                $rbObj = try { $rbRaw | ConvertFrom-Json } catch { [ordered]@{ raw = $rbRaw.Trim() } }
                $dpObj = try { $dpRaw | ConvertFrom-Json } catch { [ordered]@{ raw = $dpRaw.Trim() } }
                $tx2After = if ($dpObj.PSObject.Properties['transactions']) { @($dpObj.transactions | Where-Object { $_.tx_id -eq $Tx2Id }) | Select-Object -First 1 } else { $null }
                return [ordered]@{
                    gui_running             = $guiRunning
                    spi_before_rollback     = $spiBefore
                    spi_after_rollback      = $spiAfter
                    rollback_exit           = $rbExit
                    rollback_report         = $rbObj
                    dpapi_exit              = $dpExit
                    tx2_state_after         = if ($tx2After) { [string]$tx2After.state } else { 'UNKNOWN' }
                    pass                    = ((-not $guiRunning) -and $spiBefore -eq $TogVal -and $rbExit -eq 0 -and $rbObj.final_state -eq 'RolledBack' -and (-not $rbObj.gui_required) -and (-not $rbObj.new_restore_point_required) -and $spiAfter -eq $OrigVal -and $dpExit -eq 0 -and $tx2After -and $tx2After.state -eq 'RolledBack')
                }
            }
            Set-ScenarioResult -Id 'VM-11' -Status $(if ($vm11.pass) { 'PASS' } else { 'FAIL' }) -Detail "rb_exit=$($vm11.rollback_exit), spi=$($vm11.spi_before_rollback)->$($vm11.spi_after_rollback), tx2=$($vm11.tx2_state_after)" -EvidenceData $vm11
        } finally {
            Remove-PSSession $sess -ErrorAction SilentlyContinue
        }
    } else {
        Set-ScenarioResult -Id 'VM-11' -Status 'BLOCKED' -Detail 'Requires verified Phase D real DPAPI recovery store & active TX2'
    }

    # --- VM-12: Disposable-Clone Hard Power-Off Coordinated With Active TX2 & Real Post-Boot Recovery ---
    if (-not $SkipHardPowerOffVm12 -and $hasRealDpapiStore -and $null -ne $activeTx2Id) {
        Assert-HostGamingGateClear -Context 'pre-VM-12-hard-power-off'
        Restore-DisposableCheckpoint -TargetId $script:dispVmId -SnapName $postRecoverySnap

        # Verify recovery prerequisites & coordinate active TX2 state BEFORE hard power-off!
        $sess = New-PSSession -VMId $dispVm.Id -Credential $guestAdminCred -ErrorAction Stop
        $preCut = $null
        try {
            $preCut = Invoke-Command -Session $sess -ArgumentList $guestRunDir, $activeTx2Id, $toggledAnimValue -ScriptBlock {
                param($RunDir, $Tx2Id, [bool]$TogVal)
                Set-StrictMode -Version Latest
                $ErrorActionPreference = 'Stop'
                $env:PCDX_DISPOSABLE_VM_APPROVED = 'YES_DISPOSABLE_VM_ONLY'
                $emerg = "$env:ProgramFiles\PC Detective X\pcdx-emergency-recovery.exe"
                $recDir = "$env:ProgramData\PCDetectiveX\Recovery"
                foreach ($req in @('recovery-key.v1.dpapi','recovery-journal.v2','recovery-head.v2.seal','recovery-store.v2.meta')) {
                    if (-not (Test-Path -LiteralPath (Join-Path $recDir $req) -PathType Leaf)) {
                        throw "VM-12 PREREQUISITE ABORT: Missing required recovery file '$req' before power cut."
                    }
                }
                $preDp = (& $emerg verify-v2-dpapi $recDir --confirm-vm-dpapi | Out-String) | ConvertFrom-Json
                if (-not $preDp.dpapi_unseal_ok) { throw 'VM-12 PREREQUISITE ABORT: DPAPI verify failed before power cut.' }
                $tx2Pre = @($preDp.transactions | Where-Object { $_.tx_id -eq $Tx2Id }) | Select-Object -First 1
                if ($null -eq $tx2Pre -or $tx2Pre.state -eq 'RolledBack') {
                    throw "VM-12 PREREQUISITE ABORT: Active TX$Tx2Id not pending before power cut."
                }
                if (-not ('PcdxSpiVm12Pre' -as [type])) {
                    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class PcdxSpiVm12Pre {
    [StructLayout(LayoutKind.Sequential)]
    public struct ANIMATIONINFO { public uint cbSize; public int iMinAnimate; }
    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SystemParametersInfoW(uint uiAction, uint uiParam, ref ANIMATIONINFO pvParam, uint fWinIni);
    public static void Set(bool v) {
        var a = new ANIMATIONINFO { cbSize = (uint)Marshal.SizeOf(typeof(ANIMATIONINFO)), iMinAnimate = v ? 1 : 0 };
        if (!SystemParametersInfoW(0x0049, a.cbSize, ref a, 0x0003)) throw new InvalidOperationException("SPI_SETANIMATION failed");
    }
}
'@
                }
                [PcdxSpiVm12Pre]::Set($TogVal)
                # Write and flush active transaction coordination marker right at sync boundary
                $markerPath = Join-Path $RunDir 'vm12_active_tx_boundary.marker'
                $fs = [IO.File]::Open($markerPath, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::None)
                try {
                    $b = [Text.Encoding]::UTF8.GetBytes("ACTIVE_TX=$Tx2Id;UTC=$([DateTime]::UtcNow.ToString('o'))`r`n")
                    $fs.Write($b, 0, $b.Length)
                    $fs.Flush($true)
                } finally { $fs.Dispose() }
                return [ordered]@{
                    store_id               = [string]$preDp.store_id
                    key_fingerprint_prefix = [string]$preDp.key_fingerprint_sha256_prefix
                    tx2_state_pre_cut      = [string]$tx2Pre.state
                    journal_bytes_pre_cut  = (Get-Item -LiteralPath (Join-Path $recDir 'recovery-journal.v2')).Length
                }
            }
        } finally {
            Remove-PSSession $sess -ErrorAction SilentlyContinue
        }

        Write-Host "VM-12: Executing real hypervisor hard Power-Off (Stop-VM -TurnOff) on DISPOSABLE clone '$DisposableVmName' ONLY..." -ForegroundColor Yellow
        $checkedDisp = Get-DisposableVmChecked -TargetId $script:dispVmId
        Stop-VM -VM $checkedDisp -TurnOff -Force -ErrorAction Stop
        Start-Sleep -Seconds 3
        Start-VM -VM $checkedDisp -ErrorAction Stop
        Wait-DisposableVmHeartbeat -TargetId $script:dispVmId

        $sess = New-PSSession -VMId $dispVm.Id -Credential $guestAdminCred -ErrorAction Stop
        try {
            $vm12 = Invoke-Command -Session $sess -ArgumentList $guestRunDir, $activeTx2Id, $origAnimValue, $toggledAnimValue, $preCut.store_id, $preCut.key_fingerprint_prefix -ScriptBlock {
                param($RunDir, $Tx2Id, [bool]$OrigVal, [bool]$TogVal, [string]$ExpStoreId, [string]$ExpKeyFp)
                Set-StrictMode -Version Latest
                $ErrorActionPreference = 'Stop'
                $env:PCDX_DISPOSABLE_VM_APPROVED = 'YES_DISPOSABLE_VM_ONLY'
                $env:PCDX_HOST_CANARY_VISUAL_ANIMATION = 'YES_SINGLE_LOW_RISK_TEST'
                $guestPwsh = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
                $vmScript  = Join-Path $RunDir 'work\scripts\v7_vm_acceptance_harness.ps1'
                $emerg     = "$env:ProgramFiles\PC Detective X\pcdx-emergency-recovery.exe"
                $recDir    = "$env:ProgramData\PCDetectiveX\Recovery"
                $out       = Join-Path $RunDir 'vm12_powercut.json'
                & $guestPwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $vmScript -Mode PostPowerCutVerify -ConfirmDisposableVm -ReportPath $out | Out-Null
                $postObj = ((Get-Content -LiteralPath $out -Raw) | ConvertFrom-Json).results[0]

                if (-not ('PcdxSpiVm12Post' -as [type])) {
                    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class PcdxSpiVm12Post {
    [StructLayout(LayoutKind.Sequential)]
    public struct ANIMATIONINFO { public uint cbSize; public int iMinAnimate; }
    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool SystemParametersInfoW(uint uiAction, uint uiParam, ref ANIMATIONINFO pvParam, uint fWinIni);
    public static bool Get() {
        var a = new ANIMATIONINFO { cbSize = (uint)Marshal.SizeOf(typeof(ANIMATIONINFO)) };
        if (!SystemParametersInfoW(0x0048, a.cbSize, ref a, 0)) throw new InvalidOperationException("SPI_GETANIMATION failed");
        return a.iMinAnimate != 0;
    }
    public static void Set(bool v) {
        var a = new ANIMATIONINFO { cbSize = (uint)Marshal.SizeOf(typeof(ANIMATIONINFO)), iMinAnimate = v ? 1 : 0 };
        if (!SystemParametersInfoW(0x0049, a.cbSize, ref a, 0x0003)) throw new InvalidOperationException("SPI_SETANIMATION failed");
    }
}
'@
                }
                # Ensure toggled value is live in this session, then execute real post-power-cut standalone rollback of TX2!
                [PcdxSpiVm12Post]::Set($TogVal)
                $prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
                try {
                    $rbRaw = (& $emerg host-canary-rollback $recDir "$Tx2Id" --confirm-host-canary-visual-animation 2>&1) | Out-String
                    $rbExit = $LASTEXITCODE
                    $dpAfterRaw = (& $emerg verify-v2-dpapi $recDir --confirm-vm-dpapi 2>&1) | Out-String
                    $dpAfterExit = $LASTEXITCODE
                } finally { $ErrorActionPreference = $prevEap }
                $spiFinal = [PcdxSpiVm12Post]::Get()
                $rbObj = try { $rbRaw | ConvertFrom-Json } catch { [ordered]@{ raw = $rbRaw.Trim() } }
                $dpAfter = try { $dpAfterRaw | ConvertFrom-Json } catch { [ordered]@{ raw = $dpAfterRaw.Trim() } }
                $tx2Final = if ($dpAfter.PSObject.Properties['transactions']) { @($dpAfter.transactions | Where-Object { $_.tx_id -eq $Tx2Id }) | Select-Object -First 1 } else { $null }
                $storeMatch = ($postObj.emergency_cli.dpapi.store_id -eq $ExpStoreId -and $postObj.emergency_cli.dpapi.key_fingerprint_sha256_prefix -eq $ExpKeyFp)
                return [ordered]@{
                    post_power_cut_verify = $postObj
                    store_identity_match  = $storeMatch
                    post_cut_rb_exit      = $rbExit
                    post_cut_rb_report    = $rbObj
                    post_cut_spi_final    = $spiFinal
                    post_cut_dpapi_exit   = $dpAfterExit
                    tx2_state_after_rb    = if ($tx2Final) { [string]$tx2Final.state } else { 'UNKNOWN' }
                    pass                  = (
                        $postObj.status -eq 'PASS_POST_POWER_CUT_VERIFIED' -and
                        $postObj.key_file_present -and $postObj.journal_v2_present -and $postObj.head_seal_v2_present -and $postObj.store_meta_present -and
                        $storeMatch -and
                        $rbExit -eq 0 -and $rbObj.final_state -eq 'RolledBack' -and $spiFinal -eq $OrigVal -and
                        $dpAfterExit -eq 0 -and $tx2Final -and $tx2Final.state -eq 'RolledBack'
                    )
                }
            }
            Set-ScenarioResult -Id 'VM-12' -Status $(if ($vm12.pass) { 'PASS' } else { 'FAIL' }) -Detail "status=$($vm12.post_power_cut_verify.status), store_match=$($vm12.store_identity_match), post_rb_exit=$($vm12.post_cut_rb_exit), tx2=$($vm12.tx2_state_after_rb)" -EvidenceData ([ordered]@{ pre_cut = $preCut; post_cut = $vm12 })
        } finally {
            Remove-PSSession $sess -ErrorAction SilentlyContinue
        }
    } elseif ($SkipHardPowerOffVm12) {
        Set-ScenarioResult -Id 'VM-12' -Status 'NOT_RUN' -Detail 'Skipped explicitly via -SkipHardPowerOffVm12'
    } else {
        Set-ScenarioResult -Id 'VM-12' -Status 'BLOCKED' -Detail 'Requires verified Phase D real DPAPI recovery store & active TX2 before hard power-off'
    }

    # --- VM-13: Disposable-Clone Safe Mode (Minimal) DPAPI + Actual Offline Recovery + Verified Safeboot Removal + Login-Independent Fallback ---
    if (-not $SkipSafeModeVm13 -and $hasRealDpapiStore -and $null -ne $activeTx2Id) {
        Assert-HostGamingGateClear -Context 'pre-VM-13-safe-mode'
        Restore-DisposableCheckpoint -TargetId $script:dispVmId -SnapName $postRecoverySnap

        # Login-independent recovery checkpoint on disposable clone BEFORE modifying bcdedit safeboot!
        Checkpoint-VM -VM $dispVm -SnapshotName $preSafeModeSnap -ErrorAction Stop
        $safeModeRecoveredCleanly = $false
        try {
            $sess = New-PSSession -VMId $dispVm.Id -Credential $guestAdminCred -ErrorAction Stop
            try {
                Invoke-Command -Session $sess -ArgumentList $guestRunDir, $runId, $activeTx2Id, $origAnimValue, $toggledAnimValue -ScriptBlock {
                    param($RunDir, $RunIdVal, $Tx2Id, [bool]$OrigVal, [bool]$TogVal)
                    Set-StrictMode -Version Latest
                    $ErrorActionPreference = 'Stop'
                    $recDir = "$env:ProgramData\PCDetectiveX\Recovery"
                    foreach ($req in @('recovery-key.v1.dpapi','recovery-journal.v2','recovery-head.v2.seal','recovery-store.v2.meta')) {
                        if (-not (Test-Path -LiteralPath (Join-Path $recDir $req) -PathType Leaf)) {
                            throw "VM-13 PREREQUISITE ABORT: Missing required recovery file '$req'."
                        }
                    }
                    $smPs = @'
param([string]$RunDir, [string]$RunIdVal, [int]$Tx2Id, [int]$OrigInt, [int]$TogInt)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$OrigVal = ($OrigInt -ne 0)
$TogVal  = ($TogInt -ne 0)
$env:PCDX_DISPOSABLE_VM_APPROVED = 'YES_DISPOSABLE_VM_ONLY'
$env:PCDX_HOST_CANARY_VISUAL_ANIMATION = 'YES_SINGLE_LOW_RISK_TEST'
$guestPwsh = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$bcd = "$env:SystemRoot\System32\bcdedit.exe"
$emerg = "$env:ProgramFiles\PC Detective X\pcdx-emergency-recovery.exe"
$recDir = "$env:ProgramData\PCDetectiveX\Recovery"
$vmScript = Join-Path $RunDir 'work\scripts\v7_vm_acceptance_harness.ps1'
$smHarnessOut = Join-Path $RunDir 'vm13_safemode_harness.json'
$smFinalOut   = Join-Path $RunDir 'vm13_safemode.json'

if (-not ('PcdxSpiSm' -as [type])) {
    Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public static class PcdxSpiSm { [StructLayout(LayoutKind.Sequential)] public struct ANIMATIONINFO { public uint cbSize; public int iMinAnimate; } [DllImport("user32.dll", SetLastError = true)] private static extern bool SystemParametersInfoW(uint uiAction, uint uiParam, ref ANIMATIONINFO pvParam, uint fWinIni); public static bool Get() { var a = new ANIMATIONINFO { cbSize = (uint)Marshal.SizeOf(typeof(ANIMATIONINFO)) }; if (!SystemParametersInfoW(0x0048, a.cbSize, ref a, 0)) throw new InvalidOperationException("SPI_GETANIMATION failed"); return a.iMinAnimate != 0; } public static void Set(bool v) { var a = new ANIMATIONINFO { cbSize = (uint)Marshal.SizeOf(typeof(ANIMATIONINFO)), iMinAnimate = v ? 1 : 0 }; if (!SystemParametersInfoW(0x0049, a.cbSize, ref a, 0x0003)) throw new InvalidOperationException("SPI_SETANIMATION failed"); } }'
}

$harnessObj = $null; $rbExit = -1; $rbObj = $null; $spiAfter = $null; $dpAfterExit = -1; $tx2After = 'UNKNOWN'
$bcdDelExit = -1; $bcdRemovedVerified = $false
try {
    & $guestPwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $vmScript -Mode SafeModeVerify -ConfirmDisposableVm -ReportPath $smHarnessOut | Out-Null
    $harnessObj = ((Get-Content -LiteralPath $smHarnessOut -Raw) | ConvertFrom-Json).results[0]

    # Exercise ACTUAL offline recovery inside Safe Mode Minimal on active TX2!
    [PcdxSpiSm]::Set($TogVal)
    $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try {
        $rbRaw = (& $emerg host-canary-rollback $recDir "$Tx2Id" --confirm-host-canary-visual-animation 2>&1) | Out-String
        $rbExit = $LASTEXITCODE
        $dpRaw = (& $emerg verify-v2-dpapi $recDir --confirm-vm-dpapi 2>&1) | Out-String
        $dpAfterExit = $LASTEXITCODE
    } finally { $ErrorActionPreference = $prev }
    $spiAfter = [PcdxSpiSm]::Get()
    $rbObj = try { $rbRaw | ConvertFrom-Json } catch { [ordered]@{ raw = $rbRaw.Trim() } }
    $dpObj = try { $dpRaw | ConvertFrom-Json } catch { [ordered]@{ raw = $dpRaw.Trim() } }
    if ($dpObj.PSObject.Properties['transactions']) {
        $row = @($dpObj.transactions | Where-Object { $_.tx_id -eq $Tx2Id }) | Select-Object -First 1
        if ($row) { $tx2After = [string]$row.state }
    }
} finally {
    $prevB = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try {
        & $bcd /deletevalue '{current}' safeboot 2>&1 | Out-Null
        $bcdDelExit = $LASTEXITCODE
        $bcdEnum = (& $bcd /enum '{current}' 2>&1) | Out-String
        $bcdRemovedVerified = ($bcdDelExit -eq 0 -and ($bcdEnum -notmatch '(?im)^\s*safeboot\b'))
    } finally { $ErrorActionPreference = $prevB }

    $smReport = [ordered]@{
        run_id                     = $RunIdVal
        timestamp_utc              = [DateTime]::UtcNow.ToString('o')
        safeboot_option            = if ($env:SAFEBOOT_OPTION) { [string]$env:SAFEBOOT_OPTION } else { '' }
        harness_verify             = $harnessObj
        safemode_rollback_exit     = $rbExit
        safemode_rollback_report   = $rbObj
        safemode_spi_after         = $spiAfter
        safemode_dpapi_after_exit  = $dpAfterExit
        tx2_state_after_safemode   = $tx2After
        safeboot_delete_exit_code  = $bcdDelExit
        safeboot_removed_verified  = $bcdRemovedVerified
    }
    ($smReport | ConvertTo-Json -Depth 9) | Set-Content -LiteralPath $smFinalOut -Encoding UTF8
}
if ($bcdRemovedVerified) {
    Write-Host 'Safe Mode DPAPI + recovery verified & safeboot removal confirmed. Rebooting to Normal Mode in 5s...' -ForegroundColor Green
    Start-Sleep -Seconds 5
    & "$env:SystemRoot\System32\shutdown.exe" /r /t 0
} else {
    Write-Host 'WARNING: safeboot removal verification failed! Host will automatically recover disposable clone via DISP_PRE_SAFEMODE checkpoint.' -ForegroundColor Red
}
'@
                    $smScriptPath = Join-Path $RunDir 'run_vm13_safemode.ps1'
                    $smPs | Set-Content -LiteralPath $smScriptPath -Encoding UTF8
                    $origInt = if ($OrigVal) { 1 } else { 0 }
                    $togInt  = if ($TogVal)  { 1 } else { 0 }
                    $smCmd = @"
@echo off
title PC DETECTIVE X V7 - VM-13 Disposable Safe Mode Verification (Explicit UAC)
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -ExecutionPolicy Bypass -Command "`$p = Start-Process -FilePath '%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe' -Verb RunAs -Wait -PassThru -ArgumentList '-NoLogo','-NoProfile','-ExecutionPolicy','Bypass','-File','$smScriptPath','-RunDir','$RunDir','-RunIdVal','$RunIdVal','-Tx2Id','$Tx2Id','-OrigInt','$origInt','-TogInt','$togInt'; exit `$p.ExitCode"
"@
                    $smCmd | Set-Content -LiteralPath 'C:\Users\Public\Desktop\3_Run_VM13_SafeMode_Verify.cmd' -Encoding ASCII
                    & "$env:SystemRoot\System32\bcdedit.exe" /set '{current}' safeboot minimal | Out-Null
                    if ($LASTEXITCODE -ne 0) { throw "bcdedit safeboot minimal failed ($LASTEXITCODE)" }
                }
            } finally {
                Remove-PSSession $sess -ErrorAction SilentlyContinue
            }

            Write-Host ''
            Write-Host '================ VM-13 DISPOSABLE-CLONE SAFE MODE STEP ================' -ForegroundColor Yellow
            Write-Host "Restarting DISPOSABLE clone '$DisposableVmName' into Safe Mode Minimal (login-independent fallback checkpoint '$preSafeModeSnap' saved)..." -ForegroundColor Yellow
            $checkedDisp = Get-DisposableVmChecked -TargetId $script:dispVmId
            Restart-VM -VM $checkedDisp -Force -ErrorAction Stop
            Write-Host "1. Sign into Safe Mode as .\pcdx_admin inside VMConnect for '$DisposableVmName'." -ForegroundColor White
            Write-Host '2. Run Desktop shortcut: 3_Run_VM13_SafeMode_Verify.cmd (approve UAC inside Safe Mode).' -ForegroundColor Green
            Write-Host '3. If Safe Mode fails to log in, simply type RECOVER to restore DISP_PRE_SAFEMODE automatically without guest login.' -ForegroundColor Yellow
            $smAns = Read-Host 'Press ENTER after disposable clone rebooted to Normal Mode (or type RECOVER)'

            if ($smAns -match '^(?i)RECOVER$') {
                Set-ScenarioResult -Id 'VM-13' -Status 'FAIL' -Detail 'Safe Mode guest step aborted by operator; disposable clone recovered automatically via DISP_PRE_SAFEMODE checkpoint without guest login'
            } else {
                Wait-DisposableVmHeartbeat -TargetId $script:dispVmId
                $sess = New-PSSession -VMId $dispVm.Id -Credential $guestAdminCred -ErrorAction Stop
                try {
                    $postSm = Invoke-Command -Session $sess -ArgumentList $guestRunDir, $runId, $origAnimValue -ScriptBlock {
                        param($RunDir, $ExpectedRunId, [bool]$OrigVal)
                        $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
                        $bcdEnum = (& "$env:SystemRoot\System32\bcdedit.exe" /enum '{current}' 2>&1) | Out-String
                        $p = Join-Path $RunDir 'vm13_safemode.json'
                        $smObj = if (Test-Path -LiteralPath $p -PathType Leaf) { (Get-Content -LiteralPath $p -Raw) | ConvertFrom-Json } else { $null }
                        return [ordered]@{
                            normal_boot_state        = [string]$cs.BootupState
                            normal_safeboot_env      = if ($env:SAFEBOOT_OPTION) { [string]$env:SAFEBOOT_OPTION } else { '' }
                            bcd_safeboot_absent_now  = ($bcdEnum -notmatch '(?im)^\s*safeboot\b')
                            report_fresh             = ($null -ne $smObj -and [string]$smObj.run_id -eq $ExpectedRunId)
                            safemode_report          = $smObj
                        }
                    }
                    $r = $postSm.safemode_report
                    $normalBootOk = ($postSm.normal_boot_state -eq 'Normal boot' -and [string]::IsNullOrEmpty($postSm.normal_safeboot_env) -and $postSm.bcd_safeboot_absent_now)
                    $smPass = (
                        $postSm.report_fresh -and $normalBootOk -and
                        $r.safeboot_option -eq 'MINIMAL' -and
                        $r.harness_verify.status -eq 'PASS_SAFE_MODE_DPAPI_VERIFIED' -and
                        $r.harness_verify.key_file_present -and $r.harness_verify.journal_v2_present -and
                        $r.safemode_rollback_exit -eq 0 -and
                        $r.safemode_rollback_report.final_state -eq 'RolledBack' -and
                        ([bool]$r.safemode_spi_after -eq $origAnimValue) -and
                        $r.safemode_dpapi_after_exit -eq 0 -and
                        $r.tx2_state_after_safemode -eq 'RolledBack' -and
                        $r.safeboot_delete_exit_code -eq 0 -and
                        $r.safeboot_removed_verified
                    )
                    $safeModeRecoveredCleanly = $normalBootOk
                    Set-ScenarioResult -Id 'VM-13' -Status $(if ($smPass) { 'PASS' } else { 'FAIL' }) -Detail "normal_boot=$normalBootOk, harness=$($r.harness_verify.status), sm_rb=$($r.safemode_rollback_exit), safeboot_del=$($r.safeboot_removed_verified)" -EvidenceData $postSm
                } finally {
                    Remove-PSSession $sess -ErrorAction SilentlyContinue
                }
            }
        } finally {
            # Login-independent recovery guarantee: if disposable clone is not confirmed back in Normal boot, restore $preSafeModeSnap!
            if (-not $safeModeRecoveredCleanly) {
                Write-Warning "VM-13 recovery fallback: restoring disposable clone to '$preSafeModeSnap' independently of guest login..."
                Restore-DisposableCheckpoint -TargetId $script:dispVmId -SnapName $preSafeModeSnap
            }
        }
    } elseif ($SkipSafeModeVm13) {
        Set-ScenarioResult -Id 'VM-13' -Status 'NOT_RUN' -Detail 'Skipped explicitly via -SkipSafeModeVm13'
    } else {
        Set-ScenarioResult -Id 'VM-13' -Status 'BLOCKED' -Detail 'Requires verified Phase D real DPAPI recovery store & active TX2'
    }

    # --- INST-09 (Part 2: Real-Recovery Upgrade) + INST-12 & VM-14 (Preserving Uninstall With Verified DPAPI Recovery Store) ---
    if ($hasRealDpapiStore) {
        Restore-DisposableCheckpoint -TargetId $script:dispVmId -SnapName $postRecoverySnap
        $sess = New-PSSession -VMId $dispVm.Id -Credential $guestAdminCred -ErrorAction Stop
        try {
            $uninstRec = Invoke-Command -Session $sess -ArgumentList $guestRunDir, $expectedBinaryHashes['pcdx-emergency-recovery.exe'] -ScriptBlock {
                param($RunDir, $ExpEmergSha)
                Set-StrictMode -Version Latest
                $ErrorActionPreference = 'Stop'
                $env:PCDX_DISPOSABLE_VM_APPROVED = 'YES_DISPOSABLE_VM_ONLY'
                $guestPwsh = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
                $pfDir = "$env:ProgramFiles\PC Detective X"
                $unins = Join-Path $pfDir 'unins000.exe'
                $workDir = Join-Path $RunDir 'work'
                $instScript = Join-Path $workDir 'scripts\v7_vm_installer_acceptance.ps1'
                $vmScript   = Join-Path $workDir 'scripts\v7_vm_acceptance_harness.ps1'

                $snap = Join-Path $RunDir 'snap_inst12_vm14.json'
                & $guestPwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $instScript -Mode CaptureDataSnapshot -ConfirmDisposableVm -ReportPath $snap | Out-Null

                # Complete INST-09 Part 2: In-place V7 upgrade WITH real DPAPI recovery store preserved byte-for-byte
                $pUpRec = Start-Process -FilePath (Join-Path $workDir 'PCDetectiveX-7.0.0-rc1-Setup.exe') -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
                $verUpRec = Join-Path $RunDir 'ver_up_with_rec.json'
                & $guestPwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $instScript -Mode VerifyUpgradePreservation -ConfirmDisposableVm -BaselineSnapshotPath $snap -ReportPath $verUpRec | Out-Null
                $upRecObj = (Get-Content -LiteralPath $verUpRec -Raw) | ConvertFrom-Json
                $upRecPass = ($pUpRec.ExitCode -eq 0 -and (@($upRecObj.results | Where-Object { $_.status -ne 'PASS' }).Count -eq 0))

                # Real Recovery-Preserving Uninstall (INST-12 & VM-14)
                $pU = Start-Process -FilePath $unins -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
                $verInst12 = Join-Path $RunDir 'ver_inst12.json'
                & $guestPwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $instScript -Mode VerifyUninstallPreservation -ConfirmDisposableVm -BaselineSnapshotPath $snap -ReportPath $verInst12 | Out-Null
                $verVm14 = Join-Path $RunDir 'ver_vm14.json'
                & $guestPwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $vmScript -Mode UninstallPreserveVerify -ConfirmDisposableVm -ReportPath $verVm14 | Out-Null

                $emergAfter = "$env:ProgramData\PCDetectiveX\EmergencyRecovery\pcdx-emergency-recovery.exe"
                $emergShaOk = $false; $dpapiAfterExit = -1; $dpapiAfterOk = $false
                if (Test-Path -LiteralPath $emergAfter -PathType Leaf) {
                    $emergShaOk = ((Get-FileHash -LiteralPath $emergAfter -Algorithm SHA256).Hash.ToUpperInvariant() -eq $ExpEmergSha)
                    $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
                    try {
                        $dRaw = (& $emergAfter verify-v2-dpapi "$env:ProgramData\PCDetectiveX\Recovery" --confirm-vm-dpapi 2>&1) | Out-String
                        $dpapiAfterExit = $LASTEXITCODE
                        $dObj = try { $dRaw | ConvertFrom-Json } catch { $null }
                        $dpapiAfterOk = ($dpapiAfterExit -eq 0 -and $null -ne $dObj -and [bool]$dObj.dpapi_unseal_ok)
                    } finally { $ErrorActionPreference = $prev }
                }
                return [ordered]@{
                    upgrade_with_rec_pass = $upRecPass
                    uninstall_exit        = $pU.ExitCode
                    inst12                = ((Get-Content -LiteralPath $verInst12 -Raw) | ConvertFrom-Json).results[0]
                    vm14                  = ((Get-Content -LiteralPath $verVm14 -Raw) | ConvertFrom-Json).results[0]
                    emerg_sha_matches_qa  = $emergShaOk
                    dpapi_after_exit      = $dpapiAfterExit
                    dpapi_after_ok        = $dpapiAfterOk
                }
            }
            if ($inst09Part1Pass -and $uninstRec.upgrade_with_rec_pass) {
                Set-ScenarioResult -Id 'INST-09' -Status 'PASS' -Detail 'Phase B upgrade+repair AND Phase E upgrade with real DPAPI recovery store preserved byte-for-byte PASS' -EvidenceData ([ordered]@{ phaseE_upgrade_with_rec = $uninstRec.upgrade_with_rec_pass })
            } else {
                Set-ScenarioResult -Id 'INST-09' -Status 'FAIL' -Detail "part1=$inst09Part1Pass, real_rec_upgrade=$($uninstRec.upgrade_with_rec_pass)" -EvidenceData $uninstRec
            }
            $inst12Pass = ($uninstRec.uninstall_exit -eq 0 -and $uninstRec.inst12.status -eq 'PASS' -and $uninstRec.emerg_sha_matches_qa -and $uninstRec.dpapi_after_ok)
            $vm14Pass   = ($uninstRec.uninstall_exit -eq 0 -and $uninstRec.vm14.status -eq 'PASS_RECOVERY_PRESERVED_AFTER_UNINSTALL' -and $uninstRec.dpapi_after_ok)
            Set-ScenarioResult -Id 'INST-12' -Status $(if ($inst12Pass) { 'PASS' } else { 'FAIL' }) -Detail "unins_exit=$($uninstRec.uninstall_exit), emerg_sha_ok=$($uninstRec.emerg_sha_matches_qa), dpapi_after_ok=$($uninstRec.dpapi_after_ok)" -EvidenceData $uninstRec
            Set-ScenarioResult -Id 'VM-14' -Status $(if ($vm14Pass) { 'PASS' } else { 'FAIL' }) -Detail "status=$($uninstRec.vm14.status), dpapi_after_ok=$($uninstRec.dpapi_after_ok)" -EvidenceData $uninstRec
        } finally {
            Remove-PSSession $sess -ErrorAction SilentlyContinue
        }
    } else {
        if ($inst09Part1Pass) {
            Set-ScenarioResult -Id 'INST-09' -Status 'BLOCKED' -Detail 'Phase B upgrade+repair passed, but Phase E upgrade-with-real-DPAPI-recovery-store requires Phase D store'
        }
        Set-ScenarioResult -Id 'INST-12' -Status 'BLOCKED' -Detail 'Requires verified Phase D real DPAPI recovery store'
        Set-ScenarioResult -Id 'VM-14'   -Status 'BLOCKED' -Detail 'Requires verified Phase D real DPAPI recovery store'
    }
} catch {
    $fatalRunError = $_.Exception.Message
    Write-Error "Isolated VM acceptance run aborted: $fatalRunError"
    [IO.File]::WriteAllText((Join-Path $outGuestDir 'run_error.txt'), ($_.ToString() + "`r`n"), [Text.UTF8Encoding]::new($false))
} finally {
    # Clean up temporary staging files in admin-only temp dir
    if (Test-Path -LiteralPath $runTempDir) { Remove-Item -LiteralPath $runTempDir -Recurse -Force -ErrorAction SilentlyContinue }

    # Optionally clean up disposable clone VM (NEVER touches protected original VM!)
    if (-not $KeepDisposableVmAfterRun -and $script:dispVmId) {
        try {
            $dv = Get-DisposableVmChecked -TargetId $script:dispVmId
            Stop-DisposableVmForRestore -TargetId $script:dispVmId
            Remove-VM -VM $dv -Force -ErrorAction Stop
            Remove-Item -LiteralPath $runCloneDir -Recurse -Force -ErrorAction SilentlyContinue
        } catch {
            Write-Warning "Disposable clone cleanup notice (original VM untouched): $($_.Exception.Message)"
        }
    }

    # --- FINAL PROTECTED ORIGINAL-VM PRESERVATION AUDIT (MANDATORY ACCEPTANCE CRITERION!) ---
    $protectedAfter = $null
    $originalVmAuditPassed = $false
    $originalVmAuditReasons = New-Object System.Collections.Generic.List[string]
    try {
        $protectedAfter = Get-ProtectedSourceVmFingerprint `
            -VmName $ProtectedSourceVmName `
            -VmId $ProtectedSourceVmId `
            -SnapName $ProtectedCleanCheckpointName `
            -SnapId $ProtectedCleanCheckpointId

        if ($protectedAfter.vm_id -ne $protectedBefore.vm_id) { $originalVmAuditReasons.Add('VMId changed') }
        if ($protectedAfter.vm_state -ne $protectedBefore.vm_state) { $originalVmAuditReasons.Add("Original VM state changed ($($protectedBefore.vm_state) -> $($protectedAfter.vm_state))") }
        if ($protectedAfter.snapshot_count -ne $protectedBefore.snapshot_count) { $originalVmAuditReasons.Add("Snapshot count changed ($($protectedBefore.snapshot_count) -> $($protectedAfter.snapshot_count))") }
        if (($protectedAfter.snapshot_ids -join ',') -ne ($protectedBefore.snapshot_ids -join ',')) { $originalVmAuditReasons.Add('Snapshot ID set changed') }
        if ($protectedAfter.clean_checkpoint.creation_time_utc -ne $protectedBefore.clean_checkpoint.creation_time_utc) { $originalVmAuditReasons.Add('Protected checkpoint timestamp changed') }
        $origDrivePathsBefore = (@($protectedBefore.hard_drives | ForEach-Object { $_.path }) -join '|')
        $origDrivePathsAfter  = (@($protectedAfter.hard_drives  | ForEach-Object { $_.path }) -join '|')
        if ($origDrivePathsBefore -ne $origDrivePathsAfter) { $originalVmAuditReasons.Add('Original VM hard drive paths changed') }
        $originalVmAuditPassed = ($originalVmAuditReasons.Count -eq 0)
    } catch {
        $originalVmAuditReasons.Add("Audit exception: $($_.Exception.Message)")
        $originalVmAuditPassed = $false
    }

    $preservationAudit = [ordered]@{
        run_id                     = $runId
        protected_original_vm_ok   = $originalVmAuditPassed
        audit_failure_reasons      = $originalVmAuditReasons.ToArray()
        protected_before           = [ordered]@{
            vm_name          = $protectedBefore.vm_name
            vm_id            = $protectedBefore.vm_id
            vm_state         = $protectedBefore.vm_state
            snapshot_count   = $protectedBefore.snapshot_count
            snapshot_ids     = $protectedBefore.snapshot_ids
            clean_checkpoint = $protectedBefore.clean_checkpoint
            hard_drives      = $protectedBefore.hard_drives
        }
        protected_after            = if ($null -ne $protectedAfter) {
            [ordered]@{
                vm_name          = $protectedAfter.vm_name
                vm_id            = $protectedAfter.vm_id
                vm_state         = $protectedAfter.vm_state
                snapshot_count   = $protectedAfter.snapshot_count
                snapshot_ids     = $protectedAfter.snapshot_ids
                clean_checkpoint = $protectedAfter.clean_checkpoint
                hard_drives      = $protectedAfter.hard_drives
            }
        } else { $null }
        disposable_clone_isolation = $cloneIsolationAudit
    }
    [IO.File]::WriteAllText((Join-Path $outGuestDir 'protected_original_vm_audit.json'), (($preservationAudit | ConvertTo-Json -Depth 7) + "`r`n"), [Text.UTF8Encoding]::new($false))

    # --- FINAL 28-SCENARIO MATRIX SUMMARY ---
    $rows = @($matrixState.Values)
    $summary = Test-FinalAcceptanceCompleteness -ScenarioRows $rows -ProtectedOriginalVmAuditPassed $originalVmAuditPassed -FatalError $fatalRunError

    $finalMatrix = [ordered]@{
        schema_version                  = 3
        run_id                          = $runId
        guest                           = $Guest
        disposable_vm_name              = $DisposableVmName
        disposable_vm_id                = $script:dispVmId
        protected_source_vm_name        = $ProtectedSourceVmName
        protected_source_vm_id          = $ProtectedSourceVmId
        timestamp_utc                   = [DateTime]::UtcNow.ToString('o')
        host_qa_revision                = $hostQa.revision
        v7_installer_sha256             = $actualV7Sha
        v6_installer_sha256             = $actualV6Sha
        bundle_manifest_sha256          = $bundle.manifest_sha256
        fatal_error                     = $fatalRunError
        total_scenarios                 = $summary.total_scenarios
        passed                          = $summary.passed
        failed                          = $summary.failed
        blocked_or_pending              = $summary.blocked_or_pending
        not_run                         = $summary.not_run
        protected_original_vm_audit_ok  = $summary.protected_original_vm_audit_ok
        all_28_passed                   = $summary.all_28_passed
        acceptance_status               = $summary.acceptance_status
        scenarios                       = $rows
    }
    [IO.File]::WriteAllText((Join-Path $outGuestDir 'acceptance_28_scenario_matrix.json'), (($finalMatrix | ConvertTo-Json -Depth 9) + "`r`n"), [Text.UTF8Encoding]::new($false))

    $evSums = New-Object System.Collections.Generic.List[string]
    foreach ($f in @(Get-ChildItem -LiteralPath $outGuestDir -Recurse -File | Where-Object { $_.Name -ne 'EVIDENCE_SHA256SUMS.txt' } | Sort-Object FullName)) {
        $rel = $f.FullName.Substring($outGuestDir.Length + 1).Replace('\', '/')
        $h = ([PcdxTrustBoundaryProbe]::InspectAndHashLockedReadOnly($f.FullName)).Sha256Upper
        $evSums.Add("$h  $rel")
    }
    [IO.File]::WriteAllText((Join-Path $outGuestDir 'EVIDENCE_SHA256SUMS.txt'), (($evSums -join "`r`n") + "`r`n"), [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText((Join-Path $reportsRoot "LATEST_$($Guest.ToUpperInvariant())_RUN.txt"), ($outGuestDir + "`r`n"), [Text.UTF8Encoding]::new($false))

    Write-Host ''
    Write-Host "=== FINAL $Guest 28-SCENARIO ACCEPTANCE SUMMARY (RUN $runId) ===" -ForegroundColor Cyan
    Write-Host "Passed: $($summary.passed)/28 | Failed: $($summary.failed) | Blocked/Pending: $($summary.blocked_or_pending) | NotRun: $($summary.not_run) | OriginalVmAudit: $($summary.protected_original_vm_audit_ok) | Status: $($summary.acceptance_status)" -ForegroundColor $(if ($summary.all_28_passed) { 'Green' } elseif ($summary.acceptance_status -match '^FAILED') { 'Red' } else { 'Yellow' })
    Write-Host "Protected Evidence Directory: $outGuestDir" -ForegroundColor Cyan
}

if (-not $summary.all_28_passed) { exit 2 }
exit 0
