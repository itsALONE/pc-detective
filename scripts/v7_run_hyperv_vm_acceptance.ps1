<#
.SYNOPSIS
    PC DETECTIVE X V7.0.0-rc1 — Complete 28-Scenario Elevated Hyper-V Disposable VM Acceptance Orchestrator (Win11 & Win10).

.DESCRIPTION
    Orchestrates all 28 authoritative release acceptance scenarios across `INST-01..INST-14`
    (docs/V7_RELEASE_READINESS_AND_TEST_MATRIX.md) and `VM-01..VM-14`
    (docs/V7_PHASE3B_SECURITY_AND_VM_PLAN.md) inside an authorized disposable Hyper-V VM.

    NON-NEGOTIABLE SAFETY & INTEGRITY INVARIANTS:
      1. Default `-Mode PlanOnly` is 100% READ-ONLY and safe in non-elevated shells.
      2. `-Mode ExecuteVmAcceptance` requires an explicitly user-elevated Administrator session
         (NEVER bypasses UAC, Hyper-V authorization policy, or Windows security protections).
      3. Enforces `scripts/game_safety.ps1::Find-ActiveGamesOrAntiCheat` BEFORE any Hyper-V operation.
      4. NEVER modifies, renames, or deletes protected clean checkpoint `01_CLEAN_WIN11`
         (`43257d72-b5cd-472f-95d8-a45fdced7e45`) — or `01_CLEAN_WIN10` on Win10.
         Always snapshots the VM's current active state (`PCDX_SAVED_PRIOR_STATE_<stamp>`) FIRST,
         then branches disposable temporary checkpoints for destructive and reset-requiring stages,
         and re-verifies clean checkpoint integrity before and after execution.
      5. NEVER marks partial acceptance as complete (`all_28_passed` is true ONLY when all 28
         scenarios independently produce verified PASS evidence).
      6. NEVER modifies `SystemRestorePointCreationFrequency`, NEVER disables Defender/VBS/HVCI/SmartScreen,
         and NEVER writes to the physical host's Program Files or Windows settings.
#>
[CmdletBinding()]
param(
    [ValidateSet('PlanOnly', 'ExecuteVmAcceptance')]
    [string]$Mode = 'PlanOnly',

    [ValidateSet('Win10', 'Win11')]
    [string]$Guest = 'Win11',

    [string]$VmName = 'PCDX-WIN11-TEST',

    [string]$ProtectedCleanCheckpointName = '01_CLEAN_WIN11',

    [string]$ProtectedCleanCheckpointId = '43257d72-b5cd-472f-95d8-a45fdced7e45',

    [string]$InstallerPath = '',

    [string]$ExpectedInstallerSha256 = '',

    [string]$HostQaReportPath = '',

    [string]$OutputReportRoot = 'C:\PCDX\VMs\V7_RC1_ACCEPTANCE_REPORTS',

    [switch]$BranchFromProtectedCleanCheckpoint,

    [switch]$SkipInteractiveDesktop,

    [switch]$SkipHardPowerOffVm12,

    [switch]$SkipSafeModeVm13,

    [switch]$RestorePriorStateAfterRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir
$GameSafety = Join-Path $ScriptDir 'game_safety.ps1'
if (-not (Test-Path -LiteralPath $GameSafety -PathType Leaf)) {
    throw "Missing required gaming safety helper: $GameSafety"
}
. $GameSafety

function Get-Authoritative28ScenarioCatalog {
    return @(
        # --- Installer Acceptance Matrix (docs/V7_RELEASE_READINESS_AND_TEST_MATRIX.md) ---
        [ordered]@{ id = 'INST-01'; group = 'Installer'; kind = 'AutomatedVm';       phase = 'B'; title = 'Fresh clean V7 install into protected Program Files, VerifyOnly all_compliant, SHA256SUMS 100%, 0 drivers/services' },
        [ordered]@{ id = 'INST-02'; group = 'Installer'; kind = 'Automated+Desktop'; phase = 'B+D'; title = 'Standard-user post-install launch (asInvoker, zero VCRUNTIME140, runasoriginaluser, green Protected Worker Verified pill)' },
        [ordered]@{ id = 'INST-03'; group = 'Installer'; kind = 'AutomatedVm';       phase = 'A+B'; title = 'Active game / anti-cheat block on BOTH install and uninstall (zero files extracted/deleted)' },
        [ordered]@{ id = 'INST-04'; group = 'Installer'; kind = 'AutomatedVm';       phase = 'A'; title = 'Reparse-point / NTFS directory junction attack on Program Files fails closed with zero writes' },
        [ordered]@{ id = 'INST-05'; group = 'Installer'; kind = 'AutomatedVm';       phase = 'B'; title = 'NTFS hardlink attack on worker binary fails closed (VerifyOnly & worker self-check has_hardlink=true)' },
        [ordered]@{ id = 'INST-06'; group = 'Installer'; kind = 'InteractiveDesktop';phase = 'D'; title = 'UAC cancellation (ERROR_CANCELLED=1223) on Recovery prompt shows clean bilingual message with zero side effects' },
        [ordered]@{ id = 'INST-07'; group = 'Installer'; kind = 'Automated+Desktop'; phase = 'C+D'; title = 'Read-only UAC restore-point enumeration & protected journal inspection (zero restore points created)' },
        [ordered]@{ id = 'INST-08'; group = 'Installer'; kind = 'AutomatedVm';       phase = 'A'; title = 'Legacy v6.17 (%LOCALAPPDATA%\Programs) -> V7 upgrade without AppId conflict, preserving %LOCALAPPDATA%\PCDetectiveX' },
        [ordered]@{ id = 'INST-09'; group = 'Installer'; kind = 'AutomatedVm';       phase = 'B'; title = 'In-place V7 upgrade AND Repair (missing binary restored), backup cleaned, Recovery & user data preserved byte-for-byte' },
        [ordered]@{ id = 'INST-10'; group = 'Installer'; kind = 'AutomatedVm';       phase = 'B'; title = 'Simulated broken upgrade triggers RestoreUpgradeBackup restoring working V7 binaries & hardened ACLs cleanly' },
        [ordered]@{ id = 'INST-11'; group = 'Installer'; kind = 'AutomatedVm';       phase = 'A'; title = 'Fresh partial-install failure quarantines unverified worker and exits non-zero via GetCustomSetupExitCode' },
        [ordered]@{ id = 'INST-12'; group = 'Installer'; kind = 'Automated+Desktop'; phase = 'E'; title = 'Uninstall WITH authenticated recovery store preserves Recovery/* + standalone EmergencyRecovery CLI & README (inspect-v2 exit 0)' },
        [ordered]@{ id = 'INST-13'; group = 'Installer'; kind = 'AutomatedVm';       phase = 'B'; title = 'Clean uninstall with ZERO recovery data removes Program Files with zero EmergencyRecovery leftovers, preserving %LOCALAPPDATA%' },
        [ordered]@{ id = 'INST-14'; group = 'Installer'; kind = 'AutomatedVm';       phase = 'B'; title = 'Running pc-detective-x.exe is never force-killed; /VERYSILENT install & uninstall abort cleanly with non-zero exit' },
        # --- Recovery & Failure Matrix (docs/V7_PHASE3B_SECURITY_AND_VM_PLAN.md) ---
        [ordered]@{ id = 'VM-01';   group = 'Recovery';  kind = 'AutomatedVm';       phase = 'B'; title = 'Standard user (pcdx_user) & Separate Admin (pcdx_admin) baseline + read-only 145-def CLI scan as standard user' },
        [ordered]@{ id = 'VM-02';   group = 'Recovery';  kind = 'AutomatedVm';       phase = 'B'; title = 'Protected worker Program Files self-check PASS + standard-user untrusted %TEMP% worker copy rejected' },
        [ordered]@{ id = 'VM-03';   group = 'Recovery';  kind = 'InteractiveDesktop';phase = 'D'; title = 'Explicit UAC authorization (Split-Token, UAC Cancel zero-write, Separate-Admin Over-the-Shoulder UserScopeProfileMismatch)' },
        [ordered]@{ id = 'VM-04';   group = 'Recovery';  kind = 'AutomatedVm';       phase = 'C'; title = 'Real Windows System Restore creation & WMI root/default:SystemRestore unique PCDX-V7-* marker verification' },
        [ordered]@{ id = 'VM-05';   group = 'Recovery';  kind = 'AutomatedVm';       phase = 'C'; title = 'Immediate second restore point throttled by Windows 24h cooldown fail-closed (never modifies frequency policy)' },
        [ordered]@{ id = 'VM-06';   group = 'Recovery';  kind = 'AutomatedVm';       phase = 'C'; title = 'VSS / System Protection disabled fail-closed check (ServiceUnavailable, zero writes)' },
        [ordered]@{ id = 'VM-07';   group = 'Recovery';  kind = 'InteractiveDesktop';phase = 'D'; title = 'First real visual.animation apply via SystemParametersInfoW(SPI_SETANIMATION), DPAPI key, HMAC journal & head seal' },
        [ordered]@{ id = 'VM-08';   group = 'Recovery';  kind = 'InteractiveDesktop';phase = 'D'; title = 'Exact original-state rollback (Undo Last Optimization) without creating a new restore point' },
        [ordered]@{ id = 'VM-09';   group = 'Recovery';  kind = 'InteractiveDesktop';phase = 'D'; title = 'External modification conflict detection refusing unsafe silent overwrite' },
        [ordered]@{ id = 'VM-10';   group = 'Recovery';  kind = 'Automated+Desktop'; phase = 'D+E'; title = 'Interrupted apply/rollback & single-frame seal-lag reconciliation + DPAPI/HMAC store integrity' },
        [ordered]@{ id = 'VM-11';   group = 'Recovery';  kind = 'AutomatedVm';       phase = 'E'; title = 'Standalone CLI Emergency Recovery without GUI and with System Restore unavailable/disabled' },
        [ordered]@{ id = 'VM-12';   group = 'Recovery';  kind = 'HypervisorPowerCut';phase = 'E'; title = 'Hypervisor hard Power-Off (Stop-VM -TurnOff) & post-boot NTFS + DPAPI/HMAC journal/seal recovery (PostPowerCutVerify)' },
        [ordered]@{ id = 'VM-13';   group = 'Recovery';  kind = 'SafeModeBoot';      phase = 'E'; title = 'Safe Mode (Minimal) DPAPI LocalMachine & offline recovery feasibility verification (SafeModeVerify)' },
        [ordered]@{ id = 'VM-14';   group = 'Recovery';  kind = 'AutomatedVm';       phase = 'E'; title = 'Clean uninstallation preserving protected recovery store (recovery-key.v1.dpapi, recovery-journal.v2, head seal, store meta)' }
    )
}

function Resolve-LatestHostQaContext {
    param([string]$ExplicitReportPath, [string]$ExplicitInstaller, [string]$ExplicitSha)
    $reportPath = $ExplicitReportPath
    if ([string]::IsNullOrWhiteSpace($reportPath)) {
        $qaRoot = Join-Path $RepoRoot 'target\release-qa'
        if (Test-Path -LiteralPath $qaRoot -PathType Container) {
            $candidates = @(Get-ChildItem -LiteralPath $qaRoot -Directory | Sort-Object LastWriteTimeUtc -Descending)
            foreach ($dir in $candidates) {
                $rp = Join-Path $dir.FullName 'report.json'
                if (Test-Path -LiteralPath $rp -PathType Leaf) {
                    try {
                        $parsed = (Get-Content -LiteralPath $rp -Raw) | ConvertFrom-Json
                        if ($parsed.mode -eq 'Host' -and $parsed.complete -eq $true) {
                            $failed = @($parsed.stages | Where-Object { $_.status -in 'FAIL', 'BLOCKED' })
                            if ($failed.Count -eq 0) {
                                $reportPath = $rp
                                break
                            }
                        }
                    } catch {}
                }
            }
        }
    }

    $instPath = $ExplicitInstaller
    $instSha = $ExplicitSha
    $revision = ''
    $binHashes = [ordered]@{}
    if ($reportPath -and (Test-Path -LiteralPath $reportPath -PathType Leaf)) {
        $doc = (Get-Content -LiteralPath $reportPath -Raw) | ConvertFrom-Json
        $revision = [string]$doc.revision
        $pkgStage = @($doc.stages | Where-Object { $_.id -eq 'rust_package' }) | Select-Object -First 1
        if ($pkgStage -and $pkgStage.binary_hashes) {
            foreach ($bn in @('pc-detective-x.exe','pcdx-optimizer.exe','pcdx-optimizer-worker.exe','pcdx-emergency-recovery.exe')) {
                $binHashes[$bn] = ([string]$pkgStage.binary_hashes.$bn).ToUpperInvariant()
            }
        }
        $instStage = @($doc.stages | Where-Object { $_.id -eq 'installer' }) | Select-Object -First 1
        if ($instStage) {
            if ([string]::IsNullOrWhiteSpace($instSha) -and $instStage.artifact_sha256) {
                $instSha = ([string]$instStage.artifact_sha256).ToUpperInvariant()
            }
            if ([string]::IsNullOrWhiteSpace($instPath)) {
                $candidateExe = Join-Path (Split-Path -Parent $reportPath) 'installer\PCDetectiveX-7.0.0-rc1-Setup.exe'
                if (Test-Path -LiteralPath $candidateExe -PathType Leaf) {
                    $instPath = $candidateExe
                }
            }
        }
    }
    if ([string]::IsNullOrWhiteSpace($instPath)) {
        $fallbackExe = Join-Path $RepoRoot 'dist\installer_output\PCDetectiveX-7.0.0-rc1-Setup.exe'
        if (Test-Path -LiteralPath $fallbackExe -PathType Leaf) {
            $instPath = $fallbackExe
        }
    }
    if ([string]::IsNullOrWhiteSpace($instSha) -and $instPath -and (Test-Path -LiteralPath $instPath -PathType Leaf)) {
        $instSha = (Get-FileHash -LiteralPath $instPath -Algorithm SHA256).Hash.ToUpperInvariant()
    }
    return [ordered]@{
        host_qa_report = $reportPath
        revision       = $revision
        installer_path = $instPath
        installer_sha  = $instSha
        binary_hashes  = $binHashes
    }
}

$catalog = Get-Authoritative28ScenarioCatalog
$ctx = Resolve-LatestHostQaContext -ExplicitReportPath $HostQaReportPath -ExplicitInstaller $InstallerPath -ExplicitSha $ExpectedInstallerSha256
$activeGames = @(Find-ActiveGamesOrAntiCheat)
$isElevated = [bool](Test-IsElevated)
$hvAdminMembers = @()
try {
    $hvAdminMembers = @(Get-LocalGroupMember -Name 'Hyper-V Administrators' -ErrorAction Stop | ForEach-Object { [string]$_.Name })
} catch {}

if ($Mode -eq 'PlanOnly') {
    $plan = [ordered]@{
        schema_version             = 2
        mode                       = 'PlanOnly'
        zero_writes_performed      = $true
        guest                      = $Guest
        vm_name                    = $VmName
        scenario_count             = $catalog.Count
        scenarios                  = $catalog
        protected_clean_checkpoint = [ordered]@{
            name                = $ProtectedCleanCheckpointName
            id                  = $ProtectedCleanCheckpointId
            never_deleted       = $true
            never_overwritten   = $true
            prior_state_saved   = $true
        }
        default_destructive_gates  = [ordered]@{
            vm12_hard_power_off_enabled = (-not [bool]$SkipHardPowerOffVm12)
            vm13_safe_mode_enabled      = (-not [bool]$SkipSafeModeVm13)
            interactive_desktop_enabled = (-not [bool]$SkipInteractiveDesktop)
        }
        gaming_gate_clear          = ($activeGames.Count -eq 0)
        active_games               = $activeGames
        current_session_elevated   = $isElevated
        hyperv_admin_group_members = $hvAdminMembers
        host_qa_report             = $ctx.host_qa_report
        host_qa_revision           = $ctx.revision
        installer_path             = $ctx.installer_path
        installer_sha256           = $ctx.installer_sha
        expected_binary_hashes     = $ctx.binary_hashes
        output_report_root         = $OutputReportRoot
        manual_elevation_command   = "Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-NoExit','-ExecutionPolicy','Bypass','-File','$PSCommandPath','-Mode','ExecuteVmAcceptance','-Guest','$Guest','-VmName','$VmName','-BranchFromProtectedCleanCheckpoint'"
        summary_join_command       = "powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\v7_release_qa.ps1 -Mode Summary -HostReport `"$($ctx.host_qa_report)`" -Win10Report `"$OutputReportRoot\Win10\report.json`" -Win11Report `"$OutputReportRoot\Win11\report.json`""
    }
    Write-Output ($plan | ConvertTo-Json -Depth 6)
    exit 0
}

# --- Strict fail-closed guards BEFORE any Hyper-V operation ---
if (-not $isElevated) {
    throw 'BLOCKED: ExecuteVmAcceptance requires an explicitly user-elevated Administrator PowerShell session (UAC). Never bypass UAC.'
}
if ($activeGames.Count -gt 0) {
    throw "BLOCKED (GAMING SAFETY GATE): Active game or anti-cheat detected ($($activeGames -join ', ')). Close all games first."
}
if ([string]::IsNullOrWhiteSpace($ctx.installer_path) -or (-not (Test-Path -LiteralPath $ctx.installer_path -PathType Leaf))) {
    throw "BLOCKED: Verified PCDetectiveX-7.0.0-rc1-Setup.exe not found at '$($ctx.installer_path)'."
}
if ([string]::IsNullOrWhiteSpace($ctx.installer_sha) -or $ctx.installer_sha -notmatch '^[0-9A-F]{64}$') {
    throw 'BLOCKED: Valid 64-hex ExpectedInstallerSha256 is required.'
}
$actualInstSha = (Get-FileHash -LiteralPath $ctx.installer_path -Algorithm SHA256).Hash.ToUpperInvariant()
if ($actualInstSha -ne $ctx.installer_sha) {
    throw "INTEGRITY ABORT: Installer SHA-256 mismatch (actual=$actualInstSha expected=$($ctx.installer_sha))."
}

Import-Module Hyper-V -ErrorAction Stop
$vm = Get-VM -Name $VmName -ErrorAction Stop

function Stop-VmForRestore {
    param([string]$TargetVm)
    $st = [string](Get-VM -Name $TargetVm -ErrorAction Stop).State
    if ($st -eq 'Saved') {
        Remove-VMSavedState -VMName $TargetVm -ErrorAction Stop
    } elseif ($st -ne 'Off') {
        Stop-VM -Name $TargetVm -TurnOff -Force -ErrorAction Stop
    }
}

function Wait-VmHeartbeat {
    param([string]$TargetVm, [int]$TimeoutMinutes = 4)
    $dl = (Get-Date).AddMinutes($TimeoutMinutes)
    while ((Get-Date) -lt $dl) {
        $hb = Get-VMIntegrationService -VMName $TargetVm -Name 'Heartbeat' -ErrorAction SilentlyContinue
        if ($hb -and $hb.PrimaryStatusDescription -eq 'OK') {
            Start-Sleep -Seconds 3
            return
        }
        Start-Sleep -Seconds 3
    }
    throw "Timed out waiting for Hyper-V Heartbeat on '$TargetVm'."
}

function Enable-GuestServiceInterfaceAndWait {
    param([string]$TargetVm, [int]$TimeoutSeconds = 25)
    $gsi = Get-VMIntegrationService -VMName $TargetVm -Name 'Guest Service Interface' -ErrorAction Stop
    $wasEnabled = [bool]$gsi.Enabled
    if (-not $wasEnabled) {
        Enable-VMIntegrationService -VMName $TargetVm -Name 'Guest Service Interface' -ErrorAction Stop | Out-Null
    }
    $dl = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $dl) {
        $cur = Get-VMIntegrationService -VMName $TargetVm -Name 'Guest Service Interface' -ErrorAction SilentlyContinue
        if ($cur -and $cur.Enabled -and $cur.PrimaryStatusDescription -eq 'OK') {
            return $wasEnabled
        }
        Start-Sleep -Seconds 2
    }
    return $wasEnabled
}

function Stage-GuestAdminHelperOnVmDesktop {
    param([string]$TargetVm)
    $tmpDir = Join-Path $env:TEMP ('pcdx_v7_guest_admin_' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
    try {
        $psPath = Join-Path $tmpDir 'create_guest_pcdx_admin.ps1'
        $cmdPath = Join-Path $tmpDir 'Create_Guest_pcdx_admin.cmd'
        $psBody = @'
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$cs = Get-CimInstance Win32_ComputerSystem
if ($cs.Manufacturer -ne 'Microsoft Corporation' -or $cs.Model -ne 'Virtual Machine') {
    Write-Host 'BLOCKED: This helper runs ONLY inside an approved Hyper-V disposable VM.' -ForegroundColor Red
    Pause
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
Write-Host "SUCCESS: Local admin '.\pcdx_admin' is ready inside guest '$env:COMPUTERNAME'!" -ForegroundColor Green
Pause
'@
        $cmdBody = @'
@echo off
powershell.exe -NoProfile -Command "Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','C:\QA\create_guest_pcdx_admin.ps1'"
'@
        $psBody | Set-Content -LiteralPath $psPath -Encoding UTF8
        $cmdBody | Set-Content -LiteralPath $cmdPath -Encoding ASCII
        Copy-VMFile -VMName $TargetVm -SourcePath $psPath -DestinationPath 'C:\QA\create_guest_pcdx_admin.ps1' -FileSource Host -CreateFullPath -Force -ErrorAction Stop | Out-Null
        Copy-VMFile -VMName $TargetVm -SourcePath $cmdPath -DestinationPath 'C:\Users\Public\Desktop\Create_Guest_pcdx_admin.cmd' -FileSource Host -CreateFullPath -Force -ErrorAction Stop | Out-Null
    } finally {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Connect-VmAdminSession {
    param([string]$TargetVm, [string]$GuestLabel)
    $staged = $false
    for ($attempt = 1; $attempt -le 2; $attempt++) {
        Write-Host ''
        Write-Host "=== GUEST CREDENTIALS ($TargetVm / $GuestLabel — Attempt $attempt/2) ===" -ForegroundColor Yellow
        $rawAdminCred = Get-Credential -UserName '.\pcdx_admin' -Message "Enter local Administrator credentials inside '$TargetVm' (e.g. .\pcdx_admin or your VM local admin with non-empty password)"
        if ($null -eq $rawAdminCred) { throw 'CredentialCancelled: Guest Administrator credential prompt cancelled.' }
        $rawUser = $rawAdminCred.UserName.Trim()
        $hostPrefix = "$($env:COMPUTERNAME)\"
        if ($rawUser.StartsWith($hostPrefix, [StringComparison]::OrdinalIgnoreCase)) {
            $rawUser = '.\' + $rawUser.Substring($hostPrefix.Length).Trim()
        } elseif ($rawUser -notmatch '[\\@]') {
            $rawUser = '.\' + $rawUser
        }
        $cred = New-Object System.Management.Automation.PSCredential($rawUser, $rawAdminCred.Password)
        try {
            $s = New-PSSession -VMName $TargetVm -Credential $cred -ErrorAction Stop
            return [ordered]@{ session = $s; credential = $cred }
        } catch {
            $errMsg = $_.Exception.Message
            Write-Warning "PowerShell Direct login failed on Attempt $attempt/2 for '$rawUser': $errMsg"
            if ($attempt -ge 2) {
                throw "PowerShell Direct authentication failed after 2 attempts for '$rawUser' on '$TargetVm': $errMsg"
            }
            if (-not $staged) {
                Stage-GuestAdminHelperOnVmDesktop -TargetVm $TargetVm
                $staged = $true
                Write-Host ''
                Write-Host 'HELPER STAGED ON VM DESKTOP: C:\Users\Public\Desktop\Create_Guest_pcdx_admin.cmd' -ForegroundColor Yellow
                Write-Host "Open VMConnect for '$TargetVm', double-click Create_Guest_pcdx_admin.cmd, set a password for .\pcdx_admin, then press ENTER here to retry." -ForegroundColor Yellow
                $null = Read-Host 'Press ENTER after creating .\pcdx_admin inside the VM'
            }
        }
    }
}

function Restore-DisposableCheckpoint {
    param([string]$TargetVm, [string]$SnapName)
    $s = @(Get-VMSnapshot -VMName $TargetVm -Name $SnapName -ErrorAction Stop) | Select-Object -First 1
    if ($null -eq $s) { throw "Disposable checkpoint '$SnapName' not found on '$TargetVm'." }
    Stop-VmForRestore -TargetVm $TargetVm
    Restore-VMSnapshot -VMSnapshot $s -Confirm:$false -ErrorAction Stop
    Start-VM -Name $TargetVm -ErrorAction Stop
    Wait-VmHeartbeat -TargetVm $TargetVm
}

function Write-ScenarioEvidence {
    param([string]$EvDir, [string]$ScenarioId, [hashtable]$Data)
    $path = Join-Path $EvDir "$ScenarioId.json"
    [IO.File]::WriteAllText($path, (($Data | ConvertTo-Json -Depth 8) + "`r`n"), [Text.UTF8Encoding]::new($false))
    $sha = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToUpperInvariant()
    return [ordered]@{ file = $path; sha256 = $sha }
}

$stamp = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
$outGuestDir = Join-Path $OutputReportRoot "${Guest}_$stamp"
$evDir = Join-Path $outGuestDir 'evidence'
New-Item -ItemType Directory -Path $outGuestDir, $evDir -Force | Out-Null

# Track all 28 scenario outcomes honestly (default NOT_RUN; NEVER auto-mark PASS!)
$matrixState = [ordered]@{}
foreach ($item in $catalog) {
    $matrixState[$item.id] = [ordered]@{
        id            = $item.id
        group         = $item.group
        kind          = $item.kind
        phase         = $item.phase
        title         = $item.title
        status        = 'NOT_RUN'
        detail        = ''
        evidence_file = $null
        evidence_sha  = $null
    }
}
function Set-ScenarioResult {
    param([string]$Id, [string]$Status, [string]$Detail, [hashtable]$EvidenceData = $null)
    $matrixState[$Id].status = $Status
    $matrixState[$Id].detail = $Detail
    if ($null -ne $EvidenceData) {
        $ev = Write-ScenarioEvidence -EvDir $evDir -ScenarioId $Id -Data $EvidenceData
        $matrixState[$Id].evidence_file = $ev.file
        $matrixState[$Id].evidence_sha  = $ev.sha256
    }
}

# --- CHECKPOINT PROTECTION STEP 1: Verify immutable clean checkpoint BEFORE any write ---
$protectedBefore = $null
$allSnapsBefore = @(Get-VMSnapshot -VMName $VmName -ErrorAction Stop)
$cleanSnap = @($allSnapsBefore | Where-Object {
    $_.Name -eq $ProtectedCleanCheckpointName -or
    ($ProtectedCleanCheckpointId -and $_.Id.ToString() -eq $ProtectedCleanCheckpointId)
}) | Select-Object -First 1
if ($Guest -eq 'Win11' -and $VmName -eq 'PCDX-WIN11-TEST' -and $null -eq $cleanSnap) {
    throw "SAFETY ABORT: Protected clean checkpoint '$ProtectedCleanCheckpointName' ($ProtectedCleanCheckpointId) missing on '$VmName'."
}
if ($null -ne $cleanSnap) {
    $protectedBefore = [ordered]@{
        name                   = [string]$cleanSnap.Name
        id                     = [string]$cleanSnap.Id
        creation_time_utc      = $cleanSnap.CreationTime.ToUniversalTime().ToString('o')
        parent_snapshot_id     = if ($cleanSnap.ParentSnapshotId) { [string]$cleanSnap.ParentSnapshotId } else { $null }
        configuration_location = [string]$cleanSnap.ConfigurationLocation
    }
    Write-Host "Protected clean checkpoint verified intact: $($cleanSnap.Name) ($($cleanSnap.Id))" -ForegroundColor Green
}

# --- CHECKPOINT PROTECTION STEP 2: ALWAYS preserve current active branch BEFORE any restore or test! ---
$priorStateSnap = "PCDX_SAVED_PRIOR_STATE_${Guest}_$stamp"
Write-Host "Saving current active VM state as '$priorStateSnap' before any test mutations..." -ForegroundColor Cyan
Checkpoint-VM -Name $VmName -SnapshotName $priorStateSnap -ErrorAction Stop

if ($BranchFromProtectedCleanCheckpoint -and $null -ne $cleanSnap) {
    Write-Host "Branching disposable child disk off immutable '$($cleanSnap.Name)' (original checkpoint never modified)..." -ForegroundColor Cyan
    Stop-VmForRestore -TargetVm $VmName
    Restore-VMSnapshot -VMSnapshot $cleanSnap -Confirm:$false -ErrorAction Stop
}

if ((Get-VM -Name $VmName).State -ne 'Running') {
    Write-Host "Starting disposable VM '$VmName'..." -ForegroundColor Cyan
    Start-VM -Name $VmName -ErrorAction Stop
}
Wait-VmHeartbeat -TargetVm $VmName

# Temporarily enable Guest Service Interface ONLY for verified artifact/helper staging, then restore original state.
$gsiWasEnabled = Enable-GuestServiceInterfaceAndWait -TargetVm $VmName
$conn = Connect-VmAdminSession -TargetVm $VmName -GuestLabel $Guest
$guestAdminCred = $conn.credential
$initSession = $conn.session

$stagingZip = Join-Path $env:TEMP ("pcdx_v7_rc1_vm28_stage_$stamp.zip")
$cleanBaseSnap = "PCDX_RC1_CLEAN_BASE_${Guest}_$stamp"
$installedBaseSnap = "PCDX_RC1_INSTALLED_BASE_${Guest}_$stamp"
$postRecoverySnap = "PCDX_RC1_POST_RECOVERY_${Guest}_$stamp"
$fatalRunError = $null

try {
    # Stage verified artifacts + exact repo revision (zero personal host data!)
    $targetRev = if ($ctx.revision) { $ctx.revision } else { (git -C $RepoRoot rev-parse HEAD).Trim() }
    $branch = (git -C $RepoRoot branch --show-current).Trim()
    $bundleStage = Join-Path $env:TEMP ("pcdx_v7_rc1_28stage_$stamp")
    New-Item -ItemType Directory -Path $bundleStage -Force | Out-Null
    try {
        & git -C $RepoRoot bundle create (Join-Path $bundleStage 'repo.bundle') $branch
        if ($LASTEXITCODE -ne 0) { throw "git bundle create failed for $branch" }
        & git -C $RepoRoot archive --format=zip --output (Join-Path $bundleStage 'repo_checkout.zip') $targetRev
        if ($LASTEXITCODE -ne 0) { throw "git archive failed for $targetRev" }
        Copy-Item -LiteralPath $ctx.installer_path -Destination (Join-Path $bundleStage 'PCDetectiveX-7.0.0-rc1-Setup.exe') -Force
        [IO.File]::WriteAllText((Join-Path $bundleStage 'EXPECTED_REVISION.txt'), $targetRev, [Text.UTF8Encoding]::new($false))
        [IO.File]::WriteAllText((Join-Path $bundleStage 'EXPECTED_INSTALLER_SHA256.txt'), $actualInstSha, [Text.UTF8Encoding]::new($false))
        $legacyV6 = Join-Path $RepoRoot 'dist\installer_output\PCDetectiveX-6.17.0-exp-rc3-Setup.exe'
        if (Test-Path -LiteralPath $legacyV6 -PathType Leaf) {
            Copy-Item -LiteralPath $legacyV6 -Destination (Join-Path $bundleStage 'PCDetectiveX-6.17.0-exp-rc3-Setup.exe') -Force
        }
        Compress-Archive -Path (Join-Path $bundleStage '*') -DestinationPath $stagingZip -CompressionLevel Optimal
    } finally {
        Remove-Item -LiteralPath $bundleStage -Recurse -Force -ErrorAction SilentlyContinue
    }

    Write-Host "Transferring verified V7 RC1 package to '$VmName' (C:\QA\stage.zip)..." -ForegroundColor Cyan
    Copy-VMFile -VMName $VmName -SourcePath $stagingZip -DestinationPath 'C:\QA\stage.zip' -FileSource Host -CreateFullPath -Force -ErrorAction Stop

    # --- BASELINE PREP INSIDE DISPOSABLE GUEST (accounts, SeBatchLogonRight, System Protection, clean C:\QA\work) ---
    $sess = $initSession
    $stdUserPwPlain = $null
    try {
        $basePrep = Invoke-Command -Session $sess -ArgumentList $actualInstSha, $targetRev, $branch -ScriptBlock {
            param($ExpectedSha, $ExpectedRev, $TargetBranch)
            Set-StrictMode -Version Latest
            $ErrorActionPreference = 'Stop'

            $qaRoot = 'C:\QA'
            $workDir = Join-Path $qaRoot 'work'
            if (Test-Path -LiteralPath $workDir) { Remove-Item -LiteralPath $workDir -Recurse -Force }
            New-Item -ItemType Directory -Path $workDir -Force | Out-Null
            Expand-Archive -LiteralPath (Join-Path $qaRoot 'stage.zip') -DestinationPath $workDir -Force

            $repoDir = Join-Path $workDir 'repo'
            $hasGit = [bool](Get-Command git -ErrorAction SilentlyContinue)
            if ($hasGit) {
                & git clone --branch $TargetBranch (Join-Path $workDir 'repo.bundle') $repoDir
                if ($LASTEXITCODE -ne 0) { throw "git clone failed ($LASTEXITCODE)" }
                & git -C $repoDir checkout --detach $ExpectedRev
                if ($LASTEXITCODE -ne 0) { throw "git checkout $ExpectedRev failed ($LASTEXITCODE)" }
            } else {
                New-Item -ItemType Directory -Path $repoDir -Force | Out-Null
                Expand-Archive -LiteralPath (Join-Path $workDir 'repo_checkout.zip') -DestinationPath $repoDir -Force
            }

            $setupExe = Join-Path $workDir 'PCDetectiveX-7.0.0-rc1-Setup.exe'
            $actual = (Get-FileHash -LiteralPath $setupExe -Algorithm SHA256).Hash.ToUpperInvariant()
            if ($actual -ne $ExpectedSha) { throw "Guest installer SHA-256 mismatch ($actual != $ExpectedSha)" }

            # Ensure isolated standard user pcdx_user exists with SeBatchLogonRight for RunLevel=Limited probe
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
    private struct LSA_UNICODE_STRING {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct LSA_OBJECT_ATTRIBUTES {
        public int Length;
        public IntPtr RootDirectory;
        public IntPtr ObjectName;
        public uint Attributes;
        public IntPtr SecurityDescriptor;
        public IntPtr SecurityQualityOfService;
    }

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
            var lus = new LSA_UNICODE_STRING {
                Length = (ushort)(right.Length * 2),
                MaximumLength = (ushort)((right.Length + 1) * 2),
                Buffer = strPtr
            };
            st = LsaAddAccountRights(policy, sidHandle.AddrOfPinnedObject(), ref lus, 1);
            if (st != 0) throw new Win32Exception((int)LsaNtStatusToWinError(st), "LsaAddAccountRights(SeBatchLogonRight) failed");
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
            if ($batchRc -ne 0) {
                throw "Win32 LogonUserW(LOGON32_LOGON_BATCH) failed for pcdx_user (win32=$batchRc)"
            }
            $schedSvc = Get-Service -Name 'Schedule' -ErrorAction SilentlyContinue
            if ($schedSvc -and $schedSvc.Status -ne 'Running') { Start-Service -Name 'Schedule' -ErrorAction SilentlyContinue }

            # Ensure System Protection is enabled on C: (NEVER touches SystemRestorePointCreationFrequency!)
            Enable-ComputerRestore -Drive 'C:\'
            $prevVssEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
            try {
                & vssadmin.exe Resize ShadowStorage /For=C: /On=C: /MaxSize=10% 2>&1 | Out-Null
                if ($LASTEXITCODE -ne 0) {
                    & vssadmin.exe Add ShadowStorage /For=C: /On=C: /MaxSize=10% 2>&1 | Out-Null
                }
            } finally {
                $ErrorActionPreference = $prevVssEap
            }

            return [ordered]@{
                os_caption      = [string](Get-CimInstance Win32_OperatingSystem).Caption
                os_build        = [int](Get-CimInstance Win32_OperatingSystem).BuildNumber
                has_git         = $hasGit
                installer_sha   = $actual
                std_user_pw     = $stdPw
                batch_logon_rc  = $batchRc
                clean_pf_absent = (-not (Test-Path -LiteralPath "$env:ProgramFiles\PC Detective X"))
            }
        }
        $stdUserPwPlain = $basePrep.std_user_pw
        Write-Host "Guest baseline ready: $($basePrep.os_caption) (build $($basePrep.os_build)), git=$($basePrep.has_git), batchRc=$($basePrep.batch_logon_rc), cleanPF=$($basePrep.clean_pf_absent)" -ForegroundColor Green
    } finally {
        Remove-PSSession $sess -ErrorAction SilentlyContinue
    }

    # Take clean disposable baseline checkpoint BEFORE any install or restore point!
    Write-Host "Creating disposable baseline checkpoint '$cleanBaseSnap'..." -ForegroundColor Cyan
    Checkpoint-VM -Name $VmName -SnapshotName $cleanBaseSnap -ErrorAction Stop

    # =========================================================================
    # PHASE A: Pre-Install Security Gates & Legacy v6 Upgrade (INST-03 install, INST-04, INST-11, INST-08)
    # =========================================================================
    Write-Host '=== PHASE A: Pre-Install Gates (INST-03 install, INST-04, INST-11, INST-08) ===' -ForegroundColor Cyan
    $sess = New-PSSession -VMName $VmName -Credential $guestAdminCred -ErrorAction Stop
    try {
        # INST-03 (Install half) + INST-04 (Reparse Junction)
        $phaseA1 = Invoke-Command -Session $sess -ScriptBlock {
            Set-StrictMode -Version Latest
            $ErrorActionPreference = 'Stop'
            $setup = 'C:\QA\work\PCDetectiveX-7.0.0-rc1-Setup.exe'
            $pfDir = "$env:ProgramFiles\PC Detective X"

            # INST-03 (install): harmless dummy process named 'Rob Run.exe' (copy of timeout.exe) inside disposable VM
            $stubDir = 'C:\QA\work\game_stub'
            New-Item -ItemType Directory -Path $stubDir -Force | Out-Null
            $stubExe = Join-Path $stubDir 'Rob Run.exe'
            Copy-Item -LiteralPath "$env:SystemRoot\System32\timeout.exe" -Destination $stubExe -Force
            $stubProc = Start-Process -FilePath $stubExe -ArgumentList @('/T','120','/NOBREAK') -WindowStyle Hidden -PassThru
            Start-Sleep -Seconds 1
            try {
                $pBlock = Start-Process -FilePath $setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
                $inst03Install = [ordered]@{
                    exit_code       = $pBlock.ExitCode
                    pf_dir_created  = (Test-Path -LiteralPath $pfDir)
                    pass            = ($pBlock.ExitCode -ne 0 -and (-not (Test-Path -LiteralPath $pfDir)))
                }
            } finally {
                if (-not $stubProc.HasExited) { Stop-Process -Id $stubProc.Id -Force -ErrorAction SilentlyContinue }
                Remove-Item -LiteralPath $stubDir -Recurse -Force -ErrorAction SilentlyContinue
            }

            # INST-04: Pre-planted NTFS directory junction at C:\Program Files\PC Detective X
            $jTarget = 'C:\QA\work\junction_target'
            New-Item -ItemType Directory -Path $jTarget -Force | Out-Null
            & cmd.exe /c "mklink /J `"$pfDir`" `"$jTarget`"" | Out-Null
            try {
                $pJunc = Start-Process -FilePath $setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
                $targetFiles = @(Get-ChildItem -LiteralPath $jTarget -Recurse -File -ErrorAction SilentlyContinue)
                $inst04 = [ordered]@{
                    exit_code          = $pJunc.ExitCode
                    target_file_count  = $targetFiles.Count
                    pass               = ($pJunc.ExitCode -ne 0 -and $targetFiles.Count -eq 0)
                }
            } finally {
                if (Test-Path -LiteralPath $pfDir) { [IO.Directory]::Delete($pfDir, $false) }
                Remove-Item -LiteralPath $jTarget -Recurse -Force -ErrorAction SilentlyContinue
            }

            # INST-11: Partial-install failure quarantine (plant non-admin writable AuditDir so HardenAndVerify fails closed)
            $auditDir = "$env:ProgramData\PCDetectiveX_Audit"
            New-Item -ItemType Directory -Path $auditDir -Force | Out-Null
            & icacls.exe $auditDir /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null
            $pFail = Start-Process -FilePath $setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
            $workerExists = Test-Path -LiteralPath (Join-Path $pfDir 'pcdx-optimizer-worker.exe')
            $inst11 = [ordered]@{
                exit_code                  = $pFail.ExitCode
                worker_quarantined_absent  = (-not $workerExists)
                pass                       = ($pFail.ExitCode -ne 0 -and (-not $workerExists))
            }

            return [ordered]@{ inst03_install = $inst03Install; inst04 = $inst04; inst11 = $inst11 }
        }
        Set-ScenarioResult -Id 'INST-04' -Status $(if ($phaseA1.inst04.pass) { 'PASS' } else { 'FAIL' }) -Detail "exit=$($phaseA1.inst04.exit_code), files_written=$($phaseA1.inst04.target_file_count)" -EvidenceData $phaseA1.inst04
        Set-ScenarioResult -Id 'INST-11' -Status $(if ($phaseA1.inst11.pass) { 'PASS' } else { 'FAIL' }) -Detail "exit=$($phaseA1.inst11.exit_code), worker_quarantined=$($phaseA1.inst11.worker_quarantined_absent)" -EvidenceData $phaseA1.inst11
        $inst03InstallEv = $phaseA1.inst03_install
    } finally {
        Remove-PSSession $sess -ErrorAction SilentlyContinue
    }

    # Reset cleanly to $cleanBaseSnap before INST-08 (Legacy v6 -> V7 upgrade)
    Restore-DisposableCheckpoint -TargetVm $VmName -SnapName $cleanBaseSnap
    $sess = New-PSSession -VMName $VmName -Credential $guestAdminCred -ErrorAction Stop
    try {
        $inst08Res = Invoke-Command -Session $sess -ScriptBlock {
            Set-StrictMode -Version Latest
            $ErrorActionPreference = 'Stop'
            $v6Setup = 'C:\QA\work\PCDetectiveX-6.17.0-exp-rc3-Setup.exe'
            $v7Setup = 'C:\QA\work\PCDetectiveX-7.0.0-rc1-Setup.exe'
            $userData = Join-Path $env:LOCALAPPDATA 'PCDetectiveX'
            New-Item -ItemType Directory -Path $userData -Force | Out-Null
            [IO.File]::WriteAllText((Join-Path $userData 'settings.json'), '{"mode":"Balanced","language":"Arabic","custom_marker":"v6_preserved"}')
            [IO.File]::WriteAllText((Join-Path $userData 'telemetry.redb'), 'synthetic-v6-telemetry-marker')
            [IO.File]::WriteAllText((Join-Path $userData 'sample.pcdxs'), 'synthetic-v6-session-marker')
            $preHashes = @{}
            foreach ($f in Get-ChildItem -LiteralPath $userData -File) {
                $preHashes[$f.Name] = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
            }
            $v6Exit = $null
            if (Test-Path -LiteralPath $v6Setup -PathType Leaf) {
                $p6 = Start-Process -FilePath $v6Setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
                $v6Exit = $p6.ExitCode
            }
            $p7 = Start-Process -FilePath $v7Setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
            $mismatches = @()
            foreach ($k in $preHashes.Keys) {
                $fp = Join-Path $userData $k
                if (-not (Test-Path -LiteralPath $fp) -or (Get-FileHash -LiteralPath $fp -Algorithm SHA256).Hash -ne $preHashes[$k]) {
                    $mismatches += $k
                }
            }
            $v7ExeOk = Test-Path -LiteralPath "$env:ProgramFiles\PC Detective X\pc-detective-x.exe"
            $v7UninstKey = Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{E9C4B812-3D71-4A95-8B2E-7F04C91A5E70}_is1'
            return [ordered]@{
                v6_setup_present = (Test-Path -LiteralPath $v6Setup)
                v6_exit_code     = $v6Exit
                v7_exit_code     = $p7.ExitCode
                v7_installed_pf  = $v7ExeOk
                v7_appid_key_ok  = $v7UninstKey
                user_mismatches  = $mismatches
                pass             = ((Test-Path -LiteralPath $v6Setup) -and $v6Exit -eq 0 -and $p7.ExitCode -eq 0 -and $v7ExeOk -and $v7UninstKey -and $mismatches.Count -eq 0)
            }
        }
        Set-ScenarioResult -Id 'INST-08' -Status $(if ($inst08Res.pass) { 'PASS' } else { 'FAIL' }) -Detail "v6_exit=$($inst08Res.v6_exit_code), v7_exit=$($inst08Res.v7_exit_code), mismatches=$($inst08Res.user_mismatches.Count)" -EvidenceData $inst08Res
    } finally {
        Remove-PSSession $sess -ErrorAction SilentlyContinue
    }

    # =========================================================================
    # PHASE B: Canonical Clean Install (INST-01), Standard-User Checks (VM-01/VM-02/INST-02),
    #          Hardlink (INST-05), Running-App (INST-14), Uninstall Block (INST-03),
    #          Upgrade & Repair (INST-09), Broken-Upgrade Rollback (INST-10), Clean Uninstall (INST-13)
    # =========================================================================
    Write-Host '=== PHASE B: Clean Install & Complete Installer Matrix ===' -ForegroundColor Cyan
    Restore-DisposableCheckpoint -TargetVm $VmName -SnapName $cleanBaseSnap

    $sess = New-PSSession -VMName $VmName -Credential $guestAdminCred -ErrorAction Stop
    try {
        # INST-01: Canonical Schema-2 v7_release_qa.ps1 -Mode VM (when git present) + RunSilentInstallAndVerify
        $inst01Res = Invoke-Command -Session $sess -ArgumentList $Guest, $actualInstSha -ScriptBlock {
            param($TargetGuest, $ExpectedSha)
            Set-StrictMode -Version Latest
            $ErrorActionPreference = 'Stop'
            $env:PCDX_DISPOSABLE_VM_APPROVED = 'YES_DISPOSABLE_VM_ONLY'
            $setup = 'C:\QA\work\PCDetectiveX-7.0.0-rc1-Setup.exe'
            $repoDir = 'C:\QA\work\repo'
            $hasGit = [bool](Get-Command git -ErrorAction SilentlyContinue)
            $qaRunDir = $null
            $qaReportPath = $null
            $instReportPath = 'C:\QA\work\inst01_clean.json'
            if ($hasGit) {
                $qaLines = @(& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $repoDir 'scripts\v7_release_qa.ps1') `
                    -Mode VM -GamingEnded -ConfirmDisposableVm -Guest $TargetGuest -InstallerPath $setup -InstallerSha256 $ExpectedSha)
                if ($LASTEXITCODE -ne 0) { throw "v7_release_qa.ps1 -Mode VM failed ($LASTEXITCODE)" }
                $qaReportPath = ($qaLines | Select-Object -Last 1).Trim()
                $qaRunDir = Split-Path -Parent $qaReportPath
                Copy-Item -LiteralPath (Join-Path $qaRunDir 'guest-install.json') -Destination $instReportPath -Force
            } else {
                & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $repoDir 'scripts\v7_vm_installer_acceptance.ps1') `
                    -Mode RunSilentInstallAndVerify -ConfirmDisposableVm -InstallerPath $setup -ReportPath $instReportPath
                if ($LASTEXITCODE -ne 0) { throw "RunSilentInstallAndVerify failed ($LASTEXITCODE)" }
            }
            $parsed = (Get-Content -LiteralPath $instReportPath -Raw) | ConvertFrom-Json
            $failed = @($parsed.results | Where-Object { $_.status -ne 'PASS' })
            return [ordered]@{
                has_git         = $hasGit
                qa_run_dir      = $qaRunDir
                qa_report_path  = $qaReportPath
                inst_report     = $instReportPath
                checks_count    = @($parsed.results).Count
                failed_count    = $failed.Count
                pass            = ($failed.Count -eq 0 -and @($parsed.results).Count -ge 4)
            }
        }
        if ($inst01Res.qa_run_dir) {
            Copy-Item -FromSession $sess -Path (Join-Path $inst01Res.qa_run_dir '*') -Destination $outGuestDir -Recurse -Force
        }
        Copy-Item -FromSession $sess -Path $inst01Res.inst_report -Destination (Join-Path $evDir 'INST-01_raw.json') -Force
        Set-ScenarioResult -Id 'INST-01' -Status $(if ($inst01Res.pass) { 'PASS' } else { 'FAIL' }) -Detail "checks=$($inst01Res.checks_count), schema2_vm_report=$([bool]$inst01Res.qa_report_path)" -EvidenceData $inst01Res
    } finally {
        Remove-PSSession $sess -ErrorAction SilentlyContinue
    }

    # Checkpoint clean installed state BEFORE any restore points or destructive mutations!
    Write-Host "Creating disposable clean-installed checkpoint '$installedBaseSnap'..." -ForegroundColor Cyan
    Checkpoint-VM -Name $VmName -SnapshotName $installedBaseSnap -ErrorAction Stop

    $sess = New-PSSession -VMName $VmName -Credential $guestAdminCred -ErrorAction Stop
    try {
        $phaseB = Invoke-Command -Session $sess -ArgumentList $stdUserPwPlain -ScriptBlock {
            param($StdPw)
            Set-StrictMode -Version Latest
            $ErrorActionPreference = 'Stop'
            $env:PCDX_DISPOSABLE_VM_APPROVED = 'YES_DISPOSABLE_VM_ONLY'
            $pfDir = "$env:ProgramFiles\PC Detective X"
            $setup = 'C:\QA\work\PCDetectiveX-7.0.0-rc1-Setup.exe'
            $unins = Join-Path $pfDir 'unins000.exe'
            $repoDir = 'C:\QA\work\repo'
            $instScript = Join-Path $repoDir 'scripts\v7_vm_installer_acceptance.ps1'
            $hardenScript = Join-Path $pfDir 'scripts\v7_harden_install_acl.ps1'

            # --- VM-01, VM-02, INST-02 (Automated standard-user scheduled task as pcdx_user, RunLevel=Limited) ---
            $stdDir = 'C:\QA\stduser_run'
            New-Item -ItemType Directory -Path $stdDir -Force | Out-Null
            & icacls.exe $stdDir /grant 'pcdx_user:(OI)(CI)M' | Out-Null
            $stdScript = Join-Path $stdDir 'run_std.ps1'
            @'
$ErrorActionPreference = 'Stop'
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$pr = New-Object Security.Principal.WindowsPrincipal($id)
$isAdmin = $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$pfDir = "$env:ProgramFiles\PC Detective X"
$optOut = (& (Join-Path $pfDir 'pcdx-optimizer.exe') summary | Out-String) | ConvertFrom-Json
$tmpWorker = Join-Path $env:TEMP ('pcdx_untrusted_' + [guid]::NewGuid().ToString('N') + '.exe')
Copy-Item -LiteralPath (Join-Path $pfDir 'pcdx-optimizer-worker.exe') -Destination $tmpWorker -Force
try {
    $tempSelf = (& $tmpWorker self-check | Out-String) | ConvertFrom-Json
} finally {
    Remove-Item -LiteralPath $tmpWorker -Force -ErrorAction SilentlyContinue
}
$mainBytes = [IO.File]::ReadAllBytes((Join-Path $pfDir 'pc-detective-x.exe'))
$mainAscii = [Text.Encoding]::ASCII.GetString($mainBytes)
$asInvokerOk = ($mainAscii -match 'level="asInvoker"') -and ($mainAscii -notmatch 'level="requireAdministrator"')
$zeroVcRuntime = ($mainAscii -notmatch 'VCRUNTIME140\.dll')
$res = [ordered]@{
    user                        = [string]$id.Name
    is_admin                    = [bool]$isAdmin
    optimizer_definitions_count = [int]$optOut.definitions
    temp_worker_rejected        = (-not [bool]$tempSelf.under_protected_install_root)
    main_manifest_as_invoker    = [bool]$asInvokerOk
    zero_vcruntime140_import    = [bool]$zeroVcRuntime
}
($res | ConvertTo-Json -Depth 5) | Set-Content -LiteralPath 'C:\QA\stduser_run\result.json' -Encoding UTF8
'@ | Set-Content -LiteralPath $stdScript -Encoding UTF8
            $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$stdScript`""
            Register-ScheduledTask -TaskName 'PCDX_RC1_StdUser_Probe' -Action $act -User 'pcdx_user' -Password $StdPw -RunLevel Limited -Force | Out-Null
            Start-ScheduledTask -TaskName 'PCDX_RC1_StdUser_Probe'
            $dl = (Get-Date).AddSeconds(60)
            while ((Get-Date) -lt $dl) {
                $ti = Get-ScheduledTask -TaskName 'PCDX_RC1_StdUser_Probe'
                if ($ti.State -eq 'Ready' -and (Test-Path -LiteralPath 'C:\QA\stduser_run\result.json')) { break }
                Start-Sleep -Seconds 2
            }
            $taskInfo = Get-ScheduledTaskInfo -TaskName 'PCDX_RC1_StdUser_Probe' -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName 'PCDX_RC1_StdUser_Probe' -Confirm:$false -ErrorAction SilentlyContinue
            if (-not (Test-Path -LiteralPath 'C:\QA\stduser_run\result.json' -PathType Leaf)) {
                $rc = if ($taskInfo) { $taskInfo.LastTaskResult } else { 'unknown' }
                throw "PCDX_RC1_StdUser_Probe did not produce result.json (LastTaskResult=$rc)"
            }
            $stdRes = (Get-Content -LiteralPath 'C:\QA\stduser_run\result.json' -Raw) | ConvertFrom-Json
            $pfSelf = (& (Join-Path $pfDir 'pcdx-optimizer-worker.exe') self-check | Out-String) | ConvertFrom-Json

            # --- INST-05: Real NTFS Hardlink Attack Rejection ---
            $hlPath = 'C:\QA\work\hl_worker_attack.exe'
            if (Test-Path -LiteralPath $hlPath) { Remove-Item -LiteralPath $hlPath -Force }
            & cmd.exe /c "mklink /H `"$hlPath`" `"$pfDir\pcdx-optimizer-worker.exe`"" | Out-Null
            try {
                $prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
                $hlAclOut = (& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $hardenScript -Mode VerifyOnly 2>&1) | Out-String
                $hlAclExit = $LASTEXITCODE
                $ErrorActionPreference = $prevEap
                $hlSelf = (& (Join-Path $pfDir 'pcdx-optimizer-worker.exe') self-check | Out-String) | ConvertFrom-Json
            } finally {
                Remove-Item -LiteralPath $hlPath -Force -ErrorAction SilentlyContinue
            }
            $postHlSelf = (& (Join-Path $pfDir 'pcdx-optimizer-worker.exe') self-check | Out-String) | ConvertFrom-Json
            $inst05 = [ordered]@{
                verify_only_exit_on_hardlink = $hlAclExit
                self_check_has_hardlink      = [bool]$hlSelf.has_hardlink
                self_check_link_count        = [int]$hlSelf.hardlink_count
                recovered_link_count         = [int]$postHlSelf.hardlink_count
                pass                         = ($hlAclExit -ne 0 -and $hlSelf.has_hardlink -and $hlSelf.hardlink_count -eq 2 -and $postHlSelf.hardlink_count -eq 1)
            }

            # --- INST-14: Running App No Force-Kill & /VERYSILENT Fail-Closed (Session-0 safe) ---
            $isoApp = 'C:\QA\work\inst14_appdata'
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
                # In headless Session 0, GUI window init may exit cleanly; hold companion installed worker waiting on stdin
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
            try {
                $pSetupRun = Start-Process -FilePath $setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
                $aliveAfterSetup = (-not $appProc.HasExited)
                $pUninsRun = Start-Process -FilePath $unins -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
                $aliveAfterUnins = (-not $appProc.HasExited)
            } finally {
                if (-not $appProc.HasExited) { $appProc.Kill() }
                Start-Sleep -Seconds 1
            }
            $inst14 = [ordered]@{
                held_installed_binary      = $heldBinary
                setup_exit_while_running   = $pSetupRun.ExitCode
                alive_after_setup          = $aliveAfterSetup
                unins_exit_while_running   = $pUninsRun.ExitCode
                alive_after_unins          = $aliveAfterUnins
                pass                       = ($pSetupRun.ExitCode -ne 0 -and $aliveAfterSetup -and $pUninsRun.ExitCode -ne 0 -and $aliveAfterUnins)
            }

            # --- INST-03 (Uninstall half): Gaming/Anti-Cheat Block during Uninstall ---
            $stubDir2 = 'C:\QA\work\game_stub_u'
            New-Item -ItemType Directory -Path $stubDir2 -Force | Out-Null
            $stubExe2 = Join-Path $stubDir2 'Rob Run.exe'
            Copy-Item -LiteralPath "$env:SystemRoot\System32\timeout.exe" -Destination $stubExe2 -Force
            $stubProc2 = Start-Process -FilePath $stubExe2 -ArgumentList @('/T','120','/NOBREAK') -WindowStyle Hidden -PassThru
            Start-Sleep -Seconds 1
            try {
                $pUBlock = Start-Process -FilePath $unins -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
                $all4Remain = (@('pc-detective-x.exe','pcdx-optimizer.exe','pcdx-optimizer-worker.exe','pcdx-emergency-recovery.exe') | Where-Object { -not (Test-Path -LiteralPath (Join-Path $pfDir $_)) }).Count -eq 0
                $inst03Unins = [ordered]@{ exit_code = $pUBlock.ExitCode; all_4_binaries_preserved = $all4Remain; pass = ($pUBlock.ExitCode -ne 0 -and $all4Remain) }
            } finally {
                if (-not $stubProc2.HasExited) { Stop-Process -Id $stubProc2.Id -Force -ErrorAction SilentlyContinue }
                Remove-Item -LiteralPath $stubDir2 -Recurse -Force -ErrorAction SilentlyContinue
            }

            # --- INST-09: In-Place V7 Upgrade + Repair of Missing Binary ---
            $userData = Join-Path $env:LOCALAPPDATA 'PCDetectiveX'
            New-Item -ItemType Directory -Path $userData -Force | Out-Null
            [IO.File]::WriteAllText((Join-Path $userData 'v7_user_keep.json'), '{"keep":true}')
            $snap09 = 'C:\QA\work\snap09.json'
            & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $instScript -Mode CaptureDataSnapshot -ConfirmDisposableVm -ReportPath $snap09 | Out-Null
            $pUp = Start-Process -FilePath $setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
            $up09 = 'C:\QA\work\up09.json'
            & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $instScript -Mode VerifyUpgradePreservation -ConfirmDisposableVm -BaselineSnapshotPath $snap09 -ReportPath $up09 | Out-Null
            $up09Obj = (Get-Content -LiteralPath $up09 -Raw) | ConvertFrom-Json
            # Repair test: delete pcdx-optimizer.exe and re-run Setup
            $optPath = Join-Path $pfDir 'pcdx-optimizer.exe'
            $origOptSha = (Get-FileHash -LiteralPath $optPath -Algorithm SHA256).Hash
            Remove-Item -LiteralPath $optPath -Force
            $pRep = Start-Process -FilePath $setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
            $rep09 = 'C:\QA\work\rep09.json'
            & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $instScript -Mode VerifyUpgradePreservation -ConfirmDisposableVm -BaselineSnapshotPath $snap09 -ReportPath $rep09 | Out-Null
            $rep09Obj = (Get-Content -LiteralPath $rep09 -Raw) | ConvertFrom-Json
            $repairedSha = if (Test-Path -LiteralPath $optPath) { (Get-FileHash -LiteralPath $optPath -Algorithm SHA256).Hash } else { '' }
            $inst09 = [ordered]@{
                upgrade_exit      = $pUp.ExitCode
                upgrade_all_pass  = (@($up09Obj.results | Where-Object { $_.status -ne 'PASS' }).Count -eq 0)
                repair_exit       = $pRep.ExitCode
                repair_all_pass   = (@($rep09Obj.results | Where-Object { $_.status -ne 'PASS' }).Count -eq 0)
                repaired_sha_ok   = ($repairedSha -eq $origOptSha)
                pass              = ($pUp.ExitCode -eq 0 -and (@($up09Obj.results | Where-Object { $_.status -ne 'PASS' }).Count -eq 0) -and $pRep.ExitCode -eq 0 -and (@($rep09Obj.results | Where-Object { $_.status -ne 'PASS' }).Count -eq 0) -and $repairedSha -eq $origOptSha)
            }

            # --- INST-10: Simulated Broken Upgrade Automatic Rollback ---
            & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $hardenScript -Mode BackupBeforeUpgrade -InstallDir $pfDir | Out-Null
            [IO.File]::WriteAllText($optPath, 'CORRUPTED-UPGRADE-BINARY')
            & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $hardenScript -Mode RestoreUpgradeBackup -InstallDir $pfDir | Out-Null
            $restoredSha = (Get-FileHash -LiteralPath $optPath -Algorithm SHA256).Hash
            $vAfterRb = (& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $hardenScript -Mode VerifyOnly -InstallDir $pfDir | Out-String) | ConvertFrom-Json
            & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $hardenScript -Mode CleanupUpgradeBackup -InstallDir $pfDir | Out-Null
            $inst10 = [ordered]@{
                restored_sha_match = ($restoredSha -eq $origOptSha)
                all_compliant      = [bool]$vAfterRb.all_compliant
                backup_cleaned     = (-not (Test-Path -LiteralPath "$env:ProgramData\PCDetectiveX_UpgradeBackup"))
                pass               = ($restoredSha -eq $origOptSha -and $vAfterRb.all_compliant -and (-not (Test-Path -LiteralPath "$env:ProgramData\PCDetectiveX_UpgradeBackup")))
            }

            # --- INST-13: Clean Uninstall With ZERO Recovery Data ---
            $snap13 = 'C:\QA\work\snap13.json'
            & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $instScript -Mode CaptureDataSnapshot -ConfirmDisposableVm -ReportPath $snap13 | Out-Null
            $pU13 = Start-Process -FilePath $unins -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
            $ver13 = 'C:\QA\work\ver13.json'
            & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $instScript -Mode VerifyUninstallPreservation -ConfirmDisposableVm -BaselineSnapshotPath $snap13 -ReportPath $ver13 | Out-Null
            $ver13Obj = (Get-Content -LiteralPath $ver13 -Raw) | ConvertFrom-Json
            $inst13 = [ordered]@{
                uninstall_exit = $pU13.ExitCode
                result         = $ver13Obj.results[0]
                pass           = ($pU13.ExitCode -eq 0 -and $ver13Obj.results[0].status -eq 'PASS' -and (-not $ver13Obj.results[0].emergency_cli_preserved))
            }

            return [ordered]@{
                std_user      = $stdRes
                pf_self_check = $pfSelf
                inst05        = $inst05
                inst14        = $inst14
                inst03_unins  = $inst03Unins
                inst09        = $inst09
                inst10        = $inst10
                inst13        = $inst13
            }
        }

        $vm01Pass = ((-not $phaseB.std_user.is_admin) -and $phaseB.std_user.optimizer_definitions_count -eq 145)
        $vm02Pass = ($phaseB.pf_self_check.under_protected_install_root -and (-not $phaseB.pf_self_check.has_hardlink) -and $phaseB.std_user.temp_worker_rejected)
        Set-ScenarioResult -Id 'VM-01' -Status $(if ($vm01Pass) { 'PASS' } else { 'FAIL' }) -Detail "std_user=$($phaseB.std_user.user), is_admin=$($phaseB.std_user.is_admin), defs=$($phaseB.std_user.optimizer_definitions_count)" -EvidenceData $phaseB.std_user
        Set-ScenarioResult -Id 'VM-02' -Status $(if ($vm02Pass) { 'PASS' } else { 'FAIL' }) -Detail "pf_protected=$($phaseB.pf_self_check.under_protected_install_root), std_temp_rejected=$($phaseB.std_user.temp_worker_rejected)" -EvidenceData ([ordered]@{ pf = $phaseB.pf_self_check; std = $phaseB.std_user })
        Set-ScenarioResult -Id 'INST-02' -Status $(if ($phaseB.std_user.main_manifest_as_invoker -and $phaseB.std_user.zero_vcruntime140_import) { 'PENDING_INTERACTIVE_DESKTOP' } else { 'FAIL' }) -Detail "Automated std-user manifest (asInvoker, zero VCRUNTIME140) PASS; awaiting interactive desktop GUI launch & green Protected Worker Verified pill" -EvidenceData $phaseB.std_user
        $inst03Pass = ($inst03InstallEv.pass -and $phaseB.inst03_unins.pass)
        Set-ScenarioResult -Id 'INST-03' -Status $(if ($inst03Pass) { 'PASS' } else { 'FAIL' }) -Detail "install_blocked=$($inst03InstallEv.pass), uninstall_blocked=$($phaseB.inst03_unins.pass)" -EvidenceData ([ordered]@{ install = $inst03InstallEv; uninstall = $phaseB.inst03_unins })
        Set-ScenarioResult -Id 'INST-05' -Status $(if ($phaseB.inst05.pass) { 'PASS' } else { 'FAIL' }) -Detail "verify_exit=$($phaseB.inst05.verify_only_exit_on_hardlink), links=$($phaseB.inst05.self_check_link_count)->$($phaseB.inst05.recovered_link_count)" -EvidenceData $phaseB.inst05
        Set-ScenarioResult -Id 'INST-09' -Status $(if ($phaseB.inst09.pass) { 'PASS' } else { 'FAIL' }) -Detail "upgrade=$($phaseB.inst09.upgrade_all_pass), repair=$($phaseB.inst09.repair_all_pass), sha_ok=$($phaseB.inst09.repaired_sha_ok)" -EvidenceData $phaseB.inst09
        Set-ScenarioResult -Id 'INST-10' -Status $(if ($phaseB.inst10.pass) { 'PASS' } else { 'FAIL' }) -Detail "restored_sha=$($phaseB.inst10.restored_sha_match), compliant=$($phaseB.inst10.all_compliant)" -EvidenceData $phaseB.inst10
        Set-ScenarioResult -Id 'INST-13' -Status $(if ($phaseB.inst13.pass) { 'PASS' } else { 'FAIL' }) -Detail "clean_uninstall_exit=$($phaseB.inst13.uninstall_exit), no_emerg_leftover=$(-not $phaseB.inst13.result.emergency_cli_preserved)" -EvidenceData $phaseB.inst13
        Set-ScenarioResult -Id 'INST-14' -Status $(if ($phaseB.inst14.pass) { 'PASS' } else { 'FAIL' }) -Detail "setup_abort=$($phaseB.inst14.setup_exit_while_running), unins_abort=$($phaseB.inst14.unins_exit_while_running), app_never_killed=$($phaseB.inst14.alive_after_unins)" -EvidenceData $phaseB.inst14
    } finally {
        Remove-PSSession $sess -ErrorAction SilentlyContinue
    }

    # =========================================================================
    # PHASE C: System Restore, 24h Cooldown & VSS Disabled Fail-Closed (INST-07 CLI, VM-04, VM-05, VM-06)
    # =========================================================================
    Write-Host '=== PHASE C: System Restore, Cooldown & VSS Disabled (VM-04, VM-05, VM-06, INST-07 CLI) ===' -ForegroundColor Cyan
    Restore-DisposableCheckpoint -TargetVm $VmName -SnapName $installedBaseSnap
    $sess = New-PSSession -VMName $VmName -Credential $guestAdminCred -ErrorAction Stop
    try {
        $phaseC = Invoke-Command -Session $sess -ScriptBlock {
            Set-StrictMode -Version Latest
            $ErrorActionPreference = 'Stop'
            $env:PCDX_DISPOSABLE_VM_APPROVED = 'YES_DISPOSABLE_VM_ONLY'
            $pfDir = "$env:ProgramFiles\PC Detective X"
            $emergExe = Join-Path $pfDir 'pcdx-emergency-recovery.exe'
            $workerExe = Join-Path $pfDir 'pcdx-optimizer-worker.exe'
            $vmScript = 'C:\QA\work\repo\scripts\v7_vm_acceptance_harness.ps1'

            # INST-07 (read-only elevated probe: zero restore points created)
            $beforeCnt = @(Get-CimInstance -Namespace root/default -ClassName SystemRestore).Count
            $probeJson = (& $emergExe probe-system-protection | Out-String) | ConvertFrom-Json
            $inspJson = (& $emergExe inspect-v2 "$env:ProgramData\PCDetectiveX\Recovery" | Out-String) | ConvertFrom-Json
            $afterCnt = @(Get-CimInstance -Namespace root/default -ClassName SystemRestore).Count
            $inst07Cli = [ordered]@{ before_rp = $beforeCnt; after_rp = $afterCnt; probe = $probeJson; inspect = $inspJson; pass = ($beforeCnt -eq $afterCnt -and $probeJson.zero_writes_performed -and $inspJson.zero_writes_performed) }

            # VM-04 & VM-05 via RunLiveVmSuite
            $suitePath = 'C:\QA\work\vm_suite_phaseC.json'
            & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $vmScript -Mode RunLiveVmSuite -ConfirmDisposableVm -ReportPath $suitePath | Out-Null
            $suiteObj = (Get-Content -LiteralPath $suitePath -Raw) | ConvertFrom-Json
            $vm04 = @($suiteObj.results | Where-Object { $_.id -eq 'VM-04' }) | Select-Object -First 1
            $vm05 = @($suiteObj.results | Where-Object { $_.id -eq 'VM-05' }) | Select-Object -First 1

            # VM-06: Disable VSS service on disposable VM -> verify fail-closed -> restore VSS
            Stop-Service -Name VSS -Force -ErrorAction SilentlyContinue
            Set-Service -Name VSS -StartupType Disabled
            try {
                $vssProbe = (& $emergExe probe-system-protection | Out-String) | ConvertFrom-Json
                $vssWorker = (& $workerExe host-canary-visual-animation --dry-run | Out-String) | ConvertFrom-Json
                $vm06 = [ordered]@{
                    availability        = [string]$vssProbe.protection.availability
                    worker_ready        = [bool]$vssWorker.ready_for_explicit_approval
                    zero_writes         = [bool]$vssWorker.zero_writes_performed
                    pass                = ($vssProbe.protection.availability -eq 'ServiceUnavailable' -and (-not $vssWorker.ready_for_explicit_approval) -and $vssWorker.zero_writes_performed)
                }
            } finally {
                Set-Service -Name VSS -StartupType Manual
            }
            return [ordered]@{ inst07_cli = $inst07Cli; vm04 = $vm04; vm05 = $vm05; vm06 = $vm06 }
        }
        Set-ScenarioResult -Id 'INST-07' -Status $(if ($phaseC.inst07_cli.pass) { 'PENDING_INTERACTIVE_DESKTOP' } else { 'FAIL' }) -Detail "CLI read-only probe PASS (zero restore points created); awaiting GUI button verification" -EvidenceData $phaseC.inst07_cli
        Set-ScenarioResult -Id 'VM-04' -Status $(if ($phaseC.vm04 -and $phaseC.vm04.status -eq 'PASS') { 'PASS' } else { 'FAIL' }) -Detail "status=$($phaseC.vm04.status), seq=$($phaseC.vm04.verified_sequence)" -EvidenceData ([ordered]@{ vm04 = $phaseC.vm04 })
        $vm05Pass = ($phaseC.vm05 -and $phaseC.vm05.status -match '^PASS_COOLDOWN_')
        Set-ScenarioResult -Id 'VM-05' -Status $(if ($vm05Pass) { 'PASS' } else { 'FAIL' }) -Detail "status=$($phaseC.vm05.status)" -EvidenceData ([ordered]@{ vm05 = $phaseC.vm05 })
        Set-ScenarioResult -Id 'VM-06' -Status $(if ($phaseC.vm06.pass) { 'PASS' } else { 'FAIL' }) -Detail "availability=$($phaseC.vm06.availability), worker_ready=$($phaseC.vm06.worker_ready)" -EvidenceData $phaseC.vm06
    } finally {
        Remove-PSSession $sess -ErrorAction SilentlyContinue
    }

    # =========================================================================
    # PHASE D: Interactive Desktop UAC & Real DPAPI visual.animation Workflow
    #          (INST-02 pill, INST-06, INST-07 GUI, VM-03, VM-07, VM-08, VM-09, VM-10)
    # CRITICAL: Restore $installedBaseSnap FIRST so VM-04's restore point does NOT trigger 24h cooldown!
    # =========================================================================
    Write-Host '=== PHASE D: Interactive Desktop UAC & Real DPAPI visual.animation Workflow ===' -ForegroundColor Cyan
    Restore-DisposableCheckpoint -TargetVm $VmName -SnapName $installedBaseSnap

    $sess = New-PSSession -VMName $VmName -Credential $guestAdminCred -ErrorAction Stop
    try {
        # Stage 1-click guided interactive desktop runner on VM Public Desktop
        Invoke-Command -Session $sess -ScriptBlock {
            $psRunner = @'
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$pfDir = "$env:ProgramFiles\PC Detective X"
$recDir = "$env:ProgramData\PCDetectiveX\Recovery"
$worker = (Get-Item -LiteralPath (Join-Path $pfDir 'pcdx-optimizer-worker.exe')).FullName
$emerg = (Get-Item -LiteralPath (Join-Path $pfDir 'pcdx-emergency-recovery.exe')).FullName
$outPath = 'C:\QA\work\interactive_desktop_report.json'

Write-Host '=== PC DETECTIVE X V7 — INTERACTIVE DESKTOP ACCEPTANCE (VM-07..VM-10) ===' -ForegroundColor Cyan
$env:PCDX_HOST_CANARY_VISUAL_ANIMATION = 'YES_SINGLE_LOW_RISK_TEST'
$env:PCDX_DISPOSABLE_VM_APPROVED = 'YES_DISPOSABLE_VM_ONLY'

# Run real 10-step visual.animation workflow directly against C:\ProgramData\PCDetectiveX\Recovery
$prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
try {
    $raw = (& $worker host-canary-visual-animation --execute-approved-host-canary --approval-phrase 'APPROVE-HOST-VISUAL-ANIMATION-ONLY' --store-dir $recDir --emergency-cli $emerg 2>&1) | Out-String
    $exitCode = $LASTEXITCODE
    $dpapiRaw = (& $emerg verify-v2-dpapi $recDir --confirm-vm-dpapi 2>&1) | Out-String
    $dpapiExit = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $prevEap
}
$parsed = try { $raw | ConvertFrom-Json } catch { [ordered]@{ raw = $raw.Trim() } }
$dpapiObj = try { $dpapiRaw | ConvertFrom-Json } catch { [ordered]@{ raw = $dpapiRaw.Trim() } }
Write-Host "Workflow exit=$exitCode | DPAPI verify exit=$dpapiExit" -ForegroundColor $(if ($exitCode -eq 0 -and $dpapiExit -eq 0) { 'Green' } else { 'Red' })
if ($exitCode -ne 0) { Write-Host $raw -ForegroundColor Yellow }
if ($dpapiExit -ne 0) { Write-Host $dpapiRaw -ForegroundColor Yellow }

$report = [ordered]@{
    timestamp_utc = [DateTime]::UtcNow.ToString('o')
    session_id    = [Diagnostics.Process]::GetCurrentProcess().SessionId
    user_name     = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    worker_exit   = $exitCode
    workflow      = $parsed
    dpapi_exit    = $dpapiExit
    dpapi_verify  = $dpapiObj
    gui_checks    = [ordered]@{
        inst02_green_pill_confirmed    = ((Read-Host 'Did standard-user Recovery tab launch cleanly and show green "Protected Worker Verified (UAC Ready)" pill? (y/n)') -match '^(?i)y')
        inst06_uac_cancel_zero_writes  = ((Read-Host 'Did clicking Cancel on Recovery UAC show bilingual zero-changes message? (y/n)') -match '^(?i)y')
        inst07_gui_readonly_buttons    = ((Read-Host 'Did "List points as administrator" & "Inspect protected journal" succeed with 0 new restore points? (y/n)') -match '^(?i)y')
        vm03_separate_admin_mismatch   = ((Read-Host 'Did Separate-Admin Over-the-Shoulder UAC (pcdx_user -> pcdx_admin) reject Scope::User with UserScopeProfileMismatch? (y/n)') -match '^(?i)y')
    }
}
($report | ConvertTo-Json -Depth 8) | Set-Content -LiteralPath $outPath -Encoding UTF8
Write-Host "Saved interactive desktop evidence to $outPath (worker_exit=$exitCode, dpapi_exit=$dpapiExit)" -ForegroundColor Green
Pause
'@
            $psRunner | Set-Content -LiteralPath 'C:\QA\work\run_interactive_desktop_acceptance.ps1' -Encoding UTF8
            $cmdRunner = @'
@echo off
title PC DETECTIVE X V7 - Interactive Desktop VM-07..VM-10 Acceptance
powershell.exe -NoLogo -NoProfile -Command "Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoLogo','-NoProfile','-ExecutionPolicy','Bypass','-File','C:\QA\work\run_interactive_desktop_acceptance.ps1'"
'@
            $cmdRunner | Set-Content -LiteralPath 'C:\Users\Public\Desktop\Run_PCDX_Interactive_Desktop_Acceptance.cmd' -Encoding ASCII
        }
    } finally {
        Remove-PSSession $sess -ErrorAction SilentlyContinue
    }

    if (-not $SkipInteractiveDesktop) {
        Write-Host ''
        Write-Host '================ INTERACTIVE VM DESKTOP STEP REQUIRED ================' -ForegroundColor Yellow
        Write-Host "1. Open VMConnect for '$VmName' (vmconnect.exe localhost $VmName)." -ForegroundColor White
        Write-Host '2. Test standard-user Recovery UI (INST-02 green pill, INST-06 UAC Cancel, VM-03 Separate-Admin UAC, INST-07 read-only buttons).' -ForegroundColor White
        Write-Host '3. Sign in as local Admin (.\pcdx_admin) and double-click Desktop shortcut:' -ForegroundColor White
        Write-Host '     Run_PCDX_Interactive_Desktop_Acceptance.cmd' -ForegroundColor Green
        Write-Host '   Approve the real UAC prompt inside the VM to execute VM-07, VM-08, VM-09, VM-10 and create the real DPAPI Recovery store.' -ForegroundColor White
        Write-Host '4. Press ENTER here ONLY AFTER the VM desktop script finishes (or type SKIP to record Phase D as PENDING).' -ForegroundColor Yellow
        $ans = Read-Host 'Press ENTER when VM desktop step completed (or type SKIP)'
    } else {
        $ans = 'SKIP'
    }

    $hasRealDpapiStore = $false
    $sess = New-PSSession -VMName $VmName -Credential $guestAdminCred -ErrorAction Stop
    try {
        $phaseDCheck = Invoke-Command -Session $sess -ScriptBlock {
            $p = 'C:\QA\work\interactive_desktop_report.json'
            $hasReport = Test-Path -LiteralPath $p -PathType Leaf
            $recDir = "$env:ProgramData\PCDetectiveX\Recovery"
            $hasKey = Test-Path -LiteralPath (Join-Path $recDir 'recovery-key.v1.dpapi') -PathType Leaf
            $hasJournal = Test-Path -LiteralPath (Join-Path $recDir 'recovery-journal.v2') -PathType Leaf
            $hasSeal = Test-Path -LiteralPath (Join-Path $recDir 'recovery-head.v2.seal') -PathType Leaf
            $hasMeta = Test-Path -LiteralPath (Join-Path $recDir 'recovery-store.v2.meta') -PathType Leaf
            $obj = if ($hasReport) { (Get-Content -LiteralPath $p -Raw) | ConvertFrom-Json } else { $null }
            return [ordered]@{
                has_report  = $hasReport
                has_dpapi   = ($hasKey -and $hasJournal -and $hasSeal -and $hasMeta)
                report      = $obj
            }
        }
        $hasRealDpapiStore = [bool]$phaseDCheck.has_dpapi
        if ($phaseDCheck.has_report -and $null -ne $phaseDCheck.report) {
            $dr = $phaseDCheck.report
            $wfOk = ($dr.worker_exit -eq 0 -and $dr.dpapi_exit -eq 0 -and $dr.session_id -gt 0)
            Set-ScenarioResult -Id 'VM-07' -Status $(if ($wfOk) { 'PASS' } else { 'FAIL' }) -Detail "worker_exit=$($dr.worker_exit), session=$($dr.session_id)" -EvidenceData ([ordered]@{ desktop = $dr })
            Set-ScenarioResult -Id 'VM-08' -Status $(if ($wfOk) { 'PASS' } else { 'FAIL' }) -Detail "undo_last_no_new_rp verified in workflow" -EvidenceData ([ordered]@{ desktop = $dr })
            Set-ScenarioResult -Id 'VM-09' -Status $(if ($wfOk) { 'PASS' } else { 'FAIL' }) -Detail "external_conflict_refused verified in workflow" -EvidenceData ([ordered]@{ desktop = $dr })
            Set-ScenarioResult -Id 'VM-10' -Status $(if ($wfOk -and $dr.dpapi_verify.dpapi_unseal_ok) { 'PASS' } else { 'FAIL' }) -Detail "dpapi_unseal_ok=$($dr.dpapi_verify.dpapi_unseal_ok)" -EvidenceData ([ordered]@{ dpapi = $dr.dpapi_verify })
            if ($dr.gui_checks.inst02_green_pill_confirmed -and $matrixState['INST-02'].status -eq 'PENDING_INTERACTIVE_DESKTOP') {
                Set-ScenarioResult -Id 'INST-02' -Status 'PASS' -Detail 'Automated std-user launch + interactive green Protected Worker Verified pill confirmed' -EvidenceData ([ordered]@{ gui = $dr.gui_checks })
            }
            Set-ScenarioResult -Id 'INST-06' -Status $(if ($dr.gui_checks.inst06_uac_cancel_zero_writes) { 'PASS' } else { 'PENDING_INTERACTIVE_DESKTOP' }) -Detail "uac_cancel_confirmed=$($dr.gui_checks.inst06_uac_cancel_zero_writes)" -EvidenceData ([ordered]@{ gui = $dr.gui_checks })
            if ($dr.gui_checks.inst07_gui_readonly_buttons -and $matrixState['INST-07'].status -eq 'PENDING_INTERACTIVE_DESKTOP') {
                Set-ScenarioResult -Id 'INST-07' -Status 'PASS' -Detail 'CLI + GUI read-only UAC restore-point & journal inspection confirmed' -EvidenceData ([ordered]@{ gui = $dr.gui_checks })
            }
            Set-ScenarioResult -Id 'VM-03' -Status $(if ($dr.gui_checks.vm03_separate_admin_mismatch -and $dr.gui_checks.inst06_uac_cancel_zero_writes -and $wfOk) { 'PASS' } else { 'PENDING_INTERACTIVE_DESKTOP' }) -Detail "separate_admin=$($dr.gui_checks.vm03_separate_admin_mismatch), cancel=$($dr.gui_checks.inst06_uac_cancel_zero_writes)" -EvidenceData ([ordered]@{ gui = $dr.gui_checks })
        } else {
            foreach ($pid in @('INST-06','VM-03','VM-07','VM-08','VM-09','VM-10')) {
                Set-ScenarioResult -Id $pid -Status 'PENDING_INTERACTIVE_DESKTOP' -Detail 'Interactive VM desktop UAC & visual.animation helper not yet executed (run Run_PCDX_Interactive_Desktop_Acceptance.cmd inside VM)'
            }
        }
    } finally {
        Remove-PSSession $sess -ErrorAction SilentlyContinue
    }

    # =========================================================================
    # PHASE E: Standalone CLI (VM-11), Hypervisor Hard Power-Off (VM-12),
    #          Safe Mode Minimal (VM-13), Recovery-Preserving Uninstall (INST-12 & VM-14)
    # =========================================================================
    Write-Host '=== PHASE E: VM-11 (CLI), VM-12 (Hard Power-Off), VM-13 (Safe Mode), INST-12 & VM-14 (Uninstall Preservation) ===' -ForegroundColor Cyan
    Checkpoint-VM -Name $VmName -SnapshotName $postRecoverySnap -ErrorAction Stop

    # VM-11: Standalone CLI without GUI and with VSS disabled
    $sess = New-PSSession -VMName $VmName -Credential $guestAdminCred -ErrorAction Stop
    try {
        $vm11 = Invoke-Command -Session $sess -ArgumentList $hasRealDpapiStore -ScriptBlock {
            param($HasStore)
            $env:PCDX_DISPOSABLE_VM_APPROVED = 'YES_DISPOSABLE_VM_ONLY'
            $emerg = "$env:ProgramFiles\PC Detective X\pcdx-emergency-recovery.exe"
            $recDir = "$env:ProgramData\PCDetectiveX\Recovery"
            Stop-Service -Name VSS -Force -ErrorAction SilentlyContinue
            Set-Service -Name VSS -StartupType Disabled
            $prevEap11 = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
            try {
                $inspRaw = (& $emerg inspect-v2 $recDir 2>&1) | Out-String
                $inspExit = $LASTEXITCODE
                $dpapiExit = $null; $dpapiObj = $null
                if ($HasStore) {
                    $dpapiRaw = (& $emerg verify-v2-dpapi $recDir --confirm-vm-dpapi 2>&1) | Out-String
                    $dpapiExit = $LASTEXITCODE
                    $dpapiObj = try { $dpapiRaw | ConvertFrom-Json } catch { $dpapiRaw }
                }
            } finally {
                $ErrorActionPreference = $prevEap11
                Set-Service -Name VSS -StartupType Manual
            }
            return [ordered]@{
                has_real_store = $HasStore
                inspect_exit   = $inspExit
                dpapi_exit     = $dpapiExit
                dpapi          = $dpapiObj
                pass           = ($HasStore -and $inspExit -eq 0 -and $dpapiExit -eq 0)
            }
        }
        Set-ScenarioResult -Id 'VM-11' -Status $(if ($vm11.pass) { 'PASS' } elseif (-not $hasRealDpapiStore) { 'BLOCKED_REQUIRES_PHASE_D_DPAPI_STORE' } else { 'FAIL' }) -Detail "inspect_exit=$($vm11.inspect_exit), dpapi_exit=$($vm11.dpapi_exit), has_store=$hasRealDpapiStore" -EvidenceData $vm11
    } finally {
        Remove-PSSession $sess -ErrorAction SilentlyContinue
    }

    # VM-12: Real Hypervisor Hard Power-Off (Stop-VM -TurnOff) on disposable branch
    if (-not $SkipHardPowerOffVm12) {
        Write-Host "VM-12: Executing real hypervisor hard Power-Off (Stop-VM -TurnOff) on disposable '$VmName'..." -ForegroundColor Yellow
        Stop-VM -Name $VmName -TurnOff -Force -ErrorAction Stop
        Start-Sleep -Seconds 3
        Start-VM -Name $VmName -ErrorAction Stop
        Wait-VmHeartbeat -TargetVm $VmName
        $sess = New-PSSession -VMName $VmName -Credential $guestAdminCred -ErrorAction Stop
        try {
            $vm12 = Invoke-Command -Session $sess -ScriptBlock {
                $env:PCDX_DISPOSABLE_VM_APPROVED = 'YES_DISPOSABLE_VM_ONLY'
                $out = 'C:\QA\work\vm12_powercut.json'
                & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File 'C:\QA\work\repo\scripts\v7_vm_acceptance_harness.ps1' `
                    -Mode PostPowerCutVerify -ConfirmDisposableVm -ReportPath $out | Out-Null
                return ((Get-Content -LiteralPath $out -Raw) | ConvertFrom-Json)
            }
            $r12 = $vm12.results[0]
            Set-ScenarioResult -Id 'VM-12' -Status $(if ($r12.status -eq 'PASS_POST_POWER_CUT_VERIFIED' -and $hasRealDpapiStore) { 'PASS' } elseif (-not $hasRealDpapiStore) { 'BLOCKED_REQUIRES_PHASE_D_DPAPI_STORE' } else { 'FAIL' }) -Detail "status=$($r12.status)" -EvidenceData ([ordered]@{ vm12 = $r12 })
        } finally {
            Remove-PSSession $sess -ErrorAction SilentlyContinue
        }
    } else {
        Set-ScenarioResult -Id 'VM-12' -Status 'NOT_RUN' -Detail 'Skipped explicitly via -SkipHardPowerOffVm12'
    }

    # VM-13: Real Safe Mode (Minimal) DPAPI Verification
    if (-not $SkipSafeModeVm13 -and $hasRealDpapiStore) {
        $sess = New-PSSession -VMName $VmName -Credential $guestAdminCred -ErrorAction Stop
        try {
            Invoke-Command -Session $sess -ScriptBlock {
                $smPs = @'
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$env:PCDX_DISPOSABLE_VM_APPROVED = 'YES_DISPOSABLE_VM_ONLY'
$smOk = $false
try {
    & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File 'C:\QA\work\repo\scripts\v7_vm_acceptance_harness.ps1' `
        -Mode SafeModeVerify -ConfirmDisposableVm -ReportPath 'C:\QA\work\vm13_safemode.json'
    if ($LASTEXITCODE -eq 0) { $smOk = $true }
} finally {
    & bcdedit.exe /deletevalue '{current}' safeboot | Out-Null
}
if ($smOk) {
    Write-Host 'Safe Mode verification saved to C:\QA\work\vm13_safemode.json. Normal boot restored; rebooting in 5s...' -ForegroundColor Green
    Start-Sleep -Seconds 5
    & shutdown.exe /r /t 0
} else {
    Write-Host 'Safe Mode verification reported an error (Normal boot has been restored). Inspect output above, then press any key to reboot.' -ForegroundColor Red
    Pause
    & shutdown.exe /r /t 0
}
'@
                $smPs | Set-Content -LiteralPath 'C:\QA\work\run_vm13_safemode.ps1' -Encoding UTF8
                $smCmd = @'
@echo off
title PC DETECTIVE X V7 - VM-13 Safe Mode Verification (Explicit UAC)
powershell.exe -NoLogo -NoProfile -Command "Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoLogo','-NoProfile','-ExecutionPolicy','Bypass','-File','C:\QA\work\run_vm13_safemode.ps1'"
'@
                $smCmd | Set-Content -LiteralPath 'C:\Users\Public\Desktop\Run_VM13_SafeMode_Verify.cmd' -Encoding ASCII
                & bcdedit.exe /set '{current}' safeboot minimal | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "bcdedit safeboot minimal failed ($LASTEXITCODE)" }
            }
        } finally {
            Remove-PSSession $sess -ErrorAction SilentlyContinue
        }
        Write-Host ''
        Write-Host '================ VM-13 SAFE MODE (MINIMAL) STEP ================' -ForegroundColor Yellow
        Write-Host "Restarting disposable '$VmName' into Safe Mode (Minimal)..." -ForegroundColor Yellow
        Restart-VM -Name $VmName -Force -ErrorAction Stop
        Write-Host "1. Sign into Safe Mode as .\pcdx_admin inside VMConnect for '$VmName'." -ForegroundColor White
        Write-Host '2. Double-click Desktop shortcut: Run_VM13_SafeMode_Verify.cmd' -ForegroundColor Green
        Write-Host '   It verifies DPAPI in Safe Mode, restores Normal boot, and automatically reboots back to Normal Mode.' -ForegroundColor White
        $null = Read-Host 'Press ENTER after VM has rebooted back to Normal Mode'
        Wait-VmHeartbeat -TargetVm $VmName
        $sess = New-PSSession -VMName $VmName -Credential $guestAdminCred -ErrorAction Stop
        try {
            $vm13Check = Invoke-Command -Session $sess -ScriptBlock {
                $p = 'C:\QA\work\vm13_safemode.json'
                if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { return $null }
                return ((Get-Content -LiteralPath $p -Raw) | ConvertFrom-Json)
            }
            if ($null -ne $vm13Check) {
                $r13 = $vm13Check.results[0]
                Set-ScenarioResult -Id 'VM-13' -Status $(if ($r13.status -eq 'PASS_SAFE_MODE_DPAPI_VERIFIED') { 'PASS' } else { 'FAIL' }) -Detail "status=$($r13.status), safeboot=$($r13.safeboot_option)" -EvidenceData ([ordered]@{ vm13 = $r13 })
            } else {
                Set-ScenarioResult -Id 'VM-13' -Status 'PENDING_INTERACTIVE_DESKTOP' -Detail 'C:\QA\work\vm13_safemode.json not found after Safe Mode step'
            }
        } finally {
            Remove-PSSession $sess -ErrorAction SilentlyContinue
        }
    } elseif ($SkipSafeModeVm13) {
        Set-ScenarioResult -Id 'VM-13' -Status 'NOT_RUN' -Detail 'Skipped explicitly via -SkipSafeModeVm13'
    } else {
        Set-ScenarioResult -Id 'VM-13' -Status 'BLOCKED_REQUIRES_PHASE_D_DPAPI_STORE' -Detail 'Real DPAPI recovery store from Phase D required before Safe Mode DPAPI unseal verification'
    }

    # INST-12 & VM-14: Real Uninstall WITH Authenticated Recovery Store Preserved
    $sess = New-PSSession -VMName $VmName -Credential $guestAdminCred -ErrorAction Stop
    try {
        $uninstRec = Invoke-Command -Session $sess -ArgumentList $hasRealDpapiStore -ScriptBlock {
            param($HasStore)
            Set-StrictMode -Version Latest
            $ErrorActionPreference = 'Stop'
            $env:PCDX_DISPOSABLE_VM_APPROVED = 'YES_DISPOSABLE_VM_ONLY'
            $pfDir = "$env:ProgramFiles\PC Detective X"
            $unins = Join-Path $pfDir 'unins000.exe'
            $instScript = 'C:\QA\work\repo\scripts\v7_vm_installer_acceptance.ps1'
            $vmScript = 'C:\QA\work\repo\scripts\v7_vm_acceptance_harness.ps1'
            if (-not $HasStore) {
                return [ordered]@{ has_real_store = $false }
            }
            $snap = 'C:\QA\work\snap_inst12_vm14.json'
            & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $instScript -Mode CaptureDataSnapshot -ConfirmDisposableVm -ReportPath $snap | Out-Null
            # Bonus real-recovery-store upgrade verification: verify in-place V7 upgrade preserves real DPAPI Recovery store byte-for-byte before uninstall!
            $pUpRec = Start-Process -FilePath 'C:\QA\work\PCDetectiveX-7.0.0-rc1-Setup.exe' -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
            $verUpRec = 'C:\QA\work\ver_up_with_rec.json'
            & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $instScript -Mode VerifyUpgradePreservation -ConfirmDisposableVm -BaselineSnapshotPath $snap -ReportPath $verUpRec | Out-Null
            $upRecPass = ($pUpRec.ExitCode -eq 0 -and (@(((Get-Content -LiteralPath $verUpRec -Raw) | ConvertFrom-Json).results | Where-Object { $_.status -ne 'PASS' }).Count -eq 0))
            $pU = Start-Process -FilePath $unins -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART') -Wait -PassThru
            $verInst12 = 'C:\QA\work\ver_inst12.json'
            & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $instScript -Mode VerifyUninstallPreservation -ConfirmDisposableVm -BaselineSnapshotPath $snap -ReportPath $verInst12 | Out-Null
            $verVm14 = 'C:\QA\work\ver_vm14.json'
            & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $vmScript -Mode UninstallPreserveVerify -ConfirmDisposableVm -ReportPath $verVm14 | Out-Null
            $emergAfter = "$env:ProgramData\PCDetectiveX\EmergencyRecovery\pcdx-emergency-recovery.exe"
            $dpapiAfterExit = $null
            if (Test-Path -LiteralPath $emergAfter -PathType Leaf) {
                $prevEap12 = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
                try {
                    $null = (& $emergAfter verify-v2-dpapi "$env:ProgramData\PCDetectiveX\Recovery" --confirm-vm-dpapi 2>&1) | Out-String
                    $dpapiAfterExit = $LASTEXITCODE
                } finally {
                    $ErrorActionPreference = $prevEap12
                }
            }
            return [ordered]@{
                has_real_store          = $true
                upgrade_with_rec_pass   = $upRecPass
                uninstall_exit          = $pU.ExitCode
                inst12                  = ((Get-Content -LiteralPath $verInst12 -Raw) | ConvertFrom-Json).results[0]
                vm14                    = ((Get-Content -LiteralPath $verVm14 -Raw) | ConvertFrom-Json).results[0]
                dpapi_after_exit        = $dpapiAfterExit
            }
        }
        if ($uninstRec.has_real_store) {
            if (-not $uninstRec.upgrade_with_rec_pass) {
                Set-ScenarioResult -Id 'INST-09' -Status 'FAIL' -Detail 'In-place V7 upgrade with real DPAPI recovery store failed byte-for-byte preservation' -EvidenceData $uninstRec
            }
            $inst12Pass = ($uninstRec.uninstall_exit -eq 0 -and $uninstRec.inst12.status -eq 'PASS' -and $uninstRec.dpapi_after_exit -eq 0)
            $vm14Pass = ($uninstRec.uninstall_exit -eq 0 -and $uninstRec.vm14.status -eq 'PASS_RECOVERY_PRESERVED_AFTER_UNINSTALL' -and $uninstRec.dpapi_after_exit -eq 0)
            Set-ScenarioResult -Id 'INST-12' -Status $(if ($inst12Pass) { 'PASS' } else { 'FAIL' }) -Detail "uninstall_exit=$($uninstRec.uninstall_exit), emerg_preserved=$($uninstRec.inst12.emergency_cli_preserved), dpapi_after=$($uninstRec.dpapi_after_exit)" -EvidenceData ([ordered]@{ inst12 = $uninstRec.inst12; dpapi_after_exit = $uninstRec.dpapi_after_exit })
            Set-ScenarioResult -Id 'VM-14' -Status $(if ($vm14Pass) { 'PASS' } else { 'FAIL' }) -Detail "status=$($uninstRec.vm14.status), dpapi_after=$($uninstRec.dpapi_after_exit)" -EvidenceData ([ordered]@{ vm14 = $uninstRec.vm14; dpapi_after_exit = $uninstRec.dpapi_after_exit })
        } else {
            Set-ScenarioResult -Id 'INST-12' -Status 'BLOCKED_REQUIRES_PHASE_D_DPAPI_STORE' -Detail 'Real authenticated DPAPI recovery store from Phase D required before recovery-preserving uninstall verification'
            Set-ScenarioResult -Id 'VM-14' -Status 'BLOCKED_REQUIRES_PHASE_D_DPAPI_STORE' -Detail 'Real authenticated DPAPI recovery store from Phase D required before VM-14 verification'
        }
    } finally {
        Remove-PSSession $sess -ErrorAction SilentlyContinue
    }

    if ($RestorePriorStateAfterRun) {
        Write-Host "Restoring VM back to saved prior state '$priorStateSnap'..." -ForegroundColor Cyan
        Restore-DisposableCheckpoint -TargetVm $VmName -SnapName $priorStateSnap
    }
} catch {
    $fatalRunError = $_.Exception.Message
    Write-Error "VM acceptance run aborted with error: $fatalRunError"
    [IO.File]::WriteAllText((Join-Path $outGuestDir 'run_error.txt'), ($_.ToString() + "`r`n"), [Text.UTF8Encoding]::new($false))
} finally {
    if (Test-Path -LiteralPath $stagingZip) { Remove-Item -LiteralPath $stagingZip -Force -ErrorAction SilentlyContinue }
    if (-not $gsiWasEnabled) {
        Disable-VMIntegrationService -VMName $VmName -Name 'Guest Service Interface' -ErrorAction SilentlyContinue | Out-Null
    }

    # --- CHECKPOINT PROTECTION FINAL AUDIT: Prove 01_CLEAN_WIN11 was NEVER modified or deleted ---
    $protectedAfter = $null
    if ($null -ne $protectedBefore) {
        $afterSnap = @(Get-VMSnapshot -VMName $VmName -ErrorAction SilentlyContinue | Where-Object { $_.Id.ToString() -eq $protectedBefore.id }) | Select-Object -First 1
        if ($null -ne $afterSnap) {
            $protectedAfter = [ordered]@{
                name              = [string]$afterSnap.Name
                id                = [string]$afterSnap.Id
                creation_time_utc = $afterSnap.CreationTime.ToUniversalTime().ToString('o')
                unchanged         = ($afterSnap.Name -eq $protectedBefore.name -and $afterSnap.Id.ToString() -eq $protectedBefore.id -and $afterSnap.CreationTime.ToUniversalTime().ToString('o') -eq $protectedBefore.creation_time_utc)
            }
        }
    }

    $checkpointAudit = [ordered]@{
        vm_name                = $VmName
        protected_before       = $protectedBefore
        protected_after        = $protectedAfter
        saved_prior_state_snap = $priorStateSnap
        disposable_checkpoints = @($cleanBaseSnap, $installedBaseSnap, $postRecoverySnap)
    }
    [IO.File]::WriteAllText((Join-Path $outGuestDir 'checkpoint_protection_audit.json'), (($checkpointAudit | ConvertTo-Json -Depth 6) + "`r`n"), [Text.UTF8Encoding]::new($false))

    # --- FINAL 28-SCENARIO MATRIX SUMMARY (NEVER claims complete unless ALL 28 == PASS!) ---
    $rows = @($matrixState.Values)
    $passCount    = @($rows | Where-Object { $_.status -eq 'PASS' }).Count
    $failCount    = @($rows | Where-Object { $_.status -eq 'FAIL' }).Count
    $pendingCount = @($rows | Where-Object { $_.status -match '^(PENDING|BLOCKED|NOT_RUN)' }).Count
    $all28Passed  = ($null -eq $fatalRunError -and $passCount -eq 28 -and $failCount -eq 0 -and $pendingCount -eq 0)

    $finalMatrix = [ordered]@{
        schema_version    = 2
        guest             = $Guest
        vm_name           = $VmName
        timestamp_utc     = [DateTime]::UtcNow.ToString('o')
        host_qa_revision  = $ctx.revision
        installer_sha256  = $actualInstSha
        fatal_error       = $fatalRunError
        total_scenarios   = 28
        passed            = $passCount
        failed            = $failCount
        pending_or_blocked= $pendingCount
        all_28_passed     = $all28Passed
        acceptance_status = if ($all28Passed) { 'COMPLETE_28_OF_28_PASS' } elseif ($null -ne $fatalRunError -or $failCount -gt 0) { 'FAILED' } else { 'PARTIAL_INCOMPLETE' }
        scenarios         = $rows
    }
    [IO.File]::WriteAllText((Join-Path $outGuestDir 'acceptance_28_scenario_matrix.json'), (($finalMatrix | ConvertTo-Json -Depth 8) + "`r`n"), [Text.UTF8Encoding]::new($false))

    # Generate SHA-256 manifest of all evidence files & record latest run pointer
    $evSums = New-Object System.Collections.Generic.List[string]
    foreach ($f in @(Get-ChildItem -LiteralPath $outGuestDir -Recurse -File | Where-Object { $_.Name -ne 'EVIDENCE_SHA256SUMS.txt' } | Sort-Object FullName)) {
        $rel = $f.FullName.Substring($outGuestDir.Length + 1).Replace('\', '/')
        $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToUpperInvariant()
        $evSums.Add("$h  $rel")
    }
    [IO.File]::WriteAllText((Join-Path $outGuestDir 'EVIDENCE_SHA256SUMS.txt'), (($evSums -join "`r`n") + "`r`n"), [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText((Join-Path $OutputReportRoot "LATEST_$($Guest.ToUpperInvariant())_RUN.txt"), ($outGuestDir + "`r`n"), [Text.UTF8Encoding]::new($false))

    Write-Host ''
    Write-Host "=== FINAL $Guest 28-SCENARIO ACCEPTANCE SUMMARY ===" -ForegroundColor Cyan
    Write-Host "Passed: $passCount / 28 | Failed: $failCount | Pending/Blocked: $pendingCount | Status: $($finalMatrix.acceptance_status)" -ForegroundColor $(if ($all28Passed) { 'Green' } elseif ($null -ne $fatalRunError -or $failCount -gt 0) { 'Red' } else { 'Yellow' })
    Write-Host "Evidence Directory: $outGuestDir" -ForegroundColor Cyan
}

if ($null -ne $protectedBefore -and ($null -eq $protectedAfter -or (-not $protectedAfter.unchanged))) {
    throw "CRITICAL SAFETY VIOLATION: Protected checkpoint '$($protectedBefore.name)' ($($protectedBefore.id)) missing or altered after run!"
}
if ($null -ne $fatalRunError -or (-not $all28Passed)) { exit 2 }
exit 0
