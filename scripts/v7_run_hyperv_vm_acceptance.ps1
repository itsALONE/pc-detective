<#
.SYNOPSIS
    PC DETECTIVE X V7.0.0-rc1 — Elevated Hyper-V Disposable VM Acceptance Orchestrator (Win11 & Win10).

.DESCRIPTION
    Executes authorized disposable-VM release acceptance (`v7_release_qa.ps1 -Mode VM`,
    `v7_vm_installer_acceptance.ps1`, and `v7_vm_acceptance_harness.ps1`) against a Hyper-V guest
    using PowerShell Direct, preserving original clean checkpoints untouched.

    SAFETY INVARIANTS (NON-NEGOTIABLE):
      - Default `-Mode PlanOnly` is 100% READ-ONLY and safe for non-elevated standard-user shells.
      - `-Mode ExecuteVmAcceptance` requires an explicitly user-elevated Administrator session
        (NEVER bypasses UAC, Hyper-V authorization policy, or Windows security controls).
      - Enforces `scripts/game_safety.ps1::Find-ActiveGamesOrAntiCheat` BEFORE any VM operation.
      - NEVER deletes or overwrites protected clean checkpoint `01_CLEAN_WIN11`
        (`43257d72-b5cd-472f-95d8-a45fdced7e45`); always creates a disposable pre-run checkpoint
        before mutating the guest.
      - NEVER shares host personal folders or credentials; copies ONLY reviewed release artifacts
        and matching checkout files into `C:\QA\` inside the guest.
      - NEVER modifies the physical host's Windows settings, Defender, VBS, or Program Files.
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

    [switch]$RestoreProtectedCleanCheckpointFirst,

    [switch]$RunHardPowerOffVm12,

    [switch]$RunSafeModeVm13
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
    if ($reportPath -and (Test-Path -LiteralPath $reportPath -PathType Leaf)) {
        $doc = (Get-Content -LiteralPath $reportPath -Raw) | ConvertFrom-Json
        $revision = [string]$doc.revision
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
    }
}

$ctx = Resolve-LatestHostQaContext -ExplicitReportPath $HostQaReportPath -ExplicitInstaller $InstallerPath -ExplicitSha $ExpectedInstallerSha256
$activeGames = @(Find-ActiveGamesOrAntiCheat)
$isElevated = [bool](Test-IsElevated)
$hvAdminMembers = @()
try {
    $hvAdminMembers = @(Get-LocalGroupMember -Name 'Hyper-V Administrators' -ErrorAction Stop | ForEach-Object { [string]$_.Name })
} catch {}

if ($Mode -eq 'PlanOnly') {
    $plan = [ordered]@{
        schema_version             = 1
        mode                       = 'PlanOnly'
        zero_writes_performed      = $true
        guest                      = $Guest
        vm_name                    = $VmName
        protected_clean_checkpoint = [ordered]@{
            name = $ProtectedCleanCheckpointName
            id   = $ProtectedCleanCheckpointId
        }
        gaming_gate_clear          = ($activeGames.Count -eq 0)
        active_games               = $activeGames
        current_session_elevated   = $isElevated
        hyperv_admin_group_members = $hvAdminMembers
        host_qa_report             = $ctx.host_qa_report
        host_qa_revision           = $ctx.revision
        installer_path             = $ctx.installer_path
        installer_sha256           = $ctx.installer_sha
        output_report_root         = $OutputReportRoot
        manual_elevation_command   = "Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-NoExit','-ExecutionPolicy','Bypass','-File','$PSCommandPath','-Mode','ExecuteVmAcceptance','-Guest','$Guest','-VmName','$VmName'"
        summary_join_command       = "powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\v7_release_qa.ps1 -Mode Summary -HostReport `"$($ctx.host_qa_report)`" -Win10Report `"$OutputReportRoot\Win10\report.json`" -Win11Report `"$OutputReportRoot\Win11\report.json`""
    }
    Write-Output ($plan | ConvertTo-Json -Depth 6)
    exit 0
}

# --- Strict fail-closed guards before ANY Hyper-V action ---
if (-not $isElevated) {
    throw 'BLOCKED: ExecuteVmAcceptance requires an explicitly user-elevated Administrator PowerShell session (UAC) or Hyper-V Administrators group membership.'
}
if ($activeGames.Count -gt 0) {
    throw "BLOCKED (GAMING SAFETY GATE): Active game or anti-cheat detected ($($activeGames -join ', ')). Close all games before running VM acceptance."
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

# Preserve original clean checkpoint intact when targeting PCDX-WIN11-TEST
if ($Guest -eq 'Win11' -and $VmName -eq 'PCDX-WIN11-TEST') {
    $snaps = @(Get-VMSnapshot -VMName $VmName -ErrorAction Stop)
    $cleanSnap = @($snaps | Where-Object { $_.Name -eq $ProtectedCleanCheckpointName -or $_.Id.ToString() -eq $ProtectedCleanCheckpointId }) | Select-Object -First 1
    if ($null -eq $cleanSnap) {
        throw "SAFETY ABORT: Protected clean checkpoint '$ProtectedCleanCheckpointName' ($ProtectedCleanCheckpointId) was not found on '$VmName'."
    }
    Write-Host "Verified protected clean checkpoint intact: $($cleanSnap.Name) ($($cleanSnap.Id))" -ForegroundColor Green
    if ($RestoreProtectedCleanCheckpointFirst) {
        Write-Host "Restoring disposable branch from protected checkpoint '$($cleanSnap.Name)' (original checkpoint preserved)..." -ForegroundColor Cyan
        if ($vm.State -ne 'Off') {
            Stop-VM -Name $VmName -Force -ErrorAction Stop
        }
        Restore-VMSnapshot -VMSnapshot $cleanSnap -Confirm:$false -ErrorAction Stop
    }
}

$stamp = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
$preCheckpointName = "PCDX_V7_RC1_PRE_${Guest}_$stamp"
Write-Host "Creating disposable pre-acceptance checkpoint '$preCheckpointName' on '$VmName'..." -ForegroundColor Cyan
Checkpoint-VM -Name $VmName -SnapshotName $preCheckpointName -ErrorAction Stop

if ((Get-VM -Name $VmName).State -ne 'Running') {
    Write-Host "Starting disposable VM '$VmName'..." -ForegroundColor Cyan
    Start-VM -Name $VmName -ErrorAction Stop
}

Write-Host "Waiting for Hyper-V Heartbeat on '$VmName'..." -ForegroundColor Cyan
$deadline = (Get-Date).AddMinutes(3)
while ((Get-Date) -lt $deadline) {
    $hb = Get-VMIntegrationService -VMName $VmName -Name 'Heartbeat' -ErrorAction SilentlyContinue
    if ($hb -and $hb.PrimaryStatusDescription -eq 'OK') { break }
    Start-Sleep -Seconds 3
}

$guestCred = Get-Credential -UserName '.\pcdx_admin' -Message "Enter local Administrator credentials inside disposable VM '$VmName' ($Guest)"
if ($null -eq $guestCred) {
    throw 'CredentialCancelled: User cancelled disposable VM guest credential prompt.'
}

$outGuestDir = Join-Path $OutputReportRoot $Guest
New-Item -ItemType Directory -Path $outGuestDir -Force | Out-Null

# Temporarily enable Guest Service Interface ONLY for verified artifact staging, then restore original state.
$gsi = Get-VMIntegrationService -VMName $VmName -Name 'Guest Service Interface' -ErrorAction Stop
$gsiWasEnabled = [bool]$gsi.Enabled
if (-not $gsiWasEnabled) {
    Enable-VMIntegrationService -VMName $VmName -Name 'Guest Service Interface' -ErrorAction Stop | Out-Null
    Start-Sleep -Seconds 2
}

$stagingZip = Join-Path $env:TEMP ("pcdx_v7_rc1_vm_stage_$stamp.zip")
try {
    # Export exact reviewed repo bundle + zip at Host QA revision (or HEAD) without untracked host data
    $targetRev = if ($ctx.revision) { $ctx.revision } else { (git -C $RepoRoot rev-parse HEAD).Trim() }
    $branch = (git -C $RepoRoot branch --show-current).Trim()
    $bundleStage = Join-Path $env:TEMP ("pcdx_v7_rc1_stage_$stamp")
    New-Item -ItemType Directory -Path $bundleStage -Force | Out-Null
    try {
        & git -C $RepoRoot bundle create (Join-Path $bundleStage 'repo.bundle') $branch
        if ($LASTEXITCODE -ne 0) { throw "git bundle create failed for branch $branch" }
        & git -C $RepoRoot archive --format=zip --output (Join-Path $bundleStage 'repo_checkout.zip') $targetRev
        if ($LASTEXITCODE -ne 0) { throw "git archive failed for revision $targetRev" }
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

    Write-Host "Transferring verified V7 RC1 acceptance bundle to '$VmName' (C:\QA\stage.zip)..." -ForegroundColor Cyan
    Copy-VMFile -VMName $VmName -SourcePath $stagingZip -DestinationPath 'C:\QA\stage.zip' -FileSource Host -CreateFullPath -Force -ErrorAction Stop

    $sess = New-PSSession -VMName $VmName -Credential $guestCred -ErrorAction Stop
    try {
        Write-Host "Running v7_release_qa.ps1 -Mode VM + INST/VM acceptance suite inside '$VmName' ($Guest)..." -ForegroundColor Cyan
        $guestSummary = Invoke-Command -Session $sess -ArgumentList $Guest, $actualInstSha, $targetRev, $branch -ScriptBlock {
            param($TargetGuest, $ExpectedSha, $ExpectedRev, $TargetBranch)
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
                if ($LASTEXITCODE -ne 0) { throw "git clone from bundle failed ($LASTEXITCODE)" }
                & git -C $repoDir checkout --detach $ExpectedRev
                if ($LASTEXITCODE -ne 0) { throw "git checkout $ExpectedRev failed ($LASTEXITCODE)" }
            } else {
                New-Item -ItemType Directory -Path $repoDir -Force | Out-Null
                Expand-Archive -LiteralPath (Join-Path $workDir 'repo_checkout.zip') -DestinationPath $repoDir -Force
            }

            $setupExe = Join-Path $workDir 'PCDetectiveX-7.0.0-rc1-Setup.exe'
            $actual = (Get-FileHash -LiteralPath $setupExe -Algorithm SHA256).Hash.ToUpperInvariant()
            if ($actual -ne $ExpectedSha) { throw "Guest installer hash mismatch ($actual != $ExpectedSha)" }

            $env:PCDX_DISPOSABLE_VM_APPROVED = 'YES_DISPOSABLE_VM_ONLY'
            $resultsOut = [ordered]@{
                guest            = $TargetGuest
                os_caption       = (Get-CimInstance Win32_OperatingSystem).Caption
                os_build         = [int](Get-CimInstance Win32_OperatingSystem).BuildNumber
                installer_sha    = $actual
                expected_rev     = $ExpectedRev
                qa_vm_run_dir    = $null
                qa_vm_report     = $null
                inst_clean_json  = $null
                inst_upgr_json   = $null
                vm_suite_json    = $null
            }

            $qaScript = Join-Path $repoDir 'scripts\v7_release_qa.ps1'
            $instScript = Join-Path $repoDir 'scripts\v7_vm_installer_acceptance.ps1'
            $vmScript = Join-Path $repoDir 'scripts\v7_vm_acceptance_harness.ps1'

            # 1. Schema-2 Guest Release QA (-Mode VM) when git is present, else RunSilentInstallAndVerify directly
            if ($hasGit) {
                $qaLines = @(& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $qaScript `
                    -Mode VM -GamingEnded -ConfirmDisposableVm -Guest $TargetGuest `
                    -InstallerPath $setupExe -InstallerSha256 $ExpectedSha)
                if ($LASTEXITCODE -ne 0) { throw "v7_release_qa.ps1 -Mode VM failed ($LASTEXITCODE)" }
                $qaReportPath = ($qaLines | Select-Object -Last 1).Trim()
                $resultsOut.qa_vm_report = $qaReportPath
                $resultsOut.qa_vm_run_dir = Split-Path -Parent $qaReportPath
            } else {
                $cleanPath = Join-Path $workDir 'inst_clean.json'
                & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $instScript `
                    -Mode RunSilentInstallAndVerify -ConfirmDisposableVm -InstallerPath $setupExe -ReportPath $cleanPath
                $resultsOut.inst_clean_json = $cleanPath
            }

            # 2. Capture Data Snapshot + In-Place V7 Upgrade/Repair Preservation (INST-05..INST-06)
            $snapPath = Join-Path $workDir 'pre_snap.json'
            & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $instScript `
                -Mode CaptureDataSnapshot -ConfirmDisposableVm -ReportPath $snapPath
            $pUp = Start-Process -FilePath $setupExe -ArgumentList @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART') -Wait -PassThru
            if ($pUp.ExitCode -ne 0) { throw "In-place upgrade failed (Exit=$($pUp.ExitCode))" }
            $upgrPath = Join-Path $workDir 'inst_upgrade.json'
            & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $instScript `
                -Mode VerifyUpgradePreservation -ConfirmDisposableVm -BaselineSnapshotPath $snapPath -ReportPath $upgrPath
            $resultsOut.inst_upgr_json = $upgrPath

            # 3. Live VM Recovery Harness (VM-01, VM-02, VM-04, VM-05, VM-11)
            $vmSuitePath = Join-Path $workDir 'vm_suite.json'
            & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $vmScript `
                -Mode RunLiveVmSuite -ConfirmDisposableVm -ReportPath $vmSuitePath
            $resultsOut.vm_suite_json = $vmSuitePath

            return $resultsOut
        }

        if ($guestSummary.qa_vm_run_dir) {
            Copy-Item -FromSession $sess -Path (Join-Path $guestSummary.qa_vm_run_dir '*') -Destination $outGuestDir -Recurse -Force
        }
        foreach ($propName in @('inst_clean_json', 'inst_upgr_json', 'vm_suite_json')) {
            $remoteFile = $guestSummary.$propName
            if ($remoteFile) {
                $localFile = Join-Path $outGuestDir (Split-Path -Leaf $remoteFile)
                Copy-Item -FromSession $sess -Path $remoteFile -Destination $localFile -Force
            }
        }
        ($guestSummary | ConvertTo-Json -Depth 6) | Set-Content -LiteralPath (Join-Path $outGuestDir 'guest_run_summary.json') -Encoding UTF8
        Write-Host "PASS: Guest reports collected into $outGuestDir" -ForegroundColor Green

        if ($RunHardPowerOffVm12) {
            Write-Host "VM-12: Performing hypervisor hard Power-Off (Stop-VM -TurnOff) on disposable '$VmName'..." -ForegroundColor Yellow
            Remove-PSSession $sess
            $sess = $null
            Stop-VM -Name $VmName -TurnOff -Force -ErrorAction Stop
            Start-Sleep -Seconds 3
            Start-VM -Name $VmName -ErrorAction Stop
            $deadline2 = (Get-Date).AddMinutes(3)
            while ((Get-Date) -lt $deadline2) {
                $hb = Get-VMIntegrationService -VMName $VmName -Name 'Heartbeat' -ErrorAction SilentlyContinue
                if ($hb -and $hb.PrimaryStatusDescription -eq 'OK') { break }
                Start-Sleep -Seconds 3
            }
            $sess = New-PSSession -VMName $VmName -Credential $guestCred -ErrorAction Stop
            Invoke-Command -Session $sess -ScriptBlock {
                $env:PCDX_DISPOSABLE_VM_APPROVED = 'YES_DISPOSABLE_VM_ONLY'
                & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File 'C:\QA\work\repo\scripts\v7_vm_acceptance_harness.ps1' `
                    -Mode PostPowerCutVerify -ConfirmDisposableVm -ReportPath 'C:\QA\work\vm12_powercut.json'
            } | Out-Null
            Copy-Item -FromSession $sess -Path 'C:\QA\work\vm12_powercut.json' -Destination (Join-Path $outGuestDir 'vm12_powercut.json') -Force
        }

        if ($RunSafeModeVm13) {
            Write-Host "VM-13: Configuring disposable '$VmName' for Safe Mode (minimal) verification..." -ForegroundColor Yellow
            Invoke-Command -Session $sess -ScriptBlock {
                & bcdedit.exe /set '{current}' safeboot minimal | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "bcdedit safeboot minimal failed ($LASTEXITCODE)" }
            } | Out-Null
            Remove-PSSession $sess
            $sess = $null
            Restart-VM -Name $VmName -Force -ErrorAction Stop
            Start-Sleep -Seconds 15
            Write-Host "VM-13: Inside Safe Mode in '$VmName', sign in as Administrator and run:" -ForegroundColor Yellow
            Write-Host '  $env:PCDX_DISPOSABLE_VM_APPROVED="YES_DISPOSABLE_VM_ONLY"; powershell -NoProfile -ExecutionPolicy Bypass -File C:\QA\work\repo\scripts\v7_vm_acceptance_harness.ps1 -Mode SafeModeVerify -ConfirmDisposableVm -ReportPath C:\QA\work\vm13_safemode.json' -ForegroundColor White
            Write-Host 'Then restore normal boot with: bcdedit /deletevalue {current} safeboot && shutdown /r /t 0' -ForegroundColor White
        }
    } finally {
        if ($sess) { Remove-PSSession $sess -ErrorAction SilentlyContinue }
    }
} finally {
    if (Test-Path -LiteralPath $stagingZip) { Remove-Item -LiteralPath $stagingZip -Force -ErrorAction SilentlyContinue }
    if (-not $gsiWasEnabled) {
        Disable-VMIntegrationService -VMName $VmName -Name 'Guest Service Interface' -ErrorAction SilentlyContinue | Out-Null
    }
}
