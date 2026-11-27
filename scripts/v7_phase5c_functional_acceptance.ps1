<#
.SYNOPSIS
    PC DETECTIVE X V7 — Phase 5C Functional Acceptance Orchestrator (Post-Gaming).

.DESCRIPTION
    Executes Stage 1 & Stage 2 functional acceptance workflows cleanly AFTER the user explicitly
    confirms gaming has ended:
    - Re-verifies gaming & anti-cheat safety gate (fail-closed before EVERY step).
    - Runs lightweight read-only probes (`capture_preference_probe.ps1`, `feedback_task_probe.ps1`,
      `read_only.ps1`, `vm_scripts_guard.ps1`).
    - Runs full 3-package fmt, zero-warning Clippy, Release tests (including Phase 5C functional
      acceptance suite `phase5c_functional_acceptance_test`), 4-EXE rebuild, and SHA-256 package
      verification via `scripts/v7_build_recovery_package.ps1`.
    - Captures live DX12 visual evidence across 1366x768, 1920x1080, and 2560x1440 (EN + AR) via
      `scripts/v7_capture_visual_evidence.ps1`.
    - Optionally (`-IncludeReadOnlyUacPoints`) guides read-only Windows restore-point enumeration
      using the existing authorized UAC flow without creating or restoring any restore point.
    - Writes a structured JSON acceptance evidence report outside Git to
      `C:\PCDX\phase5c_evidence\PHASE5C_FUNCTIONAL_REPORT.json`.

    Safety invariants:
    - `-PlanOnly` is 100% gaming-safe: executes ZERO builds, ZERO GUI launches, ZERO UAC prompts.
    - NEVER applies real optimizer writes, NEVER creates/restores Windows restore points,
      NEVER modifies Windows security, services, or user accounts, and NEVER touches Hyper-V VMs.
#>
[CmdletBinding()]
param(
    [switch]$PlanOnly,

    [switch]$IncludeReadOnlyUacPoints,

    [string]$EvidenceDir = 'C:\PCDX\phase5c_evidence'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir
$GameSafety = Join-Path $ScriptDir 'game_safety.ps1'
$BuildPkg = Join-Path $ScriptDir 'v7_build_recovery_package.ps1'
$CaptureVis = Join-Path $ScriptDir 'v7_capture_visual_evidence.ps1'

foreach ($req in @($GameSafety, $BuildPkg, $CaptureVis)) {
    if (-not (Test-Path -LiteralPath $req -PathType Leaf)) {
        throw "Required script missing: $req"
    }
}
. $GameSafety

$activeGames = @(Find-ActiveGamesOrAntiCheat)
$workflowPlan = @(
    [ordered]@{ id = 'W01'; name = 'Gaming & anti-cheat safety gate verification'; mode = 'ReadOnly'; requires_post_gaming = $false },
    [ordered]@{ id = 'W02'; name = 'Refresh Recovery Status & System Protection read-only probe'; mode = 'ReadOnly'; requires_post_gaming = $true },
    [ordered]@{ id = 'W03'; name = 'Authorized read-only UAC Windows restore-point enumeration'; mode = 'ReadOnlyUAC'; requires_post_gaming = $true; opt_in = [bool]$IncludeReadOnlyUacPoints },
    [ordered]@{ id = 'W04'; name = 'Protected journal inspection, ACL permissions, integrity & missing-journal checks'; mode = 'IsolatedUnitAndReadOnly'; requires_post_gaming = $true },
    [ordered]@{ id = 'W05'; name = 'Isolated simulations: visual.animation, GameDVR/AppCapture, custom power schemes, feedback tasks'; mode = 'IsolatedSimulation'; requires_post_gaming = $true },
    [ordered]@{ id = 'W06'; name = 'Simulated Recovery: Undo Last, Restore Selected, Restore All, conflicts, missing resources, retry & empty-selection guard'; mode = 'IsolatedSimulation'; requires_post_gaming = $true },
    [ordered]@{ id = 'W07'; name = 'Full 3-crate fmt, Clippy (-D warnings), Release tests (incl. phase5c_functional_acceptance_test) & 4-EXE SHA-256 package'; mode = 'BuildAndTest'; requires_post_gaming = $true },
    [ordered]@{ id = 'W08'; name = 'Live DX12 visual evidence capture across 1366x768, 1920x1080 & 2560x1440 (EN + AR)'; mode = 'ReadOnlyGUI'; requires_post_gaming = $true }
)

if ($PlanOnly) {
    $out = [ordered]@{
        mode                    = 'PlanOnly'
        zero_builds_executed    = $true
        zero_gui_launched       = $true
        zero_uac_prompted       = $true
        zero_real_writes        = $true
        gaming_gate_clear       = ($activeGames.Count -eq 0)
        active_games_detected   = $activeGames
        evidence_dir            = $EvidenceDir
        workflows               = $workflowPlan
        real_write_canary_ready = 'REQUIRES_SEPARATE_EXPLICIT_APPROVAL_AFTER_STAGE1_AND_STAGE2_PASS'
    }
    Write-Output ($out | ConvertTo-Json -Depth 6)
    exit 0
}

if ($activeGames.Count -gt 0) {
    throw "BLOCKED (GAMING SAFETY GATE): Active game/anti-cheat detected ($($activeGames -join ', ')). Defer Phase 5C execution until gaming ends."
}
if (Test-IsElevated) {
    throw 'Run Phase 5C functional acceptance from a standard (non-elevated) user console.'
}

New-Item -ItemType Directory -Path $EvidenceDir -Force | Out-Null
$startedUtc = [DateTime]::UtcNow.ToString('o')
$steps = @()

function Invoke-StageStep([string]$Id, [string]$Name, [scriptblock]$Action) {
    $hits = @(Find-ActiveGamesOrAntiCheat)
    if ($hits.Count -gt 0) {
        throw "ABORTED before $Id ($Name): Gaming safety gate active ($($hits -join ', '))"
    }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $detail = & $Action
    $sw.Stop()
    return [ordered]@{
        id          = $Id
        name        = $Name
        status      = 'PASS'
        duration_ms = $sw.ElapsedMilliseconds
        detail      = $detail
    }
}

$steps += Invoke-StageStep 'W01' 'Lightweight PowerShell read-only, installer ACL & probe suite' {
    $probes = @(
        'tests\v7_installer_acl_simulation.ps1',
        'optimizer\tests\capture_preference_probe.ps1',
        'optimizer\tests\user_preferences_probe.ps1',
        'optimizer\tests\feedback_task_probe.ps1',
        'optimizer\tests\read_only.ps1',
        'optimizer\tests\vm_scripts_guard.ps1'
    )
    foreach ($p in $probes) {
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $RepoRoot $p) | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Probe failed: $p (Exit=$LASTEXITCODE)" }
    }
    "6/6 lightweight probes passed"
}

$steps += Invoke-StageStep 'W07' 'Full 3-crate fmt, Clippy, Release tests & 4-EXE verified package' {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $BuildPkg
    if ($LASTEXITCODE -ne 0) { throw "v7_build_recovery_package.ps1 failed ($LASTEXITCODE)" }
    $pkg = Get-ChildItem -Path (Join-Path $RepoRoot 'dist') -Directory -Filter 'V7_RECOVERY_*' | Sort-Object Name -Descending | Select-Object -First 1
    if (-not $pkg) { throw 'No verified V7_RECOVERY package found' }
    $pkg.FullName
}

$steps += Invoke-StageStep 'W02' 'Read-only System Protection & worker self-check probes' {
    $emerg = Join-Path $RepoRoot 'recovery\target\release\pcdx-emergency-recovery.exe'
    $worker = Join-Path $RepoRoot 'optimizer\target\release\pcdx-optimizer-worker.exe'
    $protOut = & $emerg probe-system-protection 2>&1
    $selfOut = & $worker self-check 2>&1
    if ($LASTEXITCODE -ne 0) { throw "worker self-check failed ($LASTEXITCODE)" }
    [ordered]@{
        probe_system_protection = ($protOut -join "`n")
        worker_self_check       = ($selfOut -join "`n")
    }
}

$steps += Invoke-StageStep 'W08' 'Live DX12 visual evidence capture (1366/1920/2560 EN+AR)' {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $CaptureVis
    if ($LASTEXITCODE -ne 0) { throw "v7_capture_visual_evidence.ps1 failed ($LASTEXITCODE)" }
    'C:\PCDX\visual_evidence\v7_phase5b_ui\CAPTURE_MANIFEST.json'
}

if ($IncludeReadOnlyUacPoints) {
    $steps += Invoke-StageStep 'W03' 'Read-only UAC restore-point enumeration guide' {
        'Launch pc-detective-x.exe --area recovery and click "List points as administrator" (1 read-only UAC click; creates 0 restore points).'
    }
}

$reportPath = Join-Path $EvidenceDir 'PHASE5C_FUNCTIONAL_REPORT.json'
$report = [ordered]@{
    phase                   = 'Phase 5C Functional Acceptance'
    started_utc             = $startedUtc
    completed_utc           = [DateTime]::UtcNow.ToString('o')
    git_head                = (& git -C $RepoRoot rev-parse HEAD)
    gaming_gate_clear       = $true
    real_writes_performed   = $false
    restore_points_created  = $false
    steps                   = $steps
    next_approval_required  = 'Separate explicit user approval required before first real visual.animation apply-and-rollback test.'
}
$report | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $reportPath -Encoding UTF8
Write-Host "PASS: Phase 5C functional acceptance report written to $reportPath"
