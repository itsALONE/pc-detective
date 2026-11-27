<#
.SYNOPSIS
    PC DETECTIVE X V7.0 — Phase 5B Narrowly Scoped Host Canary Runner (`visual.animation` ONLY).

.DESCRIPTION
    Strict fail-closed wrapper for the single user-approved low-risk host canary (`visual.animation`).
    - Default `-Mode DryRun` performs ZERO writes.
    - `-Mode ExecuteApprovedCanary` enforces ALL preflight gates BEFORE any write:
      1. Gaming safety gate CLEAR (aborts immediately if any game or anti-cheat is active).
      2. Physical host identity (`ALONE`), Elevated Admin, interactive SessionId > 0, and matching user SID.
      3. Independent verification of `pcdx-optimizer-worker.exe` and `pcdx-emergency-recovery.exe` against `SHA256SUMS.txt`.
      4. Authoritative System Protection check (`HKLM:\...\SPP\Clients` + `VSS`/`swprv` + Policy `DisableSR`).
         STOPS immediately if System Protection is not already enabled — NEVER auto-enables System Protection
         and NEVER modifies `SystemRestorePointCreationFrequency`.
      5. Initializes isolated ACL-hardened `%ProgramData%\PCDetectiveX\HostCanary_VisualAnimation`
         (`SE_DACL_PROTECTED`, admin-only, zero reparse points) ONLY after all preflight gates pass.
      6. Executes ONLY `visual.animation` (apply, independent verify, Undo Last Optimization, external-change
         conflict detection, and independent `pcdx-emergency-recovery.exe` rollback without GUI).
      7. Preserves full diagnostic evidence to `C:\PCDX\VMs\PCDX_Host_Canary_VisualAnimation_Report.json`.
#>
[CmdletBinding()]
param(
    [ValidateSet('DryRun', 'ExecuteApprovedCanary')]
    [string]$Mode = 'DryRun',

    [string]$ExpectedHostName = 'ALONE',

    [string]$ExpectedUserSid = 'S-1-5-21-1047891111-323519963-375480350-1001',

    [string]$ReportPath = 'C:\PCDX\VMs\PCDX_Host_Canary_VisualAnimation_Report.json'
)

$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir
$GameSafetyScript = Join-Path $ScriptDir 'game_safety.ps1'
if (-not (Test-Path -LiteralPath $GameSafetyScript)) {
    throw "Missing required gaming safety helper: $GameSafetyScript"
}
. $GameSafetyScript

$PkgDir = Join-Path $RepoRoot 'dist\V7_VM_ACCEPTANCE_PACKAGE'
$WorkerExe = Join-Path $PkgDir 'bin\pcdx-optimizer-worker.exe'
$EmergencyExe = Join-Path $PkgDir 'bin\pcdx-emergency-recovery.exe'
$ShaFile = Join-Path $PkgDir 'SHA256SUMS.txt'
$StoreDir = Join-Path $env:ProgramData 'PCDetectiveX\HostCanary_VisualAnimation'

function Save-Report {
    param([hashtable]$Obj)
    $parent = Split-Path -Parent $ReportPath
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $Obj | ConvertTo-Json -Depth 8 | Set-Content -Path $ReportPath -Encoding UTF8
}

function Verify-PackageBinarySha {
    param([string]$RelPath, [string]$FullPath)
    if (-not (Test-Path -LiteralPath $FullPath -PathType Leaf)) {
        throw "Missing required binary: $FullPath"
    }
    if (-not (Test-Path -LiteralPath $ShaFile -PathType Leaf)) {
        throw "Missing package SHA256SUMS.txt: $ShaFile"
    }
    $expected = $null
    foreach ($raw in @(Get-Content -Path $ShaFile -Encoding UTF8)) {
        $line = "$raw".TrimStart([char]0xFEFF).Trim()
        if ($line -match '^([0-9A-Fa-f]{64})\s+(.+)$' -and ($matches[2].Trim() -eq $RelPath)) {
            $expected = $matches[1].ToUpperInvariant()
            break
        }
    }
    if (-not $expected) {
        throw "SHA256SUMS.txt missing entry for $RelPath"
    }
    $actual = (Get-FileHash -Path $FullPath -Algorithm SHA256).Hash.ToUpperInvariant()
    if ($actual -ne $expected) {
        throw "SHA-256 mismatch for ${RelPath}: expected=$expected actual=$actual"
    }
    return $actual
}

# Gate 1: Gaming & Anti-Cheat Safety Gate FIRST (always read-only!)
$activeGames = @(Find-ActiveGamesOrAntiCheat)
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($id)
$isAdmin = [bool]$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$sessionId = [System.Diagnostics.Process]::GetCurrentProcess().SessionId
$currentSid = [string]$id.User.Value
$workerSha = Verify-PackageBinarySha -RelPath 'bin/pcdx-optimizer-worker.exe' -FullPath $WorkerExe
$emergencySha = Verify-PackageBinarySha -RelPath 'bin/pcdx-emergency-recovery.exe' -FullPath $EmergencyExe

# Lightweight read-only preflight via compiled worker (ZERO writes!)
$preflightRaw = (& $WorkerExe host-canary-visual-animation --dry-run --store-dir $StoreDir) -join "`n"
if ($LASTEXITCODE -ne 0) {
    throw "Worker read-only preflight failed (Exit=$LASTEXITCODE): $preflightRaw"
}
$preflight = $preflightRaw | ConvertFrom-Json

$report = [ordered]@{
    timestamp_utc = (Get-Date).ToUniversalTime().ToString('o')
    mode = $Mode
    resource_id = 'visual.animation'
    host_name = [string]$env:COMPUTERNAME
    user_name = [string]$id.Name
    user_sid = $currentSid
    session_id = $sessionId
    is_elevated = $isAdmin
    gaming_gate_clear = ($activeGames.Count -eq 0)
    active_games_detected = $activeGames
    worker_exe_sha256 = $workerSha
    emergency_exe_sha256 = $emergencySha
    recovery_store_dir = $StoreDir
    preflight = $preflight
    canary_executed = $false
    status = 'DRY_RUN_ONLY'
    failure_reason = $null
    execution_result = $null
    caveat = 'Verification confirms controlled apply/rollback/conflict/CLI recovery only; does NOT guarantee recovery under sudden process crashes or power loss.'
}

if ($Mode -eq 'DryRun') {
    Write-Output ($report | ConvertTo-Json -Depth 8)
    exit 0
}

# --- STRICT FAIL-CLOSED PREFLIGHT GATES BEFORE ANY WRITE ---
if ($activeGames.Count -gt 0) {
    $report.status = 'BLOCKED_GAMING_ACTIVE'
    $report.failure_reason = "Active game/anti-cheat detected: $($activeGames -join ', '). Zero writes performed."
    Save-Report $report
    throw $report.failure_reason
}

if ($env:COMPUTERNAME -ne $ExpectedHostName) {
    $report.status = 'BLOCKED_HOST_MISMATCH'
    $report.failure_reason = "Expected host '$ExpectedHostName', observed '$env:COMPUTERNAME'. Zero writes performed."
    Save-Report $report
    throw $report.failure_reason
}

if (-not $isAdmin) {
    $report.status = 'BLOCKED_ELEVATION_REQUIRED'
    $report.failure_reason = 'Elevated Administrator session is required for System Protection verification, restore point creation, and protected canary store ACLs.'
    Save-Report $report
    throw $report.failure_reason
}

if ($sessionId -le 0) {
    $report.status = 'BLOCKED_NON_INTERACTIVE_SESSION'
    $report.failure_reason = "Expected interactive user session (SessionId > 0), got SessionId=$sessionId."
    Save-Report $report
    throw $report.failure_reason
}

if ($ExpectedUserSid -and ($currentSid -ne $ExpectedUserSid)) {
    $report.status = 'BLOCKED_USER_SID_MISMATCH'
    $report.failure_reason = "Expected interactive user SID '$ExpectedUserSid', observed '$currentSid' (Separate-Admin Scope::User protection)."
    Save-Report $report
    throw $report.failure_reason
}

if ($preflight.visual_animation_policy_controlled -eq $true -or $null -eq $preflight.visual_animation_observed) {
    $report.status = 'BLOCKED_VISUAL_ANIMATION_UNAVAILABLE_OR_POLICY'
    $report.failure_reason = "visual.animation cannot be safely tested: $($preflight.visual_animation_read_detail)"
    Save-Report $report
    throw $report.failure_reason
}

# CRITICAL RULE: NEVER auto-enable System Protection! Stop & request separate approval if not already enabled!
if ($preflight.system_protection.availability -ne 'Available' -or $preflight.system_protection.protection_enabled -ne $true) {
    $report.status = 'BLOCKED_SYSTEM_PROTECTION_NOT_ENABLED'
    $report.failure_reason = "System Protection on C: is NOT verified enabled (availability=$($preflight.system_protection.availability), detail=$($preflight.system_protection.detail)). Stopping without modifying Windows; separate approval is required before enabling System Protection."
    Save-Report $report
    Write-Host "STOPPED SAFELY: $($report.failure_reason)" -ForegroundColor Yellow
    Write-Host "Diagnostic evidence saved to: $ReportPath" -ForegroundColor Cyan
    exit 2
}

# Initialize clean isolated canary store with SE_DACL_PROTECTED + Admin/SYSTEM-only ACLs (ONLY after all gates pass!)
if (Test-Path -LiteralPath $StoreDir) {
    $archiveName = 'HostCanary_VisualAnimation_prev_' + (Get-Date -Format 'yyyyMMdd_HHmmss')
    Rename-Item -LiteralPath $StoreDir -NewName $archiveName -Force
}
New-Item -ItemType Directory -Path $StoreDir -Force | Out-Null
& icacls.exe $StoreDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) {
    $report.status = 'BLOCKED_ACL_SETUP_FAILED'
    $report.failure_reason = "Failed to apply protected admin-only ACLs on $StoreDir (icacls exit=$LASTEXITCODE)."
    Save-Report $report
    throw $report.failure_reason
}

# Execute ONLY the approved visual.animation canary (apply, verify, undo, conflict, independent CLI recovery!)
$prevEnv = $env:PCDX_HOST_CANARY_VISUAL_ANIMATION
try {
    $env:PCDX_HOST_CANARY_VISUAL_ANIMATION = 'YES_SINGLE_LOW_RISK_TEST'
    $execOut = (& $WorkerExe host-canary-visual-animation `
        --execute-approved-host-canary `
        --approval-phrase 'APPROVE-HOST-VISUAL-ANIMATION-ONLY' `
        --store-dir $StoreDir `
        --emergency-cli $EmergencyExe 2>&1)
    $execRc = $LASTEXITCODE
} finally {
    if ($null -eq $prevEnv) {
        Remove-Item Env:PCDX_HOST_CANARY_VISUAL_ANIMATION -ErrorAction SilentlyContinue
    } else {
        $env:PCDX_HOST_CANARY_VISUAL_ANIMATION = $prevEnv
    }
}

$execText = ($execOut | ForEach-Object { "$_" }) -join "`n"
$report.canary_executed = $true

# Always capture independent post-run observation to guarantee honesty on restoration state!
$postRaw = (& $WorkerExe host-canary-visual-animation --dry-run --store-dir $StoreDir) -join "`n"
$report['post_run_observation'] = try { $postRaw | ConvertFrom-Json } catch { $postRaw }

if ($execRc -ne 0) {
    $report.status = 'FAIL_CHECK_RECOVERY_STATE'
    $report.failure_reason = $execText
    Save-Report $report
    Write-Host "CANARY FAILED (Exit=$execRc). Full evidence saved to: $ReportPath" -ForegroundColor Red
    throw $execText
}

$report.execution_result = try { $execText | ConvertFrom-Json } catch { $execText }
$origVal = $preflight.visual_animation_observed
$finalVal = $report.post_run_observation.visual_animation_observed
if ($finalVal -ne $origVal) {
    $report.status = 'INCOMPLETE_RECOVERY_MISMATCH'
    $report.failure_reason = "Original visual.animation=$origVal, post-run observed=$finalVal!"
    Save-Report $report
    throw $report.failure_reason
}

$report.status = 'PASS'
Save-Report $report
Write-Host "PASS: Controlled visual.animation host canary completed cleanly (orig=$origVal -> toggled=$(-not $origVal) -> restored=$finalVal)." -ForegroundColor Green
Write-Host "Full verified report saved to: $ReportPath" -ForegroundColor Cyan
