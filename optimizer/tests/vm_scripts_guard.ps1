$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent (Split-Path -Parent $scriptDir)
$vmScript = Join-Path $repoRoot 'scripts\v7_vm_acceptance_harness.ps1'

if (-not (Test-Path $vmScript)) {
    throw "Missing VM acceptance harness: $vmScript"
}

$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($vmScript, [ref]$tokens, [ref]$errors)
if ($errors -and $errors.Count -gt 0) {
    throw "PowerShell syntax errors in v7_vm_acceptance_harness.ps1: $($errors | ForEach-Object { $_.Message })"
}

$raw = Get-Content -Path $vmScript -Raw
foreach ($requiredGuard in @('ConfirmDisposableVm', 'PCDX_DISPOSABLE_VM_APPROVED', 'YES_DISPOSABLE_VM_ONLY', 'Find-ActiveGamesOrAntiCheat', 'FAIL_UNRELATED_WMI_OR_SYSTEM_ERROR', 'FAIL_MISSING_REQUIRED_KEY_OR_JOURNAL')) {
    if ($raw -notmatch [regex]::Escape($requiredGuard)) {
        throw "Missing required VM safety lock token '$requiredGuard' in v7_vm_acceptance_harness.ps1"
    }
}

# Forbidden pattern check: NEVER modify SystemRestorePointCreationFrequency anywhere!
if ($raw -match '(?i)(Set-ItemProperty|New-ItemProperty|reg(\.exe)?\s+add)[^\r\n]*SystemRestorePointCreationFrequency') {
    throw 'FORBIDDEN: VM harness must NEVER modify SystemRestorePointCreationFrequency'
}

# Verify PlanAndPreflightOnly runs cleanly on host with zero_writes_performed = true
$out = & powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $vmScript -Mode PlanAndPreflightOnly
if ($LASTEXITCODE -ne 0) {
    throw "PlanAndPreflightOnly exited with code $LASTEXITCODE"
}
$parsed = ($out -join "`n") | ConvertFrom-Json
if (-not $parsed.zero_writes_performed) {
    throw 'PlanAndPreflightOnly did not assert zero_writes_performed=true'
}
if ($parsed.scenarios.Count -ne 14) {
    throw "Expected 14 VM acceptance scenarios (VM-01..VM-14), found $($parsed.scenarios.Count)"
}

# Verify live mode WITHOUT triple lock fails closed immediately!
$prevEap = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
$blockedOut = (& powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $vmScript -Mode RunLiveVmSuite 2>&1) | Out-String
$blockedExit = $LASTEXITCODE
$ErrorActionPreference = $prevEap
if ($blockedExit -eq 0 -or $blockedOut -notmatch 'BLOCKED:') {
    throw "SAFETY VIOLATION: RunLiveVmSuite did not fail closed without triple disposable VM lock (exit=$blockedExit)"
}

Write-Output "PASS: v7_vm_acceptance_harness.ps1 syntax, 14-scenario matrix, and triple host-protection lock verified"
