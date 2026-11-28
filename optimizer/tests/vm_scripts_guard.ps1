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

# Behavioral regression: standard-user read-only preflight MUST distinguish accessible, missing, access_denied, and unknown
# without crashing on UnauthorizedAccessException or conflating access_denied with missing/false!
$instScript = Join-Path $repoRoot 'scripts\v7_vm_installer_acceptance.ps1'
$tmpProbeRoot = Join-Path ([IO.Path]::GetTempPath()) ('pcdx_preflight_acl_test_' + [guid]::NewGuid().ToString('N').Substring(0, 10))
$okDir = Join-Path $tmpProbeRoot 'accessible_dir'
$missingDir = Join-Path $tmpProbeRoot 'missing_dir'
$deniedDir = Join-Path $tmpProbeRoot 'denied_dir'
$deniedChild = Join-Path $deniedDir 'Recovery'
$null = New-Item -ItemType Directory -Path $okDir, $deniedChild -Force
$curSid = [Security.Principal.WindowsIdentity]::GetCurrent().User
$denyRule = New-Object Security.AccessControl.FileSystemAccessRule($curSid, 'ReadData,ListDirectory,Traverse', 'ContainerInherit,ObjectInherit', 'None', 'Deny')
try {
    $dAcl = Get-Acl -LiteralPath $deniedDir
    $dAcl.AddAccessRule($denyRule)
    Set-Acl -LiteralPath $deniedDir -AclObject $dAcl

    # Case 1: accessible InstallDir + access_denied child RecoveryDir (exact real Win11 pcdx_user scenario!)
    $p1Raw = & powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $vmScript -Mode PlanAndPreflightOnly -InstallDir $okDir -RecoveryDir $deniedChild
    if ($LASTEXITCODE -ne 0) { throw "PlanAndPreflightOnly crashed on access-denied child RecoveryDir (exit=$LASTEXITCODE)" }
    $p1 = ($p1Raw -join "`n") | ConvertFrom-Json
    if ($p1.preflight.install_dir_state -cne 'accessible' -or $p1.preflight.install_dir_exists -ne $true) {
        throw "Expected install_dir accessible/true, got $($p1.preflight.install_dir_state) / $($p1.preflight.install_dir_exists)"
    }
    if ($p1.preflight.recovery_dir_state -cne 'access_denied' -or $null -ne $p1.preflight.recovery_dir_exists) {
        throw "Expected recovery_dir access_denied/null, got $($p1.preflight.recovery_dir_state) / $($p1.preflight.recovery_dir_exists)"
    }

    # Case 2: missing InstallDir + access_denied RecoveryDir itself
    $p2Raw = & powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $vmScript -Mode PlanAndPreflightOnly -InstallDir $missingDir -RecoveryDir $deniedDir
    if ($LASTEXITCODE -ne 0) { throw "PlanAndPreflightOnly crashed on access-denied RecoveryDir (exit=$LASTEXITCODE)" }
    $p2 = ($p2Raw -join "`n") | ConvertFrom-Json
    if ($p2.preflight.install_dir_state -cne 'missing' -or $p2.preflight.install_dir_exists -ne $false) {
        throw "Expected install_dir missing/false, got $($p2.preflight.install_dir_state) / $($p2.preflight.install_dir_exists)"
    }
    if ($p2.preflight.recovery_dir_state -cne 'access_denied' -or $null -ne $p2.preflight.recovery_dir_exists) {
        throw "Expected denied dir itself access_denied/null, got $($p2.preflight.recovery_dir_state) / $($p2.preflight.recovery_dir_exists)"
    }

    # Case 3: malformed path -> unknown/null (never missing or accessible)
    $p3Raw = & powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $vmScript -Mode PlanAndPreflightOnly -InstallDir $okDir -RecoveryDir 'C:\pcdx|bad?path'
    if ($LASTEXITCODE -ne 0) { throw "PlanAndPreflightOnly crashed on malformed RecoveryDir (exit=$LASTEXITCODE)" }
    $p3 = ($p3Raw -join "`n") | ConvertFrom-Json
    if ($p3.preflight.recovery_dir_state -cne 'unknown' -or $null -ne $p3.preflight.recovery_dir_exists) {
        throw "Expected malformed path unknown/null, got $($p3.preflight.recovery_dir_state) / $($p3.preflight.recovery_dir_exists)"
    }

    # Case 4: v7_vm_installer_acceptance.ps1 -Mode PlanOnly also handles access_denied RecoveryRoot without crashing
    $iRaw = & powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $instScript -Mode PlanOnly -InstallDir $okDir -RecoveryRoot $deniedChild
    if ($LASTEXITCODE -ne 0) { throw "v7_vm_installer_acceptance PlanOnly crashed on access-denied RecoveryRoot (exit=$LASTEXITCODE)" }
    $iObj = ($iRaw -join "`n") | ConvertFrom-Json
    if ($iObj.preflight.install_dir_state -cne 'accessible' -or $iObj.preflight.recovery_root_state -cne 'access_denied' -or $null -ne $iObj.preflight.recovery_root_exists) {
        throw "Unexpected installer preflight states: install=$($iObj.preflight.install_dir_state) recovery=$($iObj.preflight.recovery_root_state)"
    }
} finally {
    if (Test-Path -LiteralPath $deniedDir) {
        try {
            $cleanAcl = Get-Acl -LiteralPath $deniedDir
            $null = $cleanAcl.RemoveAccessRuleAll($denyRule)
            Set-Acl -LiteralPath $deniedDir -AclObject $cleanAcl
        } catch {}
    }
    Remove-Item -LiteralPath $tmpProbeRoot -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Output "PASS: v7_vm_acceptance_harness.ps1 syntax, 14-scenario matrix, triple host-protection lock, and access-denied preflight states verified"
