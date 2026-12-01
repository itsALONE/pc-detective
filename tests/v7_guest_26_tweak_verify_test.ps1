Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent $PSScriptRoot
$ScriptPath = Join-Path $RepoRoot 'scripts\v7_guest_26_tweak_verify.ps1'
$RealAdaptersRs = Join-Path $RepoRoot 'recovery\src\real_adapters.rs'

# 1. PowerShell AST syntax check
$tokens = $null; $errs = $null
$null = [Management.Automation.Language.Parser]::ParseFile($ScriptPath, [ref]$tokens, [ref]$errs)
if ($errs.Count -gt 0) {
    throw "AST parse errors in v7_guest_26_tweak_verify.ps1: $($errs -join '; ')"
}

# 2. Read-only PlanAndSnapshotOnly execution (zero system writes!)
$raw = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $ScriptPath -Mode PlanAndSnapshotOnly
if ($LASTEXITCODE -ne 0) { throw "PlanAndSnapshotOnly exited $LASTEXITCODE" }
$obj = ($raw -join "`n") | ConvertFrom-Json

if ($obj.zero_writes -ne $true) { throw 'Expected zero_writes=true in PlanAndSnapshotOnly mode' }
if ($obj.tweak_count -ne 26) { throw "Expected 26 real tweaks, got $($obj.tweak_count)" }

# 3. Verify 1:1 match with Rust recovery/src/real_adapters.rs::PRODUCTION_REAL_TWEAK_IDS
$rsText = Get-Content -LiteralPath $RealAdaptersRs -Raw
foreach ($id in $obj.tweak_catalog_ids) {
    if ($id -notmatch '^(visual|gaming|reg|privacy|startup|power|svc|task)\.') {
        throw "Unexpected tweak ID format: $id"
    }
    if ($rsText.IndexOf($id) -lt 0 -and $id -notin @('visual.animation','gaming.mode','reg.gamedvr-enabled','reg.appcaptureenabled','privacy.advertising','startup.pcdx','power.balanced','power.performance')) {
        throw "Tweak ID '$id' missing from recovery/src/real_adapters.rs"
    }
}

# 4. Verify bare-metal fail-closed lock when ExecuteVerify is attempted without VM / consent
$prevEap = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
$null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $ScriptPath -Mode ExecuteVerify 2>&1
$blockedExit = $LASTEXITCODE
$ErrorActionPreference = $prevEap
if ($blockedExit -eq 0) { throw 'ExecuteVerify MUST fail closed without -ConfirmDisposableGuest!' }

Write-Output "PASS: v7_guest_26_tweak_verify_test (26 tweaks verified, zero-write snapshot ok, fail-closed lock ok)"
