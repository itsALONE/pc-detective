# Offline regression tests for Codex's guest-side acceptance architecture:
# validates AST syntax of all guest scripts, strict guest identity gating,
# honest 28-scenario evidence aggregation (PASS/FAIL/BLOCKED/PARTIAL/NOT RUN),
# attachment/PNG/reparse/file-map verification, PlanOnly zero-write behavior,
# retired host stubs, and standard-user media packager PlanOnly validation.
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = Split-Path -Parent $PSScriptRoot
$SysPs = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

. (Join-Path $RepoRoot 'scripts\v7_guest_identity.ps1')
. (Join-Path $RepoRoot 'scripts\v7_guest_evidence.ps1')
. (Join-Path $RepoRoot 'scripts\v7_guest_review.ps1')

function Assert-Throws {
    param([scriptblock]$Body, [string]$ExpectedPattern, [string]$Label)
    $threw = $false
    $msg = ''
    try {
        & $Body
    } catch {
        $threw = $true
        $msg = $_.Exception.Message
    }
    if (-not $threw) {
        throw "Expected failure for [$Label], but command succeeded."
    }
    if ($ExpectedPattern -and $msg -notmatch $ExpectedPattern) {
        throw "Unexpected error for [$Label]: '$msg' did not match '$ExpectedPattern'"
    }
}

# 1. PowerShell AST syntax check across ALL guest-side acceptance scripts
$guestScripts = @(
    'scripts\v7_guest_identity.ps1',
    'scripts\v7_guest_evidence.ps1',
    'scripts\v7_guest_acceptance.ps1',
    'scripts\v7_guest_stages.ps1',
    'scripts\v7_guest_faults.ps1',
    'scripts\v7_guest_review.ps1',
    'scripts\v7_prepare_guest_acceptance_media.ps1',
    'scripts\v7_vm_installer_acceptance.ps1',
    'scripts\v7_vm_acceptance_harness.ps1',
    'scripts\v7_run_hyperv_vm_acceptance.ps1',
    'scripts\v7_stage_protected_vm_acceptance_bundle.ps1'
)
foreach ($rel in $guestScripts) {
    $full = Join-Path $RepoRoot $rel
    if (!(Test-Path -LiteralPath $full -PathType Leaf)) {
        throw "Missing required script: $rel"
    }
    $errs = $null
    [void][Management.Automation.Language.Parser]::ParseFile($full, [ref]$null, [ref]$errs)
    if (@($errs).Count -gt 0) {
        throw "AST syntax error in ${rel}: $($errs[0].Message)"
    }
}

# 2. Assert-GuestFacts positive & negative identity isolation validation
$validRunHex = 'a1b2c3d4e5f60718293a4b5c6d7e8f90'
$validGuid = '11111111-2222-3333-4444-555555555555'
$baseWin11 = [ordered]@{
    vmName           = "PCDX-QA11-$validRunHex"
    machine          = 'PCDX-QA11'
    manufacturer     = 'Microsoft Corporation'
    model            = 'Virtual Machine'
    productType      = 1
    domainJoined     = $false
    build            = 26100
    uuid             = $validGuid
    connected        = 0
    personalProfiles = 0
    foreignAccounts  = 0
}
if ((Assert-GuestFacts $baseWin11) -cne $validRunHex) {
    throw 'Assert-GuestFacts failed valid Win11 guest'
}
$baseWin10 = [ordered]@{} + $baseWin11
$baseWin10.vmName = "PCDX-QA10-$validRunHex"
$baseWin10.machine = 'PCDX-QA10'
$baseWin10.build = 19045
if ((Assert-GuestFacts $baseWin10) -cne $validRunHex) {
    throw 'Assert-GuestFacts failed valid Win10 guest'
}

# Negative identity checks (each must fail closed with BLOCKED)
$badCases = @(
    @{ label = 'protected-vm-name'; mutate = { param($f) $f.vmName = 'PCDX-WIN11-TEST' } },
    @{ label = 'bare-metal-hw'; mutate = { param($f) $f.manufacturer = 'ASUS'; $f.model = 'PRIME B760-PLUS' } },
    @{ label = 'connected-nic'; mutate = { param($f) $f.connected = 1 } },
    @{ label = 'domain-joined'; mutate = { param($f) $f.domainJoined = $true } },
    @{ label = 'personal-profile'; mutate = { param($f) $f.personalProfiles = 1 } },
    @{ label = 'foreign-account'; mutate = { param($f) $f.foreignAccounts = 1 } },
    @{ label = 'empty-uuid'; mutate = { param($f) $f.uuid = '00000000-0000-0000-0000-000000000000' } },
    @{ label = 'wrong-win11-build'; mutate = { param($f) $f.build = 19045 } },
    @{ label = 'wrong-machine-name'; mutate = { param($f) $f.machine = 'DESKTOP-PERSONAL' } }
)
foreach ($bc in $badCases) {
    $copy = [ordered]@{} + $baseWin11
    & $bc.mutate $copy
    Assert-Throws { $null = Assert-GuestFacts $copy } 'BLOCKED:' $bc.label
}

# 3. Get-GuestMatrix completeness (exact 28 scenarios: INST-01..14 + VM-01..14)
$matrix = Get-GuestMatrix
if ($matrix.Count -ne 28) { throw "Expected 28 scenarios in Get-GuestMatrix, got $($matrix.Count)" }
for ($i = 1; $i -le 14; $i++) {
    $instId = 'INST-{0:D2}' -f $i
    $vmId = 'VM-{0:D2}' -f $i
    if (-not $matrix.Contains($instId) -or -not $matrix.Contains($vmId)) {
        throw "Missing scenario in Get-GuestMatrix: $instId / $vmId"
    }
}

# 4. Get-CaseStatus & Assert-ExactRows semantics (PASS / FAIL / BLOCKED / PARTIAL / NOT RUN + ambiguity rejection)
if ((Get-CaseStatus @('a', 'b') @()) -cne 'NOT RUN') { throw 'Empty observations must be NOT RUN' }
if ((Get-CaseStatus @('a', 'b') @(@{ check = 'a'; status = 'PASS' })) -cne 'PARTIAL') { throw '1 of 2 PASS must be PARTIAL' }
if ((Get-CaseStatus @('a', 'b') @(@{ check = 'a'; status = 'PASS' }, @{ check = 'b'; status = 'PASS' })) -cne 'PASS') { throw '2 of 2 PASS must be PASS' }
if ((Get-CaseStatus @('a', 'b') @(@{ check = 'a'; status = 'PASS' }, @{ check = 'b'; status = 'BLOCKED' })) -cne 'BLOCKED') { throw 'BLOCKED subcheck must yield BLOCKED' }
if ((Get-CaseStatus @('a', 'b') @(@{ check = 'a'; status = 'BLOCKED' }, @{ check = 'b'; status = 'FAIL' })) -cne 'FAIL') { throw 'FAIL must dominate BLOCKED' }
Assert-Throws { $null = Get-CaseStatus @('a') @(@{ check = 'unknown'; status = 'PASS' }) } 'Unknown or ambiguous' 'unknown-check'
Assert-Throws { $null = Get-CaseStatus @('a') @(@{ check = 'a'; status = 'PASS' }, @{ check = 'a'; status = 'PASS' }) } 'Unknown or ambiguous' 'duplicate-check'

Assert-ExactRows @([pscustomobject]@{ id = 'A'; status = 'PASS' }, [pscustomobject]@{ id = 'B'; status = 'PASS' }) @('A', 'B')
Assert-Throws { Assert-ExactRows @([pscustomobject]@{ id = 'A'; status = 'PASS' }) @('A', 'B') } 'Incomplete' 'missing-row'
Assert-Throws { Assert-ExactRows @([pscustomobject]@{ id = 'A'; status = 'FAIL' }) @('A') } 'Missing or failed' 'failed-row'

# 5. Get-ExactFiles, Assert-SameFiles (-RequireStore), Write-NewJson, Test-EvidenceFile & Invoke-GuestEvidenceReview
$tmpRoot = Join-Path $RepoRoot ('target\guest-acceptance-test-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $tmpRoot -Force
try {
    # 5a. File map & -RequireStore tests
    $storeDir = Join-Path $tmpRoot 'store'
    $null = New-Item -ItemType Directory -Path $storeDir -Force
    foreach ($leaf in 'recovery-key.v1.dpapi', 'recovery-journal.v2', 'recovery-head.v2.seal', 'recovery-store.v2.meta') {
        [IO.File]::WriteAllText((Join-Path $storeDir $leaf), "fixture-$leaf")
    }
    $m1 = Get-ExactFiles $storeDir
    Assert-SameFiles $m1 $m1 -RequireStore
    [IO.File]::WriteAllText((Join-Path $storeDir 'extra.tmp'), 'added')
    $mAdded = Get-ExactFiles $storeDir
    Assert-Throws { Assert-SameFiles $m1 $mAdded -RequireStore } 'File set changed' 'added-file'
    Remove-Item -LiteralPath (Join-Path $storeDir 'extra.tmp') -Force
    [IO.File]::WriteAllText((Join-Path $storeDir 'recovery-head.v2.seal'), 'mutated')
    $mMut = Get-ExactFiles $storeDir
    Assert-Throws { Assert-SameFiles $m1 $mMut -RequireStore } 'Changed file' 'mutated-file'
    Remove-Item -LiteralPath (Join-Path $storeDir 'recovery-store.v2.meta') -Force
    $mMissing = Get-ExactFiles $storeDir
    Assert-Throws { Assert-SameFiles $mMissing $mMissing -RequireStore } 'Missing protected baseline' 'missing-store-file'

    # 5b. Test-EvidenceFile (valid PNG vs invalid/tiny PNG vs hash mismatch)
    Add-Type -AssemblyName System.Drawing
    $evDir = Join-Path $tmpRoot 'ev'
    $null = New-Item -ItemType Directory -Path $evDir -Force
    $goodPng = Join-Path $evDir 'good.png'
    $bmp = New-Object Drawing.Bitmap 320, 180
    try { $bmp.Save($goodPng, [Drawing.Imaging.ImageFormat]::Png) } finally { $bmp.Dispose() }
    $goodPngHash = (Get-FileHash -LiteralPath $goodPng -Algorithm SHA256).Hash
    Test-EvidenceFile $evDir 'good.png' $goodPngHash
    Assert-Throws { Test-EvidenceFile $evDir 'good.png' ('0' * 64) } 'Missing or changed' 'png-hash-mismatch'
    $tinyPng = Join-Path $evDir 'tiny.png'
    $bmp2 = New-Object Drawing.Bitmap 32, 32
    try { $bmp2.Save($tinyPng, [Drawing.Imaging.ImageFormat]::Png) } finally { $bmp2.Dispose() }
    $tinyHash = (Get-FileHash -LiteralPath $tinyPng -Algorithm SHA256).Hash
    Assert-Throws { Test-EvidenceFile $evDir 'tiny.png' $tinyHash } 'Invalid PNG' 'tiny-png'

    # 5c. Invoke-GuestEvidenceReview honest partial/fail/tamper/manual-review tests
    $adminRun = Join-Path $tmpRoot "admin\$validRunHex"
    $userRun = Join-Path $tmpRoot "user\$validRunHex"
    $stageVerify = Join-Path $adminRun 'Verify'
    $stageInstall = Join-Path $userRun 'Install'
    $stageStd = Join-Path $userRun 'Standard'
    $null = New-Item -ItemType Directory -Path $stageVerify, $stageInstall, $stageStd -Force
    $mediaDigest = 'C' * 64
    $binding = [ordered]@{ run = $validRunHex; uuid = $validGuid; build = 26100; media = $mediaDigest }

    [IO.File]::WriteAllText((Join-Path $stageVerify 'installed.json'), '{"ok":true}')
    $instJsonHash = (Get-FileHash -LiteralPath (Join-Path $stageVerify 'installed.json') -Algorithm SHA256).Hash
    $ts = '2026-11-28T10:00:00.0000000Z'
    Write-NewJson (Join-Path $stageVerify 'started.json') ([ordered]@{ identity = @{ run = $validRunHex; uuid = $validGuid }; stage = 'Verify'; started = $ts; media = $mediaDigest })
    Write-NewJson (Join-Path $stageVerify 'receipt.json') ([ordered]@{
        schema = 1; run = $validRunHex; uuid = $validGuid; media = $mediaDigest; stage = 'Verify'
        sid = 'S-1-5-21-1-2-3-1001'; role = 'PCDX-QA11\pcdx_admin'; started = $ts; ended = $ts; error = $null
        checks = @(
            [ordered]@{ id = 'INST-01'; check = 'install'; status = 'PASS'; detail = 'ok'; attachments = [ordered]@{ 'installed.json' = $instJsonHash } },
            [ordered]@{ id = 'VM-02'; check = 'protected'; status = 'PASS'; detail = 'ok'; attachments = [ordered]@{ 'installed.json' = $instJsonHash } }
        )
    })

    [IO.File]::WriteAllText((Join-Path $stageInstall 'setup.log'), 'setup ok')
    $setupLogHash = (Get-FileHash -LiteralPath (Join-Path $stageInstall 'setup.log') -Algorithm SHA256).Hash
    Write-NewJson (Join-Path $stageInstall 'started.json') ([ordered]@{ identity = @{ run = $validRunHex; uuid = $validGuid }; stage = 'Install'; started = $ts; media = $mediaDigest })
    Write-NewJson (Join-Path $stageInstall 'receipt.json') ([ordered]@{
        schema = 1; run = $validRunHex; uuid = $validGuid; media = $mediaDigest; stage = 'Install'
        sid = 'S-1-5-21-1-2-3-1002'; role = 'PCDX-QA11\pcdx_user'; started = $ts; ended = $ts; error = $null
        checks = @(
            [ordered]@{ id = 'INST-02'; check = 'original-user'; status = 'PASS'; detail = 'ok'; attachments = [ordered]@{ 'setup.log' = $setupLogHash } }
        )
    })

    Copy-Item -LiteralPath $goodPng -Destination (Join-Path $stageStd 'worker.png') -Force
    [IO.File]::WriteAllText((Join-Path $stageStd 'scan.json'), '{"definitions":145}')
    $scanHash = (Get-FileHash -LiteralPath (Join-Path $stageStd 'scan.json') -Algorithm SHA256).Hash
    Write-NewJson (Join-Path $stageStd 'started.json') ([ordered]@{ identity = @{ run = $validRunHex; uuid = $validGuid }; stage = 'Standard'; started = $ts; media = $mediaDigest })
    Write-NewJson (Join-Path $stageStd 'receipt.json') ([ordered]@{
        schema = 1; run = $validRunHex; uuid = $validGuid; media = $mediaDigest; stage = 'Standard'
        sid = 'S-1-5-21-1-2-3-1002'; role = 'PCDX-QA11\pcdx_user'; started = $ts; ended = $ts; error = $null
        checks = @(
            [ordered]@{ id = 'VM-01'; check = 'standard-scan'; status = 'PASS'; detail = 'ok'; attachments = [ordered]@{ 'scan.json' = $scanHash } }
        )
    })

    $review1 = Invoke-GuestEvidenceReview -AdminRunDir $adminRun -UserRunDir $userRun -ExpectedBinding $binding
    if ($review1.all_28_passed -ne $false -or $review1.overall_status -cne 'PARTIAL_INCOMPLETE') {
        throw "Partial run must report PARTIAL_INCOMPLETE, got $($review1.overall_status)"
    }
    if ($review1.counts.passed -ne 2 -or $review1.counts.partial -ne 2 -or $review1.counts.not_run -ne 24) {
        throw "Unexpected partial counts: $($review1.counts | ConvertTo-Json -Compress)"
    }
    $inst02Row = $review1.scenarios | Where-Object id -ceq 'INST-02'
    if ($inst02Row.status -cne 'PARTIAL') { throw "INST-02 without green-pill must be PARTIAL, got $($inst02Row.status)" }

    # Adding verified manual review for INST-02 green-pill citing worker.png advances INST-02 -> PASS!
    $manualFile = Join-Path $adminRun 'manual-observations.json'
    Write-NewJson $manualFile ([ordered]@{
        schema = 1; run = $validRunHex; uuid = $validGuid; media = $mediaDigest
        observations = @(
            [ordered]@{
                id = 'INST-02'; check = 'green-pill'; status = 'PASS'; reviewer = 'qa-operator'; reviewed_utc = $ts
                detail = 'Verified green worker status pill in worker.png'
                evidence = @([ordered]@{ stage = 'Standard'; file = 'worker.png'; sha256 = $goodPngHash })
            }
        )
    })
    $review2 = Invoke-GuestEvidenceReview -AdminRunDir $adminRun -UserRunDir $userRun -ExpectedBinding $binding -ManualObservationsPath $manualFile
    if (($review2.scenarios | Where-Object id -ceq 'INST-02').status -cne 'PASS' -or $review2.counts.passed -ne 3 -or $review2.all_28_passed) {
        throw 'Manual review with verified PNG did not advance INST-02 cleanly while staying PARTIAL_INCOMPLETE'
    }

    # Tampered manual attachment hash MUST fail closed!
    Remove-Item -LiteralPath $manualFile -Force
    Write-NewJson $manualFile ([ordered]@{
        schema = 1; run = $validRunHex; uuid = $validGuid; media = $mediaDigest
        observations = @(
            [ordered]@{
                id = 'INST-02'; check = 'green-pill'; status = 'PASS'; reviewer = 'qa-operator'; reviewed_utc = $ts
                detail = 'Tampered digest'
                evidence = @([ordered]@{ stage = 'Standard'; file = 'worker.png'; sha256 = ('F' * 64) })
            }
        )
    })
    Assert-Throws { $null = Invoke-GuestEvidenceReview -AdminRunDir $adminRun -UserRunDir $userRun -ExpectedBinding $binding -ManualObservationsPath $manualFile } 'digest mismatch' 'tampered-manual-evidence'

    # Tampered receipt attachment on disk MUST fail closed!
    [IO.File]::WriteAllText((Join-Path $stageVerify 'installed.json'), '{"ok":false,"tampered":true}')
    Assert-Throws { $null = Invoke-GuestEvidenceReview -AdminRunDir $adminRun -UserRunDir $userRun -ExpectedBinding $binding } 'Missing or changed attachment' 'tampered-receipt-attachment'
} finally {
    Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
}

# 6. CLI PlanOnly checks (zero writes, 28 scenarios NOT RUN, non-PlanOnly fails closed without confirmation)
$planOut = & $SysPs -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $RepoRoot 'scripts\v7_guest_acceptance.ps1') -Mode PlanOnly
if ($LASTEXITCODE -ne 0) { throw "v7_guest_acceptance.ps1 -Mode PlanOnly failed ($LASTEXITCODE)" }
if (@($planOut).Count -lt 28) { throw "Expected 28 scenarios from PlanOnly" }

$prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
$blockedOut = (& $SysPs -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $RepoRoot 'scripts\v7_guest_acceptance.ps1') -Mode Verify 2>&1) | Out-String
$blockedExit = $LASTEXITCODE
$ErrorActionPreference = $prevEap
if ($blockedExit -eq 0 -or $blockedOut -notmatch 'BLOCKED:') {
    throw 'v7_guest_acceptance.ps1 -Mode Verify did not fail closed without -ConfirmDisposableGuest'
}

$mediaPlanRaw = & $SysPs -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $RepoRoot 'scripts\v7_prepare_guest_acceptance_media.ps1') -Mode PlanOnly
if ($LASTEXITCODE -ne 0) { throw "v7_prepare_guest_acceptance_media.ps1 -Mode PlanOnly failed ($LASTEXITCODE)" }
$mediaPlan = ($mediaPlanRaw -join [Environment]::NewLine) | ConvertFrom-Json
if (-not $mediaPlan.zero_writes_performed -or $mediaPlan.requires_elevation -or -not $mediaPlan.all_required_scripts_ok -or $mediaPlan.volume_label -cne 'PCDX_GUEST_QA') {
    throw "Unexpected media packager PlanOnly output: $($mediaPlan | ConvertTo-Json -Compress)"
}

# 7. Static guard against live guest execution blockers (Restricted ExecutionPolicy, detective schema, Safe Mode identity)
$accRaw = Get-Content -LiteralPath (Join-Path $RepoRoot 'scripts\v7_guest_acceptance.ps1') -Raw
$stgRaw = Get-Content -LiteralPath (Join-Path $RepoRoot 'scripts\v7_guest_stages.ps1') -Raw
$idRaw = Get-Content -LiteralPath (Join-Path $RepoRoot 'scripts\v7_guest_identity.ps1') -Raw
if ($accRaw -match "'-NoProfile',\s*'-File'" -or $stgRaw -match "'-NoProfile',\s*'-File'" -or $stgRaw -match '-NoProfile\s+-File') {
    throw 'Child PowerShell invocation missing -ExecutionPolicy Bypass (would fail on clean Restricted guest)'
}
if ($stgRaw -match '\$scan\.definitions\b' -or $stgRaw -notmatch '\$scan\.total_definitions\s*-ne\s*145') {
    throw 'Standard stage must validate $scan.total_definitions (DetectiveReport schema)'
}
if ($stgRaw -match '\$pre\.preflight\.detected_vm\b' -or $stgRaw -notmatch '\$pre\.preflight\.vm_detection\.detected_vm') {
    throw 'Standard stage must validate $pre.preflight.vm_detection.detected_vm (v7_vm_acceptance_harness schema)'
}
if ($idRaw -notmatch "SAFEBOOT_OPTION\s*-eq\s*'MINIMAL'") {
    throw 'v7_guest_identity.ps1 missing Safe Mode Minimal binding fallback for VM-13'
}
if ($stgRaw -notmatch 'PCDX:worker-removed-fail-closed=True') {
    throw 'v7_guest_stages.ps1 INST-11 must verify fail-closed worker removal marker (DeleteFile) instead of non-existent .quarantined file'
}

Write-Output 'PASS guest acceptance regressions'
