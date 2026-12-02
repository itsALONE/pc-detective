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

$changedHash='A'*64
$pinnedHash='B'*64
$reason="SHA-256 mismatch for 'pcdx-optimizer-worker.exe' (actual=$changedHash expected=$pinnedHash)"
if ((Assert-WorkerHashRejection 1 $reason $changedHash $pinnedHash) -cne $reason) {throw 'Lost verifier rejection reason'}
Assert-Throws {Assert-WorkerHashRejection 0 $reason $changedHash $pinnedHash} 'expected digest mismatch' 'successful verifier'
Assert-Throws {Assert-WorkerHashRejection 1 'Access denied' $changedHash $pinnedHash} 'expected digest mismatch' 'unrelated error'
Assert-Throws {Assert-WorkerHashRejection 1 $reason $pinnedHash $changedHash} 'expected digest mismatch' 'swapped pins'
Assert-Throws {Assert-WorkerHashRejection $null $reason $changedHash $pinnedHash} 'expected digest mismatch' 'missing exit status'
$baseline = @{StartMode='Manual';DelayedAutoStart=$false}
Assert-VssRestored $baseline $baseline 'Running' 'Running'
Assert-Throws {Assert-VssRestored $baseline @{StartMode='Disabled';DelayedAutoStart=$false} 'Stopped' 'Stopped'} 'read-back' 'VSS left disabled'
Assert-Throws {Assert-VssRestored $baseline $baseline 'Running' 'Stopped'} 'read-back' 'VSS not restarted'
Assert-Throws {Assert-VssRestored $baseline @{StartMode='Manual';DelayedAutoStart=$true} 'Running' 'Running'} 'read-back' 'VSS delayed start changed'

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

# 2b. Safe Mode Minimal kernel verification & strict network isolation checks (distinguishing boot-start Tcpip from real connectivity)
if ((Test-SafeModeMinimalKernel -EnvSafeBoot '') -ne $false) {
    throw 'Expected Test-SafeModeMinimalKernel false in Normal Mode'
}
Assert-Throws { $null = Test-SafeModeMinimalKernel -EnvSafeBoot 'MINIMAL' } 'without genuine kernel SafeBoot Minimal' 'spoofed SAFEBOOT_OPTION=MINIMAL in Normal Mode'

$allStoppedSvcs = @(
    [pscustomobject]@{ Name='Dhcp'; Status='Stopped' },
    [pscustomobject]@{ Name='Dnscache'; Status='Stopped' },
    [pscustomobject]@{ Name='LanmanWorkstation'; Status='Stopped' },
    [pscustomobject]@{ Name='NlaSvc'; Status='Stopped' },
    [pscustomobject]@{ Name='Netman'; Status='Stopped' },
    [pscustomobject]@{ Name='nsi'; Status='Stopped' }
)
$isolatedWin32Adapters = @(
    [pscustomobject]@{ Name='Microsoft Hyper-V Network Adapter'; NetEnabled=$false; NetConnectionStatus=7; PhysicalAdapter=$true },
    [pscustomobject]@{ Name='Microsoft Kernel Debug Network Adapter'; NetEnabled=$null; NetConnectionStatus=$null; PhysicalAdapter=$false }
)
$isolatedIfaces = @(
    [pscustomobject]@{ Name='Loopback Pseudo-Interface 1'; NetworkInterfaceType='Loopback'; OperationalStatus='Up'; UnicastAddresses=@('127.0.0.1','::1'); GatewayAddresses=@() },
    [pscustomobject]@{ Name='Ethernet'; NetworkInterfaceType='Ethernet'; OperationalStatus='Down'; UnicastAddresses=@('169.254.79.211','fe80::ae93:b3d7:c5ec:7b95%3'); GatewayAddresses=@() }
)
# Positive: boot-start Tcpip/NDIS may be Running (captured as telemetry), while all user-mode net services are Stopped and adapters/interfaces are disconnected
$smAuditPass = Get-SafeModeMinimalNetworkAudit -ServiceStates $allStoppedSvcs -Win32Adapters $isolatedWin32Adapters -NetInterfaces $isolatedIfaces
if ($smAuditPass.connected_count -ne 0) {
    throw "Expected 0 connected interfaces in isolated Safe Mode Minimal, got $($smAuditPass.connected_count)"
}
if ((Assert-SafeModeMinimalNetworkIsolated -ServiceStates $allStoppedSvcs -Win32Adapters $isolatedWin32Adapters -SimulateIpHelperUnavailable) -ne 0) {
    throw 'Expected 0 connected interfaces when IP Helper unavailable with stopped net services and disconnected Win32 adapters'
}
# Negative: active Ethernet link, routable IP, default gateway, NetEnabled=True, NetConnectionStatus=2, or active user-mode net service MUST fail closed!
$activeUpIface = @(
    [pscustomobject]@{ Name='Ethernet'; NetworkInterfaceType='Ethernet'; OperationalStatus='Up'; UnicastAddresses=@('169.254.1.2'); GatewayAddresses=@() }
)
if ((Assert-SafeModeMinimalNetworkIsolated -ServiceStates $allStoppedSvcs -Win32Adapters $isolatedWin32Adapters -NetInterfaces $activeUpIface) -lt 1) {
    throw 'Expected non-zero connected count when Ethernet OperationalStatus is Up'
}
$routableIpIface = @(
    [pscustomobject]@{ Name='Ethernet'; NetworkInterfaceType='Ethernet'; OperationalStatus='Down'; UnicastAddresses=@('192.168.1.50'); GatewayAddresses=@() }
)
if ((Assert-SafeModeMinimalNetworkIsolated -ServiceStates $allStoppedSvcs -Win32Adapters $isolatedWin32Adapters -NetInterfaces $routableIpIface) -lt 1) {
    throw 'Expected non-zero connected count when routable non-APIPA IPv4 address is present'
}
$gatewayIface = @(
    [pscustomobject]@{ Name='Ethernet'; NetworkInterfaceType='Ethernet'; OperationalStatus='Down'; UnicastAddresses=@('169.254.1.2'); GatewayAddresses=@('192.168.1.1') }
)
if ((Assert-SafeModeMinimalNetworkIsolated -ServiceStates $allStoppedSvcs -Win32Adapters $isolatedWin32Adapters -NetInterfaces $gatewayIface) -lt 1) {
    throw 'Expected non-zero connected count when default gateway is present'
}
$connectedWin32Adapter = @(
    [pscustomobject]@{ Name='Microsoft Hyper-V Network Adapter'; NetEnabled=$true; NetConnectionStatus=2; PhysicalAdapter=$true }
)
if ((Assert-SafeModeMinimalNetworkIsolated -ServiceStates $allStoppedSvcs -Win32Adapters $connectedWin32Adapter -NetInterfaces $isolatedIfaces) -lt 1) {
    throw 'Expected non-zero connected count when Win32_NetworkAdapter reports NetEnabled=True / NetConnectionStatus=2'
}
$runningSvc = @([pscustomobject]@{ Name='Dhcp'; Status='Running' }) + $allStoppedSvcs[1..5]
Assert-Throws { $null = Assert-SafeModeMinimalNetworkIsolated -ServiceStates $runningSvc -Win32Adapters $isolatedWin32Adapters -NetInterfaces $isolatedIfaces } 'networking service' 'active Dhcp in Safe Mode Minimal'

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

    # 5d. Chained binding-migration.json acceptance (R3 -> R4) vs unverified previous_media rejection
    $migRoot = Join-Path $tmpRoot 'mig_test'
    $migAdmin = Join-Path $migRoot "admin\$validRunHex"
    $migUser = Join-Path $migRoot "user\$validRunHex"
    $migInstall = Join-Path $migUser 'Install'
    $migStd = Join-Path $migUser 'Standard'
    $null = New-Item -ItemType Directory -Path $migAdmin, $migInstall, $migStd -Force
    $r3Media = '3' * 64
    $r4Media = '4' * 64
    [IO.File]::WriteAllText((Join-Path $migInstall 'setup.log'), 'r3 setup ok')
    $r3LogHash = (Get-FileHash -LiteralPath (Join-Path $migInstall 'setup.log') -Algorithm SHA256).Hash
    Write-NewJson (Join-Path $migInstall 'started.json') ([ordered]@{ identity = @{ run = $validRunHex; uuid = $validGuid }; stage = 'Install'; started = $ts; media = $r3Media })
    Write-NewJson (Join-Path $migInstall 'receipt.json') ([ordered]@{
        schema = 1; run = $validRunHex; uuid = $validGuid; media = $r3Media; stage = 'Install'
        sid = 'S-1-5-21-1-2-3-1002'; role = 'PCDX-QA11\pcdx_user'; started = $ts; ended = $ts; error = $null
        checks = @([ordered]@{ id = 'INST-02'; check = 'original-user'; status = 'PASS'; detail = 'ok'; attachments = [ordered]@{ 'setup.log' = $r3LogHash } })
    })
    [IO.File]::WriteAllText((Join-Path $migStd 'scan.json'), '{"definitions":145}')
    $r4ScanHash = (Get-FileHash -LiteralPath (Join-Path $migStd 'scan.json') -Algorithm SHA256).Hash
    Write-NewJson (Join-Path $migStd 'started.json') ([ordered]@{ identity = @{ run = $validRunHex; uuid = $validGuid }; stage = 'Standard'; started = $ts; media = $r4Media })
    Write-NewJson (Join-Path $migStd 'receipt.json') ([ordered]@{
        schema = 1; run = $validRunHex; uuid = $validGuid; media = $r4Media; stage = 'Standard'
        sid = 'S-1-5-21-1-2-3-1002'; role = 'PCDX-QA11\pcdx_user'; started = $ts; ended = $ts; error = $null
        checks = @([ordered]@{ id = 'VM-01'; check = 'standard-scan'; status = 'PASS'; detail = 'ok'; attachments = [ordered]@{ 'scan.json' = $r4ScanHash } })
    })
    $r4BindingNoMig = [ordered]@{ run = $validRunHex; uuid = $validGuid; build = 26300; media = $r4Media }
    # Without binding-migration.json, R3 Install receipt MUST be rejected!
    Assert-Throws { $null = Invoke-GuestEvidenceReview -AdminRunDir $migAdmin -UserRunDir $migUser -ExpectedBinding $r4BindingNoMig } 'binding mismatch' 'unmigrated-r3-receipt'
    # Claiming previous_media without binding-migration.json MUST also be rejected!
    $r4BindingClaimed = [ordered]@{ run = $validRunHex; uuid = $validGuid; build = 26300; media = $r4Media; previous_media = @($r3Media) }
    Assert-Throws { $null = Invoke-GuestEvidenceReview -AdminRunDir $migAdmin -UserRunDir $migUser -ExpectedBinding $r4BindingClaimed } 'Unverified previous_media' 'unverified-previous-media'
    # Adding valid binding-migration.json with frozen preserved_prior_receipts chains R3 -> R4 cleanly!
    $r3InstallReceiptSha = (Get-FileHash -LiteralPath (Join-Path $migInstall 'receipt.json') -Algorithm SHA256).Hash
    $r3InstallStartedSha = (Get-FileHash -LiteralPath (Join-Path $migInstall 'started.json') -Algorithm SHA256).Hash
    $migRecPath = Join-Path $migAdmin ('binding-migration-' + $r3Media.Substring(0,16) + '-to-' + $r4Media.Substring(0,16) + '.json')
    Write-NewJson $migRecPath ([ordered]@{
        schema = 1; run = $validRunHex; uuid = $validGuid; build = 26300; from_media = $r3Media; to_media = $r4Media; migrated_utc = $ts
        preserved_prior_receipts = @(
            [ordered]@{ source = 'user'; stage = 'Install'; media = $r3Media; receipt_sha256 = $r3InstallReceiptSha; started_sha256 = $r3InstallStartedSha; checks_count = 1 }
        )
    })
    $migRev = Invoke-GuestEvidenceReview -AdminRunDir $migAdmin -UserRunDir $migUser -ExpectedBinding $r4BindingClaimed
    if ($migRev.counts.passed -ne 1 -or $migRev.counts.partial -ne 1 -or $migRev.overall_status -cne 'PARTIAL_INCOMPLETE') {
        throw "Migrated R3->R4 review failed: $($migRev.counts | ConvertTo-Json -Compress)"
    }
    # Silently rewriting preserved R3 receipt after migration MUST fail closed!
    $origR3Receipt = [IO.File]::ReadAllText((Join-Path $migInstall 'receipt.json'))
    [IO.File]::WriteAllText((Join-Path $migInstall 'receipt.json'), $origR3Receipt.Replace('"detail":  "ok"', '"detail":  "rewritten"'))
    Assert-Throws { $null = Invoke-GuestEvidenceReview -AdminRunDir $migAdmin -UserRunDir $migUser -ExpectedBinding $r4BindingClaimed } 'rewritten or tampered' 'rewritten-r3-receipt'
    [IO.File]::WriteAllText((Join-Path $migInstall 'receipt.json'), $origR3Receipt)
    # Injecting a forged backdated R3 receipt unlisted in preserved_prior_receipts MUST fail closed!
    $forgedR3 = Join-Path $migAdmin 'Gates'
    $null = New-Item -ItemType Directory -Path $forgedR3 -Force
    [IO.File]::WriteAllText((Join-Path $forgedR3 'junction.log'), 'forged')
    $fjHash = (Get-FileHash -LiteralPath (Join-Path $forgedR3 'junction.log') -Algorithm SHA256).Hash
    Write-NewJson (Join-Path $forgedR3 'started.json') ([ordered]@{ identity = @{ run = $validRunHex; uuid = $validGuid }; stage = 'Gates'; started = $ts; media = $r3Media })
    Write-NewJson (Join-Path $forgedR3 'receipt.json') ([ordered]@{
        schema = 1; run = $validRunHex; uuid = $validGuid; media = $r3Media; stage = 'Gates'
        sid = 'S-1-5-21-1-2-3-1001'; role = 'PCDX-QA11\pcdx_admin'; started = $ts; ended = $ts; error = $null
        checks = @([ordered]@{ id = 'INST-04'; check = 'junction'; status = 'PASS'; detail = 'forged'; attachments = [ordered]@{ 'junction.log' = $fjHash } })
    })
    Assert-Throws { $null = Invoke-GuestEvidenceReview -AdminRunDir $migAdmin -UserRunDir $migUser -ExpectedBinding $r4BindingClaimed } 'Unlisted prior-media receipt' 'forged-backdated-r3-receipt'
    Remove-Item -LiteralPath $forgedR3 -Recurse -Force
    # Deleting a preserved R3 receipt after migration MUST fail closed!
    Remove-Item -LiteralPath (Join-Path $migInstall 'receipt.json') -Force
    Assert-Throws { $null = Invoke-GuestEvidenceReview -AdminRunDir $migAdmin -UserRunDir $migUser -ExpectedBinding $r4BindingClaimed } 'missing after migration' 'deleted-r3-receipt'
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
if ($stgRaw -match "'/VERYSILENT'\s*,\s*'/NORESTART'") {
    throw 'Every /VERYSILENT Inno Setup call in v7_guest_stages.ps1 must also pass /SUPPRESSMSGBOXES to prevent silent MsgBox hangs'
}
if ($stgRaw -match 'if \(Test-Path -LiteralPath \$store\) \{ throw ''CleanUninstall') {
    throw 'CleanUninstall must check for actual recovery files (Get-ExactFiles $store), not empty pre-created Recovery directory'
}
if ($accRaw -notmatch 'SessionId -eq 0' -or $accRaw -notmatch 'supersedes_media_sha256' -or $accRaw -notmatch 'preserved_prior_receipts') {
    throw 'v7_guest_acceptance.ps1 missing Session-0 interactive guard, supersedes_media_sha256, or preserved_prior_receipts freeze'
}
if ($stgRaw -notmatch "recovery_dir_state -cne 'access_denied'" -or $stgRaw -notmatch 'DEFERRED_TO_ELEVATED_VERIFY') {
    throw 'Standard stage must require explicit access_denied (never conflating missing/unknown) and mark full ACL proof as DEFERRED_TO_ELEVATED_VERIFY'
}
# 8. Behavioral check of Read-JsonCommand stderr exception preservation
$fnMatch = [regex]::Match($accRaw, 'function Read-JsonCommand\([^)]*\)\s*\{[\s\S]*?\r?\n\}')
if (-not $fnMatch.Success) { throw 'Could not extract Read-JsonCommand function for behavioral test' }
$rjTmp = Join-Path ([IO.Path]::GetTempPath()) ('pcdx_rj_test_' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.ps1')
try {
    $rjCode = $fnMatch.Value + "`r`nRead-JsonCommand '$SysPs' @('-NoProfile','-Command','Write-Error ''Simulated UnauthorizedAccessException: Access is denied''; exit 1')`r`n"
    [IO.File]::WriteAllText($rjTmp, $rjCode, [Text.UTF8Encoding]::new($false))
    $prevEap2 = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    $rjOut = (& $SysPs -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $rjTmp 2>&1) | Out-String
    $rjExit = $LASTEXITCODE
    $ErrorActionPreference = $prevEap2
} finally {
    Remove-Item -LiteralPath $rjTmp -Force -ErrorAction SilentlyContinue
}
if ($rjExit -eq 0 -or $rjOut -notmatch 'Command failed \(1\)' -or $rjOut -notmatch 'Simulated UnauthorizedAccessException' -or $rjOut -notmatch 'Access is denied') {
    throw "Read-JsonCommand did not preserve underlying stderr exception: exit=$rjExit out=$rjOut"
}

& "$PSScriptRoot\v7_worker_hash_probe_test.ps1"
Write-Output 'PASS guest acceptance regressions'
