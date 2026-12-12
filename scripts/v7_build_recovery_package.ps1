# Builds the protected companions first so each caller embeds the SHA-256 of its callee.
# Run from a standard user console. Never launches an elevated worker or modifies Windows.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'game_safety.ps1')
function Assert-Idle {
    $hits = @(Find-ActiveGamesOrAntiCheat)
    if ($hits.Count) { throw "Gaming gate: $($hits -join ', ')" }
}
function Invoke-CargoStep([string[]]$Arguments, [string]$Name) {
    Assert-Idle
    $log = Join-Path $evidence "$Name.log"
    $started = [DateTime]::UtcNow.ToString('o')
    $previous = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $global:LASTEXITCODE = $null
        & cargo +1.94.1 @Arguments *> $log
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $previous }
    [ordered]@{file='cargo';arguments=(@('+1.94.1') + $Arguments);started=$started;ended=[DateTime]::UtcNow.ToString('o');exit_code=$code;log=$log} |
        ConvertTo-Json -Depth 4 | Set-Content -LiteralPath "$log.json" -Encoding UTF8
    if ($code -isnot [int] -or $code -ne 0) { throw "$Name failed ($code). See $log and compiler diagnostics." }
    Write-Host "PASS $Name"
    return $log
}
Assert-Idle
if (Test-IsElevated) { throw 'Run this build as a standard user.' }
$stamp = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')
$evidence = Join-Path $root "target\recovery-validation-$stamp"
$null = New-Item -ItemType Directory -Path $evidence
$workers = $env:PCDX_WORKER_SHA256
$emergency = $env:PCDX_EMERGENCY_SHA256
$incremental = $env:CARGO_INCREMENTAL
Push-Location $root
try {
    $env:CARGO_INCREMENTAL = '0'
    $counts = [ordered]@{}
    $binaries = [ordered]@{}
    foreach ($crate in 'recovery','optimizer','root') {
        $manifest = if ($crate -eq 'root') { 'Cargo.toml' } else { "$crate/Cargo.toml" }
        $locked = @('--manifest-path',$manifest,'--locked','--offline')
        $null = Invoke-CargoStep @('fmt','--manifest-path',$manifest,'--','--check') "fmt-$crate"
        $null = Invoke-CargoStep (@('clippy','--all-targets') + $locked + @('--','-D','warnings')) "clippy-$crate"
        $log = Invoke-CargoStep (@('test','--release') + $locked) "test-$crate"
        $passed = 0
        $ignored = 0
        foreach ($summary in (Select-String -Path $log -Pattern 'test result: ok\. (\d+) passed; 0 failed; (\d+) ignored;')) {
            $passed += [int]$summary.Matches[0].Groups[1].Value
            $ignored += [int]$summary.Matches[0].Groups[2].Value
        }
        if (!$passed) {throw "No verified test count in $log"}
        $counts[$crate] = @{passed=$passed;ignored=$ignored}
        $targets = if ($crate -eq 'root') { @('--bin','pc-detective-x','--bin','pcdx-thermal-broker') } else { @('--bins') }
        $null = Invoke-CargoStep (@('build','--release') + $locked + $targets) "build-$crate"
        if ($crate -eq 'recovery') {
            $binaries['pcdx-emergency-recovery.exe'] = 'recovery/target/release/pcdx-emergency-recovery.exe'
            $env:PCDX_EMERGENCY_SHA256 = (Get-FileHash $binaries['pcdx-emergency-recovery.exe']).Hash
        } elseif ($crate -eq 'optimizer') {
            $binaries['pcdx-optimizer.exe'] = 'optimizer/target/release/pcdx-optimizer.exe'
            $binaries['pcdx-optimizer-worker.exe'] = 'optimizer/target/release/pcdx-optimizer-worker.exe'
            $env:PCDX_WORKER_SHA256 = (Get-FileHash $binaries['pcdx-optimizer-worker.exe']).Hash
        } else {
            $binaries['pc-detective-x.exe'] = 'target/release/pc-detective-x.exe'
            $binaries['pcdx-thermal-broker.exe'] = 'target/release/pcdx-thermal-broker.exe'
        }
    }
    $base = Join-Path $root 'dist/V7_VM_ACCEPTANCE_PACKAGE'
    $pkg = Join-Path $root "dist/V7_RECOVERY_$stamp"
    $null = New-Item -ItemType Directory -Path "$pkg/bin","$pkg/scripts"
    $hashes = @()
    foreach ($name in $binaries.Keys) {
        Copy-Item -LiteralPath $binaries[$name] -Destination "$pkg/bin/$name"
        $hashes += "$( (Get-FileHash $binaries[$name]).Hash )  bin/$name"
    }
    $scriptSources = [ordered]@{
        'game_safety.ps1'              = 'scripts/game_safety.ps1'
        'v7_vm_acceptance_harness.ps1' = 'scripts/v7_vm_acceptance_harness.ps1'
        'vm_scripts_guard.ps1'         = 'optimizer/tests/vm_scripts_guard.ps1'
    }
    foreach ($name in $scriptSources.Keys) {
        $src = $scriptSources[$name]
        Copy-Item -LiteralPath $src -Destination "$pkg/scripts/$name"
        $hashes += "$( (Get-FileHash -LiteralPath $src).Hash )  scripts/$name"
    }
    $runbook = Join-Path $base 'VM_ACCEPTANCE_RUNBOOK_W10_W11.md'
    if (Test-Path -LiteralPath $runbook) {
        Copy-Item -LiteralPath $runbook -Destination $pkg
    } elseif (Test-Path -LiteralPath (Join-Path $root 'docs/V7_POST_GAMING_VALIDATION_QUEUE.md')) {
        Copy-Item -LiteralPath (Join-Path $root 'docs/V7_POST_GAMING_VALIDATION_QUEUE.md') -Destination $pkg
    }
    foreach ($line in $hashes) {
        $expected,$rel = $line -split '\s+',2
        if ((Get-FileHash -LiteralPath (Join-Path $pkg $rel)).Hash -ne $expected) { throw "Copy mismatch: $rel" }
    }
    $commit = & git --work-tree=. rev-parse HEAD
    if ($LASTEXITCODE) { throw 'Cannot determine Git revision' }
    [IO.File]::WriteAllLines("$pkg/SHA256SUMS.txt",[string[]]$hashes)
    $data = [ordered]@{package_version='V7-Recovery';base_commit=$commit;created_utc=$stamp;test_counts=$counts;rust='1.94.1';real_write_acceptance='UNEXECUTED';evidence=$evidence}
    [IO.File]::WriteAllText("$pkg/PACKAGE_MANIFEST.json",($data | ConvertTo-Json -Depth 5))
    Write-Host "Verified package: $pkg"
} finally {
    Pop-Location
    $env:PCDX_WORKER_SHA256=$workers
    $env:PCDX_EMERGENCY_SHA256=$emergency
    $env:CARGO_INCREMENTAL=$incremental
}
