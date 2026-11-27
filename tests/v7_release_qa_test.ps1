# Exercises public entry points. The synthetic repository contains no build, install or GUI implementation.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$root=Split-Path $PSScriptRoot -Parent
$fixture=Join-Path $root ('target\release-qa-fixture-'+[guid]::NewGuid().ToString('N'))
$runner=Join-Path $fixture 'scripts/v7_release_qa.ps1'
$ps=Join-Path $env:SystemRoot 'System32/WindowsPowerShell/v1.0/powershell.exe'
$null=New-Item -ItemType Directory -Path "$fixture/scripts","$fixture/optimizer/tests"
Copy-Item "$root/scripts/v7_release_qa.ps1" $runner
foreach ($name in 'v7_build_recovery_package','package_v7_installer','v7_vm_installer_acceptance','v7_capture_visual_evidence','measure_exe','v7_vm_acceptance_harness','capture_window') {
    Set-Content "$fixture/scripts/$name.ps1" "throw 'Unexpected invocation'"
}
Set-Content "$fixture/scripts/game_safety.ps1" "function Find-ActiveGamesOrAntiCheat { 'simulated active game' }; function Test-IsElevated { throw 'unexpected check' }"
foreach ($name in 'capture_preference_probe','feedback_task_probe','read_only') { Set-Content "$fixture/optimizer/tests/$name.ps1" "Write-Output 'fixture'" }
function Invoke-Case([int]$expected,[string[]]$options) {
    $output=@(& $ps -NoProfile -ExecutionPolicy Bypass -File $runner @options)
    if ($LASTEXITCODE -ne $expected) { throw "Unexpected exit $LASTEXITCODE for $options" }
    $path=$output[-1]
    if (!(Test-Path -LiteralPath ([IO.Path]::ChangeExtension($path,'.html')))) { throw 'HTML missing' }
    $data=Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
    if ($data.release_ready -ne $false) { throw 'False release readiness' }
    $index=@{}
    foreach ($stage in $data.stages) { $index[$stage.id]=$stage }
    return $index
}
function Assert-Status($index,$id,$value) { if ($index[$id].status -cne $value) { throw "$id expected $value" } }
$p=Invoke-Case 0 @()
foreach ($r in $p.Values) { if ($r.status -ne 'NOT RUN' -or $r.commands.Count) { throw 'Plan dispatched a child' } }
$s=Invoke-Case 0 @('-Mode','Safe')
Assert-Status $s offline_probes PASS
Assert-Status $s captures SKIPPED
if ($s.offline_probes.counts.probe_suites -ne 3) { throw 'Incorrect observed count' }
$h=Invoke-Case 1 @('-Mode','Host')
Assert-Status $h preflight BLOCKED
$v=Invoke-Case 1 @('-Mode','VM','-GamingEnded')
Assert-Status $v guest_install BLOCKED
$g=Invoke-Case 1 @('-Mode','Host','-GamingEnded')
Assert-Status $g preflight FAIL
Assert-Status $g simulations BLOCKED
Assert-Status $g installer BLOCKED
Set-Content "$fixture/optimizer/tests/feedback_task_probe.ps1" 'exit 37'
$f=Invoke-Case 1 @('-Mode','Safe')
Assert-Status $f offline_probes FAIL
if ($f.offline_probes.commands.Count -ne 2 -or $f.offline_probes.commands[-1].exit_code -ne 37 -or
    $f.offline_probes.counts.probe_suites -ne 1 -or !(Test-Path -LiteralPath $f.offline_probes.commands[-1].log)) { throw 'Failure evidence lost' }
Set-Content "$fixture/scripts/measure_exe.ps1" 'if ('
$b=Invoke-Case 1 @('-Mode','Safe')
Assert-Status $b static FAIL
Assert-Status $b offline_probes BLOCKED
if ($b.offline_probes.commands.Count) { throw 'Blocked dependency executed' }
# Join receipts from three synthetic runs without executing their stages.
$revision=(& git -C $root rev-parse HEAD)
$sha='A'*64
$hashes=@{}
foreach ($name in 'pc-detective-x.exe','pcdx-optimizer.exe','pcdx-optimizer-worker.exe','pcdx-emergency-recovery.exe') { $hashes[$name]='C'*64 }
$stages=@(foreach ($id in 'preflight','static','offline_probes','simulations','rust_package','installer','captures','idle') {
    @{id=$id;status='PASS';artifact_sha256=$sha;binary_hashes=$hashes}
})
@{schema=1;revision=$revision;mode='Host';stages=$stages} | ConvertTo-Json -Depth 5 | Set-Content "$fixture/host.json"
foreach ($guest in 'Win10','Win11') {
    @{schema=1;revision=$revision;mode='VM';guest=$guest;stages=@(@{id='guest_install';status='PASS';artifact_sha256=$sha;binary_hashes=$hashes})} |
        ConvertTo-Json -Depth 5 | Set-Content "$fixture/$guest.json"
}
$options=@('-Mode','Summary','-HostReport',"$fixture/host.json",'-Win10Report',"$fixture/Win10.json",'-Win11Report',"$fixture/Win11.json")
$j=Invoke-Case 0 $options
Assert-Status $j evidence_Win11 PASS
Assert-Status $j visual_review 'NOT RUN'
(Get-Content "$fixture/Win10.json" -Raw).Replace($sha,('B'*64)) | Set-Content "$fixture/Win10.json"
$j=Invoke-Case 1 $options
Assert-Status $j evidence_Win10 FAIL
Assert-Status $j evidence_Win11 PASS
Write-Output "PASS 9 orchestrator integration cases. Evidence: $fixture\target\release-qa"
