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
$null=New-Item -ItemType Directory -Path "$fixture/installer","$fixture/stage"
$setup="$fixture/installer/PCDetectiveX-7.0.0-rc1-Setup.exe"
Set-Content $setup 'fixture data only'
$sha=(Get-FileHash -LiteralPath $setup).Hash
$hashes=@{}
foreach ($name in 'pc-detective-x.exe','pcdx-optimizer.exe','pcdx-optimizer-worker.exe','pcdx-emergency-recovery.exe') {
    Set-Content "$fixture/stage/$name" $name
    $hashes[$name]=(Get-FileHash "$fixture/stage/$name").Hash
}
$time='2026-11-27T03:00:00.0000000Z'
$counts=@{probe_suites=3;installer_simulations=30;scripts_parsed=9;images=10;clean_install_checks=4}
foreach ($crate in 'recovery','root','optimizer') { $counts[$crate]=@{passed=12;ignored=0} }
$expectedScripts=@{
    offline_probes=@('capture_preference_probe','feedback_task_probe','read_only')
    simulations=@('v7_installer_acl_simulation','user_preferences_probe','vm_scripts_guard','vm_guest_setup_regression')
    rust_package=@('v7_build_recovery_package','package_v7_installer')
    installer=@('package_v7_installer');captures=@('v7_capture_visual_evidence');idle=@('measure_exe')
    guest_install=@('v7_vm_installer_acceptance')
}
function Receipt($id,$n) {
    $calls=@(for ($i=0;$i -lt $n;$i++) {
        $log=Join-Path $fixture "$id-$i.log"
        Set-Content $log 'synthetic evidence'
        $file=$ps
        $argsList=if ($id -eq 'preflight') {
            $file='git'
            @('--work-tree=.','status','--porcelain')
        } else { @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',("$fixture/" + $expectedScripts[$id][$i] + '.ps1')) }
        @{file=$file;arguments=$argsList;exit_code=0;started=$time;ended=$time;log=$log;log_sha256=(Get-FileHash $log).Hash}
    })
    @{id=$id;status='PASS';started=$time;ended=$time;commands=$calls;counts=$counts;artifact_sha256=$sha;binary_hashes=$hashes}
}
$cmdCounts=[ordered]@{preflight=1;static=0;offline_probes=3;simulations=4;rust_package=2;installer=1;captures=1;idle=1}
$hostReceipt=@{schema=2;complete=$true;revision=$revision;updated_utc=$time;mode='Host';stages=@(foreach ($id in $cmdCounts.Keys) { Receipt $id $cmdCounts[$id] })}
$hostPath="$fixture/host.json"
$original=$hostReceipt | ConvertTo-Json -Depth 9
Set-Content $hostPath $original
foreach ($guest in 'Win10','Win11') {
    @{schema=2;complete=$true;revision=$revision;updated_utc=$time;mode='VM';guest=$guest;stages=@((Receipt 'preflight' 0),(Receipt 'guest_install' 1))} |
        ConvertTo-Json -Depth 9 | Set-Content "$fixture/$guest.json"
}
$options=@('-Mode','Summary','-HostReport',$hostPath,'-Win10Report',"$fixture/Win10.json",'-Win11Report',"$fixture/Win11.json")
$j=Invoke-Case 0 $options
Assert-Status $j evidence_Win11 PASS
Assert-Status $j visual_review 'NOT RUN'
if ($j.host_evidence.counts.root.passed -ne 12 -or $j.host_evidence.artifact_sha256 -ne $sha) { throw 'Counts or digest lost' }
$guestPath="$fixture/Win10.json"
$originalGuest=Get-Content $guestPath -Raw
Set-Content $guestPath ($originalGuest.Replace($sha,('B'*64)))
$j=Invoke-Case 1 $options
Assert-Status $j evidence_Win10 FAIL
Assert-Status $j evidence_Win11 PASS
Set-Content $guestPath ($originalGuest.Replace($hashes['pc-detective-x.exe'],('D'*64)))
$j=Invoke-Case 1 $options
Assert-Status $j evidence_Win10 FAIL
Set-Content $guestPath $originalGuest
Set-Content $setup 'changed installer fixture'
$j=Invoke-Case 1 $options
Assert-Status $j host_evidence FAIL
Set-Content $setup 'fixture data only'
$n=11
# Each VM interlock must independently refuse before even the fixture's safety preflight.
$marker=$env:PCDX_DISPOSABLE_VM_APPROVED
try {
    $base=@('-Mode','VM','-Guest','Win11','-InstallerPath',$setup,'-InstallerSha256',$sha)
    $env:PCDX_DISPOSABLE_VM_APPROVED=$null
    $v=Invoke-Case 1 ($base+@('-ConfirmDisposableVm','-GamingEnded'))
    Assert-Status $v preflight BLOCKED
    $n++
    $env:PCDX_DISPOSABLE_VM_APPROVED='YES_DISPOSABLE_VM_ONLY'
    foreach ($singleSwitch in '-GamingEnded','-ConfirmDisposableVm') {
        $v=Invoke-Case 1 ($base+@($singleSwitch))
        Assert-Status $v preflight BLOCKED
        Assert-Status $v guest_install BLOCKED
        $n++
    }
} finally { $env:PCDX_DISPOSABLE_VM_APPROVED=$marker }
function Reject-Host([scriptblock]$mutate) {
    $data=$original | ConvertFrom-Json
    & $mutate $data
    $data | ConvertTo-Json -Depth 9 | Set-Content $hostPath
    $j=Invoke-Case 1 $options
    Assert-Status $j host_evidence FAIL
    Assert-Status $j evidence_Win10 BLOCKED
    if ($j.evidence_Win10.commands.Count) { throw 'Dependent command ran' }
    $script:n++
}
Reject-Host { param($d) $d.revision='f'*40 }
Reject-Host { param($d) $d.complete=$false }
Reject-Host { param($d) $d.stages[5].commands[0].arguments[5]='v7_vm_installer_acceptance.ps1' }
Reject-Host { param($d) $d.stages[0].commands=@() }
foreach ($invalid in @($null,'0',3)) { Reject-Host { param($d) $d.stages[0].commands[0].exit_code=$invalid } }
Reject-Host { param($d) $d.stages[4].counts.root.passed=0 }
Reject-Host { param($d) $d.stages[2].started='2026-11-27T02:59:59.0000000Z' }
Reject-Host { param($d) $d.stages=@($d.stages | Where-Object id -ne 'static') }
Set-Content $hostPath $original
Set-Content "$fixture/installer-0.log" 'changed evidence'
$j=Invoke-Case 1 $options
Assert-Status $j host_evidence FAIL
$n++
Move-Item -LiteralPath "$fixture/installer-0.log" -Destination "$fixture/saved.log"
$j=Invoke-Case 1 $options
Assert-Status $j host_evidence FAIL
$n++
Set-Content $hostPath '{"token":"fixture-secret"'
$j=Invoke-Case 1 $options
Assert-Status $j host_evidence FAIL
if ($j.host_evidence.reason -match 'fixture-secret') { throw 'JSON content leaked' }
$n++
# Inspect the public HTML/JSON boundary with an actual failing stage.
Set-Content "$fixture/scripts/game_safety.ps1" "function Find-ActiveGamesOrAntiCheat { throw '<script>alert(1)</script> token=fixture-secret' }"
$prior=@(Get-ChildItem "$fixture/target/release-qa" -Directory).Name
$j=Invoke-Case 1 @('-Mode','Host','-GamingEnded')
$dir=@(Get-ChildItem "$fixture/target/release-qa" -Directory | Where-Object Name -notin $prior)[0]
$html=Get-Content "$($dir.FullName)/report.html" -Raw
if ($html -match '<script>|fixture-secret' -or $html -notmatch '&lt;script&gt;' -or $j.preflight.reason -notmatch '\[REDACTED\]') { throw 'HTML escaping or redaction failed' }
$n++
# A skipped runner call must not mark its stage PASS, even if the stage body returns normally.
$baseline=[IO.File]::ReadAllText($runner)
Set-Content "$fixture/scripts/measure_exe.ps1" '# fixture'
[IO.File]::WriteAllText($runner,$baseline.Replace('$null=Script-Step "optimizer/tests/$name.ps1"','$null=$null'))
$j=Invoke-Case 1 @('-Mode','Safe')
Assert-Status $j offline_probes FAIL
if ($j.offline_probes.commands.Count -or $j.offline_probes.reason -ne 'Required child command did not run') { throw 'Silent no-op incorrectly credited' }
[IO.File]::WriteAllText($runner,$baseline)
$n++
# Unconditionally exit the isolated runner immediately before dispatch of its first child.
Set-Content "$fixture/scripts/measure_exe.ps1" '# fixture'
$source=[IO.File]::ReadAllText($runner).Replace('        & $file @argv *> $log','        [Environment]::Exit(45)')
[IO.File]::WriteAllText($runner,$source)
$prior=@(Get-ChildItem "$fixture/target/release-qa" -Directory).Name
& $ps -NoProfile -ExecutionPolicy Bypass -File $runner -Mode Safe
if ($LASTEXITCODE -ne 45) { throw 'Interruption fixture failed' }
$dir=@(Get-ChildItem "$fixture/target/release-qa" -Directory | Where-Object Name -notin $prior)[0]
$partial=Get-Content "$($dir.FullName)/report.json" -Raw | ConvertFrom-Json
$active=$partial.stages | Where-Object id -eq offline_probes
if ($partial.complete -or $partial.revision -ne $revision -or $active.status -ne 'BLOCKED' -or $active.ended -or
    $null -ne $active.commands[0].exit_code -or ($partial.stages | Where-Object id -eq installer).status -ne 'NOT RUN') { throw 'Interrupted report inaccurate' }
$n++
Write-Output "PASS $n orchestrator integration cases. Evidence: $fixture\target\release-qa"
