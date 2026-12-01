[CmdletBinding()]
param(
    [ValidateSet('PlanOnly','Safe','Host','VM','Summary','VerifyHostOnly')][string]$Mode = 'PlanOnly',
    [switch]$GamingEnded, [switch]$ConfirmDisposableVm,
    [ValidateSet('Win10','Win11')][string]$Guest,
    [ValidatePattern('^[a-fA-F0-9]{40}$')][string]$EvidenceRevision,
    [string]$HostReport, [string]$Win10Report, [string]$Win11Report,
    [string]$InstallerPath, [string]$InstallerSha256,
    [string]$IsccPath = 'C:\PCDX\antigravity_dev_artifacts\scratch\inno_tool\is6\ISCC.exe'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$runId = [guid]::NewGuid().ToString('N')
$out = Join-Path $root "target\release-qa\$runId"
$rows = [ordered]@{}
$ctx = @{}
$finished = $false
$pwsh = Join-Path $env:SystemRoot 'System32/WindowsPowerShell/v1.0/powershell.exe'
function NowUtc { [datetime]::UtcNow.ToString('o') }

# Stage-specific child identities are shared by live dispatch and offline validation.
$children=@{
    preflight=@('git'); static=@()
    offline_probes=@('capture_preference_probe.ps1','feedback_task_probe.ps1','read_only.ps1')
    simulations=@('v7_installer_acl_simulation.ps1','user_preferences_probe.ps1','vm_scripts_guard.ps1','vm_guest_setup_regression.ps1')
    rust_package=@('v7_build_recovery_package.ps1','package_v7_installer.ps1')
    installer=@('package_v7_installer.ps1'); captures=@('v7_capture_visual_evidence.ps1'); idle=@('measure_exe.ps1')
    guest_install=@('v7_vm_installer_acceptance.ps1')
}
function Check-Invocation($id,$index,$file,$argv,$runMode) {
    if ($runMode -notin $rows[$id].modes -or $index -ge $children[$id].Count) { throw 'Unexpected child dispatch' }
    $expected=$children[$id][$index]
    if ($expected -eq 'git') {
        if ($file -ne 'git' -or ($argv -join ' ') -ne '--work-tree=. status --porcelain') { throw 'Unexpected preflight command' }
    } elseif ($file -ne $pwsh -or $argv.Count -lt 6 -or
        ($argv[0..4] -join ' ') -ne '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File' -or
        [IO.Path]::GetFileName($argv[5]) -ne $expected) { throw "Unexpected child for $id" }
}
function Add-Step($id,$modes,$deps,$action) {
    $rows[$id] = [ordered]@{id=$id; modes=@($modes); depends=@($deps); status='NOT RUN'
        reason=''; artifact_sha256=$null; binary_hashes=$null; started=$null; ended=$null; commands=@(); evidence=@(); counts=$null; action=$action}
}
function Run-Child([string]$file,[string[]]$argv) {
    Check-Invocation $row.id $row.commands.Count $file $argv $Mode
    $log = Join-Path $out ("{0}-{1}.log" -f $row.id,$row.commands.Count)
    $call = [ordered]@{file=$file; arguments=$argv; started=NowUtc; ended=$null; exit_code=$null; log=$log; log_sha256=$null}
    $row.commands += $call
    $row.evidence += $log
    Save-Report
    # Windows PowerShell wraps native stderr in ErrorRecord. Check process exit separately.
    $previous = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $global:LASTEXITCODE=$null
        & $file @argv *> $log
        $call.exit_code = $LASTEXITCODE
    } finally { $ErrorActionPreference=$previous; $call.ended=NowUtc }
    if (Test-Path -LiteralPath $log -PathType Leaf) { $call.log_sha256=(Get-FileHash -LiteralPath $log).Hash }
    if ($call.exit_code -isnot [int] -or $call.exit_code -ne 0 -or !$call.log_sha256) { throw "Command failed ($($call.exit_code)); see $log" }
    return $log
}
function Script-Step([string]$relative,[string[]]$options=@()) {
    Run-Child $pwsh (@('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $root $relative)) + $options)
}
function Assert-Idle {
    . (Join-Path $PSScriptRoot 'game_safety.ps1')
    if (@(Find-ActiveGamesOrAntiCheat).Count) { throw 'Gaming or anti-cheat active' }
    if ($Mode -ne 'VM' -and (Test-IsElevated)) { throw 'Use a standard-user console' }
}
function Read-Json($path) {
    if (!(Test-Path -LiteralPath $path -PathType Leaf)) { throw 'Required JSON evidence is missing' }
    try { Get-Content -LiteralPath $path -Raw | ConvertFrom-Json -ErrorAction Stop }
    catch { throw 'Invalid JSON evidence' }
}
function Report-Text([string]$value) {
    if ($env:USERPROFILE) { $value=$value -ireplace [regex]::Escape($env:USERPROFILE),'%USERPROFILE%' }
    # Never include the value or trailing text of a credential-bearing diagnostic.
    $value -replace '(?is)(?:\b(?:password|passwd|token|secret|api[_-]?key|authorization|credential)\b["'']?\s*[:=]|\bbearer\s+).*','[REDACTED]'
}
function Save-Report {
    $records = @(foreach ($r in $rows.Values) {
        $view=[pscustomobject]$r | Select-Object * -ExcludeProperty action
        $view.reason=Report-Text $view.reason
        $view.evidence=@(foreach ($path in $view.evidence) { Report-Text $path })
        $view.commands=@(foreach ($cmd in $r.commands) {
            $copy=[pscustomobject]$cmd | Select-Object *
            $copy.arguments=@(foreach ($arg in $cmd.arguments) { Report-Text $arg })
            $copy.log=Report-Text $cmd.log
            $copy.file=Report-Text $cmd.file
            $copy
        })
        $view
    })
    $report = [ordered]@{schema=2; complete=$finished; mode=$Mode; run=$runId; revision=$revision; updated_utc=NowUtc
        guest=$Guest; release_ready=$false; stages=$records}
    $report | ConvertTo-Json -Depth 10 | Set-Content "$out\report.json.tmp" -Encoding UTF8
    $records | Select-Object id,status,reason,started,ended,@{n='Evidence';e={$_.evidence -join ' | '}},
        @{n='Counts';e={if ($_.counts){$_.counts | ConvertTo-Json -Compress}}},
        @{n='Commands';e={($_.commands | ConvertTo-Json -Compress -Depth 5)}} |
        ConvertTo-Html -Title 'PCDX V7 QA' -PreContent "<h1>PCDX V7 $Mode</h1><p>Public release pending. Run $runId</p>" |
        Set-Content "$out\report.html.tmp" -Encoding UTF8
    foreach ($name in 'report.json','report.html') {
        $dest=Join-Path $out $name
        if ([IO.File]::Exists($dest)) { [IO.File]::Replace("$dest.tmp",$dest,[System.Management.Automation.Language.NullString]::Value) }
        else { [IO.File]::Move("$dest.tmp",$dest) }
    }
}
Add-Step preflight @('Host','VM') @() {
    Assert-Idle
    if ($Mode -eq 'Host') {
        if ($ConfirmDisposableVm -or $Guest -or $InstallerPath -or $InstallerSha256 -or $env:PCDX_DISPOSABLE_VM_APPROVED) {
            throw 'Host run cannot use guest execution parameters or inherited VM approval'
        }
        $ctx.hostPaths=@("$env:LOCALAPPDATA/PCDetectiveX","$env:ProgramData/PCDetectiveX/Recovery","$env:ProgramData/PCDetectiveX_UpgradeBackup")
        foreach ($dir in $ctx.hostPaths) { if (Test-Path -LiteralPath $dir) { throw "Clean host baseline unavailable: $dir" } }
        $log=Run-Child 'git' @('--work-tree=.','status','--porcelain')
        if ((Get-Item $log).Length -and (Get-Content $log)) { throw 'Working tree must be clean' }
    }
}
Add-Step static @('Safe','Host') @() {
    $files=@('scripts/v7_release_qa.ps1','scripts/v7_build_recovery_package.ps1','scripts/package_v7_installer.ps1',
        'scripts/v7_vm_installer_acceptance.ps1','scripts/v7_capture_visual_evidence.ps1','scripts/measure_exe.ps1','scripts/game_safety.ps1','scripts/v7_vm_acceptance_harness.ps1','scripts/capture_window.ps1')
    foreach ($file in $files) {
        $errors=$null
        [void][Management.Automation.Language.Parser]::ParseFile((Join-Path $root $file),[ref]$null,[ref]$errors)
        if ($errors) { throw "$file $errors" }
    }
    $row.counts=@{scripts_parsed=$files.Count}
}
Add-Step offline_probes @('Safe','Host') @('static') {
    $row.counts=@{probe_suites=0}
    foreach ($name in 'capture_preference_probe','feedback_task_probe','read_only') {
        $null=Script-Step "optimizer/tests/$name.ps1"
        $row.counts.probe_suites++
    }
}
Add-Step simulations 'Host' @('preflight','offline_probes') {
    $log=Script-Step 'tests/v7_installer_acl_simulation.ps1'
    $summary=Select-String -LiteralPath $log -Pattern '^SUMMARY: (\d+) passed, 0 failed \(total (\d+)\)$'
    if (@($summary).Count -ne 1 -or $summary.Matches[0].Groups[1].Value -ne $summary.Matches[0].Groups[2].Value -or [int]$summary.Matches[0].Groups[1].Value -lt 30) { throw 'Incomplete installer simulations' }
    $row.counts=@{installer_simulations=[int]$summary.Matches[0].Groups[1].Value;probe_suites=0}
    foreach ($name in 'user_preferences_probe','vm_scripts_guard','vm_guest_setup_regression') {
        Assert-Idle
        $null=Script-Step "optimizer/tests/$name.ps1"
        $row.counts.probe_suites++
    }
}
Add-Step rust_package 'Host' @('simulations') {
    $log=Script-Step 'scripts/v7_build_recovery_package.ps1'
    $match=Select-String -LiteralPath $log -Pattern '^Verified package: (.+)$'
    if (@($match).Count -ne 1) { throw 'Missing fresh package receipt' }
    $ctx.pkg=$match.Matches[0].Groups[1].Value.Trim()
    $manifest=Read-Json "$($ctx.pkg)/PACKAGE_MANIFEST.json"
    if ($manifest.base_commit -ne $revision) { throw 'Package revision mismatch' }
    $row.counts=$manifest.test_counts
    $row.evidence+=@($ctx.pkg,$manifest.evidence)
    $ctx.exe=Join-Path $ctx.pkg 'bin/pc-detective-x.exe'
    $verified=Script-Step 'scripts/package_v7_installer.ps1' @('-PackageDir',$ctx.pkg,'-ValidateOnly')
    $row.binary_hashes=Read-BinaryHashes (Read-Json $verified).binary_hashes
    Assert-TestCounts $row.counts
}
Add-Step installer 'Host' @('rust_package') {
    if (!(Test-Path -LiteralPath $IsccPath -PathType Leaf)) { throw 'ISCC compiler unavailable' }
    $compiler=(Resolve-Path -LiteralPath $IsccPath).Path
    $lock=[IO.File]::Open($compiler,'Open','Read','Read')
    try {
        # Bind Host execution to the locally reviewed 6.7.3 compiler throughout compilation.
        if ((Get-FileHash -InputStream $lock).Hash -ne '0A8757031B33777E4C9CBFFEE40F11A5062B36D25CBE144C1DB73B6102B80AD7') { throw 'Unrecognized Inno compiler digest' }
        $null=Script-Step 'scripts/package_v7_installer.ps1' @('-PackageDir',$ctx.pkg,'-OutDir',"$out\stage",'-IsccPath',$compiler,'-InstallerOutputDir',"$out/installer")
    } finally { $lock.Dispose() }
    $setup=Join-Path $out 'installer/PCDetectiveX-7.0.0-rc1-Setup.exe'
    $hash=(Get-FileHash -LiteralPath $setup).Hash
    if ((Get-Content -LiteralPath "$setup.sha256" -Raw).Trim() -ne "$hash  $(Split-Path $setup -Leaf)") { throw 'Installer digest mismatch' }
    $staged=Read-Json "$out/stage/RELEASE_MANIFEST.json"
    foreach ($name in $rows.rust_package.binary_hashes.Keys) {
        if ($staged.files.$name.sha256 -ne $rows.rust_package.binary_hashes[$name]) { throw "Installer payload differs from tested build: $name" }
    }
    $row.artifact_sha256=$hash
    $row.reason="Verified SHA-256 $hash"
    $row.evidence+=@($setup,"$setup.sha256","$out\stage\RELEASE_MANIFEST.json")
}
Add-Step captures 'Host' @('rust_package') {
    $null=Script-Step 'scripts/v7_capture_visual_evidence.ps1' @('-ExePath',$ctx.exe,'-OutputDir',"$out\captures")
    $manifest=Read-Json "$out/captures/CAPTURE_MANIFEST.json"
    if ($manifest.exe_sha256 -ne $rows.rust_package.binary_hashes['pc-detective-x.exe'] -or $manifest.exe_sha256 -ne (Get-FileHash $ctx.exe).Hash -or @($manifest.captures).Count -lt 10) { throw 'Incomplete screenshot evidence' }
    Add-Type -AssemblyName System.Drawing
    $seen=@{}
    foreach ($c in $manifest.captures) {
        if ($seen.ContainsKey($c.file) -or (Get-FileHash -LiteralPath $c.file).Hash -ne $c.sha256) { throw 'Duplicate or changed capture' }
        $seen[$c.file]=$true
        $img=[Drawing.Image]::FromFile($c.file)
        try { if ($img.Width -ne $c.width -or $img.Height -ne $c.height) { throw "Wrong dimensions: $($c.file)" } }
        finally { $img.Dispose() }
    }
    $row.counts=@{images=$seen.Count}
    $row.evidence+="$out\captures\CAPTURE_MANIFEST.json"
}
Add-Step idle 'Host' @('captures') {
    if ((Get-FileHash -LiteralPath $ctx.exe).Hash -ne $rows.rust_package.binary_hashes['pc-detective-x.exe']) { throw 'Idle executable differs from tested build' }
    $label="qa-$runId"
    $null=Script-Step 'scripts/measure_exe.ps1' @('-Exe',$ctx.exe,'-Label',$label,'-WarmupSec','10','-DurationSec','15','-IntervalSec','5','-EvidenceDir',"$out/idle",'-RecoveryQa')
    $path=Join-Path $out "idle/$label.summary.json"
    $m=Read-Json $path
    $row.evidence+=@($path,(Join-Path $out "idle/$label.csv"))
    foreach ($dir in $ctx.hostPaths) { if (Test-Path -LiteralPath $dir) { throw "Unexpected host data directory: $dir" } }
    if ($m.Samples -lt 3 -or $m.CpuAvg -gt 0.25 -or $m.WS_Max -gt 195) { throw 'Idle sample budget exceeded or incomplete' }
}
Add-Step guest_install 'VM' @('preflight') {
    $os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    $row.reason="$($os.Caption), build $($os.BuildNumber)"
    $build=[int]$os.BuildNumber
    if ($os.ProductType -ne 1 -or ($Guest -eq 'Win10' -and $build -ne 19045) -or
        ($Guest -eq 'Win11' -and $build -lt 22631)) { throw "Guest OS mismatch: $($row.reason)" }
    if (Test-Path -LiteralPath "$env:ProgramFiles\PC Detective X") { throw 'Clean guest installation required' }
    $installer=(Resolve-Path -LiteralPath $InstallerPath).Path
    $stream=[IO.File]::Open($installer,'Open','Read','Read')
    try {
        if ((Get-FileHash -InputStream $stream).Hash -ne $InstallerSha256) { throw 'Installer digest differs from approved host evidence' }
        $row.artifact_sha256=$InstallerSha256
        $path="$out\guest-install.json"
        $row.evidence+=$path
        $null=Script-Step 'scripts/v7_vm_installer_acceptance.ps1' @('-Mode','RunSilentInstallAndVerify','-ConfirmDisposableVm','-InstallerPath',$installer,'-ReportPath',$path)
        $result=Read-Json $path
        $checks=@($result.results)
        if ($checks.Count -ne 4 -or @($checks | Where-Object status -ne 'PASS').Count) { throw 'Guest clean-install checks failed or incomplete' }
        foreach ($id in 'INST-01','INST-02-MANIFEST','INST-03','INST-04') {
            if (@($checks | Where-Object id -eq $id).Count -ne 1) { throw "Missing or duplicate guest check: $id" }
        }
        $acl=@($checks | Where-Object id -eq 'INST-01')
        if ($acl.Count -ne 1) { throw 'Missing ACL and digest evidence' }
        $row.binary_hashes=Read-BinaryHashes $acl[0].detail.binary_hashes
        $row.counts=@{clean_install_checks=$checks.Count}
    } finally { $stream.Dispose() }
}
function Read-BinaryHashes($map) {
    $hashes=[ordered]@{}
    foreach ($name in 'pc-detective-x.exe','pcdx-optimizer.exe','pcdx-optimizer-worker.exe','pcdx-emergency-recovery.exe') {
        $value=$map.$name
        if ($value -isnot [string]) { $value=$value.sha256 }
        if ($value -isnot [string] -or $value -notmatch '^[a-fA-F0-9]{64}$') { throw "Missing binary digest: $name" }
        $hashes[$name]=$value
    }
    return $hashes
}
function Assert-TestCounts($counts) {
    foreach ($name in 'root','optimizer','recovery') {
        $item=$counts.$name
        if ($item.passed -isnot [int] -or $item.passed -lt 1 -or $item.ignored -isnot [int] -or $item.ignored -lt 0) {
            throw "Invalid Rust test counts: $name"
        }
    }
}
function Receipt-Time($value) {
    [datetime]::ParseExact($value,'yyyy-MM-ddTHH:mm:ss.fffffffZ',[cultureinfo]::InvariantCulture)
}
function Assert-Receipt($stage,$run,$reportPath,[int]$commands) {
    $start=Receipt-Time $stage.started
    $end=Receipt-Time $stage.ended
    if ($start -gt $end -or $end -gt (Receipt-Time $run.updated_utc) -or $stage.commands.Count -ne $commands) {
        throw "Incomplete command or timestamp evidence: $($stage.id)"
    }
    $index=0
    $previous=$start
    foreach ($cmd in $stage.commands) {
        Check-Invocation $stage.id $index $cmd.file $cmd.arguments $run.mode
        $begin=Receipt-Time $cmd.started
        $previousEnd=Receipt-Time $cmd.ended
        $leaf="$($stage.id)-$index.log"
        if ($cmd.exit_code -isnot [int] -or $cmd.exit_code -ne 0 -or !$cmd.file -or !$cmd.arguments.Count -or
            $begin -lt $previous -or $previousEnd -lt $begin -or $previousEnd -gt $end -or
            [IO.Path]::GetFileName($cmd.log) -cne $leaf -or $cmd.log_sha256 -notmatch '^[0-9a-fA-F]{64}$') {
            throw "Invalid command receipt: $leaf"
        }
        $local=Join-Path (Split-Path -Parent (Resolve-Path -LiteralPath $reportPath).Path) $leaf
        if (!(Test-Path -LiteralPath $local -PathType Leaf) -or (Get-FileHash -LiteralPath $local).Hash -ne $cmd.log_sha256) {
            throw "Missing or changed evidence: $leaf"
        }
        $previous=$previousEnd
        $index++
    }
}
function Confirm-HostEvidence {
    $hostRun=Read-Json $HostReport
    if ($hostRun.complete -isnot [bool] -or !$hostRun.complete -or $hostRun.schema -ne 2 -or $hostRun.mode -ne 'Host' -or $hostRun.revision -ne $revision) { throw 'Host report identity mismatch' }
    foreach ($id in 'preflight','static','offline_probes','simulations','rust_package','installer','captures','idle') {
        $stage=@($hostRun.stages | Where-Object id -eq $id)
        if ($stage.Count -ne 1 -or $stage[0].status -ne 'PASS') { throw "Missing passing host stage: $id" }
        foreach ($dependency in $rows[$id].depends) {
            $prior=@($hostRun.stages | Where-Object id -eq $dependency)
            if ($prior.Count -ne 1 -or (Receipt-Time $prior[0].ended) -gt (Receipt-Time $stage[0].started)) { throw "Invalid dependency order: $id" }
        }
        Assert-Receipt $stage[0] $hostRun $HostReport $children[$id].Count
        if (($id -eq 'static' -and $stage[0].counts.scripts_parsed -ne 9) -or
            ($id -eq 'offline_probes' -and $stage[0].counts.probe_suites -ne 3) -or
            ($id -eq 'simulations' -and ($stage[0].counts.installer_simulations -lt 30 -or $stage[0].counts.probe_suites -ne 3)) -or
            ($id -eq 'captures' -and $stage[0].counts.images -lt 10)) { throw "Missing observed counts: $id" }
        if ($id -eq 'rust_package') { Assert-TestCounts $stage[0].counts; $row.counts=$stage[0].counts; $ctx.hashes=Read-BinaryHashes $stage[0].binary_hashes }
        if ($id -eq 'installer') { $ctx.sha=$stage[0].artifact_sha256 }
    }
    if ($ctx.sha -notmatch '^[0-9a-fA-F]{64}$') { throw 'Missing installer digest' }
    $hostDir=Split-Path -Parent (Resolve-Path -LiteralPath $HostReport).Path
    $setup=Join-Path $hostDir 'installer/PCDetectiveX-7.0.0-rc1-Setup.exe'
    if ((Get-FileHash -LiteralPath $setup -ErrorAction Stop).Hash -ne $ctx.sha) { throw 'Host installer changed after packaging' }
    foreach ($name in $ctx.hashes.Keys) {
        if ((Get-FileHash -LiteralPath (Join-Path $hostDir "stage/$name") -ErrorAction Stop).Hash -ne $ctx.hashes[$name]) {
            throw "Staged executable changed after packaging: $name"
        }
    }
    $row.binary_hashes=$ctx.hashes
    $row.artifact_sha256=$ctx.sha
    $row.evidence+=(Resolve-Path -LiteralPath $HostReport).Path
}
Add-Step host_evidence 'Summary' @() { Confirm-HostEvidence }
if ($Mode -eq 'VerifyHostOnly') {
    if (!$HostReport -or !$EvidenceRevision) { throw 'Supply the independently recorded Host report and revision' }
    $revision=$EvidenceRevision
    $row=$rows.host_evidence
    Confirm-HostEvidence
    [ordered]@{revision=$revision;binary_hashes=$ctx.hashes;installer_sha256=$ctx.sha;counts=$row.counts} | ConvertTo-Json -Depth 5
    return
}
foreach ($target in 'Win10','Win11') {
    Add-Step "evidence_$target" 'Summary' @('host_evidence') {
        $expected=$row.id.Substring(9)
        $path=if ($expected -eq 'Win10') { $Win10Report } else { $Win11Report }
        $vmRun=Read-Json $path
        $install=@($vmRun.stages | Where-Object id -eq 'guest_install')
        if ($vmRun.complete -isnot [bool] -or !$vmRun.complete -or $vmRun.schema -ne 2 -or $vmRun.mode -ne 'VM' -or $vmRun.guest -ne $expected -or
            $vmRun.revision -ne $revision -or $install.Count -ne 1 -or $install[0].status -ne 'PASS' -or
            $install[0].artifact_sha256 -ne $ctx.sha) { throw "Guest report or installer mismatch: $expected" }
        $pre=@($vmRun.stages | Where-Object id -eq 'preflight')
        if ($install[0].counts.clean_install_checks -ne 4) { throw 'Incomplete guest check count' }
        if ($pre.Count -ne 1 -or $pre[0].status -ne 'PASS') { throw 'Guest preflight evidence missing' }
        Assert-Receipt $pre[0] $vmRun $path 0
        Assert-Receipt $install[0] $vmRun $path 1
        if ((Receipt-Time $pre[0].ended) -gt (Receipt-Time $install[0].started)) { throw 'Guest stage order mismatch' }
        $hashes=Read-BinaryHashes $install[0].binary_hashes
        foreach ($name in $ctx.hashes.Keys) { if ($hashes[$name] -ne $ctx.hashes[$name]) { throw "Installed binary mismatch: $name" } }
        $row.artifact_sha256=$ctx.sha
        $row.evidence+=(Resolve-Path -LiteralPath $path).Path
    }
}
foreach ($manual in 'visual_review','win10_full_matrix','win11_full_matrix','authorized_host_canary','release_signing') {
    Add-Step $manual @() @() {}
    $rows[$manual].reason='Separate evidence required; see consolidated validation queue'
}

Push-Location $root
try {
    $revision=(& git --work-tree=. rev-parse HEAD)
    if ($LASTEXITCODE) { throw 'Cannot read revision' }
    $null=New-Item -ItemType Directory -Path $out
    Save-Report
    foreach ($row in $rows.Values) {
        if ($Mode -eq 'PlanOnly' -or !$row.modes.Count) { continue }
        if ($Mode -notin $row.modes) { $row.status='SKIPPED'; continue }
        try {
            if ($Mode -in 'Host','VM' -and !$GamingEnded) { throw 'Explicit -GamingEnded required' }
            if ($Mode -eq 'VM' -and (!$ConfirmDisposableVm -or !$Guest -or !$InstallerPath -or
                $InstallerSha256 -notmatch '^[a-fA-F0-9]{64}$' -or $env:PCDX_DISPOSABLE_VM_APPROVED -ne 'YES_DISPOSABLE_VM_ONLY')) { throw 'Missing disposable VM approval, target or approved installer digest' }
            foreach ($dep in $row.depends) { if ($rows[$dep].status -ne 'PASS') { throw "Dependency $dep is $($rows[$dep].status)" } }
            if ($Mode -in 'Host','VM' -and $row.id -ne 'preflight') { Assert-Idle }
        } catch { $row.status='BLOCKED'; $row.reason=$_.Exception.Message; Save-Report; continue }
        $row.status='BLOCKED'; $row.reason='Started; completion unconfirmed'
        $row.started=NowUtc
        Save-Report
        try {
            & $row.action
            if ($children.ContainsKey($row.id)) {
                $required=if ($Mode -eq 'VM' -and $row.id -eq 'preflight') { 0 } else { $children[$row.id].Count }
                if ($row.commands.Count -ne $required) { throw 'Required child command did not run' }
            }
            $row.status='PASS'
            if ($row.reason -eq 'Started; completion unconfirmed') { $row.reason='' }
        }
        catch { $row.status='FAIL'; $row.reason=$_.Exception.Message }
        finally { $row.ended=NowUtc; Save-Report }
    }
    $finished=$true
    Save-Report
    Write-Output "$out\report.json"
    if (@($rows.Values | Where-Object { $_.status -in 'FAIL','BLOCKED' }).Count) { exit 1 }
} finally { Pop-Location }
