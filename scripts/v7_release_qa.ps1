[CmdletBinding()]
param(
    [ValidateSet('PlanOnly','Safe','Host','VM','Summary')][string]$Mode = 'PlanOnly',
    [switch]$GamingEnded, [switch]$ConfirmDisposableVm,
    [ValidateSet('Win10','Win11')][string]$Guest,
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
$pwsh = Join-Path $env:SystemRoot 'System32/WindowsPowerShell/v1.0/powershell.exe'
function NowUtc { [datetime]::UtcNow.ToString('o') }

function Add-Step($id,$modes,$deps,$action) {
    $rows[$id] = [ordered]@{id=$id; modes=@($modes); depends=@($deps); status='NOT RUN'
        reason=''; artifact_sha256=$null; binary_hashes=$null; started=$null; ended=$null; commands=@(); evidence=@(); counts=$null; action=$action}
}
function Run-Child([string]$file,[string[]]$argv) {
    $log = Join-Path $out ("{0}-{1}.log" -f $row.id,$row.commands.Count)
    $call = [ordered]@{file=$file; arguments=$argv; started=NowUtc; ended=$null; exit_code=$null; log=$log}
    $row.commands += $call
    $row.evidence += $log
    # Windows PowerShell wraps native stderr in ErrorRecord. Check process exit separately.
    $previous = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        & $file @argv *> $log
        $ok = $?
        $call.exit_code = $LASTEXITCODE
    } finally { $ErrorActionPreference=$previous; $call.ended=NowUtc }
    if (!$ok -or $call.exit_code -ne 0) { throw "Command failed ($($call.exit_code)); see $log" }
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
function Read-Json($path) { Get-Content -LiteralPath $path -Raw | ConvertFrom-Json }
function Save-Report {
    $records = @(foreach ($r in $rows.Values) { [pscustomobject]$r | Select-Object * -ExcludeProperty action })
    $report = [ordered]@{schema=1; mode=$Mode; run=$runId; revision=$revision; updated_utc=NowUtc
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
    if (!$summary -or [int]$summary.Matches[0].Groups[1].Value -lt 30) { throw 'Incomplete installer simulations' }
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
    $row.binary_hashes=(Read-Json $verified).binary_hashes
}
Add-Step installer 'Host' @('rust_package') {
    if (!(Test-Path -LiteralPath $IsccPath -PathType Leaf)) { throw 'ISCC compiler unavailable' }
    $null=Script-Step 'scripts/package_v7_installer.ps1' @('-PackageDir',$ctx.pkg,'-OutDir',"$out\stage",'-IsccPath',$IsccPath,'-InstallerOutputDir',"$out/installer")
    $setup=Join-Path $out 'installer/PCDetectiveX-7.0.0-rc1-Setup.exe'
    $hash=(Get-FileHash -LiteralPath $setup).Hash
    if ((Get-Content -LiteralPath "$setup.sha256" -Raw).Trim() -ne "$hash  $(Split-Path $setup -Leaf)") { throw 'Installer digest mismatch' }
    $row.artifact_sha256=$hash
    $row.reason="Verified SHA-256 $hash"
    $row.evidence+=@($setup,"$setup.sha256","$out\stage\RELEASE_MANIFEST.json")
}
Add-Step captures 'Host' @('rust_package') {
    $null=Script-Step 'scripts/v7_capture_visual_evidence.ps1' @('-ExePath',$ctx.exe,'-OutputDir',"$out\captures")
    $manifest=Read-Json "$out/captures/CAPTURE_MANIFEST.json"
    if ($manifest.exe_sha256 -ne (Get-FileHash $ctx.exe).Hash -or @($manifest.captures).Count -ne 10) { throw 'Incomplete screenshot evidence' }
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
        if ($value -notmatch '^[a-fA-F0-9]{64}$') { throw "Missing binary digest: $name" }
        $hashes[$name]=$value
    }
    return $hashes
}
Add-Step host_evidence 'Summary' @() {
    $hostRun=Read-Json $HostReport
    if ($hostRun.schema -ne 1 -or $hostRun.mode -ne 'Host' -or $hostRun.revision -ne $revision) { throw 'Host report identity mismatch' }
    foreach ($id in 'preflight','static','offline_probes','simulations','rust_package','installer','captures','idle') {
        $stage=@($hostRun.stages | Where-Object id -eq $id)
        if ($stage.Count -ne 1 -or $stage[0].status -ne 'PASS') { throw "Missing passing host stage: $id" }
        if ($id -eq 'rust_package') { $ctx.hashes=Read-BinaryHashes $stage[0].binary_hashes }
        if ($id -eq 'installer') { $ctx.sha=$stage[0].artifact_sha256 }
    }
    if ($ctx.sha -notmatch '^[0-9a-fA-F]{64}$') { throw 'Missing installer digest' }
    $row.artifact_sha256=$ctx.sha
    $row.evidence+=(Resolve-Path -LiteralPath $HostReport).Path
}
foreach ($target in 'Win10','Win11') {
    Add-Step "evidence_$target" 'Summary' @('host_evidence') {
        $expected=$row.id.Substring(9)
        $path=if ($expected -eq 'Win10') { $Win10Report } else { $Win11Report }
        $vmRun=Read-Json $path
        $install=@($vmRun.stages | Where-Object id -eq 'guest_install')
        if ($vmRun.schema -ne 1 -or $vmRun.mode -ne 'VM' -or $vmRun.guest -ne $expected -or
            $vmRun.revision -ne $revision -or $install.Count -ne 1 -or $install[0].status -ne 'PASS' -or
            $install[0].artifact_sha256 -ne $ctx.sha) { throw "Guest report or installer mismatch: $expected" }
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
        } catch { $row.status='BLOCKED'; $row.reason=$_.Exception.Message; continue }
        $row.started=NowUtc
        try { & $row.action; $row.status='PASS' }
        catch { $row.status='FAIL'; $row.reason=$_.Exception.Message }
        finally { $row.ended=NowUtc; Save-Report }
    }
    Save-Report
    Write-Output "$out\report.json"
    if (@($rows.Values | Where-Object { $_.status -in 'FAIL','BLOCKED' }).Count) { exit 1 }
} finally { Pop-Location }
