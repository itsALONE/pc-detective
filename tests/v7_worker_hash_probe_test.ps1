# Exercise the actual Windows PowerShell child process using inert data only.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. "$root\scripts\v7_guest_evidence.ps1"
$dir = Join-Path ([IO.Path]::GetTempPath()) ('PCDX verifier '+[guid]::NewGuid().ToString('N'))
$null = [IO.Directory]::CreateDirectory($dir)
$names = 'pc-detective-x.exe','pcdx-optimizer.exe','pcdx-optimizer-worker.exe','pcdx-emergency-recovery.exe'
try {
    foreach ($name in $names) { [IO.File]::WriteAllText((Join-Path $dir $name),'inert text') }
    $worker = Join-Path $dir $names[2]
    $expected = (Get-FileHash $worker).Hash
    [IO.File]::WriteAllText($worker,'changed inert text')
    $actual = (Get-FileHash $worker).Hash
    $probe = Read-WorkerHashProbe "$root\scripts\v7_harden_install_acl.ps1" $dir $expected
    if ($probe.exit_code -ne 1 -or $probe.stderr -notmatch 'PCDX_HELPER_ERROR') { throw "Unexpected exit or missing verifier diagnostic: $($probe.stderr)" }
    $null = Assert-WorkerHashRejection $probe.exit_code $probe.stderr $actual $expected
    foreach ($code in 0,2) {
        $rejected = $false
        try { $null = Assert-WorkerHashRejection $code $probe.stderr $actual $expected } catch { $rejected = $true }
        if (!$rejected) { throw "Accepted incorrect exit $code" }
    }
    'PASS: raw verifier stderr, exact mismatch, wrong exit 0, wrong exit 2'
} finally {
    foreach ($name in $names) { [IO.File]::Delete((Join-Path $dir $name)) }
    [IO.Directory]::Delete($dir)
}
