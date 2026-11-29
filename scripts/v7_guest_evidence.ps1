# Each requirement is a separate observation. Subchecks never stand in for a complete case.
function Get-GuestMatrix {
    [ordered]@{
        'INST-01'='install'; 'INST-02'='original-user','green-pill'; 'INST-03'='install-gate','uninstall-gate','driver-gate'
        'INST-04'='junction'; 'INST-05'='hardlink'; 'INST-06'='gui-cancel','unchanged'; 'INST-07'='gui-points','gui-history','unchanged'
        'INST-08'='legacy-notice','legacy-preserved'; 'INST-09'='repair','upgrade','preserved'
        'INST-10'='automatic-restore'; 'INST-11'='quarantine','finish-disabled'; 'INST-12'='warning-default','standalone','preserved'
        'INST-13'='removed','userdata'; 'INST-14'='silent-block','retry-cancel'
        'VM-01'='standard-scan'; 'VM-02'='protected','temp','junction','acl','tamper'
        'VM-03'='same-user','cancel','separate-admin'; 'VM-04'='new-point'; 'VM-05'='cooldown'; 'VM-06'='vss-off','protection-off','unchanged'
        'VM-07'='apply','relogin'; 'VM-08'='exact-undo','no-new-point'; 'VM-09'='external-conflict'
        'VM-10'='apply-interrupt','undo-interrupt','authenticated-negative'; 'VM-11'='offline-rollback'
        'VM-12'='power-boundary','postboot'; 'VM-13'='safe-rollback','normal-boot'; 'VM-14'='all-four-identical','post-uninstall'
    }
}
function Read-WorkerHashProbe([string]$helperPath,[string]$fixtureDir,[string]$pin) {
    if ($pin -notmatch '^[0-9a-f]{64}$') { throw 'Invalid expected worker pin' }
    foreach ($path in $helperPath,$fixtureDir) {
        if (!$path -or $path -match '["\r\n]' -or $path.EndsWith('\') -or ![IO.Path]::IsPathRooted($path)) { throw 'Invalid verifier path' }
    }
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $info.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -Mode VerifyOnly -AllowNonProgramFilesForTest -InstallDir "{1}" -ExpectedWorkerSha256 {2}' -f $helperPath,$fixtureDir,$pin
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($info)
    try {
        $out = $process.StandardOutput.ReadToEndAsync()
        $err = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(60000)) { $process.Kill(); $process.WaitForExit(); throw 'Read-only verifier timed out' }
        [ordered]@{executable=$info.FileName;arguments=$info.Arguments;exit_code=$process.ExitCode;stdout=$out.GetAwaiter().GetResult();stderr=$err.GetAwaiter().GetResult()}
    } finally { $process.Dispose() }
}
function Assert-WorkerHashRejection($code,[string]$output,[string]$actual,[string]$expected) {
    $reason = "SHA-256 mismatch for 'pcdx-optimizer-worker.exe' (actual=$actual expected=$expected)"
    if ($code -isnot [int] -or $code -ne 1 -or $actual -notmatch '^[0-9a-f]{64}$' -or
        $expected -notmatch '^[0-9a-f]{64}$' -or $actual -eq $expected -or !$output.Contains($reason)) {
        throw 'Read-only verifier did not reject the worker for the expected digest mismatch'
    }
    $reason
}
function Assert-VssRestored($before,$after,$previousStatus,$currentStatus) {
    if ($after.StartMode -ne $before.StartMode -or $after.DelayedAutoStart -ne $before.DelayedAutoStart -or
        $currentStatus -ne $previousStatus) { throw 'VSS restoration failed read-back verification' }
}
function Assert-ExactRows($actual,[string[]]$expected) {
    if (@($actual).Count -ne $expected.Count -or !$expected.Count) { throw 'Incomplete result set' }
    foreach ($key in $expected) {
        $match=@($actual | Where-Object id -ceq $key)
        if ($match.Count -ne 1 -or $match[0].status -cne 'PASS') { throw "Missing or failed check $key" }
    }
}
function Get-CaseStatus([string[]]$required,$observations) {
    if (!$required.Count) { throw 'Empty scenario definition' }
    $seen=@{}
    foreach ($o in @($observations | Where-Object { $null -ne $_ })) {
        if ($o.check -cnotin $required -or $seen.ContainsKey($o.check) -or $o.status -cnotin 'PASS','FAIL','BLOCKED') { throw 'Unknown or ambiguous observation' }
        $seen[$o.check]=$o.status
    }
    if ($seen.Values -ccontains 'FAIL') { return 'FAIL' }
    if ($seen.Values -ccontains 'BLOCKED') { return 'BLOCKED' }
    if ($seen.Count -eq $required.Count) { return 'PASS' }
    if ($seen.Count) { return 'PARTIAL' }
    return 'NOT RUN'
}
function Get-ExactFiles([string]$root) {
    $map=[ordered]@{}
    if (![IO.Directory]::Exists($root)) { if (Test-Path -LiteralPath $root -ErrorAction Stop) {throw 'Expected directory'}; return $map }
    $todo=New-Object 'Collections.Generic.Stack[string]'
    $todo.Push($root)
    while($todo.Count) {
        $dir=$todo.Pop()
        if ((Get-Item -LiteralPath $dir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Redirected evidence tree' }
        foreach ($f in Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop) {
            if ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Redirected evidence entry' }
            if ($f.PSIsContainer) { $todo.Push($f.FullName); continue }
            $rel=$f.FullName.Substring($root.TrimEnd('\').Length+1)
            $map[$rel]=(Get-FileHash -LiteralPath $f.FullName).Hash
        }
    }
    return $map
}
function Assert-SameFiles($before,$after,[switch]$RequireStore) {
    if ($null -eq $before -or $null -eq $after -or $before.Count -ne $after.Count) {throw 'File set changed or missing'}
    if ($RequireStore) {
        foreach($leaf in 'recovery-key.v1.dpapi','recovery-journal.v2','recovery-head.v2.seal','recovery-store.v2.meta') {
            if (!$before.Contains($leaf)) { throw "Missing protected baseline file $leaf" }
        }
    }
    foreach($k in $before.Keys) {
        if (!$after.Contains($k) -or $before[$k] -notmatch '^[0-9a-f]{64}$' -or $before[$k] -ne $after[$k]) { throw "Changed file $k" }
    }
}
function Write-NewJson($path,$value) {
    $bytes=[Text.Encoding]::UTF8.GetBytes(($value | ConvertTo-Json -Depth 14))
    $file=[IO.File]::Open($path,'CreateNew','Write','None')
    try {$file.Write($bytes,0,$bytes.Length); $file.Flush($true)} finally {$file.Dispose()}
}
function Test-EvidenceFile($dir,$name,$hash) {
    if ($name -notmatch '^[a-z0-9][a-z0-9_.-]*$' -or $hash -notmatch '^[0-9a-f]{64}$') {throw 'Invalid attachment identity'}
    $f=Get-Item -LiteralPath (Join-Path $dir $name) -Force -ErrorAction Stop
    if ($f.PSIsContainer -or !$f.Length -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (Get-FileHash -LiteralPath $f.FullName).Hash -ne $hash) { throw "Missing or changed attachment $name" }
    if ($f.Extension -eq '.png') {
        Add-Type -AssemblyName System.Drawing
        $bitmap=[Drawing.Bitmap]::FromFile($f.FullName)
        try {if ($bitmap.RawFormat.Guid -ne [Drawing.Imaging.ImageFormat]::Png.Guid -or $bitmap.Width -lt 160 -or $bitmap.Height -lt 90) { throw 'Invalid PNG evidence' }} finally {$bitmap.Dispose()}
    }
}
