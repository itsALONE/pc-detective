$env:PCDX_QA_RUN=$identity.run
$testExe=Join-Path $medium 'payload\recovery-tests.exe'
$testArgs=@('--exact','engine::guest_fault::authenticated_guest_transaction','--ignored','--nocapture')
function Start-Boundary($case) {
    $null=Assert-Identity
    $env:PCDX_QA_CASE=$case
    $env:PCDX_QA_ACTION='interrupt'
    $dir=Join-Path $runDir $case
    New-PrivateDir $dir
    New-PrivateDir "$dir\store"
    $boot=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')
    Write-NewJson "$dir\boot.json" @{boot=$boot;case=$case;media=$mediaHash;run=$identity.run}
    $p=Start-Process -FilePath $testExe -ArgumentList $testArgs -PassThru -NoNewWindow -RedirectStandardOutput "$dir\writer.log" -RedirectStandardError "$dir\writer.err"
    $deadline=[datetime]::UtcNow.AddSeconds(90)
    while (!(Test-Path -LiteralPath "$dir\boundary" -PathType Leaf) -and !$p.HasExited -and [datetime]::UtcNow -lt $deadline) {Start-Sleep -Milliseconds 100}
    $expected=if ($case -eq 'undo') {'undo'} else {'apply'}
    $markerText = ''
    if (Test-Path -LiteralPath "$dir\boundary" -PathType Leaf) {
        $fs = [IO.File]::Open("$dir\boundary", [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try {
            $sr = New-Object IO.StreamReader($fs)
            $markerText = $sr.ReadToEnd()
            $sr.Dispose()
        } finally { $fs.Dispose() }
    }
    if ($p.HasExited -or !(Test-Path -LiteralPath "$dir\boundary") -or $markerText -cne $expected) {
        if (!$p.HasExited) {$p.Kill(); $p.WaitForExit()}
        throw 'Boundary not reached; inspect writer.log and writer.err'
    }
    return $p
}
function Resume-Boundary($case) {
    $null=Assert-Identity
    $env:PCDX_QA_CASE=$case
    $env:PCDX_QA_ACTION='resume'
    $name="resume-$case.log"
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = $testExe
    $psi.Arguments = ($testArgs -join ' ')
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $p = [Diagnostics.Process]::Start($psi)
    $stdoutTask = $p.StandardOutput.ReadToEndAsync()
    $stderrTask = $p.StandardError.ReadToEndAsync()
    $exited = $p.WaitForExit(90000)
    if ($exited) { $p.WaitForExit() }
    $stdoutText = if ($exited) { $stdoutTask.GetAwaiter().GetResult() } else { '' }
    $stderrText = if ($exited) { $stderrTask.GetAwaiter().GetResult() } else { '' }
    [IO.File]::WriteAllText("$attempt\$name", $stdoutText)
    [IO.File]::WriteAllText("$attempt\$case.err", $stderrText)
    if (!$exited -or $p.ExitCode -ne 0 -or $stdoutText -notmatch "PCDX_VERIFIED $case healed=true restored=true reopened=true") {throw "Missing authenticated recovery proof: $case"}
    return $name
}
if ($Mode -eq 'Faults') {
    foreach ($case in 'apply','undo') {
        $p=Start-Boundary $case
        $p.Kill()
        if (!$p.WaitForExit(10000)) {throw 'Test writer still active'}
        $attachment=Resume-Boundary $case
        Record 'VM-10' "$case-interrupt" 'DPAPI/HMAC guest test build; file adapter; process terminated after sync and before seal' @($attachment)
    }
    # VM-10 (authenticated-negative): verify read-only verify-v2-dpapi zero-writes, truncation/tamper rejection,
    # and missing-key fail-closed without silent key regeneration on an isolated clone of the apply store.
    $negStore = Join-Path $attempt 'neg-store'
    New-PrivateDir $negStore
    Copy-Item -LiteralPath "$runDir\apply\store\*" -Destination $negStore -Force
    $keySd = New-Object Security.AccessControl.FileSecurity
    $keySd.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)')
    Set-Acl -LiteralPath (Join-Path $negStore 'recovery-key.v1.dpapi') -AclObject $keySd
    $em = if (Test-Path -LiteralPath $emergency -PathType Leaf) { $emergency } else { "$env:ProgramData\PCDetectiveX\EmergencyRecovery\pcdx-emergency-recovery.exe" }
    $origMap = Get-ExactFiles $negStore
    Assert-SameFiles $origMap $origMap -RequireStore
    $dpHealthy = Read-JsonCommand $em @('verify-v2-dpapi',$negStore,'--confirm-vm-dpapi')
    if (!$dpHealthy.dpapi_unseal_ok -or !$dpHealthy.read_only -or !$dpHealthy.zero_writes_performed -or $dpHealthy.healed_lagging_seal) {
        throw 'Healthy read-only verify-v2-dpapi failed on authenticated-negative baseline'
    }
    Assert-SameFiles $origMap (Get-ExactFiles $negStore) -RequireStore

    $jPath = Join-Path $negStore 'recovery-journal.v2'
    $sPath = Join-Path $negStore 'recovery-head.v2.seal'
    $kPath = Join-Path $negStore 'recovery-key.v1.dpapi'
    $jBytes = [IO.File]::ReadAllBytes($jPath)
    $sBytes = [IO.File]::ReadAllBytes($sPath)
    $kBytes = [IO.File]::ReadAllBytes($kPath)

    # 1. Truncated journal -> must fail closed with zero mutations
    [IO.File]::WriteAllBytes($jPath, $jBytes[0..($jBytes.Length - 6)])
    $truncMap = Get-ExactFiles $negStore
    $prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    $null = & $em verify-v2-dpapi $negStore --confirm-vm-dpapi 2>&1
    $truncExit = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    if ($truncExit -eq 0) { throw 'Truncated journal unexpectedly passed verify-v2-dpapi' }
    Assert-SameFiles $truncMap (Get-ExactFiles $negStore)
    [IO.File]::WriteAllBytes($jPath, $jBytes)

    # 2. Tampered head seal -> must fail closed with zero mutations
    [IO.File]::WriteAllText($sPath, '{"corrupted":true}')
    $sealMap = Get-ExactFiles $negStore
    $prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    $null = & $em verify-v2-dpapi $negStore --confirm-vm-dpapi 2>&1
    $sealExit = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    if ($sealExit -eq 0) { throw 'Tampered head seal unexpectedly passed verify-v2-dpapi' }
    Assert-SameFiles $sealMap (Get-ExactFiles $negStore)
    [IO.File]::WriteAllBytes($sPath, $sBytes)

    # 3. Missing DPAPI key file -> must fail closed and NEVER regenerate key file
    Remove-Item -LiteralPath $kPath -Force
    $prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    $null = & $em verify-v2-dpapi $negStore --confirm-vm-dpapi 2>&1
    $noKeyExit = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    if ($noKeyExit -eq 0 -or (Test-Path -LiteralPath $kPath)) { throw 'Missing key check failed or silently regenerated key!' }
    [IO.File]::WriteAllBytes($kPath, $kBytes)
    Assert-SameFiles $origMap (Get-ExactFiles $negStore) -RequireStore

    Write-NewJson "$attempt\authenticated-negative.json" @{
        healthy_read_only_ok=$true; truncated_exit=$truncExit; tampered_seal_exit=$sealExit; missing_key_exit=$noKeyExit; key_regenerated=$false
    }
    Record 'VM-10' 'authenticated-negative' 'Verified read-only zero-write inspection, truncation/seal-tamper rejection, and no silent key regeneration' @('authenticated-negative.json')
} elseif ($Mode -eq 'ArmPower') {
    $p=Start-Boundary 'power'
    Write-Host "BOUNDARY READY on $($identity.vm), test PID $($p.Id). Use Hyper-V Manager Turn Off on THIS new guest within four minutes. Record the window and VM name."
    $p.WaitForExit()
    throw 'Writer exited without the intended hypervisor power cut'
} else {
    $old=Get-Content -LiteralPath "$runDir\power\boot.json" -Raw | ConvertFrom-Json
    $boot=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime()
    if ($old.run -ne $identity.run -or $old.media -ne $mediaHash -or $boot -le [datetime]::Parse($old.boot).ToUniversalTime()) {throw 'No new boot bound to the interrupted run'}
    $events=@(Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Microsoft-Windows-Kernel-Power';Id=41;StartTime=$boot.AddSeconds(-30)} -ErrorAction Stop)
    if (!$events.Count) {throw 'No unexpected-power-loss event on the new boot'}
    $attachment=Resume-Boundary 'power'
    Record 'VM-12' 'postboot' @{boot=$boot.ToString('o');event=$events[0].RecordId} @($attachment)
    # Actual hypervisor action is independently reviewed in the operator evidence.
}
