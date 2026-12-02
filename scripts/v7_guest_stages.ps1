# Dot-sourced after guest identity, role, media and run binding are verified.
$emergency=Join-Path $installed 'pcdx-emergency-recovery.exe'
$worker=Join-Path $installed 'pcdx-optimizer-worker.exe'
function Get-UiState {
    $points=@(Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop | Sort-Object SequenceNumber | Select-Object SequenceNumber,Description,CreationTime)
    [ordered]@{points=$points; recovery=(Get-ExactFiles $store); canary=(Get-ExactFiles "$env:ProgramData\PCDetectiveX\HostCanary_VisualAnimation")}
}
function Assert-UiUnchanged($a,$b) {
    Assert-SameFiles $a.recovery $b.recovery
    Assert-SameFiles $a.canary $b.canary
    if ((ConvertTo-Json -InputObject $a.points -Compress) -cne (ConvertTo-Json -InputObject $b.points -Compress)) {throw 'Restore points changed'}
}
function Save-Window($name) {
    $p=@(Get-Process -Name pc-detective-x -ErrorAction Stop | Where-Object { $_.SessionId -eq (Get-Process -Id $PID).SessionId })
    if ($p.Count -ne 1 -or $p[0].Path -ne (Join-Path $installed 'pc-detective-x.exe')) {throw 'Expected one installed GUI in the current session'}
    & $sysPs -NoProfile -ExecutionPolicy Bypass -File "$PSScriptRoot\capture_window.ps1" -TargetPid $p[0].Id -OutputPath "$attempt\$name" | Out-Host
    if ($LASTEXITCODE -ne 0) {throw 'Window capture failed'}
    $hash=(Get-FileHash -LiteralPath "$attempt\$name").Hash
    Test-EvidenceFile $attempt $name $hash
}
function Get-StoreBefore { $v=Get-ExactFiles $store; Assert-SameFiles $v $v -RequireStore; return $v }
switch ($Mode) {
    'Prepare' { Write-Host "Prepared run $($identity.run). Take a clean checkpoint in Hyper-V Manager." }
    'Gates' {
        if (Test-Path -LiteralPath $installed) {throw 'Clean pre-install checkpoint required for Gates'}
        # INST-04: NTFS junction in install path MUST fail closed with PCDX:reparse-path.
        $jTarget = Join-Path $attempt 'jtarget'
        $null = [IO.Directory]::CreateDirectory($jTarget)
        try {
            $mk = & cmd.exe /c "mklink /J `"$installed`" `"$jTarget`"" 2>&1
            if ($LASTEXITCODE -ne 0) { throw "Failed creating junction fixture: $mk" }
            $p = Start-Process -FilePath $setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART',"/LOG=$attempt\junction.log") -PassThru
            if (!$p.WaitForExit(300000)) { throw 'Junction setup timeout' }
            $jLog = [IO.File]::ReadAllText("$attempt\junction.log")
            $jFiles = @(Get-ChildItem -LiteralPath $jTarget -Recurse -Force -ErrorAction SilentlyContinue)
            if ($p.ExitCode -eq 0 -or $jLog.IndexOf('PCDX:reparse-path') -lt 0 -or $jFiles.Count -ne 0) {
                throw "INST-04 junction gate failed (exit=$($p.ExitCode), targetFiles=$($jFiles.Count))"
            }
            Record INST-04 junction @{exit=$p.ExitCode;target_files=0} @('junction.log')
        } finally {
            if (Test-Path -LiteralPath $installed) { [IO.Directory]::Delete($installed) }
        }
        # INST-03 (install-gate): Harmless dummy process matching blocked game name stops Setup safely with zero install writes.
        $dummyExe = Join-Path $attempt 'cs2.exe'
        Copy-Item -LiteralPath "$env:SystemRoot\System32\ping.exe" -Destination $dummyExe -Force
        $dummyProc = Start-Process -FilePath $dummyExe -ArgumentList @('-n','120','127.0.0.1') -WindowStyle Hidden -PassThru
        try {
            Start-Sleep -Milliseconds 400
            $p2 = Start-Process -FilePath $setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART',"/LOG=$attempt\game-install.log") -PassThru
            if (!$p2.WaitForExit(300000)) { throw 'Game-gate setup timeout' }
            $gLog = [IO.File]::ReadAllText("$attempt\game-install.log")
            if ($p2.ExitCode -eq 0 -or $gLog.IndexOf('PCDX:gaming-gate') -lt 0 -or (Test-Path -LiteralPath $installed)) {
                throw "INST-03 install gaming gate failed (exit=$($p2.ExitCode))"
            }
            Record INST-03 install-gate @{exit=$p2.ExitCode;installed_created=$false} @('game-install.log')
        } finally {
            if ($dummyProc -and !$dummyProc.HasExited) { $dummyProc.Kill(); $dummyProc.WaitForExit(5000) | Out-Null }
            Remove-Item -LiteralPath $dummyExe -Force -ErrorAction SilentlyContinue
        }
    }
    'PartialInstall' {
        if (Test-Path -LiteralPath $installed) {throw 'Clean pre-install checkpoint required for PartialInstall'}
        $auditDir = "$env:ProgramData\PCDetectiveX_Audit"
        $auditFile = "$auditDir\v7_install_acl_audit.json"
        if (!(Test-Path -LiteralPath $auditDir)) { $null = [IO.Directory]::CreateDirectory($auditDir) }
        if (!(Test-Path -LiteralPath $auditFile)) { [IO.File]::WriteAllText($auditFile, '{}') }
        $lock = [IO.File]::Open($auditFile, 'Open', 'Read', 'None')
        try {
            Run-Setup $setup @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART',"/LOG=$attempt\partial.log") 1
            $pLog = [IO.File]::ReadAllText("$attempt\partial.log")
            $workerPresent = Test-Path -LiteralPath $worker
            $legacyQuarantineFile = Test-Path -LiteralPath "$worker.quarantined"
            $removedMarker = ($pLog.IndexOf('PCDX:worker-removed-fail-closed=True') -ge 0)
            $guiRunning = @(Get-Process -Name pc-detective-x -ErrorAction SilentlyContinue).Count
            if ($pLog.IndexOf('PCDX:postinstall-hardening-failure') -lt 0 -or !$removedMarker -or $workerPresent -or $legacyQuarantineFile -or $guiRunning -ne 0) {
                throw "INST-11 fail-closed worker removal proof incomplete (worker=$workerPresent, legacyQuarantine=$legacyQuarantineFile, marker=$removedMarker, gui=$guiRunning)"
            }
            Record INST-11 quarantine @{exit=1;worker_present=$false;worker_removed_fail_closed=$true;gui_launched=$false} @('partial.log')
            Write-Host 'INST-11 quarantine verified. Revert to the clean checkpoint in Hyper-V Manager before proceeding.'
        } finally {
            $lock.Dispose()
        }
    }
    'LegacyInstall' {
        $v6Setup = Join-Path $medium 'payload\setup-v6.exe'
        if (!(Test-Path -LiteralPath $v6Setup -PathType Leaf)) { throw 'Missing pinned payload\setup-v6.exe on acceptance medium' }
        if (Test-Path -LiteralPath $installed) { throw 'Clean pre-install checkpoint required for LegacyInstall' }
        $v6Dir = Join-Path $env:LOCALAPPDATA 'Programs\PC DETECTIVE X'
        Run-Setup $v6Setup @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART',"/LOG=$attempt\v6-install.log") 0
        if (!(Test-Path -LiteralPath $v6Dir -PathType Container)) { throw 'Legacy v6 folder not created under %LOCALAPPDATA%\Programs' }
        if (!(Test-Path -LiteralPath $stdData)) { $null = [IO.Directory]::CreateDirectory($stdData) }
        [IO.File]::WriteAllText((Join-Path $stdData 'v6-legacy-marker.txt'), "legacy-v6-$($identity.run)")
        $beforeUser = Get-ExactFiles $stdData
        $beforeV6 = Get-ExactFiles $v6Dir
        Write-NewJson "$attempt\legacy-before.json" @{user=$beforeUser;v6=$beforeV6}
        Write-Host 'Launching V7 Setup interactively. Capture/confirm the Legacy v6 coexistence notice, complete install, then press Enter.'
        Run-Setup $setup @("/LOG=$attempt\v7-over-v6.log",'/NORESTART') 0
        $afterUser = Get-ExactFiles $stdData
        $afterV6 = Get-ExactFiles $v6Dir
        Assert-SameFiles $beforeUser $afterUser
        Assert-SameFiles $beforeV6 $afterV6
        Write-NewJson "$attempt\legacy-after.json" @{user=$afterUser;v6=$afterV6}
        $legacyLog = [IO.File]::ReadAllText("$attempt\v7-over-v6.log")
        if (!$legacyLog.Contains('PCDX:legacy-original-user=present') -or !$legacyLog.Contains('PCDX:legacy-notice=acknowledged')) { throw 'Missing original-user detection or acknowledged V6 notice' }
        Record INST-08 legacy-notice 'Detected V6 in the initiating profile and acknowledged the coexistence notice' @('v7-over-v6.log')
        Record INST-08 legacy-preserved 'Legacy v6 folder and %LOCALAPPDATA%\PCDetectiveX preserved byte-for-byte' @('v6-install.log','v7-over-v6.log','legacy-before.json','legacy-after.json')
    }
    'Install' {
        if (Test-Path -LiteralPath $installed) {throw 'Fresh install required'}
        Run-Setup $setup @("/LOG=$attempt\setup.log",'/NORESTART') 0
        # Do not start the GUI ourselves: the Finish page must launch it (allow brief startup window for nowait).
        $p=@()
        for ($wait = 0; $wait -lt 30; $wait++) {
            $p=@(Get-Process -Name pc-detective-x -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq "$installed\pc-detective-x.exe" -and $_.SessionId -eq (Get-Process -Id $PID).SessionId })
            if ($p.Count -ge 1) { break }
            Start-Sleep -Milliseconds 500
        }
        if ($p.Count -ne 1 -or $p[0].StartTime.ToUniversalTime() -lt [datetime]::Parse($started).ToUniversalTime()) {throw 'No fresh installed GUI in standard-user session'}
        $owner=Invoke-CimMethod -InputObject (Get-CimInstance Win32_Process -Filter "ProcessId=$($p[0].Id)") -MethodName GetOwnerSid
        if ($owner.ReturnValue -ne 0 -or $owner.Sid -ne $identity.sid) {throw 'Installer GUI owner mismatch'}
        Record INST-02 original-user @{pid=$p[0].Id;sid=$owner.Sid} @('setup.log')
    }
    'Standard' {
        $pre=Read-JsonCommand $sysPs @('-NoProfile','-ExecutionPolicy','Bypass','-File',"$PSScriptRoot\v7_vm_acceptance_harness.ps1",'-Mode','PlanAndPreflightOnly')
        $scan=Read-JsonCommand "$installed\pcdx-optimizer.exe" @('detective')
        $hw=Read-JsonCommand "$installed\pcdx-optimizer.exe" @('hardware')
        if (!$pre.zero_writes_performed -or !$pre.preflight.vm_detection.detected_vm -or $pre.preflight.is_elevated -or !$pre.preflight.gaming_gate_clear -or $pre.preflight.install_dir_state -cne 'accessible' -or $pre.preflight.recovery_dir_state -cne 'access_denied' -or $scan.total_definitions -ne 145 -or !$scan.zero_writes_performed -or !$hw) {throw "Standard scan incomplete (install_state=$($pre.preflight.install_dir_state), recovery_state=$($pre.preflight.recovery_dir_state))"}
        Write-NewJson "$attempt\scan.json" @{scan=$scan;hardware=$hw;preflight=$pre.preflight;recovery_dir_access_denied_only_preliminary=$true;recovery_dir_acl_proof='DEFERRED_TO_ELEVATED_VERIFY'}
        Record VM-01 standard-scan $identity.sid @('scan.json')
        # VM-02 (temp): Standard-user negative-path probe (never copy/execute TEMP binary while elevated!).
        $tempProbeDir = Join-Path $env:TEMP ("pcdx-worker-probe-" + $identity.run)
        $null = [IO.Directory]::CreateDirectory($tempProbeDir)
        try {
            $tempWorker = Join-Path $tempProbeDir 'pcdx-optimizer-worker.exe'
            Copy-Item -LiteralPath $worker -Destination $tempWorker -Force
            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            $tempOut = (& $tempWorker self-check 2>&1) | Out-String
            $tempExit = $LASTEXITCODE
            $ErrorActionPreference = $prevEap
            $tempJson = try { $tempOut | ConvertFrom-Json } catch { $null }
            $rejected = ($tempExit -ne 0) -or ($null -ne $tempJson -and $tempJson.under_protected_install_root -eq $false)
            if (!$rejected) { throw 'VM-02 TEMP worker copy was not rejected fail-closed!' }
            Write-NewJson "$attempt\temp-worker-probe.json" @{exit_code=$tempExit;rejected=$true;output=$tempOut.Trim()}
            Record VM-02 temp 'Standard-user %TEMP% worker copy rejected fail-closed' @('temp-worker-probe.json')
        } finally {
            Remove-Item -LiteralPath $tempProbeDir -Recurse -Force -ErrorAction SilentlyContinue
        }
        Read-Host 'Open Recovery in the installer-launched GUI, show its worker status, then press Enter' | Out-Null
        Save-Window 'worker.png'
        # Visual content is independently reviewed, never inferred from a PNG digest.
    }
    'SeparateAdmin' {
        # VM-03 (separate-admin): standard pcdx_user approves UAC using separate pcdx_admin account -> MUST reject with bilingual same-user error.
        Read-Host 'As standard pcdx_user, open Recovery -> click List points (or Inspect) -> approve UAC using pcdx_admin credentials -> leave bilingual rejection visible, then press Enter' | Out-Null
        Save-Window 'separate-admin.png'
        $guiAfter = @(Get-Process -Name pc-detective-x -ErrorAction Stop | Where-Object { $_.Path -eq "$installed\pc-detective-x.exe" -and $_.SessionId -eq (Get-Process -Id $PID).SessionId })
        if ($guiAfter.Count -ne 1) { throw 'Expected installed standard-user GUI process to remain active' }
        Write-NewJson "$attempt\sep-session.json" @{sid=$identity.sid;user=$identity.user;elevated=$identity.elevated;gui_pid=$guiAfter[0].Id}
        # The reviewer must read the fixed bilingual mismatch message in this capture.
        # A live GUI and an image alone do not prove the worker rejected the other account.
    }
    'Verify' {
        Verify-Payload
        $result=Read-JsonCommand $sysPs @('-NoProfile','-ExecutionPolicy','Bypass','-File',"$PSScriptRoot\v7_vm_installer_acceptance.ps1",'-Mode','VerifyCleanInstall','-ConfirmDisposableVm')
        Assert-ExactRows $result.results @('INST-01','INST-02-MANIFEST','INST-03','INST-04')
        Write-NewJson "$attempt\installed.json" $result
        Record INST-01 install 'Complete media payload and all four named installed checks' @('installed.json')
        Record VM-02 protected 'Installed worker boundary inspection' @('installed.json')
    }
    'Gui' {
        Verify-Payload
        # Run the GUI from a separate NORMAL pcdx_admin desktop shell, never from this elevated console.
        foreach ($op in 'cancel','points','history') {
            $before=Get-UiState
            Write-NewJson "$attempt\$op-before.json" $before
            $instruction=switch($op){
                cancel {'Choose List points as administrator in Recovery, then CANCEL its actual UAC prompt. Leave the bilingual cancellation visible.'}
                points {'Choose List points as administrator in Recovery and approve. Leave the returned data visible.'}
                history {'Choose Inspect protected journal for Recovery, approve and leave the result visible.'}
            }
            Read-Host "$instruction Press Enter here when finished" | Out-Null
            Save-Window "$op.png"
            $after=Get-UiState
            Write-NewJson "$attempt\$op-after.json" $after
            Assert-UiUnchanged $before $after
        }
        Record INST-06 unchanged 'Independent protected file maps and WMI point lists before/after cancellation' @('cancel-before.json','cancel-after.json','cancel.png')
        Record VM-03 cancel 'GUI-originated UAC cancellation preserved recovery store and restore points unchanged' @('cancel-before.json','cancel-after.json','cancel.png')
        Record INST-07 unchanged 'Independent state around each GUI read' @('points-before.json','points-after.json','history-before.json','history-after.json','points.png','history.png')
    }
    'SecurityNegatives' {
        Verify-Payload
        # INST-05: NTFS hardlink alias on installed worker MUST fail closed in both self-check and VerifyOnly.
        $hlAlias = Join-Path $attempt 'worker-hardlink-alias.exe'
        try {
            $hlOut = & "$env:SystemRoot\System32\fsutil.exe" hardlink create $hlAlias $worker 2>&1
            if ($LASTEXITCODE -ne 0) { throw "Failed creating hardlink fixture: $hlOut" }
            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            $wOut = (& $worker self-check 2>&1) | Out-String
            $wExit = $LASTEXITCODE
            $aclOut = (& $sysPs -NoProfile -ExecutionPolicy Bypass -File "$PSScriptRoot\v7_harden_install_acl.ps1" -Mode VerifyOnly -InstallDir $installed 2>&1) | Out-String
            $aclExit = $LASTEXITCODE
            $ErrorActionPreference = $prevEap
            $wJson = try { $wOut | ConvertFrom-Json } catch { $null }
            $aclJson = try { $aclOut | ConvertFrom-Json } catch { $null }
            $wRejected = ($wExit -ne 0) -or ($null -ne $wJson -and $wJson.has_hardlink -eq $true)
            $aclRejected = ($aclExit -ne 0) -or ($null -ne $aclJson -and $aclJson.all_compliant -eq $false)
            if (!$wRejected -or !$aclRejected) { throw "INST-05 hardlink was not rejected (worker=$wRejected, acl=$aclRejected)" }
            Write-NewJson "$attempt\hardlink-probe.json" @{worker_exit=$wExit;worker_rejected=$wRejected;acl_exit=$aclExit;acl_rejected=$aclRejected}
            Record INST-05 hardlink 'Both worker self-check and VerifyOnly rejected NTFS hardlink on worker binary' @('hardlink-probe.json')
        } finally {
            Remove-Item -LiteralPath $hlAlias -Force -ErrorAction SilentlyContinue
        }
        Verify-Payload

        # INST-14 (silent-block): Running pc-detective-x.exe MUST block silent setup and NEVER be killed!
        $guiProc = Start-Process -FilePath "$installed\pc-detective-x.exe" -WorkingDirectory $installed -RedirectStandardOutput "$attempt\inst14-gui.stdout.log" -RedirectStandardError "$attempt\inst14-gui.stderr.log" -PassThru
        try {
            Start-Sleep -Seconds 2
            if ($guiProc.HasExited) {
                $guiProc.WaitForExit()
                $exitCode = $guiProc.ExitCode
                Write-NewJson "$attempt\inst14-gui-exit.json" @{
                    pid=$guiProc.Id; exit_code=$exitCode; executable="$installed\pc-detective-x.exe"
                    arguments=@(); working_directory=$installed; utc=[datetime]::UtcNow.ToString('o')
                    stdout='inst14-gui.stdout.log'; stderr='inst14-gui.stderr.log'
                }
                throw "Test GUI process exited prematurely before INST-14 check (exit=$exitCode)"
            }
            $pSilent = Start-Process -FilePath $setup -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART',"/LOG=$attempt\running-silent.log") -PassThru
            if (!$pSilent.WaitForExit(300000)) { throw 'INST-14 silent setup timeout' }
            $guiProc.Refresh()
            if ($pSilent.ExitCode -eq 0 -or $guiProc.HasExited) {
                throw "INST-14 silent block failed (exit=$($pSilent.ExitCode), guiExited=$($guiProc.HasExited))"
            }
            Write-NewJson "$attempt\running-silent.json" @{exit_code=$pSilent.ExitCode;gui_pid=$guiProc.Id;gui_still_alive=$true}
            Record INST-14 silent-block 'Silent setup aborted non-zero without terminating running pc-detective-x.exe' @('running-silent.log','running-silent.json')
        } finally {
            if ($guiProc -and !$guiProc.HasExited) { $guiProc.CloseMainWindow() | Out-Null; if (!$guiProc.WaitForExit(5000)) { $guiProc.Kill(); $guiProc.WaitForExit(5000) | Out-Null } }
        }

        # INST-03 (uninstall-gate): Harmless dummy game process stops uninstaller safely without removing app.
        $un = @(Get-ChildItem -LiteralPath $installed -Filter 'unins*.exe' -File)
        if ($un.Count -ne 1) { throw 'Expected single uninstaller for INST-03 uninstall-gate' }
        $dummyExe = Join-Path $attempt 'cs2.exe'
        Copy-Item -LiteralPath "$env:SystemRoot\System32\ping.exe" -Destination $dummyExe -Force
        $dummyProc = Start-Process -FilePath $dummyExe -ArgumentList @('-n','120','127.0.0.1') -WindowStyle Hidden -PassThru
        try {
            Start-Sleep -Milliseconds 400
            $pUn = Start-Process -FilePath $un[0].FullName -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART',"/LOG=$attempt\game-uninstall.log") -PassThru
            if (!$pUn.WaitForExit(300000)) { throw 'INST-03 uninstall gate timeout' }
            $uLog = [IO.File]::ReadAllText("$attempt\game-uninstall.log")
            if ($pUn.ExitCode -eq 0 -or $uLog.IndexOf('PCDX:gaming-gate') -lt 0 -or !(Test-Path -LiteralPath "$installed\pc-detective-x.exe")) {
                throw "INST-03 uninstall gaming gate failed (exit=$($pUn.ExitCode))"
            }
            Record INST-03 uninstall-gate @{exit=$pUn.ExitCode;app_intact=$true} @('game-uninstall.log')
        } finally {
            if ($dummyProc -and !$dummyProc.HasExited) { $dummyProc.Kill(); $dummyProc.WaitForExit(5000) | Out-Null }
            Remove-Item -LiteralPath $dummyExe -Force -ErrorAction SilentlyContinue
        }

        # VM-02 (junction, acl, tamper): isolated negative fixtures under $attempt (never weakening live Program Files / Recovery).
        $jReal = Join-Path $attempt 'vm02-jreal'
        $jLink = Join-Path $attempt 'vm02-jlink'
        New-PrivateDir $jReal
        try {
            $mk = & cmd.exe /c "mklink /J `"$jLink`" `"$jReal`"" 2>&1
            if ($LASTEXITCODE -ne 0) { throw "VM-02 junction fixture error: $mk" }
            $jInsp = Read-JsonCommand $emergency @('inspect-v2', $jLink)
            if ($jInsp.acl_restrictive_admin_only -ne $false -or $jInsp.acl_report.has_reparse_point_in_path -ne $true) {
                throw 'VM-02 junction store was not flagged fail-closed'
            }
            Write-NewJson "$attempt\vm02-junction.json" $jInsp
            Record VM-02 junction 'inspect-v2 flagged junction-redirected recovery path fail-closed' @('vm02-junction.json')
        } finally {
            if (Test-Path -LiteralPath $jLink) { [IO.Directory]::Delete($jLink) }
        }

        $weakDir = Join-Path $attempt 'vm02-weak-acl'
        $null = [IO.Directory]::CreateDirectory($weakDir)
        $weakAcl = Get-Acl -LiteralPath $weakDir
        $rule = New-Object Security.AccessControl.FileSystemAccessRule('BUILTIN\Users','Modify','ContainerInherit,ObjectInherit','None','Allow')
        $weakAcl.AddAccessRule($rule)
        Set-Acl -LiteralPath $weakDir -AclObject $weakAcl
        $aclInsp = Read-JsonCommand $emergency @('inspect-v2', $weakDir)
        if ($aclInsp.acl_restrictive_admin_only -ne $false -or $aclInsp.acl_report.non_admin_write_acl_present -ne $true) {
            throw 'VM-02 user-writable recovery dir was not flagged fail-closed'
        }
        Write-NewJson "$attempt\vm02-acl.json" $aclInsp
        Record VM-02 acl 'inspect-v2 rejected user-writable recovery directory' @('vm02-acl.json')

        # Exercise the installed read-only hash verifier against inert copies.
        $tamperDir = Join-Path $attempt 'vm02-tamper'
        New-PrivateDir $tamperDir
        foreach ($name in 'pc-detective-x.exe','pcdx-optimizer.exe','pcdx-emergency-recovery.exe') {
            Copy-Item -LiteralPath (Join-Path $installed $name) -Destination $tamperDir
        }
        $tamperWorker = Join-Path $tamperDir 'pcdx-optimizer-worker.exe'
        $bytes = [IO.File]::ReadAllBytes($worker)
        $bytes[$bytes.Length - 1] = $bytes[$bytes.Length - 1] -bxor 0xFF
        [IO.File]::WriteAllBytes($tamperWorker, $bytes)
        $tamperHash = (Get-FileHash -LiteralPath $tamperWorker -Algorithm SHA256).Hash
        $origHash = $manifest.installed.'pcdx-optimizer-worker.exe'
        if ($tamperHash -eq $origHash) { throw 'Tamper byte flip did not alter SHA-256' }
        $probe = Read-WorkerHashProbe "$PSScriptRoot\v7_harden_install_acl.ps1" $tamperDir $origHash
        $probe.original_sha256 = $origHash
        $probe.tampered_sha256 = $tamperHash
        Write-NewJson "$attempt\vm02-tamper.json" $probe
        $null = Assert-WorkerHashRejection $probe.exit_code $probe.stderr $tamperHash $origHash
        Record VM-02 tamper 'Read-only integrity verifier rejected the altered worker for its precise SHA-256 mismatch' @('vm02-tamper.json')

        # VM-06 (vss-off, protection-off, unchanged): verify fail-closed when VSS or System Protection is unavailable.
        # Note: Windows Disable-ComputerRestore clears existing restore points, so run SecurityNegatives BEFORE LiveRecovery/RestorePoints!
        $beforeVm06 = Get-UiState
        if ($beforeVm06.points.Count -gt 0) {
            throw 'Run SecurityNegatives before creating restore points (Disable-ComputerRestore clears existing Windows restore points).'
        }
        Write-NewJson "$attempt\vm06-before.json" $beforeVm06
        $vss = Get-Service -Name VSS -ErrorAction Stop
        $origService = Get-CimInstance Win32_Service -Filter "Name='VSS'" -ErrorAction Stop
        $origVssStart = $origService.StartMode
        $origVssStatus = $vss.Status
        $baseline = Read-JsonCommand $worker @('host-canary-visual-animation','--store-dir',$store)
        if ($origVssStart -notin 'Auto','Manual' -or $origService.DelayedAutoStart -or
            $origVssStatus -notin 'Running','Stopped' -or $baseline.system_protection.availability -ne 'Available' -or
            $baseline.system_protection.protection_enabled -ne $true) { throw 'Unsupported VSS or System Protection baseline; no negative probe started' }
        try {
            if ($vss.Status -eq 'Running') { Stop-Service -Name VSS -Force -ErrorAction Stop }
            Set-Service -Name VSS -StartupType Disabled -ErrorAction Stop
            $vssProbe = Read-JsonCommand $worker @('host-canary-visual-animation','--store-dir',$store)
            if ($vssProbe.ready_for_explicit_approval -ne $false -or $vssProbe.zero_writes_performed -ne $true -or $vssProbe.system_protection.availability -ne 'ServiceUnavailable') {
                throw "VM-06 VSS-disabled preflight did not detect ServiceUnavailable fail-closed (avail=$($vssProbe.system_protection.availability))"
            }
            Write-NewJson "$attempt\vm06-vss-off.json" $vssProbe
            Record VM-06 vss-off 'Canary preflight blocked fail-closed with VSS disabled (ServiceUnavailable)' @('vm06-vss-off.json')
        } finally {
            $restoreMode = if ($origVssStart -eq 'Auto') { 'Automatic' } else { 'Manual' }
            Set-Service -Name VSS -StartupType $restoreMode -ErrorAction Stop
            if ($origVssStatus -eq 'Running') { Start-Service -Name VSS -ErrorAction Stop }
            $restoredService = Get-CimInstance Win32_Service -Filter "Name='VSS'" -ErrorAction Stop
            Assert-VssRestored $origService $restoredService $origVssStatus (Get-Service VSS -ErrorAction Stop).Status
        }
        try {
            Disable-ComputerRestore -Drive 'C:\' -ErrorAction Stop
            $spProbe = Read-JsonCommand $worker @('host-canary-visual-animation','--store-dir',$store)
            if ($spProbe.ready_for_explicit_approval -ne $false -or $spProbe.system_protection.protection_enabled -ne $false -or $spProbe.system_protection.availability -ne 'SystemProtectionDisabled') {
                throw "VM-06 System Protection disabled preflight did not block fail-closed (avail=$($spProbe.system_protection.availability))"
            }
            Write-NewJson "$attempt\vm06-sp-off.json" $spProbe
            Record VM-06 protection-off 'Canary preflight blocked fail-closed with System Protection disabled' @('vm06-sp-off.json')
        } finally {
            Enable-ComputerRestore -Drive 'C:\' -ErrorAction Stop
            $restored = Read-JsonCommand $worker @('host-canary-visual-animation','--store-dir',$store)
            if ($restored.system_protection.availability -ne 'Available' -or $restored.system_protection.protection_enabled -ne $true) {
                throw 'System Protection restoration failed read-back verification'
            }
        }
        $afterVm06 = Get-UiState
        Write-NewJson "$attempt\vm06-after.json" $afterVm06
        Assert-UiUnchanged $beforeVm06 $afterVm06
        Record VM-06 unchanged 'Protected store and restore points verified unchanged after VM-06 negative probes' @('vm06-before.json','vm06-after.json')
    }
    'LiveRecovery' {
        Verify-Payload
        # Live controlled visual.animation acceptance in elevated interactive pcdx_admin session:
        # populates canonical C:\ProgramData\PCDetectiveX\Recovery and covers VM-03 (same-user),
        # VM-07 (apply), VM-08 (exact-undo, no-new-point), VM-09 (external-conflict), VM-11 (offline-rollback).
        if (Test-Path -LiteralPath "$store\recovery-key.v1.dpapi") { throw "Clean recovery store required before LiveRecovery: $store" }
        New-PrivateDir "$env:ProgramData\PCDetectiveX" -Existing
        New-PrivateDir $store -Existing
        $pointsBefore = @(Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop | Sort-Object SequenceNumber)
        $env:PCDX_HOST_CANARY_VISUAL_ANIMATION = 'YES_SINGLE_LOW_RISK_TEST'
        try {
            $canaryRes = Read-JsonCommand $worker @(
                'host-canary-visual-animation',
                '--execute-approved-host-canary',
                '--approval-phrase','APPROVE-HOST-VISUAL-ANIMATION-ONLY',
                '--store-dir',$store,
                '--emergency-cli',$emergency
            )
            Write-NewJson "$attempt\live-canary.json" $canaryRes
            if ($canaryRes.status -ne 'PASS' -or !$canaryRes.tx1_verified_toggled -or !$canaryRes.tx1_verified_restored -or !$canaryRes.tx2_external_conflict_detected -or !$canaryRes.tx3_emergency_recovery_ok -or !$canaryRes.exact_original_state_restored) {
                throw 'Live visual.animation acceptance workflow failed one or more assertions'
            }
            $pointsAfter = @(Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop | Sort-Object SequenceNumber)
            $newPoints = @($pointsAfter | Where-Object { $_.SequenceNumber -gt $(if ($pointsBefore.Count) { ($pointsBefore | Measure-Object SequenceNumber -Maximum).Maximum } else { 0 }) })
            if ($newPoints.Count -ne 1) {
                throw "Expected exactly 1 new restore point (created before apply, ZERO created during undo/emergency); got $($newPoints.Count)"
            }
            Write-NewJson "$attempt\live-points.json" @{before=$pointsBefore;after=$pointsAfter;delta=$newPoints.Count}
            # Verify read-only verify-v2-dpapi leaves every file hash in $store unchanged!
            $storeBefore = Get-ExactFiles $store
            Assert-SameFiles $storeBefore $storeBefore -RequireStore
            $dpCheck = Read-JsonCommand $emergency @('verify-v2-dpapi',$store,'--confirm-vm-dpapi')
            if (!$dpCheck.dpapi_unseal_ok -or !$dpCheck.read_only -or !$dpCheck.zero_writes_performed -or $dpCheck.healed_lagging_seal) {
                throw 'Read-only verify-v2-dpapi post-canary verification failed'
            }
            Assert-SameFiles $storeBefore (Get-ExactFiles $store) -RequireStore
            Write-NewJson "$attempt\live-dpapi.json" $dpCheck
            Record VM-03 same-user 'Same interactive pcdx_admin session authorized and verified' @('live-canary.json')
            Record VM-07 apply 'Applied and independently verified visual.animation transaction' @('live-canary.json')
            Record VM-08 exact-undo 'Undo Last Optimization restored exact original visual.animation state' @('live-canary.json')
            Record VM-08 no-new-point 'Exactly 1 restore point created across apply+undo+emergency (zero for undo)' @('live-points.json')
            Record VM-09 external-conflict 'External modification conflict detected without silent overwrite' @('live-canary.json')
            Record VM-11 offline-rollback 'Standalone pcdx-emergency-recovery.exe rolled back TX3 without GUI or new restore point' @('live-canary.json','live-dpapi.json')
            # If RestorePoints stage has not already recorded VM-04/VM-05, verify VM-04 from the real restore point
            # created above and immediately probe VM-05 natural 24-hour cooldown without modifying policy!
            if (!(Test-Path -LiteralPath "$runDir\RestorePoints\receipt.json" -PathType Leaf)) {
                $rpSeq = [int]$canaryRes.restore_point.sequence_number
                if (!$canaryRes.restore_point.verified -or $rpSeq -le 0) { throw 'LiveRecovery restore point missing verified sequence number' }
                Record VM-04 new-point $rpSeq @('live-canary.json','live-points.json')
                $freqProp = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore' -Name 'SystemRestorePointCreationFrequency' -ErrorAction SilentlyContinue
                $freqUnmodified = ($null -eq $freqProp)
                $tag2 = 'VM05_' + [datetime]::UtcNow.ToString('yyyyMMddHHmmss')
                $warn2 = @()
                $cooldownPassed = $false
                $cooldownDetail = [ordered]@{previous_sequence=$rpSeq;frequency_policy_unmodified=$freqUnmodified}
                try {
                    Checkpoint-Computer -Description "PC Detective X V7 [PCDX-V7-$tag2]" -RestorePointType 'MODIFY_SETTINGS' -WarningVariable warn2 -ErrorAction Stop
                    $pts2 = @(Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop)
                    $max2 = if ($pts2.Count) { ($pts2 | Measure-Object SequenceNumber -Maximum).Maximum } else { 0 }
                    $matched2 = @($pts2 | Where-Object { $_.SequenceNumber -gt $rpSeq -and $_.Description -like "*PCDX-V7-$tag2*" })
                    $warnText = (@($warn2 | ForEach-Object { "$_" }) -join ' | ')
                    $hasWarn = ($warnText -match '(?i)1440|frequency|already been created|cooldown|within the past')
                    $cooldownPassed = ($matched2.Count -eq 0 -and $max2 -eq $rpSeq -and $freqUnmodified -and $hasWarn)
                    $cooldownDetail['after_max_sequence'] = $max2
                    $cooldownDetail['warnings'] = @($warn2 | ForEach-Object { "$_" })
                    $cooldownDetail['status'] = if ($cooldownPassed) { 'PASS_COOLDOWN_DETECTED_FAIL_CLOSED' } else { 'FAIL_COOLDOWN_UNPROVEN' }
                } catch {
                    $errMsg = $_.Exception.Message
                    $isCooldownErr = ($errMsg -match '(?i)1440|frequency|already been created|cooldown|within the past')
                    $pts2 = @(Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop)
                    $max2 = if ($pts2.Count) { ($pts2 | Measure-Object SequenceNumber -Maximum).Maximum } else { 0 }
                    $vssSvc = Get-CimInstance Win32_Service -Filter "Name='VSS'" -ErrorAction SilentlyContinue
                    $vssHealthy = ($null -ne $vssSvc -and $vssSvc.StartMode -ne 'Disabled')
                    $cooldownPassed = ($isCooldownErr -and $max2 -eq $rpSeq -and $vssHealthy -and $freqUnmodified)
                    $cooldownDetail['after_max_sequence'] = $max2
                    $cooldownDetail['error'] = $errMsg
                    $cooldownDetail['status'] = if ($cooldownPassed) { 'PASS_COOLDOWN_ERROR_FAIL_CLOSED' } else { 'FAIL_UNRELATED_WMI_OR_SYSTEM_ERROR' }
                }
                Write-NewJson "$attempt\vm05-cooldown.json" $cooldownDetail
                if (!$cooldownPassed) { throw "VM-05 natural 24h cooldown was not proven ($($cooldownDetail.status))" }
                Record VM-05 cooldown $cooldownDetail.status @('vm05-cooldown.json')
            }
        } finally {
            Remove-Item Env:PCDX_HOST_CANARY_VISUAL_ANIMATION -ErrorAction SilentlyContinue
        }
    }
    'Relogin' {
        Verify-Payload
        $livePath = Join-Path $runDir 'LiveRecovery\live-canary.json'
        if (!(Test-Path -LiteralPath $livePath -PathType Leaf)) { throw 'Run LiveRecovery before Relogin' }
        $pre = Read-JsonCommand $worker @('host-canary-visual-animation','--store-dir',$store)
        $live = Get-Content -LiteralPath $livePath -Raw | ConvertFrom-Json
        if ($pre.visual_animation_observed -ne $live.original_value) {
            throw "Post-relogin visual.animation mismatch (expected $($live.original_value), observed $($pre.visual_animation_observed))"
        }
        Write-NewJson "$attempt\relogin.json" @{observed=$pre.visual_animation_observed;expected=$live.original_value;checked_utc=[datetime]::UtcNow.ToString('o')}
        Record VM-07 relogin 'Observed consistent visual.animation state after user sign-out/sign-in' @('relogin.json')
    }
    'CleanUninstall' {
        Verify-Payload
        $existingRecFiles = Get-ExactFiles $store
        $existingCanaryFiles = Get-ExactFiles "$env:ProgramData\PCDetectiveX\HostCanary_VisualAnimation"
        if ($existingRecFiles.Count -gt 0 -or $existingCanaryFiles.Count -gt 0) { throw 'CleanUninstall requires zero authenticated recovery store files (run Uninstall for recovery-preserving uninstall)' }
        $userBefore = Get-ExactFiles $stdData
        if (!$userBefore.Count) { throw 'Expected non-empty %LOCALAPPDATA%\PCDetectiveX user baseline' }
        Write-NewJson "$attempt\user-before.json" $userBefore
        $un = @(Get-ChildItem -LiteralPath $installed -Filter 'unins*.exe' -File)
        if ($un.Count -ne 1) { throw 'Expected single uninstaller for CleanUninstall' }
        Run-Setup $un[0].FullName @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART',"/LOG=$attempt\clean-uninstall.log") 0
        if (Test-Path -LiteralPath "$installed\pc-detective-x.exe") { throw 'App executable still present after CleanUninstall' }
        $userAfter = Get-ExactFiles $stdData
        Assert-SameFiles $userBefore $userAfter
        Write-NewJson "$attempt\user-after.json" $userAfter
        Record INST-13 removed 'Program Files application cleanly removed when no recovery store exists' @('clean-uninstall.log')
        Record INST-13 userdata '%LOCALAPPDATA%\PCDetectiveX preserved byte-for-byte on clean uninstall' @('user-before.json','user-after.json')
    }
    'SafeMode' {
        if ($env:SAFEBOOT_OPTION -ne 'MINIMAL') { throw "BLOCKED: SafeMode stage requires Windows Safe Mode Minimal (observed SAFEBOOT_OPTION='$($env:SAFEBOOT_OPTION)')" }
        $em = if (Test-Path -LiteralPath $emergency -PathType Leaf) { $emergency } else { "$env:ProgramData\PCDetectiveX\EmergencyRecovery\pcdx-emergency-recovery.exe" }
        if (!(Test-Path -LiteralPath $em -PathType Leaf)) { throw 'Emergency recovery binary unavailable in Safe Mode' }
        $targetStore = if (Test-Path -LiteralPath "$store\recovery-key.v1.dpapi") { $store } else { "$env:ProgramData\PCDetectiveX\HostCanary_VisualAnimation" }
        $beforeSafe = Get-ExactFiles $targetStore
        Assert-SameFiles $beforeSafe $beforeSafe -RequireStore
        $insp = Read-JsonCommand $em @('inspect-v2',$targetStore)
        $dp = Read-JsonCommand $em @('verify-v2-dpapi',$targetStore,'--confirm-vm-dpapi')
        if (!$insp.acl_restrictive_admin_only -or !$dp.dpapi_unseal_ok -or !$dp.read_only -or !$dp.zero_writes_performed) {
            throw 'Safe Mode DPAPI/ACL read-only verification failed'
        }
        Assert-SameFiles $beforeSafe (Get-ExactFiles $targetStore) -RequireStore
        # Remove Safe Mode boot flag cleanly and verify bcdedit /enum no longer lists safeboot!
        & "$env:SystemRoot\System32\bcdedit.exe" /deletevalue '{current}' safeboot | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Failed removing safeboot flag via bcdedit' }
        $bcdEnum = (& "$env:SystemRoot\System32\bcdedit.exe" /enum '{current}' 2>&1) | Out-String
        if ($LASTEXITCODE -ne 0 -or $bcdEnum -match '(?i)\bsafeboot\b') { throw 'safeboot flag still present in BCD after deletevalue!' }
        $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')
        $smNetAudit = Get-SafeModeMinimalNetworkAudit
        Write-NewJson "$attempt\safemode.json" @{safeboot_option=$env:SAFEBOOT_OPTION;boot=$boot;target_store=$targetStore;inspect=$insp;dpapi=$dp;safeboot_removed=$true;network_isolation_audit=$smNetAudit}
        Record VM-13 safe-rollback 'Verified DPAPI/HMAC recovery access in Safe Mode Minimal and cleared safeboot BCD entry' @('safemode.json')
    }
    'PostSafeMode' {
        if (![string]::IsNullOrEmpty($env:SAFEBOOT_OPTION)) { throw "Still booted in Safe Mode ($($env:SAFEBOOT_OPTION)); reboot to Normal Mode first" }
        $safePath = Join-Path $runDir 'SafeMode\safemode.json'
        if (!(Test-Path -LiteralPath $safePath -PathType Leaf)) { throw 'Run SafeMode stage before PostSafeMode' }
        $prev = Get-Content -LiteralPath $safePath -Raw | ConvertFrom-Json
        $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime()
        if ($boot -le [datetime]::Parse($prev.boot).ToUniversalTime()) { throw 'No fresh Normal Mode boot observed after SafeMode stage' }
        $bcdEnum = (& "$env:SystemRoot\System32\bcdedit.exe" /enum '{current}' 2>&1) | Out-String
        if ($LASTEXITCODE -ne 0 -or $bcdEnum -match '(?i)\bsafeboot\b') { throw 'safeboot entry unexpectedly present in Normal Mode BCD' }
        $em = if (Test-Path -LiteralPath $emergency -PathType Leaf) { $emergency } else { "$env:ProgramData\PCDetectiveX\EmergencyRecovery\pcdx-emergency-recovery.exe" }
        $dp = Read-JsonCommand $em @('verify-v2-dpapi',$prev.target_store,'--confirm-vm-dpapi')
        if (!$dp.dpapi_unseal_ok -or !$dp.read_only) { throw 'Post-Safe-Mode DPAPI verification failed' }
        Write-NewJson "$attempt\post-safemode.json" @{normal_boot=$boot.ToString('o');safeboot_absent=$true;dpapi=$dp}
        Record VM-13 normal-boot 'Confirmed clean reboot to Normal Mode with safeboot absent and recovery store intact' @('post-safemode.json')
    }
    'RestorePoints' {
        Verify-Payload
        $res=Read-JsonCommand $sysPs @('-NoProfile','-ExecutionPolicy','Bypass','-File',"$PSScriptRoot\v7_vm_acceptance_harness.ps1",'-Mode','RunLiveVmSuite','-ConfirmDisposableVm')
        Write-NewJson "$attempt\points.json" $res
        $a=@($res.results|Where-Object id -eq 'VM-04')
        $b=@($res.results|Where-Object id -eq 'VM-05')
        if ($a.Count -ne 1 -or $a[0].status -ne 'PASS' -or !$a[0].verified_sequence) {throw 'Restore point not verified; respect Windows cooldown'}
        Record VM-04 new-point $a[0].verified_sequence @('points.json')
        if ($b.Count -ne 1 -or $b[0].status -notin 'PASS_COOLDOWN_DETECTED_FAIL_CLOSED','PASS_COOLDOWN_ERROR_FAIL_CLOSED' -or !$b[0].frequency_policy_unmodified) {throw 'No explicit Windows cooldown proof'}
        Record VM-05 cooldown $b[0].status @('points.json')
    }
    'InstallerRollback' {
        Verify-Payload
        $file=Join-Path $installed 'RELEASE_MANIFEST.json'
        $orig=[IO.File]::ReadAllBytes($file)
        $data=[IO.File]::ReadAllText($file) | ConvertFrom-Json
        $data|Add-Member -NotePropertyName qa_nonce -NotePropertyValue ([guid]::NewGuid().ToString('N'))
        $audit="$env:ProgramData\PCDetectiveX_Audit\v7_install_acl_audit.json"
        $lock=[IO.File]::Open($audit,'Open','Read','None')
        try {
            [IO.File]::WriteAllText($file,($data|ConvertTo-Json -Depth 12))
            $marked=(Get-FileHash -LiteralPath $file).Hash
            Run-Setup $setup @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART',"/LOG=$attempt\rollback.log") 1
            $log=[IO.File]::ReadAllText("$attempt\rollback.log")
            $newHash=$manifest.installed.'RELEASE_MANIFEST.json'
            $overwrite=$log.IndexOf("PCDX:installed-manifest-sha256=$newHash")
            $errorAt=$log.IndexOf('PCDX:postinstall-hardening-failure')
            $restored=$log.IndexOf('PCDX:automatic-upgrade-restore-complete')
            if ($marked -eq $newHash -or $overwrite -lt 0 -or $errorAt -le $overwrite -or $restored -le $errorAt -or (Get-FileHash $file).Hash -ne $marked) {throw 'Inno automatic rollback sequence or prior-marker restoration unproven'}
        } finally { $lock.Dispose(); [IO.File]::WriteAllBytes($file,$orig) }
        Verify-Payload
        Record INST-10 automatic-restore @{prior=$marked;intermediate=$newHash} @('rollback.log')
    }
    'Upgrade' {
        Verify-Payload
        $before=Get-StoreBefore
        $user=Get-ExactFiles $stdData
        if (!$user.Count) {throw 'Expected non-empty standard-user app baseline'}
        foreach($step in 'upgrade','repair') {
            if ($step -eq 'repair') {
                # Preserve executable identity; displace the optimizer only, inside this verified new guest.
                [IO.File]::Move("$installed\pcdx-optimizer.exe","$attempt\optimizer.before")
            }
            Run-Setup $setup @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART',"/LOG=$attempt\$step.log") 0
            Verify-Payload
            Assert-SameFiles $before (Get-ExactFiles $store) -RequireStore
            Assert-SameFiles $user (Get-ExactFiles $stdData)
            if (Test-Path "$env:ProgramData\PCDetectiveX_UpgradeBackup") {throw 'Upgrade backup left behind'}
            Record INST-09 $step 'Payload, ACLs and original data verified' @("$step.log")
        }
        Write-NewJson "$attempt\baseline.json" @{store=$before;user=$user}
        Record INST-09 preserved 'Both operations preserved all files' @('baseline.json')
    }
    'Uninstall' {
        Verify-Payload
        $before=Get-StoreBefore
        $user=Get-ExactFiles $stdData
        Write-NewJson "$attempt\before.json" @{store=$before;user=$user}
        $un=@(Get-ChildItem -LiteralPath $installed -Filter 'unins*.exe' -File)
        if ($un.Count -ne 1) {throw 'Expected a single installed uninstaller'}
        Write-Host 'Launching interactive uninstaller: confirm the Recovery Data preservation warning defaults to safe/No, capture screenshot if reviewing INST-12:warning-default, then approve uninstall.'
        Run-Setup $un[0].FullName @('/NORESTART',"/LOG=$attempt\uninstall.log") 0
        $after=Get-ExactFiles $store
        Assert-SameFiles $before $after -RequireStore
        Assert-SameFiles $user (Get-ExactFiles $stdData)
        if (Test-Path -LiteralPath "$installed\pc-detective-x.exe") {throw 'App still installed'}
        $em=Join-Path $env:ProgramData 'PCDetectiveX\EmergencyRecovery\pcdx-emergency-recovery.exe'
        if ((Get-FileHash -LiteralPath $em).Hash -ne $manifest.installed.'pcdx-emergency-recovery.exe' -or !(Test-Path (Join-Path (Split-Path $em) 'README_EMERGENCY_RECOVERY.txt'))) {throw 'Standalone CLI or README missing or changed'}
        $inspect=Read-JsonCommand $em @('inspect-v2',$store)
        $dp=Read-JsonCommand $em @('verify-v2-dpapi',$store,'--confirm-vm-dpapi')
        if (!$inspect.acl_restrictive_admin_only -or !$dp.dpapi_unseal_ok) {throw 'Post-uninstall recovery verification failed'}
        Assert-SameFiles $before (Get-ExactFiles $store) -RequireStore
        Write-NewJson "$attempt\after.json" @{store=$after;inspection=$inspect;dpapi=$dp}
        foreach ($id in 'INST-12','VM-14') {
            $checks=if ($id -eq 'VM-14') {@('all-four-identical','post-uninstall')} else {@('preserved','standalone')}
            foreach($check in $checks){ Record $id $check 'Compared exact pre/post file sets and ran standalone CLI' @('before.json','after.json','uninstall.log') }
        }
    }
    default { . "$PSScriptRoot\v7_guest_faults.ps1" }
}
