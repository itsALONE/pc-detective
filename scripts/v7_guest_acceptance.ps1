[CmdletBinding()]
param(
    [ValidateSet('PlanOnly','Prepare','MigrateBinding','Gates','PartialInstall','LegacyInstall','Install','Standard','SeparateAdmin','Verify','Gui','SecurityNegatives','RestorePoints','LiveRecovery','Relogin','InstallerRollback','Upgrade','CleanUninstall','Uninstall','Faults','ArmPower','ResumePower','SafeMode','PostSafeMode','Review')]
    [string]$Mode='PlanOnly',
    [switch]$ConfirmDisposableGuest
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
. "$PSScriptRoot\v7_guest_evidence.ps1"
$matrix=Get-GuestMatrix
if ($Mode -eq 'PlanOnly') {
    $matrix.GetEnumerator() | ForEach-Object {[pscustomobject]@{id=$_.Key; required=@($_.Value); status='NOT RUN'}}
    return
}
if (!$ConfirmDisposableGuest) {throw 'BLOCKED: explicit guest authorization required'}
$medium=Split-Path -Parent $PSScriptRoot
$disc=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($medium))
if ($disc.DriveType -ne 'CDRom' -or $disc.VolumeLabel -ne 'PCDX_GUEST_QA') {throw 'BLOCKED: run from the verified read-only acceptance DVD'}
. "$PSScriptRoot\v7_guest_identity.ps1"
. "$PSScriptRoot\game_safety.ps1"
function Assert-Identity {
    $verified=Get-VerifiedAcceptanceGuest
    if (@(Find-ActiveGamesOrAntiCheat).Count) {throw 'BLOCKED: gaming safety gate'}
    if (Get-Variable identity -Scope Script -ErrorAction SilentlyContinue) {
        if ($verified.uuid -ne $identity.uuid -or $verified.run -ne $identity.run -or $verified.sid -ne $identity.sid) {throw 'BLOCKED: guest identity changed'}
    }
    $verified
}
$identity=Assert-Identity
$standard=$Mode -in 'Install','Standard','LegacyInstall','SeparateAdmin'
if ($standard -and ($identity.elevated -or $identity.user -notlike '*\pcdx_user')) {throw 'BLOCKED: sign in as standard local pcdx_user'}
if (!$standard -and (!$identity.elevated -or $identity.user -notlike '*\pcdx_admin')) {throw 'BLOCKED: open an administrator console inside the disposable guest'}
$manifestPath=Join-Path $medium 'media.json'
$manifest=Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
foreach($file in $manifest.files.PSObject.Properties) {
    if ($file.Name -notmatch '^(scripts|payload)/[a-z0-9_.-]+$' -or (Get-FileHash -LiteralPath (Join-Path $medium $file.Name)).Hash -ne $file.Value) {throw 'Acceptance medium integrity error'}
}
$mediaHash=(Get-FileHash -LiteralPath $manifestPath).Hash
$setup=Join-Path $medium 'payload\setup.exe'
$installed=Join-Path $env:ProgramFiles 'PC Detective X'
$store=Join-Path $env:ProgramData 'PCDetectiveX\Recovery'
$stdData='C:\Users\pcdx_user\AppData\Local\PCDetectiveX'
$adminRoot='C:\ProgramData\PCDXGuestQA'
$userRoot=Join-Path $env:LOCALAPPDATA 'PCDXGuestEvidence'
$base=if ($standard) {$userRoot} else {$adminRoot}
$runDir=Join-Path $base $identity.run
$env:PCDX_DISPOSABLE_VM_APPROVED='YES_DISPOSABLE_VM_ONLY'
$sysPs="$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
function New-PrivateDir($path,[switch]$Existing) {
    if (Test-Path -LiteralPath $path) {
        if (!$Existing) {throw "Destination exists: $path"}
    } else {
        $sd=New-Object Security.AccessControl.DirectorySecurity
        $sd.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)')
        $null=[IO.Directory]::CreateDirectory($path,$sd)
    }
    $item=Get-Item -LiteralPath $path -Force
    $acl=Get-Acl -LiteralPath $path
    $priv=@('S-1-5-32-544','S-1-5-18')
    if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or !$acl.AreAccessRulesProtected -or
        $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $priv) {throw 'Invalid guest evidence directory'}
    foreach($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($ace.AccessControlType -eq 'Allow' -and $ace.IdentityReference.Value -notin $priv) {throw 'Untrusted guest evidence ACL'}
    }
}
function Read-JsonCommand($exe,[string[]]$options) {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $raw = @()
    $code = -1
    try {
        $global:LASTEXITCODE = $null
        $raw = @(& $exe @options 2>&1)
        $code = if ($null -ne $LASTEXITCODE) { [int]$LASTEXITCODE } else { -1 }
    } finally {
        $ErrorActionPreference = $prevEap
    }
    $stdoutLines = New-Object Collections.Generic.List[string]
    $stderrLines = New-Object Collections.Generic.List[string]
    foreach ($item in $raw) {
        if ($item -is [Management.Automation.ErrorRecord]) {
            $stderrLines.Add($item.ToString())
        } else {
            $stdoutLines.Add([string]$item)
        }
    }
    $stdoutText = ($stdoutLines -join [Environment]::NewLine).Trim()
    $stderrText = ($stderrLines -join ' | ').Trim()
    if ($code -ne 0) {
        $detail = if ($stderrText) { $stderrText } elseif ($stdoutText) { $stdoutText } else { 'no output captured' }
        if ($detail.Length -gt 800) { $detail = $detail.Substring(0, 800) + '...[truncated]' }
        throw "Command failed ($code): $([IO.Path]::GetFileName($exe)) :: $detail"
    }
    try {
        return ($stdoutText | ConvertFrom-Json -ErrorAction Stop)
    } catch {
        $preview = if ($stdoutText.Length -gt 300) { $stdoutText.Substring(0, 300) + '...' } else { $stdoutText }
        throw "Invalid JSON from $([IO.Path]::GetFileName($exe)): $($_.Exception.Message) :: stdout='$preview' stderr='$stderrText'"
    }
}
$interactiveModes = @('Install','Standard','SeparateAdmin','Gui','LegacyInstall','SecurityNegatives','LiveRecovery','Relogin','Uninstall')
if ($Mode -in $interactiveModes -and (Get-Process -Id $PID).SessionId -eq 0) {
    throw "BLOCKED: Stage '$Mode' requires an interactive desktop session inside the guest VM (cannot run in non-interactive PowerShell Direct Session 0)."
}
$binding=[ordered]@{run=$identity.run;uuid=$identity.uuid;build=$identity.build;media=$mediaHash}
$reviewBinding = $binding
function Invoke-CryptographicBindingMigration {
    if (!(Test-Path -LiteralPath "$runDir\binding.json" -PathType Leaf)) {throw 'BLOCKED: Existing binding.json required for MigrateBinding'}
    New-PrivateDir $adminRoot -Existing
    New-PrivateDir $runDir -Existing
    $saved=Get-Content -LiteralPath "$runDir\binding.json" -Raw | ConvertFrom-Json
    if ($saved.run -cne $binding.run -or $saved.uuid -cne $binding.uuid -or $saved.build -ne $binding.build) {
        throw 'BLOCKED: Guest identity changed; refusing binding migration'
    }
    if (!(Test-Path -LiteralPath $installed -PathType Container)) {
        throw 'BLOCKED: Existing verified installation required before MigrateBinding'
    }
    # Require installed Program Files payload and hardened ACLs to match the new medium 100% BEFORE any migration action.
    $aclObj = Read-JsonCommand $sysPs @('-NoProfile','-ExecutionPolicy','Bypass','-File',"$PSScriptRoot\v7_harden_install_acl.ps1",'-Mode','VerifyOnly','-InstallDir',$installed)
    if ($aclObj.all_compliant -ne $true) { throw 'BLOCKED: Installed ACL verification non-compliant before MigrateBinding' }
    foreach ($p in $manifest.installed.PSObject.Properties) {
        $pPath = Join-Path $installed $p.Name
        if (!(Test-Path -LiteralPath $pPath -PathType Leaf) -or (Get-FileHash -LiteralPath $pPath -Algorithm SHA256).Hash -ne $p.Value) {
            throw "BLOCKED: Installed file mismatch before MigrateBinding: $($p.Name)"
        }
    }
    if ($saved.media -ceq $binding.media) {
        # Safe idempotent retry when Phase C already completed.
        $to16Done = $binding.media.Substring(0, 16)
        $existingMig = @(Get-ChildItem -LiteralPath $runDir -Filter "binding-migration-*-to-$to16Done.json" -File -Force -ErrorAction SilentlyContinue)
        return ([ordered]@{
            already_migrated = $true
            run = $binding.run
            media = $binding.media
            migration_records = @($existingMig | ForEach-Object { $_.Name })
            installed_verified = $true
        } | ConvertTo-Json -Depth 6)
    }
    $supersedesProp = $manifest.PSObject.Properties['supersedes_media_sha256']
    if ($null -eq $supersedesProp -or ([string]$supersedesProp.Value) -cne ([string]$saved.media)) {
        throw "BLOCKED: Mounted medium does not cryptographically supersede saved binding media ($($saved.media))"
    }
    $fromMedia = [string]$saved.media
    $from16 = $fromMedia.Substring(0, 16)
    $to16 = $binding.media.Substring(0, 16)
    $migFileName = "binding-migration-$from16-to-$to16.json"
    $migPath = Join-Path $runDir $migFileName

    # Phase A (deterministic & retry-safe): archive failed zero-check attempts from superseded media
    # and freeze SHA-256 digests of EVERY preserved prior-media receipt so they can NEVER be silently rewritten.
    $userRunPath = Join-Path 'C:\Users\pcdx_user\AppData\Local\PCDXGuestEvidence' $identity.run
    $supRoot = Join-Path $runDir 'superseded-attempts'
    $archivedAttempts = New-Object Collections.ArrayList
    $preservedPrior = New-Object Collections.ArrayList
    foreach ($pair in @(@{src='admin';dir=$runDir}, @{src='user';dir=$userRunPath})) {
        if (!(Test-Path -LiteralPath $pair.dir -PathType Container)) { continue }
        $dirItem = Get-Item -LiteralPath $pair.dir -Force -ErrorAction Stop
        if ($dirItem.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "BLOCKED: Redirected evidence root: $($pair.dir)" }
        foreach ($stDir in @(Get-ChildItem -LiteralPath $pair.dir -Directory -Force | Where-Object { $_.Name -ne 'superseded-attempts' } | Sort-Object Name)) {
            if ($stDir.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "BLOCKED: Redirected stage dir: $($stDir.FullName)" }
            $rPath = Join-Path $stDir.FullName 'receipt.json'
            $sPath = Join-Path $stDir.FullName 'started.json'
            if (!(Test-Path -LiteralPath $rPath -PathType Leaf)) { continue }
            if (!(Test-Path -LiteralPath $sPath -PathType Leaf)) { throw "BLOCKED: Missing started.json beside receipt in $($stDir.FullName)" }
            if (((Get-Item -LiteralPath $rPath -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                ((Get-Item -LiteralPath $sPath -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw "BLOCKED: Redirected receipt file in $($stDir.FullName)"
            }
            $rObj = Get-Content -LiteralPath $rPath -Raw | ConvertFrom-Json -ErrorAction Stop
            if ($rObj.media -cne $fromMedia) { continue }
            # R5_1 formatted the helper's stderr before comparing it. Keep the whole failed
            # directory as evidence and replay all five prior checks on the replacement medium.
            $retryDigestProbe = $pair.src -ceq 'admin' -and $stDir.Name -ceq 'SecurityNegatives' -and
                $fromMedia -ceq '4CF0BC1482533A37632E75022F66595F4E9EDD2DDC09D6658AD29E5638A8BE6D' -and
                $rObj.stage -ceq $stDir.Name -and $rObj.uuid -ceq $binding.uuid -and $rObj.run -ceq $binding.run -and
                $rObj.error -ceq 'Read-only verifier did not reject the worker for the expected digest mismatch'
            if ($retryDigestProbe) {
                $keys = @($rObj.checks | ForEach-Object { "$($_.id)/$($_.check)/$($_.status)" })
                if (($keys -join ',') -cne 'INST-05/hardlink/PASS,INST-14/silent-block/PASS,INST-03/uninstall-gate/PASS,VM-02/junction/PASS,VM-02/acl/PASS') {
                    throw 'BLOCKED: unexpected partial SecurityNegatives receipt'
                }
                foreach ($fixture in 'worker-hardlink-alias.exe','cs2.exe','vm02-jlink') {
                    if (@(Get-ChildItem -LiteralPath $stDir.FullName -Force | Where-Object Name -eq $fixture).Count) {
                        throw "BLOCKED: fixture cleanup incomplete: $fixture"
                    }
                }
            }
            if ($retryDigestProbe -or (-not [string]::IsNullOrWhiteSpace([string]$rObj.error) -and @($rObj.checks).Count -eq 0)) {
                New-PrivateDir $supRoot -Existing
                $dest = Join-Path $supRoot "$($pair.src)-$($stDir.Name)-from-$from16"
                if (Test-Path -LiteralPath $dest) { throw "BLOCKED: Conflicting superseded attempt archive already exists: $dest" }
                Move-Item -LiteralPath $stDir.FullName -Destination $dest
                $null = $archivedAttempts.Add([ordered]@{
                    source = $pair.src
                    stage = $stDir.Name
                    archived_path = $dest
                    receipt_sha256 = (Get-FileHash -LiteralPath (Join-Path $dest 'receipt.json') -Algorithm SHA256).Hash
                    started_sha256 = (Get-FileHash -LiteralPath (Join-Path $dest 'started.json') -Algorithm SHA256).Hash
                    error = [string]$rObj.error
                })
            } else {
                $null = $preservedPrior.Add([ordered]@{
                    source = $pair.src
                    stage = $stDir.Name
                    media = $fromMedia
                    receipt_sha256 = (Get-FileHash -LiteralPath $rPath -Algorithm SHA256).Hash
                    started_sha256 = (Get-FileHash -LiteralPath $sPath -Algorithm SHA256).Hash
                    checks_count = @($rObj.checks).Count
                })
            }
        }
    }
    # If a prior interrupted run already archived a failed attempt to its deterministic path before Phase B, recover its record cleanly!
    if (Test-Path -LiteralPath $supRoot -PathType Container) {
        $alreadyRecorded = @($archivedAttempts | ForEach-Object { $_.archived_path })
        foreach ($archDir in @(Get-ChildItem -LiteralPath $supRoot -Directory -Force -Filter "*-from-$from16" | Sort-Object Name)) {
            if ($archDir.FullName -in $alreadyRecorded) { continue }
            $arPath = Join-Path $archDir.FullName 'receipt.json'
            $asPath = Join-Path $archDir.FullName 'started.json'
            if ((Test-Path -LiteralPath $arPath -PathType Leaf) -and (Test-Path -LiteralPath $asPath -PathType Leaf)) {
                $arObj = Get-Content -LiteralPath $arPath -Raw | ConvertFrom-Json -ErrorAction Stop
                if ($arObj.media -ceq $fromMedia) {
                    $srcKind = if ($archDir.Name -like 'user-*') { 'user' } else { 'admin' }
                    $null = $archivedAttempts.Add([ordered]@{
                        source = $srcKind
                        stage = [string]$arObj.stage
                        archived_path = $archDir.FullName
                        receipt_sha256 = (Get-FileHash -LiteralPath $arPath -Algorithm SHA256).Hash
                        started_sha256 = (Get-FileHash -LiteralPath $asPath -Algorithm SHA256).Hash
                        error = [string]$arObj.error
                    })
                }
            }
        }
    }

    $prevList = New-Object Collections.Generic.List[string]
    if ($saved.PSObject.Properties['previous_media']) {
        foreach ($pm in @($saved.previous_media)) {
            if (-not [string]::IsNullOrWhiteSpace([string]$pm) -and ($prevList -cnotcontains [string]$pm)) {
                $prevList.Add([string]$pm)
            }
        }
    }
    if ($prevList -cnotcontains $fromMedia) { $prevList.Add($fromMedia) }
    $migratedUtc = [datetime]::UtcNow.ToString('o')

    # Phase B (crash-safe atomic write of immutable migration record, recoverable if interrupted before Phase C)
    if (Test-Path -LiteralPath $migPath -PathType Leaf) {
        $migrationRecord = Get-Content -LiteralPath $migPath -Raw | ConvertFrom-Json -ErrorAction Stop
        if ($migrationRecord.schema -ne 1 -or $migrationRecord.run -cne $binding.run -or $migrationRecord.uuid -cne $binding.uuid -or
            $migrationRecord.from_media -cne $fromMedia -or $migrationRecord.to_media -cne $binding.media -or
            $migrationRecord.installer_sha256 -cne [string]$manifest.installer_sha256) {
            throw "BLOCKED: Existing migration record '$migFileName' does not match current migration parameters"
        }
        $migratedUtc = [string]$migrationRecord.migrated_utc
    } else {
        $migrationRecord = [ordered]@{
            schema = 1
            run = $binding.run
            uuid = $binding.uuid
            build = $binding.build
            from_media = $fromMedia
            to_media = $binding.media
            installer_sha256 = [string]$manifest.installer_sha256
            reason = if ($manifest.PSObject.Properties['supersedes_reason']) { [string]$manifest.supersedes_reason } else { 'QA-script-only update' }
            migrated_utc = $migratedUtc
            preserved_prior_receipts = @($preservedPrior.ToArray())
            archived_failed_attempts = @($archivedAttempts.ToArray())
        }
        $migTmp = "$migPath.tmp"
        if (Test-Path -LiteralPath $migTmp) { Remove-Item -LiteralPath $migTmp -Force }
        $mBytes = [Text.Encoding]::UTF8.GetBytes(($migrationRecord | ConvertTo-Json -Depth 10))
        $mf = [IO.File]::Open($migTmp, 'CreateNew', 'Write', 'None')
        try { $mf.Write($mBytes, 0, $mBytes.Length); $mf.Flush($true) } finally { $mf.Dispose() }
        [IO.File]::Move($migTmp, $migPath)
    }

    # Phase C (crash-safe flushed atomic replacement of binding.json)
    $newBinding = [ordered]@{
        run = $binding.run
        uuid = $binding.uuid
        build = $binding.build
        media = $binding.media
        previous_media = @($prevList.ToArray())
        migrated_utc = $migratedUtc
    }
    $tmpBinding = "$runDir\binding.json.tmp"
    if (Test-Path -LiteralPath $tmpBinding) { Remove-Item -LiteralPath $tmpBinding -Force }
    $bBytes = [Text.Encoding]::UTF8.GetBytes(($newBinding | ConvertTo-Json -Depth 10))
    $bf = [IO.File]::Open($tmpBinding, 'CreateNew', 'Write', 'None')
    try { $bf.Write($bBytes, 0, $bBytes.Length); $bf.Flush($true) } finally { $bf.Dispose() }
    [IO.File]::Replace($tmpBinding, "$runDir\binding.json", [Management.Automation.Language.NullString]::Value)
    return ($migrationRecord | ConvertTo-Json -Depth 8)
}

if ($Mode -eq 'Prepare') {
    if ((Test-Path -LiteralPath $installed) -or (Test-Path -LiteralPath $store) -or (Test-Path -LiteralPath "$env:ProgramData\PCDetectiveX_UpgradeBackup")) {throw 'Fresh guest required'}
    New-PrivateDir $adminRoot -Existing
    New-PrivateDir $runDir
    Write-NewJson "$runDir\binding.json" $binding
} elseif ($Mode -eq 'MigrateBinding') {
    Write-Output (Invoke-CryptographicBindingMigration)
    return
} elseif ($standard) {
    $null=[IO.Directory]::CreateDirectory($runDir)
} else {
    if (!(Test-Path -LiteralPath "$runDir\binding.json" -PathType Leaf)) {throw 'Prepare the clean guest first'}
    New-PrivateDir $adminRoot -Existing
    New-PrivateDir $runDir -Existing
    $saved=Get-Content -LiteralPath "$runDir\binding.json" -Raw | ConvertFrom-Json
    # In genuine kernel-verified Safe Mode Minimal, allow cryptographic QA-script-only superseding migration inline
    # (verifying 100% ACLs, 100% installed binary hashes, and supersedes_media_sha256) so an active Safe Mode session
    # can hot-swap a QA-script-only DVD without restarting Safe Mode.
    if ($Mode -eq 'SafeMode' -and (Test-SafeModeMinimalKernel) -and $saved.media -cne $binding.media) {
        $supProp = $manifest.PSObject.Properties['supersedes_media_sha256']
        if ($null -ne $supProp -and ([string]$supProp.Value) -ceq ([string]$saved.media)) {
            $null = Invoke-CryptographicBindingMigration
            $saved = Get-Content -LiteralPath "$runDir\binding.json" -Raw | ConvertFrom-Json
        }
    }
    foreach($k in $binding.Keys) {if ($saved.$k -ne $binding[$k]) {throw 'Guest binding changed'}}
    if ($saved.PSObject.Properties['previous_media']) {
        $reviewBinding = [ordered]@{
            run = $binding.run; uuid = $binding.uuid; build = $binding.build; media = $binding.media
            previous_media = @($saved.previous_media)
        }
    }
}
if ($Mode -eq 'Review') {
    . "$PSScriptRoot\v7_guest_review.ps1"
    return
}
if ($Mode -in 'LiveRecovery','RestorePoints') {
    . "$PSScriptRoot\v7_guest_review.ps1"
    $report = Invoke-GuestEvidenceReview -AdminRunDir $runDir -ExpectedBinding $reviewBinding -UserRunDir (Join-Path 'C:\Users\pcdx_user\AppData\Local\PCDXGuestEvidence' $identity.run)
    $security = @($report.receipts | Where-Object { $_.stage -ceq 'SecurityNegatives' })
    if ($security.Count -ne 1 -or $security[0].source -cne 'admin' -or $security[0].error -or $security[0].sid -cne $identity.sid) {
        throw 'BLOCKED: a completed administrator SecurityNegatives receipt is required'
    }
    $required = 'INST-05/hardlink','INST-14/silent-block','INST-03/uninstall-gate','VM-02/junction','VM-02/acl','VM-02/tamper','VM-06/vss-off','VM-06/protection-off','VM-06/unchanged'
    $rows = foreach ($scenario in $report.scenarios) {
        foreach ($observation in $scenario.observations) {
            if ($observation.source -ceq 'stage:SecurityNegatives') {
                [pscustomobject]@{id="$($scenario.id)/$($observation.check)";status=$observation.status}
            }
        }
    }
    Assert-ExactRows $rows $required
}
$attempt=Join-Path $runDir $Mode
if ([IO.Directory]::Exists($attempt)) {throw 'Stage already started. Preserve evidence and review before retrying from a fresh checkpoint.'}
$null=[IO.Directory]::CreateDirectory($attempt)
$started=[datetime]::UtcNow.ToString('o')
Write-NewJson "$attempt\started.json" ([ordered]@{identity=$identity;stage=$Mode;started=$started;media=$mediaHash})
$observed=New-Object Collections.ArrayList
function Record($id,$check,$detail,[string[]]$attachments=@()) {
    if ($id -notin $matrix.Keys -or $check -notin @($matrix[$id])) {throw 'Unknown acceptance check'}
    $hashes=[ordered]@{}
    foreach($name in $attachments) {
        $hash=(Get-FileHash -LiteralPath (Join-Path $attempt $name)).Hash
        Test-EvidenceFile $attempt $name $hash
        $hashes[$name]=$hash
    }
    $null=$observed.Add([ordered]@{id=$id;check=$check;status='PASS';detail=$detail;attachments=$hashes})
}
function Run-Setup($file,[string[]]$options,[int]$expected) {
    $null=Assert-Identity
    $p=Start-Process -FilePath $file -ArgumentList $options -PassThru
    if (!$p.WaitForExit(900000)) {throw 'Installer timeout. Inspect the guest before continuing.'}
    if ($p.ExitCode -ne $expected) {throw "Installer exit $($p.ExitCode), expected $expected"}
}
function Verify-Payload {
    $acl=Read-JsonCommand $sysPs @('-NoProfile','-ExecutionPolicy','Bypass','-File',"$PSScriptRoot\v7_harden_install_acl.ps1",'-Mode','VerifyOnly','-InstallDir',$installed)
    if ($acl.all_compliant -ne $true) {throw 'Installed ACL verification failed'}
    foreach($p in $manifest.installed.PSObject.Properties) {
        if ((Get-FileHash -LiteralPath (Join-Path $installed $p.Name)).Hash -ne $p.Value) {throw "Installed file differs: $($p.Name)"}
    }
}
$err=$null
try {
    . "$PSScriptRoot\v7_guest_stages.ps1"
} catch {
    $err=$_.Exception.Message
    throw
} finally {
    Write-NewJson "$attempt\receipt.json" ([ordered]@{schema=1;run=$identity.run;uuid=$identity.uuid;media=$mediaHash;stage=$Mode;sid=$identity.sid;role=$identity.user;started=$started;ended=[datetime]::UtcNow.ToString('o');error=$err;checks=@($observed.ToArray())})
}
