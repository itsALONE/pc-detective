[CmdletBinding()]
param(
    [ValidateSet('PlanOnly','Prepare','Gates','PartialInstall','LegacyInstall','Install','Standard','SeparateAdmin','Verify','Gui','SecurityNegatives','RestorePoints','LiveRecovery','Relogin','InstallerRollback','Upgrade','CleanUninstall','Uninstall','Faults','ArmPower','ResumePower','SafeMode','PostSafeMode','Review')]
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
$binding=[ordered]@{run=$identity.run;uuid=$identity.uuid;build=$identity.build;media=$mediaHash}
if ($Mode -eq 'Prepare') {
    if ((Test-Path -LiteralPath $installed) -or (Test-Path -LiteralPath $store) -or (Test-Path -LiteralPath "$env:ProgramData\PCDetectiveX_UpgradeBackup")) {throw 'Fresh guest required'}
    New-PrivateDir $adminRoot -Existing
    New-PrivateDir $runDir
    Write-NewJson "$runDir\binding.json" $binding
} elseif ($standard) {
    $null=[IO.Directory]::CreateDirectory($runDir)
} else {
    if (!(Test-Path -LiteralPath "$runDir\binding.json" -PathType Leaf)) {throw 'Prepare the clean guest first'}
    New-PrivateDir $adminRoot -Existing
    New-PrivateDir $runDir -Existing
    $saved=Get-Content -LiteralPath "$runDir\binding.json" -Raw | ConvertFrom-Json
    foreach($k in $binding.Keys) {if ($saved.$k -ne $binding[$k]) {throw 'Guest binding changed'}}
}
if ($Mode -eq 'Review') {
    . "$PSScriptRoot\v7_guest_review.ps1"
    return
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
function Read-JsonCommand($exe,[string[]]$options) {
    $data=& $exe @options
    if ($LASTEXITCODE -ne 0) {throw "Command failed ($LASTEXITCODE): $([IO.Path]::GetFileName($exe))"}
    ($data -join [Environment]::NewLine) | ConvertFrom-Json -ErrorAction Stop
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
