<#
.SYNOPSIS
    PC DETECTIVE X V7.0 — Resumable, Idempotent Hyper-V PowerShell Direct Setup & Phase 5A Validation (`PCDX-WIN11-TEST`).

.DESCRIPTION
    Fully audited PowerShell 5.1 StrictMode-safe orchestrator:
    - Zero pipeline pollution: helper functions NEVER call Write-Output for logging (use Write-Host / Write-Warning)
      and validate exact return types (`[PSCredential]`, `[SecureString]`, `[hashtable]`).
    - Explicit handling of null/cancelled credentials, bare/host-prefixed/guest-qualified/local username formats,
      and full original-exception preservation (zero secondary PropertyNotFoundStrict masking).
    - Uses `System.Diagnostics.Process` (`Invoke-NativeChecked` with async stdout/stderr) for ALL native CLI tools.
    - Explicit Win32 `LsaAddAccountRights(SeBatchLogonRight)` + `LogonUserW(LOGON32_LOGON_BATCH)` pre-check,
      unique `RunId`, `started.json` ack, separate Startup (`60s`) & Execution (`45m`) timeouts, lightweight
      standard-user smoke test (`IsAdmin=False`) before full Phase 5A suite, and full failure diagnostic preservation.
    - 100% resumable & idempotent across accounts, toolchain, verified source tree, and MIT PresentMon test asset.
    - Supports `-Mode LibraryOnly` for direct regression testing of production functions under `Set-StrictMode -Version Latest`.
#>
[CmdletBinding()]
param(
    [ValidateSet('PlanOnly', 'LibraryOnly', 'TestPsDirectOnly', 'ExecuteGuestSetup')]
    [string]$Mode = 'PlanOnly',

    [string]$VmName = 'PCDX-WIN11-TEST',

    [string]$ExpectedCleanCheckpointName = '01_CLEAN_WIN11',

    [string]$ExpectedCleanCheckpointId = '43257d72-b5cd-472f-95d8-a45fdced7e45',

    [string]$DevReadyCheckpointName = '02_DEV_READY_PHASE5A',

    [string]$SanitizedArchivePath = '',

    [string]$ExpectedArchiveSha256 = '',

    [switch]$BuildSanitizedArchiveFromHead,

    [switch]$Resume,

    [switch]$AutoResetGuestUserPassword,

    [string]$ReportPath = 'C:\PCDX\VMs\PCDX-WIN11-TEST_phase5a_guest_report.json',

    [string]$FailureDiagPath = 'C:\PCDX\VMs\PCDX-WIN11-TEST_phase5a_failure_diag.json',

    [string]$DiagPath = 'C:\PCDX\VMs\PCDX-WIN11-TEST_host_elevated_diag.json'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir
$GameSafetyScript = Join-Path $ScriptDir 'game_safety.ps1'

if (-not (Test-Path $GameSafetyScript)) {
    throw "Missing required gaming safety helper: $GameSafetyScript"
}
. $GameSafetyScript

function Invoke-NativeChecked {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string]$Arguments = '',
        [string]$WorkingDirectory = '',
        [hashtable]$EnvVars = @{},
        [int[]]$AllowedExitCodes = @(0)
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = $Arguments
    if ($WorkingDirectory) { $psi.WorkingDirectory = $WorkingDirectory }
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    foreach ($k in $EnvVars.Keys) {
        $psi.EnvironmentVariables[$k] = [string]$EnvVars[$k]
    }
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()
    $outT = $proc.StandardOutput.ReadToEndAsync()
    $errT = $proc.StandardError.ReadToEndAsync()
    $proc.WaitForExit()
    $stdout = $outT.GetAwaiter().GetResult()
    $stderr = $errT.GetAwaiter().GetResult()
    if ($AllowedExitCodes -notcontains $proc.ExitCode) {
        $errTail = (($stderr -split "`r?`n") | Select-Object -Last 35) -join "`n"
        $outTail = (($stdout -split "`r?`n") | Select-Object -Last 25) -join "`n"
        throw "Native command '$FilePath $Arguments' failed (ExitCode=$($proc.ExitCode)).`nSTDERR:`n$errTail`nSTDOUT:`n$outTail"
    }
    return [ordered]@{ ExitCode = $proc.ExitCode; StdOut = $stdout.Trim(); StdErr = $stderr.Trim() }
}

function Normalize-GuestCredential {
    [OutputType([System.Management.Automation.PSCredential])]
    param(
        [AllowNull()][object]$Cred,
        [string]$HostComputerName = $env:COMPUTERNAME
    )
    if ($null -eq $Cred) {
        throw 'CredentialCancelled: Credential entry was cancelled or null.'
    }
    if ($Cred -isnot [System.Management.Automation.PSCredential]) {
        throw "InvalidCredentialType: Expected PSCredential, received '$($Cred.GetType().FullName)'."
    }
    $rawUser = if ($null -ne $Cred.UserName) { $Cred.UserName.Trim() } else { '' }
    if ([string]::IsNullOrWhiteSpace($rawUser)) {
        throw 'InvalidCredential: Username cannot be empty.'
    }
    if ($null -eq $Cred.Password -or $Cred.Password.Length -eq 0) {
        throw "BlankPasswordNotAllowed: Password for '$rawUser' cannot be empty (Windows LimitBlankPasswordUse blocks blank passwords over PowerShell Direct)."
    }

    $hostPrefix = "$HostComputerName\"
    $normalized = $rawUser
    if ($rawUser.StartsWith($hostPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        $suffix = $rawUser.Substring($hostPrefix.Length).Trim()
        if ([string]::IsNullOrWhiteSpace($suffix)) {
            throw "InvalidCredential: Username '$rawUser' has no account name after host prefix."
        }
        $normalized = '.\' + $suffix
    } elseif ($rawUser -notmatch '[\\@]') {
        $normalized = '.\' + $rawUser
    }

    if ($normalized -ne $rawUser) {
        # IMPORTANT: Use Write-Host (NEVER Write-Output!) so the return pipeline contains ONLY the single PSCredential!
        Write-Host "NOTE: Normalized guest username '$rawUser' -> '$normalized' for PowerShell Direct." -ForegroundColor DarkCyan
    }
    $resultCred = New-Object System.Management.Automation.PSCredential($normalized, $Cred.Password)
    return ,$resultCred
}

function New-StrongRandomSecurePassword {
    [OutputType([System.Security.SecureString])]
    param([int]$Length = 28)
    if ($Length -lt 16) { throw 'Password length must be >= 16 characters.' }
    $rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
    try {
        $upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ'
        $lower = 'abcdefghijkmnopqrstuvwxyz'
        $digits = '23456789'
        $syms = '!@#%^&*()-_=+'
        $all = $upper + $lower + $digits + $syms
        $chars = New-Object System.Collections.Generic.List[char]
        foreach ($pool in @($upper, $lower, $digits, $syms)) {
            $b = New-Object byte[] 4
            $rng.GetBytes($b)
            $idx = [int]([BitConverter]::ToUInt32($b, 0) % $pool.Length)
            $chars.Add($pool[$idx])
        }
        for ($i = $chars.Count; $i -lt $Length; $i++) {
            $b = New-Object byte[] 4
            $rng.GetBytes($b)
            $idx = [int]([BitConverter]::ToUInt32($b, 0) % $all.Length)
            $chars.Add($all[$idx])
        }
        for ($i = $chars.Count - 1; $i -gt 0; $i--) {
            $b = New-Object byte[] 4
            $rng.GetBytes($b)
            $j = [int]([BitConverter]::ToUInt32($b, 0) % ($i + 1))
            $tmp = $chars[$i]; $chars[$i] = $chars[$j]; $chars[$j] = $tmp
        }
        $sec = New-Object System.Security.SecureString
        foreach ($ch in $chars) { $sec.AppendChar($ch) }
        $sec.MakeReadOnly()
        $chars.Clear()
        return ,$sec
    } finally {
        $rng.Dispose()
    }
}

function Connect-GuestPowerShellDirect {
    param(
        [Parameter(Mandatory = $true)][string]$TargetVmName,
        [Parameter(Mandatory = $true)][string]$GuestHostLabel,
        [Parameter(Mandatory = $true)][scriptblock]$PromptCredential,
        [Parameter(Mandatory = $true)][scriptblock]$OpenSession,
        [Parameter(Mandatory = $true)][scriptblock]$StageHelper,
        [Parameter(Mandatory = $true)][scriptblock]$WaitContinue,
        [string]$HostComputerName = $env:COMPUTERNAME,
        [int]$MaxAttempts = 2
    )
    $session = $null
    $finalCred = $null
    $stagedHelper = $false
    $gsiOriginallyEnabled = $null
    $lastErrorMsg = ''

    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        $rawCred = $null
        try {
            $rawCred = & $PromptCredential $TargetVmName $GuestHostLabel $attempt
        } catch {
            throw "CredentialCancelled: Guest credential prompt failed or was cancelled ($($_.Exception.Message))."
        }

        if ($null -eq $rawCred) {
            throw 'CredentialCancelled: User cancelled the guest administrator credential prompt.'
        }

        $guestCred = Normalize-GuestCredential -Cred $rawCred -HostComputerName $HostComputerName
        if ($null -eq $guestCred -or $guestCred -isnot [System.Management.Automation.PSCredential]) {
            throw 'InvalidCredentialType: Normalize-GuestCredential did not return a single PSCredential object.'
        }
        $credUserLabel = [string]$guestCred.UserName

        try {
            $session = & $OpenSession $TargetVmName $guestCred
            if ($null -eq $session) {
                throw "OpenSession returned null for '$credUserLabel' on VM '$TargetVmName'."
            }
            $finalCred = $guestCred
            break
        } catch {
            # Capture original exception FIRST so logging can NEVER mask it!
            $origMessage = $_.Exception.Message
            $lastErrorMsg = $origMessage
            Write-Warning "Attempt $attempt/$MaxAttempts failed for '$credUserLabel' on '$TargetVmName': $origMessage"

            if ($attempt -ge $MaxAttempts) {
                throw "PowerShell Direct authentication failed after $MaxAttempts attempts for '$credUserLabel' on '$TargetVmName'. Last error: $origMessage"
            }

            if (-not $stagedHelper) {
                $gsiOriginallyEnabled = & $StageHelper $TargetVmName
                $stagedHelper = $true
                Write-Host 'Placed Create_Guest_pcdx_admin.cmd on the VM desktop. Double-click it inside the VM, set the password, then press Enter.' -ForegroundColor Yellow
                [void](& $WaitContinue)
            }
        }
    }

    if ($null -eq $session) {
        throw "Unable to establish PowerShell Direct session on '$TargetVmName'. Last error: $lastErrorMsg"
    }

    return [ordered]@{
        session = $session
        credential = $finalCred
        authenticated_username = [string]$finalCred.UserName
        staged_desktop_helper = $stagedHelper
        gsi_originally_enabled = $gsiOriginallyEnabled
    }
}

function Get-HyperVKvpGuestInfo {
    param([string]$TargetVmName)
    $info = [ordered]@{}
    try {
        $vmObj = Get-CimInstance -Namespace root\virtualization\v2 -ClassName Msvm_ComputerSystem -Filter "ElementName='$TargetVmName'" -ErrorAction Stop
        $kvp = Get-CimAssociatedInstance -InputObject $vmObj -ResultClassName Msvm_KvpExchangeComponent -ErrorAction Stop | Select-Object -First 1
        if ($kvp -and $kvp.GuestIntrinsicExchangeItems) {
            foreach ($xmlStr in @($kvp.GuestIntrinsicExchangeItems)) {
                $doc = [xml]$xmlStr
                $nameNode = $doc.SelectSingleNode("//PROPERTY[@NAME='Name']/VALUE")
                $dataNode = $doc.SelectSingleNode("//PROPERTY[@NAME='Data']/VALUE")
                if ($nameNode -and $dataNode) {
                    $info[$nameNode.InnerText] = $dataNode.InnerText
                }
            }
        }
    } catch {
        $info['kvp_error'] = $_.Exception.Message
    }
    return $info
}

function Get-OrderedValueOrNull {
    param([object]$Dict, [string]$Key)
    if ($null -ne $Dict -and $Dict.Contains($Key)) { return $Dict[$Key] }
    return $null
}

function Stage-OneClickGuestAdminHelper {
    [OutputType([bool])]
    param([string]$TargetVmName)
    $gsi = Get-VMIntegrationService -VMName $TargetVmName -Name 'Guest Service Interface' -ErrorAction Stop
    $wasEnabled = [bool]$gsi.Enabled
    if (-not $wasEnabled) {
        Enable-VMIntegrationService -VMName $TargetVmName -Name 'Guest Service Interface' | Out-Null
        Start-Sleep -Seconds 3
    }

    $tmpDir = Join-Path $env:TEMP ('pcdx_guest_helper_' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
    try {
        $psPath = Join-Path $tmpDir 'create_guest_pcdx_admin.ps1'
        $cmdPath = Join-Path $tmpDir 'Create_Guest_pcdx_admin.cmd'

        $psBody = @'
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$cs = Get-CimInstance Win32_ComputerSystem
$vmParam = Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters' -Name VirtualMachineName -ErrorAction SilentlyContinue
if ($cs.Manufacturer -ne 'Microsoft Corporation' -or $cs.Model -ne 'Virtual Machine' -or $vmParam -ne 'PCDX-WIN11-TEST') {
    Write-Host "BLOCKED: This helper runs ONLY inside VM PCDX-WIN11-TEST." -ForegroundColor Red
    Pause
    exit 1
}
do {
    $pw1 = Read-Host 'Enter a strong non-empty local password for .\pcdx_admin' -AsSecureString
    $pw2 = Read-Host 'Confirm password for .\pcdx_admin' -AsSecureString
    $b1 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($pw1)
    $b2 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($pw2)
    try {
        $s1 = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b1)
        $s2 = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b2)
        $ok = (-not [string]::IsNullOrEmpty($s1)) -and ($s1 -ceq $s2)
        if (-not $ok) { Write-Host 'Passwords did not match or were empty. Try again.' -ForegroundColor Yellow }
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b1)
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b2)
    }
} while (-not $ok)

if (-not (Get-LocalUser -Name 'pcdx_admin' -ErrorAction SilentlyContinue)) {
    New-LocalUser -Name 'pcdx_admin' -Password $pw1 -FullName 'PCDX Guest Admin' -PasswordNeverExpires:$false | Out-Null
} else {
    Set-LocalUser -Name 'pcdx_admin' -Password $pw1 | Out-Null
    Enable-LocalUser -Name 'pcdx_admin' | Out-Null
}
Add-LocalGroupMember -SID 'S-1-5-32-544' -Member 'pcdx_admin' -ErrorAction SilentlyContinue | Out-Null
$svc = Get-Service -Name 'vmicvmsession' -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -ne 'Running') { Start-Service -Name 'vmicvmsession' -ErrorAction SilentlyContinue | Out-Null }
Write-Host "SUCCESS: Local admin '.\pcdx_admin' is ready inside guest '$env:COMPUTERNAME'!" -ForegroundColor Green
Pause
'@
        $cmdBody = @'
@echo off
powershell.exe -NoProfile -Command "Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File C:\PCDX_TRANSFER\create_guest_pcdx_admin.ps1'"
'@
        $psBody | Set-Content -Path $psPath -Encoding UTF8
        $cmdBody | Set-Content -Path $cmdPath -Encoding ASCII

        Copy-VMFile -VMName $TargetVmName -SourcePath $psPath -DestinationPath 'C:\PCDX_TRANSFER\create_guest_pcdx_admin.ps1' -FileSource Host -CreateFullPath -Force | Out-Null
        Copy-VMFile -VMName $TargetVmName -SourcePath $cmdPath -DestinationPath 'C:\Users\Public\Desktop\Create_Guest_pcdx_admin.cmd' -FileSource Host -CreateFullPath -Force | Out-Null
        return [bool]$wasEnabled
    } finally {
        Remove-Item -Path $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function New-SanitizedSourceZipFromHead {
    param(
        [string]$RepoPath,
        [string]$OutZipPath
    )
    $head = (git -C $RepoPath rev-parse HEAD).Trim()
    $tracked = @(& git -C $RepoPath ls-files)
    if ($LASTEXITCODE -ne 0 -or $tracked.Count -eq 0) {
        throw 'Failed to enumerate tracked source files via git ls-files.'
    }
    $cleanFiles = @(
        $tracked | Where-Object {
            ($_ -eq 'tools/PresentMon/PresentMon-2.6.0-x64.exe') -or (
                $_ -notmatch '(?i)(^|/)(artifacts|PC_DETECTIVE_X_FULL_AUDIT|dist|target|audit_logs|user_settings_and_data)/' -and
                $_ -notmatch '(?i)\.(png|jpg|jpeg|bmp|log|zip|exe|dll|bin|redb|ring|pcdxs)$'
            )
        }
    )
    $stage = Join-Path $env:TEMP ('pcdx_sanitized_stage_' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $stage -Force | Out-Null
    try {
        foreach ($rel in $cleanFiles) {
            $src = Join-Path $RepoPath ($rel -replace '/', '\')
            if (Test-Path -LiteralPath $src -PathType Leaf) {
                $dst = Join-Path $stage ($rel -replace '/', '\')
                $parent = Split-Path -Parent $dst
                if (-not (Test-Path -LiteralPath $parent)) {
                    New-Item -ItemType Directory -Path $parent -Force | Out-Null
                }
                Copy-Item -LiteralPath $src -Destination $dst -Force | Out-Null
            }
        }
        if (Test-Path -LiteralPath $OutZipPath) {
            Remove-Item -LiteralPath $OutZipPath -Force | Out-Null
        }
        $outParent = Split-Path -Parent $OutZipPath
        if (-not (Test-Path -LiteralPath $outParent)) {
            New-Item -ItemType Directory -Path $outParent -Force | Out-Null
        }
        Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $OutZipPath -CompressionLevel Optimal
        $sha = (Get-FileHash -Path $OutZipPath -Algorithm SHA256).Hash
        return [ordered]@{
            path = $OutZipPath
            head_commit = $head
            file_count = $cleanFiles.Count
            sha256 = $sha
            git_history_excluded = $true
            personal_data_excluded = $true
        }
    } finally {
        Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if ($Mode -eq 'LibraryOnly') {
    # Dot-sourced by automated regression test suite (zero side effects!)
    return
}

if ($Mode -eq 'PlanOnly') {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    $defaultZip = 'C:\PCDX\VMs\Transfer_Sanitized\pcdx_v7_phase5a_sanitized.zip'
    $plan = [ordered]@{
        schema_version = 6
        mode = 'PlanOnly'
        resume_mode = [bool]$Resume
        auto_reset_guest_user_password = [bool]$AutoResetGuestUserPassword
        zero_writes_performed = $true
        vm_name = $VmName
        audited_invariants = @(
            'Normalize-GuestCredential returns strictly a single PSCredential (zero Write-Output pipeline pollution)',
            'Connect-GuestPowerShellDirect validates credential types, handles Cancel/null cleanly, and preserves original exceptions',
            'All deserialized remote arrays wrapped in @(...) for PowerShell 5.1 Set-StrictMode -Version Latest safety',
            'Win32 LsaAddAccountRights(SeBatchLogonRight) + LogonUserW(LOGON32_LOGON_BATCH) pre-check',
            'Unique RunId + started.json ack + separate Startup (60s) & Execution (45m) timeouts + smoke test before full Phase 5A suite',
            'Full diagnostic evidence preserved on failure as plain JSON strings'
        )
        existing_sanitized_zip_present = (Test-Path $defaultZip)
        expected_clean_checkpoint = [ordered]@{
            name = $ExpectedCleanCheckpointName
            id = $ExpectedCleanCheckpointId
            recreate_if_present = $false
        }
        target_dev_checkpoint = $DevReadyCheckpointName
        real_write_vm_acceptance_started = $false
        host_is_admin = [bool]$p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        report_path = $ReportPath
        failure_diag_path = $FailureDiagPath
    }
    Write-Output ($plan | ConvertTo-Json -Depth 6)
    exit 0
}

# 1. Fail-closed elevation check FIRST
if (-not (Test-IsElevated)) {
    throw "BLOCKED: -Mode $Mode requires an Elevated Administrator PowerShell session for Hyper-V PowerShell Direct."
}

# 2. Fail-closed gaming & anti-cheat safety check BEFORE heavy VM operations
if ($Mode -eq 'ExecuteGuestSetup') {
    $activeGames = @(Find-ActiveGamesOrAntiCheat)
    if ($activeGames.Count -gt 0) {
        throw "BLOCKED (GAMING SAFETY GATE): Active game/anti-cheat detected ($($activeGames -join ', ')). Close all games and retry."
    }
}

Import-Module Hyper-V -ErrorAction Stop

# 3. Verify VM running, Heartbeat, Hyper-V KVP guest identity & `01_CLEAN_WIN11` checkpoint
$vm = Get-VM -Name $VmName -ErrorAction Stop
if ($vm.State -ne 'Running') {
    throw "BLOCKED: VM '$VmName' is in state '$($vm.State)'. Start '$VmName' first."
}
$intSvcs = @(Get-VMIntegrationService -VMName $VmName | ForEach-Object {
    [ordered]@{ name = [string]$_.Name; enabled = [bool]$_.Enabled; status = [string]$_.PrimaryStatusDescription }
})
$kvpInfo = Get-HyperVKvpGuestInfo -TargetVmName $VmName
$kvpFqdn = Get-OrderedValueOrNull -Dict $kvpInfo -Key 'FullyQualifiedDomainName'
$kvpOs = Get-OrderedValueOrNull -Dict $kvpInfo -Key 'OSName'
$kvpOsVer = Get-OrderedValueOrNull -Dict $kvpInfo -Key 'OSVersion'

$snaps = @(Get-VMSnapshot -VMName $VmName -ErrorAction Stop)
$cleanSnap = $snaps | Where-Object {
    $_.Name -eq $ExpectedCleanCheckpointName -or ($_.Id.ToString() -eq $ExpectedCleanCheckpointId)
} | Select-Object -First 1
if (-not $cleanSnap) {
    throw "BLOCKED: Expected clean checkpoint '$ExpectedCleanCheckpointName' ($ExpectedCleanCheckpointId) not found on '$VmName'."
}

$hostDiag = [ordered]@{
    timestamp_utc = (Get-Date).ToUniversalTime().ToString('o')
    vm_name = [string]$vm.Name
    vm_state = [string]$vm.State
    vm_uptime = [string]$vm.Uptime
    verified_clean_checkpoint = [ordered]@{ name = [string]$cleanSnap.Name; id = $cleanSnap.Id.ToString() }
    kvp_guest_fqdn = $kvpFqdn
    kvp_guest_os = $kvpOs
    kvp_guest_os_version = $kvpOsVer
    integration_services = $intSvcs
    resume_requested = [bool]$Resume
}
$hostDiag | ConvertTo-Json -Depth 6 | Set-Content -Path $DiagPath -Encoding UTF8
Write-Host "VERIFIED VM: $($vm.Name) | Guest=$kvpFqdn | OS=$kvpOsVer | Checkpoint=$($cleanSnap.Name)" -ForegroundColor Cyan

# 4. Resolve & verify sanitized archive
$archiveMeta = $null
if ($Mode -eq 'ExecuteGuestSetup') {
    $defaultZip = 'C:\PCDX\VMs\Transfer_Sanitized\pcdx_v7_phase5a_sanitized.zip'
    if ($SanitizedArchivePath) {
        if (-not (Test-Path -LiteralPath $SanitizedArchivePath -PathType Leaf)) {
            throw "BLOCKED: Specified sanitized archive not found: $SanitizedArchivePath"
        }
        $actualSha = (Get-FileHash -Path $SanitizedArchivePath -Algorithm SHA256).Hash
        if ($ExpectedArchiveSha256 -and ($actualSha -ne $ExpectedArchiveSha256.ToUpperInvariant())) {
            throw "BLOCKED: Sanitized archive SHA-256 mismatch! Expected=$ExpectedArchiveSha256 Actual=$actualSha"
        }
        $archiveMeta = [ordered]@{ path = (Resolve-Path $SanitizedArchivePath).Path; sha256 = $actualSha; source = 'SpecifiedVerifiedArchive' }
    } elseif ($BuildSanitizedArchiveFromHead) {
        $archiveMeta = New-SanitizedSourceZipFromHead -RepoPath $RepoRoot -OutZipPath $defaultZip
    } elseif (Test-Path -LiteralPath $defaultZip -PathType Leaf) {
        $actualSha = (Get-FileHash -Path $defaultZip -Algorithm SHA256).Hash
        $archiveMeta = [ordered]@{ path = $defaultZip; sha256 = $actualSha; source = 'ReusedVerifiedSanitizedZip' }
    } else {
        $archiveMeta = New-SanitizedSourceZipFromHead -RepoPath $RepoRoot -OutZipPath $defaultZip
    }
    Write-Host "VERIFIED ARCHIVE: $($archiveMeta.path) | SHA256=$($archiveMeta.sha256)" -ForegroundColor Cyan
}

# 5. Establish PowerShell Direct via audited Connect-GuestPowerShellDirect (zero pipeline pollution, zero exception masking!)
$adminSession = $null
$gsiWasOriginallyEnabled = $null
$stagedDesktopHelper = $false
try {
    $guestHostLabel = if ($kvpFqdn) { [string]$kvpFqdn } else { 'guest VM' }

    $conn = Connect-GuestPowerShellDirect `
        -TargetVmName $VmName `
        -GuestHostLabel $guestHostLabel `
        -PromptCredential {
            param($vName, $gLabel, $att)
            Get-Credential -UserName '.\pcdx_admin' -Message "Enter guest Local Administrator credentials INSIDE $vName ($gLabel) — e.g. .\pcdx_admin (Attempt $att)"
        } `
        -OpenSession {
            param($vName, $cred)
            New-PSSession -VMName $vName -Credential $cred -ErrorAction Stop
        } `
        -StageHelper {
            param($vName)
            Stage-OneClickGuestAdminHelper -TargetVmName $vName
        } `
        -WaitContinue {
            Read-Host -Prompt 'Press ENTER when ready to retry PowerShell Direct'
        }

    $adminSession = $conn.session
    $stagedDesktopHelper = [bool]$conn.staged_desktop_helper
    $gsiWasOriginallyEnabled = $conn.gsi_originally_enabled
    Write-Host "PASS: PowerShell Direct admin session established as '$($conn.authenticated_username)'." -ForegroundColor Green

    # 6. Inspect guest computer name, accounts, System Protection, and MSA/OneDrive isolation
    $isolation = Invoke-Command -Session $adminSession -ScriptBlock {
        Set-StrictMode -Version Latest
        $cs = Get-CimInstance Win32_ComputerSystem
        $os = Get-CimInstance Win32_OperatingSystem
        $guestName = Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters' -Name VirtualMachineName -ErrorAction SilentlyContinue
        $users = @(Get-LocalUser | Select-Object Name, Enabled, PrincipalSource, PasswordRequired, Description)
        $admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction SilentlyContinue | Select-Object Name, PrincipalSource)
        $msAccountUsers = @($users | Where-Object { $_.PrincipalSource -eq 'MicrosoftAccount' } | ForEach-Object { [string]$_.Name })
        $oneDriveSync = @(Get-ChildItem -Path 'C:\Users\*\OneDrive*' -Directory -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.FullName })
        $ci = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -ErrorAction SilentlyContinue
        $srReg = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore' -ErrorAction SilentlyContinue
        $svcStates = [ordered]@{}
        foreach ($sn in @('vmicvmsession', 'VSS', 'WinRM', 'Schedule')) {
            $s = Get-CimInstance Win32_Service -Filter "Name='$sn'" -ErrorAction SilentlyContinue
            $svcStates[$sn] = if ($s) { "$($s.StartMode)|$($s.State)" } else { 'MISSING' }
        }
        [ordered]@{
            guest_computer_name = [string]$env:COMPUTERNAME
            authenticated_user = "$env:USERDOMAIN\$env:USERNAME"
            manufacturer = [string]$cs.Manufacturer
            model = [string]$cs.Model
            vm_name_param = [string]$guestName
            os_caption = [string]$os.Caption
            os_build = [string]$os.BuildNumber
            local_users = $users
            local_administrators = $admins
            existing_microsoft_accounts = $msAccountUsers
            onedrive_sync_dirs = $oneDriveSync
            guest_smart_app_control_state = if ($ci -and $ci.PSObject.Properties['VerifiedAndReputablePolicyState']) { $ci.VerifiedAndReputablePolicyState } else { $null }
            system_restore_rpsession = if ($srReg -and $srReg.PSObject.Properties['RPSessionInterval']) { [int]$srReg.RPSessionInterval } else { 0 }
            has_pcdx_admin = [bool](@($users | Where-Object { $_.Name -eq 'pcdx_admin' -and $_.Enabled -and $_.PrincipalSource -eq 'Local' }).Count -gt 0)
            has_pcdx_user = [bool](@($users | Where-Object { $_.Name -eq 'pcdx_user' -and $_.Enabled -and $_.PrincipalSource -eq 'Local' }).Count -gt 0)
            services = $svcStates
        }
    }

    if ($isolation.manufacturer -ne 'Microsoft Corporation' -or $isolation.model -ne 'Virtual Machine' -or $isolation.vm_name_param -ne $VmName) {
        throw "BLOCKED: Guest identity mismatch ($($isolation.manufacturer) / $($isolation.model) / $($isolation.vm_name_param))."
    }

    if ($Mode -eq 'TestPsDirectOnly') {
        $diag = [ordered]@{
            mode = 'TestPsDirectOnly'
            ps_direct_status = 'PASS'
            verified_clean_checkpoint = [ordered]@{ name = [string]$cleanSnap.Name; id = $cleanSnap.Id.ToString() }
            guest_inspection = $isolation
        }
        $diag | ConvertTo-Json -Depth 6 | Set-Content -Path $DiagPath -Encoding UTF8
        Write-Output ($diag | ConvertTo-Json -Depth 6)
        exit 0
    }

    # STRICT-MODE SAFE: Always wrap deserialized remote collections in @(...) before accessing .Count!
    $existingMsa = @($isolation.existing_microsoft_accounts | Where-Object { $null -ne $_ -and "$_" -ne '' })
    if ($existingMsa.Count -gt 0) {
        Write-Warning "ISOLATION NOTICE: Pre-existing MSA account(s) in guest: $($existingMsa -join ', '). Proceeding strictly with pure-Local pcdx_admin & pcdx_user in C:\Dev."
    }
    $badOneDrive = @($isolation.onedrive_sync_dirs | Where-Object { $null -ne $_ -and ("$_" -like 'C:\Dev*' -or "$_" -like 'C:\PCDX_TRANSFER*') })
    if ($badOneDrive.Count -gt 0) {
        throw "BLOCKED: OneDrive synchronization overlaps C:\Dev or C:\PCDX_TRANSFER: $($badOneDrive -join ', ')"
    }

    # 7. Guest account verification — preserve working pcdx_admin; rotate pcdx_user in-memory when authorized!
    $createPcdxAdminPw = $null
    if (-not $isolation.has_pcdx_admin) {
        $createPcdxAdminPw = Read-Host -Prompt 'Guest pcdx_admin not found. Enter new local password for pcdx_admin' -AsSecureString
        if ($null -eq $createPcdxAdminPw -or $createPcdxAdminPw.Length -eq 0) {
            throw 'BlankPasswordNotAllowed: Password for new guest pcdx_admin cannot be empty.'
        }
    } else {
        Write-Host 'REUSING EXISTING GUEST ACCOUNT: pcdx_admin (password NOT modified).' -ForegroundColor Green
    }

    $pcdxUserPw = $null
    $resetUserPw = [bool]$AutoResetGuestUserPassword
    if ($resetUserPw -or (-not $isolation.has_pcdx_user)) {
        $pcdxUserPw = New-StrongRandomSecurePassword -Length 28
        Write-Host 'AUTHORIZED GUEST ROTATION: Generated fresh 28-char CSPRNG in-memory password for guest pcdx_user (never logged).' -ForegroundColor Cyan
    } else {
        Write-Host 'REUSING EXISTING GUEST ACCOUNT: pcdx_user (password NOT modified).' -ForegroundColor Green
        $usrCredRaw = Get-Credential -UserName '.\pcdx_user' -Message "Enter EXISTING password for standard guest user '.\pcdx_user' (used ONLY in-memory; password will NOT be reset)"
        $usrCredNorm = Normalize-GuestCredential -Cred $usrCredRaw
        $pcdxUserPw = $usrCredNorm.Password
    }

    $acctRes = Invoke-Command -Session $adminSession -ArgumentList $isolation.has_pcdx_admin, $createPcdxAdminPw, $isolation.has_pcdx_user, $pcdxUserPw, $resetUserPw -ScriptBlock {
        param([bool]$AdminExists, [SecureString]$NewAdmPw, [bool]$UserExists, [SecureString]$UsrPw, [bool]$ShouldResetUserPw)
        Set-StrictMode -Version Latest
        $ErrorActionPreference = 'Stop'

        function Invoke-NativeChecked {
            param([string]$FilePath, [string]$Arguments = '', [int[]]$AllowedExitCodes = @(0))
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = $FilePath; $psi.Arguments = $Arguments
            $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.CreateNoWindow = $true
            $proc = New-Object System.Diagnostics.Process; $proc.StartInfo = $psi
            [void]$proc.Start()
            $outT = $proc.StandardOutput.ReadToEndAsync(); $errT = $proc.StandardError.ReadToEndAsync()
            $proc.WaitForExit()
            $stdout = $outT.GetAwaiter().GetResult(); $stderr = $errT.GetAwaiter().GetResult()
            if ($AllowedExitCodes -notcontains $proc.ExitCode) {
                throw "Native command '$FilePath $Arguments' failed (ExitCode=$($proc.ExitCode)).`nSTDOUT: $stdout`nSTDERR: $stderr"
            }
            return [ordered]@{ ExitCode = $proc.ExitCode; StdOut = $stdout; StdErr = $stderr }
        }

        if (-not $AdminExists) {
            New-LocalUser -Name 'pcdx_admin' -Password $NewAdmPw -FullName 'PCDX Guest Admin' -PasswordNeverExpires:$false | Out-Null
            Add-LocalGroupMember -SID 'S-1-5-32-544' -Member 'pcdx_admin' -ErrorAction SilentlyContinue | Out-Null
        }
        if (-not $UserExists) {
            New-LocalUser -Name 'pcdx_user' -Password $UsrPw -FullName 'PCDX Guest Standard User' -PasswordNeverExpires:$false | Out-Null
            Add-LocalGroupMember -SID 'S-1-5-32-545' -Member 'pcdx_user' -ErrorAction SilentlyContinue | Out-Null
        } elseif ($ShouldResetUserPw) {
            Set-LocalUser -Name 'pcdx_user' -Password $UsrPw | Out-Null
            Enable-LocalUser -Name 'pcdx_user' | Out-Null
            [void](Invoke-NativeChecked -FilePath 'net.exe' -Arguments 'user pcdx_user /logonpasswordchg:no')
        }

        $adminSids = @(Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { $_.SID.Value })
        $admUser = Get-LocalUser -Name 'pcdx_admin'
        $stdUser = Get-LocalUser -Name 'pcdx_user'
        if ($admUser.PrincipalSource -ne 'Local' -or $stdUser.PrincipalSource -ne 'Local') {
            throw 'pcdx_admin and pcdx_user must be pure Local accounts.'
        }
        if ($admUser.SID.Value -notin $adminSids -or $stdUser.SID.Value -in $adminSids) {
            throw 'Guest role verification failed for pcdx_admin / pcdx_user.'
        }

        if (-not ('PcdxGuestBatchLogon' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;

public static class PcdxGuestBatchLogon {
    [StructLayout(LayoutKind.Sequential)]
    private struct LSA_UNICODE_STRING {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct LSA_OBJECT_ATTRIBUTES {
        public int Length;
        public IntPtr RootDirectory;
        public IntPtr ObjectName;
        public uint Attributes;
        public IntPtr SecurityDescriptor;
        public IntPtr SecurityQualityOfService;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint LsaOpenPolicy(IntPtr SystemName, ref LSA_OBJECT_ATTRIBUTES ObjectAttributes, uint DesiredAccess, out IntPtr PolicyHandle);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint LsaAddAccountRights(IntPtr PolicyHandle, IntPtr AccountSid, ref LSA_UNICODE_STRING UserRights, uint CountOfRights);
    [DllImport("advapi32.dll")]
    private static extern uint LsaClose(IntPtr ObjectHandle);
    [DllImport("advapi32.dll")]
    private static extern uint LsaNtStatusToWinError(uint Status);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool LogonUserW(string lpszUsername, string lpszDomain, string lpszPassword, int dwLogonType, int dwLogonProvider, out IntPtr phToken);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    public static void GrantSeBatchLogonRight(string sidString) {
        var sid = new SecurityIdentifier(sidString);
        byte[] sidBytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(sidBytes, 0);
        var attr = new LSA_OBJECT_ATTRIBUTES { Length = Marshal.SizeOf(typeof(LSA_OBJECT_ATTRIBUTES)) };
        IntPtr policy = IntPtr.Zero;
        uint st = LsaOpenPolicy(IntPtr.Zero, ref attr, 0x00000810u, out policy);
        if (st != 0) throw new Win32Exception((int)LsaNtStatusToWinError(st), "LsaOpenPolicy failed");
        var sidHandle = GCHandle.Alloc(sidBytes, GCHandleType.Pinned);
        IntPtr strPtr = IntPtr.Zero;
        try {
            const string right = "SeBatchLogonRight";
            strPtr = Marshal.StringToHGlobalUni(right);
            var lus = new LSA_UNICODE_STRING {
                Length = (ushort)(right.Length * 2),
                MaximumLength = (ushort)((right.Length + 1) * 2),
                Buffer = strPtr
            };
            st = LsaAddAccountRights(policy, sidHandle.AddrOfPinnedObject(), ref lus, 1);
            if (st != 0) throw new Win32Exception((int)LsaNtStatusToWinError(st), "LsaAddAccountRights(SeBatchLogonRight) failed");
        } finally {
            if (strPtr != IntPtr.Zero) Marshal.FreeHGlobal(strPtr);
            sidHandle.Free();
            LsaClose(policy);
        }
    }

    public static int VerifyBatchLogon(string user, string domain, string password) {
        IntPtr tok = IntPtr.Zero;
        bool ok = LogonUserW(user, domain, password, 4 /* LOGON32_LOGON_BATCH */, 0, out tok);
        if (!ok) return Marshal.GetLastWin32Error();
        if (tok != IntPtr.Zero) CloseHandle(tok);
        return 0;
    }
}
'@
        }

        [PcdxGuestBatchLogon]::GrantSeBatchLogonRight($stdUser.SID.Value)

        $bstrCheck = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($UsrPw)
        try {
            $plainCheck = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstrCheck)
            $logonRc = [PcdxGuestBatchLogon]::VerifyBatchLogon('pcdx_user', $env:COMPUTERNAME, $plainCheck)
            $plainCheck = $null
            if ($logonRc -ne 0) {
                throw "Pre-flight Win32 LogonUserW(LOGON32_LOGON_BATCH) for '$env:COMPUTERNAME\pcdx_user' failed with Win32 error $logonRc."
            }
        } finally {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstrCheck)
        }

        [void](Invoke-NativeChecked -FilePath 'wevtutil.exe' -Arguments 'sl Microsoft-Windows-TaskScheduler/Operational /e:true' -AllowedExitCodes @(0))
        $schedSvc = Get-Service -Name 'Schedule' -ErrorAction Stop
        if ($schedSvc.Status -ne 'Running') { Start-Service -Name 'Schedule' | Out-Null }

        $srReg = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore' -ErrorAction SilentlyContinue
        $srAlreadyOn = ($srReg -and $srReg.PSObject.Properties['RPSessionInterval'] -and ([int]$srReg.RPSessionInterval -ge 1))
        if (-not $srAlreadyOn) {
            Enable-ComputerRestore -Drive 'C:\'
            [void](Invoke-NativeChecked -FilePath 'vssadmin.exe' -Arguments 'Resize ShadowStorage /For=C: /On=C: /MaxSize=10%')
        }

        New-Item -ItemType Directory -Path 'C:\Dev', 'C:\Dev\_runs', 'C:\Dev\_tmp_pcdx_user', 'C:\PCDX_TRANSFER' -Force | Out-Null
        [void](Invoke-NativeChecked -FilePath 'icacls.exe' -Arguments '"C:\Dev" /grant pcdx_user:(OI)(CI)F pcdx_admin:(OI)(CI)F')

        [ordered]@{
            pcdx_admin_reused = $AdminExists
            pcdx_user_reused = $UserExists
            pcdx_user_password_rotated = $ShouldResetUserPw
            pcdx_admin_sid = [string]$admUser.SID.Value
            pcdx_user_sid = [string]$stdUser.SID.Value
            se_batch_logon_right_granted = $true
            batch_logon_preflight_win32_error = 0
            task_scheduler_service_state = [string](Get-Service -Name 'Schedule').Status
            task_scheduler_operational_log_enabled = $true
            system_protection_already_enabled = $srAlreadyOn
            system_protection_enabled = $true
        }
    }
    Write-Host 'PASS: Guest accounts, SeBatchLogonRight, Win32 Batch Logon pre-check & System Protection verified.' -ForegroundColor Green

    # 8. Idempotent Toolchain Verification & Completion (reuses already-installed tools!)
    Write-Host 'Verifying Guest toolchain (reusing already-installed Git, VS 2022 MSVC+SDK, Rust 1.94.1)...' -ForegroundColor Cyan
    $toolchainRes = Invoke-Command -Session $adminSession -ScriptBlock {
        Set-StrictMode -Version Latest
        $ErrorActionPreference = 'Stop'
        $ProgressPreference = 'SilentlyContinue'

        function Invoke-NativeChecked {
            param([string]$FilePath, [string]$Arguments = '', [hashtable]$EnvVars = @{}, [int[]]$AllowedExitCodes = @(0))
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = $FilePath; $psi.Arguments = $Arguments
            $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.CreateNoWindow = $true
            foreach ($k in $EnvVars.Keys) { $psi.EnvironmentVariables[$k] = [string]$EnvVars[$k] }
            $proc = New-Object System.Diagnostics.Process; $proc.StartInfo = $psi
            [void]$proc.Start()
            $outT = $proc.StandardOutput.ReadToEndAsync(); $errT = $proc.StandardError.ReadToEndAsync()
            $proc.WaitForExit()
            $stdout = $outT.GetAwaiter().GetResult(); $stderr = $errT.GetAwaiter().GetResult()
            if ($AllowedExitCodes -notcontains $proc.ExitCode) {
                throw "Native command '$FilePath $Arguments' failed (ExitCode=$($proc.ExitCode)).`nSTDERR: $stderr`nSTDOUT: $stdout"
            }
            return [ordered]@{ ExitCode = $proc.ExitCode; StdOut = $stdout.Trim(); StdErr = $stderr.Trim() }
        }

        $gitExe = 'C:\Program Files\Git\cmd\git.exe'
        $gitReused = (Test-Path $gitExe) -and ((Invoke-NativeChecked -FilePath $gitExe -Arguments '--version' -AllowedExitCodes @(0, 1)).ExitCode -eq 0)
        if (-not $gitReused) {
            $rel = Invoke-RestMethod -Uri 'https://api.github.com/repos/git-for-windows/git/releases/latest' -Headers @{ 'User-Agent' = 'PCDX-VM-Setup' }
            $asset = $rel.assets | Where-Object { $_.name -match '^Git-.*-64-bit\.exe$' } | Select-Object -First 1
            if ($null -eq $asset) { throw 'Failed to resolve Git for Windows 64-bit installer URL.' }
            $gitInst = 'C:\PCDX_TRANSFER\Git-Setup-64bit.exe'
            if (-not (Test-Path $gitInst)) { Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $gitInst -UseBasicParsing }
            [void](Invoke-NativeChecked -FilePath $gitInst -Arguments '/VERYSILENT /NORESTART /NOCANCEL /SP-')
        }
        $gitVer = (Invoke-NativeChecked -FilePath $gitExe -Arguments '--version').StdOut

        $vsWhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
        $vcPath = if (Test-Path $vsWhere) { (Invoke-NativeChecked -FilePath $vsWhere -Arguments '-latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath').StdOut } else { '' }
        $winSdkLib = Get-ChildItem -Path 'C:\Program Files (x86)\Windows Kits\10\Lib\10.0.*\um\x64\kernel32.lib' -ErrorAction SilentlyContinue | Select-Object -First 1
        $msvcReused = (-not [string]::IsNullOrWhiteSpace($vcPath)) -and ($null -ne $winSdkLib)
        if (-not $msvcReused) {
            $vsInst = 'C:\PCDX_TRANSFER\vs_buildtools.exe'
            if (-not (Test-Path $vsInst)) { Invoke-WebRequest -Uri 'https://aka.ms/vs/17/release/vs_buildtools.exe' -OutFile $vsInst -UseBasicParsing }
            [void](Invoke-NativeChecked -FilePath $vsInst -Arguments '--quiet --wait --norestart --nocache --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended' -AllowedExitCodes @(0, 3010))
            $vcPath = (Invoke-NativeChecked -FilePath $vsWhere -Arguments '-latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath').StdOut
            $winSdkLib = Get-ChildItem -Path 'C:\Program Files (x86)\Windows Kits\10\Lib\10.0.*\um\x64\kernel32.lib' -ErrorAction SilentlyContinue | Select-Object -First 1
            if ([string]::IsNullOrWhiteSpace($vcPath) -or $null -eq $winSdkLib) {
                throw 'MSVC Build Tools or Windows SDK kernel32.lib missing after VS Build Tools installation.'
            }
        }

        New-Item -ItemType Directory -Path 'C:\Rust\rustup', 'C:\Rust\cargo' -Force | Out-Null
        [Environment]::SetEnvironmentVariable('RUSTUP_HOME', 'C:\Rust\rustup', 'Machine')
        [Environment]::SetEnvironmentVariable('CARGO_HOME', 'C:\Rust\cargo', 'Machine')
        $rustEnv = @{ RUSTUP_HOME = 'C:\Rust\rustup'; CARGO_HOME = 'C:\Rust\cargo'; PATH = "C:\Rust\cargo\bin;C:\Program Files\Git\cmd;$env:Path" }

        $rustupExe = 'C:\Rust\cargo\bin\rustup.exe'
        $rustcExe = 'C:\Rust\cargo\bin\rustc.exe'
        $cargoExe = 'C:\Rust\cargo\bin\cargo.exe'
        $rustReused = $false
        if ((Test-Path $rustupExe) -and (Test-Path $rustcExe) -and (Test-Path $cargoExe)) {
            $rTry = Invoke-NativeChecked -FilePath $rustcExe -Arguments '--version' -EnvVars $rustEnv -AllowedExitCodes @(0, 1)
            $fTry = Invoke-NativeChecked -FilePath $cargoExe -Arguments 'fmt --version' -EnvVars $rustEnv -AllowedExitCodes @(0, 1, 101)
            $cTry = Invoke-NativeChecked -FilePath $cargoExe -Arguments 'clippy --version' -EnvVars $rustEnv -AllowedExitCodes @(0, 1, 101)
            if ($rTry.ExitCode -eq 0 -and $rTry.StdOut -match 'rustc 1\.94\.1' -and $fTry.ExitCode -eq 0 -and $cTry.ExitCode -eq 0) { $rustReused = $true }
        }
        if (-not $rustReused) {
            if (-not (Test-Path $rustupExe)) {
                $rustupInit = 'C:\PCDX_TRANSFER\rustup-init.exe'
                if (-not (Test-Path $rustupInit)) { Invoke-WebRequest -Uri 'https://win.rustup.rs/x86_64' -OutFile $rustupInit -UseBasicParsing }
                [void](Invoke-NativeChecked -FilePath $rustupInit -Arguments '-y --default-toolchain 1.94.1-x86_64-pc-windows-msvc --component rustfmt --component clippy --no-modify-path' -EnvVars $rustEnv)
            } else {
                [void](Invoke-NativeChecked -FilePath $rustupExe -Arguments 'toolchain install 1.94.1-x86_64-pc-windows-msvc --component rustfmt --component clippy' -EnvVars $rustEnv)
                [void](Invoke-NativeChecked -FilePath $rustupExe -Arguments 'default 1.94.1-x86_64-pc-windows-msvc' -EnvVars $rustEnv)
            }
        }
        $rustcVer = (Invoke-NativeChecked -FilePath $rustcExe -Arguments '--version' -EnvVars $rustEnv).StdOut
        $cargoVer = (Invoke-NativeChecked -FilePath $cargoExe -Arguments '--version' -EnvVars $rustEnv).StdOut
        $rustfmtVer = (Invoke-NativeChecked -FilePath $cargoExe -Arguments 'fmt --version' -EnvVars $rustEnv).StdOut
        $clippyVer = (Invoke-NativeChecked -FilePath $cargoExe -Arguments 'clippy --version' -EnvVars $rustEnv).StdOut
        if ($rustcVer -notmatch 'rustc 1\.94\.1') { throw "Expected Rust 1.94.1 inside guest, found: $rustcVer" }

        [void](Invoke-NativeChecked -FilePath 'icacls.exe' -Arguments '"C:\Rust" /grant *S-1-5-32-545:(OI)(CI)RX pcdx_user:(OI)(CI)F')

        [ordered]@{
            git = $gitVer; git_reused = $gitReused
            vs_install_path = $vcPath; windows_sdk_lib = [string]$winSdkLib.FullName; msvc_and_sdk_reused = $msvcReused
            rustc = $rustcVer; cargo = $cargoVer; rustfmt = $rustfmtVer; clippy = $clippyVer; rust_1_94_1_reused = $rustReused
        }
    }
    Write-Host "PASS: Toolchain ready (Git reused=$($toolchainRes.git_reused), MSVC/SDK reused=$($toolchainRes.msvc_and_sdk_reused), Rust 1.94.1 reused=$($toolchainRes.rust_1_94_1_reused))." -ForegroundColor Green

    # 9. Idempotent Sanitized Source Check — reuse existing verified `C:\Dev\pc-detective-x` if SHA-256 already matches!
    $guestZip = 'C:\PCDX_TRANSFER\pcdx_sanitized_source.zip'
    $alreadyVerified = Invoke-Command -Session $adminSession -ArgumentList $guestZip, $archiveMeta.sha256 -ScriptBlock {
        param([string]$ZipPath, [string]$ExpectedSha)
        Set-StrictMode -Version Latest
        $zipOk = (Test-Path $ZipPath) -and ((Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToUpperInvariant() -eq $ExpectedSha.ToUpperInvariant())
        $treeOk = (Test-Path 'C:\Dev\pc-detective-x\Cargo.toml') -and (Test-Path 'C:\Dev\pc-detective-x\recovery\Cargo.toml') -and (Test-Path 'C:\Dev\pc-detective-x\optimizer\Cargo.toml')
        $fileCount = if ($treeOk) { @(Get-ChildItem -Path 'C:\Dev\pc-detective-x' -Recurse -File -ErrorAction SilentlyContinue).Count } else { 0 }
        [ordered]@{ can_reuse = ($zipOk -and $treeOk -and $fileCount -ge 200); file_count = $fileCount }
    }

    if ($alreadyVerified.can_reuse) {
        $unpackRes = [ordered]@{
            guest_sha256_verified = $true
            source_reused = $true
            extracted_file_count = $alreadyVerified.file_count
            dev_dir = 'C:\Dev\pc-detective-x'
        }
        Write-Host "PASS: Reusing existing verified guest source tree ($($unpackRes.extracted_file_count) files, SHA-256 matched)." -ForegroundColor Green
    } else {
        Copy-Item -Path $archiveMeta.path -Destination $guestZip -ToSession $adminSession -Force
        $unpackRes = Invoke-Command -Session $adminSession -ArgumentList $guestZip, $archiveMeta.sha256 -ScriptBlock {
            param([string]$ZipPath, [string]$ExpectedSha)
            Set-StrictMode -Version Latest
            $ErrorActionPreference = 'Stop'
            $actual = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToUpperInvariant()
            if ($actual -ne $ExpectedSha.ToUpperInvariant()) {
                throw "Guest SHA-256 verification FAILED! Expected=$ExpectedSha Actual=$actual"
            }
            $dst = 'C:\Dev\pc-detective-x'
            if (Test-Path $dst) { Remove-Item -Path $dst -Recurse -Force }
            New-Item -ItemType Directory -Path $dst, 'C:\Dev\_tmp_pcdx_user', 'C:\Dev\_runs' -Force | Out-Null
            Expand-Archive -Path $ZipPath -DestinationPath $dst -Force
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = 'icacls.exe'; $psi.Arguments = '"C:\Dev" /grant pcdx_user:(OI)(CI)F pcdx_admin:(OI)(CI)F'
            $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
            $p = [System.Diagnostics.Process]::Start($psi); $p.WaitForExit()
            if ($p.ExitCode -ne 0) { throw "icacls C:\Dev failed ($($p.ExitCode))" }
            [ordered]@{
                guest_sha256_verified = $true
                source_reused = $false
                extracted_file_count = @(Get-ChildItem -Path $dst -Recurse -File).Count
                dev_dir = $dst
            }
        }
        Write-Host "PASS: Sanitized archive transferred, verified & extracted ($($unpackRes.extracted_file_count) files)." -ForegroundColor Green
    }

    # Ensure MIT-licensed bundled PresentMon-2.6.0-x64.exe (required by game_perf_v6_test) is present & SHA-256 verified!
    $hostPm = Join-Path $RepoRoot 'tools\PresentMon\PresentMon-2.6.0-x64.exe'
    $expectedPmSha = 'B2A706BC6AD475749E3B7E3409263AA1E6906D45BDCF993F6DBC0F660188F1AF'
    if (Test-Path $hostPm) {
        $guestPmOk = Invoke-Command -Session $adminSession -ArgumentList $expectedPmSha -ScriptBlock {
            param([string]$ExpSha)
            Set-StrictMode -Version Latest
            $gp = 'C:\Dev\pc-detective-x\tools\PresentMon\PresentMon-2.6.0-x64.exe'
            (Test-Path $gp) -and ((Get-FileHash -Path $gp -Algorithm SHA256).Hash.ToUpperInvariant() -eq $ExpSha.ToUpperInvariant())
        }
        if (-not $guestPmOk) {
            Invoke-Command -Session $adminSession -ScriptBlock { Set-StrictMode -Version Latest; New-Item -ItemType Directory -Path 'C:\Dev\pc-detective-x\tools\PresentMon' -Force | Out-Null }
            Copy-Item -Path $hostPm -Destination 'C:\Dev\pc-detective-x\tools\PresentMon\PresentMon-2.6.0-x64.exe' -ToSession $adminSession -Force
            [void](Invoke-Command -Session $adminSession -ArgumentList $expectedPmSha -ScriptBlock {
                param([string]$ExpSha)
                Set-StrictMode -Version Latest
                $gp = 'C:\Dev\pc-detective-x\tools\PresentMon\PresentMon-2.6.0-x64.exe'
                $h = (Get-FileHash -Path $gp -Algorithm SHA256).Hash.ToUpperInvariant()
                if ($h -ne $ExpSha.ToUpperInvariant()) { throw "Guest PresentMon SHA-256 mismatch: $h" }
                $psi = New-Object System.Diagnostics.ProcessStartInfo
                $psi.FileName = 'icacls.exe'; $psi.Arguments = '"C:\Dev\pc-detective-x\tools" /grant pcdx_user:(OI)(CI)RX'
                $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
                $p = [System.Diagnostics.Process]::Start($psi); $p.WaitForExit()
                $true
            })
            Write-Host 'PASS: Verified MIT PresentMon-2.6.0-x64.exe synced to guest C:\Dev\pc-detective-x\tools\PresentMon\.' -ForegroundColor Green
        }
    }

    # 10. Standard-user (`pcdx_user`, `-RunLevel Limited`) Scheduled Task orchestrator
    $runStdUserTaskRemote = {
        param(
            [SecureString]$UsrPw,
            [string]$TaskName,
            [string]$RunId,
            [string]$InnerScriptBody,
            [int]$StartupTimeoutSec,
            [int]$ExecutionTimeoutSec
        )
        Set-StrictMode -Version Latest
        $ErrorActionPreference = 'Stop'

        $runDir = Join-Path 'C:\Dev\_runs' $RunId
        New-Item -ItemType Directory -Path $runDir -Force | Out-Null
        $runnerPath = Join-Path $runDir 'runner.ps1'
        $startedPath = Join-Path $runDir 'started.json'
        $resultPath = Join-Path $runDir 'result.json'
        $logPath = Join-Path $runDir 'step.log'

        $InnerScriptBody | Set-Content -Path $runnerPath -Encoding UTF8

        $psiAcl = New-Object System.Diagnostics.ProcessStartInfo
        $psiAcl.FileName = 'icacls.exe'
        $psiAcl.Arguments = "`"$runDir`" /grant pcdx_user:(OI)(CI)F pcdx_admin:(OI)(CI)F"
        $psiAcl.UseShellExecute = $false; $psiAcl.CreateNoWindow = $true
        $pAcl = [System.Diagnostics.Process]::Start($psiAcl); $pAcl.WaitForExit()

        function Collect-TaskDiagnostics {
            param([string]$TName, [datetime]$SinceUtc, [string]$RDir, [string]$SPath, [string]$ResPath, [string]$LPath)
            $tObj = Get-ScheduledTask -TaskName $TName -ErrorAction SilentlyContinue
            $tInfo = Get-ScheduledTaskInfo -TaskName $TName -ErrorAction SilentlyContinue
            $events = @()
            try {
                $rawEv = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-TaskScheduler/Operational'; StartTime = $SinceUtc.ToLocalTime().AddSeconds(-5) } -MaxEvents 40 -ErrorAction SilentlyContinue)
                $events = @($rawEv | Where-Object { $null -ne $_ -and $null -ne $_.Message -and $_.Message -like "*$TName*" } | ForEach-Object {
                    [ordered]@{ time = $_.TimeCreated.ToString('o'); id = [int]$_.Id; level = [string]$_.LevelDisplayName; message = [string]$_.Message }
                })
            } catch {}
            # Convert lines to plain strings (strips PSPath/PSDrive NoteProperties!)
            $logTail = if (Test-Path $LPath) { @(Get-Content -Path $LPath -Tail 60 | ForEach-Object { "$_" }) } else { @() }
            $startedObj = if (Test-Path $SPath) { try { Get-Content -Path $SPath -Raw | ConvertFrom-Json } catch { $null } } else { $null }
            $resultObj = if (Test-Path $ResPath) { try { Get-Content -Path $ResPath -Raw | ConvertFrom-Json } catch { $null } } else { $null }
            $actionsArr = if ($tObj) { @($tObj.Actions) } else { @() }
            return [ordered]@{
                task_name = $TName
                run_dir = $RDir
                task_state = if ($tObj) { [string]$tObj.State } else { 'NOT_REGISTERED' }
                principal = if ($tObj) {
                    [ordered]@{
                        user_id = [string]$tObj.Principal.UserId
                        logon_type = [string]$tObj.Principal.LogonType
                        run_level = [string]$tObj.Principal.RunLevel
                    }
                } else { $null }
                action = if ($actionsArr.Count -gt 0) {
                    [ordered]@{
                        execute = [string]$actionsArr[0].Execute
                        arguments = [string]$actionsArr[0].Arguments
                        working_directory = [string]$actionsArr[0].WorkingDirectory
                    }
                } else { $null }
                task_info = if ($tInfo) {
                    [ordered]@{
                        last_run_time = [string]$tInfo.LastRunTime
                        last_task_result = $tInfo.LastTaskResult
                        last_task_result_hex = ('0x{0:X8}' -f ($tInfo.LastTaskResult -band 0xFFFFFFFF))
                        number_of_missed_runs = $tInfo.NumberOfMissedRuns
                    }
                } else { $null }
                started_ack = $startedObj
                result_payload = $resultObj
                task_scheduler_events = $events
                log_tail = $logTail
            }
        }

        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($UsrPw)
        try {
            $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
            $action = New-ScheduledTaskAction `
                -Execute 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' `
                -Argument "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$runnerPath`" -RunId `"$RunId`" -RunDir `"$runDir`"" `
                -WorkingDirectory 'C:\Dev\pc-detective-x'
            $settings = New-ScheduledTaskSettingsSet `
                -AllowStartIfOnBatteries `
                -DontStopIfGoingOnBatteries `
                -StartWhenAvailable `
                -MultipleInstances IgnoreNew `
                -ExecutionTimeLimit (New-TimeSpan -Seconds ($ExecutionTimeoutSec + 300))
            Register-ScheduledTask `
                -TaskName $TaskName `
                -Action $action `
                -User "$env:COMPUTERNAME\pcdx_user" `
                -Password $plain `
                -RunLevel Limited `
                -Settings $settings `
                -Force | Out-Null
            $plain = $null
        } finally {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }

        $launchUtc = (Get-Date).ToUniversalTime()
        Start-ScheduledTask -TaskName $TaskName

        # PHASE A: Separate STARTUP ACK wait (NEVER treat Ready or 267011 as completed!)
        $startupDeadline = (Get-Date).AddSeconds($StartupTimeoutSec)
        $startedAck = $null
        $sawLaunchFailEvent = $null
        while ((Get-Date) -lt $startupDeadline) {
            if (Test-Path $startedPath) {
                try {
                    $cand = Get-Content -Path $startedPath -Raw | ConvertFrom-Json
                    if ($null -ne $cand -and $cand.PSObject.Properties['run_id'] -and $cand.run_id -eq $RunId) {
                        $startedAck = $cand
                        break
                    }
                } catch {}
            }
            try {
                $failEv = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-TaskScheduler/Operational'; Id = @(101, 103, 203); StartTime = $launchUtc.ToLocalTime().AddSeconds(-2) } -MaxEvents 10 -ErrorAction SilentlyContinue) |
                    Where-Object { $null -ne $_ -and $null -ne $_.Message -and $_.Message -like "*$TaskName*" } | Select-Object -First 1
                if ($failEv) {
                    $sawLaunchFailEvent = $failEv
                    break
                }
            } catch {}
            Start-Sleep -Milliseconds 1000
        }

        if (-not $startedAck) {
            $diag = Collect-TaskDiagnostics -TName $TaskName -SinceUtc $launchUtc -RDir $runDir -SPath $startedPath -ResPath $resultPath -LPath $logPath
            return [ordered]@{
                ok = $false
                failure_stage = 'STARTUP_ACK_TIMEOUT_OR_LAUNCH_FAILURE'
                launch_fail_event = if ($sawLaunchFailEvent) { [string]$sawLaunchFailEvent.Message } else { $null }
                diagnostics = $diag
            }
        }

        $startupMs = [int](((Get-Date).ToUniversalTime() - $launchUtc).TotalMilliseconds)

        # PHASE B: Separate EXECUTION wait (wait for result.json with matching RunId OR worker PID exit!)
        $execDeadline = (Get-Date).AddSeconds($ExecutionTimeoutSec)
        $workerPid = [int]$startedAck.pid
        $resultObj = $null
        while ((Get-Date) -lt $execDeadline) {
            if (Test-Path $resultPath) {
                try {
                    $candRes = Get-Content -Path $resultPath -Raw | ConvertFrom-Json
                    if ($null -ne $candRes -and $candRes.PSObject.Properties['run_id'] -and $candRes.run_id -eq $RunId) {
                        $resultObj = $candRes
                        break
                    }
                } catch {}
            }
            $procAlive = [bool](Get-Process -Id $workerPid -ErrorAction SilentlyContinue)
            if (-not $procAlive) {
                Start-Sleep -Seconds 1
                if (Test-Path $resultPath) {
                    try {
                        $candRes = Get-Content -Path $resultPath -Raw | ConvertFrom-Json
                        if ($null -ne $candRes -and $candRes.PSObject.Properties['run_id'] -and $candRes.run_id -eq $RunId) { $resultObj = $candRes }
                    } catch {}
                }
                break
            }
            Start-Sleep -Seconds 3
        }

        $diag = Collect-TaskDiagnostics -TName $TaskName -SinceUtc $launchUtc -RDir $runDir -SPath $startedPath -ResPath $resultPath -LPath $logPath
        $durationMs = [int](((Get-Date).ToUniversalTime() - $launchUtc).TotalMilliseconds)

        $resultStatus = if ($null -ne $resultObj -and $resultObj.PSObject.Properties['status']) { [string]$resultObj.status } else { '' }
        if (-not $resultObj -or $resultStatus -ne 'PASS') {
            return [ordered]@{
                ok = $false
                failure_stage = if (-not $resultObj) { 'EXECUTION_TIMEOUT_OR_MISSING_RESULT' } else { 'VALIDATION_RETURNED_FAIL' }
                startup_ms = $startupMs
                duration_ms = $durationMs
                diagnostics = $diag
            }
        }

        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
        return [ordered]@{
            ok = $true
            startup_ms = $startupMs
            duration_ms = $durationMs
            started_ack = $startedAck
            result = $resultObj
            task_lifecycle = [ordered]@{
                principal = $diag.principal
                action = $diag.action
                task_info = $diag.task_info
                event_count = @($diag.task_scheduler_events).Count
            }
        }
    }

    # 10A. LIGHTWEIGHT STANDARD-USER SMOKE TEST FIRST
    $smokeRunId = 'smoke_' + [guid]::NewGuid().ToString('N').Substring(0, 12)
    $smokeScript = @'
param([string]$RunId, [string]$RunDir)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$startedPath = Join-Path $RunDir 'started.json'
$resultPath = Join-Path $RunDir 'result.json'
$logPath = Join-Path $RunDir 'step.log'

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$p = New-Object Security.Principal.WindowsPrincipal($id)
$isAdmin = [bool]$p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

$ack = [ordered]@{
    run_id = $RunId
    pid = $PID
    username = [string]$env:USERNAME
    domain = [string]$env:USERDOMAIN
    is_admin = $isAdmin
    cwd = (Get-Location).Path
    started_utc = (Get-Date).ToUniversalTime().ToString('o')
}
$ack | ConvertTo-Json -Depth 4 | Set-Content -Path $startedPath -Encoding UTF8

try {
    Add-Content -Path $logPath -Value "Smoke test started: user=$env:USERNAME is_admin=$isAdmin cwd=$((Get-Location).Path)"
    if ($env:USERNAME -ne 'pcdx_user') { throw "Expected pcdx_user, got $env:USERNAME" }
    if ($isAdmin) { throw 'SAFETY VIOLATION: pcdx_user smoke test is running elevated!' }

    $groups = @($id.Groups | ForEach-Object { $_.Value })
    if ($groups -contains 'S-1-5-32-544') { throw 'SAFETY VIOLATION: S-1-5-32-544 (Administrators) present in token!' }

    $probeFile = Join-Path 'C:\Dev\_tmp_pcdx_user' "smoke_$RunId.tmp"
    'ok' | Set-Content -Path $probeFile -Encoding ASCII
    Remove-Item -Path $probeFile -Force

    function Run-Ver([string]$exePath, [string]$argLine) {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $exePath; $psi.Arguments = $argLine
        $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.CreateNoWindow = $true
        $psi.EnvironmentVariables['RUSTUP_HOME'] = 'C:\Rust\rustup'
        $psi.EnvironmentVariables['CARGO_HOME'] = 'C:\Rust\cargo'
        $psi.EnvironmentVariables['PATH'] = "C:\Rust\cargo\bin;C:\Program Files\Git\cmd;$env:Path"
        $pr = New-Object System.Diagnostics.Process; $pr.StartInfo = $psi; [void]$pr.Start()
        $o = $pr.StandardOutput.ReadToEndAsync(); $e = $pr.StandardError.ReadToEndAsync(); $pr.WaitForExit()
        if ($pr.ExitCode -ne 0) { throw "$exePath $argLine failed ($($pr.ExitCode)): $($e.GetAwaiter().GetResult())" }
        return $o.GetAwaiter().GetResult().Trim()
    }

    $rustcV = Run-Ver 'C:\Rust\cargo\bin\rustc.exe' '--version'
    $cargoV = Run-Ver 'C:\Rust\cargo\bin\cargo.exe' '--version'
    $fmtV = Run-Ver 'C:\Rust\cargo\bin\cargo.exe' 'fmt --version'
    $clippyV = Run-Ver 'C:\Rust\cargo\bin\cargo.exe' 'clippy --version'
    if ($rustcV -notmatch 'rustc 1\.94\.1') { throw "Unexpected rustc version for pcdx_user: $rustcV" }

    $res = [ordered]@{
        run_id = $RunId
        status = 'PASS'
        username = [string]$env:USERNAME
        is_admin = $isAdmin
        has_admin_sid_in_token = $false
        rustc = $rustcV
        cargo = $cargoV
        rustfmt = $fmtV
        clippy = $clippyV
        finished_utc = (Get-Date).ToUniversalTime().ToString('o')
    }
    $res | ConvertTo-Json -Depth 5 | Set-Content -Path $resultPath -Encoding UTF8
} catch {
    ([ordered]@{ run_id = $RunId; status = 'FAIL'; error = $_.Exception.Message }) | ConvertTo-Json -Depth 4 | Set-Content -Path $resultPath -Encoding UTF8
    exit 1
}
'@

    Write-Host "Running lightweight standard-user smoke test as pcdx_user (RunId=$smokeRunId)..." -ForegroundColor Cyan
    $smokeOutcome = Invoke-Command -Session $adminSession -ScriptBlock $runStdUserTaskRemote -ArgumentList $pcdxUserPw, 'PCDX_Phase5A_StdUser_Smoke', $smokeRunId, $smokeScript, 60, 90
    if (-not $smokeOutcome.ok) {
        $smokeOutcome | ConvertTo-Json -Depth 8 | Set-Content -Path $FailureDiagPath -Encoding UTF8
        throw "Standard-user SMOKE TEST failed ($($smokeOutcome.failure_stage)). Full diagnostics saved to: $FailureDiagPath"
    }
    Write-Host "PASS: Standard-user smoke test succeeded in $($smokeOutcome.duration_ms)ms (User=$($smokeOutcome.result.username), IsAdmin=$($smokeOutcome.result.is_admin), $($smokeOutcome.result.rustc))." -ForegroundColor Green

    # 10B. FULL PHASE 5A VALIDATION & 4-EXE REBUILD AS NON-ELEVATED STANDARD USER `pcdx_user`!
    $valRunId = 'phase5a_' + [guid]::NewGuid().ToString('N').Substring(0, 12)
    $fullValidationScript = @'
param([string]$RunId, [string]$RunDir)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$startedPath = Join-Path $RunDir 'started.json'
$resultPath = Join-Path $RunDir 'result.json'
$logPath = Join-Path $RunDir 'step.log'

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$p = New-Object Security.Principal.WindowsPrincipal($id)
$isAdmin = [bool]$p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

$ack = [ordered]@{
    run_id = $RunId
    pid = $PID
    username = [string]$env:USERNAME
    domain = [string]$env:USERDOMAIN
    is_admin = $isAdmin
    cwd = (Get-Location).Path
    started_utc = (Get-Date).ToUniversalTime().ToString('o')
}
$ack | ConvertTo-Json -Depth 4 | Set-Content -Path $startedPath -Encoding UTF8

function Write-StepLog {
    param([string]$Msg)
    Add-Content -Path $logPath -Value "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] $Msg" -Encoding UTF8
}

function Invoke-NativeChecked {
    param(
        [string]$FilePath,
        [string]$Arguments = '',
        [string]$WorkingDirectory = 'C:\Dev\pc-detective-x',
        [int[]]$AllowedExitCodes = @(0)
    )
    Write-StepLog "RUN: $FilePath $Arguments"
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = $Arguments
    $psi.WorkingDirectory = $WorkingDirectory
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $psi.EnvironmentVariables['RUSTUP_HOME'] = 'C:\Rust\rustup'
    $psi.EnvironmentVariables['CARGO_HOME'] = 'C:\Rust\cargo'
    $psi.EnvironmentVariables['CARGO_INCREMENTAL'] = '0'
    $psi.EnvironmentVariables['TEMP'] = 'C:\Dev\_tmp_pcdx_user'
    $psi.EnvironmentVariables['TMP'] = 'C:\Dev\_tmp_pcdx_user'
    $psi.EnvironmentVariables['PATH'] = "C:\Rust\cargo\bin;C:\Program Files\Git\cmd;$env:Path"

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()
    $outTask = $proc.StandardOutput.ReadToEndAsync()
    $errTask = $proc.StandardError.ReadToEndAsync()
    $proc.WaitForExit()
    $stdout = $outTask.GetAwaiter().GetResult()
    $stderr = $errTask.GetAwaiter().GetResult()
    Write-StepLog "EXIT=$($proc.ExitCode)"
    if ($AllowedExitCodes -notcontains $proc.ExitCode) {
        $errTail = (($stderr -split "`r?`n") | Select-Object -Last 45) -join "`n"
        $outTail = (($stdout -split "`r?`n") | Select-Object -Last 35) -join "`n"
        Write-StepLog "FAIL STDERR:`n$errTail"
        Write-StepLog "FAIL STDOUT:`n$outTail"
        throw "Command '$FilePath $Arguments' failed (ExitCode=$($proc.ExitCode)).`nSTDERR:`n$errTail`nSTDOUT:`n$outTail"
    }
    return [ordered]@{ ExitCode = $proc.ExitCode; StdOut = $stdout; StdErr = $stderr }
}

try {
    New-Item -ItemType Directory -Path 'C:\Dev\_tmp_pcdx_user' -Force | Out-Null
    Set-Location 'C:\Dev\pc-detective-x'
    if ($env:USERNAME -ne 'pcdx_user' -or $isAdmin) {
        throw "SAFETY VIOLATION: Must execute as non-elevated pcdx_user (got $env:USERNAME, IsAdmin=$isAdmin)."
    }

    $cargo = 'C:\Rust\cargo\bin\cargo.exe'

    # 1. rustfmt --check (all 3 manifests)
    [void](Invoke-NativeChecked -FilePath $cargo -Arguments 'fmt --manifest-path recovery/Cargo.toml -- --check')
    [void](Invoke-NativeChecked -FilePath $cargo -Arguments 'fmt --manifest-path optimizer/Cargo.toml -- --check')
    [void](Invoke-NativeChecked -FilePath $cargo -Arguments 'fmt -- --check')

    # 2. Clippy -D warnings (all 3 manifests)
    [void](Invoke-NativeChecked -FilePath $cargo -Arguments 'clippy --manifest-path recovery/Cargo.toml --locked --all-targets -- -D warnings')
    [void](Invoke-NativeChecked -FilePath $cargo -Arguments 'clippy --manifest-path optimizer/Cargo.toml --locked --all-targets -- -D warnings')
    [void](Invoke-NativeChecked -FilePath $cargo -Arguments 'clippy --locked --all-targets -- -D warnings')

    # 3. Release tests (all 3 manifests)
    $recTest = Invoke-NativeChecked -FilePath $cargo -Arguments 'test --manifest-path recovery/Cargo.toml --release --locked'
    $optTest = Invoke-NativeChecked -FilePath $cargo -Arguments 'test --manifest-path optimizer/Cargo.toml --release --locked'
    $rootTest = Invoke-NativeChecked -FilePath $cargo -Arguments 'test --release --locked'

    # 4. Rebuild all 4 Release executables
    [void](Invoke-NativeChecked -FilePath $cargo -Arguments 'build --manifest-path recovery/Cargo.toml --release --bins --locked')
    [void](Invoke-NativeChecked -FilePath $cargo -Arguments 'build --manifest-path optimizer/Cargo.toml --release --bins --locked')
    [void](Invoke-NativeChecked -FilePath $cargo -Arguments 'build --release --bin pc-detective-x --locked')

    # 5. Refresh V7_VM_ACCEPTANCE_PACKAGE inside guest
    $pkg = 'C:\Dev\pc-detective-x\dist\V7_VM_ACCEPTANCE_PACKAGE'
    $binDir = Join-Path $pkg 'bin'
    $scrDir = Join-Path $pkg 'scripts'
    New-Item -ItemType Directory -Path $binDir, $scrDir -Force | Out-Null

    $bins = @(
        @{ src = 'target\release\pc-detective-x.exe'; name = 'pc-detective-x.exe' },
        @{ src = 'optimizer\target\release\pcdx-optimizer.exe'; name = 'pcdx-optimizer.exe' },
        @{ src = 'optimizer\target\release\pcdx-optimizer-worker.exe'; name = 'pcdx-optimizer-worker.exe' },
        @{ src = 'recovery\target\release\pcdx-emergency-recovery.exe'; name = 'pcdx-emergency-recovery.exe' }
    )
    $shaLines = @()
    $binMeta = @()
    foreach ($b in $bins) {
        $dst = Join-Path $binDir $b.name
        Copy-Item -Path $b.src -Destination $dst -Force
        $h = (Get-FileHash -Path $dst -Algorithm SHA256).Hash
        $shaLines += "$h  bin/$($b.name)"
        $binMeta += [ordered]@{ name = $b.name; size_bytes = (Get-Item $dst).Length; sha256 = $h }
    }
    foreach ($s in @('scripts\v7_vm_acceptance_harness.ps1', 'scripts\game_safety.ps1', 'optimizer\tests\vm_scripts_guard.ps1')) {
        $name = Split-Path -Leaf $s
        $dst = Join-Path $scrDir $name
        Copy-Item -Path $s -Destination $dst -Force
        $h = (Get-FileHash -Path $dst -Algorithm SHA256).Hash
        $shaLines += "$h  scripts/$name"
    }
    [System.IO.File]::WriteAllLines((Join-Path $pkg 'SHA256SUMS.txt'), [string[]]$shaLines, (New-Object System.Text.UTF8Encoding($false)))
    $manifest = [ordered]@{
        package_version = 'V7.0-Phase5A-GuestVerified'
        created_utc = (Get-Date).ToUniversalTime().ToString('o')
        run_id = $RunId
        built_as_standard_user = [string]$env:USERNAME
        built_inside_vm = $true
        rebuild_required_after_gaming = $false
        binaries = $binMeta
    }
    ($manifest | ConvertTo-Json -Depth 6) | Set-Content -Path (Join-Path $pkg 'PACKAGE_MANIFEST.json') -Encoding UTF8

    $sumLines = {
        param([string]$text)
        @($text -split "`r?`n" | Where-Object { $_ -match '^test result:' } | ForEach-Object { "$_" })
    }
    $out = [ordered]@{
        run_id = $RunId
        status = 'PASS'
        executed_as_user = [string]$env:USERNAME
        is_admin = $false
        fmt_all_3 = 'PASS'
        clippy_all_3 = 'PASS'
        recovery_test_summaries = @(& $sumLines $recTest.StdOut)
        optimizer_test_summaries = @(& $sumLines $optTest.StdOut)
        root_test_summaries = @(& $sumLines $rootTest.StdOut)
        release_binaries = $binMeta
        package_dir = $pkg
        finished_utc = (Get-Date).ToUniversalTime().ToString('o')
    }
    $out | ConvertTo-Json -Depth 8 | Set-Content -Path $resultPath -Encoding UTF8
    Write-StepLog 'ALL PHASE 5A VALIDATION & PACKAGING PASSED.'
} catch {
    $errOut = [ordered]@{
        run_id = $RunId
        status = 'FAIL'
        executed_as_user = [string]$env:USERNAME
        is_admin = $isAdmin
        error = $_.Exception.Message
        failed_utc = (Get-Date).ToUniversalTime().ToString('o')
    }
    $errOut | ConvertTo-Json -Depth 5 | Set-Content -Path $resultPath -Encoding UTF8
    Write-StepLog "FATAL: $($_.Exception.Message)"
    exit 1
}
'@

    Write-Host "Running FULL Phase 5A fmt, Clippy, Release tests & 4-EXE rebuild as pcdx_user (RunId=$valRunId, timeout=45m)..." -ForegroundColor Cyan
    $valOutcome = Invoke-Command -Session $adminSession -ScriptBlock $runStdUserTaskRemote -ArgumentList $pcdxUserPw, 'PCDX_Phase5A_StdUser_Validation', $valRunId, $fullValidationScript, 60, 2700
    if (-not $valOutcome.ok) {
        $valOutcome | ConvertTo-Json -Depth 8 | Set-Content -Path $FailureDiagPath -Encoding UTF8
        throw "Phase 5A FULL validation failed ($($valOutcome.failure_stage)). Full diagnostics saved to: $FailureDiagPath"
    }
    $valRes = $valOutcome.result
    Write-Host "PASS: Full Phase 5A fmt, Clippy, ALL Release tests & 4-EXE rebuild succeeded as '$($valRes.executed_as_user)' in $([math]::Round($valOutcome.duration_ms / 1000, 1))s!" -ForegroundColor Green

    # 11. Refresh host V7_VM_ACCEPTANCE_PACKAGE from guest-verified Release binaries & scripts, then verify ALL SHA256SUMS.txt!
    $hostPkg = Join-Path $RepoRoot 'dist\V7_VM_ACCEPTANCE_PACKAGE'
    $hostBin = Join-Path $hostPkg 'bin'
    $hostScr = Join-Path $hostPkg 'scripts'
    New-Item -ItemType Directory -Path $hostBin, $hostScr -Force | Out-Null
    foreach ($b in @($valRes.release_binaries)) {
        $guestBin = "C:\Dev\pc-detective-x\dist\V7_VM_ACCEPTANCE_PACKAGE\bin\$($b.name)"
        $dstHost = Join-Path $hostBin $b.name
        Copy-Item -Path $guestBin -Destination $dstHost -FromSession $adminSession -Force
        $hostSha = (Get-FileHash -Path $dstHost -Algorithm SHA256).Hash.ToUpperInvariant()
        if ($hostSha -ne ([string]$b.sha256).ToUpperInvariant()) {
            throw "Host/Guest SHA-256 mismatch for $($b.name)!"
        }
    }
    foreach ($sn in @('v7_vm_acceptance_harness.ps1', 'game_safety.ps1', 'vm_scripts_guard.ps1')) {
        Copy-Item -Path "C:\Dev\pc-detective-x\dist\V7_VM_ACCEPTANCE_PACKAGE\scripts\$sn" -Destination (Join-Path $hostScr $sn) -FromSession $adminSession -Force
    }
    Copy-Item -Path 'C:\Dev\pc-detective-x\dist\V7_VM_ACCEPTANCE_PACKAGE\SHA256SUMS.txt' -Destination (Join-Path $hostPkg 'SHA256SUMS.txt') -FromSession $adminSession -Force
    Copy-Item -Path 'C:\Dev\pc-detective-x\dist\V7_VM_ACCEPTANCE_PACKAGE\PACKAGE_MANIFEST.json' -Destination (Join-Path $hostPkg 'PACKAGE_MANIFEST.json') -FromSession $adminSession -Force

    # Cross-verify EVERY entry in host SHA256SUMS.txt (fail-closed on BOM or missing entries!)
    $verifiedEntries = 0
    foreach ($rawLine in @(Get-Content -Path (Join-Path $hostPkg 'SHA256SUMS.txt') -Encoding UTF8)) {
        $line = "$rawLine".TrimStart([char]0xFEFF).Trim()
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        if ($line -match '^([0-9A-Fa-f]{64})\s+(.+)$') {
            $exp = $matches[1].ToUpperInvariant()
            $rel = $matches[2].Trim()
            $full = Join-Path $hostPkg ($rel -replace '/', '\')
            if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
                throw "Host package file missing for SHA256SUMS.txt entry: $rel"
            }
            $act = (Get-FileHash -Path $full -Algorithm SHA256).Hash.ToUpperInvariant()
            if ($act -ne $exp) { throw "Host package SHA256SUMS.txt verification failed for $rel" }
            $verifiedEntries++
        } else {
            throw "Malformed line in host SHA256SUMS.txt: $line"
        }
    }
    if ($verifiedEntries -ne 7) {
        throw "Host package SHA256SUMS.txt expected 7 verified entries, got $verifiedEntries."
    }
    Write-Host "PASS: Refreshed host V7_VM_ACCEPTANCE_PACKAGE and verified $verifiedEntries/7 entries in SHA256SUMS.txt." -ForegroundColor Green

    # Clean up temporary desktop helper before taking the dev-ready checkpoint
    Invoke-Command -Session $adminSession -ScriptBlock {
        Remove-Item -Path 'C:\Users\Public\Desktop\Create_Guest_pcdx_admin.cmd', 'C:\PCDX_TRANSFER\create_guest_pcdx_admin.ps1' -Force -ErrorAction SilentlyContinue
    }
    if ($stagedDesktopHelper -and ($gsiWasOriginallyEnabled -eq $false)) {
        Disable-VMIntegrationService -VMName $VmName -Name 'Guest Service Interface' -ErrorAction SilentlyContinue | Out-Null
        $stagedDesktopHelper = $false
    }

    # 12. Create development-ready Hyper-V checkpoint ONLY after 100% verified success!
    Checkpoint-VM -Name $VmName -SnapshotName $DevReadyCheckpointName | Out-Null
    $devSnap = @(Get-VMSnapshot -VMName $VmName | Where-Object { $_.Name -eq $DevReadyCheckpointName } | Sort-Object CreationTime -Descending) | Select-Object -First 1
    if ($null -eq $devSnap) {
        throw "Failed to verify newly created checkpoint '$DevReadyCheckpointName' on '$VmName'."
    }
    Write-Host "PASS: Created checkpoint '$($devSnap.Name)' ($($devSnap.Id))." -ForegroundColor Green

    $finalReport = [ordered]@{
        status = 'PASS'
        timestamp_utc = (Get-Date).ToUniversalTime().ToString('o')
        vm_name = $VmName
        preserved_clean_checkpoint = [ordered]@{ name = [string]$cleanSnap.Name; id = $cleanSnap.Id.ToString() }
        created_dev_checkpoint = [ordered]@{ name = [string]$devSnap.Name; id = $devSnap.Id.ToString() }
        host_diag = $hostDiag
        isolation = $isolation
        accounts = $acctRes
        toolchain = $toolchainRes
        archive = $archiveMeta
        unpack = $unpackRes
        smoke_test = $smokeOutcome
        phase5a_validation = $valRes
        phase5a_task_lifecycle = $valOutcome.task_lifecycle
        host_package_refreshed = $hostPkg
        vm01_to_vm14_started = $false
    }
    $finalReport | ConvertTo-Json -Depth 8 | Set-Content -Path $ReportPath -Encoding UTF8
    Write-Host "ALL DONE! Full report saved to: $ReportPath" -ForegroundColor Green
} catch {
    $origErrMsg = if ($_.Exception -and $_.Exception.Message) { $_.Exception.Message } else { "$_" }
    try {
        $repParent = Split-Path -Parent $ReportPath
        if ($repParent -and (-not (Test-Path -LiteralPath $repParent))) {
            New-Item -ItemType Directory -Path $repParent -Force | Out-Null
        }
        $failReport = [ordered]@{
            status = 'FAIL'
            timestamp_utc = (Get-Date).ToUniversalTime().ToString('o')
            error = $origErrMsg
            failure_diag_path = if ($FailureDiagPath -and (Test-Path -LiteralPath $FailureDiagPath)) { $FailureDiagPath } else { $null }
        }
        $failReport | ConvertTo-Json -Depth 5 | Set-Content -Path $ReportPath -Encoding UTF8
    } catch {}
    Write-Host "ERROR: $origErrMsg" -ForegroundColor Red
    throw
} finally {
    if ($adminSession) {
        if ($stagedDesktopHelper) {
            Invoke-Command -Session $adminSession -ScriptBlock {
                Remove-Item -Path 'C:\Users\Public\Desktop\Create_Guest_pcdx_admin.cmd', 'C:\PCDX_TRANSFER\create_guest_pcdx_admin.ps1' -Force -ErrorAction SilentlyContinue
            } -ErrorAction SilentlyContinue
        }
        Remove-PSSession -Session $adminSession -ErrorAction SilentlyContinue
    }
    if ($stagedDesktopHelper -and ($gsiWasOriginallyEnabled -eq $false)) {
        Disable-VMIntegrationService -VMName $VmName -Name 'Guest Service Interface' -ErrorAction SilentlyContinue | Out-Null
    }
}
