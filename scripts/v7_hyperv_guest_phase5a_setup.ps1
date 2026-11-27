<#
.SYNOPSIS
    PC DETECTIVE X V7.0 — Resumable, Idempotent Hyper-V PowerShell Direct Setup & Phase 5A Validation (`PCDX-WIN11-TEST`).

.DESCRIPTION
    Resumes or completes Hyper-V guest setup cleanly after `01_CLEAN_WIN11` with ZERO manual PowerShell commands:
    - Uses `System.Diagnostics.Process` (`Invoke-NativeChecked` with async stdout/stderr) for ALL native CLI tools
      (`rustup-init`, `rustup`, `cargo`, `git`, `vswhere`, `icacls`, `vssadmin`) so Windows PowerShell 5.1 remoting
      NEVER treats informational stderr (`info: profile set to default`, `Compiling ...`) as a `NativeCommandError`,
      while strictly preserving non-zero exit-code error detection.
    - 100% resumable & idempotent:
        * Reuses existing guest local accounts (`pcdx_admin`, `pcdx_user`) WITHOUT recreating or resetting passwords.
        * Reuses already-installed Git, Visual Studio 2022 C++ Build Tools + Windows 11 SDK, and Rust 1.94.1.
        * Attempts PowerShell Direct immediately via local Windows CredUI (`Get-Credential`) and only stages the
          1-click guest desktop helper if authentication actually fails.
    - Runs all Phase 5A `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, full
      `cargo test --release --locked` across all 3 crates, and rebuilds all 4 Release executables + refreshes
      `V7_VM_ACCEPTANCE_PACKAGE` (both inside guest and back on host with SHA-256 verification) STRICTLY as
      non-elevated Standard User `pcdx_user` (`-RunLevel Limited`).
    - Creates Hyper-V checkpoint `02_DEV_READY_PHASE5A` ONLY after 100% successful validation (never starts VM-01..VM-14).
#>
[CmdletBinding()]
param(
    [ValidateSet('PlanOnly', 'TestPsDirectOnly', 'ExecuteGuestSetup')]
    [string]$Mode = 'PlanOnly',

    [string]$VmName = 'PCDX-WIN11-TEST',

    [string]$ExpectedCleanCheckpointName = '01_CLEAN_WIN11',

    [string]$ExpectedCleanCheckpointId = '43257d72-b5cd-472f-95d8-a45fdced7e45',

    [string]$DevReadyCheckpointName = '02_DEV_READY_PHASE5A',

    [string]$SanitizedArchivePath = '',

    [string]$ExpectedArchiveSha256 = '',

    [switch]$BuildSanitizedArchiveFromHead,

    [switch]$Resume,

    [string]$ReportPath = 'C:\PCDX\VMs\PCDX-WIN11-TEST_phase5a_guest_report.json',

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

function Get-HyperVKvpGuestInfo {
    param([string]$TargetVmName)
    $info = [ordered]@{}
    try {
        $vmObj = Get-CimInstance -Namespace root\virtualization\v2 -ClassName Msvm_ComputerSystem -Filter "ElementName='$TargetVmName'" -ErrorAction Stop
        $kvp = Get-CimAssociatedInstance -InputObject $vmObj -ResultClassName Msvm_KvpExchangeComponent -ErrorAction Stop | Select-Object -First 1
        if ($kvp -and $kvp.GuestIntrinsicExchangeItems) {
            foreach ($xmlStr in $kvp.GuestIntrinsicExchangeItems) {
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

function Normalize-GuestCredential {
    param([System.Management.Automation.PSCredential]$Cred)
    $rawUser = $Cred.UserName.Trim()
    $hostPrefix = "$env:COMPUTERNAME\"
    $normalized = $rawUser
    if ($rawUser.StartsWith($hostPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        $normalized = '.\' + $rawUser.Substring($hostPrefix.Length)
    } elseif ($rawUser -notmatch '[\\@]') {
        $normalized = '.\' + $rawUser
    }
    if ($normalized -ne $rawUser) {
        Write-Output "NOTE: Normalized guest username '$rawUser' -> '$normalized' for PowerShell Direct."
    }
    return (New-Object System.Management.Automation.PSCredential($normalized, $Cred.Password))
}

function Stage-OneClickGuestAdminHelper {
    param([string]$TargetVmName)
    $gsi = Get-VMIntegrationService -VMName $TargetVmName -Name 'Guest Service Interface' -ErrorAction Stop
    $wasEnabled = [bool]$gsi.Enabled
    if (-not $wasEnabled) {
        Enable-VMIntegrationService -VMName $TargetVmName -Name 'Guest Service Interface'
        Start-Sleep -Seconds 3
    }

    $tmpDir = Join-Path $env:TEMP ('pcdx_guest_helper_' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
    try {
        $psPath = Join-Path $tmpDir 'create_guest_pcdx_admin.ps1'
        $cmdPath = Join-Path $tmpDir 'Create_Guest_pcdx_admin.cmd'

        $psBody = @'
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
    Set-LocalUser -Name 'pcdx_admin' -Password $pw1
    Enable-LocalUser -Name 'pcdx_admin'
}
Add-LocalGroupMember -SID 'S-1-5-32-544' -Member 'pcdx_admin' -ErrorAction SilentlyContinue
$svc = Get-Service -Name 'vmicvmsession' -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -ne 'Running') { Start-Service -Name 'vmicvmsession' -ErrorAction SilentlyContinue }
Write-Host "SUCCESS: Local admin '.\pcdx_admin' is ready inside guest '$env:COMPUTERNAME'!" -ForegroundColor Green
Pause
'@
        $cmdBody = @'
@echo off
powershell.exe -NoProfile -Command "Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File C:\PCDX_TRANSFER\create_guest_pcdx_admin.ps1'"
'@
        $psBody | Set-Content -Path $psPath -Encoding UTF8
        $cmdBody | Set-Content -Path $cmdPath -Encoding ASCII

        Copy-VMFile -VMName $TargetVmName -SourcePath $psPath -DestinationPath 'C:\PCDX_TRANSFER\create_guest_pcdx_admin.ps1' -FileSource Host -CreateFullPath -Force
        Copy-VMFile -VMName $TargetVmName -SourcePath $cmdPath -DestinationPath 'C:\Users\Public\Desktop\Create_Guest_pcdx_admin.cmd' -FileSource Host -CreateFullPath -Force
        return $wasEnabled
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
            $_ -notmatch '(?i)(^|/)(artifacts|PC_DETECTIVE_X_FULL_AUDIT|dist|target|audit_logs|user_settings_and_data)/' -and
            $_ -notmatch '(?i)\.(png|jpg|jpeg|bmp|log|zip|exe|dll|bin|redb|ring|pcdxs)$'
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
                Copy-Item -LiteralPath $src -Destination $dst -Force
            }
        }
        if (Test-Path -LiteralPath $OutZipPath) {
            Remove-Item -LiteralPath $OutZipPath -Force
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

if ($Mode -eq 'PlanOnly') {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    $defaultZip = 'C:\PCDX\VMs\Transfer_Sanitized\pcdx_v7_phase5a_sanitized.zip'
    $plan = [ordered]@{
        schema_version = 4
        mode = 'PlanOnly'
        resume_mode = [bool]$Resume
        zero_writes_performed = $true
        vm_name = $VmName
        native_stderr_safe = 'System.Diagnostics.Process with async stdout/stderr + explicit exit-code validation (immune to PS 5.1 NativeCommandError)'
        idempotent_account_reuse = 'Existing pcdx_admin & pcdx_user preserved without recreating or resetting passwords'
        idempotent_toolchain_reuse = 'Skips already-installed Git, VS 2022 MSVC+SDK, and Rust 1.94.1'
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
    [ordered]@{ name = $_.Name; enabled = $_.Enabled; status = [string]$_.PrimaryStatusDescription }
})
$kvpInfo = Get-HyperVKvpGuestInfo -TargetVmName $VmName
$snaps = @(Get-VMSnapshot -VMName $VmName -ErrorAction Stop)
$cleanSnap = $snaps | Where-Object {
    $_.Name -eq $ExpectedCleanCheckpointName -or ($_.Id.ToString() -eq $ExpectedCleanCheckpointId)
} | Select-Object -First 1
if (-not $cleanSnap) {
    throw "BLOCKED: Expected clean checkpoint '$ExpectedCleanCheckpointName' ($ExpectedCleanCheckpointId) not found on '$VmName'."
}

$hostDiag = [ordered]@{
    timestamp_utc = (Get-Date).ToUniversalTime().ToString('o')
    vm_name = $vm.Name
    vm_state = [string]$vm.State
    vm_uptime = [string]$vm.Uptime
    verified_clean_checkpoint = [ordered]@{ name = $cleanSnap.Name; id = $cleanSnap.Id.ToString() }
    kvp_guest_fqdn = $kvpInfo['FullyQualifiedDomainName']
    kvp_guest_os = $kvpInfo['OSName']
    kvp_guest_os_version = $kvpInfo['OSVersion']
    integration_services = $intSvcs
    resume_requested = [bool]$Resume
}
$hostDiag | ConvertTo-Json -Depth 6 | Set-Content -Path $DiagPath -Encoding UTF8
Write-Host "VERIFIED VM: $($vm.Name) | Guest=$($kvpInfo['FullyQualifiedDomainName']) | OS=$($kvpInfo['OSVersion']) | Checkpoint=$($cleanSnap.Name)" -ForegroundColor Cyan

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

# 5. Establish PowerShell Direct IMMEDIATELY via secure local Windows CredUI (no unnecessary desktop helper popup!)
$adminSession = $null
$gsiWasOriginallyEnabled = $null
$stagedDesktopHelper = $false
try {
    $guestHostLabel = if ($kvpInfo['FullyQualifiedDomainName']) { $kvpInfo['FullyQualifiedDomainName'] } else { 'guest VM' }

    $connected = $false
    for ($attempt = 1; $attempt -le 2; $attempt++) {
        $rawCred = Get-Credential -UserName '.\pcdx_admin' -Message "Enter guest Local Administrator credentials INSIDE $VmName ($guestHostLabel) — e.g. .\pcdx_admin"
        $guestAdminCred = Normalize-GuestCredential -Cred $rawCred
        try {
            $adminSession = New-PSSession -VMName $VmName -Credential $guestAdminCred -ErrorAction Stop
            $connected = $true
            break
        } catch {
            Write-Warning "Attempt $attempt failed for '$($guestAdminCred.UserName)': $($_.Exception.Message)"
            if (-not $stagedDesktopHelper) {
                $gsiWasOriginallyEnabled = Stage-OneClickGuestAdminHelper -TargetVmName $VmName
                $stagedDesktopHelper = $true
                Write-Host 'Placed Create_Guest_pcdx_admin.cmd on the VM desktop. Double-click it inside the VM, set the password, then press Enter.' -ForegroundColor Yellow
                Read-Host -Prompt 'Press ENTER when ready to retry PowerShell Direct' | Out-Null
            } elseif ($attempt -eq 2) {
                throw "PowerShell Direct authentication failed twice for '$($guestAdminCred.UserName)': $($_.Exception.Message)"
            }
        }
    }
    if (-not $connected) { throw 'Unable to establish PowerShell Direct session.' }
    Write-Host "PASS: PowerShell Direct admin session established as '$($guestAdminCred.UserName)'." -ForegroundColor Green

    # 6. Inspect guest computer name, accounts, System Protection, and MSA/OneDrive isolation
    $isolation = Invoke-Command -Session $adminSession -ScriptBlock {
        $cs = Get-CimInstance Win32_ComputerSystem
        $os = Get-CimInstance Win32_OperatingSystem
        $guestName = Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters' -Name VirtualMachineName -ErrorAction SilentlyContinue
        $users = @(Get-LocalUser | Select-Object Name, Enabled, PrincipalSource, PasswordRequired, Description)
        $admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction SilentlyContinue | Select-Object Name, PrincipalSource)
        $msAccountUsers = @($users | Where-Object { $_.PrincipalSource -eq 'MicrosoftAccount' } | Select-Object -ExpandProperty Name)
        $oneDriveSync = @(Get-ChildItem -Path 'C:\Users\*\OneDrive*' -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
        $ci = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -ErrorAction SilentlyContinue
        $srReg = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore' -ErrorAction SilentlyContinue
        $svcStates = @{}
        foreach ($sn in @('vmicvmsession', 'VSS', 'WinRM', 'Schedule')) {
            $s = Get-CimInstance Win32_Service -Filter "Name='$sn'" -ErrorAction SilentlyContinue
            $svcStates[$sn] = if ($s) { "$($s.StartMode)|$($s.State)" } else { 'MISSING' }
        }
        [ordered]@{
            guest_computer_name = $env:COMPUTERNAME
            authenticated_user = "$env:USERDOMAIN\$env:USERNAME"
            manufacturer = $cs.Manufacturer
            model = $cs.Model
            vm_name_param = $guestName
            os_caption = $os.Caption
            os_build = $os.BuildNumber
            local_users = $users
            local_administrators = $admins
            existing_microsoft_accounts = $msAccountUsers
            onedrive_sync_dirs = $oneDriveSync
            guest_smart_app_control_state = if ($ci) { $ci.VerifiedAndReputablePolicyState } else { $null }
            system_restore_rpsession = if ($srReg -and $srReg.PSObject.Properties['RPSessionInterval']) { [int]$srReg.RPSessionInterval } else { 0 }
            has_pcdx_admin = [bool]($users | Where-Object { $_.Name -eq 'pcdx_admin' -and $_.Enabled -and $_.PrincipalSource -eq 'Local' })
            has_pcdx_user = [bool]($users | Where-Object { $_.Name -eq 'pcdx_user' -and $_.Enabled -and $_.PrincipalSource -eq 'Local' })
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
            verified_clean_checkpoint = [ordered]@{ name = $cleanSnap.Name; id = $cleanSnap.Id.ToString() }
            guest_inspection = $isolation
        }
        $diag | ConvertTo-Json -Depth 6 | Set-Content -Path $DiagPath -Encoding UTF8
        Write-Output ($diag | ConvertTo-Json -Depth 6)
        exit 0
    }

    if ($isolation.existing_microsoft_accounts.Count -gt 0) {
        Write-Warning "ISOLATION NOTICE: Pre-existing MSA account(s) in guest: $($isolation.existing_microsoft_accounts -join ', '). Proceeding strictly with pure-Local pcdx_admin & pcdx_user in C:\Dev."
    }
    if (@($isolation.onedrive_sync_dirs | Where-Object { $_ -like 'C:\Dev*' -or $_ -like 'C:\PCDX_TRANSFER*' }).Count -gt 0) {
        throw 'BLOCKED: OneDrive synchronization overlaps C:\Dev or C:\PCDX_TRANSFER!'
    }

    # 7. Idempotent account verification — REUSE existing pcdx_admin & pcdx_user WITHOUT recreating or resetting passwords!
    $createPcdxAdminPw = $null
    if (-not $isolation.has_pcdx_admin) {
        $createPcdxAdminPw = Read-Host -Prompt 'Guest pcdx_admin not found. Enter new local password for pcdx_admin' -AsSecureString
    } else {
        Write-Host 'REUSING EXISTING GUEST ACCOUNT: pcdx_admin (password NOT modified).' -ForegroundColor Green
    }

    $pcdxUserPw = $null
    if (-not $isolation.has_pcdx_user) {
        $pcdxUserPw = Read-Host -Prompt 'Guest pcdx_user not found. Enter new local password for pcdx_user' -AsSecureString
    } else {
        Write-Host 'REUSING EXISTING GUEST ACCOUNT: pcdx_user (password NOT modified).' -ForegroundColor Green
        $usrCredPrompt = Get-Credential -UserName '.\pcdx_user' -Message "Enter EXISTING password for standard guest user '.\pcdx_user' (used ONLY in-memory to run Phase 5A tests non-elevated; password will NOT be reset)"
        $pcdxUserPw = $usrCredPrompt.Password
    }

    $acctRes = Invoke-Command -Session $adminSession -ArgumentList $isolation.has_pcdx_admin, $createPcdxAdminPw, $isolation.has_pcdx_user, $pcdxUserPw -ScriptBlock {
        param([bool]$AdminExists, [SecureString]$NewAdmPw, [bool]$UserExists, [SecureString]$UsrPw)
        $ErrorActionPreference = 'Stop'

        function Invoke-NativeChecked {
            param(
                [string]$FilePath,
                [string]$Arguments = '',
                [int[]]$AllowedExitCodes = @(0)
            )
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = $FilePath
            $psi.Arguments = $Arguments
            $psi.UseShellExecute = $false
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError = $true
            $psi.CreateNoWindow = $true
            $proc = New-Object System.Diagnostics.Process
            $proc.StartInfo = $psi
            [void]$proc.Start()
            $outTask = $proc.StandardOutput.ReadToEndAsync()
            $errTask = $proc.StandardError.ReadToEndAsync()
            $proc.WaitForExit()
            $stdout = $outTask.GetAwaiter().GetResult()
            $stderr = $errTask.GetAwaiter().GetResult()
            if ($AllowedExitCodes -notcontains $proc.ExitCode) {
                throw "Native command '$FilePath $Arguments' failed with ExitCode=$($proc.ExitCode).`nSTDOUT: $stdout`nSTDERR: $stderr"
            }
            return [ordered]@{ ExitCode = $proc.ExitCode; StdOut = $stdout; StdErr = $stderr }
        }

        if (-not $AdminExists) {
            New-LocalUser -Name 'pcdx_admin' -Password $NewAdmPw -FullName 'PCDX Guest Admin' -PasswordNeverExpires:$false | Out-Null
            Add-LocalGroupMember -SID 'S-1-5-32-544' -Member 'pcdx_admin' -ErrorAction SilentlyContinue
        }
        if (-not $UserExists) {
            New-LocalUser -Name 'pcdx_user' -Password $UsrPw -FullName 'PCDX Guest Standard User' -PasswordNeverExpires:$false | Out-Null
            Add-LocalGroupMember -SID 'S-1-5-32-545' -Member 'pcdx_user' -ErrorAction SilentlyContinue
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

        # Idempotent System Protection check (NEVER alters SystemRestorePointCreationFrequency!)
        $srReg = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore' -ErrorAction SilentlyContinue
        $srAlreadyOn = ($srReg -and $srReg.PSObject.Properties['RPSessionInterval'] -and ([int]$srReg.RPSessionInterval -ge 1))
        if (-not $srAlreadyOn) {
            Enable-ComputerRestore -Drive 'C:\'
            [void](Invoke-NativeChecked -FilePath 'vssadmin.exe' -Arguments 'Resize ShadowStorage /For=C: /On=C: /MaxSize=10%')
        }

        New-Item -ItemType Directory -Path 'C:\Dev', 'C:\PCDX_TRANSFER' -Force | Out-Null
        [void](Invoke-NativeChecked -FilePath 'icacls.exe' -Arguments '"C:\Dev" /grant pcdx_user:(OI)(CI)F pcdx_admin:(OI)(CI)F')

        [ordered]@{
            pcdx_admin_reused = $AdminExists
            pcdx_user_reused = $UserExists
            pcdx_admin_sid = $admUser.SID.Value
            pcdx_user_sid = $stdUser.SID.Value
            system_protection_already_enabled = $srAlreadyOn
            system_protection_enabled = $true
        }
    }
    Write-Host 'PASS: Guest accounts & System Protection verified (existing passwords preserved).' -ForegroundColor Green

    # 8. Idempotent Toolchain Verification & Completion (100% PS 5.1 NativeCommandError-safe via System.Diagnostics.Process!)
    Write-Host 'Verifying / completing Guest toolchain (Git, VS 2022 MSVC+Win11 SDK, Rust 1.94.1)...' -ForegroundColor Cyan
    $toolchainRes = Invoke-Command -Session $adminSession -ScriptBlock {
        $ErrorActionPreference = 'Stop'
        $ProgressPreference = 'SilentlyContinue'

        function Invoke-NativeChecked {
            param(
                [string]$FilePath,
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
            $outTask = $proc.StandardOutput.ReadToEndAsync()
            $errTask = $proc.StandardError.ReadToEndAsync()
            $proc.WaitForExit()
            $stdout = $outTask.GetAwaiter().GetResult()
            $stderr = $errTask.GetAwaiter().GetResult()
            if ($AllowedExitCodes -notcontains $proc.ExitCode) {
                $errTail = (($stderr -split "`r?`n") | Select-Object -Last 30) -join "`n"
                $outTail = (($stdout -split "`r?`n") | Select-Object -Last 20) -join "`n"
                throw "Native command '$FilePath $Arguments' failed (ExitCode=$($proc.ExitCode)).`nSTDERR tail:`n$errTail`nSTDOUT tail:`n$outTail"
            }
            return [ordered]@{ ExitCode = $proc.ExitCode; StdOut = $stdout.Trim(); StdErr = $stderr.Trim() }
        }

        # 8a. Git for Windows (reuse if already installed!)
        $gitExe = 'C:\Program Files\Git\cmd\git.exe'
        $gitReused = $false
        if (Test-Path $gitExe) {
            $gitCheck = Invoke-NativeChecked -FilePath $gitExe -Arguments '--version'
            $gitReused = ($gitCheck.ExitCode -eq 0)
        }
        if (-not $gitReused) {
            $wingetCmd = Get-Command winget.exe -ErrorAction SilentlyContinue
            if ($wingetCmd) {
                [void](Invoke-NativeChecked -FilePath $wingetCmd.Source -Arguments 'install --id Git.Git -e --source winget --accept-package-agreements --accept-source-agreements --disable-interactivity' -AllowedExitCodes @(0, -1978335189))
            }
            if (-not (Test-Path $gitExe)) {
                $rel = Invoke-RestMethod -Uri 'https://api.github.com/repos/git-for-windows/git/releases/latest' -Headers @{ 'User-Agent' = 'PCDX-VM-Setup' }
                $asset = $rel.assets | Where-Object { $_.name -match '^Git-.*-64-bit\.exe$' } | Select-Object -First 1
                if (-not $asset) { throw 'Could not resolve official Git for Windows 64-bit installer.' }
                $gitInst = 'C:\PCDX_TRANSFER\Git-Setup-64bit.exe'
                if (-not (Test-Path $gitInst)) {
                    Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $gitInst -UseBasicParsing
                }
                [void](Invoke-NativeChecked -FilePath $gitInst -Arguments '/VERYSILENT /NORESTART /NOCANCEL /SP-')
            }
        }
        $gitVer = (Invoke-NativeChecked -FilePath $gitExe -Arguments '--version').StdOut

        # 8b. Visual Studio 2022 C++ Build Tools + Windows 11 SDK (reuse if already installed!)
        $vsWhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
        $vcPath = ''
        if (Test-Path $vsWhere) {
            $vcPath = (Invoke-NativeChecked -FilePath $vsWhere -Arguments '-latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath').StdOut
        }
        $winSdkLib = Get-ChildItem -Path 'C:\Program Files (x86)\Windows Kits\10\Lib\10.0.*\um\x64\kernel32.lib' -ErrorAction SilentlyContinue | Select-Object -First 1
        $msvcReused = (-not [string]::IsNullOrWhiteSpace($vcPath)) -and ($null -ne $winSdkLib)
        if (-not $msvcReused) {
            $vsInst = 'C:\PCDX_TRANSFER\vs_buildtools.exe'
            if (-not (Test-Path $vsInst)) {
                Invoke-WebRequest -Uri 'https://aka.ms/vs/17/release/vs_buildtools.exe' -OutFile $vsInst -UseBasicParsing
            }
            [void](Invoke-NativeChecked -FilePath $vsInst -Arguments '--quiet --wait --norestart --nocache --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended' -AllowedExitCodes @(0, 3010))
            $vcPath = (Invoke-NativeChecked -FilePath $vsWhere -Arguments '-latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath').StdOut
            $winSdkLib = Get-ChildItem -Path 'C:\Program Files (x86)\Windows Kits\10\Lib\10.0.*\um\x64\kernel32.lib' -ErrorAction SilentlyContinue | Select-Object -First 1
            if ([string]::IsNullOrWhiteSpace($vcPath) -or ($null -eq $winSdkLib)) {
                throw 'MSVC Build Tools or Windows 10/11 SDK kernel32.lib still missing after installer finished.'
            }
        }

        # 8c. Rust 1.94.1 + rustfmt + clippy (shared under C:\Rust; 100% immune to rustup informational stderr!)
        New-Item -ItemType Directory -Path 'C:\Rust\rustup', 'C:\Rust\cargo' -Force | Out-Null
        [Environment]::SetEnvironmentVariable('RUSTUP_HOME', 'C:\Rust\rustup', 'Machine')
        [Environment]::SetEnvironmentVariable('CARGO_HOME', 'C:\Rust\cargo', 'Machine')
        $rustEnv = @{
            RUSTUP_HOME = 'C:\Rust\rustup'
            CARGO_HOME = 'C:\Rust\cargo'
            PATH = "C:\Rust\cargo\bin;C:\Program Files\Git\cmd;$env:Path"
        }

        $rustupExe = 'C:\Rust\cargo\bin\rustup.exe'
        $rustcExe = 'C:\Rust\cargo\bin\rustc.exe'
        $cargoExe = 'C:\Rust\cargo\bin\cargo.exe'
        $rustReused = $false
        if ((Test-Path $rustupExe) -and (Test-Path $rustcExe) -and (Test-Path $cargoExe)) {
            $rTry = Invoke-NativeChecked -FilePath $rustcExe -Arguments '--version' -EnvVars $rustEnv -AllowedExitCodes @(0, 1)
            $fTry = Invoke-NativeChecked -FilePath $cargoExe -Arguments 'fmt --version' -EnvVars $rustEnv -AllowedExitCodes @(0, 1, 101)
            $cTry = Invoke-NativeChecked -FilePath $cargoExe -Arguments 'clippy --version' -EnvVars $rustEnv -AllowedExitCodes @(0, 1, 101)
            if ($rTry.ExitCode -eq 0 -and $rTry.StdOut -match 'rustc 1\.94\.1' -and $fTry.ExitCode -eq 0 -and $cTry.ExitCode -eq 0) {
                $rustReused = $true
            }
        }

        if (-not $rustReused) {
            if (-not (Test-Path $rustupExe)) {
                $rustupInit = 'C:\PCDX_TRANSFER\rustup-init.exe'
                if (-not (Test-Path $rustupInit)) {
                    Invoke-WebRequest -Uri 'https://win.rustup.rs/x86_64' -OutFile $rustupInit -UseBasicParsing
                }
                [void](Invoke-NativeChecked -FilePath $rustupInit -Arguments '-y --default-toolchain 1.94.1-x86_64-pc-windows-msvc --component rustfmt --component clippy --no-modify-path' -EnvVars $rustEnv)
            } else {
                [void](Invoke-NativeChecked -FilePath $rustupExe -Arguments 'toolchain install 1.94.1-x86_64-pc-windows-msvc --component rustfmt --component clippy' -EnvVars $rustEnv)
                [void](Invoke-NativeChecked -FilePath $rustupExe -Arguments 'default 1.94.1-x86_64-pc-windows-msvc' -EnvVars $rustEnv)
            }
        }

        # Verify actual exit codes and versions of ALL Rust tools!
        $rustcVer = (Invoke-NativeChecked -FilePath $rustcExe -Arguments '--version' -EnvVars $rustEnv).StdOut
        $cargoVer = (Invoke-NativeChecked -FilePath $cargoExe -Arguments '--version' -EnvVars $rustEnv).StdOut
        $rustfmtVer = (Invoke-NativeChecked -FilePath $cargoExe -Arguments 'fmt --version' -EnvVars $rustEnv).StdOut
        $clippyVer = (Invoke-NativeChecked -FilePath $cargoExe -Arguments 'clippy --version' -EnvVars $rustEnv).StdOut
        if ($rustcVer -notmatch 'rustc 1\.94\.1') {
            throw "Expected Rust 1.94.1 inside guest, found: $rustcVer"
        }

        $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
        foreach ($dirPath in @('C:\Rust\cargo\bin', 'C:\Program Files\Git\cmd')) {
            if ($machinePath -notlike "*$dirPath*") {
                $machinePath = "$dirPath;$machinePath"
            }
        }
        [Environment]::SetEnvironmentVariable('Path', $machinePath, 'Machine')
        [void](Invoke-NativeChecked -FilePath 'icacls.exe' -Arguments '"C:\Rust" /grant *S-1-5-32-545:(OI)(CI)RX pcdx_user:(OI)(CI)F')

        [ordered]@{
            git = $gitVer
            git_reused = $gitReused
            vs_install_path = $vcPath
            windows_sdk_lib = $winSdkLib.FullName
            msvc_and_sdk_reused = $msvcReused
            rustc = $rustcVer
            cargo = $cargoVer
            rustfmt = $rustfmtVer
            clippy = $clippyVer
            rust_1_94_1_reused = $rustReused
        }
    }
    Write-Host "PASS: Toolchain verified ($($toolchainRes.rustc) | $($toolchainRes.clippy) | Git reused=$($toolchainRes.git_reused) | MSVC/SDK reused=$($toolchainRes.msvc_and_sdk_reused))." -ForegroundColor Green

    # 9. Transfer verified sanitized source archive over PowerShell Direct & verify SHA-256 inside guest!
    $guestZip = 'C:\PCDX_TRANSFER\pcdx_sanitized_source.zip'
    Copy-Item -Path $archiveMeta.path -Destination $guestZip -ToSession $adminSession -Force

    $unpackRes = Invoke-Command -Session $adminSession -ArgumentList $guestZip, $archiveMeta.sha256 -ScriptBlock {
        param([string]$ZipPath, [string]$ExpectedSha)
        $ErrorActionPreference = 'Stop'
        $actual = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash
        if ($actual -ne $ExpectedSha.ToUpperInvariant()) {
            throw "Guest SHA-256 verification FAILED! Expected=$ExpectedSha Actual=$actual"
        }
        $dst = 'C:\Dev\pc-detective-x'
        if (Test-Path $dst) { Remove-Item -Path $dst -Recurse -Force }
        New-Item -ItemType Directory -Path $dst, 'C:\Dev\_tmp_pcdx_user' -Force | Out-Null
        Expand-Archive -Path $ZipPath -DestinationPath $dst -Force

        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = 'icacls.exe'
        $psi.Arguments = '"C:\Dev" /grant pcdx_user:(OI)(CI)F pcdx_admin:(OI)(CI)F'
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $p = [System.Diagnostics.Process]::Start($psi)
        $p.WaitForExit()
        if ($p.ExitCode -ne 0) { throw "icacls C:\Dev failed ($($p.ExitCode))" }

        $count = @(Get-ChildItem -Path $dst -Recurse -File).Count
        [ordered]@{
            guest_sha256_verified = $true
            extracted_file_count = $count
            dev_dir = $dst
        }
    }
    Write-Host "PASS: Sanitized archive verified & extracted ($($unpackRes.extracted_file_count) files)." -ForegroundColor Green

    # 10. Execute full Phase 5A fmt, Clippy, Release tests & 4-EXE rebuild STRICTLY as Standard User `pcdx_user`!
    Write-Host 'Running Phase 5A fmt, Clippy, ALL Release tests & 4-EXE rebuild as standard guest user pcdx_user (may take 3-8 min)...' -ForegroundColor Cyan
    $valRes = Invoke-Command -Session $adminSession -ArgumentList $pcdxUserPw -ScriptBlock {
        param([SecureString]$UsrPw)
        $ErrorActionPreference = 'Stop'

        $runnerPath = 'C:\Dev\_run_phase5a_as_pcdx_user.ps1'
        $logPath = 'C:\Dev\_phase5a_pcdx_user.log'
        $resPath = 'C:\Dev\_phase5a_pcdx_user_result.json'
        Remove-Item -Path $logPath, $resPath -Force -ErrorAction SilentlyContinue

        $runnerBody = @'
$ErrorActionPreference = 'Stop'
$logPath = 'C:\Dev\_phase5a_pcdx_user.log'
$resPath = 'C:\Dev\_phase5a_pcdx_user_result.json'

function Write-StepLog {
    param([string]$Msg)
    $line = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] $Msg"
    Add-Content -Path $logPath -Value $line -Encoding UTF8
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
        $errTail = (($stderr -split "`r?`n") | Select-Object -Last 40) -join "`n"
        $outTail = (($stdout -split "`r?`n") | Select-Object -Last 30) -join "`n"
        Write-StepLog "FAIL STDERR:`n$errTail"
        Write-StepLog "FAIL STDOUT:`n$outTail"
        throw "Command '$FilePath $Arguments' failed (ExitCode=$($proc.ExitCode)).`nSTDERR:`n$errTail`nSTDOUT:`n$outTail"
    }
    return [ordered]@{ ExitCode = $proc.ExitCode; StdOut = $stdout; StdErr = $stderr }
}

try {
    New-Item -ItemType Directory -Path 'C:\Dev\_tmp_pcdx_user' -Force | Out-Null
    Set-Location 'C:\Dev\pc-detective-x'

    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    if ($p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'SAFETY VIOLATION: Phase 5A build/test session MUST run as standard user pcdx_user, not Administrator!'
    }
    Write-StepLog "Verified non-elevated standard user: $env:USERNAME"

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
    $shaLines | Set-Content -Path (Join-Path $pkg 'SHA256SUMS.txt') -Encoding UTF8
    $manifest = [ordered]@{
        package_version = 'V7.0-Phase5A-GuestVerified'
        created_utc = (Get-Date).ToUniversalTime().ToString('o')
        built_as_standard_user = $env:USERNAME
        built_inside_vm = $true
        rebuild_required_after_gaming = $false
        binaries = $binMeta
    }
    ($manifest | ConvertTo-Json -Depth 6) | Set-Content -Path (Join-Path $pkg 'PACKAGE_MANIFEST.json') -Encoding UTF8

    $sumLines = {
        param([string]$text)
        @($text -split "`r?`n" | Where-Object { $_ -match '^test result:' })
    }
    $out = [ordered]@{
        status = 'PASS'
        executed_as_user = $env:USERNAME
        is_admin = $false
        fmt_all_3 = 'PASS'
        clippy_all_3 = 'PASS'
        recovery_test_summaries = (& $sumLines $recTest.StdOut)
        optimizer_test_summaries = (& $sumLines $optTest.StdOut)
        root_test_summaries = (& $sumLines $rootTest.StdOut)
        release_binaries = $binMeta
        package_dir = $pkg
    }
    $out | ConvertTo-Json -Depth 8 | Set-Content -Path $resPath -Encoding UTF8
    Write-StepLog 'ALL PHASE 5A VALIDATION & PACKAGING PASSED.'
} catch {
    $errOut = [ordered]@{
        status = 'FAIL'
        executed_as_user = $env:USERNAME
        error = $_.Exception.Message
    }
    $errOut | ConvertTo-Json -Depth 5 | Set-Content -Path $resPath -Encoding UTF8
    Write-StepLog "FATAL: $($_.Exception.Message)"
    exit 1
}
'@
        $runnerBody | Set-Content -Path $runnerPath -Encoding UTF8

        $taskName = 'PCDX_Phase5A_StdUser_Validation'
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($UsrPw)
        try {
            $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
            $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$runnerPath`""
            $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 1)
            Register-ScheduledTask -TaskName $taskName -Action $action -User "$env:COMPUTERNAME\pcdx_user" -Password $plain -RunLevel Limited -Settings $settings -Force | Out-Null
            $plain = $null
        } finally {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }

        try {
            Start-ScheduledTask -TaskName $taskName
            $deadline = (Get-Date).AddMinutes(45)
            while ((Get-Date) -lt $deadline) {
                Start-Sleep -Seconds 5
                $info = Get-ScheduledTask -TaskName $taskName
                if ($info.State -ne 'Running') { break }
            }
            $taskInfo = Get-ScheduledTaskInfo -TaskName $taskName
            if (-not (Test-Path $resPath)) {
                $tail = if (Test-Path $logPath) { (Get-Content $logPath -Tail 50) -join "`n" } else { '(no log generated — check if pcdx_user password was correct)' }
                throw "Standard-user validation task exited (LastTaskResult=$($taskInfo.LastTaskResult)) without result JSON. Log tail:`n$tail"
            }
            $parsed = Get-Content -Path $resPath -Raw | ConvertFrom-Json
            if ($parsed.status -ne 'PASS') {
                $tail = if (Test-Path $logPath) { (Get-Content $logPath -Tail 60) -join "`n" } else { '' }
                throw "Phase 5A standard-user validation FAILED: $($parsed.error)`nLog tail:`n$tail"
            }
            return $parsed
        } finally {
            Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
            Remove-Item -Path $runnerPath -Force -ErrorAction SilentlyContinue
        }
    }
    Write-Host "PASS: Phase 5A fmt, Clippy, ALL Release tests & 4-EXE rebuild succeeded as '$($valRes.executed_as_user)'!" -ForegroundColor Green

    # 11. Refresh host V7_VM_ACCEPTANCE_PACKAGE from guest-verified Release binaries & cross-verify SHA-256!
    $hostPkg = Join-Path $RepoRoot 'dist\V7_VM_ACCEPTANCE_PACKAGE'
    $hostBin = Join-Path $hostPkg 'bin'
    $hostScr = Join-Path $hostPkg 'scripts'
    New-Item -ItemType Directory -Path $hostBin, $hostScr -Force | Out-Null
    foreach ($b in $valRes.release_binaries) {
        $guestBin = "C:\Dev\pc-detective-x\dist\V7_VM_ACCEPTANCE_PACKAGE\bin\$($b.name)"
        $dstHost = Join-Path $hostBin $b.name
        Copy-Item -Path $guestBin -Destination $dstHost -FromSession $adminSession -Force
        $hostSha = (Get-FileHash -Path $dstHost -Algorithm SHA256).Hash
        if ($hostSha -ne $b.sha256.ToUpperInvariant()) {
            throw "Host/Guest SHA-256 mismatch for $($b.name)!"
        }
    }
    Copy-Item -Path 'C:\Dev\pc-detective-x\dist\V7_VM_ACCEPTANCE_PACKAGE\SHA256SUMS.txt' -Destination (Join-Path $hostPkg 'SHA256SUMS.txt') -FromSession $adminSession -Force
    Copy-Item -Path 'C:\Dev\pc-detective-x\dist\V7_VM_ACCEPTANCE_PACKAGE\PACKAGE_MANIFEST.json' -Destination (Join-Path $hostPkg 'PACKAGE_MANIFEST.json') -FromSession $adminSession -Force
    Write-Host 'PASS: Refreshed host V7_VM_ACCEPTANCE_PACKAGE with all 4 guest-verified Release binaries & SHA256SUMS.txt.' -ForegroundColor Green

    # Clean up temporary desktop helper before taking the dev-ready checkpoint
    Invoke-Command -Session $adminSession -ScriptBlock {
        Remove-Item -Path 'C:\Users\Public\Desktop\Create_Guest_pcdx_admin.cmd', 'C:\PCDX_TRANSFER\create_guest_pcdx_admin.ps1' -Force -ErrorAction SilentlyContinue
    }
    if ($stagedDesktopHelper -and ($gsiWasOriginallyEnabled -eq $false)) {
        Disable-VMIntegrationService -VMName $VmName -Name 'Guest Service Interface' -ErrorAction SilentlyContinue
        $stagedDesktopHelper = $false
    }

    # 12. Create development-ready Hyper-V checkpoint ONLY after 100% successful validation!
    Checkpoint-VM -Name $VmName -SnapshotName $DevReadyCheckpointName
    $devSnap = Get-VMSnapshot -VMName $VmName | Where-Object { $_.Name -eq $DevReadyCheckpointName } | Sort-Object CreationTime -Descending | Select-Object -First 1
    Write-Host "PASS: Created checkpoint '$($devSnap.Name)' ($($devSnap.Id))." -ForegroundColor Green

    $finalReport = [ordered]@{
        status = 'PASS'
        timestamp_utc = (Get-Date).ToUniversalTime().ToString('o')
        vm_name = $VmName
        preserved_clean_checkpoint = [ordered]@{ name = $cleanSnap.Name; id = $cleanSnap.Id.ToString() }
        created_dev_checkpoint = [ordered]@{ name = $devSnap.Name; id = $devSnap.Id.ToString() }
        host_diag = $hostDiag
        isolation = $isolation
        accounts = $acctRes
        toolchain = $toolchainRes
        archive = $archiveMeta
        unpack = $unpackRes
        phase5a_validation = $valRes
        host_package_refreshed = $hostPkg
        vm01_to_vm14_started = $false
    }
    $finalReport | ConvertTo-Json -Depth 8 | Set-Content -Path $ReportPath -Encoding UTF8
    Write-Host "ALL DONE! Full report saved to: $ReportPath" -ForegroundColor Green
} catch {
    $failReport = [ordered]@{
        status = 'FAIL'
        timestamp_utc = (Get-Date).ToUniversalTime().ToString('o')
        error = $_.Exception.Message
    }
    $failReport | ConvertTo-Json -Depth 5 | Set-Content -Path $ReportPath -Encoding UTF8
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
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
        Disable-VMIntegrationService -VMName $VmName -Name 'Guest Service Interface' -ErrorAction SilentlyContinue
    }
}
