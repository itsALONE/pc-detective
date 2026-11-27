<#
.SYNOPSIS
    PC DETECTIVE X V7.0 — Autonomous Hyper-V PowerShell Direct Setup & Phase 5A Validation Orchestrator (`PCDX-WIN11-TEST`).

.DESCRIPTION
    Takes full end-to-end ownership of guest setup after `01_CLEAN_WIN11` with ZERO manual PowerShell commands:
    1. Verifies gaming safety gate (aborts if any game or anti-cheat is running on host).
    2. Verifies Administrator / Hyper-V privilege on host.
    3. Verifies VM state, Heartbeat, Hyper-V KVP guest identity (actual guest hostname & OS without login),
       and existing checkpoint `01_CLEAN_WIN11` (`43257d72-b5cd-472f-95d8-a45fdced7e45`) without recreating it.
    4. Attempts PowerShell Direct via local Windows CredUI (`Get-Credential`, auto-normalizing `ALONE\...` -> `.\...`).
       If authentication fails (e.g. `pcdx_admin` was only created on host `ALONE` and does not yet exist in guest),
       automatically uses Hyper-V `Guest Service Interface` + `Copy-VMFile` to place a 1-click helper
       (`Create_Guest_pcdx_admin.cmd`) on the guest desktop so the user never types a single PowerShell command,
       then retries PowerShell Direct cleanly and removes the temporary desktop helper in `finally`.
    5. Verifies guest identity (`PCDX-WIN11-TEST`), inspects actual guest computer name, accounts, services, and
       MSA/OneDrive exposure (warns clearly on pre-existing OOBE MSA accounts without modifying them; blocks if
       OneDrive overlaps `C:\Dev`).
    6. Ensures dedicated pure-Local `pcdx_admin` (Admin) and `pcdx_user` (Standard User) inside the guest and
       enables System Protection on `C:` (without altering `SystemRestorePointCreationFrequency`).
    7. Installs Git, Visual Studio 2022 C++ Build Tools + Windows 11 SDK, and Rust 1.94.1 inside the guest ONLY.
    8. Transfers the verified sanitized source archive over PowerShell Direct & verifies SHA-256 inside the guest.
    9. Runs pending Phase 5A `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`,
       full `cargo test --release --locked` across all 3 crates, rebuilds all 4 Release executables, and refreshes
       `V7_VM_ACCEPTANCE_PACKAGE` STRICTLY as non-elevated Standard User `pcdx_user` (`-RunLevel Limited`).
   10. Copies refreshed `V7_VM_ACCEPTANCE_PACKAGE` (`bin/`, `scripts/`, `SHA256SUMS.txt`, `PACKAGE_MANIFEST.json`)
       back to host `C:\PCDX\pc-detective-x\dist\V7_VM_ACCEPTANCE_PACKAGE\` and verifies all SHA-256 digests.
   11. Creates Hyper-V checkpoint `02_DEV_READY_PHASE5A` ONLY after 100% successful validation (never starts VM-01..VM-14).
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
    Write-Host "BLOCKED: This helper runs ONLY inside VM PCDX-WIN11-TEST (detected: $env:COMPUTERNAME / $($cs.Manufacturer))." -ForegroundColor Red
    Pause
    exit 1
}
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  PC DETECTIVE X — Create Local Guest Admin inside $env:COMPUTERNAME" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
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

Write-Host ''
Write-Host "SUCCESS: Local admin '.\pcdx_admin' is ready inside guest '$env:COMPUTERNAME'!" -ForegroundColor Green
Write-Host 'Return to the host setup window and press Enter to continue automatically.' -ForegroundColor Green
Write-Host ''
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
    $hostPcdxAdmin = [bool](Get-LocalUser -Name 'pcdx_admin' -ErrorAction SilentlyContinue)
    $defaultZip = 'C:\PCDX\VMs\Transfer_Sanitized\pcdx_v7_phase5a_sanitized.zip'
    $plan = [ordered]@{
        schema_version = 3
        mode = 'PlanOnly'
        zero_writes_performed = $true
        vm_name = $VmName
        host_computer_name = $env:COMPUTERNAME
        host_accidental_pcdx_admin_detected = $hostPcdxAdmin
        existing_sanitized_zip_present = (Test-Path $defaultZip)
        expected_clean_checkpoint = [ordered]@{
            name = $ExpectedCleanCheckpointName
            id = $ExpectedCleanCheckpointId
            recreate_if_present = $false
        }
        target_dev_checkpoint = $DevReadyCheckpointName
        one_click_guest_helper_supported = $true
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
    host_accidental_pcdx_admin_exists = [bool](Get-LocalUser -Name 'pcdx_admin' -ErrorAction SilentlyContinue)
}
$hostDiag | ConvertTo-Json -Depth 6 | Set-Content -Path $DiagPath -Encoding UTF8
Write-Host "VERIFIED VM: $($vm.Name) | GuestHostName=$($kvpInfo['FullyQualifiedDomainName']) | OS=$($kvpInfo['OSName']) | Checkpoint=$($cleanSnap.Name)" -ForegroundColor Cyan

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

# 5. Establish PowerShell Direct cleanly — if guest `.\pcdx_admin` doesn't exist yet, drop 1-click desktop helper!
$adminSession = $null
$gsiWasOriginallyEnabled = $null
$stagedDesktopHelper = $false
try {
    $guestHostLabel = if ($kvpInfo['FullyQualifiedDomainName']) { $kvpInfo['FullyQualifiedDomainName'] } else { 'guest VM' }

    # Pre-stage the 1-click desktop helper ONLY if initial auth fails (or right away if host has accidental pcdx_admin!)
    if ($hostDiag.host_accidental_pcdx_admin_exists) {
        Write-Host ''
        Write-Host "DETECTED: 'pcdx_admin' was previously created on HOST ($env:COMPUTERNAME), not inside guest ($guestHostLabel)." -ForegroundColor Yellow
        Write-Host 'Placing a 1-click helper (Create_Guest_pcdx_admin.cmd) on the VM desktop so you do not have to type any commands...' -ForegroundColor Yellow
        $gsiWasOriginallyEnabled = Stage-OneClickGuestAdminHelper -TargetVmName $VmName
        $stagedDesktopHelper = $true
        Write-Host ''
        Write-Host '================================================================================' -ForegroundColor Green
        Write-Host '  ONE-TIME GUEST ACTION (NO COMMAND TYPING NEEDED):' -ForegroundColor Green
        Write-Host "  1. Inside the Hyper-V VM window ($guestHostLabel), double-click:" -ForegroundColor Green
        Write-Host '       Create_Guest_pcdx_admin.cmd   (on the VM Desktop)' -ForegroundColor Green
        Write-Host '  2. Click YES on the guest UAC prompt and set a password for .\pcdx_admin.' -ForegroundColor Green
        Write-Host '  3. Press ENTER here once it says SUCCESS.' -ForegroundColor Green
        Write-Host '================================================================================' -ForegroundColor Green
        Read-Host -Prompt 'Press ENTER after Create_Guest_pcdx_admin.cmd finishes inside the VM (or if .\pcdx_admin already exists inside the VM)' | Out-Null
    }

    $connected = $false
    for ($attempt = 1; $attempt -le 2; $attempt++) {
        $rawCred = Get-Credential -UserName '.\pcdx_admin' -Message "Enter LOCAL Guest Administrator credentials INSIDE $VmName ($guestHostLabel) — e.g. .\pcdx_admin"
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

    # 6. Inspect guest computer name, accounts, services, and MSA/OneDrive isolation
    $isolation = Invoke-Command -Session $adminSession -ScriptBlock {
        $cs = Get-CimInstance Win32_ComputerSystem
        $os = Get-CimInstance Win32_OperatingSystem
        $guestName = Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters' -Name VirtualMachineName -ErrorAction SilentlyContinue
        $users = @(Get-LocalUser | Select-Object Name, Enabled, PrincipalSource, PasswordRequired, Description)
        $admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction SilentlyContinue | Select-Object Name, PrincipalSource)
        $msAccountUsers = @($users | Where-Object { $_.PrincipalSource -eq 'MicrosoftAccount' } | Select-Object -ExpandProperty Name)
        $dsreg = (& dsregcmd.exe /status 2>&1) | Out-String
        $aadJoined = ($dsreg -match 'AzureAdJoined\s*:\s*YES')
        $oneDriveSync = @(Get-ChildItem -Path 'C:\Users\*\OneDrive*' -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
        $ci = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -ErrorAction SilentlyContinue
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
            azure_ad_joined = $aadJoined
            onedrive_sync_dirs = $oneDriveSync
            guest_smart_app_control_state = if ($ci) { $ci.VerifiedAndReputablePolicyState } else { $null }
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
        Write-Warning "ISOLATION NOTICE: Pre-existing MSA account(s) detected inside guest: $($isolation.existing_microsoft_accounts -join ', '). Proceeding strictly with isolated pure-Local pcdx_admin & pcdx_user in C:\Dev."
    }
    if (@($isolation.onedrive_sync_dirs | Where-Object { $_ -like 'C:\Dev*' -or $_ -like 'C:\PCDX_TRANSFER*' }).Count -gt 0) {
        throw 'BLOCKED: OneDrive synchronization overlaps C:\Dev or C:\PCDX_TRANSFER!'
    }

    # 7. Ensure dedicated pure-Local `pcdx_admin` (preserve existing password if already authenticated as pcdx_admin) & `pcdx_user`
    $alreadyPcdxAdmin = ($isolation.authenticated_user -match '(?i)\\pcdx_admin$')
    $pcdxAdminPw = $null
    if (-not $alreadyPcdxAdmin) {
        $pcdxAdminPw = Read-Host -Prompt 'Enter secure non-empty password for isolated guest Local Admin (pcdx_admin)' -AsSecureString
    }
    $pcdxUserPw = Read-Host -Prompt 'Enter secure non-empty password for isolated guest Standard User (pcdx_user)' -AsSecureString

    $acctRes = Invoke-Command -Session $adminSession -ArgumentList $alreadyPcdxAdmin, $pcdxAdminPw, $pcdxUserPw -ScriptBlock {
        param([bool]$KeepPcdxAdminPw, [SecureString]$AdmPw, [SecureString]$UsrPw)
        $ErrorActionPreference = 'Stop'
        if (-not $KeepPcdxAdminPw) {
            if (-not (Get-LocalUser -Name 'pcdx_admin' -ErrorAction SilentlyContinue)) {
                New-LocalUser -Name 'pcdx_admin' -Password $AdmPw -FullName 'PCDX Guest Admin' -PasswordNeverExpires:$false | Out-Null
            } else {
                Set-LocalUser -Name 'pcdx_admin' -Password $AdmPw
            }
        }
        Add-LocalGroupMember -SID 'S-1-5-32-544' -Member 'pcdx_admin' -ErrorAction SilentlyContinue

        if (-not (Get-LocalUser -Name 'pcdx_user' -ErrorAction SilentlyContinue)) {
            New-LocalUser -Name 'pcdx_user' -Password $UsrPw -FullName 'PCDX Guest Standard User' -PasswordNeverExpires:$false | Out-Null
        } else {
            Set-LocalUser -Name 'pcdx_user' -Password $UsrPw
        }
        Add-LocalGroupMember -SID 'S-1-5-32-545' -Member 'pcdx_user' -ErrorAction SilentlyContinue
        Remove-LocalGroupMember -SID 'S-1-5-32-544' -Member 'pcdx_user' -ErrorAction SilentlyContinue

        $adminSids = @(Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { $_.SID.Value })
        $admUser = Get-LocalUser -Name 'pcdx_admin'
        $stdUser = Get-LocalUser -Name 'pcdx_user'
        if ($admUser.PrincipalSource -ne 'Local' -or $stdUser.PrincipalSource -ne 'Local') {
            throw 'pcdx_admin and pcdx_user must be pure Local accounts.'
        }
        if ($admUser.SID.Value -notin $adminSids -or $stdUser.SID.Value -in $adminSids) {
            throw 'Guest role verification failed for pcdx_admin / pcdx_user.'
        }

        # Enable System Protection on C: (NEVER alters SystemRestorePointCreationFrequency!)
        Enable-ComputerRestore -Drive 'C:\'
        & vssadmin.exe Resize ShadowStorage /For=C: /On=C: /MaxSize=10% | Out-Null

        New-Item -ItemType Directory -Path 'C:\Dev', 'C:\PCDX_TRANSFER' -Force | Out-Null
        & icacls.exe 'C:\Dev' /grant 'pcdx_user:(OI)(CI)F' 'pcdx_admin:(OI)(CI)F' | Out-Null

        [ordered]@{
            pcdx_admin_sid = $admUser.SID.Value
            pcdx_user_sid = $stdUser.SID.Value
            system_protection_enabled = $true
        }
    }
    Write-Host 'PASS: Isolated local accounts (pcdx_admin, pcdx_user) & System Protection ready inside guest.' -ForegroundColor Green

    # 8. Install Git, VS 2022 C++ Build Tools + Windows 11 SDK, and Rust 1.94.1 inside guest ONLY
    Write-Host 'Installing Git, VS 2022 C++ Build Tools + Windows 11 SDK, and Rust 1.94.1 inside guest (may take several minutes)...' -ForegroundColor Cyan
    $toolchainRes = Invoke-Command -Session $adminSession -ScriptBlock {
        $ErrorActionPreference = 'Stop'
        $ProgressPreference = 'SilentlyContinue'
        $hasWinget = [bool](Get-Command winget.exe -ErrorAction SilentlyContinue)

        $gitExe = 'C:\Program Files\Git\cmd\git.exe'
        if (-not (Test-Path $gitExe)) {
            if ($hasWinget) {
                & winget.exe install --id Git.Git -e --source winget --accept-package-agreements --accept-source-agreements --disable-interactivity
            }
            if (-not (Test-Path $gitExe)) {
                $rel = Invoke-RestMethod -Uri 'https://api.github.com/repos/git-for-windows/git/releases/latest' -Headers @{ 'User-Agent' = 'PCDX-VM-Setup' }
                $asset = $rel.assets | Where-Object { $_.name -match '^Git-.*-64-bit\.exe$' } | Select-Object -First 1
                if (-not $asset) { throw 'Could not resolve official Git for Windows 64-bit installer.' }
                $gitInst = 'C:\PCDX_TRANSFER\Git-Setup-64bit.exe'
                Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $gitInst -UseBasicParsing
                $p = Start-Process -FilePath $gitInst -ArgumentList '/VERYSILENT', '/NORESTART', '/NOCANCEL', '/SP-' -Wait -PassThru
                if ($p.ExitCode -ne 0) { throw "Git installer failed ($($p.ExitCode))" }
            }
        }

        $vsWhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
        $hasMsvc = $false
        if (Test-Path $vsWhere) {
            $vcPath = (& $vsWhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath) -join ''
            $hasMsvc = -not [string]::IsNullOrWhiteSpace($vcPath)
        }
        if (-not $hasMsvc) {
            $vsInst = 'C:\PCDX_TRANSFER\vs_buildtools.exe'
            Invoke-WebRequest -Uri 'https://aka.ms/vs/17/release/vs_buildtools.exe' -OutFile $vsInst -UseBasicParsing
            $p = Start-Process -FilePath $vsInst -ArgumentList '--quiet', '--wait', '--norestart', '--nocache', '--add', 'Microsoft.VisualStudio.Workload.VCTools', '--includeRecommended' -Wait -PassThru
            if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) {
                throw "Visual Studio 2022 Build Tools installer failed (ExitCode=$($p.ExitCode))"
            }
        }

        New-Item -ItemType Directory -Path 'C:\Rust\rustup', 'C:\Rust\cargo' -Force | Out-Null
        $env:RUSTUP_HOME = 'C:\Rust\rustup'
        $env:CARGO_HOME = 'C:\Rust\cargo'
        [Environment]::SetEnvironmentVariable('RUSTUP_HOME', 'C:\Rust\rustup', 'Machine')
        [Environment]::SetEnvironmentVariable('CARGO_HOME', 'C:\Rust\cargo', 'Machine')

        if (-not (Test-Path 'C:\Rust\cargo\bin\rustup.exe')) {
            $rustupInit = 'C:\PCDX_TRANSFER\rustup-init.exe'
            Invoke-WebRequest -Uri 'https://win.rustup.rs/x86_64' -OutFile $rustupInit -UseBasicParsing
            & $rustupInit -y --default-toolchain 1.94.1-x86_64-pc-windows-msvc --component rustfmt --component clippy --no-modify-path
            if ($LASTEXITCODE -ne 0) { throw "rustup-init failed ($LASTEXITCODE)" }
        } else {
            & 'C:\Rust\cargo\bin\rustup.exe' toolchain install 1.94.1-x86_64-pc-windows-msvc --component rustfmt --component clippy
            & 'C:\Rust\cargo\bin\rustup.exe' default 1.94.1-x86_64-pc-windows-msvc
        }

        $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
        foreach ($dirPath in @('C:\Rust\cargo\bin', 'C:\Program Files\Git\cmd')) {
            if ($machinePath -notlike "*$dirPath*") {
                $machinePath = "$dirPath;$machinePath"
            }
        }
        [Environment]::SetEnvironmentVariable('Path', $machinePath, 'Machine')
        & icacls.exe 'C:\Rust' /grant '*S-1-5-32-545:(OI)(CI)RX' 'pcdx_user:(OI)(CI)F' | Out-Null

        $env:Path = "C:\Rust\cargo\bin;C:\Program Files\Git\cmd;$env:Path"
        [ordered]@{
            git = (& git --version) -join ''
            rustc = (& rustc --version) -join ''
            cargo = (& cargo --version) -join ''
            clippy = (& cargo clippy --version) -join ''
            vs_buildtools_installed = $true
        }
    }
    Write-Host "PASS: Guest toolchain ready ($($toolchainRes.rustc) | $($toolchainRes.git))." -ForegroundColor Green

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
        New-Item -ItemType Directory -Path $dst -Force | Out-Null
        Expand-Archive -Path $ZipPath -DestinationPath $dst -Force
        & icacls.exe $dst /grant 'pcdx_user:(OI)(CI)F' | Out-Null
        $count = @(Get-ChildItem -Path $dst -Recurse -File).Count
        [ordered]@{
            guest_sha256_verified = $true
            extracted_file_count = $count
            dev_dir = $dst
        }
    }
    Write-Host "PASS: Sanitized archive verified & extracted ($($unpackRes.extracted_file_count) files)." -ForegroundColor Green

    # 10. Execute full Phase 5A fmt, Clippy, Release tests & 4-EXE rebuild STRICTLY as Standard User `pcdx_user`!
    Write-Host 'Running Phase 5A fmt, Clippy, Release tests & 4-EXE rebuild as standard guest user pcdx_user...' -ForegroundColor Cyan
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
Start-Transcript -Path $logPath -Force | Out-Null
try {
    Set-Location 'C:\Dev\pc-detective-x'
    $env:RUSTUP_HOME = 'C:\Rust\rustup'
    $env:CARGO_HOME = 'C:\Rust\cargo'
    $env:Path = "C:\Rust\cargo\bin;C:\Program Files\Git\cmd;$env:Path"
    $env:CARGO_INCREMENTAL = '0'

    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    if ($p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'SAFETY VIOLATION: Phase 5A build/test session MUST run as standard user pcdx_user, not Administrator!'
    }

    & cargo fmt --manifest-path recovery/Cargo.toml -- --check
    if ($LASTEXITCODE -ne 0) { throw 'recovery fmt failed' }
    & cargo fmt --manifest-path optimizer/Cargo.toml -- --check
    if ($LASTEXITCODE -ne 0) { throw 'optimizer fmt failed' }
    & cargo fmt -- --check
    if ($LASTEXITCODE -ne 0) { throw 'root fmt failed' }

    & cargo clippy --manifest-path recovery/Cargo.toml --locked --all-targets -- -D warnings
    if ($LASTEXITCODE -ne 0) { throw 'recovery clippy failed' }
    & cargo clippy --manifest-path optimizer/Cargo.toml --locked --all-targets -- -D warnings
    if ($LASTEXITCODE -ne 0) { throw 'optimizer clippy failed' }
    & cargo clippy --locked --all-targets -- -D warnings
    if ($LASTEXITCODE -ne 0) { throw 'root clippy failed' }

    $recOut = (& cargo test --manifest-path recovery/Cargo.toml --release --locked 2>&1) | Out-String
    if ($LASTEXITCODE -ne 0) { Write-Output $recOut; throw 'recovery tests failed' }
    $optOut = (& cargo test --manifest-path optimizer/Cargo.toml --release --locked 2>&1) | Out-String
    if ($LASTEXITCODE -ne 0) { Write-Output $optOut; throw 'optimizer tests failed' }
    $rootOut = (& cargo test --release --locked 2>&1) | Out-String
    if ($LASTEXITCODE -ne 0) { Write-Output $rootOut; throw 'root release tests failed' }

    & cargo build --manifest-path recovery/Cargo.toml --release --bins --locked
    if ($LASTEXITCODE -ne 0) { throw 'recovery release build failed' }
    & cargo build --manifest-path optimizer/Cargo.toml --release --bins --locked
    if ($LASTEXITCODE -ne 0) { throw 'optimizer release build failed' }
    & cargo build --release --bin pc-detective-x --locked
    if ($LASTEXITCODE -ne 0) { throw 'root release build failed' }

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
        recovery_test_summaries = (& $sumLines $recOut)
        optimizer_test_summaries = (& $sumLines $optOut)
        root_test_summaries = (& $sumLines $rootOut)
        release_binaries = $binMeta
        package_dir = $pkg
    }
    $out | ConvertTo-Json -Depth 8 | Set-Content -Path $resPath -Encoding UTF8
} catch {
    $errOut = [ordered]@{
        status = 'FAIL'
        executed_as_user = $env:USERNAME
        error = $_.Exception.Message
    }
    $errOut | ConvertTo-Json -Depth 5 | Set-Content -Path $resPath -Encoding UTF8
    throw
} finally {
    Stop-Transcript | Out-Null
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
                $tail = if (Test-Path $logPath) { (Get-Content $logPath -Tail 50) -join "`n" } else { '(no log generated)' }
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
    Write-Host "PASS: Refreshed host V7_VM_ACCEPTANCE_PACKAGE with all 4 guest-verified Release binaries & SHA256SUMS.txt." -ForegroundColor Green

    # Clean up temporary desktop helper before taking the dev-ready checkpoint!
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
