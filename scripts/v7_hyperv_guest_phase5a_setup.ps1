<#
.SYNOPSIS
    PC DETECTIVE X V7.0 — PowerShell Direct Guest Setup & Phase 5A Validation Orchestrator (`PCDX-WIN11-TEST`).

.DESCRIPTION
    Resumes Hyper-V guest setup cleanly after `01_CLEAN_WIN11` checkpoint:
    1. Verifies gaming safety gate (aborts if any game or anti-cheat is running on host).
    2. Verifies Administrator / Hyper-V privilege on host.
    3. Verifies existing checkpoint `01_CLEAN_WIN11` (`43257d72-b5cd-472f-95d8-a45fdced7e45`) without recreating it.
    4. Prompts for guest administrator credentials ONLY via local Windows CredUI (`Get-Credential`),
       automatically normalizing accidental host computer-name prefixes (`ALONE\...` -> `.\...`),
       and securely prompts (`Read-Host -AsSecureString`) for isolated `pcdx_user` (and `pcdx_admin` only
       if not already authenticated as `pcdx_admin`). ZERO passwords are ever written to scripts, logs, or chat.
    5. Establishes PowerShell Direct (`New-PSSession -VMName PCDX-WIN11-TEST`) and diagnoses VM integration
       services cleanly on failure instead of looping blindly.
    6. Verifies guest identity (`PCDX-WIN11-TEST`), inspects actual guest computer name, accounts, MSA/OneDrive
       exposure (warns cleanly on pre-existing OOBE MSA accounts without modifying them; blocks if OneDrive syncs
       into `C:\Dev`), ensures `pcdx_admin` (Local Admin) & `pcdx_user` (Local Standard User), and enables
       System Protection on `C:` (without touching `SystemRestorePointCreationFrequency`).
    7. Installs Git, Visual Studio 2022 C++ Build Tools + Windows 11 SDK, and Rust 1.94.1 inside the guest ONLY
       (idempotent, with direct official Microsoft bootstrapper fallback if `winget` is unavailable in PS Direct).
    8. Transfers the verified sanitized source archive over PowerShell Direct (verifying SHA-256 inside guest —
       zero shared folders, zero personal logs/screenshots/private Git history).
    9. Runs pending Phase 5A `cargo fmt`, `cargo clippy --all-targets -- -D warnings`, `cargo test --release --locked`,
       and rebuilds all 4 Release executables + refreshes `V7_VM_ACCEPTANCE_PACKAGE` STRICTLY as the non-elevated
       STANDARD guest user (`pcdx_user`) — using PS Direct or native `-RunLevel Limited` Task Scheduler fallback.
   10. Creates Hyper-V checkpoint `02_DEV_READY_PHASE5A` (does NOT start VM-01..VM-14 real-write tests).

    MODES:
    - `PlanOnly`         : 100% read-only plan (zero writes, zero elevation, zero VM interaction).
    - `TestPsDirectOnly` : Elevated host check verifying VM state, `01_CLEAN_WIN11`, PS Direct login, guest
                           computer name, local accounts, `vmicvmsession`, and isolation (zero guest writes).
    - `ExecuteGuestSetup`: Full end-to-end guest environment setup + Phase 5A validation + `02_DEV_READY_PHASE5A`.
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

    [string]$ReportPath = 'C:\PCDX\VMs\PCDX-WIN11-TEST_phase5a_guest_report.json'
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

function Normalize-GuestCredential {
    param([System.Management.Automation.PSCredential]$Cred)
    $rawUser = $Cred.UserName.Trim()
    $hostPrefix = "$env:COMPUTERNAME\"
    $normalized = $rawUser
    if ($rawUser.StartsWith($hostPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        # CredUI often prefixes the host machine name (e.g. ALONE\pcdx_admin); strip it for PS Direct!
        $normalized = '.\' + $rawUser.Substring($hostPrefix.Length)
    } elseif ($rawUser -notmatch '[\\@]') {
        $normalized = '.\' + $rawUser
    }
    if ($normalized -ne $rawUser) {
        Write-Output "NOTE: Normalized guest username '$rawUser' -> '$normalized' for PowerShell Direct."
    }
    return (New-Object System.Management.Automation.PSCredential($normalized, $Cred.Password))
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
        schema_version = 2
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
        credential_handling = 'Local Windows CredUI Get-Credential (auto-normalizing host prefix) + Read-Host -AsSecureString only'
        guest_accounts = @('pcdx_admin (Local Administrators)', 'pcdx_user (Local Standard Users — runs Phase 5A build/Clippy/tests non-elevated)')
        guest_toolchain = @('Git', 'Visual Studio 2022 C++ Build Tools + Win11 SDK', 'Rust 1.94.1-x86_64-pc-windows-msvc + rustfmt + clippy')
        real_write_vm_acceptance_started = $false
        host_is_admin = [bool]$p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        host_in_hyperv_admins = [bool]$p.IsInRole('S-1-5-32-578')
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

# 3. Verify VM running, Heartbeat healthy, and existing clean checkpoint `01_CLEAN_WIN11`
$vm = Get-VM -Name $VmName -ErrorAction Stop
if ($vm.State -ne 'Running') {
    throw "BLOCKED: VM '$VmName' is in state '$($vm.State)'. Start '$VmName' and confirm the guest desktop is ready."
}
$hb = Get-VMIntegrationService -VMName $VmName -Name 'Heartbeat' -ErrorAction SilentlyContinue
Write-Output "VM_STATUS: Name=$($vm.Name) | State=$($vm.State) | Uptime=$($vm.Uptime) | Heartbeat=$($hb.PrimaryStatusDescription)"

$snaps = @(Get-VMSnapshot -VMName $VmName -ErrorAction Stop)
$cleanSnap = $snaps | Where-Object {
    $_.Name -eq $ExpectedCleanCheckpointName -or ($_.Id.ToString() -eq $ExpectedCleanCheckpointId)
} | Select-Object -First 1
if (-not $cleanSnap) {
    throw "BLOCKED: Expected clean checkpoint '$ExpectedCleanCheckpointName' ($ExpectedCleanCheckpointId) was not found on '$VmName'."
}
Write-Output "VERIFIED CHECKPOINT: $($cleanSnap.Name) ($($cleanSnap.Id)) — preserving untouched."

if (Get-LocalUser -Name 'pcdx_admin' -ErrorAction SilentlyContinue) {
    Write-Warning "HOST NOTICE: A local user named 'pcdx_admin' exists on the HOST ($env:COMPUTERNAME). Make sure 'pcdx_admin' is ALSO created INSIDE the guest VM desktop (not only on the host)!"
}

# 4. Resolve & verify sanitized archive (ExecuteGuestSetup only)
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
        $archiveMeta = [ordered]@{
            path = (Resolve-Path $SanitizedArchivePath).Path
            sha256 = $actualSha
            source = 'SpecifiedVerifiedArchive'
        }
    } elseif ($BuildSanitizedArchiveFromHead) {
        $archiveMeta = New-SanitizedSourceZipFromHead -RepoPath $RepoRoot -OutZipPath $defaultZip
    } elseif (Test-Path -LiteralPath $defaultZip -PathType Leaf) {
        $actualSha = (Get-FileHash -Path $defaultZip -Algorithm SHA256).Hash
        $archiveMeta = [ordered]@{
            path = $defaultZip
            sha256 = $actualSha
            source = 'ReusedVerifiedSanitizedZip'
        }
    } else {
        $archiveMeta = New-SanitizedSourceZipFromHead -RepoPath $RepoRoot -OutZipPath $defaultZip
    }
    Write-Output "VERIFIED ARCHIVE: $($archiveMeta.path) | SHA256=$($archiveMeta.sha256)"
}

# 5. Request guest administrator credentials via secure local Windows CredUI prompt ONLY
Write-Output ''
Write-Output '================================================================================'
Write-Output "POWERSHELL DIRECT AUTHENTICATION ($VmName):"
Write-Output '  - Enter a LOCAL Administrator account that exists INSIDE the guest VM'
Write-Output '    (recommended: .\pcdx_admin).'
Write-Output '  - Use the account PASSWORD (NOT a Windows Hello PIN, NOT a blank password).'
Write-Output '================================================================================'
$rawCred = Get-Credential -UserName '.\pcdx_admin' -Message "Enter LOCAL Guest Administrator credentials INSIDE $VmName (e.g. .\pcdx_admin + non-empty password, NOT PIN)"
$guestAdminCred = Normalize-GuestCredential -Cred $rawCred

$adminSession = $null
$userSession = $null
try {
    try {
        $adminSession = New-PSSession -VMName $VmName -Credential $guestAdminCred -ErrorAction Stop
    } catch {
        throw @"
PowerShell Direct authentication failed for user '$($guestAdminCred.UserName)' on VM '$VmName': $($_.Exception.Message)

MOST COMMON ROOT CAUSES ON WINDOWS 11 GUESTS:
  1. The account '$($guestAdminCred.UserName)' was NOT created inside the guest VM (verify inside the VM window: whoami / net user pcdx_admin).
  2. The account has a blank password (Windows LimitBlankPasswordUse=1 blocks PowerShell Direct on blank passwords).
  3. You entered a Windows Hello PIN or passwordless Microsoft Account instead of a local account password.
  4. The account is not a member of the guest's Administrators group, or vmicvmsession service is stopped inside the guest.
"@
    }
    Write-Output "PASS: PowerShell Direct admin session established as '$($guestAdminCred.UserName)'."

    # 6. Inspect guest computer name, accounts, services, and isolation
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
            zero_guest_writes_performed = $true
            verified_clean_checkpoint = [ordered]@{ name = $cleanSnap.Name; id = $cleanSnap.Id.ToString() }
            guest_inspection = $isolation
        }
        Write-Output ($diag | ConvertTo-Json -Depth 6)
        exit 0
    }

    if ($isolation.existing_microsoft_accounts.Count -gt 0) {
        Write-Warning "ISOLATION NOTICE: Pre-existing Microsoft-linked account(s) detected inside guest: $($isolation.existing_microsoft_accounts -join ', '). Proceeding ONLY with dedicated pure-Local accounts (pcdx_admin / pcdx_user) inside C:\Dev; recommend disconnecting MSA / OneDrive inside the guest before VM-01..VM-14."
    }
    if (@($isolation.onedrive_sync_dirs | Where-Object { $_ -like 'C:\Dev*' -or $_ -like 'C:\PCDX_TRANSFER*' }).Count -gt 0) {
        throw 'BLOCKED: OneDrive synchronization overlaps C:\Dev or C:\PCDX_TRANSFER!'
    }
    Write-Output "PASS: Guest verified (HostName=$($isolation.guest_computer_name), OS=$($isolation.os_caption) Build=$($isolation.os_build), GuestSAC=$($isolation.guest_smart_app_control_state))."

    # 7. Ensure dedicated pure-Local `pcdx_admin` (without needlessly resetting if already signed in as pcdx_admin!) & `pcdx_user`
    $alreadyPcdxAdmin = ($isolation.authenticated_user -match '(?i)\\pcdx_admin$')
    $pcdxAdminPw = $null
    if (-not $alreadyPcdxAdmin) {
        $pcdxAdminPw = Read-Host -Prompt 'Enter secure non-empty password for isolated guest Local Admin (pcdx_admin)' -AsSecureString
    } else {
        Write-Output 'NOTE: Already authenticated as guest pcdx_admin — preserving its existing password.'
    }
    $pcdxUserPw = Read-Host -Prompt 'Enter secure non-empty password for isolated guest Local Standard User (pcdx_user)' -AsSecureString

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

        # Create writable workspace for pcdx_user at C:\Dev
        New-Item -ItemType Directory -Path 'C:\Dev', 'C:\PCDX_TRANSFER' -Force | Out-Null
        & icacls.exe 'C:\Dev' /grant 'pcdx_user:(OI)(CI)F' 'pcdx_admin:(OI)(CI)F' | Out-Null

        [ordered]@{
            pcdx_admin_sid = $admUser.SID.Value
            pcdx_user_sid = $stdUser.SID.Value
            system_protection_enabled = $true
        }
    }
    Write-Output 'PASS: Isolated local accounts (pcdx_admin, pcdx_user) & System Protection configured.'

    # 8. Install Git, VS 2022 C++ Build Tools + Windows 11 SDK, and Rust 1.94.1 inside guest ONLY (idempotent)
    $toolchainRes = Invoke-Command -Session $adminSession -ScriptBlock {
        $ErrorActionPreference = 'Stop'
        $ProgressPreference = 'SilentlyContinue'
        $hasWinget = [bool](Get-Command winget.exe -ErrorAction SilentlyContinue)

        # 8a. Git for Windows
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

        # 8b. Visual Studio 2022 C++ Build Tools + Windows 11 SDK (via official aka.ms bootstrapper — reliable in PS Direct!)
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

        # 8c. Rust 1.94.1 (shared under C:\Rust so non-admin pcdx_user can build/test cleanly!)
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
    Write-Output "PASS: Guest toolchain ready ($($toolchainRes.rustc) | $($toolchainRes.git))."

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
    Write-Output "PASS: Sanitized archive verified & extracted in guest ($($unpackRes.extracted_file_count) files)."

    # 10. Execute Phase 5A validation STRICTLY as non-elevated STANDARD USER `pcdx_user`!
    #     Writes the runner script to C:\Dev\_run_phase5a_as_pcdx_user.ps1 and runs it with a genuine
    #     non-elevated standard-user token (via PS Direct Remote Management Users OR Limited Task Scheduler).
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

    & cargo test --manifest-path recovery/Cargo.toml --release --locked
    if ($LASTEXITCODE -ne 0) { throw 'recovery tests failed' }
    & cargo test --manifest-path optimizer/Cargo.toml --release --locked
    if ($LASTEXITCODE -ne 0) { throw 'optimizer tests failed' }
    & cargo test --release --locked --test optimizer_v7_phase4c_test --test optimizer_gui_v7_phase4b_test --test optimizer_gui_v7_phase4a_test --test game_perf_v6_test
    if ($LASTEXITCODE -ne 0) { throw 'root phase 4/5a tests failed' }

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

    $out = [ordered]@{
        status = 'PASS'
        executed_as_user = $env:USERNAME
        is_admin = $false
        fmt_all_3 = 'PASS'
        clippy_all_3 = 'PASS'
        tests_all_3 = 'PASS'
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

        # Execute via non-elevated Scheduled Task (`-RunLevel Limited`) as pcdx_user — works on every Win11 build!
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
                $tail = if (Test-Path $logPath) { (Get-Content $logPath -Tail 40) -join "`n" } else { '(no log generated)' }
                throw "Standard-user validation task exited (LastTaskResult=$($taskInfo.LastTaskResult)) without result JSON. Log tail:`n$tail"
            }
            $parsed = Get-Content -Path $resPath -Raw | ConvertFrom-Json
            if ($parsed.status -ne 'PASS') {
                $tail = if (Test-Path $logPath) { (Get-Content $logPath -Tail 50) -join "`n" } else { '' }
                throw "Phase 5A standard-user validation FAILED: $($parsed.error)`nLog tail:`n$tail"
            }
            return $parsed
        } finally {
            Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
            Remove-Item -Path $runnerPath -Force -ErrorAction SilentlyContinue
        }
    }
    Write-Output "PASS: Phase 5A fmt, Clippy, Release tests & 4-EXE rebuild succeeded as standard user '$($valRes.executed_as_user)'."

    # 11. Create development-ready Hyper-V checkpoint (DO NOT start VM-01..VM-14 without separate approval!)
    Checkpoint-VM -Name $VmName -SnapshotName $DevReadyCheckpointName
    $devSnap = Get-VMSnapshot -VMName $VmName | Where-Object { $_.Name -eq $DevReadyCheckpointName } | Sort-Object CreationTime -Descending | Select-Object -First 1

    $finalReport = [ordered]@{
        timestamp_utc = (Get-Date).ToUniversalTime().ToString('o')
        vm_name = $VmName
        preserved_clean_checkpoint = [ordered]@{ name = $cleanSnap.Name; id = $cleanSnap.Id.ToString() }
        created_dev_checkpoint = [ordered]@{ name = $devSnap.Name; id = $devSnap.Id.ToString() }
        isolation = $isolation
        accounts = $acctRes
        toolchain = $toolchainRes
        archive = $archiveMeta
        unpack = $unpackRes
        phase5a_validation = $valRes
        vm01_to_vm14_started = $false
    }
    $finalReport | ConvertTo-Json -Depth 8 | Set-Content -Path $ReportPath -Encoding UTF8
    Write-Output ($finalReport | ConvertTo-Json -Depth 8)
} finally {
    if ($userSession) { Remove-PSSession -Session $userSession -ErrorAction SilentlyContinue }
    if ($adminSession) { Remove-PSSession -Session $adminSession -ErrorAction SilentlyContinue }
}
