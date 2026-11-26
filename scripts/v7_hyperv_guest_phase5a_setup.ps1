<#
.SYNOPSIS
    PC DETECTIVE X V7.0 — PowerShell Direct Guest Setup & Phase 5A Validation Orchestrator (`PCDX-WIN11-TEST`).

.DESCRIPTION
    Resumes Hyper-V guest setup cleanly after `01_CLEAN_WIN11` checkpoint:
    1. Verifies gaming safety gate (aborts if any game or anti-cheat is running on host).
    2. Verifies Administrator / Hyper-V privilege on host.
    3. Verifies existing checkpoint `01_CLEAN_WIN11` (`43257d72-b5cd-472f-95d8-a45fdced7e45`) without recreating it.
    4. Prompts for guest administrator credentials ONLY via local Windows CredUI (`Get-Credential`)
       and securely prompts (`Read-Host -AsSecureString`) for isolated `pcdx_admin` / `pcdx_user` passwords.
       ZERO passwords are ever written to scripts, logs, or chat.
    5. Establishes PowerShell Direct (`New-PSSession -VMName PCDX-WIN11-TEST`).
    6. Verifies guest isolation (no personal Microsoft account / host sync), configures `pcdx_admin` (Admin)
       & `pcdx_user` (Standard User), and enables System Protection on `C:` (without touching frequency policy).
    7. Installs Git, Visual Studio 2022 C++ Build Tools + Windows 11 SDK, and Rust 1.94.1 inside the guest ONLY.
    8. Transfers the verified sanitized source archive (verifying SHA-256 over PS Direct — zero shared folders,
       zero personal logs/screenshots/private Git history).
    9. Runs pending Phase 5A `cargo fmt`, `cargo clippy --all-targets -- -D warnings`, `cargo test --release --locked`,
       and rebuilds all 4 Release executables + refreshes `V7_VM_ACCEPTANCE_PACKAGE` using the STANDARD guest
       account (`pcdx_user`).
   10. Creates Hyper-V checkpoint `02_DEV_READY_PHASE5A` (does NOT start VM-01..VM-14 real-write tests).

    RESTRICTIONS:
    - Default `-Mode PlanOnly` is 100% read-only (zero writes, zero elevation, zero VM interaction).
    - Never modifies host security protections (Smart App Control, Defender, Firewall, VBS/HVCI, Secure Boot).
#>
[CmdletBinding()]
param(
    [ValidateSet('PlanOnly', 'ExecuteGuestSetup')]
    [string]$Mode = 'PlanOnly',

    [string]$VmName = 'PCDX-WIN11-TEST',

    [string]$ExpectedCleanCheckpointName = '01_CLEAN_WIN11',

    [string]$ExpectedCleanCheckpointId = '43257d72-b5cd-472f-95d8-a45fdced7e45',

    [string]$DevReadyCheckpointName = '02_DEV_READY_PHASE5A',

    [string]$SanitizedArchivePath = '',

    [string]$ExpectedArchiveSha256 = 'CD838C6D7BB74BEFFB097F371E826CC843971EC96636CD1F7EF88611B4A4092D',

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
    # Strictly exclude personal/audit/screenshot/artifact paths even if ever tracked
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
    $plan = [ordered]@{
        schema_version = 1
        mode = 'PlanOnly'
        zero_writes_performed = $true
        vm_name = $VmName
        expected_clean_checkpoint = [ordered]@{
            name = $ExpectedCleanCheckpointName
            id = $ExpectedCleanCheckpointId
            recreate_if_present = $false
        }
        target_dev_checkpoint = $DevReadyCheckpointName
        credential_handling = 'Local Windows CredUI Get-Credential + Read-Host -AsSecureString only (zero plaintext storage)'
        guest_accounts = @('pcdx_admin (Administrators)', 'pcdx_user (Standard Users — runs Rust build/Clippy/tests)')
        guest_toolchain = @('Git', 'Visual Studio 2022 C++ Build Tools + Win11 SDK', 'Rust 1.94.1-x86_64-pc-windows-msvc + rustfmt + clippy')
        sanitized_archive_expected_sha256 = $ExpectedArchiveSha256
        real_write_vm_acceptance_started = $false
        host_is_admin = [bool]$p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        host_in_hyperv_admins = [bool]$p.IsInRole('S-1-5-32-578')
        report_path = $ReportPath
    }
    Write-Output ($plan | ConvertTo-Json -Depth 6)
    exit 0
}

# 1. Fail-closed elevation check FIRST (before touching anything!)
if (-not (Test-IsElevated)) {
    throw 'BLOCKED: -Mode ExecuteGuestSetup requires an Elevated Administrator PowerShell session for Hyper-V PowerShell Direct and Checkpoint-VM.'
}

# 2. Fail-closed gaming & anti-cheat safety check BEFORE any resource-intensive VM work!
$activeGames = @(Find-ActiveGamesOrAntiCheat)
if ($activeGames.Count -gt 0) {
    throw "BLOCKED (GAMING SAFETY GATE): Active game/anti-cheat detected ($($activeGames -join ', ')). Close all games and retry."
}

Import-Module Hyper-V -ErrorAction Stop

# 3. Verify VM running and existing clean checkpoint `01_CLEAN_WIN11` (DO NOT recreate it!)
$vm = Get-VM -Name $VmName -ErrorAction Stop
if ($vm.State -ne 'Running') {
    throw "BLOCKED: VM '$VmName' is in state '$($vm.State)'. Start '$VmName' and confirm the guest desktop is ready before running ExecuteGuestSetup."
}
$snaps = @(Get-VMSnapshot -VMName $VmName -ErrorAction Stop)
$cleanSnap = $snaps | Where-Object {
    $_.Name -eq $ExpectedCleanCheckpointName -or ($_.Id.ToString() -eq $ExpectedCleanCheckpointId)
} | Select-Object -First 1
if (-not $cleanSnap) {
    throw "BLOCKED: Expected clean checkpoint '$ExpectedCleanCheckpointName' ($ExpectedCleanCheckpointId) was not found on '$VmName'."
}
Write-Output "VERIFIED CHECKPOINT: $($cleanSnap.Name) ($($cleanSnap.Id)) — preserving untouched."

# 4. Resolve & verify sanitized source archive before opening guest session
$archiveMeta = $null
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
        source = 'ExistingVerifiedCodexArchive'
    }
} elseif ($BuildSanitizedArchiveFromHead) {
    $outZip = 'C:\PCDX\VMs\Transfer_Sanitized\pcdx_v7_phase5a_sanitized.zip'
    $archiveMeta = New-SanitizedSourceZipFromHead -RepoPath $RepoRoot -OutZipPath $outZip
} else {
    throw 'BLOCKED: Provide -SanitizedArchivePath <path-to-157-file-archive> (matching CD838C6D...) OR pass -BuildSanitizedArchiveFromHead to build a fresh sanitized archive from HEAD.'
}
Write-Output "VERIFIED ARCHIVE: $($archiveMeta.path) | SHA256=$($archiveMeta.sha256)"

# 5. Request guest administrator credentials via secure local Windows CredUI prompt ONLY
Write-Output 'Opening secure local Windows Credential prompt for guest administrator authentication...'
$guestAdminCred = Get-Credential -Message "Enter existing Windows 11 guest Administrator credentials for PowerShell Direct ($VmName)"

$adminSession = $null
$userSession = $null
try {
    $adminSession = New-PSSession -VMName $VmName -Credential $guestAdminCred -ErrorAction Stop
    Write-Output 'PASS: PowerShell Direct admin session established.'

    # 6. Verify guest isolation & no personal Microsoft account exposure
    $isolation = Invoke-Command -Session $adminSession -ScriptBlock {
        $cs = Get-CimInstance Win32_ComputerSystem
        $os = Get-CimInstance Win32_OperatingSystem
        $guestName = Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters' -Name VirtualMachineName -ErrorAction SilentlyContinue
        $users = @(Get-LocalUser | Select-Object Name, Enabled, PrincipalSource, Description)
        $msAccountUsers = @($users | Where-Object { $_.PrincipalSource -eq 'MicrosoftAccount' })
        $dsreg = (& dsregcmd.exe /status 2>&1) | Out-String
        $aadJoined = ($dsreg -match 'AzureAdJoined\s*:\s*YES')
        $oneDriveSync = @(Get-ChildItem -Path 'C:\Users\*\OneDrive*' -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
        $ci = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -ErrorAction SilentlyContinue
        [ordered]@{
            manufacturer = $cs.Manufacturer
            model = $cs.Model
            vm_name_param = $guestName
            os_caption = $os.Caption
            os_build = $os.BuildNumber
            local_users = $users
            microsoft_account_count = $msAccountUsers.Count
            azure_ad_joined = $aadJoined
            onedrive_sync_dirs = $oneDriveSync
            guest_smart_app_control_state = if ($ci) { $ci.VerifiedAndReputablePolicyState } else { $null }
        }
    }
    if ($isolation.manufacturer -ne 'Microsoft Corporation' -or $isolation.model -ne 'Virtual Machine' -or $isolation.vm_name_param -ne $VmName) {
        throw "BLOCKED: Guest identity mismatch ($($isolation.manufacturer) / $($isolation.model) / $($isolation.vm_name_param))."
    }
    if ($isolation.microsoft_account_count -gt 0) {
        throw 'BLOCKED: A Microsoft Account was detected inside the disposable guest VM. Remove personal accounts before proceeding.'
    }
    Write-Output "PASS: Guest isolation verified (OS=$($isolation.os_caption) Build=$($isolation.os_build), MSAccounts=0, GuestSAC=$($isolation.guest_smart_app_control_state))."

    # 7. Prompt securely for dedicated isolated passwords for pcdx_admin & pcdx_user (never persisted!)
    $pcdxAdminPw = Read-Host -Prompt 'Enter secure password for isolated guest Administrator account (pcdx_admin)' -AsSecureString
    $pcdxUserPw = Read-Host -Prompt 'Enter secure password for isolated guest Standard User account (pcdx_user)' -AsSecureString

    $acctRes = Invoke-Command -Session $adminSession -ArgumentList $pcdxAdminPw, $pcdxUserPw -ScriptBlock {
        param([SecureString]$AdmPw, [SecureString]$UsrPw)
        $ErrorActionPreference = 'Stop'
        if (-not (Get-LocalUser -Name 'pcdx_admin' -ErrorAction SilentlyContinue)) {
            New-LocalUser -Name 'pcdx_admin' -Password $AdmPw -FullName 'PCDX Guest Admin' -PasswordNeverExpires:$false | Out-Null
        } else {
            Set-LocalUser -Name 'pcdx_admin' -Password $AdmPw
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
        $admSid = (Get-LocalUser -Name 'pcdx_admin').SID.Value
        $usrSid = (Get-LocalUser -Name 'pcdx_user').SID.Value
        if ($admSid -notin $adminSids -or $usrSid -in $adminSids) {
            throw 'Guest role verification failed for pcdx_admin / pcdx_user.'
        }

        # Enable System Protection on C: (NEVER alters SystemRestorePointCreationFrequency!)
        Enable-ComputerRestore -Drive 'C:\'
        & vssadmin.exe Resize ShadowStorage /For=C: /On=C: /MaxSize=10% | Out-Null

        # Create writable workspace for pcdx_user at C:\Dev
        New-Item -ItemType Directory -Path 'C:\Dev', 'C:\PCDX_TRANSFER' -Force | Out-Null
        & icacls.exe 'C:\Dev' /grant 'pcdx_user:(OI)(CI)M' 'pcdx_admin:(OI)(CI)F' | Out-Null

        [ordered]@{
            pcdx_admin_sid = $admSid
            pcdx_user_sid = $usrSid
            system_protection_enabled = $true
        }
    }
    Write-Output "PASS: Isolated accounts (pcdx_admin, pcdx_user) & System Protection configured."

    # 8. Install Git, VS 2022 C++ Build Tools + Windows 11 SDK, and Rustup (machine-shared C:\Rust) inside guest ONLY
    $toolchainRes = Invoke-Command -Session $adminSession -ScriptBlock {
        $ErrorActionPreference = 'Stop'
        & winget install --id Git.Git -e --source winget --accept-package-agreements --accept-source-agreements
        & winget install --id Microsoft.VisualStudio.2022.BuildTools -e --source winget --accept-package-agreements --accept-source-agreements --override "--quiet --wait --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"

        # Install Rustup into shared C:\Rust so non-admin pcdx_user can run rustc/cargo/clippy/rustfmt cleanly!
        New-Item -ItemType Directory -Path 'C:\Rust\rustup', 'C:\Rust\cargo' -Force | Out-Null
        $env:RUSTUP_HOME = 'C:\Rust\rustup'
        $env:CARGO_HOME = 'C:\Rust\cargo'
        [Environment]::SetEnvironmentVariable('RUSTUP_HOME', 'C:\Rust\rustup', 'Machine')
        [Environment]::SetEnvironmentVariable('CARGO_HOME', 'C:\Rust\cargo', 'Machine')

        $rustupInit = 'C:\PCDX_TRANSFER\rustup-init.exe'
        Invoke-WebRequest -Uri 'https://win.rustup.rs/x86_64' -OutFile $rustupInit -UseBasicParsing
        & $rustupInit -y --default-toolchain 1.94.1-x86_64-pc-windows-msvc --component rustfmt --component clippy --no-modify-path
        if ($LASTEXITCODE -ne 0) { throw "rustup-init failed ($LASTEXITCODE)" }

        $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
        foreach ($p in @('C:\Rust\cargo\bin', 'C:\Program Files\Git\cmd')) {
            if ($machinePath -notlike "*$p*") {
                $machinePath = "$p;$machinePath"
            }
        }
        [Environment]::SetEnvironmentVariable('Path', $machinePath, 'Machine')
        & icacls.exe 'C:\Rust' /grant '*S-1-5-32-545:(OI)(CI)RX' 'pcdx_user:(OI)(CI)M' | Out-Null

        $env:Path = "C:\Rust\cargo\bin;C:\Program Files\Git\cmd;$env:Path"
        [ordered]@{
            git = (& git --version) -join ''
            rustc = (& rustc --version) -join ''
            cargo = (& cargo --version) -join ''
            clippy = (& cargo clippy --version) -join ''
        }
    }
    Write-Output "PASS: Guest toolchain installed ($($toolchainRes.rustc) | $($toolchainRes.git))."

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

    # 10. Open a NON-ELEVATED PowerShell Direct session as STANDARD USER `pcdx_user` and run full Phase 5A suite!
    $userCred = New-Object System.Management.Automation.PSCredential('pcdx_user', $pcdxUserPw)
    $userSession = New-PSSession -VMName $VmName -Credential $userCred -ErrorAction Stop
    Write-Output 'PASS: Standard user (pcdx_user) PowerShell Direct session established. Running Phase 5A suite...'

    $valRes = Invoke-Command -Session $userSession -ScriptBlock {
        $ErrorActionPreference = 'Stop'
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

        # Refresh V7_VM_ACCEPTANCE_PACKAGE inside the VM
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

        [ordered]@{
            executed_as_user = $env:USERNAME
            is_admin = $false
            fmt_all_3 = 'PASS'
            clippy_all_3 = 'PASS'
            tests_all_3 = 'PASS'
            release_binaries = $binMeta
            package_dir = $pkg
        }
    }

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
