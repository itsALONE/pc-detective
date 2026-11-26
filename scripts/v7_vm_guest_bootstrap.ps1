<#
.SYNOPSIS
    PC DETECTIVE X V7.0 — Guest VM Bootstrap & Phase 5A Validation Helper (FOR EXECUTION INSIDE `PCDX-WIN11-TEST` ONLY).

.DESCRIPTION
    Automates post-Windows-11-install setup INSIDE the disposable Hyper-V VM `PCDX-WIN11-TEST`:
    - Stage `Preflight`              : Strictly read-only guest inspection (OS, VM identity, System Restore, accounts, Rust/MSVC/Git).
    - Stage `SetupAccountsAndRestore`: Creates isolated local accounts (`pcdx_user` Standard + `pcdx_admin` Admin) with interactive
                                       secure password prompts (zero hardcoded credentials) and enables System Protection on `C:`.
                                       NEVER modifies `SystemRestorePointCreationFrequency`.
    - Stage `InstallDevToolchain`    : Installs Git, Visual Studio 2022 Build Tools (MSVC + Win11 SDK), and Rustup via winget,
                                       then installs and pins Rust `1.94.1-x86_64-pc-windows-msvc`.
    - Stage `RunPhase5AValidation`   : Clones the clean Git bundle into `C:\Dev\pc-detective-x` (preserving full Git history),
                                       runs `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --release --locked`
                                       across all 3 Rust packages, rebuilds all 4 Release executables, and refreshes `V7_VM_ACCEPTANCE_PACKAGE`.

    PHYSICAL HOST PROTECTION (NON-NEGOTIABLE):
    - Refuses to execute any mutating stage unless OS SMBIOS confirms a Virtual Machine (`Microsoft Corporation / Virtual Machine` or other hypervisor).
#>
[CmdletBinding()]
param(
    [ValidateSet('Preflight', 'SetupAccountsAndRestore', 'InstallDevToolchain', 'RunPhase5AValidation')]
    [string]$Stage = 'Preflight',

    [string]$DevRepoDir = 'C:\Dev\pc-detective-x',

    [string]$BundlePath = 'C:\PCDX_TRANSFER\pc-detective-x_v7_phase5a.bundle',

    [string]$ExpectedCommit,

    [string]$StandardUserName = 'pcdx_user',

    [string]$SeparateAdminName = 'pcdx_admin'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-RunningInsideVirtualMachine {
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    $bios = Get-CimInstance Win32_BIOS -ErrorAction Stop
    $guestName = Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters' -Name VirtualMachineName -ErrorAction SilentlyContinue
    $isVm = $cs.Manufacturer -eq 'Microsoft Corporation' -and $cs.Model -eq 'Virtual Machine' -and $guestName -eq 'PCDX-WIN11-TEST'
    return [ordered]@{
        is_vm = [bool]$isVm
        manufacturer = [string]$cs.Manufacturer
        model = [string]$cs.Model
        bios = [string]$bios.Manufacturer
    }
}

function Assert-GuestVmOnly {
    $vm = Test-RunningInsideVirtualMachine
    if (-not $vm.is_vm) {
        throw "BLOCKED: Bare-metal physical host detected ($($vm.manufacturer) / $($vm.model)). This bootstrap script MUST ONLY run inside the disposable Hyper-V VM (PCDX-WIN11-TEST)."
    }
    return $vm
}

function Test-IsElevatedGuest {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if ($Stage -eq 'Preflight') {
    $vm = Test-RunningInsideVirtualMachine
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    $gitVer = try { (& git --version 2>$null) -join '' } catch { 'NOT_INSTALLED' }
    $rustcVer = try { (& rustc --version 2>$null) -join '' } catch { 'NOT_INSTALLED' }
    $cargoVer = try { (& cargo --version 2>$null) -join '' } catch { 'NOT_INSTALLED' }
    $out = [ordered]@{
        stage = 'Preflight'
        zero_writes_performed = $true
        vm_check = $vm
        os_caption = if ($os) { [string]$os.Caption } else { 'Unknown' }
        os_build = if ($os) { [string]$os.BuildNumber } else { 'Unknown' }
        is_elevated = Test-IsElevatedGuest
        git = $gitVer
        rustc = $rustcVer
        cargo = $cargoVer
        dev_repo_exists = (Test-Path $DevRepoDir)
        bundle_exists = (Test-Path $BundlePath)
    }
    Write-Output ($out | ConvertTo-Json -Depth 5)
    exit 0
}

$null = Assert-GuestVmOnly

switch ($Stage) {
    'SetupAccountsAndRestore' {
        if (-not (Test-IsElevatedGuest)) {
            throw 'SetupAccountsAndRestore must be run in an Elevated Administrator PowerShell inside PCDX-WIN11-TEST.'
        }

        if (-not (Get-LocalUser -Name $StandardUserName -ErrorAction SilentlyContinue)) {
            $stdPw = Read-Host -Prompt "Enter password for isolated Standard User '$StandardUserName'" -AsSecureString
            New-LocalUser -Name $StandardUserName -Password $stdPw -FullName 'PCDX Standard Test User' -PasswordNeverExpires:$false | Out-Null
            Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $StandardUserName -ErrorAction SilentlyContinue
        }

        if (-not (Get-LocalUser -Name $SeparateAdminName -ErrorAction SilentlyContinue)) {
            $admPw = Read-Host -Prompt "Enter password for isolated Separate Admin '$SeparateAdminName'" -AsSecureString
            New-LocalUser -Name $SeparateAdminName -Password $admPw -FullName 'PCDX Separate Test Admin' -PasswordNeverExpires:$false | Out-Null
            Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $SeparateAdminName -ErrorAction Stop
        }

        $adminGroup = @(Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { $_.SID.Value })
        if ((Get-LocalUser $StandardUserName).SID.Value -in $adminGroup -or (Get-LocalUser $SeparateAdminName).SID.Value -notin $adminGroup) { throw 'Guest account roles do not match the acceptance plan.' }
        # Enable Windows System Protection on C: (NEVER alters SystemRestorePointCreationFrequency!)
        Enable-ComputerRestore -Drive 'C:\'
        & vssadmin.exe Resize ShadowStorage /For=C: /On=C: /MaxSize=10% | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Guest command failed ($LASTEXITCODE); inspect before retry." }

        Write-Output "PASS: Isolated accounts ($StandardUserName, $SeparateAdminName) and System Protection on C: configured inside VM."
    }

    'InstallDevToolchain' {
        if (-not (Test-IsElevatedGuest)) {
            throw 'InstallDevToolchain must be run in an Elevated Administrator PowerShell inside PCDX-WIN11-TEST.'
        }
        Write-Output 'Installing Git, VS 2022 Build Tools (MSVC + Win11 SDK), and Rustup via winget...'
        & winget install --id Git.Git -e --source winget --accept-package-agreements --accept-source-agreements
        if ($LASTEXITCODE -ne 0) { throw "Guest command failed ($LASTEXITCODE); inspect before retry." }
        & winget install --id Microsoft.VisualStudio.2022.BuildTools -e --source winget --accept-package-agreements --accept-source-agreements --override "--quiet --wait --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
        if ($LASTEXITCODE -ne 0) { throw "Guest command failed ($LASTEXITCODE); inspect before retry." }
        & winget install --id Rustlang.Rustup -e --source winget --accept-package-agreements --accept-source-agreements
        if ($LASTEXITCODE -ne 0) { throw "Guest command failed ($LASTEXITCODE); inspect before retry." }

        $cargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
        if (Test-Path $cargoBin) {
            $env:Path = "$cargoBin;$env:Path"
        }
        & rustup toolchain install 1.94.1-x86_64-pc-windows-msvc --component rustfmt --component clippy
        if ($LASTEXITCODE -ne 0) { throw "Guest command failed ($LASTEXITCODE); inspect before retry." }
        & rustup default 1.94.1-x86_64-pc-windows-msvc
        if ($LASTEXITCODE -ne 0) { throw "Guest command failed ($LASTEXITCODE); inspect before retry." }
        Write-Output 'PASS: Toolchain installed. Re-open PowerShell and verify rustc --version == 1.94.1.'
    }

    'RunPhase5AValidation' {
        if ($ExpectedCommit -notmatch '^[a-fA-F0-9]{40}$') { throw 'Pass the full commit recorded at export.' }
        if (Test-IsElevatedGuest) { throw 'Run build and regression as the standard guest user.' }
        if (-not (Test-Path $DevRepoDir)) {
            if (-not (Test-Path $BundlePath)) {
                throw "Clean Git bundle not found at $BundlePath. Export it on host via scripts/v7_create_hyperv_win11_vm.ps1 -Mode ExportCleanRepoBundle and copy it into C:\PCDX_TRANSFER\."
            }
            New-Item -ItemType Directory -Path (Split-Path -Parent $DevRepoDir) -Force | Out-Null
            & git clone --branch feat/v7-detective-optimizer $BundlePath $DevRepoDir
            if ($LASTEXITCODE -ne 0) { throw "git clone from bundle failed ($LASTEXITCODE)" }

        }

        Set-Location $DevRepoDir
        $actualCommit = git rev-parse HEAD
        if ($LASTEXITCODE -ne 0 -or $actualCommit -ne $ExpectedCommit) { throw 'Unexpected guest checkout commit.' }
        $dirty = git status --porcelain
        if ($LASTEXITCODE -ne 0 -or $dirty -or (git branch --show-current) -ne 'feat/v7-detective-optimizer') { throw 'Wrong branch or dirty validation checkout.' }
        & rustup override set 1.94.1-x86_64-pc-windows-msvc
        if ($LASTEXITCODE -ne 0) { throw "Guest command failed ($LASTEXITCODE); inspect before retry." }
        $env:CARGO_INCREMENTAL = '0'

        Write-Output '=== 1. RUSTFMT CHECK (ALL 3) ==='
        & cargo fmt --manifest-path recovery/Cargo.toml -- --check
        if ($LASTEXITCODE -ne 0) { throw 'recovery fmt failed' }
        & cargo fmt --manifest-path optimizer/Cargo.toml -- --check
        if ($LASTEXITCODE -ne 0) { throw 'optimizer fmt failed' }
        & cargo fmt -- --check
        if ($LASTEXITCODE -ne 0) { throw 'root fmt failed' }

        Write-Output '=== 2. CLIPPY (ALL 3, -D warnings) ==='
        & cargo clippy --manifest-path recovery/Cargo.toml --locked --all-targets -- -D warnings
        if ($LASTEXITCODE -ne 0) { throw 'recovery clippy failed' }
        & cargo clippy --manifest-path optimizer/Cargo.toml --locked --all-targets -- -D warnings
        if ($LASTEXITCODE -ne 0) { throw 'optimizer clippy failed' }
        & cargo clippy --locked --all-targets -- -D warnings
        if ($LASTEXITCODE -ne 0) { throw 'root clippy failed' }

        Write-Output '=== 3. RELEASE TESTS (ALL 3 CRATES) ==='
        & cargo test --manifest-path recovery/Cargo.toml --release --locked
        if ($LASTEXITCODE -ne 0) { throw 'recovery tests failed' }
        & cargo test --manifest-path optimizer/Cargo.toml --release --locked
        if ($LASTEXITCODE -ne 0) { throw 'optimizer tests failed' }
        & cargo test --release --locked
        if ($LASTEXITCODE -ne 0) { throw 'root phase4/5a regression tests failed' }

        Write-Output '=== 4. REBUILD ALL 4 RELEASE EXECUTABLES ==='
        & cargo build --manifest-path recovery/Cargo.toml --release --bins --locked
        if ($LASTEXITCODE -ne 0) { throw 'recovery release build failed' }
        & cargo build --manifest-path optimizer/Cargo.toml --release --bins --locked
        if ($LASTEXITCODE -ne 0) { throw 'optimizer release build failed' }
        & cargo build --release --bin pc-detective-x --locked
        if ($LASTEXITCODE -ne 0) { throw 'root release build failed' }

        Write-Output '=== 5. REFRESH V7_VM_ACCEPTANCE_PACKAGE INSIDE VM ==='
        $pkg = Join-Path $DevRepoDir 'dist\V7_VM_ACCEPTANCE_PACKAGE'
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
        $manifestBins = @()
        foreach ($b in $bins) {
            $dst = Join-Path $binDir $b.name
            Copy-Item -Path $b.src -Destination $dst -Force
            $h = (Get-FileHash -Path $dst -Algorithm SHA256).Hash
            $shaLines += "$h  bin/$($b.name)"
            $manifestBins += [ordered]@{ name = $b.name; size_bytes = (Get-Item $dst).Length; sha256 = $h }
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
            package_version = 'V7.0-Phase5A-VerifiedBuild'
            created_utc = (Get-Date).ToUniversalTime().ToString('o')
            base_commit = (git rev-parse HEAD).Trim()
            rebuild_required_after_gaming = $false
            built_inside_vm = $true
            binaries = $manifestBins
        }
        ($manifest | ConvertTo-Json -Depth 6) | Set-Content -Path (Join-Path $pkg 'PACKAGE_MANIFEST.json') -Encoding UTF8

        Write-Output 'PASS: Phase 5A build, fmt, Clippy, tests, and V7_VM_ACCEPTANCE_PACKAGE refresh complete inside PCDX-WIN11-TEST.'
    }
}
