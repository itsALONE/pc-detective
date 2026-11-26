<#
.SYNOPSIS
    PC DETECTIVE X V7.0 — Reproducible Hyper-V Windows 11 Development & Testing VM Provisioner (`PCDX-WIN11-TEST`).

.DESCRIPTION
    Creates and configures the isolated Generation 2 Hyper-V VM `PCDX-WIN11-TEST` under `C:\PCDX\VMs`
    using the locally fingerprinted Windows 11 x64 English ISO:
        C:\PCDX\ISO\Windows11_Client_x64_en-us_26300_9457.iso

    GAMING & HOST SAFETY INVARIANTS (NON-NEGOTIABLE):
    - Default mode (`-Mode PlanOnly`) is 100% READ-ONLY and performs ZERO system or disk writes.
    - `-Mode CreateVm` REFUSES to run while any game or anti-cheat (`ROB RUN`, `Easy Anti-Cheat`, etc.)
      is active via `scripts/game_safety.ps1`.
    - Requires an Elevated Administrator PowerShell session (never attempts silent UAC bypass).
    - NEVER modifies host Windows security settings (Defender, Firewall, Smart App Control, VBS/HVCI, Secure Boot).
    - NEVER mounts host personal directories or exposes host credentials to the VM.
    - NEVER starts the VM automatically unless `-StartVm` is explicitly passed.
#>
[CmdletBinding()]
param(
    [ValidateSet('PlanOnly', 'CreateVm', 'ExportCleanRepoBundle')]
    [string]$Mode = 'PlanOnly',

    [ValidateSet('PCDX-WIN11-TEST')]
    [string]$VmName = 'PCDX-WIN11-TEST',

    [string]$VmRootDir = 'C:\PCDX\VMs',

    [string]$IsoPath = 'C:\PCDX\ISO\Windows11_Client_x64_en-us_26300_9457.iso',



    [int]$CpuCount = 8,

    [int]$MemoryGB = 12,

    [int]$DiskSizeGB = 120,

    [ValidateSet('Default Switch')]
    [string]$SwitchName = 'Default Switch',



    [switch]$StartVm
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ExpectedIsoSha256 = 'BD4307DF32BC8AF33B39CCECB1174AEB345386630F89A2B86C7A4E36B55EA650'
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir
$GameSafetyScript = Join-Path $ScriptDir 'game_safety.ps1'

if (-not (Test-Path $GameSafetyScript)) {
    throw "Missing required gaming safety helper: $GameSafetyScript"
}
. $GameSafetyScript

$VmBaseDir = Join-Path $VmRootDir $VmName
$VhdxDir = Join-Path $VmBaseDir 'Virtual Hard Disks'
$VhdxPath = Join-Path $VhdxDir "$VmName.vhdx"
$SnapshotDir = Join-Path $VmBaseDir 'Snapshots'
$TransferDir = Join-Path $VmRootDir 'Transfer_CleanRepo_NoSecrets'

function Get-HyperVPlanSummary {
    $vmms = Get-CimInstance Win32_Service -Filter "Name='vmms'" -ErrorAction SilentlyContinue
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
    $diskC = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'" -ErrorAction SilentlyContinue
    $isoExists = Test-Path $IsoPath
    $isoSize = if ($isoExists) { (Get-Item $IsoPath).Length } else { 0 }
    return [ordered]@{
        schema_version = 1
        mode = $Mode
        zero_writes_performed = ($Mode -eq 'PlanOnly')
        vm_name = $VmName
        vm_root_dir = $VmRootDir
        vm_base_dir = $VmBaseDir
        vhdx_path = $VhdxPath
        snapshot_dir = $SnapshotDir
        generation = 2
        vcpu_count = $CpuCount
        ram_gb = $MemoryGB
        dynamic_memory_enabled = $false
        disk_gb_dynamic = $DiskSizeGB
        secure_boot = 'On (MicrosoftWindows)'
        virtual_tpm_2_0 = $true
        checkpoint_type = 'Production (manual named checkpoints)'
        network_switch = $SwitchName
        host_personal_files_exposed = $false
        auto_start_vm = [bool]$StartVm
        iso_path = $IsoPath
        iso_exists = $isoExists
        iso_size_bytes = $isoSize
        expected_iso_sha256 = $ExpectedIsoSha256
        host_hypervisor_present = if ($cs) { [bool]$cs.HypervisorPresent } else { $false }
        host_vmms_state = if ($vmms) { "$($vmms.StartMode)|$($vmms.State)" } else { 'NOT_INSTALLED' }
        host_c_free_gb = if ($diskC) { [math]::Round($diskC.FreeSpace / 1GB, 2) } else { 0 }
        current_session_is_admin = [bool](Test-IsElevated)
    }
}

if ($Mode -eq 'PlanOnly') {
    $summary = Get-HyperVPlanSummary
    $summary.note = 'Strictly read-only Hyper-V VM plan generated. Zero VM creation, zero disk writes, zero VM startup performed.'
    Write-Output ($summary | ConvertTo-Json -Depth 6)
    exit 0
}

if ($Mode -eq 'CreateVm' -and -not (Test-IsElevated)) {
    throw 'BLOCKED: -Mode CreateVm requires an Elevated Administrator PowerShell session to create and configure the Hyper-V VM.'
}

# All non-PlanOnly modes strictly enforce the gaming & anti-cheat safety gate!
Add-Type -AssemblyName System.ServiceProcess -ErrorAction SilentlyContinue
$activeGames = @(Find-ActiveGamesOrAntiCheat)
if ($activeGames.Count -gt 0) {
    throw "BLOCKED (GAMING SAFETY MODE): Active game or anti-cheat detected ($($activeGames -join ', ')). Close all games before running -Mode $Mode."
}

if ($Mode -eq 'ExportCleanRepoBundle') {
    if ((git -C $RepoRoot branch --show-current) -ne 'feat/v7-detective-optimizer') { throw 'Unexpected export branch.' }
    $dirty = git -C $RepoRoot status --porcelain
    if ($LASTEXITCODE -ne 0 -or $dirty) { throw 'Clean checkout required for matching scripts and bundle.' }
    if (Test-Path -LiteralPath $TransferDir) { throw 'Use a fresh transfer directory; inspect previous export first.' }
    if (-not (Test-Path $TransferDir)) {
        New-Item -ItemType Directory -Path $TransferDir -Force | Out-Null
    }
    $head = (git -C $RepoRoot rev-parse HEAD).Trim()
    $branch = (git -C $RepoRoot rev-parse --abbrev-ref HEAD).Trim()
    $bundlePath = Join-Path $TransferDir 'pc-detective-x_v7_phase5a.bundle'
    & git -C $RepoRoot bundle create $bundlePath $branch
    if ($LASTEXITCODE -ne 0) { throw "git bundle create failed ($LASTEXITCODE)" }
    & git -C $RepoRoot bundle verify $bundlePath | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "git bundle verify failed ($LASTEXITCODE)" }

    # Copy ONLY the guest bootstrap script + VM acceptance runbook/harness (zero personal data or credentials!)
    Copy-Item -Path (Join-Path $RepoRoot 'scripts\v7_vm_guest_bootstrap.ps1') -Destination $TransferDir -Force
    Copy-Item -Path (Join-Path $RepoRoot 'scripts\v7_vm_acceptance_harness.ps1') -Destination $TransferDir -Force
    Copy-Item -Path (Join-Path $RepoRoot 'scripts\game_safety.ps1') -Destination $TransferDir -Force

    $bundleHash = (Get-FileHash -Path $bundlePath -Algorithm SHA256).Hash
    $out = [ordered]@{
        mode = 'ExportCleanRepoBundle'
        branch = $branch
        head = $head
        transfer_dir = $TransferDir
        bundle_path = $bundlePath
        bundle_sha256 = $bundleHash
        transfer_scope = 'Reachable Git history and selected scripts; review for secrets before transfer'
    }
    Write-Output ($out | ConvertTo-Json -Depth 5)
    exit 0
}

# Mode: CreateVm (requires Elevated Administrator + Hyper-V module)
if (-not (Test-IsElevated)) {
    throw 'BLOCKED: -Mode CreateVm requires an Elevated Administrator PowerShell session to create and configure the Hyper-V VM.'
}

Import-Module Hyper-V -ErrorAction Stop

$vmms = Get-Service -Name vmms -ErrorAction Stop
if ($vmms.Status -ne 'Running') {
    throw "BLOCKED: Hyper-V Virtual Machine Management service (vmms) is not running (Status=$($vmms.Status))."
}

if (-not (Test-Path $IsoPath)) {
    throw "BLOCKED: Windows 11 ISO not found at $IsoPath."
}
& {
    $actualHash = (Get-FileHash -Path $IsoPath -Algorithm SHA256).Hash
    if ($actualHash -ne $ExpectedIsoSha256.ToUpperInvariant()) {
        throw "BLOCKED: ISO SHA-256 mismatch! Expected=$ExpectedIsoSha256 Actual=$actualHash"
    }
}

$existing = Get-VM -Name $VmName -ErrorAction SilentlyContinue
if ($existing) {
    throw "ABORTED: Hyper-V VM '$VmName' already exists (State=$($existing.State)). Remove or inspect it manually before recreating."
}

$switch = Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue
if (-not $switch) {
    throw "BLOCKED: Hyper-V virtual switch '$SwitchName' not found. Available switches: $((Get-VMSwitch | Select-Object -ExpandProperty Name) -join ', ')"
}

if (Test-Path -LiteralPath $VmBaseDir) { throw 'Existing VM directory: inspect partial provisioning before retry.' }
New-Item -ItemType Directory -Path $VmBaseDir, $VhdxDir, $SnapshotDir -Force | Out-Null

# 1. Create 120 GB dynamically expanding VHDX under C:\PCDX\VMs\PCDX-WIN11-TEST\Virtual Hard Disks\
New-VHD -Path $VhdxPath -SizeBytes ([int64]$DiskSizeGB * 1GB) -Dynamic | Out-Null

# 2. Create Generation 2 VM with 12 GB static startup RAM & isolated Default Switch
New-VM -Name $VmName `
    -Generation 2 `
    -MemoryStartupBytes ([int64]$MemoryGB * 1GB) `
    -VHDPath $VhdxPath `
    -Path $VmRootDir `
    -SwitchName $SwitchName | Out-Null

# 3. Configure 8 vCPUs, fixed 12 GB RAM, Production Checkpoints, Snapshot location & disabled automatic checkpoints
Set-VMProcessor -VMName $VmName -Count $CpuCount
Set-VMMemory -VMName $VmName -DynamicMemoryEnabled $false -StartupBytes ([int64]$MemoryGB * 1GB)
Set-VM -Name $VmName `
    -CheckpointType Production `
    -AutomaticCheckpointsEnabled $false `
    -SnapshotFileLocation $SnapshotDir `
    -SmartPagingFilePath $VmBaseDir

# 4. Keep Guest Service Interface disabled by default (strict host isolation; zero unsolicited host-to-guest copies)
Disable-VMIntegrationService -VMName $VmName -Name 'Guest Service Interface' -ErrorAction Stop

# 5. Attach Windows 11 ISO DVD drive & enable UEFI Secure Boot (MicrosoftWindows)
$dvd = Add-VMDvdDrive -VMName $VmName -Path $IsoPath -Passthru
Set-VMFirmware -VMName $VmName `
    -EnableSecureBoot On `
    -SecureBootTemplate 'MicrosoftWindows' `
    -FirstBootDevice $dvd

# 6. Enable Virtual TPM 2.0 (required for Windows 11 24H2/26300 & realistic VM acceptance!)
Set-VMKeyProtector -VMName $VmName -NewLocalKeyProtector
Enable-VMTPM -VMName $VmName

$createdVm = Get-VM -Name $VmName
$sec = Get-VMSecurity -VMName $VmName
$fw = Get-VMFirmware -VMName $VmName
$proc = Get-VMProcessor -VMName $VmName
$vhdInfo = Get-VHD -Path $VhdxPath

if ($fw.SecureBoot -ne 'On' -or -not $sec.TpmEnabled) { throw 'VM boot protection check failed; leave VM off.' }
if ($StartVm) {
    if (@(Find-ActiveGamesOrAntiCheat).Count) { throw 'Gaming gate no longer clear.' }
    Start-VM -Name $VmName
}

$result = [ordered]@{
    status = 'CREATED_AND_CONFIGURED'
    vm_name = $createdVm.Name
    state = [string](Get-VM -Name $VmName).State
    generation = $createdVm.Generation
    vcpu_count = $proc.Count
    ram_gb = [math]::Round($createdVm.MemoryStartup / 1GB, 2)
    dynamic_memory = $createdVm.DynamicMemoryEnabled
    vhdx_path = $VhdxPath
    vhdx_max_gb = [math]::Round($vhdInfo.Size / 1GB, 2)
    vhdx_type = [string]$vhdInfo.VhdType
    secure_boot = [string]$fw.SecureBoot
    secure_boot_template = [string]$fw.SecureBootTemplate
    tpm_enabled = [bool]$sec.TpmEnabled
    checkpoint_type = [string]$createdVm.CheckpointType
    snapshot_dir = $createdVm.SnapshotFileLocation
    iso_attached = $IsoPath
    network_switch = $SwitchName
    next_step = if ($StartVm) { 'Connect via vmconnect.exe localhost PCDX-WIN11-TEST and complete Windows 11 installation.' } else { 'VM left OFF as requested. Start via Start-VM -Name PCDX-WIN11-TEST when ready to install Windows 11.' }
}
Write-Output ($result | ConvertTo-Json -Depth 6)
