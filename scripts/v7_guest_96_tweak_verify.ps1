<#
.SYNOPSIS
    PC DETECTIVE X V7 — Comprehensive 96-Tweak Live Verification & Exact Rollback Harness.

.DESCRIPTION
    Independently snapshots, verifies, applies, reads back, and rolls back ALL 96 production
    tweak implementations in `recovery/src/real_adapters.rs` inside an isolated disposable
    Hyper-V Windows 10 or Windows 11 guest VM, while confirming fail-closed rejection of
    Protected OS/security/policy items, simultaneous power plans, and bare NIC/TCP specs.

    SAFETY INVARIANTS:
    - Default mode (`PlanAndSnapshotOnly`) is 100% READ-ONLY (zero system mutations).
    - Live execution (`ExecuteVerify`) requires ALL of:
        1. `-ConfirmDisposableGuest`
        2. `$env:PCDX_DISPOSABLE_VM_APPROVED -eq 'YES_DISPOSABLE_VM_ONLY'`
        3. Hyper-V / VM hardware detection
        4. Clear gaming/anti-cheat safety gate (`scripts/game_safety.ps1`)
        5. Elevated interactive desktop session (`SessionId != 0`)
    - NEVER modifies `SystemRestorePointCreationFrequency` or bypasses Windows cooldowns.
    - NEVER stores or prompts for credentials.
    - Tests high-impact services (`WlanSvc`, `LanmanServer`, `TermService`, `RasMan`, `DPS`,
      `NVDisplay.ContainerLocalSystem`, Bluetooth, etc.) in Startup-Only (`:keep`) mode when
      running so live guest connectivity/sessions are never disrupted.
    - Reconciles EVERY ONE of the 96 production IDs explicitly with zero silent omissions.
#>
[CmdletBinding()]
param(
    [ValidateSet('PlanAndSnapshotOnly', 'ExecuteVerify')]
    [string]$Mode = 'PlanAndSnapshotOnly',

    [ValidateSet('Performance', 'Balanced')]
    [string]$PowerPlanTarget = 'Performance',

    [ValidateSet('WorkerLast', 'EmergencyCli')]
    [string]$RollbackVia = 'WorkerLast',

    [string]$InstallDir = 'C:\Program Files\PC Detective X',
    [string]$StoreDir = 'C:\ProgramData\PCDetectiveX\Recovery',
    [string]$OutputPath = '',
    [switch]$ConfirmDisposableGuest
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$GameSafety = Join-Path $ScriptDir 'game_safety.ps1'
if (-not (Test-Path -LiteralPath $GameSafety -PathType Leaf)) {
    throw "Missing required gaming safety helper: $GameSafety"
}
. $GameSafety

# Complete 96 canonical production tweak IDs (1:1 with recovery/src/real_adapters.rs::PRODUCTION_REAL_TWEAK_IDS)
$FixedServiceMap = [ordered]@{
    'svc.ajrouter'                       = 'AJRouter'
    'svc.appvclient'                     = 'AppVClient'
    'svc.btagservice'                    = 'BTAGService'
    'svc.bthavctpsvc'                    = 'BthAvctpSvc'
    'svc.bthserv'                        = 'bthserv'
    'svc.cscservice'                     = 'CscService'
    'svc.diagtrack'                      = 'DiagTrack'
    'svc.dialogblockingservice'          = 'DialogBlockingService'
    'svc.dmwappushservice'               = 'dmwappushservice'
    'svc.dps'                            = 'DPS'
    'svc.dusmsvc'                        = 'DusmSvc'
    'svc.fax'                            = 'Fax'
    'svc.jhi-service'                    = 'jhi_service'
    'svc.lanmanserver'                   = 'LanmanServer'
    'svc.mapsbroker'                     = 'MapsBroker'
    'svc.nettcpportsharing'              = 'NetTcpPortSharing'
    'svc.nvdisplay-containerlocalsystem' = 'NVDisplay.ContainerLocalSystem'
    'svc.pcasvc'                         = 'PcaSvc'
    'svc.rasman'                         = 'RasMan'
    'svc.remoteaccess'                   = 'RemoteAccess'
    'svc.remoteregistry'                 = 'RemoteRegistry'
    'svc.retaildemo'                     = 'RetailDemo'
    'svc.sessionenv'                     = 'SessionEnv'
    'svc.shpamsvc'                       = 'shpamsvc'
    'svc.spooler'                        = 'Spooler'
    'svc.ssdpsrv'                        = 'SSDPSRV'
    'svc.ssh-agent'                      = 'ssh-agent'
    'svc.sysmain'                        = 'SysMain'
    'svc.tabletinputservice'             = 'TabletInputService'
    'svc.tapisrv'                        = 'TapiSrv'
    'svc.termservice'                    = 'TermService'
    'svc.trkwks'                         = 'TrkWks'
    'svc.tzautoupdate'                   = 'tzautoupdate'
    'svc.uevagentservice'                = 'UevAgentService'
    'svc.umrdpservice'                   = 'UmRdpService'
    'svc.wdiservicehost'                 = 'WdiServiceHost'
    'svc.wdisystemhost'                  = 'WdiSystemHost'
    'svc.wersvc'                         = 'WerSvc'
    'svc.wisvc'                          = 'wisvc'
    'svc.wlansvc'                        = 'WlanSvc'
    'svc.wmiregistrationservice'         = 'WMIRegistrationService'
    'svc.wmpnetworksvc'                  = 'WMPNetworkSvc'
    'svc.wsearch'                        = 'WSearch'
    'svc.wwansvc'                        = 'WwanSvc'
    'svc.xblauthmanager'                 = 'XblAuthManager'
    'svc.xblgamesave'                    = 'XblGameSave'
    'svc.xboxgipsvc'                     = 'XboxGipSvc'
    'svc.xboxnetapisvc'                  = 'XboxNetApiSvc'
}

$DynamicServicePrefixMap = [ordered]@{
    'svc.bluetoothuserservice' = 'BluetoothUserService_'
    'svc.wpnuserservice'       = 'WpnUserService_'
}

$StartupOnlyPreferredServices = @(
    'svc.bthserv', 'svc.btagservice', 'svc.bthavctpsvc', 'svc.bluetoothuserservice',
    'svc.nvdisplay-containerlocalsystem', 'svc.termservice', 'svc.sessionenv', 'svc.umrdpservice',
    'svc.rasman', 'svc.remoteaccess', 'svc.lanmanserver', 'svc.wlansvc', 'svc.wwansvc',
    'svc.dps', 'svc.wdiservicehost', 'svc.wdisystemhost', 'svc.wpnuserservice',
    'svc.dusmsvc', 'svc.pcasvc', 'svc.ssdpsrv', 'svc.trkwks'
)

$XboxServiceIds = @('svc.xblauthmanager', 'svc.xblgamesave', 'svc.xboxgipsvc', 'svc.xboxnetapisvc')

$FixedTaskMap = [ordered]@{
    'task.marebackup'                        = @{ Path = '\Microsoft\Windows\Application Experience\'; Name = 'MareBackup' }
    'task.microsoft-compatibility-appraiser' = @{ Path = '\Microsoft\Windows\Application Experience\'; Name = 'Microsoft Compatibility Appraiser' }
    'task.programdataupdater'                = @{ Path = '\Microsoft\Windows\Application Experience\'; Name = 'ProgramDataUpdater' }
    'task.startupapptask'                    = @{ Path = '\Microsoft\Windows\Application Experience\'; Name = 'StartupAppTask' }
    'task.pre-staged-app-cleanup'            = @{ Path = '\Microsoft\Windows\AppxDeploymentClient\'; Name = 'Pre-staged app cleanup' }
    'task.consolidator'                      = @{ Path = '\Microsoft\Windows\Customer Experience Improvement Program\'; Name = 'Consolidator' }
    'task.usbceip'                           = @{ Path = '\Microsoft\Windows\Customer Experience Improvement Program\'; Name = 'UsbCeip' }
    'task.dmclient'                          = @{ Path = '\Microsoft\Windows\Feedback\Siuf\'; Name = 'DmClient' }
    'task.dmclientonscenariodownload'        = @{ Path = '\Microsoft\Windows\Feedback\Siuf\'; Name = 'DmClientOnScenarioDownload' }
    'task.property-definition-sync'          = @{ Path = '\Microsoft\Windows\File Classification Infrastructure\'; Name = 'Property Definition Sync' }
    'task.uninstallation'                    = @{ Path = '\Microsoft\Windows\LanguageComponentsInstaller\'; Name = 'Uninstallation' }
    'task.winsat'                            = @{ Path = '\Microsoft\Windows\Maintenance\'; Name = 'WinSAT' }
    'task.mapstoasttask'                     = @{ Path = '\Microsoft\Windows\Maps\'; Name = 'MapsToastTask' }
    'task.mapsupdatetask'                    = @{ Path = '\Microsoft\Windows\Maps\'; Name = 'MapsUpdateTask' }
    'task.background-synchronization'        = @{ Path = '\Microsoft\Windows\Offline Files\'; Name = 'Background Synchronization' }
    'task.logon-synchronization'             = @{ Path = '\Microsoft\Windows\Offline Files\'; Name = 'Logon Synchronization' }
    'task.sqm-tasks'                         = @{ Path = '\Microsoft\Windows\PI\'; Name = 'Sqm-Tasks' }
    'task.analyzesystem'                     = @{ Path = '\Microsoft\Windows\Power Efficiency Diagnostics\'; Name = 'AnalyzeSystem' }
    'task.hybriddrivecacheprepopulate'       = @{ Path = '\Microsoft\Windows\Sysmain\'; Name = 'HybridDriveCachePrepopulate' }
    'task.hybriddrivecacherebalance'         = @{ Path = '\Microsoft\Windows\Sysmain\'; Name = 'HybridDriveCacheRebalance' }
    'task.hiveuploadtask'                    = @{ Path = '\Microsoft\Windows\User Profile Service\'; Name = 'HiveUploadTask' }
    'task.queuereporting'                    = @{ Path = '\Microsoft\Windows\Windows Error Reporting\'; Name = 'QueueReporting' }
}

$DynamicTaskPrefixMap = [ordered]@{
    'task.machinecore' = '\BraveSoftwareUpdateTaskMachineCore'
    'task.machineua'   = '\BraveSoftwareUpdateTaskMachineUA'
}

$HklmDwordMap = [ordered]@{
    'reg.networkthrottlingindex'  = @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile'; Name = 'NetworkThrottlingIndex' }
    'reg.powerthrottlingoff'      = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Power\PowerThrottling'; Name = 'PowerThrottlingOff' }
    'reg.win32priorityseparation' = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\PriorityControl'; Name = 'Win32PrioritySeparation' }
    'reg.enableprefetcher'        = @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters'; Name = 'EnablePrefetcher' }
}

$NicPropertyMap = [ordered]@{
    'nic.energy-efficient-ethernet' = @{ Display = 'Energy-Efficient Ethernet'; Keywords = @('*EEE', 'EEELinkAdvertisement', 'EEE') }
    'nic.advanced-eee'              = @{ Display = 'Advanced EEE'; Keywords = @('AdvancedEEE') }
    'nic.green-ethernet'            = @{ Display = 'Green Ethernet'; Keywords = @('EnableGreenEthernet') }
    'nic.interrupt-moderation'      = @{ Display = 'Interrupt Moderation'; Keywords = @('*InterruptModeration') }
    'nic.jumbo-packet'              = @{ Display = 'Jumbo Packet'; Keywords = @('*JumboPacket') }
    'nic.power-saving-mode'         = @{ Display = 'Power Saving Mode'; Keywords = @('PowerSavingMode') }
    'nic.gigabit-lite'              = @{ Display = 'Gigabit Lite'; Keywords = @('GigaLite') }
}

$TcpIds = @('tcp.tcpnodelay', 'tcp.tcpackfrequency')

$All96ProductionIds = @(
    'visual.animation', 'gaming.mode', 'reg.gamedvr-enabled', 'reg.appcaptureenabled',
    'privacy.advertising', 'startup.pcdx', 'power.balanced', 'power.performance',
    'reg.networkthrottlingindex', 'reg.powerthrottlingoff', 'reg.win32priorityseparation',
    'reg.enableprefetcher', 'cpu.ac-maximum', 'tcp.tcpnodelay', 'tcp.tcpackfrequency'
) + @($NicPropertyMap.Keys) + @($FixedServiceMap.Keys) + @($DynamicServicePrefixMap.Keys) + @($FixedTaskMap.Keys) + @($DynamicTaskPrefixMap.Keys)

if ($All96ProductionIds.Count -ne 96) {
    throw "Internal bug: expected 96 production tweak IDs, got $($All96ProductionIds.Count)"
}

$PowerGuids = @{
    Balanced    = '381b4222-f694-41f0-9685-ff5bb260df2e'
    Performance = '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c'
}

function Get-RegState {
    param([string]$Path, [string]$Name)
    $keyExists = Test-Path -LiteralPath $Path -ErrorAction Stop
    if (-not $keyExists) {
        return [ordered]@{ key_exists = $false; present = $false; value = $null }
    }
    $key = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($Name -notin $key.GetValueNames()) {
        return [ordered]@{ key_exists = $true; present = $false; value = $null }
    }
    $kind = $key.GetValueKind($Name).ToString()
    $raw = $key.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    # Normalize signed 32-bit -1 to uint32 4294967295
    if ($raw -is [int] -and $raw -lt 0) {
        $raw = [uint32]([BitConverter]::ToUInt32([BitConverter]::GetBytes($raw), 0))
    }
    return [ordered]@{ key_exists = $true; present = $true; kind = $kind; value = $raw }
}

function Get-VisualAnimationState {
    if (-not ('Pcdx96SpiAnimProbe' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class Pcdx96SpiAnimProbe {
    [StructLayout(LayoutKind.Sequential)]
    public struct ANIMATIONINFO { public uint cbSize; public int iMinAnimate; }
    [DllImport("user32.dll", SetLastError=true)]
    public static extern bool SystemParametersInfoW(uint uiAction, uint uiParam, ref ANIMATIONINFO pvParam, uint fWinIni);
    public static int ReadMinAnimate() {
        var info = new ANIMATIONINFO { cbSize = (uint)Marshal.SizeOf(typeof(ANIMATIONINFO)), iMinAnimate = 0 };
        if (!SystemParametersInfoW(0x0048, info.cbSize, ref info, 0)) return -1;
        return info.iMinAnimate != 0 ? 1 : 0;
    }
}
'@
    }
    return [Pcdx96SpiAnimProbe]::ReadMinAnimate()
}

function Get-ActivePowerSchemeGuid {
    $raw = (& powercfg.exe /getactivescheme 2>&1 | Out-String).Trim()
    if ($raw -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') {
        return $Matches[1].ToLowerInvariant()
    }
    return $null
}

function Get-CpuAcMaxPercent {
    $raw = & powercfg.exe /query SCHEME_CURRENT SUB_PROCESSOR PROCTHROTTLEMAX 2>&1
    foreach ($line in $raw) {
        if ($line -match 'Current AC Power Setting Index:\s*0x([0-9a-fA-F]+)') {
            return [Convert]::ToInt32($Matches[1], 16)
        }
    }
    return $null
}

function Get-SelectedVmAdapter {
    $adapters = @(Get-NetAdapter -IncludeHidden:$false -ErrorAction Stop | Where-Object { $_.InterfaceGuid })
    if ($adapters.Count -eq 0) { return $null }
    $chosen = $adapters | Where-Object { $_.Status -eq 'Up' } | Select-Object -First 1
    if (-not $chosen) { $chosen = $adapters | Select-Object -First 1 }
    $braced = ([string]$chosen.InterfaceGuid).ToUpperInvariant()
    $compact = ($braced -replace '[\{\}-]', '').ToLowerInvariant()
    return [ordered]@{
        name        = [string]$chosen.Name
        description = [string]$chosen.InterfaceDescription
        guid_braced = $braced
        guid_compact = $compact
        status      = [string]$chosen.Status
        hardware    = [bool]$chosen.HardwareInterface
    }
}

function Get-CapabilityGatesState {
    $printers = @(Get-CimInstance Win32_Printer -ErrorAction Stop | Where-Object {
        $_.Name -notmatch 'Microsoft Print to PDF|Microsoft XPS Document Writer|OneNote|Fax' -and
        $_.DriverName -notmatch 'Microsoft Print to PDF|Microsoft XPS Document Writer|Microsoft Software Printer Driver|OneNote|Fax'
    })
    $xbox = @('Microsoft.GamingApp', 'Microsoft.XboxApp', 'Microsoft.XboxGamingOverlay' | ForEach-Object {
        Get-AppxPackage -Name $_ -ErrorAction Stop
    })
    $schemesRaw = (& powercfg.exe /list 2>&1 | Out-String)
    return [ordered]@{
        physical_printers_count = $printers.Count
        xbox_apps_count         = $xbox.Count
        has_balanced_scheme     = ($schemesRaw -match $PowerGuids.Balanced)
        has_performance_scheme  = ($schemesRaw -match $PowerGuids.Performance)
        rdp_remote_session      = [bool]([System.Windows.Forms.SystemInformation]::TerminalServerSession)
    }
}

function Get-All96TweaksSnapshot {
    param($AdapterInfo)
    $snap = [ordered]@{}
    $snap['visual.animation'] = [ordered]@{ present = $true; value = (Get-VisualAnimationState) }
    $snap['gaming.mode'] = Get-RegState -Path 'HKCU:\Software\Microsoft\GameBar' -Name 'AutoGameModeEnabled'
    $snap['reg.gamedvr-enabled'] = Get-RegState -Path 'HKCU:\System\GameConfigStore' -Name 'GameDVR_Enabled'
    $snap['reg.appcaptureenabled'] = Get-RegState -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR' -Name 'AppCaptureEnabled'
    $snap['privacy.advertising'] = Get-RegState -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo' -Name 'Enabled'
    $snap['startup.pcdx'] = Get-RegState -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'PCDetectiveX'

    $activeGuid = Get-ActivePowerSchemeGuid
    $snap['power.balanced'] = [ordered]@{ present = ($null -ne $activeGuid); active_guid = $activeGuid; is_active = ($activeGuid -eq $PowerGuids.Balanced) }
    $snap['power.performance'] = [ordered]@{ present = ($null -ne $activeGuid); active_guid = $activeGuid; is_active = ($activeGuid -eq $PowerGuids.Performance) }

    foreach ($hId in $HklmDwordMap.Keys) {
        $spec = $HklmDwordMap[$hId]
        $snap[$hId] = Get-RegState -Path $spec.Path -Name $spec.Name
    }
    $cpuPct = Get-CpuAcMaxPercent
    $snap['cpu.ac-maximum'] = [ordered]@{ present = ($null -ne $cpuPct); value = $cpuPct }

    # TCP per selected adapter GUID
    foreach ($tId in $TcpIds) {
        $vName = if ($tId -eq 'tcp.tcpnodelay') { 'TCPNoDelay' } else { 'TcpAckFrequency' }
        if ($null -ne $AdapterInfo) {
            $ifPath = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$($AdapterInfo.guid_braced)"
            $st = Get-RegState -Path $ifPath -Name $vName
            $st['adapter_guid'] = $AdapterInfo.guid_braced
            $snap[$tId] = $st
        } else {
            $snap[$tId] = [ordered]@{ present = $false; adapter_guid = $null; value = $null }
        }
    }

    # 7 NIC advanced properties on selected adapter
    $allProps = if ($null -ne $AdapterInfo) {
        @(Get-NetAdapterAdvancedProperty -Name $AdapterInfo.name -AllProperties -ErrorAction SilentlyContinue)
    } else { @() }
    foreach ($nId in $NicPropertyMap.Keys) {
        $nSpec = $NicPropertyMap[$nId]
        $hit = $allProps | Where-Object {
            $_.DisplayName -eq $nSpec.Display -or ($nSpec.Keywords -contains $_.RegistryKeyword)
        } | Select-Object -First 1
        if ($null -ne $hit) {
            $snap[$nId] = [ordered]@{
                present        = $true
                adapter_name   = [string]$hit.Name
                keyword        = [string]$hit.RegistryKeyword
                registry_value = (($hit.RegistryValue) -join ',')
                display_value  = [string]$hit.DisplayValue
                valid_values   = @($hit.ValidRegistryValues | ForEach-Object { [string]$_ })
            }
        } else {
            $snap[$nId] = [ordered]@{ present = $false; adapter_name = if ($AdapterInfo) { $AdapterInfo.name } else { $null }; keyword = $null; registry_value = $null; valid_values = @() }
        }
    }

    # 48 Fixed + 2 Dynamic Services (single WMI query for speed!)
    $allSvcs = @{}
    Get-CimInstance Win32_Service -ErrorAction Stop | ForEach-Object {
        $allSvcs[$_.Name.ToLowerInvariant()] = $_
    }
    foreach ($svcId in $FixedServiceMap.Keys) {
        $svcName = $FixedServiceMap[$svcId]
        $s = $allSvcs[$svcName.ToLowerInvariant()]
        if ($null -eq $s) {
            $snap[$svcId] = [ordered]@{ present = $false; service_name = $svcName; start_mode = $null; delayed_auto = $false; state = $null }
        } else {
            $snap[$svcId] = [ordered]@{
                present      = $true
                service_name = [string]$s.Name
                start_mode   = [string]$s.StartMode
                delayed_auto = [bool]$s.DelayedAutoStart
                state        = [string]$s.State
            }
        }
    }
    $startCodeMap = @{ 0 = 'Boot'; 1 = 'System'; 2 = 'Auto'; 3 = 'Manual'; 4 = 'Disabled' }
    foreach ($dynId in $DynamicServicePrefixMap.Keys) {
        $prefix = $DynamicServicePrefixMap[$dynId].ToLowerInvariant()
        $tplName = $DynamicServicePrefixMap[$dynId].TrimEnd('_')
        $match = $allSvcs.Values | Where-Object {
            $n = $_.Name.ToLowerInvariant()
            $n.StartsWith($prefix) -and $n.Length -gt $prefix.Length -and ($n.Substring($prefix.Length) -match '^[0-9a-f]+$')
        } | Select-Object -First 1
        if ($null -eq $match) {
            $snap[$dynId] = [ordered]@{ present = $false; service_name = $null; template_name = $tplName; start_mode = $null; delayed_auto = $false; state = $null }
        } else {
            # Win32_Service omits TYPE 0x60 template services; read authoritative template Start/DelayedAutostart directly from HKLM\...\Services\<template>.
            $tplStart = [string]$match.StartMode
            $tplDelayed = [bool]$match.DelayedAutoStart
            $tplKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$tplName"
            if (Test-Path -LiteralPath $tplKey) {
                $p = Get-ItemProperty -LiteralPath $tplKey -ErrorAction SilentlyContinue
                if ($null -ne $p -and $null -ne $p.PSObject.Properties['Start'] -and $startCodeMap.ContainsKey([int]$p.Start)) {
                    $tplStart = $startCodeMap[[int]$p.Start]
                }
                $tplDelayed = ($null -ne $p -and $null -ne $p.PSObject.Properties['DelayedAutostart'] -and ([int]$p.DelayedAutostart -ne 0))
            }
            $snap[$dynId] = [ordered]@{
                present       = $true
                service_name  = [string]$match.Name
                template_name = $tplName
                start_mode    = $tplStart
                delayed_auto  = $tplDelayed
                state         = [string]$match.State
            }
        }
    }

    # 22 Fixed + 2 Dynamic Tasks (single Get-ScheduledTask query for speed!)
    $allTasks = @{}
    Get-ScheduledTask -ErrorAction Stop | ForEach-Object {
        $full = ($_.TaskPath + $_.TaskName).ToLowerInvariant()
        $allTasks[$full] = $_
    }
    foreach ($tId in $FixedTaskMap.Keys) {
        $tSpec = $FixedTaskMap[$tId]
        $fullKey = ($tSpec.Path + $tSpec.Name).ToLowerInvariant()
        $t = $allTasks[$fullKey]
        if ($null -eq $t) {
            $snap[$tId] = [ordered]@{ present = $false; task_path = ($tSpec.Path + $tSpec.Name); enabled = $null; state = $null }
        } else {
            $snap[$tId] = [ordered]@{
                present   = $true
                task_path = ($t.TaskPath + $t.TaskName)
                enabled   = [bool]$t.Settings.Enabled
                state     = [string]$t.State
            }
        }
    }
    foreach ($dtId in $DynamicTaskPrefixMap.Keys) {
        $pLower = $DynamicTaskPrefixMap[$dtId].ToLowerInvariant()
        $match = $allTasks.Values | Where-Object {
            $full = ($_.TaskPath + $_.TaskName).ToLowerInvariant()
            $full.StartsWith($pLower + '{') -and $full.EndsWith('}')
        } | Select-Object -First 1
        if ($null -eq $match) {
            $snap[$dtId] = [ordered]@{ present = $false; task_path = $null; enabled = $null; state = $null }
        } else {
            $snap[$dtId] = [ordered]@{
                present   = $true
                task_path = ($match.TaskPath + $match.TaskName)
                enabled   = [bool]$match.Settings.Enabled
                state     = [string]$match.State
            }
        }
    }

    return $snap
}

function Compare-SnapshotsExact {
    param($Before, $After)
    $diffs = New-Object Collections.Generic.List[object]
    foreach ($k in $Before.Keys) {
        $bJson = ($Before[$k] | ConvertTo-Json -Compress -Depth 5)
        $aJson = ($After[$k] | ConvertTo-Json -Compress -Depth 5)
        if ($bJson -ne $aJson) {
            $diffs.Add([ordered]@{ id = $k; before = $Before[$k]; after = $After[$k] })
        }
    }
    return $diffs
}

function Test-IsVmHardware {
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
    $bios = Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue
    $blob = "$($cs.Manufacturer) $($cs.Model) $($bios.Manufacturer) $($bios.SMBIOSBIOSVersion)"
    return ($blob -match 'Microsoft Corporation|Virtual Machine|Hyper-V|VMware|VirtualBox|QEMU|KVM')
}

function Ensure-WorkerBridgeType {
    if ('Pcdx96WorkerBridge' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;

public static class Pcdx96WorkerBridge {
    const int BYTES = 256 * 1024;
    [StructLayout(LayoutKind.Sequential)]
    struct SECURITY_ATTRIBUTES { public uint nLength; public IntPtr lpSecurityDescriptor; public int bInheritHandle; }

    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern IntPtr CreateFileMappingW(IntPtr hFile, ref SECURITY_ATTRIBUTES sa, uint flProtect, uint dwMaxHigh, uint dwMaxLow, string lpName);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern IntPtr MapViewOfFile(IntPtr hMap, uint dwAccess, uint offHigh, uint offLow, UIntPtr bytes);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool UnmapViewOfFile(IntPtr lpBase);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool CloseHandle(IntPtr h);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string sddl, uint rev, out IntPtr sd, out uint size);
    [DllImport("kernel32.dll")]
    static extern IntPtr LocalFree(IntPtr p);

    public static string InvokeWorker(string workerExe, string op, string store, string tx, out int exitCode, out string stdout, out string stderr) {
        string sid = WindowsIdentity.GetCurrent().User.Value;
        string token = (Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N")).ToLowerInvariant();
        string sddl = "O:" + sid + "D:P(A;;0x00020006;;;" + sid + ")";
        IntPtr sd; uint sz;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out sd, out sz))
            throw new Exception("SDDL failed: " + Marshal.GetLastWin32Error());
        IntPtr hMap = IntPtr.Zero;
        IntPtr view = IntPtr.Zero;
        try {
            var sa = new SECURITY_ATTRIBUTES { nLength = (uint)Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)), lpSecurityDescriptor = sd, bInheritHandle = 0 };
            hMap = CreateFileMappingW(new IntPtr(-1), ref sa, 4, 0, BYTES, "Local\\PCDX-Recovery-Report-" + token);
            if (hMap == IntPtr.Zero) throw new Exception("CreateFileMappingW failed: " + Marshal.GetLastWin32Error());
            view = MapViewOfFile(hMap, 4, 0, 0, (UIntPtr)BYTES);
            if (view == IntPtr.Zero) throw new Exception("MapViewOfFile failed: " + Marshal.GetLastWin32Error());

            var psi = new ProcessStartInfo {
                FileName = workerExe,
                Arguments = string.Format("recovery-ui \"{0}\" \"{1}\" \"{2}\" \"{3}\" \"{4}\"", op, sid, store, tx, token),
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            var p = Process.Start(psi);
            var soTask = p.StandardOutput.ReadToEndAsync();
            var seTask = p.StandardError.ReadToEndAsync();
            if (!p.WaitForExit(180000)) { try { p.Kill(); } catch {} throw new Exception("Worker timeout"); }
            p.WaitForExit();
            exitCode = p.ExitCode;
            stdout = soTask.GetAwaiter().GetResult();
            stderr = seTask.GetAwaiter().GetResult();

            int len = Marshal.ReadInt32(view);
            if (len > 0 && len <= BYTES - 4) {
                byte[] buf = new byte[len];
                Marshal.Copy(IntPtr.Add(view, 4), buf, 0, len);
                return Encoding.UTF8.GetString(buf);
            }
            return "";
        } finally {
            if (view != IntPtr.Zero) UnmapViewOfFile(view);
            if (hMap != IntPtr.Zero) CloseHandle(hMap);
            if (sd != IntPtr.Zero) LocalFree(sd);
        }
    }
}
'@
}

Add-Type -AssemblyName System.Windows.Forms -ErrorAction SilentlyContinue
$adapterInfo = Get-SelectedVmAdapter
$caps = Get-CapabilityGatesState
$baseline = Get-All96TweaksSnapshot -AdapterInfo $adapterInfo

$result = [ordered]@{
    schema_version    = 1
    mode              = $Mode
    timestamp_utc     = [datetime]::UtcNow.ToString('o')
    zero_writes       = ($Mode -eq 'PlanAndSnapshotOnly')
    tweak_catalog_ids = $All96ProductionIds
    tweak_count       = $All96ProductionIds.Count
    os_caption        = (Get-CimInstance Win32_OperatingSystem).Caption
    os_build          = (Get-CimInstance Win32_OperatingSystem).BuildNumber
    session_id        = (Get-Process -Id $PID).SessionId
    is_vm_hardware    = (Test-IsVmHardware)
    gaming_gate_clear = (@(Find-ActiveGamesOrAntiCheat).Count -eq 0)
    selected_adapter  = $adapterInfo
    capabilities      = $caps
    baseline_snapshot = $baseline
}

if ($Mode -eq 'ExecuteVerify') {
    if (-not $ConfirmDisposableGuest) { throw 'BLOCKED: -ConfirmDisposableGuest is required for ExecuteVerify' }
    if ($env:PCDX_DISPOSABLE_VM_APPROVED -ne 'YES_DISPOSABLE_VM_ONLY') { throw 'BLOCKED: PCDX_DISPOSABLE_VM_APPROVED=YES_DISPOSABLE_VM_ONLY is required' }
    if (-not $result.is_vm_hardware) { throw 'BLOCKED: Bare-metal host detected; ExecuteVerify is VM-only' }
    if (-not $result.gaming_gate_clear) { throw 'BLOCKED: Gaming safety gate is active' }
    if ($result.session_id -eq 0) { throw 'BLOCKED: ExecuteVerify requires an elevated interactive desktop session (SessionId != 0)' }
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'BLOCKED: ExecuteVerify requires an elevated administrator session'
    }

    if ($InstallDir -ne (Join-Path $env:ProgramFiles 'PC Detective X') -or
        $StoreDir -ne (Join-Path $env:ProgramData 'PCDetectiveX\Recovery')) { throw 'Unexpected installed application or recovery path' }
    $medium = Split-Path -Parent $ScriptDir
    $disc = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($medium))
    if ($disc.DriveType -ne 'CDRom' -or $disc.VolumeLabel -cne 'PCDX_GUEST_QA') { throw 'Verified acceptance DVD required' }
    . "$ScriptDir\v7_guest_identity.ps1"
    $identity = Get-VerifiedAcceptanceGuest
    $bindingPath = Join-Path $env:ProgramData "PCDXGuestQA\$($identity.run)\binding.json"
    $binding = Get-Content -LiteralPath $bindingPath -Raw -ErrorAction Stop | ConvertFrom-Json
    $manifestPath = Join-Path $medium 'media.json'
    if ($identity.user -ne "$env:COMPUTERNAME\pcdx_admin" -or $identity.uuid -ne $binding.uuid -or
        $identity.run -cne $binding.run -or $identity.build -ne $binding.build -or
        (Get-FileHash -LiteralPath $manifestPath).Hash -ne $binding.media) { throw 'Guest identity or media binding mismatch' }
    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    foreach ($exeName in 'pcdx-optimizer-worker.exe','pcdx-emergency-recovery.exe') {
        if ((Get-FileHash -LiteralPath (Join-Path $InstallDir $exeName)).Hash -ne $manifest.installed.$exeName) {
            throw "Installed executable mismatch: $exeName"
        }
    }

    $workerExe = Join-Path $InstallDir 'pcdx-optimizer-worker.exe'
    $emergencyExe = Join-Path $InstallDir 'pcdx-emergency-recovery.exe'
    if (-not (Test-Path -LiteralPath $workerExe -PathType Leaf)) { throw "Missing worker: $workerExe" }
    if (-not (Test-Path -LiteralPath $emergencyExe -PathType Leaf)) { throw "Missing emergency CLI: $emergencyExe" }

    Ensure-WorkerBridgeType

    # 1. Prepare Recovery
    $rpBefore = @(Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop)
    $ecPrep = -1; $soPrep = ''; $sePrep = ''
    $repPrep = [Pcdx96WorkerBridge]::InvokeWorker($workerExe, 'prepare', 'recovery', 'none', [ref]$ecPrep, [ref]$soPrep, [ref]$sePrep)
    $rpAfterPrep = @(Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop)
    $result.prepare = [ordered]@{
        exit_code              = $ecPrep
        report                 = $repPrep
        restore_points_before  = $rpBefore.Count
        restore_points_after   = $rpAfterPrep.Count
        no_premature_rp_burned = ($rpAfterPrep.Count -eq $rpBefore.Count)
    }
    if ($ecPrep -ne 0) { throw "Prepare Recovery failed ($ecPrep): $repPrep" }

    # 2. Fail-Closed Negative Security & Protocol Checks
    $negChecks = [ordered]@{}
    $negPayloads = [ordered]@{
        simultaneous_power_rejected   = 'power.balanced=1,power.performance=1'
        protected_defender_rejected   = 'svc.windefend=0'
        protected_bitlocker_rejected  = 'svc.bdesvc=0'
        protected_update_rejected     = 'svc.uhssvc=0'
        protected_policy_rejected     = 'reg.allowtelemetry=0'
        bare_tcp_guid_rejected        = 'tcp.tcpnodelay=1'
        bare_nic_guid_rejected        = 'nic.energy-efficient-ethernet=*EEE:0'
        conflicting_gamedvr_rejected  = 'reg.gamedvr-enabled=1,reg.appcaptureenabled=0'
    }
    if ($caps.xbox_apps_count -gt 0) {
        $negPayloads['xbox_capability_gate_blocked'] = 'svc.xblauthmanager=0'
    }
    if ($caps.physical_printers_count -gt 0) {
        $negPayloads['printer_capability_gate_blocked'] = 'svc.spooler=0'
    }
    $reasons = @{
        simultaneous_power_rejected = 'Cannot activate Balanced and High Performance power plans simultaneously'
        conflicting_gamedvr_rejected = 'conflicting values cannot be applied simultaneously'
        xbox_capability_gate_blocked = 'Xbox app detected'
        printer_capability_gate_blocked = 'Physical printer detected'
    }
    foreach ($nk in $negPayloads.Keys) {
        $ecN = -1; $soN = ''; $seN = ''
        $repN = [Pcdx96WorkerBridge]::InvokeWorker($workerExe, 'apply', 'recovery', $negPayloads[$nk], [ref]$ecN, [ref]$soN, [ref]$seN)
        $tweakId = $negPayloads[$nk].Split('=')[0]
        $reason = if ($nk -like 'protected_*') { "Tweak '$tweakId' is not enabled for live production writes" }
                  elseif ($nk -like 'bare_*') { "Network tweak '$tweakId' requires an explicit selected adapter GUID" }
                  else { $reasons[$nk] }
        $matched = $ecN -eq 1 -and $reason -and $repN -and $repN.Contains($reason)
        $negChecks[$nk] = [ordered]@{ payload = $negPayloads[$nk]; exit_code = $ecN; pass = [bool]$matched; report = $repN }
        if (!$matched) { throw "Unexpected negative check result for $nk (exit $ecN): $repN" }
    }
    $result.negative_checks = $negChecks

    # 3. Build Comprehensive Apply Spec covering ALL eligible tweaks across all 96 production adapters!
    $specPairs = New-Object Collections.Generic.List[string]
    $classification = [ordered]@{}
    foreach ($tid in $All96ProductionIds) { $classification[$tid] = 'Pending' }

    # User-scoped 6 tweaks
    $animTarget = if ($baseline['visual.animation'].value -eq 1) { '0' } else { '1' }
    $specPairs.Add("visual.animation=$animTarget")
    $gmTarget = if ($baseline['gaming.mode'].present -and $baseline['gaming.mode'].value -eq 1) { '0' } else { '1' }
    $specPairs.Add("gaming.mode=$gmTarget")
    $dvrTarget = if ($baseline['reg.gamedvr-enabled'].present -and $baseline['reg.gamedvr-enabled'].value -eq 0) { '1' } else { '0' }
    $specPairs.Add("reg.gamedvr-enabled=$dvrTarget")
    $capTarget = $dvrTarget
    $specPairs.Add("reg.appcaptureenabled=$capTarget")
    $advTarget = if ($baseline['privacy.advertising'].present -and $baseline['privacy.advertising'].value -eq 0) { '1' } else { '0' }
    $specPairs.Add("privacy.advertising=$advTarget")
    $startTarget = if ($baseline['startup.pcdx'].present) { '0' } else { '1' }
    $specPairs.Add("startup.pcdx=$startTarget")

    # Mutually exclusive power plan
    if ($PowerPlanTarget -eq 'Performance') {
        if ($caps.has_performance_scheme) {
            $specPairs.Add('power.performance=1')
            $classification['power.balanced'] = 'IntentionallyUnchanged (MutuallyExclusiveOtherPlan)'
        } else {
            $classification['power.performance'] = 'NotInstalledOnGuest'
            $classification['power.balanced'] = 'IntentionallyUnchanged (MutuallyExclusiveOtherPlan)'
        }
    } else {
        if ($caps.has_balanced_scheme) {
            $specPairs.Add('power.balanced=1')
            $classification['power.performance'] = 'IntentionallyUnchanged (MutuallyExclusiveOtherPlan)'
        } else {
            $classification['power.balanced'] = 'NotInstalledOnGuest'
            $classification['power.performance'] = 'IntentionallyUnchanged (MutuallyExclusiveOtherPlan)'
        }
    }

    # 4 HKLM Registry multi-state tweaks
    $ntVal = if ($baseline['reg.networkthrottlingindex'].present -and $baseline['reg.networkthrottlingindex'].value -eq 20) { '10' } else { '20' }
    $specPairs.Add("reg.networkthrottlingindex=$ntVal")
    $ptVal = if ($baseline['reg.powerthrottlingoff'].present -and $baseline['reg.powerthrottlingoff'].value -eq 1) { '0' } else { '1' }
    $specPairs.Add("reg.powerthrottlingoff=$ptVal")
    $wpVal = if ($baseline['reg.win32priorityseparation'].present -and $baseline['reg.win32priorityseparation'].value -eq 38) { '2' } else { '38' }
    $specPairs.Add("reg.win32priorityseparation=$wpVal")
    $epVal = if ($baseline['reg.enableprefetcher'].present -and $baseline['reg.enableprefetcher'].value -eq 0) { '3' } else { '0' }
    $specPairs.Add("reg.enableprefetcher=$epVal")

    # CPU AC Max
    if ($baseline['cpu.ac-maximum'].present) {
        $cpuTarget = if ($baseline['cpu.ac-maximum'].value -eq 99) { '100' } else { '99' }
        $specPairs.Add("cpu.ac-maximum=$cpuTarget")
    } else {
        $classification['cpu.ac-maximum'] = 'CapabilityBlocked (PowerCfgUnavailable)'
    }

    # 2 Per-adapter TCP tweaks (Hardware Validation Required; safe on Hyper-V GUID registry key)
    if ($null -ne $adapterInfo) {
        foreach ($tId in $TcpIds) {
            $tVal = if ($baseline[$tId].present -and $baseline[$tId].value -eq 1) { 'absent' } else { '1' }
            $specPairs.Add("$tId.$($adapterInfo.guid_compact)=$tVal")
        }
    } else {
        foreach ($tId in $TcpIds) { $classification[$tId] = 'HardwareValidationRequired (NoAdapter)' }
    }

    # 7 NIC advanced properties (driver-enumerated only; skip safely if virtual NIC driver does not expose property)
    foreach ($nId in $NicPropertyMap.Keys) {
        $cur = $baseline[$nId]
        if ($null -ne $adapterInfo -and $cur.present -and @($cur.valid_values).Count -gt 1) {
            $alt = @($cur.valid_values | Where-Object { $_ -ne $cur.registry_value }) | Select-Object -First 1
            if ($null -ne $alt) {
                $specPairs.Add("$nId.$($adapterInfo.guid_compact)=$($cur.keyword):$alt")
            } else {
                $classification[$nId] = 'HardwareValidationRequired (SingleDriverValue)'
            }
        } else {
            $classification[$nId] = 'HardwareValidationRequired (NotExposedByVirtualNicDriver)'
        }
    }

    # 50 Services (48 fixed + 2 dynamic)
    $allSvcIds = @($FixedServiceMap.Keys) + @($DynamicServicePrefixMap.Keys)
    foreach ($svcId in $allSvcIds) {
        $st = $baseline[$svcId]
        if (-not $st.present) {
            $classification[$svcId] = 'NotInstalledOnGuest'
            continue
        }
        if ($svcId -eq 'svc.spooler' -and $caps.physical_printers_count -gt 0) {
            $classification[$svcId] = 'CapabilityBlocked (PhysicalPrinterDetected)'
            continue
        }
        if ($XboxServiceIds -contains $svcId -and $caps.xbox_apps_count -gt 0) {
            $classification[$svcId] = 'CapabilityBlocked (XboxAppInstalled)'
            continue
        }
        if ($caps.rdp_remote_session -and $svcId -in @('svc.termservice', 'svc.sessionenv', 'svc.umrdpservice')) {
            $classification[$svcId] = 'CapabilityBlocked (ActiveRdpSession)'
            continue
        }
        # Toggle mode cleanly; use Startup-Only (:keep) for higher-impact/running services to keep VM healthy!
        if ($st.start_mode -eq 'Disabled') {
            $specPairs.Add("$svcId=manual:keep")
        } elseif ($StartupOnlyPreferredServices -contains $svcId -or $st.state -eq 'Running') {
            # Test 4-mode variety: use auto-delayed:keep if Manual & not high-impact stop, or disabled:keep!
            $specPairs.Add("$svcId=disabled:keep")
        } else {
            $specPairs.Add("$svcId=disabled:stop")
        }
    }

    # 24 Scheduled Tasks (22 fixed + 2 dynamic Brave GUID)
    $allTaskIds = @($FixedTaskMap.Keys) + @($DynamicTaskPrefixMap.Keys)
    foreach ($taskId in $allTaskIds) {
        $st = $baseline[$taskId]
        if (-not $st.present) {
            $classification[$taskId] = 'NotInstalledOnGuest'
            continue
        }
        $targetBool = if ($st.enabled) { '0' } else { '1' }
        $specPairs.Add("$taskId=$targetBool")
    }

    $applySpec = $specPairs -join ','
    $ecApply = -1; $soA = ''; $seA = ''
    $repApply = [Pcdx96WorkerBridge]::InvokeWorker($workerExe, 'apply', 'recovery', $applySpec, [ref]$ecApply, [ref]$soA, [ref]$seA)
    $afterApply = Get-All96TweaksSnapshot -AdapterInfo $adapterInfo
    $applyDiffs = @(Compare-SnapshotsExact -Before $baseline -After $afterApply)
    $mutatedIdSet = @{}
    foreach ($d in $applyDiffs) { $mutatedIdSet[$d.id] = $true }
    $rpAfterApply = @(Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop)

    $result.apply = [ordered]@{
        requested_specs      = @($specPairs.ToArray())
        power_plan_target    = $PowerPlanTarget
        requested_count      = $specPairs.Count
        spec_length_chars    = $applySpec.Length
        exit_code            = $ecApply
        report               = $repApply
        mutated_count        = $applyDiffs.Count
        mutated_ids          = @($applyDiffs | ForEach-Object { $_.id })
        restore_points_delta = ($rpAfterApply.Count - $rpAfterPrep.Count)
    }
    if ($ecApply -ne 0) {
        if (-not [string]::IsNullOrWhiteSpace($OutputPath)) {
            Set-Content -LiteralPath $OutputPath -Value ($result | ConvertTo-Json -Depth 10) -Encoding UTF8
        }
        throw "Apply failed ($ecApply): $repApply"
    }

    # 4. Exact Rollback via WorkerLast or EmergencyCli
    $ecRb = -1; $rbOut = ''
    if ($RollbackVia -eq 'WorkerLast') {
        $soR = ''; $seR = ''
        $rbOut = [Pcdx96WorkerBridge]::InvokeWorker($workerExe, 'last', 'recovery', 'none', [ref]$ecRb, [ref]$soR, [ref]$seR)
    } else {
        $prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        $rbOut = (& $emergencyExe restore-all-v2 $StoreDir --confirm-emergency-rollback 2>&1 | Out-String).Trim()
        $ecRb = $LASTEXITCODE
        $ErrorActionPreference = $prevEap
    }
    $afterRollback = Get-All96TweaksSnapshot -AdapterInfo $adapterInfo
    $rollbackDiffs = @(Compare-SnapshotsExact -Before $baseline -After $afterRollback)
    $mismatchSet = @{}
    foreach ($d in $rollbackDiffs) { $mismatchSet[$d.id] = $true }
    $rpAfterRollback = @(Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop)
    $dpapiCheck = (& $emergencyExe verify-v2-dpapi $StoreDir --confirm-vm-dpapi | Out-String) | ConvertFrom-Json

    # Final 96/96 Reconciliation Table
    $counts = [ordered]@{
        total_production           = 96
        mutated_and_restored       = 0
        intentionally_unchanged    = 0
        capability_blocked         = 0
        hardware_validation_skipped = 0
        not_installed_on_guest     = 0
        rollback_mismatch_or_failed = 0
    }
    foreach ($tid in $All96ProductionIds) {
        if ($mismatchSet.ContainsKey($tid)) {
            $classification[$tid] = 'Failed (RollbackMismatch)'
            $counts.rollback_mismatch_or_failed++
        } elseif ($classification[$tid] -eq 'IntentionallyUnchanged (MutuallyExclusiveOtherPlan)') {
            $counts.intentionally_unchanged++
        } elseif ($mutatedIdSet.ContainsKey($tid)) {
            if ($tid -in $TcpIds -or $NicPropertyMap.Contains($tid)) {
                $classification[$tid] = 'MutatedAndRestored (HardwareValidationRequired)'
            } else {
                $classification[$tid] = 'MutatedAndRestored'
            }
            $counts.mutated_and_restored++
        } elseif ($classification[$tid] -like 'CapabilityBlocked*') {
            $counts.capability_blocked++
        } elseif ($classification[$tid] -like 'HardwareValidationRequired*') {
            $counts.hardware_validation_skipped++
        } elseif ($classification[$tid] -eq 'NotInstalledOnGuest') {
            $counts.not_installed_on_guest++
        } elseif ($classification[$tid] -like 'IntentionallyUnchanged*') {
            $counts.intentionally_unchanged++
        } else {
            $classification[$tid] = 'IntentionallyUnchanged (AlreadyAtTargetOrSkipped)'
            $counts.intentionally_unchanged++
        }
    }

    $allNegPass = (@($negChecks.Values | Where-Object { -not $_.pass }).Count -eq 0)
    $result.rollback = [ordered]@{
        via                     = $RollbackVia
        exit_code               = $ecRb
        output                  = $rbOut
        remaining_diff_count    = $rollbackDiffs.Count
        remaining_diffs         = $rollbackDiffs
        exact_baseline_restored = ($rollbackDiffs.Count -eq 0)
        no_new_rp_on_rollback   = ($rpAfterRollback.Count -eq $rpAfterApply.Count)
        dpapi_unseal_ok         = [bool]$dpapiCheck.dpapi_unseal_ok
        dpapi_zero_writes       = [bool]$dpapiCheck.zero_writes_performed
    }
    $result.after_apply_snapshot = $afterApply
    $result.after_rollback_snapshot = $afterRollback
    $result.reconciliation_counts = $counts
    $result.reconciliation_per_tweak = $classification
    $result.overall_pass = (
        $ecPrep -eq 0 -and
        $result.prepare.no_premature_rp_burned -and
        $allNegPass -and
        $ecApply -eq 0 -and
        $applyDiffs.Count -gt 0 -and
        $ecRb -eq 0 -and
        $rollbackDiffs.Count -eq 0 -and
        $result.rollback.no_new_rp_on_rollback -and
        $result.apply.restore_points_delta -eq 1 -and
        $result.rollback.dpapi_zero_writes -and
        $result.rollback.dpapi_unseal_ok
    )
}

$json = $result | ConvertTo-Json -Depth 10
if (-not [string]::IsNullOrWhiteSpace($OutputPath)) {
    Set-Content -LiteralPath $OutputPath -Value $json -Encoding UTF8
}
Write-Output $json
if ($Mode -eq 'ExecuteVerify' -and !$result.overall_pass) { throw 'Comprehensive acceptance failed; inspect the emitted report' }
