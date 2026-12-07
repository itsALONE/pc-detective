# Fixed local queries. The input is the compiled catalog, never a user profile.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
$env:PSModulePath = Join-Path $PSHOME 'Modules'
if (Test-IsElevated) { throw 'Standard-user inspection required' }
if ($null -eq $queries) { $queries = [Console]::In.ReadToEnd() | ConvertFrom-Json }
$scan = @{}
function Row($key, $detail, $enabled = $null) {
    [ordered]@{key=[string]$key; detail=[string]$detail; enabled=$enabled}
}
function Probe($name, [scriptblock]$read) {
    try {
        $rows = @(& $read)
        $scan[$name] = @{status='Known'; rows=$rows}
    } catch {
        $failure = $_
        $statusCode = $failure.Exception.PSObject.Properties['StatusCode']
        $status = switch ($failure.CategoryInfo.Category.ToString()) {
            'PermissionDenied' {'AccessDenied'}
            'SecurityError' {'AccessDenied'}
            'ObjectNotFound' {'Unavailable'}
            default {
                if ($failure.Exception.HResult -eq -2147024891 -or ($statusCode -and $statusCode.Value -eq 'AccessDenied')) {'AccessDenied'}
                elseif ($failure.Exception.HResult -in -2147024894,-2147024893) {'Unavailable'}
                else {'Unknown'}
            }
        }
        $scan[$name] = @{status=$status;rows=@()}
    }
}
function Read-Value($target, $binary, $reportAbsent = $false) {
    $path,$name = $target.Split('|',2)
    try {
        $key = Get-Item -LiteralPath $path -ErrorAction Stop
    } catch [System.Management.Automation.ItemNotFoundException] {
        # An absent policy key proves no value at this path. HKCU GameBar/GameDVR/Advertising
        # parent subkeys may also be absent on fresh profiles and are handled cleanly by
        # HkcuDwordState::AbsentKey in recovery/src/real_adapters.rs.
        if ($reportAbsent -or $target -in 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\GameDVR|AllowGameDVR','HKLM:\SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo|DisabledByGroupPolicy','HKCU:\Software\Microsoft\GameBar|AutoGameModeEnabled','HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR|AppCaptureEnabled','HKCU:\System\GameConfigStore|GameDVR_Enabled','HKCU:\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo|Enabled') { Row $target 'Absent' $null; return }
        throw
    }
    if ($key.GetValueNames() -contains $name) {
        $v = $key.GetValue($name)
        $enabled = $null
        if ($binary -and $key.GetValueKind($name) -eq 'DWord' -and $v -in 0,1) { $enabled = [bool]$v }
        Row $target "$($key.GetValueKind($name)) $v" $enabled
    } elseif ($reportAbsent -or $target -in 'HKCU:\Software\Microsoft\GameBar|AutoGameModeEnabled','HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR|AppCaptureEnabled','HKCU:\System\GameConfigStore|GameDVR_Enabled','HKLM:\SOFTWARE\Policies\Microsoft\Windows\GameDVR|AllowGameDVR','HKCU:\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo|Enabled','HKLM:\SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo|DisabledByGroupPolicy') {
        Row $target 'Absent' $null
    }
}
Probe 'capture-user' { Row 'HKCU' ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value) }
Probe 'gaming' { Row 'gate' 'Known name and active driver check' (@(Find-ActiveGamesOrAntiCheat).Count -gt 0) }
Probe 'os' {
    $os = Get-CimInstance Win32_OperatingSystem
    Row $os.BuildNumber $os.Caption ($os.ProductType -eq 1)
}
Probe 'boot' { Row 'utc' ((Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')) }
Probe 'edition' { Row (Get-ItemPropertyValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name EditionID) 'Windows client edition' }
Probe 'cpu' { Get-CimInstance Win32_Processor | ForEach-Object { Row $_.Manufacturer "$($_.Name); cores=$($_.NumberOfCores); logical=$($_.NumberOfLogicalProcessors)" } }
Probe 'gpu' { Get-CimInstance Win32_VideoController | ForEach-Object { Row $_.AdapterCompatibility $_.Name } }
Probe 'ram' { Row 'bytes' (Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory }
Probe 'storage' { Get-PhysicalDisk | ForEach-Object { Row $_.MediaType "$($_.BusType)|$($_.FriendlyName)|$($_.Size)" } }
Probe 'defender-tamper' { Read-Value 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Features|TamperProtection' $false $true }
Probe 'defender-status' {
    Get-CimInstance -Namespace 'root/Microsoft/Windows/Defender' -ClassName 'MSFT_MpComputerStatus' |
        ForEach-Object { Row 'TamperProtection' ("IsTamperProtected=$($_.IsTamperProtected); RealTimeProtectionEnabled=$($_.RealTimeProtectionEnabled)") ([bool]$_.IsTamperProtected) }
}
Probe 'bitlocker-active' {
    Get-CimInstance -Namespace 'root/CIMV2/Security/MicrosoftVolumeEncryption' -ClassName 'Win32_EncryptableVolume' |
        ForEach-Object { Row $_.DriveLetter ("ProtectionStatus=$($_.ProtectionStatus); ConversionStatus=$($_.ConversionStatus)") ($_.ConversionStatus -in 2,3) }
}
Probe 'network' { Get-NetAdapter -Physical | ForEach-Object { Row $_.InterfaceGuid "$($_.PhysicalMediaType) / $($_.InterfaceDescription) / $($_.Status)" } }
Probe 'network-all' {
    Get-NetAdapter -IncludeHidden:$false | ForEach-Object {
        $desc = [string]$_.InterfaceDescription
        $kind = if ($_.HardwareInterface -and $_.InterfaceType -eq 6) {
            'Physical Ethernet'
        } elseif ($_.HardwareInterface -and $_.InterfaceType -eq 71) {
            'Physical Wi-Fi'
        } elseif ($desc -match 'Hyper-V') {
            'Hyper-V Virtual'
        } elseif ($desc -match 'VPN|WireGuard|OpenVPN|TAP-Windows|Wintun|Cisco AnyConnect|Tailscale|ZeroTier|NordLynx|Proton') {
            'VPN Adapter'
        } else {
            'Other Virtual'
        }
        Row $_.InterfaceGuid "$kind | $($_.Name) | $desc | $($_.Status) | $($_.LinkSpeed)" ($_.Status -eq 'Up')
    }
}
Probe 'ethernet' { Get-NetAdapter -Physical | Where-Object InterfaceType -eq 6 | ForEach-Object { Row $_.InterfaceGuid $_.InterfaceDescription } }
Probe 'wifi' { Get-NetAdapter -Physical | Where-Object InterfaceType -eq 71 | ForEach-Object { Row $_.InterfaceGuid $_.InterfaceDescription } }
Probe 'bluetooth' {
    Get-CimInstance -ClassName Win32_PnPEntity -Filter "PNPClass = 'Bluetooth' AND Present = TRUE" |
        ForEach-Object { Row 'Bluetooth' $_.PNPClass ($_.Status -eq 'OK') }
}
Probe 'printers' { Get-CimInstance Win32_Printer | Where-Object { $_.Name -notmatch 'Microsoft Print to PDF|Microsoft XPS Document Writer|OneNote|Fax' -and $_.DriverName -notmatch 'Microsoft Print to PDF|Microsoft XPS Document Writer|Microsoft Software Printer Driver|OneNote|Fax' } | ForEach-Object { Row 'queue' $_.DriverName } }
Probe 'chassis' { Get-CimInstance Win32_SystemEnclosure | ForEach-Object { Row 'SMBIOS chassis types' ($_.ChassisTypes -join ',') } }
Probe 'battery' { Get-CimInstance Win32_Battery | ForEach-Object { Row 'battery status' $_.BatteryStatus } }
Probe 'brave' {
    foreach ($base in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall') {
        if (Test-Path -LiteralPath $base) {
            Get-ChildItem -LiteralPath $base | Where-Object {$_.GetValue('DisplayName') -eq 'Brave'} | ForEach-Object { Row 'Brave' $_.GetValue('DisplayVersion') }
        }
    }
}
Probe 'xbox' {
    foreach ($pkg in 'Microsoft.GamingApp','Microsoft.XboxApp','Microsoft.XboxGamingOverlay') {
        Get-AppxPackage -Name $pkg | ForEach-Object { Row $_.Name $_.Version }
    }
}
Probe 'services' {
    $allSvcs = @(Get-CimInstance Win32_Service)
    Probe 'service-hosts' {
        foreach ($svc in $allSvcs) {
            if ($svc.State -ne 'Running') { continue }
            if ([uint32]$svc.ProcessId -eq 0) { throw 'Running service process ID unavailable' }
            Row $svc.Name $svc.ProcessId
        }
    }
    $startCodeMap = @{ 0 = 'Boot'; 1 = 'System'; 2 = 'Auto'; 3 = 'Manual'; 4 = 'Disabled' }
    foreach ($s in $allSvcs) {
        $startMode = [string]$s.StartMode
        $delayed = [bool]$s.DelayedAutoStart
        if ($s.Name -match '^(BluetoothUserService|WpnUserService)_[0-9a-fA-F]+$') {
            $tplKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$($Matches[1])"
            if (Test-Path -LiteralPath $tplKey) {
                $k = Get-Item -LiteralPath $tplKey -ErrorAction SilentlyContinue
                if ($null -ne $k) {
                    $stVal = $k.GetValue('Start')
                    if ($null -ne $stVal -and $startCodeMap.ContainsKey([int]$stVal)) {
                        $startMode = $startCodeMap[[int]$stVal]
                    }
                    $delVal = $k.GetValue('DelayedAutostart')
                    $delayed = ($null -ne $delVal -and [int]$delVal -ne 0)
                }
            }
        }
        $enabled = if ($startMode -in 'Auto','Manual','Disabled','Boot','System') { $startMode -ne 'Disabled' }
        Row $s.Name "startup=$startMode; delayed=$delayed; runtime=$($s.State)" $enabled
    }
}
Probe 'tasks' { Get-ScheduledTask | ForEach-Object { Row ($_.TaskPath+$_.TaskName) "enabled=$($_.Settings.Enabled); runtime=$($_.State)" $_.Settings.Enabled } }
# Query only the Enabled flag and operational state for the two feedback rehearsals.
# A missing registration is never synthesized or registered.
foreach ($taskName in 'DmClient','DmClientOnScenarioDownload') {
    Probe ('task.' + $taskName.ToLowerInvariant()) {
        $scheduler = New-Object -ComObject 'Schedule.Service'
        $scheduler.Connect()
        $folder = $scheduler.GetFolder('\Microsoft\Windows\Feedback\Siuf')
        $registered = $folder.GetTask($taskName)
        if ($registered.Enabled -isnot [bool]) { throw 'Task enabled state unavailable' }
        Row $registered.Path ("TaskState=" + [int]$registered.State) $registered.Enabled
    }
}
foreach ($wave2Task in @(
    @{id='task.mapstoasttask'; folder='\Microsoft\Windows\Maps'; name='MapsToastTask'},
    @{id='task.mapsupdatetask'; folder='\Microsoft\Windows\Maps'; name='MapsUpdateTask'},
    @{id='task.background-synchronization'; folder='\Microsoft\Windows\Offline Files'; name='Background Synchronization'},
    @{id='task.logon-synchronization'; folder='\Microsoft\Windows\Offline Files'; name='Logon Synchronization'}
)) {
    Probe $wave2Task.id {
        $scheduler = New-Object -ComObject 'Schedule.Service'
        $scheduler.Connect()
        $folder = $scheduler.GetFolder($wave2Task.folder)
        $registered = $folder.GetTask($wave2Task.name)
        if ($registered.Enabled -isnot [bool]) { throw 'Task enabled state unavailable' }
        Row $registered.Path ("TaskState=" + [int]$registered.State) $registered.Enabled
    }
}
Probe 'adapters' { Get-NetAdapterAdvancedProperty -AllProperties | ForEach-Object {
    Row $_.DisplayName "$($_.Name) / $($_.RegistryKeyword) / $($_.RegistryValue -join ',') / $($_.DisplayValue)"
} }
Probe 'adapters-detailed' {
    $nicMap = @{}
    Get-NetAdapter -IncludeHidden:$false | ForEach-Object { $nicMap[$_.Name] = $_.InterfaceGuid }
    Get-NetAdapterAdvancedProperty -AllProperties | Where-Object {
        $_.DisplayName -in 'Energy-Efficient Ethernet','Advanced EEE','Green Ethernet','Interrupt Moderation','Jumbo Packet','Power Saving Mode','Gigabit Lite' -or
        $_.RegistryKeyword -in '*EEE','EEELinkAdvertisement','EEE','AdvancedEEE','EnableGreenEthernet','*InterruptModeration','*JumboPacket','PowerSavingMode','GigaLite'
    } | ForEach-Object {
        $g = if ($nicMap.ContainsKey($_.Name)) { $nicMap[$_.Name] } else { '' }
        $vReg = if ($_.ValidRegistryValues) { ($_.ValidRegistryValues -join ',') } else { '' }
        $vDisp = if ($_.ValidDisplayValues) { ($_.ValidDisplayValues -join ',') } else { '' }
        Row "$g|$($_.DisplayName)" "$($_.Name) | $($_.RegistryKeyword) | $($_.RegistryValue -join ',') | $($_.DisplayValue) | reg=[$vReg] | disp=[$vDisp]"
    }
}
foreach ($q in $queries) {
    if ($q.source -eq 'Registry') {
        $binary = $q.id -in 'reg.gamedvr-enabled','reg.appcaptureenabled','reg.allowgamedvr','gaming.mode','privacy.advertising','reg.excludewudriversinqualityupdate'
        $typedDword = $q.id -in 'reg.networkthrottlingindex','reg.powerthrottlingoff','reg.win32priorityseparation','reg.enableprefetcher','reg.allowgamedvr','reg.allowtelemetry','reg.excludewudriversinqualityupdate','background.policy'
        Probe $q.id { Read-Value $q.target $binary $typedDword }
    }
    if ($q.source -eq 'Tcp') {
        Probe $q.id { Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces' | ForEach-Object {
            if ($_.GetValueNames() -contains $q.target) { Row $_.PSChildName "$($_.GetValueKind($q.target)) $($_.GetValue($q.target))" }
            else { Row $_.PSChildName 'Absent' }
        } }
    }
}
Probe 'privacy.advertising.policy' { Read-Value 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo|DisabledByGroupPolicy' $true }
Probe 'startup.pcdx' {
    $run = Get-Item 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    Row 'PCDetectiveX' 'Run registration only; launch approval is separate' ($run.GetValueNames() -contains 'PCDetectiveX')
}
Probe 'startup.pcdx.detail' {
    $run = Get-Item 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    if ($run.GetValueNames() -contains 'PCDetectiveX') {
        $kind = $run.GetValueKind('PCDetectiveX')
        $val = $run.GetValue('PCDetectiveX')
        Row 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run|PCDetectiveX' "$kind $val" ($kind -eq 'String')
    } else {
        Row 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run|PCDetectiveX' 'Absent' $false
    }
}
Probe 'cpu-limit' {
    # Locale-independent Win32 powrprof.dll query (works identically on Arabic, English, and all Windows UI languages).
    if (-not ('PcdxPowerQuery' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class PcdxPowerQuery {
    [DllImport("powrprof.dll")]
    private static extern uint PowerGetActiveScheme(IntPtr UserRootPowerKey, out IntPtr ActivePolicyGuid);
    [DllImport("powrprof.dll")]
    private static extern uint PowerReadACValueIndex(IntPtr RootPowerKey, ref Guid SchemeGuid, ref Guid SubGroupOfPowerSettingsGuid, ref Guid PowerSettingGuid, out uint AcValueIndex);
    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr hMem);

    public static int ReadActiveCpuMaxAcPercent() {
        IntPtr schemePtr = IntPtr.Zero;
        uint rc = PowerGetActiveScheme(IntPtr.Zero, out schemePtr);
        if (rc != 0 || schemePtr == IntPtr.Zero) {
            throw new InvalidOperationException("PowerGetActiveScheme failed: " + rc);
        }
        try {
            Guid scheme = (Guid)Marshal.PtrToStructure(schemePtr, typeof(Guid));
            Guid subProc = new Guid("54533251-82be-4824-96c1-47b60b740d00");
            Guid maxProc = new Guid("bc5038f7-23e0-4960-96da-33abaf5935ec");
            uint val = 0;
            uint rc2 = PowerReadACValueIndex(IntPtr.Zero, ref scheme, ref subProc, ref maxProc, out val);
            if (rc2 != 0) {
                throw new InvalidOperationException("PowerReadACValueIndex failed: " + rc2);
            }
            return (int)val;
        } finally {
            LocalFree(schemePtr);
        }
    }
}
'@
    }
    $pct = [PcdxPowerQuery]::ReadActiveCpuMaxAcPercent()
    Row 'AC percent' "$pct"
}
Probe 'gpu-prefs' { $key=Get-Item 'HKCU:\Software\Microsoft\DirectX\UserGpuPreferences'; Row 'configured entries' $key.GetValueNames().Count }
Probe 'pagefile' { $v=(Get-CimInstance Win32_ComputerSystem).AutomaticManagedPagefile; Row 'automatic' "$v" $v }
Probe 'rss' { Get-NetAdapterRss | ForEach-Object { Row $_.Name "$($_.Enabled)" $_.Enabled } }
Probe 'power' {
    $tool = "$env:SystemRoot\System32\powercfg.exe"
    $active = & $tool /getactivescheme
    if ($LASTEXITCODE -ne 0) { throw 'active plan query failed' }
    $guid = '[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}'
    $current = [regex]::Match(($active -join ' '), $guid)
    if (!$current.Success) { throw 'active plan identity unavailable' }
    $plans = & $tool /list
    if ($LASTEXITCODE -ne 0) { throw 'plan enumeration failed' }
    foreach ($line in $plans) {
        if ($line -match $guid) { Row $matches[0] ($line.Trim()) ($matches[0] -eq $current.Value) }
    }
}
foreach ($plan in @{balanced='381b4222-f694-41f0-9685-ff5bb260df2e';performance='8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c'}.GetEnumerator()) {
    $scan[$plan.Key] = @{status=$scan.power.status;rows=@($scan.power.rows | Where-Object key -eq $plan.Value)}
}
Probe 'xps' { Get-CimInstance Win32_OptionalFeature -Filter "Name='Printing-XPSServices-Features'" | ForEach-Object {
    $enabled=if ($_.InstallState -in 1,2) {$_.InstallState -eq 1}
    Row $_.Name "InstallState=$($_.InstallState)" $enabled
} }
Probe 'animation' { Add-Type -AssemblyName System.Windows.Forms
    $value=[System.Windows.Forms.SystemInformation]::IsMinimizeRestoreAnimationEnabled
    if ($null -eq $value) {throw 'animation state unavailable'}
    Row 'window animation' "$value" $value
}
Probe 'trim' {
    $raw = & "$env:SystemRoot\System32\fsutil.exe" behavior query DisableDeleteNotify
    if ($LASTEXITCODE) {throw 'filesystem query failed'}
    foreach ($line in $raw) {if ($line.Trim()) {Row 'filesystem' $line}}
}
$scan | ConvertTo-Json -Compress -Depth 6
