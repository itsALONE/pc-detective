<#
.SYNOPSIS
    PC DETECTIVE X V7 — Live 26-Tweak Application & Exact Rollback Verification Harness.

.DESCRIPTION
    Tests all 26 production real tweaks defined in `recovery/src/real_adapters.rs`
    against the real installed `pcdx-optimizer-worker.exe` (`recovery-ui`) and
    `pcdx-emergency-recovery.exe` (`restore-all-v2` / `verify-v2-dpapi`).

    SAFETY INVARIANTS:
    - Default mode (`PlanAndSnapshotOnly`) is 100% READ-ONLY (zero system mutations).
    - Live execution (`ExecuteVerify`) requires ALL of:
        1. `-ConfirmDisposableGuest`
        2. `$env:PCDX_DISPOSABLE_VM_APPROVED -eq 'YES_DISPOSABLE_VM_ONLY'`
        3. Hardware/BIOS Hyper-V/VM detection
        4. Clear gaming/anti-cheat safety gate (`scripts/game_safety.ps1`)
        5. Elevated interactive console desktop (`SessionId != 0`)
    - NEVER modifies `SystemRestorePointCreationFrequency` or bypasses Windows cooldowns.
    - NEVER stores or prompts for credentials.
    - Tests `power.balanced` and `power.performance` strictly separately and verifies
      simultaneous selection is rejected fail-closed.
    - Respects `printers` and `xbox` capability safety gates.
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

# Canonical 26 production real tweak IDs (1:1 with recovery/src/real_adapters.rs::PRODUCTION_REAL_TWEAK_IDS)
$ProductionRealTweakIds = @(
    'visual.animation',
    'gaming.mode',
    'reg.gamedvr-enabled',
    'reg.appcaptureenabled',
    'privacy.advertising',
    'startup.pcdx',
    'power.balanced',
    'power.performance',
    'svc.wsearch',
    'svc.sysmain',
    'svc.diagtrack',
    'svc.mapsbroker',
    'svc.retaildemo',
    'svc.fax',
    'svc.wmpnetworksvc',
    'svc.spooler',
    'svc.xblauthmanager',
    'svc.xblgamesave',
    'svc.xboxgipsvc',
    'svc.xboxnetapisvc',
    'task.dmclient',
    'task.dmclientonscenariodownload',
    'task.mapstoasttask',
    'task.mapsupdatetask',
    'task.background-synchronization',
    'task.logon-synchronization'
)

$ServiceMap = [ordered]@{
    'svc.wsearch'         = 'WSearch'
    'svc.sysmain'         = 'SysMain'
    'svc.diagtrack'       = 'DiagTrack'
    'svc.mapsbroker'      = 'MapsBroker'
    'svc.retaildemo'      = 'RetailDemo'
    'svc.fax'             = 'Fax'
    'svc.wmpnetworksvc'   = 'WMPNetworkSvc'
    'svc.spooler'         = 'Spooler'
    'svc.xblauthmanager'  = 'XblAuthManager'
    'svc.xblgamesave'     = 'XblGameSave'
    'svc.xboxgipsvc'      = 'XboxGipSvc'
    'svc.xboxnetapisvc'   = 'XboxNetApiSvc'
}

$XboxServiceIds = @('svc.xblauthmanager', 'svc.xblgamesave', 'svc.xboxgipsvc', 'svc.xboxnetapisvc')

$TaskMap = [ordered]@{
    'task.dmclient'                   = @{ Path = '\Microsoft\Windows\Feedback\Siuf\'; Name = 'DmClient' }
    'task.dmclientonscenariodownload' = @{ Path = '\Microsoft\Windows\Feedback\Siuf\'; Name = 'DmClientOnScenarioDownload' }
    'task.mapstoasttask'              = @{ Path = '\Microsoft\Windows\Maps\'; Name = 'MapsToastTask' }
    'task.mapsupdatetask'             = @{ Path = '\Microsoft\Windows\Maps\'; Name = 'MapsUpdateTask' }
    'task.background-synchronization' = @{ Path = '\Microsoft\Windows\Offline Files\'; Name = 'Background Synchronization' }
    'task.logon-synchronization'      = @{ Path = '\Microsoft\Windows\Offline Files\'; Name = 'Logon Synchronization' }
}

$PowerGuids = @{
    Balanced    = '381b4222-f694-41f0-9685-ff5bb260df2e'
    Performance = '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c'
}

function Get-RegistryValueOrAbsent {
    param([string]$Path, [string]$Name)
    if (-not (Test-Path -LiteralPath $Path)) {
        return [ordered]@{ present = $false; value = $null }
    }
    $item = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $item -or $null -eq $item.PSObject.Properties[$Name]) {
        return [ordered]@{ present = $false; value = $null }
    }
    return [ordered]@{ present = $true; value = $item.$Name }
}

function Get-VisualAnimationState {
    if (-not ('PcdxSpiAnimProbe' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class PcdxSpiAnimProbe {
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
    return [PcdxSpiAnimProbe]::ReadMinAnimate()
}

function Get-ActivePowerSchemeGuid {
    $raw = (& powercfg.exe /getactivescheme 2>&1 | Out-String).Trim()
    if ($raw -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') {
        return $Matches[1].ToLowerInvariant()
    }
    return $null
}

function Get-CapabilityGatesState {
    $printers = @(Get-CimInstance Win32_Printer -ErrorAction SilentlyContinue | Where-Object {
        $_.Name -notmatch 'Microsoft Print to PDF|Microsoft XPS Document Writer|OneNote|Fax' -and
        $_.DriverName -notmatch 'Microsoft Print to PDF|Microsoft XPS Document Writer|Microsoft Software Printer Driver|OneNote|Fax'
    })
    $xbox = @('Microsoft.GamingApp', 'Microsoft.XboxApp', 'Microsoft.XboxGamingOverlay' | ForEach-Object {
        Get-AppxPackage -Name $_ -ErrorAction SilentlyContinue
    })
    $pwrList = (& powercfg.exe /list 2>&1 | Out-String)
    return [ordered]@{
        physical_printers_count = $printers.Count
        physical_printers       = @($printers | ForEach-Object { "$($_.Name) ($($_.DriverName))" })
        xbox_apps_count         = $xbox.Count
        xbox_apps               = @($xbox | ForEach-Object { $_.Name })
        has_balanced_scheme     = ($pwrList -match $PowerGuids.Balanced)
        has_performance_scheme  = ($pwrList -match $PowerGuids.Performance)
    }
}

function Get-All26TweaksSnapshot {
    $snap = [ordered]@{}
    $snap['visual.animation']       = [ordered]@{ present = $true; value = (Get-VisualAnimationState) }
    $snap['gaming.mode']            = Get-RegistryValueOrAbsent 'HKCU:\Software\Microsoft\GameBar' 'AutoGameModeEnabled'
    $snap['reg.gamedvr-enabled']    = Get-RegistryValueOrAbsent 'HKCU:\System\GameConfigStore' 'GameDVR_Enabled'
    $snap['reg.appcaptureenabled']  = Get-RegistryValueOrAbsent 'HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR' 'AppCaptureEnabled'
    $snap['privacy.advertising']    = Get-RegistryValueOrAbsent 'HKCU:\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo' 'Enabled'
    $snap['startup.pcdx']           = Get-RegistryValueOrAbsent 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' 'PCDetectiveX'
    $activeGuid = Get-ActivePowerSchemeGuid
    $snap['power.active-scheme']    = [ordered]@{ present = ($null -ne $activeGuid); value = $activeGuid }

    foreach ($kv in $ServiceMap.GetEnumerator()) {
        $svc = Get-CimInstance Win32_Service -Filter "Name='$($kv.Value)'" -ErrorAction SilentlyContinue
        if ($null -eq $svc) {
            $snap[$kv.Key] = [ordered]@{ present = $false; start_mode = $null; delayed_auto = $null; state = $null }
        } else {
            $snap[$kv.Key] = [ordered]@{
                present      = $true
                start_mode   = [string]$svc.StartMode
                delayed_auto = [bool]$svc.DelayedAutoStart
                state        = [string]$svc.State
            }
        }
    }

    foreach ($kv in $TaskMap.GetEnumerator()) {
        $t = Get-ScheduledTask -TaskPath $kv.Value.Path -TaskName $kv.Value.Name -ErrorAction SilentlyContinue
        if ($null -eq $t) {
            $snap[$kv.Key] = [ordered]@{ present = $false; state = $null }
        } else {
            $snap[$kv.Key] = [ordered]@{ present = $true; state = [string]$t.State }
        }
    }
    return $snap
}

function Compare-SnapshotsExact {
    param($Before, $After)
    $diffs = New-Object Collections.ArrayList
    foreach ($k in $Before.Keys) {
        $bJson = ConvertTo-Json -InputObject $Before[$k] -Depth 6 -Compress
        $aJson = ConvertTo-Json -InputObject $After[$k] -Depth 6 -Compress
        if ($bJson -cne $aJson) {
            $null = $diffs.Add([ordered]@{ resource = $k; before = $Before[$k]; after = $After[$k] })
        }
    }
    return @($diffs.ToArray())
}

function Test-IsVmHardware {
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    $bios = Get-CimInstance Win32_BIOS -ErrorAction Stop
    $combined = "$($cs.Manufacturer) $($cs.Model) $($bios.Manufacturer)"
    return [bool]($combined -match '(?i)Microsoft Corporation.*Virtual Machine|Hyper-V|VMware|VirtualBox|QEMU|KVM')
}

function Ensure-WorkerBridgeType {
    if ('Pcdx26WorkerBridge' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;

public static class Pcdx26WorkerBridge {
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

$caps = Get-CapabilityGatesState
$baseline = Get-All26TweaksSnapshot
$result = [ordered]@{
    schema_version    = 1
    mode              = $Mode
    timestamp_utc     = [datetime]::UtcNow.ToString('o')
    zero_writes       = ($Mode -eq 'PlanAndSnapshotOnly')
    tweak_catalog_ids = $ProductionRealTweakIds
    tweak_count       = $ProductionRealTweakIds.Count
    os_caption        = (Get-CimInstance Win32_OperatingSystem).Caption
    os_build          = (Get-CimInstance Win32_OperatingSystem).BuildNumber
    session_id        = (Get-Process -Id $PID).SessionId
    is_vm_hardware    = (Test-IsVmHardware)
    gaming_gate_clear = (@(Find-ActiveGamesOrAntiCheat).Count -eq 0)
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

    $workerExe = Join-Path $InstallDir 'pcdx-optimizer-worker.exe'
    $emergencyExe = Join-Path $InstallDir 'pcdx-emergency-recovery.exe'
    if (-not (Test-Path -LiteralPath $workerExe -PathType Leaf)) { throw "Missing worker: $workerExe" }
    if (-not (Test-Path -LiteralPath $emergencyExe -PathType Leaf)) { throw "Missing emergency CLI: $emergencyExe" }

    Ensure-WorkerBridgeType

    # 1. Prepare Recovery (MUST succeed without consuming Windows 24h restore point quota!)
    $rpBefore = @(Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop)
    $ecPrep = -1; $soPrep = ''; $sePrep = ''
    $repPrep = [Pcdx26WorkerBridge]::InvokeWorker($workerExe, 'prepare', 'recovery', 'none', [ref]$ecPrep, [ref]$soPrep, [ref]$sePrep)
    $rpAfterPrep = @(Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop)
    $result.prepare = [ordered]@{
        exit_code              = $ecPrep
        report                 = $repPrep
        restore_points_before  = $rpBefore.Count
        restore_points_after   = $rpAfterPrep.Count
        no_premature_rp_burned = ($rpAfterPrep.Count -eq $rpBefore.Count)
    }
    if ($ecPrep -ne 0) { throw "Prepare Recovery failed ($ecPrep): $repPrep" }

    # 2. Negative checks (simultaneous power plans, protected Defender, capability gates)
    $negChecks = [ordered]@{}
    $ecBoth = -1; $soB = ''; $seB = ''
    $repBoth = [Pcdx26WorkerBridge]::InvokeWorker($workerExe, 'apply', 'recovery', 'power.balanced=1,power.performance=1', [ref]$ecBoth, [ref]$soB, [ref]$seB)
    $negChecks.simultaneous_power_rejected = [ordered]@{ exit_code = $ecBoth; pass = ($ecBoth -ne 0); report = $repBoth }

    $ecDef = -1; $soD = ''; $seD = ''
    $repDef = [Pcdx26WorkerBridge]::InvokeWorker($workerExe, 'apply', 'recovery', 'svc.windefend=0', [ref]$ecDef, [ref]$soD, [ref]$seD)
    $negChecks.protected_defender_rejected = [ordered]@{ exit_code = $ecDef; pass = ($ecDef -ne 0); report = $repDef }

    if ($caps.xbox_apps_count -gt 0) {
        $ecXbox = -1; $soX = ''; $seX = ''
        $repXbox = [Pcdx26WorkerBridge]::InvokeWorker($workerExe, 'apply', 'recovery', 'svc.xblauthmanager=0', [ref]$ecXbox, [ref]$soX, [ref]$seX)
        $negChecks.xbox_capability_gate_blocked = [ordered]@{ exit_code = $ecXbox; pass = ($ecXbox -ne 0); report = $repXbox }
    }
    if ($caps.physical_printers_count -gt 0) {
        $ecPrn = -1; $soP = ''; $seP = ''
        $repPrn = [Pcdx26WorkerBridge]::InvokeWorker($workerExe, 'apply', 'recovery', 'svc.spooler=0', [ref]$ecPrn, [ref]$soP, [ref]$seP)
        $negChecks.printer_capability_gate_blocked = [ordered]@{ exit_code = $ecPrn; pass = ($ecPrn -ne 0); report = $repPrn }
    }
    $result.negative_checks = $negChecks

    # 3. Build eligible apply spec toggling EVERY eligible real tweak away from its current state
    $specPairs = New-Object Collections.Generic.List[string]
    $skippedByGate = New-Object Collections.Generic.List[string]
    $skippedUnavailable = New-Object Collections.Generic.List[string]

    # User-scoped 6 tweaks (toggle opposite of current observed value!)
    $animTarget = if ($baseline['visual.animation'].value -eq 1) { '0' } else { '1' }
    $specPairs.Add("visual.animation=$animTarget")
    $gmTarget = if ($baseline['gaming.mode'].present -and $baseline['gaming.mode'].value -eq 1) { '0' } else { '1' }
    $specPairs.Add("gaming.mode=$gmTarget")
    $dvrTarget = if ($baseline['reg.gamedvr-enabled'].present -and $baseline['reg.gamedvr-enabled'].value -eq 0) { '1' } else { '0' }
    $specPairs.Add("reg.gamedvr-enabled=$dvrTarget")
    $capTarget = if ($baseline['reg.appcaptureenabled'].present -and $baseline['reg.appcaptureenabled'].value -eq 0) { '1' } else { '0' }
    $specPairs.Add("reg.appcaptureenabled=$capTarget")
    $advTarget = if ($baseline['privacy.advertising'].present -and $baseline['privacy.advertising'].value -eq 0) { '1' } else { '0' }
    $specPairs.Add("privacy.advertising=$advTarget")
    $startTarget = if ($baseline['startup.pcdx'].present) { '0' } else { '1' }
    $specPairs.Add("startup.pcdx=$startTarget")

    # Mutually exclusive power plan (strictly ONE of Balanced or Performance)
    if ($PowerPlanTarget -eq 'Performance') {
        if ($caps.has_performance_scheme) { $specPairs.Add('power.performance=1') } else { $skippedUnavailable.Add('power.performance') }
    } else {
        if ($caps.has_balanced_scheme) { $specPairs.Add('power.balanced=1') } else { $skippedUnavailable.Add('power.balanced') }
    }

    # 12 Services (respecting capability gates and service presence)
    foreach ($svcId in $ServiceMap.Keys) {
        if (-not $baseline[$svcId].present) {
            $skippedUnavailable.Add($svcId); continue
        }
        if ($svcId -eq 'svc.spooler' -and $caps.physical_printers_count -gt 0) {
            $skippedByGate.Add("$svcId (physical printer present)"); continue
        }
        if ($XboxServiceIds -contains $svcId -and $caps.xbox_apps_count -gt 0) {
            $skippedByGate.Add("$svcId (Xbox app installed)"); continue
        }
        $targetBool = if ($baseline[$svcId].start_mode -eq 'Disabled') { '1' } else { '0' }
        $specPairs.Add("$svcId=$targetBool")
    }

    # 6 Scheduled Tasks (respecting task presence)
    foreach ($taskId in $TaskMap.Keys) {
        if (-not $baseline[$taskId].present) {
            $skippedUnavailable.Add($taskId); continue
        }
        $targetBool = if ($baseline[$taskId].state -eq 'Disabled') { '1' } else { '0' }
        $specPairs.Add("$taskId=$targetBool")
    }

    $applySpec = $specPairs -join ','
    $ecApply = -1; $soA = ''; $seA = ''
    $repApply = [Pcdx26WorkerBridge]::InvokeWorker($workerExe, 'apply', 'recovery', $applySpec, [ref]$ecApply, [ref]$soA, [ref]$seA)
    $afterApply = Get-All26TweaksSnapshot
    $applyDiffs = @(Compare-SnapshotsExact -Before $baseline -After $afterApply)
    $rpAfterApply = @(Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop)

    $result.apply = [ordered]@{
        power_plan_target   = $PowerPlanTarget
        spec                = $applySpec
        requested_count     = $specPairs.Count
        skipped_by_gate     = @($skippedByGate.ToArray())
        skipped_unavailable = @($skippedUnavailable.ToArray())
        exit_code           = $ecApply
        report              = $repApply
        mutated_count       = $applyDiffs.Count
        mutated_resources   = $applyDiffs
        restore_points_delta = ($rpAfterApply.Count - $rpAfterPrep.Count)
    }
    if ($ecApply -ne 0) { throw "Apply failed ($ecApply): $repApply" }

    # 4. Exact Rollback via WorkerLast or EmergencyCli
    $ecRb = -1; $rbOut = ''
    if ($RollbackVia -eq 'WorkerLast') {
        $soR = ''; $seR = ''
        $rbOut = [Pcdx26WorkerBridge]::InvokeWorker($workerExe, 'last', 'recovery', 'none', [ref]$ecRb, [ref]$soR, [ref]$seR)
    } else {
        $prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        $rbOut = (& $emergencyExe restore-all-v2 $StoreDir --confirm-emergency-rollback 2>&1 | Out-String).Trim()
        $ecRb = $LASTEXITCODE
        $ErrorActionPreference = $prevEap
    }
    $afterRollback = Get-All26TweaksSnapshot
    $rollbackDiffs = @(Compare-SnapshotsExact -Before $baseline -After $afterRollback)
    $rpAfterRollback = @(Get-CimInstance -Namespace root/default -ClassName SystemRestore -ErrorAction Stop)

    $dpapiCheck = (& $emergencyExe verify-v2-dpapi $StoreDir --confirm-vm-dpapi | Out-String) | ConvertFrom-Json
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
    $result.overall_pass = (
        $ecPrep -eq 0 -and
        $result.prepare.no_premature_rp_burned -and
        $negChecks.simultaneous_power_rejected.pass -and
        $negChecks.protected_defender_rejected.pass -and
        $ecApply -eq 0 -and
        $applyDiffs.Count -gt 0 -and
        $ecRb -eq 0 -and
        $rollbackDiffs.Count -eq 0 -and
        $result.rollback.no_new_rp_on_rollback -and
        $result.rollback.dpapi_unseal_ok
    )
}

$json = $result | ConvertTo-Json -Depth 10
if (-not [string]::IsNullOrWhiteSpace($OutputPath)) {
    Set-Content -LiteralPath $OutputPath -Value $json -Encoding UTF8
}
Write-Output $json
