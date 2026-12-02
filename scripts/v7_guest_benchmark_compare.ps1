<#
.SYNOPSIS
    Read-only 26-tweak Windows state verifier and Before/After/Restored 5-minute benchmark comparator.

.DESCRIPTION
    Companion analyzer for `scripts/v7_guest_optimizer_measure.ps1`.
    - `-Mode SnapshotTweaks`: Strictly read-only inspection of the actual live Windows state of all
      26 implemented real Optimizer tweaks (Win32 SPI animation, HKCU registry keys, active power
      plan GUID, 12 safe SCM services, 6 safe scheduled tasks). Writes only the JSON snapshot file.
    - `-Mode CompareReport`: Compares `Baseline`, `Applied`, and `Recovered` `.jsonl` files produced
      by `v7_guest_optimizer_measure.ps1` (plus optional tweak snapshots) and emits exact Markdown
      and JSON comparison reports verifying real system impact and byte-for-byte rollback.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('SnapshotTweaks', 'CompareReport')]
    [string]$Mode,

    [string]$OutJsonPath = '',
    [string]$BaselineJsonl = '',
    [string]$AppliedJsonl = '',
    [string]$RecoveredJsonl = '',
    [string]$BaselineTweaksJson = '',
    [string]$AppliedTweaksJson = '',
    [string]$RecoveredTweaksJson = '',
    [string]$OutMarkdownPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-RegValueState([string]$Path, [string]$Name) {
    if (-not (Test-Path -LiteralPath $Path)) {
        return [ordered]@{ exists = $false; kind = 'AbsentKey'; value = $null }
    }
    $k = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($k.GetValueNames() -contains $Name) {
        return [ordered]@{
            exists = $true
            kind   = [string]$k.GetValueKind($Name)
            value  = $k.GetValue($Name)
        }
    }
    return [ordered]@{ exists = $false; kind = 'Absent'; value = $null }
}

function Get-TaskEnabled([string]$TaskPath) {
    # Use the registered task state directly, independently of the worker parser.
    $service = New-Object -ComObject Schedule.Service
    $service.Connect()
    $separator = $TaskPath.LastIndexOf('\')
    $folder = $TaskPath.Substring(0, [Math]::Max(1, $separator))
    try {
        $task = $service.GetFolder($folder).GetTask($TaskPath.Substring($separator + 1))
        return [ordered]@{ available = $true; enabled = [bool]$task.Enabled }
    } catch {
        $cause = $_.Exception.GetBaseException()
        if ($cause.HResult -notin -2147024894,-2147024893) { throw }
        return [ordered]@{ available = $false; enabled = $null }
    }
}

function Get-Win32VisualAnimationEnabled {
    if (-not ('PcdxBenchSpiAnim' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class PcdxBenchSpiAnim {
    [StructLayout(LayoutKind.Sequential)]
    public struct ANIMATIONINFO { public uint cbSize; public int iMinAnimate; }
    [DllImport("user32.dll", SetLastError=true)]
    public static extern bool SystemParametersInfoW(uint uiAction, uint uiParam, ref ANIMATIONINFO pvParam, uint fWinIni);
    public static bool ReadEnabled() {
        var info = new ANIMATIONINFO { cbSize = (uint)Marshal.SizeOf(typeof(ANIMATIONINFO)), iMinAnimate = 0 };
        if (!SystemParametersInfoW(0x0048, info.cbSize, ref info, 0)) {
            throw new InvalidOperationException("SPI_GETANIMATION failed");
        }
        return info.iMinAnimate != 0;
    }
}
'@
    }
    return [bool][PcdxBenchSpiAnim]::ReadEnabled()
}

function Invoke-SnapshotTweaks([string]$OutPath) {
    if (-not $OutPath) { throw 'OutJsonPath is required for SnapshotTweaks' }
    $tweaks = [ordered]@{}

    # 1. visual.animation (direct Win32 SPI_GETANIMATION matching recovery/src/real_adapters.rs)
    $tweaks['visual.animation'] = [ordered]@{
        available = $true
        value     = (Get-Win32VisualAnimationEnabled)
    }

    # 2-5. HKCU DWORD user tweaks
    $tweaks['gaming.mode']           = Get-RegValueState 'HKCU:\Software\Microsoft\GameBar' 'AutoGameModeEnabled'
    $tweaks['reg.gamedvr-enabled']   = Get-RegValueState 'HKCU:\System\GameConfigStore' 'GameDVR_Enabled'
    $tweaks['reg.appcaptureenabled'] = Get-RegValueState 'HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR' 'AppCaptureEnabled'
    $tweaks['privacy.advertising']   = Get-RegValueState 'HKCU:\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo' 'Enabled'

    # 6. startup.pcdx
    $tweaks['startup.pcdx']          = Get-RegValueState 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' 'PCDetectiveX'

    # 7-8. power.balanced / power.performance (canonical active scheme GUID)
    $powerExe = Join-Path $env:SystemRoot 'System32\powercfg.exe'
    $activeOut = (& $powerExe /getactivescheme 2>&1) -join ' '
    $guidMatch = [regex]::Match($activeOut, '[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}')
    $activeGuid = if ($guidMatch.Success) { $guidMatch.Value.ToLowerInvariant() } else { $null }
    $tweaks['power.balanced']    = [ordered]@{ active_guid = $activeGuid; is_active = ($activeGuid -eq '381b4222-f694-41f0-9685-ff5bb260df2e') }
    $tweaks['power.performance'] = [ordered]@{ active_guid = $activeGuid; is_active = ($activeGuid -eq '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c') }

    # 9-20. 12 safe SCM services
    $svcMap = [ordered]@{
        'svc.wsearch'        = 'WSearch'
        'svc.sysmain'        = 'SysMain'
        'svc.diagtrack'      = 'DiagTrack'
        'svc.mapsbroker'     = 'MapsBroker'
        'svc.retaildemo'     = 'RetailDemo'
        'svc.fax'            = 'Fax'
        'svc.wmpnetworksvc'  = 'WMPNetworkSvc'
        'svc.spooler'        = 'Spooler'
        'svc.xblauthmanager' = 'XblAuthManager'
        'svc.xblgamesave'    = 'XblGameSave'
        'svc.xboxgipsvc'     = 'XboxGipSvc'
        'svc.xboxnetapisvc'  = 'XboxNetApiSvc'
    }
    $allSvcs = @{}
    Get-CimInstance Win32_Service | ForEach-Object { $allSvcs[$_.Name.ToLowerInvariant()] = $_ }
    foreach ($kv in $svcMap.GetEnumerator()) {
        $key = $kv.Value.ToLowerInvariant()
        if ($allSvcs.ContainsKey($key)) {
            $s = $allSvcs[$key]
            $tweaks[$kv.Key] = [ordered]@{
                available    = $true
                start_mode   = [string]$s.StartMode
                delayed_auto = [bool]$s.DelayedAutoStart
                state        = [string]$s.State
            }
        } else {
            $tweaks[$kv.Key] = [ordered]@{ available = $false; start_mode = $null; delayed_auto = $null; state = $null }
        }
    }

    # 21-26. 6 safe Scheduled Tasks
    $taskMap = [ordered]@{
        'task.dmclient'                   = '\Microsoft\Windows\Feedback\Siuf\DmClient'
        'task.dmclientonscenariodownload' = '\Microsoft\Windows\Feedback\Siuf\DmClientOnScenarioDownload'
        'task.mapstoasttask'              = '\Microsoft\Windows\Maps\MapsToastTask'
        'task.mapsupdatetask'             = '\Microsoft\Windows\Maps\MapsUpdateTask'
        'task.background-synchronization' = '\Microsoft\Windows\Offline Files\Background Synchronization'
        'task.logon-synchronization'      = '\Microsoft\Windows\Offline Files\Logon Synchronization'
    }
    foreach ($kv in $taskMap.GetEnumerator()) {
        $tweaks[$kv.Key] = Get-TaskEnabled $kv.Value
    }

    $doc = [ordered]@{
        captured_utc = [datetime]::UtcNow.ToString('o')
        computer     = $env:COMPUTERNAME
        user         = "$env:USERDOMAIN\$env:USERNAME"
        tweak_count  = $tweaks.Count
        tweaks       = $tweaks
    }
    $parent = Split-Path -Parent $OutPath
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $json = $doc | ConvertTo-Json -Depth 6
    [IO.File]::WriteAllText($OutPath, $json, [Text.UTF8Encoding]::new($false))
    Write-Output $OutPath
}

function Get-Stats([double[]]$Values) {
    if (-not $Values -or $Values.Count -eq 0) {
        return [ordered]@{ count = 0; mean = $null; median = $null; p95 = $null }
    }
    $sorted = @($Values | Sort-Object)
    $n = $sorted.Count
    $sum = 0.0
    foreach ($v in $sorted) { $sum += $v }
    $mean = [math]::Round($sum / $n, 3)
    $median = if ($n % 2 -eq 1) {
        [math]::Round($sorted[[int][math]::Floor($n / 2)], 3)
    } else {
        [math]::Round(($sorted[$n / 2 - 1] + $sorted[$n / 2]) / 2.0, 3)
    }
    $p95Idx = [math]::Min($n - 1, [int][math]::Ceiling(0.95 * $n) - 1)
    $p95 = [math]::Round($sorted[$p95Idx], 3)
    return [ordered]@{ count = $n; mean = $mean; median = $median; p95 = $p95 }
}

function Read-PhaseSummary([string]$JsonlPath) {
    if (-not (Test-Path -LiteralPath $JsonlPath -PathType Leaf)) {
        throw "Missing JSONL measurement file: $JsonlPath"
    }
    $lines = Get-Content -LiteralPath $JsonlPath
    $begin = $null
    $complete = $null
    $samples = New-Object Collections.Generic.List[object]
    foreach ($line in $lines) {
        if (-not $line.Trim()) { continue }
        $row = $line | ConvertFrom-Json
        switch ($row.type) {
            'begin'    { $begin = $row }
            'sample'   { $samples.Add($row) }
            'complete' { $complete = $row }
        }
    }
    if (-not $begin -or -not $complete -or $samples.Count -eq 0) {
        throw "Incomplete measurement JSONL (missing begin/sample/complete): $JsonlPath"
    }
    $metrics = [ordered]@{
        processes         = Get-Stats @($samples | ForEach-Object { [double]$_.processes })
        threads           = Get-Stats @($samples | ForEach-Object { [double]$_.threads })
        handles           = Get-Stats @($samples | ForEach-Object { [double]$_.handles })
        used_ram_mb       = Get-Stats @($samples | ForEach-Object { [double]$_.used_bytes / 1MB })
        cpu_pct           = Get-Stats @($samples | ForEach-Object { [double]$_.cpu_pct })
        running_services  = Get-Stats @($samples | ForEach-Object { [double]$_.running_services })
        disk_kb_per_s     = Get-Stats @($samples | ForEach-Object { [double]$_.disk_bytes_per_s / 1KB })
        gui_cpu_pct       = Get-Stats @($samples | ForEach-Object { [double]$_.gui_cpu_pct })
        gui_working_mb    = Get-Stats @($samples | ForEach-Object { [double]$_.gui_working_bytes / 1MB })
        gui_handles       = Get-Stats @($samples | ForEach-Object { [double]$_.gui_handles })
        gui_rtt_ms        = Get-Stats @($samples | Where-Object { $null -ne $_.gui_message_rtt_ms } | ForEach-Object { [double]$_.gui_message_rtt_ms })
    }
    return [ordered]@{
        file            = $JsonlPath
        phase           = [string]$begin.phase
        workload        = [string]$begin.workload
        exe_sha256      = [string]$begin.exe_sha256
        sample_count    = $samples.Count
        boot_ms         = $begin.boot_ms
        boot_status     = [string]$begin.boot_status
        metrics         = $metrics
    }
}

function Invoke-CompareReport {
    $b = Read-PhaseSummary $BaselineJsonl
    $a = Read-PhaseSummary $AppliedJsonl
    $r = Read-PhaseSummary $RecoveredJsonl

    $tweakDiff = @()
    $exactRestoreMatches = 0
    $exactRestoreTotal = 0
    if ($BaselineTweaksJson -and $AppliedTweaksJson -and $RecoveredTweaksJson) {
        $tb = (Get-Content -LiteralPath $BaselineTweaksJson -Raw | ConvertFrom-Json).tweaks
        $ta = (Get-Content -LiteralPath $AppliedTweaksJson -Raw | ConvertFrom-Json).tweaks
        $tr = (Get-Content -LiteralPath $RecoveredTweaksJson -Raw | ConvertFrom-Json).tweaks
        foreach ($prop in $tb.PSObject.Properties) {
            $id = $prop.Name
            $sb = ($tb.$id | ConvertTo-Json -Compress -Depth 5)
            $sa = ($ta.$id | ConvertTo-Json -Compress -Depth 5)
            $sr = ($tr.$id | ConvertTo-Json -Compress -Depth 5)
            $exactRestoreTotal++
            $restoredExact = ($sb -ceq $sr)
            if ($restoredExact) { $exactRestoreMatches++ }
            $changed = ($sb -cne $sa)
            $classification = if (-not $restoredExact) {
                'RollbackMismatch'
            } elseif ($changed) {
                'MutatedAndRestored'
            } else {
                'IntentionallyUnchanged'
            }
            $tweakDiff += [ordered]@{
                id             = $id
                classification = $classification
                changed        = $changed
                restored_exact = $restoredExact
                baseline       = $sb
                applied        = $sa
                recovered      = $sr
            }
        }
    }

    $mutatedAndRestoredCount = @($tweakDiff | Where-Object { $_.classification -eq 'MutatedAndRestored' }).Count
    $unchangedCount = @($tweakDiff | Where-Object { $_.classification -eq 'IntentionallyUnchanged' }).Count
    $mismatchCount = @($tweakDiff | Where-Object { $_.classification -eq 'RollbackMismatch' }).Count

    $report = [ordered]@{
        generated_utc         = [datetime]::UtcNow.ToString('o')
        baseline              = $b
        applied               = $a
        recovered             = $r
        tweak_verification    = [ordered]@{
            total_checked               = $exactRestoreTotal
            exact_restore_matches       = $exactRestoreMatches
            changed_count               = @($tweakDiff | Where-Object { $_.changed }).Count
            mutated_and_restored_count  = $mutatedAndRestoredCount
            intentionally_unchanged_count = $unchangedCount
            rollback_mismatch_count     = $mismatchCount
            items                       = $tweakDiff
        }
    }

    if ($OutJsonPath) {
        $parent = Split-Path -Parent $OutJsonPath
        if ($parent -and -not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
        [IO.File]::WriteAllText($OutJsonPath, ($report | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
    }

    if ($OutMarkdownPath) {
        $sb = New-Object Text.StringBuilder
        [void]$sb.AppendLine('# PC Detective X V7 — Real Optimizer Before / After / Restored Comparison Report')
        [void]$sb.AppendLine('')
        [void]$sb.AppendLine("| Metric | Baseline Median | Applied Median | Delta (Applied - Baseline) | Recovered Median |")
        [void]$sb.AppendLine("|---|---:|---:|---:|---:|")
        foreach ($m in $b.metrics.Keys) {
            $bv = $b.metrics[$m].median
            $av = $a.metrics[$m].median
            $rv = $r.metrics[$m].median
            $delta = if ($null -ne $bv -and $null -ne $av) { [math]::Round($av - $bv, 3) } else { 'N/A' }
            [void]$sb.AppendLine("| $m | $bv | $av | $delta | $rv |")
        }
        if ($exactRestoreTotal -gt 0) {
            [void]$sb.AppendLine('')
            [void]$sb.AppendLine("## Real Windows Setting Verification ($mutatedAndRestoredCount Mutated & Restored, $unchangedCount Unchanged, $mismatchCount Mismatches; $exactRestoreMatches / $exactRestoreTotal Exact Match)")
            [void]$sb.AppendLine('')
            [void]$sb.AppendLine('| Tweak ID | Status | Changed On Apply | Exact Rollback Match |')
            [void]$sb.AppendLine('|---|---|---|---|')
            foreach ($item in $tweakDiff) {
                [void]$sb.AppendLine("| ``$($item.id)`` | $($item.classification) | $($item.changed) | $($item.restored_exact) |")
            }
        }
        $parent = Split-Path -Parent $OutMarkdownPath
        if ($parent -and -not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
        [IO.File]::WriteAllText($OutMarkdownPath, $sb.ToString(), [Text.UTF8Encoding]::new($false))
    }

    Write-Output ($report | ConvertTo-Json -Depth 6)
}

if ($Mode -eq 'SnapshotTweaks') {
    Invoke-SnapshotTweaks -OutPath $OutJsonPath
} else {
    Invoke-CompareReport
}
