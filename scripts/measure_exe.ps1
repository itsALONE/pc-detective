# External process measurement for PC DETECTIVE X.
# Samples Windows process counters (Get-Process) independent of the app's own telemetry.
# CPU % is normalised to total logical-processor capacity (same convention as Task Manager).
param(
    [ValidateSet('Eco','Balanced','DeepDiagnostic')][string]$Mode = 'Balanced',
    [int]$WarmupSec = 30,
    [int]$DurationSec = 300,
    [int]$IntervalSec = 5,
    [string]$Exe = "$PSScriptRoot\..\target\x86_64-pc-windows-msvc\release\pc-detective-x.exe",
    [ValidatePattern('^[a-zA-Z0-9_-]+$')][string]$Label = 'run',
    [string]$EnvName = '',
    [string]$EnvValue = '',
    [string]$EvidenceDir,
    [switch]$RecoveryQa,
    [switch]$Minimize
)
$ErrorActionPreference = 'Stop'
$exe = (Resolve-Path $Exe).Path
if (!$EvidenceDir) { $EvidenceDir = Join-Path $PSScriptRoot '../bench' }
$dataDir = Join-Path $EvidenceDir "data\$Label"; if (Test-Path $dataDir) { throw "Measurement label already exists: $Label" }
New-Item -ItemType Directory -Force $dataDir | Out-Null
$settings = [ordered]@{
    mode = $Mode; language = 'English'; custom_intervals = $null; retention_hours = 48
    redact_pii_on_export = $true; ai_assistant_enabled = $false
    ai_endpoint_url = 'http://127.0.0.1:11434/api/generate'; allow_remote_ai = $false
    ai_model = 'llama3.2'; suspend_ui_when_minimized = $true
    minimize_to_tray_on_close = $false; start_with_windows = $false
}
($settings | ConvertTo-Json) | Set-Content (Join-Path $dataDir 'settings.json') -Encoding UTF8
[Environment]::SetEnvironmentVariable('PCDX_DATA_DIR', $dataDir, 'Process')
if ($EnvName) { [Environment]::SetEnvironmentVariable($EnvName, $EnvValue, 'Process') }
$ncpu = [Environment]::ProcessorCount
$launch = @{FilePath=$exe; PassThru=$true}
if ($RecoveryQa) { $launch.ArgumentList=@('--area','recovery'); $env:WGPU_BACKEND='dx12' }
$p = Start-Process @launch
try {
    $t0 = Get-Date
    Start-Sleep -Seconds 3
    if ($Minimize) {
        Add-Type -Name W -Namespace N -MemberDefinition '[DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h,int c);'
        $p.Refresh(); [void][N.W]::ShowWindow($p.MainWindowHandle, 6)
    }
    Start-Sleep -Seconds ($WarmupSec - 3)
    $rows = @()
    $p.Refresh(); $prevCpu = $p.TotalProcessorTime.TotalSeconds; $prevT = Get-Date
    $end = (Get-Date).AddSeconds($DurationSec)
    while ((Get-Date) -lt $end) {
        Start-Sleep -Seconds $IntervalSec
        $p.Refresh()
        if ($p.HasExited) { throw 'process exited during measurement' }
        $now = Get-Date; $cpu = $p.TotalProcessorTime.TotalSeconds
        $pct = ($cpu - $prevCpu) / (($now - $prevT).TotalSeconds * $ncpu) * 100
        $prevCpu = $cpu; $prevT = $now
        $rows += [pscustomobject]@{
            T = [int]($now - $t0).TotalSeconds; CpuPct = [math]::Round($pct, 3)
            WorkingSetMB = [math]::Round($p.WorkingSet64 / 1MB, 1)
            PrivateMB = [math]::Round($p.PrivateMemorySize64 / 1MB, 1)
            Threads = $p.Threads.Count; Handles = $p.HandleCount
        }
    }
    $cpus = $rows.CpuPct | Sort-Object
    $p95 = $cpus[[math]::Min($cpus.Count - 1, [int][math]::Ceiling($cpus.Count * 0.95) - 1)]
    $half = [int]($rows.Count / 2)
    $summary = [pscustomobject]@{
        Label = $Label; Mode = $Mode; Minimized = [bool]$Minimize; Env = "$EnvName=$EnvValue"
        Samples = $rows.Count; LogicalCpus = $ncpu
        CpuAvg = [math]::Round(($rows.CpuPct | Measure-Object -Average).Average, 3)
        CpuP95 = $p95; CpuMax = ($rows.CpuPct | Measure-Object -Maximum).Maximum
        WS_First = $rows[0].WorkingSetMB; WS_Last = $rows[-1].WorkingSetMB
        WS_Max = ($rows.WorkingSetMB | Measure-Object -Maximum).Maximum
        Priv_First = $rows[0].PrivateMB; Priv_Last = $rows[-1].PrivateMB
        Priv_Max = ($rows.PrivateMB | Measure-Object -Maximum).Maximum
        Handles_First = $rows[0].Handles; Handles_Last = $rows[-1].Handles
    }
    if ($RecoveryQa) {
        if (!$p.CloseMainWindow() -or !$p.WaitForExit(5000) -or $p.ExitCode -ne 0) { throw 'GUI failed clean shutdown' }
    }
    $outDir = $EvidenceDir; New-Item -ItemType Directory -Force $outDir | Out-Null
    $rows | Export-Csv (Join-Path $outDir "$Label.csv") -NoTypeInformation
    $summary | ConvertTo-Json | Set-Content (Join-Path $outDir "$Label.summary.json")
    $summary | Format-List | Out-String
}
finally {
    if (-not $p.HasExited) { [void]$p.CloseMainWindow(); Start-Sleep 2; if (-not $p.HasExited) { $p.Kill() } }
}
