# Read-only guest workload. Each invocation samples three independent five-minute windows.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Baseline','Applied','Recovered')][string]$Phase,
    [Parameter(Mandatory)][guid]$BenchmarkCheckpointId,
    [Parameter(Mandatory)][string]$Workload,
    [switch]$ConfirmDisposableGuest
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if (!$ConfirmDisposableGuest -or $BenchmarkCheckpointId -eq [guid]::Empty -or !$Workload.Trim()) {
    throw 'Identify the verified disposable checkpoint and workload before measuring.'
}
$medium=Split-Path -Parent $PSScriptRoot
$disc=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($medium))
if ($disc.DriveType -ne 'CDRom' -or $disc.VolumeLabel -cne 'PCDX_GUEST_QA') {throw 'Verified guest DVD required'}
. "$PSScriptRoot\v7_guest_identity.ps1"
. "$PSScriptRoot\game_safety.ps1"
$guest=Get-VerifiedAcceptanceGuest
if ($guest.elevated -or (Get-Process -Id $PID).SessionId -eq 0) {throw 'Use a normal interactive guest desktop'}
$manifest=Get-Content "$medium\media.json" -Raw|ConvertFrom-Json
$exe=Join-Path $env:ProgramFiles 'PC Detective X\pc-detective-x.exe'
$pin=(Get-FileHash -LiteralPath $exe).Hash
if ($pin -cne $manifest.installed.'pc-detective-x.exe') {throw 'Installed GUI differs from acceptance medium'}
if (@(Find-ActiveGamesOrAntiCheat).Count) {throw 'Gaming safety gate active'}
$apps=@(Get-Process -Name pc-detective-x | Where-Object { $_.Path -ieq $exe -and $_.SessionId -eq (Get-Process -Id $PID).SessionId })
if ($apps.Count -ne 1 -or !$apps[0].MainWindowHandle) {throw 'Open exactly one installed GUI in this session'}
# WM_NULL measures the installed GUI message loop round trip on this desktop.
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class PcdxGuestMessageProbe {
    [DllImport("user32.dll", SetLastError=true)]
    public static extern IntPtr SendMessageTimeout(IntPtr hwnd, uint msg, UIntPtr wparam,
        IntPtr lparam, uint flags, uint timeout, out UIntPtr result);
}
"@
$app=$apps[0]
$os=Get-CimInstance Win32_OperatingSystem
if (((Get-Date) - $os.LastBootUpTime).TotalMinutes -lt 5) {throw 'Allow five minutes after boot before sampling'}
$cores=[Environment]::ProcessorCount
$root=Join-Path $env:LOCALAPPDATA ('PCDXGuestBench\'+$guest.run)
$null=[IO.Directory]::CreateDirectory($root)
$out=Join-Path $root ($Phase+'-'+[guid]::NewGuid().ToString('N')+'.jsonl')
$fs=[IO.File]::Open($out,'CreateNew','Write','Read')
$writer=[IO.StreamWriter]::new($fs)
function Record($row) { $writer.WriteLine((ConvertTo-Json -InputObject $row -Depth 6 -Compress)); $writer.Flush() }
try {
    $bootMs=$null
    $bootStatus='Unavailable'
    try {
        $ev=Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Diagnostics-Performance/Operational';Id=100;StartTime=$os.LastBootUpTime.AddSeconds(-2)} -MaxEvents 1
        $fields=([xml]$ev.ToXml()).Event.EventData.Data
        $bootField=@($fields|Where-Object Name -eq 'BootTime')
        if ($bootField.Count -eq 1) { $bootMs=[long]$bootField[0].'#text';$bootStatus='Measured' }
    } catch { $bootStatus=$_.Exception.Message }
    Record @{type='begin';utc=[datetime]::UtcNow.ToString('o');phase=$Phase;guest=$guest;checkpoint=$BenchmarkCheckpointId;workload=$Workload;exe_sha256=$pin;cores=$cores;gui_pid=$app.Id;boot_ms=$bootMs;boot_status=$bootStatus;last_boot=$os.LastBootUpTime.ToUniversalTime().ToString('o')}
    for ($window=1;$window -le 3;$window++) {
        if (@(Find-ActiveGamesOrAntiCheat).Count) { throw 'Gaming safety gate active' }
        $clock=[Diagnostics.Stopwatch]::StartNew()
        $app.Refresh()
        $prevCpu=$app.TotalProcessorTime.TotalSeconds
        $prevSeconds=$clock.Elapsed.TotalSeconds
        for ($i=1;$i -le 60;$i++) {
            $delay=($i*5000)-$clock.ElapsedMilliseconds
            if ($delay -lt 0) { throw 'Sampling workload exceeded the five-second cadence' }
            Start-Sleep -Milliseconds ([int]$delay)
            $app.Refresh()
            if ($app.HasExited -or !$app.MainWindowHandle) {throw 'GUI exited or window unavailable'}
            $seconds=$clock.Elapsed.TotalSeconds
            $cpu=$app.TotalProcessorTime.TotalSeconds
            $guiCpu=100*($cpu-$prevCpu)/(($seconds-$prevSeconds)*$cores)
            $prevSeconds=$seconds;$prevCpu=$cpu
            $sys=Get-CimInstance Win32_PerfFormattedData_PerfOS_System
            $proc=Get-CimInstance Win32_PerfFormattedData_PerfProc_Process -Filter "Name='_Total'"
            $processor=Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'"
            $disk=Get-CimInstance Win32_PerfFormattedData_PerfDisk_PhysicalDisk -Filter "Name='_Total'"
            $memory=Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory
            $visible=([long](Get-CimInstance Win32_OperatingSystem).TotalVisibleMemorySize)*1024
            foreach ($value in @($sys.Processes,$sys.Threads,$proc.HandleCount,$processor.PercentProcessorTime,$disk.DiskBytesPersec,$memory.AvailableBytes)) {
                if ($null -eq $value) {throw 'A required performance counter was unavailable'}
            }
            $reply=[UIntPtr]::Zero
            $probe=[Diagnostics.Stopwatch]::StartNew()
            $sent=[PcdxGuestMessageProbe]::SendMessageTimeout($app.MainWindowHandle,0,[UIntPtr]::Zero,[IntPtr]::Zero,2,1000,[ref]$reply)
            $probe.Stop()
            $rtt=if($sent -ne [IntPtr]::Zero){$probe.Elapsed.TotalMilliseconds}else{$null}
            Record @{type='sample';gui_message_rtt_ms=$rtt;gui_message_delivered=($sent -ne [IntPtr]::Zero);utc=[datetime]::UtcNow.ToString('o');window=$window;index=$i;elapsed_s=$seconds;processes=$sys.Processes;threads=$sys.Threads;handles=$proc.HandleCount;available_bytes=$memory.AvailableBytes;visible_bytes=$visible;used_bytes=$visible-[long]$memory.AvailableBytes;cpu_pct=$processor.PercentProcessorTime;disk_bytes_per_s=$disk.DiskBytesPersec;running_services=@(Get-Service | Where-Object Status -eq Running).Count;gui_cpu_pct=$guiCpu;gui_working_bytes=$app.WorkingSet64;gui_handles=$app.HandleCount;gui_threads=$app.Threads.Count;gui_responding=$app.Responding}
        }
    }
    if (@(Find-ActiveGamesOrAntiCheat).Count) {throw 'Gaming safety gate active'}
    Record @{type='complete';windows=3;samples=180;utc=[datetime]::UtcNow.ToString('o')}
} finally { $writer.Dispose() }
Write-Output $out
