<#
.SYNOPSIS
    PC DETECTIVE X V7.0 — Gaming-Safe Real DX12 Visual Evidence Capture Suite.

.DESCRIPTION
    Captures actual live DX12 application screenshots of PC DETECTIVE X V7 across
    2560x1440, 1920x1080, and 1366x768 in both Arabic (RTL) and English (LTR) into an
    external local folder outside the Git repository (`C:\PCDX\visual_evidence\v7_phase5b_ui`).

    Safety invariants:
    - ALWAYS checks `scripts/game_safety.ps1::Find-ActiveGamesOrAntiCheat` FIRST.
      Refuses to launch the GUI while any game or anti-cheat is active!
    - `-PlanOnly` prints the complete capture matrix and exits with ZERO GUI launches.
    - Uses an isolated temporary `PCDX_DATA_DIR` (never modifies `%LOCALAPPDATA%\PCDetectiveX`).
    - Never changes Windows display resolution, never touches Windows settings or security.
#>
[CmdletBinding()]
param(
    [switch]$PlanOnly,

    [string]$OutputDir = 'C:\PCDX\visual_evidence\v7_phase5b_ui',

    [string]$ExePath = 'C:\PCDX\pc-detective-x\target\release\pc-detective-x.exe'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$GameSafety = Join-Path $ScriptDir 'game_safety.ps1'
$CaptureWin = Join-Path $ScriptDir 'capture_window.ps1'
if (-not (Test-Path -LiteralPath $GameSafety)) { throw "Missing $GameSafety" }
if (-not (Test-Path -LiteralPath $CaptureWin)) { throw "Missing $CaptureWin" }
. $GameSafety

$matrix = @(
    @{ name = '01_detective_dashboard_en_2560x1440.png';       args = '--lang en --area detective --tab 1'; w = 2560; h = 1440; desc = 'Detective main dashboard (EN, 2560x1440)' },
    @{ name = '02_detective_dashboard_ar_1920x1080.png';       args = '--lang ar --area detective --tab 1'; w = 1920; h = 1080; desc = 'Detective main dashboard (AR RTL, 1920x1080)' },
    @{ name = '03_optimizer_tweaks_en_1024x768.png';           args = '--lang en --area optimizer --optimizer-view tweaks'; w = 1024; h = 768;  wait_secs = 8; desc = 'Optimizer Simple View 1-col narrow (EN, 1024x768)' },
    @{ name = '04_optimizer_tweaks_ar_1366x768.png';           args = '--lang ar --area optimizer --optimizer-view tweaks'; w = 1366; h = 768;  wait_secs = 8; desc = 'Optimizer Simple View 2-col RTL (AR RTL, 1366x768)' },
    @{ name = '05_optimizer_tweaks_en_1920x1080.png';          args = '--lang en --area optimizer --optimizer-view tweaks'; w = 1920; h = 1080; wait_secs = 8; desc = 'Optimizer Simple View 2-col desktop (EN, 1920x1080)' },
    @{ name = '06_optimizer_tweaks_en_2560x1440.png';          args = '--lang en --area optimizer --optimizer-view tweaks'; w = 2560; h = 1440; wait_secs = 8; desc = 'Optimizer Simple View 3-col wide (EN, 2560x1440)' },
    @{ name = '07_optimizer_tweaks_ar_2560x1440.png';          args = '--lang ar --area optimizer --optimizer-view tweaks'; w = 2560; h = 1440; wait_secs = 8; desc = 'Optimizer Simple View 3-col wide RTL (AR RTL, 2560x1440)' },
    @{ name = '08_optimizer_tweaks_en_3840x2160.png';          args = '--lang en --area optimizer --optimizer-view tweaks'; w = 3840; h = 2160; wait_secs = 8; desc = 'Optimizer Simple View 3-col 4K (EN, 3840x2160)' },
    @{ name = '09_optimizer_pending_details_en_1920x1080.png'; args = '--lang en --area optimizer --optimizer-view tweaks'; w = 1920; h = 1080; wait_secs = 8; desc = 'Optimizer pending warning, expanded Details & GameDVR confirmation (EN, 1920x1080)'; env = @{ PCDX_OPTIMIZER_PREVIEW_SELECT = 'visual.animation=off,reg.appcaptureenabled=off'; PCDX_OPTIMIZER_EXPAND_TWEAK = 'power.plan,reg.appcaptureenabled'; PCDX_OPTIMIZER_CONFIRM_APPLY = '1' } },
    @{ name = '10_optimizer_pending_details_ar_1920x1080.png'; args = '--lang ar --area optimizer --optimizer-view tweaks'; w = 1920; h = 1080; wait_secs = 8; desc = 'Optimizer pending warning, expanded Details & GameDVR confirmation (AR RTL, 1920x1080)'; env = @{ PCDX_OPTIMIZER_PREVIEW_SELECT = 'visual.animation=off,reg.appcaptureenabled=off'; PCDX_OPTIMIZER_EXPAND_TWEAK = 'power.plan,reg.appcaptureenabled'; PCDX_OPTIMIZER_CONFIRM_APPLY = '1' } },
    @{ name = '11_optimizer_recovery_open_en_2560x1440.png';   args = '--lang en --area recovery'; w = 2560; h = 1440; wait_secs = 8; desc = 'Merged Optimizer with Advanced Recovery expanded (EN, 2560x1440)' },
    @{ name = '12_optimizer_recovery_open_ar_1366x768.png';    args = '--lang ar --area recovery'; w = 1366; h = 768;  wait_secs = 8; desc = 'Merged Optimizer with Advanced Recovery expanded RTL (AR RTL, 1366x768)' },
    @{ name = '13_optimizer_benchmark_en_1920x1080.png';       args = '--lang en --area optimizer --optimizer-view benchmark'; w = 1920; h = 1080; wait_secs = 5; desc = 'Before & After Benchmark view (EN, 1920x1080)' },
    @{ name = '14_optimizer_review_en_1920x1080.png';          args = '--lang en --area optimizer --optimizer-view review'; w = 1920; h = 1080; wait_secs = 8; desc = 'Optimizer Dry Run & simulation review (EN, 1920x1080)'; env = @{ PCDX_OPTIMIZER_PREVIEW_SELECT = 'visual.animation=on' } },
    @{ name = '15_optimizer_network_selector_en_1920x1080.png'; args = '--lang en --area optimizer --optimizer-view tweaks'; w = 1920; h = 1080; wait_secs = 8; desc = 'Optimizer Network Adapter Selector & multi-state Network tweaks (EN, 1920x1080)'; env = @{ PCDX_OPTIMIZER_GROUP = 'network' } },
    @{ name = '16_optimizer_network_selector_ar_1920x1080.png'; args = '--lang ar --area optimizer --optimizer-view tweaks'; w = 1920; h = 1080; wait_secs = 8; desc = 'Optimizer Network Adapter Selector & multi-state Network tweaks (AR RTL, 1920x1080)'; env = @{ PCDX_OPTIMIZER_GROUP = 'network' } },
    @{ name = '17_optimizer_services_4mode_en_1920x1080.png';   args = '--lang en --area optimizer --optimizer-view tweaks'; w = 1920; h = 1080; wait_secs = 8; desc = 'Optimizer Services 4-mode startup & Startup-Only controls (EN, 1920x1080)'; env = @{ PCDX_OPTIMIZER_GROUP = 'services'; PCDX_OPTIMIZER_EXPAND_TWEAK = 'svc.wsearch,svc.bthserv' } },
    @{ name = '18_optimizer_cpupower_multistate_ar_1920x1080.png'; args = '--lang ar --area optimizer --optimizer-view tweaks'; w = 1920; h = 1080; wait_secs = 8; desc = 'Optimizer CPU & Power multi-state selectors (AR RTL, 1920x1080)'; env = @{ PCDX_OPTIMIZER_GROUP = 'cpu-power' } },
    @{ name = '19_optimizer_security_protected_en_1920x1080.png'; args = '--lang en --area optimizer --optimizer-view tweaks'; w = 1920; h = 1080; wait_secs = 8; desc = 'Optimizer Security & Protection 44 read-only locked entries (EN, 1920x1080)'; env = @{ PCDX_OPTIMIZER_GROUP = 'security' } },
    @{ name = '20_optimizer_security_protected_ar_1920x1080.png'; args = '--lang ar --area optimizer --optimizer-view tweaks'; w = 1920; h = 1080; wait_secs = 8; desc = 'Optimizer Security & Protection 44 read-only locked entries (AR RTL, 1920x1080)'; env = @{ PCDX_OPTIMIZER_GROUP = 'security' } }
)

$activeGames = @(Find-ActiveGamesOrAntiCheat)

if ($PlanOnly) {
    $plan = [ordered]@{
        mode = 'PlanOnly'
        zero_gui_launched = $true
        gaming_gate_clear = ($activeGames.Count -eq 0)
        active_games_detected = $activeGames
        output_dir = $OutputDir
        exe_path = $ExePath
        exe_present = (Test-Path -LiteralPath $ExePath -PathType Leaf)
        capture_count = $matrix.Count
        captures = $matrix
    }
    Write-Output ($plan | ConvertTo-Json -Depth 5)
    exit 0
}

if ($activeGames.Count -gt 0) {
    throw "BLOCKED (GAMING SAFETY GATE): Active game/anti-cheat detected ($($activeGames -join ', ')). Refusing to launch GUI."
}
if (-not (Test-Path -LiteralPath $ExePath -PathType Leaf)) {
    throw "Missing freshly built release binary: $ExePath. Run post-gaming build first."
}

New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
$results = @()

foreach ($item in $matrix) {
    if (@(Find-ActiveGamesOrAntiCheat).Count) { throw 'Gaming gate active before capture' }
    $isoDir = Join-Path $env:TEMP ('pcdx_vis_' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $isoDir -Force | Out-Null
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $ExePath
    $psi.Arguments = $item.args
    $psi.WorkingDirectory = Split-Path -Parent $ScriptDir
    $psi.UseShellExecute = $false
    $psi.EnvironmentVariables['WGPU_BACKEND'] = 'dx12'
    $psi.EnvironmentVariables['PCDX_DATA_DIR'] = $isoDir
    if ($item.ContainsKey('env')) {
        foreach ($k in $item.env.Keys) {
            $psi.EnvironmentVariables[$k] = [string]$item.env[$k]
        }
    }
    $proc = [System.Diagnostics.Process]::Start($psi)
    try {
        $waitSecs = if ($item.ContainsKey('wait_secs')) { [int]$item.wait_secs } else { 4 }
        Start-Sleep -Seconds $waitSecs
        if ($proc.HasExited) { throw "App exited prematurely for $($item.name) (Exit=$($proc.ExitCode))" }
        $outPng = Join-Path $OutputDir $item.name
        & powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $CaptureWin `
            -TargetPid $proc.Id -OutputPath $outPng -ResizeWidth $item.w -ResizeHeight $item.h -WaitMs 700
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $outPng -PathType Leaf)) {
            throw "Capture failed for $($item.name)"
        }
        $startup = Join-Path $isoDir 'logs/pcdx_startup.log'
        $backend = Select-String -LiteralPath $startup -Pattern 'Graphics renderer initialized: backend=Dx12' | Select-Object -Last 1
        if (!$backend) { throw "Missing active DX12 renderer evidence: $($item.name)" }
        $sha = (Get-FileHash -Path $outPng -Algorithm SHA256).Hash
        $results += [ordered]@{
            file = $outPng
            width = $item.w
            height = $item.h
            description = $item.desc
            size_bytes = (Get-Item $outPng).Length
            sha256 = $sha
            renderer = $backend.Line.Trim()
            kind = 'REAL_DX12_APP_CAPTURE'
        }
    } finally {
        if (-not $proc.HasExited) {
            [void]$proc.CloseMainWindow()
            if (-not $proc.WaitForExit(3000)) { try { $proc.Kill() } catch {} }
        }
        Remove-Item -Path $isoDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

$manifestPath = Join-Path $OutputDir 'CAPTURE_MANIFEST.json'
([ordered]@{
    timestamp_utc = (Get-Date).ToUniversalTime().ToString('o')
    exe_sha256 = (Get-FileHash -Path $ExePath -Algorithm SHA256).Hash
    capture_count = $results.Count
    captures = $results
} | ConvertTo-Json -Depth 6) | Set-Content -Path $manifestPath -Encoding UTF8
Write-Host "PASS: Captured $($results.Count) real DX12 screenshots into $OutputDir" -ForegroundColor Green
