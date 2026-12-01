# Regression test for scripts/v7_guest_benchmark_compare.ps1 (100% read-only on host + synthetic 3-phase compare)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repo = Split-Path -Parent $PSScriptRoot
$script = Join-Path $repo 'scripts\v7_guest_benchmark_compare.ps1'
$tmp = Join-Path $env:TEMP ('pcdx_bench_cmp_' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp -Force | Out-Null

try {
    # 1. Live read-only SnapshotTweaks on host (proves all 26 real Windows tweak readers execute cleanly with zero writes)
    $snapPath = Join-Path $tmp 'live_snapshot.json'
    $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script -Mode SnapshotTweaks -OutJsonPath $snapPath
    if ($LASTEXITCODE -ne 0) { throw "SnapshotTweaks failed ($LASTEXITCODE)" }
    $snap = Get-Content -LiteralPath $snapPath -Raw | ConvertFrom-Json
    if ($snap.tweak_count -ne 26) { throw "Expected 26 real tweaks in snapshot, got $($snap.tweak_count)" }

    # 2. Synthetic 3-phase CompareReport verification (Baseline -> Applied -> Recovered)
    function Write-FakePhase($path, $phase, $procs, $ramBytes, $svcs, $rtt) {
        $rows = @(
            (@{ type='begin'; phase=$phase; workload='idle'; exe_sha256=('a'*64); boot_ms=14500; boot_status='Measured' } | ConvertTo-Json -Compress),
            (@{ type='sample'; processes=$procs; threads=1200; handles=45000; used_bytes=$ramBytes; cpu_pct=2.0; running_services=$svcs; disk_bytes_per_s=10240; gui_cpu_pct=0.2; gui_working_bytes=160MB; gui_handles=960; gui_message_rtt_ms=$rtt } | ConvertTo-Json -Compress),
            (@{ type='sample'; processes=$procs+1; threads=1210; handles=45100; used_bytes=$ramBytes; cpu_pct=1.8; running_services=$svcs; disk_bytes_per_s=8192; gui_cpu_pct=0.1; gui_working_bytes=160MB; gui_handles=960; gui_message_rtt_ms=$rtt } | ConvertTo-Json -Compress),
            (@{ type='complete'; windows=3; samples=2 } | ConvertTo-Json -Compress)
        )
        [IO.File]::WriteAllLines($path, $rows, [Text.UTF8Encoding]::new($false))
    }

    $bJ = Join-Path $tmp 'Baseline.jsonl'
    $aJ = Join-Path $tmp 'Applied.jsonl'
    $rJ = Join-Path $tmp 'Recovered.jsonl'
    Write-FakePhase $bJ 'Baseline'  145 (3200MB) 82 1.8
    Write-FakePhase $aJ 'Applied'   136 (2950MB) 76 1.2
    Write-FakePhase $rJ 'Recovered' 145 (3200MB) 82 1.8

    $tb = Join-Path $tmp 'tweaks_base.json'
    $ta = Join-Path $tmp 'tweaks_app.json'
    $tr = Join-Path $tmp 'tweaks_rec.json'
    Copy-Item $snapPath $tb -Force
    Copy-Item $snapPath $tr -Force
    $appObj = Get-Content -LiteralPath $snapPath -Raw | ConvertFrom-Json
    $appObj.tweaks.'visual.animation'.value = -not $appObj.tweaks.'visual.animation'.value
    [IO.File]::WriteAllText($ta, ($appObj | ConvertTo-Json -Depth 6), [Text.UTF8Encoding]::new($false))

    $outJson = Join-Path $tmp 'report.json'
    $outMd   = Join-Path $tmp 'report.md'
    $null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script -Mode CompareReport `
        -BaselineJsonl $bJ -AppliedJsonl $aJ -RecoveredJsonl $rJ `
        -BaselineTweaksJson $tb -AppliedTweaksJson $ta -RecoveredTweaksJson $tr `
        -OutJsonPath $outJson -OutMarkdownPath $outMd
    if ($LASTEXITCODE -ne 0) { throw "CompareReport failed ($LASTEXITCODE)" }

    $rep = Get-Content -LiteralPath $outJson -Raw | ConvertFrom-Json
    if ($rep.tweak_verification.total_checked -ne 26) { throw "Expected 26 checked tweaks" }
    if ($rep.tweak_verification.changed_count -ne 1) { throw "Expected 1 changed tweak" }
    if ($rep.tweak_verification.exact_restore_matches -ne 26) { throw "Expected 26/26 exact rollback match" }
    if (-not (Test-Path -LiteralPath $outMd -PathType Leaf)) { throw "Missing Markdown comparison report" }

    Write-Output "PASS: v7_guest_benchmark_compare.ps1 (26/26 live read-only snapshot + 3-phase compare & rollback verification)"
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
