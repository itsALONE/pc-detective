$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    throw 'Cargo is not installed. Install stable Rust MSVC toolchain via https://rustup.rs and VS C++ Build Tools + Windows SDK.'
}
$target = 'x86_64-pc-windows-msvc'
Write-Host 'Formatting Rust source (changes files in place)...' -ForegroundColor Cyan
& cargo fmt --all
if ($LASTEXITCODE -ne 0) { throw 'cargo fmt failed. Fix formatting setup first.' }
Write-Host 'Rust toolchain:' -ForegroundColor Cyan
& rustc --version
if ($LASTEXITCODE -ne 0) { throw 'rustc failed: check active MSVC toolchain.' }
$commands = @(
    @('fmt','--check'),
    @('check','--target',$target),
    @('test','--release','--target',$target),
    @('clippy','--all-targets','--target',$target,'--','-D','warnings'),
    @('build','--release','--target',$target)
)
foreach ($args in $commands) {
    Write-Host "Running cargo $($args -join ' ')" -ForegroundColor Cyan
    & cargo @args
    if ($LASTEXITCODE -ne 0) { throw "Cargo failed with exit code $LASTEXITCODE. Fix errors before proceeding." }
}
$exe = Join-Path $PSScriptRoot 'target\x86_64-pc-windows-msvc\release\pc-detective-x.exe'
if (!(Test-Path $exe)) { throw 'Build reported success but executable was not found.' }
Write-Host "Build verified locally at $exe" -ForegroundColor Green
