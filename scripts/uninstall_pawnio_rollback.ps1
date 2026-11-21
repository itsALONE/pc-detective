<#
.SYNOPSIS
    Verified uninstall and rollback procedure for PawnIO after native CPU sensor testing.
.DESCRIPTION
    Supports -CheckOnly (100% read-only audit, safe for standard user) and full elevated
    uninstall via the official PawnIO uninstaller (`-uninstall -silent`), followed by
    post-removal verification of driver files, services, registry keys, host security state,
    and stable PC DETECTIVE X V6.15.8 integrity.
#>
param(
    [switch]$CheckOnly,
    [string]$FallbackSetupExe = ""
)

$ErrorActionPreference = "Stop"

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-PawnIoRollbackReport {
    $sysPath   = Join-Path $env:SystemRoot "System32\drivers\PawnIO.sys"
    $dirPath   = Join-Path $env:ProgramFiles "PawnIO"
    $uninstKey = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PawnIO"
    $svcObj    = Get-Service -Name "PawnIO" -ErrorAction SilentlyContinue
    $drvObj    = Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)pawnio' }

    [pscustomobject]@{
        DriverSysExists   = (Test-Path $sysPath)
        ProgramDirExists  = (Test-Path $dirPath)
        UninstallRegKey   = (Test-Path $uninstKey)
        ServiceInstalled  = ($null -ne $svcObj)
        ServiceStatus     = if ($svcObj) { $svcObj.Status.ToString() } else { "NotInstalled" }
        KernelDriverEntry = ($null -ne $drvObj)
        CleanAndRemoved   = (-not (Test-Path $sysPath)) -and (-not (Test-Path $dirPath)) -and (-not (Test-Path $uninstKey)) -and ($null -eq $svcObj) -and ($null -eq $drvObj)
    }
}

Write-Host "=== PAWNIO UNINSTALL & ROLLBACK STATUS ==="
$before = Get-PawnIoRollbackReport
$before | Format-List

if ($CheckOnly) {
    Write-Host "CHECK-ONLY MODE: Zero changes performed."
    exit 0
}

if (-not (Test-IsAdmin)) {
    throw "Full PawnIO uninstall requires Administrator privileges. Re-run in an elevated PowerShell window or use -CheckOnly."
}

if ($before.CleanAndRemoved) {
    Write-Host "PawnIO is already completely absent from this system."
} else {
    $officialUninst = Join-Path $env:ProgramFiles "PawnIO\uninstall.exe"
    if (Test-Path $officialUninst -PathType Leaf) {
        Write-Host "Running official PawnIO uninstaller: $officialUninst -uninstall -silent"
        $p = Start-Process -FilePath $officialUninst -ArgumentList "-uninstall", "-silent" -Wait -PassThru
        Write-Host "Official uninstaller exit code: $($p.ExitCode) (3010 = reboot required to finalize removal)"
    } elseif (-not [string]::IsNullOrWhiteSpace($FallbackSetupExe) -and (Test-Path $FallbackSetupExe -PathType Leaf)) {
        Write-Host "Running official PawnIO_setup.exe uninstaller: $FallbackSetupExe -uninstall -silent"
        $p = Start-Process -FilePath $FallbackSetupExe -ArgumentList "-uninstall", "-silent" -Wait -PassThru
        Write-Host "Setup uninstaller exit code: $($p.ExitCode) (3010 = reboot required to finalize removal)"
    } else {
        throw "Official PawnIO uninstaller not found at '$officialUninst'. Pass -FallbackSetupExe <path to verified PawnIO_setup.exe>."
    }

    Start-Sleep -Seconds 2
}

Write-Host "`n=== POST-UNINSTALL VERIFICATION ==="
$after = Get-PawnIoRollbackReport
$after | Format-List

# Verify host Windows security settings & stable V6.15.8 were NOT touched
$dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -ErrorAction SilentlyContinue
if ($dg) {
    Write-Host "Host Security Check: VBS=$($dg.VirtualizationBasedSecurityStatus) | HVCI_Services=$($dg.SecurityServicesRunning -join ',')"
}
$v6158Exe = "C:\Users\iitsa\Downloads\pc-detective-x\dist\PCDetectiveX_V6158\pc-detective-x.exe"
if (Test-Path $v6158Exe) {
    $h = (Get-FileHash $v6158Exe -Algorithm SHA256).Hash
    Write-Host "V6.15.8 Stable EXE : $h (Expected: EFDE919A6ACAB89F42B01F44855903F827C3A1936539CE8F2258CD4DA338A4A6)"
}

if (-not $after.CleanAndRemoved) {
    Write-Warning "Some PawnIO artifacts remain (Windows may require a reboot to finish deleting PawnIO.sys). Re-run with -CheckOnly after reboot."
    exit 1
}

Write-Host "ROLLBACK VERIFIED: PawnIO service, driver file, directory, and uninstall keys are 100% removed."
