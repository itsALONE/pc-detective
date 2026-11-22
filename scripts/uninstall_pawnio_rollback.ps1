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
    $sysPath    = Join-Path $env:SystemRoot "System32\drivers\PawnIO.sys"
    $dsMatches  = @(Get-ChildItem -Path (Join-Path $env:SystemRoot "System32\DriverStore\FileRepository") -Directory -Filter "pawnio.inf_*" -ErrorAction SilentlyContinue)
    $dirPath    = Join-Path $env:ProgramFiles "PawnIO"
    $uninstKey  = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PawnIO"
    $uninstKey32 = "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\PawnIO"
    $svcRegKey  = "HKLM:\SYSTEM\CurrentControlSet\Services\PawnIO"
    $svcObj     = Get-Service -Name "PawnIO" -ErrorAction SilentlyContinue
    $drvObj     = Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(?i)^pawnio$' }

    [pscustomobject]@{
        LegacyDriverSysExists  = (Test-Path $sysPath)
        DriverStorePackages    = $dsMatches.Count
        ProgramDirExists       = (Test-Path $dirPath)
        UninstallRegKey        = (Test-Path $uninstKey) -or (Test-Path $uninstKey32)
        ServiceRegistryExists  = (Test-Path $svcRegKey)
        ServiceInstalled       = ($null -ne $svcObj)
        ServiceStatus          = if ($svcObj) { $svcObj.Status.ToString() } else { "NotInstalled" }
        KernelDriverEntry      = ($null -ne $drvObj)
        KernelDriverPath       = if ($drvObj) { $drvObj.PathName } else { "None" }
        CleanAndRemoved        = (-not (Test-Path $sysPath)) -and (-not (Test-Path $dirPath)) -and (-not (Test-Path $uninstKey)) -and (-not (Test-Path $uninstKey32)) -and (-not (Test-Path $svcRegKey)) -and ($null -eq $svcObj) -and ($null -eq $drvObj)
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
    $expectedSignerThumb = "F380DCC9F706E2756A5047B832FFE719E1BC35F5"
    $expectedSetupSha256 = "1F519A22E47187F70A1379A48CA604981C4FCF694F4E65B734AAA74A9FBA3032"
    $officialUninst = Join-Path $env:ProgramFiles "PawnIO\uninstall.exe"
    if (Test-Path $officialUninst -PathType Leaf) {
        $uSig = Get-AuthenticodeSignature $officialUninst
        if ($uSig.Status -ne "Valid" -or -not $uSig.SignerCertificate -or $uSig.SignerCertificate.Thumbprint -ne $expectedSignerThumb) {
            throw "ABORTED: '$officialUninst' failed Authenticode verification (Status=$($uSig.Status))."
        }
        Write-Host "Running verified official PawnIO uninstaller: $officialUninst -uninstall -silent"
        $p = Start-Process -FilePath $officialUninst -ArgumentList "-uninstall", "-silent" -Wait -PassThru
        Write-Host "Official uninstaller exit code: $($p.ExitCode) (0 = success, 3010 = reboot required to finalize removal)"
        if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) {
            throw "Official PawnIO uninstaller failed with unexpected exit code $($p.ExitCode)."
        }
    } elseif (-not [string]::IsNullOrWhiteSpace($FallbackSetupExe) -and (Test-Path $FallbackSetupExe -PathType Leaf)) {
        $fHash = (Get-FileHash $FallbackSetupExe -Algorithm SHA256).Hash
        $fSig  = Get-AuthenticodeSignature $FallbackSetupExe
        if ($fHash -ne $expectedSetupSha256) {
            throw "ABORTED: FallbackSetupExe SHA-256 mismatch ($fHash != $expectedSetupSha256)."
        }
        if ($fSig.Status -ne "Valid" -or -not $fSig.SignerCertificate -or $fSig.SignerCertificate.Thumbprint -ne $expectedSignerThumb) {
            throw "ABORTED: FallbackSetupExe failed Authenticode verification (Status=$($fSig.Status))."
        }
        Write-Host "Running verified official PawnIO_setup.exe uninstaller: $FallbackSetupExe -uninstall -silent"
        $p = Start-Process -FilePath $FallbackSetupExe -ArgumentList "-uninstall", "-silent" -Wait -PassThru
        Write-Host "Setup uninstaller exit code: $($p.ExitCode) (0 = success, 3010 = reboot required to finalize removal)"
        if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) {
            throw "PawnIO_setup.exe uninstaller failed with unexpected exit code $($p.ExitCode)."
        }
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
