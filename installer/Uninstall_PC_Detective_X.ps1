<#
.SYNOPSIS
    Clean standard-user uninstaller for PC DETECTIVE X with optional explicit PawnIO removal.
.DESCRIPTION
    1. Stops only PC DETECTIVE X / helper processes running from the target InstallDir.
    2. Removes installed application binaries, shortcuts, and per-user HKCU Uninstall registration.
    3. Preserves user telemetry data (%LOCALAPPDATA%\PCDetectiveX\data\) by default unless -RemoveUserData is passed.
    4. Never touches PawnIO unless -RemovePawnIO is explicitly passed (which invokes the verified
       scripts\uninstall_pawnio_rollback.ps1 -PurgeResidualDriverStore via normal Windows UAC).
#>
[CmdletBinding()]
param(
    [string]$InstallDir = "",
    [switch]$Unattended,
    [switch]$RemoveUserData,
    [switch]$RemovePawnIO,
    [switch]$NoRegistry
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    $InstallDir = $PSScriptRoot
    if (-not (Test-Path -LiteralPath (Join-Path $InstallDir "INSTALL_MANIFEST.json") -PathType Leaf)) {
        $InstallDir = Join-Path $env:LOCALAPPDATA "Programs\PC Detective X"
    }
}
$InstallDir = [System.IO.Path]::GetFullPath($InstallDir)
$normTarget = $InstallDir.TrimEnd('\').ToLowerInvariant()
if ($normTarget -like "*pcdetectivex_v6158*" -or $normTarget -like "*full_backup*") {
    throw "SAFETY ABORT: Refusing to uninstall protected V6.15.8 or backup directory '$InstallDir'."
}

Write-Host "=== PC DETECTIVE X UNINSTALLER ==="
Write-Host "Target InstallDir : $InstallDir"

$doRemovePawnIo = $RemovePawnIO.IsPresent
if (-not $Unattended) {
    Add-Type -AssemblyName System.Windows.Forms
    $ans = [System.Windows.Forms.MessageBox]::Show(
        "Uninstall PC DETECTIVE X from:`r`n$InstallDir`r`n`r`nYour telemetry data in %LOCALAPPDATA%\PCDetectiveX will be preserved.`r`nسيتم الحفاظ على بياناتك في %LOCALAPPDATA%\PCDetectiveX بأمان.",
        "Uninstall PC DETECTIVE X / إزالة PC DETECTIVE X",
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Question
    )
    if ($ans -ne [System.Windows.Forms.DialogResult]::Yes) {
        Write-Host "Uninstall cancelled by user."
        exit 0
    }
    $pawnSvc = Get-Service -Name "PawnIO" -ErrorAction SilentlyContinue
    $pawnDll = Join-Path $env:ProgramFiles "PawnIO\PawnIOLib.dll"
    if ((-not $doRemovePawnIo) -and (($null -ne $pawnSvc) -or (Test-Path -LiteralPath $pawnDll -PathType Leaf))) {
        $ansDrv = [System.Windows.Forms.MessageBox]::Show(
            "Optional signed PawnIO driver is installed on this PC.`r`nDo you also want to completely remove PawnIO (service + DriverStore package) via normal UAC?`r`n`r`nهل تريد أيضاً إزالة تعريف PawnIO الاختياري بالكامل؟ (يتطلب موافقة UAC)",
            "Optional PawnIO Removal / إزالة تعريف PawnIO الاختياري",
            [System.Windows.Forms.MessageBoxButtons]::YesNo,
            [System.Windows.Forms.MessageBoxIcon]::Question
        )
        if ($ansDrv -eq [System.Windows.Forms.DialogResult]::Yes) {
            $doRemovePawnIo = $true
        }
    }
}

# 1. Stop any running instances inside InstallDir
$normRoot = $InstallDir.TrimEnd('\').ToLowerInvariant()
foreach ($name in @("pcdx-sensor-helper", "pc-detective-x")) {
    foreach ($p in @(Get-Process -Name $name -ErrorAction SilentlyContinue)) {
        try {
            $exePath = $p.MainModule.FileName
            if ($exePath -and $exePath.ToLowerInvariant().StartsWith($normRoot + "\")) {
                $p.CloseMainWindow() | Out-Null
                if (-not $p.WaitForExit(3000)) {
                    $p.Kill()
                    $p.WaitForExit(2000) | Out-Null
                }
            }
        } catch { }
    }
}

# 2. Optional explicit PawnIO removal (runs BEFORE deleting scripts\uninstall_pawnio_rollback.ps1)
if ($doRemovePawnIo) {
    $rbScript = Join-Path $InstallDir "scripts\uninstall_pawnio_rollback.ps1"
    if (-not (Test-Path -LiteralPath $rbScript -PathType Leaf)) {
        throw "Rollback script missing at '$rbScript'."
    }
    Write-Host "Launching verified PawnIO removal script via normal Windows UAC..."
    $p = Start-Process -FilePath "powershell.exe" -ArgumentList "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$rbScript`"", "-PurgeResidualDriverStore" -Verb RunAs -Wait -PassThru
    Write-Host "PawnIO rollback exit code: $($p.ExitCode)"
    if ($p.ExitCode -ne 0) {
        throw "PawnIO removal returned non-zero exit code $($p.ExitCode)."
    }
}

# 3. Remove shortcuts and per-user registry registration
if (-not $NoRegistry) {
    $regKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\PCDetectiveX"
    if (Test-Path -LiteralPath $regKey) {
        Remove-Item -LiteralPath $regKey -Recurse -Force
    }
    $startMenuDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\PC DETECTIVE X"
    if (Test-Path -LiteralPath $startMenuDir) {
        Remove-Item -LiteralPath $startMenuDir -Recurse -Force
    }
    $desktopLink = Join-Path ([Environment]::GetFolderPath("Desktop")) "PC DETECTIVE X.lnk"
    if (Test-Path -LiteralPath $desktopLink) {
        Remove-Item -LiteralPath $desktopLink -Force
    }
}

# 4. Remove installed application directory safely (refuse root/system paths)
if ($InstallDir.Length -lt 10 -or $InstallDir -match '^[A-Za-z]:\\(Windows|Program Files|Users)\\?$') {
    throw "SAFETY ABORT: Refusing to delete unsafe path '$InstallDir'."
}
if ((Get-Location).Path.TrimEnd('\').ToLowerInvariant().StartsWith($normRoot)) {
    Set-Location $env:TEMP
}
if ([System.Environment]::CurrentDirectory.TrimEnd('\').ToLowerInvariant().StartsWith($normRoot)) {
    [System.Environment]::CurrentDirectory = $env:TEMP
}
if (Test-Path -LiteralPath $InstallDir -PathType Container) {
    Remove-Item -LiteralPath $InstallDir -Recurse -Force
    Write-Host "Removed installed application directory: $InstallDir"
}

# 5. Optional user data removal (ONLY when explicitly requested)
if ($RemoveUserData) {
    $dataRoot = Join-Path $env:LOCALAPPDATA "PCDetectiveX"
    if (Test-Path -LiteralPath $dataRoot -PathType Container) {
        Remove-Item -LiteralPath $dataRoot -Recurse -Force
        Write-Host "Removed user telemetry directory: $dataRoot"
    }
} else {
    Write-Host "User telemetry data preserved (pass -RemoveUserData to delete)."
}

Write-Host "=== PC DETECTIVE X UNINSTALLATION COMPLETE ==="

if (-not $Unattended) {
    Add-Type -AssemblyName System.Windows.Forms
    $dataNote = if ($RemoveUserData) {
        "User telemetry data was removed as requested.`r`nتم حذف بيانات القياس حسب طلبك."
    } else {
        "Your telemetry data in %LOCALAPPDATA%\PCDetectiveX was preserved safely.`r`nتم الحفاظ على بياناتك في %LOCALAPPDATA%\PCDetectiveX بأمان."
    }
    [System.Windows.Forms.MessageBox]::Show(
        "PC DETECTIVE X has been completely uninstalled.`r`nتمت إزالة PC DETECTIVE X بالكامل.`r`n`r`n$dataNote",
        "Uninstall Complete / اكتملت الإزالة",
        [System.Windows.Forms.MessageBoxButtons]::OK,
        [System.Windows.Forms.MessageBoxIcon]::Information
    ) | Out-Null
}
