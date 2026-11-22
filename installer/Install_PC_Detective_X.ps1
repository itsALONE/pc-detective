<#
.SYNOPSIS
    User-friendly standard-user installer and upgrader for PC DETECTIVE X with explicit opt-in consent
    for the optional signed PawnIO v2.2.0 driver.
.DESCRIPTION
    Security & Usability Guarantees:
      1. Installs per-user into %LOCALAPPDATA%\Programs\PC Detective X by default -- ZERO Administrator
         privileges required to install or run PC DETECTIVE X.
      2. Optional signed PawnIO v2.2.0 driver installation is UNCHECKED by default and clearly discloses
         that PawnIO is a third-party kernel driver with anti-cheat compatibility limitations.
      3. Never installs PawnIO silently, never weakens PawnIO ACL/SDDL, never creates a permanent
         SYSTEM service or scheduled task, and never modifies Windows security settings (VBS, HVCI,
         Secure Boot, Defender, Vulnerable Driver Blocklist).
      4. Supports atomic Upgrade with automatic backup and rollback if any post-copy SHA-256 check fails,
         while preserving user telemetry data (%LOCALAPPDATA%\PCDetectiveX\data\) untouched.
#>
[CmdletBinding()]
param(
    [string]$SourceDir = "",
    [string]$InstallDir = "",
    [ValidateSet("Install", "Upgrade")]
    [string]$Mode = "Install",
    [switch]$Unattended,
    [switch]$InstallOptionalPawnIO,
    [switch]$SkipDriverInstall,
    [switch]$CreateDesktopShortcut,
    [switch]$NoShortcuts,
    [switch]$NoRegistry,
    [switch]$SimulatePostCopyFailure
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Pinned official PawnIO v2.2.0 & IntelMSR v0.2.12 hashes/certificates
$ExpectedPawnIoSetupSha256 = "1F519A22E47187F70A1379A48CA604981C4FCF694F4E65B734AAA74A9FBA3032"
$ExpectedPawnIoThumbprint  = "F380DCC9F706E2756A5047B832FFE719E1BC35F5"
$ExpectedIntelMsrSha256    = "30A5A302283DE1E080DFEE99E686ECA91D7E53E911095CB91A320FB961F1CE12"

if ([string]::IsNullOrWhiteSpace($SourceDir)) {
    $SourceDir = $PSScriptRoot
    # If executed directly from repo\installer\, look for staged RC bundle next to repo\dist\
    if (-not (Test-Path -LiteralPath (Join-Path $SourceDir "pc-detective-x.exe") -PathType Leaf)) {
        $candidate = Join-Path (Split-Path -Parent $PSScriptRoot) "dist\PCDetectiveX_NativeSensor_RC_STAGE"
        if (Test-Path -LiteralPath (Join-Path $candidate "pc-detective-x.exe") -PathType Leaf) {
            $SourceDir = $candidate
        }
    }
}
if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    $InstallDir = Join-Path $env:LOCALAPPDATA "Programs\PC Detective X"
}

function Assert-NoGamesOrAntiCheat {
    $procPattern = '(?i)^(rob run|easyanticheat.*|vgc|vgtray|vanguard.*|faceit.*|beservice|bedaisy|battleye.*|ricochet.*|eaanticheat.*|esportal.*|eseaclient.*|cs2|valorant.*|overwatch|cod|r5apex|fortnite.*|tslgame|eldenring|cyberpunk2077)$'
    $drvNamePattern = '(?i)^(easyanticheat.*|eac_.*|eaanticheat.*|vgk|vanguard.*|faceit.*|bedaisy|battleye.*|ricochet.*|randgrid|atvi.*|eseadriver.*|xhunter1|hoyokprotect.*)$'
    $activeProcs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match $procPattern })
    if ($activeProcs.Count -gt 0) {
        $list = ($activeProcs | ForEach-Object { "$($_.ProcessName) (PID $($_.Id))" }) -join ", "
        throw "ABORTED: Close active game or anti-cheat processes before optional PawnIO installation: $list"
    }
    $activeDrvs = @(Get-CimInstance -ClassName Win32_SystemDriver -ErrorAction Stop | Where-Object {
        ($_.State -eq "Running" -or $_.State -eq "Start Pending") -and ($_.Name -match $drvNamePattern)
    })
    if ($activeDrvs.Count -gt 0) {
        $list = ($activeDrvs | ForEach-Object { "$($_.Name) [$($_.State)]" }) -join ", "
        throw "ABORTED: Active anti-cheat kernel driver detected; close games/anti-cheat first: $list"
    }
}

function Test-BundleSourceIntegrity {
    param([Parameter(Mandatory = $true)][string]$Src)
    $required = @(
        "pc-detective-x.exe",
        "pcdx-sensor-helper.exe",
        "tools\PawnIO\modules\IntelMSR.bin",
        "tools\PresentMon\PresentMon-2.6.0-x64.exe",
        "tools\PresentMon\LICENSE.txt",
        "tools\PresentMon\THIRD_PARTY_NOTICES.txt",
        "scripts\uninstall_pawnio_rollback.ps1",
        "docs\NATIVE_CPU_SENSOR_AND_ANTICHEAT.md"
    )
    foreach ($rel in $required) {
        $full = Join-Path $Src $rel
        if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
            throw "Required release package file missing: $full"
        }
    }
    $modHash = (Get-FileHash -LiteralPath (Join-Path $Src "tools\PawnIO\modules\IntelMSR.bin") -Algorithm SHA256).Hash
    if ($modHash -ne $ExpectedIntelMsrSha256) {
        throw "IntelMSR.bin SHA-256 verification failed ($modHash != $ExpectedIntelMsrSha256)."
    }

    # Confirm pc-detective-x.exe explicitly carries asInvoker manifest and NEVER requireAdministrator
    $exeBytes = [System.IO.File]::ReadAllBytes((Join-Path $Src "pc-detective-x.exe"))
    $exeAscii = [System.Text.Encoding]::ASCII.GetString($exeBytes)
    if ($exeAscii -match 'level="requireAdministrator"') {
        throw "SECURITY ABORT: pc-detective-x.exe must NEVER request requireAdministrator privileges."
    }
    if ($exeAscii -notmatch 'level="asInvoker"') {
        throw "SECURITY ABORT: pc-detective-x.exe is missing explicit level=`"asInvoker`" manifest."
    }
}

function Show-InteractiveWizard {
    param(
        [string]$DefaultInstallDir,
        [bool]$HasOptionalPawnIoSetup
    )
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()

    $form = New-Object System.Windows.Forms.Form
    $form.Text = "PC DETECTIVE X Setup / مثبت PC DETECTIVE X"
    $form.Size = New-Object System.Drawing.Size(640, 490)
    $form.StartPosition = "CenterScreen"
    $form.FormBorderStyle = "FixedDialog"
    $form.MaximizeBox = $false

    $lblTitle = New-Object System.Windows.Forms.Label
    $lblTitle.Text = "PC DETECTIVE X — Standard-User Installation / التثبيت الآمن كمستخدم قياسي"
    $lblTitle.Font = New-Object System.Drawing.Font("Segoe UI", 11, [System.Drawing.FontStyle]::Bold)
    $lblTitle.Location = New-Object System.Drawing.Point(18, 15)
    $lblTitle.Size = New-Object System.Drawing.Size(590, 28)
    $form.Controls.Add($lblTitle)

    $lblSub = New-Object System.Windows.Forms.Label
    $lblSub.Text = "Main app installs per-user and NEVER requires Administrator privileges.`r`nالتطبيق الرئيسي يُثبّت لحسابك الحالي ولا يتطلب صلاحيات المسؤول أبداً."
    $lblSub.Location = New-Object System.Drawing.Point(18, 46)
    $lblSub.Size = New-Object System.Drawing.Size(590, 38)
    $form.Controls.Add($lblSub)

    $lblDir = New-Object System.Windows.Forms.Label
    $lblDir.Text = "Install Folder / مجلد التثبيت:"
    $lblDir.Location = New-Object System.Drawing.Point(18, 92)
    $lblDir.Size = New-Object System.Drawing.Size(590, 20)
    $form.Controls.Add($lblDir)

    $txtDir = New-Object System.Windows.Forms.TextBox
    $txtDir.Text = $DefaultInstallDir
    $txtDir.Location = New-Object System.Drawing.Point(18, 114)
    $txtDir.Size = New-Object System.Drawing.Size(505, 24)
    $form.Controls.Add($txtDir)

    $btnBrowse = New-Object System.Windows.Forms.Button
    $btnBrowse.Text = "Browse..."
    $btnBrowse.Location = New-Object System.Drawing.Point(530, 112)
    $btnBrowse.Size = New-Object System.Drawing.Size(78, 26)
    $btnBrowse.Add_Click({
        $fbd = New-Object System.Windows.Forms.FolderBrowserDialog
        $fbd.SelectedPath = $txtDir.Text
        if ($fbd.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
            $txtDir.Text = $fbd.SelectedPath
        }
    })
    $form.Controls.Add($btnBrowse)

    $chkDesktop = New-Object System.Windows.Forms.CheckBox
    $chkDesktop.Text = "Create Desktop Shortcut (Standard User) / إنشاء اختصار على سطح المكتب"
    $chkDesktop.Checked = $true
    $chkDesktop.Location = New-Object System.Drawing.Point(18, 148)
    $chkDesktop.Size = New-Object System.Drawing.Size(590, 24)
    $form.Controls.Add($chkDesktop)

    $grpDriver = New-Object System.Windows.Forms.GroupBox
    $grpDriver.Text = "Optional Native Intel CPU Temperature Driver (PawnIO v2.2.0) / تعريف الحرارة الاختياري"
    $grpDriver.Location = New-Object System.Drawing.Point(18, 182)
    $grpDriver.Size = New-Object System.Drawing.Size(590, 206)
    $form.Controls.Add($grpDriver)

    $chkPawnIo = New-Object System.Windows.Forms.CheckBox
    $chkPawnIo.Text = "OPTIONAL: Install signed PawnIO v2.2.0 driver (Requires separate UAC consent)"
    $chkPawnIo.Checked = $false
    $chkPawnIo.Enabled = $HasOptionalPawnIoSetup
    $chkPawnIo.Location = New-Object System.Drawing.Point(12, 24)
    $chkPawnIo.Size = New-Object System.Drawing.Size(565, 24)
    $grpDriver.Controls.Add($chkPawnIo)

    $txtNotice = New-Object System.Windows.Forms.TextBox
    $txtNotice.Multiline = $true
    $txtNotice.ReadOnly = $true
    $txtNotice.ScrollBars = "Vertical"
    $txtNotice.Location = New-Object System.Drawing.Point(12, 54)
    $txtNotice.Size = New-Object System.Drawing.Size(564, 140)
    $txtNotice.Text = @(
        "IMPORTANT DISCLOSURE / إفصاح أمني ومضادات الغش:",
        "- PawnIO v2.2.0 is OPTIONAL. Leave unchecked if you want zero kernel drivers installed.",
        "- When enabled, native Intel DTS temperature uses Microsoft-WHQL-signed PawnIO.sys via our isolated read-only helper (pcdx-sensor-helper.exe) with zero permanent SYSTEM service.",
        "- ANTI-CHEAT NOTICE: Our helper automatically closes PawnIO and exits when a game or anti-cheat is detected. However, we DO NOT guarantee compatibility with every kernel anti-cheat (e.g. Riot Vanguard, FACEIT AC, or future EAC/BattlEye/Ricochet policies). Close all games before installing, and use Uninstall_PC_Detective_X.ps1 -RemovePawnIO anytime to remove PawnIO completely.",
        "- تنبيه عربي: تثبيت PawnIO اختياري تماماً؛ ولا نضمن توافقه مع جميع أنظمة مضادات الغش على مستوى النواة. يمكنك إزالته بالكامل في أي وقت."
    ) -join "`r`n"
    $grpDriver.Controls.Add($txtNotice)

    $btnInstall = New-Object System.Windows.Forms.Button
    $btnInstall.Text = "Install / تثبيت"
    $btnInstall.Location = New-Object System.Drawing.Point(416, 404)
    $btnInstall.Size = New-Object System.Drawing.Size(96, 30)
    $btnInstall.DialogResult = [System.Windows.Forms.DialogResult]::OK
    $form.AcceptButton = $btnInstall
    $form.Controls.Add($btnInstall)

    $btnCancel = New-Object System.Windows.Forms.Button
    $btnCancel.Text = "Cancel / إلغاء"
    $btnCancel.Location = New-Object System.Drawing.Point(518, 404)
    $btnCancel.Size = New-Object System.Drawing.Size(90, 30)
    $btnCancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
    $form.CancelButton = $btnCancel
    $form.Controls.Add($btnCancel)

    $res = $form.ShowDialog()
    if ($res -ne [System.Windows.Forms.DialogResult]::OK) {
        return $null
    }

    $wantDriver = $chkPawnIo.Checked
    if ($wantDriver) {
        $confirm = [System.Windows.Forms.MessageBox]::Show(
            "You opted in to install the third-party Microsoft-WHQL-signed PawnIO v2.2.0 kernel driver.`r`nWindows will display a normal UAC prompt for PawnIO_setup.exe.`r`nEnsure all games and anti-cheat software are closed before continuing.`r`n`r`nProceed with optional PawnIO v2.2.0 installation?",
            "Explicit Driver Consent / تأكيد تثبيت التعريف الاختياري",
            [System.Windows.Forms.MessageBoxButtons]::YesNo,
            [System.Windows.Forms.MessageBoxIcon]::Warning
        )
        if ($confirm -ne [System.Windows.Forms.DialogResult]::Yes) {
            $wantDriver = $false
        }
    }

    return [pscustomobject]@{
        InstallDir       = $txtDir.Text.Trim()
        DesktopShortcut  = $chkDesktop.Checked
        InstallPawnIO    = $wantDriver
    }
}

function Stop-InstalledTargetInstances {
    param([Parameter(Mandatory = $true)][string]$TargetRoot)
    $normRoot = ([System.IO.Path]::GetFullPath($TargetRoot)).TrimEnd('\').ToLowerInvariant()
    foreach ($name in @("pcdx-sensor-helper", "pc-detective-x")) {
        $procs = @(Get-Process -Name $name -ErrorAction SilentlyContinue)
        foreach ($p in $procs) {
            try {
                $exePath = $p.MainModule.FileName
                if ($exePath -and $exePath.ToLowerInvariant().StartsWith($normRoot + "\")) {
                    Write-Host "Stopping running target instance: $name (PID $($p.Id))"
                    $p.CloseMainWindow() | Out-Null
                    if (-not $p.WaitForExit(3000)) {
                        $p.Kill()
                        $p.WaitForExit(2000) | Out-Null
                    }
                }
            } catch {
                # Ignore processes whose path cannot be queried (e.g. elevated processes elsewhere)
            }
        }
    }
}

function New-StandardShortcut {
    param(
        [Parameter(Mandatory = $true)][string]$ShortcutPath,
        [Parameter(Mandatory = $true)][string]$TargetPath,
        [Parameter(Mandatory = $true)][string]$WorkingDirectory,
        [Parameter(Mandatory = $true)][string]$Description
    )
    $wsh = New-Object -ComObject WScript.Shell
    $sc = $wsh.CreateShortcut($ShortcutPath)
    $sc.TargetPath = $TargetPath
    $sc.WorkingDirectory = $WorkingDirectory
    $sc.Description = $Description
    $sc.Save()
}

# ==============================================================================
# MAIN INSTALLER FLOW
# ==============================================================================
Test-BundleSourceIntegrity -Src $SourceDir

$optionalPawnIoSetup = Join-Path $SourceDir "tools\PawnIO\PawnIO_setup.exe"
$hasPawnIoSetup = Test-Path -LiteralPath $optionalPawnIoSetup -PathType Leaf

$doDesktopShortcut = $CreateDesktopShortcut.IsPresent
$doInstallPawnIo   = $InstallOptionalPawnIO.IsPresent -and (-not $SkipDriverInstall.IsPresent)

if (-not $Unattended) {
    $choice = Show-InteractiveWizard -DefaultInstallDir $InstallDir -HasOptionalPawnIoSetup $hasPawnIoSetup
    if ($null -eq $choice) {
        Write-Host "Installation cancelled by user. Zero changes performed."
        exit 0
    }
    $InstallDir        = $choice.InstallDir
    $doDesktopShortcut = $choice.DesktopShortcut
    $doInstallPawnIo   = $choice.InstallPawnIO -and (-not $SkipDriverInstall.IsPresent)
}

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    throw "Install directory cannot be empty."
}
$InstallDir = [System.IO.Path]::GetFullPath($InstallDir)
$normTarget = $InstallDir.TrimEnd('\').ToLowerInvariant()
if ($normTarget -like "*pcdetectivex_v6158*" -or $normTarget -like "*full_backup*") {
    throw "SAFETY ABORT: Refusing to install into protected V6.15.8 or backup directory '$InstallDir'."
}
$isExistingInstall = Test-Path -LiteralPath (Join-Path $InstallDir "pc-detective-x.exe") -PathType Leaf
$effectiveMode = if ($isExistingInstall -or $Mode -eq "Upgrade") { "Upgrade" } else { "Install" }

Write-Host "=== PC DETECTIVE X INSTALLER ($effectiveMode) ==="
Write-Host "Source Directory  : $SourceDir"
Write-Host "Target Directory  : $InstallDir"
Write-Host "Optional PawnIO   : $doInstallPawnIo (Explicit Opt-In Only)"

# Atomic backup before upgrade (for guaranteed rollback on any copy/hash failure)
$backupDir = $null
if ($isExistingInstall) {
    Stop-InstalledTargetInstances -TargetRoot $InstallDir
    $stamp = (Get-Date).ToString("yyyyMMdd_HHmmss")
    $backupDir = Join-Path (Split-Path -Parent $InstallDir) (".pcdx_upgrade_backup_" + $stamp)
    New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
    Copy-Item -Path (Join-Path $InstallDir "*") -Destination $backupDir -Recurse -Force
    Write-Host "Upgrade safety backup created: $backupDir"
} else {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
}

$filesToCopy = @(
    "pc-detective-x.exe",
    "pcdx-sensor-helper.exe",
    "Uninstall_PC_Detective_X.ps1",
    "RELEASE_MANIFEST.json",
    "SHA256SUMS.txt",
    "docs\NATIVE_CPU_SENSOR_AND_ANTICHEAT.md",
    "scripts\uninstall_pawnio_rollback.ps1",
    "tools\PresentMon\PresentMon-2.6.0-x64.exe",
    "tools\PresentMon\LICENSE.txt",
    "tools\PresentMon\THIRD_PARTY_NOTICES.txt",
    "tools\PawnIO\modules\IntelMSR.bin",
    "tools\PawnIO\THIRD_PARTY_NOTICES.txt"
)
if ($hasPawnIoSetup) {
    $filesToCopy += "tools\PawnIO\PawnIO_setup.exe"
}

$copiedHashes = [ordered]@{}
try {
    foreach ($rel in $filesToCopy) {
        $srcFile = Join-Path $SourceDir $rel
        if (-not (Test-Path -LiteralPath $srcFile -PathType Leaf)) {
            continue
        }
        $dstFile = Join-Path $InstallDir $rel
        $dstParent = Split-Path -Parent $dstFile
        if (-not (Test-Path -LiteralPath $dstParent -PathType Container)) {
            New-Item -ItemType Directory -Path $dstParent -Force | Out-Null
        }
        Copy-Item -LiteralPath $srcFile -Destination $dstFile -Force

        $hSrc = (Get-FileHash -LiteralPath $srcFile -Algorithm SHA256).Hash
        $hDst = (Get-FileHash -LiteralPath $dstFile -Algorithm SHA256).Hash
        if ($hSrc -ne $hDst) {
            throw "Post-copy SHA-256 mismatch on '$rel' ($hDst != $hSrc)."
        }
        $copiedHashes[$rel] = $hDst
    }

    if ($SimulatePostCopyFailure) {
        throw "SIMULATED_POST_COPY_VERIFICATION_FAILURE: verifying automatic upgrade rollback."
    }

    # Write installation manifest for deterministic upgrade/uninstall tracking
    $installManifest = [ordered]@{
        product           = "PC DETECTIVE X"
        mode              = $effectiveMode
        installed_at_utc  = [DateTime]::UtcNow.ToString("o")
        install_dir       = $InstallDir
        standard_user_app = $true
        files_sha256      = $copiedHashes
    }
    $manifestOut = Join-Path $InstallDir "INSTALL_MANIFEST.json"
    [System.IO.File]::WriteAllText(
        $manifestOut,
        ($installManifest | ConvertTo-Json -Depth 5),
        [System.Text.UTF8Encoding]::new($false)
    )

    if (-not $NoShortcuts) {
        $targetExe = Join-Path $InstallDir "pc-detective-x.exe"
        $startMenuDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\PC DETECTIVE X"
        New-Item -ItemType Directory -Path $startMenuDir -Force | Out-Null
        New-StandardShortcut -ShortcutPath (Join-Path $startMenuDir "PC DETECTIVE X.lnk") -TargetPath $targetExe -WorkingDirectory $InstallDir -Description "PC DETECTIVE X (Standard User)"
        if ($doDesktopShortcut) {
            $desktopDir = [Environment]::GetFolderPath("Desktop")
            New-StandardShortcut -ShortcutPath (Join-Path $desktopDir "PC DETECTIVE X.lnk") -TargetPath $targetExe -WorkingDirectory $InstallDir -Description "PC DETECTIVE X (Standard User)"
        }
    }

    if (-not $NoRegistry) {
        $regKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\PCDetectiveX"
        New-Item -Path $regKey -Force | Out-Null
        $uninstPs1 = Join-Path $InstallDir "Uninstall_PC_Detective_X.ps1"
        Set-ItemProperty -Path $regKey -Name "DisplayName" -Value "PC DETECTIVE X"
        Set-ItemProperty -Path $regKey -Name "DisplayVersion" -Value "6.16.0-rc1"
        Set-ItemProperty -Path $regKey -Name "Publisher" -Value "PC Detective X Systems Engineering"
        Set-ItemProperty -Path $regKey -Name "InstallLocation" -Value $InstallDir
        Set-ItemProperty -Path $regKey -Name "DisplayIcon" -Value (Join-Path $InstallDir "pc-detective-x.exe")
        Set-ItemProperty -Path $regKey -Name "UninstallString" -Value "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$uninstPs1`""
        Set-ItemProperty -Path $regKey -Name "NoModify" -Type DWord -Value 1
        Set-ItemProperty -Path $regKey -Name "NoRepair" -Type DWord -Value 1
    }

    # Clean up temporary upgrade backup ONLY after all files, hashes, and manifest succeeded
    if ($null -ne $backupDir -and (Test-Path -LiteralPath $backupDir)) {
        Remove-Item -LiteralPath $backupDir -Recurse -Force
        Write-Host "Upgrade succeeded; temporary safety backup removed."
    }
} catch {
    $errMsg = $_.Exception.Message
    Write-Warning "Installation/Upgrade error encountered: $errMsg"
    if ($null -ne $backupDir -and (Test-Path -LiteralPath $backupDir)) {
        Write-Host "AUTOMATIC ROLLBACK: Restoring previous PC DETECTIVE X installation from $backupDir..."
        Get-ChildItem -LiteralPath $InstallDir -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
        Copy-Item -Path (Join-Path $backupDir "*") -Destination $InstallDir -Recurse -Force
        Remove-Item -LiteralPath $backupDir -Recurse -Force
        Write-Host "AUTOMATIC ROLLBACK COMPLETE: Previous version restored cleanly."
    }
    throw "Installation failed (safely rolled back): $errMsg"
}

# Optional, explicit opt-in installation of official signed PawnIO v2.2.0 (NEVER runs unless user explicitly opted in!)
if ($doInstallPawnIo) {
    $stagedSetup = Join-Path $InstallDir "tools\PawnIO\PawnIO_setup.exe"
    if (-not (Test-Path -LiteralPath $stagedSetup -PathType Leaf)) {
        throw "Optional PawnIO_setup.exe is not present in this package."
    }
    Assert-NoGamesOrAntiCheat

    # Verify Windows security protections remain enabled before driver setup
    $dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -ErrorAction Stop
    if ($null -eq $dg -or $dg.VirtualizationBasedSecurityStatus -ne 2 -or (@($dg.SecurityServicesRunning) -notcontains 2)) {
        throw "ABORTED: Windows VBS/HVCI security check failed prior to optional PawnIO installation."
    }

    $setupHash = (Get-FileHash -LiteralPath $stagedSetup -Algorithm SHA256).Hash
    $setupSig  = Get-AuthenticodeSignature -LiteralPath $stagedSetup
    if ($setupHash -ne $ExpectedPawnIoSetupSha256) {
        throw "ABORTED: PawnIO_setup.exe SHA-256 mismatch ($setupHash != $ExpectedPawnIoSetupSha256)."
    }
    if ($setupSig.Status -ne "Valid" -or $null -eq $setupSig.SignerCertificate -or $setupSig.SignerCertificate.Thumbprint -ne $ExpectedPawnIoThumbprint) {
        throw "ABORTED: PawnIO_setup.exe Authenticode verification failed (Status=$($setupSig.Status))."
    }

    $existingSvc = Get-Service -Name "PawnIO" -ErrorAction SilentlyContinue
    if ($null -ne $existingSvc -and $existingSvc.Status -eq "Running") {
        Write-Host "Optional PawnIO service is already installed and running; skipping reinstall."
    } else {
        Write-Host "Launching verified official PawnIO_setup.exe v2.2.0 (-install -silent) via normal Windows UAC..."
        $p = Start-Process -FilePath $stagedSetup -ArgumentList "-install", "-silent" -Verb RunAs -Wait -PassThru
        Write-Host "PawnIO_setup.exe exit code: $($p.ExitCode) (0=success, 3010=reboot required)"
        if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010) {
            throw "PawnIO_setup.exe failed with exit code $($p.ExitCode)."
        }
    }
} else {
    Write-Host "OPTIONAL DRIVER SKIPPED: PC DETECTIVE X installed as standard-user app with ZERO kernel driver changes."
}

Write-Host "=== PC DETECTIVE X INSTALLATION COMPLETE: $InstallDir ==="
