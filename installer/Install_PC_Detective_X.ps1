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
    [ValidateSet("auto", "en", "ar")]
    [string]$Language = "auto",
    [switch]$Unattended,
    [switch]$InstallOptionalPawnIO,
    [switch]$SkipDriverInstall,
    [switch]$CreateDesktopShortcut,
    [switch]$NoShortcuts,
    [switch]$NoRegistry,
    [switch]$NoCompletionDialog,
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
        [bool]$HasOptionalPawnIoSetup,
        [string]$InitialLang = "auto"
    )
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()

    $uiLang = $InitialLang
    if ($uiLang -eq "auto") {
        $culture = [System.Globalization.CultureInfo]::CurrentUICulture.TwoLetterISOLanguageName
        $uiLang = if ($culture -eq "ar") { "ar" } else { "en" }
    }

    $form = New-Object System.Windows.Forms.Form
    $form.Size = New-Object System.Drawing.Size(680, 585)
    $form.StartPosition = "CenterScreen"
    $form.FormBorderStyle = "FixedDialog"
    $form.MaximizeBox = $false
    $form.Font = New-Object System.Drawing.Font("Segoe UI", 9.5)

    $btnLang = New-Object System.Windows.Forms.Button
    $btnLang.Location = New-Object System.Drawing.Point(552, 12)
    $btnLang.Size = New-Object System.Drawing.Size(100, 28)
    $form.Controls.Add($btnLang)

    $lblTitle = New-Object System.Windows.Forms.Label
    $lblTitle.Font = New-Object System.Drawing.Font("Segoe UI", 12, [System.Drawing.FontStyle]::Bold)
    $lblTitle.Location = New-Object System.Drawing.Point(18, 14)
    $lblTitle.Size = New-Object System.Drawing.Size(520, 28)
    $form.Controls.Add($lblTitle)

    $lblSub = New-Object System.Windows.Forms.Label
    $lblSub.Location = New-Object System.Drawing.Point(18, 48)
    $lblSub.Size = New-Object System.Drawing.Size(634, 40)
    $form.Controls.Add($lblSub)

    $lblDir = New-Object System.Windows.Forms.Label
    $lblDir.Location = New-Object System.Drawing.Point(18, 96)
    $lblDir.Size = New-Object System.Drawing.Size(634, 22)
    $form.Controls.Add($lblDir)

    $txtDir = New-Object System.Windows.Forms.TextBox
    $txtDir.Text = $DefaultInstallDir
    $txtDir.RightToLeft = [System.Windows.Forms.RightToLeft]::No
    $txtDir.Location = New-Object System.Drawing.Point(18, 120)
    $txtDir.Size = New-Object System.Drawing.Size(534, 25)
    $form.Controls.Add($txtDir)

    $btnBrowse = New-Object System.Windows.Forms.Button
    $btnBrowse.Location = New-Object System.Drawing.Point(560, 118)
    $btnBrowse.Size = New-Object System.Drawing.Size(92, 28)
    $btnBrowse.Add_Click({
        $fbd = New-Object System.Windows.Forms.FolderBrowserDialog
        $fbd.SelectedPath = $txtDir.Text
        if ($fbd.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
            $txtDir.Text = $fbd.SelectedPath
        }
    })
    $form.Controls.Add($btnBrowse)

    $chkDesktop = New-Object System.Windows.Forms.CheckBox
    $chkDesktop.Checked = $true
    $chkDesktop.Location = New-Object System.Drawing.Point(18, 156)
    $chkDesktop.Size = New-Object System.Drawing.Size(634, 26)
    $form.Controls.Add($chkDesktop)

    $grpDriver = New-Object System.Windows.Forms.GroupBox
    $grpDriver.Location = New-Object System.Drawing.Point(18, 192)
    $grpDriver.Size = New-Object System.Drawing.Size(634, 286)
    $form.Controls.Add($grpDriver)

    $chkPawnIo = New-Object System.Windows.Forms.CheckBox
    $chkPawnIo.Checked = $false
    $chkPawnIo.Enabled = $HasOptionalPawnIoSetup
    $chkPawnIo.Location = New-Object System.Drawing.Point(14, 24)
    $chkPawnIo.Size = New-Object System.Drawing.Size(606, 26)
    $grpDriver.Controls.Add($chkPawnIo)

    $txtNotice = New-Object System.Windows.Forms.TextBox
    $txtNotice.Multiline = $true
    $txtNotice.ReadOnly = $true
    $txtNotice.ScrollBars = "Vertical"
    $txtNotice.BackColor = [System.Drawing.SystemColors]::Window
    $txtNotice.Location = New-Object System.Drawing.Point(14, 56)
    $txtNotice.Size = New-Object System.Drawing.Size(606, 214)
    $grpDriver.Controls.Add($txtNotice)

    $btnInstall = New-Object System.Windows.Forms.Button
    $btnInstall.Location = New-Object System.Drawing.Point(440, 494)
    $btnInstall.Size = New-Object System.Drawing.Size(108, 32)
    $btnInstall.DialogResult = [System.Windows.Forms.DialogResult]::OK
    $form.AcceptButton = $btnInstall
    $form.Controls.Add($btnInstall)

    $btnCancel = New-Object System.Windows.Forms.Button
    $btnCancel.Location = New-Object System.Drawing.Point(556, 494)
    $btnCancel.Size = New-Object System.Drawing.Size(96, 32)
    $btnCancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
    $form.CancelButton = $btnCancel
    $form.Controls.Add($btnCancel)

    $ui = [pscustomobject]@{
        Lang       = $uiLang
        Form       = $form
        BtnLang    = $btnLang
        LblTitle   = $lblTitle
        LblSub     = $lblSub
        LblDir     = $lblDir
        TxtDir     = $txtDir
        BtnBrowse  = $btnBrowse
        ChkDesktop = $chkDesktop
        GrpDriver  = $grpDriver
        ChkPawnIo  = $chkPawnIo
        TxtNotice  = $txtNotice
        BtnInstall = $btnInstall
        BtnCancel  = $btnCancel
    }
    $applyLocale = {
        param($ctx)
        $isAr = ($ctx.Lang -eq "ar")
        # IMPORTANT: Never toggle $ctx.Form.RightToLeft while ShowDialog() is running —
        # WinForms Form.RecreateHandle() terminates the modal dialog loop with DialogResult.Cancel!
        # Setting RightToLeft on child controls preserves ShowDialog() AND gives native Arabic BiDi ordering.
        $rtlVal = if ($isAr) { [System.Windows.Forms.RightToLeft]::Yes } else { [System.Windows.Forms.RightToLeft]::No }
        foreach ($c in @($ctx.LblTitle, $ctx.LblSub, $ctx.LblDir, $ctx.BtnBrowse, $ctx.ChkDesktop, $ctx.GrpDriver, $ctx.ChkPawnIo, $ctx.TxtNotice, $ctx.BtnInstall, $ctx.BtnCancel)) {
            $c.RightToLeft = $rtlVal
        }
        $ctx.TxtDir.RightToLeft = [System.Windows.Forms.RightToLeft]::No

        if ($isAr) {
            $ctx.Form.Text              = "مثبّت PC DETECTIVE X v6.16.0 RC1"
            $ctx.BtnLang.Text           = "English"
            $ctx.BtnLang.Location       = New-Object System.Drawing.Point(18, 12)
            $ctx.LblTitle.Text          = "تثبيت PC DETECTIVE X — وضع المستخدم القياسي"
            $ctx.LblTitle.Location      = New-Object System.Drawing.Point(132, 14)
            $ctx.LblTitle.TextAlign     = [System.Drawing.ContentAlignment]::MiddleLeft
            $ctx.LblSub.Text            = "يُثبّت التطبيق الرئيسي لحسابك الحالي دون الحاجة لصلاحيات المسؤول (UAC) ودون تعديل إعدادات أمان ويندوز."
            $ctx.LblSub.TextAlign       = [System.Drawing.ContentAlignment]::TopLeft
            $ctx.LblDir.Text            = "مجلد التثبيت:"
            $ctx.LblDir.TextAlign       = [System.Drawing.ContentAlignment]::MiddleLeft
            $ctx.BtnBrowse.Text         = "استعراض..."
            $ctx.BtnBrowse.Location     = New-Object System.Drawing.Point(18, 118)
            $ctx.TxtDir.Location        = New-Object System.Drawing.Point(118, 120)
            $ctx.ChkDesktop.Text        = "إنشاء اختصار على سطح المكتب (كمستخدم قياسي)"
            $ctx.ChkDesktop.CheckAlign  = [System.Drawing.ContentAlignment]::MiddleLeft
            $ctx.ChkDesktop.TextAlign   = [System.Drawing.ContentAlignment]::MiddleLeft
            $ctx.GrpDriver.Text         = "تعريف حرارة المعالج الاختياري (PawnIO v2.2.0 الموقّع)"
            $ctx.ChkPawnIo.Text         = "اختياري: تثبيت تعريف PawnIO v2.2.0 الموقّع (غير مفعّل افتراضياً — يتطلب موافقة UAC منفصلة)"
            $ctx.ChkPawnIo.CheckAlign   = [System.Drawing.ContentAlignment]::MiddleLeft
            $ctx.ChkPawnIo.TextAlign    = [System.Drawing.ContentAlignment]::MiddleLeft
            $ctx.TxtNotice.TextAlign    = [System.Windows.Forms.HorizontalAlignment]::Left
            $ctx.TxtNotice.Text         = @(
                "إفصاح أمني وتوافق مضادات الغش:",
                "• تثبيت PawnIO v2.2.0 اختياري تماماً. اترك الخيار غير محدد لعدم تثبيت أي تعريف نواة (صفر مطالبات UAC).",
                "• بدون PawnIO يعمل كامل التطبيق (الرسوميات DX12، الذاكرة، التخزين، الشبكة، الأحداث، الصندوق الأسود، وHWiNFO64 الاختياري).",
                "• عند تفعيله: يقرأ المساعد المعزول للقراءة فقط (pcdx-sensor-helper.exe) حرارة Intel DTS دون خدمة SYSTEM دائمة ودون إضعاف ACL.",
                "• تنبيه مضادات الغش: يتوقف المساعد تلقائياً عند تشغيل أي لعبة أو مضاد غش، لكن لا نضمن التوافق مع جميع أنظمة مضادات الغش على مستوى النواة (مثل Riot Vanguard أو FACEIT AC). يمكنك إزالة PawnIO بالكامل في أي وقت عبر Uninstall_PC_Detective_X.ps1 -RemovePawnIO."
            ) -join "`r`n"
            $ctx.BtnInstall.Text        = "تثبيت الآن"
            $ctx.BtnInstall.Location    = New-Object System.Drawing.Point(122, 494)
            $ctx.BtnCancel.Text         = "إلغاء"
            $ctx.BtnCancel.Location     = New-Object System.Drawing.Point(18, 494)
        } else {
            $ctx.Form.Text              = "PC DETECTIVE X v6.16.0 RC1 Setup"
            $ctx.BtnLang.Text           = "العربية"
            $ctx.BtnLang.Location       = New-Object System.Drawing.Point(552, 12)
            $ctx.LblTitle.Text          = "PC DETECTIVE X — Standard-User Installation"
            $ctx.LblTitle.Location      = New-Object System.Drawing.Point(18, 14)
            $ctx.LblTitle.TextAlign     = [System.Drawing.ContentAlignment]::MiddleLeft
            $ctx.LblSub.Text            = "Main application installs per-user with ZERO Administrator privileges and NEVER modifies Windows security settings."
            $ctx.LblSub.TextAlign       = [System.Drawing.ContentAlignment]::TopLeft
            $ctx.LblDir.Text            = "Install Folder:"
            $ctx.LblDir.TextAlign       = [System.Drawing.ContentAlignment]::MiddleLeft
            $ctx.BtnBrowse.Text         = "Browse..."
            $ctx.BtnBrowse.Location     = New-Object System.Drawing.Point(560, 118)
            $ctx.TxtDir.Location        = New-Object System.Drawing.Point(18, 120)
            $ctx.ChkDesktop.Text        = "Create Desktop Shortcut (Standard User)"
            $ctx.ChkDesktop.CheckAlign  = [System.Drawing.ContentAlignment]::MiddleLeft
            $ctx.ChkDesktop.TextAlign   = [System.Drawing.ContentAlignment]::MiddleLeft
            $ctx.GrpDriver.Text         = "Optional Native Intel CPU Temperature Driver (Signed PawnIO v2.2.0)"
            $ctx.ChkPawnIo.Text         = "OPTIONAL: Install signed PawnIO v2.2.0 driver (OFF by default — requires separate UAC)"
            $ctx.ChkPawnIo.CheckAlign   = [System.Drawing.ContentAlignment]::MiddleLeft
            $ctx.ChkPawnIo.TextAlign    = [System.Drawing.ContentAlignment]::MiddleLeft
            $ctx.TxtNotice.RightToLeft  = [System.Windows.Forms.RightToLeft]::No
            $ctx.TxtNotice.TextAlign    = [System.Windows.Forms.HorizontalAlignment]::Left
            $ctx.TxtNotice.Text         = @(
                "IMPORTANT SECURITY & ANTI-CHEAT DISCLOSURE:",
                "• PawnIO v2.2.0 is 100% OPTIONAL. Leave unchecked to install ZERO kernel drivers (ZERO UAC prompts).",
                "• Without PawnIO, all core diagnostics (DX12 UI, GPU, RAM, Storage, Network, Event Logs, Blackbox, and optional HWiNFO64) work fully.",
                "• When enabled, native Intel DTS uses WHQL-signed PawnIO.sys via our isolated read-only helper (pcdx-sensor-helper.exe) with zero permanent SYSTEM service and zero ACL weakening.",
                "• ANTI-CHEAT NOTICE: The helper automatically closes PawnIO and exits when a game or anti-cheat is detected. However, we DO NOT claim compatibility with every kernel anti-cheat (e.g. Riot Vanguard, FACEIT AC, or future EAC/BattlEye/Ricochet policies). Close all games before installing, and remove anytime via Uninstall_PC_Detective_X.ps1 -RemovePawnIO."
            ) -join "`r`n"
            $ctx.BtnInstall.Text        = "Install"
            $ctx.BtnInstall.Location    = New-Object System.Drawing.Point(440, 494)
            $ctx.BtnCancel.Text         = "Cancel"
            $ctx.BtnCancel.Location     = New-Object System.Drawing.Point(556, 494)
        }
    }

    $btnLang.Tag = [pscustomobject]@{ Ctx = $ui; Apply = $applyLocale }
    $btnLang.Add_Click({
        param($sender, $e)
        $tag = $sender.Tag
        $tag.Ctx.Lang = if ($tag.Ctx.Lang -eq "ar") { "en" } else { "ar" }
        & $tag.Apply $tag.Ctx
    })
    & $applyLocale $ui

    $res = $form.ShowDialog()
    if ($res -ne [System.Windows.Forms.DialogResult]::OK) {
        return $null
    }

    $wantDriver = $chkPawnIo.Checked
    if ($wantDriver) {
        $confirmMsg = if ($ui.Lang -eq "ar") {
            "لقد اخترت تثبيت تعريف النواة الموقّع من طرف ثالث PawnIO v2.2.0.`r`nسيعرض ويندوز نافذة UAC طبيعية لملف PawnIO_setup.exe.`r`nتأكد من إغلاق جميع الألعاب ومضادات الغش قبل المتابعة.`r`n`r`nهل تريد المتابعة بتثبيت PawnIO v2.2.0 الاختياري؟"
        } else {
            "You opted in to install the third-party Microsoft-WHQL-signed PawnIO v2.2.0 kernel driver.`r`nWindows will display a normal UAC prompt for PawnIO_setup.exe.`r`nEnsure all games and anti-cheat software are closed before continuing.`r`n`r`nProceed with optional PawnIO v2.2.0 installation?"
        }
        $confirmTitle = if ($ui.Lang -eq "ar") { "تأكيد تثبيت التعريف الاختياري" } else { "Explicit Driver Consent" }
        $mbOpts = if ($ui.Lang -eq "ar") { [System.Windows.Forms.MessageBoxOptions]::RtlReading -bor [System.Windows.Forms.MessageBoxOptions]::RightAlign } else { [System.Windows.Forms.MessageBoxOptions]0 }
        $confirm = [System.Windows.Forms.MessageBox]::Show(
            $confirmMsg,
            $confirmTitle,
            [System.Windows.Forms.MessageBoxButtons]::YesNo,
            [System.Windows.Forms.MessageBoxIcon]::Warning,
            [System.Windows.Forms.MessageBoxDefaultButton]::Button2,
            $mbOpts
        )
        if ($confirm -ne [System.Windows.Forms.DialogResult]::Yes) {
            $wantDriver = $false
        }
    }

    return [pscustomobject]@{
        InstallDir       = $txtDir.Text.Trim()
        DesktopShortcut  = $chkDesktop.Checked
        InstallPawnIO    = $wantDriver
        Language         = $ui.Lang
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
    # WScript.Shell.CreateShortcut().Save() uses legacy ANSI paths and fails on Unicode folders
    # (e.g., Arabic OneDrive Desktop 'سطح المكتب'). Save to an ASCII temp file first, then copy via Unicode Win32 API.
    $tmpLnk = Join-Path ([System.IO.Path]::GetTempPath()) ("pcdx_sc_" + [Guid]::NewGuid().ToString("N") + ".lnk")
    try {
        $wsh = New-Object -ComObject WScript.Shell
        $sc = $wsh.CreateShortcut($tmpLnk)
        $sc.TargetPath = $TargetPath
        $sc.WorkingDirectory = $WorkingDirectory
        $sc.Description = $Description
        $sc.Save()
        $parentDir = Split-Path -Parent $ShortcutPath
        if ($parentDir -and (-not (Test-Path -LiteralPath $parentDir -PathType Container))) {
            New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
        }
        [System.IO.File]::Copy($tmpLnk, $ShortcutPath, $true)
    } finally {
        if (Test-Path -LiteralPath $tmpLnk -PathType Leaf) {
            Remove-Item -LiteralPath $tmpLnk -Force -ErrorAction SilentlyContinue
        }
    }
}

# ==============================================================================
# MAIN INSTALLER FLOW
# ==============================================================================
Test-BundleSourceIntegrity -Src $SourceDir

$optionalPawnIoSetup = Join-Path $SourceDir "tools\PawnIO\PawnIO_setup.exe"
$hasPawnIoSetup = Test-Path -LiteralPath $optionalPawnIoSetup -PathType Leaf

$doDesktopShortcut = $CreateDesktopShortcut.IsPresent
$doInstallPawnIo   = $InstallOptionalPawnIO.IsPresent -and (-not $SkipDriverInstall.IsPresent)
$selectedLang      = if ($Language -eq "auto") { "en" } else { $Language }

if (-not $Unattended) {
    $choice = Show-InteractiveWizard -DefaultInstallDir $InstallDir -HasOptionalPawnIoSetup $hasPawnIoSetup -InitialLang $Language
    if ($null -eq $choice) {
        Write-Host "Installation cancelled by user. Zero changes performed."
        exit 0
    }
    $InstallDir        = $choice.InstallDir
    $doDesktopShortcut = $choice.DesktopShortcut
    $doInstallPawnIo   = $choice.InstallPawnIO -and (-not $SkipDriverInstall.IsPresent)
    $selectedLang      = $choice.Language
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
    if ((-not $Unattended) -and (-not $NoCompletionDialog)) {
        try {
            Add-Type -AssemblyName System.Windows.Forms
            [System.Windows.Forms.MessageBox]::Show(
                "Installation failed (safely rolled back):`r`n$errMsg",
                "PC DETECTIVE X Setup Error / خطأ في التثبيت",
                [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Error
            ) | Out-Null
        } catch {}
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

if ((-not $Unattended) -and (-not $NoCompletionDialog)) {
    Add-Type -AssemblyName System.Windows.Forms
    $doneTitle = if ($selectedLang -eq "ar") { "اكتمل تثبيت PC DETECTIVE X" } else { "PC DETECTIVE X Setup Complete" }
    $drvNote = if ($doInstallPawnIo) {
        if ($selectedLang -eq "ar") { "تعريف PawnIO v2.2.0 الاختياري: تم تثبيته بموافقتك." } else { "Optional PawnIO v2.2.0 driver: installed per your consent." }
    } else {
        if ($selectedLang -eq "ar") { "تعريف النواة: لم يُثبّت أي تعريف (تطبيق مستخدم قياسي بالكامل)." } else { "Kernel Driver: None installed (100% standard-user app)." }
    }
    $doneMsg = if ($selectedLang -eq "ar") {
        "تم تثبيت PC DETECTIVE X بنجاح في:`r`n$InstallDir`r`n`r`n$drvNote`r`n`r`nهل تريد تشغيل PC DETECTIVE X الآن؟"
    } else {
        "PC DETECTIVE X was installed successfully to:`r`n$InstallDir`r`n`r`n$drvNote`r`n`r`nLaunch PC DETECTIVE X now?"
    }
    $doneOpts = if ($selectedLang -eq "ar") { [System.Windows.Forms.MessageBoxOptions]::RtlReading -bor [System.Windows.Forms.MessageBoxOptions]::RightAlign } else { [System.Windows.Forms.MessageBoxOptions]0 }
    $launchAns = [System.Windows.Forms.MessageBox]::Show(
        $doneMsg,
        $doneTitle,
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Information,
        [System.Windows.Forms.MessageBoxDefaultButton]::Button1,
        $doneOpts
    )
    if ($launchAns -eq [System.Windows.Forms.DialogResult]::Yes) {
        Start-Process -FilePath (Join-Path $InstallDir "pc-detective-x.exe") -WorkingDirectory $InstallDir
    }
}
