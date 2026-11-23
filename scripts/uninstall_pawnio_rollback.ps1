<#
.SYNOPSIS
    Verified uninstall and residual DriverStore/service cleanup procedure for PawnIO.
.DESCRIPTION
    Supports:
      - -CheckOnly (100% read-only audit, safe for standard user and while gaming).
      - Standard elevated uninstall via official verified PawnIO uninstaller (`-uninstall -silent`).
      - Explicit opt-in `-PurgeResidualDriverStore` (Administrator-only, blocked while any game or
        anti-cheat process or kernel driver is running): uses ONLY official Microsoft inbox utilities
        (`pnputil /delete-driver <oemXX.inf> /uninstall` matched strictly by Original Name = pawnio.inf
        and Provider Name = namazso, plus `sc.exe delete PawnIO` strictly when the service is Stopped
        and no ROOT\PAWNIO PnP device exists) to remove inert residual DriverStore/service records left
        after official uninstall.
    Never modifies Windows security settings, CPU/BIOS settings, games, anti-cheat, or V6.15.8.
#>
[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [switch]$PurgeResidualDriverStore,
    [string]$FallbackSetupExe = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.ServiceProcess

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-NoReparsePoint {
    param([Parameter(Mandatory = $true)][string]$PathToCheck)
    if ([string]::IsNullOrWhiteSpace($PathToCheck)) { return }
    $cur = $PathToCheck
    $pfStop = if (-not [string]::IsNullOrWhiteSpace($env:ProgramFiles)) { $env:ProgramFiles.TrimEnd('\') } else { "" }
    while (-not [string]::IsNullOrWhiteSpace($cur)) {
        if (Test-Path -LiteralPath $cur) {
            $item = Get-Item -LiteralPath $cur -Force
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "SECURITY ABORT: Reparse point / junction detected at '$cur'."
            }
        }
        $trimmed = $cur.TrimEnd('\')
        if (($trimmed -ieq $pfStop) -or ($trimmed.Length -le 2)) {
            break
        }
        $parent = Split-Path -Parent $cur
        if ([string]::IsNullOrWhiteSpace($parent) -or ($parent -eq $cur)) {
            break
        }
        $cur = $parent
    }
}

function Assert-NoGamesOrAntiCheat {
    $procPattern = '(?i)^(rob run|easyanticheat.*|vgc|vgtray|vanguard.*|faceit.*|beservice|bedaisy|battleye.*|ricochet.*|eaanticheat.*|esportal.*|eseaclient.*|cs2|valorant.*|overwatch|cod|r5apex|fortnite.*|tslgame|eldenring|cyberpunk2077)$'
    $drvNamePattern = '(?i)^(easyanticheat.*|eac_.*|eaanticheat.*|vgk|vanguard.*|faceit.*|bedaisy|battleye.*|ricochet.*|randgrid|atvi.*|eseadriver.*|xhunter1|hoyokprotect.*)$'
    $drvDispPattern = '(?i)(easy\s*anti-?cheat|vanguard|battleye|faceit|ricochet|ea\s*anticheat)'

    $activeProcs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match $procPattern })
    if ($activeProcs.Count -gt 0) {
        $list = ($activeProcs | ForEach-Object { "$($_.ProcessName) (PID $($_.Id))" }) -join ', '
        throw "ABORTED: Close all games and anti-cheat processes before modifying or removing PawnIO: $list"
    }

    $drivers = [System.ServiceProcess.ServiceController]::GetDevices()
    $activeDrvs = @($drivers | Where-Object {
        ($_.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Running -or
         $_.Status -eq [System.ServiceProcess.ServiceControllerStatus]::StartPending) -and (
            ($_.ServiceName -match $drvNamePattern) -or ($_.DisplayName -match $drvDispPattern)
        )
    })
    if ($activeDrvs.Count -gt 0) {
        $list = ($activeDrvs | ForEach-Object { "$($_.ServiceName) [Status=$($_.Status)]" }) -join ', '
        throw "ABORTED: Active anti-cheat kernel driver detected; close games/anti-cheat first: $list"
    }
}

function Get-PawnIoPublishedOemInfs {
    $results = New-Object System.Collections.Generic.List[string]
    $lines = @(& pnputil.exe /enum-drivers 2>$null)
    $pubName = ""
    $origName = ""
    $provider = ""

    foreach ($ln in ($lines + "")) {
        if ([string]::IsNullOrWhiteSpace($ln)) {
            if ($pubName -match '(?i)^oem\d+\.inf$' -and
                $origName -match '(?i)^pawnio\.inf$' -and
                $provider -match '(?i)^namazso$') {
                $results.Add($pubName)
            }
            $pubName = ""; $origName = ""; $provider = ""
            continue
        }
        if ($ln -match '^\s*Published Name\s*:\s*(\S+)\s*$') { $pubName = $Matches[1].Trim() }
        elseif ($ln -match '^\s*Original Name\s*:\s*(\S+)\s*$') { $origName = $Matches[1].Trim() }
        elseif ($ln -match '^\s*Provider Name\s*:\s*(.+?)\s*$') { $provider = $Matches[1].Trim() }
    }
    return @($results | Sort-Object -Unique)
}

function Get-PawnIoRollbackReport {
    $sysPath     = Join-Path $env:SystemRoot "System32\drivers\PawnIO.sys"
    $dsMatches   = @(Get-ChildItem -Path (Join-Path $env:SystemRoot "System32\DriverStore\FileRepository") -Directory -Filter "pawnio.inf_*" -ErrorAction SilentlyContinue)
    $oemInfs     = @(Get-PawnIoPublishedOemInfs)
    $pnpDevs     = @(Get-PnpDevice -ErrorAction SilentlyContinue | Where-Object { $_.FriendlyName -match '(?i)pawnio' -or $_.InstanceId -match '(?i)pawnio' })
    $dirPath     = Join-Path $env:ProgramFiles "PawnIO"
    $uninstKey   = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PawnIO"
    $uninstKey32 = "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\PawnIO"
    $svcRegKey   = "HKLM:\SYSTEM\CurrentControlSet\Services\PawnIO"
    $svcObj      = Get-Service -Name "PawnIO" -ErrorAction SilentlyContinue
    $drvObj      = @([System.ServiceProcess.ServiceController]::GetDevices() | Where-Object { $_.ServiceName -ieq "PawnIO" })
    $drvImgPath  = "None"
    if (Test-Path -LiteralPath $svcRegKey) {
        $regProps = Get-ItemProperty -LiteralPath $svcRegKey -ErrorAction SilentlyContinue
        if ($null -ne $regProps -and $null -ne $regProps.PSObject.Properties["ImagePath"]) {
            $rawImg = [string]$regProps.ImagePath
            $cleanImg = $rawImg.Trim([char]0).Trim()
            if (-not [string]::IsNullOrWhiteSpace($cleanImg)) {
                $drvImgPath = $cleanImg
            }
        }
    }

    [pscustomobject]@{
        LegacyDriverSysExists  = (Test-Path -LiteralPath $sysPath)
        DriverStorePackages    = $dsMatches.Count
        PublishedOemInfs       = if ($oemInfs.Count -gt 0) { $oemInfs -join ', ' } else { "None" }
        PnpDevicesPresent      = $pnpDevs.Count
        ProgramDirExists       = (Test-Path -LiteralPath $dirPath)
        UninstallRegKey        = (Test-Path -LiteralPath $uninstKey) -or (Test-Path -LiteralPath $uninstKey32)
        ServiceRegistryExists  = (Test-Path -LiteralPath $svcRegKey)
        ServiceInstalled       = ($null -ne $svcObj)
        ServiceStatus          = if ($svcObj) { $svcObj.Status.ToString() } else { "NotInstalled" }
        KernelDriverEntry      = ($drvObj.Count -gt 0)
        KernelDriverPath       = $drvImgPath
        CleanAndRemoved        = (-not (Test-Path -LiteralPath $sysPath)) -and ($dsMatches.Count -eq 0) -and ($oemInfs.Count -eq 0) -and ($pnpDevs.Count -eq 0) -and (-not (Test-Path -LiteralPath $dirPath)) -and (-not (Test-Path -LiteralPath $uninstKey)) -and (-not (Test-Path -LiteralPath $uninstKey32)) -and (-not (Test-Path -LiteralPath $svcRegKey)) -and ($null -eq $svcObj) -and ($drvObj.Count -eq 0)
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
    throw "Full PawnIO uninstall or residual cleanup requires Administrator privileges. Re-run in an elevated PowerShell window or use -CheckOnly."
}

Assert-NoGamesOrAntiCheat

$expectedSignerThumb = "F380DCC9F706E2756A5047B832FFE719E1BC35F5"
$expectedSetupSha256 = "1F519A22E47187F70A1379A48CA604981C4FCF694F4E65B734AAA74A9FBA3032"
$officialUninst      = Join-Path $env:ProgramFiles "PawnIO\uninstall.exe"
$rebootRequired      = $false

# Step 1: Run official verified PawnIO uninstaller whenever installed user-mode uninstaller or PnP device is present
if ($before.ProgramDirExists -or $before.UninstallRegKey -or $before.PnpDevicesPresent -gt 0 -or $before.ServiceStatus -eq 'Running') {
    if (Test-Path -LiteralPath $officialUninst -PathType Leaf) {
        Assert-NoReparsePoint $officialUninst
        $uSig = Get-AuthenticodeSignature -LiteralPath $officialUninst
        if ($uSig.Status -ne "Valid" -or $null -eq $uSig.SignerCertificate -or $uSig.SignerCertificate.Thumbprint -ne $expectedSignerThumb) {
            throw "ABORTED: '$officialUninst' failed Authenticode verification (Status=$($uSig.Status))."
        }
        Write-Host "Running verified official PawnIO uninstaller: $officialUninst -uninstall -silent"
        $p = Start-Process -FilePath $officialUninst -ArgumentList "-uninstall", "-silent" -Wait -PassThru
        Write-Host "Official uninstaller exit code: $($p.ExitCode) (0 = success, 3010 = reboot required to finalize removal)"
        if ($p.ExitCode -eq 3010) {
            Write-Host "REBOOT_REQUIRED (ExitCode=3010): Stopping safely without forcing sc.exe delete or pnputil before reboot."
            $rebootRequired = $true
        } elseif ($p.ExitCode -ne 0) {
            throw "Official PawnIO uninstaller failed with unexpected exit code $($p.ExitCode)."
        } else {
            Start-Sleep -Seconds 2
        }
    } elseif (-not [string]::IsNullOrWhiteSpace($FallbackSetupExe) -and (Test-Path -LiteralPath $FallbackSetupExe -PathType Leaf)) {
        Assert-NoReparsePoint $FallbackSetupExe
        $vaultDir = Join-Path (Join-Path $env:SystemRoot "Temp") ("PCDX_UninstVault_" + [Guid]::NewGuid().ToString("N"))
        try {
            New-Item -ItemType Directory -Path $vaultDir -Force | Out-Null
            Assert-NoReparsePoint $vaultDir
            & icacls.exe $vaultDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "ABORTED: icacls.exe failed locking uninstall vault '$vaultDir' ($LASTEXITCODE)."
            }
            $vaultSetup = Join-Path $vaultDir "PawnIO_setup.exe"
            Copy-Item -LiteralPath $FallbackSetupExe -Destination $vaultSetup -Force
            Assert-NoReparsePoint $vaultSetup

            $fHash = (Get-FileHash -LiteralPath $vaultSetup -Algorithm SHA256).Hash
            $fSig  = Get-AuthenticodeSignature -LiteralPath $vaultSetup
            if ($fHash -ne $expectedSetupSha256) {
                throw "ABORTED: Locked FallbackSetupExe SHA-256 mismatch ($fHash != $expectedSetupSha256)."
            }
            if ($fSig.Status -ne "Valid" -or $null -eq $fSig.SignerCertificate -or $fSig.SignerCertificate.Thumbprint -ne $expectedSignerThumb) {
                throw "ABORTED: Locked FallbackSetupExe failed Authenticode verification (Status=$($fSig.Status))."
            }
            Write-Host "Running locked verified PawnIO_setup.exe uninstaller from vault: $vaultSetup -uninstall -silent"
            $p = Start-Process -FilePath $vaultSetup -ArgumentList "-uninstall", "-silent" -Wait -PassThru
            Write-Host "Setup uninstaller exit code: $($p.ExitCode) (0 = success, 3010 = reboot required to finalize removal)"
            if ($p.ExitCode -eq 3010) {
                Write-Host "REBOOT_REQUIRED (ExitCode=3010): Stopping safely without forcing sc.exe delete or pnputil before reboot."
                $rebootRequired = $true
            } elseif ($p.ExitCode -ne 0) {
                throw "PawnIO_setup.exe uninstaller failed with unexpected exit code $($p.ExitCode)."
            } else {
                Start-Sleep -Seconds 2
            }
        } finally {
            if (Test-Path -LiteralPath $vaultDir) {
                Remove-Item -LiteralPath $vaultDir -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    } elseif (-not $PurgeResidualDriverStore) {
        throw "Official PawnIO uninstaller not found at '$officialUninst'. Pass -FallbackSetupExe <verified PawnIO_setup.exe> or -PurgeResidualDriverStore (if only stopped residual entries remain)."
    }
}

# Step 2: Optional safe removal of inert residual DriverStore OEM package & stopped service (official Microsoft inbox tools ONLY)
if (-not $rebootRequired -and $PurgeResidualDriverStore) {
    $mid = Get-PawnIoRollbackReport
    if ($mid.ServiceStatus -eq 'Running' -or $mid.PnpDevicesPresent -gt 0) {
        throw "ABORTED: PawnIO is still Running or has an active PnP device; run the official PawnIO uninstaller first."
    }

    $oemList = @(Get-PawnIoPublishedOemInfs)
    foreach ($oem in $oemList) {
        Write-Host "Removing inert staged DriverStore package via official pnputil: pnputil.exe /delete-driver $oem /uninstall"
        & pnputil.exe /delete-driver $oem /uninstall
        if ($LASTEXITCODE -eq 3010) {
            Write-Host "REBOOT_REQUIRED (ExitCode=3010) from pnputil /delete-driver $oem /uninstall."
            $rebootRequired = $true
            break
        } elseif ($LASTEXITCODE -ne 0) {
            throw "pnputil /delete-driver $oem /uninstall failed with exit code $LASTEXITCODE"
        }
    }

    if (-not $rebootRequired) {
        $svcNow = Get-Service -Name "PawnIO" -ErrorAction SilentlyContinue
        if ($null -ne $svcNow) {
            if ($svcNow.Status -ne 'Stopped') {
                throw "ABORTED: Refusing sc.exe delete because PawnIO service is '$($svcNow.Status)' (expected Stopped)."
            }
            Write-Host "Removing stopped residual PawnIO service via official sc.exe delete PawnIO..."
            & sc.exe delete PawnIO
            if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 1072) {
                throw "sc.exe delete PawnIO failed with exit code $LASTEXITCODE"
            }
        }
        Start-Sleep -Seconds 1
    }
}

Write-Host "`n=== POST-UNINSTALL VERIFICATION ==="
$after = Get-PawnIoRollbackReport
$after | Format-List

# Verify host Windows security settings & stable V6.15.8 were NOT touched
$dg  = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -ErrorAction SilentlyContinue
$sb  = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -ErrorAction SilentlyContinue).UEFISecureBootEnabled
$vdb = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' -ErrorAction SilentlyContinue).VulnerableDriverBlocklistEnable
$mp  = Get-MpComputerStatus -ErrorAction SilentlyContinue
if ($dg) {
    $mpRtp = if ($mp) { $mp.RealTimeProtectionEnabled } else { "Unknown" }
    $mpTamper = if ($mp) { $mp.IsTamperProtected } else { "Unknown" }
    Write-Host "Host Security Check: VBS=$($dg.VirtualizationBasedSecurityStatus) | HVCI_Services=$(@($dg.SecurityServicesRunning) -join ',') | CodeIntegrity=$($dg.CodeIntegrityPolicyEnforcementStatus) | SecureBoot=$sb | VulnDrvBlocklist=$vdb | DefenderRTP=$mpRtp | TamperProtection=$mpTamper"
}
$v6158Exe = Join-Path (Split-Path -Parent $PSScriptRoot) "dist\PCDetectiveX_V6158\pc-detective-x.exe"
if (Test-Path -LiteralPath $v6158Exe) {
    $h = (Get-FileHash -LiteralPath $v6158Exe -Algorithm SHA256).Hash
    Write-Host "V6.15.8 Stable EXE : $h (Expected: EFDE919A6ACAB89F42B01F44855903F827C3A1936539CE8F2258CD4DA338A4A6)"
}

if ($rebootRequired) {
    Write-Warning "REBOOT REQUIRED (ExitCode=3010) to finalize PawnIO removal cleanly."
    exit 3010
}

if (-not $after.CleanAndRemoved) {
    Write-Warning "Residual PawnIO DriverStore/service artifacts remain. After closing all games/anti-cheat, run elevated with -PurgeResidualDriverStore (or reboot if exit code 3010 was returned) and re-verify with -CheckOnly."
    exit 1
}

Write-Host "ROLLBACK VERIFIED: PawnIO service, DriverStore package, driver file, directory, and uninstall keys are 100% removed."
