<#
.SYNOPSIS
    Offline AST + 29-scenario failure-injection & real Stage 2 regression suite for controlled_broker_install_tx.ps1
    and controlled_broker_uninstall_tx.ps1. Zero UAC, zero SCM/driver/Windows mutations.
#>
[CmdletBinding()]
param(
    [string]$StageDir = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot  = Split-Path -Parent $PSScriptRoot
$Scripts   = @(
    (Join-Path $RepoRoot "scripts\manage_thermal_broker_service.ps1"),
    (Join-Path $RepoRoot "scripts\uninstall_pawnio_rollback.ps1"),
    (Join-Path $RepoRoot "scripts\controlled_broker_install_tx.ps1"),
    (Join-Path $RepoRoot "scripts\controlled_broker_uninstall_tx.ps1"),
    (Join-Path $RepoRoot "scripts\package_exp_broker_installer.ps1"),
    (Join-Path $RepoRoot "scripts\run_rc3_post_gaming_validation.ps1")
)
$InstallTx = Join-Path $RepoRoot "scripts\controlled_broker_install_tx.ps1"
$UninstTx  = Join-Path $RepoRoot "scripts\controlled_broker_uninstall_tx.ps1"
if ([string]::IsNullOrWhiteSpace($StageDir)) {
    $rc3Stage = Join-Path $RepoRoot "dist\PCDetectiveX_617_EXP_RC3_STAGE"
    $rc2Stage = Join-Path $RepoRoot "dist\PCDetectiveX_617_EXP_RC2_STAGE"
    $StageDir = if (Test-Path -LiteralPath $rc3Stage -PathType Container) { $rc3Stage } else { $rc2Stage }
}

Write-Output "=== 1. POWERSHELL AST SYNTAX VALIDATION (6 SCRIPTS) ==="
foreach ($s in $Scripts) {
    $tokens = $null; $errs = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($s, [ref]$tokens, [ref]$errs)
    if ($errs -and $errs.Count -gt 0) {
        $errs | Format-List
        throw "AST syntax errors in $s"
    }
    $h = (Get-FileHash -LiteralPath $s -Algorithm SHA256).Hash
    Write-Output "PASS AST: $(Split-Path -Leaf $s) ($h)"
}

$SimRoot = Join-Path ([IO.Path]::GetTempPath()) ("PCDX_TxSimSuite_" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $SimRoot -Force | Out-Null

function Invoke-InstallSim {
    param(
        [string]$CaseName,
        [string]$Inject,
        [switch]$PreExistingPawnIO
    )
    $caseDir = Join-Path $SimRoot $CaseName
    New-Item -ItemType Directory -Path $caseDir -Force | Out-Null
    $argList = @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $InstallTx,
        "-StageDir", $StageDir,
        "-AuditLogDir", $caseDir,
        "-SimulateOnly",
        "-InjectFailureAt", $Inject
    )
    if ($PreExistingPawnIO) { $argList += "-SimulatedPreExistingPawnIO" }
    $p = Start-Process -FilePath "powershell.exe" -ArgumentList $argList -NoNewWindow -Wait -PassThru
    $jsonPath = Join-Path $caseDir "sim_result.json"
    if (-not (Test-Path -LiteralPath $jsonPath)) {
        throw "[$CaseName] Missing sim_result.json (ExitCode=$($p.ExitCode))"
    }
    $res = Get-Content -LiteralPath $jsonPath -Raw | ConvertFrom-Json
    $log = Get-Content -LiteralPath $res.AuditLogPath -Raw
    return [pscustomobject]@{
        ExitCode = $p.ExitCode
        Result   = $res
        Log      = $log
    }
}

function Invoke-UninstallSim {
    param(
        [string]$CaseName,
        [string]$Inject
    )
    $caseDir = Join-Path $SimRoot $CaseName
    New-Item -ItemType Directory -Path $caseDir -Force | Out-Null
    $argList = @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $UninstTx,
        "-StageDir", $StageDir,
        "-AuditLogDir", $caseDir,
        "-SimulateOnly",
        "-InjectFailureAt", $Inject
    )
    $p = Start-Process -FilePath "powershell.exe" -ArgumentList $argList -NoNewWindow -Wait -PassThru
    $jsonPath = Join-Path $caseDir "sim_uninstall_result.json"
    if (-not (Test-Path -LiteralPath $jsonPath)) {
        throw "[$CaseName] Missing sim_uninstall_result.json (ExitCode=$($p.ExitCode))"
    }
    $res = Get-Content -LiteralPath $jsonPath -Raw | ConvertFrom-Json
    $log = Get-Content -LiteralPath $res.AuditLogPath -Raw
    return [pscustomobject]@{
        ExitCode = $p.ExitCode
        Result   = $res
        Log      = $log
    }
}

function Assert-True {
    param([bool]$Cond, [string]$Msg)
    if (-not $Cond) { throw "ASSERTION FAILED: $Msg" }
}

try {
    Write-Output "`n=== 2. FAILURE-INJECTION, REAL STAGE 2 VAULT, & ROLLBACK TESTS (29 SCENARIOS) ==="

    # 1. ActiveGameOrAC
    $r = Invoke-InstallSim "01_ActiveGameOrAC" "ActiveGameOrAC"
    Assert-True ($r.ExitCode -eq 1) "01 exit=1 (got $($r.ExitCode))"
    Assert-True (-not $r.Result.SimState.PawnIoPresent) "01 PawnIoPresent=false"
    Assert-True (-not $r.Result.SimState.BrokerPresent) "01 BrokerPresent=false"
    Assert-True ($r.Result.SimState.VaultDeleted) "01 VaultDeleted=true"
    Assert-True ($r.Log -match "Simulated active game/anti-cheat") "01 log message"
    Write-Output "PASS [01/29] ActiveGameOrAC -> aborted immediately in Stage 0"

    # 2. ReparseSource
    $r = Invoke-InstallSim "02_ReparseSource" "ReparseSource"
    Assert-True ($r.ExitCode -eq 1) "02 exit=1"
    Assert-True (-not $r.Result.SimState.PawnIoPresent) "02 PawnIoPresent=false"
    Assert-True (-not $r.Result.SimState.BrokerPresent) "02 BrokerPresent=false"
    Assert-True ($r.Result.SimState.VaultDeleted) "02 VaultDeleted=true"
    Assert-True ($r.Log -match "Reparse point") "02 log message"
    Write-Output "PASS [02/29] ReparseSource -> blocked before vault copy"

    # 3. TamperManageScript (+ detailed stack trace verification)
    $r = Invoke-InstallSim "03_TamperManageScript" "TamperManageScript"
    Assert-True ($r.ExitCode -eq 1) "03 exit=1"
    Assert-True (-not $r.Result.SimState.PawnIoPresent) "03 PawnIoPresent=false"
    Assert-True ($r.Result.SimState.VaultDeleted) "03 VaultDeleted=true"
    Assert-True ($r.Log -match "Locked manage_thermal_broker_service\.ps1 SHA-256 mismatch") "03 hash check"
    Assert-True ($r.Log -match "Exception Type\s*:") "03 exception type logged"
    Assert-True ($r.Log -match "Error Location\s*:.*:Line \d+") "03 line number logged"
    Assert-True ($r.Log -match "Failing Line\s*:") "03 failing line logged"
    Assert-True ($r.Log -match "ScriptStackTrace\s*:") "03 stack trace logged"
    Write-Output "PASS [03/29] TamperManageScript -> caught on locked vault copy + detailed stack trace"

    # 4. TamperRollbackScript
    $r = Invoke-InstallSim "04_TamperRollbackScript" "TamperRollbackScript"
    Assert-True ($r.ExitCode -eq 1) "04 exit=1"
    Assert-True (-not $r.Result.SimState.PawnIoPresent) "04 PawnIoPresent=false"
    Assert-True ($r.Result.SimState.VaultDeleted) "04 VaultDeleted=true"
    Assert-True ($r.Log -match "Locked uninstall_pawnio_rollback\.ps1 SHA-256 mismatch") "04 hash check"
    Write-Output "PASS [04/29] TamperRollbackScript -> caught on locked vault copy before execution"

    # 5. TamperBrokerExe
    $r = Invoke-InstallSim "05_TamperBrokerExe" "TamperBrokerExe"
    Assert-True ($r.ExitCode -eq 1) "05 exit=1"
    Assert-True (-not $r.Result.SimState.PawnIoPresent) "05 PawnIoPresent=false"
    Assert-True ($r.Result.SimState.VaultDeleted) "05 VaultDeleted=true"
    Assert-True ($r.Log -match "Locked pcdx-thermal-broker\.exe SHA-256 mismatch") "05 hash check"
    Write-Output "PASS [05/29] TamperBrokerExe -> caught before any driver installation"

    # 6. TamperPawnIoSetup
    $r = Invoke-InstallSim "06_TamperPawnIoSetup" "TamperPawnIoSetup"
    Assert-True ($r.ExitCode -eq 1) "06 exit=1"
    Assert-True (-not $r.Result.SimState.PawnIoPresent) "06 PawnIoPresent=false"
    Assert-True ($r.Result.SimState.VaultDeleted) "06 VaultDeleted=true"
    Assert-True ($r.Log -match "Locked PawnIO_setup\.exe SHA-256 mismatch") "06 hash check"
    Write-Output "PASS [06/29] TamperPawnIoSetup -> caught before PawnIO execution"

    # 7. PawnIoExit3010
    $r = Invoke-InstallSim "07_PawnIoExit3010" "PawnIoExit3010"
    Assert-True ($r.ExitCode -eq 3010) "07 exit=3010 (got $($r.ExitCode))"
    Assert-True ($r.Result.RebootRequired) "07 RebootRequired=true"
    Assert-True ($r.Result.SimState.PawnIoPendingReboot) "07 PawnIoPendingReboot=true"
    Assert-True (-not $r.Result.SimState.BrokerPresent) "07 BrokerPresent=false"
    Assert-True (@($r.Result.RollbackActions).Count -eq 0) "07 RollbackActions=0"
    Assert-True ($r.Result.SimState.VaultDeleted) "07 VaultDeleted=true"
    Assert-True ($r.Log -match "REBOOT_REQUIRED \(3010\)") "07 REBOOT_REQUIRED message"
    Assert-True ($r.Log -notmatch "STAGE R: TRANSACTIONAL ROLLBACK") "07 skipped destructive rollback on 3010"
    Write-Output "PASS [07/29] PawnIoExit3010 -> stopped with code 3010 before broker install"

    # 8. PawnIoExitFail (fresh)
    $r = Invoke-InstallSim "08_PawnIoExitFail" "PawnIoExitFail"
    Assert-True ($r.ExitCode -eq 1) "08 exit=1"
    Assert-True ($r.Result.PawnIoInstalledByThisRun) "08 PawnIoInstalledByThisRun=true"
    Assert-True (-not $r.Result.SimState.PawnIoPresent) "08 partial PawnIO cleaned up"
    Assert-True (-not $r.Result.SimState.BrokerPresent) "08 BrokerPresent=false"
    Assert-True (@($r.Result.RollbackActions) -contains "Uninstalled newly installed PawnIO") "08 rollback log"
    Assert-True ($r.Result.SimState.VaultDeleted) "08 VaultDeleted=true"
    Write-Output "PASS [08/29] PawnIoExitFail (fresh) -> rolled back partial PawnIO"

    # 9. PawnIoVerifyFail (fresh)
    $r = Invoke-InstallSim "09_PawnIoVerifyFail" "PawnIoVerifyFail"
    Assert-True ($r.ExitCode -eq 1) "09 exit=1"
    Assert-True (-not $r.Result.SimState.PawnIoPresent) "09 newly installed PawnIO rolled back"
    Assert-True (-not $r.Result.SimState.BrokerPresent) "09 BrokerPresent=false"
    Assert-True (@($r.Result.RollbackActions) -contains "Uninstalled newly installed PawnIO") "09 rollback log"
    Assert-True ($r.Result.SimState.VaultDeleted) "09 VaultDeleted=true"
    Write-Output "PASS [09/29] PawnIoVerifyFail (fresh) -> rolled back newly installed PawnIO"

    # 10. BrokerInstallFail with PreExistingPawnIO=false
    $r = Invoke-InstallSim "10_BrokerInstallFail_Fresh" "BrokerInstallFail"
    Assert-True ($r.ExitCode -eq 1) "10 exit=1"
    Assert-True (-not $r.Result.SimState.BrokerPresent) "10 BrokerPresent=false"
    Assert-True (-not $r.Result.SimState.PawnIoPresent) "10 fresh PawnIO rolled back"
    Assert-True (@($r.Result.RollbackActions) -contains "Uninstalled PcdxThermalBroker (partial/this run)") "10 broker rollback"
    Assert-True (@($r.Result.RollbackActions) -contains "Uninstalled newly installed PawnIO") "10 PawnIO rollback"
    Assert-True ($r.Result.SimState.VaultDeleted) "10 VaultDeleted=true"
    Write-Output "PASS [10/29] BrokerInstallFail (fresh) -> rolled back BOTH broker and PawnIO"

    # 11. BrokerInstallFail with PreExistingPawnIO=true
    $r = Invoke-InstallSim "11_BrokerInstallFail_PreExistingPawnIO" "BrokerInstallFail" -PreExistingPawnIO
    Assert-True ($r.ExitCode -eq 1) "11 exit=1"
    Assert-True ($r.Result.PreExistingPawnIO) "11 PreExistingPawnIO=true"
    Assert-True (-not $r.Result.SimState.BrokerPresent) "11 BrokerPresent=false"
    Assert-True ($r.Result.SimState.PawnIoPresent) "11 pre-existing PawnIO PRESERVED!"
    Assert-True ($r.Result.SimState.PawnIoRunning) "11 pre-existing PawnIO still running!"
    Assert-True (@($r.Result.RollbackActions) -contains "Preserved pre-existing PawnIO") "11 preserve action"
    Assert-True ($r.Log -match "ROLLBACK_GUARD: Pre-existing PawnIO preserved untouched\.") "11 ROLLBACK_GUARD log"
    Assert-True ($r.Result.SimState.VaultDeleted) "11 VaultDeleted=true"
    Write-Output "PASS [11/29] BrokerInstallFail (pre-existing PawnIO) -> removed partial broker & PRESERVED PawnIO"

    # 12. PostVerifyFail (fresh)
    $r = Invoke-InstallSim "12_PostVerifyFail" "PostVerifyFail"
    Assert-True ($r.ExitCode -eq 1) "12 exit=1"
    Assert-True (-not $r.Result.SimState.BrokerPresent) "12 BrokerPresent=false"
    Assert-True (-not $r.Result.SimState.PawnIoPresent) "12 PawnIoPresent=false"
    Assert-True ($r.Result.RollbackActions.Count -eq 2) "12 two rollback actions"
    Assert-True ($r.Result.RollbackActions[0] -eq "Uninstalled PcdxThermalBroker (partial/this run)") "12 reverse order #1"
    Assert-True ($r.Result.RollbackActions[1] -eq "Uninstalled newly installed PawnIO") "12 reverse order #2"
    Assert-True ($r.Result.SimState.VaultDeleted) "12 VaultDeleted=true"
    Write-Output "PASS [12/29] PostVerifyFail -> reverse-order full rollback to clean state"

    # 13. Install HappyPath
    $r = Invoke-InstallSim "13_HappyPath" "None"
    Assert-True ($r.ExitCode -eq 0) "13 exit=0 (got $($r.ExitCode))"
    Assert-True ($r.Result.SimState.PawnIoPresent -and $r.Result.SimState.PawnIoRunning) "13 PawnIO present/running"
    Assert-True ($r.Result.SimState.BrokerPresent) "13 Broker present"
    Assert-True ($r.Result.SimState.VaultDeleted) "13 VaultDeleted=true"
    Assert-True ($r.Log -match "TRANSACTION COMMITTED SUCCESSFULLY\.") "13 commit log"
    Write-Output "PASS [13/29] HappyPath -> verified vault commit & audit log"

    # 14. UninstallTx checks (ActiveGameOrAC, TamperRollbackScript, Exit3010, Clean)
    $u1 = Invoke-UninstallSim "14a_Uninst_AC" "ActiveGameOrAC"
    Assert-True ($u1.ExitCode -eq 1 -and (-not $u1.Result.RemovedCleanly) -and $u1.Result.VaultDeleted) "14a AC blocked"
    $u2 = Invoke-UninstallSim "14b_Uninst_Tamper" "TamperRollbackScript"
    Assert-True ($u2.ExitCode -eq 1 -and (-not $u2.Result.RemovedCleanly) -and $u2.Result.VaultDeleted) "14b tamper blocked"
    $u3 = Invoke-UninstallSim "14c_Uninst_3010" "Exit3010"
    Assert-True ($u3.ExitCode -eq 3010 -and $u3.Result.VaultDeleted) "14c 3010 preserved"
    $u4 = Invoke-UninstallSim "14d_Uninst_OK" "None"
    Assert-True ($u4.ExitCode -eq 0 -and $u4.Result.RemovedCleanly -and $u4.Result.VaultDeleted) "14d clean uninstall"
    Write-Output "PASS [14/29] UninstallTx -> AC block, tamper block, 3010 handling, and clean path all PASS"

    # 15. REAL (Non-Mocked) Stage 2 Preflight for Install (omitting -ScriptsDir and -SimulateOnly!)
    $case15 = Join-Path $SimRoot "15_RealStage2_Install"
    New-Item -ItemType Directory -Path $case15 -Force | Out-Null
    $p15 = Start-Process -FilePath "powershell.exe" -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $InstallTx,
        "-StageDir", $StageDir,
        "-AuditLogDir", $case15,
        "-PreflightStage2Only"
    ) -NoNewWindow -Wait -PassThru
    $res15 = Get-Content -LiteralPath (Join-Path $case15 "sim_result.json") -Raw | ConvertFrom-Json
    $log15 = Get-Content -LiteralPath $res15.AuditLogPath -Raw
    Assert-True ($p15.ExitCode -eq 0) "15 real Stage 2 preflight exit=0 (got $($p15.ExitCode))"
    Assert-True ($res15.PreflightPassed) "15 PreflightPassed=true"
    Assert-True ($res15.VaultAclProtected) "15 VaultAclProtected=true"
    Assert-True ($res15.SimState.VaultDeleted) "15 VaultDeleted=true"
    Assert-True ($res15.ResolvedScriptsDir -ieq (Join-Path $RepoRoot "scripts")) "15 ResolvedScriptsDir=$($res15.ResolvedScriptsDir)"
    Assert-True ($log15 -match "All 5 locked vault artifacts passed SHA-256 \+ Authenticode verification\.") "15 SHA256/Sig log"
    Assert-True ($log15 -match "PREFLIGHT_STAGE2_VERIFIED") "15 verified log"
    Write-Output "PASS [15/29] RealStage2Preflight_Install -> default PSScriptRoot + real icacls + real Get-Acl + real SHA-256/Sig"

    # 16. REAL (Non-Mocked) Stage 2 Preflight for Uninstall (omitting -ScriptsDir and -SimulateOnly!)
    $case16 = Join-Path $SimRoot "16_RealStage2_Uninstall"
    New-Item -ItemType Directory -Path $case16 -Force | Out-Null
    $p16 = Start-Process -FilePath "powershell.exe" -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $UninstTx,
        "-StageDir", $StageDir,
        "-AuditLogDir", $case16,
        "-PreflightStage2Only"
    ) -NoNewWindow -Wait -PassThru
    $res16 = Get-Content -LiteralPath (Join-Path $case16 "sim_uninstall_result.json") -Raw | ConvertFrom-Json
    $log16 = Get-Content -LiteralPath $res16.AuditLogPath -Raw
    Assert-True ($p16.ExitCode -eq 0) "16 real uninstall Stage 2 preflight exit=0 (got $($p16.ExitCode))"
    Assert-True ($res16.PreflightPassed) "16 PreflightPassed=true"
    Assert-True ($res16.VaultAclProtected) "16 VaultAclProtected=true"
    Assert-True ($res16.VaultDeleted) "16 VaultDeleted=true"
    Assert-True ($res16.ResolvedScriptsDir -ieq (Join-Path $RepoRoot "scripts")) "16 ResolvedScriptsDir=$($res16.ResolvedScriptsDir)"
    Assert-True ($log16 -match "PREFLIGHT_UNINSTALL_STAGE2_VERIFIED") "16 verified log"
    Write-Output "PASS [16/29] RealStage2Preflight_Uninstall -> default PSScriptRoot + real icacls + real SHA-256/Sig"

    # 17. REAL NTFS Junction Rejection in Stage 2 (no mocks!)
    $juncTarget = Join-Path $SimRoot "17_junction_target"
    $juncStage  = Join-Path $SimRoot "17_junction_stage"
    $juncLink   = Join-Path $juncStage "tools\PawnIO"
    $case17     = Join-Path $SimRoot "17_RealNtfsJunction"
    New-Item -ItemType Directory -Path (Join-Path $juncTarget "modules") -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $juncStage "tools") -Force | Out-Null
    New-Item -ItemType Directory -Path $case17 -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $StageDir "pcdx-thermal-broker.exe") -Destination (Join-Path $juncStage "pcdx-thermal-broker.exe") -Force
    Copy-Item -LiteralPath (Join-Path $StageDir "tools\PawnIO\PawnIO_setup.exe") -Destination (Join-Path $juncTarget "PawnIO_setup.exe") -Force
    Copy-Item -LiteralPath (Join-Path $StageDir "tools\PawnIO\modules\IntelMSR.bin") -Destination (Join-Path $juncTarget "modules\IntelMSR.bin") -Force
    & cmd.exe /c "mklink /J `"$juncLink`" `"$juncTarget`"" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed creating real NTFS junction '$juncLink'" }
    try {
        $p17 = Start-Process -FilePath "powershell.exe" -ArgumentList @(
            "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $InstallTx,
            "-StageDir", $juncStage,
            "-AuditLogDir", $case17,
            "-PreflightStage2Only"
        ) -NoNewWindow -Wait -PassThru
        $res17 = Get-Content -LiteralPath (Join-Path $case17 "sim_result.json") -Raw | ConvertFrom-Json
        $log17 = Get-Content -LiteralPath $res17.AuditLogPath -Raw
        Assert-True ($p17.ExitCode -eq 1) "17 real NTFS junction rejected exit=1 (got $($p17.ExitCode))"
        Assert-True (-not $res17.PreflightPassed) "17 PreflightPassed=false"
        Assert-True ($log17 -match "SECURITY ABORT: Reparse point / junction detected") "17 reparse detection logged"
        Assert-True ($log17 -match "Error Location\s*:.*:Line \d+") "17 exception line number logged"
        Assert-True ($log17 -match "ScriptStackTrace\s*:") "17 stack trace logged"
        Write-Output "PASS [17/29] RealNtfsJunction_ReparseRejection -> real mklink /J junction blocked cleanly"
    }
    finally {
        if (Test-Path -LiteralPath $juncLink) {
            & cmd.exe /c "rmdir `"$juncLink`"" | Out-Null
        }
    }

    # 18. Fresh HappyPath receipt & TxNonce status JSON (PawnIoInstalledByPcdx=true)
    $case18 = Join-Path $SimRoot "18_FreshReceipt_TxNonce"
    New-Item -ItemType Directory -Path $case18 -Force | Out-Null
    $p18 = Start-Process -FilePath "powershell.exe" -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $InstallTx,
        "-StageDir", $StageDir, "-AuditLogDir", $case18, "-TxNonce", "inst_case18_nonce", "-SimulateOnly"
    ) -NoNewWindow -Wait -PassThru
    $res18 = Get-Content -LiteralPath (Join-Path $case18 "sim_result.json") -Raw | ConvertFrom-Json
    $rec18 = Get-Content -LiteralPath (Join-Path $case18 "broker_install_receipt.json") -Raw | ConvertFrom-Json
    $st18  = Get-Content -LiteralPath (Join-Path $case18 "tx_status_inst_case18_nonce.json") -Raw | ConvertFrom-Json
    Assert-True ($p18.ExitCode -eq 0 -and $res18.PawnIoInstalledByPcdx -and (-not $res18.PawnIoPreExisting)) "18 result ownership"
    Assert-True ($rec18.PawnIoInstalledByPcdx -and (-not $rec18.PawnIoPreExisting) -and $rec18.BrokerInstalledByPcdx) "18 receipt JSON"
    Assert-True ($st18.TxNonce -eq "inst_case18_nonce" -and $st18.ExitCode -eq 0 -and $st18.BrokerInstalled) "18 tx_status JSON"
    Write-Output "PASS [18/29] FreshReceipt_TxNonce -> ownership receipt & TxNonce status JSON verified"

    # 19. Install with PreExistingPawnIO (unowned) -> PawnIoPreExisting=true, PawnIoInstalledByPcdx=false
    $case19 = Join-Path $SimRoot "19_PreExistingPawnIo_Receipt"
    New-Item -ItemType Directory -Path $case19 -Force | Out-Null
    $p19 = Start-Process -FilePath "powershell.exe" -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $InstallTx,
        "-StageDir", $StageDir, "-AuditLogDir", $case19, "-TxNonce", "inst_case19_nonce",
        "-SimulateOnly", "-SimulatedPreExistingPawnIO"
    ) -NoNewWindow -Wait -PassThru
    $rec19 = Get-Content -LiteralPath (Join-Path $case19 "broker_install_receipt.json") -Raw | ConvertFrom-Json
    Assert-True ($p19.ExitCode -eq 0 -and (-not $rec19.PawnIoInstalledByPcdx) -and $rec19.PawnIoPreExisting) "19 pre-existing receipt"
    Write-Output "PASS [19/29] PreExistingPawnIo_Receipt -> protected pre-existing PawnIO recorded accurately"

    # 20. Upgrade over previously PC DETECTIVE X-owned PawnIO preserves PawnIoInstalledByPcdx=true
    $case20 = Join-Path $SimRoot "20_UpgradeOwned_Receipt"
    New-Item -ItemType Directory -Path $case20 -Force | Out-Null
    $p20 = Start-Process -FilePath "powershell.exe" -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $InstallTx,
        "-StageDir", $StageDir, "-AuditLogDir", $case20, "-TxNonce", "inst_case20_nonce",
        "-SimulateOnly", "-SimulatedPreExistingPawnIO", "-SimulatedExistingOwnedReceipt"
    ) -NoNewWindow -Wait -PassThru
    $rec20 = Get-Content -LiteralPath (Join-Path $case20 "broker_install_receipt.json") -Raw | ConvertFrom-Json
    Assert-True ($p20.ExitCode -eq 0 -and $rec20.PawnIoInstalledByPcdx -and (-not $rec20.PawnIoPreExisting)) "20 upgrade owned receipt"
    Write-Output "PASS [20/29] UpgradeOwned_Receipt -> upgrade keeps PC DETECTIVE X PawnIO ownership"

    # 21. Selective Uninstall protects pre-existing / unowned / -BrokerOnly PawnIO
    # 21a: -RespectOwnershipReceipt on pre-existing receipt (from case 19) -> triggers SELECTIVE_REMOVAL_GUARD
    $u21a = Start-Process -FilePath "powershell.exe" -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $UninstTx,
        "-StageDir", $StageDir, "-AuditLogDir", $case19, "-TxNonce", "uninst_21a_guard",
        "-RespectOwnershipReceipt", "-SimulateOnly"
    ) -NoNewWindow -Wait -PassThru
    $res21a = Get-Content -LiteralPath (Join-Path $case19 "sim_uninstall_result.json") -Raw | ConvertFrom-Json
    $log21a = Get-Content -LiteralPath $res21a.AuditLogPath -Raw
    Assert-True ($u21a.ExitCode -eq 0 -and $res21a.BrokerRemoved -and (-not $res21a.PawnIoRemoved) -and $res21a.PawnIoPreserved -and $res21a.SelectiveGuardTriggered) "21a selective guard on pre-existing"
    Assert-True ($log21a -match "SELECTIVE_REMOVAL_GUARD:") "21a guard log"
    # 21b: -RespectOwnershipReceipt with NO receipt at all -> preserves PawnIO cleanly
    $case21b = Join-Path $SimRoot "21b_NoReceiptGuard"
    New-Item -ItemType Directory -Path $case21b -Force | Out-Null
    $u21b = Start-Process -FilePath "powershell.exe" -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $UninstTx,
        "-StageDir", $StageDir, "-AuditLogDir", $case21b, "-TxNonce", "uninst_21b_guard",
        "-RespectOwnershipReceipt", "-SimulateOnly"
    ) -NoNewWindow -Wait -PassThru
    $res21b = Get-Content -LiteralPath (Join-Path $case21b "sim_uninstall_result.json") -Raw | ConvertFrom-Json
    Assert-True ($u21b.ExitCode -eq 0 -and $res21b.BrokerRemoved -and (-not $res21b.PawnIoRemoved) -and $res21b.PawnIoPreserved -and $res21b.SelectiveGuardTriggered) "21b selective guard missing receipt"
    # 21c: -BrokerOnly even when PC DETECTIVE X owns PawnIO (from case 18) -> removes ONLY broker & keeps receipt ownership!
    $u21c = Start-Process -FilePath "powershell.exe" -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $UninstTx,
        "-StageDir", $StageDir, "-AuditLogDir", $case18, "-TxNonce", "uninst_21c_brkon",
        "-BrokerOnly", "-SimulateOnly"
    ) -NoNewWindow -Wait -PassThru
    $res21c = Get-Content -LiteralPath (Join-Path $case18 "sim_uninstall_result.json") -Raw | ConvertFrom-Json
    $rec18After = Get-Content -LiteralPath (Join-Path $case18 "broker_install_receipt.json") -Raw | ConvertFrom-Json
    Assert-True ($u21c.ExitCode -eq 0 -and $res21c.BrokerRemoved -and (-not $res21c.PawnIoRemoved) -and $res21c.PawnIoPreserved) "21c BrokerOnly keeps PawnIO"
    Assert-True ($rec18After.PawnIoInstalledByPcdx -and (-not $rec18After.BrokerInstalledByPcdx)) "21c keeps PawnIO ownership in receipt"
    Write-Output "PASS [21/29] SelectiveUninstall_ProtectPreExisting -> pre-existing, missing-receipt & -BrokerOnly all preserve PawnIO"

    # 22. Selective Uninstall removes BOTH broker and PC DETECTIVE X-owned PawnIO when authorized
    $u22 = Start-Process -FilePath "powershell.exe" -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $UninstTx,
        "-StageDir", $StageDir, "-AuditLogDir", $case20, "-TxNonce", "uninst_22_owned",
        "-RespectOwnershipReceipt", "-SimulateOnly"
    ) -NoNewWindow -Wait -PassThru
    $res22 = Get-Content -LiteralPath (Join-Path $case20 "sim_uninstall_result.json") -Raw | ConvertFrom-Json
    $st22  = Get-Content -LiteralPath (Join-Path $case20 "tx_uninst_status_uninst_22_owned.json") -Raw | ConvertFrom-Json
    Assert-True ($u22.ExitCode -eq 0 -and $res22.BrokerRemoved -and $res22.PawnIoRemoved -and (-not $res22.PawnIoPreserved) -and (-not $res22.SelectiveGuardTriggered)) "22 removes owned PawnIO"
    Assert-True ($st22.TxNonce -eq "uninst_22_owned" -and $st22.ExitCode -eq 0 -and $st22.PawnIoRemoved) "22 tx_uninst_status JSON"
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $case20 "broker_install_receipt.json"))) "22 cleaned receipt"
    Write-Output "PASS [22/29] SelectiveUninstall_RemoveOwnedPawnIO -> removes broker + owned PawnIO + receipt cleanly"

    # 23. Upgrade failure rollback restores prior PcdxThermalBroker AND preserves PawnIO
    $case23 = Join-Path $SimRoot "23_UpgradeBrokerFail_RestorePrev"
    New-Item -ItemType Directory -Path $case23 -Force | Out-Null
    $p23 = Start-Process -FilePath "powershell.exe" -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $InstallTx,
        "-StageDir", $StageDir, "-AuditLogDir", $case23,
        "-SimulateOnly", "-InjectFailureAt", "BrokerInstallFail",
        "-SimulatedPreExistingPawnIO", "-SimulatedPreExistingBroker"
    ) -NoNewWindow -Wait -PassThru
    $res23 = Get-Content -LiteralPath (Join-Path $case23 "sim_result.json") -Raw | ConvertFrom-Json
    $log23 = Get-Content -LiteralPath $res23.AuditLogPath -Raw
    Assert-True ($p23.ExitCode -eq 1 -and $res23.SimState.BrokerPresent -and $res23.SimState.UpgradeBrokerRestored -and $res23.SimState.PawnIoPresent -and $res23.SimState.VaultDeleted) "23 upgrade rollback restored prev broker & preserved PawnIO"
    Assert-True ($log23 -match "ROLLBACK_UPGRADE_RESTORED:") "23 upgrade restore log"
    Write-Output "PASS [23/29] UpgradeBrokerFail_RestorePrev -> restored prior PcdxThermalBroker & preserved PawnIO"

    # 24. Real missing-file Stage 2 rejection (zero system changes)
    $case24 = Join-Path $SimRoot "24_MissingArtifact_Stage2"
    $missingStage = Join-Path $SimRoot "24_missing_stage"
    New-Item -ItemType Directory -Path $case24, (Join-Path $missingStage "tools\PawnIO\modules") -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $StageDir "pcdx-thermal-broker.exe") -Destination (Join-Path $missingStage "pcdx-thermal-broker.exe") -Force
    Copy-Item -LiteralPath (Join-Path $StageDir "tools\PawnIO\PawnIO_setup.exe") -Destination (Join-Path $missingStage "tools\PawnIO\PawnIO_setup.exe") -Force
    $p24 = Start-Process -FilePath "powershell.exe" -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $InstallTx,
        "-StageDir", $missingStage, "-AuditLogDir", $case24, "-PreflightStage2Only"
    ) -NoNewWindow -Wait -PassThru
    $res24 = Get-Content -LiteralPath (Join-Path $case24 "sim_result.json") -Raw | ConvertFrom-Json
    $log24 = Get-Content -LiteralPath $res24.AuditLogPath -Raw
    Assert-True ($p24.ExitCode -eq 1 -and (-not $res24.PreflightPassed) -and $res24.SimState.VaultDeleted) "24 missing artifact aborts cleanly"
    Assert-True ($log24 -match "Missing required source artifact:") "24 missing artifact message"
    Write-Output "PASS [24/29] MissingArtifact_Stage2 -> real missing IntelMSR.bin aborted cleanly in Stage 2"

    # 25. Orphan owned PawnIO uninstall (when PcdxThermalBroker was removed earlier with -BrokerOnly)
    $case25 = Join-Path $SimRoot "25_OrphanOwnedPawnIO_Uninstall"
    New-Item -ItemType Directory -Path $case25 -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $case18 "broker_install_receipt.json") -Destination (Join-Path $case25 "broker_install_receipt.json") -Force
    $u25 = Start-Process -FilePath "powershell.exe" -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $UninstTx,
        "-StageDir", $StageDir, "-AuditLogDir", $case25, "-TxNonce", "uninst_25_orphan",
        "-RespectOwnershipReceipt", "-SimulateOnly"
    ) -NoNewWindow -Wait -PassThru
    $res25 = Get-Content -LiteralPath (Join-Path $case25 "sim_uninstall_result.json") -Raw | ConvertFrom-Json
    Assert-True ($u25.ExitCode -eq 0 -and $res25.PawnIoRemoved -and (-not (Test-Path -LiteralPath (Join-Path $case25 "broker_install_receipt.json")))) "25 orphan owned PawnIO removed cleanly"
    Write-Output "PASS [25/29] OrphanOwnedPawnIo_Uninstall -> cleaned owned PawnIO + receipt after earlier -BrokerOnly"

    # 26. PawnIO Exit 3010 persists pending-reboot ownership receipt -> post-reboot install clears PendingReboot & preserves ownership
    $case26 = Join-Path $SimRoot "26_PawnIoExit3010_Receipt"
    New-Item -ItemType Directory -Path $case26 -Force | Out-Null
    $p26a = Start-Process -FilePath "powershell.exe" -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $InstallTx,
        "-StageDir", $StageDir, "-AuditLogDir", $case26, "-TxNonce", "inst_26a_3010",
        "-SimulateOnly", "-InjectFailureAt", "PawnIoExit3010"
    ) -NoNewWindow -Wait -PassThru
    $rec26a = Get-Content -LiteralPath (Join-Path $case26 "broker_install_receipt.json") -Raw | ConvertFrom-Json
    $log26a = Get-Content -LiteralPath (Get-Content -LiteralPath (Join-Path $case26 "sim_result.json") -Raw | ConvertFrom-Json).AuditLogPath -Raw
    Assert-True ($p26a.ExitCode -eq 3010) "26a exit=3010"
    Assert-True ($rec26a.PawnIoInstalledByPcdx -and (-not $rec26a.PawnIoPreExisting) -and (-not $rec26a.BrokerInstalledByPcdx) -and $rec26a.PendingReboot) "26a pending reboot receipt"
    Assert-True ($log26a -match "OWNERSHIP_RECEIPT_PENDING_REBOOT:") "26a receipt log"

    $p26b = Start-Process -FilePath "powershell.exe" -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $InstallTx,
        "-StageDir", $StageDir, "-AuditLogDir", $case26, "-TxNonce", "inst_26b_post",
        "-SimulateOnly", "-SimulatedPreExistingPawnIO"
    ) -NoNewWindow -Wait -PassThru
    $rec26b = Get-Content -LiteralPath (Join-Path $case26 "broker_install_receipt.json") -Raw | ConvertFrom-Json
    Assert-True ($p26b.ExitCode -eq 0 -and $rec26b.PawnIoInstalledByPcdx -and (-not $rec26b.PawnIoPreExisting) -and $rec26b.BrokerInstalledByPcdx -and (-not $rec26b.PendingReboot)) "26b post-reboot preserved ownership & cleared PendingReboot"
    Write-Output "PASS [26/29] PawnIoExit3010_PersistsOwnedReceipt -> 3010 pending receipt survives reboot completion"

    # 27. Uninstall Exit 3010 removes stale ownership receipt after recording BrokerRemoved=true
    $case27 = Join-Path $SimRoot "27_UninstExit3010_Receipt"
    New-Item -ItemType Directory -Path $case27 -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $case26 "broker_install_receipt.json") -Destination (Join-Path $case27 "broker_install_receipt.json") -Force
    $u27 = Start-Process -FilePath "powershell.exe" -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $UninstTx,
        "-StageDir", $StageDir, "-AuditLogDir", $case27, "-TxNonce", "uninst_27_3010",
        "-RespectOwnershipReceipt", "-SimulateOnly", "-InjectFailureAt", "Exit3010"
    ) -NoNewWindow -Wait -PassThru
    $res27 = Get-Content -LiteralPath (Join-Path $case27 "sim_uninstall_result.json") -Raw | ConvertFrom-Json
    $log27 = Get-Content -LiteralPath $res27.AuditLogPath -Raw
    Assert-True ($u27.ExitCode -eq 3010 -and $res27.BrokerRemoved -and (-not (Test-Path -LiteralPath (Join-Path $case27 "broker_install_receipt.json")))) "27 uninstall 3010 cleared stale receipt"
    Assert-True ($log27 -match "OWNERSHIP_RECEIPT_CLEARED_ON_3010:") "27 receipt cleared log"
    Write-Output "PASS [27/29] UninstallExit3010_ClearsStaleReceipt -> cleared receipt cleanly on 3010"

    # 28. Invalid TxNonce rejected cleanly before Stage 0 in both install & uninstall tx scripts
    $case28 = Join-Path $SimRoot "28_InvalidTxNonce"
    New-Item -ItemType Directory -Path $case28 -Force | Out-Null
    $err28a = Join-Path $case28 "err_inst.txt"
    $err28b = Join-Path $case28 "err_uninst.txt"
    $p28a = Start-Process -FilePath "powershell.exe" -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $InstallTx,
        "-StageDir", $StageDir, "-AuditLogDir", $case28, "-TxNonce", "bad;calc.exe", "-SimulateOnly"
    ) -NoNewWindow -Wait -PassThru -RedirectStandardError $err28a
    $p28b = Start-Process -FilePath "powershell.exe" -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $UninstTx,
        "-StageDir", $StageDir, "-AuditLogDir", $case28, "-TxNonce", "bad;calc.exe", "-SimulateOnly"
    ) -NoNewWindow -Wait -PassThru -RedirectStandardError $err28b
    Assert-True ($p28a.ExitCode -ne 0 -and $p28b.ExitCode -ne 0) "28 invalid TxNonce rejected non-zero"
    Assert-True (((Get-Content -LiteralPath $err28a -Raw) -match "Invalid TxNonce format") -and ((Get-Content -LiteralPath $err28b -Raw) -match "Invalid TxNonce format")) "28 error message"
    Write-Output "PASS [28/29] InvalidTxNonce_Rejected -> blocked shell-metacharacter TxNonce in both scripts"

    # 29. Corrupt or malformed ownership receipt protects PawnIO via SELECTIVE_REMOVAL_GUARD
    $case29 = Join-Path $SimRoot "29_CorruptReceipt_Protected"
    New-Item -ItemType Directory -Path $case29 -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $case29 "broker_install_receipt.json") -Value '{ "PawnIoInstalledByPcdx": true, BROKEN' -Encoding UTF8
    $u29 = Start-Process -FilePath "powershell.exe" -ArgumentList @(
        "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $UninstTx,
        "-StageDir", $StageDir, "-AuditLogDir", $case29, "-TxNonce", "uninst_29_corrupt",
        "-RespectOwnershipReceipt", "-SimulateOnly"
    ) -NoNewWindow -Wait -PassThru
    $res29 = Get-Content -LiteralPath (Join-Path $case29 "sim_uninstall_result.json") -Raw | ConvertFrom-Json
    $log29 = Get-Content -LiteralPath $res29.AuditLogPath -Raw
    Assert-True ($u29.ExitCode -eq 0 -and $res29.BrokerRemoved -and (-not $res29.PawnIoRemoved) -and $res29.PawnIoPreserved -and $res29.SelectiveGuardTriggered) "29 corrupt receipt preserved PawnIO"
    Assert-True ($log29 -match "SELECTIVE_REMOVAL_GUARD:") "29 guard log"
    Write-Output "PASS [29/29] CorruptOrMalformedReceipt_Protected -> malformed receipt triggered fail-closed SELECTIVE_REMOVAL_GUARD"

    Write-Output "`nALL 29 TRANSACTIONAL SECURITY, REAL STAGE-2, UPGRADE-ROLLBACK, SELECTIVE-REMOVAL, & FAILURE-INJECTION TESTS PASSED."
}
finally {
    $leftoverJunc = Join-Path $SimRoot "17_junction_stage\tools\PawnIO"
    if (Test-Path -LiteralPath $leftoverJunc) {
        & cmd.exe /c "rmdir `"$leftoverJunc`"" 2>$null | Out-Null
    }
    if (Test-Path -LiteralPath $SimRoot) {
        Remove-Item -LiteralPath $SimRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
