<#
.SYNOPSIS
    Offline AST + 14-scenario failure-injection test suite for controlled_broker_install_tx.ps1
    and controlled_broker_uninstall_tx.ps1. Zero UAC, zero SCM/driver/Windows mutations.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot  = Split-Path -Parent $PSScriptRoot
$Scripts   = @(
    (Join-Path $RepoRoot "scripts\manage_thermal_broker_service.ps1"),
    (Join-Path $RepoRoot "scripts\uninstall_pawnio_rollback.ps1"),
    (Join-Path $RepoRoot "scripts\controlled_broker_install_tx.ps1"),
    (Join-Path $RepoRoot "scripts\controlled_broker_uninstall_tx.ps1")
)
$InstallTx = Join-Path $RepoRoot "scripts\controlled_broker_install_tx.ps1"
$UninstTx  = Join-Path $RepoRoot "scripts\controlled_broker_uninstall_tx.ps1"
$StageDir  = Join-Path $RepoRoot "dist\PCDetectiveX_ThermalBroker_EXP_TEST"

Write-Output "=== 1. POWERSHELL AST SYNTAX VALIDATION (4 SCRIPTS) ==="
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
        "-ScriptsDir", (Join-Path $RepoRoot "scripts"),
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
        "-ScriptsDir", (Join-Path $RepoRoot "scripts"),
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
    Write-Output "`n=== 2. FAILURE-INJECTION & ROLLBACK TESTS (14 SCENARIOS) ==="

    # 1. ActiveGameOrAC
    $r = Invoke-InstallSim "01_ActiveGameOrAC" "ActiveGameOrAC"
    Assert-True ($r.ExitCode -eq 1) "01 exit=1 (got $($r.ExitCode))"
    Assert-True (-not $r.Result.SimState.PawnIoPresent) "01 PawnIoPresent=false"
    Assert-True (-not $r.Result.SimState.BrokerPresent) "01 BrokerPresent=false"
    Assert-True ($r.Result.SimState.VaultDeleted) "01 VaultDeleted=true"
    Assert-True ($r.Log -match "Simulated active game/anti-cheat") "01 log message"
    Write-Output "PASS [01/14] ActiveGameOrAC -> aborted immediately in Stage 0"

    # 2. ReparseSource
    $r = Invoke-InstallSim "02_ReparseSource" "ReparseSource"
    Assert-True ($r.ExitCode -eq 1) "02 exit=1"
    Assert-True (-not $r.Result.SimState.PawnIoPresent) "02 PawnIoPresent=false"
    Assert-True (-not $r.Result.SimState.BrokerPresent) "02 BrokerPresent=false"
    Assert-True ($r.Result.SimState.VaultDeleted) "02 VaultDeleted=true"
    Assert-True ($r.Log -match "Reparse point") "02 log message"
    Write-Output "PASS [02/14] ReparseSource -> blocked before vault copy"

    # 3. TamperManageScript
    $r = Invoke-InstallSim "03_TamperManageScript" "TamperManageScript"
    Assert-True ($r.ExitCode -eq 1) "03 exit=1"
    Assert-True (-not $r.Result.SimState.PawnIoPresent) "03 PawnIoPresent=false"
    Assert-True ($r.Result.SimState.VaultDeleted) "03 VaultDeleted=true"
    Assert-True ($r.Log -match "Locked manage_thermal_broker_service\.ps1 SHA-256 mismatch") "03 hash check"
    Write-Output "PASS [03/14] TamperManageScript -> caught on locked vault copy before execution"

    # 4. TamperRollbackScript
    $r = Invoke-InstallSim "04_TamperRollbackScript" "TamperRollbackScript"
    Assert-True ($r.ExitCode -eq 1) "04 exit=1"
    Assert-True (-not $r.Result.SimState.PawnIoPresent) "04 PawnIoPresent=false"
    Assert-True ($r.Result.SimState.VaultDeleted) "04 VaultDeleted=true"
    Assert-True ($r.Log -match "Locked uninstall_pawnio_rollback\.ps1 SHA-256 mismatch") "04 hash check"
    Write-Output "PASS [04/14] TamperRollbackScript -> caught on locked vault copy before execution"

    # 5. TamperBrokerExe
    $r = Invoke-InstallSim "05_TamperBrokerExe" "TamperBrokerExe"
    Assert-True ($r.ExitCode -eq 1) "05 exit=1"
    Assert-True (-not $r.Result.SimState.PawnIoPresent) "05 PawnIoPresent=false"
    Assert-True ($r.Result.SimState.VaultDeleted) "05 VaultDeleted=true"
    Assert-True ($r.Log -match "Locked pcdx-thermal-broker\.exe SHA-256 mismatch") "05 hash check"
    Write-Output "PASS [05/14] TamperBrokerExe -> caught before any driver installation"

    # 6. TamperPawnIoSetup
    $r = Invoke-InstallSim "06_TamperPawnIoSetup" "TamperPawnIoSetup"
    Assert-True ($r.ExitCode -eq 1) "06 exit=1"
    Assert-True (-not $r.Result.SimState.PawnIoPresent) "06 PawnIoPresent=false"
    Assert-True ($r.Result.SimState.VaultDeleted) "06 VaultDeleted=true"
    Assert-True ($r.Log -match "Locked PawnIO_setup\.exe SHA-256 mismatch") "06 hash check"
    Write-Output "PASS [06/14] TamperPawnIoSetup -> caught before PawnIO execution"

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
    Write-Output "PASS [07/14] PawnIoExit3010 -> stopped with code 3010 before broker install"

    # 8. PawnIoExitFail (fresh)
    $r = Invoke-InstallSim "08_PawnIoExitFail" "PawnIoExitFail"
    Assert-True ($r.ExitCode -eq 1) "08 exit=1"
    Assert-True ($r.Result.PawnIoInstalledByThisRun) "08 PawnIoInstalledByThisRun=true"
    Assert-True (-not $r.Result.SimState.PawnIoPresent) "08 partial PawnIO cleaned up"
    Assert-True (-not $r.Result.SimState.BrokerPresent) "08 BrokerPresent=false"
    Assert-True (@($r.Result.RollbackActions) -contains "Uninstalled newly installed PawnIO") "08 rollback log"
    Assert-True ($r.Result.SimState.VaultDeleted) "08 VaultDeleted=true"
    Write-Output "PASS [08/14] PawnIoExitFail (fresh) -> rolled back partial PawnIO"

    # 9. PawnIoVerifyFail (fresh)
    $r = Invoke-InstallSim "09_PawnIoVerifyFail" "PawnIoVerifyFail"
    Assert-True ($r.ExitCode -eq 1) "09 exit=1"
    Assert-True (-not $r.Result.SimState.PawnIoPresent) "09 newly installed PawnIO rolled back"
    Assert-True (-not $r.Result.SimState.BrokerPresent) "09 BrokerPresent=false"
    Assert-True (@($r.Result.RollbackActions) -contains "Uninstalled newly installed PawnIO") "09 rollback log"
    Assert-True ($r.Result.SimState.VaultDeleted) "09 VaultDeleted=true"
    Write-Output "PASS [09/14] PawnIoVerifyFail (fresh) -> rolled back newly installed PawnIO"

    # 10. BrokerInstallFail with PreExistingPawnIO=false
    $r = Invoke-InstallSim "10_BrokerInstallFail_Fresh" "BrokerInstallFail"
    Assert-True ($r.ExitCode -eq 1) "10 exit=1"
    Assert-True (-not $r.Result.SimState.BrokerPresent) "10 BrokerPresent=false"
    Assert-True (-not $r.Result.SimState.PawnIoPresent) "10 fresh PawnIO rolled back"
    Assert-True (@($r.Result.RollbackActions) -contains "Uninstalled PcdxThermalBroker (partial/this run)") "10 broker rollback"
    Assert-True (@($r.Result.RollbackActions) -contains "Uninstalled newly installed PawnIO") "10 PawnIO rollback"
    Assert-True ($r.Result.SimState.VaultDeleted) "10 VaultDeleted=true"
    Write-Output "PASS [10/14] BrokerInstallFail (fresh) -> rolled back BOTH broker and PawnIO"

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
    Write-Output "PASS [11/14] BrokerInstallFail (pre-existing PawnIO) -> removed partial broker & PRESERVED PawnIO"

    # 12. PostVerifyFail (fresh)
    $r = Invoke-InstallSim "12_PostVerifyFail" "PostVerifyFail"
    Assert-True ($r.ExitCode -eq 1) "12 exit=1"
    Assert-True (-not $r.Result.SimState.BrokerPresent) "12 BrokerPresent=false"
    Assert-True (-not $r.Result.SimState.PawnIoPresent) "12 PawnIoPresent=false"
    Assert-True ($r.Result.RollbackActions.Count -eq 2) "12 two rollback actions"
    Assert-True ($r.Result.RollbackActions[0] -eq "Uninstalled PcdxThermalBroker (partial/this run)") "12 reverse order #1"
    Assert-True ($r.Result.RollbackActions[1] -eq "Uninstalled newly installed PawnIO") "12 reverse order #2"
    Assert-True ($r.Result.SimState.VaultDeleted) "12 VaultDeleted=true"
    Write-Output "PASS [12/14] PostVerifyFail -> reverse-order full rollback to clean state"

    # 13. Install HappyPath
    $r = Invoke-InstallSim "13_HappyPath" "None"
    Assert-True ($r.ExitCode -eq 0) "13 exit=0 (got $($r.ExitCode))"
    Assert-True ($r.Result.SimState.PawnIoPresent -and $r.Result.SimState.PawnIoRunning) "13 PawnIO present/running"
    Assert-True ($r.Result.SimState.BrokerPresent) "13 Broker present"
    Assert-True ($r.Result.SimState.VaultDeleted) "13 VaultDeleted=true"
    Assert-True ($r.Log -match "TRANSACTION COMMITTED SUCCESSFULLY\.") "13 commit log"
    Write-Output "PASS [13/14] HappyPath -> verified vault commit & audit log"

    # 14. UninstallTx checks (ActiveGameOrAC, TamperRollbackScript, Exit3010, Clean)
    $u1 = Invoke-UninstallSim "14a_Uninst_AC" "ActiveGameOrAC"
    Assert-True ($u1.ExitCode -eq 1 -and (-not $u1.Result.RemovedCleanly) -and $u1.Result.VaultDeleted) "14a AC blocked"
    $u2 = Invoke-UninstallSim "14b_Uninst_Tamper" "TamperRollbackScript"
    Assert-True ($u2.ExitCode -eq 1 -and (-not $u2.Result.RemovedCleanly) -and $u2.Result.VaultDeleted) "14b tamper blocked"
    $u3 = Invoke-UninstallSim "14c_Uninst_3010" "Exit3010"
    Assert-True ($u3.ExitCode -eq 3010 -and $u3.Result.VaultDeleted) "14c 3010 preserved"
    $u4 = Invoke-UninstallSim "14d_Uninst_OK" "None"
    Assert-True ($u4.ExitCode -eq 0 -and $u4.Result.RemovedCleanly -and $u4.Result.VaultDeleted) "14d clean uninstall"
    Write-Output "PASS [14/14] UninstallTx -> AC block, tamper block, 3010 handling, and clean path all PASS"

    Write-Output "`nALL 14 TRANSACTIONAL SECURITY & FAILURE-INJECTION TESTS PASSED."
}
finally {
    if (Test-Path -LiteralPath $SimRoot) {
        Remove-Item -LiteralPath $SimRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
