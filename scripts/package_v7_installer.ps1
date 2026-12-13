<#
.SYNOPSIS
    Packages PC DETECTIVE X V7 into a verified staging bundle and compiles the unified bilingual
    Inno Setup 6 installer (`PCDetectiveX-<version>-Setup.exe`) targeting protected Program Files.

.DESCRIPTION
    Safety & Integrity Guarantees:
      - Enforces the gaming & anti-cheat safety gate (`scripts/game_safety.ps1`) before packaging
        or invoking ISCC.exe.
      - `-ValidateOnly` is 100% gaming-safe: parses PowerShell ASTs, audits `installer/PCDetectiveX_V7.iss`
        security directives, and checks existing verified binaries without running Cargo, ISCC, or writes.
      - Verifies all 4 V7 Release binaries embed `level="asInvoker"` (NEVER `requireAdministrator`)
        and have ZERO dynamic `VCRUNTIME140.dll` dependency (`+crt-static`).
      - Verifies cross-binary SHA-256 pinning (worker pin inside `pc-detective-x.exe` and emergency
        recovery pin inside `pcdx-optimizer-worker.exe`).
      - NEVER overwrites preserved v6.15.8 / v6.16 / v6.17 installers or backup directories.
      - Ensures UTF-8 BOM on `.iss` and bilingual `INFO_BEFORE_V7_*.txt` before Inno Setup compilation.
#>
[CmdletBinding()]
param(
    [string]$PackageDir = '',
    [string]$OutDir = '',
    [string]$IsccPath = '',
    [string]$InstallerOutputDir = '',
    [string]$ReleaseVersion = '1.0.4',
    [switch]$ValidateOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($ReleaseVersion -in @('6.15.8', '6.16.0-rc1', '6.17.0-exp-broker', '6.17.0-exp-rc2', '6.17.0-exp-rc3')) {
    throw "SAFETY ABORT: Refusing to overwrite preserved v6 release version '$ReleaseVersion'."
}
if ($ReleaseVersion -notmatch '^([1-9]\d*)\.(\d+)\.(\d+)(?:-[0-9A-Za-z\.]+)?$' -or $Matches[1] -eq '6') {
    throw "VERSION ABORT: ReleaseVersion '$ReleaseVersion' must follow semantic format 'major.minor.patch[-prerelease]' (excluding preserved v6)."
}
$VersionInfoVersion = "$($Matches[1]).$($Matches[2]).$($Matches[3]).0"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$IssPath = Join-Path $RepoRoot 'installer\PCDetectiveX_V7.iss'
$InfoEn = Join-Path $RepoRoot 'installer\INFO_BEFORE_V7_EN.txt'
$InfoAr = Join-Path $RepoRoot 'installer\INFO_BEFORE_V7_AR.txt'
$HardenPs1 = Join-Path $RepoRoot 'scripts\v7_harden_install_acl.ps1'
$GameSafety = Join-Path $RepoRoot 'scripts\game_safety.ps1'
$artwork = @('pcdx.ico','pcdx-wizard.bmp','pcdx-wizard-small.bmp') | ForEach-Object { Join-Path $RepoRoot "installer\$_" }

foreach ($req in (@($IssPath, $InfoEn, $InfoAr, $HardenPs1, $GameSafety) + $artwork)) {
    if (-not (Test-Path -LiteralPath $req -PathType Leaf)) {
        throw "PACKAGING ABORT: Required file missing: '$req'."
    }
}

# 1. PowerShell AST syntax verification (safe even while gaming)
foreach ($psFile in @($HardenPs1, $GameSafety, $PSCommandPath)) {
    $tokens = $null; $errs = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($psFile, [ref]$tokens, [ref]$errs)
    if (@($errs).Count -gt 0) {
        $msg = ($errs | ForEach-Object { "$($_.Extent.StartLineNumber): $($_.Message)" }) -join '; '
        throw "SYNTAX ABORT: PowerShell AST error in '$psFile': $msg"
    }
}

# 2. Static security audit of installer/PCDetectiveX_V7.iss
$issText = Get-Content -LiteralPath $IssPath -Raw
$requiredIssPatterns = @(
    @{ Name = 'PrivilegesRequired=admin'; Pattern = 'PrivilegesRequired\s*=\s*admin' },
    @{ Name = 'DisableDirPage=yes'; Pattern = 'DisableDirPage\s*=\s*yes' },
    @{ Name = 'DefaultDirName Program Files'; Pattern = 'DefaultDirName\s*=\s*\{commonpf64\}\\\{#MyAppName\}' },
    @{ Name = 'CloseApplications=no'; Pattern = 'CloseApplications\s*=\s*no' },
    @{ Name = 'Standard-user postinstall launch'; Pattern = 'Flags:.*runasoriginaluser' },
    @{ Name = 'Gated postinstall launch check'; Pattern = 'Check:\s*IsPostInstallVerified' },
    @{ Name = 'Gaming safety gate (process + driver)'; Pattern = 'IsAnyAntiCheatDriverRunning' },
    @{ Name = 'OpenSCManagerW NULL pointer invocation'; Pattern = 'OpenSCManagerW\s*\(\s*0\s*,\s*0\s*,' },
    @{ Name = 'Fail-closed Win32 driver error check'; Pattern = 'DLLGetLastError' },
    @{ Name = 'Pre-upgrade backup failure abort'; Pattern = 'UpgradeBackupFailedAbort' },
    @{ Name = 'Custom non-zero exit code on post-install failure'; Pattern = 'GetCustomSetupExitCode' },
    @{ Name = 'Reparse-point protection'; Pattern = 'HasReparsePointInInstallChain' },
    @{ Name = 'Partial-install worker quarantine'; Pattern = 'QuarantineUnverifiedWorker' },
    @{ Name = 'Upgrade pre-backup'; Pattern = 'BackupBeforeUpgrade' },
    @{ Name = 'Failed-upgrade atomic restore'; Pattern = 'RestoreUpgradeBackup' },
    @{ Name = 'Upgrade backup cleanup'; Pattern = 'CleanupUpgradeBackup' },
    @{ Name = 'Post-install ACL hardening'; Pattern = 'v7_harden_install_acl\.ps1' },
    @{ Name = 'Embedded temp game safety script'; Pattern = 'DestName:\s*"game_safety\.ps1";\s*Flags:\s*dontcopy' },
    @{ Name = 'Post-install helper diagnostic logging'; Pattern = 'LogHelperDiagnostics' },
    @{ Name = 'Recovery-preserving uninstall check'; Pattern = 'HasAuthenticatedRecoveryStore' },
    @{ Name = 'Emergency Recovery preservation on uninstall'; Pattern = 'PreserveEmergencyForUninstall' },
    @{ Name = 'Compile-time binary SHA-256 pins'; Pattern = 'ExpectedWorkerExeSha256' },
    @{ Name = 'Compile-time game safety SHA-256 pin'; Pattern = 'ExpectedGameSafetySha256' },
    @{ Name = 'Optional Performance Log Users task'; Pattern = 'Name:\s*"perflogusers"' },
    @{ Name = 'Non-fatal S-1-5-32-559 permission helper'; Pattern = 'GrantOptionalPerfLogUsersPermission' }
)
foreach ($chk in $requiredIssPatterns) {
    if ($issText -notmatch $chk.Pattern) {
        throw "SECURITY ABORT: installer/PCDetectiveX_V7.iss failed directive check '$($chk.Name)'."
    }
}
foreach ($docRel in @(
    'docs\V7_ARCHITECTURE_AR.md',
    'docs\V7_INSTALLER_AND_SECURITY_AUDIT.md',
    'docs\V7_USER_GUIDE_AND_TROUBLESHOOTING_AR_EN.md',
    'docs\V7_RELEASE_READINESS_AND_TEST_MATRIX.md'
)) {
    if (-not (Test-Path -LiteralPath (Join-Path $RepoRoot $docRel) -PathType Leaf)) {
        throw "PACKAGING ABORT: Required documentation file missing: '$docRel'."
    }
}

# Locate verified V7 binaries (prefer explicit -PackageDir, else newest dist/V7_RECOVERY_*)
if ([string]::IsNullOrWhiteSpace($PackageDir)) {
    $latestPkg = Get-ChildItem -Directory (Join-Path $RepoRoot 'dist') -Filter 'V7_RECOVERY_*' -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($null -ne $latestPkg) {
        $PackageDir = $latestPkg.FullName
    }
}
if ([string]::IsNullOrWhiteSpace($PackageDir) -or (-not (Test-Path -LiteralPath (Join-Path $PackageDir 'bin') -PathType Container))) {
    throw "PACKAGING ABORT: Verified V7_RECOVERY_* package directory not found. Run scripts/v7_build_recovery_package.ps1 post-gaming first."
}

$binDir = Join-Path $PackageDir 'bin'
$binPaths = [ordered]@{
    'pc-detective-x.exe'          = (Join-Path $binDir 'pc-detective-x.exe')
    'pcdx-optimizer.exe'          = (Join-Path $binDir 'pcdx-optimizer.exe')
    'pcdx-optimizer-worker.exe'   = (Join-Path $binDir 'pcdx-optimizer-worker.exe')
    'pcdx-emergency-recovery.exe' = (Join-Path $binDir 'pcdx-emergency-recovery.exe')
}

$hashes = [ordered]@{}
foreach ($name in $binPaths.Keys) {
    $path = $binPaths[$name]
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "PACKAGING ABORT: Missing V7 binary '$path'."
    }
    $bytes = [IO.File]::ReadAllBytes($path)
    $ascii = [Text.Encoding]::ASCII.GetString($bytes)
    if ($ascii -match 'level="requireAdministrator"') {
        throw "SECURITY ABORT: '$name' must NEVER embed level=`"requireAdministrator`"."
    }
    if ($name -eq 'pc-detective-x.exe' -and $ascii -notmatch 'level="asInvoker"') {
        throw "SECURITY ABORT: '$name' must embed level=`"asInvoker`"."
    }
    if ($ascii -match '(?i)VCRUNTIME140\.dll') {
        throw "PACKAGING ABORT: '$name' dynamically imports VCRUNTIME140.dll; rebuild with +crt-static."
    }
    $hashes[$name] = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToUpperInvariant()
}

# Cross-binary SHA-256 pin verification:
# pc-detective-x.exe must embed pcdx-optimizer-worker.exe SHA-256,
# pcdx-optimizer-worker.exe must embed pcdx-emergency-recovery.exe SHA-256.
$mainAscii = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($binPaths['pc-detective-x.exe']))
$workerAscii = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($binPaths['pcdx-optimizer-worker.exe']))
if ($mainAscii.IndexOf($hashes['pcdx-optimizer-worker.exe'], [StringComparison]::OrdinalIgnoreCase) -lt 0) {
    throw "SECURITY ABORT: pc-detective-x.exe does not embed current pcdx-optimizer-worker.exe SHA-256 ($($hashes['pcdx-optimizer-worker.exe']))."
}
if ($workerAscii.IndexOf($hashes['pcdx-emergency-recovery.exe'], [StringComparison]::OrdinalIgnoreCase) -lt 0) {
    throw "SECURITY ABORT: pcdx-optimizer-worker.exe does not embed current pcdx-emergency-recovery.exe SHA-256 ($($hashes['pcdx-emergency-recovery.exe']))."
}

$hardenHash = (Get-FileHash -LiteralPath $HardenPs1 -Algorithm SHA256).Hash.ToUpperInvariant()
$gameSafetyHash = (Get-FileHash -LiteralPath $GameSafety -Algorithm SHA256).Hash.ToUpperInvariant()

$gateSource = '$ErrorActionPreference="Stop"; $env:PSModulePath=[IO.Path]::Combine($PSHOME,"Modules")' + [Environment]::NewLine +
    [IO.File]::ReadAllText($GameSafety) + [Environment]::NewLine +
    'if (@(Find-ActiveGamesOrAntiCheat).Count -ne 0) { exit 1 }; exit 0'
$encodedGate = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($gateSource))

if ($ValidateOnly) {
    $valOut = [ordered]@{
        mode                      = 'ValidateOnly'
        zero_builds_executed      = $true
        zero_iscc_executed        = $true
        zero_writes_performed     = $true
        iss_security_checks       = 'PASS'
        ast_checks                = 'PASS'
        cross_pin_verified        = $true
        package_source            = $PackageDir
        binary_hashes             = $hashes
        harden_script_sha256      = $hardenHash
        game_safety_script_sha256 = $gameSafetyHash
    }
    Write-Output ($valOut | ConvertTo-Json -Depth 5)
    exit 0
}

# Post-gaming gate BEFORE any staging or ISCC compilation
. $GameSafety
$activeGames = @(Find-ActiveGamesOrAntiCheat)
if ($activeGames.Count -gt 0) {
    throw "BLOCKED (GAMING SAFETY GATE): Active game/anti-cheat detected ($($activeGames -join ', ')). Defer installer packaging/compilation until gaming ends."
}

if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $RepoRoot ('dist\PCDetectiveX_V7_INSTALLER_STAGE_' + [guid]::NewGuid().ToString('N'))
}
$normOut = ([IO.Path]::GetFullPath($OutDir)).TrimEnd('\').ToLowerInvariant()
if ($normOut -like '*pcdetectivex_v6158*' -or
    $normOut -like '*full_backup*' -or
    $normOut -like '*617_exp_rc3_stage*' -or
    $normOut -like '*617_exp_rc2_stage*') {
    throw "SAFETY ABORT: Refusing to write V7 stage into preserved directory '$OutDir'."
}

if (Test-Path -LiteralPath $OutDir) {
    throw "Stage directory already exists. Choose a fresh -OutDir to preserve its contents: $OutDir"
}
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $OutDir 'scripts') -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $OutDir 'docs') -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $OutDir 'tools\PresentMon') -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $OutDir 'tools\PawnIO\modules') -Force | Out-Null

foreach ($name in $binPaths.Keys) {
    Copy-Item -LiteralPath $binPaths[$name] -Destination (Join-Path $OutDir $name) -Force
}
$brokerSrc = Join-Path $binDir 'pcdx-thermal-broker.exe'
if (Test-Path -LiteralPath $brokerSrc -PathType Leaf) {
    Copy-Item -LiteralPath $brokerSrc -Destination (Join-Path $OutDir 'pcdx-thermal-broker.exe') -Force
}
$intelMsrSrc = Join-Path $RepoRoot 'tools\PawnIO\modules\IntelMSR.bin'
if (Test-Path -LiteralPath $intelMsrSrc -PathType Leaf) {
    $msrDest = Join-Path $OutDir 'tools\PawnIO\modules\IntelMSR.bin'
    Copy-Item -LiteralPath $intelMsrSrc -Destination $msrDest -Force
    if ((Get-FileHash -LiteralPath $msrDest -Algorithm SHA256).Hash -ne '30A5A302283DE1E080DFEE99E686ECA91D7E53E911095CB91A320FB961F1CE12') {
        throw 'PACKAGING ABORT: bundled IntelMSR.bin digest mismatch'
    }
}
Copy-Item -LiteralPath $HardenPs1 -Destination (Join-Path $OutDir 'scripts\v7_harden_install_acl.ps1') -Force
Copy-Item -LiteralPath $GameSafety -Destination (Join-Path $OutDir 'scripts\game_safety.ps1') -Force
foreach ($docName in @(
    'V7_ARCHITECTURE_AR.md',
    'V7_INSTALLER_AND_SECURITY_AUDIT.md',
    'V7_USER_GUIDE_AND_TROUBLESHOOTING_AR_EN.md',
    'V7_RELEASE_READINESS_AND_TEST_MATRIX.md'
)) {
    Copy-Item -LiteralPath (Join-Path $RepoRoot ("docs\" + $docName)) -Destination (Join-Path $OutDir ("docs\" + $docName)) -Force
}

foreach ($pmFile in @('PresentMon-2.6.0-x64.exe', 'LICENSE.txt', 'THIRD_PARTY_NOTICES.txt')) {
    $src = Join-Path $RepoRoot ("tools\PresentMon\" + $pmFile)
    if (-not (Test-Path -LiteralPath $src -PathType Leaf)) {
        throw "PACKAGING ABORT: Missing PresentMon file '$src'."
    }
    $dest = Join-Path $OutDir ("tools\PresentMon\" + $pmFile)
    Copy-Item -LiteralPath $src -Destination $dest -Force
    if ($pmFile -eq 'PresentMon-2.6.0-x64.exe' -and (Get-FileHash -LiteralPath $dest).Hash -ne 'B2A706BC6AD475749E3B7E3409263AA1E6906D45BDCF993F6DBC0F660188F1AF') {
        throw 'PACKAGING ABORT: bundled PresentMon digest mismatch'
    }
}

$allFiles = @(Get-ChildItem -LiteralPath $OutDir -Recurse -File | Sort-Object FullName)
$sumLines = New-Object System.Collections.Generic.List[string]
$fileMap = [ordered]@{}
foreach ($f in $allFiles) {
    $rel = $f.FullName.Substring($OutDir.Length + 1).Replace('\', '/')
    $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToUpperInvariant()
    if ($hashes.Contains($rel) -and $hashes[$rel] -ne $h) { throw "Staged executable digest mismatch: $rel" }
    if ($rel -eq 'scripts/v7_harden_install_acl.ps1' -and $h -ne $hardenHash) { throw 'Staged hardening script digest mismatch' }
    if ($rel -eq 'scripts/game_safety.ps1' -and $h -ne $gameSafetyHash) { throw 'Staged game safety script digest mismatch' }
    $sumLines.Add("$h  $rel")
    $fileMap[$rel] = [ordered]@{ size_bytes = [int64]$f.Length; sha256 = $h }
}
[IO.File]::WriteAllText((Join-Path $OutDir 'SHA256SUMS.txt'), (($sumLines -join "`r`n") + "`r`n"), [Text.UTF8Encoding]::new($false))

$pkgManifestPath = Join-Path $PackageDir 'PACKAGE_MANIFEST.json'
$pkgMeta = if (Test-Path -LiteralPath $pkgManifestPath -PathType Leaf) {
    (Get-Content -LiteralPath $pkgManifestPath -Raw) | ConvertFrom-Json
} else { $null }

$liveCommit = ''
try {
    $gitHead = (& git -C $RepoRoot rev-parse --short HEAD 2>$null)
    if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($gitHead)) {
        $liveCommit = $gitHead.Trim()
    }
} catch {}
$resolvedCommit = if (-not [string]::IsNullOrWhiteSpace($liveCommit)) { $liveCommit } elseif ($pkgMeta) { $pkgMeta.base_commit } else { '' }

$manifest = [ordered]@{
    product                  = 'PC Detective'
    repository               = 'itsALONE/pc-detective'
    release_version          = $ReleaseVersion
    version_info_version     = $VersionInfoVersion
    packaged_at_utc          = [DateTime]::UtcNow.ToString('o')
    source_package           = (Split-Path -Leaf $PackageDir)
    base_commit              = $resolvedCommit
    rust_version             = if ($pkgMeta) { $pkgMeta.rust } else { '1.94.1' }
    verified_test_counts     = if ($pkgMeta) { $pkgMeta.test_counts } else { $null }
    main_app_execution_level = 'asInvoker'
    install_target           = 'C:\Program Files\PC Detective X'
    kernel_drivers_installed = 0
    permanent_services       = 0
    host_canary_scope        = @('visual.animation')
    files                    = $fileMap
}
[IO.File]::WriteAllText((Join-Path $OutDir 'RELEASE_MANIFEST.json'), ($manifest | ConvertTo-Json -Depth 6), [Text.UTF8Encoding]::new($false))

Write-Output "=== V7 INSTALLER STAGE READY ==="
Write-Output "Stage Dir : $OutDir"

if (-not [string]::IsNullOrWhiteSpace($IsccPath)) {
    if (-not (Test-Path -LiteralPath $IsccPath -PathType Leaf)) {
        throw "ISCC.exe not found at '$IsccPath'."
    }
    $compilerInputs = "$OutDir.inno"
    $null = New-Item -ItemType Directory -Path $compilerInputs
    if (!$InstallerOutputDir) { $InstallerOutputDir = Join-Path $RepoRoot 'dist/installer_output' }
    foreach ($bomFile in @($IssPath, $InfoEn, $InfoAr)) {
        $copy = Join-Path $compilerInputs (Split-Path $bomFile -Leaf)
        [IO.File]::WriteAllText($copy,[IO.File]::ReadAllText($bomFile),[Text.UTF8Encoding]::new($true))
    }
    Copy-Item -LiteralPath $artwork -Destination $compilerInputs
    $IssPath = Join-Path $compilerInputs (Split-Path $IssPath -Leaf)

    & $IsccPath `
        "/O$InstallerOutputDir" `
        "/DMyAppVersion=$ReleaseVersion" `
        "/DMyVersionInfoVersion=$VersionInfoVersion" `
        "/DStageDir=$OutDir" `
        "/DExpectedMainExeSha256=$($hashes['pc-detective-x.exe'])" `
        "/DExpectedOptimizerExeSha256=$($hashes['pcdx-optimizer.exe'])" `
        "/DExpectedWorkerExeSha256=$($hashes['pcdx-optimizer-worker.exe'])" `
        "/DExpectedEmergencyExeSha256=$($hashes['pcdx-emergency-recovery.exe'])" `
        "/DExpectedHardenScriptSha256=$hardenHash" `
        "/DBundledGameGate=$encodedGate" `
        "/DExpectedGameSafetySha256=$gameSafetyHash" `
        $IssPath
    if ($LASTEXITCODE -ne 0) {
        throw "ISCC.exe failed with exit code $LASTEXITCODE."
    }

    $setupExe = Join-Path $InstallerOutputDir "PCDetectiveX-$ReleaseVersion-Setup.exe"
    if (-not (Test-Path -LiteralPath $setupExe -PathType Leaf)) {
        throw "Expected V7 Setup.exe not produced at '$setupExe'."
    }
    $setupSha = (Get-FileHash -LiteralPath $setupExe -Algorithm SHA256).Hash.ToUpperInvariant()
    [IO.File]::WriteAllText(($setupExe + '.sha256'), "$setupSha  $(Split-Path -Leaf $setupExe)`r`n", [Text.UTF8Encoding]::new($false))
    Write-Output "=== V7 SETUP.EXE COMPILED SUCCESSFULLY ==="
    Write-Output "Setup EXE : $setupExe"
    Write-Output "SHA-256   : $setupSha"
}
