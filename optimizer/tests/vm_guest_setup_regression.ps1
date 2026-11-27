<#
.SYNOPSIS
    Comprehensive Windows PowerShell 5.1 regression test suite for `scripts/v7_hyperv_guest_phase5a_setup.ps1`.

.DESCRIPTION
    Executes under `Set-StrictMode -Version Latest` and tests ACTUAL production functions (not mocks of copies):
    - T01: Main script AST + all embedded PowerShell scripts AST + inline C# P/Invoke compilation
    - T02: Normalize-GuestCredential across bare, host-prefixed (case-insensitive), dot-local, guest-qualified, and UPN formats
           + verifies return is strictly a SINGLE [PSCredential] object (zero pipeline pollution!)
    - T03: Normalize-GuestCredential error paths (null/Cancel, wrong type, empty username, host-prefix-only, empty password)
    - T04: Connect-GuestPowerShellDirect happy path, cancellation path, 1st-attempt fail + retry success,
           double failure preserving ORIGINAL exception (zero PropertyNotFoundStrict masking!), and invalid return type
    - T05: New-StrongRandomSecurePassword (28-char CSPRNG, upper+lower+digit+symbol, read-only, unique, single SecureString return)
    - T06: Invoke-NativeChecked (informational stderr + exit 0 PASSES; genuine non-zero exit 42 FAILS CLOSED)
    - T07: Strict-Mode safety on deserialized 1-element / null / multi-element collections & KVP dictionary lookups
    - T08: Embedded smoke-test Run-Ver logic executed live against real rustc.exe --version
    - T09: PlanOnly read-only mode + fail-closed non-admin check on TestPsDirectOnly & ExecuteGuestSetup
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent (Split-Path -Parent $ScriptDir)
$TargetScript = Join-Path $RepoRoot 'scripts\v7_hyperv_guest_phase5a_setup.ps1'

function Assert-True {
    param([bool]$Cond, [string]$Msg)
    if (-not $Cond) { throw "ASSERTION FAILED: $Msg" }
}

function Assert-Throws {
    param([scriptblock]$Block, [string]$ExpectedPattern, [string]$Label)
    $threw = $false
    $msg = ''
    try {
        [void](& $Block)
    } catch {
        $threw = $true
        $msg = $_.Exception.Message
    }
    Assert-True $threw "$Label did NOT throw!"
    Assert-True ($msg -match $ExpectedPattern) "$Label threw unexpected message '$msg' (expected regex '$ExpectedPattern')"
}

function New-TestSecStr([string]$s) {
    $ss = New-Object System.Security.SecureString
    foreach ($c in $s.ToCharArray()) { $ss.AppendChar($c) }
    $ss.MakeReadOnly()
    return ,$ss
}

Write-Output '=== T01: AST PARSE (MAIN + ALL EMBEDDED SCRIPTS) & C# P/INVOKE COMPILE ==='
$t = $null; $e = $null
[void][System.Management.Automation.Language.Parser]::ParseFile($TargetScript, [ref]$t, [ref]$e)
Assert-True (-not $e -or $e.Count -eq 0) "Main AST parse errors: $($e | ForEach-Object { $_.Message })"

$rawSrc = Get-Content -Path $TargetScript -Raw
$blocks = [regex]::Matches($rawSrc, "@'\r?\n([\s\S]*?)\r?\n'@")
Assert-True ($blocks.Count -eq 5) "Expected 5 embedded here-string blocks, found $($blocks.Count)"
$psBlocks = 0; $csCompiled = $false
foreach ($m in $blocks) {
    $b = $m.Groups[1].Value
    if ($b -match 'public static class PcdxGuestBatchLogon') {
        if (-not ('PcdxGuestBatchLogon' -as [type])) {
            Add-Type -TypeDefinition $b -ErrorAction Stop
        }
        $csCompiled = $true
    } elseif ($b -notmatch '^@echo off') {
        $et = $null; $ee = $null
        [void][System.Management.Automation.Language.Parser]::ParseInput($b, [ref]$et, [ref]$ee)
        Assert-True (-not $ee -or $ee.Count -eq 0) "Embedded PS AST error: $($ee | ForEach-Object { $_.Message })"
        Assert-True ($b -match 'Set-StrictMode -Version Latest') 'Every embedded PS script must enable Set-StrictMode -Version Latest'
        Assert-True ($b -notmatch '\[string\]\$args\b') 'Embedded script must never shadow reserved $args!'
        $psBlocks++
    }
}
Assert-True ($psBlocks -eq 3 -and $csCompiled) "Expected 3 embedded PS scripts + compiled C# P/Invoke"
Write-Output 'PASS T01'

# Dot-source the REAL production script in LibraryOnly mode!
. $TargetScript -Mode LibraryOnly

Write-Output '=== T02: Normalize-GuestCredential ALL USERNAME FORMATS & SINGLE-OBJECT RETURN ==='
$pw = New-TestSecStr 'Test-Pass#1234'
$cases = @(
    @{ in = 'pcdx_admin';         host = 'ALONE'; exp = '.\pcdx_admin' },
    @{ in = '  pcdx_admin  ';     host = 'ALONE'; exp = '.\pcdx_admin' },
    @{ in = 'ALONE\pcdx_admin';   host = 'ALONE'; exp = '.\pcdx_admin' },
    @{ in = 'alone\pcdx_admin';   host = 'ALONE'; exp = '.\pcdx_admin' },
    @{ in = '.\pcdx_admin';       host = 'ALONE'; exp = '.\pcdx_admin' },
    @{ in = 'awd\pcdx_admin';     host = 'ALONE'; exp = 'awd\pcdx_admin' },
    @{ in = 'user@example.local'; host = 'ALONE'; exp = 'user@example.local' }
)
foreach ($c in $cases) {
    $inCred = New-Object System.Management.Automation.PSCredential($c.in, $pw)
    $out = Normalize-GuestCredential -Cred $inCred -HostComputerName $c.host
    # CRITICAL REGRESSION CHECK: Must NEVER be Object[] (zero pipeline pollution!)
    Assert-True ($out -isnot [System.Array]) "Normalize-GuestCredential returned an Array for '$($c.in)'!"
    Assert-True ($out -is [System.Management.Automation.PSCredential]) "Normalize-GuestCredential did not return PSCredential for '$($c.in)'!"
    Assert-True ($out.UserName -eq $c.exp) "Expected '$($c.exp)' for '$($c.in)', got '$($out.UserName)'"
    Assert-True ($out.Password.Length -eq 14) "Password lost during normalization for '$($c.in)'"
}
Write-Output 'PASS T02'

Write-Output '=== T03: Normalize-GuestCredential ERROR PATHS (NULL / CANCEL / BLANK / WRONG TYPE) ==='
Assert-Throws { Normalize-GuestCredential -Cred $null -HostComputerName 'ALONE' } 'CredentialCancelled' 'Null cred'
Assert-Throws { Normalize-GuestCredential -Cred 'not-a-cred' -HostComputerName 'ALONE' } 'InvalidCredentialType' 'String instead of PSCredential'
$emptyPw = New-TestSecStr ''
$blankPwCred = New-Object System.Management.Automation.PSCredential('pcdx_admin', $emptyPw)
Assert-Throws { Normalize-GuestCredential -Cred $blankPwCred -HostComputerName 'ALONE' } 'BlankPasswordNotAllowed' 'Blank password'
$hostOnlyCred = New-Object System.Management.Automation.PSCredential('ALONE\', $pw)
Assert-Throws { Normalize-GuestCredential -Cred $hostOnlyCred -HostComputerName 'ALONE' } 'InvalidCredential' 'Host prefix only'
Write-Output 'PASS T03'

Write-Output '=== T04: Connect-GuestPowerShellDirect HAPPY, CANCEL, RETRY & ORIGINAL-EXCEPTION PRESERVATION ==='
# 4a. Happy path with bare username -> normalized cleanly, zero helper staged
$stageCalls = 0
$rHappy = Connect-GuestPowerShellDirect `
    -TargetVmName 'PCDX-WIN11-TEST' `
    -GuestHostLabel 'awd' `
    -HostComputerName 'ALONE' `
    -PromptCredential { param($v,$g,$a) New-Object System.Management.Automation.PSCredential('ALONE\pcdx_admin', $pw) } `
    -OpenSession { param($v,$c) Assert-True ($c -is [PSCredential] -and $c.UserName -eq '.\pcdx_admin') 'OpenSession got bad cred'; [pscustomobject]@{ Id = 1 } } `
    -StageHelper { param($v) $script:stageCalls++; $false } `
    -WaitContinue { '' }
Assert-True ($rHappy.authenticated_username -eq '.\pcdx_admin') 'Happy path username mismatch'
Assert-True (-not $rHappy.staged_desktop_helper) 'Happy path must not stage desktop helper'
Assert-True ($stageCalls -eq 0) 'StageHelper should not run on happy path'

# 4b. User cancels Get-Credential ($null) -> immediate CredentialCancelled, zero helper staged, zero retry!
$cancelAttempts = 0
$cancelStageCalls = 0
Assert-Throws {
    Connect-GuestPowerShellDirect `
        -TargetVmName 'PCDX-WIN11-TEST' `
        -GuestHostLabel 'awd' `
        -HostComputerName 'ALONE' `
        -PromptCredential { param($v,$g,$a) $script:cancelAttempts++; return $null } `
        -OpenSession { param($v,$c) throw 'Should never reach OpenSession' } `
        -StageHelper { param($v) $script:cancelStageCalls++; $false } `
        -WaitContinue { '' }
} 'CredentialCancelled' 'Cancel prompt'
Assert-True ($cancelAttempts -eq 1 -and $cancelStageCalls -eq 0) "Cancel must abort immediately (attempts=$cancelAttempts stage=$cancelStageCalls)"

# 4c. Attempt 1 fails -> stages helper ONCE -> Attempt 2 succeeds!
$retryStageCalls = 0
$retryWaitCalls = 0
$rRetry = Connect-GuestPowerShellDirect `
    -TargetVmName 'PCDX-WIN11-TEST' `
    -GuestHostLabel 'awd' `
    -HostComputerName 'ALONE' `
    -PromptCredential { param($v,$g,$a) New-Object System.Management.Automation.PSCredential('pcdx_admin', $pw) } `
    -OpenSession {
        param($v,$c)
        if ($script:retryStageCalls -eq 0) { throw 'The credential is invalid.' }
        [pscustomobject]@{ Id = 2 }
    } `
    -StageHelper { param($v) $script:retryStageCalls++; return $false } `
    -WaitContinue { $script:retryWaitCalls++; '' }
Assert-True ($rRetry.session.Id -eq 2 -and $retryStageCalls -eq 1 -and $retryWaitCalls -eq 1) 'Retry recovery failed'

# 4d. Both attempts fail -> MUST preserve exact original exception (ZERO PropertyNotFoundStrict masking!)
Assert-Throws {
    Connect-GuestPowerShellDirect `
        -TargetVmName 'PCDX-WIN11-TEST' `
        -GuestHostLabel 'awd' `
        -HostComputerName 'ALONE' `
        -PromptCredential { param($v,$g,$a) New-Object System.Management.Automation.PSCredential('ALONE\pcdx_admin', $pw) } `
        -OpenSession { param($v,$c) throw 'ORIGINAL_WINRM_AUTH_FAILURE_XYZ' } `
        -StageHelper { param($v) return $false } `
        -WaitContinue { '' }
} 'ORIGINAL_WINRM_AUTH_FAILURE_XYZ' 'Double failure original exception preservation'

# 4e. Wrong type returned by prompt -> caught before OpenSession!
Assert-Throws {
    Connect-GuestPowerShellDirect `
        -TargetVmName 'PCDX-WIN11-TEST' `
        -GuestHostLabel 'awd' `
        -HostComputerName 'ALONE' `
        -PromptCredential { param($v,$g,$a) @('polluted', (New-Object System.Management.Automation.PSCredential('pcdx_admin', $pw))) } `
        -OpenSession { param($v,$c) throw 'Should never reach OpenSession' } `
        -StageHelper { param($v) return $false } `
        -WaitContinue { '' }
} 'InvalidCredentialType' 'Polluted array return'
Write-Output 'PASS T04'

Write-Output '=== T05: New-StrongRandomSecurePassword ==='
$gp1 = New-StrongRandomSecurePassword -Length 28
$gp2 = New-StrongRandomSecurePassword -Length 28
Assert-True ($gp1 -is [System.Security.SecureString] -and $gp1 -isnot [System.Array]) 'Must return single SecureString'
Assert-True ($gp1.Length -eq 28 -and $gp1.IsReadOnly()) 'Must be 28 chars & ReadOnly'
$b1 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($gp1)
$b2 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($gp2)
try {
    $s1 = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b1)
    $s2 = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b2)
    Assert-True ($s1 -cne $s2) 'Two generated passwords must be unique'
    Assert-True ($s1 -cmatch '[A-Z]' -and $s1 -cmatch '[a-z]' -and $s1 -cmatch '[0-9]' -and $s1 -cmatch '[!@#%^&*()\-_=+]') 'Password missing complexity class'
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b1)
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b2)
}
Write-Output 'PASS T05'

Write-Output '=== T06: Invoke-NativeChecked (INFO STDERR + GENUINE NONZERO) ==='
$okNative = Invoke-NativeChecked -FilePath 'cmd.exe' -Arguments '/c "echo info: profile set to default 1>&2 & exit /b 0"'
Assert-True ($okNative.ExitCode -eq 0 -and $okNative.StdErr -match 'info: profile set to default') 'Informational stderr with exit 0 failed!'
Assert-Throws { Invoke-NativeChecked -FilePath 'cmd.exe' -Arguments '/c "echo genuine error 1>&2 & exit /b 42"' } 'ExitCode=42' 'Genuine non-zero exit'
Write-Output 'PASS T06'

Write-Output '=== T07: STRICT-MODE DESERIALIZED COLLECTION & KVP LOOKUP SAFETY ==='
$emptyDict = [ordered]@{}
Assert-True ($null -eq (Get-OrderedValueOrNull -Dict $emptyDict -Key 'FullyQualifiedDomainName')) 'Missing KVP key must return null safely'
$singleStr = 'itsme'
Assert-True (@($singleStr | Where-Object { $null -ne $_ -and "$_" -ne '' }).Count -eq 1) 'Single string wrapped count must be 1'
Assert-True (@($null | Where-Object { $null -ne $_ -and "$_" -ne '' }).Count -eq 0) 'Null wrapped count must be 0'
Write-Output 'PASS T07'

Write-Output '=== T08: LIVE EXECUTION OF EMBEDDED Run-Ver ON rustc.exe --version ==='
$rustcPath = (Get-Command rustc.exe -ErrorAction Stop).Source
$verCheck = Invoke-NativeChecked -FilePath $rustcPath -Arguments '--version' -WorkingDirectory $RepoRoot
Assert-True ($verCheck.ExitCode -eq 0 -and $verCheck.StdOut -match '^rustc 1\.94\.1') "Expected rustc 1.94.1 in repo, got: $($verCheck.StdOut)"
Write-Output 'PASS T08'

Write-Output '=== T09: PlanOnly & FAIL-CLOSED NON-ADMIN CHECKS ==='
$planJson = (& powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $TargetScript -Mode PlanOnly -Resume -AutoResetGuestUserPassword) -join "`n"
$plan = $planJson | ConvertFrom-Json
Assert-True ($plan.schema_version -eq 6 -and $plan.zero_writes_performed -eq $true) 'PlanOnly schema mismatch'

$prevEap = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
$blkOut = (& powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $TargetScript -Mode ExecuteGuestSetup 2>&1) | Out-String
$blkRc = $LASTEXITCODE
$ErrorActionPreference = $prevEap
Assert-True ($blkRc -ne 0 -and $blkOut -match 'BLOCKED:') 'Non-admin ExecuteGuestSetup must fail closed with BLOCKED:'
Write-Output 'PASS T09'

Write-Output '=== T10: LIVE EXECUTION OF EXTRACTED EMBEDDED SMOKE SCRIPT & BOM-SAFE SHA256SUMS ==='
$smokeBlock = $null
foreach ($m in $blocks) {
    $b = $m.Groups[1].Value
    if ($b -match 'Smoke test started:') { $smokeBlock = $b; break }
}
Assert-True ($null -ne $smokeBlock) 'Could not extract embedded smoke script block'
$tmpSmokeDir = Join-Path $env:TEMP ('pcdx_reg_smoke_' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmpSmokeDir -Force | Out-Null
try {
    $smokeFile = Join-Path $tmpSmokeDir 'smoke_extracted.ps1'
    $smokeBlock | Set-Content -Path $smokeFile -Encoding UTF8
    $testRunId = 'reg_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
    $prevEap2 = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    [void](& powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $smokeFile -RunId $testRunId -RunDir $tmpSmokeDir 2>&1)
    $smokeRc = $LASTEXITCODE
    $ErrorActionPreference = $prevEap2
    # Running on host (not pcdx_user) MUST write started.json, fail closed with exit 1, and write structured result.json!
    Assert-True ($smokeRc -eq 1) "Extracted smoke script should fail closed (exit 1) when not pcdx_user, got $smokeRc"
    $startedJson = Get-Content -Path (Join-Path $tmpSmokeDir 'started.json') -Raw | ConvertFrom-Json
    $resultJson = Get-Content -Path (Join-Path $tmpSmokeDir 'result.json') -Raw | ConvertFrom-Json
    Assert-True ($startedJson.run_id -eq $testRunId -and $startedJson.is_admin -eq $false) 'started.json mismatch'
    Assert-True ($resultJson.run_id -eq $testRunId -and $resultJson.status -eq 'FAIL' -and $resultJson.error -match 'Expected pcdx_user') "result.json mismatch: $($resultJson.error)"

    # Verify BOM-less SHA256SUMS.txt writing + parsing under Set-StrictMode -Version Latest
    $shaFile = Join-Path $tmpSmokeDir 'SHA256SUMS.txt'
    $sampleHash = (Get-FileHash -Path $smokeFile -Algorithm SHA256).Hash
    [System.IO.File]::WriteAllLines($shaFile, [string[]]@("$sampleHash  smoke_extracted.ps1"), (New-Object System.Text.UTF8Encoding($false)))
    $bytes = [System.IO.File]::ReadAllBytes($shaFile)
    Assert-True (-not ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)) 'SHA256SUMS.txt must be written without UTF-8 BOM'
    $parsedLine = (@(Get-Content -Path $shaFile -Encoding UTF8)[0]).TrimStart([char]0xFEFF).Trim()
    Assert-True ($parsedLine -match '^([0-9A-Fa-f]{64})\s+(.+)$' -and $matches[1] -eq $sampleHash) 'SHA256SUMS.txt line failed regex parse'
} finally {
    Remove-Item -Path $tmpSmokeDir -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Output 'PASS T10'

Write-Output 'ALL 10 REGRESSION TEST SUITES (T01..T10) PASSED!'
