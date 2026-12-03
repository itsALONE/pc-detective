# Lightweight in-memory probe verification for Batch A user preferences (`privacy.advertising` & `startup.pcdx`).
# Zero registry providers opened, zero builds, 100% gaming-safe.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../src/inspect.ps1'), [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw $errors[0] }
foreach ($name in 'Probe', 'Read-Value', 'Row') {
    $fn = @($ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true))
    if ($fn.Count -ne 1) { throw "Missing function $name" }
    . ([scriptblock]::Create($fn[0].Extent.Text))
}

$advTarget = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo|Enabled'
$advPolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo|DisabledByGroupPolicy'
function Get-Item([string]$LiteralPath, [string]$ErrorAction) {
    if ($LiteralPath -ne $target.Split('|')[0]) { throw "Unexpected path: $LiteralPath" }
    if ($scenario -in 'missing-unlisted-key','missing-user-key', 'missing-policy-key') { throw [Management.Automation.ItemNotFoundException]::new('missing') }
    if ($scenario -eq 'access-denied') { throw [UnauthorizedAccessException]::new('denied') }
    return $fake
}
$fake = [pscustomobject]@{}
$fake | Add-Member ScriptMethod GetValueNames { if ($scenario -ne 'absent-value') { return $target.Split('|')[1] } }
$fake | Add-Member ScriptMethod GetValueKind { param($name) if ($scenario -eq 'wrong-kind') { 'String' } else { 'DWord' } }
$fake | Add-Member ScriptMethod GetValue { param($name) if ($scenario -eq 'custom') { -1 } elseif ($scenario -eq 'zero') { 0 } else { 1 } }

foreach ($scenario in 'missing-unlisted-key','missing-user-key', 'missing-policy-key', 'access-denied', 'absent-value', 'zero', 'binary', 'custom', 'wrong-kind') {
    $target = if ($scenario -eq 'missing-unlisted-key') { 'HKCU:\Software\UnlistedFixture|Setting' } elseif ($scenario -eq 'missing-policy-key') { $advPolicy } else { $advTarget }
    $scan = @{}
    Probe 'test' { Read-Value $target $true }
    $o = $scan.test
    $ok = switch ($scenario) {
        'missing-unlisted-key' { $o.status -ne 'Known' -and $o.rows.Count -eq 0 }
        'access-denied' { $o.status -ne 'Known' -and $o.rows.Count -eq 0 }
        { $_ -in 'missing-user-key','missing-policy-key', 'absent-value' } { $o.status -eq 'Known' -and $o.rows.Count -eq 1 -and $o.rows[0].detail -ceq 'Absent' -and $o.rows[0].key -ceq $target -and $null -eq $o.rows[0].enabled }
        'zero' { $o.status -eq 'Known' -and $o.rows[0].detail -ceq 'DWord 0' -and $o.rows[0].enabled -eq $false }
        'binary' { $o.status -eq 'Known' -and $o.rows[0].detail -ceq 'DWord 1' -and $o.rows[0].enabled -eq $true }
        'custom' { $o.status -eq 'Known' -and $o.rows[0].detail -ceq 'DWord -1' -and $null -eq $o.rows[0].enabled }
        'wrong-kind' { $o.status -eq 'Known' -and $null -eq $o.rows[0].enabled }
    }
    if (-not $ok) { throw "Batch A probe failed for $scenario" }
    "PASS advertising-$scenario"
}
