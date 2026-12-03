# Run just the shipped value reader against a fake key. No registry provider is opened.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../src/inspect.ps1'),[ref]$tokens,[ref]$errors)
if ($errors.Count) {throw $errors[0]}
foreach ($name in 'Probe','Read-Value','Row') {
    $fn = @($ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true))
    if ($fn.Count -ne 1) {throw "Missing function $name"}
    . ([scriptblock]::Create($fn[0].Extent.Text))
}
$userTarget = 'HKCU:\System\GameConfigStore|GameDVR_Enabled'
$policyTarget = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\GameDVR|AllowGameDVR'
function Get-Item([string]$LiteralPath,[string]$ErrorAction) {
    if ($LiteralPath -ne $target.Split('|')[0]) {throw 'Unexpected path'}
    if ($scenario -in 'missing-unlisted-key','missing-user-key','missing-policy-key') {throw [Management.Automation.ItemNotFoundException]::new('missing')}
    if ($scenario -eq 'access-denied') {throw [UnauthorizedAccessException]::new('denied')}
    return $fake
}
$fake = [pscustomobject]@{}
$fake | Add-Member ScriptMethod GetValueNames {if ($scenario -ne 'absent-value') {return $target.Split('|')[1]}}
$fake | Add-Member ScriptMethod GetValueKind {param($name) if ($scenario -eq 'wrong-kind') {'String'} else {'DWord'}}
$fake | Add-Member ScriptMethod GetValue {param($name) if ($scenario -eq 'custom') {-1} elseif ($scenario -eq 'zero'){0} else {1}}
foreach ($scenario in 'missing-unlisted-key','missing-user-key','missing-policy-key','access-denied','absent-value','custom','binary','zero','wrong-kind') {
    $target = if ($scenario -eq 'missing-unlisted-key') { 'HKCU:\Software\UnlistedFixture|Setting' } elseif ($scenario -eq 'missing-policy-key') {$policyTarget} else {$userTarget}
    $scan=@{}
    Probe 'test' { Read-Value $target $true }
    $o=$scan.test
    $valid=switch ($scenario) {
        'missing-unlisted-key' {$o.status -ne 'Known' -and $o.rows.Count -eq 0}
        'access-denied' {$o.status -ne 'Known' -and $o.rows.Count -eq 0}
        {$_ -in 'missing-user-key','missing-policy-key','absent-value'} {$o.status -eq 'Known' -and $o.rows.Count -eq 1 -and $o.rows[0].detail -ceq 'Absent' -and $o.rows[0].key -ceq $target -and $null -eq $o.rows[0].enabled}
        'zero' {$o.status -eq 'Known' -and $o.rows[0].detail -ceq 'DWord 0' -and $o.rows[0].enabled -eq $false}
        'custom' {$o.status -eq 'Known' -and $o.rows.Count -eq 1 -and $o.rows[0].detail -ceq 'DWord -1' -and $null -eq $o.rows[0].enabled}
        'binary' {$o.status -eq 'Known' -and $o.rows.Count -eq 1 -and $o.rows[0].enabled -eq $true}
        'wrong-kind' {$o.status -eq 'Known' -and $o.rows.Count -eq 1 -and $null -eq $o.rows[0].enabled}
    }
    if (!$valid) {throw "Incorrect observation for $scenario"}
    "PASS $scenario"
}
