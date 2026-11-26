# Inspect the exact embedded providers without executing them.
$ErrorActionPreference = 'Stop'
$allowed = @('Add-Type','ConvertFrom-Json','ConvertTo-Json','Find-ActiveGamesOrAntiCheat',
    'ForEach-Object','Get-AppxPackage','Get-ChildItem','Get-CimInstance','Get-Item','Get-ItemPropertyValue',
    'Get-NetAdapter','Get-NetAdapterAdvancedProperty','Get-NetAdapterRss','Get-PhysicalDisk',
    'Get-PnpDevice','Get-Process','Get-ScheduledTask','Join-Path','New-Object','Probe','Read-Value',
    'Row','Sort-Object','Test-IsElevated','Test-Path','Where-Object')
foreach ($file in '..\src\inspect.ps1','..\..\scripts\game_safety.ps1') {
    $tokens = $null
    $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot $file),[ref]$tokens,[ref]$errors)
    if ($errors.Count) { throw $errors[0] }
    foreach ($cmd in $ast.FindAll({param($n) $n -is [Management.Automation.Language.CommandAst]}, $true)) {
        $name = $cmd.GetCommandName()
        $text = $cmd.Extent.Text
        if ($name -in $allowed) { continue }
        if ($text -ceq '& $read') {continue}
        if ($text -ceq '& "$env:SystemRoot\System32\powercfg.exe" /query SCHEME_CURRENT SUB_PROCESSOR PROCTHROTTLEMAX') {continue}
        if ($text -ceq '& "$env:SystemRoot\System32\fsutil.exe" behavior query DisableDeleteNotify') {continue}
        if ($text -cin '& $tool /list','& $tool /getactivescheme') {continue}
        throw "Unexpected inspection command: $text"
    }
}
'PASS: fixed provider command inventory and script syntax'
