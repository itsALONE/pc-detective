# Exercise the exact embedded feedback probe against an in-memory task scheduler.
# Do not dot-source inspect.ps1; its other top-level queries read the real machine.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$tokens = $null
$errors = $null
$file = Join-Path $PSScriptRoot '..\src\inspect.ps1'
$ast = [Management.Automation.Language.Parser]::ParseFile($file,[ref]$tokens,[ref]$errors)
if ($errors.Count) {throw $errors[0]}
function Extract([scriptblock]$match) {
    $nodes = @($ast.FindAll($match,$true))
    if ($nodes.Count -ne 1) {throw 'Expected exactly one matching source node'}
    [scriptblock]::Create($nodes[0].Extent.Text)
}
. (Extract {param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Probe'})
. (Extract {param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Row'})
$probe = Extract {param($n) $n -is [Management.Automation.Language.ForEachStatementAst] -and $n.Variable.VariablePath.UserPath -eq 'taskName'}

$base = '\Microsoft\Windows\Feedback\Siuf'
$folder = [pscustomobject]@{}
$folder | Add-Member ScriptMethod GetTask {
    param($name)
    if (!$registrations.ContainsKey($name)) {throw "Missing task $name"}
    return $registrations[$name]
}
$schedulerStub = [pscustomobject]@{}
$schedulerStub | Add-Member ScriptMethod Connect {}
$schedulerStub | Add-Member ScriptMethod GetFolder {
    param($path)
    if ($path -cne $base) {throw "Unexpected task folder $path"}
    return $folder
}
function New-Object([string]$ComObject) {
    if ($ComObject -cne 'Schedule.Service') {throw 'Unexpected COM class'}
    return $schedulerStub
}

foreach ($case in 'idle','busy','missing','invalid') {
    $registrations = @{
        DmClient = [pscustomobject]@{Path="$base\DmClient";Enabled=$true;State=3}
        DmClientOnScenarioDownload = [pscustomobject]@{Path="$base\DmClientOnScenarioDownload";Enabled=$false;State=1}
    }
    switch ($case) {
        busy { $registrations.DmClient.State = 4 }
        missing { $registrations.Remove('DmClient') }
        invalid { $registrations.DmClient.Enabled = 'false' }
    }
    $scan = @{}
    & $probe
    $record = $scan['task.dmclient']
    $other = $scan['task.dmclientonscenariodownload']
    if ($scan.Count -ne 2 -or $other.status -ne 'Known' -or $other.rows.Count -ne 1 -or
        $other.rows[0].enabled -ne $false -or $other.rows[0].detail -ne 'TaskState=1') {
        throw "$case affected the unrelated task"
    }
    if ($case -in 'idle','busy') {
        if ($record.status -ne 'Known' -or $record.rows.Count -ne 1 -or
            $record.rows[0].key -cne "$base\DmClient" -or !$record.rows[0].enabled -or
            $record.rows[0].detail -ne "TaskState=$($registrations.DmClient.State)") {throw "Incorrect observation for $case"}
    } elseif ($record.status -eq 'Known' -or $record.rows.Count -ne 0) {throw "Unexpected known state for $case"}
    Write-Output "PASS $case"
}
