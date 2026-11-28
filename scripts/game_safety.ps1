Add-Type -AssemblyName System.ServiceProcess -ErrorAction Stop

function Test-IsElevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Find-ActiveGamesOrAntiCheat {
    $procPattern = '(?i)^(rob[ _-]?run.*|easyanticheat.*|vgc|vgtray|vanguard.*|faceit.*|beservice.*|bedaisy|battleye.*|ricochet.*|eaanticheat.*|esportal.*|eseaclient.*|hoyokprotect.*|xhunter1|cs2|valorant.*|overwatch|cod|r5apex|fortnite.*|tslgame|pubg|eldenring|cyberpunk2077)$'
    $drvPattern  = '(?i)^(easyanticheat.*|eac_.*|eaanticheat.*|vgk|mhyprot.*|vanguard.*|faceit.*|bedaisy|battleye.*|ricochet.*|randgrid|atvi.*|eseadriver.*|xhunter1|hoyokprotect.*)$'
    $dispPattern = '(?i)(easy\s*anti-?cheat|vanguard|battleye|faceit|ricochet|ea\s*anticheat)'
    $hits = New-Object System.Collections.Generic.List[string]

    foreach ($p in @(Get-Process -ErrorAction Stop | Where-Object { $_.ProcessName -match $procPattern })) {
        $hits.Add("Process:$($p.ProcessName)(PID $($p.Id))")
    }
    foreach ($d in @([System.ServiceProcess.ServiceController]::GetDevices() | Where-Object {
        ($_.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Running -or
         $_.Status -eq [System.ServiceProcess.ServiceControllerStatus]::StartPending) -and (
            ($_.ServiceName -match $drvPattern) -or ($_.DisplayName -match $dispPattern)
        )
    })) {
        $hits.Add("Driver:$($d.ServiceName)[$($d.Status)]")
    }
    return @($hits | Sort-Object -Unique)
}
