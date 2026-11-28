# Read-only identity probe shared by guest entry points.
function Assert-GuestFacts($facts) {
    if ($facts.vmName -notmatch '^PCDX-QA(10|11)-([0-9a-f]{32})$') { throw 'BLOCKED: dedicated run-specific Hyper-V name required' }
    $version = $Matches[1]
    $run = $Matches[2].ToLowerInvariant()
    if ($facts.machine -ne "PCDX-QA$version" -or $facts.manufacturer -ne 'Microsoft Corporation' -or
        $facts.model -ne 'Virtual Machine' -or $facts.productType -ne 1 -or $facts.domainJoined -or
        $facts.connected -ne 0 -or $facts.personalProfiles -ne 0 -or $facts.foreignAccounts -ne 0 -or
        $facts.uuid -notmatch '^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$' -or [guid]$facts.uuid -eq [guid]::Empty -or
        ($version -eq '10' -and $facts.build -ne 19045) -or ($version -eq '11' -and $facts.build -lt 26100)) {
        throw 'BLOCKED: guest hardware, OS, isolation or local-account inventory differs from the approved clean guest'
    }
    return $run
}

function Get-VerifiedAcceptanceGuest {
    $sys = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    $accounts = @(Get-LocalUser -ErrorAction Stop)
    $localTest = @($accounts | Where-Object { $_.Name -in 'pcdx_admin','pcdx_user' -and $_.Enabled -and $_.PrincipalSource -eq 'Local' })
    if ($localTest.Count -ne 2) { throw 'BLOCKED: both dedicated local guest accounts must exist' }
    $admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { $_.SID.Value })
    foreach ($u in $localTest) {
        if (($u.SID.Value -in $admins) -ne ($u.Name -eq 'pcdx_admin')) { throw 'BLOCKED: incorrect guest account role' }
    }
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    if ($id.User.Value -notin @($localTest | ForEach-Object { $_.SID.Value })) { throw 'BLOCKED: use a dedicated guest local account' }
    $profiles = @(Get-CimInstance Win32_UserProfile -ErrorAction Stop | Where-Object { !$_.Special -and $_.SID -notin @($localTest | ForEach-Object { $_.SID.Value }) })
    $facts = [ordered]@{
        vmName=(Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters' -Name VirtualMachineName -ErrorAction Stop).VirtualMachineName
        machine=$sys.Name; manufacturer=$sys.Manufacturer; model=$sys.Model; domainJoined=$sys.PartOfDomain
        build=[int]$os.BuildNumber; productType=[int]$os.ProductType
        uuid=(Get-CimInstance Win32_ComputerSystemProduct -ErrorAction Stop).UUID
        connected=@(Get-NetAdapter -ErrorAction Stop | Where-Object Status -eq 'Up').Count
        personalProfiles=$profiles.Count; foreignAccounts=@($accounts | Where-Object { $_.Enabled -and $_.Name -notin 'pcdx_admin','pcdx_user' }).Count
    }
    $run = Assert-GuestFacts $facts
    [pscustomobject]@{run=$run; vm=$facts.vmName; uuid=$facts.uuid; build=$facts.build; sid=$id.User.Value; user=$id.Name; elevated=([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)}
}
