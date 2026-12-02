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

function Test-SafeModeMinimalKernel {
    param([string]$EnvSafeBoot = $env:SAFEBOOT_OPTION)
    if ($EnvSafeBoot -cne 'MINIMAL') { return $false }
    $opt = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Option' -Name OptionValue -ErrorAction SilentlyContinue
    if ($null -eq $opt -or [int]$opt.OptionValue -ne 1) {
        throw 'BLOCKED: SAFEBOOT_OPTION=MINIMAL set without genuine kernel SafeBoot Minimal OptionValue=1'
    }
    return $true
}

function Assert-SafeModeMinimalNetworkIsolated {
    param(
        [object[]]$ServiceStates = $null,
        [object[]]$DriverStates = $null,
        [object[]]$NetInterfaces = $null,
        [switch]$SimulateIpHelperUnavailable
    )
    Add-Type -AssemblyName System.ServiceProcess -ErrorAction Stop
    $netSvcs = @('Dhcp','Dnscache','LanmanWorkstation','NlaSvc','Netman','nsi')
    if ($null -eq $ServiceStates) {
        $ServiceStates = @(foreach ($name in $netSvcs) {
            $s = Get-Service -Name $name -ErrorAction SilentlyContinue
            if ($null -ne $s) { [pscustomobject]@{ Name = $s.Name; Status = [string]$s.Status } }
        })
    }
    foreach ($s in $ServiceStates) {
        if ($s.Name -in $netSvcs -and $s.Status -ne 'Stopped') {
            throw "BLOCKED: networking service '$($s.Name)' is $($s.Status) in Safe Mode Minimal"
        }
    }
    $netDrvs = @('Tcpip','netvsc')
    if ($null -eq $DriverStates) {
        $DriverStates = @([System.ServiceProcess.ServiceController]::GetDevices() |
            Where-Object { $_.ServiceName -in $netDrvs } |
            ForEach-Object { [pscustomobject]@{ Name = $_.ServiceName; Status = [string]$_.Status } })
    }
    foreach ($d in $DriverStates) {
        if ($d.Name -in $netDrvs -and $d.Status -ne 'Stopped') {
            throw "BLOCKED: networking driver '$($d.Name)' is $($d.Status) in Safe Mode Minimal"
        }
    }
    if ($SimulateIpHelperUnavailable) {
        return 0
    }
    $connected = 0
    try {
        $ifaces = if ($null -ne $NetInterfaces) { $NetInterfaces } else { [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() }
        foreach ($ni in @($ifaces)) {
            if ([string]$ni.NetworkInterfaceType -eq 'Loopback') { continue }
            if ([string]$ni.OperationalStatus -eq 'Up') { $connected++ }
        }
    } catch [System.Net.NetworkInformation.NetworkInformationException] {
        # Expected in Safe Mode Minimal because nsi and Tcpip are verified Stopped above.
        $connected = 0
    }
    return $connected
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
    $uuid = (Get-CimInstance Win32_ComputerSystemProduct -ErrorAction Stop).UUID
    $inSafeMode = ($env:SAFEBOOT_OPTION -eq 'MINIMAL') -and (Test-SafeModeMinimalKernel)
    $vmNameProp = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters' -Name VirtualMachineName -ErrorAction SilentlyContinue
    $vmName = if ($null -ne $vmNameProp -and -not [string]::IsNullOrWhiteSpace([string]$vmNameProp.VirtualMachineName)) {
        [string]$vmNameProp.VirtualMachineName
    } elseif ($inSafeMode) {
        # In Safe Mode Minimal, Hyper-V Data Exchange (vmickvpexchange) is stopped so the volatile
        # Guest\Parameters key is absent. Fall back ONLY to an admin-only protected binding.json whose
        # hardware UUID matches this VM and whose machine name matches PCDX-QA10/PCDX-QA11.
        $qaRoot = 'C:\ProgramData\PCDXGuestQA'
        $matchedRun = @()
        if (Test-Path -LiteralPath $qaRoot -PathType Container) {
            $priv = @('S-1-5-32-544','S-1-5-18')
            $rootItem = Get-Item -LiteralPath $qaRoot -Force -ErrorAction Stop
            $rootAcl = Get-Acl -LiteralPath $qaRoot
            if (($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or !$rootAcl.AreAccessRulesProtected -or $rootAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $priv) {
                throw 'BLOCKED: untrusted PCDXGuestQA root in Safe Mode'
            }
            foreach ($sub in @(Get-ChildItem -LiteralPath $qaRoot -Directory -Force -ErrorAction Stop)) {
                if ($sub.Name -notmatch '^[0-9a-f]{32}$' -or ($sub.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
                $bp = Join-Path $sub.FullName 'binding.json'
                if (!(Test-Path -LiteralPath $bp -PathType Leaf)) { continue }
                $bObj = Get-Content -LiteralPath $bp -Raw | ConvertFrom-Json -ErrorAction Stop
                if ($bObj.uuid -ceq $uuid -and $bObj.run -ceq $sub.Name) { $matchedRun += $sub.Name }
            }
        }
        if ($matchedRun.Count -ne 1) { throw 'BLOCKED: unable to uniquely verify Hyper-V VM binding in Safe Mode Minimal' }
        "$($sys.Name)-$($matchedRun[0])"
    } else {
        throw 'BLOCKED: Hyper-V Guest Parameters VirtualMachineName missing'
    }
    # Verify network isolation strictly: in Safe Mode Minimal, MSFT_NetAdapter CIM is unregistered
    # (0x800106d9) because networking is off, so verify kernel SafeBoot=1 + stopped net services/drivers + IP Helper.
    $connectedCount = if ($inSafeMode) {
        Assert-SafeModeMinimalNetworkIsolated
    } else {
        @(Get-NetAdapter -ErrorAction Stop | Where-Object Status -eq 'Up').Count
    }
    $facts = [ordered]@{
        vmName=$vmName
        machine=$sys.Name; manufacturer=$sys.Manufacturer; model=$sys.Model; domainJoined=$sys.PartOfDomain
        build=[int]$os.BuildNumber; productType=[int]$os.ProductType
        uuid=$uuid
        connected=$connectedCount
        personalProfiles=$profiles.Count; foreignAccounts=@($accounts | Where-Object { $_.Enabled -and $_.Name -notin 'pcdx_admin','pcdx_user' }).Count
    }
    $run = Assert-GuestFacts $facts
    [pscustomobject]@{run=$run; vm=$facts.vmName; uuid=$facts.uuid; build=$facts.build; sid=$id.User.Value; user=$id.Name; elevated=([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)}
}
