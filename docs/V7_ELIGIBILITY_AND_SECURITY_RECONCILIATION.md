# R6_5_0 catalog eligibility review

The adapter column records implementation in `recovery/src/real_adapters.rs`. Each Windows write separately requires a verified target, applicable policy and dependency checks, a clear gaming gate, a protected worker and recovery prerequisites. Catalog membership and an installed adapter do not establish acceptance on the current device.

Of 145 catalog entries, 96 have a production adapter. These comprise 50 services, 24 scheduled tasks, eight registry values, seven adapter properties, two per-interface TCP values, one startup entry and four fact-based entries. All 44 protected entries are outside the production set. Four further entries are informational. XPS has a conditional designation without a write adapter.

## Service decisions

| Service | Impact requiring an individual decision | Current guard |
|---|---|---|
| XblAuthManager | Xbox Live authentication and sign-in | Disabling requires a verified Xbox inventory with no detected application. |
| XblGameSave | Xbox Live save synchronization | Same inventory check. Warn about cloud save synchronization. |
| XboxGipSvc | Xbox accessory management | The Xbox application inventory alone cannot establish absence of controllers or accessories. |
| XboxNetApiSvc | Xbox Live networking | Absence of an Xbox app does not prove multiplayer networking is unused. |
| Spooler | Physical and virtual print queues | A detected physical printer or unreadable printer inventory blocks disabling. |

Before broadening any disabling path, verify the particular dependencies on each OS, present the service-specific consequence, preserve exact startup and runtime state, and demonstrate rollback after an external change. No exception for protected services is implied.

## Catalog-to-worker mapping

Source snapshot: `fbbf084`, `optimizer/catalog.tsv` and `PRODUCTION_REAL_TWEAK_IDS`. The capability, prerequisite and conflict columns reproduce catalog declarations. Additional worker checks apply.

| Catalog ID | Setting | Class | Adapter | Capability | Requires | Conflicts |
|---|---|---|---|---|---|---|
| `svc.ajrouter` | AllJoyn device routing | Conditional | Present | - | - | - |
| `svc.appvclient` | Virtual application streaming | Conditional | Present | - | - | - |
| `svc.bdesvc` | BitLocker encryption | Protected | None | - | - | - |
| `svc.bluetoothuserservice` | Bluetooth user sessions | Conditional | Present | bluetooth | - | - |
| `svc.btagservice` | Hands-free audio | Conditional | Present | bluetooth | svc.bthserv | - |
| `svc.bthavctpsvc` | Bluetooth media controls | Conditional | Present | bluetooth | svc.bthserv | - |
| `svc.bthserv` | Bluetooth pairing | Conditional | Present | bluetooth | - | - |
| `svc.codexsandboxservice-openai-codex` | Codex sandbox isolation | Protected | None | - | - | - |
| `svc.cscservice` | Offline network files | Conditional | Present | - | - | - |
| `svc.diagtrack` | Windows diagnostic telemetry | Conditional | Present | - | - | - |
| `svc.dialogblockingservice` | Kiosk dialog blocking | Conditional | Present | - | - | - |
| `svc.dmwappushservice` | Device management messages | Conditional | Present | - | - | - |
| `svc.dps` | Diagnostic policy | Conditional | Present | - | - | - |
| `svc.dusmsvc` | Network data usage | Conditional | Present | - | - | - |
| `svc.fax` | Fax jobs | Conditional | Present | - | - | - |
| `svc.intel-r-platform-license-manager-service` | Intel platform licensing | Protected | None | - | - | - |
| `svc.jhi-service` | Intel trusted applications | Conditional | Present | - | - | - |
| `svc.lanmanserver` | File and printer sharing | Conditional | Present | - | - | - |
| `svc.mapsbroker` | Downloaded maps | Conditional | Present | - | - | - |
| `svc.mskeyboardfilter` | Kiosk keyboard filtering | Protected | None | - | - | - |
| `svc.netlogon` | Domain sign-in | Protected | None | - | - | - |
| `svc.nettcpportsharing` | Shared .NET TCP ports | Conditional | Present | - | - | - |
| `svc.nvdisplay-containerlocalsystem` | NVIDIA display controls | Conditional | Present | - | - | - |
| `svc.pcasvc` | Application compatibility assistance | Conditional | Present | - | - | - |
| `svc.rasman` | Dial-up and VPN connections | Conditional | Present | - | - | - |
| `svc.remoteaccess` | Remote routing and access | Conditional | Present | - | svc.rasman | - |
| `svc.remoteregistry` | Remote registry administration | Conditional | Present | - | - | - |
| `svc.retaildemo` | Retail demonstrations | Conditional | Present | - | - | - |
| `svc.sessionenv` | Remote Desktop configuration | Conditional | Present | - | svc.termservice | - |
| `svc.shpamsvc` | Shared computer management | Conditional | Present | - | - | - |
| `svc.spooler` | Printing | Conditional | Present | printers | - | - |
| `svc.ssdpsrv` | Network device discovery | Conditional | Present | - | - | - |
| `svc.ssh-agent` | SSH authentication | Conditional | Present | - | - | - |
| `svc.sysmain` | Application preloading | Conditional | Present | - | - | - |
| `svc.tabletinputservice` | Touch keyboard and handwriting | Conditional | Present | - | - | - |
| `svc.tapisrv` | Telephony | Conditional | Present | - | - | - |
| `svc.termservice` | Remote Desktop sessions | Conditional | Present | - | - | - |
| `svc.trkwks` | Linked file tracking | Conditional | Present | - | - | - |
| `svc.tzautoupdate` | Automatic time zone | Conditional | Present | - | - | - |
| `svc.uevagentservice` | Enterprise settings roaming | Conditional | Present | - | - | - |
| `svc.uhssvc` | Windows Update health | Protected | None | - | - | - |
| `svc.umrdpservice` | Remote device redirection | Conditional | Present | - | svc.termservice | - |
| `svc.wdiservicehost` | Local diagnostic host | Conditional | Present | - | svc.dps | - |
| `svc.wdisystemhost` | System diagnostic host | Conditional | Present | - | svc.dps | - |
| `svc.wdnissvc` | Defender network inspection | Protected | None | - | - | - |
| `svc.wersvc` | Windows error reporting | Conditional | Present | - | - | - |
| `svc.windefend` | Microsoft Defender Antivirus | Protected | None | - | - | - |
| `svc.wisvc` | Windows Insider enrollment | Conditional | Present | - | - | - |
| `svc.wlansvc` | Wi-Fi connections | Conditional | Present | - | - | - |
| `svc.wmiregistrationservice` | Vendor hardware management registration | Conditional | Present | - | - | - |
| `svc.wmpnetworksvc` | Media library sharing | Conditional | Present | - | - | - |
| `svc.wpnuserservice` | User push notifications | Conditional | Present | - | - | - |
| `svc.wsearch` | Windows search indexing | Conditional | Present | - | - | - |
| `svc.wwansvc` | Cellular broadband | Conditional | Present | - | - | - |
| `svc.xblauthmanager` | Xbox sign-in | Conditional | Present | xbox | - | - |
| `svc.xblgamesave` | Xbox cloud saves | Conditional | Present | xbox | - | - |
| `svc.xboxgipsvc` | Xbox accessory management | Conditional | Present | xbox | - | - |
| `svc.xboxnetapisvc` | Xbox multiplayer networking | Conditional | Present | xbox | - | - |
| `task.machinecore` | Brave core updates | Conditional | Present | brave | - | - |
| `task.machineua` | Brave scheduled update check | Conditional | Present | brave | - | - |
| `task.ad-rms-rights-policy-template-management-automated` | Rights policy template refresh | Protected | None | - | - | - |
| `task.policyconverter` | Application identity policy conversion | Protected | None | - | - | - |
| `task.verifiedpublishercertstorecheck` | Verified publisher certificates | Protected | None | - | - | - |
| `task.marebackup` | Compatibility backup | Conditional | Present | - | - | - |
| `task.microsoft-compatibility-appraiser` | Application compatibility assessment | Conditional | Present | - | - | - |
| `task.programdataupdater` | Application inventory refresh | Conditional | Present | - | - | - |
| `task.startupapptask` | Startup application assessment | Conditional | Present | - | - | - |
| `task.pre-staged-app-cleanup` | Staged application cleanup | Conditional | Present | - | - | - |
| `task.proxy` | Disk check reporting | Protected | None | - | - | - |
| `task.license-validation` | Application license validation | Protected | None | - | - | - |
| `task.licenseimdsintegration` | License metadata integration | Protected | None | - | - | - |
| `task.consolidator` | Usage statistics consolidation | Conditional | Present | - | - | - |
| `task.usbceip` | USB experience reporting | Conditional | Present | - | - | - |
| `task.integritycheck` | Device directory integrity | Protected | None | - | - | - |
| `task.microsoft-windows-diskdiagnosticdatacollector` | Disk diagnostics collection | Protected | None | - | - | - |
| `task.microsoft-windows-diskdiagnosticresolver` | Disk diagnostics resolution | Protected | None | - | - | - |
| `task.dmclient` | Feedback prompts | Conditional | Present | - | - | - |
| `task.dmclientonscenariodownload` | Scenario feedback prompts | Conditional | Present | - | - | - |
| `task.property-definition-sync` | File classification properties | Conditional | Present | - | - | - |
| `task.wakeupandcontinueupdates` | Resume Store updates | Protected | None | - | - | - |
| `task.wakeupandscanforupdates` | Check for Store updates | Protected | None | - | - | - |
| `task.uninstallation` | Unused language component cleanup | Conditional | Present | - | - | - |
| `task.winsat` | Windows performance assessment | Conditional | Present | - | - | - |
| `task.detecthardwarechange` | Autopilot hardware detection | Protected | None | - | - | - |
| `task.remediatehardwarechange` | Autopilot hardware remediation | Protected | None | - | - | - |
| `task.retry` | Retry device provisioning | Protected | None | - | - | - |
| `task.runonreboot` | Provision device at reboot | Protected | None | - | - | - |
| `task.mapstoasttask` | Map notifications | Conditional | Present | - | - | - |
| `task.mapsupdatetask` | Offline map updates | Conditional | Present | - | - | - |
| `task.runfullmemorydiagnostic` | Full memory diagnostic | Protected | None | - | - | - |
| `task.background-synchronization` | Background offline file sync | Conditional | Present | - | - | - |
| `task.logon-synchronization` | Sign-in offline file sync | Conditional | Present | - | - | - |
| `task.sqm-tasks` | Performance improvement statistics | Conditional | Present | - | - | - |
| `task.analyzesystem` | Power efficiency diagnostics | Conditional | Present | - | - | - |
| `task.account-cleanup` | Shared computer account cleanup | Protected | None | - | - | - |
| `task.familysafetymonitor` | Family Safety monitoring | Protected | None | - | - | - |
| `task.svcrestarttasklogon` | License service restart at sign-in | Protected | None | - | - | - |
| `task.svcrestarttasknetwork` | License service restart on network | Protected | None | - | - | - |
| `task.storage-tiers-optimization` | Tiered storage optimization | Protected | None | - | - | - |
| `task.licenseacquisition` | Subscription license acquisition | Protected | None | - | - | - |
| `task.hybriddrivecacheprepopulate` | Hybrid drive cache preparation | Conditional | Present | - | - | - |
| `task.hybriddrivecacherebalance` | Hybrid drive cache balancing | Conditional | Present | - | - | - |
| `task.runupdatenotificationmgr` | Update notifications | Protected | None | - | - | - |
| `task.reboot-ac` | Update restart on AC power | Protected | None | - | - | - |
| `task.reboot-battery` | Update restart on battery | Protected | None | - | - | - |
| `task.schedule-maintenance-work` | Update maintenance scheduling | Protected | None | - | - | - |
| `task.schedule-wake-to-work` | Wake device for updates | Protected | None | - | - | - |
| `task.schedule-work` | Schedule update work | Protected | None | - | - | - |
| `task.hiveuploadtask` | User profile hive upload | Conditional | Present | - | - | - |
| `task.performremediation` | Windows Update repair | Protected | None | - | - | - |
| `task.queuereporting` | Queued error reports | Conditional | Present | - | - | - |
| `task.automatic-device-join` | Workplace device registration | Protected | None | - | - | - |
| `task.device-sync` | Workplace device sync | Protected | None | - | - | - |
| `task.recovery-check` | Workplace registration recovery | Protected | None | - | - | - |
| `reg.networkthrottlingindex` | Multimedia network throttling | Conditional | Present | - | - | - |
| `reg.powerthrottlingoff` | Global power throttling override | Conditional | Present | - | - | - |
| `reg.win32priorityseparation` | Foreground scheduling preference | Conditional | Present | - | - | - |
| `reg.enableprefetcher` | Application prefetch override | Conditional | Present | - | - | - |
| `reg.gamedvr-enabled` | User game recording preference | Conditional | Present | - | - | - |
| `reg.appcaptureenabled` | Application capture preference | Conditional | Present | - | - | - |
| `reg.allowgamedvr` | Organization game recording policy | Protected | None | - | - | - |
| `reg.allowtelemetry` | Diagnostic data policy | Protected | None | - | - | - |
| `reg.excludewudriversinqualityupdate` | Driver delivery policy | Protected | None | - | - | - |
| `nic.energy-efficient-ethernet` | Energy-Efficient Ethernet | Conditional | Present | ethernet | - | - |
| `nic.advanced-eee` | Advanced EEE | Conditional | Present | ethernet | - | - |
| `nic.green-ethernet` | Green Ethernet | Conditional | Present | ethernet | - | - |
| `nic.interrupt-moderation` | Interrupt Moderation | Conditional | Present | ethernet | - | - |
| `nic.jumbo-packet` | Jumbo Packet | Conditional | Present | ethernet | - | - |
| `nic.power-saving-mode` | Power Saving Mode | Conditional | Present | ethernet | - | - |
| `nic.gigabit-lite` | Gigabit Lite | Conditional | Present | ethernet | - | - |
| `tcp.tcpnodelay` | TCP send buffering override | Conditional | Present | - | - | - |
| `tcp.tcpackfrequency` | TCP acknowledgement frequency | Conditional | Present | - | - | - |
| `startup.pcdx` | Launch PC Detective at sign-in | Conditional | Present | - | - | - |
| `background.policy` | Background app policy | Protected | None | - | - | - |
| `gaming.mode` | Game Mode preference | Conditional | Present | - | - | - |
| `cpu.ac-maximum` | Maximum processor state on AC | Conditional | Present | - | - | - |
| `gpu.preference` | Per-app graphics preferences | Informational | None | - | - | - |
| `memory.pagefile` | Automatic page file management | Informational | None | - | - | - |
| `network.rss` | Receive-side scaling | Informational | None | - | - | - |
| `power.balanced` | Balanced power plan | Conditional | Present | - | - | power.performance |
| `privacy.advertising` | Advertising ID preference | Conditional | Present | - | - | - |
| `features.xps` | XPS document writer | Conditional | None | - | - | - |
| `visual.animation` | Window animation | Eligible | Present | - | - | - |
| `storage.trim` | Filesystem trim notifications | Informational | None | - | - | - |
| `power.performance` | High performance power plan | Conditional | Present | - | - | power.balanced |
