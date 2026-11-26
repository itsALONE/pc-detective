# PC Detective X V7.0 — Phase 5A: Complete 145-Entry Real-Write Adapter Expansion Roadmap

> **IMPORTANT SAFETY NOTICE:** This document is a **design and classification roadmap ONLY**.
> **ZERO new real-write adapters are implemented or enabled in Phase 5A.**
> Currently, **only 1 entry** (`visual.animation`) is implemented as a real-write adapter (still disabled on the host until `VM-01..VM-14` pass on disposable Windows 10 and Windows 11 VMs).
> Every single one of the **145** catalog entries in `optimizer/catalog.tsv` (`1 E + 40 C + 42 I + 62 P = 145`) is reviewed individually below.

---

## 1. Summary of Expansion Waves (Post-VM Acceptance Only)

| Wave | Scope & Strategy | Entry Count | Prerequisites Before Enabling Any Adapter |
|---|---|---:|---|
| **Already Implemented (Wave 0)** | `visual.animation` (HKCU/SPI window animation) | **1** | Pass `VM-01..VM-14` on Win10 `22H2` + Win11 `24H2` |
| **Wave 1 (High-Value Gaming & Safe User/Power Customization)** | Clean HKCU gaming/privacy/startup keys & native `powercfg` active scheme switching — zero service/driver disruption, 100% deterministic rollback | **7** | Wave 0 VM acceptance + per-adapter unit, rollback & conflict tests + Separate-Admin `Scope::User` guard |
| **Wave 2 (Conditional Hardware / NIC & Safe Optional Services/Tasks)** | Verified PowerShell/WMI Ethernet NIC advanced properties (excluding Jumbo Frames by default), optional non-core Windows services (`Spooler`, `Fax`, `MapsBroker`, `WSearch`, Xbox stack when unused), and feedback/maps scheduled tasks | **30** | Wave 1 VM acceptance + SCM `StartType` exact-capture adapter + Task Scheduler exact-state adapter + NIC rollback-on-link-loss watchdog |
| **Wave 3 (Conditional / Expert-Gated & Reboot-Required Options)** | Per-user dynamic services (`BluetoothUserService_*`, `WpnUserService_*`), `nic.jumbo-packet` (MTU mismatch risk), `features.xps` (DISM reboot), and carefully vetted expert-only tuning entries (`svc.sysmain`, `cpu.ac-maximum`, `gpu.preference`, `network.rss`) | **8** | Wave 2 VM acceptance + dynamic template service handling + reboot-aware verification + explicit expert confirmation gate |
| **Remain Read-Only / Informational (No Real-Write Adapter)** | Low-value, OS-deprecated, vendor-owned, placebo/myth, or destabilizing registry/TCP/telemetry/maintenance entries | **37** | Permanently read-only inspection & honest explanation (no real-write adapter) |
| **Permanently Excluded (`Protected`)** | Security (Defender, BitLocker), Windows Update, Licensing, Networking core (`WlanSvc`, `LanmanServer`, `RasMan`), RDP, Policy HKLM overrides, Third-party/Enterprise/Hardware diagnostics | **62** | **NEVER** eligible for automated modification — hard-blocked in engine & worker |
| **TOTAL CATALOG** | Complete 1:1 coverage of `optimizer/catalog.tsv` | **145** | Matches `catalog.tsv` (lines 2–146) |

---

## 2. Wave 1 — Highest Priority Gaming & Windows Customization Candidates (7 Entries)

These 7 entries deliver immediate, genuinely useful gaming and Windows customization value, use clean documented APIs (`HKCU` registry values or `powercfg`), require **zero reboot**, have **zero anti-cheat risk**, and support **exact before-value / absent-value rollback**:

| # | ID | Category | Current Class | Proposed Post-VM Target | Why High Priority & Exact Reversibility Requirement |
|---:|---|---|---|---|---|
| 1 | `reg.gamedvr-enabled` | Gaming | `C` | **Wave 1 (`E`)** | Disabling background Xbox Game DVR recording is a top gaming customization; clean `HKCU` DWORD (`0`/`1`/absent), zero reboot, exact value/delete rollback. |
| 2 | `reg.appcaptureenabled` | Gaming | `C` | **Wave 1 (`E`)** | Companion `HKCU` GameDVR capture toggle; prevents background video capture overhead without touching `HKLM\Policies`; exact DWORD/absent rollback. |
| 3 | `gaming.mode` | Gaming | `I` | **Wave 1 (`E`)** | Native Windows Game Mode (`HKCU\Software\Microsoft\GameBar\AutoGameModeEnabled`); officially supported Microsoft gaming control (default ON on Win11); clean DWORD/absent rollback. |
| 4 | `power.performance` | Power | `C` | **Wave 1 (`E`)** | Switching to High Performance power plan via `powercfg /setactive <GUID>` (reading active GUID first); conflicts with `power.balanced`; exact prior-GUID restoration. |
| 5 | `power.balanced` | Power | `C` | **Wave 1 (`E`)** | Clean return to Balanced power plan (especially important on hybrid Intel/AMD CPUs where Balanced can outperform High Performance); exact prior-GUID restoration. |
| 6 | `privacy.advertising` | Privacy | `C` | **Wave 1 (`E`)** | Clean `HKCU` Windows Advertising ID toggle (`AdvertisingInfo\Enabled`); popular privacy customization with zero system risk and exact DWORD/absent rollback. |
| 7 | `startup.pcdx` | Startup | `C` | **Wave 1 (`E`)** | App's own `HKCU\...\Run\PCDetectiveX` startup entry; 100% self-owned, clean string/delete rollback. |

---

## 3. Complete Individual Review of All 145 Catalog Entries

### A. Services (`58` entries — lines 2–59 of `optimizer/catalog.tsv`)

| # | ID | Target | Class | Roadmap Decision | Rationale & Safety / Rollback Notes |
|---:|---|---|---|---|---|
| 1 | `svc.ajrouter` | `AJRouter` | `I` | **Read-Only** | Deprecated/manual-trigger AllJoyn router; disabling gives negligible gaming gain. |
| 2 | `svc.appvclient` | `AppVClient` | `C` | **Wave 2** | Enterprise App-V streaming; safe SCM `StartType` capture/restore when unused. |
| 3 | `svc.bdesvc` | `BDESVC` | `P` | **Excluded (Protected)** | BitLocker drive encryption — security/data-loss risk. |
| 4 | `svc.bluetoothuserservice` | `BluetoothUserService_*` | `C` | **Wave 3 (Conditional)** | Dynamic per-user template service (`_*`); requires template + instance rollback handling & Bluetooth capability gate. |
| 5 | `svc.btagservice` | `BTAGService` | `C` | **Wave 2** | Bluetooth hands-free audio; safe only when `bluetooth` capability absent or user explicitly opts out; depends on `svc.bthserv`. |
| 6 | `svc.bthavctpsvc` | `BthAvctpSvc` | `C` | **Wave 2** | Bluetooth AVRCP media controls; gated by `bluetooth` capability & `svc.bthserv`. |
| 7 | `svc.bthserv` | `bthserv` | `C` | **Wave 2** | Bluetooth pairing service; gated by `bluetooth` capability & dependent services (`BTAGService`, `BthAvctpSvc`). |
| 8 | `svc.codexsandboxservice-openai-codex` | `CodexSandboxService.OpenAI.Codex` | `P` | **Excluded (Protected)** | Third-party AI sandbox isolation service — never modify. |
| 9 | `svc.cscservice` | `CscService` | `C` | **Wave 2** | Enterprise Offline Files; safe reversible SCM `StartType` when not using SMB offline sync. |
| 10 | `svc.diagtrack` | `DiagTrack` | `I` | **Read-Only** | Windows telemetry service; disabling can break Insider/Feedback/diagnostic tooling and yields unverified FPS gains; keep read-only unless future privacy wave proves clean Win11 behavior. |
| 11 | `svc.dialogblockingservice` | `DialogBlockingService` | `I` | **Read-Only** | Enterprise kiosk-only service (usually absent/manual on consumer Win10/11). |
| 12 | `svc.dmwappushservice` | `dmwappushservice` | `I` | **Read-Only** | Device management WAP push; negligible runtime overhead when manual. |
| 13 | `svc.dps` | `DPS` | `P` | **Excluded (Protected)** | Diagnostic Policy Service — core Windows troubleshooting dependency. |
| 14 | `svc.dusmsvc` | `DusmSvc` | `I` | **Read-Only** | Data Usage service; disabling breaks Settings -> Network data usage UI with minimal FPS benefit. |
| 15 | `svc.fax` | `Fax` | `C` | **Wave 2** | Legacy Windows Fax service; safe reversible SCM `StartType` capture/restore. |
| 16 | `svc.intel-r-platform-license-manager-service` | `Intel(R) Platform License Manager Service` | `P` | **Excluded (Protected)** | Vendor platform licensing service — hardware/driver stability risk. |
| 17 | `svc.jhi-service` | `jhi_service` | `I` | **Read-Only** | Intel DAL/JHI vendor service — do not tamper with vendor platform services. |
| 18 | `svc.lanmanserver` | `LanmanServer` | `P` | **Excluded (Protected)** | SMB File & Printer Sharing — core networking dependency. |
| 19 | `svc.mapsbroker` | `MapsBroker` | `C` | **Wave 2** | Downloaded Maps Manager; safe reversible SCM `StartType` toggle (pairs with Maps tasks). |
| 20 | `svc.mskeyboardfilter` | `MsKeyboardFilter` | `P` | **Excluded (Protected)** | Enterprise kiosk keyboard filter — input safety risk. |
| 21 | `svc.netlogon` | `Netlogon` | `P` | **Excluded (Protected)** | Domain authentication — breaks domain-joined machines. |
| 22 | `svc.nettcpportsharing` | `NetTcpPortSharing` | `I` | **Read-Only** | .NET WCF port sharing (already disabled by default); no value modifying. |
| 23 | `svc.nvdisplay-containerlocalsystem` | `NVDisplay.ContainerLocalSystem` | `I` | **Read-Only** | NVIDIA Display Container — disabling breaks NVIDIA Control Panel / G-SYNC / display settings! |
| 24 | `svc.pcasvc` | `PcaSvc` | `P` | **Excluded (Protected)** | Program Compatibility Assistant — breaks legacy game compatibility shims. |
| 25 | `svc.rasman` | `RasMan` | `P` | **Excluded (Protected)** | VPN & RAS connections — breaks VPNs. |
| 26 | `svc.remoteaccess` | `RemoteAccess` | `P` | **Excluded (Protected)** | Routing & Remote Access — networking core. |
| 27 | `svc.remoteregistry` | `RemoteRegistry` | `P` | **Excluded (Protected)** | Security-sensitive remote admin service (already disabled by default on consumer SKUs). |
| 28 | `svc.retaildemo` | `RetailDemo` | `I` | **Read-Only** | Store demo service (manual/inactive on normal PCs); zero gaming gain. |
| 29 | `svc.sessionenv` | `SessionEnv` | `P` | **Excluded (Protected)** | Remote Desktop configuration — administrative lockout risk. |
| 30 | `svc.shpamsvc` | `shpamsvc` | `I` | **Read-Only** | Shared PC Account Manager (enterprise only). |
| 31 | `svc.spooler` | `Spooler` | `C` | **Wave 2** | Print Spooler; reversible SCM toggle strictly gated by `printers` capability check + explicit warning. |
| 32 | `svc.ssdpsrv` | `SSDPSRV` | `C` | **Wave 2** | UPnP/SSDP discovery; reversible SCM toggle with explicit warning that LAN media/IoT discovery stops. |
| 33 | `svc.ssh-agent` | `ssh-agent` | `C` | **Wave 2** | OpenSSH Authentication Agent; reversible SCM toggle for non-SSH users. |
| 34 | `svc.sysmain` | `SysMain` | `I` | **Wave 3 (Expert-Gated)** | Superfetch/SysMain; reversible SCM toggle (`StartType` + stop/start) ONLY under explicit expert confirmation (can hurt HDD/low-RAM PCs, occasionally tested on NVMe gaming rigs). |
| 35 | `svc.tabletinputservice` | `TabletInputService` | `C` | **Wave 2** | Touch Keyboard & Handwriting (`TextInputManagementService` on Win11); reversible SCM toggle when no touch/pen digitizer is present. |
| 36 | `svc.tapisrv` | `TapiSrv` | `I` | **Read-Only** | Telephony API (manual-trigger); no measurable gaming impact. |
| 37 | `svc.termservice` | `TermService` | `P` | **Excluded (Protected)** | Remote Desktop Services — lockout risk. |
| 38 | `svc.trkwks` | `TrkWks` | `I` | **Read-Only** | Distributed Link Tracking; tiny footprint, can break shortcut resolution. |
| 39 | `svc.tzautoupdate` | `tzautoupdate` | `C` | **Wave 2** | Auto Time Zone Updater; safe reversible SCM toggle for stationary desktop PCs. |
| 40 | `svc.uevagentservice` | `UevAgentService` | `I` | **Read-Only** | Enterprise UE-V roaming (inactive on Home/Pro). |
| 41 | `svc.uhssvc` | `uhssvc` | `P` | **Excluded (Protected)** | Windows Update Health Service — update reliability risk. |
| 42 | `svc.umrdpservice` | `UmRdpService` | `P` | **Excluded (Protected)** | Remote Desktop device redirection — RDP integrity. |
| 43 | `svc.wdiservicehost` | `WdiServiceHost` | `P` | **Excluded (Protected)** | Diagnostic Service Host — core troubleshooting dependency. |
| 44 | `svc.wdisystemhost` | `WdiSystemHost` | `P` | **Excluded (Protected)** | Diagnostic System Host — core troubleshooting dependency. |
| 45 | `svc.wdnissvc` | `WdNisSvc` | `P` | **Excluded (Protected)** | Microsoft Defender Network Inspection — NEVER weaken Defender! |
| 46 | `svc.wersvc` | `WerSvc` | `P` | **Excluded (Protected)** | Windows Error Reporting — needed for crash dump diagnostics. |
| 47 | `svc.windefend` | `WinDefend` | `P` | **Excluded (Protected)** | Microsoft Defender Antivirus — **NON-NEGOTIABLE SECURITY EXCLUSION**. |
| 48 | `svc.wisvc` | `wisvc` | `I` | **Read-Only** | Windows Insider Service (manual-trigger when not enrolled). |
| 49 | `svc.wlansvc` | `WlanSvc` | `P` | **Excluded (Protected)** | Wi-Fi AutoConfig — connectivity lockout risk. |
| 50 | `svc.wmiregistrationservice` | `WMIRegistrationService` | `I` | **Read-Only** | Intel/vendor hardware WMI registration — vendor stability risk. |
| 51 | `svc.wmpnetworksvc` | `WMPNetworkSvc` | `C` | **Wave 2** | Windows Media Player DLNA sharing; safe reversible SCM toggle. |
| 52 | `svc.wpnuserservice` | `WpnUserService_*` | `C` | **Wave 3 (Conditional)** | Dynamic per-user push notifications (`_*`); requires template-service rollback & explicit warning that Windows toast notifications stop. |
| 53 | `svc.wsearch` | `WSearch` | `C` | **Wave 2** | Windows Search Indexing; high-interest gaming customization (reduces background disk I/O bursts) with clear warning that Start/File Explorer search becomes slower; clean reversible SCM `StartType`. |
| 54 | `svc.wwansvc` | `WwanSvc` | `P` | **Excluded (Protected)** | Cellular broadband — connectivity protection. |
| 55 | `svc.xblauthmanager` | `XblAuthManager` | `C` | **Wave 2** | Xbox Live Auth Manager; gated by `xbox` capability check (warns breaks Xbox App / Game Pass / Minecraft / Forza sign-in). |
| 56 | `svc.xblgamesave` | `XblGameSave` | `C` | **Wave 2** | Xbox Live Game Save; gated by `xbox` capability check (warns breaks Xbox cloud saves). |
| 57 | `svc.xboxgipsvc` | `XboxGipSvc` | `C` | **Wave 2** | Xbox Accessory Management; gated by `xbox` capability check (warns breaks Xbox wireless/USB controllers & headsets!). |
| 58 | `svc.xboxnetapisvc` | `XboxNetApiSvc` | `C` | **Wave 2** | Xbox Live Networking; gated by `xbox` capability check (warns breaks Xbox/Terendo multiplayer). |

---

### B. Scheduled Tasks (`56` entries — lines 60–115 of `optimizer/catalog.tsv`)

| # | ID | Target (Short) | Class | Roadmap Decision | Rationale & Safety / Rollback Notes |
|---:|---|---|---|---|---|
| 59 | `task.machinecore` | `\BraveSoftwareUpdateTaskMachineCore` | `P` | **Excluded (Protected)** | Browser security updates — never disable browser security patching. |
| 60 | `task.machineua` | `\BraveSoftwareUpdateTaskMachineUA` | `P` | **Excluded (Protected)** | Browser security updates — never disable browser security patching. |
| 61 | `task.ad-rms-rights-policy-template-management-automated` | `...\AD RMS Rights Policy...` | `P` | **Excluded (Protected)** | Enterprise DRM / Rights Management policy. |
| 62 | `task.policyconverter` | `...\AppID\PolicyConverter` | `P` | **Excluded (Protected)** | AppLocker / AppID security subsystem. |
| 63 | `task.verifiedpublishercertstorecheck` | `...\AppID\VerifiedPublisherCertStoreCheck` | `P` | **Excluded (Protected)** | Publisher certificate verification security task. |
| 64 | `task.marebackup` | `...\Application Experience\MareBackup` | `I` | **Read-Only** | Idle-only maintenance task; negligible gaming impact. |
| 65 | `task.microsoft-compatibility-appraiser` | `...\Application Experience\Microsoft Compatibility Appraiser` | `I` | **Read-Only** | Telemetry/upgrade readiness task; keep read-only to avoid breaking Windows Update readiness checks. |
| 66 | `task.programdataupdater` | `...\Application Experience\ProgramDataUpdater` | `I` | **Read-Only** | Idle-only app inventory task; negligible FPS impact. |
| 67 | `task.startupapptask` | `...\Application Experience\StartupAppTask` | `I` | **Read-Only** | Powers Task Manager Startup Impact column; leave read-only. |
| 68 | `task.pre-staged-app-cleanup` | `...\AppxDeploymentClient\Pre-staged app cleanup` | `I` | **Read-Only** | Idle cleanup of unused Appx packages; benign. |
| 69 | `task.proxy` | `...\Autochk\Proxy` | `P` | **Excluded (Protected)** | Disk check (`chkdsk`) telemetry/reporting integrity. |
| 70 | `task.license-validation` | `...\Clip\License Validation` | `P` | **Excluded (Protected)** | Store/game DRM license validation (disabling breaks Store/Game Pass games). |
| 71 | `task.licenseimdsintegration` | `...\Clip\LicenseImdsIntegration` | `P` | **Excluded (Protected)** | Store license metadata integrity. |
| 72 | `task.consolidator` | `...\CEIP\Consolidator` | `I` | **Read-Only** | Idle CEIP task; negligible runtime FPS gain. |
| 73 | `task.usbceip` | `...\CEIP\UsbCeip` | `I` | **Read-Only** | Idle USB telemetry task; negligible runtime FPS gain. |
| 74 | `task.integritycheck` | `...\DeviceDirectoryClient\IntegrityCheck` | `P` | **Excluded (Protected)** | Account/device integrity check. |
| 75 | `task.microsoft-windows-diskdiagnosticdatacollector` | `...\DiskDiagnosticDataCollector` | `P` | **Excluded (Protected)** | SMART disk failure early warning. |
| 76 | `task.microsoft-windows-diskdiagnosticresolver` | `...\DiskDiagnosticResolver` | `P` | **Excluded (Protected)** | SMART disk failure remediation. |
| 77 | `task.dmclient` | `...\Feedback\Siuf\DmClient` | `C` | **Wave 2** | Feedback Hub prompts; clean reversible Task Scheduler `Enabled`/`Disabled` state. |
| 78 | `task.dmclientonscenariodownload` | `...\Feedback\Siuf\DmClientOnScenarioDownload` | `C` | **Wave 2** | Scenario-triggered Feedback prompts; clean reversible Task Scheduler toggle. |
| 79 | `task.property-definition-sync` | `...\FCI\Property Definition Sync` | `I` | **Read-Only** | Enterprise File Classification task; inactive on consumer desktops. |
| 80 | `task.wakeupandcontinueupdates` | `...\InstallService\WakeUpAndContinueUpdates` | `P` | **Excluded (Protected)** | Store/game patch resumption. |
| 81 | `task.wakeupandscanforupdates` | `...\InstallService\WakeUpAndScanForUpdates` | `P` | **Excluded (Protected)** | Store/game update scanning. |
| 82 | `task.uninstallation` | `...\LanguageComponentsInstaller\Uninstallation` | `I` | **Read-Only** | Benign unused language pack cleanup. |
| 83 | `task.winsat` | `...\Maintenance\WinSAT` | `I` | **Read-Only** | Idle maintenance assessment; no benefit disabling. |
| 84 | `task.detecthardwarechange` | `...\Autopilot\DetectHardwareChange` | `P` | **Excluded (Protected)** | Enterprise Autopilot management. |
| 85 | `task.remediatehardwarechange` | `...\Autopilot\RemediateHardwareChange` | `P` | **Excluded (Protected)** | Enterprise Autopilot remediation. |
| 86 | `task.retry` | `...\Provisioning\Retry` | `P` | **Excluded (Protected)** | Device provisioning integrity. |
| 87 | `task.runonreboot` | `...\Provisioning\RunOnReboot` | `P` | **Excluded (Protected)** | Device provisioning integrity. |
| 88 | `task.mapstoasttask` | `...\Maps\MapsToastTask` | `C` | **Wave 2** | Offline Maps toast notifications; clean reversible Task Scheduler toggle. |
| 89 | `task.mapsupdatetask` | `...\Maps\MapsUpdateTask` | `C` | **Wave 2** | Offline Maps auto-download; clean reversible Task Scheduler toggle. |
| 90 | `task.runfullmemorydiagnostic` | `...\MemoryDiagnostic\RunFullMemoryDiagnostic` | `P` | **Excluded (Protected)** | RAM fault detection integrity. |
| 91 | `task.background-synchronization` | `...\Offline Files\Background Synchronization` | `C` | **Wave 2** | Enterprise Offline Files sync; clean reversible Task Scheduler toggle (pairs with `CscService`). |
| 92 | `task.logon-synchronization` | `...\Offline Files\Logon Synchronization` | `C` | **Wave 2** | Enterprise Offline Files logon sync; clean reversible Task Scheduler toggle. |
| 93 | `task.sqm-tasks` | `...\PI\Sqm-Tasks` | `I` | **Read-Only** | Legacy SQM idle task; negligible impact. |
| 94 | `task.analyzesystem` | `...\Power Efficiency Diagnostics\AnalyzeSystem` | `P` | **Excluded (Protected)** | Core power/thermal diagnostic task. |
| 95 | `task.account-cleanup` | `...\SharedPC\Account Cleanup` | `P` | **Excluded (Protected)** | Shared PC profile management. |
| 96 | `task.familysafetymonitor` | `...\Shell\FamilySafetyMonitor` | `P` | **Excluded (Protected)** | Parental controls / Family Safety protection. |
| 97 | `task.svcrestarttasklogon` | `...\SoftwareProtectionPlatform\SvcRestartTaskLogon` | `P` | **Excluded (Protected)** | Windows activation & licensing integrity. |
| 98 | `task.svcrestarttasknetwork` | `...\SoftwareProtectionPlatform\SvcRestartTaskNetwork` | `P` | **Excluded (Protected)** | Windows activation & licensing integrity. |
| 99 | `task.storage-tiers-optimization` | `...\Storage Tiers Management\...` | `P` | **Excluded (Protected)** | Storage integrity / tier health. |
| 100 | `task.licenseacquisition` | `...\Subscription\LicenseAcquisition` | `P` | **Excluded (Protected)** | Windows edition/subscription licensing. |
| 101 | `task.hybriddrivecacheprepopulate` | `...\Sysmain\HybridDriveCachePrepopulate` | `I` | **Read-Only** | Legacy hybrid-drive cache task; inactive on modern NVMe SSDs. |
| 102 | `task.hybriddrivecacherebalance` | `...\Sysmain\HybridDriveCacheRebalance` | `I` | **Read-Only** | Legacy hybrid-drive cache task; inactive on modern NVMe SSDs. |
| 103 | `task.runupdatenotificationmgr` | `...\UNP\RunUpdateNotificationMgr` | `P` | **Excluded (Protected)** | Windows Update security notifications. |
| 104 | `task.reboot-ac` | `...\UpdateOrchestrator\Reboot_AC` | `P` | **Excluded (Protected)** | Windows Update orchestration — never disable update tasks. |
| 105 | `task.reboot-battery` | `...\UpdateOrchestrator\Reboot_Battery` | `P` | **Excluded (Protected)** | Windows Update orchestration. |
| 106 | `task.schedule-maintenance-work` | `...\UpdateOrchestrator\Schedule Maintenance Work` | `P` | **Excluded (Protected)** | Windows Update orchestration. |
| 107 | `task.schedule-wake-to-work` | `...\UpdateOrchestrator\Schedule Wake To Work` | `P` | **Excluded (Protected)** | Windows Update orchestration. |
| 108 | `task.schedule-work` | `...\UpdateOrchestrator\Schedule Work` | `P` | **Excluded (Protected)** | Windows Update orchestration. |
| 109 | `task.hiveuploadtask` | `...\User Profile Service\HiveUploadTask` | `I` | **Read-Only** | Roaming profile hive sync; inactive on local accounts. |
| 110 | `task.performremediation` | `...\WaaSMedic\PerformRemediation` | `P` | **Excluded (Protected)** | Windows Update self-repair — critical OS health. |
| 111 | `task.queuereporting` | `...\Windows Error Reporting\QueueReporting` | `P` | **Excluded (Protected)** | Crash reporting integrity. |
| 112 | `task.automatic-device-join` | `...\Workplace Join\Automatic-Device-Join` | `P` | **Excluded (Protected)** | Azure AD / Entra ID enterprise join. |
| 113 | `task.device-sync` | `...\Workplace Join\Device-Sync` | `P` | **Excluded (Protected)** | Enterprise workplace sync. |
| 114 | `task.recovery-check` | `...\Workplace Join\Recovery-Check` | `P` | **Excluded (Protected)** | Enterprise workplace recovery. |

---

### C. Registry, NIC, TCP, Gaming, Power, Hardware & Visual Entries (`31` entries — lines 116–146 of `optimizer/catalog.tsv`)

| # | ID | Category | Target | Class | Roadmap Decision | Rationale & Safety / Rollback Notes |
|---:|---|---|---|---|---|---|
| 115 | `reg.networkthrottlingindex` | Network | `Multimedia\SystemProfile\|NetworkThrottlingIndex` | `I` | **Read-Only** | Often placebo/unstable (`0xFFFFFFFF` can worsen multimedia/audio pacing on modern Win11); keep read-only inspection only. |
| 116 | `reg.powerthrottlingoff` | Power | `PowerThrottling\|PowerThrottlingOff` | `I` | **Read-Only** | Global override harms Intel hybrid P/E-core Thread Director efficiency & thermals; keep read-only. |
| 117 | `reg.win32priorityseparation` | CPU | `PriorityControl\|Win32PrioritySeparation` | `I` | **Read-Only** | Kernel quantum tuning is widely cargo-culted and often degrades 1% Low/background audio; keep read-only inspection. |
| 118 | `reg.enableprefetcher` | Storage | `PrefetchParameters\|EnablePrefetcher` | `I` | **Read-Only** | Deprecated/auto-managed on modern SSDs; keep read-only. |
| 119 | `reg.gamedvr-enabled` | Gaming | `HKCU:\System\GameConfigStore\|GameDVR_Enabled` | `C` | **Wave 1 (`E`)** | High-value gaming customization; clean reversible `HKCU` DWORD/absent state. |
| 120 | `reg.appcaptureenabled` | Gaming | `HKCU:\...\GameDVR\|AppCaptureEnabled` | `C` | **Wave 1 (`E`)** | High-value gaming customization; clean reversible `HKCU` DWORD/absent state. |
| 121 | `reg.allowgamedvr` | Gaming | `HKLM:\...\Policies\...\GameDVR\|AllowGameDVR` | `P` | **Excluded (Protected)** | Organization Group Policy override — use user-scoped `HKCU` keys (`Wave 1`) instead! |
| 122 | `reg.allowtelemetry` | Privacy | `HKLM:\...\Policies\...\DataCollection\|AllowTelemetry` | `P` | **Excluded (Protected)** | Organization Group Policy override — protected policy boundary. |
| 123 | `reg.excludewudriversinqualityupdate` | Updates | `HKLM:\...\Policies\...\WindowsUpdate\|ExcludeWUDriversInQualityUpdate` | `P` | **Excluded (Protected)** | Windows Update policy override — protected update boundary. |
| 124 | `nic.energy-efficient-ethernet` | Network | `Energy-Efficient Ethernet` | `C` | **Wave 2** | High-value competitive gaming Ethernet setting (prevents EEE wake-up latency spikes); reversible via `Set-NetAdapterAdvancedProperty` with exact prior `RegistryValue` capture & link-up verification. |
| 125 | `nic.advanced-eee` | Network | `Advanced EEE` | `C` | **Wave 2** | Companion Ethernet EEE latency setting; exact `RegistryValue` capture & link-up rollback watchdog. |
| 126 | `nic.green-ethernet` | Network | `Green Ethernet` | `C` | **Wave 2** | Realtek/Intel power-saving Ethernet mode; exact `RegistryValue` capture & link-up rollback watchdog. |
| 127 | `nic.interrupt-moderation` | Network | `Interrupt Moderation` | `C` | **Wave 2** | Advanced Ethernet latency vs CPU trade-off; reversible with explicit CPU-load trade-off notice & link-up check. |
| 128 | `nic.jumbo-packet` | Network | `Jumbo Packet` | `C` | **Wave 3 (Expert-Gated)** | High risk of silently breaking LAN/WAN packets if router/switch lacks matching MTU; keep out of Wave 2, expert-gated only. |
| 129 | `nic.power-saving-mode` | Network | `Power Saving Mode` | `C` | **Wave 2** | NIC idle power-saving toggle; reversible with exact prior `RegistryValue` capture & link-up verification. |
| 130 | `nic.gigabit-lite` | Network | `Gigabit Lite` | `C` | **Wave 2** | Prevents down-negotiation to 500 Mbps on marginal cables; reversible with link-up verification. |
| 131 | `tcp.tcpnodelay` | Network | `TCPNoDelay` | `I` | **Read-Only** | Global Nagle override hurts throughput and most modern games already set `TCP_NODELAY` per-socket or use UDP; keep read-only. |
| 132 | `tcp.tcpackfrequency` | Network | `TcpAckFrequency` | `I` | **Read-Only** | Global delayed-ACK override can degrade bandwidth/stability and doesn't help UDP games; keep read-only. |
| 133 | `startup.pcdx` | Startup | `PCDetectiveX` | `C` | **Wave 1 (`E`)** | App's own `HKCU\...\Run` entry; 100% self-owned and cleanly reversible. |
| 134 | `background.policy` | Background | `HKLM:\...\Policies\...\LetAppsRunInBackground` | `P` | **Excluded (Protected)** | Organization Group Policy override — can break Store/notification/companion apps. |
| 135 | `gaming.mode` | Gaming | `HKCU:\Software\Microsoft\GameBar\|AutoGameModeEnabled` | `I` | **Wave 1 (`E`)** | Official user-scoped Windows Game Mode preference; clean reversible `HKCU` DWORD. |
| 136 | `cpu.ac-maximum` | CPU | `cpu-limit` (`PROCTHROTTLEMAX`) | `I` | **Wave 3 (Expert-Gated)** | Useful for checking/restoring 100% AC CPU cap via `powercfg /setacvalueindex`; requires active-scheme GUID capture and exact prior `%` rollback. |
| 137 | `gpu.preference` | GPU | `gpu-prefs` (`DirectX\UserGpuPreferences`) | `I` | **Wave 3 (Expert-Gated)** | High-value per-app High Performance GPU selector (`HKCU\Software\Microsoft\DirectX\UserGpuPreferences`); needs per-executable picker UI + exact string/delete rollback. |
| 138 | `memory.pagefile` | Memory | `pagefile` | `I` | **Read-Only** | Disabling pagefile causes OOM crashes in modern games (even with 32 GB RAM); keep permanently read-only! |
| 139 | `network.rss` | Network | `rss` (Receive-Side Scaling) | `I` | **Wave 3 (Expert-Gated)** | Ensuring RSS is enabled improves multi-core packet distribution; reversible via `Enable/Disable-NetAdapterRss` with link-up check. |
| 140 | `power.balanced` | Power | `balanced` | `C` | **Wave 1 (`E`)** | Official Windows power plan switch via `powercfg /setactive`; conflicts with `power.performance`; exact prior GUID restore. |
| 141 | `privacy.advertising` | Privacy | `HKCU:\...\AdvertisingInfo\|Enabled` | `C` | **Wave 1 (`E`)** | Clean user-scoped Advertising ID preference; exact DWORD/absent rollback. |
| 142 | `features.xps` | Features | `xps` | `C` | **Wave 3 (Conditional)** | Optional Windows Feature (`Printing-XPSServices-Features`) via DISM; requires reboot & long DISM commit time — low gaming priority, keep in Wave 3. |
| 143 | `visual.animation` | Visual | `animation` | `E` | **Wave 0 (Implemented)** | Already implemented via `SystemParametersInfoW(SPI_GETANIMATION / SPI_SETANIMATION)` + `SPIF_UPDATEINIFILE`; awaiting `VM-01..VM-14` acceptance. |
| 144 | `storage.trim` | Storage | `trim` (`DisableDeleteNotify`) | `I` | **Read-Only** | SSD TRIM should remain enabled (disabling harms SSD endurance & write speed); keep read-only health indicator only. |
| 145 | `power.performance` | Power | `performance` | `C` | **Wave 1 (`E`)** | Official Windows High Performance power plan switch via `powercfg /setactive`; conflicts with `power.balanced`; exact prior GUID restore. |

---

## 4. Non-Negotiable Safety Gates Before Promoting Any Wave

1. **Wave 0 Gate (Mandatory First):** `VM-01..VM-14` must PASS on both disposable Windows 10 (`22H2`) and Windows 11 (`24H2`/`26300`) VMs before Wave 1 begins.
2. **Per-Adapter Reversibility Contract:** Every promoted adapter must prove:
   - Exact pre-state capture (including distinguishing `Absent` vs `0` vs custom value).
   - Conflict detection refusing silent overwrite when Windows/user externally changed the value.
   - Exact rollback without requiring a new System Restore point.
   - Zero anti-cheat or kernel driver involvement.
   - Explicit `Scope::User` rejection on Separate-Admin Over-the-Shoulder UAC (`UserScopeProfileMismatch`).
3. **Zero Protected Modifications:** All **62 `Protected`** entries remain permanently hard-blocked in both the planner and the privileged worker.
