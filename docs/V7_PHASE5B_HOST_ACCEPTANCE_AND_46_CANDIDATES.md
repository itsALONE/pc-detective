# PC DETECTIVE X V7.0 — Phase 5B: Controlled Host-First Optimizer & Recovery Validation Plan + 46-Candidate Implementation Matrix

> **Safety Status:** Preparation & non-destructive validation ONLY.
> **ZERO** real Windows optimizer writes, **ZERO** System Restore creations, **ZERO** Windows security changes, and **ZERO** destructive host tests have been executed.
> All existing VM-only guards (`for_verified_disposable_vm()`, `verify-v2-dpapi`, `PHASE3_EXECUTABLE_ALLOWLIST = ["visual.animation"]`) remain **100% intact and untouched**.

---

## 1. Preserved Verified Baseline

- **Branch / Base Commit:** `feat/v7-detective-optimizer` / `ae780cc98543a309d472f32c103d1c7f84bcc551`
- **Rust Toolchain:** `rustc 1.94.1 (e408947bf 2026-03-25)` (directory override pinned; zero `Cargo.lock` changes).
- **Verified Test Baseline:** `323` Release tests passed (`19` `recovery` + `36` `optimizer` + `268` root `pc-detective-x`), expanded by new Phase 5B tests in `optimizer/tests/phase5b_host_canary.rs`.
- **Two Historically Ignored Tests (Explicitly Documented):**
  1. `tests/hwinfo_cpu_temp_v6158_test.rs:706` — `v6158_live_hwinfo_sm2_host_smoke` (`#[ignore]`): requires a live running third-party `HWiNFO64` Shared Memory (`SM2`) instance on the machine; skipped in deterministic offline CI/host runs so test pass/fail never depends on third-party software being open.
  2. `tests/reliability_fixes_v615_test.rs:2047` — `seed_isolated_24h_timeline_db_for_visual_audit` (`#[ignore = "Helper utility invoked explicitly during isolated visual audit screenshot seeding"]`): explicit screenshot-seeding utility helper, not a behavioral assertion test.
- **Preserved Releases & VM Assets:**
  - All prior stable tags (`v6.15.4`..`v6.17.0-exp-rc3-nonpriv-verified`) intact in Git.
  - Preserved Hyper-V VM `PCDX-WIN11-TEST` and clean checkpoint `01_CLEAN_WIN11` (`C:\PCDX\VMs\PCDX-WIN11-TEST\Snapshots\Snapshots\43257D72-B5CD-472F-95D8-A45FDCED7E45.{vmcx,vmgs,VMRS}`) untouched for future destructive tests (forced power cut, Safe Mode DPAPI).
  - Verified full-history local Git bundle (`C:\PCDX\git_bundle\pc-detective-x_v7_phase5a_verified_ae780cc.bundle`, `14` refs, `git bundle verify OK`, SHA-256 `28CF3B8469E25524AF4E746708144E5835BF28E2ECCEFAF74570723E7C47DF48`) ready to copy to external USB/offline storage before any real host write.

---

## 2. Independent Windows System Protection & Recovery Audit

### Actual Host Findings (Read-Only Non-Admin Inspection — Never Inferring from `RPSessionInterval=0` Alone)

| Signal Inspected | Observed Value on Host | Interpretation |
|---|---|---|
| `HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore` | `RPSessionInterval = 0`, `SRInitDone = 1`, `LastIndex = 9`, `FirstRun = 0`, `SystemRestorePointCreationFrequency = 0` | **Do NOT infer disabled solely from `RPSessionInterval = 0`!** `RPSessionInterval` is legacy; `LastIndex = 9` and `cfg\DiskPercent = 15` show System Restore was configured historically. |
| `HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore\cfg` | `DiskPercent = 15` | Volume shadow quota configured at 15%. |
| `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\SystemRestore` | Absent (no GP block) | No Group Policy blocking System Restore. |
| `HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SPP\Clients` | **Admin-only ACL (non-admin cannot read)** | Authoritative Windows 10/11 protected-volume GUID registry key (`\\?\Volume{8cb8941b-b1e7-4429-a89e-4fa8e57e6d02}\`). Requires 1 elevated read to confirm `C:` protection state definitively. |
| Services: `VSS`, `swprv`, `SDRSVC`, `wbengine` | `VSS = Manual/Running`, `swprv = Manual/Running`, `SDRSVC = Manual/Stopped`, `wbengine = Manual/Stopped` | Core Volume Shadow Copy infrastructure is healthy and running. |
| Scheduled Task `\Microsoft\Windows\SystemRestore\SR` | `Ready` | Built-in Windows SR task intact. |
| WMI `root\default:SystemRestore` (enumerate restore points) | `Access denied` (non-admin) | Requires Elevated Administrator token to enumerate or create restore points. |
| Independent Emergency CLI (`pcdx-emergency-recovery.exe`) | `inspect-v2` PASS (`Exit=0`), `probe-system-protection` PASS (`Exit=0`), `verify-v2-dpapi` hard-blocks bare metal (`Exit=1`) | Standalone CLI operates completely independently of GUI and never requires creating a new restore point to roll back. |

### Fix Applied in `recovery/src/restore_point.rs`
Previously, `WindowsRestorePointBackend::probe_protection()` evaluated `$protEnabled = ($disableSr -eq 0 -and $rps -ge 1)`, which falsely reported `SystemProtectionDisabled` on Windows 10/11 when `RPSessionInterval == 0`. It has been hardened to inspect:
1. Group Policy `DisableSR` + local `DisableSR`,
2. `VSS` and `swprv` service start modes,
3. Authoritative `HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SPP\Clients` matched against `C:`'s actual `Win32_Volume.DeviceID` GUID,
4. Reporting `SystemRestoreAvailability::AccessDenied` (`protection_enabled = None`) honestly when invoked without Administrator privileges instead of falsely claiming `Disabled`.

### Minimum Administrator Approval Required
1. **Read/Enable System Protection & Create Verified Restore Point:** One Elevated Administrator UAC approval (`Enable-ComputerRestore -Drive 'C:\'` only if `SPP\Clients` confirms `C:` is currently unprotected, plus `Checkpoint-Computer` respecting Windows frequency policy).
2. **Isolated Canary Store ACLs & DPAPI `LocalMachine`:** Creating `%ProgramData%\PCDetectiveX\HostCanary_VisualAnimation` with `SE_DACL_PROTECTED` and admin-only write ACLs requires Administrator privileges.
3. **Emergency Rollback & Undo:** `visual.animation` itself is `Scope::User` (`SystemParametersInfoW`), while opening the admin-protected recovery store requires matching elevated rights (same interactive user SID — Separate-Admin `UserScopeProfileMismatch` is rejected fail-closed!).

---

## 3. First Controlled Real-Write Acceptance Test: `visual.animation` ONLY

### Documented Windows APIs Audited (`optimizer/src/adapters/visual_animation.rs`)
- **Read:** `user32!SystemParametersInfoW(SPI_GETANIMATION = 0x0048, sizeof(ANIMATIONINFO)=8, &mut info, 0)` + read-only Group Policy check `advapi32!RegQueryValueExW` on `HKLM` & `HKCU` `...\Policies\Explorer\TurnOffSPIAnimations`.
- **Write:** `user32!SystemParametersInfoW(SPI_SETANIMATION = 0x0049, 8, &mut info, SPIF_UPDATEINIFILE | SPIF_SENDCHANGE)`.
- **Current Host Live Win32 `SPI_GETANIMATION` State:** `enabled = true` (`policy_controlled = false`). Proposed controlled test toggle: **`true -> false -> true`** (always restoring the exact live observed state).

### Narrowly Scoped Host Canary Architecture (Zero Bypass of VM-Only Guards)
- **Untouched VM-only guards:**
  - `WindowsDpapiProvider::for_verified_disposable_vm()` (still SMBIOS-locked to hypervisor VMs).
  - `pcdx-emergency-recovery verify-v2-dpapi DIR --confirm-vm-dpapi` (still rejects bare-metal ASUS hardware with `Exit=1`).
  - `PHASE3_EXECUTABLE_ALLOWLIST` remains strictly `["visual.animation"]`; all other 144 entries stay disabled; GUI Real Apply button stays disabled.
- **Dedicated Narrowly Scoped Canary Path (`optimizer/src/host_acceptance.rs` + `pcdx-optimizer-worker host-canary-visual-animation` + `pcdx-emergency-recovery host-canary-rollback`):**
  - Default `--dry-run` performs **ZERO writes**.
  - Live execution requires **all 5 simultaneous gates**:
    1. `--execute-approved-host-canary`
    2. `--approval-phrase APPROVE-HOST-VISUAL-ANIMATION-ONLY`
    3. `PCDX_HOST_CANARY_VISUAL_ANIMATION=YES_SINGLE_LOW_RISK_TEST`
    4. Elevated Administrator token with matching interactive user SID (`Scope::User` guard)
    5. Gaming Safety Gate clear + verified Windows System Protection + uniquely marked restore point (`PCDX-V7-HCN...`).

### Exact 10-Step Workflow
1. **Original State Detection:** Read live `SPI_GETANIMATION` (`orig = true`) & verify `TurnOffSPIAnimations` GP is absent.
2. **Verified Recovery Prerequisites:** Confirm `C:` listed in `SPP\Clients` + `VSS` healthy + create & re-enumerate unique restore point (`PCDX-V7-HCN...`) without modifying frequency policy + initialize ACL-protected `%ProgramData%\PCDetectiveX\HostCanary_VisualAnimation` with DPAPI `LocalMachine`-sealed CNG HMAC-SHA256 key.
3. **Protected Original-State Snapshot:** Persist exact `Value::Bool(true)` in HMAC-chained `recovery-journal.v2` + atomic `recovery-head.v2.seal`.
4. **Explicit Authorization:** Verify 5-gate envelope, SHA-256 `plan_digest`, non-gaming gate, and matching user SID.
5. **Apply Selected State (TX1):** Toggle `visual.animation` `true -> false` via `SPI_SETANIMATION`.
6. **Independent Verification:** Re-read `SPI_GETANIMATION` independently and assert `false`.
7. **Undo Last Optimization:** Call `RecoveryEngine::undo_last_optimization` (NO new restore point created!).
8. **Exact Restoration Verification:** Re-read `SPI_GETANIMATION` and assert exact original `true`.
9. **External Modification Conflict Handling (TX2):** Apply `true -> false`, externally flip back to `true` outside `RecoveryEngine`, attempt rollback, and assert `Error::Conflict("visual.animation")` is returned without silent overwrite, confirming original `true` remains intact.
10. **Independent Emergency Recovery Without GUI (TX3):** Apply `true -> false`, release engine lock, invoke standalone `pcdx-emergency-recovery.exe host-canary-rollback <dir> 3 --confirm-host-canary-visual-animation` (separate process, zero GUI, zero new restore point), verify `TransactionState::RolledBack` and independent `SPI_GETANIMATION == true`.

---

## 4. Complete Implementation Matrix for the Next 46 Tweak Candidates

> **Scope Alignment:** Covers **all 45 remaining actionable catalog candidates** (`Wave 1: 7` + `Wave 2: 30` + `Wave 3: 8` from `optimizer/catalog.tsv`, following Wave 0 `visual.animation`) **plus 1 clean, reversible Windows Visual Effects candidate** (`visual.transparency` — recommended for Wave 1 catalog addition so Windows Visual Effects has a concrete post-`visual.animation` candidate) = **46 next tweak candidates**.
> **Permanently Blocked:** All **62 `Protected`** entries (Defender, BitLocker, Windows Update, activation/licensing, boot, VPN/Wi-Fi core, RDP, anti-cheat, HKLM organization policies) are **never** eligible. **Bulk one-click optimization remains disabled.**

### Group A — Windows Visual Effects (1 Next Candidate; follows Wave 0 `visual.animation`)

| # | Candidate ID | Wave / Priority | Supported Official Windows API | Exact Original-State Recovery | Dependencies / Conflicts | Compatibility & Gating | Restart / Sign-Out / Net | Honest Potential Benefit | Required Acceptance Tests |
|---:|---|---|---|---|---|---|---|---|---|
| 1 | `visual.transparency` *(proposed catalog addition)* | Wave 1 (High) | `HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize\|EnableTransparency` (`REG_DWORD` `0`/`1`) + `WM_SETTINGCHANGE` broadcast | Capture exact `Absent` vs `DWORD(n)`; delete value if originally absent, else restore exact DWORD | None | Win10/11 user scope; reject Separate-Admin `Scope::User` mismatch | None (instant) | Slight reduction in DWM Mica/Acrylic composition GPU overhead on iGPU/lower-VRAM systems; clean UX preference | Unit (`Absent`/`0`/`1`), rollback, conflict, live HKCU toggle+restore |

### Group B — Gaming & User Customization Settings (5 Candidates — Wave 1 & Wave 3)

| # | Candidate ID | Wave / Priority | Supported Official Windows API | Exact Original-State Recovery | Dependencies / Conflicts | Compatibility & Gating | Restart / Sign-Out / Net | Honest Potential Benefit | Required Acceptance Tests |
|---:|---|---|---|---|---|---|---|---|---|
| 2 | `reg.gamedvr-enabled` | Wave 1 (High) | `HKCU\System\GameConfigStore\|GameDVR_Enabled` (`REG_DWORD` `0`/`1`) via `advapi32` `RegSetValueExW` / `RegDeleteValueW` | Exact `Absent` vs `DWORD(n)` restore | Respects `HKLM\...\Policies\...\GameDVR\|AllowGameDVR` (read-only policy check) | Win10/11 `Scope::User`; block if GP-controlled or Separate-Admin mismatch | None (next game launch) | Eliminates unwanted background GameDVR capture overhead without touching protected HKLM policies | Unit (`Absent`/`0`/`1`), GP-blocked test, rollback, conflict, live host canary |
| 3 | `reg.appcaptureenabled` | Wave 1 (High) | `HKCU\Software\Microsoft\Windows\CurrentVersion\GameDVR\|AppCaptureEnabled` (`REG_DWORD`) via `advapi32` | Exact `Absent` vs `DWORD(n)` restore | Pairs cleanly with `reg.gamedvr-enabled`; respects GP `AllowGameDVR` | Win10/11 `Scope::User`; block if GP-controlled | None | Companion toggle preventing Game Bar background app recording | Unit, GP-blocked test, rollback, conflict, live host canary |
| 4 | `gaming.mode` | Wave 1 (High) | `HKCU\Software\Microsoft\GameBar\|AutoGameModeEnabled` (`REG_DWORD` `0`/`1`) via `advapi32` | Exact `Absent` vs `DWORD(n)` restore | None | Win10/11 `Scope::User` (default ON on Win11) | None | Official Microsoft gaming scheduler/notification suppression toggle (keeps Windows Update restarts/notifications quiet during play) | Unit, rollback, conflict, live host canary |
| 5 | `privacy.advertising` | Wave 1 (Medium) | `HKCU\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo\|Enabled` (`REG_DWORD`) via `advapi32` | Exact `Absent` vs `DWORD(n)` restore | Respects `HKLM\...\Policies\...\AdvertisingInfo\|DisabledByGroupPolicy` | Win10/11 `Scope::User` | None | Clean user privacy customization; zero FPS claim, zero stability risk | Unit, GP-blocked test, rollback, conflict |
| 6 | `startup.pcdx` | Wave 1 (Medium) | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\|PCDetectiveX` (`REG_SZ`) via `advapi32` | Exact `Absent` vs original `REG_SZ` string restore | Self-owned entry only (never modifies third-party startup items) | Win10/11 `Scope::User` | Sign-in effect | User control over launching PC Detective X at sign-in | Unit (`Absent`/custom path), rollback, conflict |

### Group C — Power, CPU, GPU & Optional Features (5 Candidates — Wave 1 & Wave 3)

| # | Candidate ID | Wave / Priority | Supported Official Windows API | Exact Original-State Recovery | Dependencies / Conflicts | Compatibility & Gating | Restart / Sign-Out / Net | Honest Potential Benefit | Required Acceptance Tests |
|---:|---|---|---|---|---|---|---|---|---|
| 7 | `power.performance` | Wave 1 (High) | `powrprof.dll` `PowerGetActiveScheme` / `PowerSetActiveScheme` (or `powercfg /getactivescheme` & `/setactive 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c`) | Capture exact prior active scheme GUID (including custom schemes like `Khorvie's PowerPlan`) and verify scheme exists before restore | Conflicts with `power.balanced` | Requires High Performance GUID present (not Modern Standby S0ix-only laptops without scheme) | None (instant) | Reduces CPU P-state ramp latency on non-hybrid/supported desktops; honestly discloses hybrid CPU caveat | Unit (custom GUID preserve, missing scheme fail-closed, conflict with `power.balanced`), live toggle+restore |
| 8 | `power.balanced` | Wave 1 (High) | `powrprof.dll` `PowerGetActiveScheme` / `PowerSetActiveScheme` (`381b4222-f694-41f0-9685-ff5bb260df2e`) | Capture exact prior active scheme GUID & restore | Conflicts with `power.performance` | Win10/11 desktops & laptops | None (instant) | Restores optimal Intel Thread Director / AMD CPPC scheduling and lower idle power/thermals on modern hybrid CPUs | Unit (custom GUID preserve, conflict), live toggle+restore |
| 9 | `cpu.ac-maximum` | Wave 3 (Expert) | `powrprof.dll` `PowerReadACValueIndex` / `PowerWriteACValueIndex` (`SUB_PROCESSOR` / `PROCTHROTTLEMAX`) + `PowerSetActiveScheme` | Capture active scheme GUID + exact prior AC `%` (`0..=100`); restore exact `%` on that GUID | Bound to active power scheme; requires Admin | Desktop/laptop AC power; warn thermal impact if raised from OEM thermal cap | None (instant) | Ensures CPU isn't accidentally capped below 100% on AC; zero overclocking | Unit (GUID + `%` capture/restore, range `5..=100` guard), conflict, VM test |
| 10 | `gpu.preference` | Wave 3 (Expert) | `HKCU\Software\Microsoft\DirectX\UserGpuPreferences\|<FullExePath>` (`REG_SZ`, e.g. `GpuPreference=2;`) via `advapi32` | Capture exact `Absent` vs prior `REG_SZ` per explicit user-chosen game EXE path | Requires valid existing `.exe` path + discrete GPU detected (`HardwareProfile`) | Hybrid GPU laptops / multi-GPU systems (`Scope::User`) | Next app launch | Forces Windows Graphics Settings to assign discrete High-Performance GPU to a chosen game | Unit (path validation, `Absent`/existing restore, conflict), GUI picker test |
| 11 | `features.xps` | Wave 3 (Low) | Official `DISM` (`Enable-WindowsOptionalFeature` / `Disable-WindowsOptionalFeature` for `Printing-XPSServices-Features`) | Capture exact `Enabled`/`Disabled` feature state; re-enable via DISM on rollback | Admin required; long commit time | Win10/11 optional feature present | **Restart required** | Tiny disk/print-subsystem cleanup only; **no gaming FPS gain** (low priority) | Unit (state parse), VM-only reboot-verified apply & rollback |

### Group D — Network Adapter Settings (8 Candidates — Wave 2 & Wave 3)

> **Mandatory Network Safety Contract for ALL 8 NIC Candidates:** Must bind to a specific verified physical Ethernet `InterfaceGuid` (never Wi-Fi/VPN/vEthernet), capture exact prior `RegistryValue` (not localized display text), enforce a **15-second post-apply link-up watchdog** that automatically reverts if the NIC fails to regain `Up` status, and show an explicit brief-disconnect warning (`Impact::Network`).

| # | Candidate ID | Wave / Priority | Supported Official Windows API | Exact Original-State Recovery | Dependencies / Conflicts | Compatibility & Gating | Restart / Sign-Out / Net | Honest Potential Benefit | Required Acceptance Tests |
|---:|---|---|---|---|---|---|---|---|---|
| 12 | `nic.energy-efficient-ethernet` | Wave 2 (High) | WMI/CIM `MSFT_NetAdapterAdvancedPropertySettingData` (`Get/Set-NetAdapterAdvancedProperty` by `InterfaceGuid` + `RegistryKeyword`) | Capture exact prior `RegistryValue` per `InterfaceGuid` | Admin + physical Ethernet (`ethernet` capability) | Only when adapter exposes property | Brief NIC reset (~1–3s drop) | Eliminates IEEE 802.3az EEE low-power wake micro-spikes in latency-sensitive online games | Unit (multi-NIC isolation, missing keyword fail-closed, rollback, conflict), link-loss watchdog test, VM/controlled NIC test |
| 13 | `nic.advanced-eee` | Wave 2 (High) | Same `MSFT_NetAdapterAdvancedPropertySettingData` | Exact prior `RegistryValue` per `InterfaceGuid` | Admin + `ethernet` capability | Intel/Realtek adapters exposing `Advanced EEE` | Brief NIC reset (~1–3s) | Companion EEE wake-latency reduction on supported NICs | Same as #12 |
| 14 | `nic.green-ethernet` | Wave 2 (High) | Same `MSFT_NetAdapterAdvancedPropertySettingData` | Exact prior `RegistryValue` per `InterfaceGuid` | Admin + `ethernet` capability | Realtek adapters exposing `Green Ethernet` | Brief NIC reset (~1–3s) | Prevents Realtek green-mode link power-down latency spikes | Same as #12 |
| 15 | `nic.power-saving-mode` | Wave 2 (High) | Same `MSFT_NetAdapterAdvancedPropertySettingData` | Exact prior `RegistryValue` per `InterfaceGuid` | Admin + `ethernet` capability | Adapters exposing `Power Saving Mode` | Brief NIC reset (~1–3s) | Prevents idle NIC power-down stalls during low-packet intervals | Same as #12 |
| 16 | `nic.gigabit-lite` | Wave 2 (Medium) | Same `MSFT_NetAdapterAdvancedPropertySettingData` | Exact prior `RegistryValue` per `InterfaceGuid` | Admin + `ethernet` capability | Realtek adapters exposing `Gigabit Lite` | Brief NIC reset (~1–3s) | Prevents automatic fallback from 1 Gbps to 500 Mbps on marginal cabling | Same as #12 |
| 17 | `nic.interrupt-moderation` | Wave 2 (Medium) | Same `MSFT_NetAdapterAdvancedPropertySettingData` | Exact prior `RegistryValue` per `InterfaceGuid` | Admin + `ethernet` capability | Adapters exposing `Interrupt Moderation` | Brief NIC reset (~1–3s) | Slightly lower packet interrupt coalescing latency at the cost of higher CPU IRQ load (honest trade-off disclosed) | Same as #12 + CPU load disclosure check |
| 18 | `network.rss` | Wave 3 (Expert) | WMI/CIM `MSFT_NetAdapterRssSettingData` (`Enable/Disable-NetAdapterRss` by `InterfaceGuid`) | Capture exact prior `Enabled` boolean + queue state per `InterfaceGuid` | Admin + `ethernet` capability | Multi-core NICs supporting RSS | Brief NIC reset (~1–3s) | Spreads network receive DPCs across multiple CPU cores (helps avoid Core 0 bottleneck under high traffic) | Unit, rollback, conflict, link-up watchdog, VM test |
| 19 | `nic.jumbo-packet` | Wave 3 (Expert — High Risk) | `MSFT_NetAdapterAdvancedPropertySettingData` (`*JumboPacket`) | Exact prior `RegistryValue` (typically `1514` disabled) | Admin + `ethernet` + explicit MTU-mismatch warning | Only LANs where router/switch supports matching MTU | Brief NIC reset; **can break WAN/LAN packets if unsupported** | Zero internet gaming benefit (internet MTU is 1500); useful only for specialized NAS LAN transfers — keep expert-gated | Unit, rollback, automatic ping/gateway health revert test, VM-only first |

### Group E — Optional Non-Core Windows Services (21 Candidates — Wave 2 & Wave 3)

> **Mandatory SCM Safety Contract for ALL 21 Service Candidates:** Uses Win32 `advapi32` Service Control Manager (`OpenSCManagerW`, `OpenServiceW`, `QueryServiceConfigW`, `ChangeServiceConfigW`, `ControlService`/`StartServiceW`) — **never raw registry edits to `HKLM\SYSTEM\CurrentControlSet\Services`!** Always captures exact prior `dwStartType` (`Auto` / `DelayedAuto` / `Manual` / `Disabled`) + running state (`Running`/`Stopped`) and restores BOTH on rollback! Rejects protected/missing/access-denied services fail-closed.

| # | Candidate ID | Target Service | Wave / Priority | Supported Official API | Exact Original-State Recovery | Dependencies / Conflicts | Compatibility & Gating | Restart / Sign-Out | Honest Potential Benefit | Required Acceptance Tests |
|---:|---|---|---|---|---|---|---|---|---|---|
| 20 | `svc.wsearch` | `WSearch` | Wave 2 (High) | Win32 SCM `QueryServiceConfigW` / `ChangeServiceConfigW` | Exact `dwStartType` + DelayedAuto flag + running state | Admin; warns Start/Explorer search slows | Win10/11 desktop/laptop | None (stop/start immediate) | Stops background disk/CPU indexing spikes during gaming | Unit (all 4 start types + DelayedAuto), rollback, conflict, VM test |
| 21 | `svc.mapsbroker` | `MapsBroker` | Wave 2 (Medium) | Win32 SCM | Exact `dwStartType` + DelayedAuto + running state | Pairs with `task.mapstoasttask` & `task.mapsupdatetask` | Win10/11 | None | Stops unused offline map background checks | Same SCM suite |
| 22 | `svc.fax` | `Fax` | Wave 2 (Medium) | Win32 SCM | Exact `dwStartType` + running state | Admin | Optional on Win10/11 (skip if absent) | None | Disables unused legacy Fax service | Same SCM suite (incl. absent-service handling) |
| 23 | `svc.wmpnetworksvc` | `WMPNetworkSvc` | Wave 2 (Medium) | Win32 SCM | Exact `dwStartType` + running state | Admin | Optional on Win10/11 | None | Stops DLNA media library network sharing | Same SCM suite |
| 24 | `svc.ssdpsrv` | `SSDPSRV` | Wave 2 (Medium) | Win32 SCM | Exact `dwStartType` + running state | Admin; warns LAN UPnP/media device discovery stops | Win10/11 | None | Reduces background SSDP multicast traffic when unused | Same SCM suite |
| 25 | `svc.tzautoupdate` | `tzautoupdate` | Wave 2 (Low) | Win32 SCM | Exact `dwStartType` + running state | Admin; desktop PCs only (warn laptop travelers) | Win10/11 | None | Minor cleanup for stationary desktop PCs | Same SCM suite |
| 26 | `svc.cscservice` | `CscService` | Wave 2 (Low) | Win32 SCM | Exact `dwStartType` + running state | Pairs with Offline Files tasks | Win10/11 Pro/Ent | None | Disables unused enterprise SMB Offline Files | Same SCM suite |
| 27 | `svc.appvclient` | `AppVClient` | Wave 2 (Low) | Win32 SCM | Exact `dwStartType` + running state | Admin | Win10/11 Pro/Ent | None | Disables unused enterprise App-V streaming | Same SCM suite |
| 28 | `svc.ssh-agent` | `ssh-agent` | Wave 2 (Low) | Win32 SCM | Exact `dwStartType` + running state | Admin; warn breaks OpenSSH key agent | Win10/11 | None | Optional cleanup for non-SSH users | Same SCM suite |
| 29 | `svc.tabletinputservice` | `TabletInputService` | Wave 2 (Low) | Win32 SCM | Exact `dwStartType` + running state | Admin; warn breaks touch keyboard/emoji panel on older builds | Often absent/replaced on Win11 `24H2+` (must detect `Absent` cleanly) | None | Cleanup on non-touch desktops where present | Same SCM suite + Win11 absent check |
| 30 | `svc.spooler` | `Spooler` | Wave 2 (Conditional) | Win32 SCM | Exact `dwStartType` + running state | Admin; **strictly gated by `printers` capability check** (warn breaks printing & Print-to-PDF) | Win10/11 | None | Minor memory/attack-surface reduction only on PCs with zero printers | Same SCM suite + `printers` capability block test |
| 31 | `svc.bthserv` | `bthserv` | Wave 2 (Conditional) | Win32 SCM | Exact `dwStartType` + running state | **Parent dependency of `svc.btagservice` & `svc.bthavctpsvc`**; gated by `bluetooth` capability | Desktop PCs without Bluetooth | None | Reduces unused Bluetooth stack only when no BT devices used | Same SCM suite + reverse dependency rollback order test |
| 32 | `svc.btagservice` | `BTAGService` | Wave 2 (Conditional) | Win32 SCM | Exact `dwStartType` + running state | Requires `svc.bthserv`; gated by `bluetooth` capability | Desktop PCs without BT audio | None | Disables BT hands-free audio when unused | Same SCM suite + dependency ordering test |
| 33 | `svc.bthavctpsvc` | `BthAvctpSvc` | Wave 2 (Conditional) | Win32 SCM | Exact `dwStartType` + running state | Requires `svc.bthserv`; gated by `bluetooth` capability | Desktop PCs without BT media | None | Disables BT AVRCP media controls when unused | Same SCM suite + dependency ordering test |
| 34 | `svc.xblauthmanager` | `XblAuthManager` | Wave 2 (Conditional) | Win32 SCM | Exact `dwStartType` + running state | **Gated by `xbox` capability** (explicit warning: breaks Xbox App / Game Pass / Minecraft / Forza login) | Non-Xbox/non-Game Pass users only | None | Disables Xbox auth background service when unused | Same SCM suite + `xbox` capability gate test |
| 35 | `svc.xblgamesave` | `XblGameSave` | Wave 2 (Conditional) | Win32 SCM | Exact `dwStartType` + running state | Gated by `xbox` capability (warns breaks Xbox cloud saves) | Non-Xbox users only | None | Disables Xbox cloud save sync when unused | Same SCM suite + `xbox` capability gate test |
| 36 | `svc.xboxgipsvc` | `XboxGipSvc` | Wave 2 (Conditional) | Win32 SCM | Exact `dwStartType` + running state | Gated by `xbox` capability (**warns breaks Xbox controllers/headsets!**) | Users without Xbox accessories only | None | Disables Xbox accessory stack when unused | Same SCM suite + `xbox` capability gate test |
| 37 | `svc.xboxnetapisvc` | `XboxNetApiSvc` | Wave 2 (Conditional) | Win32 SCM | Exact `dwStartType` + running state | Gated by `xbox` capability (warns breaks Xbox/Teredo multiplayer) | Non-Xbox users only | None | Disables Xbox networking stack when unused | Same SCM suite + `xbox` capability gate test |
| 38 | `svc.sysmain` | `SysMain` | Wave 3 (Expert) | Win32 SCM | Exact `dwStartType` + running state | Admin; **explicit expert confirmation** (can worsen app launch times on HDD/low-RAM PCs) | High-RAM NVMe systems only | None | Occasionally eliminates background Superfetch disk bursts on NVMe gaming rigs; must be measured via Phase 4C Benchmark | Same SCM suite + expert gate + VM test |
| 39 | `svc.bluetoothuserservice` | `BluetoothUserService_*` | Wave 3 (Conditional) | Win32 SCM template (`BluetoothUserService`) + per-user instance query | Exact template `dwStartType` + active instance state | Dynamic per-user template (`_*`); gated by `bluetooth` | Win10/11 | **Sign-out / Restart** for clean instance reload | Cleanup for non-Bluetooth desktops; deferred to Wave 3 due to dynamic `_*` template complexity | Template + instance rollback test in VM |
| 40 | `svc.wpnuserservice` | `WpnUserService_*` | Wave 3 (Conditional) | Win32 SCM template (`WpnUserService`) + per-user instance query | Exact template `dwStartType` + active instance state | Dynamic per-user template (`_*`); **explicit warning: stops all Windows toast notifications** | Win10/11 | **Sign-out / Restart** | Silences Windows notification daemon; deferred to Wave 3 due to `_*` template & high UX impact | Template + instance rollback test in VM |

### Group F — Scheduled task candidates (6 candidates, Wave 2)

**Follow-up for candidates 41 and 42.** A read-only Task Scheduler COM query on the current host found both exact Siuf paths. Both reported author `Microsoft Windows Feedback`, description `Update SIUF strings`, an executable action named `dmclient.exe`, Enabled=true and State=3. DmClient had zero registered triggers and DmClientOnScenarioDownload had one. These are registration observations, not a dependency audit or proof of binary provenance. No tasks were triggered or changed. The supported Windows policy controls feedback notifications; its availability does not establish that disabling the underlying tasks is safe or equivalent. Keep both candidates simulation-only. Real qualification would require build-specific registration and servicing checks, managed-device behavior and independently verified rollback after re-registration. [Microsoft feedback notification policy](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-experience#donotshowfeedbacknotifications) · [RegisteredTask.State](https://learn.microsoft.com/en-us/windows/win32/taskschd/registeredtask-state)


> **Mandatory Task Scheduler Safety Contract for ALL 6 Task Candidates:** Uses native Windows COM `Schedule.Service` (`ITaskService` / `ITaskFolder::GetTask` / `IRegisteredTask::Enabled`) — avoiding PowerShell 5.1's StrictMode-broken `ScheduledTasks` CDXML wrapper! Always captures exact prior `Enabled` boolean (`true`/`false`), rejects missing/access-denied tasks fail-closed, and restores exact prior state on rollback.

| # | Candidate ID | Exact Task Path | Wave / Priority | Supported Official API | Exact Original-State Recovery | Dependencies / Conflicts | Compatibility & Gating | Restart / Sign-Out | Honest Potential Benefit | Required Acceptance Tests |
|---:|---|---|---|---|---|---|---|---|---|---|
| 41 | `task.dmclient` | `\Microsoft\Windows\Feedback\Siuf\DmClient` | Wave 2 (Medium) | COM `Schedule.Service` (`IRegisteredTask::Enabled`) | Exact prior `Enabled` boolean | Admin | Win10/11 | None | Stops Feedback Hub notification prompts | Unit (Enabled/Disabled/Absent), rollback, conflict, VM/host test |
| 42 | `task.dmclientonscenariodownload` | `\Microsoft\Windows\Feedback\Siuf\DmClientOnScenarioDownload` | Wave 2 (Medium) | COM `Schedule.Service` | Exact prior `Enabled` boolean | Admin | Win10/11 | None | Stops scenario-triggered Feedback prompts | Same Task COM suite |
| 43 | `task.mapstoasttask` | `\Microsoft\Windows\Maps\MapsToastTask` | Wave 2 (Medium) | COM `Schedule.Service` | Exact prior `Enabled` boolean | Pairs with `svc.mapsbroker` | Win10/11 | None | Stops offline Maps toast notifications | Same Task COM suite |
| 44 | `task.mapsupdatetask` | `\Microsoft\Windows\Maps\MapsUpdateTask` | Wave 2 (Medium) | COM `Schedule.Service` | Exact prior `Enabled` boolean | Pairs with `svc.mapsbroker` | Win10/11 | None | Stops background offline map downloads | Same Task COM suite |
| 45 | `task.background-synchronization` | `\Microsoft\Windows\Offline Files\Background Synchronization` | Wave 2 (Low) | COM `Schedule.Service` | Exact prior `Enabled` boolean | Pairs with `svc.cscservice` | Win10/11 Pro/Ent | None | Disables unused enterprise Offline Files background sync | Same Task COM suite |
| 46 | `task.logon-synchronization` | `\Microsoft\Windows\Offline Files\Logon Synchronization` | Wave 2 (Low) | COM `Schedule.Service` | Exact prior `Enabled` boolean | Pairs with `svc.cscservice` | Win10/11 Pro/Ent | None | Disables unused enterprise Offline Files logon sync | Same Task COM suite |

### Recommended Implementation Order (Post-`visual.animation` Host Canary Approval)
1. **Batch 1 (Highest Value, Lowest Risk, Zero Reboot, Zero Network Drop):** `#2 reg.gamedvr-enabled`, `#3 reg.appcaptureenabled`, `#4 gaming.mode`, `#7 power.performance`, `#8 power.balanced`, `#5 privacy.advertising`, `#6 startup.pcdx`, and `#1 visual.transparency` (all clean `HKCU` or `powrprof.dll` APIs).
2. **Batch 2 (High-Value Gaming Ethernet NICs with 15s Link-Loss Auto-Revert Watchdog):** `#12..#17` (`EEE`, `Advanced EEE`, `Green Ethernet`, `Power Saving Mode`, `Gigabit Lite`, `Interrupt Moderation`).
3. **Batch 3 (Safe Optional Services & Tasks via Native Win32 SCM + `Schedule.Service` COM):** `#20 svc.wsearch`, `#21..#29`, `#41..#46`, followed by capability-gated `#30..#37` (`Spooler`, Bluetooth, Xbox).
4. **Batch 4 (Expert-Gated / Reboot-Required / VM-Verified Only):** `#9 cpu.ac-maximum`, `#10 gpu.preference`, `#18 network.rss`, `#38 svc.sysmain`, `#39..#40` (`_*` template services), `#19 nic.jumbo-packet`, `#11 features.xps`.
