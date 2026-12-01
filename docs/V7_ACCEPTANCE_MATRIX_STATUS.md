# PC DETECTIVE X V7 — Official Acceptance Matrices & 26-Tweak Reconciliation

**Updated:** 2026-12-01  
**Active Branch:** `feat/v7-detective-optimizer`  
**Latest Verified Host Release QA (`8/8 PASS`):** `R6_2` at `ccddbe60db6ccfdd6dd5b39cb54d688c2dcc4392` (Run `24e0c3ba416a4c31b7c54191b9c61fc1`)  
- `PCDetectiveX-7.0.0-rc1-Setup.exe` SHA-256: `4D5883D4A6A2945F94E16AAA7BB41A5C6E55F57028A2178F8092FBC62E9C680C`  
- `PCDX_V7_GUEST_ACCEPTANCE_R6_2.iso` SHA-256: `6C7D5A4D0D03C6EE8EE63ECB63404F36459B35BBC2F1556530B34EA365AF04BE`  
**Latest Verified Source Changes (Pending Post-Gaming `R6_3` Build):**
- `9bda16e27bdf36470cc1786d6eeb1ac9bda8c2f2`: `GameDVR`/`AppCaptureEnabled` OS coupling fix, `privacy.advertising` safe `AbsentKey` rollback fix, Win32 `SPI_GETANIMATION` verification fix.
- **Final Optimizer & Recovery UI Redesign (verified 2026-12-01):** Merged compact top-of-Optimizer Recovery panel (7 explicit states, recovery-first inline warning, always-accessible emergency tools), modern single pill toggle switch (`#8B5CF6` purple / dark-gray, keyboard accessible, LTR + RTL, zero animation overhead), unified single-selection Power Plan card (`Balanced` vs `High Performance`), responsive 1/2/3-column grid (`1024x768`, `1366x768`, `1920x1080`, `2560x1440`, `3840x2160`), zero-clutter Simple View defaulting to the 26 implemented tweaks (with full 145-entry catalog in Advanced View), curated plain-language bilingual Details metadata, sticky bottom `Apply Changes` bar with auto-included `GameDVR_Enabled` dependency disclosure & post-apply outcome breakdown, simplified top/sidebar navigation (no duplicate tabs or categories), Before & After Gameplay FPS (PresentMon 2.6.0 — verified present & runnable on `QA10`) + separate System Resources comparison, and virtual printer filtering in `optimizer/src/inspect.ps1`.
- **Live Visual Verification (`QA10` Windows 10 Light Mode `AppsUseLightTheme=1`):** 8/8 EN + AR RTL captures exported to `dist/V7_LATEST_UI_SCREENSHOTS/redesign_qa10_preview/` (`71.9–75.1 MB` WS RAM, `429–433` handles, `16–19` threads, 0 crashes, 0 light-mode split).
**Protected Original VM:** `PCDX-WIN11-TEST` (`State=Off`, `01_CLEAN_WIN11`) — **UNTOUCHED**  
**Release Gate Status:** **NO-GO** (pending post-gaming `R6_3` Host Release QA/ISO build & rerun, `VM-13` Safe Mode Minimal via VMConnect, `QA11` interactive desktop acceptance via VMConnect, controlled fixed-memory benchmarks on both OSes, and EV/OV Authenticode code signing).

---

## 1. Installer Acceptance Matrix (`INST-01` .. `INST-14`)

| ID | Scenario | QA10 (Win10 Pro 19045) | QA11 (Win11 Pro 26300) | Evidence / Notes |
|---|---|---|---|---|
| `INST-01` | Clean install, hardened Program Files ACLs & payload hash verify | **PASS (`R6_2`)** | **PASS (`R6_2`)** | `target/r6_2-acceptance/QA10/01_deploy_install_verify.json`, `QA11/01_deploy_install_verify.json` |
| `INST-02` | Interactive standard-user Setup Finish-page GUI launch (`asInvoker` original user) | **PENDING (VMConnect UAC Wizard)** | **PENDING (VMConnect UAC Wizard)** | Silent install + separate interactive Session 4 `pcdx_user` GUI launch verified; interactive wizard Finish-page requires VMConnect |
| `INST-03` | Anti-cheat / game safety gate on Install & Uninstall | **PASS (`R6_1`)** | **PASS (`R6_1`)** | `target/r6_1-acceptance/QA10/02_gates.json`, `05_vm06_and_negatives.json`, `12_official_security_negatives.json`; `QA11/02_gates.json`, `05_vm06_and_negatives.json` |
| `INST-04` | NTFS junction / reparse-point install path fail-closed (`PCDX:reparse-path`) | **PASS (`R6_1`)** | **PASS (`R6_1`)** | `target/r6_1-acceptance/QA10/02_gates.json`, `QA11/02_gates.json` |
| `INST-05` | NTFS hardlink alias on worker rejected by self-check & VerifyOnly | **PASS (`R6_1`)** | **PASS (`R6_1`)** | `target/r6_1-acceptance/QA10/12_official_security_negatives.json`, `QA11/05_vm06_and_negatives.json` |
| `INST-06` | GUI UAC cancel preserves store & restore points unchanged | **PENDING (VMConnect UAC)** | **PENDING (VMConnect UAC)** | Requires interactive UAC dialog cancel (`Gui` stage) |
| `INST-07` | GUI read-only UAC approve (`points`, `history`) leaves state unchanged | **PENDING (VMConnect UAC)** | **PENDING (VMConnect UAC)** | Requires interactive UAC dialog approve (`Gui` stage) |
| `INST-08` | Legacy V6 coexistence notice & byte-for-byte preservation | **PENDING (VMConnect Interactive)** | **PENDING (VMConnect Interactive)** | Interactive `LegacyInstall` stage requires VMConnect |
| `INST-09` | Upgrade & Repair preserve hardened ACLs and encrypted recovery store | **PASS (`R6_1`)** | **PASS (`R6_1`)** | `target/r6_1-acceptance/QA10/10_lifecycle_inst09_12_13_vm14.json`, `QA11/10_lifecycle_inst09_12_13_vm14.json` |
| `INST-10` | Installer rollback on failure leaves system clean | **PASS (`R6_1`)** | **PASS (`R6_1`)** | `target/r6_1-acceptance/QA10/07_installer_rollback.json`, `QA11/07_installer_rollback.json` |
| `INST-11` | Partial install hardening failure removes worker fail-closed | **PASS (`R6_1`)** | **PASS (`R6_1`)** | `target/r6_1-acceptance/QA10/03_partial_install.json`, `QA11/03_partial_install.json` |
| `INST-12` | Uninstall with recovery data preserves DPAPI store & standalone CLI | **PASS (`R6_1`)** | **PASS (`R6_1`)** | `target/r6_1-acceptance/QA10/10_lifecycle_inst09_12_13_vm14.json`, `QA11/10_lifecycle_inst09_12_13_vm14.json` |
| `INST-13` | Clean uninstall (no recovery data) removes install folder cleanly | **PASS (`R6_1`)** | **PASS (`R6_1`)** | `target/r6_1-acceptance/QA10/10_lifecycle_inst09_12_13_vm14.json`, `QA11/10_lifecycle_inst09_12_13_vm14.json` |
| `INST-14` | Silent setup blocks non-zero without terminating running `pc-detective-x.exe` | **PASS (`R6_1` official + Session 4)** | **PENDING (Interactive Desktop)** | `target/r6_1-acceptance/QA10/11_live_gui_and_inst14.json`, `12_official_security_negatives.json` (`ExitCode=7`, GUI alive) |

---

## 2. Recovery & VM Security Acceptance Matrix (`VM-01` .. `VM-14`)

| ID | Scenario | QA10 (Win10 Pro 19045) | QA11 (Win11 Pro 26300) | Evidence / Notes |
|---|---|---|---|---|
| `VM-01` | Separate standard & admin accounts + zero-write standard scan (145 defs) | **PASS (`R6_1`)** | **PASS (`R6_1`)** | `target/r6_1-acceptance/QA10/04b_standard_probe.json`, `15_26_tweak_baseline_audit.json`; `QA11/04b_standard_probe.json`, `15_26_tweak_baseline_audit.json` |
| `VM-02` | Protected Program Files ACL, `%TEMP%` reject, junction/weak-ACL/tamper reject | **PASS (`R6_1` official)** | **PASS (`R6_1`)** | `target/r6_1-acceptance/QA10/12_official_security_negatives.json`, `QA11/05_vm06_and_negatives.json` |
| `VM-03` | Same-user interactive admin auth + separate-admin UAC reject + cancel zero-write | **PARTIAL (`same-user` PASS; `separate-admin`/`cancel` VMConnect)** | **PENDING (VMConnect)** | `same-user` PASS in `QA10/13_official_live_recovery.json` |
| `VM-04` | Real WMI `root/default:SystemRestore` creation & unique marker verify | **PASS (`R6_2` `Seq=1`)** | **PASS (`R6_1` `Seq=1`)** | `QA10/04a_probe20_perf_worker.json`, `QA11/09_vm04_vm05_restore_points_clean.json` |
| `VM-05` | Natural 24-hour Windows cooldown fail-closed (no policy bypass) | **PASS (`R6_1` official)** | **PASS (`R6_1`)** | `QA10/13_official_live_recovery.json`, `QA11/09_vm04_vm05_restore_points_clean.json` |
| `VM-06` | VSS disabled (`ServiceUnavailable`) & System Protection disabled fail-closed | **PASS (`R6_1` official)** | **PASS (`R6_2`)** | `QA10/12_official_security_negatives.json`, `QA11/02_r6_2_vm06_vm10_verify.json` |
| `VM-07` | Live `visual.animation` apply & Win32 read-back verification | **PASS (`R6_2`)** | **PENDING (Interactive Desktop)** | `QA10/13_official_live_recovery.json`, `QA10/04a_probe20_perf_worker.json`, `04b_pass2_balanced_emergency.json` |
| `VM-08` | Exact original-state restoration with ZERO new restore points | **PASS (`R6_2`)** | **PENDING (Interactive Desktop)** | `QA10/04a_probe20_perf_worker.json`, `QA10/04c_pass2_emergency_cli_rollback.json` (`remDiffs=0`, `rpTotal=1`) |
| `VM-09` | External modification conflict detection refusing unsafe overwrite | **PASS (`R6_1` official + `9bda16e` unit test)** | **PENDING (Interactive Desktop)** | `QA10/13_official_live_recovery.json` |
| `VM-10` | Interrupted apply & undo + authenticated negative (truncation/tamper/missing key) | **PASS (`R6_1` 3/3; `R6_2` direct apply/undo PASS; `-Path` fix in `62cad20`)** | **PASS (`R6_2` 3/3)** | `QA10/06_vm10_faults.json`, `QA10/02_official_faults_partial_receipt.json`, `QA11/02_r6_2_vm06_vm10_verify.json`; rerun direct `-Mode Faults` on `R6_3` |
| `VM-11` | Standalone CLI emergency recovery (`restore-all-v2` & `verify-v2-dpapi`) | **PASS (`R6_2` live 20-tweak rollback)** | **PASS (`R6_1` CLI ready)** | `QA10/04c_pass2_emergency_cli_rollback.json` (`tx1=RolledBack`, `remDiffs=0`, `dpapiOk=True`, `zeroWrites=True`) |
| `VM-12` | Hypervisor hard Power-Off (`Stop-VM -TurnOff`) + `Kernel-Power 41` + DPAPI/HMAC heal | **PASS (`R6_1`, `RecordId=314`)** | **PASS (`R6_1`, `RecordId=635`)** | `QA10/08_vm12_powerloss.json`, `QA11/08_vm12_powerloss.json` |
| `VM-13` | Safe Mode (Minimal) DPAPI & offline recovery feasibility | **PENDING (VMConnect Required)** | **PENDING (VMConnect Required)** | Audited `SafeBoot\Minimal` (`CryptSvc=True`, `KeyIso=True`, `VSS=False`, `vmicvmsession=False`, `Schedule=False`) — requires VMConnect login without modifying SafeBoot |
| `VM-14` | Uninstall preserving DPAPI recovery store + post-uninstall CLI verify | **PASS (`R6_1`)** | **PASS (`R6_1`)** | `QA10/10_lifecycle_inst09_12_13_vm14.json`, `QA11/10_lifecycle_inst09_12_13_vm14.json` |

---

## 3. Complete 26-Tweak Live Verification Reconciliation (`QA10` `R6_2` + `9bda16e` Fixes)

| # | Tweak ID | QA10 Live Apply | QA10 Live Rollback | QA11 Baseline Availability | Notes / Post-`9bda16e` Rerun |
|---|---|---|---|---|---|
| 1 | `visual.animation` | **Mutated** (`1 -> 0`) | **Exact (`0 -> 1`)** | Present | Fixed Win32 `SPI_GETANIMATION` read in `v7_guest_benchmark_compare.ps1` (`9bda16e`) |
| 2 | `gaming.mode` | **Mutated** (`Absent -> 1`) | **Exact (`1 -> Absent`)** | Present | Verified via `WorkerLast` & `EmergencyCli` |
| 3 | `reg.gamedvr-enabled` | **Mutated** (`1 -> 0`) | **Exact (`0 -> 1`)** | Present | Coupled with `AppCaptureEnabled`; auto-paired & ordered in `9bda16e` — rerun on `R6_3` |
| 4 | `reg.appcaptureenabled` | **Mutated** (`Absent -> 0`) | **Exact (`0 -> Absent`)** | Present | Auto-pairs `GameDVR_Enabled` on apply & rollback in `9bda16e` — rerun alone & paired on `R6_3` |
| 5 | `privacy.advertising` | **Mutated** (`AbsentKey -> 0`) | **Value deleted (`Absent`); `AbsentKey` fix in `9bda16e`** | Present | `9bda16e` safely removes empty key only when `subkeys==0 && values==0` — rerun on `R6_3` |
| 6 | `startup.pcdx` | **Mutated** (`Absent -> "...--minimized"`) | **Exact (`Absent`)** | Present | Verified via `WorkerLast` & `EmergencyCli` |
| 7 | `power.performance` | **Mutated** (`Balanced -> High Perf`) | **Exact (`Balanced`)** | Present (`hasPerf=True`) | Tested separately from `power.balanced`; simultaneous rejected fail-closed |
| 8 | `power.balanced` | **Mutated** (`High Perf -> Balanced`) | **Exact (`High Perf`)** | Present (`hasBalanced=True`) | Tested separately from `power.performance`; simultaneous rejected fail-closed |
| 9 | `svc.wsearch` | **Mutated** (`Auto(Delayed)/Running -> Disabled/Stopped`) | **Exact** | Present | Verified via `WorkerLast` & `EmergencyCli` |
| 10 | `svc.sysmain` | **Mutated** (`Auto/Running -> Disabled/Stopped`) | **Exact** | Present | Verified via `WorkerLast` & `EmergencyCli` |
| 11 | `svc.diagtrack` | **Mutated** (`Auto/Running -> Disabled/Stopped`) | **Exact** | Present | Verified via `WorkerLast` & `EmergencyCli` |
| 12 | `svc.mapsbroker` | **Mutated** (`Auto(Delayed)/Stopped -> Disabled/Stopped`) | **Exact** | Present | Verified via `WorkerLast` & `EmergencyCli` |
| 13 | `svc.retaildemo` | **Mutated** (`Manual/Stopped -> Disabled/Stopped`) | **Exact** | Present | Verified via `WorkerLast` & `EmergencyCli` |
| 14 | `svc.fax` | **Mutated** (`Manual/Stopped -> Disabled/Stopped`) | **Exact** | **Absent on Win11 26300** | Gracefully skipped when service is not installed on Win11 |
| 15 | `svc.wmpnetworksvc` | **Mutated** (`Manual/Stopped -> Disabled/Stopped`) | **Exact** | Present | Verified via `WorkerLast` & `EmergencyCli` |
| 16 | `svc.spooler` | **Mutated** (`Auto/Running -> Disabled/Stopped`) | **Exact** | Present (`physPrinters=0`) | Fixed OneNote virtual printer false positive |
| 17 | `svc.xblauthmanager` | **Blocked by Xbox Gate** | N/A (Zero writes) | Blocked by Xbox Gate (`2` apps) | Honest fail-closed capability gate (`Microsoft.XboxApp` / `GamingApp` / `XboxGamingOverlay`) |
| 18 | `svc.xblgamesave` | **Blocked by Xbox Gate** | N/A (Zero writes) | Blocked by Xbox Gate | Honest fail-closed capability gate |
| 19 | `svc.xboxgipsvc` | **Blocked by Xbox Gate** | N/A (Zero writes) | Blocked by Xbox Gate | Honest fail-closed capability gate |
| 20 | `svc.xboxnetapisvc` | **Blocked by Xbox Gate** | N/A (Zero writes) | Blocked by Xbox Gate | Honest fail-closed capability gate |
| 21 | `task.dmclient` | **Mutated** (`Ready -> Disabled`) | **Exact (`Ready`)** | Present | Verified via `WorkerLast` & `EmergencyCli` |
| 22 | `task.dmclientonscenariodownload` | **Mutated** (`Ready -> Disabled`) | **Exact (`Ready`)** | Present | Verified via `WorkerLast` & `EmergencyCli` |
| 23 | `task.mapstoasttask` | **Mutated** (`Ready -> Disabled`) | **Exact (`Ready`)** | Present | Verified via `WorkerLast` & `EmergencyCli` |
| 24 | `task.mapsupdatetask` | **Mutated** (`Disabled -> Ready`) | **Exact (`Disabled`)** | Present | Verified via `WorkerLast` & `EmergencyCli` |
| 25 | `task.background-synchronization` | **Mutated** (`Disabled -> Ready`) | **Exact (`Disabled`)** | Present (`Offline Files`) | Verified via `EmergencyCli` |
| 26 | `task.logon-synchronization` | **Mutated** (`Disabled -> Ready`) | **Exact (`Disabled`)** | Present (`Offline Files`) | Verified via `EmergencyCli` |

---

## 4. Benchmark Variability Root-Cause Investigation (First `QA10` Run)

In the first 5-minute `QA10` benchmark (`target/r6_2-acceptance/QA10/benchmark/compare_report.md`):
- **Consistent Reductions Observed:** Processes `130 -> 121` (`-9`), Threads `1226 -> 1029.5` (`-196.5`), Handles `44,689.5 -> 39,980.5` (`-4,709`), Running Services `93.5 -> 85` (`-8.5`), GUI `WM_NULL` RTT `0.093 -> 0.094 ms`.
- **Noisy / Non-Improved Metrics (DO NOT claim RAM or CPU improvement from this run!):**
  1. **RAM (`1387.7 -> 1396.0 -> 1453.5 MB`):** Root cause confirmed via `Get-VMMemory`: `QA10` has **`DynamicMemoryEnabled = True`** (`512 MB` min to `1 TB` max, `8 GB` startup), so Hyper-V dynamically ballooned `TotalVisibleMemorySize` mid-run (observed fluctuating between `~2.5 GB` and `8 GB`!), making raw `used_bytes = visible - available` non-comparable across windows. Meanwhile `QA11` has **`DynamicMemoryEnabled = False`** (fixed `6 GB` RAM).
  2. **CPU (`5% -> 11% -> 5%`) & Disk (`54.5 KB/s -> 7681.4 KB/s -> 0 KB/s`):** A Windows background disk-I/O maintenance burst (`7.68 MB/s` median during `Applied`) overlapped the `Applied` window on the 2-vCPU VM.
- **Controlled Repeat Plan (After Gaming Ends & `R6_3` Is Built):**
  1. Use fixed static memory on `QA10` (matching `QA11`'s `DynamicMemoryEnabled = False`) during benchmark checkpoints OR record `visible_bytes` stability assertions (`max - min == 0`).
  2. Require a 60-second pre-phase idle stability gate (`cpu_pct < 8%` and `disk_kb_per_s < 500`) BEFORE each phase (`Baseline`, `Applied`, `Recovered`) and log top-5 CPU/Disk processes per sample so any background OS task is explicitly attributed.

---

## 5. Exported Latest UI Screenshots for User Review
All 13 latest actual English & Arabic screenshots are exported in `dist\V7_LATEST_UI_SCREENSHOTS\`:
- **Live Windows 10 VM (`R6_2`, unified dark theme verified under Windows Light Mode):** `win10_live_vm_r6_2\r6_2_en_overview.png`, `r6_2_ar_optimizer.png`, `r6_2_ar_recovery.png`.
- **Host DX12 Captures (`R6_2`, `2560x1440`, `1920x1080`, `1366x768`, EN + AR):** `host_dx12_r6_2\01_detective_dashboard_en_2560x1440.png` through `10_recovery_main_ar_1366x768.png`.
