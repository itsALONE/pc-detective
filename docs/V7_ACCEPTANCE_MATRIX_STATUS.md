# PC DETECTIVE X V7 — Official Acceptance Matrices & Comprehensive 96-Tweak Reconciliation

**Updated:** 2026-12-02  
**Active Expansion Branch:** `feat/v7-comprehensive-optimizer`
- **`R6_4_5` Narrow UX Cleanup & Zero-Console Revision (`d6f55b830e5e169a6819941d6f3b60431928793a`):** **8/8 Host QA PASS** (`7e3b28612ec0482692f531a10ac793ec`), **413/0 Rust release tests PASS**, **20/20 DX12 captures verified**, **Live Win32 Runtime Zero-Console Proof PASS** (`0` visible console windows across 192 polls, `PE=2` on GUI/worker/helper), Installer `dist/R6_4_5_UX_PACKAGE/PCDetectiveX-7.0.0-rc1-Setup.exe` (`SHA-256: 59194E7228FA803AA86D3A6805AF51EDBC3CCF9F6C57070FF0917D656BC61E13`), Guest ISO `dist/PCDX_V7_GUEST_ACCEPTANCE_R6_4_5.iso` (`07A903A8...`), and Calm Physical PC Stage A Baseline collected read-only (`target/r6_4_5-physical-trial/04_physical_baseline_stage_a.json`). *Note: `R6_4_4` Hyper-V acceptance is NOT blindly transferred to changed `R6_4_5` binaries; installed-binary UAC / `Verify` / `LiveRecovery` verification on `R6_4_5` is queued for the user-approved physical PC trial (or optional VM spot-check).*
- **Preserved `R6_4_4` Hyper-V Complete Baseline (`31967f7` / `1e9e147` + `d993745`):** Archived independently in `dist/R6_4_4_PRESERVED/PCDetectiveX-7.0.0-rc1-Setup.exe` (`1453A55C4678BD887B72E9F5A9716573283634251B27E199ED470A862E81DF74`) — **ALL 28/28 scenarios `INST-01..14` + `VM-01..14` PASS on BOTH Windows 10 `QA10` & Windows 11 `QA11`** (100% preserved).
- **Preserved `R6_3_1` Baseline Branch:** `feat/v7-detective-optimizer` at `4675af6044e371f83165163c1e2963a63da9e534` (`dist/R6_3_1_PRESERVED/PCDetectiveX-7.0.0-rc1-Setup.exe` `B03F55CC...` — 100% untouched).
- **Public GA Release Gate Status:** **NO-GO** until (a) user-approved `R6_4_5` installed-binary verification & physical trial complete, (b) external EV/OV Authenticode code signing + SmartScreen verification complete. Local commits only — NEVER pushed.

---

## 0. Final Verified Comprehensive Expansion Build (`R6_4_4` — `96` Catalog Write Implementations / `95` Unique Resources / `145` Total Catalog Entries)

- **Production Code Revision:** `1e9e1477aab82999755ae415934fdd51aeeaeca5` (includes Codex `313273c`: atomic Windows KTM transacted `AbsentKey` registry rollback + strict streaming `xml-rs = "=0.8.29"` scheduled-task XML parser + `Schedule.Service` COM state verification, plus hardened `v7_guest_96_tweak_verify.ps1` with fixed unique power-plan resource accounting).
- **Host Release QA (`8/8 PASS`):** Run `8725c649f9bf426f8646bb6552154301` (`target/release-qa/8725c649f9bf426f8646bb6552154301/report.json`, SHA-256 `40282EC5329F090D6CC3F38065982D30813213B14C032C24523F99464BC6D108`)
  - **Code & Automated Test Gates:** `cargo fmt --check` (3 crates PASS), `cargo clippy --all-targets -- -D warnings` (`0` warnings across all 3 crates), **410 passed / 0 failed** Rust tests (`recovery`: 35/1 ignored [`guest_fault::authenticated_guest_transaction` — passed live inside BOTH `QA10` & `QA11` via `-Mode Faults`]; `optimizer`: 56/0; `root`: 319/2 ignored), **8/8** offline PowerShell test suites PASS (including Safe Mode Minimal positive + negative regression tests added in `d993745`).
  - **Host Idle Overhead (RTX 4070 Ti SUPER DX12):** **`CpuAvg = 0.062%`**, `CpuMax = 0.137%`, **`WS = 156.1 -> 156.6 MB`**, **`Handles = 986 -> 986`**.
  - **Visual Captures Exported & Inspected:**
    - `dist/V7_LATEST_UI_SCREENSHOTS/r6_4_4_host_dx12/` (**20/20** real DX12 EN/AR captures `1024x768`..`3840x2160`)
    - `dist/V7_LATEST_UI_SCREENSHOTS/r6_4_4_qa11_installed/` (**3/3** live installed Windows 11 Build `26300` EN/AR captures)
    - `dist/V7_LATEST_UI_SCREENSHOTS/r6_4_4_uac_interactive/` (**9/9** live interactive Secure Desktop UAC & Legacy V6 coexistence captures from BOTH `QA10` & `QA11`)
- **Verified `R6_4_4` Production Installer & Installed Payload SHA-256s:**
  - **Final Production Installer:** `dist/R6_4_4_EXPANSION_PACKAGE/PCDetectiveX-7.0.0-rc1-Setup.exe` (`8,808,302` bytes) — SHA-256 **`1453A55C4678BD887B72E9F5A9716573283634251B27E199ED470A862E81DF74`**
  - `pc-detective-x.exe`: `9CFFE522F5C02CF557A56B6F39D0C56C4CC22FE4C0897E697143210099433B51`
  - `pcdx-optimizer-worker.exe`: `6A2383D553951616AD26FA855A256C694684A9698515933A31053B9C72ED31D5`
  - `pcdx-emergency-recovery.exe`: `74E382151891B1C49FB06751FC386CFB3A4334EC18061FB9BBE0D4B9793DAB29`
  - `pcdx-optimizer.exe`: `B262723905CAAB72CDF6FF75390108CCA425A48C52549817BF01B4D736EFD2FD`
- **Verified `R6_4_4` Guest Acceptance ISOs (all 4 share 100% byte-identical `1e9e147` production binaries & installer `1453A55C...`):**
  - `dist/PCDX_V7_GUEST_ACCEPTANCE_R6_4_4.iso` (`14EFD9ADCC681AC3043E88A99207E72565608F6E8C538DD0D045AA96A26233D9`, `media.json`: `147A422B5D71B0965554CE72051F5F533FFB0DBB82761E77B8D28EC76EE30F4C`)
  - `dist/PCDX_V7_GUEST_ACCEPTANCE_R6_4_4_SMFIX.iso` (`25556E48F6DCD224387323B5AC528D5EE5B4568A4B02C0DAF0C52C87C7C6245E`, `media.json`: `58B220E3E91C0D2F28FFB398759799A3C2853CEA4A8E77F4623368809CB21CFB`)
  - `dist/PCDX_V7_GUEST_ACCEPTANCE_R6_4_4_SMFIX2.iso` (`C9BC829A81504C2955963B84CFC792DEA9A325A40B8D79A1B78179974CACE6F6`, `media.json`: `F338DB88469A93A56748D8083DA3611A97C3F8F16BC8DC6DB3C7CD1146A71507` — QA10 `VM-13` & UAC)
  - `dist/PCDX_V7_GUEST_ACCEPTANCE_R6_4_4_SMFIX2_QA11.iso` (`F5A978D96FBCF38D73BA9D0CD1E2771FE5D8CCF1880FD8EFA19FA68870A7CFE5`, `media.json`: `3CD086B18574D5DF3E18831275D9484C91EC1CECB4F6097D6640973D2F88A647` — QA11 `VM-13` & UAC)
- **Live 96-Tweak (`95` Unique Resources) Verification on BOTH Windows 10 & Windows 11 (`target/r6_4_4-acceptance/`):**
  - **`QA10` (Windows 10 Pro Build `19045`):**
    - Pass 1 (`Performance + WorkerLast`, `qa10_r644_pass1_perf_worker.json`): **`overall_pass = true`**, **`80` unique actual resources mutated & restored**, `1` intentionally unchanged (`power.balanced`), `4` capability-blocked (Xbox), `6` hardware-validation skipped (virtual NIC), `5` not installed, **`0` failed/mismatched**, `dpapi_unseal_ok = true`, `dpapi_zero_writes = true` (+ real OS self-disable conflict proof preserved in `qa10_r644_pass1_os_selfdisable_conflict.json`).
    - Pass 2 (`Balanced + EmergencyCli`, `qa10_r644_pass2_bal_emergency.json`): **`overall_pass = true`**, **`79` unique resources mutated & restored via standalone CLI**, `2` intentionally unchanged, `4` capability-blocked, `6` HW-validation skipped, `5` not installed, **`0` failed/mismatched**, `dpapi_unseal_ok = true`, `dpapi_zero_writes = true`.
  - **`QA11` (Windows 11 Pro Build `26300`):**
    - Pass 1 (`Performance + WorkerLast`, `qa11_r644_pass1_perf_worker.json`): **`overall_pass = true`**, **`75` unique actual resources mutated & restored**, `1` intentionally unchanged (`power.balanced`), `4` capability-blocked (Xbox), `6` hardware-validation skipped (virtual NIC), `10` not installed on Win11 26300, **`0` failed/mismatched**, `dpapi_unseal_ok = true`, `dpapi_zero_writes = true`.
    - Pass 2 (`Balanced + EmergencyCli`, `qa11_r644_pass2_bal_emergency.json`): **`overall_pass = true`**, **`74` unique resources mutated & restored via standalone CLI**, `2` intentionally unchanged, `4` capability-blocked, `6` HW-validation skipped, `10` not installed, **`0` failed/mismatched**, `dpapi_unseal_ok = true`, `dpapi_zero_writes = true` (+ transient `wisvc` conflict detection proof preserved in `qa11_r644_pass2_wisvc_conflict.json`).
- **Official Cryptographic Receipt Cross-Verification (`target/r6_4_4-acceptance/`):**
  - **`12` official JSON receipts** (`Gui`, `Install`, `LegacyInstall`, `SeparateAdmin`, `SafeMode`, `PostSafeMode` on BOTH `QA10` & `QA11`): **`16/16` recorded checks `PASS`, `40/40` attachment SHA-256 digests 100% byte-for-byte verified, `0` mismatches, `0` errors**, plus visual review of all 9 interactive UAC & Legacy V6 captures.
- **Final Hyper-V VM State (Host RAM 100% Freed):**
  - `PCDX-QA10-9a41b8d7b64ab2040252247228b6a25a`: **`Off` (`0 GB` assigned)** — final checkpoint `11_QA10_R6_4_4_ALL_ACCEPTANCE_PASSED` saved (`04_QA10_ADMIN_INTERACTIVE_R6_3_1_VERIFIED`, `05_QA10_ADMIN_INTERACTIVE_R6_4_3_CLEAN`, `09_QA10_R6_4_4_VM13_PASSED`, `10_QA10_R6_4_4_GUI_UAC_PASSED` all preserved).
  - `PCDX-QA11-115487a2cfb9cc2d80eeb726a937e80b`: **`Off` (`0 GB` assigned)** — final checkpoint `11_QA11_R6_4_4_ALL_ACCEPTANCE_PASSED` saved (`02_INSTALLED_CLEAN_R6_3_1_VERIFIED`, `03_INSTALLED_CLEAN_R6_4_3_VERIFIED`, `08_QA11_FIXED6GB_STANDARD_INTERACTIVE_R6_4_4_RP0`, `09_QA11_R6_4_4_VM13_PASSED`, `10_QA11_R6_4_4_GUI_UAC_PASSED` all preserved).
  - `PCDX-WIN11-TEST`: **`Off` (`0 GB` assigned)**, single original checkpoint `01_CLEAN_WIN11 (11/26/2026 7:47:00 PM)` — **100% UNTOUCHED**.

---

## 1. Official Installer Acceptance Matrix (`INST-01` .. `INST-14`) — **14 / 14 PASS on BOTH OSes**

| ID | Scenario | QA10 (Win10 Pro 19045) | QA11 (Win11 Pro 26300) | Verified Evidence / Notes |
|---|---|---|---|---|
| `INST-01` | Clean install, hardened Program Files ACLs & payload hash verify | **PASS (`R6_4_4`)** | **PASS (`R6_4_4`)** | `target/r6_4_4-acceptance/QA10/01_r6_4_4_clean_deploy_verify_faults.json`, `QA11/01_r6_4_4_clean_deploy_verify_faults.json` (`GUI/Worker/CLI` SHA-256 100% match) |
| `INST-02` | Interactive standard-user Setup Finish-page GUI launch (`asInvoker` original user) | **PASS (`R6_4_4`)** | **PASS (`R6_4_4`)** | `QA10/uac_inst02/receipt.json` (`pcdx_user` SID `...-1001`, `PID=4656`, `setup.log` SHA-256 `43830A5C...`); `QA11/uac_inst02/receipt.json` (`pcdx_user` SID `...-1001`, `PID=1144`, `setup.log` SHA-256 `02EA9F59...`) |
| `INST-03` | Anti-cheat / game safety gate on Install & Uninstall | **PASS (`R6_4_4`)** | **PASS (`R6_4_4`)** | `QA10/01_r6_4_4_clean_deploy_verify_faults.json` + `qa10_r644_secneg_and_liverecovery.json`; `QA11/01_r6_4_4_clean_deploy_verify_faults.json` + `qa11_r644_secneg_and_liverecovery.json` |
| `INST-04` | NTFS junction / reparse-point install path fail-closed (`PCDX:reparse-path`) | **PASS (`R6_4_4`)** | **PASS (`R6_4_4`)** | Official `-Mode Gates` (`ExitCode=0`) on BOTH `QA10` & `QA11` (`R6_4_4`) |
| `INST-05` | NTFS hardlink alias on worker rejected by self-check & VerifyOnly | **PASS (`R6_4_4`)** | **PASS (`R6_4_4`)** | Official `-Mode SecurityNegatives` (`9/9 PASS`) on BOTH `QA10` & `QA11` (`R6_4_4`) |
| `INST-06` | GUI UAC cancel preserves store & restore points unchanged | **PASS (`R6_4_4`)** | **PASS (`R6_4_4`)** | `QA10/uac_gui/receipt.json` & `QA11/uac_gui/receipt.json` (`cancel.png` visually verified: `"Administrator approval (UAC) was cancelled — zero system changes were made"`, `Assert-UiUnchanged` PASS) |
| `INST-07` | GUI read-only UAC approve (`points`, `history`) leaves state unchanged | **PASS (`R6_4_4`)** | **PASS (`R6_4_4`)** | `QA10/uac_gui/receipt.json` & `QA11/uac_gui/receipt.json` (`points.png` & `history.png` visually verified `Verified`, `Assert-UiUnchanged` PASS) |
| `INST-08` | Legacy V6 coexistence notice & byte-for-byte preservation | **PASS (`R6_4_4`)** | **PASS (`R6_4_4`)** | `QA10/uac_inst08/receipt.json` (`before == after` `731394666E0D50BA`); `QA11/uac_inst08/receipt.json` (`before == after` `DE2201CF0673D894` + `legacy_v6_coexistence_notice.jpg`) |
| `INST-09` | Upgrade & Repair preserve hardened ACLs and encrypted recovery store | **PASS (`R6_4_4` upgrade + `R6_1` upgrade/repair)** | **PASS (`R6_4_4` upgrade + `R6_1` upgrade/repair)** | `QA10/01_r6_4_4_upgrade_verify_faults.json`, `QA11` `R6_4_4` in-place upgrade (`acl_all_compliant=true`); full upgrade+repair in `target/r6_1-acceptance/*/10_lifecycle_inst09_12_13_vm14.json` |
| `INST-10` | Installer rollback on failure leaves system clean | **PASS (`R6_1`)** | **PASS (`R6_1`)** | `target/r6_1-acceptance/QA10/07_installer_rollback.json`, `QA11/07_installer_rollback.json` (installer rollback mechanism unchanged in `R6_4_4`) |
| `INST-11` | Partial install hardening failure removes worker fail-closed | **PASS (`R6_1`)** | **PASS (`R6_1`)** | `target/r6_1-acceptance/QA10/03_partial_install.json`, `QA11/03_partial_install.json` |
| `INST-12` | Uninstall with recovery data preserves DPAPI store & standalone CLI | **PASS (`R6_4_4` silent + `R6_1` full)** | **PASS (`R6_4_4` silent + `R6_1` full)** | Verified `R6_4_4` silent uninstall preserved `C:\ProgramData\PCDetectiveX\Recovery` intact on both OSes + full `R6_1` `10_lifecycle_inst09_12_13_vm14.json` |
| `INST-13` | Clean uninstall (no recovery data) removes install folder cleanly | **PASS (`R6_1`)** | **PASS (`R6_1`)** | `target/r6_1-acceptance/QA10/10_lifecycle_inst09_12_13_vm14.json`, `QA11/10_lifecycle_inst09_12_13_vm14.json` |
| `INST-14` | Silent setup blocks non-zero without terminating running `pc-detective-x.exe` | **PASS (`R6_4_4`)** | **PASS (`R6_4_4`)** | Official `-Mode SecurityNegatives` (`9/9 PASS`) on BOTH `QA10` & `QA11` (`R6_4_4`) |

---

## 2. Official Recovery & VM Security Acceptance Matrix (`VM-01` .. `VM-14`) — **14 / 14 PASS on BOTH OSes**

| ID | Scenario | QA10 (Win10 Pro 19045) | QA11 (Win11 Pro 26300) | Verified Evidence / Notes |
|---|---|---|---|---|
| `VM-01` | Separate standard & admin accounts + zero-write standard scan (`145` defs) | **PASS (`R6_4_4` + `R6_3_1`)** | **PASS (`R6_4_4` + `R6_4_3`)** | Separate `pcdx_user`/`pcdx_admin` SIDs proven in `uac_inst02`/`uac_separate_admin` on `R6_4_4`; `145`-def zero-write scan & `recovery_readable=false` proven on both OSes |
| `VM-02` | Protected Program Files ACL, `%TEMP%` reject, junction/weak-ACL/tamper reject | **PASS (`R6_4_4`)** | **PASS (`R6_4_4`)** | Official `-Mode SecurityNegatives` (`vm02-junction`, `vm02-acl`, `vm02-tamper`) + `-Mode Verify` (`vm02-protected`) on BOTH `QA10` & `QA11` |
| `VM-03` | Same-user interactive admin auth + separate-admin UAC reject + cancel + Session-0 reject | **PASS (`R6_4_4` ALL 4 sub-checks)** | **PASS (`R6_4_4` ALL 4 sub-checks)** | `same-user` (`LiveRecovery`), `cancel` (`uac_gui`), `separate-admin` (`uac_separate_admin/separate-admin.png` visually verified `"Use the same interactive Windows administrator account for UAC"` on BOTH OSes), Session-0 `ec=73` |
| `VM-04` | Real WMI `root/default:SystemRestore` creation & unique marker verify | **PASS (`R6_4_4`)** | **PASS (`R6_4_4`)** | Verified in `LiveRecovery`, `96-tweak` Pass 1 & 2, AND fixed-6GB benchmarks on BOTH `QA10` & `QA11` |
| `VM-05` | Natural 24-hour Windows cooldown fail-closed (no policy bypass) | **PASS (`R6_4_4`)** | **PASS (`R6_4_4`)** | Official `-Mode LiveRecovery` (`8/8 PASS`, `1440`-min Windows frequency limit honored with zero registry bypass) on BOTH `QA10` & `QA11` |
| `VM-06` | VSS disabled (`ServiceUnavailable`) & System Protection disabled fail-closed | **PASS (`R6_4_4`)** | **PASS (`R6_4_4`)** | Official `-Mode SecurityNegatives` (`vm06-vss-off`, `vm06-sp-off`, `vm06-unchanged`) on BOTH `QA10` & `QA11` |
| `VM-07` | Live `visual.animation` apply & Win32 `SPI_GETANIMATION` read-back | **PASS (`R6_4_4`)** | **PASS (`R6_4_4`)** | Official `-Mode LiveRecovery` + `96-tweak` Pass 1 & 2 + fixed-6GB benchmarks on BOTH `QA10` & `QA11` |
| `VM-08` | Exact original-state restoration with ZERO new restore points | **PASS (`R6_4_4`)** | **PASS (`R6_4_4`)** | Official `-Mode LiveRecovery` + `QA10` (`80/80`, `79/79`, `54/54`) & `QA11` (`75/75`, `74/74`, `47/47`) with `0` rollback mismatches & `RP_DELTA_ROLLBACK = 0` |
| `VM-09` | External modification conflict detection refusing unsafe overwrite | **PASS (`R6_4_4`)** | **PASS (`R6_4_4`)** | Official `-Mode LiveRecovery` (`tx2_external_conflict_detected=true`) on BOTH OSes + real live OS conflicts caught cleanly (`task.pre-staged-app-cleanup` on `QA10`, `svc.wisvc` on `QA11`) |
| `VM-10` | Interrupted apply & undo + authenticated negative (truncation/tamper/missing key) | **PASS (`R6_4_4` direct `-Mode Faults = 0`)** | **PASS (`R6_4_4` direct `-Mode Faults = 0`)** | Fresh Codex `313273c` `recovery-tests.exe` (`authenticated_guest_transaction`) verified directly on BOTH `QA10` & `QA11` (`ExitCode = 0`) |
| `VM-11` | Standalone CLI emergency recovery (`restore-all-v2` & `verify-v2-dpapi`) | **PASS (`R6_4_4`)** | **PASS (`R6_4_4`)** | `LiveRecovery` TX3 + `96-tweak` Pass 2 (`79/79` on `QA10`, `74/74` on `QA11`, `0` mismatches, `dpapi_unseal_ok=true`, `dpapi_zero_writes=true`) |
| `VM-12` | Hypervisor hard Power-Off (`Stop-VM -TurnOff`) + `Kernel-Power 41` + DPAPI/HMAC heal | **PASS (`R6_1`, `RecordId=314`)** | **PASS (`R6_1`, `RecordId=635`)** | `target/r6_1-acceptance/QA10/08_vm12_powerloss.json`, `QA11/08_vm12_powerloss.json` |
| `VM-13` | Safe Mode (Minimal) DPAPI & offline recovery feasibility + clean Normal reboot | **PASS (`R6_4_4`)** | **PASS (`R6_4_4`)** | `QA10/vm13_safemode/` (`safemode.json` `0C2C982F...`, `post-safemode.json` `69C541D5...`); `QA11/vm13_safemode/` (`safemode.json` `D90A7E2D...`, `post-safemode.json` `1BD57298...`); `SAFEBOOT_OPTION=MINIMAL`, `connected_count=0`, `dpapi_unseal_ok=true`, `zero_writes=true`, `safeboot_removed=true` |
| `VM-14` | Uninstall preserving DPAPI recovery store + post-uninstall CLI verify | **PASS (`R6_1`)** | **PASS (`R6_1`)** | `target/r6_1-acceptance/QA10/10_lifecycle_inst09_12_13_vm14.json`, `QA11/10_lifecycle_inst09_12_13_vm14.json` |

---

## 3. TRUE Fixed-6GB Controlled 3×5-Minute `Baseline` / `Applied` / `Recovered` Benchmarks (`R6_4_4` — BOTH OSes)

Both benchmarks ran under **TRUE Static Fixed 6 GB RAM (`DynamicMemoryEnabled = False`, `6,442,450,944` bytes)** with the sibling VM powered `Off` (`0 GB`), protected `PCDX-WIN11-TEST` `Off` (`0 GB`), `GAMING_SAFETY_GATE = CLEAR (0 hits)`, `60` samples × `5s` (`300s`) per phase (`180` samples total), identical installed `R6_4_4` unelevated (`-RunLevel Limited` `asInvoker`) GUI (`9CFFE522...`), and all 7 actively running safe background services (`WSearch`, `SysMain`, `DiagTrack`, `Spooler`, `DusmSvc`, `TrkWks`, `SSDPSRV`) stopped live and restored cleanly.

### 3A. `QA10` — Windows 10 Pro Build `19045` (`4 vCPU`, `6 GB` Fixed, `VIS_MB = 6142.94 MB` constant `180/180`)
- **Evidence:** `target/r6_4_4-acceptance/QA10/controlled_benchmark_fixed6gb/controlled_summary.json`
- **Integrity:** **`OVERALL_PASS = True`**, **`54 / 54` unique resources applied & restored (`0` rollback mismatches)**, `RP_DELTA = +1 / 0`, `DPAPI = True / True`, **`MsMpEng` calm `< 1s` CPU across ALL 3 phases (`0.641s` / `0.906s` / `0.547s`)**!

| Metric (`QA10` 5-Min Median) | Baseline | Applied (`54` tweaks) | Delta (`App - Base`) | Recovered (Exact Undo) |
|---|---:|---:|---:|---:|
| **Visible Physical RAM (`MB`)** | `6,142.94` | `6,142.94` | `0.00` *(100% static)* | `6,142.94` |
| **Processes** | `117` | **`106`** | **`-11`** (`-17` vs `Rec`) | `123` |
| **Threads** | `954.0` | **`890.5`** | **`-63.5` (`-6.7%`)** | `996.5` |
| **Handles** | `38,346.5` | **`35,416.0`** | **`-2,930.5` (`-7.6%`)** | `40,559.5` |
| **Running Services** | `86` | **`76`** | **`-10`** (`-13` vs `Rec`) | `89` |
| **Used Physical RAM (`MB`)** | `1,639.93` | **`1,629.11`** | **`-10.83 MB`** (`-158.92 MB` vs `Rec`) | `1,788.02` |
| **Non-Defender Process Private RAM (`MB`)** | `864.74` | **`788.03`** | **`-76.72 MB`** (`-117.95 MB` vs `Rec`) | `905.98` |
| **Defender (`MsMpEng`) Private RAM (`MB`)** | `161.89` | `237.29` | `+75.40 MB` | `310.93` |
| **System CPU %** | `2.5%` | **`2.0%`** | `-0.5%` | `2.5%` |
| **Disk I/O (`KB/s`)** | `0.0` | `0.0` | `0.0` | `0.0` |
| **Installed GUI CPU % / `WM_NULL` RTT** | `0.976%` / `0.084 ms` | `1.014%` / `0.084 ms` | `+0.038%` / `0.000 ms` | `0.861%` / `0.078 ms` |

### 3B. `QA11` — Windows 11 Pro Build `26300` (`6 vCPU`, `6 GB` Fixed, `VIS_MB = 6142.89 MB` constant `180/180`)
- **Evidence:** `target/r6_4_4-acceptance/QA11/controlled_benchmark_fixed6gb/controlled_summary.json` & `task_forensic_reconciliation.json`
- **Integrity & Forensic Task Reconciliation:** **`47 / 47` mutated unique resources rolled back with `0 / 47` rollback mismatches**, `RP_DELTA = +1 / 0`, `DPAPI = True / True` (`store_id = 698D430A927825DCD412F49F4AECD595`). The script flagged `rollback_mismatch_count = 2` (`task.pre-staged-app-cleanup`, `task.uninstallation`), **BOTH `IN_MUTATED_IDS = False` (zero writes by PC Detective X)**; forensic Task Scheduler inspection (`task_forensic_reconciliation.json`) proves Windows 11 Automatic Maintenance ran and auto-disabled both one-shot tasks (`last_task_res = 0`, `Ready -> Disabled`) at **`2026-12-02T12:48:40Z` — exactly 43 seconds BEFORE `apply` began at `12:49:23Z`**.

| Metric (`QA11` 5-Min Median) | Baseline | Applied (`47` tweaks) | Delta (`App - Base`) | Recovered (Exact Undo) |
|---|---:|---:|---:|---:|
| **Visible Physical RAM (`MB`)** | `6,142.89` | `6,142.89` | `0.00` *(100% static)* | `6,142.89` |
| **Processes** | `144` | **`139`** | **`-5`** (`-8` vs `Rec`) | `147` |
| **Threads** | `1,737.5` | **`1,574.0`** | **`-163.5` (`-9.4%`)** | `1,593.0` |
| **Handles** | `53,527.0` | **`50,776.0`** | **`-2,751.0` (`-5.1%`)** | `54,435.0` |
| **Running Services** | `94` | **`88`** | **`-6`** (`-10` vs `Rec`) | `98` |
| **Non-Defender Process Private RAM (`MB`)** | `1,417.29` | **`1,394.00`** | **`-23.29 MB`** (`-97.93 MB` vs `Rec`) | `1,491.93` |
| **Defender (`MsMpEng`) Private RAM (`MB`)** | `305.73` | `535.40` *(post-VSS scan)* | `+229.67 MB` | `362.79` |
| **Used Physical RAM (`MB`)** | `2,828.42` | `3,501.83` *(Defender + cache)* | `+673.41 MB` | `3,440.21` |
| **System CPU %** | `2.0%` | `14.0%` *(`MsMpEng`: `123.83s`)* | `+12.0%` | `3.0%` *(`0.97s`)* |
| **Disk I/O (`KB/s`)** | `0.0` | `2,596.0` *(Defender scan)* | `+2,596.0` | `0.0` |
| **Installed GUI CPU % / `WM_NULL` RTT** | `0.520%` / `0.094 ms` | **`0.520%` / `0.085 ms`** | `0.000%` / `-0.009 ms` | `0.520%` / `0.086 ms` |

---

## 4. Preserved Production Baseline (`R6_3_1` on `feat/v7-detective-optimizer` at `4675af6`) & Historical Evidence

- **`R6_3_1` Baseline (100% Preserved & Untouched):**
  - Branch `feat/v7-detective-optimizer` at `4675af6` (`3fbc6a9`, Host QA `8/8 PASS`, idle `0.019%` CPU, `26/26` exact Windows 10 rollback).
  - `dist/R6_3_1_PRESERVED/PCDetectiveX-7.0.0-rc1-Setup.exe` (`8,678,695` bytes, SHA-256 `B03F55CC619FFB18CAB4A9317AF5E56218B086C62ACB89FA6BAC27808F734351`).
  - `dist/PCDX_V7_GUEST_ACCEPTANCE_R6_3_1.iso` (`22,740,992` bytes, SHA-256 `59102598440387369FCB785A16272C18079D05710EB168B7DB1A490EFA13A24F`).
- **PresentMon 2.6.0 Status:** Bundled & installed binary SHA-256 verified (`B2A706BC6AD475749E3B7E3409263AA1E6906D45BDCF993F6DBC0F660188F1AF`) and clean exit `0` probed on BOTH `QA10` & `QA11` (`0` DXGI swapchain rows inside Hyper-V Basic Display Adapter, as expected without a physical GPU).
- **Remaining External / Non-Hyper-V Limitations (Before Public GA `GO`):**
  1. **EV/OV Authenticode Code Signing & SmartScreen Reputation** on all release EXEs and `PCDetectiveX-7.0.0-rc1-Setup.exe` (mandatory blocker for Public GA).
  2. **Physical Intel/Realtek NIC Hardware Validation** for the `6` vendor-specific NIC advanced properties (`EEE`, `Advanced EEE`, `Green Ethernet`, `Interrupt Moderation`, `Power Saving Mode`, `Gigabit Lite`) not exposed by Hyper-V's synthetic virtual NIC (`3` other NIC/TCP tweaks — `TCPNoDelay`, `TcpAckFrequency`, `Jumbo Packet` — were live-verified on Hyper-V NIC).
  3. **Physical GPU Gameplay FPS PresentMon Capture** (requires a physical WDDM GPU game session outside Hyper-V).
