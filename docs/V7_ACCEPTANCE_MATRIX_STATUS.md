# PC DETECTIVE X V7 — Official Acceptance Matrices & Comprehensive 96-Tweak Reconciliation

**Updated:** 2026-12-02  
**Active Expansion Branch:** `feat/v7-comprehensive-optimizer` (clean code at `d58a026ed74bebbb281a2d861ae5703bf11a61db`)  
**Preserved Production Baseline Branch:** `feat/v7-detective-optimizer` at `4675af6` (`R6_3_1` 100% untouched & preserved!)

## 0. Latest Verified Comprehensive Expansion Build (`R6_4_3` — `96` Production Tweaks / `145` Catalog Entries)

- **Host Release QA (`8/8 PASS`):** Commit `d58a026ed74bebbb281a2d861ae5703bf11a61db`, Run `dec7de07dd504f9388f65e56a13188aa` (`target/release-qa/dec7de07dd504f9388f65e56a13188aa/report.json`)
  - **Code & Test Gates:** `cargo fmt --check` (3 crates PASS), `cargo clippy --all-targets -- -D warnings` (`0` warnings across all 3 crates), **408 passed / 0 failed** Rust tests (`recovery`: 33/1 ignored; `optimizer`: 56/0; `root`: 319/2 ignored incl. `v7_optimizer_redesign_test` 10/10), **7/7** offline PowerShell suites + `optimizer/tests/read_only.ps1` PASS.
  - **Idle Overhead (RTX 4070 Ti SUPER DX12):** `CpuAvg = 0.104%`, `CpuMax = 0.263%`, `WS = 155.6 -> 155.9 MB`, `Handles = 963 -> 963`.
  - **Visual Captures:** **20/20** real DX12 EN/AR screenshots (`1024x768`..`3840x2160`) exported to `dist/V7_LATEST_UI_SCREENSHOTS/r6_4_3_host_dx12/` + **3/3** live installed Windows 10 Light Mode (`-RunLevel Limited` `asInvoker`) captures in `dist/V7_LATEST_UI_SCREENSHOTS/r6_4_3_qa10_installed/`.
  - **`R6_4_3` Production Setup (`dist/R6_4_3_EXPANSION_PACKAGE/PCDetectiveX-7.0.0-rc1-Setup.exe`):** SHA-256 `3E2C9B7D16FF0A7B9907D110F7056B0F8442EF4086E093FB00F6499710342801`
  - **`R6_4_3` Guest Acceptance ISO (`dist/PCDX_V7_GUEST_ACCEPTANCE_R6_4_3.iso`):** SHA-256 `A8A0DF4453F5E6E16858C0795D411723C33AFFD87574F1CA993C3AB66E64600C`
  - **`R6_4_3` `media.json` SHA-256:** `0253EA636EF4282AD101099D525D0353FC090B059D52A1EF1258AB73CDEC1D57`
- **Live `QA10` (Windows 10 Pro Build `19045`) `R6_4_3` Verification (`100% PASS`):**
  - Official `Prepare=0`, `Install=0`, `Verify=0`, `Faults (VM-10)=0`, `SecurityNegatives=0`, `LiveRecovery=0` (`05_QA10_ADMIN_INTERACTIVE_R6_4_3_CLEAN` saved; `04_QA10_ADMIN_INTERACTIVE_R6_3_1_VERIFIED` preserved).
  - **96-Tweak Pass 1 (`Performance + WorkerLast`, `target/r6_4_3-acceptance/QA10/qa10_96_pass1_perf_worker.json`):** `overall_pass = true`; **`81` MutatedAndRestored** (`0` mismatches, incl. `tcp.tcpnodelay`, `tcp.tcpackfrequency`, `nic.jumbo-packet` `1514->4088->1514`, per-user `BluetoothUserService`/`WpnUserService` templates, `WdiServiceHost`/`WdiSystemHost`, `power.performance -> cpu.ac-maximum`), `0` IntentionallyUnchanged, `4` CapabilityBlocked (Xbox), `6` HardwareValidationSkipped (`NotExposedByVirtualNicDriver`), `5` NotInstalledOnGuest, **`0` Failed**, **`9/9` negative checks PASS**, `RP_DELTA=1` on apply / `0` on rollback, `dpapi_unseal_ok=true`.
  - **96-Tweak Pass 2 (`Balanced + EmergencyCli`, `target/r6_4_3-acceptance/QA10/qa10_96_pass2_bal_emergency.json`):** `overall_pass = true`; **`79` MutatedAndRestored** via standalone `pcdx-emergency-recovery.exe restore-all-v2` + `2` IntentionallyUnchanged (`power.balanced`/`power.performance`), `0` mismatches, `0` new restore points on rollback.
- **Live `QA11` (Windows 11 Pro Build `26300`, Fixed `6 GB` Static RAM) `R6_4_3` Verification (`target/r6_4_3-acceptance/QA11/`):**
  - `Prepare=0`, `Gates=0`, `SilentInstall=0`, `Verify=0` (`GUI/Worker/CLI` SHA-256 100% MATCH), `Faults (VM-10)=0`, `PresentMon=0`, `Session0 PROFILE_MISMATCH_EXIT=73` verified fail-closed, standard-user `pcdx_user` zero-write scan (`exit=0`) & admin-locked recovery ACL (`recovery_readable=false`) verified, and full `96`-item Windows 11 Build `26300` read-only inventory captured (`02_r6_4_3_96tweak_win11_inventory.json`). Clean checkpoint `03_INSTALLED_CLEAN_R6_4_3_VERIFIED` saved while preserving `02_INSTALLED_CLEAN_R6_3_1_VERIFIED`.
- **Controlled 3×5-Minute `Baseline` / `Applied` / `Recovered` Benchmark (`QA10` `R6_4_3`, `target/r6_4_3-acceptance/QA10/controlled_benchmark/controlled_summary.json`):**
  - **Setup & Full Honesty on RAM Configuration:** `60` samples × `5s` (`300s`) per phase in active `Session 1` with identical unelevated (`-RunLevel Limited` `asInvoker`) installed `R6_4_3` GUI (`0B9BC2A2...`), pre-phase settle gates (`Baseline 33.6s`, `Applied 182.7s`, `Recovered 27.6s`), and `54` real tweaks applied (`55` config entries mutated incl. **`7` actively running safe background services stopped live**: `WSearch`, `SysMain`, `DiagTrack`, `Spooler`, `DusmSvc`, `TrkWks`, `SSDPSRV`). Because switching `QA10` to `DynamicMemoryEnabled=False` required a reboot to `LogonUI` (`AutoAdminLogon=0`), `QA10` ran from `05_QA10_ADMIN_INTERACTIVE_R6_4_3_CLEAN` with `DynamicMemoryEnabled=True` and live `Buffer=200%` (`visible_ram_mb` drifted `5,105 -> 5,341 -> 5,815 MB`); therefore raw physical `used_ram_mb` is reported with an explicit non-comparability note while `non_defender_private_mb` provides memory-ballooning-independent and Defender-independent attribution.
  - **Measured Medians (`Baseline` -> `Applied` -> `Recovered`):**
    - **Processes:** `123` -> **`114` (`-9`)** -> `122` (`mean 127.45 -> 113.60 -> 121.88`)
    - **Threads:** `1,162.5` -> **`967` (`-195.5` / `-16.8%`)** -> `1,002`
    - **Handles:** `42,134` -> **`38,494.5` (`-3,639.5` / `-8.6%`)** -> `41,535`
    - **Running Services:** `93` -> **`83` (`-10`)** -> `91`
    - **Non-Defender Process Private RAM:** `991.74 MB` -> **`939.99 MB` (`-51.75 MB` vs Baseline; `-74.17 MB` vs Recovered!)** -> `1,014.16 MB` (`mean 1,012.07 -> 941.92 -> 1,014.73 MB`)
    - **Windows Defender (`MsMpEng`) Private RAM:** `225.41 MB` -> `328.01 MB` -> `391.21 MB` (post-VSS/apply/rollback scan retention; explains total `proc_private_mb` `1,213.11 -> 1,267.85 -> 1,405.27 MB` and `used_ram_mb` `1,452.88 -> 1,632.56 -> 1,728.28 MB`)
    - **System CPU %:** `7.0%` (`MsMpEng` burned `44.41s` during Baseline) -> `3.5%` (`MsMpEng` calm `0.86s`) -> `3.0%` (`MsMpEng` calm `0.83s`) — idle CPU is effectively flat (`~3–4%`) once Defender is calm; NO exaggerated CPU gain claimed.
    - **Disk I/O (KB/s):** `30.7` (mean `6,304.6` during Baseline Defender activity) -> `0.0` (mean `57.5`) -> `0.0` (mean `97.5`)
    - **Installed GUI (`asInvoker`):** CPU `0.896% -> 0.860% -> 0.821%`, WS `35.31 -> 30.11 -> 31.64 MB`, `WM_NULL` RTT `0.080 -> 0.082 -> 0.080 ms`, Handles `423 -> 426 -> 426`.
    - **Exact Config Rollback:** **`0` configuration mismatches** across all `55` mutated tweaks (all `7` live-stopped services returned to `Running` with exact `StartMode` & `DelayedAutoStart`; `2` JSON diffs in `controlled_summary.json` were transient Task Scheduler runtime `state` `"Running"`/`"Queued"` while `enabled` restored `true -> false -> true`; `RP_DELTA_APPLY = 1`, `RP_DELTA_ROLLBACK = 0`).

---

## Preserved Verified Production Baseline (`R6_3_1` on `feat/v7-detective-optimizer` at `4675af6`)

- **`R6_3_1` (Preserved Clean Baseline):** Commit `3fbc6a9f0668a0f7d316d588ce9ae999e1bd067b` / branch `feat/v7-detective-optimizer` at `4675af6` (Run `0cb42df6cfd44d429f77976cce83e882`, **8/8 PASS**; idle `CpuAvg = 0.019%`, `CpuMax = 0.029%`, `WS = 153.6 -> 153.7 MB`, `Handles = 962 -> 962`, **14/14 DX12 captures** across `1024x768`, `1366x768`, `1920x1080`, `2560x1440`, `3840x2160` EN + AR)
  - `dist/R6_3_1_PRESERVED/PCDetectiveX-7.0.0-rc1-Setup.exe` SHA-256: `B03F55CC619FFB18CAB4A9317AF5E56218B086C62ACB89FA6BAC27808F734351`
  - `PCDX_V7_GUEST_ACCEPTANCE_R6_3_1.iso` (`22,740,992` bytes) SHA-256: `59102598440387369FCB785A16272C18079D05710EB168B7DB1A490EFA13A24F`
  - `media.json` SHA-256: `A0A910331902AF5D07962DF55FE2D4FF3BC45BF9010F4B1DA78CBBE49FF38379`
  - **Verified Live Defect Fixed in `3fbc6a9`:** Standard-user `asInvoker` `probe_protection()` returns `SystemRestoreAvailability::AccessDenied` (because `HKLM\...\SPP\Clients` requires admin); fixed `Controls::ui_state` in `src/ui/recovery_controls.rs` so `AccessDenied`/`Unknown` honestly display amber **`Recovery Not Ready`** (`Click Prepare Recovery once to verify Windows System Protection and initialize protected storage (requires UAC).`) instead of falsely claiming VSS/System Protection is disabled, while true `SystemProtectionDisabled`/`ServiceUnavailable`/`Unsupported` still display **`Recovery Unavailable`**. Visually verified live on installed `QA10` (`-RunLevel Limited` EN + AR).
- **Preserved Prior `R6_3`, `R6_2`, `R6_1`, `R6`, `R5_2` media, reports, and checkpoints:** 100% intact.
- **Protected Original VM:** `PCDX-WIN11-TEST` (`State=Off`, `01_CLEAN_WIN11`) — **UNTOUCHED**.
- **Disposable QA VMs Current State (Host CPU/RAM Freed):**
  - `PCDX-QA10-9a41b8d7b64ab2040252247228b6a25a`: **`Saved`** (`0 MB` assigned) on pristine `05_QA10_ADMIN_INTERACTIVE_R6_4_3_CLEAN` (`04_QA10_ADMIN_INTERACTIVE_R6_3_1_VERIFIED` preserved).
  - `PCDX-QA11-115487a2cfb9cc2d80eeb726a937e80b`: **`Off`** (`0 MB` assigned) on pristine `03_INSTALLED_CLEAN_R6_4_3_VERIFIED` (`02_INSTALLED_CLEAN_R6_3_1_VERIFIED` preserved).
- **Release Gate Status:** **NO-GO** (all automatable Host QA, `QA10` 96-tweak live verification + Pass 1/Pass 2 exact rollback + 3×5-min benchmark, `QA11` `R6_4_3` clean install/Gates/Verify/Faults/Session0/StdUser/inventory are complete; remaining items are strictly the unavoidable VMConnect-only interactive steps + optional physical NIC validation + EV/OV Authenticode code signing).

---

## 1. Installer Acceptance Matrix (`INST-01` .. `INST-14`)

| ID | Scenario | QA10 (Win10 Pro 19045) | QA11 (Win11 Pro 26300) | Evidence / Notes |
|---|---|---|---|---|
| `INST-01` | Clean install, hardened Program Files ACLs & payload hash verify | **PASS (`R6_3_1`)** | **PASS (`R6_3_1`)** | `target/r6_3_1-acceptance/QA10/01_r6_3_1_deploy_verify_faults.json`, `QA11/01_r6_3_1_deploy_verify_faults_and_baseline.json` (`prepare/gates/install/verify/faults = 0`) |
| `INST-02` | Interactive standard-user Setup Finish-page GUI launch (`asInvoker` original user) | **PENDING (VMConnect UAC Wizard)** | **PENDING (VMConnect UAC Wizard)** | Silent install + live `-RunLevel Limited` (`asInvoker`) GUI verified on `R6_3_1`; interactive Setup Finish-page requires VMConnect |
| `INST-03` | Anti-cheat / game safety gate on Install & Uninstall | **PASS (`R6_3_1`)** | **PASS (`R6_3_1` install / `R6_1` uninstall)** | `target/r6_3_1-acceptance/QA10/01_r6_3_1_deploy_verify_faults.json`, `02_r6_3_1_security_negatives_and_live_recovery.txt`; `QA11/01_r6_3_1_deploy_verify_faults_and_baseline.json` |
| `INST-04` | NTFS junction / reparse-point install path fail-closed (`PCDX:reparse-path`) | **PASS (`R6_3_1`)** | **PASS (`R6_3_1`)** | Official `-Mode Gates` (`ExitCode=0`) on both VMs |
| `INST-05` | NTFS hardlink alias on worker rejected by self-check & VerifyOnly | **PASS (`R6_3_1`)** | **PASS (`R6_1`)** | Official `-Mode SecurityNegatives` (`ExitCode=0`) on `QA10` `R6_3_1`; `QA11` verified on `R6_1` |
| `INST-06` | GUI UAC cancel preserves store & restore points unchanged | **PENDING (VMConnect UAC)** | **PENDING (VMConnect UAC)** | Windows Secure Desktop intentionally blocks automation (`Gui` stage) |
| `INST-07` | GUI read-only UAC approve (`points`, `history`) leaves state unchanged | **PENDING (VMConnect UAC)** | **PENDING (VMConnect UAC)** | Windows Secure Desktop intentionally blocks automation (`Gui` stage) |
| `INST-08` | Legacy V6 coexistence notice & byte-for-byte preservation | **PENDING (VMConnect Interactive)** | **PENDING (VMConnect Interactive)** | Interactive `LegacyInstall` stage requires VMConnect |
| `INST-09` | Upgrade & Repair preserve hardened ACLs and encrypted recovery store | **PASS (`R6_1`)** | **PASS (`R6_1`)** | `target/r6_1-acceptance/QA10/10_lifecycle_inst09_12_13_vm14.json`, `QA11/10_lifecycle_inst09_12_13_vm14.json` |
| `INST-10` | Installer rollback on failure leaves system clean | **PASS (`R6_1`)** | **PASS (`R6_1`)** | `target/r6_1-acceptance/QA10/07_installer_rollback.json`, `QA11/07_installer_rollback.json` |
| `INST-11` | Partial install hardening failure removes worker fail-closed | **PASS (`R6_1`)** | **PASS (`R6_1`)** | `target/r6_1-acceptance/QA10/03_partial_install.json`, `QA11/03_partial_install.json` |
| `INST-12` | Uninstall with recovery data preserves DPAPI store & standalone CLI | **PASS (`R6_1`)** | **PASS (`R6_1`)** | `target/r6_1-acceptance/QA10/10_lifecycle_inst09_12_13_vm14.json`, `QA11/10_lifecycle_inst09_12_13_vm14.json` |
| `INST-13` | Clean uninstall (no recovery data) removes install folder cleanly | **PASS (`R6_1`)** | **PASS (`R6_1`)** | `target/r6_1-acceptance/QA10/10_lifecycle_inst09_12_13_vm14.json`, `QA11/10_lifecycle_inst09_12_13_vm14.json` |
| `INST-14` | Silent setup blocks non-zero without terminating running `pc-detective-x.exe` | **PASS (`R6_3_1` official)** | **PENDING (VMConnect Desktop)** | `target/r6_3_1-acceptance/QA10/02_r6_3_1_security_negatives_and_live_recovery.txt` (`SecurityNegatives=0`) |

---

## 2. Recovery & VM Security Acceptance Matrix (`VM-01` .. `VM-14`)

| ID | Scenario | QA10 (Win10 Pro 19045) | QA11 (Win11 Pro 26300) | Evidence / Notes |
|---|---|---|---|---|
| `VM-01` | Separate standard & admin accounts + zero-write standard scan (`145` defs) | **PASS (`R6_3_1`)** | **PASS (`R6_3_1` + `R6_1`)** | `QA11/02_r6_3_1_std_user_scan.json` (`scan_exit=0`, `rec_readable=False`); `R6_1` verified 145 definitions on both OSes |
| `VM-02` | Protected Program Files ACL, `%TEMP%` reject, junction/weak-ACL/tamper reject | **PASS (`R6_3_1` official)** | **PASS (`R6_3_1` Verify + `R6_1` negatives)** | Official `SecurityNegatives=0` on `QA10` `R6_3_1` (`vm02-acl`, `vm02-junction`, `vm02-tamper`) |
| `VM-03` | Same-user interactive admin auth + separate-admin UAC reject + Session-0 mismatch reject | **PARTIAL (`same-user` PASS `R6_3_1`; `separate-admin`/`cancel` VMConnect)** | **PARTIAL (Session-0 `ec=73` `PROFILE_MISMATCH` verified `R6_3_1`; interactive VMConnect)** | `QA10` `LiveRecovery=0`; `QA11/03_r6_3_1_vm06_vss_and_sp_failclosed.json` confirmed `PROFILE_MISMATCH_EXIT=73` fail-closed |
| `VM-04` | Real WMI `root/default:SystemRestore` creation & unique marker verify | **PASS (`R6_3_1`)** | **PASS (`R6_1` `Seq=1`)** | Verified in `QA10` `R6_3_1` `LiveRecovery` + `R6_3` 26-tweak Pass 1 & 2 |
| `VM-05` | Natural 24-hour Windows cooldown fail-closed (no policy bypass) | **PASS (`R6_3_1` official)** | **PASS (`R6_1`)** | `QA10/02_r6_3_1_security_negatives_and_live_recovery.txt` (`1440 minutes` Windows frequency limit honored) |
| `VM-06` | VSS disabled (`ServiceUnavailable`) & System Protection disabled fail-closed | **PASS (`R6_3_1` official)** | **PASS (`R6_2`)** | `QA10` `R6_3_1` `SecurityNegatives` (`vm06-vss-off`, `vm06-sp-off`); `QA11` `R6_2` `02_r6_2_vm06_vm10_verify.json` |
| `VM-07` | Live `visual.animation` apply & Win32 `SPI_GETANIMATION` read-back | **PASS (`R6_3_1`)** | **PENDING (VMConnect Desktop)** | `QA10` `R6_3_1` `LiveRecovery=0` & controlled benchmark (`22 MutatedAndRestored`) |
| `VM-08` | Exact original-state restoration with ZERO new restore points | **PASS (`R6_3_1`)** | **PENDING (VMConnect Desktop)** | `QA10` `R6_3_1` `LiveRecovery=0` & benchmark (`26/26 Exact Match`, `0 Mismatches`) |
| `VM-09` | External modification conflict detection refusing unsafe overwrite | **PASS (`R6_3_1` official)** | **PENDING (VMConnect Desktop)** | `QA10` `R6_3_1` `LiveRecovery=0` |
| `VM-10` | Interrupted apply & undo + authenticated negative (truncation/tamper/missing key) | **PASS (`R6_3_1` direct `-Mode Faults = 0`)** | **PASS (`R6_3_1` direct `-Mode Faults = 0`)** | Verified directly via official `v7_guest_acceptance.ps1 -Mode Faults` on BOTH `QA10` & `QA11` (`ExitCode=0`) |
| `VM-11` | Standalone CLI emergency recovery (`restore-all-v2` & `verify-v2-dpapi`) | **PASS (`R6_3_1` + `R6_3` 26-tweak Pass 2)** | **PASS (`R6_1` CLI ready)** | `target/r6_3-acceptance/QA10/06b_26tweak_balanced_emergencycli.json` (`remaining_diff_count=0`, `dpapi_unseal_ok=true`, `dpapi_zero_writes=true`) |
| `VM-12` | Hypervisor hard Power-Off (`Stop-VM -TurnOff`) + `Kernel-Power 41` + DPAPI/HMAC heal | **PASS (`R6_1`, `RecordId=314`)** | **PASS (`R6_1`, `RecordId=635`)** | `target/r6_1-acceptance/QA10/08_vm12_powerloss.json`, `QA11/08_vm12_powerloss.json` |
| `VM-13` | Safe Mode (Minimal) DPAPI & offline recovery feasibility | **PENDING (VMConnect Required)** | **PENDING (VMConnect Required)** | SafeBoot Minimal disables `vmicvmsession` & `Schedule` while keeping `CryptSvc` & `KeyIso` — requires interactive VMConnect console login |
| `VM-14` | Uninstall preserving DPAPI recovery store + post-uninstall CLI verify | **PASS (`R6_1`)** | **PASS (`R6_1`)** | `target/r6_1-acceptance/QA10/10_lifecycle_inst09_12_13_vm14.json`, `QA11/10_lifecycle_inst09_12_13_vm14.json` |

---

## 3. Complete 26-Tweak Live Verification Reconciliation (`QA10` `R6_3` & `R6_3_1` — `26 / 26 Exact Match`)

- **GameDVR / `AppCaptureEnabled` Coupling Live Proof (`target/r6_3-acceptance/QA10/04_gamedvr_appcapture_coupling_verify.json`):**
  - Conflicting targets (`reg.gamedvr-enabled=1,reg.appcaptureenabled=0`) rejected fail-closed (`conflict_exit=1`, zero writes).
  - `reg.appcaptureenabled=0` ALONE auto-paired `reg.gamedvr-enabled=0` (`apply_alone_exit=0`, both mutated to `0`), and `WorkerLast` restored BOTH exactly (`GameDVR_Enabled=1`, `AppCaptureEnabled=Absent`, `both_restored_exact=true`).
- **`privacy.advertising` Safe `AbsentKey` & Sibling Preservation Live Proof (`target/r6_3-acceptance/QA10/05a` & `05b`):**
  - Originally absent key (`AbsentKey`): `key_exists=false` -> `after_apply={key_exists:true, Enabled=0}` -> `after_undo.key_exists=false` (**`absent_key_exact_restored=true`**).
  - With sibling `UnrelatedUserValue=keep-me-intact`: `after_undo` deleted ONLY `Enabled` and preserved `UnrelatedUserValue` byte-for-byte (**`sibling_preserved_exact=true`**).
- **Full 26-Tweak Pass 1 (`Performance + WorkerLast`) & Pass 2 (`Balanced + EmergencyCli`) (`06a`/`06b`) + `R6_3_1` Controlled Benchmark (`compare_report.md`):**
  - **22 / 22 Eligible Tweaks:** **MutatedAndRestored** (`Changed On Apply = True`, `Exact Rollback Match = True`, `RollbackMismatch = 0`, `restore_points_delta = 1` on apply, `0` new restore points on rollback).
  - **4 / 4 Xbox Services (`svc.xblauthmanager`, `svc.xblgamesave`, `svc.xboxgipsvc`, `svc.xboxnetapisvc`):** **IntentionallyUnchanged** (`Blocked fail-closed by Xbox capability gate`, zero writes).
  - **`QA11` (Win11 26300) `R6_3_1` Baseline Snapshot (`01_r6_3_1_deploy_verify_faults_and_baseline.json`):** `26/26` entries inventoried (`svc.fax` absent on Win11 26300 and skipped cleanly; `physPrinters=0`; `2` Xbox apps blocking Xbox services).

---

## 4. Controlled 5-Minute `Baseline` / `Applied` / `Recovered` Benchmark (`QA10` `R6_3_1`)

**Evidence:** `target/r6_3_1-acceptance/QA10/controlled_benchmark/compare_report.md` & `controlled_summary.json`  
**Setup:** 60 samples × 5s (`300s` per phase) inside live `pcdx_admin` Session 1 with identical unelevated `-RunLevel Limited` (`asInvoker`) installed `R6_3_1` GUI open, pre-phase GUI warm-up + idle stability gates (`CPU <= 8%`, `Disk <= 500 KB/s`), and full per-process CPU/RAM attribution (`22 MutatedAndRestored`, `4 IntentionallyUnchanged`, `0 Mismatches`).

| Metric (5-Min Median) | Baseline | Applied (22 Real Tweaks) | Delta (Applied - Baseline) | Recovered (Exact Undo) |
|---|---:|---:|---:|---:|
| **Processes** | `125` | **`120`** | **`-5`** | `125` |
| **Threads** | `1,185.5` | **`1,009.0`** | **`-176.5` (`-14.9%`)** | `990.5` |
| **Handles** | `42,830` | **`39,973`** | **`-2,857` (`-6.7%`)** | `42,120.5` |
| **Running Services** | `93` | **`87`** | **`-6`** | `92` |
| **System CPU %** | `5.0%` | `7.5%` *(see Defender note)* | `+2.5%` | `4.0%` |
| **Disk I/O (KB/s)** | `0.0` | `39.15` *(post-9.6 MB/s scan)* | `+39.15` | `0.0` |
| **Used Physical RAM (MB)** | `1,460.95` | `1,559.53` *(see attribution)* | `+98.57` | `1,616.63` |
| **Sum Process Private RAM (Mean MB)** | `1,309.30` | `1,309.28` (`~-50 MB` excl. Defender) | `-0.02` | `1,393.23` |
| **Installed GUI CPU % (`asInvoker`)** | `0.822%` | `0.820%` | `-0.002%` | `0.468%` |
| **Installed GUI `WM_NULL` RTT (ms)** | `0.098 ms` | `0.100 ms` | `+0.002 ms` | `0.123 ms` |
| **Installed GUI Handles** | `424` | `426` | `+2` | `422` |

### Root-Cause Attribution for CPU (+2.5%) & Raw Physical RAM (+98.6 MB) During `Applied`
1. **Windows Defender (`MsMpEng.exe`) Real-Time Scan Triggered by VSS Restore Point + Worker Execution:**
   - Pre-`Applied` settle gate timed out at `94s` specifically due to `disk_kbps = 9,624.1 KB/s` (`9.6 MB/s`).
   - `MsMpEng` grew from `13.4s -> 38.8s` CPU (`216.1 -> 228.0 MB` private RAM) during `Baseline`, jumped to `84.5s` CPU (`273.0 MB`) during `Apply`, burned **`+48.5s` of CPU (`84.5s -> 133.0s` = `+4.0%` system CPU alone!)** during the 5-minute `Applied` phase, and then went completely idle (`135.4s -> 135.5s` = `+0.1s` CPU, `0.0 KB/s` disk, `4.0%` total CPU) during `Recovered`.
2. **Non-Defender Process Private RAM Actually Decreased by ~50–55 MB When Applied:**
   - Total `proc_private_mb` mean stayed flat (`1,309.30 -> 1,309.28 MB`) despite `MsMpEng` adding `+45 to +55 MB` private RAM, meaning non-Defender processes dropped by **~50 MB** while the 6 services (`WSearch`, `SysMain`, `DiagTrack`, `Spooler`, etc.) were stopped — and jumped right back up by **`+55 MB`** (`1,393.23 MB` total, `~1,093 MB` excl. `MsMpEng`) when those services were restored in `Recovered`.
3. **Hyper-V Dynamic Memory (`visible_mb`):** `QA10` shifted visible memory from `2,275 MB -> 2,207 MB -> 2,475 MB` across the 3 phases, confirming why raw physical `used_ram_mb` is non-comparable under Hyper-V Dynamic Memory while `processes`, `threads`, `handles`, `running_services`, and Defender-adjusted `proc_private_mb` accurately measure real impact.

---

## 5. PresentMon 2.6.0 Gameplay Capture Status
- **Bundled & Installed Binary Verified on BOTH `QA10` & `QA11` (`R6_3_1`):** `C:\Program Files\PC Detective X\tools\PresentMon\PresentMon-2.6.0-x64.exe` (`980,320` bytes, SHA-256 `B2A706BC6AD475749E3B7E3409263AA1E6906D45BDCF993F6DBC0F660188F1AF`).
- **Live Probe (`QA10` & `QA11`):** Starts and exits cleanly (`ExitCode = 0` with `--timed 2 --terminate_after_timed`); yields `0` DXGI swapchain present rows inside Hyper-V Basic Display Adapter (no hardware WDDM GPU swapchain inside VM). On the physical RTX 4070 Ti SUPER host under unelevated standard user, PresentMon exits `6` with Windows' expected ETW privilege notice (`requires Administrator or Performance Log Users`). Real hardware gameplay FPS comparison remains preserved in `Before & After -> Gameplay FPS` alongside the separate `System Resources` comparison.

---

## 6. Exported Final UI Screenshots (`dist\V7_LATEST_UI_SCREENSHOTS\`)
- **`r6_3_1_host_dx12\` (`14` real RTX 4070 Ti SUPER DX12 captures, `3fbc6a9`):** `1024x768` (1-col), `1366x768` (2-col), `1920x1080` (2-col + pending details EN/AR + benchmark + review), `2560x1440` (3-col EN + AR + recovery open + detective), and `3840x2160` (4K 3-col).
- **`r6_3_1_qa10_installed\` (`3` live installed Windows 10 `-RunLevel Limited` `asInvoker` captures, `3fbc6a9`):** Proves the fixed amber **`Recovery Not Ready`** / **`الاسترداد غير جاهز`** state + honest UAC message + expanded `Advanced Recovery` with zero false VSS-disabled alarm.
- **Preserved Historical Captures:** `r6_3_host_dx12\` (`14`), `r6_3_installed_win10\` (`6`), `redesign_qa10_preview\` (`8`), `host_dx12_r6_2\` (`10`), `win10_live_vm_r6_2\` (`3`).
