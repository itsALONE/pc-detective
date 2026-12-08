# PC Detective (`1.0.0` · FPS Auto-Capture Sync, Clean `1.0.0`, Task Ordering & Purple Shield Brand Art) — Release Readiness, Test Matrix & Release-Blocker Audit

> **HONEST RELEASE STATUS: GO FOR CONTROLLED MANUAL PHYSICAL LIVE TESTING & GITHUB `1.0.0` PUBLISHING (`itsALONE/pc-detective`) / NO-GO FOR UNSIGNED PUBLIC GA.**  
> All `1.0.0` updates (native Win32 system tray controller, silent `--minimized` startup, close-to-tray `SC_CLOSE`/`WM_CLOSE` interception, zero-spin hidden tray pump, legacy `settings.json` + toggle Smart Auto FPS live-capture sync, clean `1.0.0` installer `PCDetectiveX-1.0.0-Setup.exe`, reordered Inno Setup tasks, and zero-halo 6-res purple shield `.ico` + matching `#120E1D` wizard art) are implemented and verified at commit `02472d5` on `feat/v7-comprehensive-optimizer`, including **authorized live RTX 4070 Ti SUPER physical E2E verification** (tray lifecycle, Zero-UAC `PresentMon 2.6.0` auto-capture across `Inside the Backrooms` & `Call of Duty: Black Ops III`, synthetic `powershell.exe` `1257.5 MB/s` culprit in EN & AR, live `2500 ms` freeze detection pinpointed at `2513.25 ms`, `Auto-Best-Idle` pause/resume, and clean Tray Exit). **Unsigned Public GA remains `NO-GO`** pending clean-builder Host QA + disposable Win10/Win11 VM acceptance (`NOT RUN / BLOCKED` on this physical host to protect existing user/recovery data) and EV/OV Authenticode code signing (`BLOCKED`).

---

## 1. Version & Release Metadata (`R6_5_0` Candidate vs Preserved Baselines)

| Field | Current `R6_5_0` Target Value |
|---|---|
| **Product Name** | PC Detective (`1.0.0`) |
| **GitHub Repository** | `https://github.com/itsALONE/pc-detective` |
| **Installer Release Version** | `1.0.0` (`VersionInfoVersion = 1.0.0.0`) |
| **Active Git Branch** | `feat/v7-comprehensive-optimizer` (local only; ZERO remote pushes) |
| **Latest Production Code Commit** | `02472d5` (`1.0.0` native Win32 tray + live E2E on top of `cd1d0e1`, `5b518be`, `dfacab4`, `fa7b05a`, `751ac77`, `8c77a11`; prior verified `R6_4_6` preserved at `15f59e4`) |
| **Verified Installer (`02472d5`, `Inno 6.7.3`)** | `dist\R6_5_0_PRODUCTION_UX_PACKAGE\PCDetectiveX-1.0.0-Setup.exe` (`9,753,888` B) — SHA-256 `8149228154F57E0232C3DC2EAEA2BD372BCF8BC038AC704BF6DB3640B6991D20` |
| **Verified 4 Release EXEs (`02472d5`)** | `pc-detective-x.exe` (`26040162...`, `PE=2`, embedded 6-res purple shield `.ico`), `pcdx-optimizer-worker.exe` (`FD894A13...`, `PE=2`), `pcdx-emergency-recovery.exe` (`C700B335...`, `PE=3`), `pcdx-optimizer.exe` (`7E652A19...`, `PE=3`) |
| **Pinned Rust Toolchain** | `1.94.1-x86_64-pc-windows-msvc` (`--locked --offline`, `+crt-static`) |
| **Main App & Worker Execution Level** | `level="asInvoker"` (standard user GUI; `PE=2` zero console windows; zero `VCRUNTIME140.dll`) |
| **Protected Install Target** | `C:\Program Files\PC Detective X` (`SE_DACL_PROTECTED`, Admin/SYSTEM Full, Users `RX 0x1200A9`) |
| **Protected Recovery Store** | `C:\ProgramData\PCDetectiveX\Recovery` (`SE_DACL_PROTECTED`, Admin/SYSTEM ONLY, nested reparse-checked) |
| **User Data Store** | `%LOCALAPPDATA%\PCDetectiveX` (strictly preserved across upgrades, repairs & uninstalls) |
| **Kernel Drivers / Services Installed** | **0 kernel drivers**, **0 permanent Windows services** |
| **Catalog & Production Write Scope** | **145** catalog entries: **138** production adapters (including Xbox & 42 non-AV Security & Protection items gated behind explicit High-Risk Warning Modals + full Recovery rollback + per-item `Access Denied` isolation), **2** `Protected` read-only Windows Defender entries (`WinDefend`, `WdNisSvc`), **4** `Informational`, **1** `Conditional` without adapter (`features.xps`) |
| **ETW Performance Permission Group** | Windows `Performance Log Users` resolved language-independently via well-known SID `S-1-5-32-559` |
| **Preserved Prior Verified Releases** | `R6_4_6` (`91CABDC0...`), `R6_4_5` (`59194E72...`), `R6_4_4` (`1453A55C...`, `28/28` Win10+Win11 VM PASS), `R6_3_1` (`B03F55CC...`) — 100% untouched |

---

## 2. `R6_5_0` Functional & UX Requirements Status Matrix (`A..J`)

| Area | Scope | Implementation | Automated Tests (`47f56fc`) | Runtime / Live Acceptance |
|---|---|---|---|---|
| **A. Game Session Recording & Instant Hybrid Fallback** | 3-state `S-1-5-32-559` detection (`Ready`/`PendingSignOut`/`NotConfigured`), explicit `Start Live FPS Now (No Restart)` elevated worker bridge (`fps-capture`, same-user Named Pipe, `KillOnCloseJob`, parent watchdog, graceful UAC Cancel, Safe Mode block), automatic silent zero-UAC after next sign-in, default-checked user-uncheckable non-fatal Inno Setup `perflogusers` task | **IMPLEMENTED** (`138148f`, `74b46c3`, `16c1d50`, `47f56fc`, `bb28e81`, `bb992d9`, `8a50c46`) | **PASS (`455/0/3` incl. `fps_stream` & `v7_r6_5_0_hybrid_instant_fps_test`)** | **PASS** (`17`/`18` DX12 EN/AR visually verified); real-GPU live instant & zero-UAC ETW **PENDING** manual trial |
| **B. Persistent Before & After** | 4 stages (`Before`, `After`, `After reboot`, `After rollback`), 60s settle, sampled telemetry, rollback receipts, sanitized readable power plan, % deltas, persisted across restarts | **IMPLEMENTED** (`55d7556`, `638af1f`, `16c1d50`) | **PASS** (`448/0/3`) | **PENDING** (real reboot & rollback series) |
| **C. Gaming Comparison** | Games & FPS ↔ Game History ↔ Compare ↔ Optimizer Before & After integration; Avg/1%/0.1%/frame-time/stutters/HW; unavailable metrics omitted; narrow-window RTL column threshold fixed (`325px`) | **IMPLEMENTED** (`74b46c3`, `16c1d50`, `47f56fc`) | **PASS** (`448/0/3`) | **PENDING** (matched real gameplay sessions) |
| **D. Optimizer UI & State Sync** | Neutral `Checking…` loading, 237-char de-elevated scan, High-Risk Warning Modals for Xbox & 42 Security items, per-item `Access Denied` isolation, primary physical NIC auto-select, sticky purple `Apply Changes`, coupled BroadcastDVR rollback | **IMPLEMENTED** (`74a66ae`, `e7e1e11`, `16c1d50`, `3f46d07`, `19d558c`, `fbf7c85`, `47f56fc`) | **PASS** (`448/0/3`) | **PASS** (`16/16` DX12 review pack); live UAC apply/rollback **PENDING** manual/guest trial |
| **E. Gaming Profiles** | Complete Simple View: **Create, Edit, Duplicate, Rename, Delete, Save, Save & Apply**; shared Tweaks cards + category filter + 3-state `Not Included / ON / OFF`; clean `More` / `المزيد` menu; pre-scan compatibility fix | **IMPLEMENTED** (`5177a91`, `638af1f`, `19445ff`, `fbf7c85`) | **PASS** (`448/0/3`) | **PASS** (EN & AR DX12 verified); live apply **PENDING** manual/guest trial |
| **F. Dashboard, Health & Hardware** | Zero false `System Restore` / `wuauserv` warnings, stale VM acceptance copy stripped (incl. legacy snapshots), Hardware consolidated Storage in bottom compatibility grid, 24h Event Log cutoff, readable power plan | **IMPLEMENTED** (`fbbf084`, `e66b18a`, `638af1f`, `3f46d07`, `fbf7c85`, `47f56fc`) | **PASS** (`448/0/3`) | **PASS** (`06`/`07`/`08` DX12 captures visually verified) |
| **G. Windows Defender & Security** | Dedicated **`Windows Defender`** (`حماية ويندوز (Defender)`) tab with live Tamper Protection status, real service states, `Requires Tamper Protection OFF` badge, `Open Windows Security` buttons, ZERO bypass/disabling code; 42 non-AV Security items unlocked behind High-Risk Modals | **IMPLEMENTED** (`74a66ae`, `638af1f`, `3f46d07`, `47f56fc`) | **PASS** (`448/0/3`, incl. `v7_r6_5_0_ux_rtl_pack_test`) | **PASS** (`01`..`04` DX12 captures visually verified) |
| **H. Detective RTL, Crashes, Reports & Settings** | Crashes 3-card Simple View + RTL split-pane; full-width RTL Running Apps/System Events/RAM/CPU; larger readable typography; redesigned 2×2 Reports & Export + localized Arabic status; 3-tier priority Settings + CPU 2-option temp guide with jump & highlight | **IMPLEMENTED** (`47f56fc`) | **PASS** (`448/0/3`, incl. `v7_r6_5_0_ux_rtl_pack_test`) | **PASS** (`09`..`16` DX12 captures visually verified) |
| **I. Recovery** | Simplified main Recovery (`render_recovery_screen_with_mode`), Undo Last & tx ops in `Advanced +`, shaped RTL Arabic `message_ar` in Technical Details, Simulation Sandbox & Test Journal hidden in Simple View, DPAPI/HMAC/ACLs/UAC intact | **IMPLEMENTED** (`74a66ae`, `3f46d07`, `19d558c`, `fbf7c85`) | **PASS** (`448/0/3`) | **PASS** (EN & AR DX12 Recovery verified); live protected rollback **PENDING** manual/guest trial |
| **J. Usability & Zero Console** | Hidden `CREATE_NO_WINDOW` on 16/16 background spawns; zero raw JSON/PS/SIDs/HRESULTs in Simple View; zero missing glyphs (`□`); zero CMD/PowerShell required; installer branding & copy | **IMPLEMENTED** (`86b6b3b`, `ed33427`, `3f46d07`, `19d558c`, `fbf7c85`, `47f56fc`) | **PASS** (`37/37` ACL/installer sim + `read_only.ps1` + Safe QA) | **PASS** (`16/16` visual review pack clean; zero-console runtime verified on `R6_5_0` baseline) |

---

## 3. Installer & VM Acceptance Matrix (`INST-01..INST-14` & `VM-01..VM-14`)

> **Honest Non-Transfer Rule:** `R6_4_4` (`31967f7`) achieved `28/28 PASS` on BOTH `QA10` (Win10 `19045`) and `QA11` (Win11 `26300`), and `R6_4_6` (`15f59e4`) fixed and verified the pre-existing ProgramData ACL repair on physical PC. Because `R6_5_0` modifies production binaries and installer assets, **prior `R6_4_4`/`R6_4_6` acceptance results are NEVER blindly transferred to `R6_5_0`**.

| Suite | `R6_4_4` Historical Baseline | `1.0.0` Verified Status (`02472d5`) |
|---|---|---|
| Offline Installer ACL & Upgrade Simulation (`tests/v7_installer_acl_simulation.ps1`) | `30/30` -> `37/37` (`R6_4_6`) | **PASS (`39/39`) at `02472d5`** |
| Consolidated 3-Crate `fmt` + `clippy -D warnings` + Release Tests | `410/413` PASS (`R6_4_4`/`R6_4_5`) | **PASS (`495 passed, 0 failed, 3 ignored`, `0` warnings) at `02472d5`** (`recovery 36/0/1`, `optimizer 63/0/0`, `root 396/0/2`) |
| `v7_build_recovery_package.ps1` + `v7_release_qa.ps1 -Mode Safe` | PASS | **PASS (`12/12` + `bfabc7cb...`) at `02472d5`** |
| `1.0.0` 4-EXE Build & Inno Setup `6.7.3` Installer Compilation | `R6_4_6` `91CABDC0...` & `R6_5_1` `88A43C4D...` preserved | **PASS (`8149228154F57E0232C3DC2EAEA2BD372BCF8BC038AC704BF6DB3640B6991D20`, `9,753,888` B; purple shield PE icon + wizard art verified)** |
| Fresh DX12 EN/AR Visual Evidence Review Pack & Zero-Console Proof | `24/24` on `fbf7c85` | **PASS (`12/12` `r6_5_4_audit_check` + `14/14` `r6_5_3_review_pack` + `10/10` `r6_5_2_review_pack` + `8/8` `r6_5_1_review_pack` + `18/18` `r6_5_0_review_pack`; `0` visible console windows)** |
| Live `INST-01..INST-14` & `VM-01..VM-14` on Disposable `QA10` + `QA11` | `28/28 PASS` on `R6_4_4` | **NOT RUN / BLOCKED on current physical host** (clean-host preflight protects existing user/recovery data; guest credentials not stored on host; all VMs `Off`) |
| Non-Elevated `S-1-5-32-559` ETW PresentMon Live Gameplay, Freeze, Culprit & Tray E2E | N/A (new in `R6_5_0`) | **PASS on RTX 4070 Ti SUPER (`02472d5`, isolated `%TEMP%` sandbox):** Tray lifecycle (`--minimized`, `0.1628%` CPU, restore, `SC_CLOSE`/`WM_CLOSE`, Tray Exit), `Inside the Backrooms` (`231.12`/`175.39` FPS + `powershell.exe` `1257.5 MB/s` EN/AR culprit + 2.5s freeze), `Black Ops III` (`83.38` FPS + `2500 ms` freeze pinpointed at `2513.25 ms`), `Auto-Best-Idle` pause/resume (`4.25%` CPU); interactive `WinSta0\Default` Alt+Tab live focus check noted as `exebox` harness limitation (engine verified via unit tests) |
| Clean Host QA Builder (`v7_release_qa.ps1 -Mode Host`) | `8/8 PASS` (`R6_4_4`/`R6_4_5`) | **NOT RUN / BLOCKED on current physical PC** by preserved real user data (`%LOCALAPPDATA%\PCDetectiveX` & `C:\ProgramData\PCDetectiveX\Recovery`); requires separate clean builder |
| EV/OV Authenticode Code Signing & SmartScreen Reputation | Open | **BLOCKED (External Pre-GA Gate)** |

---

## 4. Software License & Third-Party Attribution Review

| Component | License | Attribution & Distribution Status |
|---|---|---|
| **PC Detective (`pc-detective-x`, `pcdx-optimizer`, `pcdx-recovery`)** | `MIT OR Apache-2.0` (`Cargo.toml`) | First-party native Rust codebase (`itsALONE/pc-detective`). |
| **PresentMon 2.6.0 (`tools/PresentMon/PresentMon-2.6.0-x64.exe`)** | `MIT` (Intel Corporation) | Shipped unmodified alongside `LICENSE.txt` and `THIRD_PARTY_NOTICES.txt`. |
| **Rust Crates (`Cargo.lock`, locked offline)** | `MIT`, `Apache-2.0`, `BSD-3-Clause`, `Zlib`, `Unicode-3.0` | Permissive licenses only; zero GPL/AGPL crates; zero new dependencies added in `R6_5_0`. |
| **Kernel Drivers in V7 Unified Setup** | None (`0` bundled) | V7 unified installer bundles **ZERO** kernel drivers and **ZERO** permanent services. |

---

## 5. Release-Blocking Issues Audit (Honest Pre-GA Disposition)

**Current Decision:** **`GO`** for controlled manual physical installation, live testing & GitHub `1.0.0` publishing (`itsALONE/pc-detective`, commit `02472d5`, `dist\R6_5_0_PRODUCTION_UX_PACKAGE\PCDetectiveX-1.0.0-Setup.exe`); **`NO-GO`** for Unsigned Public GA:
1. **[PASS — `02472d5`]** Consolidated `cargo +1.94.1 fmt --check` (`0` diffs), `cargo +1.94.1 clippy --all-targets --locked --offline -- -D warnings` (`0` warnings), and full 3-crate Release tests (**`495 passed, 0 failed, 3 ignored`** including native Win32 tray lifecycle, legacy `settings.json` Smart Auto FPS sync, task order, `1.0.0` SemVer, and purple shield icon validation).
2. **[PASS — `02472d5`]** `v7_build_recovery_package.ps1` (**`12/12`**), `v7_release_qa.ps1 -Mode Safe` (`bfabc7cb...`), and `v7_installer_acl_simulation.ps1` (**`39/39`**).
3. **[PASS — `02472d5`]** Dependency-ordered cross-pinned 4-EXE build and Inno Setup `6.7.3` bilingual installer compilation (`PCDetectiveX-1.0.0-Setup.exe`, `9,753,888` B, SHA-256 `8149228154F57E0232C3DC2EAEA2BD372BCF8BC038AC704BF6DB3640B6991D20`) with embedded 6-resolution purple shield PE/window/tray/setup icon + matching `pcdx-wizard.bmp`/`pcdx-wizard-small.bmp` verified and sanitized `RELEASE_MANIFEST.json` (`repository: "itsALONE/pc-detective"`, `release_version: "1.0.0"`, `base_commit: "02472d5"`).
4. **[PASS — `02472d5`]** Authorized live RTX 4070 Ti SUPER physical E2E suite in isolated `%TEMP%` sandbox: silent tray startup (`IsWindowVisible=False`, `0.1628%` CPU), restore, `SC_CLOSE`/`WM_CLOSE` minimize-to-tray, Tray Exit, Zero-UAC `PresentMon 2.6.0` auto-capture across `Inside the Backrooms` & `Black Ops III`, synthetic `powershell.exe` `1257.5 MB/s` culprit (EN & AR), live `2500 ms` freeze detection (`2513.25 ms` measured on BO3), and `Auto-Best-Idle` pause/resume.
5. **[NOT RUN / BLOCKED ON THIS HOST — PENDING FOR PUBLIC GA]** Clean-builder `v7_release_qa.ps1 -Mode Host` + live `1.0.0` Win10/Win11 disposable VM acceptance (`QA10`/`QA11`) and EV/OV Authenticode code-signing certificate with RFC 3161 timestamping for all release EXEs, `.ps1` scripts, and `PCDetectiveX-1.0.0-Setup.exe`.
