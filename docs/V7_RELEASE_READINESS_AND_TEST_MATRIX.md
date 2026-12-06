# PC DETECTIVE X V7 (`R6_5_0`) — Release Readiness, Test Matrix & Release-Blocker Audit

> **HONEST RELEASE STATUS: `bb28e81` HYBRID INSTANT FPS CAPTURE & INSTALLER TASK IMPLEMENTED WHILE GAMING (COMPILATION/TESTS `NOT RUN` — DEFERRED UNTIL GAMING ENDS); PRIOR VERIFIED `47f56fc` INSTALLER (`0BD32AA7...`) PRESERVED / `NO-GO` FOR PUBLIC GA.**  
> Commit **`bb28e81`** adds Option 1 (Hybrid Instant Live FPS Capture No-Restart Fallback via hardened same-user Named Pipe + `pcdx-optimizer-worker.exe fps-capture`, accurate 3-state `S-1-5-32-559` detection, graceful UAC cancellation, strict `Safe Mode: On` blocking, and optional non-fatal Inno Setup `perflogusers` task) with lightweight static audits (`UTF-8`, PowerShell AST, `CREATE_NO_WINDOW`, `.iss` directives) **PASS**. All Rust compilation, Clippy, tests, `39/39` ACL simulations, installer rebuild, and fresh EN/AR DX12 screenshots for `bb28e81` remain **`NOT RUN`** until the user exits the game (see `docs/V7_POST_GAMING_VALIDATION_QUEUE.md`). Prior `47f56fc` passed full validation (`448/0/3` Release tests, `37/37` ACL sim, `16/16` DX12 review pack). **Public GA remains `NO-GO`** pending post-gaming validation of `bb28e81`, clean-builder Host QA + disposable Win10/Win11 VM acceptance, live DXGI ETW verification, and EV/OV Authenticode code signing (`BLOCKED`).

---

## 1. Version & Release Metadata (`R6_5_0` Candidate vs Preserved Baselines)

| Field | Current `R6_5_0` Target Value |
|---|---|
| **Product Name** | PC DETECTIVE X V7 (`R6_5_0` Production UX Overhaul) |
| **Installer Release Version** | `7.0.0-rc1` (`VersionInfoVersion = 7.0.0.1`) |
| **Active Git Branch** | `feat/v7-comprehensive-optimizer` (local only; ZERO remote pushes) |
| **Latest Production Code Commit** | `bb28e81` (Hybrid Instant Live FPS Capture + optional `S-1-5-32-559` installer task — **compilation/tests deferred while gaming**; prior compiled/verified `R6_5_0` code at `47f56fc`; `R6_4_6` preserved at `15f59e4`) |
| **Latest Compiled `R6_5_0` Installer (`47f56fc`, `Inno 6.7.3`)** | `dist\R6_5_0_PRODUCTION_UX_PACKAGE\PCDetectiveX-7.0.0-rc1-Setup.exe` (`9,019,414` B) — SHA-256 `0BD32AA7DB7B19986E43EB6EE028D811D552948CDA7F52F7A4444438115304E6` (**rebuild pending post-gaming for `bb28e81`**) |
| **Verified 4 Release EXEs (`47f56fc`)** | `pc-detective-x.exe` (`796578F6...`, `PE=2`), `pcdx-optimizer-worker.exe` (`26F6CE23...`, `PE=2`), `pcdx-emergency-recovery.exe` (`BE78DFFF...`, `PE=3`), `pcdx-optimizer.exe` (`EFE9F999...`, `PE=3`) |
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
| **A. Game Session Recording & Instant Hybrid Fallback** | 3-state `S-1-5-32-559` detection (`Ready`/`PendingSignOut`/`NotConfigured`), explicit `Start Live FPS Now (No Restart)` elevated worker bridge (`fps-capture`, same-user Named Pipe, `KillOnCloseJob`, parent watchdog, graceful UAC Cancel, Safe Mode block), automatic silent zero-UAC after next sign-in, optional non-fatal Inno Setup `perflogusers` task | **IMPLEMENTED** (`138148f`, `74b46c3`, `16c1d50`, `47f56fc`, `bb28e81`) | **NOT RUN for `bb28e81`** (new `fps_stream` & `hybrid_instant_fps` tests written; prior `47f56fc` `448/0/3` PASS) | **PENDING** (post-gaming build + DX12 EN/AR review + real GPU instant & zero-UAC ETW capture) |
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

| Suite | `R6_4_4` Historical Baseline | `R6_5_0` Verified Status (`47f56fc`) |
|---|---|---|
| Offline Installer ACL & Upgrade Simulation (`tests/v7_installer_acl_simulation.ps1`) | `30/30` -> `37/37` (`R6_4_6`) | **PASS (`37/37`) at `47f56fc`** |
| Consolidated 3-Crate `fmt` + `clippy -D warnings` + Release Tests | `410/413` PASS (`R6_4_4`/`R6_4_5`) | **PASS (`448 passed, 0 failed, 3 ignored`, `0` warnings) at `47f56fc`** |
| `v7_release_qa.ps1 -Mode Safe` + `optimizer/tests/read_only.ps1` | PASS | **PASS (`f9d05b20...` + `read_only.ps1`) at `47f56fc`** |
| `R6_5_0` 4-EXE Build & Inno Setup `6.7.3` Installer Compilation | `R6_4_6` `91CABDC0...` preserved | **PASS (`0BD32AA7DB7B19986E43EB6EE028D811D552948CDA7F52F7A4444438115304E6`)** |
| Fresh `1920x1080` DX12 EN/AR Visual Evidence Review Pack | `24/24` on `fbf7c85` | **PASS (`16/16` PNGs visually verified in `C:\PCDX\visual_evidence\r6_5_0_review_pack\`)** |
| Live `INST-01..INST-14` & `VM-01..VM-14` on Disposable `QA10` + `QA11` | `28/28 PASS` on `R6_4_4` | **NOT RUN / BLOCKED on current physical host** (clean-host preflight protects existing user/recovery data; guest credentials not stored on host; all VMs `Off`) |
| Non-Elevated `S-1-5-32-559` ETW PresentMon Live Gameplay Acceptance | N/A (new in `R6_5_0`) | **PENDING** (requires real GPU / manual physical trial or clean WDDM environment) |
| Clean Host QA Builder (`v7_release_qa.ps1 -Mode Host`) | `8/8 PASS` (`R6_4_4`/`R6_4_5`) | **NOT RUN / BLOCKED on current physical PC** by preserved real user data (`%LOCALAPPDATA%\PCDetectiveX` & `C:\ProgramData\PCDetectiveX\Recovery`); requires separate clean builder |
| EV/OV Authenticode Code Signing & SmartScreen Reputation | Open | **BLOCKED (External Pre-GA Gate)** |

---

## 4. Software License & Third-Party Attribution Review

| Component | License | Attribution & Distribution Status |
|---|---|---|
| **PC DETECTIVE X (`pc-detective-x`, `pcdx-optimizer`, `pcdx-recovery`)** | `MIT OR Apache-2.0` (`Cargo.toml`) | First-party native Rust codebase. |
| **PresentMon 2.6.0 (`tools/PresentMon/PresentMon-2.6.0-x64.exe`)** | `MIT` (Intel Corporation) | Shipped unmodified alongside `LICENSE.txt` and `THIRD_PARTY_NOTICES.txt`. |
| **Rust Crates (`Cargo.lock`, locked offline)** | `MIT`, `Apache-2.0`, `BSD-3-Clause`, `Zlib`, `Unicode-3.0` | Permissive licenses only; zero GPL/AGPL crates; zero new dependencies added in `R6_5_0`. |
| **Kernel Drivers in V7 Unified Setup** | None (`0` bundled) | V7 unified installer bundles **ZERO** kernel drivers and **ZERO** permanent services. |

---

## 5. Release-Blocking Issues Audit (Honest Pre-GA Disposition)

**Current Decision:** **`GO`** for controlled manual physical testing by the user (`dist\R6_5_0_PRODUCTION_UX_PACKAGE\PCDetectiveX-7.0.0-rc1-Setup.exe`, SHA-256 `0BD32AA7DB7B19986E43EB6EE028D811D552948CDA7F52F7A4444438115304E6`); **`NO-GO`** for Public GA:
1. **[PASS — `47f56fc`]** Consolidated `cargo fmt --check` (`0` diffs), `cargo clippy --all-targets --locked --offline -- -D warnings` (`0` warnings), and full 3-crate Release tests (**`448 passed, 0 failed, 3 ignored`**).
2. **[PASS — `47f56fc`]** `v7_release_qa.ps1 -Mode Safe` (`f9d05b20...`), `v7_installer_acl_simulation.ps1` (**`37/37`**), and `optimizer/tests/read_only.ps1`.
3. **[PASS — `47f56fc`]** Dependency-ordered 4-EXE build, Inno Setup `6.7.3` bilingual installer compilation, and **`16/16` fresh `1920x1080` EN/AR DX12 visual review pack captures** verified in `C:\PCDX\visual_evidence\r6_5_0_review_pack\`.
4. **[NOT RUN / BLOCKED ON THIS HOST — PENDING FOR PUBLIC GA]** Clean-builder `v7_release_qa.ps1 -Mode Host` + live `R6_5_0` Win10/Win11 disposable VM acceptance (`QA10`/`QA11`), plus manual physical installation & live non-elevated `S-1-5-32-559` DXGI ETW gameplay FPS verification (**`PENDING`** user manual trial).
5. **[BLOCKED — EXTERNAL PUBLIC GA GATE]** Obtain EV/OV Authenticode code-signing certificate with RFC 3161 timestamping for all release EXEs, `.ps1` scripts, and `PCDetectiveX-7.0.0-rc1-Setup.exe`.
