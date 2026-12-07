# PC Detective V7 (`R6_5_3` · Audit Remediation `P1–P4`) — Release Readiness, Test Matrix & Release-Blocker Audit

> **HONEST RELEASE STATUS: GO FOR CONTROLLED MANUAL PHYSICAL LIVE TESTING & GITHUB RC PUBLISHING (`itsALONE/pc-detective`) / NO-GO FOR PUBLIC GA.**  
> All `P1–P4` Audit Remediation fixes (Services `:keep`/`Manual` rollback, per-user SCM templates, atomic `write_service`, Win32 `powrprof.dll` locale-independent power/CPU probing, multi-state `Simple View` visibility, Entra ID SIDs, Auto-Best-Idle jitter tolerance, `itsALONE/pc-detective` GitHub Releases + verified CNG SHA-256 In-App Self-Update, Arabic RTL/BiDi & external chart legends, `PC Detective` display branding, and sanitized manifests) are implemented and verified alongside `R6_5_3` (`615dfa6` -> current `feat/v7-comprehensive-optimizer`). **Public GA remains `NO-GO`** pending clean-builder Host QA + disposable Win10/Win11 VM acceptance (`NOT RUN / BLOCKED` on this physical host to protect existing user/recovery data), real-GPU live instant & zero-UAC ETW gameplay verification (`PENDING`), and EV/OV Authenticode code signing (`BLOCKED`).

---

## 1. Version & Release Metadata (`R6_5_0` Candidate vs Preserved Baselines)

| Field | Current `R6_5_0` Target Value |
|---|---|
| **Product Name** | PC Detective V7 (`R6_5_3` + Audit Remediation `P1–P4`) |
| **GitHub Repository** | `https://github.com/itsALONE/pc-detective` |
| **Installer Release Version** | `7.0.0-rc1` (`VersionInfoVersion = 7.0.0.1`) |
| **Active Git Branch** | `feat/v7-comprehensive-optimizer` (local only; ZERO remote pushes) |
| **Latest Production Code Commit** | `5eef174` (Full `P1–P4` Audit Remediation, `itsALONE/pc-detective` Releases & Verified In-App Self-Update on top of `615dfa6`, `733238e`, `83fef17`, `e9448dc`; prior verified `R6_4_6` preserved at `15f59e4`) |
| **Verified Installer (`5eef174`, `Inno 6.7.3`)** | `dist\R6_5_0_PRODUCTION_UX_PACKAGE\PCDetectiveX-7.0.0-rc1-Setup.exe` (`9,208,246` B) — SHA-256 `0B5574D8F3F9DBF14123777CE336BBA288FE0621F79D37D4E7E1149D6AD3F6C6` |
| **Verified 4 Release EXEs (`5eef174`)** | `pc-detective-x.exe` (`5117EB10...`, `PE=2`), `pcdx-optimizer-worker.exe` (`B4D71D27...`, `PE=2`), `pcdx-emergency-recovery.exe` (`CC8A7AC5...`, `PE=3`), `pcdx-optimizer.exe` (`E582FFE0...`, `PE=3`) |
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

| Suite | `R6_4_4` Historical Baseline | `R6_5_3` + `P1–P4` Verified Status (`5eef174`) |
|---|---|---|
| Offline Installer ACL & Upgrade Simulation (`tests/v7_installer_acl_simulation.ps1`) | `30/30` -> `37/37` (`R6_4_6`) | **PASS (`39/39`) at `5eef174`** |
| Consolidated 3-Crate `fmt` + `clippy -D warnings` + Release Tests | `410/413` PASS (`R6_4_4`/`R6_4_5`) | **PASS (`479 passed, 0 failed, 3 ignored`, `0` warnings) at `5eef174`** (`recovery 36/0/1`, `optimizer 63/0/0`, `root 380/0/2`) |
| `v7_release_qa.ps1 -Mode Safe` + `optimizer/tests/read_only.ps1` | PASS | **PASS (`01b15865...`) at `5eef174`** |
| `R6_5_3` + `P1–P4` 4-EXE Build & Inno Setup `6.7.3` Installer Compilation | `R6_4_6` `91CABDC0...` & `R6_5_1` `88A43C4D...` preserved | **PASS (`0B5574D8F3F9DBF14123777CE336BBA288FE0621F79D37D4E7E1149D6AD3F6C6`, `9,208,246` B)** |
| Fresh DX12 EN/AR Visual Evidence Review Pack & Zero-Console Proof | `24/24` on `fbf7c85` | **PASS (`14/14` `r6_5_3_review_pack` + `10/10` `r6_5_2_review_pack` + `8/8` `r6_5_1_review_pack` + `18/18` `r6_5_0_review_pack`; `0` visible console windows)** |
| Live `INST-01..INST-14` & `VM-01..VM-14` on Disposable `QA10` + `QA11` | `28/28 PASS` on `R6_4_4` | **NOT RUN / BLOCKED on current physical host** (clean-host preflight protects existing user/recovery data; guest credentials not stored on host; all VMs `Off`) |
| Non-Elevated `S-1-5-32-559` ETW PresentMon Live Gameplay Acceptance | N/A (new in `R6_5_0`) | **PENDING** (requires real GPU / manual physical trial or clean WDDM environment) |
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

**Current Decision:** **`GO`** for controlled manual physical installation, live testing & GitHub RC publishing (`itsALONE/pc-detective`, commit `5eef174`, `dist\R6_5_0_PRODUCTION_UX_PACKAGE\PCDetectiveX-7.0.0-rc1-Setup.exe`); **`NO-GO`** for Public GA:
1. **[PASS — `5eef174`]** Consolidated `cargo fmt --check` (`0` diffs), `cargo clippy --all-targets --locked --offline -- -D warnings` (`0` warnings), and full 3-crate Release tests (**`479 passed, 0 failed, 3 ignored`** including `v7_r6_5_4_audit_remediation_test`).
2. **[PASS — `5eef174`]** `v7_release_qa.ps1 -Mode Safe` (`01b15865...`), `v7_installer_acl_simulation.ps1` (**`39/39`**), and `optimizer/tests/read_only.ps1`.
3. **[PASS — `5eef174`]** Dependency-ordered cross-pinned 4-EXE build and Inno Setup `6.7.3` bilingual installer compilation (with default-checked, user-uncheckable, non-fatal `perflogusers` task, verified in-app CNG SHA-256 self-update targeting `itsALONE/pc-detective`, and sanitized `RELEASE_MANIFEST.json`).
4. **[NOT RUN / BLOCKED ON THIS HOST — PENDING FOR PUBLIC GA]** Clean-builder `v7_release_qa.ps1 -Mode Host` + live `R6_5_0` Win10/Win11 disposable VM acceptance (`QA10`/`QA11`), plus manual physical installation & live non-elevated `S-1-5-32-559` DXGI ETW gameplay FPS verification (**`PENDING`** user manual trial).
5. **[BLOCKED — EXTERNAL PUBLIC GA GATE]** Obtain EV/OV Authenticode code-signing certificate with RFC 3161 timestamping for all release EXEs, `.ps1` scripts, and `PCDetectiveX-7.0.0-rc1-Setup.exe`.
