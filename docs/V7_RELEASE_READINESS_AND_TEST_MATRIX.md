# PC DETECTIVE X V7 (`R6_5_0`) — Release Readiness, Test Matrix & Release-Blocker Audit

> **HONEST RELEASE STATUS: GO FOR CONTROLLED MANUAL PHYSICAL TESTING / NO-GO FOR PUBLIC GA.**  
> All `R6_5_0` production code, pre-build fixes (`19d558c`), and DX12 visual polish (`fbf7c85`) passed consolidated post-gaming validation on `feat/v7-comprehensive-optimizer`: `cargo fmt --check` (`0` diffs), `cargo clippy --all-targets -- -D warnings` (`0` warnings), full 3-crate Release tests (**`441 passed, 0 failed, 3 ignored`**), `v7_release_qa.ps1 -Mode Safe` (`PASS`), `tests/v7_installer_acl_simulation.ps1` (**`37/37 PASS`**), all 6 `optimizer/tests/*.ps1` suites (`PASS`), 4-EXE dependency-ordered build + Inno Setup `6.7.3` installer compilation (`8946DA9F44EE2E06F1D1EB0E143412605517048C664C975AF2CD13F91A9B0333`), `24/24` fresh EN/AR DX12 screenshots visually verified, `0` visible runtime console windows (`EnumWindows`), and steady-state idle overhead matching/improving `R6_4_6` (`156.9 MB` WS, `960` handles). **Public GA remains `NO-GO`** pending clean-builder Host QA + disposable Win10/Win11 VM acceptance (`BLOCKED` on this physical host to protect existing user/recovery data), live non-elevated DXGI ETW gameplay verification (`PENDING`), and EV/OV Authenticode code signing (`BLOCKED`).

---

## 1. Version & Release Metadata (`R6_5_0` Candidate vs Preserved Baselines)

| Field | Current `R6_5_0` Target Value |
|---|---|
| **Product Name** | PC DETECTIVE X V7 (`R6_5_0` Production UX Overhaul) |
| **Installer Release Version** | `7.0.0-rc1` (`VersionInfoVersion = 7.0.0.1`) |
| **Active Git Branch** | `feat/v7-comprehensive-optimizer` (local only; ZERO remote pushes) |
| **Latest Production Code Commit** | `fbf7c85` (includes `19d558c` pre-build fixes + `fbf7c85` visual polish; prior verified `R6_4_6` preserved at `15f59e4`) |
| **Verified `R6_5_0` Installer (`Inno 6.7.3`)** | `dist\R6_5_0_PRODUCTION_UX_PACKAGE\PCDetectiveX-7.0.0-rc1-Setup.exe` — SHA-256 `8946DA9F44EE2E06F1D1EB0E143412605517048C664C975AF2CD13F91A9B0333` |
| **Verified 4 Release EXEs (`fbf7c85`)** | `pc-detective-x.exe` (`4041B761...`, `PE=2`), `pcdx-optimizer-worker.exe` (`56ECEE5C...`, `PE=2`), `pcdx-emergency-recovery.exe` (`CD2EE957...`, `PE=3`), `pcdx-optimizer.exe` (`2ABB8E3A...`, `PE=3`) |
| **Pinned Rust Toolchain** | `1.94.1-x86_64-pc-windows-msvc` (`--locked --offline`, `+crt-static`) |
| **Main App & Worker Execution Level** | `level="asInvoker"` (standard user GUI; `PE=2` zero console windows; zero `VCRUNTIME140.dll`) |
| **Protected Install Target** | `C:\Program Files\PC Detective X` (`SE_DACL_PROTECTED`, Admin/SYSTEM Full, Users `RX 0x1200A9`) |
| **Protected Recovery Store** | `C:\ProgramData\PCDetectiveX\Recovery` (`SE_DACL_PROTECTED`, Admin/SYSTEM ONLY, nested reparse-checked) |
| **User Data Store** | `%LOCALAPPDATA%\PCDetectiveX` (strictly preserved across upgrades, repairs & uninstalls) |
| **Kernel Drivers / Services Installed** | **0 kernel drivers**, **0 permanent Windows services** |
| **Catalog & Production Write Scope** | **145** catalog entries: **96** production adapters (`50` services, `24` tasks, `8` registry, `7` NIC, `2` TCP, `1` startup, `4` fact-based), **44** `Protected` (read-only locked), **4** `Informational`, **1** `Conditional` without adapter (`features.xps`) |
| **ETW Performance Permission Group** | Windows `Performance Log Users` resolved language-independently via well-known SID `S-1-5-32-559` |
| **Preserved Prior Verified Releases** | `R6_4_6` (`91CABDC0...`), `R6_4_5` (`59194E72...`), `R6_4_4` (`1453A55C...`, `28/28` Win10+Win11 VM PASS), `R6_3_1` (`B03F55CC...`) — 100% untouched |

---

## 2. `R6_5_0` Functional & UX Requirements Status Matrix (`A..J`)

| Area | Scope | Implementation | Automated Tests (`fbf7c85`) | Runtime / Live Acceptance |
|---|---|---|---|---|
| **A. Game Session Recording** | Auto detection (low-CPU/GPU-bound, no 20% CPU gate), UWP/kernel pseudo-process exclusions, Smart Auto Capture, `S-1-5-32-559` setup & Settings shortcut, session persistence & optimizer context | **IMPLEMENTED** (`138148f`, `74b46c3`, `16c1d50`) | **PASS** (full Release suite `441/0/3`, including UWP/kernel/low-CPU test) | **PENDING** (real non-elevated DXGI ETW frames & fresh logon token) |
| **B. Persistent Before & After** | 4 stages (`Before`, `After`, `After reboot`, `After rollback`), 60s settle, sampled telemetry, rollback receipts, sanitized readable power plan, % deltas, persisted across restarts | **IMPLEMENTED** (`55d7556`, `638af1f`, `16c1d50`) | **PASS** (all benchmark/persistence tests in `441/0/3`) | **PENDING** (real reboot & rollback series) |
| **C. Gaming Comparison** | Games & FPS ↔ Game History ↔ Compare ↔ Optimizer Before & After integration; Avg/1%/0.1%/frame-time/stutters/HW; unavailable metrics omitted from charts (never plotted as `0.0`) | **IMPLEMENTED** (`74b46c3`, `16c1d50`) | **PASS** (`find_metric_optional` + history/compare tests in `441/0/3`) | **PENDING** (matched real gameplay sessions) |
| **D. Optimizer UI & State Sync** | Neutral `Checking…` loading state, 237-char stdin-piped elevated de-elevated scan, clear ON/OFF toggles, accurate readback + retry, sticky right-aligned purple `Apply Changes`, centered confirmation (`Current -> Requested`), coupled BroadcastDVR rollback | **IMPLEMENTED** (`74a66ae`, `e7e1e11`, `16c1d50`, `3f46d07`, `19d558c`, `fbf7c85`) | **PASS** (readback, coupled rollback, checking-state & de-elevated scan tests in `441/0/3`) | **PASS** (DX12 visual review `24/24`); live UAC apply/rollback **PENDING** manual/guest trial |
| **E. Gaming Profiles** | Complete Simple View: **Create, Edit, Duplicate, Rename, Delete, Save, Save & Apply**; shared Tweaks cards + category filter + 3-state `Not Included / ON / OFF`; clean `More` / `المزيد` menu; pre-scan compatibility fix | **IMPLEMENTED** (`5177a91`, `638af1f`, `19445ff`, `fbf7c85`) | **PASS** (full lifecycle + reload persistence test in `441/0/3`) | **PASS** (EN & AR DX12 screenshots visually verified); live apply **PENDING** manual/guest trial |
| **F. Dashboard, Health & Hardware** | Distinct severities (**Healthy / Advisory / Warning / Requires attention / Permission required / Unknown**), 24h historical Event Log cutoff, `AccessDenied` != disabled, live CPU/GPU/RAM/Storage fallback & readable power plan (`Khorvie's PowerPlan` clean in EN & AR RTL) | **IMPLEMENTED** (`fbbf084`, `e66b18a`, `638af1f`, `3f46d07`, `fbf7c85`) | **PASS** (24h-cutoff & severity tests in `441/0/3`) | **PASS** (EN & AR DX12 Health/Tweaks verified); interactive Win10/11 check **PENDING** |
| **G. Security Protection** | 44 protected entries visible read-only with `Protected · Locked` / `محمي · مقفل`, verified state pill, per-category lock reason, Windows Security & Windows Update deep-links | **IMPLEMENTED** (`74a66ae`, `638af1f`, `3f46d07`) | **PASS** (redesign & lock-card tests in `441/0/3`) | **PASS** (EN & AR DX12 Security cards visually verified) |
| **H. Dry Run & System Config Audit** | Simple View hides developer screens; System Configuration Audit shows plain titles, practical meaning & collapsed Technical Details; Dry Run collapses raw booleans/SHA-256 & removes stale `"Real Writes Disabled"` | **IMPLEMENTED** (`fbbf084`, `3f46d07`) | **PASS** (headless checks in `441/0/3`) | **PASS** (DX12 review verified) |
| **I. Recovery** | Simplified main Recovery (`render_recovery_screen_with_mode`), Undo Last & tx ops in `Advanced +`, shaped RTL Arabic `message_ar` in Technical Details, Simulation Sandbox & Test Journal hidden in Simple View, DPAPI/HMAC/ACLs/UAC intact | **IMPLEMENTED** (`74a66ae`, `3f46d07`, `19d558c`, `fbf7c85`) | **PASS** (recovery UI + `message_ar` Arabic shaping tests in `441/0/3`) | **PASS** (EN & AR DX12 Recovery verified); live protected rollback **PENDING** manual/guest trial |
| **J. Usability & Zero Console** | Hidden `CREATE_NO_WINDOW` on 16/16 background spawns; zero raw JSON/PS/SIDs/HRESULTs in Simple View; zero missing glyphs (`□`); zero CMD/PowerShell required for ordinary workflows; installer branding & copy | **IMPLEMENTED** (`86b6b3b`, `ed33427`, `3f46d07`, `19d558c`, `fbf7c85`) | **PASS** (`37/37` ACL/installer sim + `6/6` optimizer PS1 suites + Safe QA) | **PASS** (live `EnumWindows` probe: `0` visible console windows, `0` lingering children; idle `156.9 MB` WS / `960` handles) |

---

## 3. Installer & VM Acceptance Matrix (`INST-01..INST-14` & `VM-01..VM-14`)

> **Honest Non-Transfer Rule:** `R6_4_4` (`31967f7`) achieved `28/28 PASS` on BOTH `QA10` (Win10 `19045`) and `QA11` (Win11 `26300`), and `R6_4_6` (`15f59e4`) fixed and verified the pre-existing ProgramData ACL repair on physical PC. Because `R6_5_0` modifies production binaries and installer assets, **prior `R6_4_4`/`R6_4_6` acceptance results are NEVER blindly transferred to `R6_5_0`**.

| Suite | `R6_4_4` Historical Baseline | `R6_5_0` Verified Status (`fbf7c85`) |
|---|---|---|
| Offline Installer ACL & Upgrade Simulation (`tests/v7_installer_acl_simulation.ps1`) | `30/30` -> `37/37` (`R6_4_6`) | **PASS (`37/37`) at `fbf7c85`** |
| Consolidated 3-Crate `fmt` + `clippy -D warnings` + Release Tests | `410/413` PASS (`R6_4_4`/`R6_4_5`) | **PASS (`441 passed, 0 failed, 3 ignored`, `0` warnings) at `fbf7c85`** |
| `v7_release_qa.ps1 -Mode Safe` + `optimizer/tests/*.ps1` | PASS | **PASS (`fd4c6904...` + 6/6 PS1 suites) at `fbf7c85`** |
| `R6_5_0` 4-EXE Build & Inno Setup `6.7.3` Installer Compilation | `R6_4_6` `91CABDC0...` preserved | **PASS (`8946DA9F44EE2E06F1D1EB0E143412605517048C664C975AF2CD13F91A9B0333`)** |
| Fresh DX12 EN/AR Visual Evidence, Zero-Console Runtime Probe & Idle Overhead | `0.019%` CPU / `157.2 MB` WS / `986` handles (`R6_4_6`) | **PASS (`24/24` PNGs, `0` consoles, `156.9 MB` WS, `960` handles, `0.141%` CPU avg / `0.000%–0.016%` floor)** |
| Live `INST-01..INST-14` & `VM-01..VM-14` on Disposable `QA10` + `QA11` | `28/28 PASS` on `R6_4_4` | **BLOCKED on current physical host** (clean-host preflight protects existing user/recovery data; guest credentials not stored on host; all VMs `Off`) |
| Non-Elevated `S-1-5-32-559` ETW PresentMon Live Gameplay Acceptance | N/A (new in `R6_5_0`) | **PENDING** (requires real GPU / manual physical trial or clean WDDM environment) |
| Clean Host QA Builder (`v7_release_qa.ps1 -Mode Host`) | `8/8 PASS` (`R6_4_4`/`R6_4_5`) | **BLOCKED on current physical PC** by preserved real user data (`%LOCALAPPDATA%\PCDetectiveX` & `C:\ProgramData\PCDetectiveX\Recovery`); requires separate clean builder |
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

**Current Decision:** **`GO`** for controlled manual physical testing by the user (`dist\R6_5_0_PRODUCTION_UX_PACKAGE\PCDetectiveX-7.0.0-rc1-Setup.exe`, SHA-256 `8946DA9F44EE2E06F1D1EB0E143412605517048C664C975AF2CD13F91A9B0333`); **`NO-GO`** for Public GA:
1. **[PASS — `fbf7c85`]** Consolidated `cargo fmt --check` (`0` diffs), `cargo clippy --all-targets --locked --offline -- -D warnings` (`0` warnings), and full 3-crate Release tests (**`441 passed, 0 failed, 3 ignored`**).
2. **[PASS — `fbf7c85`]** `v7_release_qa.ps1 -Mode Safe`, `v7_installer_acl_simulation.ps1` (**`37/37`**), and all 6 `optimizer/tests/*.ps1` suites.
3. **[PASS — `fbf7c85`]** Dependency-ordered 4-EXE build, Inno Setup `6.7.3` bilingual installer compilation, `24/24` EN/AR DX12 visual verification, live `EnumWindows` zero-console runtime proof (`0` visible consoles, `0` lingering children), and 60s steady-state idle overhead (`156.9 MB` WS, `960` handles).
4. **[BLOCKED ON THIS HOST / PENDING FOR PUBLIC GA]** Clean-builder `v7_release_qa.ps1 -Mode Host` + live `R6_5_0` Win10/Win11 disposable VM acceptance (`QA10`/`QA11`), plus live non-elevated `S-1-5-32-559` DXGI ETW gameplay FPS verification (**`PENDING`** — ready for user's controlled physical GPU trial).
5. **[BLOCKED — EXTERNAL PUBLIC GA GATE]** Obtain EV/OV Authenticode code-signing certificate with RFC 3161 timestamping for all release EXEs, `.ps1` scripts, and `PCDetectiveX-7.0.0-rc1-Setup.exe`.
