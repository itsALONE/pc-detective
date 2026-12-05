# PC DETECTIVE X V7 (`R6_5_0`) — Release Readiness, Test Matrix & Release-Blocker Audit

> **HONEST RELEASE STATUS: NO-GO FOR PUBLIC GA / PENDING POST-GAMING VALIDATION.**  
> All `R6_5_0` consumer UX overhaul, functional fixes, coupled BroadcastDVR rollback, game detection hardening, persistent 4-stage Before & After, Simple 3-state Gaming Profiles, Health severity/24h-cutoff fixes, Protected lock cards, and regression tests are implemented locally on `feat/v7-comprehensive-optimizer` (`3f46d07`), **but consolidated 3-crate compilation, formatting, Clippy, full Release test execution, `R6_5_0` installer compilation, fresh DX12 visual review, affected Win10/Win11 guest acceptance, non-elevated ETW (`S-1-5-32-559`) runtime acceptance, and EV/OV Authenticode signing remain UNEXECUTED / PENDING** (deferred strictly under the active Gaming Safety Gate).

---

## 1. Version & Release Metadata (`R6_5_0` Candidate vs Preserved Baselines)

| Field | Current `R6_5_0` Target Value |
|---|---|
| **Product Name** | PC DETECTIVE X V7 (`R6_5_0` Production UX Overhaul) |
| **Installer Release Version** | `7.0.0-rc1` (`VersionInfoVersion = 7.0.0.1`) |
| **Active Git Branch** | `feat/v7-comprehensive-optimizer` (local only; ZERO remote pushes) |
| **Latest Production Code Commit** | `3f46d07` (plus accompanying docs checkpoint; prior verified `R6_4_6` preserved at `15f59e4`) |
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

| Area | Scope | Implementation | Automated Tests | Runtime / Live Acceptance |
|---|---|---|---|---|
| **A. Game Session Recording** | Auto detection (low-CPU/GPU-bound, no 20% CPU gate), UWP/kernel pseudo-process exclusions, Smart Auto Capture, `S-1-5-32-559` setup & Settings shortcut, session persistence & optimizer context | **IMPLEMENTED** (`138148f`, `74b46c3`, `16c1d50`) | Prior `54/54` PASS at `74b46c3`; new UWP/kernel/low-CPU test **NOT RUN** while gaming | **PENDING** (real non-elevated ETW frames & fresh logon token) |
| **B. Persistent Before & After** | 4 stages (`Before`, `After`, `After reboot`, `After rollback`), 60s settle, sampled telemetry, rollback receipts, sanitized readable power plan, % deltas, persisted across restarts | **IMPLEMENTED** (`55d7556`, `638af1f`, `16c1d50`) | Prior `27/27` & `32/32` PASS at `55d7556`/`638af1f`; new tests **NOT RUN** while gaming | **PENDING** (real guest reboot & rollback series) |
| **C. Gaming Comparison** | Games & FPS ↔ Game History ↔ Compare ↔ Optimizer Before & After integration; Avg/1%/0.1%/frame-time/stutters/HW; unavailable metrics omitted from charts (never plotted as `0.0`) | **IMPLEMENTED** (`74b46c3`, `16c1d50`) | Prior `11` history + `8` benchmark PASS at `74b46c3`; new `find_metric_optional` test **NOT RUN** while gaming | **PENDING** (matched real gameplay sessions) |
| **D. Optimizer UI & State Sync** | Clear ON/OFF toggles, accurate readback + retry, sticky bottom bar with prominent right-aligned purple `Apply Changes`, centered scrollable confirmation (`Current -> Requested`), coupled BroadcastDVR rollback fix | **IMPLEMENTED** (`74a66ae`, `e7e1e11`, `16c1d50`, `3f46d07`) | Prior `6/6` readback PASS at `e7e1e11`; new coupled-rollback test **NOT RUN** while gaming | **PENDING** (fresh DX12 screenshots + live guest apply/rollback) |
| **E. Gaming Profiles** | Complete Simple View: **Create, Edit, Duplicate, Rename, Delete, Save, Save & Apply**; shared Tweaks cards + category filter + 3-state `Not Included / ON / OFF`; pre-scan compatibility fix | **IMPLEMENTED** (`5177a91`, `638af1f`, `19445ff`) | Prior `1/1` roundtrip PASS at `5177a91`; expanded lifecycle test **NOT RUN** while gaming | **PENDING** (live profile apply & rollback in guest) |
| **F. Dashboard, Health & Hardware** | Distinct severities (**Healthy / Advisory / Warning / Requires attention / Permission required / Unknown**), 24h historical Event Log cutoff, `AccessDenied` != disabled, live CPU/GPU/RAM/Storage fallback & readable power plan | **IMPLEMENTED** (`fbbf084`, `e66b18a`, `638af1f`, `3f46d07`) | Prior `8/8` health PASS at `638af1f`; new 24h-cutoff & severity tests **NOT RUN** while gaming | **PENDING** (interactive Win10/11 & candidate visual review) |
| **G. Security Protection** | 44 protected entries visible read-only with `Protected · Locked`, verified state pill, per-category lock reason, Windows Security & Windows Update deep-links | **IMPLEMENTED** (`74a66ae`, `638af1f`, `3f46d07`) | Prior `10/10` redesign PASS at `638af1f`; new lock-card test **NOT RUN** while gaming | **PENDING** (live desktop link & state check) |
| **H. Dry Run & System Config Audit** | Simple View hides developer screens; System Configuration Audit shows plain titles, practical meaning & collapsed Technical Details; Dry Run collapses raw booleans/SHA-256 & removes stale `"Real Writes Disabled"` | **IMPLEMENTED** (`fbbf084`, `3f46d07`) | Headless checks written; **NOT RUN** while gaming | **PENDING** (candidate DX12 inspection) |
| **I. Recovery** | Simplified main Recovery (`render_recovery_screen_with_mode`), Undo Last & tx ops in Advanced, Simulation Sandbox & Test Journal hidden in Simple View, DPAPI/HMAC/ACLs/UAC intact | **IMPLEMENTED** (`74a66ae`, `3f46d07`) | Prior `30/30` recovery UI PASS at `74a66ae`; new Simple Recovery test **NOT RUN** while gaming | **PENDING** (live guest transactions, conflicts, Safe Mode CLI) |
| **J. Usability & Zero Console** | Hidden `CREATE_NO_WINDOW` on 16/16 background spawns; zero raw JSON/PS/SIDs/HRESULTs in Simple View; zero CMD/PowerShell required for ordinary workflows; installer branding & copy | **IMPLEMENTED** (`86b6b3b`, `ed33427`, `3f46d07`) | Static spawn audit **PASS**; `37/37` installer sim PASS at `ed33427` | **PENDING** (runtime `EnumWindows` probe on `R6_5_0` binaries) |

---

## 3. Installer & VM Acceptance Matrix (`INST-01..INST-14` & `VM-01..VM-14`)

> **Honest Non-Transfer Rule:** `R6_4_4` (`31967f7`) achieved `28/28 PASS` on BOTH `QA10` (Win10 `19045`) and `QA11` (Win11 `26300`), and `R6_4_6` (`15f59e4`) fixed and verified the pre-existing ProgramData ACL repair on physical PC. Because `R6_5_0` modifies production binaries and installer assets, **prior `R6_4_4`/`R6_4_6` acceptance results are NEVER blindly transferred to `R6_5_0`**.

| Suite | `R6_4_4` Historical Baseline | `R6_5_0` Current Status |
|---|---|---|
| Offline Installer ACL & Upgrade Simulation (`tests/v7_installer_acl_simulation.ps1`) | `30/30` -> `37/37` (`R6_4_6`/`ed33427`) | **PASS at `ed33427` (`37/37`)** — re-run at `3f46d07` after gaming |
| Consolidated 3-Crate `fmt` + `clippy -D warnings` + Release Tests | `410/413` PASS (`R6_4_4`/`R6_4_5`) | **NOT RUN** for `16c1d50..3f46d07` (deferred while gaming) |
| `R6_5_0` 4-EXE Build & Inno Setup `6.7.3` Installer Compilation | `R6_4_6` `91CABDC0...` preserved | **NOT RUN** (deferred while gaming) |
| Live `INST-01..INST-14` & `VM-01..VM-14` on Disposable `QA10` + `QA11` | `28/28 PASS` on `R6_4_4` | **PENDING** (affected `R6_5_0` scenarios after candidate build) |
| Non-Elevated `S-1-5-32-559` ETW PresentMon Live Gameplay Acceptance | N/A (new in `R6_5_0`) | **PENDING** (requires clean WDDM/GPU Windows environment) |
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

**Current Decision:** **`NO-GO`** for Public GA and **`NOT READY`** for manual physical testing until Stages 1–5 of `docs/V7_POST_GAMING_VALIDATION_QUEUE.md` pass on `3f46d07` (post-gaming):
1. **[NOT RUN — GAMING GATE ACTIVE]** Execute full post-gaming `cargo fmt --check`, `cargo clippy --all-targets --locked --offline -- -D warnings`, and full 3-crate Release test suite across `recovery`, `optimizer`, and root (fixing any genuine issue without weakening assertions).
2. **[NOT RUN — GAMING GATE ACTIVE]** Run `v7_release_qa.ps1 -Mode Safe`, `v7_installer_acl_simulation.ps1`, and all optimizer PowerShell probes at HEAD.
3. **[NOT RUN — GAMING GATE ACTIVE]** Build all 4 `R6_5_0` Release executables in dependency order, compile & hash-verify `PCDetectiveX-7.0.0-rc1-Setup.exe` (`ISCC 6.7.3`), capture & visually inspect fresh EN/AR DX12 screenshots, run live runtime zero-console proof, and measure idle overhead vs `R6_4_6`.
4. **[PENDING — DISPOSABLE VM / CLEAN GPU ENV]** Execute affected `R6_5_0` Win10/Win11 disposable VM acceptance (install/upgrade/ACL/UAC/coupled rollback/profiles/recovery/reboot series) AND non-elevated `S-1-5-32-559` ETW live FPS acceptance in a suitable clean environment.
5. **[BLOCKED — EXTERNAL PUBLIC GA GATE]** Obtain EV/OV Authenticode code-signing certificate with RFC 3161 timestamping for all release EXEs, `.ps1` scripts, and `PCDetectiveX-7.0.0-rc1-Setup.exe`.
