# V7 Milestone 4A — Bilingual Optimizer & Recovery GUI Integration (2026-11-26)

Owner: Antigravity. Branch: `feat/v7-detective-optimizer`. Base: `6643431f138aced11016a8e01fa0b30fe6e78d2c`.  
See the newest entry in `CODEX_HANDOFF.md` Section 10 for the exact Phase 4A implementation commit SHA.

> **Honest Status Notice:** Phase 4A integrates the complete bilingual Arabic (RTL) + English (LTR) Optimizer, Smart Hardware Detection, Tweak Detective, Dry Run Review, and Recovery GUI into the native `egui/eframe` DX12 desktop application while keeping **all real Windows modifications, UAC elevations, real restore point creations, and real privileged worker invocations STRICTLY DISABLED** until the mandatory disposable Windows 10/11 VM acceptance gates (`VM-01..VM-14`) pass.

---

## 1. Integration Architecture (Zero Business Logic Duplication)

- **Local Workspace Dependencies (`Cargo.toml` / `Cargo.lock`):** Wired `pcdx-optimizer = { path = "optimizer" }` and `pcdx-recovery = { path = "recovery" }` directly into the root desktop crate using the exact pre-existing offline versions in `Cargo.lock` (`serde 1.0.229`, `serde_json 1.0.154`, `crc32fast 1.5.5`; **zero new third-party crates added**).
- **Top-Level Three-Area Organization (`AppArea` in `src/ui/mod.rs`):**
  - **`Detective` (`المحقق`, default):** Preserves all **15** existing diagnostic workstation screens (`ScreenTab::all().len() == 15`), all 6 `SidebarGroup`s, themes, settings, and localization behavior 100% untouched.
  - **`Optimizer` (`المحسّن`):** Opens the dedicated Optimizer workspace (`src/ui/screens_optimizer.rs`) with 4 sub-views (`Tweaks (145)`, `Smart Hardware`, `Tweak Detective`, `Dry Run & Review`) and direct sidebar navigation across all **15 tweak categories**.
  - **`Recovery` (`الاسترداد`):** Opens the dedicated Recovery foundation workspace with read-only real host recovery availability, isolated simulated transaction history & rollback controls, explicitly disabled real-host recovery buttons, and offline Emergency Recovery instructions.
- **On-Demand, Non-Blocking, Low-Overhead Execution:**
  - Zero permanent optimizer background worker thread; zero continuous polling when the Optimizer or Recovery screen is closed.
  - Clicking **Refresh System State** (or entering Optimizer for the first time) spawns a single-shot read-only worker thread (`pcdx_opt_scan`) calling `pcdx_optimizer::scan::inspect()` and exits immediately on completion.
  - Navigating back to `Detective` calls `OptimizerUiState::release_transient_caches()` to free expanded UI caches while preserving user selections.
  - Live DX12 desktop measurements across `1280x800` and `2560x1440` confirmed **`151.9–158.1 MB`** Working Set RAM (within the existing `150–190 MB` DX12 budget).

---

## 2. Implemented Screens & Safety Guards (`src/ui/screens_optimizer.rs`)

1. **Persistent Simulation & Read-Only Safety Banner:** Displayed across all Optimizer and Recovery screens clearly stating that real Windows modifications remain disabled until `VM-01..VM-14` acceptance passes.
2. **Tweaks Catalog (`OptimizerSubView::Tweaks` — 145 Definitions / 15 Categories):**
   - Renders every tweak directly from `pcdx_optimizer::cards(...)`: bilingual name, short explanation, short recommendation, observed state badge (`ON`/`OFF`/`Unavailable`/`Unsupported`/`PolicyControlled`/`AccessDenied`/`Unknown`), compatibility/class badge, User/Machine scope, impact pills (`Admin UAC`, `Restart`, `Sign-out`, `Network Reset`), individual ON/OFF/Clear controls where applicable, and expandable technical details (ID, source, target, adapter label, build range, capability, dependencies/conflicts, documented Microsoft default when available, evidence URL, raw observed rows).
   - **Zero auto-selection or auto-apply:** starts with empty `Selection`.
   - `Protected` (62) controls are permanently locked with bilingual explanation; `Informational` (42) items remain readable diagnostics only; `Conditional` (40) items allow Dry Run preview selection without ever enabling real writes or simulation apply; `Eligible` (`visual.animation`) supports Dry Run preview and isolated simulation only.
   - Arabic & English live search (with shaped Arabic hint text), category navigation with per-category counts & selection indicators, compatibility filter, observed status filter, selected-change counter, Reset Selections, Refresh System State, and Start Optimization Review CTA.
3. **Smart Hardware Detection (`OptimizerSubView::Hardware`):**
   - Renders `pcdx_optimizer::hardware::HardwareProfile`: Windows edition/build/client support, Gaming Safety Gate status, Desktop vs Laptop form factor, CPU, GPU, RAM, Storage, active `powercfg` power plan, battery presence, capability badges (`Ethernet`, `Wi-Fi`, `Bluetooth`, `Printers`, `Xbox`, `Brave`), and honest listing of every degraded (`Unknown`/`Unavailable`/`AccessDenied`/`Unsupported`) probe.
4. **Tweak Detective (`OptimizerSubView::Detective`):**
   - Renders `pcdx_optimizer::detective::DetectiveReport` + scan UTC timestamp + zero-writes badge + explicit honest attribution disclaimer (never falsely blames a specific external tool), custom/OEM power plan findings, policy-controlled overrides, filterable `FindingKind` cards with exact `evidence_source`, and documented Microsoft defaults where evidence exists.
5. **Dry Run & Review (`OptimizerSubView::Review`):**
   - Calls `pcdx_optimizer::preview(...)` directly: displays explicit `ExecutionReadiness` (`Blocked` vs `DryRunValidOnly`, never `AuthorizedExecutable` from Dry Run alone), SHA-256 `plan_digest`, selected Original -> Desired changes, dependencies/conflicts/blockers, Admin/Restart/Sign-out/Network impact requirements, Recovery prerequisites, bilingual warnings, **Run Isolated Simulation (Zero Windows Writes)** (in-memory adapter + auto-cleaned temp `RecoveryEngine` sandbox), and permanently **DISABLED** **Apply to Real Windows** button.
6. **Recovery GUI (`AppArea::Recovery`):**
   - Read-only host probe (`WindowsRestorePointBackend::read_only().probe_protection()` + read-only existence check on `C:\ProgramData\PCDetectiveX\Recovery`), explicitly **DISABLED** real-host recovery buttons (`Undo Last`, `Restore Selected`, `Restore All`), clearly badged **SIMULATED ONLY** transaction history & rollback sandbox (`Undo Last`, `Restore Selected`, `Restore All / Emergency`, authenticated Windows CNG HMAC journal/seal status), and offline bilingual Emergency Recovery instructions.

---

## 3. Verification Evidence & Captured Live Screenshots (2026-11-26)

### Automated Tests & Static Checks (Rust `1.94.1`, Gaming Gate Clear, Zero Host Writes)

| Verification Command / Suite | Observed Result |
|---|---|
| `scripts/run_rc3_post_gaming_validation.ps1 -CheckGateOnly` | **PASS** (`POST_GAMING_GATE_CLEAR`, ExitCode `0`) |
| `cargo fmt -- --check` (root) | **PASS** (`ExitCode=0`) |
| `cargo clippy --offline --locked --all-targets -- -D warnings` (`CARGO_INCREMENTAL=0`) | **PASS** (**0 warnings**) |
| `tests/optimizer_gui_v7_phase4a_test.rs` (navigation, 145/15 catalog, AR/EN search & filters, selection persistence, protected/conditional/eligible guards, simulation rollback round-trip, headless `1280x800` + `2560x1440` EN/AR render matrix) | **PASS** (**3 passed; 0 failed**) |
| Existing GUI & localization regression suites (`arabic_translation_coverage_test` `6`, `game_perf_v6_test` `56`, `localization_bidi_v6_test` `8`, `tab_titles_test` `1`) | **PASS** (**71 passed; 0 failed**) |
| Targeted `recovery/` & `optimizer/` release test suites | **PASS** (`recovery`: **17 passed**; `optimizer`: **28 passed**; `0` failed) |
| AST read-only & VM harness guards (`read_only.ps1`, `vm_scripts_guard.ps1`) | **PASS** (both `ExitCode=0`) |
| Host cleanliness check | **PASS** (`PawnIO` `1060`, `PcdxThermalBroker` `1060`, `%LOCALAPPDATA%\PCDetectiveX` `False`, `%ProgramData%\PCDetectiveX\Recovery` `False`, host `visual.animation` unchanged `False`, `git remote -v` empty) |

### Actual Live DX12 Screenshots (Captured with Isolated Temp `PCDX_DATA_DIR`)

All screenshots were captured directly from the compiled release binary `target\release\pc-detective-x.exe` rendering via native DX12 on `NVIDIA GeForce RTX 4070 Ti SUPER` inside isolated temp directories and visually inspected for RTL/LTR alignment, Arabic shaping, clipping, and readability:

- `phase4a_optimizer_tweaks_ar_1280x800.png` (`1296x839`, RAM `158.1 MB`) — Arabic RTL Optimizer Tweaks (`145` definitions, `15` categories, live scan complete)
- `phase4a_optimizer_tweaks_en_1280x800.png` (`1296x839`) — English LTR Optimizer Tweaks (`145` definitions, `15` categories, live scan complete)
- `phase4a_optimizer_hardware_en_1280x800.png` (`1296x839`) — English Smart Hardware Detection (equal-width 2-column hardware profile cards, capabilities, degraded probes)
- `phase4a_optimizer_detective_ar_1280x800.png` (`1296x839`, RAM `154.5 MB`) — Arabic RTL Tweak Detective (`Known: 113`, `Unavailable: 32`, `49` findings incl. custom power plan `Khorvie's PowerPlan`)
- `phase4a_optimizer_review_ar_1280x800.png` (`1296x839`, RAM `152.3 MB`) — Arabic RTL Dry Run & Review (`visual.animation=on`, `DryRunValidOnly`, SHA-256 digest, Simulation enabled, Real Apply disabled)
- `phase4a_recovery_ar_1280x800.png` (`1296x839`, RAM `151.9 MB`) — Arabic RTL Recovery GUI (`System Restore: Available (C:)`, disabled real-host buttons, simulation sandbox, emergency recovery instructions)
- `phase4a_optimizer_tweaks_ar_2560x1440.png` (`2576x1479`, RAM `157.9 MB`) — Arabic RTL Optimizer Tweaks at QHD `2560x1440`

---

## 4. Remaining Limitations & Exact Next Steps

1. **Mandatory Disposable Windows 10 & Windows 11 VM Acceptance (`VM-01..VM-14`) Remains Pending:** No hypervisor/VM is installed on this host, so all real-write paths (`Apply to Real Windows`, real UAC worker invocation, real System Restore creation, real `SPI_SETANIMATION`, real DPAPI `LocalMachine` key storage, hard power-off recovery, Safe Mode recovery) remain structurally disabled.
2. **Unresolved Phase 3B Security Items Preserved:** Separate-Admin parent-PID handle verification and safe `Scope::User` handling under Separate-Admin UAC remain explicitly documented and tracked prior to enabling live writes.
3. **First Read-Only Scan Latency:** Cold-starting PowerShell (`inspect.ps1`) takes ~6–8 seconds asynchronously; future polish can cache or split probes if desired while preserving strict read-only AST guarantees.
4. **Exact Next Step:** Execute `VM-01..VM-14` inside clean disposable Windows 10 (`22H2`) and Windows 11 (`24H2`/`26300`) VMs via `scripts/v7_vm_acceptance_harness.ps1` (or obtain explicit user direction for the next offline GUI/profile/benchmark slice while VM provisioning is scheduled).
