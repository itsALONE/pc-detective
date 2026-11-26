# V7 Milestone 2 — Read-Only Catalog, Smart Hardware Detection, Tweak Detective & Dry Run Preview (2026-11-26)

Owners: Codex (initial `optimizer/` crate, 132-target reference inventory, `powercfg` inspection, AST read-only guard, shared `scripts/game_safety.ps1`) + Antigravity (resumed after Codex usage limit: Clippy fix, `Scope` User/Machine field, `HardwareProfile`, `Tweak Detective`, power-plan switch fix, Dry Run prerequisites & bilingual warnings, `Preview::to_recovery_changes` Phase 1 bridge, expanded tests, full validation).  
Branch: `feat/v7-detective-optimizer`. Base: `13aeecc6afc32faab98f9e906d99019bd054d40f`. See the newest entry in `CODEX_HANDOFF.md` Section 10 for the exact Phase 2 implementation commit hash.

---

## 1. Phase 2 Boundary & Safety Guarantees

- **Isolated Package (`optimizer/Cargo.toml`, `pcdx-optimizer v0.2.0`):** Depends on `pcdx-recovery = { path = "../recovery" }`, `serde =1.0.229`, and `serde_json =1.0.154` with its own offline `optimizer/Cargo.lock`. Root `Cargo.toml`, root `Cargo.lock`, diagnostic `src/`, `recovery/`, and RC3 tag `v6.17.0-exp-rc3-nonpriv-verified` remain untouched.
- **Strictly Read-Only (Zero Writes):**
  - `optimizer/src/inspect.ps1` enforces standard-user execution (`if (Test-IsElevated) { throw 'Standard-user inspection required' }`), shares the gaming/anti-cheat guard in `scripts/game_safety.ps1`, and runs only fixed read-only Windows queries.
  - `optimizer/tests/read_only.ps1` parses both `optimizer/src/inspect.ps1` and `scripts/game_safety.ps1` using PowerShell's AST parser and enforces an explicit allowlist of read-only commands (`PASS`).
  - No Windows registry writes, service changes, scheduled task modifications, UAC elevations, restore point creations, driver installs, or network mutations exist in Phase 2.
- **Shared Gaming Safety Helper (`scripts/game_safety.ps1`):** Extracted `Test-IsElevated` and `Find-ActiveGamesOrAntiCheat` cleanly from `scripts/run_rc3_post_gaming_validation.ps1` (which dot-sources `game_safety.ps1`) so both RC3 validation and V7 read-only inspection share a single authoritative gaming/anti-cheat check.

---

## 2. Typed Versioned Catalog (`VERSION = 1`) & Coverage

- **Total Definitions:** **145** unique, `ResourceId`-validated definitions across all **15 categories** (`Services`, `Tasks`, `Network`, `Power`, `CPU`, `Storage`, `Gaming`, `Privacy`, `Updates`, `Startup`, `Background`, `GPU`, `Memory`, `Features`, `Visual`), typed with explicit `Scope` (`User`: `9`, `Machine`: `136`), `Class` (`Eligible`: `1`, `Conditional`: `40`, `Informational`: `42`, `Protected`: `62`), `Risk`, `Impact` (`admin`, `restart`, `sign_out`, `network`), `capability`, `requires`, `conflicts`, `recovery` adapter label, `evidence` URL, and bilingual Arabic + English `name`, `explanation`, and `recommendation`.
- **100% Reference Inventory Coverage (`132 / 132`, verified 1-to-1 against `optimizer/tests/reference.txt`):**
  - **58** Windows services (including dynamic per-user service instance patterns `BluetoothUserService_*` and `WpnUserService_*` matched by hexadecimal suffix)
  - **56** scheduled tasks (full task paths, including exact Brave GUID suffix validation on `task.machinecore` and `task.machineua`)
  - **9** registry settings (with `\\Policies\\` and `AllowGameDVR` cross-key `PolicyControlled` detection)
  - **7** network adapter advanced properties (`Energy-Efficient Ethernet`, `Advanced EEE`, `Green Ethernet`, `Interrupt Moderation`, `Jumbo Packet`, `Power Saving Mode`, `Gigabit Lite`)
  - **2** per-interface TCP registry settings (`TCPNoDelay`, `TcpAckFrequency`)
- **13 Additional Evidence-Based Windows & Gaming Tweaks:**
  - `startup.pcdx`, `background.policy`, `gaming.mode`, `cpu.ac-maximum`, `gpu.preference`, `memory.pagefile`, `network.rss`, `power.balanced`, `power.performance`, `privacy.advertising`, `features.xps`, `visual.animation`, `storage.trim`.

---

## 3. Modules & CLI Capabilities

- `optimizer/src/catalog.rs`: Typed catalog loader (`catalog.tsv` + `copy.tsv`), `Scope` (`User`/`Machine`), acyclic dependency & conflict graph validator (`validate_graph`).
- `optimizer/src/scan.rs` + `optimizer/src/inspect.ps1`: Read-only Windows collector using `powercfg.exe /getactivescheme` + `/list` (avoiding unreliable CIM power-plan detection), `Win32_Service`, `Get-ScheduledTask`, `Get-NetAdapterAdvancedProperty`, `fsutil`, `Win32_OptionalFeature`, and `SystemInformation::IsMinimizeRestoreAnimationEnabled`.
- `optimizer/src/hardware.rs`: **Smart Hardware Detection (`HardwareProfile`)** — typed desktop/laptop chassis & battery detection, OS build/edition client verification, CPU/GPU/RAM/NVMe storage summary, capability presence (`ethernet`, `wifi`, `bluetooth`, `printers`, `xbox`, `brave`), active power plan extraction, gaming status, and honest `degraded_probes` reporting.
- `optimizer/src/detective.rs`: **Tweak Detective (`DetectiveReport`)** — read-only local evidence analyzer recording exact `evidence_source` per finding, detecting custom/OEM active power plans, `PolicyControlled` settings, `AccessDenied` probes, `Unsupported` targets, missing hardware capabilities, multi-instance dynamic services, and observed `Protected` targets with bilingual EN/AR summaries.
- `optimizer/src/lib.rs`: Bilingual search/filtering (`cards`), Dry Run `preview(...)` with dependency/conflict/capability/build/gaming/policy checks, power-plan explicit switch handling, `DryRunPrerequisites`, bilingual pre-application `warnings`, `Preview::stale(...)` expiration checks, and fail-closed `Preview::to_recovery_changes(...)` bridging validated `Eligible` plans directly into topologically ordered Phase 1 `pcdx_recovery::Change` items.
- `optimizer/src/diagnostics.rs`: Bounded (`<= 16 MiB`) read-only loader for existing RC3 `ExportReportBundle` hardware baseline without exposing PII/hostname/events.
- CLI (`pcdx-optimizer.exe`): `help | catalog [QUERY] | scan [QUERY] | summary | hardware | detective | baseline RC3_REPORT.json | preview ID=on ID=off`.

---

## 4. Verification Evidence — 2026-11-26 (Rust `1.94.1` x64 MSVC, Non-Admin Token, Gaming Gate Clear)

| Verification Command / Probe | Observed Result |
|---|---|
| `scripts/run_rc3_post_gaming_validation.ps1 -CheckGateOnly` | **PASS** (`POST_GAMING_GATE_CLEAR`, ExitCode `0`) |
| `optimizer/tests/read_only.ps1` (AST command allowlist) | **PASS** (`PASS: fixed provider command inventory and script syntax`, ExitCode `0`) |
| `cargo fmt -- --check` (root, `recovery/`, `optimizer/`) | **PASS** (all 3 ExitCode `0`) |
| `cargo clippy --offline --locked --all-targets -- -D warnings` (`CARGO_INCREMENTAL=0`, all 3 manifests) | **PASS** (all 3 ExitCode `0`, **0 warnings**) |
| `cargo test --release --offline --locked --manifest-path optimizer/Cargo.toml` | **PASS** (**21 passed; 0 failed; 0 ignored**) |
| `cargo test --release --offline --locked --manifest-path recovery/Cargo.toml` | **PASS** (**10 library + 1 CLI integration = 11 passed; 0 failed; 0 ignored**) |
| `cargo test --release --offline --locked --no-fail-fast` (root diagnostics, isolated `PCDX_DATA_DIR`) | **PASS** (**33 suites: 256 passed; 0 failed; 2 ignored** — live HWiNFO SM2 smoke & visual seed) |
| `cargo build --release --offline --locked --manifest-path optimizer/Cargo.toml --bins` | **PASS** (ExitCode `0`) |
| Live read-only `pcdx-optimizer.exe hardware` | **PASS** (`Windows 11 Pro 26300`, `i9-14900KF 24C/32T`, `RTX 4070 Ti SUPER`, `34,103,963,648 B` RAM, `SSD (NVMe)`, desktop chassis `[3]`, `has_bluetooth=false`, active plan `Khorvie's PowerPlan`) |
| Live read-only `pcdx-optimizer.exe detective` | **PASS** (`zero_writes_performed=true`, `145` definitions = `132` ref + `13` additional, `Known=113`, `Unavailable=32`, `49` findings including `CustomPowerPlanActive`) |
| Live read-only `pcdx-optimizer.exe preview visual.animation=on` | **PASS** (`dry_run=true`, `ready_for_execution=true`, `issues=[]`, `items=1`, bilingual Dry Run warning) |
| Host safety verification | **PASS** (`PawnIO` absent `1060`, `PcdxThermalBroker` absent `1060`, `DriverStore` PawnIO `0`, root `Cargo.lock` diff `0`) |

---

## 5. Verified vs. Untested / Deferred to Phase 3+

- **Verified in Phase 2:** Offline catalog integrity (`132` reference + `13` additional = `145`), bilingual search & copy, AST-verified read-only Windows inspection (`powercfg`, dynamic per-user services, scheduled task full paths, NIC properties, registry/policy reads), `HardwareProfile`, `DetectiveReport`, Dry Run preview + warnings + stale-plan invalidation, dependency/conflict/cycle/protected/unsupported guards, and simulated `Preview::to_recovery_changes` → `pcdx_recovery::Store` apply/rollback round-trip.
- **NOT Implemented / NOT Tested in Phase 2 (Deferred to Phase 3+):**
  - No real Windows write adapters (Registry, Service, Scheduled Task, Power plan, NIC, Optional Feature, or `SystemParametersInfoW`).
  - No real Windows System Restore Point creation/verification, no elevated short-lived worker / ACL / SID boundary, no real OS crash/power-cut durability tests, no Safe Mode / WinRE recovery tests, and no GUI tab integration (`src/ui/screens_optimizer.rs`) yet.
  - `Get-NetAdapterRss` returned 0 rows under standard-user inspection on this host (`network.rss` reported `Unavailable` honestly rather than guessed).
  - Do **not** begin Phase 3 without explicit user approval.
