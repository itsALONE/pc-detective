# V7 Milestone 4B — Gaming Profiles & Safe Data-Only Export/Import (2026-11-26)

Owner: Antigravity. Branch: `feat/v7-detective-optimizer`. Base: `afbd67f3e347dccc18fc0aea67fe18b2c0404bb3`.  
See the newest entry in `CODEX_HANDOFF.md` Section 10 for the exact Phase 4B implementation commit SHA.

> **Honest Status Notice:** Phase 4B adds an integrated, bilingual (Arabic RTL + English LTR) Gaming Profiles manager and a strictly data-only versioned JSON Export/Import engine with atomic local storage and corruption recovery, while keeping **all real Windows modifications, UAC elevations, real restore point creation, and real privileged worker invocations STRICTLY DISABLED** until the mandatory disposable Windows 10/11 VM acceptance gates (`VM-01..VM-14`) pass.

---

## 1. Core Engine (`optimizer/src/profiles.rs`)

Reused directly by both `pcdx-optimizer` and the desktop GUI (`zero` duplicated business logic; `zero` new third-party dependencies — `Cargo.lock` diff `0` across all 3 manifests; Rust `1.94.1`).

### 1.1 Gaming Profiles Capabilities
- **Full CRUD & Editing:** Create custom profiles from current selections, rename and edit descriptions, save/update individual selected tweak states, duplicate profiles into editable copies, delete profiles, and search case-insensitively across profile names, descriptions, and tweak IDs (Arabic & English).
- **Optional Editable Example Profiles (`default_example_profiles`):**
  - **Competitive Gaming (Example)** / **الألعاب التنافسية (مثال)**
  - **Streaming & Gaming (Example)** / **البث والألعاب (مثال)**
  - **Daily Use (Example)** / **الاستخدام اليومي (مثال)**
  - All example profiles contain zero `Protected` or `Informational` items, carry explicit honest disclaimers that they **do NOT guarantee higher FPS, lower latency, or better performance**, are fully editable/deletable, and are **NEVER automatically applied**.
- **Explicit Preview Loading (Zero Auto-Apply):** `OptimizerProfile::to_selection()` populates `Selection` and routes to `Dry Run & Review` (`pcdx_optimizer::preview`), which NEVER advances past `ExecutionReadiness::DryRunValidOnly` on its own.
- **Side-by-Side Comparison (`compare_profiles`):** Compares any two profiles against the 145-item catalog, classifying `identical_count`, `different_values`, `only_in_a`, and `only_in_b`.
- **Read-Only Baseline Capture (`capture_baseline_from_scan`):** Captures observed supported modifiable (`Eligible` / `Conditional`) binary settings from the current read-only `Scan` into a `ProfileOrigin::BaselineSnapshot` (`read_only_baseline = true`), performing zero Windows writes and recording zero PII. Direct mutation of a baseline is rejected (`ProfileError::BaselineReadOnly`); users can duplicate it into an editable custom copy.
- **Compatibility & Protected Target Analyzer (`analyze_compatibility`):** Evaluates every entry against the compiled catalog, live read-only scan, build range metadata, and `pcdx_optimizer::preview`, flagging `EligibleSimulationReady`, `ConditionalPreviewOnly`, `ProtectedBlocked`, `InformationalReadOnly`, `UnavailableOnDevice`, `UnsupportedOnWindowsBuild`, `PolicyControlled`, `AccessDenied`, `UnknownState`, and `UnknownCatalogId` with bilingual explanations.

### 1.2 Safe Data-Only Versioned Export & Import
- **Strict Versioned Schema (`ExportedProfileDocument` with `#[serde(deny_unknown_fields)]`):**
  - `format: "pcdx-optimizer-profile"`, `schema_version: 1`, `catalog_version: 1`, `profile_name`, `description`, `origin`, optional non-PII `compatibility` metadata, sorted array `entries: Vec<ProfileTweakEntry>`, and honest `disclaimer`.
- **Zero PII / Zero Secrets Exported:** Structurally omits hostnames, usernames, SIDs, credentials, DPAPI keys, and protected recovery journals.
- **Strict Import Security Validation (`parse_and_validate_import_json` / `parse_and_validate_import_file`):**
  - Rejects files `> 128 KiB` (`MAX_EXPORT_BYTES`), empty files, binary/executable headers (`MZ`, `\x7fELF`, `PK\x03\x04`, NUL bytes), and invalid UTF-8.
  - Rejects duplicate JSON object keys via a deterministic pre-deserialization scanner (`reject_duplicate_json_keys`) and rejects duplicate tweak entries in `entries`.
  - Strictly rejects forbidden keys (`command`, `script`, `powershell`, `exec`, `payload`, `registry_path`, `hklm`, `hkcu`, `dpapi`, `recovery_key`, `journal`, etc.) and embedded command/script/registry-path text patterns (`HKLM:\`, `HKCU:\`, `powershell`, `cmd.exe`, `reg add`, `sc.exe`, `schtasks`, `Set-ItemProperty`, `<script`, etc.).
  - Strictly rejects unsupported `format`, `schema_version`, `catalog_version`, invalid `ResourceId`s, and unknown catalog identifiers.
  - Produces an `ImportReview` (including SHA-256 content digest, `ProfileCompatibilityReport`, collision check, and suggested unique name) requiring explicit user review before `commit_reviewed_import(...)`.
  - **Zero Silent Overwrite:** Colliding names fail closed with `ProfileError::NameAlreadyExists`.
  - **Zero Execution:** Imported content is strictly data-only and never executed.

### 1.3 Versioned Atomic Local Storage & Corruption Handling (`ProfileStore`)
- Stored in `<app_data_directory>/optimizer_profiles.v1.json` (respecting `PCDX_DATA_DIR` for full test & screenshot isolation).
- Atomic writes reuse `pcdx_recovery::keystore::atomic_replace_file` (`tmp -> sync_all -> MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`).
- Preserves existing user profiles and deleted-example choices (`examples_seeded`) across reloads and future upgrades.
- On corrupt, truncated, or schema-incompatible store files, quarantines the original file to `optimizer_profiles.v1.json.corrupt.<timestamp>.<seq>` (never silently destroying user data) and surfaces a bilingual `StoreLoadWarning`.

---

## 2. GUI Integration (`src/ui/screens_optimizer_profiles.rs` + `src/ui/screens_optimizer.rs`)

- Added `OptimizerSubView::Profiles` (`Gaming Profiles` / `ملفات الألعاب`) to the Optimizer sidebar, Optimizer toolbar, and `--optimizer-view profiles` / `PCDX_OPTIMIZER_VIEW=profiles` startup routing.
- Preserved all **15** existing Detective diagnostic tabs (`ScreenTab::all().len() == 15`), existing dark workstation theme, and Arabic RTL / English LTR parity (including native right-to-left 2-column mirroring in Arabic and `rtl::visual_str` placeholder shaping).
- Includes live profile search, Create Custom Profile form, Capture Read-Only Baseline action, Saved & Example Profiles list, Profile Inspector & Compatibility Checker (with inline rename/edit/toggle/remove/export), Compare Two Profiles panel, and Safe Export & Import panel with the mandatory Import Review Gate (showing Protected/Conditional/Unavailable/Policy explanations, collision rename prompt, and optional exclusion of Protected/Informational items).

---

## 3. Verification Evidence & Live DX12 Screenshots (2026-11-26)

### Automated Tests & Static Checks (Rust `1.94.1`, Gaming Gate Clear, Zero Host Writes)

| Verification Command / Suite | Observed Result |
|---|---|
| `scripts/run_rc3_post_gaming_validation.ps1 -CheckGateOnly` | **PASS** (`POST_GAMING_GATE_CLEAR`, ExitCode `0`) |
| `cargo fmt -- --check` (root, `recovery/`, `optimizer/`) | **PASS** (`ExitCode=0`) |
| `cargo clippy --offline --locked --all-targets -- -D warnings` (all 3 manifests, `CARGO_INCREMENTAL=0`) | **PASS** (**0 warnings**) |
| `optimizer/tests/phase4b_profiles.rs` (example disclaimers, CRUD, search AR/EN, compare, baseline read-only, atomic storage & corruption quarantine, export/import round-trip zero-PII, collision non-overwrite, strict rejection of commands/scripts/PE/registry paths/versions/duplicates/oversized, protected & conflict compatibility detection) | **PASS** (**7 passed; 0 failed**) |
| `optimizer/` full suite (`phase2` `21` + `phase3` `7` + `phase4b_profiles` `7`) | **PASS** (**35 passed; 0 failed**) |
| `recovery/` full suite (`16` unit + `1` CLI) | **PASS** (**17 passed; 0 failed**) |
| `tests/optimizer_gui_v7_phase4b_test.rs` (15 Detective tabs preserved, Profiles wiring, baseline/export/import review, headless `1280x800` + `2560x1440` EN/AR render matrix) | **PASS** (**2 passed; 0 failed**) |
| `tests/optimizer_gui_v7_phase4a_test.rs` | **PASS** (**3 passed; 0 failed**) |
| Existing localization & tab title regression suites (`arabic_translation_coverage_test` `6`, `localization_bidi_v6_test` `8`, `tab_titles_test` `1`) | **PASS** (**15 passed; 0 failed**) |
| AST read-only & VM harness guards (`read_only.ps1`, `vm_scripts_guard.ps1`) | **PASS** (both `ExitCode=0`) |
| `Cargo.lock` diff across all 3 manifests | **0 bytes changed** |
| Host cleanliness check | **PASS** (`PawnIO` `1060`, `PcdxThermalBroker` `1060`, `%LOCALAPPDATA%\PCDetectiveX` `False`, `%ProgramData%\PCDetectiveX\Recovery` `False`, host `MinAnimate=1` untouched, `git remote -v` empty) |

### Actual Live DX12 Screenshots & Performance Observations (Isolated Temp `PCDX_DATA_DIR`, RTX 4070 Ti SUPER)

All screenshots were captured directly from the compiled release binary `target\release\pc-detective-x.exe` (`backend="DX12"`) and visually inspected (catching and fixing search hint clipping and Arabic RTL 2-column reading order):

- `phase4b_profiles_ar_1280x800.png` (`1296x839`, `WS=156.53 MB`, `Priv=188.38 MB`, `CPU=0.844s`, `Exit=0`) — Arabic RTL Gaming Profiles & Compatibility Inspector at `1280x800`
- `phase4b_profiles_en_1280x800.png` (`1296x839`, `WS=156.28 MB`, `Priv=189.25 MB`, `CPU=1.281s`, `Exit=0`) — English LTR Gaming Profiles & Compatibility Inspector at `1280x800`
- `phase4b_profiles_ar_2560x1440.png` (`2576x1479`, `WS=154.05 MB`, `Priv=186.30 MB`, `CPU=1.375s`, `Exit=0`) — Arabic RTL Gaming Profiles, Inspector & Compare panel at QHD `2560x1440`
- `phase4b_profiles_en_2560x1440.png` (`2576x1479`, `WS=157.09 MB`, `Priv=189.50 MB`, `CPU=1.062s`, `Exit=0`) — English LTR Gaming Profiles, Inspector & Compare panel at QHD `2560x1440`

Zero additional permanent background threads were introduced; Working Set RAM (`154.05–157.09 MB`) remains squarely within the established `150–190 MB` DX12 overhead budget.

---

## 4. Unresolved Limitations & Exact Next Task

1. **Mandatory Disposable Windows 10 & Windows 11 VM Acceptance (`VM-01..VM-14`) Remains Pending:** No hypervisor/VM is installed on this host, so all real Windows write paths (`Apply to Real Windows`, real UAC worker invocation, real System Restore creation, real `SPI_SETANIMATION`, real DPAPI `LocalMachine` key storage, hard power-off recovery, Safe Mode recovery) remain structurally disabled.
2. **Unresolved Phase 3B Security Requirements Preserved:** Separate-Admin parent-PID handle verification and safe `Scope::User` handling under Separate-Admin UAC remain explicitly tracked prior to enabling any live writes.
3. **File Picker UX:** Export/Import currently accepts pasted JSON or an explicit local `.json` file path without pulling in an external native file-dialog crate (preserving zero new third-party dependencies); an optional Win32 `IFileOpenDialog` / `GetOpenFileNameW` browse button can be added cleanly later using the existing `windows 0.58.0` crate if desired.
4. **Exact Next Task:** Provision an approved disposable Windows 10 (`22H2`) + Windows 11 (`24H2`/`26300`) VM and execute `VM-01..VM-14` via `scripts/v7_vm_acceptance_harness.ps1` before enabling any live Windows writes — or, if continuing offline GUI/engine development while VM provisioning is pending, await explicit user authorization for the next milestone (e.g. Phase 4C: Before & After Benchmarking bridge + Post-Tweak Health Check in read-only/simulation mode).
