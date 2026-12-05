# PC DETECTIVE X V7 (`R6_5_0`) — Single Post-Gaming Validation & Release Acceptance Sequence

> **MANDATORY STOP GATE:** Do **NOT** execute ANY build, test, packaging, VM, or benchmark stage in this document while any game or anti-cheat process/driver (`EasyAntiCheat_EOS`, `start_protected_game`, `steam`, `vgc`, etc.) is running. Confirm the Gaming Safety Gate is genuinely clear before starting Stage 1.

---

## Current Repository & Evidence Snapshot (`2026-12-05`)

- **Repository:** `C:\PCDX\pc-detective-x`
- **Active Branch:** `feat/v7-comprehensive-optimizer` (local commits only — NEVER push without explicit user instruction)
- **Production Code Commits Pending Consolidated Verification (written while gaming — **NOT RUN**):**
  - `16c1d50`: Coupled BroadcastDVR rollback convergence, UWP/kernel pseudo-process exclusions, ETW setup shortcut from Games & FPS, `readable_power_plan_name()`, unavailable-vs-zero chart fix (`find_metric_optional`), 4-stage strip + % deltas, Game History/Compare ↔ Before & After integration + 3 new regression tests.
  - `19445ff`: Complete Simple Gaming Profiles management (Create, Edit, Duplicate, Rename, Delete, Save, Save & Apply), 3-state `Not Included / ON / OFF` cards + category filter, `analyze_compatibility` pre-scan accuracy + expanded full-lifecycle regression test.
  - `3f46d07`: Health Check `PermissionRequired`/`Unknown` severities & 24h historical Event Log cutoff, `Protected · Locked` cards + Windows Update link, Apply modal `Current -> Requested`, Hardware fallback + collapsed degraded probes, System Configuration Audit & Dry Run cleanup, `render_recovery_screen_with_mode` Simple View isolation + 2 new regression tests.
- **Prior Targeted Evidence Executed Before Gaming (`e7e1e11` and earlier — historical only, MUST be re-run after `3f46d07`):**
  - `target/r650-installer-isolated-20261205T102117191Z.log`: `37/37` isolated installer ACL/upgrade/hardening simulation PASS (`ed33427`).
  - `target/r650-readback-20261205T102247155Z.log`: `6/6` focused Release readback tests PASS (`e7e1e11`).
  - `target/r650-context-ui-20261205T101844376Z.log`: `32` library + `8` benchmark/health + `10` redesign tests PASS (`638af1f`).
  - `target/r650-eligibility-20261205T101336577Z.log` & `target/r650-recovery-ui-20261205T101336577Z.log`: `7/7` worker + `30/30` library + `10/10` redesign tests PASS (`74a66ae`).
  - `target/r650-recording-20261204T132154307Z.log`: `54/54` recording/history/benchmark/smart-auto tests PASS (`74b46c3`).
- **Negligible-Cost Checks Verified While Gaming (`3f46d07`):**
  - Recursive `Command::new` audit across `src/`, `optimizer/src/`, `recovery/src/`: **PASS** (`16/16` background spawns enforce `CREATE_NO_WINDOW`).
  - UTF-8 zero-mojibake (`U+FFFD`) check across all files modified in `e7e1e11..3f46d07`: **PASS** (`0` hits).
- **Preserved Physical Data & Prior Releases (NEVER move, delete, or overwrite):**
  - `%LOCALAPPDATA%\PCDetectiveX\data` (`telemetry.redb`, `game_sessions`, `blackbox_flight.ring`, `settings.json`, saved profiles, benchmark/health JSON).
  - `C:\ProgramData\PCDetectiveX\Recovery` (existing hardened physical recovery root).
  - `dist\R6_4_6_PRESERVED\` (`91CABDC0FC5818F9B70D742C5977C82D9953760DCD3BFDBBD88A56AAF26545CD`), `dist\R6_4_5_UX_PACKAGE\`, `dist\R6_4_4_PRESERVED\`, `dist\R6_3_1_PRESERVED\`.
  - Protected `PCDX-WIN11-TEST` (`01_CLEAN_WIN11`) and `QA10`/`QA11` R6_4_4 checkpoints.

---

## Single Ordered Post-Gaming Validation Sequence (Execute ONLY After Gaming Gate Clears)

### Stage 1 — Gaming Safety Gate & Toolchain Verification
```powershell
Set-Location C:\PCDX\pc-detective-x
. .\scripts\game_safety.ps1
$hits = @(Find-ActiveGamesOrAntiCheat)
Write-Output ("GAMING_GATE_CLEAR=" + ($hits.Count -eq 0) + " | HITS=" + ($hits -join ', '))
Write-Output ("IS_ADMIN=" + (Test-IsElevated))
rustc --version
git status -s
```
- **PASS:** `GAMING_GATE_CLEAR=True`, `HITS=` empty, `IS_ADMIN=False`, `rustc 1.94.1`, clean working tree.

### Stage 2 — Formatting, Clippy (`-D warnings`), and Full 3-Crate Release Test Suite
```powershell
# 2A. Format check across all 3 crates (run cargo fmt first if needed, then re-verify --check)
cargo +1.94.1 fmt --manifest-path recovery/Cargo.toml -- --check
cargo +1.94.1 fmt --manifest-path optimizer/Cargo.toml -- --check
cargo +1.94.1 fmt -- --check

# 2B. Zero-warning Clippy across all targets
cargo +1.94.1 clippy --manifest-path recovery/Cargo.toml --all-targets --locked --offline -- -D warnings
cargo +1.94.1 clippy --manifest-path optimizer/Cargo.toml --all-targets --locked --offline -- -D warnings
cargo +1.94.1 clippy --all-targets --locked --offline -- -D warnings

# 2C. Full 3-crate Release test suite (includes all new R6_5_0 tests — tests use isolated temp dirs only!)
cargo +1.94.1 test --manifest-path recovery/Cargo.toml --release --locked --offline
cargo +1.94.1 test --manifest-path optimizer/Cargo.toml --release --locked --offline
cargo +1.94.1 test --release --locked --offline
```
- **PASS:** `0` format diffs, `0` Clippy warnings, `0` test failures across `recovery`, `optimizer`, and root (including all newly added R6_5_0 tests: coupled BroadcastDVR rollback, low-CPU/UWP/kernel exclusion, readable power plan & unavailable-vs-zero charts, full Simple Profiles lifecycle, 24h historical health cutoff & `PermissionRequired`/`Unknown` severities, Simple Recovery & Protected lock card headless render).

### Stage 3 — Offline PowerShell Simulations & Safe Static QA
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\v7_release_qa.ps1 -Mode Safe
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\v7_installer_acl_simulation.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\optimizer\tests\read_only.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\optimizer\tests\user_preferences_probe.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\optimizer\tests\capture_preference_probe.ps1
```
- **PASS:** `v7_release_qa.ps1 -Mode Safe` exits `0`; `tests\v7_installer_acl_simulation.ps1` `37/37 PASS`; all optimizer read-only probe suites `PASS`.

### Stage 4 — Dependency-Ordered 4-Executable Build, Installer Validation & Packaging
> **Note on Clean Host QA Preflight:** Because the physical host retains real user data in `%LOCALAPPDATA%\PCDetectiveX` and hardened `C:\ProgramData\PCDetectiveX\Recovery` (which must NEVER be deleted or moved), `v7_release_qa.ps1 -Mode Host` intentionally fails clean-host preflight here. Build & validate `R6_5_0` directly via the unmodified official scripts below (and run full clean `v7_release_qa.ps1 -Mode Host` inside a separate clean Windows builder environment when available).

```powershell
# 4A. Build all 4 release binaries in dependency order + verify cross-binary SHA-256 pins
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\v7_build_recovery_package.ps1

# 4B. Validate and compile R6_5_0 bilingual installer with pinned Inno Setup 6.7.3
$Iscc = 'C:\PCDX\antigravity_dev_artifacts\scratch\inno_tool\is6\ISCC.exe'
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\package_v7_installer.ps1 `
    -ReleaseVersion '7.0.0-rc1' -IsccPath $Iscc
```
- **PASS:** All 4 binaries embed `level="asInvoker"`, zero `VCRUNTIME140.dll`, PE subsystem `IMAGE_SUBSYSTEM_WINDOWS_GUI` (`PE=2`) on GUI/worker/sensor-helper, cross-binary SHA-256 pins `100% MATCH`, `ISCC.exe` exits `0`, installer SHA-256 recorded and archived into `dist\R6_5_0_PRODUCTION_UX_PACKAGE\`.
- **DO NOT** install `PCDetectiveX-7.0.0-rc1-Setup.exe` automatically on the physical PC!

### Stage 5 — DX12 Visual Evidence, Runtime Zero-Console Proof & Idle Overhead vs `R6_4_6`
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\v7_capture_visual_evidence.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\measure_exe.ps1 -RecoveryQa
```
- Visually inspect fresh EN & AR DX12 PNGs (Simple & Advanced Views, Tweaks + Bottom Apply Bar + Centered Modal, Gaming Profiles 3-State Editor, Before & After, Health Check, Hardware, Protected Cards, Recovery).
- Run live Win32 `EnumWindows` zero-console probe across startup, scan, and UI navigation (`0` visible console windows, `0` lingering shells).
- Compare idle CPU%, Working Set, and Handle count directly against `R6_4_6` baseline (`0.019%` CPU / `157.2 MB` WS / `986` handles).

### Stage 6 — Disposable VM Acceptance (`QA10` Win10 + `QA11` Win11) & Clean ETW Environment (`PENDING`)
- **Affected Guest Acceptance (Disposable Clones/Temporary Checkpoints ONLY — NEVER overwrite `01_CLEAN_WIN11` or `11_QA*_R6_4_4_ALL_ACCEPTANCE_PASSED`):**
  - Clean install / in-place upgrade over `R6_4_6` / repair / uninstall preservation.
  - Elevated-launch de-elevated scan (`CreateProcessWithTokenW` same-user vs fail-closed separate-admin).
  - Live Apply + authoritative readback + coupled BroadcastDVR (`GameDVR_Enabled` + `AppCaptureEnabled`) rollback + post-reboot & post-recovery 4-stage System Resources comparison + Simple Profile Apply & exact rollback + standalone `pcdx-emergency-recovery.exe`.
- **ETW Acceptance (`PENDING` — Requires Clean WDDM/Physical-GPU Windows Environment):**
  - Hyper-V Basic Display Adapter emits `0` DXGI swapchain frames, so full non-elevated ETW acceptance (`S-1-5-32-559` grant -> fresh logon token -> live PresentMon 2.6.0 FPS capture -> automatic game detection & session finalization -> persistent `.pcdxs` archive -> same-game Before & After comparison) requires a clean disposable Windows environment with real GPU rendering (or separate user-approved physical manual trial after `R6_5_0` passes Stages 1–5).
  - **Clean Builder Preparation Option (when clean Host QA is needed off this physical PC):** Provision a clean disposable Windows 11/10 VM with pinned Rust `1.94.1-x86_64-pc-windows-msvc`, offline Cargo cache, and pinned Inno Setup `6.7.3` (`0A875703...`) containing zero pre-existing `%LOCALAPPDATA%\PCDetectiveX` or `C:\ProgramData\PCDetectiveX` data.

### Stage 7 — Public GA Gate (External Prerequisite)
- EV/OV Authenticode code signing with RFC 3161 timestamping on all release binaries, shipped `.ps1` scripts, and `PCDetectiveX-7.0.0-rc1-Setup.exe` + Microsoft SmartScreen reputation verification.
