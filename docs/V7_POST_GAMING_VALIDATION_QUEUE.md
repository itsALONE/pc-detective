# PC DETECTIVE X V7 — Post-Gaming Validation Queue

> **IMPORTANT:** Do **NOT** execute any step in this queue until the owner explicitly confirms gaming (`ROB RUN` / `EasyAntiCheat`) has ended. Never auto-start merely because a process disappears.

---

## 1. Pre-Execution Safety Gate (Mandatory First Step)
1. Confirm `Find-ActiveGamesOrAntiCheat` returns `0` active games/drivers (`GAMING_GATE_CLEAR=True`).
2. Confirm Windows Defender (Real-Time + Tamper Protection), Firewall, and VBS/HVCI remain intact.
3. Confirm standard-user console (`IsAdmin=False`) and pinned Rust toolchain `1.94.1`.

---

## 2. Automated Stage 1 + Stage 2 Rust & Security Validation Pipeline
Run the fail-closed validation pipeline:
```powershell
# A. Lightweight & installer simulation probes (including new 12-scenario installer/ACL suite)
powershell -NoProfile -ExecutionPolicy Bypass -File C:\PCDX\pc-detective-x\tests\v7_installer_acl_simulation.ps1

# B. Full 3-crate fmt, zero-warning Clippy, Release tests & 4-EXE verified package
powershell -NoProfile -ExecutionPolicy Bypass -File C:\PCDX\pc-detective-x\scripts\v7_phase5c_functional_acceptance.ps1
```
This automatically verifies:
1. **All Lightweight Probes (`6/6`):**
   - `tests\v7_installer_acl_simulation.ps1` (`12/12` scenarios)
   - `optimizer\tests\capture_preference_probe.ps1` (`8/8`)
   - `optimizer\tests\user_preferences_probe.ps1` (`8/8`)
   - `optimizer\tests\feedback_task_probe.ps1` (`4/4`)
   - `optimizer\tests\read_only.ps1`
   - `optimizer\tests\vm_scripts_guard.ps1`
2. **All 3 Rust Packages (`recovery`, `optimizer`, root `pc-detective-x`):**
   - `cargo +1.94.1 fmt -- --check`
   - `cargo +1.94.1 clippy --all-targets --locked --offline -- -D warnings` (`0` warnings)
   - `cargo +1.94.1 test --release --locked --offline` — expected **`357` passed, `0` failed, `2` historical ignored**, including:
     - `recovery`: `22` tests (with hardened ACE-type & ancestor-reparse checks in `keystore.rs`)
     - `optimizer`: `48` tests (with `verify_self_install_boundary`, `interactive.rs` ACL hardening, and UTF-8 safe `ReportBuffer` truncation)
     - `root`: `287` tests (including **4 new tests** in `tests/v7_installer_recovery_security_test.rs` + `4` in `phase5c_functional_acceptance_test.rs` + `4` in `v7_stage4_simulation_batches_test.rs`)
3. **4-EXE Dependency-Ordered Rebuild & Verified Package (`dist/V7_RECOVERY_<stamp>` + synced `dist/V7_VM_ACCEPTANCE_PACKAGE`):**
   - `pcdx-emergency-recovery.exe` -> `pcdx-optimizer.exe` & `pcdx-optimizer-worker.exe` (embeds emergency hash) -> `pc-detective-x.exe` (embeds worker hash)
   - `7/7` `SHA256SUMS.txt` + `PACKAGE_MANIFEST.json` verification
4. **Live DX12 Visual Evidence Capture (`C:\PCDX\visual_evidence\v7_phase5b_ui\`):**
   - 10 live DX12 PNG screenshots across `1366x768`, `1920x1080`, `2560x1440` (EN LTR + AR RTL) + `CAPTURE_MANIFEST.json`
   - Visually inspect updated screenshots for any clipped text, overlap, or RTL regression.

---

## 3. Unified V7 Inno Setup 6 Installer Compilation (Post-Gaming Only)
After Section 2 produces the fresh verified `dist/V7_RECOVERY_<stamp>` package:
```powershell
$Iscc = 'C:\PCDX\antigravity_dev_artifacts\scratch\inno_tool\is6\ISCC.exe'
powershell -NoProfile -ExecutionPolicy Bypass -File C:\PCDX\pc-detective-x\scripts\package_v7_installer.ps1 `
    -ReleaseVersion '7.0.0-rc1' -IsccPath $Iscc
```
Verify:
- `dist\installer_output\PCDetectiveX-7.0.0-rc1-Setup.exe` and `.sha256` produced cleanly.
- Cross-binary SHA-256 pins verified (`pc-detective-x.exe` -> `pcdx-optimizer-worker.exe` -> `pcdx-emergency-recovery.exe`).
- Preserved v6.15.8 / v6.16 / v6.17 installers untouched.

---

## 4. Calm Idle Performance & Host Cleanliness Measurement (Post-Gaming Only)
- Measure calm idle DX12 overhead (`--area recovery`, isolated `PCDX_DATA_DIR`, 8–10s warmup + `3×5s` samples): verify normalized CPU (`<= 0.20%`), Working Set (`~150–190 MB`), Private Bytes, threads/handles, and clean `ExitCode=0`.
- Verify `%LOCALAPPDATA%\PCDetectiveX` and `%ProgramData%\PCDetectiveX\Recovery` untouched, and host `visual.animation` unchanged.

---

## 5. Interactive UAC & Protected Install Verification (Requires Explicit User Approval)
- **Step 5A (Protected Install Test — VM first or user-approved host):**
  - Run `PCDetectiveX-7.0.0-rc1-Setup.exe` -> verify `C:\Program Files\PC Detective X` ACLs via `scripts\v7_harden_install_acl.ps1 -Mode VerifyOnly` -> launch `pc-detective-x.exe --area recovery` -> confirm green pill **`Protected Worker Verified (UAC Ready)`**.
  - Click **"List points as administrator"** (read-only UAC) and **"Inspect protected journal"** (read-only UAC).
  - Test In-Place Repair/Upgrade and Uninstall recovery-store preservation warning (preferably in disposable VM `PCDX-WIN11-TEST` first!).
- **Step 5B (Narrowly Scoped `visual.animation` Real Host Canary — Strictly Gated):**
  - Execute **ONLY AFTER** Sections 1–5A pass AND authoritative `SPP\Clients` confirms System Protection is already enabled on `C:` (never auto-enable if disabled; never bypass restore-point frequency limits).
  - Scope strictly limited to `visual.animation` (`PHASE3_EXECUTABLE_ALLOWLIST = ["visual.animation"]`).
