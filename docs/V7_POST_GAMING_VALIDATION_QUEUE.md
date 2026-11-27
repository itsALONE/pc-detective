# PC DETECTIVE X V7 — Post-Gaming Validation Queue

> **IMPORTANT:** Do **NOT** execute any step in this queue until the owner explicitly confirms gaming (`ROB RUN` / `EasyAntiCheat`) has ended. Never auto-start merely because a process disappears.

---

## 1. Pre-Execution Safety Gate (Mandatory First Step)
1. Confirm `Find-ActiveGamesOrAntiCheat` returns `0` active games/drivers (`GAMING_GATE_CLEAR=True`).
2. Confirm Windows Defender (Real-Time + Tamper Protection), Firewall, and VBS/HVCI remain intact.
3. Confirm standard-user console (`IsAdmin=False`) and pinned Rust toolchain `1.94.1`.

---

## 2. Automated Stage 1 + Stage 2 Validation Pipeline
Run the single fail-closed orchestrator:
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File C:\PCDX\pc-detective-x\scripts\v7_phase5c_functional_acceptance.ps1
```
This automatically verifies:
1. **5/5 Lightweight Probes:**
   - `optimizer\tests\capture_preference_probe.ps1` (`8/8`)
   - `optimizer\tests\user_preferences_probe.ps1` (`8/8`)
   - `optimizer\tests\feedback_task_probe.ps1` (`4/4`)
   - `optimizer\tests\read_only.ps1`
   - `optimizer\tests\vm_scripts_guard.ps1`
2. **All 3 Rust Packages (`recovery`, `optimizer`, root `pc-detective-x`):**
   - `cargo +1.94.1 fmt -- --check`
   - `cargo +1.94.1 clippy --all-targets --locked --offline -- -D warnings` (`0` warnings)
   - `cargo +1.94.1 test --release --locked --offline` — including:
     - All prior `340` verified Release tests
     - New `optimizer` unit tests (`user_preferences`, `service_simulation`, `nic_simulation`)
     - New root `tests/phase5c_functional_acceptance_test.rs` (4 tests)
     - New root `tests/v7_stage4_simulation_batches_test.rs` (3 tests)
3. **4-EXE Dependency-Ordered Rebuild & Verified Package (`dist/V7_RECOVERY_<stamp>`):**
   - `pcdx-emergency-recovery.exe` -> `pcdx-optimizer.exe` & `pcdx-optimizer-worker.exe` (embeds emergency hash) -> `pc-detective-x.exe` (embeds worker hash)
   - `7/7` `SHA256SUMS.txt` + `PACKAGE_MANIFEST.json` verification
4. **Read-Only Host Probes:**
   - `pcdx-emergency-recovery.exe probe-system-protection`
   - `pcdx-optimizer-worker.exe self-check`
5. **Live DX12 Visual Evidence Capture (`C:\PCDX\visual_evidence\v7_phase5b_ui\`):**
   - 10 live DX12 PNG screenshots across `1366x768`, `1920x1080`, `2560x1440` (EN LTR + AR RTL) + `CAPTURE_MANIFEST.json`
   - Visually inspect every PNG for clipped text, overlapping controls, RTL shaping, localized errors, and support badges.

---

## 3. Optional Read-Only UAC Verification (Zero Writes)
- Launch freshly built `pc-detective-x.exe --area recovery` with isolated `PCDX_DATA_DIR`.
- Click **"List points as administrator"** (1 read-only UAC click) -> confirms authoritative `SPP\Clients` System Protection status & restore point enumeration without creating any restore point.
- Click **"Inspect protected journal"** -> verifies structured JSON `MissingStore` / `Verified` report from `inspect_protected_journal`.

---

## 4. Calm Idle Performance & Host Cleanliness Measurement
- Measure 30s calm idle DX12 overhead (`6×5s` samples after 10s warmup, isolated `PCDX_DATA_DIR`): verify normalized CPU (`<= 0.15%`), Working Set (`~150–190 MB`), Private Bytes, threads/handles, and clean `ExitCode=0`.
- Verify `%LOCALAPPDATA%\PCDetectiveX` and `%ProgramData%\PCDetectiveX\Recovery` untouched, and host `visual.animation` unchanged.

---

## 5. Stage 3 — Narrowly Scoped `visual.animation` Real Host Canary (Strictly Gated)
- Execute **ONLY AFTER** Sections 1–4 pass 100% AND authoritative `SPP\Clients` confirms System Protection is already enabled on `C:` (do NOT auto-enable if disabled; do NOT bypass restore-point frequency limits).
- Scope strictly limited to `visual.animation` (`PHASE3_EXECUTABLE_ALLOWLIST = ["visual.animation"]`); all other 144 catalog definitions remain simulation-only or read-only/protected.
