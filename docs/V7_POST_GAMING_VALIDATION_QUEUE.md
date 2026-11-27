# PC DETECTIVE X V7 — Final Post-Gaming Validation & Installation Test Queue

> **MANDATORY STOP GATE:** Do **NOT** execute ANY step in this queue until the owner **explicitly confirms** gaming (`ROB RUN` / `EasyAntiCheat`) has ended. **NEVER** auto-start merely because a process disappears.

---

## Distinction: Already Verified (Simulated/Static) vs Pending Real Windows Validation

- **Already Verified While Gaming (Zero Builds / Zero Installs / Zero Windows Writes):**
  - `tests\v7_installer_acl_simulation.ps1` (**26/26 PASS**): AST checks across all V7 installer/packaging/VM scripts, `.iss` security directives, `OpenSCManagerW(0, 0)` NULL-pointer kernel anti-cheat driver fix, `GetCustomSetupExitCode` non-zero exit code on post-install failure, cross-binary SHA-256 pinning, path-traversal/UNC rejection, unhardened ACL detection, real NTFS directory junction & hardlink rejection, Emergency Recovery preservation on uninstall (and clean skip when empty), atomic pre-upgrade backup (`BackupBeforeUpgrade`), broken-upgrade atomic restore (`RestoreUpgradeBackup`), tampered-backup fail-closed rejection, upgrade-backup cleanup, semantic V7 version gating, non-admin fail-closed refusal, distinct V7 AppId, `0x1200A9 & 0x500D0156 == 0`, `v7_vm_installer_acceptance.ps1` `-Mode PlanOnly` & physical-host triple-lock refusal, PresentMon MIT notices, and repo-wide zero-mojibake UTF-8 audit.
  - `5/5` existing read-only probes (`capture_preference`, `user_preferences`, `feedback_task`, `read_only`, `vm_scripts_guard`) + `cargo +1.94.1 fmt --check` (all 3 crates).
- **Pending Real Compilation, Execution & Windows Tests (Strictly Post-Gaming):**
  - Everything in Stages 1–6 below has **NOT** been executed yet.

---

## Stage 1 — Pre-Execution Safety Gate (Mandatory First Step)
1. Confirm `Find-ActiveGamesOrAntiCheat` returns `0` active games AND `0` active anti-cheat drivers (`GAMING_GATE_CLEAR=True`).
2. Confirm Windows Defender (Real-Time + Tamper Protection), Firewall, and VBS/HVCI remain intact.
3. Confirm standard-user console (`IsAdmin=False`) and pinned Rust toolchain `1.94.1`.

---

## Stage 2 — Full 3-Crate Rust Compilation, Clippy, Release Tests & 4-EXE Verified Package
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File C:\PCDX\pc-detective-x\scripts\v7_phase5c_functional_acceptance.ps1
```
Verifies:
1. All `6/6` lightweight probes (including `26/26` `tests\v7_installer_acl_simulation.ps1`).
2. `cargo +1.94.1 fmt -- --check` + `cargo +1.94.1 clippy --all-targets --locked --offline -- -D warnings` (`0` warnings) across `recovery`, `optimizer`, and root `pc-detective-x`.
3. Full Release tests (**expected `365` passed, `0` failed, `2` historical ignored**):
   - `recovery`: `22` passed (hardened ACE-type/ancestor-reparse checks, `Error::Adapter` preservation in apply/rollback, resilient `emergency_recover_all`, UTC timestamp & `swprv` probe validation, `ERROR_PATH_NOT_FOUND` policy-registry fix, clean bilingual `format_blockers_bilingual`, missing-dir `inspect-v2` handling)
   - `optimizer`: `48` passed (`verify_self_install_boundary`, NTFS hardlink rejection, `interactive.rs` ACL & PS5.1 fix, UTF-8 safe `ReportBuffer` truncation, `inspect_protected_journal` `recovery-store.v2.meta` completeness check + full bilingual errors, LOLBin startup filter, reverse Bluetooth dependency check, NIC snapshot delimiter guard)
   - `root`: `295` passed (including **`11/11`** in `tests/v7_installer_recovery_security_test.rs` + `sanitize_suggested_filename` Windows reserved device name unit test in `src/windows/file_dialog.rs`, plus `recovery_controls.rs` multiline bilingual error / empty-buffer fixes and `screens_optimizer_benchmark.rs` localized capture quality & FPS cap validation)
4. Dependency-ordered 4-EXE rebuild (`pcdx-emergency-recovery.exe` -> `pcdx-optimizer.exe` & `pcdx-optimizer-worker.exe` -> `pc-detective-x.exe`), fresh verified `dist/V7_RECOVERY_<stamp>`, synced `dist/V7_VM_ACCEPTANCE_PACKAGE`, and 10 live DX12 PNG screenshots (`1366x768`, `1920x1080`, `2560x1440` EN+AR).

---

## Stage 3 — Unified V7 Inno Setup 6 Installer Compilation (Post-Gaming Only)
```powershell
$Iscc = 'C:\PCDX\antigravity_dev_artifacts\scratch\inno_tool\is6\ISCC.exe'
powershell -NoProfile -ExecutionPolicy Bypass -File C:\PCDX\pc-detective-x\scripts\package_v7_installer.ps1 `
    -ReleaseVersion '7.0.0-rc1' -IsccPath $Iscc
```
Verifies:
- `dist\installer_output\PCDetectiveX-7.0.0-rc1-Setup.exe` and `.sha256` produced cleanly.
- Cross-binary SHA-256 pins verified; all 4 binaries embed `asInvoker` and zero `VCRUNTIME140.dll`.
- Preserved v6.15.8 / v6.16 / v6.17 installers untouched.

---

## Stage 4 — Calm Idle DX12 Performance & Host Cleanliness
- Measure calm idle DX12 overhead (`--area recovery`, isolated `PCDX_DATA_DIR`, 8–10s warmup + `3×5s` samples): verify normalized CPU (`<= 0.20%`), Working Set (`~150–190 MB`), Private Bytes, threads/handles, and clean `ExitCode=0`.
- Verify `%LOCALAPPDATA%\PCDetectiveX`, `C:\ProgramData\PCDetectiveX\Recovery`, and host `visual.animation` remain untouched.

---

## Stage 5 — Real Windows Installer Lifecycle Tests (Disposable VM First, Then Approved Host)
Execute on a clean disposable Windows 10 (`22H2`) & Windows 11 (`24H2`/`26300`) VM (`PCDX-WIN11-TEST` clone/snapshot — NEVER overwrite `01_CLEAN_WIN11`) BEFORE host installation using the triple-locked harness `scripts\v7_vm_installer_acceptance.ps1`:
```powershell
# Inside approved disposable Windows 10/11 VM ONLY:
$env:PCDX_DISPOSABLE_VM_APPROVED = 'YES_DISPOSABLE_VM_ONLY'
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\v7_vm_installer_acceptance.ps1 -Mode RunSilentInstallAndVerify -ConfirmDisposableVm -InstallerPath .\PCDetectiveX-7.0.0-rc1-Setup.exe -ReportPath .\inst_clean_report.json
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\v7_vm_installer_acceptance.ps1 -Mode CaptureDataSnapshot -ConfirmDisposableVm -ReportPath .\inst_pre_upgrade_snapshot.json
# After upgrade/repair:
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\v7_vm_installer_acceptance.ps1 -Mode VerifyUpgradePreservation -ConfirmDisposableVm -BaselineSnapshotPath .\inst_pre_upgrade_snapshot.json -ReportPath .\inst_upgrade_report.json
# After uninstall (with active recovery journal):
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\v7_vm_installer_acceptance.ps1 -Mode VerifyUninstallPreservation -ConfirmDisposableVm -BaselineSnapshotPath .\inst_pre_upgrade_snapshot.json -ReportPath .\inst_uninstall_report.json
```
Checklist (`INST-01..INST-14`):
1. **Fresh Install (`PCDetectiveX-7.0.0-rc1-Setup.exe`):**
   - Confirm install target locked to `C:\Program Files\PC Detective X`.
   - Confirm `scripts\v7_harden_install_acl.ps1 -Mode VerifyOnly` returns `ExitCode=0`, `all_compliant=true` (`SE_DACL_PROTECTED=true`, Owner=Administrators, zero non-admin write ACEs, zero hardlinks/reparse points).
   - Confirm post-install launch runs strictly non-elevated (`asInvoker` via `runasoriginaluser`), and Recovery tab displays green pill **`Protected Worker Verified (UAC Ready)`**.
2. **UAC Cancellation Test:**
   - Click **"List points as administrator"** -> click **No/Cancel** on Windows UAC -> verify clean bilingual cancellation message (`zero system changes were made / لم يتم إجراء أي تغيير على النظام`).
3. **Read-Only UAC Verification:**
   - Click **"List points as administrator"** -> approve UAC -> verify authoritative `SPP\Clients` status & restore-point list.
   - Click **"Inspect protected journal"** -> approve UAC -> verify structured JSON output.
4. **In-Place Repair & Upgrade Preservation:**
   - Re-run `PCDetectiveX-7.0.0-rc1-Setup.exe` over existing install -> confirm upgrade/repair notice, intact `%LOCALAPPDATA%\PCDetectiveX\settings.json`, intact `C:\ProgramData\PCDetectiveX\Recovery\*`, and re-verified hardened ACLs.
5. **Recovery-Aware Uninstall & Emergency Recovery Preservation:**
   - Test uninstall with an existing recovery journal -> confirm bilingual warning, confirm `C:\ProgramData\PCDetectiveX\Recovery\*` preserved untouched, confirm standalone `C:\ProgramData\PCDetectiveX\EmergencyRecovery\pcdx-emergency-recovery.exe` + `README_EMERGENCY_RECOVERY.txt` preserved with matching SHA-256 and working `inspect-v2` CLI.
   - Test clean uninstall with zero recovery data -> confirm `C:\Program Files\PC Detective X` removed cleanly and no `EmergencyRecovery` leftover created.
6. **VM Recovery & Crash Acceptance (`VM-01..VM-14`):**
   - Run `dist/V7_VM_ACCEPTANCE_PACKAGE` including `VM-12` (hard power-off crash) and `VM-13` (Safe Mode recovery).

---

## Stage 6 — Narrowly Scoped `visual.animation` Host Canary (Requires Separate Explicit User Approval)
- Execute **ONLY AFTER** Stages 1–5 pass AND authoritative `SPP\Clients` confirms System Protection is already enabled on `C:` (do NOT auto-enable; do NOT bypass restore-point frequency limits).
- Scope strictly limited to `visual.animation` (`PHASE3_EXECUTABLE_ALLOWLIST = ["visual.animation"]`).
